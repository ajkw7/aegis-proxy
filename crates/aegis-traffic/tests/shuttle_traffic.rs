#![cfg(shuttle)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Seeded randomized concurrency tests for `aegis-traffic` using `shuttle`.

use aegis_config::{AdaptiveConcurrencyConfig, CircuitBreakerConfig};
use aegis_traffic::{
    AdaptiveConcurrencyLimiter, CircuitBreaker, CircuitPermitKind, CircuitStateName, EjectionBudget,
};
use shuttle::scheduler::RandomScheduler;
use shuttle::sync::atomic::{AtomicUsize, Ordering};
use shuttle::{Runner, thread};
use std::sync::Arc;
use std::time::Duration;

fn concurrency_cfg(limit: usize) -> AdaptiveConcurrencyConfig {
    AdaptiveConcurrencyConfig {
        initial_limit: limit,
        min_limit: 1,
        max_limit: limit,
        window_ms: 500,
        tolerance: 2.0,
        backoff_ratio: 0.5,
        smoothing: 0.25,
        min_rtt_reset_windows: 20,
    }
}

fn cb_cfg() -> CircuitBreakerConfig {
    CircuitBreakerConfig {
        failure_rate_threshold: 0.5,
        consecutive_failures: 1,
        min_requests: 1,
        window_secs: 10,
        open_duration_ms: 60_000,
        half_open_max_probes: 1,
        half_open_success_threshold: 1,
        max_ejection_percent: 50,
    }
}

#[test]
fn shuttle_ejection_budget_never_exceeds_max() {
    let scheduler = RandomScheduler::new_from_seed(0xAE61_5001, 200);
    let runner = Runner::new(scheduler, Default::default());

    runner.run(|| {
        let shared = Arc::new(EjectionBudget::new(50, 4)); // max = 2 ejected
        let shared_breakers: Vec<Arc<CircuitBreaker>> = (0..4)
            .map(|_| Arc::new(CircuitBreaker::with_budget(cb_cfg(), Arc::clone(&shared))))
            .collect();

        let mut handles = Vec::new();
        for breaker in &shared_breakers {
            let cb = Arc::clone(breaker);
            handles.push(thread::spawn(move || {
                if let Some(permit) = cb.allow_request() {
                    cb.record_failure(permit);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(not_closed(&shared_breakers), 2);
    });
}

fn not_closed(breakers: &[Arc<CircuitBreaker>]) -> usize {
    breakers
        .iter()
        .filter(|cb| cb.state_name() != CircuitStateName::Closed)
        .count()
}

#[test]
fn shuttle_ejection_budget_survives_open_close_races() {
    let scheduler = RandomScheduler::new_from_seed(0xAE61_5003, 500);
    let runner = Runner::new(scheduler, Default::default());

    runner.run(|| {
        // An open breaker lets a probe through at once.
        let cfg = CircuitBreakerConfig {
            open_duration_ms: 0,
            ..cb_cfg()
        };
        let budget = Arc::new(EjectionBudget::new(50, 2)); // max = 1 ejected
        let breakers: Vec<Arc<CircuitBreaker>> = (0..2)
            .map(|_| {
                Arc::new(CircuitBreaker::with_budget(
                    cfg.clone(),
                    Arc::clone(&budget),
                ))
            })
            .collect();

        let mut handles = Vec::new();
        for i in 0..4 {
            let cb = Arc::clone(&breakers[i % 2]);
            handles.push(thread::spawn(move || {
                for round in 0..3 {
                    if let Some(permit) = cb.allow_request() {
                        if (i / 2 + round) % 2 == 0 {
                            cb.record_failure(permit);
                        } else {
                            cb.record_success(permit);
                        }
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(not_closed(&breakers) <= 1);

        // With all breakers closed again the whole budget is free: no slot leaked or was
        // given back twice.
        for cb in &breakers {
            while cb.state_name() != CircuitStateName::Closed {
                let permit = cb.allow_request().unwrap();
                cb.record_success(permit);
            }
        }
        for cb in &breakers {
            let permit = cb.allow_request().unwrap();
            cb.record_failure(permit);
        }
        assert_eq!(not_closed(&breakers), 1);
    });
}

#[test]
fn shuttle_half_open_probes_stay_within_limit() {
    let scheduler = RandomScheduler::new_from_seed(0xAE61_5004, 200);
    let runner = Runner::new(scheduler, Default::default());

    runner.run(|| {
        let cb = Arc::new(CircuitBreaker::new(CircuitBreakerConfig {
            open_duration_ms: 0,
            ..cb_cfg()
        }));
        cb.record_failure(CircuitPermitKind::Normal);
        let probes = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..3 {
            let cb = Arc::clone(&cb);
            let probes = Arc::clone(&probes);
            handles.push(thread::spawn(move || {
                for _ in 0..2 {
                    if let Some(permit) = cb.allow_request() {
                        assert_eq!(permit, CircuitPermitKind::Probe);
                        assert_eq!(probes.fetch_add(1, Ordering::SeqCst), 0);
                        probes.fetch_sub(1, Ordering::SeqCst);
                        cb.release_cancelled(permit);
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(cb.allow_request(), Some(CircuitPermitKind::Probe));
    });
}

#[test]
fn shuttle_concurrency_limiter_reload_and_acquire() {
    let scheduler = RandomScheduler::new_from_seed(0xAE61_5002, 200);
    let runner = Runner::new(scheduler, Default::default());

    runner.run(|| {
        let limit = 2;
        let old = std::sync::Arc::new(AdaptiveConcurrencyLimiter::new(concurrency_cfg(limit)));
        let new = std::sync::Arc::new(AdaptiveConcurrencyLimiter::replacing(
            concurrency_cfg(limit),
            &old,
        ));
        let attempts_per_thread = 3;

        let mut handles = Vec::new();
        for i in 0..4 {
            let limiter = if i % 2 == 0 { old.clone() } else { new.clone() };
            handles.push(thread::spawn(move || {
                for _ in 0..attempts_per_thread {
                    if let Some(mut permit) = limiter.try_acquire() {
                        let snap = limiter.snapshot();
                        assert!(snap.in_flight <= limit);
                        permit.complete(Duration::from_millis(5));
                        drop(permit);
                    }
                    let _ = limiter.snapshot();
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(old.snapshot().in_flight, 0);
        assert_eq!(new.snapshot().in_flight, 0);
        let total = old.snapshot().total_admitted
            + old.snapshot().total_shed
            + new.snapshot().total_admitted
            + new.snapshot().total_shed;
        assert_eq!(total, (4 * attempts_per_thread) as u64);
    });
}
