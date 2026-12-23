#![cfg(loom)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Exhaustive `loom` concurrency model checks for `AdaptiveConcurrencyLimiter`.

use aegis_config::AdaptiveConcurrencyConfig;
use aegis_traffic::AdaptiveConcurrencyLimiter;
use loom::sync::Arc;
use loom::thread;

fn test_config(initial_limit: usize, max_limit: usize) -> AdaptiveConcurrencyConfig {
    AdaptiveConcurrencyConfig {
        initial_limit,
        min_limit: 1,
        max_limit,
        window_ms: 1000,
        tolerance: 2.0,
        backoff_ratio: 0.5,
        smoothing: 0.25,
        min_rtt_reset_windows: 20,
    }
}

#[test]
fn loom_try_acquire_respects_limit_and_drains() {
    loom::model(|| {
        let limit = 1;
        let limiter = Arc::new(AdaptiveConcurrencyLimiter::new(test_config(limit, limit)));

        let mut handles = Vec::new();
        for _ in 0..2 {
            let l = Arc::clone(&limiter);
            handles.push(thread::spawn(move || {
                if let Some(permit) = AdaptiveConcurrencyLimiter::try_acquire(&l) {
                    let snap = l.snapshot();
                    assert!(
                        snap.in_flight <= limit,
                        "in_flight {} exceeded limit {limit}",
                        snap.in_flight
                    );
                    drop(permit);
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        let snap = limiter.snapshot();
        assert_eq!(snap.in_flight, 0);
        assert_eq!(snap.total_admitted + snap.total_shed, 2);
        assert!(snap.total_admitted >= 1);
    });
}

#[test]
fn loom_replacing_shares_in_flight_across_reload() {
    loom::model(|| {
        let limit = 1;
        let old = Arc::new(AdaptiveConcurrencyLimiter::new(test_config(limit, limit)));
        let new = Arc::new(AdaptiveConcurrencyLimiter::replacing(
            test_config(limit, limit),
            &old,
        ));

        let old_ref = Arc::clone(&old);
        let t1 = thread::spawn(move || {
            if let Some(permit) = AdaptiveConcurrencyLimiter::try_acquire(&old_ref) {
                let snap = old_ref.snapshot();
                assert!(snap.in_flight <= limit);
                drop(permit);
            }
        });

        let new_ref = Arc::clone(&new);
        let t2 = thread::spawn(move || {
            if let Some(permit) = AdaptiveConcurrencyLimiter::try_acquire(&new_ref) {
                let snap = new_ref.snapshot();
                assert!(snap.in_flight <= limit);
                drop(permit);
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();

        assert_eq!(old.snapshot().in_flight, 0);
        assert_eq!(new.snapshot().in_flight, 0);
        let total = old.snapshot().total_admitted
            + old.snapshot().total_shed
            + new.snapshot().total_admitted
            + new.snapshot().total_shed;
        assert_eq!(total, 2);
    });
}
