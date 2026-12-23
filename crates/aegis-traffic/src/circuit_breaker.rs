use crate::sync::Mutex;
use aegis_config::CircuitBreakerConfig;
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitStateName {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitPermitKind {
    Normal,
    Probe,
}

#[derive(Debug, Clone)]
enum CircuitState {
    Closed,
    Open {
        opened_at: Instant,
    },
    HalfOpen {
        in_flight_probes: u32,
        consecutive_successes: u32,
    },
}

#[derive(Debug, Clone, Copy, Default)]
struct Bucket {
    epoch_sec: u64,
    successes: u64,
    failures: u64,
}

#[derive(Debug, Clone)]
struct CircuitInner {
    state: CircuitState,
    consecutive_failures: u32,
    buckets: Vec<Bucket>,
    origin: Instant,
    times_opened: u64,
}

/// Limits how many breakers of one cluster may be open or half-open at the same time.
pub struct EjectionBudget {
    max: usize,
    ejected: Mutex<usize>,
}

impl EjectionBudget {
    pub fn new(max_ejection_percent: u8, endpoints: usize) -> Self {
        Self {
            max: endpoints * usize::from(max_ejection_percent) / 100,
            ejected: Mutex::new(0),
        }
    }

    /// Whether no endpoint can ever be ejected.
    pub fn is_zero(&self) -> bool {
        self.max == 0
    }

    fn try_take(&self) -> bool {
        let mut ejected = self.ejected.lock();
        let free = *ejected < self.max;
        if free {
            *ejected += 1;
        }
        free
    }

    fn give_back(&self) {
        *self.ejected.lock() -= 1;
    }
}

/// 3-state (Closed / Open / Half-Open) sliding-window circuit breaker.
///
/// With a budget, a breaker holds one slot from opening until it closes again, and
/// stays closed while no slot is free.
pub struct CircuitBreaker {
    config: CircuitBreakerConfig,
    budget: Option<Arc<EjectionBudget>>,
    open_duration: Duration,
    inner: Mutex<CircuitInner>,
}

impl CircuitBreaker {
    pub fn new(config: CircuitBreakerConfig) -> Self {
        let num_buckets = config.window_secs.max(1) as usize;
        let open_duration = Duration::from_millis(config.open_duration_ms);
        Self {
            config,
            budget: None,
            open_duration,
            inner: Mutex::new(CircuitInner {
                state: CircuitState::Closed,
                consecutive_failures: 0,
                buckets: vec![Bucket::default(); num_buckets],
                origin: Instant::now(),
                times_opened: 0,
            }),
        }
    }

    pub fn with_budget(config: CircuitBreakerConfig, budget: Arc<EjectionBudget>) -> Self {
        Self {
            budget: Some(budget),
            ..Self::new(config)
        }
    }

    fn may_eject(&self) -> bool {
        self.budget.as_ref().is_none_or(|b| b.try_take())
    }

    pub fn allow_request(&self) -> Option<CircuitPermitKind> {
        let mut inner = self.inner.lock();
        match inner.state {
            CircuitState::Closed => Some(CircuitPermitKind::Normal),
            CircuitState::Open { opened_at } => {
                if opened_at.elapsed() >= self.open_duration {
                    inner.state = CircuitState::HalfOpen {
                        in_flight_probes: 1,
                        consecutive_successes: 0,
                    };
                    Some(CircuitPermitKind::Probe)
                } else {
                    None
                }
            }
            CircuitState::HalfOpen {
                ref mut in_flight_probes,
                ..
            } => {
                if *in_flight_probes < self.config.half_open_max_probes {
                    *in_flight_probes += 1;
                    Some(CircuitPermitKind::Probe)
                } else {
                    None
                }
            }
        }
    }

    pub fn record_success(&self, kind: CircuitPermitKind) {
        let mut inner = self.inner.lock();
        let now_sec = inner.origin.elapsed().as_secs();
        record_bucket(&mut inner.buckets, now_sec, true);
        inner.consecutive_failures = 0;

        if matches!(kind, CircuitPermitKind::Probe)
            && let CircuitState::HalfOpen {
                ref mut in_flight_probes,
                ref mut consecutive_successes,
            } = inner.state
        {
            *in_flight_probes = in_flight_probes.saturating_sub(1);
            *consecutive_successes += 1;
            if *consecutive_successes >= self.config.half_open_success_threshold {
                inner.state = CircuitState::Closed;
                if let Some(budget) = &self.budget {
                    budget.give_back();
                }
                inner.consecutive_failures = 0;
                for b in &mut inner.buckets {
                    *b = Bucket::default();
                }
            }
        }
    }

    pub fn record_failure(&self, kind: CircuitPermitKind) {
        let mut inner = self.inner.lock();
        let now_sec = inner.origin.elapsed().as_secs();
        record_bucket(&mut inner.buckets, now_sec, false);
        inner.consecutive_failures += 1;

        match (&inner.state, kind) {
            (
                CircuitState::HalfOpen { .. } | CircuitState::Open { .. },
                CircuitPermitKind::Probe,
            )
            | (CircuitState::HalfOpen { .. }, CircuitPermitKind::Normal) => {
                inner.state = CircuitState::Open {
                    opened_at: Instant::now(),
                };
                inner.times_opened += 1;
            }
            (CircuitState::Closed, _) => {
                let (succ, fail) =
                    sum_window(&inner.buckets, now_sec, self.config.window_secs.max(1));
                let total = succ + fail;
                let consecutive_tripped = self.config.consecutive_failures > 0
                    && inner.consecutive_failures >= self.config.consecutive_failures;
                let rate_tripped = total >= u64::from(self.config.min_requests)
                    && (fail as f64 / total as f64) >= self.config.failure_rate_threshold;
                // A probe can still fail after others have closed the breaker.
                let probe_failed = kind == CircuitPermitKind::Probe;
                if (probe_failed || consecutive_tripped || rate_tripped) && self.may_eject() {
                    inner.state = CircuitState::Open {
                        opened_at: Instant::now(),
                    };
                    inner.times_opened += 1;
                }
            }
            (CircuitState::Open { .. }, CircuitPermitKind::Normal) => {}
        }
    }

    pub fn release_cancelled(&self, kind: CircuitPermitKind) {
        if matches!(kind, CircuitPermitKind::Probe) {
            let mut inner = self.inner.lock();
            if let CircuitState::HalfOpen {
                ref mut in_flight_probes,
                ..
            } = inner.state
            {
                *in_flight_probes = in_flight_probes.saturating_sub(1);
            }
        }
    }

    pub fn state_name(&self) -> CircuitStateName {
        match self.inner.lock().state {
            CircuitState::Closed => CircuitStateName::Closed,
            CircuitState::Open { .. } => CircuitStateName::Open,
            CircuitState::HalfOpen { .. } => CircuitStateName::HalfOpen,
        }
    }

    pub fn times_opened(&self) -> u64 {
        self.inner.lock().times_opened
    }

    /// Meant for a new, closed breaker.
    pub fn copy_state_from(&self, prev: &Self) {
        let src = prev.inner.lock();
        let mut dst = self.inner.lock();
        dst.state = match &src.state {
            CircuitState::Closed => CircuitState::Closed,
            _ if !self.may_eject() => CircuitState::Closed,
            // Outstanding probes report to `prev`; counting them here would leak their slots.
            CircuitState::HalfOpen {
                consecutive_successes,
                ..
            } => CircuitState::HalfOpen {
                in_flight_probes: 0,
                consecutive_successes: *consecutive_successes,
            },
            other => other.clone(),
        };
        dst.consecutive_failures = src.consecutive_failures;
        dst.times_opened = src.times_opened;
    }
}

fn record_bucket(buckets: &mut [Bucket], now_sec: u64, success: bool) {
    if buckets.is_empty() {
        return;
    }
    let idx = (now_sec as usize) % buckets.len();
    let b = &mut buckets[idx];
    if b.epoch_sec != now_sec {
        *b = Bucket {
            epoch_sec: now_sec,
            successes: 0,
            failures: 0,
        };
    }
    if success {
        b.successes += 1;
    } else {
        b.failures += 1;
    }
}

fn sum_window(buckets: &[Bucket], now_sec: u64, window_secs: u64) -> (u64, u64) {
    let mut succ = 0u64;
    let mut fail = 0u64;
    for b in buckets {
        // Unused buckets look like ones of second 0, but have no outcomes to add.
        if now_sec.saturating_sub(b.epoch_sec) < window_secs {
            succ += b.successes;
            fail += b.failures;
        }
    }
    (succ, fail)
}
