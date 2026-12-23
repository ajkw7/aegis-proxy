use crate::sync::{Arc, AtomicU64, AtomicUsize, Mutex, Ordering};
use aegis_config::AdaptiveConcurrencyConfig;
use serde::Serialize;
use std::time::{Duration, Instant};

/// Little's Law ($L = \lambda \cdot W$) + Vegas/Gradient adaptive concurrency limiter.
pub struct AdaptiveConcurrencyLimiter {
    config: AdaptiveConcurrencyConfig,
    /// Shared with the limiter that this one replaced on a reload, whose permits are
    /// still held by running requests.
    in_flight: Arc<AtomicUsize>,
    current_limit: AtomicUsize,
    total_admitted: AtomicU64,
    total_shed: AtomicU64,
    state: Mutex<WindowState>,
}

struct WindowState {
    window_start: Instant,
    completed_in_window: usize,
    rtts_ns: Vec<u64>,
    min_rtt_ns: Option<f64>,
    last_sample_rtt_ns: Option<f64>,
    last_littles_law_limit: f64,
    windows_since_reset: u32,
    smoothed_limit: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConcurrencySnapshot {
    pub in_flight: usize,
    pub current_limit: usize,
    pub min_limit: usize,
    pub max_limit: usize,
    pub min_rtt_ms: Option<f64>,
    pub sample_rtt_ms: Option<f64>,
    pub littles_law_limit: f64,
    pub total_admitted: u64,
    pub total_shed: u64,
}

pub struct ConcurrencyPermit {
    limiter: Arc<AdaptiveConcurrencyLimiter>,
    completed: bool,
}

impl ConcurrencyPermit {
    /// Records the latency of the attempt that was answered. A request that was refused or
    /// failed has none: how fast that went says nothing about how many the upstream can
    /// handle. The slot itself stays taken until the permit is dropped.
    pub fn complete(&mut self, latency: Duration) {
        if !self.completed {
            self.completed = true;
            self.limiter.record_rtt(latency);
        }
    }
}

impl Drop for ConcurrencyPermit {
    fn drop(&mut self) {
        self.limiter.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

impl AdaptiveConcurrencyLimiter {
    pub fn new(config: AdaptiveConcurrencyConfig) -> Self {
        let initial = config
            .initial_limit
            .clamp(config.min_limit, config.max_limit);
        Self {
            in_flight: Arc::new(AtomicUsize::new(0)),
            current_limit: AtomicUsize::new(initial),
            total_admitted: AtomicU64::new(0),
            total_shed: AtomicU64::new(0),
            state: Mutex::new(WindowState {
                window_start: Instant::now(),
                completed_in_window: 0,
                rtts_ns: Vec::with_capacity(64),
                min_rtt_ns: None,
                last_sample_rtt_ns: None,
                last_littles_law_limit: initial as f64,
                windows_since_reset: 0,
                smoothed_limit: initial as f64,
            }),
            config,
        }
    }

    #[cfg(not(loom))]
    pub fn try_acquire(self: &Arc<Self>) -> Option<ConcurrencyPermit> {
        Self::try_acquire_ref(self)
    }

    #[cfg(loom)]
    pub fn try_acquire(limiter: &Arc<Self>) -> Option<ConcurrencyPermit> {
        Self::try_acquire_ref(limiter)
    }

    fn try_acquire_ref(limiter: &Arc<Self>) -> Option<ConcurrencyPermit> {
        let limit = limiter.current_limit.load(Ordering::Acquire);
        let mut current = limiter.in_flight.load(Ordering::Acquire);
        loop {
            if current >= limit {
                limiter.total_shed.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            match limiter.in_flight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    limiter.total_admitted.fetch_add(1, Ordering::Relaxed);
                    return Some(ConcurrencyPermit {
                        limiter: Arc::clone(limiter),
                        completed: false,
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }

    pub fn record_rtt(&self, rtt: Duration) {
        let rtt_ns = rtt.as_nanos().max(1_000) as u64;
        let window_dur = Duration::from_millis(self.config.window_ms.max(10));
        let now = Instant::now();

        let mut st = self.state.lock();
        st.completed_in_window += 1;
        st.rtts_ns.push(rtt_ns);

        let elapsed = now.saturating_duration_since(st.window_start);
        if elapsed < window_dur || st.rtts_ns.is_empty() {
            return;
        }

        // Compute blended p50/p90 latency for the window.
        st.rtts_ns.sort_unstable();
        let len = st.rtts_ns.len();
        let p50 = st.rtts_ns[len / 2] as f64;
        let p90_idx = ((len - 1) * 9) / 10;
        let p90 = st.rtts_ns[p90_idx] as f64;
        let sample_rtt_ns = 0.5 * p50 + 0.5 * p90;
        st.last_sample_rtt_ns = Some(sample_rtt_ns);

        // Maintain min_rtt with periodic upward relaxation so permanent topology
        // shifts do not pin the limiter permanently low.
        st.windows_since_reset += 1;
        let min_rtt_ns = match st.min_rtt_ns {
            None => sample_rtt_ns,
            Some(prev) if st.windows_since_reset >= self.config.min_rtt_reset_windows => {
                st.windows_since_reset = 0;
                (prev * 1.05).max(sample_rtt_ns * 0.5).min(sample_rtt_ns)
            }
            Some(prev) => prev.min(sample_rtt_ns),
        };
        st.min_rtt_ns = Some(min_rtt_ns);

        // Little's Law: L_ideal = throughput (lambda) * min_rtt (W_min)
        let elapsed_secs = elapsed.as_secs_f64().max(0.001);
        let lambda = st.completed_in_window as f64 / elapsed_secs;
        let littles_law_limit = (lambda * (min_rtt_ns / 1_000_000_000.0)).max(1.0);
        st.last_littles_law_limit = littles_law_limit;

        // Vegas/Gradient queuing detector
        let threshold_rtt = min_rtt_ns * self.config.tolerance;
        let gradient =
            (threshold_rtt / sample_rtt_ns.max(1.0)).clamp(self.config.backoff_ratio, 1.0);
        let queue_headroom = st.smoothed_limit.sqrt().max(1.0);

        let target = if gradient < 1.0 {
            // Latency inflated beyond tolerance -> contract concurrency to relieve queuing.
            st.smoothed_limit * gradient
        } else {
            // Latency healthy -> expand smoothly above Little's Law baseline.
            st.smoothed_limit.max(littles_law_limit) + queue_headroom
        };

        let smoothed =
            st.smoothed_limit * (1.0 - self.config.smoothing) + target * self.config.smoothing;
        let clamped = smoothed.clamp(self.config.min_limit as f64, self.config.max_limit as f64);
        st.smoothed_limit = clamped;
        self.current_limit
            .store(clamped.round() as usize, Ordering::Release);

        st.window_start = now;
        st.completed_in_window = 0;
        st.rtts_ns.clear();
    }

    pub fn current_limit(&self) -> usize {
        self.current_limit.load(Ordering::Acquire)
    }

    /// A limiter that takes over from `prev`, including the requests in flight.
    pub fn replacing(config: AdaptiveConcurrencyConfig, prev: &Self) -> Self {
        let new = Self {
            in_flight: Arc::clone(&prev.in_flight),
            ..Self::new(config)
        };
        new.copy_state_from(prev);
        new
    }

    fn copy_state_from(&self, prev: &Self) {
        let src = prev.state.lock();
        let mut dst = self.state.lock();
        dst.min_rtt_ns = src.min_rtt_ns;
        dst.last_sample_rtt_ns = src.last_sample_rtt_ns;
        dst.last_littles_law_limit = src.last_littles_law_limit;
        dst.smoothed_limit = src
            .smoothed_limit
            .clamp(self.config.min_limit as f64, self.config.max_limit as f64);
        self.current_limit
            .store(dst.smoothed_limit.round() as usize, Ordering::Release);
    }

    pub fn snapshot(&self) -> ConcurrencySnapshot {
        let st = self.state.lock();
        ConcurrencySnapshot {
            in_flight: self.in_flight.load(Ordering::Relaxed),
            current_limit: self.current_limit.load(Ordering::Relaxed),
            min_limit: self.config.min_limit,
            max_limit: self.config.max_limit,
            min_rtt_ms: st.min_rtt_ns.map(|ns| ns / 1_000_000.0),
            sample_rtt_ms: st.last_sample_rtt_ns.map(|ns| ns / 1_000_000.0),
            littles_law_limit: st.last_littles_law_limit,
            total_admitted: self.total_admitted.load(Ordering::Relaxed),
            total_shed: self.total_shed.load(Ordering::Relaxed),
        }
    }
}
