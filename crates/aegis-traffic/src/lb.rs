use aegis_config::{LoadBalancerPolicy, redacted_url};
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::circuit_breaker::{CircuitBreaker, CircuitPermitKind, CircuitStateName};

/// Monotonic time-decayed EWMA latency estimator for Peak-EWMA load balancing.
pub struct EwmaEstimator {
    tau_ns: f64,
    inner: Mutex<EwmaInner>,
}

struct EwmaInner {
    ewma_ns: f64,
    last_stamp: Option<Instant>,
}

impl EwmaEstimator {
    pub fn new(decay: Duration) -> Self {
        let tau_ns = decay.as_nanos().max(1_000_000) as f64;
        Self {
            tau_ns,
            inner: Mutex::new(EwmaInner {
                ewma_ns: 0.0,
                last_stamp: None,
            }),
        }
    }

    pub fn observe(&self, rtt: Duration) {
        let now = Instant::now();
        let sample_ns = rtt.as_nanos().max(10_000) as f64;
        let mut inner = self.inner.lock();
        match inner.last_stamp {
            None => {
                inner.ewma_ns = sample_ns;
                inner.last_stamp = Some(now);
            }
            Some(prev) => {
                let dt_ns = now.saturating_duration_since(prev).as_nanos() as f64;
                let weight = (-dt_ns / self.tau_ns).exp();
                inner.ewma_ns = weight * inner.ewma_ns + (1.0 - weight) * sample_ns;
                inner.last_stamp = Some(now);
            }
        }
    }

    /// Observe an error by applying a multiplicative latency penalty so
    /// Peak-EWMA naturally steers traffic away from degraded nodes.
    pub fn observe_error(&self, rtt: Duration) {
        let penalized = rtt.max(Duration::from_millis(50)).saturating_mul(2);
        self.observe(penalized);
    }

    /// Returns the decayed RTT estimate in nanoseconds.
    /// Cold-start endpoints return a small baseline (1ms) so they get probed promptly.
    pub fn estimate_ns(&self) -> f64 {
        let inner = self.inner.lock();
        let Some(prev) = inner.last_stamp else {
            return 1_000_000.0;
        };
        let dt_ns = Instant::now().saturating_duration_since(prev).as_nanos() as f64;
        // Slowly decay stale measurements toward zero over time so recovering nodes get retried.
        let decay = (-dt_ns / (self.tau_ns * 4.0)).exp();
        (inner.ewma_ns * decay).max(100_000.0)
    }

    pub fn estimate_ms(&self) -> f64 {
        self.estimate_ns() / 1_000_000.0
    }

    pub fn copy_from(&self, other: &Self) {
        let src = other.inner.lock();
        let mut dst = self.inner.lock();
        dst.ewma_ns = src.ewma_ns;
        dst.last_stamp = src.last_stamp;
    }
}

pub struct EndpointState {
    pub url: String,
    /// The URL without credentials, for responses and logs.
    pub public_url: String,
    pub weight: u32,
    /// Shared with the state that this one replaced on a reload, whose requests may still
    /// be running.
    pub in_flight: Arc<AtomicUsize>,
    pub healthy: AtomicBool,
    pub ewma: EwmaEstimator,
    pub circuit_breaker: Option<Arc<CircuitBreaker>>,
    pub total_requests: AtomicU64,
    pub total_errors: AtomicU64,
}

impl EndpointState {
    pub fn new(
        url: String,
        weight: u32,
        decay: Duration,
        circuit_breaker: Option<CircuitBreaker>,
    ) -> Self {
        Self {
            public_url: redacted_url(&url),
            url,
            weight: weight.max(1),
            in_flight: Arc::new(AtomicUsize::new(0)),
            healthy: AtomicBool::new(true),
            ewma: EwmaEstimator::new(decay),
            circuit_breaker: circuit_breaker.map(Arc::new),
            total_requests: AtomicU64::new(0),
            total_errors: AtomicU64::new(0),
        }
    }

    pub fn set_healthy(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::Release);
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }

    /// Peak-EWMA cost: `ewma_rtt * (in_flight + 1) / weight`.
    pub fn peak_ewma_cost(&self) -> f64 {
        let rtt = self.ewma.estimate_ns().max(100_000.0);
        let inflight = self.in_flight.load(Ordering::Relaxed) as f64;
        rtt * (inflight + 1.0) / (self.weight as f64)
    }

    pub fn ewma_cost(&self) -> f64 {
        let rtt = self.ewma.estimate_ns().max(100_000.0);
        rtt / (self.weight as f64)
    }

    pub fn least_conn_cost(&self) -> f64 {
        let inflight = self.in_flight.load(Ordering::Relaxed) as f64;
        (inflight + 1.0) / (self.weight as f64)
    }

    pub fn snapshot(&self) -> EndpointSnapshot {
        let cb_state = self.circuit_breaker.as_ref().map(|cb| cb.state_name());
        EndpointSnapshot {
            url: self.public_url.clone(),
            weight: self.weight,
            healthy: self.is_healthy(),
            in_flight: self.in_flight.load(Ordering::Relaxed),
            ewma_rtt_ms: self.ewma.estimate_ms(),
            total_requests: self.total_requests.load(Ordering::Relaxed),
            total_errors: self.total_errors.load(Ordering::Relaxed),
            circuit_state: cb_state,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EndpointSnapshot {
    pub url: String,
    pub weight: u32,
    pub healthy: bool,
    pub in_flight: usize,
    pub ewma_rtt_ms: f64,
    pub total_requests: u64,
    pub total_errors: u64,
    pub circuit_state: Option<CircuitStateName>,
}

pub struct SelectedEndpoint {
    pub endpoint: Arc<EndpointState>,
    permit_kind: Option<CircuitPermitKind>,
    start: Instant,
    latency: Option<Duration>,
    completed: bool,
}

impl SelectedEndpoint {
    /// Fixes the latency that will be recorded with the outcome: the time until now,
    /// less what was spent `waiting` for the client.
    pub fn response_started(&mut self, waiting: Duration) {
        self.latency = Some(self.start.elapsed().saturating_sub(waiting));
    }

    pub fn record_outcome(&mut self, is_success: bool) {
        if self.completed {
            return;
        }
        self.completed = true;
        let rtt = self.latency.unwrap_or_else(|| self.start.elapsed());
        self.endpoint.total_requests.fetch_add(1, Ordering::Relaxed);
        if is_success {
            self.endpoint.ewma.observe(rtt);
            if let (Some(cb), Some(kind)) = (&self.endpoint.circuit_breaker, self.permit_kind) {
                cb.record_success(kind);
            }
        } else {
            self.endpoint.total_errors.fetch_add(1, Ordering::Relaxed);
            self.endpoint.ewma.observe_error(rtt);
            if let (Some(cb), Some(kind)) = (&self.endpoint.circuit_breaker, self.permit_kind) {
                cb.record_failure(kind);
            }
        }
    }
}

impl Drop for SelectedEndpoint {
    fn drop(&mut self) {
        self.endpoint.in_flight.fetch_sub(1, Ordering::AcqRel);
        if !self.completed
            && let (Some(cb), Some(kind)) = (&self.endpoint.circuit_breaker, self.permit_kind)
        {
            cb.release_cancelled(kind);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectError {
    CircuitOpen,
    NoHealthyUpstream,
}

pub struct LoadBalancer {
    policy: LoadBalancerPolicy,
    endpoints: Vec<Arc<EndpointState>>,
    rr_counter: AtomicUsize,
}

impl LoadBalancer {
    pub fn new(policy: LoadBalancerPolicy, endpoints: Vec<Arc<EndpointState>>) -> Self {
        Self {
            policy,
            endpoints,
            rr_counter: AtomicUsize::new(0),
        }
    }

    pub fn endpoints(&self) -> &[Arc<EndpointState>] {
        &self.endpoints
    }

    pub fn policy(&self) -> LoadBalancerPolicy {
        self.policy
    }

    /// Carry forward learned EWMA RTT, health, counters, and circuit breaker state
    /// across zero-downtime config reloads for matching endpoint URLs.
    /// Pass `keep_health: false` when no health checker will run, because nothing
    /// else can mark an unhealthy endpoint healthy again.
    pub fn merge_previous(&self, prev: &Self, keep_health: bool) {
        let prev_map: HashMap<&str, &Arc<EndpointState>> =
            prev.endpoints.iter().map(|e| (e.url.as_str(), e)).collect();
        for ep in &self.endpoints {
            if let Some(old) = prev_map.get(ep.url.as_str()) {
                if keep_health {
                    ep.set_healthy(old.is_healthy());
                }
                ep.ewma.copy_from(&old.ewma);
                ep.total_requests.store(
                    old.total_requests.load(Ordering::Relaxed),
                    Ordering::Relaxed,
                );
                ep.total_errors
                    .store(old.total_errors.load(Ordering::Relaxed), Ordering::Relaxed);
                if let (Some(new_cb), Some(old_cb)) = (&ep.circuit_breaker, &old.circuit_breaker) {
                    new_cb.copy_state_from(old_cb);
                }
            }
        }
    }

    pub fn select(&self, exclude_url: Option<&str>) -> Result<SelectedEndpoint, SelectError> {
        if self.endpoints.is_empty() {
            return Err(SelectError::NoHealthyUpstream);
        }

        let mut candidates: Vec<&Arc<EndpointState>> = self
            .endpoints
            .iter()
            .filter(|e| {
                e.is_healthy()
                    && exclude_url.is_none_or(|ex| e.url != ex || self.endpoints.len() == 1)
            })
            .collect();

        if candidates.is_empty() {
            // If every endpoint was excluded by retry filter, fall back to healthy endpoints.
            candidates = self.endpoints.iter().filter(|e| e.is_healthy()).collect();
        }
        if candidates.is_empty() {
            return Err(SelectError::NoHealthyUpstream);
        }

        // The endpoint that a retry should avoid is still better than none.
        let mut avoided: Vec<&Arc<EndpointState>> = self
            .endpoints
            .iter()
            .filter(|e| e.is_healthy() && !candidates.iter().any(|c| Arc::ptr_eq(c, e)))
            .collect();

        // Pick again among the rest until a circuit breaker permits the request.
        loop {
            if candidates.is_empty() {
                candidates = std::mem::take(&mut avoided);
            }
            let idx = self.pick_index(&candidates);
            let Some(chosen) = candidates.get(idx).copied() else {
                break;
            };

            let permit_kind = match &chosen.circuit_breaker {
                Some(cb) => match cb.allow_request() {
                    Some(kind) => Some(kind),
                    None => {
                        candidates.swap_remove(idx);
                        continue;
                    }
                },
                None => None,
            };

            chosen.in_flight.fetch_add(1, Ordering::AcqRel);
            return Ok(SelectedEndpoint {
                endpoint: Arc::clone(chosen),
                permit_kind,
                start: Instant::now(),
                latency: None,
                completed: false,
            });
        }

        Err(SelectError::CircuitOpen)
    }

    fn pick_index(&self, candidates: &[&Arc<EndpointState>]) -> usize {
        let len = candidates.len();
        if len <= 1 {
            return 0;
        }
        match self.policy {
            LoadBalancerPolicy::PeakEwma => p2c_pick(candidates, |e| e.peak_ewma_cost()),
            LoadBalancerPolicy::Ewma => p2c_pick(candidates, |e| e.ewma_cost()),
            LoadBalancerPolicy::LeastConnections => p2c_pick(candidates, |e| e.least_conn_cost()),
            LoadBalancerPolicy::RoundRobin => self.rr_counter.fetch_add(1, Ordering::Relaxed) % len,
            LoadBalancerPolicy::WeightedRandom => {
                let total: u64 = candidates.iter().map(|e| u64::from(e.weight)).sum();
                if total == 0 {
                    return fastrand::usize(..len);
                }
                let mut roll = fastrand::u64(..total);
                for (i, ep) in candidates.iter().enumerate() {
                    let w = u64::from(ep.weight);
                    if roll < w {
                        return i;
                    }
                    roll -= w;
                }
                len - 1
            }
        }
    }
}

/// Power-of-Two-Choices (P2C) random selection picking the lower-cost endpoint.
fn p2c_pick<F>(candidates: &[&Arc<EndpointState>], cost: F) -> usize
where
    F: Fn(&EndpointState) -> f64,
{
    let len = candidates.len();
    let i = fastrand::usize(..len);
    let mut j = fastrand::usize(..(len - 1));
    if j >= i {
        j += 1;
    }
    let ci = candidates.get(i).map_or(f64::INFINITY, |e| cost(e));
    let cj = candidates.get(j).map_or(f64::INFINITY, |e| cost(e));
    if ci <= cj { i } else { j }
}
