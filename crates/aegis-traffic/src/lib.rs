pub mod circuit_breaker;
pub mod concurrency;
pub mod lb;
pub mod metrics;
pub mod rate_limit;
pub mod shadow;

pub use circuit_breaker::{CircuitBreaker, CircuitPermitKind, CircuitStateName};
pub use concurrency::{AdaptiveConcurrencyLimiter, ConcurrencyPermit, ConcurrencySnapshot};
pub use lb::{
    EndpointSnapshot, EndpointState, EwmaEstimator, LoadBalancer, SelectError, SelectedEndpoint,
};
pub use metrics::MetricsRegistry;
pub use rate_limit::{
    LocalGcraLimiter, PeerSyncLimiter, RateLimitDecision, RateLimitSyncEntry,
    RateLimitSyncPayload, RateLimiter, RedisRateLimiter,
};
pub use shadow::{ShadowDispatcher, ShadowSnapshot};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use aegis_config::{
        AdaptiveConcurrencyConfig, CircuitBreakerConfig, LoadBalancerPolicy, ShadowConfig,
    };
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn peak_ewma_prefers_fast_endpoint() {
        let fast = Arc::new(EndpointState::new(
            "http://fast:1".into(),
            1,
            Duration::from_secs(10),
            None,
        ));
        let slow = Arc::new(EndpointState::new(
            "http://slow:2".into(),
            1,
            Duration::from_secs(10),
            None,
        ));
        for _ in 0..5 {
            fast.ewma.observe(Duration::from_millis(2));
            slow.ewma.observe(Duration::from_millis(80));
        }
        let lb = LoadBalancer::new(LoadBalancerPolicy::PeakEwma, vec![fast, slow]);
        let mut fast_picks = 0;
        for _ in 0..50 {
            let mut sel = lb.select(None).unwrap();
            if sel.endpoint.url.contains("fast") {
                fast_picks += 1;
            }
            sel.record_outcome(true);
        }
        assert_eq!(fast_picks, 50);
    }

    #[test]
    fn circuit_breaker_transitions_closed_open_half_open_closed() {
        let cb = CircuitBreaker::new(CircuitBreakerConfig {
            failure_rate_threshold: 0.5,
            consecutive_failures: 3,
            min_requests: 10,
            window_secs: 10,
            open_duration_ms: 40,
            half_open_max_probes: 2,
            half_open_success_threshold: 2,
            max_ejection_percent: 100,
        });
        assert_eq!(cb.state_name(), CircuitStateName::Closed);

        for _ in 0..3 {
            let k = cb.allow_request().unwrap();
            cb.record_failure(k);
        }
        assert_eq!(cb.state_name(), CircuitStateName::Open);
        assert!(cb.allow_request().is_none());

        std::thread::sleep(Duration::from_millis(55));
        let p1 = cb.allow_request().unwrap();
        assert_eq!(p1, CircuitPermitKind::Probe);
        assert_eq!(cb.state_name(), CircuitStateName::HalfOpen);
        cb.record_success(p1);
        let p2 = cb.allow_request().unwrap();
        cb.record_success(p2);
        assert_eq!(cb.state_name(), CircuitStateName::Closed);
    }

    #[test]
    fn adaptive_concurrency_contracts_on_latency_spike() {
        let lim = AdaptiveConcurrencyLimiter::new(AdaptiveConcurrencyConfig {
            initial_limit: 10,
            min_limit: 2,
            max_limit: 20,
            window_ms: 20,
            min_rtt_reset_windows: 20,
            smoothing: 0.8,
            tolerance: 1.5,
            backoff_ratio: 0.6,
        });

        // Baseline fast RTT window.
        for _ in 0..10 {
            lim.record_rtt(Duration::from_millis(2));
        }
        std::thread::sleep(Duration::from_millis(25));
        lim.record_rtt(Duration::from_millis(2));
        let baseline = lim.current_limit();
        assert!(baseline >= 10);

        // Sustained latency spike -> Little's Law gradient contracts limit.
        for _ in 0..4 {
            std::thread::sleep(Duration::from_millis(25));
            lim.record_rtt(Duration::from_millis(60));
        }
        let contracted = lim.current_limit();
        assert!(
            contracted < baseline,
            "expected limit to contract from {baseline}, got {contracted}"
        );
    }

    #[test]
    fn local_gcra_enforces_burst_and_recovers() {
        let rl = LocalGcraLimiter::new();
        for _ in 0..3 {
            assert!(rl.check_sync("k1", 20.0, 3).allowed);
        }
        let denied = rl.check_sync("k1", 20.0, 3);
        assert!(!denied.allowed);
        assert!(denied.retry_after.is_some());

        std::thread::sleep(Duration::from_millis(60));
        assert!(rl.check_sync("k1", 20.0, 3).allowed);
    }

    #[test]
    fn peer_sync_limiter_merges_crdt_counts() {
        let node_a = PeerSyncLimiter::new("node-a".into(), 2_000);
        let node_b = PeerSyncLimiter::new("node-b".into(), 2_000);

        // Quota = 5 requests in window.
        for _ in 0..3 {
            assert!(node_a.check_sync("tenant-1", 2.5, 5).allowed);
        }
        let payload = node_a.export_dirty_payload().unwrap();
        node_b.merge_payload(&payload);
        // Idempotent duplicate merge does not double-count.
        node_b.merge_payload(&payload);

        assert!(node_b.check_sync("tenant-1", 2.5, 5).allowed);
        assert!(node_b.check_sync("tenant-1", 2.5, 5).allowed);
        assert!(!node_b.check_sync("tenant-1", 2.5, 5).allowed);
    }

    #[test]
    fn shadow_dispatcher_backpressure_drops_instead_of_blocking() {
        let disp = ShadowDispatcher::new(ShadowConfig {
            cluster: "shadow".into(),
            percentage: 100.0,
            timeout_ms: 500,
            max_body_bytes: 1024,
            max_in_flight: 1,
            sample_header: None,
            headers_add: HashMap::new(),
        });
        assert!(disp.should_shadow(Some("req-1")));
        let p1 = disp.try_acquire_slot().unwrap();
        assert!(disp.try_acquire_slot().is_none());
        assert_eq!(disp.snapshot().dropped_backpressure_total, 1);
        drop(p1);
        assert!(disp.try_acquire_slot().is_some());
    }
}
