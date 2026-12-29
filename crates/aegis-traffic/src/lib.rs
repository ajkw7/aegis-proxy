pub mod circuit_breaker;
pub mod concurrency;
pub mod lb;
pub mod metrics;
#[cfg(not(loom))]
pub mod rate_limit;
pub mod shadow;
pub(crate) mod sync;

pub use circuit_breaker::{CircuitBreaker, CircuitPermitKind, CircuitStateName, EjectionBudget};
pub use concurrency::{AdaptiveConcurrencyLimiter, ConcurrencyPermit, ConcurrencySnapshot};
pub use lb::{
    EndpointSnapshot, EndpointState, EwmaEstimator, LoadBalancer, SelectError, SelectedEndpoint,
};
pub use metrics::MetricsRegistry;
#[cfg(not(loom))]
pub use rate_limit::{
    LocalGcraLimiter, PeerSyncLimiter, RateLimitDecision, RateLimitSyncEntry, RateLimitSyncPayload,
    RateLimiter, RedisRateLimiter,
};
pub use shadow::{ShadowDispatcher, ShadowSnapshot};

#[cfg(all(test, not(any(loom, shuttle))))]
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
    fn circuit_breaker_counts_outcomes_of_its_first_second() {
        let cb = CircuitBreaker::new(CircuitBreakerConfig {
            failure_rate_threshold: 0.5,
            consecutive_failures: 0,
            min_requests: 4,
            window_secs: 10,
            open_duration_ms: 60_000,
            half_open_max_probes: 1,
            half_open_success_threshold: 1,
            max_ejection_percent: 100,
        });
        for _ in 0..2 {
            cb.record_success(cb.allow_request().unwrap());
        }
        cb.record_failure(cb.allow_request().unwrap());
        assert_eq!(cb.state_name(), CircuitStateName::Closed);
        cb.record_failure(cb.allow_request().unwrap());
        assert_eq!(cb.state_name(), CircuitStateName::Open);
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

    /// The statements of `REDIS_GCRA_LUA` that `redis_gcra_model` repeats in Rust.
    const REDIS_GCRA_ARITHMETIC: [&str; 18] = [
        "local now_ms = tonumber(t[1]) * 1000 + tonumber(t[2]) / 1000",
        "local emission_ms = 1000.0 / rate",
        "local tau_ms = emission_ms * math.max(burst - 1, 0)",
        "local tat = tonumber(redis.call('GET', key)) or now_ms",
        "if tat < now_ms then",
        "local latest = now_ms + emission_ms * burst",
        "if tat > latest then",
        "tat = latest",
        "redis.call('SET', key, string.format('%.6f', tat), 'PX', math.ceil(tat - now_ms + 1000))",
        "local allow_at = tat - tau_ms",
        "if now_ms < allow_at then",
        "local new_tat = tat + emission_ms",
        "local ttl_ms = math.max(math.ceil(new_tat - now_ms + 1000), 1000)",
        "redis.call('SET', key, string.format('%.6f', new_tat), 'PX', ttl_ms)",
        "local reset_ms = math.ceil(new_tat - now_ms)",
        "local used = (new_tat - now_ms) / emission_ms",
        "local remaining = math.max(math.floor(burst - used), 0)",
        "return {1, remaining, reset_ms, 0}",
    ];

    /// `REDIS_GCRA_LUA` with the time and the stored value passed in.
    fn redis_gcra_model(
        now_us: u64,
        stored: &mut Option<String>,
        rate: f64,
        burst: f64,
    ) -> [i64; 4] {
        let now_ms = (now_us / 1_000_000) as f64 * 1000.0 + (now_us % 1_000_000) as f64 / 1000.0;
        let emission_ms = 1000.0 / rate;
        let tau_ms = emission_ms * (burst - 1.0).max(0.0);
        let mut tat = stored
            .as_ref()
            .map_or(now_ms, |v| v.parse().unwrap())
            .max(now_ms);
        let latest = now_ms + emission_ms * burst;
        if tat > latest {
            tat = latest;
            *stored = Some(format!("{tat:.6}"));
        }
        let allow_at = tat - tau_ms;
        if now_ms < allow_at {
            return [
                0,
                0,
                (tat - now_ms).ceil() as i64,
                (allow_at - now_ms).ceil() as i64,
            ];
        }
        let new_tat = tat + emission_ms;
        *stored = Some(format!("{new_tat:.6}"));
        let used = (new_tat - now_ms) / emission_ms;
        let remaining = (burst - used).floor().max(0.0) as i64;
        [1, remaining, (new_tat - now_ms).ceil() as i64, 0]
    }

    /// Without a Redis server this checks a copy of the script's arithmetic, and that the
    /// script still consists of the copied statements. It does not run the Lua itself.
    #[test]
    fn redis_gcra_allows_the_configured_rate() {
        const START_US: u64 = 1_790_000_000_123_456;
        const SECS: u64 = 5;

        let mut lines = rate_limit::REDIS_GCRA_LUA.lines().map(str::trim);
        for expected in REDIS_GCRA_ARITHMETIC {
            assert!(
                lines.any(|l| l == expected),
                "not in the script, or not in this order: {expected}"
            );
        }

        for rate in [0.5, 3.0, 100.0, 600.0, 900.0, 1_500.0, 5_000.0, 30_000.0] {
            for burst in [1.0, 10.0, 1_000.0] {
                let mut stored = None;
                let allowed: i64 = (0..SECS * 1_000_000)
                    .step_by(7)
                    .map(|us| redis_gcra_model(START_US + us, &mut stored, rate, burst)[0])
                    .sum();
                // With a burst of 1, up to one polling step is lost per request. The tolerance
                // is for doubles, which hold a time in milliseconds to about 0.24 us.
                let ideal = burst + rate * SECS as f64;
                let slowest = if burst > 1.0 {
                    ideal
                } else {
                    SECS as f64 / (1.0 / rate + 7e-6)
                };
                assert!(
                    (slowest * 0.995 - 1.0..=ideal * 1.005 + 1.0).contains(&(allowed as f64)),
                    "{rate}/s, burst {burst}: {allowed} allowed, expected {ideal}"
                );
            }
        }

        // A value stored by the previous script, in whole milliseconds, still counts.
        let mut stored = Some("1790000000130".to_string());
        assert_eq!(
            redis_gcra_model(START_US, &mut stored, 100.0, 1.0),
            [0, 0, 7, 7]
        );
        assert_eq!(
            redis_gcra_model(START_US, &mut None, 5_000.0, 10.0),
            [1, 9, 1, 0]
        );

        // After a reload, a key used up under the old limit waits no longer than one used
        // up under the new limit, and the wait ends.
        for (rate, burst, refused) in [
            (100.0, 10.0, [0, 0, 100, 10]),
            (1.0, 1.0, [0, 0, 1_000, 1_000]),
        ] {
            let mut stored = None;
            for _ in 0..60 {
                assert_eq!(redis_gcra_model(START_US, &mut stored, 1.0, 60.0)[0], 1);
            }
            assert_eq!(
                redis_gcra_model(START_US, &mut stored, rate, burst),
                refused
            );
            let retry_us = refused[3] as u64 * 1_000;
            assert_eq!(
                redis_gcra_model(START_US + retry_us, &mut stored, rate, burst)[0],
                1
            );
        }
    }

    fn breaker_cluster(
        policy: LoadBalancerPolicy,
        open: usize,
        usable: usize,
    ) -> (LoadBalancer, CircuitBreakerConfig) {
        let cfg = CircuitBreakerConfig {
            failure_rate_threshold: 1.0,
            consecutive_failures: 1,
            min_requests: 100,
            window_secs: 10,
            open_duration_ms: 3_600_000,
            half_open_max_probes: 1,
            half_open_success_threshold: 1,
            max_ejection_percent: 100,
        };
        // Every policy but round robin prefers the open endpoints, for their weight.
        let endpoints = (0..open + usable)
            .map(|i| {
                let cb = CircuitBreaker::new(cfg.clone());
                let weight = if i < open { 1_000_000 } else { 1 };
                if i < open {
                    cb.record_failure(cb.allow_request().unwrap());
                }
                let decay = Duration::from_secs(10);
                Arc::new(EndpointState::new(
                    format!("http://e{i}:1"),
                    weight,
                    decay,
                    Some(cb),
                ))
            })
            .collect();
        (LoadBalancer::new(policy, endpoints), cfg)
    }

    const POLICIES: [LoadBalancerPolicy; 5] = [
        LoadBalancerPolicy::PeakEwma,
        LoadBalancerPolicy::Ewma,
        LoadBalancerPolicy::LeastConnections,
        LoadBalancerPolicy::RoundRobin,
        LoadBalancerPolicy::WeightedRandom,
    ];

    #[test]
    fn select_finds_usable_endpoints_among_many_open_ones() {
        const SELECTS: usize = 4_000;
        for policy in POLICIES {
            let (lb, _) = breaker_cluster(policy, 36, 4);
            let mut picks: HashMap<String, usize> = HashMap::new();
            let mut rejected = 0;
            for _ in 0..SELECTS {
                match lb.select(None) {
                    Ok(sel) => *picks.entry(sel.endpoint.url.clone()).or_default() += 1,
                    Err(err) => {
                        assert_eq!(err, SelectError::CircuitOpen);
                        rejected += 1;
                    }
                }
            }
            assert_eq!(
                rejected, 0,
                "{policy:?} rejected requests, picks: {picks:?}"
            );
            // A fair share is 1000. Round robin is less even, because every attempt advances it.
            assert!(
                picks.len() == 4 && picks.values().all(|n| (300..=2_000).contains(n)),
                "{policy:?} picks: {picks:?}"
            );
        }
    }

    #[test]
    fn select_takes_the_only_probe_permit_and_returns_it() {
        for policy in POLICIES {
            let (lb, cfg) = breaker_cluster(policy, 39, 0);
            assert_eq!(lb.select(None).err(), Some(SelectError::CircuitOpen));

            let cb = CircuitBreaker::new(CircuitBreakerConfig {
                open_duration_ms: 0,
                ..cfg
            });
            cb.record_failure(cb.allow_request().unwrap());
            let recovering = EndpointState::new(
                "http://recovering:1".into(),
                1,
                Duration::from_secs(10),
                Some(cb),
            );
            let mut endpoints = lb.endpoints().to_vec();
            endpoints.push(Arc::new(recovering));
            let lb = LoadBalancer::new(policy, endpoints);
            for _ in 0..100 {
                let probe = lb.select(None).expect("one endpoint can be probed");
                assert_eq!(probe.endpoint.url, "http://recovering:1");
                assert_eq!(
                    lb.select(None).err(),
                    Some(SelectError::CircuitOpen),
                    "{policy:?}"
                );
            }
        }
    }

    #[test]
    fn local_gcra_bounds_keys_and_limits_new_ones_when_full() {
        let rl = LocalGcraLimiter::with_max_keys(10);
        assert!(rl.check_sync("known", 0.1, 2).allowed);
        let allowed = (0..1_000)
            .filter(|i| rl.check_sync(&format!("random-{i}"), 0.1, 1).allowed)
            .count();
        // Nine free slots, then a single shared bucket for everything else.
        assert_eq!(allowed, 10);
        assert!(rl.key_count() <= 11, "{} keys", rl.key_count());
        assert!(rl.check_sync("known", 0.1, 2).allowed);
        assert!(!rl.check_sync("known", 0.1, 2).allowed);
    }

    #[test]
    fn local_gcra_evicts_idle_keys() {
        let rl = LocalGcraLimiter::with_max_keys(10);
        for i in 0..10 {
            assert!(rl.check_sync(&format!("k{i}"), 100.0, 1).allowed);
        }
        std::thread::sleep(Duration::from_millis(1_050));
        assert!(rl.check_sync("new", 100.0, 1).allowed);
        assert_eq!(rl.key_count(), 1);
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
    fn reload_does_not_inherit_probes_of_the_old_breaker() {
        let cfg = CircuitBreakerConfig {
            failure_rate_threshold: 0.5,
            consecutive_failures: 1,
            min_requests: 10,
            window_secs: 10,
            open_duration_ms: 0,
            half_open_max_probes: 1,
            half_open_success_threshold: 1,
            max_ejection_percent: 100,
        };
        let old = CircuitBreaker::new(cfg.clone());
        let k = old.allow_request().unwrap();
        old.record_failure(k);
        let in_flight = old.allow_request().unwrap();
        assert!(old.allow_request().is_none());

        let new = CircuitBreaker::new(cfg);
        new.copy_state_from(&old);
        // The outstanding probe reports to the old breaker, so the new one never hears of it.
        old.record_success(in_flight);
        assert_eq!(new.state_name(), CircuitStateName::HalfOpen);
        let probe = new
            .allow_request()
            .expect("the new breaker must be able to probe");
        new.record_success(probe);
        assert_eq!(new.state_name(), CircuitStateName::Closed);
    }

    fn sync(node: &str, window_id: u64, keys: &[String], count: u64) -> RateLimitSyncPayload {
        RateLimitSyncPayload {
            node_id: node.into(),
            entries: keys
                .iter()
                .map(|key| RateLimitSyncEntry {
                    key: key.clone(),
                    window_id,
                    count,
                })
                .collect(),
        }
    }

    /// Long enough that a test stays within one window.
    const LONG_WINDOW_MS: u64 = 1_000_000_000_000;

    #[test]
    fn peer_sync_counts_do_not_overflow() {
        let node = PeerSyncLimiter::new("a".into(), LONG_WINDOW_MS);
        assert!(node.check_sync("t", 1e-12, 5).allowed);
        let window_id = node.export_full_payload().unwrap().entries[0].window_id;
        for peer in ["b", "c"] {
            node.merge_payload(&sync(peer, window_id, &["t".into()], u64::MAX));
        }
        assert!(!node.check_sync("t", 1e-12, 5).allowed);
    }

    #[test]
    fn peer_sync_node_id_change_neither_loses_nor_repeats_counts() {
        let node = PeerSyncLimiter::new("a".into(), LONG_WINDOW_MS);
        let peer = PeerSyncLimiter::new("p".into(), LONG_WINDOW_MS);
        let check = |n: &PeerSyncLimiter| n.check_sync("t", 1e-12, 10);
        for _ in 0..3 {
            check(&node);
        }
        peer.merge_payload(&node.export_dirty_payload().unwrap());

        node.set_node_id("b");
        assert_eq!(node.node_id(), "b");
        assert_eq!(check(&node).remaining, 10 - 4);
        let payload = node.export_dirty_payload().unwrap();
        assert_eq!(
            (payload.node_id.as_str(), payload.entries[0].count),
            ("b", 1)
        );
        peer.merge_payload(&payload);
        assert_eq!(check(&peer).remaining, 10 - 5);

        // Back under the first ID, its count goes on where it stopped.
        node.set_node_id("a");
        assert_eq!(check(&node).remaining, 10 - 5);
        assert_eq!(node.export_dirty_payload().unwrap().entries[0].count, 4);
    }

    #[test]
    fn peer_sync_bounds_keys_and_peers() {
        let node = PeerSyncLimiter::with_max_keys("a".into(), LONG_WINDOW_MS, 10);
        assert!(node.check_sync("known", 1e-12, 2).allowed);
        let window_id = node.export_full_payload().unwrap().entries[0].window_id;

        let keys: Vec<String> = (0..1_000).map(|i| format!("peer-{i}")).collect();
        node.merge_payload(&sync("b", window_id, &keys, 1));
        assert_eq!(node.key_count(), 10);

        // Unknown local keys share one bucket, known ones keep their own.
        let allowed = (0..100)
            .filter(|i| node.check_sync(&format!("local-{i}"), 1e-12, 2).allowed)
            .count();
        assert_eq!(allowed, 2);
        assert_eq!(node.key_count(), 11);
        assert!(node.check_sync("known", 1e-12, 2).allowed);
        assert!(!node.check_sync("known", 1e-12, 2).allowed);

        // Every counted peer adds one, so the count shows how many were kept.
        let node = PeerSyncLimiter::new("a".into(), LONG_WINDOW_MS);
        for i in 0..1_000 {
            node.merge_payload(&sync(&format!("node-{i}"), window_id, &["t".into()], 1));
        }
        assert_eq!(
            node.check_sync("t", 1e-12, 1_000).remaining,
            1_000 - 256 - 1
        );
    }

    #[test]
    fn peer_sync_full_table_drops_past_windows() {
        let node = PeerSyncLimiter::with_max_keys("a".into(), 50, 10);
        for i in 0..10 {
            node.check_sync(&format!("old-{i}"), 1.0, 1);
        }
        // Until their buckets have drained, dropping the keys would give them a new quota.
        std::thread::sleep(Duration::from_millis(1_050));
        assert!(node.check_sync("new", 1.0, 1).allowed);
        assert_eq!(node.key_count(), 1);
    }

    #[test]
    fn peer_sync_stores_long_keys_as_the_same_digest_on_every_node() {
        let (a, b) = (
            PeerSyncLimiter::new("a".into(), LONG_WINDOW_MS),
            PeerSyncLimiter::new("b".into(), LONG_WINDOW_MS),
        );
        let key = "k".repeat(10_000);
        assert!(a.check_sync(&key, 1e-12, 1).allowed);
        let payload = a.export_full_payload().unwrap();
        assert!(payload.entries[0].key.len() < 100);
        b.merge_payload(&payload);
        assert!(!b.check_sync(&key, 1e-12, 1).allowed);
    }

    #[test]
    fn max_ejection_percent_limits_open_breakers() {
        let cfg = |max_ejection_percent| CircuitBreakerConfig {
            failure_rate_threshold: 1.0,
            consecutive_failures: 1,
            min_requests: 100,
            window_secs: 10,
            open_duration_ms: 0,
            half_open_max_probes: 1,
            half_open_success_threshold: 1,
            max_ejection_percent,
        };
        let cluster = |percent, n: usize| -> Vec<CircuitBreaker> {
            let budget = Arc::new(EjectionBudget::new(percent, n));
            (0..n)
                .map(|_| CircuitBreaker::with_budget(cfg(percent), Arc::clone(&budget)))
                .collect()
        };
        let not_closed = |cbs: &[CircuitBreaker]| {
            cbs.iter()
                .filter(|cb| cb.state_name() != CircuitStateName::Closed)
                .count()
        };
        let fail = |cb: &CircuitBreaker| cb.record_failure(cb.allow_request().unwrap());

        for (percent, n, expected) in [(100, 4, 4), (50, 4, 2), (50, 3, 1), (10, 3, 0), (0, 4, 0)] {
            let cbs = cluster(percent, n);
            cbs.iter().for_each(fail);
            assert_eq!(not_closed(&cbs), expected, "{percent}% of {n}");
        }

        // A failed probe keeps the slot, a recovered endpoint frees it for another one.
        let cbs = cluster(50, 2);
        cbs.iter().for_each(fail);
        fail(&cbs[0]);
        fail(&cbs[1]);
        assert_eq!(cbs[1].state_name(), CircuitStateName::Closed);
        cbs[0].record_success(cbs[0].allow_request().unwrap());
        assert_eq!(not_closed(&cbs), 0);
        fail(&cbs[1]);
        assert_eq!(cbs[1].state_name(), CircuitStateName::Open);

        // A reload that lowers the limit applies it to the breakers already open.
        let old = cluster(100, 4);
        old.iter().for_each(fail);
        let new = cluster(50, 4);
        new.iter()
            .zip(&old)
            .for_each(|(new, old)| new.copy_state_from(old));
        assert_eq!(not_closed(&new), 2);
    }

    #[test]
    fn peer_sync_limiter_rejects_implausible_windows() {
        let node = PeerSyncLimiter::new("node-a".into(), 60_000);
        assert!(node.check_sync("t", 1.0, 5).allowed);
        let window_id = node.export_full_payload().unwrap().entries[0].window_id;
        for bad in [0, window_id + 1_000, u64::MAX] {
            node.merge_payload(&RateLimitSyncPayload {
                node_id: "node-b".into(),
                entries: vec![RateLimitSyncEntry {
                    key: "t".into(),
                    window_id: bad,
                    count: 1_000_000,
                }],
            });
        }
        assert!(node.check_sync("t", 1.0, 5).allowed);
        let entry = node.export_full_payload().unwrap().entries.remove(0);
        assert_eq!((entry.window_id, entry.count), (window_id, 2));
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

    /// Checks the key on the given nodes in turn for two seconds. Returns how many requests
    /// were allowed, and how many should have been. `sync` runs after each turn.
    fn hammer(nodes: &[&PeerSyncLimiter], rps: f64, burst: u32, sync: impl Fn()) -> (f64, f64) {
        let start = std::time::Instant::now();
        let (mut allowed, mut ideal) = (0, f64::from(burst));
        let mut last = start;
        while start.elapsed().as_secs_f64() < 2.0 {
            let now = std::time::Instant::now();
            // On a busy machine, what a long pause gives back beyond the burst is lost.
            ideal += ((now - last).as_secs_f64() * rps).min(f64::from(burst));
            last = now;
            // More than can be allowed, however long the last round took.
            for _ in 0..=burst {
                for node in nodes {
                    allowed += u32::from(node.check_sync("k", rps, burst).allowed);
                }
                sync();
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        (f64::from(allowed), ideal)
    }

    #[test]
    fn peer_sync_keeps_to_the_rate_over_many_windows() {
        // The last one is far below one request per window.
        for (rps, burst, window_ms) in [(5.0, 25, 200), (100.0, 10, 100), (0.2, 1, 100)] {
            let node = PeerSyncLimiter::new("a".into(), window_ms);
            let (allowed, ideal) = hammer(&[&node], rps, burst, || {});
            assert!(
                (ideal * 0.9 - 1.0..=ideal * 1.05 + 1.0).contains(&allowed),
                "{rps}/s, burst {burst}: {allowed} allowed, expected {ideal}"
            );
        }
    }

    #[test]
    fn peer_sync_nodes_keep_to_the_rate_together() {
        let (a, b) = (
            PeerSyncLimiter::new("a".into(), 50),
            PeerSyncLimiter::new("b".into(), 50),
        );
        let sync = || {
            for (from, to) in [(&a, &b), (&b, &a)] {
                // Repeated as by the periodic full sync.
                for payload in [from.export_dirty_payload(), from.export_full_payload()] {
                    payload.iter().for_each(|p| to.merge_payload(p));
                }
            }
        };
        let (allowed, ideal) = hammer(&[&a, &b], 100.0, 10, sync);
        assert!(
            (ideal * 0.9..=ideal * 1.07).contains(&allowed),
            "{allowed} allowed, expected {ideal}"
        );
    }

    #[test]
    fn peer_sync_counts_requests_reported_after_their_window() {
        let (a, b) = (
            PeerSyncLimiter::new("a".into(), 50),
            PeerSyncLimiter::new("b".into(), 50),
        );
        for _ in 0..5 {
            assert!(a.check_sync("k", 0.1, 5).allowed);
        }
        std::thread::sleep(Duration::from_millis(80));
        b.merge_payload(&a.export_dirty_payload().unwrap());
        assert!(!b.check_sync("k", 0.1, 5).allowed);
    }

    #[test]
    fn peer_sync_wrong_counts_block_a_key_for_a_limited_time() {
        let node = PeerSyncLimiter::new("a".into(), 100);
        assert!(node.check_sync("k", 50.0, 5).allowed);
        let window_id = node.export_full_payload().unwrap().entries[0].window_id;
        node.merge_payload(&sync("b", window_id, &["k".into()], u64::MAX));
        let denied = node.check_sync("k", 50.0, 5);
        assert!(!denied.allowed);
        assert!(denied.retry_after.unwrap() < Duration::from_secs(1));
    }

    const RUNNING: AdaptiveConcurrencyConfig = AdaptiveConcurrencyConfig {
        initial_limit: 2,
        min_limit: 1,
        max_limit: 2,
        window_ms: 10,
        min_rtt_reset_windows: 20,
        smoothing: 0.5,
        tolerance: 2.0,
        backoff_ratio: 0.5,
    };

    #[test]
    fn replaced_concurrency_limiters_share_their_slots() {
        let old = Arc::new(AdaptiveConcurrencyLimiter::new(RUNNING));
        let held = [old.try_acquire().unwrap(), old.try_acquire().unwrap()];
        let lower = AdaptiveConcurrencyConfig {
            initial_limit: 1,
            max_limit: 1,
            ..RUNNING
        };
        let new = Arc::new(AdaptiveConcurrencyLimiter::replacing(lower, &old));
        assert_eq!(new.snapshot().in_flight, 2);
        assert!(new.try_acquire().is_none());

        // The old limiter goes away before its permits do.
        drop(old);
        let [first, second] = held;
        drop(first);
        assert!(new.try_acquire().is_none(), "one request is still running");
        drop(second);
        let permit = new.try_acquire().unwrap();
        assert_eq!(new.snapshot().in_flight, 1);
        drop(permit);
        assert_eq!(new.snapshot().in_flight, 0);
    }

    #[test]
    fn unanswered_requests_give_no_latency_sample() {
        let lim = Arc::new(AdaptiveConcurrencyLimiter::new(RUNNING));
        std::thread::sleep(Duration::from_millis(15));
        drop(lim.try_acquire().unwrap());
        assert_eq!(lim.snapshot().sample_rtt_ms, None);
        lim.try_acquire()
            .unwrap()
            .complete(Duration::from_millis(20));
        assert_eq!(lim.snapshot().sample_rtt_ms, Some(20.0));
    }

    #[test]
    fn retries_return_to_the_failed_endpoint_if_no_other_is_usable() {
        for policy in POLICIES {
            let (lb, _) = breaker_cluster(policy, 3, 1);
            let sel = lb.select(Some("http://e3:1")).expect("e3 is usable");
            assert_eq!(sel.endpoint.url, "http://e3:1");
            let (lb, _) = breaker_cluster(policy, 3, 2);
            for _ in 0..50 {
                let sel = lb.select(Some("http://e3:1")).unwrap();
                assert_eq!(sel.endpoint.url, "http://e4:1", "{policy:?}");
            }
        }
    }

    /// Listens like Redis. Allows every request while `answers` is set, and says nothing
    /// otherwise.
    async fn fake_redis(answers: Arc<std::sync::atomic::AtomicBool>) -> String {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let answers = Arc::clone(&answers);
                tokio::spawn(async move {
                    let (read, mut write) = stream.into_split();
                    let mut read = BufReader::new(read);
                    let number = |line: &str| line.trim()[1..].parse::<usize>().unwrap();
                    loop {
                        let mut line = String::new();
                        if read.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let mut name = Vec::new();
                        for i in 0..number(&line) {
                            line.clear();
                            read.read_line(&mut line).await.unwrap();
                            let mut arg = vec![0; number(&line) + 2];
                            read.read_exact(&mut arg).await.unwrap();
                            if i == 0 {
                                name = arg;
                            }
                        }
                        if !answers.load(std::sync::atomic::Ordering::Relaxed) {
                            continue;
                        }
                        let answer: &[u8] = if name.starts_with(b"EVAL") {
                            b"*4\r\n:1\r\n:7\r\n:10\r\n:0\r\n"
                        } else {
                            b"+OK\r\n"
                        };
                        if write.write_all(answer).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        format!("redis://{addr}")
    }

    #[tokio::test]
    #[ignore = "needs a Redis at AEGIS_TEST_REDIS_URL"]
    async fn nodes_share_the_limit_of_a_real_redis() {
        let url = std::env::var("AEGIS_TEST_REDIS_URL").expect("AEGIS_TEST_REDIS_URL");
        let nanos = std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos();
        let prefix = format!("aegis-test:{nanos}:");
        let node = || Arc::new(RedisRateLimiter::new(&url, prefix.clone(), false).unwrap());
        let nodes = [node(), node()];

        // Slow enough that nothing is refilled meanwhile.
        let checks: Vec<_> = (0..40)
            .map(|i| {
                let node = Arc::clone(&nodes[i % 2]);
                tokio::spawn(async move { node.check("burst", 0.01, 10).await })
            })
            .collect();
        let mut remaining = Vec::new();
        for check in checks {
            let decision = check.await.unwrap();
            assert_eq!(decision.allowed, decision.retry_after.is_none());
            if decision.allowed {
                remaining.push(decision.remaining);
            }
        }
        remaining.sort_unstable();
        assert_eq!(remaining, (0..10).collect::<Vec<_>>());
        assert!(nodes[0].check("other", 0.01, 10).await.allowed);

        // Waiting as long as told is enough, and one request is all that has been refilled.
        assert!(nodes[0].check("wait", 2.0, 1).await.allowed);
        let refused = nodes[1].check("wait", 2.0, 1).await;
        let wait = refused.retry_after.expect("the burst is used up");
        assert!(wait <= Duration::from_millis(500), "{wait:?}");
        tokio::time::sleep(wait + Duration::from_millis(5)).await;
        assert!(nodes[1].check("wait", 2.0, 1).await.allowed);
        assert!(!nodes[0].check("wait", 2.0, 1).await.allowed);
    }

    #[tokio::test]
    async fn a_silent_redis_costs_one_short_wait_and_is_used_again_later() {
        use std::sync::atomic::{AtomicBool, Ordering};
        for fail_open in [true, false] {
            for connects_first in [false, true] {
                let answers = Arc::new(AtomicBool::new(connects_first));
                let url = fake_redis(Arc::clone(&answers)).await;
                let rl = Arc::new(RedisRateLimiter::new(&url, "p:".into(), fail_open).unwrap());
                if connects_first {
                    assert_eq!(rl.check("k", 1.0, 9).await.remaining, 7);
                    answers.store(false, Ordering::Relaxed);
                }

                // Requests that arrive together wait together, not one after the other.
                let start = std::time::Instant::now();
                let checks: Vec<_> = (0..50)
                    .map(|_| {
                        let rl = Arc::clone(&rl);
                        tokio::spawn(async move { rl.check("k", 1.0, 9).await.allowed })
                    })
                    .collect();
                for check in checks {
                    assert_eq!(check.await.unwrap(), fail_open);
                }
                assert!(start.elapsed() < Duration::from_millis(1_500));

                // Until the next try, nobody waits at all.
                let start = std::time::Instant::now();
                for _ in 0..50 {
                    assert_eq!(rl.check("k", 1.0, 9).await.allowed, fail_open);
                }
                assert!(start.elapsed() < Duration::from_millis(200));

                answers.store(true, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(1_100)).await;
                let decision = rl.check("k", 1.0, 9).await;
                assert!(decision.allowed);
                assert_eq!(decision.remaining, 7);
            }
        }
    }
}
