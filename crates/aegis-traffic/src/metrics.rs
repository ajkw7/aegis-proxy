use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

const HISTOGRAM_BUCKETS_MS: [u64; 10] = [1, 5, 10, 25, 50, 100, 250, 500, 1000, 5000];

/// Lock-free Prometheus metrics registry for `aegis-proxy`.
pub struct MetricsRegistry {
    pub requests_total: AtomicU64,
    pub requests_2xx: AtomicU64,
    pub requests_4xx: AtomicU64,
    pub requests_5xx: AtomicU64,
    pub rate_limit_rejected_total: AtomicU64,
    pub concurrency_shed_total: AtomicU64,
    pub circuit_breaker_open_total: AtomicU64,
    pub shadow_requests_total: AtomicU64,
    pub shadow_errors_total: AtomicU64,
    pub shadow_dropped_total: AtomicU64,
    pub shadow_status_mismatch_total: AtomicU64,
    pub config_reload_total: AtomicU64,
    pub config_reload_errors_total: AtomicU64,
    pub wasm_filter_invocations_total: AtomicU64,
    pub wasm_filter_short_circuits_total: AtomicU64,
    pub wasm_filter_errors_total: AtomicU64,
    pub spiffe_rotations_total: AtomicU64,
    pub spiffe_errors_total: AtomicU64,
    pub gateway_reconciles_total: AtomicU64,
    pub gateway_reconcile_errors_total: AtomicU64,
    pub config_generation: AtomicU64,
    pub active_connections: AtomicI64,
    latency_buckets: [AtomicU64; 10],
    latency_sum_us: AtomicU64,
    latency_count: AtomicU64,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            requests_2xx: AtomicU64::new(0),
            requests_4xx: AtomicU64::new(0),
            requests_5xx: AtomicU64::new(0),
            rate_limit_rejected_total: AtomicU64::new(0),
            concurrency_shed_total: AtomicU64::new(0),
            circuit_breaker_open_total: AtomicU64::new(0),
            shadow_requests_total: AtomicU64::new(0),
            shadow_errors_total: AtomicU64::new(0),
            shadow_dropped_total: AtomicU64::new(0),
            shadow_status_mismatch_total: AtomicU64::new(0),
            config_reload_total: AtomicU64::new(0),
            config_reload_errors_total: AtomicU64::new(0),
            wasm_filter_invocations_total: AtomicU64::new(0),
            wasm_filter_short_circuits_total: AtomicU64::new(0),
            wasm_filter_errors_total: AtomicU64::new(0),
            spiffe_rotations_total: AtomicU64::new(0),
            spiffe_errors_total: AtomicU64::new(0),
            gateway_reconciles_total: AtomicU64::new(0),
            gateway_reconcile_errors_total: AtomicU64::new(0),
            config_generation: AtomicU64::new(1),
            active_connections: AtomicI64::new(0),
            latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            latency_sum_us: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
        }
    }

    pub fn record_request(&self, status: u16, elapsed: Duration) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        match status {
            200..=299 => {
                self.requests_2xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                self.requests_4xx.fetch_add(1, Ordering::Relaxed);
            }
            500..=599 => {
                self.requests_5xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        let ms = elapsed.as_millis() as u64;
        for (i, bound) in HISTOGRAM_BUCKETS_MS.iter().enumerate() {
            if ms <= *bound {
                self.latency_buckets[i].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.latency_sum_us
            .fetch_add(elapsed.as_micros() as u64, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);
        let _ = writeln!(
            out,
            "# HELP aegis_requests_total Total proxied HTTP requests."
        );
        let _ = writeln!(out, "# TYPE aegis_requests_total counter");
        let _ = writeln!(
            out,
            "aegis_requests_total {}",
            self.requests_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "aegis_requests_by_class_total{{class=\"2xx\"}} {}",
            self.requests_2xx.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "aegis_requests_by_class_total{{class=\"4xx\"}} {}",
            self.requests_4xx.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "aegis_requests_by_class_total{{class=\"5xx\"}} {}",
            self.requests_5xx.load(Ordering::Relaxed)
        );

        let _ = writeln!(out, "# TYPE aegis_request_duration_seconds histogram");
        for (i, bound_ms) in HISTOGRAM_BUCKETS_MS.iter().enumerate() {
            let bound_s = (*bound_ms as f64) / 1000.0;
            let _ = writeln!(
                out,
                "aegis_request_duration_seconds_bucket{{le=\"{bound_s:.3}\"}} {}",
                self.latency_buckets[i].load(Ordering::Relaxed)
            );
        }
        let count = self.latency_count.load(Ordering::Relaxed);
        let sum_s = (self.latency_sum_us.load(Ordering::Relaxed) as f64) / 1_000_000.0;
        let _ = writeln!(
            out,
            "aegis_request_duration_seconds_bucket{{le=\"+Inf\"}} {count}"
        );
        let _ = writeln!(out, "aegis_request_duration_seconds_sum {sum_s:.6}");
        let _ = writeln!(out, "aegis_request_duration_seconds_count {count}");

        let counters = [
            (
                "aegis_rate_limit_rejected_total",
                self.rate_limit_rejected_total.load(Ordering::Relaxed),
            ),
            (
                "aegis_concurrency_shed_total",
                self.concurrency_shed_total.load(Ordering::Relaxed),
            ),
            (
                "aegis_circuit_breaker_open_total",
                self.circuit_breaker_open_total.load(Ordering::Relaxed),
            ),
            (
                "aegis_shadow_requests_total",
                self.shadow_requests_total.load(Ordering::Relaxed),
            ),
            (
                "aegis_shadow_errors_total",
                self.shadow_errors_total.load(Ordering::Relaxed),
            ),
            (
                "aegis_shadow_dropped_total",
                self.shadow_dropped_total.load(Ordering::Relaxed),
            ),
            (
                "aegis_shadow_status_mismatch_total",
                self.shadow_status_mismatch_total.load(Ordering::Relaxed),
            ),
            (
                "aegis_config_reload_total",
                self.config_reload_total.load(Ordering::Relaxed),
            ),
            (
                "aegis_config_reload_errors_total",
                self.config_reload_errors_total.load(Ordering::Relaxed),
            ),
            (
                "aegis_wasm_filter_invocations_total",
                self.wasm_filter_invocations_total.load(Ordering::Relaxed),
            ),
            (
                "aegis_wasm_filter_short_circuits_total",
                self.wasm_filter_short_circuits_total
                    .load(Ordering::Relaxed),
            ),
            (
                "aegis_wasm_filter_errors_total",
                self.wasm_filter_errors_total.load(Ordering::Relaxed),
            ),
            (
                "aegis_spiffe_rotations_total",
                self.spiffe_rotations_total.load(Ordering::Relaxed),
            ),
            (
                "aegis_spiffe_errors_total",
                self.spiffe_errors_total.load(Ordering::Relaxed),
            ),
            (
                "aegis_gateway_reconciles_total",
                self.gateway_reconciles_total.load(Ordering::Relaxed),
            ),
            (
                "aegis_gateway_reconcile_errors_total",
                self.gateway_reconcile_errors_total.load(Ordering::Relaxed),
            ),
        ];
        for (name, val) in counters {
            let _ = writeln!(out, "# TYPE {name} counter");
            let _ = writeln!(out, "{name} {val}");
        }

        let _ = writeln!(out, "# TYPE aegis_config_generation gauge");
        let _ = writeln!(
            out,
            "aegis_config_generation {}",
            self.config_generation.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "# TYPE aegis_active_connections gauge");
        let _ = writeln!(
            out,
            "aegis_active_connections {}",
            self.active_connections.load(Ordering::Relaxed)
        );
        out
    }
}
