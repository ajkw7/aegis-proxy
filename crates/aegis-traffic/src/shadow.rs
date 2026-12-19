use aegis_config::ShadowConfig;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Controls sampling, bounded concurrency backpressure, and divergence tracking
/// for fire-and-forget traffic shadowing.
pub struct ShadowDispatcher {
    pub config: ShadowConfig,
    semaphore: Arc<Semaphore>,
    pub mirrored_total: AtomicU64,
    pub dropped_backpressure_total: AtomicU64,
    pub errors_total: AtomicU64,
    pub status_mismatch_total: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShadowSnapshot {
    pub cluster: String,
    pub percentage: f64,
    pub mirrored_total: u64,
    pub dropped_backpressure_total: u64,
    pub errors_total: u64,
    pub status_mismatch_total: u64,
}

impl ShadowDispatcher {
    pub fn new(config: ShadowConfig) -> Self {
        let max_in_flight = config.max_in_flight.max(1);
        Self {
            config,
            semaphore: Arc::new(Semaphore::new(max_in_flight)),
            mirrored_total: AtomicU64::new(0),
            dropped_backpressure_total: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
            status_mismatch_total: AtomicU64::new(0),
        }
    }

    pub fn should_shadow(&self, sample_key: Option<&str>) -> bool {
        let pct = self.config.percentage;
        if pct <= 0.0 {
            return false;
        }
        if pct >= 100.0 {
            return true;
        }
        let threshold_bp = (pct * 100.0) as u64; // basis points out of 10_000
        if let Some(key) = sample_key {
            let digest = Sha256::digest(key.as_bytes());
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&digest[..8]);
            let bucket = u64::from_le_bytes(bytes) % 10_000;
            bucket < threshold_bp
        } else {
            fastrand::f64() * 100.0 < pct
        }
    }

    /// Non-blocking slot acquisition. Drops the shadow request immediately
    /// under backpressure so primary request latency is never impacted.
    pub fn try_acquire_slot(&self) -> Option<OwnedSemaphorePermit> {
        match Arc::clone(&self.semaphore).try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                self.dropped_backpressure_total
                    .fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    pub fn record_mirrored(&self) {
        self.mirrored_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_error(&self) {
        self.errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_status_mismatch(&self) {
        self.status_mismatch_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> ShadowSnapshot {
        ShadowSnapshot {
            cluster: self.config.cluster.clone(),
            percentage: self.config.percentage,
            mirrored_total: self.mirrored_total.load(Ordering::Relaxed),
            dropped_backpressure_total: self.dropped_backpressure_total.load(Ordering::Relaxed),
            errors_total: self.errors_total.load(Ordering::Relaxed),
            status_mismatch_total: self.status_mismatch_total.load(Ordering::Relaxed),
        }
    }
}
