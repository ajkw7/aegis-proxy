use async_trait::async_trait;
use dashmap::DashMap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;
use tracing::warn;

#[derive(Debug, Clone)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub limit: u32,
    pub remaining: u32,
    pub reset_after: Duration,
    pub retry_after: Option<Duration>,
}

#[async_trait]
pub trait RateLimiter: Send + Sync {
    async fn check(&self, key: &str, rps: f64, burst: u32) -> RateLimitDecision;

    fn as_peer_sync(&self) -> Option<&PeerSyncLimiter> {
        None
    }
}

/// Exact Generic Cell Rate Algorithm (GCRA) local limiter.
pub struct LocalGcraLimiter {
    buckets: DashMap<String, Mutex<Instant>>,
}

impl Default for LocalGcraLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalGcraLimiter {
    pub fn new() -> Self {
        Self {
            buckets: DashMap::new(),
        }
    }

    pub fn check_sync(&self, key: &str, rps: f64, burst: u32) -> RateLimitDecision {
        let now = Instant::now();
        let emission = Duration::from_secs_f64(1.0 / rps.max(0.0001));
        let burst = burst.max(1);
        let tau = emission.saturating_mul(burst.saturating_sub(1));

        let entry = self
            .buckets
            .entry(key.to_string())
            .or_insert_with(|| Mutex::new(now));
        let mut tat = entry.lock();
        let base_tat = (*tat).max(now);
        let allow_at = base_tat.checked_sub(tau).unwrap_or(now);

        if now < allow_at {
            let retry_after = allow_at.saturating_duration_since(now);
            let reset_after = base_tat.saturating_duration_since(now);
            return RateLimitDecision {
                allowed: false,
                limit: burst,
                remaining: 0,
                reset_after,
                retry_after: Some(retry_after),
            };
        }

        let new_tat = base_tat + emission;
        *tat = new_tat;
        let reset_after = new_tat.saturating_duration_since(now);
        let used = reset_after.as_secs_f64() / emission.as_secs_f64();
        let remaining = ((burst as f64) - used).floor().max(0.0) as u32;

        RateLimitDecision {
            allowed: true,
            limit: burst,
            remaining,
            reset_after,
            retry_after: None,
        }
    }
}

#[async_trait]
impl RateLimiter for LocalGcraLimiter {
    async fn check(&self, key: &str, rps: f64, burst: u32) -> RateLimitDecision {
        self.check_sync(key, rps, burst)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitSyncEntry {
    pub key: String,
    pub window_id: u64,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitSyncPayload {
    pub node_id: String,
    pub entries: Vec<RateLimitSyncEntry>,
}

struct PeerBucketState {
    window_id: u64,
    local_count: u64,
    peer_counts: HashMap<String, u64>,
    dirty: bool,
}

/// Built-in distributed CRDT G-Counter rate limiter with peer-to-peer HTTP sync.
/// Each node maintains monotonic per-window counts and exchanges snapshots eagerly
/// on increments as well as on a periodic background interval.
pub struct PeerSyncLimiter {
    node_id: String,
    window_ms: u64,
    buckets: DashMap<String, Mutex<PeerBucketState>>,
    notify: Arc<Notify>,
}

impl PeerSyncLimiter {
    pub fn new(node_id: String, window_ms: u64) -> Self {
        Self {
            node_id,
            window_ms: window_ms.max(50),
            buckets: DashMap::new(),
            notify: Arc::new(Notify::new()),
        }
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn notify_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.notify)
    }

    fn current_window(&self) -> (u64, Duration) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let window_id = now_ms / self.window_ms;
        let elapsed_in_window = now_ms % self.window_ms;
        let reset_after = Duration::from_millis(self.window_ms.saturating_sub(elapsed_in_window));
        (window_id, reset_after)
    }

    pub fn check_sync(&self, key: &str, rps: f64, burst: u32) -> RateLimitDecision {
        let (window_id, reset_after) = self.current_window();
        let window_secs = self.window_ms as f64 / 1000.0;
        let window_quota = ((rps * window_secs).ceil() as u64).max(1);
        let effective_limit = window_quota.max(u64::from(burst.max(1)));

        let entry = self.buckets.entry(key.to_string()).or_insert_with(|| {
            Mutex::new(PeerBucketState {
                window_id,
                local_count: 0,
                peer_counts: HashMap::new(),
                dirty: false,
            })
        });

        let mut st = entry.lock();
        if st.window_id < window_id {
            st.window_id = window_id;
            st.local_count = 0;
            st.peer_counts.clear();
            st.dirty = false;
        }

        let peer_sum: u64 = st.peer_counts.values().sum();
        let global_count = st.local_count.saturating_add(peer_sum);

        if global_count >= effective_limit {
            return RateLimitDecision {
                allowed: false,
                limit: effective_limit.min(u64::from(u32::MAX)) as u32,
                remaining: 0,
                reset_after,
                retry_after: Some(reset_after.max(Duration::from_millis(1))),
            };
        }

        st.local_count += 1;
        st.dirty = true;
        drop(st);
        self.notify.notify_one();

        let remaining = effective_limit
            .saturating_sub(global_count + 1)
            .min(u64::from(u32::MAX)) as u32;

        RateLimitDecision {
            allowed: true,
            limit: effective_limit.min(u64::from(u32::MAX)) as u32,
            remaining,
            reset_after,
            retry_after: None,
        }
    }

    /// Exports dirty current-window counts for broadcast to peer proxy nodes.
    pub fn export_dirty_payload(&self) -> Option<RateLimitSyncPayload> {
        let (window_id, _) = self.current_window();
        let mut entries = Vec::new();
        for item in self.buckets.iter() {
            let mut st = item.value().lock();
            if st.dirty && st.window_id == window_id {
                st.dirty = false;
                entries.push(RateLimitSyncEntry {
                    key: item.key().clone(),
                    window_id: st.window_id,
                    count: st.local_count,
                });
            }
        }
        if entries.is_empty() {
            None
        } else {
            Some(RateLimitSyncPayload {
                node_id: self.node_id.clone(),
                entries,
            })
        }
    }

    /// Exports all active counts for periodic anti-entropy sync.
    pub fn export_full_payload(&self) -> Option<RateLimitSyncPayload> {
        let (window_id, _) = self.current_window();
        let mut entries = Vec::new();
        for item in self.buckets.iter() {
            let st = item.value().lock();
            if st.window_id == window_id && st.local_count > 0 {
                entries.push(RateLimitSyncEntry {
                    key: item.key().clone(),
                    window_id: st.window_id,
                    count: st.local_count,
                });
            }
        }
        if entries.is_empty() {
            None
        } else {
            Some(RateLimitSyncPayload {
                node_id: self.node_id.clone(),
                entries,
            })
        }
    }

    /// Idempotent CRDT G-Counter merge of peer window counts.
    pub fn merge_payload(&self, payload: &RateLimitSyncPayload) {
        if payload.node_id == self.node_id {
            return;
        }
        for e in &payload.entries {
            let entry = self.buckets.entry(e.key.clone()).or_insert_with(|| {
                Mutex::new(PeerBucketState {
                    window_id: e.window_id,
                    local_count: 0,
                    peer_counts: HashMap::new(),
                    dirty: false,
                })
            });
            let mut st = entry.lock();
            if e.window_id < st.window_id {
                continue;
            }
            if e.window_id > st.window_id {
                st.window_id = e.window_id;
                st.local_count = 0;
                st.peer_counts.clear();
                st.dirty = false;
            }
            let slot = st.peer_counts.entry(payload.node_id.clone()).or_insert(0);
            if e.count > *slot {
                *slot = e.count;
            }
        }
    }

    /// Prune expired windows to bound memory growth under high-cardinality keys.
    pub fn gc_expired(&self) {
        let (window_id, _) = self.current_window();
        self.buckets
            .retain(|_, v| v.lock().window_id.saturating_add(2) >= window_id);
    }
}

#[async_trait]
impl RateLimiter for PeerSyncLimiter {
    async fn check(&self, key: &str, rps: f64, burst: u32) -> RateLimitDecision {
        self.check_sync(key, rps, burst)
    }

    fn as_peer_sync(&self) -> Option<&PeerSyncLimiter> {
        Some(self)
    }
}

const REDIS_GCRA_LUA: &str = r#"
local key = KEYS[1]
local rate = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])

local t = redis.call('TIME')
local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)

local emission_ms = 1000.0 / rate
local tau_ms = emission_ms * math.max(burst - 1, 0)

local tat = tonumber(redis.call('GET', key)) or now_ms
if tat < now_ms then
    tat = now_ms
end

local allow_at = tat - tau_ms
if now_ms < allow_at then
    local retry_ms = math.ceil(allow_at - now_ms)
    local reset_ms = math.ceil(tat - now_ms)
    return {0, 0, reset_ms, retry_ms}
end

local new_tat = tat + emission_ms
local ttl_ms = math.max(math.ceil(new_tat - now_ms + 1000), 1000)
redis.call('SET', key, tostring(math.ceil(new_tat)), 'PX', ttl_ms)

local reset_ms = math.ceil(new_tat - now_ms)
local used = reset_ms / emission_ms
local remaining = math.max(math.floor(burst - used), 0)
return {1, remaining, reset_ms, 0}
"#;

/// Redis-backed distributed GCRA rate limiter using atomic server-side Lua + `TIME`.
pub struct RedisRateLimiter {
    client: Option<redis::Client>,
    conn: tokio::sync::Mutex<Option<redis::aio::MultiplexedConnection>>,
    key_prefix: String,
    fail_open: bool,
}

impl RedisRateLimiter {
    pub fn new(url: &str, key_prefix: String, fail_open: bool) -> Result<Self, redis::RedisError> {
        let client = redis::Client::open(url)?;
        Ok(Self {
            client: Some(client),
            conn: tokio::sync::Mutex::new(None),
            key_prefix,
            fail_open,
        })
    }

    async fn get_conn(&self) -> Result<redis::aio::MultiplexedConnection, String> {
        let mut guard = self.conn.lock().await;
        if let Some(c) = guard.as_ref() {
            return Ok(c.clone());
        }
        let Some(client) = self.client.as_ref() else {
            return Err("redis client not configured".to_string());
        };
        let conn = client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        *guard = Some(conn.clone());
        Ok(conn)
    }
}

#[async_trait]
impl RateLimiter for RedisRateLimiter {
    async fn check(&self, key: &str, rps: f64, burst: u32) -> RateLimitDecision {
        let full_key = format!("{}{}", self.key_prefix, key);
        let fallback = |allowed: bool| RateLimitDecision {
            allowed,
            limit: burst.max(1),
            remaining: if allowed { burst.saturating_sub(1) } else { 0 },
            reset_after: Duration::from_secs(1),
            retry_after: if allowed {
                None
            } else {
                Some(Duration::from_secs(1))
            },
        };

        let mut conn = match self.get_conn().await {
            Ok(c) => c,
            Err(err) => {
                warn!(error = %err, "redis rate limiter connection failed");
                return fallback(self.fail_open);
            }
        };

        let res: Result<Vec<i64>, redis::RedisError> = redis::cmd("EVAL")
            .arg(REDIS_GCRA_LUA)
            .arg(1)
            .arg(&full_key)
            .arg(rps.max(0.0001))
            .arg(burst.max(1))
            .query_async(&mut conn)
            .await;

        match res {
            Ok(vals) if vals.len() == 4 => {
                let allowed = vals[0] == 1;
                let remaining = vals[1].max(0) as u32;
                let reset_after = Duration::from_millis(vals[2].max(0) as u64);
                let retry_after = if allowed {
                    None
                } else {
                    Some(Duration::from_millis(vals[3].max(1) as u64))
                };
                RateLimitDecision {
                    allowed,
                    limit: burst.max(1),
                    remaining,
                    reset_after,
                    retry_after,
                }
            }
            Ok(_) => fallback(self.fail_open),
            Err(err) => {
                warn!(error = %err, "redis rate limiter script failed");
                *self.conn.lock().await = None;
                fallback(self.fail_open)
            }
        }
    }
}
