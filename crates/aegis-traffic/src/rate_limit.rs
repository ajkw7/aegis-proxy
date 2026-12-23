use async_trait::async_trait;
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, watch};
use tokio::time::timeout;
use tracing::{info, warn};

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

const DEFAULT_MAX_KEYS: usize = 100_000;
/// Longer keys are stored as a digest, because keys can contain client-chosen header values.
const MAX_KEY_BYTES: usize = 256;
const IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const FULL_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

fn stored_key(key: &str) -> String {
    if key.len() > MAX_KEY_BYTES {
        format!("sha256:{:x}", Sha256::digest(key.as_bytes()))
    } else {
        key.to_string()
    }
}

/// Bucket shared by all unknown keys with the same limit while a limiter is full.
fn overflow_key(rps: f64, burst: u32) -> String {
    format!("\0overflow:{rps}:{burst}")
}

/// Exact Generic Cell Rate Algorithm (GCRA) local limiter.
///
/// Keys whose bucket has fully refilled are dropped. While `max_keys` keys are still
/// busy, unknown keys share one bucket per limit, so sending ever new keys neither
/// grows memory nor grants more than one extra client's worth of requests.
pub struct LocalGcraLimiter {
    buckets: DashMap<String, Mutex<Instant>>,
    max_keys: usize,
    last_sweep: Mutex<Instant>,
}

impl Default for LocalGcraLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalGcraLimiter {
    pub fn new() -> Self {
        Self::with_max_keys(DEFAULT_MAX_KEYS)
    }

    pub fn with_max_keys(max_keys: usize) -> Self {
        Self {
            buckets: DashMap::new(),
            max_keys,
            last_sweep: Mutex::new(Instant::now()),
        }
    }

    pub fn key_count(&self) -> usize {
        self.buckets.len()
    }

    /// Drops refilled buckets, which behave exactly like missing ones.
    fn sweep_idle(&self, now: Instant) {
        let interval = if self.buckets.len() >= self.max_keys {
            FULL_SWEEP_INTERVAL
        } else {
            IDLE_SWEEP_INTERVAL
        };
        {
            let Some(mut last) = self.last_sweep.try_lock() else {
                return;
            };
            if now.saturating_duration_since(*last) < interval {
                return;
            }
            *last = now;
        }
        self.buckets.retain(|_, tat| *tat.get_mut() > now);
    }

    pub fn check_sync(&self, key: &str, rps: f64, burst: u32) -> RateLimitDecision {
        let now = Instant::now();
        let emission = Duration::from_secs_f64(1.0 / rps.max(0.0001));
        let burst = burst.max(1);
        let tau = emission.saturating_mul(burst.saturating_sub(1));

        self.sweep_idle(now);
        let mut key = stored_key(key);
        if self.buckets.len() >= self.max_keys && !self.buckets.contains_key(&key) {
            key = overflow_key(rps, burst);
        }

        let entry = self.buckets.entry(key).or_insert_with(|| Mutex::new(now));
        let mut tat = entry.lock();
        let mut base_tat = (*tat).max(now);
        // Only a limit lowered or raised by a reload can leave a later time than this.
        if let Some(latest) = now.checked_add(emission.saturating_mul(burst)) {
            base_tat = base_tat.min(latest);
        }
        *tat = base_tat;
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

/// How far the windows of a peer may be from this node's clock.
const MAX_PEER_CLOCK_SKEW_MS: u64 = 2_000;
/// Node IDs counted per key; those of further nodes are ignored.
const MAX_PEERS_PER_KEY: usize = 256;

/// Shortest window; smaller configured values are raised to it.
const MIN_WINDOW_MS: u64 = 50;

/// How long the counts of a key that only peers have seen are kept at most.
const MAX_UNSEEN_KEY_AGE: Duration = Duration::from_secs(600);
/// Counts of different windows kept for such a key; older ones are added up.
const MAX_UNSEEN_COUNTS: usize = 16;

/// What one node has counted for a key, in its two latest windows. The older one is kept
/// because the last requests of a window are usually reported after its end.
#[derive(Debug, Clone, Copy, Default)]
struct NodeCounts {
    /// Window and count, latest first. A count of zero means unused.
    windows: [(u64, u64); 2],
}

impl NodeCounts {
    fn latest(&self) -> u64 {
        self.windows[0].0
    }

    /// Raises the count of a window, which never goes down, and returns by how much.
    fn raise_to(&mut self, window_id: u64, count: u64) -> u64 {
        if count == 0 {
            return 0;
        }
        if self.windows[0].1 == 0 {
            self.windows[0].0 = window_id;
        }
        if window_id > self.windows[0].0 {
            self.windows[1] = self.windows[0];
            self.windows[0] = (window_id, 0);
        } else if window_id < self.windows[0].0 && window_id > self.windows[1].0 {
            self.windows[1] = (window_id, 0);
        }
        match self.windows.iter_mut().find(|w| w.0 == window_id) {
            Some(slot) => {
                let added = count.saturating_sub(slot.1);
                slot.1 += added;
                added
            }
            None => 0,
        }
    }

    fn add_one(&mut self, window_id: u64) {
        // After a step back of the clock, counting goes on in the later window.
        let window_id = window_id.max(self.latest());
        let count = match self.windows[0] {
            (id, count) if id == window_id => count,
            _ => 0,
        };
        self.raise_to(window_id, count.saturating_add(1));
    }
}

/// How full the bucket of a key is, over all nodes.
enum Level {
    /// Only peers have reported this key, whose limit is therefore not known yet: when
    /// they did, and how many requests.
    Unseen(Vec<(Instant, u64)>),
    Seen {
        rps: f64,
        burst: u32,
        /// Requests that have not drained yet, at `rps`. More than `burst` if several
        /// nodes admitted requests before they heard of each other.
        used: f64,
        at: Instant,
    },
}

struct PeerBucketState {
    local: NodeCounts,
    peers: HashMap<String, NodeCounts>,
    level: Level,
    dirty: bool,
}

impl PeerBucketState {
    fn new() -> Mutex<Self> {
        Mutex::new(Self {
            local: NodeCounts::default(),
            peers: HashMap::new(),
            level: Level::Unseen(Vec::new()),
            dirty: false,
        })
    }

    /// Most requests that can be waiting to drain: what every node may admit within a
    /// window without hearing of the others. A wrong count cannot block a key for longer.
    fn max_used(&self, rps: f64, burst: u32, window: Duration) -> f64 {
        (f64::from(burst) + rps * window.as_secs_f64()) * (self.peers.len() + 1) as f64
    }

    /// Accounts for requests that peers have admitted.
    fn add_reported(&mut self, count: u64, now: Instant, window: Duration) {
        let max_used = match self.level {
            Level::Seen { rps, burst, .. } => self.max_used(rps, burst, window),
            Level::Unseen(_) => 0.0,
        };
        match &mut self.level {
            Level::Seen { rps, used, at, .. } => {
                *used = (drained(*used, *rps, *at, now) + count as f64).min(max_used);
                *at = now;
            }
            Level::Unseen(counts) => {
                match counts.last_mut() {
                    Some((at, sum)) if now.saturating_duration_since(*at) < window => {
                        *sum = sum.saturating_add(count);
                    }
                    _ => counts.push((now, count)),
                }
                if counts.len() > MAX_UNSEEN_COUNTS {
                    let (_, oldest) = counts.remove(0);
                    counts[0].1 = counts[0].1.saturating_add(oldest);
                }
            }
        }
    }

    /// The number of requests that have not drained by `now`, under the given limit.
    fn used(&mut self, rps: f64, burst: u32, now: Instant, window: Duration) -> f64 {
        let max_used = self.max_used(rps, burst, window);
        let used = match &self.level {
            Level::Unseen(counts) => {
                let mut state = (0.0, now);
                for (at, count) in counts {
                    let used = drained(state.0, rps, state.1, *at) + *count as f64;
                    state = (used.min(max_used), *at);
                }
                drained(state.0, rps, state.1, now)
            }
            Level::Seen {
                rps: old_rps,
                burst: old_burst,
                used,
                at,
            } => {
                let used = drained(*used, *old_rps, *at, now);
                // After a reload that changed the limit, a key used up under the old one
                // waits no longer than one used up under the new one.
                if (*old_rps, *old_burst) == (rps, burst) {
                    used
                } else {
                    used.min(f64::from(burst))
                }
            }
        };
        self.level = Level::Seen {
            rps,
            burst,
            used,
            at: now,
        };
        used
    }

    /// Whether this state makes no difference any more. Counts that may be reported
    /// again are kept, or they would be added a second time.
    fn is_spent(&self, now: Instant, window_id: u64, max_skew: u64, unseen_age: Duration) -> bool {
        let drained = match &self.level {
            Level::Unseen(counts) => counts
                .last()
                .is_none_or(|(at, _)| now.saturating_duration_since(*at) >= unseen_age),
            Level::Seen { rps, used, at, .. } => drained(*used, *rps, *at, now) <= 0.0,
        };
        drained
            && self.local.latest().saturating_add(1) < window_id
            && self
                .peers
                .values()
                .all(|p| p.latest().saturating_add(max_skew) < window_id)
    }
}

fn drained(used: f64, rps: f64, since: Instant, now: Instant) -> f64 {
    (used - now.saturating_duration_since(since).as_secs_f64() * rps).max(0.0)
}

/// Tiny rates give times that a `Duration` cannot hold.
fn seconds(secs: f64) -> Duration {
    Duration::try_from_secs_f64(secs).unwrap_or(Duration::from_secs(u64::from(u32::MAX)))
}

/// Built-in distributed CRDT G-Counter rate limiter with peer-to-peer HTTP sync.
/// Each node maintains monotonic per-window counts and exchanges snapshots eagerly
/// on increments as well as on a periodic background interval.
///
/// The windows only number the counts, so that each request is added once however often
/// it is reported. What limits the requests is a bucket per key that the requests of all
/// nodes fill and that drains at the configured rate. Nodes can admit too much until they
/// hear of each other, which is made up for afterwards.
///
/// While `max_keys` keys are in use, unknown local keys share one bucket per limit and
/// unknown keys from peers are ignored.
pub struct PeerSyncLimiter {
    /// Read-locked while counts are exported or merged, so that they always go with
    /// the ID they were counted under.
    node_id: RwLock<String>,
    window_ms: u64,
    buckets: DashMap<String, Mutex<PeerBucketState>>,
    max_keys: usize,
    last_full_sweep: Mutex<Option<Instant>>,
    /// The longest time in milliseconds that a full bucket takes to drain under the
    /// limits seen so far.
    longest_drain_ms: AtomicU64,
    notify: Arc<Notify>,
}

impl PeerSyncLimiter {
    pub fn new(node_id: String, window_ms: u64) -> Self {
        Self::with_max_keys(node_id, window_ms, DEFAULT_MAX_KEYS)
    }

    pub fn with_max_keys(node_id: String, window_ms: u64, max_keys: usize) -> Self {
        Self {
            node_id: RwLock::new(node_id),
            window_ms: window_ms.max(MIN_WINDOW_MS),
            buckets: DashMap::new(),
            max_keys,
            last_full_sweep: Mutex::new(None),
            longest_drain_ms: AtomicU64::new(0),
            notify: Arc::new(Notify::new()),
        }
    }

    pub fn node_id(&self) -> String {
        self.node_id.read().clone()
    }

    /// Whether counts of this limiter can go on under a configured `window_ms`.
    pub fn has_window(&self, window_ms: u64) -> bool {
        self.window_ms == window_ms.max(MIN_WINDOW_MS)
    }

    /// Counts under a new ID from now on. Peers keep what they were told under the old
    /// ID, so this node treats it as the count of a peer too instead of repeating it.
    pub fn set_node_id(&self, new_id: &str) {
        let mut node_id = self.node_id.write();
        if *node_id == new_id {
            return;
        }
        let (old_key, new_key) = (stored_key(&node_id), stored_key(new_id));
        for mut item in self.buckets.iter_mut() {
            let st = item.value_mut().get_mut();
            // Not empty if this node had the new ID before, within the same window.
            let resumed = st.peers.remove(&new_key).unwrap_or_default();
            let counted = std::mem::replace(&mut st.local, resumed);
            if counted.windows[0].1 > 0 {
                st.peers.insert(old_key.clone(), counted);
            }
            st.dirty = false;
        }
        *node_id = new_id.to_string();
    }

    pub fn key_count(&self) -> usize {
        self.buckets.len()
    }

    fn window(&self) -> Duration {
        Duration::from_millis(self.window_ms)
    }

    /// `MAX_PEER_CLOCK_SKEW_MS` in windows.
    fn max_skew(&self) -> u64 {
        MAX_PEER_CLOCK_SKEW_MS.div_ceil(self.window_ms)
    }

    /// Whether `key` may get a bucket. When full, first drops those that have drained,
    /// which behave exactly like missing ones, and those that only peers have used.
    fn has_room_for(&self, key: &str, window_id: u64) -> bool {
        if self.buckets.len() < self.max_keys || self.buckets.contains_key(key) {
            return true;
        }
        {
            let Some(mut last) = self.last_full_sweep.try_lock() else {
                return false;
            };
            if last.is_some_and(|t| t.elapsed() < FULL_SWEEP_INTERVAL) {
                return false;
            }
            *last = Some(Instant::now());
        }
        self.drop_spent(window_id, Duration::ZERO);
        self.buckets.len() < self.max_keys
    }

    fn drop_spent(&self, window_id: u64, unseen_age: Duration) {
        let (now, max_skew) = (Instant::now(), self.max_skew());
        self.buckets
            .retain(|_, st| !st.get_mut().is_spent(now, window_id, max_skew, unseen_age));
    }

    pub fn notify_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.notify)
    }

    fn current_window(&self) -> u64 {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        now_ms / self.window_ms
    }

    pub fn check_sync(&self, key: &str, rps: f64, burst: u32) -> RateLimitDecision {
        let window_id = self.current_window();
        let burst = burst.max(1);
        let limit = f64::from(burst);

        let mut key = stored_key(key);
        if !self.has_room_for(&key, window_id) {
            key = overflow_key(rps, burst);
        }
        let drain_ms = seconds(limit / rps).as_millis() as u64;
        self.longest_drain_ms.fetch_max(drain_ms, Ordering::Relaxed);
        let entry = self.buckets.entry(key).or_insert_with(PeerBucketState::new);
        let mut st = entry.lock();
        let now = Instant::now();
        let used = st.used(rps, burst, now, self.window());

        // The tolerance is for rounding, or a key would wait for a moment too long.
        if used + 1.0 > limit + 1e-6 {
            return RateLimitDecision {
                allowed: false,
                limit: burst,
                remaining: 0,
                reset_after: seconds(used / rps),
                retry_after: Some(
                    seconds((used + 1.0 - limit) / rps).max(Duration::from_millis(1)),
                ),
            };
        }

        let used = used + 1.0;
        st.level = Level::Seen {
            rps,
            burst,
            used,
            at: now,
        };
        st.local.add_one(window_id);
        st.dirty = true;
        drop(st);
        self.notify.notify_one();

        RateLimitDecision {
            allowed: true,
            limit: burst,
            remaining: (limit - used + 1e-6).floor().max(0.0) as u32,
            reset_after: seconds(used / rps),
            retry_after: None,
        }
    }

    /// The entries of a key for peers. Nodes of older versions ignore those of past windows.
    fn entries<'a>(
        &self,
        key: &'a str,
        st: &PeerBucketState,
        window_id: u64,
    ) -> impl Iterator<Item = RateLimitSyncEntry> + use<'a> {
        let oldest = window_id.saturating_sub(self.max_skew());
        let windows = st.local.windows.into_iter();
        windows
            .filter(move |(id, count)| *count > 0 && *id >= oldest)
            .map(move |(window_id, count)| RateLimitSyncEntry {
                key: key.to_string(),
                window_id,
                count,
            })
    }

    /// Exports the counts that have changed for broadcast to peer proxy nodes.
    pub fn export_dirty_payload(&self) -> Option<RateLimitSyncPayload> {
        self.export(|st| std::mem::take(&mut st.dirty))
    }

    /// Exports all active counts for periodic anti-entropy sync.
    pub fn export_full_payload(&self) -> Option<RateLimitSyncPayload> {
        self.export(|_| true)
    }

    fn export(
        &self,
        wanted: impl Fn(&mut PeerBucketState) -> bool,
    ) -> Option<RateLimitSyncPayload> {
        let node_id = self.node_id.read();
        let window_id = self.current_window();
        let mut entries = Vec::new();
        for item in self.buckets.iter() {
            let mut st = item.value().lock();
            if wanted(&mut st) {
                entries.extend(self.entries(item.key(), &st, window_id));
            }
        }
        if entries.is_empty() {
            None
        } else {
            Some(RateLimitSyncPayload {
                node_id: node_id.clone(),
                entries,
            })
        }
    }

    /// Idempotent CRDT G-Counter merge of peer window counts.
    pub fn merge_payload(&self, payload: &RateLimitSyncPayload) {
        let node_id = self.node_id.read();
        if payload.node_id == *node_id {
            return;
        }
        let peer_id = stored_key(&payload.node_id);
        let current = self.current_window();
        let max_skew = self.max_skew();
        for e in &payload.entries {
            // A far-future window would hide all later counts of this peer; one that is
            // long past says nothing about the present.
            if e.count == 0 || e.window_id.abs_diff(current) > max_skew {
                continue;
            }
            let key = stored_key(&e.key);
            if !self.has_room_for(&key, current) {
                continue;
            }
            let entry = self.buckets.entry(key).or_insert_with(PeerBucketState::new);
            let mut st = entry.lock();
            if st.peers.len() >= MAX_PEERS_PER_KEY && !st.peers.contains_key(&peer_id) {
                st.peers
                    .retain(|_, p| p.latest().saturating_add(max_skew) >= current);
                if st.peers.len() >= MAX_PEERS_PER_KEY {
                    continue;
                }
            }
            let added = st
                .peers
                .entry(peer_id.clone())
                .or_default()
                .raise_to(e.window_id, e.count);
            if added > 0 {
                st.add_reported(added, Instant::now(), self.window());
            }
        }
    }

    /// Drops keys that are no longer in use, to bound memory growth under
    /// high-cardinality keys.
    pub fn gc_expired(&self) {
        // Peers follow the same limits, so after this time their requests have drained.
        let unseen_age = match self.longest_drain_ms.load(Ordering::Relaxed) {
            0 => MAX_UNSEEN_KEY_AGE,
            ms => Duration::from_millis(ms).min(MAX_UNSEEN_KEY_AGE),
        };
        self.drop_spent(self.current_window(), unseen_age);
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

pub(crate) const REDIS_GCRA_LUA: &str = r#"
local key = KEYS[1]
local rate = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])

local t = redis.call('TIME')
local now_ms = tonumber(t[1]) * 1000 + tonumber(t[2]) / 1000

local emission_ms = 1000.0 / rate
local tau_ms = emission_ms * math.max(burst - 1, 0)

local tat = tonumber(redis.call('GET', key)) or now_ms
if tat < now_ms then
    tat = now_ms
end
-- Only a limit lowered or raised by a reload can leave a later time than this.
local latest = now_ms + emission_ms * burst
if tat > latest then
    tat = latest
    -- Stored although the request is refused, or the cap would move on with the clock.
    redis.call('SET', key, string.format('%.6f', tat), 'PX', math.ceil(tat - now_ms + 1000))
end

local allow_at = tat - tau_ms
if now_ms < allow_at then
    local retry_ms = math.ceil(allow_at - now_ms)
    local reset_ms = math.ceil(tat - now_ms)
    return {0, 0, reset_ms, retry_ms}
end

local new_tat = tat + emission_ms
local ttl_ms = math.max(math.ceil(new_tat - now_ms + 1000), 1000)
-- Rounding to whole milliseconds here would add up over requests and lower the rate;
-- tostring() keeps only 14 digits.
redis.call('SET', key, string.format('%.6f', new_tat), 'PX', ttl_ms)

local reset_ms = math.ceil(new_tat - now_ms)
local used = (new_tat - now_ms) / emission_ms
local remaining = math.max(math.floor(burst - used), 0)
return {1, remaining, reset_ms, 0}
"#;

/// Longest wait for a new connection to Redis, including its first exchange.
const REDIS_CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
/// Longest wait for the answer to a single check.
const REDIS_COMMAND_TIMEOUT: Duration = Duration::from_millis(250);
/// How long Redis is left alone after it could not be reached.
const REDIS_RETRY_AFTER: Duration = Duration::from_secs(1);

type RedisConnection = redis::aio::MultiplexedConnection;
type ConnectAttempt = watch::Receiver<Option<Result<RedisConnection, String>>>;

#[derive(Default)]
struct RedisState {
    /// The connection in use, or being made, and its number.
    attempt: Option<(u64, ConnectAttempt)>,
    attempts: u64,
    /// Set when Redis could not be reached, until a check succeeds again.
    down: Option<RedisOutage>,
}

struct RedisOutage {
    retry_at: Instant,
    /// One request is finding out whether Redis is back; the others do not wait for it.
    trying: bool,
}

/// Lets another request try if this one is given up before it has an answer.
struct RedisTrial<'a>(&'a Mutex<RedisState>);

impl Drop for RedisTrial<'_> {
    fn drop(&mut self) {
        if let Some(outage) = &mut self.0.lock().down {
            outage.trying = false;
        }
    }
}

/// Redis-backed distributed GCRA rate limiter using atomic server-side Lua + `TIME`.
///
/// While Redis cannot be reached, `fail_open` decides, and only one request at a time
/// waits to find out whether it is back.
pub struct RedisRateLimiter {
    client: redis::Client,
    state: Mutex<RedisState>,
    key_prefix: String,
    fail_open: bool,
}

impl RedisRateLimiter {
    pub fn new(url: &str, key_prefix: String, fail_open: bool) -> Result<Self, redis::RedisError> {
        Ok(Self {
            client: redis::Client::open(url)?,
            state: Mutex::new(RedisState::default()),
            key_prefix,
            fail_open,
        })
    }

    /// The current connection attempt, which all waiting requests share. Made by a task
    /// of its own, so that it neither needs a lock nor ends with the request.
    fn attempt(&self, state: &mut RedisState) -> (u64, ConnectAttempt) {
        if let Some((id, attempt)) = &state.attempt {
            return (*id, attempt.clone());
        }
        let (tx, rx) = watch::channel(None);
        let client = self.client.clone();
        tokio::spawn(async move {
            let connect = client.get_multiplexed_async_connection();
            let result = match timeout(REDIS_CONNECT_TIMEOUT, connect).await {
                Ok(res) => res.map_err(|e| e.to_string()),
                Err(_) => Err("connecting timed out".to_string()),
            };
            let _ = tx.send(Some(result));
        });
        state.attempts += 1;
        state.attempt = Some((state.attempts, rx.clone()));
        (state.attempts, rx)
    }

    /// Stops using a connection, unless a newer one has replaced it already.
    fn forget(&self, state: &mut RedisState, id: u64) -> bool {
        let current = state.attempt.as_ref().is_some_and(|(cur, _)| *cur == id);
        if current {
            state.attempt = None;
        }
        current
    }

    fn unreachable(&self, id: u64, error: &str) {
        let mut state = self.state.lock();
        if !self.forget(&mut state, id) {
            return;
        }
        // The first failure is logged, not every attempt to end the outage.
        if state.down.is_none() {
            warn!(%error, fail_open = self.fail_open, "redis rate limiter is not reachable");
        }
        state.down = Some(RedisOutage {
            retry_at: Instant::now() + REDIS_RETRY_AFTER,
            trying: false,
        });
    }

    /// The four numbers that the script returns, or `None` if `fail_open` has to decide.
    async fn run_script(&self, key: &str, rps: f64, burst: u32) -> Option<Vec<i64>> {
        let (id, mut attempt, _trial) = {
            let mut state = self.state.lock();
            let trial = match &mut state.down {
                Some(outage) if outage.trying || Instant::now() < outage.retry_at => return None,
                Some(outage) => {
                    outage.trying = true;
                    Some(RedisTrial(&self.state))
                }
                None => None,
            };
            let (id, attempt) = self.attempt(&mut state);
            (id, attempt, trial)
        };

        let connected = match attempt.wait_for(Option::is_some).await {
            Ok(result) => (*result).clone(),
            Err(_) => None,
        };
        let mut conn = match connected {
            Some(Ok(conn)) => conn,
            Some(Err(err)) => {
                self.unreachable(id, &err);
                return None;
            }
            None => {
                self.unreachable(id, "connecting was given up");
                return None;
            }
        };

        let mut cmd = redis::cmd("EVAL");
        cmd.arg(REDIS_GCRA_LUA)
            .arg(1)
            .arg(key)
            .arg(rps.max(0.0001))
            .arg(burst.max(1));
        let answer = timeout(
            REDIS_COMMAND_TIMEOUT,
            cmd.query_async::<Vec<i64>>(&mut conn),
        );
        match answer.await {
            Ok(Ok(values)) => {
                if self.state.lock().down.take().is_some() {
                    info!("redis rate limiter is reachable again");
                }
                Some(values)
            }
            Ok(Err(err)) if err.is_io_error() || err.is_connection_dropped() => {
                self.unreachable(id, &err.to_string());
                None
            }
            // Redis answered, so other requests need not be kept from it.
            Ok(Err(err)) => {
                warn!(error = %err, "redis rate limiter script failed");
                let mut state = self.state.lock();
                self.forget(&mut state, id);
                state.down = None;
                None
            }
            Err(_) => {
                self.unreachable(id, "no answer in time");
                None
            }
        }
    }
}

#[async_trait]
impl RateLimiter for RedisRateLimiter {
    async fn check(&self, key: &str, rps: f64, burst: u32) -> RateLimitDecision {
        let full_key = format!("{}{}", self.key_prefix, key);
        match self.run_script(&full_key, rps, burst).await.as_deref() {
            Some(&[allowed, remaining, reset_ms, retry_ms]) => {
                let allowed = allowed == 1;
                RateLimitDecision {
                    allowed,
                    limit: burst.max(1),
                    remaining: remaining.max(0) as u32,
                    reset_after: Duration::from_millis(reset_ms.max(0) as u64),
                    retry_after: (!allowed).then(|| Duration::from_millis(retry_ms.max(1) as u64)),
                }
            }
            _ => RateLimitDecision {
                allowed: self.fail_open,
                limit: burst.max(1),
                remaining: if self.fail_open {
                    burst.saturating_sub(1)
                } else {
                    0
                },
                reset_after: Duration::from_secs(1),
                retry_after: (!self.fail_open).then_some(Duration::from_secs(1)),
            },
        }
    }
}
