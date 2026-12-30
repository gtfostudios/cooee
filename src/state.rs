//! Sharded, cache-line-aligned state, lock-free presence tracking, and hardware-accelerated auth.
//!
//! Ownership: shared `AppState` across HTTP, WebSocket, SSE, and async FCM tasks.
//! Invariant: `#![forbid(unsafe_code)]`; no lock is ever held across an `.await` except the
//! intentional single-flight `oauth_cache` `tokio::sync::Mutex`.

use crate::{
    config::{ReloadableConfig, RuntimeConfig},
    metrics::AtomicLog2Histogram,
    ratelimit::{IpConnTracker, ShardedGcraLimiter},
};
use axum::{extract::ws::Utf8Bytes, http::HeaderMap};
use cooee_sandbox::SandboxStatus;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use ring::hmac;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    hash::{BuildHasher, Hash, Hasher},
    ops::{Deref, DerefMut},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, RwLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::{broadcast, Mutex};

const OAUTH_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const FCM_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";

/// Number of cache-line-padded shards for `ChannelHub` and `PresenceStore` (must be power of 2).
const SHARD_COUNT: usize = 16;
const SHARD_MASK: usize = SHARD_COUNT - 1;

/// Broadcast ring buffer depth per channel.
const CHANNEL_CAPACITY: usize = 128;

/// Bit 63 marks `is_active` in `ConnPresenceSlot::packed_state`; bits 0..63 store `last_active_ms`.
const ACTIVE_BIT: u64 = 1u64 << 63;
const TIME_MASK: u64 = !ACTIVE_BIT;

/// 64-byte cache-line alignment wrapper to prevent false sharing between CPU cores.
#[repr(align(64))]
#[derive(Debug)]
pub struct Aligned64<T>(pub T);

impl<T> Aligned64<T> {
    #[inline]
    pub const fn new(val: T) -> Self {
        Self(val)
    }
}

impl<T> Deref for Aligned64<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for Aligned64<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// Fast non-cryptographic hasher for internal/authenticated map keys (`ChannelKey`, `i64` user IDs).
/// Avoids SipHash overhead on every lookup without any `unsafe` code.
#[derive(Clone, Copy, Default)]
pub struct FastBuildHasher;

pub struct FastHasher {
    state: u64,
}

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher {
            state: 0x9e37_79b9_7f4a_7c15,
        }
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.state;
        let (chunks, rem) = bytes.as_chunks::<8>();
        for chunk in chunks {
            let v = u64::from_ne_bytes(*chunk);
            h = (h ^ v).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(27);
        }
        for &b in rem {
            h = (h ^ u64::from(b)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
        self.state = h;
    }

    #[inline]
    fn write_i64(&mut self, i: i64) {
        self.write_u64(i as u64);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.state = (self.state ^ i)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .rotate_left(27);
    }
}

#[inline]
fn shard_index_u64(v: u64) -> usize {
    let mixed = v.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    ((mixed >> 60) as usize) & SHARD_MASK
}

/// Typed channel key avoiding heap allocations for the 99.9% `"global"` and `"user_<id>"` paths.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ChannelKey {
    Global,
    User(i64),
    Named(Box<str>),
}

impl ChannelKey {
    /// Parses a wire channel name without allocating for `"global"` or valid `"user_<id>"`.
    #[inline]
    pub fn parse(raw: &str) -> Self {
        if raw == "global" {
            return Self::Global;
        }
        if let Some(rest) = raw.strip_prefix("user_") {
            if let Ok(uid) = rest.parse::<i64>() {
                if uid > 0 {
                    // Reject leading zeros/plus signs that don't round-trip cleanly.
                    let mut buf = itoa::Buffer::new();
                    if buf.format(uid) == rest {
                        return Self::User(uid);
                    }
                }
            }
        }
        Self::Named(raw.into())
    }

    #[inline]
    fn shard(&self) -> usize {
        match self {
            Self::Global => 0,
            Self::User(uid) => shard_index_u64(*uid as u64),
            Self::Named(name) => {
                ((FastBuildHasher.hash_one(name.as_bytes()) >> 60) as usize) & SHARD_MASK
            }
        }
    }
}

/// Zero-copy broadcast frame shared across all WebSocket and SSE subscribers.
/// `Utf8Bytes` wraps ref-counted `bytes::Bytes`, making 1-to-N WS fan-out O(1) with 0 copies.
#[derive(Clone)]
pub struct BroadcastItem {
    pub event: Arc<str>,
    pub payload: Utf8Bytes,
}

type ChannelShard = RwLock<HashMap<ChannelKey, broadcast::Sender<BroadcastItem>, FastBuildHasher>>;

/// 16-shard cache-line-aligned channel registry using synchronous `RwLock`s (never held across `.await`).
pub struct ChannelHub {
    shards: [Aligned64<ChannelShard>; SHARD_COUNT],
}

impl ChannelHub {
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| {
                Aligned64::new(RwLock::new(HashMap::with_hasher(FastBuildHasher)))
            }),
        }
    }

    /// Returns an existing channel sender or creates a new broadcast ring buffer.
    pub fn sender(&self, key: &ChannelKey) -> broadcast::Sender<BroadcastItem> {
        let shard = &self.shards[key.shard()];
        if let Ok(map) = shard.read() {
            if let Some(tx) = map.get(key) {
                return tx.clone();
            }
        }
        let mut map = shard.write().unwrap_or_else(|e| e.into_inner());
        map.entry(key.clone())
            .or_insert_with(|| broadcast::channel(CHANNEL_CAPACITY).0)
            .clone()
    }

    /// Looks up an existing channel sender without creating one.
    #[inline]
    pub fn existing_sender(&self, key: &ChannelKey) -> Option<broadcast::Sender<BroadcastItem>> {
        let shard = &self.shards[key.shard()];
        let map = shard.read().unwrap_or_else(|e| e.into_inner());
        map.get(key).cloned()
    }

    /// Removes a channel synchronously when its last subscriber disconnects.
    pub fn prune_if_empty(&self, key: &ChannelKey) {
        let shard = &self.shards[key.shard()];
        // Fast path: skip write lock if another subscriber is still attached.
        {
            let map = shard.read().unwrap_or_else(|e| e.into_inner());
            match map.get(key) {
                Some(tx) if tx.receiver_count() > 0 => return,
                None => return,
                _ => {}
            }
        }
        let mut map = shard.write().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = map.get(key) {
            if tx.receiver_count() == 0 {
                map.remove(key);
            }
        }
    }

    /// Total number of active channels across all shards.
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.read().unwrap_or_else(|e| e.into_inner()).len())
            .sum()
    }
}

/// Max byte length accepted for a custom client surface tag (`[a-z0-9_-]`).
const MAX_CUSTOM_SURFACE_LEN: usize = 24;

/// Client surface tag: zero heap allocation for common clients, bounded sanitized `Custom`
/// (`[a-z0-9_-]`, max 24 chars) for arbitrary integrations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Surface {
    Unknown,
    Web,
    Android,
    Ios,
    Desktop,
    Cli,
    Custom(Box<str>),
}

impl Surface {
    #[inline]
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unknown") {
            return Self::Unknown;
        }
        if trimmed.eq_ignore_ascii_case("web") {
            return Self::Web;
        }
        if trimmed.eq_ignore_ascii_case("android") {
            return Self::Android;
        }
        if trimmed.eq_ignore_ascii_case("ios") {
            return Self::Ios;
        }
        if trimmed.eq_ignore_ascii_case("desktop") {
            return Self::Desktop;
        }
        if trimmed.eq_ignore_ascii_case("cli") {
            return Self::Cli;
        }
        if trimmed.len() <= MAX_CUSTOM_SURFACE_LEN
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Self::Custom(trimmed.to_ascii_lowercase().into_boxed_str());
        }
        Self::Unknown
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Unknown => "unknown",
            Self::Web => "web",
            Self::Android => "android",
            Self::Ios => "ios",
            Self::Desktop => "desktop",
            Self::Cli => "cli",
            Self::Custom(s) => s,
        }
    }
}

/// Per-connection presence slot with lock-free atomic activity tracking.
pub struct ConnPresenceSlot {
    pub conn_id: u64,
    pub surface: Surface,
    pub connected_at_ms: u64,
    /// Bit 63 = `is_active`, bits 0..63 = `last_active_ms` (relative to `AppState::started_at`).
    packed_state: AtomicU64,
}

impl ConnPresenceSlot {
    #[inline]
    pub fn new(conn_id: u64, surface: Surface, now_ms: u64) -> Self {
        let packed = ACTIVE_BIT | (now_ms & TIME_MASK);
        Self {
            conn_id,
            surface,
            connected_at_ms: now_ms,
            packed_state: AtomicU64::new(packed),
        }
    }

    /// Lock-free single-writer update for `"ping"` (with optional `active`) and `"presence"` frames.
    /// Semantics match legacy behavior:
    /// - `Some(true)`: sets `is_active = true` and refreshes `last_active_ms = now_ms`.
    /// - `Some(false)`: clears `is_active = false`, preserving `last_active_ms`.
    /// - `None`: preserves `is_active`, refreshes `last_active_ms = now_ms`.
    ///
    /// Single-writer invariant: only the owning WebSocket task mutates this slot.
    #[inline]
    pub fn update_activity(&self, active: Option<bool>, now_ms: u64) {
        let clamped = now_ms & TIME_MASK;
        match active {
            Some(true) => {
                self.packed_state
                    .store(ACTIVE_BIT | clamped, Ordering::Relaxed);
            }
            Some(false) => {
                let cur = self.packed_state.load(Ordering::Relaxed);
                self.packed_state.store(cur & TIME_MASK, Ordering::Relaxed);
            }
            None => {
                let cur = self.packed_state.load(Ordering::Relaxed);
                self.packed_state
                    .store((cur & ACTIVE_BIT) | clamped, Ordering::Relaxed);
            }
        }
    }

    #[inline]
    pub fn load_state(&self) -> (bool, u64) {
        let v = self.packed_state.load(Ordering::Relaxed);
        ((v & ACTIVE_BIT) != 0, v & TIME_MASK)
    }
}

/// Per-surface aggregated presence stats for a single user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfacePresence {
    pub surface: Surface,
    pub online: bool,
    pub active: bool,
    pub online_secs: u64,
    pub connections: usize,
}

/// Aggregated presence view for a single `user_id` (legacy top-level fields + generic `surfaces`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceSnapshot {
    pub web_online: bool,
    pub web_active: bool,
    pub web_online_secs: u64,
    pub android_online: bool,
    pub active_connections: usize,
    pub surfaces: Vec<SurfacePresence>,
}

type PresenceShard = RwLock<HashMap<i64, Vec<Arc<ConnPresenceSlot>>, FastBuildHasher>>;

/// 16-shard, `user_id`-indexed presence store: O(user_conns) lookups instead of O(total_conns) scans.
pub struct PresenceStore {
    shards: [Aligned64<PresenceShard>; SHARD_COUNT],
}

impl PresenceStore {
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| {
                Aligned64::new(RwLock::new(HashMap::with_hasher(FastBuildHasher)))
            }),
        }
    }

    pub fn insert(&self, user_id: i64, slot: Arc<ConnPresenceSlot>) {
        let shard = &self.shards[shard_index_u64(user_id as u64)];
        let mut map = shard.write().unwrap_or_else(|e| e.into_inner());
        map.entry(user_id).or_default().push(slot);
    }

    pub fn remove(&self, user_id: i64, conn_id: u64) {
        let shard = &self.shards[shard_index_u64(user_id as u64)];
        let mut map = shard.write().unwrap_or_else(|e| e.into_inner());
        if let Some(list) = map.get_mut(&user_id) {
            if let Some(pos) = list.iter().position(|s| s.conn_id == conn_id) {
                list.swap_remove(pos);
            }
            if list.is_empty() {
                map.remove(&user_id);
            }
        }
    }

    pub fn snapshot(&self, user_id: i64, now_ms: u64) -> PresenceSnapshot {
        let shard = &self.shards[shard_index_u64(user_id as u64)];
        let map = shard.read().unwrap_or_else(|e| e.into_inner());
        let Some(list) = map.get(&user_id) else {
            return PresenceSnapshot {
                web_online: false,
                web_active: false,
                web_online_secs: 0,
                android_online: false,
                active_connections: 0,
                surfaces: Vec::new(),
            };
        };

        let mut web_online = false;
        let mut web_active = false;
        let mut web_online_secs: u64 = 0;
        let mut android_online = false;
        let mut surfaces: Vec<SurfacePresence> = Vec::with_capacity(list.len().min(4));

        for slot in list {
            let dur_secs = now_ms.saturating_sub(slot.connected_at_ms) / 1000;
            let (is_active, last_active_ms) = slot.load_state();
            let slot_active = is_active && now_ms.saturating_sub(last_active_ms) <= 300_000;

            match slot.surface {
                Surface::Web => {
                    web_online = true;
                    if dur_secs > web_online_secs {
                        web_online_secs = dur_secs;
                    }
                    if slot_active {
                        web_active = true;
                    }
                }
                Surface::Android => {
                    android_online = true;
                }
                _ => {}
            }

            if let Some(entry) = surfaces.iter_mut().find(|e| e.surface == slot.surface) {
                entry.connections += 1;
                if dur_secs > entry.online_secs {
                    entry.online_secs = dur_secs;
                }
                if slot_active {
                    entry.active = true;
                }
            } else {
                surfaces.push(SurfacePresence {
                    surface: slot.surface.clone(),
                    online: true,
                    active: slot_active,
                    online_secs: dur_secs,
                    connections: 1,
                });
            }
        }

        PresenceSnapshot {
            web_online,
            web_active,
            web_online_secs,
            android_online,
            active_connections: list.len(),
            surfaces,
        }
    }
}

#[derive(Deserialize)]
struct ServiceAccount {
    project_id: String,
    client_email: String,
    private_key: String,
}

#[derive(Serialize)]
struct JwtClaims<'a> {
    iss: &'a str,
    scope: &'a str,
    aud: &'a str,
    iat: u64,
    exp: u64,
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default = "default_expires_in")]
    expires_in: u64,
}

fn default_expires_in() -> u64 {
    3500
}

struct CachedServiceAccount {
    mtime: Option<SystemTime>,
    len: u64,
    project_id: String,
    client_email: String,
    encoding_key: EncodingKey,
}

struct CachedOAuth {
    access_token: String,
    project_id: String,
    expires_at_secs: u64,
    sa: Option<CachedServiceAccount>,
}

pub struct AppState {
    // Read-mostly configuration & precomputed crypto keys.
    app_key: Box<str>,
    bearer_key: Box<str>,
    hmac_key: hmac::Key,
    sa_path: Box<str>,
    pub config_path: Option<PathBuf>,
    pub started_at: Instant,
    pub metrics_enabled: AtomicBool,
    pub trust_proxy_headers: AtomicBool,
    pub sandbox_status: SandboxStatus,
    pub channels: ChannelHub,
    pub presence: PresenceStore,
    pub ip_conns: IpConnTracker,
    pub ws_msg_limiter: ShardedGcraLimiter,
    pub broadcast_latency_us: AtomicLog2Histogram,
    pub http: reqwest::Client,
    oauth_cache: Mutex<Option<CachedOAuth>>,
    // Cache-line-aligned write-hot counters to eliminate MESI false sharing.
    pub next_conn_id: Aligned64<AtomicU64>,
    pub active_ws: Aligned64<AtomicUsize>,
    pub active_sse: Aligned64<AtomicUsize>,
    pub total_broadcasts: Aligned64<AtomicU64>,
    pub total_broadcast_deliveries: Aligned64<AtomicU64>,
    pub total_ws_rate_limited: Aligned64<AtomicU64>,
    pub total_ws_rejected_ip_limit: Aligned64<AtomicU64>,
    pub total_fcm_queued: Aligned64<AtomicU64>,
    pub total_fcm_sent: Aligned64<AtomicU64>,
    pub total_fcm_failed: Aligned64<AtomicU64>,
    pub total_config_reloads: Aligned64<AtomicU64>,
}

impl AppState {
    pub fn from_config(
        cfg: &RuntimeConfig,
        http: reqwest::Client,
        sandbox_status: SandboxStatus,
    ) -> Self {
        let bearer_key = format!("Bearer {}", cfg.app_key).into_boxed_str();
        let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, cfg.app_key.as_bytes());
        Self {
            app_key: cfg.app_key.clone().into_boxed_str(),
            bearer_key,
            hmac_key,
            sa_path: cfg.sa_path.clone().into_boxed_str(),
            config_path: cfg.config_path.clone(),
            started_at: Instant::now(),
            metrics_enabled: AtomicBool::new(cfg.metrics_enabled),
            trust_proxy_headers: AtomicBool::new(cfg.trust_proxy_headers),
            sandbox_status,
            channels: ChannelHub::new(),
            presence: PresenceStore::new(),
            ip_conns: IpConnTracker::new(cfg.max_ws_per_ip),
            ws_msg_limiter: ShardedGcraLimiter::new(
                cfg.ws_msg_rate_per_sec,
                cfg.ws_msg_burst,
                cfg.max_tracked_ips,
            ),
            broadcast_latency_us: AtomicLog2Histogram::new(),
            http,
            oauth_cache: Mutex::new(None),
            next_conn_id: Aligned64::new(AtomicU64::new(1)),
            active_ws: Aligned64::new(AtomicUsize::new(0)),
            active_sse: Aligned64::new(AtomicUsize::new(0)),
            total_broadcasts: Aligned64::new(AtomicU64::new(0)),
            total_broadcast_deliveries: Aligned64::new(AtomicU64::new(0)),
            total_ws_rate_limited: Aligned64::new(AtomicU64::new(0)),
            total_ws_rejected_ip_limit: Aligned64::new(AtomicU64::new(0)),
            total_fcm_queued: Aligned64::new(AtomicU64::new(0)),
            total_fcm_sent: Aligned64::new(AtomicU64::new(0)),
            total_fcm_failed: Aligned64::new(AtomicU64::new(0)),
            total_config_reloads: Aligned64::new(AtomicU64::new(0)),
        }
    }

    /// Applies reloaded limits and flags atomically without dropping active WebSocket sessions.
    pub fn apply_reload(&self, cfg: &ReloadableConfig) {
        self.metrics_enabled
            .store(cfg.metrics_enabled, Ordering::Relaxed);
        self.trust_proxy_headers
            .store(cfg.trust_proxy_headers, Ordering::Relaxed);
        self.ip_conns.update_max_per_ip(cfg.max_ws_per_ip);
        self.ws_msg_limiter.reconfigure(
            cfg.ws_msg_rate_per_sec,
            cfg.ws_msg_burst,
            cfg.max_tracked_ips,
        );
        self.total_config_reloads.fetch_add(1, Ordering::Relaxed);
    }

    /// Monotonic milliseconds elapsed since server start (fits easily in 63 bits for >292M years).
    #[inline]
    pub fn elapsed_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    /// Hardware-accelerated (`SHA-NI` / ARMv8 `SHA2` via `ring`), zero-allocation, constant-time
    /// HMAC-SHA256 ticket verification.
    #[inline]
    pub fn verify_user_token(&self, user_id: i64, token: &str) -> bool {
        if user_id <= 0 || token.len() != 64 {
            return false;
        }
        let Ok(provided): Result<&[u8; 64], _> = token.as_bytes().try_into() else {
            return false;
        };

        // 1. Format "user_<i64>" into a 32-byte stack buffer (max len: 5 + 19 = 24 bytes).
        let mut num_buf = itoa::Buffer::new();
        let num_bytes = num_buf.format(user_id).as_bytes();
        let mut msg = [0u8; 32];
        msg[..5].copy_from_slice(b"user_");
        let msg_len = 5 + num_bytes.len();
        msg[5..msg_len].copy_from_slice(num_bytes);

        // 2. Compute HMAC-SHA256 using precomputed key schedule (hardware SHA-NI / ARMv8 SHA2).
        let tag = hmac::sign(&self.hmac_key, &msg[..msg_len]);

        // 3. Encode 32-byte digest into stack [u8; 64] lowercase hex and compare in constant time.
        let expected_hex = encode_hex_32(tag.as_ref());
        ct_eq(&expected_hex, provided)
    }

    /// Constant-time header auth against precomputed raw key and `"Bearer <key>"` (0 allocs).
    #[inline]
    pub fn check_auth_header(&self, headers: &HeaderMap) -> bool {
        let header_val = headers
            .get("x-auth-key")
            .or_else(|| headers.get("authorization"))
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let h_bytes = header_val.as_bytes();
        ct_eq(h_bytes, self.app_key.as_bytes()) || ct_eq(h_bytes, self.bearer_key.as_bytes())
    }

    /// Single-flight async OAuth2 access token refresh with mtime-checked RSA key caching.
    pub async fn get_fcm_access_token(&self) -> Result<(String, String), String> {
        let now = unix_now_secs();
        let mut guard = self.oauth_cache.lock().await;
        if let Some(ref cached) = *guard {
            if cached.expires_at_secs > now + 120 {
                return Ok((cached.access_token.clone(), cached.project_id.clone()));
            }
        }

        // 1. Reuse parsed RSA EncodingKey if service account file metadata is unchanged.
        let meta = tokio::fs::metadata(&*self.sa_path)
            .await // code-audit: ignore — intentional single-flight tokio::sync::Mutex around OAuth refresh
            .map_err(|e| format!("Failed to stat service account {}: {}", self.sa_path, e))?;
        let mtime = meta.modified().ok();
        let len = meta.len();

        let existing_sa = guard.as_mut().and_then(|c| c.sa.take());
        let sa = match existing_sa {
            Some(cached_sa) if cached_sa.mtime == mtime && cached_sa.len == len => cached_sa,
            _ => {
                let raw = tokio::fs::read_to_string(&*self.sa_path)
                    .await // code-audit: ignore — intentional single-flight tokio::sync::Mutex around OAuth refresh
                    .map_err(|e| {
                        format!("Failed to read service account {}: {}", self.sa_path, e)
                    })?;
                let parsed: ServiceAccount = serde_json::from_str(&raw)
                    .map_err(|e| format!("Invalid service account JSON: {}", e))?;
                let encoding_key = EncodingKey::from_rsa_pem(parsed.private_key.as_bytes())
                    .map_err(|e| format!("Invalid RSA private key: {}", e))?;
                CachedServiceAccount {
                    mtime,
                    len,
                    project_id: parsed.project_id,
                    client_email: parsed.client_email,
                    encoding_key,
                }
            }
        };

        // 2. Sign RS256 JWT assertion.
        let claims = JwtClaims {
            iss: &sa.client_email,
            scope: FCM_SCOPE,
            aud: OAUTH_TOKEN_URL,
            iat: now,
            exp: now + 3600,
        };
        let jwt = jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &sa.encoding_key)
            .map_err(|e| format!("JWT encode failed: {}", e))?;

        // 3. Exchange JWT assertion for short-lived OAuth2 bearer token.
        let resp = self
            .http
            .post(OAUTH_TOKEN_URL)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", jwt.as_str()),
            ])
            .timeout(Duration::from_secs(6))
            .send()
            .await // code-audit: ignore — intentional single-flight tokio::sync::Mutex around OAuth refresh
            .map_err(|e| format!("OAuth HTTP error: {}", e))?;

        if !resp.status().is_success() {
            return Err(format!("OAuth HTTP status {}", resp.status()));
        }

        let tok: OAuthTokenResponse = resp
            .json()
            .await // code-audit: ignore — intentional single-flight tokio::sync::Mutex around OAuth refresh
            .map_err(|e| format!("OAuth JSON parse error: {}", e))?;

        let expires_at = now + tok.expires_in.saturating_sub(60).max(60);
        let access_token = tok.access_token;
        let project_id = sa.project_id.clone();

        *guard = Some(CachedOAuth {
            access_token: access_token.clone(),
            project_id: project_id.clone(),
            expires_at_secs: expires_at,
            sa: Some(sa),
        });

        Ok((access_token, project_id))
    }
}

/// Constant-time byte-slice comparison backed by `subtle::ConstantTimeEq`.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Zero-allocation lowercase ASCII hex encoding of a 32-byte digest into `[u8; 64]`.
#[inline]
pub fn encode_hex_32(digest: &[u8]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, &b) in digest.iter().take(32).enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

/// Zero-allocation channel authorization check (`"global"` or `"user_<user_id>"`).
#[inline]
pub fn is_channel_allowed(user_id: i64, channel: &str) -> bool {
    if user_id <= 0 {
        return false;
    }
    if channel == "global" {
        return true;
    }
    if let Some(rest) = channel.strip_prefix("user_") {
        let mut buf = itoa::Buffer::new();
        return rest == buf.format(user_id);
    }
    false
}

#[inline]
pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[inline]
pub fn unix_now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}
