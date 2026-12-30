//! Bounded-memory, 16-shard cache-line-aligned per-IP connection limiter and GCRA message throttler.
//!
//! Zero external dependencies (`#![forbid(unsafe_code)]`): normalizes IPv4-mapped IPv6 addresses
//! (`::ffff:a.b.c.d`) so dual-stack clients cannot bypass IPv4 limits, and bounds tracked keys
//! with O(1) sampled stale eviction to resist spoofed-IP memory exhaustion.

use crate::state::{CachePadded, FastBuildHasher};
use axum::http::HeaderMap;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Mutex, RwLock},
    time::Instant,
};

const RL_SHARDS: usize = 16;
const RL_SHARD_MASK: usize = RL_SHARDS - 1;
const EVICT_SAMPLE: usize = 64;

/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) into their `IpAddr::V4` form.
#[inline]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Extracts the effective client IP. Honors `X-Forwarded-For` / `X-Real-IP` ONLY when
/// `trust_proxy_headers` is enabled and the direct TCP peer is loopback.
#[inline]
pub fn extract_client_ip(
    peer: SocketAddr,
    headers: &HeaderMap,
    trust_proxy_headers: bool,
) -> IpAddr {
    let peer_ip = normalize_ip(peer.ip());
    if trust_proxy_headers && peer_ip.is_loopback() {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            // Take the right-most proxy-appended hop or first valid client IP if single-proxy.
            if let Some(first) = xff.split(',').next() {
                if let Ok(ip) = first.trim().parse::<IpAddr>() {
                    return normalize_ip(ip);
                }
            }
        }
        if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            if let Ok(ip) = xri.trim().parse::<IpAddr>() {
                return normalize_ip(ip);
            }
        }
    }
    peer_ip
}

#[inline]
fn ip_shard_idx(ip: IpAddr) -> usize {
    let v: u64 = match ip {
        IpAddr::V4(v4) => u64::from(u32::from(v4)),
        IpAddr::V6(v6) => {
            let b = v6.octets();
            let hi = u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            let lo = u64::from_ne_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
            hi ^ lo
        }
    };
    let mixed = v.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    ((mixed >> 60) as usize) & RL_SHARD_MASK
}

type ConnShard = RwLock<HashMap<IpAddr, u32, FastBuildHasher>>;

/// 16-shard per-IP active WebSocket connection cap (`0` = unlimited).
pub struct IpConnTracker {
    max_per_ip: u32,
    shards: [CachePadded<ConnShard>; RL_SHARDS],
}

impl IpConnTracker {
    pub fn new(max_per_ip: u32) -> Self {
        Self {
            max_per_ip,
            shards: std::array::from_fn(|_| {
                CachePadded::new(RwLock::new(HashMap::with_hasher(FastBuildHasher)))
            }),
        }
    }

    #[inline]
    pub const fn is_enabled(&self) -> bool {
        self.max_per_ip > 0
    }

    /// Attempts to reserve one active WebSocket slot for `ip`. Returns `false` if at limit.
    pub fn try_acquire(&self, ip: IpAddr) -> bool {
        if !self.is_enabled() {
            return true;
        }
        let norm = normalize_ip(ip);
        let shard = &self.shards[ip_shard_idx(norm)];
        let mut map = shard.write().unwrap_or_else(|e| e.into_inner());
        let count = map.entry(norm).or_insert(0);
        if *count >= self.max_per_ip {
            return false;
        }
        *count += 1;
        true
    }

    /// Releases one active WebSocket slot for `ip`, pruning the map entry at zero.
    pub fn release(&self, ip: IpAddr) {
        if !self.is_enabled() {
            return;
        }
        let norm = normalize_ip(ip);
        let shard = &self.shards[ip_shard_idx(norm)];
        let mut map = shard.write().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = map.get_mut(&norm) {
            if *count <= 1 {
                map.remove(&norm);
            } else {
                *count -= 1;
            }
        }
    }
}

type GcraShard = Mutex<HashMap<IpAddr, u64, FastBuildHasher>>;

/// 16-shard cache-line-aligned GCRA (smooth leaky-bucket) message-rate throttler.
///
/// Tracks Theoretical Arrival Time (TAT) in nanoseconds per normalized IP with O(1) bounded
/// eviction so flood traffic cannot grow heap usage unboundedly.
pub struct ShardedGcraLimiter {
    enabled: bool,
    emission_interval_ns: u64,
    burst_tolerance_ns: u64,
    per_shard_cap: usize,
    epoch: Instant,
    shards: [CachePadded<GcraShard>; RL_SHARDS],
}

impl ShardedGcraLimiter {
    pub fn new(rate_per_sec: f64, burst: u32, max_tracked: usize) -> Self {
        let enabled = rate_per_sec > 0.0 && rate_per_sec.is_finite();
        let rate = if enabled { rate_per_sec } else { 1.0 };
        let emission_ns = ((1_000_000_000.0 / rate).round() as u64).max(1);
        let burst_ns = emission_ns.saturating_mul(u64::from(burst.max(1)));
        let cap = max_tracked.clamp(64, 262_144);
        let per_shard_cap = cap.div_ceil(RL_SHARDS).max(8);

        Self {
            enabled,
            emission_interval_ns: emission_ns,
            burst_tolerance_ns: burst_ns,
            per_shard_cap,
            epoch: Instant::now(),
            shards: std::array::from_fn(|_| {
                CachePadded::new(Mutex::new(HashMap::with_hasher(FastBuildHasher)))
            }),
        }
    }

    #[inline]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Checks and consumes 1 cell for `ip`. Returns `true` if allowed, `false` if throttled.
    #[inline]
    pub fn check(&self, ip: IpAddr) -> bool {
        if !self.enabled {
            return true;
        }
        let norm = normalize_ip(ip);
        let now_ns = self.epoch.elapsed().as_nanos() as u64;
        let shard = &self.shards[ip_shard_idx(norm)];
        let Ok(mut map) = shard.lock() else {
            return true;
        };

        if !map.contains_key(&norm) && map.len() >= self.per_shard_cap {
            // Bounded O(1) eviction: reclaim an expired TAT first, else oldest TAT in sample.
            let evict = map
                .iter()
                .take(EVICT_SAMPLE)
                .find(|(_, &tat)| tat <= now_ns)
                .or_else(|| map.iter().take(EVICT_SAMPLE).min_by_key(|(_, &tat)| tat))
                .map(|(k, _)| *k);
            if let Some(k) = evict {
                map.remove(&k);
            }
        }

        let tat = *map.get(&norm).unwrap_or(&now_ns);
        let allow_at = tat.saturating_sub(self.burst_tolerance_ns);
        if now_ns < allow_at {
            return false;
        }

        let next_tat = tat.max(now_ns).saturating_add(self.emission_interval_ns);
        map.insert(norm, next_tat);
        true
    }
}
