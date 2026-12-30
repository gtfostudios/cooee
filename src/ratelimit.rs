//! Bounded-memory, 16-shard cache-line-aligned per-IP connection limiter and GCRA message throttler.
//!
//! Zero external dependencies (`#![forbid(unsafe_code)]`): normalizes IPv4-mapped IPv6 addresses
//! (`::ffff:a.b.c.d`) so dual-stack clients cannot bypass IPv4 limits, and bounds tracked keys
//! with O(1) sampled stale eviction to resist spoofed-IP memory exhaustion.

use crate::state::{Aligned64, FastBuildHasher};
use axum::http::HeaderMap;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
        Mutex, RwLock,
    },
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
/// Supports lock-free live threshold updates via `SIGHUP` without dropping active connections.
pub struct IpConnTracker {
    max_per_ip: AtomicU32,
    shards: [Aligned64<ConnShard>; RL_SHARDS],
}

/// Outcome of attempting to acquire an IP WebSocket slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcquireOutcome {
    /// Allowed; boolean indicates whether a counter slot was reserved and must be released.
    Allowed { tracked: bool },
    /// Rejected because the IP is at or above the current `max_per_ip` threshold.
    Rejected,
}

impl IpConnTracker {
    pub fn new(max_per_ip: u32) -> Self {
        Self {
            max_per_ip: AtomicU32::new(max_per_ip),
            shards: std::array::from_fn(|_| {
                Aligned64::new(RwLock::new(HashMap::with_hasher(FastBuildHasher)))
            }),
        }
    }

    #[cfg(test)]
    #[inline]
    pub fn max_per_ip(&self) -> u32 {
        self.max_per_ip.load(Ordering::Relaxed)
    }

    /// Updates the per-IP cap atomically (`0` disables enforcement for future upgrades).
    #[inline]
    pub fn update_max_per_ip(&self, new_max: u32) {
        self.max_per_ip.store(new_max, Ordering::Relaxed);
    }

    /// Attempts to reserve one active WebSocket slot for `ip`.
    pub fn try_acquire(&self, ip: IpAddr) -> AcquireOutcome {
        let limit = self.max_per_ip.load(Ordering::Relaxed);
        if limit == 0 {
            return AcquireOutcome::Allowed { tracked: false };
        }
        let norm = normalize_ip(ip);
        let shard = &self.shards[ip_shard_idx(norm)];
        let mut map = shard.write().unwrap_or_else(|e| e.into_inner());
        let count = map.entry(norm).or_insert(0);
        if *count >= limit {
            return AcquireOutcome::Rejected;
        }
        *count += 1;
        AcquireOutcome::Allowed { tracked: true }
    }

    /// Releases one previously tracked active WebSocket slot for `ip`, pruning at zero.
    pub fn release(&self, ip: IpAddr, tracked: bool) {
        if !tracked {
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
/// eviction so flood traffic cannot grow heap usage unboundedly. Supports lock-free live
/// reconfiguration via `SIGHUP`.
pub struct ShardedGcraLimiter {
    enabled: AtomicBool,
    emission_interval_ns: AtomicU64,
    burst_tolerance_ns: AtomicU64,
    per_shard_cap: AtomicUsize,
    epoch: Instant,
    shards: [Aligned64<GcraShard>; RL_SHARDS],
}

impl ShardedGcraLimiter {
    fn compute_params(
        rate_per_sec: f64,
        burst: u32,
        max_tracked: usize,
    ) -> (bool, u64, u64, usize) {
        let enabled = rate_per_sec > 0.0 && rate_per_sec.is_finite();
        let rate = if enabled { rate_per_sec } else { 1.0 };
        let emission_ns = ((1_000_000_000.0 / rate).round() as u64).max(1);
        let burst_ns = emission_ns.saturating_mul(u64::from(burst.max(1)));
        let cap = max_tracked.clamp(64, 262_144);
        let per_shard_cap = cap.div_ceil(RL_SHARDS).max(8);
        (enabled, emission_ns, burst_ns, per_shard_cap)
    }

    pub fn new(rate_per_sec: f64, burst: u32, max_tracked: usize) -> Self {
        let (enabled, emission_ns, burst_ns, per_shard_cap) =
            Self::compute_params(rate_per_sec, burst, max_tracked);

        Self {
            enabled: AtomicBool::new(enabled),
            emission_interval_ns: AtomicU64::new(emission_ns),
            burst_tolerance_ns: AtomicU64::new(burst_ns),
            per_shard_cap: AtomicUsize::new(per_shard_cap),
            epoch: Instant::now(),
            shards: std::array::from_fn(|_| {
                Aligned64::new(Mutex::new(HashMap::with_hasher(FastBuildHasher)))
            }),
        }
    }

    /// Updates GCRA rate, burst, and per-shard cap atomically without dropping connections.
    pub fn reconfigure(&self, rate_per_sec: f64, burst: u32, max_tracked: usize) {
        let (enabled, emission_ns, burst_ns, per_shard_cap) =
            Self::compute_params(rate_per_sec, burst, max_tracked);
        self.emission_interval_ns
            .store(emission_ns, Ordering::Relaxed);
        self.burst_tolerance_ns.store(burst_ns, Ordering::Relaxed);
        self.per_shard_cap.store(per_shard_cap, Ordering::Relaxed);
        self.enabled.store(enabled, Ordering::Release);
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Checks and consumes 1 cell for `ip`. Returns `true` if allowed, `false` if throttled.
    #[inline]
    pub fn check(&self, ip: IpAddr) -> bool {
        if !self.enabled.load(Ordering::Acquire) {
            return true;
        }
        let emission_ns = self.emission_interval_ns.load(Ordering::Relaxed);
        let burst_ns = self.burst_tolerance_ns.load(Ordering::Relaxed);
        let per_shard_cap = self.per_shard_cap.load(Ordering::Relaxed);

        let norm = normalize_ip(ip);
        let now_ns = self.epoch.elapsed().as_nanos() as u64;
        let shard = &self.shards[ip_shard_idx(norm)];
        let Ok(mut map) = shard.lock() else {
            return true;
        };

        if !map.contains_key(&norm) && map.len() >= per_shard_cap {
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
        let allow_at = tat.saturating_sub(burst_ns);
        if now_ns < allow_at {
            return false;
        }

        let next_tat = tat.max(now_ns).saturating_add(emission_ns);
        map.insert(norm, next_tat);
        true
    }
}
