//! Lock-free `O(1)` power-of-2 latency histogram (`536 B`) and Prometheus text exposition.
//!
//! Adapted from `gtfo-math::stats::Log2Histogram` using atomics so hot `/broadcast` paths
//! record microsecond latency with zero locks and zero heap allocations.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

/// Fixed-memory lock-free power-of-2 latency histogram (`65` buckets + total + sum).
pub struct AtomicLog2Histogram {
    buckets: [AtomicU64; 65],
    total: AtomicU64,
    sum: AtomicU64,
}

impl AtomicLog2Histogram {
    pub fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            total: AtomicU64::new(0),
            sum: AtomicU64::new(0),
        }
    }

    /// Records a single sample (`O(1)` lock-free, zero allocations).
    #[inline]
    pub fn record(&self, value: u64) {
        let idx = if value == 0 {
            0
        } else {
            (64 - value.leading_zeros()) as usize
        };
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.total.fetch_add(1, Ordering::Relaxed);
        self.sum.fetch_add(value, Ordering::Relaxed);
    }

    /// Writes Prometheus cumulative histogram buckets (`le` upper bounds in microseconds).
    pub fn write_prometheus(&self, out: &mut String, metric: &str, help: &str) {
        let _ = writeln!(out, "# HELP {} {}", metric, help);
        let _ = writeln!(out, "# TYPE {} histogram", metric);

        // Emit cumulative buckets covering 1 us up to 1s+ in clean power-of-2 steps.
        let mut cumulative = 0u64;
        // Bucket 0 is value == 0; bucket k (1..=20) covers 2^(k-1) .. 2^k - 1 (up to ~1.05s).
        const MAX_EXPORT_BUCKET: usize = 20;
        for (idx, bucket) in self.buckets[..=MAX_EXPORT_BUCKET].iter().enumerate() {
            cumulative += bucket.load(Ordering::Relaxed);
            if idx == 0 {
                continue;
            }
            let upper = (1u64 << idx) - 1;
            let _ = writeln!(out, "{}_bucket{{le=\"{}\"}} {}", metric, upper, cumulative);
        }
        for bucket in &self.buckets[(MAX_EXPORT_BUCKET + 1)..] {
            cumulative += bucket.load(Ordering::Relaxed);
        }
        let _ = writeln!(out, "{}_bucket{{le=\"+Inf\"}} {}", metric, cumulative);
        let _ = writeln!(out, "{}_sum {}", metric, self.sum.load(Ordering::Relaxed));
        let _ = writeln!(
            out,
            "{}_count {}",
            metric,
            self.total.load(Ordering::Relaxed)
        );
    }
}
