//! Power-of-two frequency histogram, ported from `ag-risk/src/anomaly.rs:25-135`
//! in integers. The total is the sum of the buckets, so a stored count that
//! disagrees with them cannot change a percentile (old bug B13).

use crate::contracts::session::{FreqHistogram, HISTOGRAM_BUCKETS};

/// Upper bound of each bucket.
pub const BOUNDS: [u64; HISTOGRAM_BUCKETS] = [
    1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768,
];

/// The bucket a value falls in.
#[must_use]
pub fn bucket(value: u64) -> usize {
    BOUNDS
        .iter()
        .position(|b| value <= *b)
        .unwrap_or(HISTOGRAM_BUCKETS - 1)
}

/// Count one value.
pub fn observe(h: &mut FreqHistogram, value: u64) {
    if let Some(b) = h.buckets.get_mut(bucket(value)) {
        *b = b.saturating_add(1);
    }
    h.count = h.count.saturating_add(1);
}

/// The `q_bp` percentile (basis points; 9900 = p99), interpolated linearly
/// inside its bucket and rounded down. `None` when empty.
#[must_use]
pub fn percentile(h: &FreqHistogram, q_bp: u16) -> Option<u64> {
    let total: u64 = h.buckets.iter().map(|b| u64::from(*b)).sum();
    if total == 0 {
        return None;
    }
    let q = u128::from(q_bp.min(10_000));
    let target = ((u128::from(total) * q).div_ceil(10_000)).max(1);
    let (mut cum, mut prev) = (0u128, 0u128);
    for (b, bound) in h.buckets.iter().zip(BOUNDS) {
        let (b, bound) = (u128::from(*b), u128::from(bound));
        cum += b;
        if b > 0 && cum >= target {
            let into = target - (cum - b);
            return u64::try_from(prev + (bound - prev) * into / b).ok();
        }
        prev = bound;
    }
    None
}
