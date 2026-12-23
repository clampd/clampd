//! Smoothed risk in basis points (doc 01 §8.5), ported from
//! `ag-risk/src/scorer.rs:136-261` without floats: no NaN or infinity can
//! enter (old bug: NaN became 1.0 and suspended the agent), and decay is a
//! closed form of idle event time, not a timer.

use crate::contracts::primitives::Timestamp;
use crate::contracts::session::RiskEma;

/// 100%.
pub const FULL: u16 = 10_000;

/// `2^(-i/16)` in 16.16 fixed point.
const FRACTION: [u64; 16] = [
    65536, 62757, 60097, 57549, 55109, 52773, 50535, 48393, 46341, 44376, 42495, 40693, 38968,
    37316, 35734, 34219,
];

/// One EMA step: `(α·r + (1−α)·prev)`, rounded to nearest.
#[must_use]
pub fn update(prev_bp: u16, input_bp: u16, alpha_bp: u16) -> u16 {
    let (a, r, p) = (
        u32::from(alpha_bp.min(FULL)),
        u32::from(input_bp.min(FULL)),
        u32::from(prev_bp.min(FULL)),
    );
    let v = (a * r + (u32::from(FULL) - a) * p + 5_000) / u32::from(FULL);
    u16::try_from(v).unwrap_or(FULL).min(FULL)
}

/// The value at `at`: halved for every `half_life_ms` of idle time since
/// `last_at` (whole half-lives, then sixteenths). No decay when `at` is not
/// later or the half-life is 0.
#[must_use]
pub fn decayed(ema: &RiskEma, at: Timestamp, half_life_ms: u64) -> u16 {
    let value = ema.value_bp.min(FULL);
    let Ok(idle) = u64::try_from(at.0.saturating_sub(ema.last_at.0)) else {
        return value;
    };
    if idle == 0 || half_life_ms == 0 {
        return value;
    }
    let whole = idle / half_life_ms;
    if whole >= 16 {
        return 0;
    }
    let sixteenths = u128::from(idle % half_life_ms) * 16 / u128::from(half_life_ms);
    let factor = usize::try_from(sixteenths)
        .ok()
        .and_then(|i| FRACTION.get(i))
        .copied()
        .unwrap_or(FRACTION[15]);
    let v = (u64::from(value) >> whole) * factor;
    u16::try_from((v + 32_768) >> 16).unwrap_or(FULL)
}
