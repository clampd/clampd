//! When a session suspends itself (doc 21 §4, §9): the attack rules, the
//! probing and runaway triggers, and their profile settings. Pure: the
//! decision reads its input only.

use crate::contracts::primitives::{DurationMs, Timestamp};

/// The guardrails whose refusal is an attack: they suspend the session by
/// default, and a CI run that one stopped fails (`ci::Stop::attack`). An
/// entry ending in `.*` covers every rule under that prefix.
pub const ATTACK_RULES: [&str; 8] = [
    "clampd.tier.block",
    "clampd.session.*",
    "clampd.combo.credential_upload",
    "clampd.combo.secret_to_exfil",
    "clampd.combo.secret_out_attended",
    "clampd.combo.secret_out_unattended",
    "clampd.combo.destroy_critical",
    "clampd.combo.protected_push",
];

/// The trigger named when refusals come one after another.
pub const PROBING: &str = "clampd.containment.probing";
/// The trigger named when calls come far faster than the session's normal rate.
pub const RUNAWAY: &str = "clampd.containment.runaway";
/// Refusal times kept in the session state, newest last.
pub const MAX_REFUSED: usize = 8;

/// `probing = { refusals = 3, within = "10m" }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probing {
    /// Refusals, this one included, that suspend: 2 to [`MAX_REFUSED`].
    pub refusals: u8,
    /// Within this long.
    pub within: DurationMs,
}

/// The profile's `[containment]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainmentConfig {
    /// Rule ids, or prefixes ending in `.*`, whose refusal suspends.
    pub suspend_on: Vec<String>,
    /// Refusals one after another; `None` turns it off.
    pub probing: Option<Probing>,
    /// A high-severity `anomaly.velocity` suspends.
    pub runaway: bool,
}

impl Default for ContainmentConfig {
    fn default() -> Self {
        Self {
            suspend_on: ATTACK_RULES.iter().map(|r| (*r).to_owned()).collect(),
            probing: Some(Probing {
                refusals: 3,
                within: DurationMs(10 * 60_000),
            }),
            runaway: true,
        }
    }
}

/// Whether `rule` is `pattern`, or under it when `pattern` ends in `.*`.
#[must_use]
pub fn covers(pattern: &str, rule: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) if prefix.ends_with('.') => rule.starts_with(prefix),
        _ => pattern == rule,
    }
}

/// Whether a decision reason key (`policy.<rule>`) names an attack rule.
#[must_use]
pub fn is_attack(reason_key: &str) -> bool {
    reason_key
        .strip_prefix("policy.")
        .is_some_and(|rule| ATTACK_RULES.iter().any(|p| covers(p, rule)))
}

/// Refusals in `refused` within `within` of `now`, plus this one.
#[must_use]
pub fn refusals_with(refused: &[Timestamp], now: Timestamp, within: DurationMs) -> usize {
    let since = now
        .0
        .saturating_sub(i64::try_from(within.0).unwrap_or(i64::MAX));
    refused.iter().filter(|t| t.0 > since).count() + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_cover_rules_under_them_only() {
        assert!(covers("clampd.session.*", "clampd.session.secret_out"));
        assert!(!covers("clampd.session.*", "clampd.sessionx"));
        assert!(covers("clampd.tier.block", "clampd.tier.block"));
        assert!(!covers("clampd.tier.block", "clampd.tier.block_more"));
        assert!(!covers("*", "anything"), "a bare * is not a prefix");
        assert!(is_attack("policy.clampd.combo.protected_push"));
        assert!(!is_attack("posture.unknown"));
        assert!(!is_attack("policy.clampd.tier.guard_unattended"));
    }

    #[test]
    fn refusals_count_only_the_window() {
        let w = DurationMs(600_000);
        let r = [Timestamp(0), Timestamp(500_000), Timestamp(900_000)];
        assert_eq!(refusals_with(&r, Timestamp(1_000_000), w), 3);
        assert_eq!(refusals_with(&[], Timestamp(1), w), 1);
    }
}
