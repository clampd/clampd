//! Containment state (design doc 03 §2.4).

use crate::decision::ReasonCode;
use crate::primitives::{
    AgentId, ApprovalId, DurationMs, Epoch, RuleId, Scope, TenantId, Timestamp, WireVersion,
};
use crate::request::UserRef;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A principal: one agent in one tenant.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
pub struct PrincipalKey {
    /// Tenant.
    pub tenant: TenantId,
    /// Agent.
    pub agent: AgentId,
}

/// The containment state of one principal. A principal with no record is
/// `Observe` at epoch 1; a missing record never means "unknown, so allow".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContainmentRecord {
    /// Wire version.
    pub v: WireVersion<1>,
    /// Principal.
    pub key: PrincipalKey,
    /// Current level.
    pub level: Level,
    /// Monotonic per principal; every change increments it.
    pub epoch: Epoch,
    /// Set when contained as part of a delegation subtree: the subtree root.
    pub subtree_of: Option<AgentId>,
    /// Scope ceiling while narrowed.
    pub scope_cap: Option<Vec<Scope>>,
    /// Rate limit while throttled.
    pub rate: Option<RateSpec>,
    /// Since when.
    pub since: Timestamp,
    /// Probation end while recovering.
    pub until: Option<Timestamp>,
    /// Why.
    pub reason: ReasonCode,
    /// Who or what changed it.
    pub actor: Actor,
}

impl ContainmentRecord {
    /// The record for a principal that has never been contained.
    pub fn initial(key: PrincipalKey, now: Timestamp) -> Self {
        Self {
            v: WireVersion::CURRENT,
            key,
            level: Level::Observe,
            epoch: Epoch::INITIAL,
            subtree_of: None,
            scope_cap: None,
            rate: None,
            since: now,
            until: None,
            reason: ReasonCode::Unspecified,
            actor: Actor::System { rule: None },
        }
    }
}

/// Containment ladder level (doc 00).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Normal operation, decisions recorded.
    Observe,
    /// Scopes reduced.
    Narrow,
    /// Rate limited.
    Throttle,
    /// Sensitive actions wait for approval.
    Hold,
    /// No calls allowed; can be resumed.
    Suspend,
    /// No calls, credentials revoked, subtree included.
    Quarantine,
    /// Permanently stopped.
    Killed,
    /// Probation after containment.
    Recovering,
    /// Unknown or missing: treated as `Suspend`.
    #[serde(other)]
    Unspecified,
}

impl Level {
    /// The level to act on: `Unspecified` means `Suspend`.
    pub fn effective(self) -> Self {
        match self {
            Self::Unspecified => Self::Suspend,
            other => other,
        }
    }

    /// True if no tool calls may run at this level.
    pub fn blocks_all_calls(self) -> bool {
        matches!(
            self.effective(),
            Self::Suspend | Self::Quarantine | Self::Killed
        )
    }
}

/// A rate limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RateSpec {
    /// Window length.
    pub per: DurationMs,
    /// Calls allowed per window.
    pub max: u32,
}

/// Who changed a containment record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Actor {
    /// Automatic, by a rule or guardrail.
    System {
        /// The rule, if any.
        rule: Option<RuleId>,
    },
    /// A human operator.
    Operator {
        /// The operator.
        #[schemars(extend("x-clampd-pii" = true))]
        user: UserRef,
    },
    /// The outcome of an approval.
    Approval {
        /// The approval.
        id: ApprovalId,
    },
    /// Unknown.
    #[serde(other)]
    Unspecified,
}
