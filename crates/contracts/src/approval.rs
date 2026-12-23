//! Approvals and in-flight entries (design doc 03 §2.6).

use crate::binding::CallBinding;
use crate::containment::PrincipalKey;
use crate::decision::ReasonCode;
use crate::primitives::{
    ActionClass, AgentId, ApprovalId, BoundedString, Epoch, Jti, TenantId, Timestamp, WireVersion,
};
use crate::request::UserRef;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A request for a human to approve one exact call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalSpec {
    /// Wire version.
    pub v: WireVersion<1>,
    /// Approval id.
    pub id: ApprovalId,
    /// Tenant.
    pub tenant: TenantId,
    /// Requesting agent.
    pub agent: AgentId,
    /// The exact call; a call with other arguments does not match.
    pub binding: CallBinding,
    /// Containment epoch when requested; containment voids the approval.
    pub epoch: Epoch,
    /// Action class.
    pub action: ActionClass,
    /// What the approver sees, already redacted.
    pub summary: RedactedSummary,
    /// Why it was held.
    pub reasons: Vec<ReasonCode>,
    /// Requested at.
    pub requested_at: Timestamp,
    /// Expires at.
    pub expires_at: Timestamp,
    /// Separation-of-duties rules.
    pub sod: SodPolicy,
    /// Approver group.
    pub group: BoundedString<128>,
}

/// Redacted description of the held call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RedactedSummary {
    /// One-line title, e.g. "Change bank account of vendor V-1042".
    pub title: BoundedString<256>,
    /// Details, e.g. old and new values (at most 32 lines).
    #[schemars(length(max = 32))]
    pub lines: Vec<SummaryLine>,
}

/// One line of an approval summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SummaryLine {
    /// What the line is about.
    pub label: BoundedString<128>,
    /// Value before, if relevant.
    pub before: Option<BoundedString<512>>,
    /// Value after, or the value.
    pub after: Option<BoundedString<512>>,
}

/// Separation-of-duties policy for an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SodPolicy {
    /// May the agent's owner approve its own request?
    pub allow_owner: bool,
    /// Distinct approvers needed (1 or 2).
    #[schemars(range(min = 1, max = 2))]
    pub approvers: u8,
}

/// State of an approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ApprovalState {
    /// Waiting.
    Pending,
    /// Approved.
    Approved {
        /// Approver.
        #[schemars(extend("x-clampd-pii" = true))]
        by: UserRef,
        /// When.
        at: Timestamp,
    },
    /// Denied.
    Denied {
        /// Approver.
        #[schemars(extend("x-clampd-pii" = true))]
        by: UserRef,
        /// When.
        at: Timestamp,
        /// Optional note.
        note: Option<BoundedString<1024>>,
    },
    /// Expired before a decision.
    Expired,
    /// Approved and consumed by the call (single use).
    Used {
        /// When.
        at: Timestamp,
    },
    /// Unknown: treated as not approved.
    #[serde(other)]
    Unspecified,
}

/// A call that was authorized and may be running (doc 02, F6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InFlight {
    /// Capability token id.
    pub jti: Jti,
    /// Principal.
    pub key: PrincipalKey,
    /// The exact call.
    pub binding: CallBinding,
    /// Action class.
    pub action: ActionClass,
    /// Target, for reports.
    pub target: Option<BoundedString<1024>>,
    /// State.
    pub state: InFlightState,
    /// Epoch it was authorized under.
    pub epoch: Epoch,
    /// Authorized at.
    pub authorized_at: Timestamp,
    /// Last change.
    pub updated_at: Timestamp,
    /// Idempotency key from the agent, if any.
    pub idempotency_key: Option<BoundedString<256>>,
}

/// In-flight call state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InFlightState {
    /// Token issued, call not yet seen upstream.
    Authorized,
    /// Request sent upstream.
    Executing,
    /// Finished normally.
    Completed,
    /// Response cut off by containment.
    CompletedCut,
    /// Finished after containment started (may need reversal).
    CompletedAfterContainment,
    /// Failed.
    Failed,
    /// Outcome unknown.
    Unknown,
    /// Stopped before it ran.
    Prevented,
    /// Unknown: reported as `Unknown`.
    #[serde(other)]
    Unspecified,
}
