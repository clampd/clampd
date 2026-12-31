//! Session state and the per-agent anomaly baseline (design doc 03 §2.5,
//! doc 01 §8).

use crate::decision::Verdict;
use crate::primitives::{
    ActionClass, AgentId, Label, RequestId, RuleId, SessionId, TenantId, Timestamp, WireVersion,
};
use crate::request::Surface;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Most taint sources kept per session (for explanations).
pub const MAX_TAINT_SOURCES: usize = 16;
/// Most recent calls kept per session.
pub const MAX_PATTERN_WINDOW: usize = 64;

/// Most labels kept on one recent call (only labels a sequence refers to).
pub const MAX_ENTRY_LABELS: usize = 8;

/// Most action classes a baseline learns; later new classes are not learned.
pub const MAX_BASELINE_ACTIONS: usize = 256;

/// Buckets in a [`FreqHistogram`].
pub const HISTOGRAM_BUCKETS: usize = 16;

/// Identifies one session.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
pub struct SessionKey {
    /// Tenant.
    pub tenant: TenantId,
    /// Agent.
    pub agent: AgentId,
    /// Session.
    pub session: SessionId,
    /// Delegation root, so a subtree can be contained as a whole.
    pub root: AgentId,
}

/// What the engine remembers between calls in a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionState {
    /// Wire version.
    pub v: WireVersion<1>,
    /// Session.
    pub key: SessionKey,
    /// Calls seen in this session.
    pub seq: u64,
    /// Current taint flags.
    pub taint: BTreeSet<TaintFlag>,
    /// Where each taint came from, oldest dropped first (at most 16).
    #[schemars(length(max = 16))]
    pub taint_sources: Vec<TaintSource>,
    /// Smoothed risk.
    pub risk: RiskEma,
    /// Sequences already signalled in this session (each signals once).
    pub fired: BTreeSet<RuleId>,
    /// Recent calls, oldest dropped first (at most 64).
    #[schemars(length(max = 64))]
    pub recent: Vec<PatternEntry>,
    /// Calls per action class in the window.
    pub counters: BTreeMap<ActionClass, u32>,
    /// When guardrails refused this session's calls, newest last (at most
    /// 8): the probing trigger (doc 21 §9). Absent in older states.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 8))]
    pub refused: Vec<Timestamp>,
    /// Created.
    pub created_at: Timestamp,
    /// Last updated.
    pub updated_at: Timestamp,
}

/// A session taint flag. An unknown flag decodes as `Unspecified`, which
/// guardrails must treat as tainted by every kind.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TaintFlag {
    /// The session read input from an untrusted source.
    UntrustedInput,
    /// The session read confidential data.
    ConfidentialRead,
    /// The session contacted an external party.
    ExternalContact,
    /// The session is in a financial context.
    FinancialContext,
    /// A tool's output held text that tried to steer the agent (a prompt
    /// injection, doc 23 §5.2). Set from what the agent read, not from what
    /// it called.
    InjectionSeen,
    /// Unknown: treat as all taints.
    #[serde(other)]
    Unspecified,
}

/// Where a taint came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TaintSource {
    /// The flag set.
    pub flag: TaintFlag,
    /// The action that set it.
    pub action: ActionClass,
    /// When.
    pub at: Timestamp,
    /// The request.
    pub request_id: RequestId,
}

/// Exponentially smoothed risk, in basis points (0 to 10000), so no NaN or
/// infinity can enter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RiskEma {
    /// Current value at `last_at`, before any decay since.
    #[schemars(range(max = 10000))]
    pub value_bp: u16,
    /// Smoothing factor used.
    #[schemars(range(max = 10000))]
    pub alpha_bp: u16,
    /// Last update.
    pub last_at: Timestamp,
}

/// One recent call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PatternEntry {
    /// Action.
    pub action: ActionClass,
    /// Verdict.
    pub verdict: Verdict,
    /// When.
    pub at: Timestamp,
    /// Labels of the call that some sequence refers to, sorted (at most 8).
    #[schemars(length(max = 8))]
    pub labels: Vec<Label>,
}

/// Identifies whose behaviour a baseline describes: one agent on one surface,
/// so an agent used both in CI and on a laptop keeps two baselines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AgentKey {
    /// Tenant.
    pub tenant: TenantId,
    /// Agent.
    pub agent: AgentId,
    /// Surface the calls came through.
    pub surface: Surface,
}

/// What an agent normally does, learned from calls that ran while the agent
/// was not contained (doc 01 §8.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Baseline {
    /// Wire version.
    pub v: WireVersion<1>,
    /// Whose baseline.
    pub key: AgentKey,
    /// When the baseline was created. Set once and never changed: the old
    /// code read the last update here, so no baseline ever matured.
    pub first_seen: Timestamp,
    /// Last learned call.
    pub updated_at: Timestamp,
    /// Calls learned.
    pub samples: u64,
    /// Calls per completed minute.
    pub per_minute: FreqHistogram,
    /// The current minute.
    pub minute: MinuteBucket,
    /// Calls learned per UTC hour of event time.
    pub hours: [u32; 24],
    /// Calls learned per action class (at most 256 classes).
    pub actions: BTreeMap<ActionClass, u32>,
}

/// Counts in power-of-two buckets: bucket `i` holds values up to `2^i`
/// (bucket 0 also holds 0; bucket 15 also holds everything above 32768).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct FreqHistogram {
    /// Count per bucket.
    pub buckets: [u32; HISTOGRAM_BUCKETS],
    /// Total count.
    pub count: u64,
}

/// Calls in the minute that starts at `start`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MinuteBucket {
    /// Start of the minute (a multiple of 60000 ms).
    pub start: Timestamp,
    /// Calls seen in it, whatever their verdict.
    pub calls: u32,
    /// True while every call in it may be learned; only clean minutes are
    /// added to `per_minute`, so blocked bursts do not train the baseline.
    pub clean: bool,
}
