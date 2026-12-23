//! The engine's decision (design doc 03 §2.3).

use crate::approval::ApprovalSpec;
use crate::containment::{Level, RateSpec};
use crate::primitives::{
    BoundedString, CredentialRef, DurationMs, Epoch, FieldPath, Label, ParseError, RuleId, Scope,
    Sha256Digest, WireVersion,
};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

/// Digest of the policy bundle a decision was made with.
pub type BundleDigest = Sha256Digest;

/// Deterministic decision id: `dec_` + 64 hex of
/// `sha256(bundle ‖ binding ‖ agent ‖ epoch ‖ nonce)`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DecisionId(pub [u8; 32]);

impl fmt::Display for DecisionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "dec_{}", hex::encode(self.0))
    }
}

impl fmt::Debug for DecisionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl FromStr for DecisionId {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        let bad = ParseError {
            kind: "DecisionId",
            reason: "expected dec_ + 64 lowercase hex",
        };
        let rest = s.strip_prefix("dec_").ok_or(bad.clone())?;
        if rest.len() != 64 || !rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(bad);
        }
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(rest, &mut bytes).map_err(|_| bad)?;
        Ok(Self(bytes))
    }
}

impl Serialize for DecisionId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for DecisionId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for DecisionId {
    fn schema_name() -> Cow<'static, str> {
        "DecisionId".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "pattern": "^dec_[0-9a-f]{64}$" })
    }
}

/// The engine's answer for one call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Decision {
    /// Wire version.
    pub v: WireVersion<1>,
    /// Deterministic id.
    pub id: DecisionId,
    /// Outcome.
    pub verdict: Verdict,
    /// What the runtime must do if the call proceeds.
    pub obligations: Vec<Obligation>,
    /// What the detectors found.
    pub findings: Vec<Finding>,
    /// Which stages ran, and whether inspection was complete.
    pub coverage: Coverage,
    /// Why, for people and for the agent.
    pub reasons: Vec<Reason>,
    /// Containment epoch used.
    pub epoch: Epoch,
    /// Policy bundle used.
    pub bundle: BundleDigest,
    /// Containment change proposed by this decision.
    pub transition: Option<ProposedTransition>,
    /// Enforce or only observe.
    pub mode: EnforceMode,
}

/// Outcome of a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Do not run the call.
    Deny,
    /// Wait for an approval.
    Hold,
    /// Run the call and apply the obligations.
    AllowWithObligations,
    /// Run the call.
    Allow,
    /// Unknown or missing: treated as `Deny`.
    #[serde(other)]
    Unspecified,
}

impl Verdict {
    /// The verdict to act on: `Unspecified` means `Deny`.
    pub fn effective(self) -> Self {
        match self {
            Self::Unspecified => Self::Deny,
            other => other,
        }
    }

    /// Rank for "most restrictive wins": lower is more restrictive.
    pub fn permissiveness(self) -> u8 {
        match self.effective() {
            Self::Unspecified | Self::Deny => 0,
            Self::Hold => 1,
            Self::AllowWithObligations => 2,
            Self::Allow => 3,
        }
    }

    /// The more restrictive of two verdicts.
    #[must_use]
    pub fn most_restrictive(self, other: Self) -> Self {
        if other.permissiveness() < self.permissiveness() {
            other.effective()
        } else {
            self.effective()
        }
    }
}

/// Something the runtime must do for an allowed call. An unknown obligation
/// decodes as [`Obligation::Unspecified`]; the runtime cannot fulfil it, so the
/// call is denied.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Obligation {
    /// Inject a brokered credential into the outbound request.
    InjectCredential {
        /// Credential to lease.
        credential: CredentialRef,
    },
    /// Mint a capability token for the target (the runtime fills in jti and times).
    MintCapability {
        /// Exact audience.
        aud: BoundedString<512>,
        /// Lifetime, at most 30 000 ms.
        #[schemars(range(max = 30000))]
        ttl_ms: u32,
    },
    /// Redact these fields before logging or forwarding.
    Redact {
        /// Fields to redact.
        fields: Vec<FieldPath>,
    },
    /// Hold for approval.
    RequireApproval {
        /// The approval to request.
        spec: Box<ApprovalSpec>,
    },
    /// Apply a rate limit.
    Throttle {
        /// The limit.
        rate: RateSpec,
    },
    /// Continue with fewer scopes.
    NarrowScope {
        /// Scopes that remain.
        scopes: Vec<Scope>,
    },
    /// Track the call in the in-flight registry.
    RecordInFlight,
    /// Unknown: the call is denied.
    #[serde(other)]
    Unspecified,
}

/// Something a detector found. Detectors only label; guardrails decide (doc 03b).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Finding {
    /// Detector id.
    pub rule: RuleId,
    /// Severity.
    pub severity: Severity,
    /// Field the match was in.
    pub field: FieldPath,
    /// Decodings applied before the match (e.g. base64, then URL).
    pub via: Vec<DecodeStep>,
    /// Labels added.
    pub labels: Vec<Label>,
}

/// Finding severity.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
    /// Unknown: treated as `Critical`.
    #[serde(other)]
    Unspecified,
}

/// One decoding applied by the normalizer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DecodeStep {
    /// Base64 or base64url.
    Base64,
    /// Percent-encoding.
    Url,
    /// Hex.
    Hex,
    /// HTML entities.
    Html,
    /// Unicode escapes.
    UnicodeEscape,
    /// Unicode normalization and confusable folding.
    Unicode,
    /// Gzip or deflate.
    Compression,
    /// Unknown.
    #[serde(other)]
    Unspecified,
}

/// What the engine inspected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Coverage {
    /// True only if every stage ran over all input.
    pub complete: bool,
    /// Stages that ran.
    pub stages: Vec<StageRun>,
    /// Work that was skipped, and why.
    pub skipped: Vec<Skip>,
}

/// One pipeline stage that ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StageRun {
    /// The stage.
    pub stage: Stage,
    /// Deterministic work units used (not wall time).
    pub steps: u32,
}

/// Work that was skipped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Skip {
    /// The stage.
    pub stage: Stage,
    /// Why.
    pub reason: SkipReason,
    /// Affected field, if any.
    pub field: Option<FieldPath>,
}

/// Engine pipeline stage (doc 03b).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Platform invariants (identity, binding, containment, delegation, scopes).
    Invariants,
    /// Typed fact extraction.
    Extract,
    /// Decoding and normalization.
    Normalize,
    /// Detectors.
    Detect,
    /// Session context (taint, sequences, counters).
    Session,
    /// Cedar guardrails.
    Guardrails,
    /// Unknown.
    #[serde(other)]
    Unspecified,
}

/// Why work was skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// Input was truncated.
    Truncated,
    /// The work budget ran out.
    BudgetExhausted,
    /// Too many nested decodings.
    DecodeDepth,
    /// The body exceeded the inspection limit.
    BodyTooLarge,
    /// Content type not supported.
    Unsupported,
    /// Not run because a platform invariant already denied the call.
    ShortCircuit,
    /// Unknown.
    #[serde(other)]
    Unspecified,
}

/// A reason for the verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Reason {
    /// Stable code.
    pub code: ReasonCode,
    /// Message template key.
    pub message_key: BoundedString<128>,
    /// Hint written for the agent.
    pub corrective: Option<Corrective>,
}

/// A hint the agent (an LLM) can act on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Corrective {
    /// The hint.
    pub message: BoundedString<512>,
}

/// Stable reason codes. The list is documented and only ever grows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    /// The caller's identity could not be verified.
    IdentityInvalid,
    /// The call does not match the binding it was authorized for.
    BindingMismatch,
    /// The call has no safe canonical form (doc 03 §4).
    BindingUnrepresentable,
    /// The agent or its delegation subtree is contained.
    Contained,
    /// The token or record is from an older containment epoch.
    EpochStale,
    /// The delegation chain is invalid or expired.
    DelegationInvalid,
    /// A detector matched a blocking rule.
    RuleBlock,
    /// A guardrail denied the call.
    PolicyDeny,
    /// The profile's default posture for this action class is deny
    /// (for example unknown tools in CI and server profiles).
    PostureDeny,
    /// The input is inconsistent (keys disagree, unsupported values).
    InputInvalid,
    /// A guardrail could not be evaluated (runtime error or invalid
    /// input); fails closed as a deny (doc 01 §7.3).
    PolicyError,
    /// The call needs a scope the agent does not have.
    ScopeDenied,
    /// Sensitive sink after untrusted input in the session.
    TaintedSink,
    /// A human approval is required.
    ApprovalRequired,
    /// A user's exception suppressed a guardrail for this call (doc 10
    /// §7.2.1); the key is `exception.<id>`.
    ExceptionApplied,
    /// Inspection was incomplete and policy requires completeness.
    CoverageIncomplete,
    /// A rate limit was hit.
    RateLimited,
    /// The policy bundle is too old.
    BundleStale,
    /// A contract version newer than this reader supports.
    VersionUnsupported,
    /// Internal engine error (never a panic).
    EngineError,
    /// Unknown code.
    #[serde(other)]
    Unspecified,
}

/// Enforce or only record what would have happened (rule promotion, doc 01b §12.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EnforceMode {
    /// Enforce the verdict.
    Enforce,
    /// Record only.
    Observe,
    /// Unknown: treated as `Enforce`.
    #[serde(other)]
    Unspecified,
}

impl EnforceMode {
    /// The mode to act on: `Unspecified` means `Enforce`.
    pub fn effective(self) -> Self {
        match self {
            Self::Unspecified => Self::Enforce,
            other => other,
        }
    }
}

/// A containment change the decision proposes; the containment authority applies it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProposedTransition {
    /// Target level.
    pub to: Level,
    /// The rule or guardrail that triggered it.
    pub trigger: RuleId,
    /// Also contain the agent's delegation subtree.
    pub subtree: bool,
    /// How long, if temporary.
    pub duration: Option<DurationMs>,
}
