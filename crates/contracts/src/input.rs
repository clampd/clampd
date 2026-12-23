//! What the engine decides on (design doc 01 §12.2): everything one call
//! needs, gathered by the runtime. The engine reads nothing else.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::containment::ContainmentRecord;
use crate::primitives::{BoundedString, Nonce16, Timestamp, WireVersion};
use crate::request::{CanonicalRequest, PrincipalContext};
use crate::session::{Baseline, SessionState};

/// Input of `Engine::decide`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DecisionInput {
    /// Wire version.
    pub v: WireVersion<1>,
    /// The call.
    pub request: CanonicalRequest,
    /// Who is calling; verified by the runtime's identity port.
    pub principal: PrincipalContext,
    /// The agent's enrollment attributes.
    pub agent: AgentProfile,
    /// The principal's containment record (a fresh `Observe` record if none).
    pub containment: ContainmentRecord,
    /// The session before this call (a new session if none).
    pub session: SessionState,
    /// The agent's baseline on this surface, if any.
    pub baseline: Option<Baseline>,
    /// Counters maintained by the runtime (03b §4.4).
    pub counters: Counters,
    /// Paths for resolving file facts.
    pub workspace: Workspace,
    /// Decision time.
    pub now: Timestamp,
    /// Random nonce for the decision id.
    pub nonce: Nonce16,
}

/// Agent attributes from enrollment, visible to guardrails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AgentProfile {
    /// Groups the agent belongs to, ancestors included (at most 32).
    #[schemars(length(max = 32))]
    pub groups: Vec<BoundedString<128>>,
    /// Owning team.
    pub owner: BoundedString<128>,
    /// Environment, e.g. `prod`.
    pub environment: BoundedString<64>,
}

/// Counters the runtime keeps; absent means unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct Counters {
    /// Spend in the last 24 h, minor units.
    pub spend_24h_minor: Option<i64>,
    /// Calls in the last minute.
    pub calls_1m: Option<i64>,
    /// External sends in the last hour.
    pub external_sends_1h: Option<i64>,
}

/// Paths from the calling environment, never from the engine's process.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct Workspace {
    /// Working directory of the agent.
    pub cwd: Option<BoundedString<4096>>,
    /// The user's home directory (for `~`).
    pub home: Option<BoundedString<4096>>,
    /// Workspace root.
    pub root: Option<BoundedString<4096>>,
    /// Other directories that count as inside the workspace (temp
    /// directory, tool caches), chosen by the adapter; at most 8.
    #[serde(default)]
    #[schemars(length(max = 8))]
    pub extra_roots: Vec<BoundedString<4096>>,
}
