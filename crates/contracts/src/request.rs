//! The canonical request and the principal making it (design doc 03 §2.1, §2.2).

use crate::binding::CallBinding;
use crate::primitives::{
    ActionClass, AgentId, BoundedString, FieldPath, Kid, Nonce16, RequestId, Scope, Sha256Digest,
    Signature, TenantId, Timestamp, WireVersion,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// One tool call, normalized by an adapter before the engine sees it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CanonicalRequest {
    /// Wire version.
    pub v: WireVersion<1>,
    /// Request id.
    pub id: RequestId,
    /// Where the call was intercepted.
    pub surface: Surface,
    /// The tool being called.
    pub tool: ToolRef,
    /// Server-side action class.
    pub action: ActionClass,
    /// Network target (proxy and MCP over HTTP only).
    pub target: Option<Target>,
    /// Call arguments, bounded by the body policy.
    #[schemars(extend("x-clampd-pii" = true))]
    pub args: serde_json::Value,
    /// Scannable strings extracted from the arguments.
    pub text_fields: Vec<TextField>,
    /// Binding of this exact call (doc 03 §4).
    pub binding: CallBinding,
    /// When the adapter received the call.
    pub received_at: Timestamp,
}

/// Where a call was intercepted. An unknown surface decodes as
/// [`Surface::Unspecified`], which the engine denies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Surface {
    /// A coding-agent hook.
    Hook {
        /// Which agent product.
        tool: HookTool,
    },
    /// The HTTP sidecar proxy.
    Proxy,
    /// The MCP wrapper.
    Mcp,
    /// The CI action.
    Ci,
    /// Unknown or missing: most restrictive.
    #[serde(other)]
    Unspecified,
}

/// Coding agent behind a hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HookTool {
    /// Claude Code.
    ClaudeCode,
    /// Cursor.
    Cursor,
    /// GitHub Copilot.
    Copilot,
    /// Unknown or missing.
    #[serde(other)]
    Unspecified,
}

/// The tool being called.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ToolRef {
    /// Tool name exactly as sent.
    pub name: BoundedString<256>,
    /// MCP server or upstream, if known.
    pub server: Option<BoundedString<256>>,
    /// Hash of the tool descriptor, for MCP rug-pull detection.
    pub descriptor_hash: Option<Sha256Digest>,
}

/// Network target of a proxied call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Target {
    /// URL scheme.
    pub scheme: Scheme,
    /// Host name or IP literal, lowercase.
    pub host: BoundedString<253>,
    /// Port.
    pub port: u16,
    /// Route template, e.g. `/vendors/{id}/bank-account`.
    pub path_template: BoundedString<1024>,
    /// HTTP method, uppercase.
    pub method: BoundedString<16>,
}

/// URL scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Scheme {
    /// `http`.
    Http,
    /// `https`.
    Https,
    /// Unknown: denied.
    #[serde(other)]
    Unspecified,
}

/// A scannable string extracted from the arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TextField {
    /// Where the text came from.
    pub path: FieldPath,
    /// The text, bounded by the body policy.
    #[schemars(extend("x-clampd-pii" = true))]
    pub text: String,
}

/// Who is calling: the verified agent and its delegation chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PrincipalContext {
    /// Tenant.
    pub tenant: TenantId,
    /// The calling agent.
    pub agent: AgentId,
    /// What kind of principal.
    pub kind: PrincipalKind,
    /// The human the agent acts for, if any.
    #[schemars(extend("x-clampd-pii" = true))]
    pub on_behalf_of: Option<UserRef>,
    /// Trust level. Unknown decodes as `Unspecified`, treated as `Untrusted`.
    pub trust: TrustLevel,
    /// Scopes granted at enrollment or by policy.
    pub granted_scopes: Vec<Scope>,
    /// Delegation chain from the root agent.
    pub chain: DelegationChain,
}

/// Kind of principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// A developer machine (hooks).
    Device,
    /// A CI job (GitHub OIDC).
    CiJob,
    /// A workload in a cluster (sidecar).
    Workload,
    /// Unknown: denied.
    #[serde(other)]
    Unspecified,
}

/// Trust level of a principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    /// Untrusted.
    Untrusted,
    /// Standard.
    Standard,
    /// Elevated.
    Elevated,
    /// Unknown: treated as `Untrusted`.
    #[serde(other)]
    Unspecified,
}

impl TrustLevel {
    /// The level to act on: `Unspecified` means `Untrusted`.
    pub fn effective(self) -> Self {
        match self {
            Self::Unspecified => Self::Untrusted,
            other => other,
        }
    }
}

/// Reference to a human user. The id is opaque (it may come from an IdP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UserRef {
    /// Opaque user id.
    pub id: BoundedString<256>,
    /// Display name, shown only in the UI.
    pub display: Option<BoundedString<256>>,
}

/// Maximum delegation depth.
pub const MAX_DELEGATION_HOPS: usize = 8;

/// Delegation chain (doc 03 §2.2). `hash = sha256(JCS(hops))`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct DelegationChain {
    /// The first principal in the chain.
    pub root: AgentId,
    /// Hops from the root, at most 8.
    #[schemars(length(max = 8))]
    pub hops: Vec<DelegationHop>,
    /// Hash of the hops.
    pub hash: Sha256Digest,
}

impl<'de> Deserialize<'de> for DelegationChain {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            root: AgentId,
            hops: Vec<DelegationHop>,
            hash: Sha256Digest,
        }
        let raw = Raw::deserialize(d)?;
        if raw.hops.len() > MAX_DELEGATION_HOPS {
            return Err(serde::de::Error::custom(
                "delegation chain longer than 8 hops",
            ));
        }
        Ok(Self {
            root: raw.root,
            hops: raw.hops,
            hash: raw.hash,
        })
    }
}

/// One delegation step, signed by the parent's workload key over JCS of the
/// hop without `sig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DelegationHop {
    /// Wire version.
    pub v: WireVersion<1>,
    /// Delegating agent.
    pub parent: AgentId,
    /// Receiving agent.
    pub child: AgentId,
    /// Task description.
    pub task: BoundedString<256>,
    /// Scopes delegated (a subset of the parent's).
    pub scopes: Vec<Scope>,
    /// Issued at.
    pub iat: Timestamp,
    /// Expires at.
    pub exp: Timestamp,
    /// Replay nonce.
    pub nonce: Nonce16,
    /// Signing key id.
    pub kid: Kid,
    /// Parent's signature.
    pub sig: Signature,
}
