//! Capability token wire format (design doc 03 §3). Signing and verification
//! live in the runtime; this module only defines and validates the shapes.

use crate::binding::CallBinding;
use crate::decision::BundleDigest;
use crate::primitives::{
    ActionClass, AgentId, BoundedString, Epoch, Jti, Kid, Sha256Digest, TenantId, Timestamp,
    WireVersion,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Required `typ`.
pub const CAPABILITY_TYP: &str = "clampd-cap+jwt";
/// Required `alg`.
pub const CAPABILITY_ALG: &str = "EdDSA";
/// Longest allowed lifetime.
pub const MAX_CAPABILITY_TTL_MS: i64 = 30_000;
/// HTTP header that carries the token.
pub const CAPABILITY_HEADER: &str = "Clampd-Capability";

/// JWS protected header. The verifier requires exactly these three members;
/// anything else (`crit`, `jku`, `x5u`, …) is rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapabilityHeader {
    /// Must be `EdDSA`.
    pub alg: BoundedString<16>,
    /// Must be `clampd-cap+jwt`.
    pub typ: BoundedString<32>,
    /// Signing key id.
    pub kid: Kid,
}

impl CapabilityHeader {
    /// Header for a key.
    pub fn new(kid: Kid) -> Self {
        Self {
            alg: BoundedString::from_const(CAPABILITY_ALG),
            typ: BoundedString::from_const(CAPABILITY_TYP),
            kid,
        }
    }

    /// Check `alg` and `typ`. The algorithm used to verify comes from the key,
    /// never from this header.
    pub fn validate(&self) -> Result<(), TokenError> {
        if self.alg.as_str() != CAPABILITY_ALG {
            return Err(TokenError::Algorithm);
        }
        if self.typ.as_str() != CAPABILITY_TYP {
            return Err(TokenError::Type);
        }
        Ok(())
    }
}

/// Token claims. Times are Unix **milliseconds**, unlike standard JWT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CapabilityClaims {
    /// Wire version.
    pub v: WireVersion<1>,
    /// Token id, single use.
    pub jti: Jti,
    /// Issuer, e.g. `clampd:ten_…:replica-7`.
    pub iss: BoundedString<256>,
    /// Exact audience (one value).
    pub aud: BoundedString<512>,
    /// Agent.
    pub sub: AgentId,
    /// Tenant.
    pub ten: TenantId,
    /// Action class.
    pub act: ActionClass,
    /// Binding of the exact call.
    pub bnd: CallBinding,
    /// Delegation chain hash.
    pub chn: Sha256Digest,
    /// Containment epoch.
    pub epc: Epoch,
    /// Policy bundle.
    pub bdl: BundleDigest,
    /// Issued at (ms).
    pub iat: Timestamp,
    /// Expires at (ms), at most 30 s after `iat`.
    pub exp: Timestamp,
}

impl CapabilityClaims {
    /// Check the lifetime rule (0 < exp − iat ≤ 30 000 ms).
    pub fn validate_lifetime(&self) -> Result<(), TokenError> {
        let ttl = self
            .exp
            .0
            .checked_sub(self.iat.0)
            .ok_or(TokenError::Lifetime)?;
        if ttl <= 0 || ttl > MAX_CAPABILITY_TTL_MS {
            return Err(TokenError::Lifetime);
        }
        Ok(())
    }
}

/// Token validation failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    /// `alg` is not `EdDSA`.
    #[error("unsupported algorithm")]
    Algorithm,
    /// `typ` is not `clampd-cap+jwt`.
    #[error("wrong token type")]
    Type,
    /// Lifetime is not within (0, 30 s].
    #[error("invalid lifetime")]
    Lifetime,
}
