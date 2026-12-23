//! Building blocks shared by every contract (design doc 03 §1): ids, time,
//! hashes, signatures, length-limited strings and wire versions.
//!
//! Every type here validates on decode, so a value that exists in memory is
//! always well formed.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

/// Why a value failed validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {kind}: {reason}")]
pub struct ParseError {
    /// The type being parsed.
    pub kind: &'static str,
    /// What was wrong.
    pub reason: &'static str,
}

const fn err(kind: &'static str, reason: &'static str) -> ParseError {
    ParseError { kind, reason }
}

/// Serialize and deserialize a type through its `Display` / `FromStr` text form.
macro_rules! string_serde {
    ($ty:ty) => {
        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = <Cow<'de, str>>::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// ---------------------------------------------------------------- ids

/// A UUIDv7 shown with a type prefix, e.g. `agt_0193f7c2a1b27c3d8e4f5a6b7c8d9e0f`
/// (prefix + 32 lowercase hex). Generation needs a clock and randomness, so it
/// lives in the runtime; contracts only parse and print.
macro_rules! prefixed_id {
    ($(#[$doc:meta])* $name:ident, $prefix:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name([u8; 16]);

        impl $name {
            /// The text prefix.
            pub const PREFIX: &'static str = $prefix;

            /// Wrap raw UUIDv7 bytes. Fails unless the version and variant bits are UUIDv7.
            pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, ParseError> {
                check_uuid_v7(&bytes, stringify!($name))?;
                Ok(Self(bytes))
            }

            /// The raw 16 bytes (the SQLite `BLOB(16)` form).
            pub fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}{}", $prefix, hex::encode(self.0))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{self}")
            }
        }

        impl FromStr for $name {
            type Err = ParseError;
            fn from_str(s: &str) -> Result<Self, ParseError> {
                let kind = stringify!($name);
                let rest = s.strip_prefix($prefix).ok_or(err(kind, "wrong prefix"))?;
                if rest.len() != 32 || !is_lower_hex(rest) {
                    return Err(err(kind, "expected 32 lowercase hex characters"));
                }
                let mut bytes = [0u8; 16];
                hex::decode_to_slice(rest, &mut bytes).map_err(|_| err(kind, "bad hex"))?;
                Self::from_bytes(bytes)
            }
        }

        string_serde!($name);

        impl JsonSchema for $name {
            fn schema_name() -> Cow<'static, str> {
                stringify!($name).into()
            }
            fn json_schema(_: &mut SchemaGenerator) -> Schema {
                json_schema!({
                    "type": "string",
                    "pattern": concat!("^", $prefix, "[0-9a-f]{12}7[0-9a-f]{3}[89ab][0-9a-f]{15}$"),
                    "description": concat!("UUIDv7 with the `", $prefix, "` prefix.")
                })
            }
        }
    };
}

fn check_uuid_v7(bytes: &[u8; 16], kind: &'static str) -> Result<(), ParseError> {
    let [_, _, _, _, _, _, version, _, variant, ..] = *bytes;
    if version >> 4 != 7 {
        return Err(err(kind, "not a UUIDv7"));
    }
    if variant >> 6 != 0b10 {
        return Err(err(kind, "not an RFC 9562 UUID variant"));
    }
    Ok(())
}

prefixed_id!(
    /// A tenant (organization).
    TenantId,
    "ten_"
);
prefixed_id!(
    /// An enrolled agent (device, CI job or workload).
    AgentId,
    "agt_"
);
prefixed_id!(
    /// An agent session.
    SessionId,
    "ses_"
);
prefixed_id!(
    /// One canonical request (one tool call).
    RequestId,
    "req_"
);
prefixed_id!(
    /// An approval request.
    ApprovalId,
    "apr_"
);
prefixed_id!(
    /// A license.
    LicenseId,
    "lic_"
);

/// Capability token id: a UUIDv7 in standard hyphenated lowercase form, as JWT `jti`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Jti([u8; 16]);

impl Jti {
    /// Wrap raw UUIDv7 bytes.
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, ParseError> {
        check_uuid_v7(&bytes, "Jti")?;
        Ok(Self(bytes))
    }
    /// The raw 16 bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for Jti {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let h = hex::encode(self.0);
        let (a, rest) = h.split_at(8);
        let (b, rest) = rest.split_at(4);
        let (c, rest) = rest.split_at(4);
        let (d, e) = rest.split_at(4);
        write!(f, "{a}-{b}-{c}-{d}-{e}")
    }
}

impl fmt::Debug for Jti {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Jti({self})")
    }
}

impl FromStr for Jti {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        let parts: Vec<&str> = s.split('-').collect();
        let lens: Vec<usize> = parts.iter().map(|p| p.len()).collect();
        if lens != [8, 4, 4, 4, 12] || !parts.iter().all(|p| is_lower_hex(p)) {
            return Err(err("Jti", "expected a lowercase hyphenated UUID"));
        }
        let mut bytes = [0u8; 16];
        hex::decode_to_slice(parts.concat(), &mut bytes).map_err(|_| err("Jti", "bad hex"))?;
        Self::from_bytes(bytes)
    }
}

string_serde!(Jti);

impl JsonSchema for Jti {
    fn schema_name() -> Cow<'static, str> {
        "Jti".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
            "description": "UUIDv7, hyphenated lowercase."
        })
    }
}

// ---------------------------------------------------------------- time

/// Unix time in milliseconds, UTC. The engine never reads the clock; callers pass it in.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct Timestamp(pub i64);

/// A duration in milliseconds.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct DurationMs(pub u64);

/// Containment epoch: monotonic per principal, starts at 1 (doc 03 §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct Epoch(#[schemars(range(min = 1))] u64);

impl Epoch {
    /// The epoch of a principal that has never been contained.
    pub const INITIAL: Self = Self(1);

    /// Wrap a value; zero is invalid.
    pub fn new(value: u64) -> Result<Self, ParseError> {
        if value == 0 {
            return Err(err("Epoch", "must be at least 1"));
        }
        Ok(Self(value))
    }

    /// The numeric value.
    pub fn get(self) -> u64 {
        self.0
    }

    /// The next epoch, or `None` on overflow.
    pub fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }
}

impl<'de> Deserialize<'de> for Epoch {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::new(u64::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------- hashes and signatures

/// A SHA-256 digest, written `sha256:<64 lowercase hex>`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sha256Digest(pub [u8; 32]);

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", hex::encode(self.0))
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl FromStr for Sha256Digest {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        let rest = s
            .strip_prefix("sha256:")
            .ok_or(err("Sha256Digest", "missing sha256: prefix"))?;
        if rest.len() != 64 || !is_lower_hex(rest) {
            return Err(err("Sha256Digest", "expected 64 lowercase hex characters"));
        }
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(rest, &mut bytes).map_err(|_| err("Sha256Digest", "bad hex"))?;
        Ok(Self(bytes))
    }
}

string_serde!(Sha256Digest);

impl JsonSchema for Sha256Digest {
    fn schema_name() -> Cow<'static, str> {
        "Sha256Digest".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" })
    }
}

/// An Ed25519 signature, base64url without padding (86 characters).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Signature(pub [u8; 64]);

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&URL_SAFE_NO_PAD.encode(self.0))
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({self})")
    }
}

impl FromStr for Signature {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        decode_b64_exact::<64>(s, "Signature").map(Self)
    }
}

string_serde!(Signature);

impl JsonSchema for Signature {
    fn schema_name() -> Cow<'static, str> {
        "Signature".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "pattern": "^[A-Za-z0-9_-]{86}$",
            "description": "Ed25519 signature, base64url without padding."
        })
    }
}

/// A 16-byte nonce, base64url without padding (22 characters).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nonce16(pub [u8; 16]);

impl fmt::Display for Nonce16 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&URL_SAFE_NO_PAD.encode(self.0))
    }
}

impl fmt::Debug for Nonce16 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Nonce16({self})")
    }
}

impl FromStr for Nonce16 {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        decode_b64_exact::<16>(s, "Nonce16").map(Self)
    }
}

string_serde!(Nonce16);

impl JsonSchema for Nonce16 {
    fn schema_name() -> Cow<'static, str> {
        "Nonce16".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "pattern": "^[A-Za-z0-9_-]{22}$" })
    }
}

fn decode_b64_exact<const N: usize>(s: &str, kind: &'static str) -> Result<[u8; N], ParseError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| err(kind, "not base64url without padding"))?;
    let out: [u8; N] = bytes.try_into().map_err(|_| err(kind, "wrong length"))?;
    // Reject non-canonical encodings (stray low bits in the last character).
    if URL_SAFE_NO_PAD.encode(out) != s {
        return Err(err(kind, "non-canonical base64url"));
    }
    Ok(out)
}

// ---------------------------------------------------------------- strings

/// A UTF-8 string of at most `MAX` bytes, checked on decode.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct BoundedString<const MAX: usize>(String);

impl<const MAX: usize> BoundedString<MAX> {
    /// Wrap a string; fails if it is longer than `MAX` bytes.
    pub fn new(s: impl Into<String>) -> Result<Self, ParseError> {
        let s = s.into();
        if s.len() > MAX {
            return Err(err("BoundedString", "too long"));
        }
        Ok(Self(s))
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The longest prefix of `s` that fits, cut at a character boundary.
    pub fn truncated(s: &str) -> Self {
        let mut end = s.len().min(MAX);
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        Self(s.get(..end).unwrap_or_default().to_owned())
    }

    /// For crate constants known to fit. Truncation can't happen silently:
    /// tests cover every call site.
    pub(crate) fn from_const(s: &'static str) -> Self {
        debug_assert!(s.len() <= MAX, "constant longer than its bound");
        Self(s.to_owned())
    }
}

impl<const MAX: usize> fmt::Debug for BoundedString<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl<const MAX: usize> fmt::Display for BoundedString<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de, const MAX: usize> Deserialize<'de> for BoundedString<MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

impl<const MAX: usize> JsonSchema for BoundedString<MAX> {
    fn inline_schema() -> bool {
        true
    }
    fn schema_name() -> Cow<'static, str> {
        format!("BoundedString{MAX}").into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "maxLength": MAX,
            "description": format!("At most {MAX} UTF-8 bytes.")
        })
    }
}

/// A string restricted to a token alphabet, checked on decode.
macro_rules! token_string {
    ($(#[$doc:meta])* $name:ident, max = $max:literal, pattern = $pattern:literal, valid = $valid:expr) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            /// The text.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({:?})", stringify!($name), self.0)
            }
        }

        impl FromStr for $name {
            type Err = ParseError;
            fn from_str(s: &str) -> Result<Self, ParseError> {
                let valid: fn(&str) -> bool = $valid;
                if s.is_empty() || s.len() > $max || !valid(s) {
                    return Err(err(stringify!($name), concat!("must match ", $pattern)));
                }
                Ok(Self(s.to_owned()))
            }
        }

        string_serde!($name);

        impl JsonSchema for $name {
            fn schema_name() -> Cow<'static, str> {
                stringify!($name).into()
            }
            fn json_schema(_: &mut SchemaGenerator) -> Schema {
                json_schema!({ "type": "string", "pattern": $pattern, "maxLength": $max })
            }
        }
    };
}

fn is_ident_segment(seg: &str) -> bool {
    let mut bytes = seg.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z'))
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

token_string!(
    /// Server-side action taxonomy id, e.g. `vendor.bank_change` or `shell.exec`.
    /// Never taken from labels the agent supplies (doc 04, A4).
    ActionClass,
    max = 64,
    pattern = "^[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)*$",
    valid = |s| s.split('.').all(is_ident_segment)
);

token_string!(
    /// A permission scope, e.g. `db:read:users` or `payments:create`.
    Scope,
    max = 128,
    pattern = "^[a-z0-9_*.-]+(:[a-z0-9_*.-]+)*$",
    valid = |s| s.split(':').all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'*' | b'.' | b'-'))
    })
);

token_string!(
    /// Signing key id, e.g. `cap-2026-12-a`.
    Kid,
    max = 64,
    pattern = "^[A-Za-z0-9._-]+$",
    valid = |s| s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
);

token_string!(
    /// Detector or guardrail id, e.g. `baseline/ssrf-metadata` or `R013`.
    RuleId,
    max = 128,
    pattern = "^[A-Za-z0-9._/:-]+$",
    valid = |s| s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b':' | b'-'))
);

token_string!(
    /// A finding label, e.g. `ssrf` or `prompt_injection`.
    Label,
    max = 64,
    pattern = "^[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)*$",
    valid = |s| s.split('.').all(is_ident_segment)
);

/// Path of a field inside a request, e.g. `args.command` or `body.iban`.
pub type FieldPath = BoundedString<256>;

/// Reference to a credential held by the secret broker, e.g. `erp/vendors-write`.
pub type CredentialRef = BoundedString<256>;

// ---------------------------------------------------------------- versions

/// A wire version (`v`) that the reader supports: `1..=MAX`. A newer version
/// is rejected on decode, and the fail matrix decides what happens next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct WireVersion<const MAX: u16>(u16);

impl<const MAX: u16> WireVersion<MAX> {
    /// The newest version this build writes.
    pub const CURRENT: Self = Self(MAX);

    /// The numeric value.
    pub fn get(self) -> u16 {
        self.0
    }
}

impl<const MAX: u16> Default for WireVersion<MAX> {
    fn default() -> Self {
        Self::CURRENT
    }
}

impl<'de, const MAX: u16> Deserialize<'de> for WireVersion<MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = u16::deserialize(d)?;
        if v == 0 || v > MAX {
            return Err(serde::de::Error::custom(format!(
                "unsupported version {v} (this reader supports 1..={MAX})"
            )));
        }
        Ok(Self(v))
    }
}

impl<const MAX: u16> JsonSchema for WireVersion<MAX> {
    fn inline_schema() -> bool {
        true
    }
    fn schema_name() -> Cow<'static, str> {
        "WireVersion".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "integer", "minimum": 1, "maximum": MAX })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V7: &str = "0193f7c2a1b27c3d8e4f5a6b7c8d9e0f";

    #[test]
    fn prefixed_ids_round_trip_and_are_strict() {
        let id: AgentId = format!("agt_{V7}").parse().unwrap();
        assert_eq!(id.to_string(), format!("agt_{V7}"));
        assert!(
            format!("ten_{V7}").parse::<AgentId>().is_err(),
            "wrong prefix"
        );
        assert!(
            format!("agt_{}", V7.to_uppercase())
                .parse::<AgentId>()
                .is_err(),
            "uppercase"
        );
        assert!(
            "agt_0193f7c2a1b24c3d8e4f5a6b7c8d9e0f"
                .parse::<AgentId>()
                .is_err(),
            "v4"
        );
        assert!(
            "agt_0193f7c2a1b27c3d0e4f5a6b7c8d9e0f"
                .parse::<AgentId>()
                .is_err(),
            "variant"
        );
        assert!(format!("agt_{V7}0").parse::<AgentId>().is_err(), "length");
    }

    #[test]
    fn jti_is_hyphenated_uuid_v7() {
        let jti: Jti = "0193f7c2-a1b2-7c3d-8e4f-5a6b7c8d9e0f".parse().unwrap();
        assert_eq!(jti.to_string(), "0193f7c2-a1b2-7c3d-8e4f-5a6b7c8d9e0f");
        assert!(V7.parse::<Jti>().is_err());
    }

    #[test]
    fn epoch_starts_at_one() {
        assert!(serde_json::from_str::<Epoch>("0").is_err());
        assert_eq!(serde_json::from_str::<Epoch>("1").unwrap(), Epoch::INITIAL);
        assert_eq!(Epoch::new(u64::MAX).unwrap().next(), None);
    }

    #[test]
    fn signatures_and_nonces_are_canonical_base64url() {
        let sig = Signature([7u8; 64]);
        let text = sig.to_string();
        assert_eq!(text.len(), 86);
        assert_eq!(text.parse::<Signature>().unwrap(), sig);
        assert!(format!("{text}=").parse::<Signature>().is_err(), "padding");
        let nonce = Nonce16([255u8; 16]);
        let text = nonce.to_string();
        assert_eq!(text.parse::<Nonce16>().unwrap(), nonce);
        // Same decoded bytes, different trailing bits: must be rejected.
        let mut tweaked = text.clone();
        tweaked.pop();
        tweaked.push('_');
        assert_ne!(tweaked, text);
        assert!(tweaked.parse::<Nonce16>().is_err());
    }

    #[test]
    fn token_strings_validate() {
        assert!("vendor.bank_change".parse::<ActionClass>().is_ok());
        for bad in ["", "Vendor.x", "vendor..x", ".x", "x.", "x-y", "1x"] {
            assert!(bad.parse::<ActionClass>().is_err(), "{bad:?}");
        }
        assert!("db:read:users".parse::<Scope>().is_ok());
        assert!("db::read".parse::<Scope>().is_err());
        assert!("cap-2026-12-a".parse::<Kid>().is_ok());
        assert!("cap 1".parse::<Kid>().is_err());
    }

    #[test]
    fn bounded_strings_reject_overlong_input() {
        assert!(serde_json::from_str::<BoundedString<3>>("\"abc\"").is_ok());
        assert!(serde_json::from_str::<BoundedString<3>>("\"abcd\"").is_err());
        assert!(serde_json::from_str::<BoundedString<3>>("\"é\"").is_ok()); // 2 bytes
        assert!(serde_json::from_str::<BoundedString<3>>("\"éé\"").is_err()); // 4 bytes
    }

    #[test]
    fn versions_newer_than_supported_are_rejected() {
        assert!(serde_json::from_str::<WireVersion<1>>("1").is_ok());
        assert!(serde_json::from_str::<WireVersion<1>>("2").is_err());
        assert!(serde_json::from_str::<WireVersion<1>>("0").is_err());
    }
}
