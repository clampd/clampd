//! Call bindings (design doc 03 §4).
//!
//! A call binding is a hash of the exact tool call a decision, approval or
//! capability token applies to. If the agent changes the tool or any argument,
//! the binding changes and the token or approval no longer applies.
//!
//! Text form: `<version>:sha256:<64 lowercase hex>`, for example
//! `b2:sha256:3f…`. It is used unchanged in the capability token `bnd` claim.
//!
//! - **`b2`** (default): `sha256("clampd/binding/v2" ‖ 0x00 ‖ tool_id ‖ 0x00 ‖ JCS(params))`.
//! - **`b1`** (compatibility with the old SDKs): `sha256(legacy({"params": params, "tool": tool}))`.

use crate::canonical::{self, CanonicalError};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;

/// Domain-separation tag for `b2`.
pub const B2_DOMAIN: &str = "clampd/binding/v2";

/// Longest tool id accepted (bytes). Matches `ToolRef.name` (doc 03 §2.1).
pub const MAX_TOOL_ID_LEN: usize = 256;

/// Binding format version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BindingVersion {
    /// Old Clampd format, kept for SDK parity. No domain separation.
    B1,
    /// RFC 8785 based format with domain separation. Default.
    B2,
}

impl BindingVersion {
    /// The prefix used in the text form.
    pub fn prefix(self) -> &'static str {
        match self {
            Self::B1 => "b1",
            Self::B2 => "b2",
        }
    }
}

/// Hash of one exact tool call.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CallBinding {
    version: BindingVersion,
    digest: [u8; 32],
}

/// Why a binding could not be computed or parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BindingError {
    /// The tool id is empty, too long or contains a NUL byte (which would make
    /// the `b2` framing ambiguous).
    #[error("invalid tool id: {0}")]
    InvalidToolId(&'static str),
    /// The parameters have no canonical form (`ReasonCode::BindingUnrepresentable`).
    #[error("parameters cannot be canonicalized: {0}")]
    Unrepresentable(#[from] CanonicalError),
    /// The text form is malformed.
    #[error("malformed call binding")]
    Malformed,
}

impl CallBinding {
    /// Compute the default (`b2`) binding.
    pub fn compute(tool_id: &str, params: &Value) -> Result<Self, BindingError> {
        Self::compute_b2(tool_id, params)
    }

    /// Compute a `b2` binding.
    pub fn compute_b2(tool_id: &str, params: &Value) -> Result<Self, BindingError> {
        check_tool_id(tool_id)?;
        let mut jcs = String::new();
        canonical::write_jcs(params, &mut jcs)?;
        let mut h = Sha256::new();
        h.update(B2_DOMAIN.as_bytes());
        h.update([0u8]);
        h.update(tool_id.as_bytes());
        h.update([0u8]);
        h.update(jcs.as_bytes());
        Ok(Self {
            version: BindingVersion::B2,
            digest: h.finalize().into(),
        })
    }

    /// Compute a `b1` binding, byte-compatible with the old
    /// `ag-common::contract_hash::call_binding`.
    pub fn compute_b1(tool: &str, params: &Value) -> Self {
        let mut map = serde_json::Map::new();
        map.insert("params".to_owned(), params.clone());
        map.insert("tool".to_owned(), Value::String(tool.to_owned()));
        let mut text = String::new();
        canonical::write_legacy(&Value::Object(map), &mut text);
        Self {
            version: BindingVersion::B1,
            digest: Sha256::digest(text.as_bytes()).into(),
        }
    }

    /// Recompute this binding's version over a received call and compare.
    pub fn matches(&self, tool_id: &str, params: &Value) -> bool {
        let recomputed = match self.version {
            BindingVersion::B1 => Ok(Self::compute_b1(tool_id, params)),
            BindingVersion::B2 => Self::compute_b2(tool_id, params),
        };
        recomputed.is_ok_and(|r| r == *self)
    }

    /// The format version.
    pub fn version(&self) -> BindingVersion {
        self.version
    }

    /// The raw SHA-256 digest.
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// The digest as 64 lowercase hex characters.
    pub fn digest_hex(&self) -> String {
        hex::encode(self.digest)
    }
}

fn check_tool_id(tool_id: &str) -> Result<(), BindingError> {
    if tool_id.is_empty() {
        return Err(BindingError::InvalidToolId("empty"));
    }
    if tool_id.len() > MAX_TOOL_ID_LEN {
        return Err(BindingError::InvalidToolId("longer than 256 bytes"));
    }
    if tool_id.contains('\0') {
        return Err(BindingError::InvalidToolId("contains NUL"));
    }
    Ok(())
}

impl fmt::Display for CallBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:sha256:{}", self.version.prefix(), self.digest_hex())
    }
}

impl fmt::Debug for CallBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CallBinding({self})")
    }
}

impl FromStr for CallBinding {
    type Err = BindingError;

    /// Strict parse: exact prefix, lowercase hex only, exact length.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (version, rest) = if let Some(rest) = s.strip_prefix("b2:sha256:") {
            (BindingVersion::B2, rest)
        } else if let Some(rest) = s.strip_prefix("b1:sha256:") {
            (BindingVersion::B1, rest)
        } else {
            return Err(BindingError::Malformed);
        };
        if rest.len() != 64 || !rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(BindingError::Malformed);
        }
        let mut digest = [0u8; 32];
        hex::decode_to_slice(rest, &mut digest).map_err(|_| BindingError::Malformed)?;
        Ok(Self { version, digest })
    }
}

impl Serialize for CallBinding {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CallBinding {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl schemars::JsonSchema for CallBinding {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "CallBinding".into()
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^b[12]:sha256:[0-9a-f]{64}$",
            "description": "Hash of one exact tool call (doc 03 §4)."
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn text_form_round_trips() {
        let b = CallBinding::compute("db.query", &json!({"sql": "SELECT 1"})).unwrap();
        let text = b.to_string();
        assert!(text.starts_with("b2:sha256:"));
        assert_eq!(text.len(), "b2:sha256:".len() + 64);
        assert_eq!(text.parse::<CallBinding>().unwrap(), b);
        let via_serde: CallBinding =
            serde_json::from_value(serde_json::to_value(b).unwrap()).unwrap();
        assert_eq!(via_serde, b);
    }

    #[test]
    fn parse_is_strict() {
        let good = "b2:sha256:".to_owned() + &"a".repeat(64);
        assert!(good.parse::<CallBinding>().is_ok());
        for bad in [
            "b3:sha256:".to_owned() + &"a".repeat(64),
            "b2:sha256:".to_owned() + &"A".repeat(64),
            "b2:sha256:".to_owned() + &"a".repeat(63),
            "b2:sha256:".to_owned() + &"a".repeat(65),
            "sha256:".to_owned() + &"a".repeat(64),
            "B2:sha256:".to_owned() + &"a".repeat(64),
            " b2:sha256:".to_owned() + &"a".repeat(64),
        ] {
            assert_eq!(
                bad.parse::<CallBinding>(),
                Err(BindingError::Malformed),
                "{bad}"
            );
        }
    }

    #[test]
    fn any_change_to_the_call_changes_the_binding() {
        let base = CallBinding::compute("pay", &json!({"amount": 100, "to": "A"})).unwrap();
        assert!(base.matches("pay", &json!({"to": "A", "amount": 100})));
        assert!(!base.matches("pay", &json!({"amount": 101, "to": "A"})));
        assert!(!base.matches("pay", &json!({"amount": 100, "to": "B"})));
        assert!(!base.matches("pay2", &json!({"amount": 100, "to": "A"})));
        assert!(!base.matches("pay", &json!({"amount": 100, "to": "A", "memo": ""})));
    }

    #[test]
    fn versions_never_match_each_other() {
        let params = json!({"sql": "SELECT 1"});
        let b1 = CallBinding::compute_b1("db.query", &params);
        let b2 = CallBinding::compute_b2("db.query", &params).unwrap();
        assert_ne!(b1.digest(), b2.digest());
        assert!(b1.matches("db.query", &params));
        assert!(b2.matches("db.query", &params));
    }

    #[test]
    fn tool_id_framing_is_unambiguous() {
        // Moving bytes between tool id and params must change the hash.
        let a = CallBinding::compute("a", &json!("b|c")).unwrap();
        let b = CallBinding::compute("a|b", &json!("c")).unwrap();
        assert_ne!(a, b);
        assert_eq!(
            CallBinding::compute("a\0b", &json!({})),
            Err(BindingError::InvalidToolId("contains NUL"))
        );
        assert_eq!(
            CallBinding::compute("", &json!({})),
            Err(BindingError::InvalidToolId("empty"))
        );
        assert!(CallBinding::compute(&"x".repeat(257), &json!({})).is_err());
    }
}
