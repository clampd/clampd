//! Contract behaviour: examples round-trip, schemas match, unknown values are
//! restrictive, versions and limits are enforced (design doc 03 §1).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use clampd_contracts::approval::{ApprovalSpec, ApprovalState, InFlight};
use clampd_contracts::containment::{ContainmentRecord, Level};
use clampd_contracts::decision::{Decision, Obligation, Verdict};
use clampd_contracts::input::DecisionInput;
use clampd_contracts::request::{CanonicalRequest, PrincipalContext, Surface, TrustLevel};
use clampd_contracts::session::{Baseline, SessionState};
use clampd_contracts::token::{CapabilityClaims, CapabilityHeader, TokenError};
use schemars::JsonSchema;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::path::PathBuf;

fn examples() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/examples.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Every top-level contract, with its name. `schema/` holds one file per entry.
macro_rules! for_each_contract {
    ($m:ident) => {
        $m!(CanonicalRequest);
        $m!(PrincipalContext);
        $m!(Decision);
        $m!(ContainmentRecord);
        $m!(SessionState);
        $m!(DecisionInput);
        $m!(Baseline);
        $m!(ApprovalSpec);
        $m!(ApprovalState);
        $m!(InFlight);
        $m!(CapabilityHeader);
        $m!(CapabilityClaims);
    };
}

fn schema_of<T: JsonSchema>() -> Value {
    serde_json::to_value(schemars::schema_for!(T)).unwrap()
}

fn check_example<T: Serialize + DeserializeOwned + JsonSchema>(name: &str, all: &Value) {
    let example = &all[name];
    assert!(!example.is_null(), "no example for {name}");
    let parsed: T =
        serde_json::from_value(example.clone()).unwrap_or_else(|e| panic!("{name}: {e}"));
    let back = serde_json::to_value(&parsed).unwrap();
    assert_eq!(&back, example, "{name} does not re-encode to the same JSON");
    let schema = schema_of::<T>();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = validator
        .iter_errors(example)
        .map(|e| e.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "{name} example fails its schema: {errors:?}"
    );
}

#[test]
fn examples_round_trip_and_match_their_schemas() {
    let all = examples();
    macro_rules! check {
        ($t:ident) => {
            check_example::<$t>(stringify!($t), &all)
        };
    }
    for_each_contract!(check);
}

/// Object keys sorted, whatever map type serde_json was built with: a
/// workspace build can enable `preserve_order` (cedar-policy does).
fn sorted(v: serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(String, serde_json::Value)> = map.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            serde_json::Value::Object(entries.into_iter().map(|(k, v)| (k, sorted(v))).collect())
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(sorted).collect())
        }
        other => other,
    }
}

/// Generated schemas are committed in `schema/`. Set CLAMPD_UPDATE_SCHEMAS=1 to rewrite them.
#[test]
fn committed_schemas_are_up_to_date() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("schema");
    let update = std::env::var_os("CLAMPD_UPDATE_SCHEMAS").is_some();
    let mut stale = Vec::new();
    macro_rules! check {
        ($t:ident) => {{
            let text = serde_json::to_string_pretty(&sorted(schema_of::<$t>())).unwrap() + "\n";
            let path = dir.join(concat!(stringify!($t), ".schema.json"));
            if update {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(&path, &text).unwrap();
            } else if std::fs::read_to_string(&path).ok().as_deref() != Some(text.as_str()) {
                stale.push(stringify!($t));
            }
        }};
    }
    for_each_contract!(check);
    assert!(
        stale.is_empty(),
        "stale schemas {stale:?}: run CLAMPD_UPDATE_SCHEMAS=1 cargo test -p clampd-contracts --test contracts"
    );
}

#[test]
fn personal_data_fields_are_marked_in_the_schema() {
    let text = serde_json::to_string(&schema_of::<CanonicalRequest>()).unwrap();
    assert!(text.contains("x-clampd-pii"));
    let text = serde_json::to_string(&schema_of::<PrincipalContext>()).unwrap();
    assert!(text.contains("x-clampd-pii"));
}

#[test]
fn unknown_enum_values_mean_the_most_restrictive_option() {
    let v: Verdict = serde_json::from_value(json!("maybe_allow")).unwrap();
    assert_eq!(v, Verdict::Unspecified);
    assert_eq!(v.effective(), Verdict::Deny);
    assert_eq!(Verdict::Allow.most_restrictive(v), Verdict::Deny);

    let level: Level = serde_json::from_value(json!("frozen")).unwrap();
    assert_eq!(level.effective(), Level::Suspend);
    assert!(level.blocks_all_calls());

    let trust: TrustLevel = serde_json::from_value(json!("superuser")).unwrap();
    assert_eq!(trust.effective(), TrustLevel::Untrusted);

    let surface: Surface = serde_json::from_value(json!({"type": "browser", "x": 1})).unwrap();
    assert_eq!(surface, Surface::Unspecified);

    let ob: Obligation =
        serde_json::from_value(json!({"type": "teleport", "where": "mars"})).unwrap();
    assert_eq!(ob, Obligation::Unspecified);
}

#[test]
fn most_restrictive_verdict_wins() {
    use Verdict::*;
    assert_eq!(Allow.most_restrictive(Hold), Hold);
    assert_eq!(Hold.most_restrictive(AllowWithObligations), Hold);
    assert_eq!(Deny.most_restrictive(Allow), Deny);
    assert_eq!(
        AllowWithObligations.most_restrictive(Allow),
        AllowWithObligations
    );
}

#[test]
fn newer_versions_are_rejected_and_unknown_fields_ignored() {
    let all = examples();
    let mut newer = all["Decision"].clone();
    newer["v"] = json!(2);
    assert!(serde_json::from_value::<Decision>(newer).is_err());

    let mut extended = all["Decision"].clone();
    extended["added_in_a_later_release"] = json!(true);
    assert!(serde_json::from_value::<Decision>(extended).is_ok());
}

#[test]
fn token_header_is_strict() {
    let all = examples();
    let header: CapabilityHeader = serde_json::from_value(all["CapabilityHeader"].clone()).unwrap();
    assert_eq!(header.validate(), Ok(()));
    assert_eq!(
        header,
        CapabilityHeader::new("cap-2026-12-a".parse().unwrap())
    );

    let mut crit = all["CapabilityHeader"].clone();
    crit["crit"] = json!(["exp"]);
    assert!(
        serde_json::from_value::<CapabilityHeader>(crit).is_err(),
        "extra members rejected"
    );

    for (field, value, want) in [
        ("alg", "none", TokenError::Algorithm),
        ("alg", "HS256", TokenError::Algorithm),
        ("typ", "JWT", TokenError::Type),
    ] {
        let mut h = all["CapabilityHeader"].clone();
        h[field] = json!(value);
        let h: CapabilityHeader = serde_json::from_value(h).unwrap();
        assert_eq!(h.validate(), Err(want), "{field}={value}");
    }
}

#[test]
fn token_lifetime_is_at_most_30_seconds() {
    let all = examples();
    let claims: CapabilityClaims = serde_json::from_value(all["CapabilityClaims"].clone()).unwrap();
    assert_eq!(claims.validate_lifetime(), Ok(()));
    for (iat, exp) in [(0, 30_001), (10, 10), (10, 5), (i64::MIN, i64::MAX)] {
        let mut c = claims.clone();
        c.iat.0 = iat;
        c.exp.0 = exp;
        assert_eq!(
            c.validate_lifetime(),
            Err(TokenError::Lifetime),
            "iat={iat} exp={exp}"
        );
    }
}

#[test]
fn delegation_chains_are_limited_to_eight_hops() {
    let all = examples();
    let mut ctx = all["PrincipalContext"].clone();
    let hop = ctx["chain"]["hops"][0].clone();
    ctx["chain"]["hops"] = Value::Array(vec![hop.clone(); 8]);
    assert!(serde_json::from_value::<PrincipalContext>(ctx.clone()).is_ok());
    ctx["chain"]["hops"] = Value::Array(vec![hop; 9]);
    assert!(serde_json::from_value::<PrincipalContext>(ctx).is_err());
}

#[test]
fn malformed_ids_and_hashes_are_rejected() {
    let all = examples();
    for (path, bad) in [
        ("/agent", "agt_123"),
        ("/tenant", "agt_0193f7c2a1b27c3d8e4f5a6b7c8d9e01"),
        ("/chain/hash", "sha256:ABC"),
        ("/chain/hops/0/sig", "not-a-signature"),
    ] {
        let mut ctx = all["PrincipalContext"].clone();
        *ctx.pointer_mut(path).unwrap() = json!(bad);
        assert!(
            serde_json::from_value::<PrincipalContext>(ctx).is_err(),
            "{path}={bad}"
        );
    }
}

#[test]
fn schemas_reject_invalid_documents() {
    let all = examples();
    let schema = schema_of::<Decision>();
    let validator = jsonschema::validator_for(&schema).unwrap();
    for (path, bad) in [
        ("/verdict", json!(3)),
        ("/epoch", json!(0)),
        ("/bundle", json!("md5:abc")),
        ("/id", json!("dec_xyz")),
        ("/obligations/0/spec/binding", json!("b9:sha256:00")),
    ] {
        let mut doc = all["Decision"].clone();
        *doc.pointer_mut(path).unwrap() = bad.clone();
        assert!(!validator.is_valid(&doc), "schema accepted {path}={bad}");
    }
}
