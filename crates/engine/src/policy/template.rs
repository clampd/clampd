//! Guardrail templates: TOML format, typed parameters filled through Cedar's
//! JSON policy form (EST), effect annotations, placement (doc 01 §7.2).

use super::schema;
use super::{Effect, Obligation};
use crate::contracts::containment::RateSpec;
use crate::contracts::primitives::{DurationMs, FieldPath, Scope};
use cedar_policy::{Policy, PolicyId, PolicySet};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct File {
    #[serde(default)]
    pub guardrail: Vec<GuardrailSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GuardrailSpec {
    pub id: String,
    pub title: String,
    pub effect: String,
    #[serde(default)]
    pub params: Vec<ParamSpec>,
    pub cedar: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub test: Vec<TestSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ParamSpec {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub default: toml::Value,
    #[serde(rename = "enum")]
    pub allowed: Option<Vec<toml::Value>>,
    pub min: Option<i64>,
    pub max: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TestSpec {
    pub action: String,
    #[serde(default)]
    pub context: toml::Table,
    pub agent: Option<toml::Table>,
    pub resource: Option<toml::Table>,
    #[serde(default)]
    pub vendors: Vec<toml::Table>,
    #[serde(default)]
    pub hosts: Vec<toml::Table>,
    pub expect: String,
}

/// A typed parameter value.
#[derive(Debug, Clone, PartialEq)]
enum ParamValue {
    Long(i64),
    Str(String),
    Bool(bool),
    StrSet(Vec<String>),
}

impl ParamValue {
    fn check(spec: &ParamSpec, v: &toml::Value) -> Result<Self, String> {
        let name = &spec.name;
        let value = match (spec.ty.as_str(), v) {
            ("long", toml::Value::Integer(n)) => Self::Long(*n),
            ("string", toml::Value::String(s)) => Self::Str(s.clone()),
            ("bool", toml::Value::Boolean(b)) => Self::Bool(*b),
            ("set<string>", toml::Value::Array(items)) => Self::StrSet(
                items
                    .iter()
                    .map(|i| {
                        i.as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| format!("param {name:?}: set items must be strings"))
                    })
                    .collect::<Result<_, _>>()?,
            ),
            ("long" | "string" | "bool" | "set<string>", other) => {
                return Err(format!(
                    "param {name:?} is a {}, not {}",
                    spec.ty,
                    other.type_str()
                ));
            }
            (ty, _) => {
                return Err(format!(
                    "param {name:?}: unknown type {ty:?} (long, string, bool, set<string>)"
                ));
            }
        };
        if let Some(allowed) = &spec.allowed
            && !allowed.iter().any(|a| a == v)
        {
            return Err(format!("param {name:?}: value {v:?} is not in its enum"));
        }
        if let Self::Long(n) = value
            && (spec.min.is_some_and(|m| n < m) || spec.max.is_some_and(|m| n > m))
        {
            return Err(format!("param {name:?}: {n} is outside min/max"));
        }
        Ok(value)
    }

    fn display(&self) -> String {
        match self {
            Self::Long(n) => n.to_string(),
            Self::Str(s) => s.clone(),
            Self::Bool(b) => b.to_string(),
            Self::StrSet(v) => v.join(", "),
        }
    }

    /// The EST node replacing a `{"Value": "{name}"}` placeholder node.
    fn node(&self) -> Value {
        match self {
            Self::Long(n) => serde_json::json!({ "Value": n }),
            Self::Str(s) => serde_json::json!({ "Value": s }),
            Self::Bool(b) => serde_json::json!({ "Value": b }),
            Self::StrSet(v) => {
                serde_json::json!({ "Set": v.iter().map(|s| serde_json::json!({ "Value": s })).collect::<Vec<_>>() })
            }
        }
    }
}

/// Where a guardrail goes: action group (`None` = every call) and gate labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Placement {
    pub group: Option<String>,
    pub gate: Option<Vec<String>>,
    /// Every label the policy tests anywhere (`context.labels.contains`,
    /// `containsAny`, `containsAll` with literals), sorted.
    pub labels_read: Vec<String>,
    /// Scope and conditions as canonical JSON, without id and annotations:
    /// equal strings mean equal policies.
    pub condition: String,
}

/// A compiled guardrail before set-level validation.
pub(super) struct Built {
    pub policy: Policy,
    pub effect: Effect,
    pub obligations: Vec<Obligation>,
    pub reason: String,
    pub corrective: Option<String>,
    pub placement: Placement,
}

/// Compile one guardrail with its parameter values (defaults, then overrides).
pub(super) fn build(
    spec: &GuardrailSpec,
    overrides: Option<&BTreeMap<String, toml::Value>>,
) -> Result<Built, String> {
    let effect = Effect::parse(&spec.effect).ok_or_else(|| {
        format!(
            "effect {:?} is not one of deny, hold, narrow, throttle, redact, observe",
            spec.effect
        )
    })?;

    // Parameters: declared once, typed, overridden by name.
    let mut params: BTreeMap<String, ParamValue> = BTreeMap::new();
    for p in &spec.params {
        if !is_ident(&p.name) {
            return Err(format!("param name {:?} must be [a-z_][a-z0-9_]*", p.name));
        }
        if params.contains_key(&p.name) {
            return Err(format!("param {:?} is declared twice", p.name));
        }
        ParamValue::check(p, &p.default)?;
        let v = overrides.and_then(|o| o.get(&p.name)).unwrap_or(&p.default);
        params.insert(p.name.clone(), ParamValue::check(p, v)?);
    }
    if let Some(o) = overrides
        && let Some(unknown) = o.keys().find(|k| !params.contains_key(*k))
    {
        return Err(format!("override for unknown param {unknown:?}"));
    }

    // Exactly one static forbid.
    let set = PolicySet::from_str(&spec.cedar).map_err(|e| format!("cedar: {e}"))?;
    if set.templates().next().is_some() {
        return Err("cedar: slots such as ?principal are not supported; use typed params".into());
    }
    let mut policies = set.policies();
    let (Some(policy), None) = (policies.next(), policies.next()) else {
        return Err("cedar: a guardrail is exactly one forbid policy".into());
    };
    if policy.effect() != cedar_policy::Effect::Forbid {
        return Err(
            "cedar: only forbid policies are allowed; the default posture is applied by the engine"
                .into(),
        );
    }

    let mut est = policy.to_json().map_err(|e| format!("cedar: {e}"))?;
    let mut used = BTreeSet::new();

    // Annotations: display text, so `{name}` is substituted as text.
    let mut notes: BTreeMap<String, String> = BTreeMap::new();
    if let Some(Value::Object(a)) = est.get("annotations") {
        for (k, v) in a {
            let text = v.as_str().unwrap_or_default();
            notes.insert(k.clone(), substitute(text, &params, &mut used)?);
        }
    }
    if let Some(e) = notes.get("effect")
        && e != effect.as_str()
    {
        return Err(format!(
            "@effect({e:?}) does not match effect = {:?}",
            spec.effect
        ));
    }
    notes.insert("effect".into(), effect.as_str().into());
    let obligations = parse_annotations(effect, &notes)?;
    let reason = notes
        .get("reason")
        .cloned()
        .unwrap_or_else(|| spec.title.clone());
    let corrective = notes.get("corrective").cloned();
    if let Some(obj) = est.as_object_mut() {
        obj.insert(
            "annotations".into(),
            Value::Object(
                notes
                    .iter()
                    .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                    .collect(),
            ),
        );
    }

    // Body and scope: placeholders become typed nodes.
    for key in ["principal", "action", "resource", "conditions"] {
        if let Some(part) = est.get_mut(key) {
            fill(part, &params, &mut used)?;
        }
    }
    if let Some(unused) = params.keys().find(|k| !used.contains(*k)) {
        return Err(format!("param {unused:?} is declared but never used"));
    }

    let condition = {
        let mut body = serde_json::Map::new();
        for key in ["principal", "action", "resource", "conditions"] {
            if let Some(v) = est.get(key) {
                body.insert(key.into(), v.clone());
            }
        }
        Value::Object(body).to_string()
    };
    let mut read = std::collections::BTreeSet::new();
    labels_read(&est, &mut read);
    let placement = Placement {
        group: action_group(&est),
        gate: gate(&est),
        labels_read: read.into_iter().collect(),
        condition,
    };
    // With no params nothing in the body was substituted, so the parsed
    // policy is the one to keep; the annotations the engine reads are in
    // `Built`. Reading the JSON back was half the guardrail compile (spike
    // S22).
    let policy = if params.is_empty() {
        policy.new_id(PolicyId::new(&spec.id))
    } else {
        Policy::from_json(Some(PolicyId::new(&spec.id)), est).map_err(|e| format!("cedar: {e}"))?
    };
    Ok(Built {
        policy,
        effect,
        obligations,
        reason,
        corrective,
        placement,
    })
}

fn is_ident(s: &str) -> bool {
    let mut b = s.bytes();
    matches!(b.next(), Some(b'a'..=b'z' | b'_'))
        && b.all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// `"{name}"` → `Some(name)`.
fn placeholder(s: &str) -> Option<&str> {
    s.strip_prefix('{')
        .and_then(|r| r.strip_suffix('}'))
        .filter(|n| is_ident(n))
}

/// Whether `s` contains `{ident}` anywhere.
fn has_placeholder(s: &str) -> bool {
    let mut rest = s;
    while let Some(i) = rest.find('{') {
        let after = rest.get(i + 1..).unwrap_or_default();
        if let Some(j) = after.find('}')
            && is_ident(after.get(..j).unwrap_or_default())
        {
            return true;
        }
        rest = after;
    }
    false
}

fn substitute(
    text: &str,
    params: &BTreeMap<String, ParamValue>,
    used: &mut BTreeSet<String>,
) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('{') {
        out.push_str(rest.get(..i).unwrap_or_default());
        let after = rest.get(i + 1..).unwrap_or_default();
        match after
            .find('}')
            .map(|j| (j, after.get(..j).unwrap_or_default()))
        {
            Some((j, name)) if is_ident(name) => {
                let v = params
                    .get(name)
                    .ok_or_else(|| format!("unknown placeholder {{{name}}}"))?;
                used.insert(name.to_owned());
                out.push_str(&v.display());
                rest = after.get(j + 1..).unwrap_or_default();
            }
            _ => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// Replace placeholder nodes in the EST with typed values.
fn fill(
    v: &mut Value,
    params: &BTreeMap<String, ParamValue>,
    used: &mut BTreeSet<String>,
) -> Result<(), String> {
    match v {
        Value::Object(map) => {
            if map.len() == 1
                && let Some(Value::String(s)) = map.get("Value")
                && let Some(name) = placeholder(s)
            {
                let p = params
                    .get(name)
                    .ok_or_else(|| format!("unknown placeholder \"{{{name}}}\""))?;
                used.insert(name.to_owned());
                *v = p.node();
                return Ok(());
            }
            for (k, child) in map.iter_mut() {
                if let Value::String(s) = child {
                    if let Some(name) = placeholder(s).filter(|_| k == "id") {
                        // An entity id in the scope or a literal: string params only.
                        match params.get(name) {
                            Some(ParamValue::Str(x)) => {
                                used.insert(name.to_owned());
                                *s = x.clone();
                            }
                            Some(_) => {
                                return Err(format!(
                                    "param {name:?} is used as an entity id and must be a string"
                                ));
                            }
                            None => return Err(format!("unknown placeholder \"{{{name}}}\"")),
                        }
                        continue;
                    }
                    if has_placeholder(s) {
                        return Err(format!(
                            "placeholder in {s:?}: a placeholder must be the whole string literal, e.g. \"{{name}}\""
                        ));
                    }
                } else {
                    fill(child, params, used)?;
                }
            }
            Ok(())
        }
        Value::Array(items) => items.iter_mut().try_for_each(|i| fill(i, params, used)),
        _ => Ok(()),
    }
}

/// Typed obligations from effect annotations; unknown or misplaced ones are errors.
fn parse_annotations(
    effect: Effect,
    notes: &BTreeMap<String, String>,
) -> Result<Vec<Obligation>, String> {
    const COMMON: [&str; 3] = ["effect", "reason", "corrective"];
    let allowed: &[&str] = match effect {
        Effect::Hold => &["approval", "sod", "expires", "first"],
        Effect::Throttle => &["rate"],
        Effect::Narrow => &["scopes"],
        Effect::Redact => &["fields"],
        Effect::Deny | Effect::Observe => &[],
    };
    if let Some(bad) = notes
        .keys()
        .find(|k| !COMMON.contains(&k.as_str()) && !allowed.contains(&k.as_str()))
    {
        return Err(format!(
            "annotation @{bad} is not allowed on a {} guardrail",
            effect.as_str()
        ));
    }
    let required = |key: &str| {
        notes
            .get(key)
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| format!("a {} guardrail needs @{key}(...)", effect.as_str()))
    };
    let list = |s: &str| {
        s.split([',', ' '])
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    Ok(match effect {
        Effect::Hold => {
            let group = required("approval")?.trim().to_owned();
            let sod = match notes.get("sod").map(String::as_str) {
                None | Some("false") => false,
                Some("true") => true,
                Some(other) => {
                    return Err(format!("@sod must be \"true\" or \"false\", not {other:?}"));
                }
            };
            let expires_ms = notes
                .get("expires")
                .map(|e| crate::pack::duration_ms(e))
                .transpose()?;
            let first_refuse = match notes.get("first").map(String::as_str) {
                None => false,
                Some("refuse") => true,
                Some(other) => {
                    return Err(format!("@first must be \"refuse\", not {other:?}"));
                }
            };
            vec![Obligation::Approval {
                group,
                sod,
                expires_ms,
                first_refuse,
            }]
        }
        Effect::Throttle => {
            let r = required("rate")?;
            let (max, per) = r
                .split_once('/')
                .ok_or_else(|| format!("@rate {r:?} must look like \"5/1m\""))?;
            let max: u32 = max
                .trim()
                .parse()
                .map_err(|_| format!("@rate {r:?}: bad count"))?;
            let per = DurationMs(crate::pack::duration_ms(per.trim())?);
            vec![Obligation::Throttle(RateSpec { per, max })]
        }
        Effect::Narrow => {
            let scopes = list(required("scopes")?)
                .iter()
                .map(|s| Scope::from_str(s).map_err(|_| format!("@scopes: {s:?} is not a scope")))
                .collect::<Result<Vec<_>, _>>()?;
            vec![Obligation::Narrow(scopes)]
        }
        Effect::Redact => {
            let fields = required("fields")?
                .split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(|f| {
                    FieldPath::new(f).map_err(|_| format!("@fields: {f:?} is not a field path"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            vec![Obligation::Redact(fields)]
        }
        Effect::Deny | Effect::Observe => vec![],
    })
}

/// `"90s"`, `"5m"`, `"4h"`, `"1d"` → milliseconds.
/// The action group a policy's scope confines it to; `None` = every call.
fn action_group(est: &Value) -> Option<String> {
    let action = est.get("action")?;
    let id_of = |e: &Value| -> Option<String> {
        let e = e.get("__entity").unwrap_or(e);
        e.get("id")?.as_str().map(str::to_owned)
    };
    let ids: Vec<String> = match action.get("op")?.as_str()? {
        "==" | "in" => match (action.get("entity"), action.get("entities")) {
            (Some(e), _) => vec![id_of(e)?],
            (None, Some(Value::Array(list))) => list.iter().map(id_of).collect::<Option<_>>()?,
            _ => return None,
        },
        _ => return None,
    };
    let mut groups = ids.iter().map(|id| schema::group(id));
    let first = groups.next()??;
    groups.all(|g| g == Some(first)).then(|| first.to_owned())
}

/// Whether an EST node is `context.labels`.
fn is_context_labels(x: &Value) -> bool {
    x.get(".").is_some_and(|d| {
        d.get("attr").and_then(Value::as_str) == Some("labels")
            && d.get("left")
                .and_then(|l| l.get("Var"))
                .and_then(Value::as_str)
                == Some("context")
    })
}

/// Collect the literal labels of every `contains`, `containsAny` and
/// `containsAll` on `context.labels` in an EST.
fn labels_read(est: &Value, out: &mut std::collections::BTreeSet<String>) {
    match est {
        Value::Object(map) => {
            for (op, node) in map {
                if matches!(op.as_str(), "contains" | "containsAny" | "containsAll")
                    && node.get("left").is_some_and(is_context_labels)
                    && let Some(right) = node.get("right")
                {
                    if let Some(s) = right.get("Value").and_then(Value::as_str) {
                        out.insert(s.to_owned());
                    }
                    for item in right
                        .get("Set")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                    {
                        if let Some(s) = item.get("Value").and_then(Value::as_str) {
                            out.insert(s.to_owned());
                        }
                    }
                }
                labels_read(node, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|i| labels_read(i, out)),
        _ => {}
    }
}

/// Gate labels: the first conjunct of the first `when` is
/// `context.labels.contains("x")` or `.containsAny(["x", ...])` with literals.
/// Cedar short-circuits `&&` and evaluates conditions in order, so without a
/// gate label the policy can neither be satisfied nor error (doc 01 §7.2).
fn gate(est: &Value) -> Option<Vec<String>> {
    let first = est.get("conditions")?.as_array()?.first()?;
    if first.get("kind")?.as_str()? != "when" {
        return None;
    }
    let mut e = first.get("body")?;
    while let Some(and) = e.get("&&") {
        e = and.get("left")?;
    }
    let is_labels = |x: &Value| {
        x.get(".").is_some_and(|d| {
            d.get("attr").and_then(Value::as_str) == Some("labels")
                && d.get("left")
                    .and_then(|l| l.get("Var"))
                    .and_then(Value::as_str)
                    == Some("context")
        })
    };
    if let Some(c) = e
        .get("contains")
        .filter(|c| c.get("left").is_some_and(is_labels))
    {
        return Some(vec![c.get("right")?.get("Value")?.as_str()?.to_owned()]);
    }
    if let Some(c) = e
        .get("containsAny")
        .filter(|c| c.get("left").is_some_and(is_labels))
    {
        let items = c.get("right")?.get("Set")?.as_array()?;
        let labels: Option<Vec<String>> = items
            .iter()
            .map(|i| i.get("Value")?.as_str().map(str::to_owned))
            .collect();
        return labels.filter(|l| !l.is_empty());
    }
    None
}

/// Guardrail Cedar text with the annotation `key` set to `value`, if the
/// policy has that annotation; the text is unchanged otherwise. Parsed and
/// printed by Cedar itself, so spacing, comments and escapes in the
/// original cannot hide an annotation. Used by the hook to replace the
/// `@corrective` of an untrusted repository's guardrails (OI-57).
///
/// # Errors
/// The text is not exactly one Cedar policy.
pub fn replace_annotation(cedar: &str, key: &str, value: &str) -> Result<String, String> {
    let set = PolicySet::from_str(cedar).map_err(|e| format!("cedar: {e}"))?;
    let mut policies = set.policies();
    let (Some(policy), None) = (policies.next(), policies.next()) else {
        return Err("cedar: a guardrail is exactly one policy".into());
    };
    if policy.annotation(key).is_none() {
        return Ok(cedar.to_owned());
    }
    let mut est = policy.to_json().map_err(|e| format!("cedar: {e}"))?;
    if let Some(Value::Object(a)) = est.get_mut("annotations") {
        a.insert(key.to_owned(), Value::String(value.to_owned()));
    }
    let rebuilt = Policy::from_json(None, est).map_err(|e| format!("cedar: {e}"))?;
    Ok(rebuilt.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Spike S22: a guardrail without params keeps its parsed policy; it
    /// must equal reading the edited JSON back, annotations aside.
    #[test]
    fn a_kept_policy_equals_the_json_round_trip() {
        let files = [
            include_str!("../../../packs/packs/baseline/guardrails/combos.toml"),
            include_str!("../../../packs/packs/baseline/guardrails/session.toml"),
            include_str!("../../../packs/packs/baseline/guardrails/tiers.toml"),
            include_str!("../../../packs/packs/injection/guardrails/injection.toml"),
            include_str!("../../../packs/packs/pii/guardrails/pii.toml"),
        ];
        let body = |p: &Policy| {
            let mut v = p.to_json().ok();
            if let Some(Value::Object(o)) = v.as_mut() {
                o.remove("annotations");
            }
            v
        };
        let mut kept = 0;
        for text in files {
            let file: toml::Table = toml::from_str(text).unwrap_or_default();
            let specs = file
                .get("guardrail")
                .and_then(toml::Value::as_array)
                .cloned()
                .unwrap_or_default();
            assert!(!specs.is_empty());
            for g in specs {
                let spec: Result<GuardrailSpec, _> = g.try_into();
                assert!(spec.is_ok(), "guardrail spec does not parse");
                let Ok(spec) = spec else { continue };
                let built = build(&spec, None);
                assert!(built.is_ok(), "{}: does not build", spec.id);
                let Ok(built) = built else { continue };
                assert_eq!(built.policy.id().to_string(), spec.id);
                if !spec.params.is_empty() {
                    continue;
                }
                kept += 1;
                let set = PolicySet::from_str(&spec.cedar).ok();
                let est = set
                    .as_ref()
                    .and_then(|s| s.policies().next())
                    .and_then(|p| p.to_json().ok());
                let back =
                    est.and_then(|e| Policy::from_json(Some(PolicyId::new(&spec.id)), e).ok());
                assert!(back.is_some(), "{}", spec.id);
                assert_eq!(
                    body(&built.policy),
                    back.as_ref().and_then(body),
                    "{}",
                    spec.id
                );
            }
        }
        assert!(kept > 20, "{kept}");
    }
}
