//! `clampd policy lint` (doc 09 §5): compile strictly, then check that the
//! parts of a bundle connect, so that every part can do something.

use std::collections::{BTreeMap, BTreeSet};

use clampd_engine::bundle::{Bundle, Description};
use clampd_engine::extract::{Fact, Parser};
use clampd_engine::pack::CompileError;

use crate::fixtures;
use crate::load::Policy;
use crate::report::{LintFinding, Severity};

fn finding(
    id: &str,
    severity: Severity,
    source: &str,
    rule: Option<&str>,
    message: String,
) -> LintFinding {
    LintFinding {
        id: id.to_owned(),
        severity,
        source: source.to_owned(),
        rule: rule.map(str::to_owned),
        message,
    }
}

/// `L001`: compile errors.
#[must_use]
pub fn compile_findings(errors: &[CompileError]) -> Vec<LintFinding> {
    errors
        .iter()
        .map(|e| {
            finding(
                "L001",
                Severity::Error,
                &e.source,
                e.rule.as_deref(),
                e.message.clone(),
            )
        })
        .collect()
}

/// Whether the action class `class` and the detector scope `scope`
/// (`*`-free: `x.*` or an exact class) can meet on a call.
fn overlaps(class: &str, scope: &str) -> bool {
    let under = |a: &str, b: &str| a == b || b.starts_with(&format!("{a}."));
    match scope.strip_suffix(".*") {
        Some(p) => under(p, class) || under(class, p),
        None => under(class, scope),
    }
}

/// Facts that can reach a detector with these scopes.
fn reachable(desc: &Description, scopes: &[String]) -> BTreeSet<Fact> {
    let in_scope = |class: &str| scopes.is_empty() || scopes.iter().any(|s| overlaps(class, s));
    // Tool name → classes it is mapped to (by any client).
    let mut tool_classes: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (_, name, pattern, class) in &desc.tools {
        if !pattern {
            tool_classes
                .entry(name.as_str())
                .or_default()
                .push(class.as_str());
        }
    }
    // Text, and the facts the MCP wrapper (doc 15), the CI proxy (doc 16)
    // and the hook for the scripts a call runs (doc 22) supply.
    let mut facts = BTreeSet::from([
        Fact::Text,
        Fact::McpToolDescription,
        Fact::McpToolChange,
        Fact::NetSniMismatch,
        Fact::GithubRequest,
        Fact::NetName,
        Fact::OidcRequest,
        Fact::OidcAudience,
        Fact::NetDashboard,
        Fact::ScriptState,
        Fact::CiNetwork,
    ]);
    for (tool, action, parsers) in &desc.extractors {
        let applies = match (tool, action) {
            (Some(t), _) => tool_classes
                .get(t.as_str())
                .map_or(scopes.is_empty(), |cs| cs.iter().any(|c| in_scope(c))),
            (None, Some(a)) => in_scope(a.as_str()),
            (None, None) => false,
        };
        if applies {
            facts.extend(
                parsers
                    .iter()
                    .flat_map(|p: &Parser| p.facts().iter().copied()),
            );
        }
    }
    facts
}

/// Checks `L002`–`L004` and `L006` on a compiled bundle. `sources` maps
/// rule ids to the file that defines them, for messages.
#[must_use]
pub fn bundle_findings(bundle: &Bundle, sources: &BTreeMap<String, String>) -> Vec<LintFinding> {
    let desc = bundle.describe();
    let src = |id: &str| sources.get(id).map_or("", String::as_str).to_owned();
    let mut out = Vec::new();

    // Labels produced and read.
    let mut produced: BTreeSet<&str> = desc.engine_labels.iter().copied().collect();
    for d in &desc.detectors {
        produced.extend(d.labels.iter().map(String::as_str));
    }
    for s in &desc.session {
        produced.extend(s.produces.as_deref());
    }
    let mut read: BTreeSet<&str> = BTreeSet::new();
    for g in &desc.guardrails {
        read.extend(g.labels_read.iter().map(String::as_str));
    }
    for s in &desc.session {
        read.extend(s.reads.iter().map(String::as_str));
    }

    // L002: a guardrail gated only on labels nobody produces can never fire.
    for g in &desc.guardrails {
        if let Some(gate) = &g.gate
            && !gate.iter().any(|l| produced.contains(l.as_str()))
        {
            out.push(finding(
                "L002",
                Severity::Error,
                &src(&g.id),
                Some(&g.id),
                format!("gated on {gate:?}, which no detector, session rule or engine stage produces: it can never fire"),
            ));
        }
    }
    // L003: a detector whose labels nothing reads changes no decision,
    // unless it says so (`tags = ["record-only"]`).
    for d in &desc.detectors {
        if !d
            .tags
            .iter()
            .any(|t| t == clampd_engine::decide::response::RECORD_ONLY_TAG)
            && !d.labels.iter().any(|l| read.contains(l.as_str()))
        {
            out.push(finding(
                "L003",
                Severity::Warning,
                &src(&d.id),
                Some(&d.id),
                format!("labels {:?} are read by no guardrail or session rule: findings are recorded but change no decision", d.labels),
            ));
        }
    }
    // L004: fields no binding can produce for any action in scope.
    for d in &desc.detectors {
        let Some(fields) = &d.fields else { continue };
        let facts = reachable(&desc, &d.scopes);
        if !fields.iter().any(|f| facts.contains(f)) {
            let names: Vec<&str> = fields.iter().map(|f| f.name()).collect();
            out.push(finding(
                "L004",
                Severity::Error,
                &src(&d.id),
                Some(&d.id),
                format!(
                    "reads {names:?}, but no extractor produces them for {:?}: it can never match",
                    if d.scopes.is_empty() {
                        vec!["*".to_owned()]
                    } else {
                        d.scopes.clone()
                    }
                ),
            ));
        }
    }
    // L009: an effect no runtime carries out yet. The hook refuses a call
    // that needs one (doc 25 §2, doc 26 V14), so the rule would block
    // instead of what it says.
    for g in desc.guardrails.iter().filter(|g| {
        matches!(
            g.effect,
            clampd_engine::policy::Effect::Narrow
                | clampd_engine::policy::Effect::Throttle
                | clampd_engine::policy::Effect::Redact
        )
    }) {
        out.push(finding(
            "L009",
            Severity::Error,
            &src(&g.id),
            Some(&g.id),
            format!(
                "effect {} is not carried out by the hook yet: a call it matches is refused. Use deny or hold",
                format!("{:?}", g.effect).to_lowercase()
            ),
        ));
    }
    // L006: same condition, different effects: the weaker never decides.
    let mut by_condition: BTreeMap<&str, Vec<&clampd_engine::policy::GuardrailInfo>> =
        BTreeMap::new();
    for g in &desc.guardrails {
        by_condition
            .entry(g.condition.as_str())
            .or_default()
            .push(g);
    }
    for group in by_condition.values().filter(|g| g.len() > 1) {
        let effects: BTreeSet<_> = group.iter().map(|g| format!("{:?}", g.effect)).collect();
        if effects.len() > 1 {
            let ids: Vec<&str> = group.iter().map(|g| g.id.as_str()).collect();
            out.push(finding(
                "L006",
                Severity::Warning,
                &src(group[0].id.as_str()),
                Some(group[0].id.as_str()),
                format!("{ids:?} have the same scope and conditions with different effects; only the strongest ever decides"),
            ));
        }
    }
    out
}

/// Map rule ids to the source file defining them.
#[must_use]
pub fn rule_sources(policy: &Policy) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for p in &policy.packs {
        for (path, text) in &p.files {
            let Ok(t) = text.parse::<toml::Table>() else {
                continue;
            };
            for kind in ["detector", "guardrail", "taint", "sequence"] {
                for item in t
                    .get(kind)
                    .and_then(toml::Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(id) = item.get("id").and_then(toml::Value::as_str) {
                        out.insert(id.to_owned(), format!("{}/{path}", p.id));
                    }
                }
            }
        }
    }
    out
}

/// `L008`: fixture problems, and detectors named by fixtures that do not exist.
#[must_use]
pub fn fixture_findings(policy: &Policy, detectors: &BTreeSet<String>) -> Vec<LintFinding> {
    let mut out = Vec::new();
    for p in &policy.packs {
        let (files, problems) = fixtures::parse(p);
        for (path, case, message) in problems {
            out.push(finding(
                "L008",
                Severity::Error,
                &format!("{}/{path}", p.id),
                case.as_deref(),
                message,
            ));
        }
        for f in &files {
            for c in &f.cases {
                if let Some(d) = &c.detector
                    && !detectors.contains(d)
                {
                    out.push(finding(
                        "L008",
                        Severity::Error,
                        &format!("{}/{}", p.id, f.path),
                        Some(&c.name),
                        format!("detector {d:?} is not in the bundle"),
                    ));
                }
            }
        }
    }
    out
}

/// Lint a policy in `mode`: compile findings, or the connection and fixture
/// checks when it compiles. Sorted.
pub fn lint(policy: &Policy, mode: Option<&str>) -> (Option<Bundle>, Vec<LintFinding>) {
    let (bundle, mut out) = match policy.compile(mode) {
        Err(e) => (None, compile_findings(&e)),
        Ok(b) => {
            let mut f = bundle_findings(&b, &rule_sources(policy));
            let ids = b.describe().detectors.into_iter().map(|d| d.id).collect();
            f.extend(fixture_findings(policy, &ids));
            (Some(b), f)
        }
    };
    out.sort();
    out.dedup();
    (bundle, out)
}
