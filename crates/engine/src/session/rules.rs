//! `[[taint]]` and `[[sequence]]` pack rules (03b §4.7, doc 01 §8.3–8.4),
//! compiled strictly like detectors and guardrails.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use serde::Deserialize;

use crate::contracts::decision::Verdict;
use crate::contracts::primitives::{ActionClass, Label, RuleId};
use crate::contracts::session::{MAX_PATTERN_WINDOW, TaintFlag};
use crate::pack::{self, CompileError, CompileWarning, Source, Strictness};
use crate::policy::Taxonomy;

/// Most steps in one sequence.
pub const MAX_STEPS: usize = 8;

/// Labels a sequence emits start with this.
pub const SEQUENCE_LABEL_PREFIX: &str = "sequence.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    taint: Vec<TaintSpec>,
    #[serde(default)]
    sequence: Vec<SequenceSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaintSpec {
    id: String,
    flag: String,
    on: OnSpec,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OnSpec {
    #[serde(default)]
    actions: Vec<String>,
    #[serde(default)]
    labels: Vec<String>,
    verdicts: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SequenceSpec {
    id: String,
    label: String,
    steps: Vec<StepSpec>,
    within: WithinSpec,
    count: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StepSpec {
    #[serde(default)]
    actions: Vec<String>,
    #[serde(default)]
    labels_any: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WithinSpec {
    calls: usize,
    time: String,
}

/// What a step or a taint rule matches: an action (or one of its children)
/// and/or any of some labels. An empty part matches everything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Matcher {
    pub(crate) actions: Vec<ActionClass>,
    pub(crate) labels: BTreeSet<Label>,
}

impl Matcher {
    pub(crate) fn matches(&self, action: &ActionClass, labels: &BTreeSet<Label>) -> bool {
        (self.actions.is_empty() || self.actions.iter().any(|a| covers(a, action)))
            && (self.labels.is_empty() || self.labels.iter().any(|l| labels.contains(l)))
    }

    pub(crate) fn matches_entry(&self, action: &ActionClass, labels: &[Label]) -> bool {
        (self.actions.is_empty() || self.actions.iter().any(|a| covers(a, action)))
            && (self.labels.is_empty() || labels.iter().any(|l| self.labels.contains(l)))
    }
}

/// `pattern` is `any`, `action` itself, or an ancestor of it.
pub(crate) fn covers(pattern: &ActionClass, action: &ActionClass) -> bool {
    let (p, a) = (pattern.as_str(), action.as_str());
    p == "any" || a == p || a.strip_prefix(p).is_some_and(|rest| rest.starts_with('.'))
}

/// A compiled taint rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TaintRule {
    pub(crate) id: RuleId,
    pub(crate) flag: TaintFlag,
    pub(crate) on: Matcher,
    pub(crate) verdicts: Vec<Verdict>,
}

/// A compiled sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sequence {
    pub(crate) id: RuleId,
    pub(crate) label: Label,
    pub(crate) steps: Vec<Matcher>,
    pub(crate) calls: usize,
    pub(crate) time_ms: u64,
    pub(crate) count: Vec<Verdict>,
}

/// Compiled session rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionRules {
    pub(crate) taints: Vec<TaintRule>,
    pub(crate) sequences: Vec<Sequence>,
    /// Labels some sequence step refers to: the only ones kept on recent calls.
    pub(crate) referenced: BTreeSet<Label>,
    /// Sequence label → sequences emitting it.
    pub(crate) by_label: BTreeMap<Label, Vec<usize>>,
}

/// What a session rule reads and produces, for `clampd policy lint`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRuleInfo {
    /// Rule id.
    pub id: String,
    /// `taint` or `sequence`.
    pub kind: &'static str,
    /// The label a sequence adds when it completes (none for taint rules).
    pub produces: Option<String>,
    /// Labels its matchers test.
    pub reads: Vec<String>,
}

impl SessionRules {
    /// Every taint rule and sequence.
    #[must_use]
    pub fn describe(&self) -> Vec<SessionRuleInfo> {
        fn names(m: &Matcher) -> impl Iterator<Item = String> + '_ {
            m.labels.iter().map(|l| l.as_str().to_owned())
        }
        self.taints
            .iter()
            .map(|t| SessionRuleInfo {
                id: t.id.as_str().to_owned(),
                kind: "taint",
                produces: None,
                reads: names(&t.on).collect(),
            })
            .chain(self.sequences.iter().map(|s| {
                SessionRuleInfo {
                    id: s.id.as_str().to_owned(),
                    kind: "sequence",
                    produces: Some(s.label.as_str().to_owned()),
                    reads: s
                        .steps
                        .iter()
                        .flat_map(names)
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect(),
                }
            }))
            .collect()
    }

    /// Number of taint rules and sequences.
    #[must_use]
    pub fn len(&self) -> (usize, usize) {
        (self.taints.len(), self.sequences.len())
    }

    /// True if there are no rules.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.taints.is_empty() && self.sequences.is_empty()
    }
}

/// A successful compile.
#[derive(Debug)]
pub struct Compiled {
    /// The rules.
    pub rules: SessionRules,
    /// Warnings (only when compiling leniently).
    pub warnings: Vec<CompileWarning>,
}

/// Compile strictly.
pub fn compile(sources: &[Source], taxonomy: &Taxonomy) -> Result<Compiled, Vec<CompileError>> {
    compile_with(sources, taxonomy, Strictness::Strict)
}

/// Compile with the given strictness.
pub fn compile_with(
    sources: &[Source],
    taxonomy: &Taxonomy,
    strictness: Strictness,
) -> Result<Compiled, Vec<CompileError>> {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut rules = SessionRules::default();
    let mut ids = BTreeSet::new();
    for src in sources {
        let err = |rule: Option<&str>, message: String| CompileError {
            source: src.name.clone(),
            rule: rule.map(str::to_owned),
            message,
        };
        let file: File = match toml::from_str(&src.toml) {
            Ok(f) => f,
            Err(e) => {
                errors.push(err(None, format!("session rules: {e}")));
                continue;
            }
        };
        for t in file.taint {
            match taint_rule(&t, taxonomy, &mut ids) {
                Ok((rule, warn)) => {
                    if let Some(message) = warn {
                        warnings.push(CompileWarning {
                            source: src.name.clone(),
                            rule: t.id.clone(),
                            message,
                        });
                    }
                    rules.taints.push(rule);
                }
                Err(m) => errors.push(err(Some(&t.id), m)),
            }
        }
        for s in file.sequence {
            match sequence(&s, taxonomy, &mut ids) {
                Ok(seq) => rules.sequences.push(seq),
                Err(m) => errors.push(err(Some(&s.id), m)),
            }
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    for (i, s) in rules.sequences.iter().enumerate() {
        rules.by_label.entry(s.label.clone()).or_default().push(i);
        for step in &s.steps {
            rules.referenced.extend(step.labels.iter().cloned());
        }
    }
    let warnings = pack::enforce(strictness, warnings)?;
    Ok(Compiled { rules, warnings })
}

fn rule_id(id: &str, ids: &mut BTreeSet<String>) -> Result<RuleId, String> {
    let rid = RuleId::from_str(id).map_err(|_| format!("bad id {id:?}"))?;
    if !ids.insert(id.to_owned()) {
        return Err(format!("id {id:?} is declared twice"));
    }
    Ok(rid)
}

fn matcher(actions: &[String], labels: &[String], taxonomy: &Taxonomy) -> Result<Matcher, String> {
    let mut m = Matcher {
        actions: Vec::new(),
        labels: BTreeSet::new(),
    };
    for a in actions {
        let class = ActionClass::from_str(a).map_err(|_| format!("bad action class {a:?}"))?;
        if a != "any" && !taxonomy.contains(&class) {
            return Err(format!("action class {a:?} is not in the taxonomy"));
        }
        m.actions.push(class);
    }
    for l in labels {
        m.labels
            .insert(Label::from_str(l).map_err(|_| format!("bad label {l:?}"))?);
    }
    if m.actions.is_empty() && m.labels.is_empty() {
        return Err("needs actions or labels (an empty match would match every call)".into());
    }
    Ok(m)
}

fn verdicts(list: Option<&Vec<String>>) -> Result<Vec<Verdict>, String> {
    let Some(list) = list else {
        return Ok(vec![Verdict::Allow, Verdict::AllowWithObligations]);
    };
    if list.is_empty() {
        return Err("verdicts must not be empty".into());
    }
    list.iter()
        .map(|v| match v.as_str() {
            "allow" => Ok(Verdict::Allow),
            "allow_with_obligations" => Ok(Verdict::AllowWithObligations),
            "hold" => Ok(Verdict::Hold),
            "deny" => Ok(Verdict::Deny),
            other => Err(format!(
                "verdict {other:?} must be allow, allow_with_obligations, hold or deny"
            )),
        })
        .collect()
}

fn taint_rule(
    t: &TaintSpec,
    taxonomy: &Taxonomy,
    ids: &mut BTreeSet<String>,
) -> Result<(TaintRule, Option<String>), String> {
    let id = rule_id(&t.id, ids)?;
    let flag = match t.flag.as_str() {
        "untrusted_input" => TaintFlag::UntrustedInput,
        "confidential_read" => TaintFlag::ConfidentialRead,
        "external_contact" => TaintFlag::ExternalContact,
        "financial_context" => TaintFlag::FinancialContext,
        "injection_seen" => TaintFlag::InjectionSeen,
        other => {
            return Err(format!(
                "flag {other:?} must be untrusted_input, confidential_read, external_contact, financial_context or injection_seen"
            ));
        }
    };
    let on = matcher(&t.on.actions, &t.on.labels, taxonomy)?;
    let verdicts = verdicts(t.on.verdicts.as_ref())?;
    let warn = verdicts
        .iter()
        .any(|v| matches!(v, Verdict::Deny | Verdict::Hold))
        .then(|| {
            "on.verdicts includes deny or hold: a call that did not run brings no content in"
                .to_owned()
        });
    Ok((
        TaintRule {
            id,
            flag,
            on,
            verdicts,
        },
        warn,
    ))
}

fn sequence(
    s: &SequenceSpec,
    taxonomy: &Taxonomy,
    ids: &mut BTreeSet<String>,
) -> Result<Sequence, String> {
    let id = rule_id(&s.id, ids)?;
    let label = Label::from_str(&s.label).map_err(|_| format!("bad label {:?}", s.label))?;
    if !s.label.starts_with(SEQUENCE_LABEL_PREFIX) {
        return Err(format!(
            "label {:?} must start with {SEQUENCE_LABEL_PREFIX:?}",
            s.label
        ));
    }
    if s.steps.len() < 2 || s.steps.len() > MAX_STEPS {
        return Err(format!(
            "needs 2 to {MAX_STEPS} steps (a single step is a guardrail, not a sequence)"
        ));
    }
    let steps = s
        .steps
        .iter()
        .enumerate()
        .map(|(i, st)| {
            matcher(&st.actions, &st.labels_any, taxonomy)
                .map_err(|e| format!("step {}: {e}", i + 1))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if s.within.calls < s.steps.len() || s.within.calls > MAX_PATTERN_WINDOW {
        return Err(format!(
            "within.calls must be between the number of steps ({}) and {MAX_PATTERN_WINDOW}",
            s.steps.len()
        ));
    }
    let time_ms = pack::duration_ms(&s.within.time).map_err(|e| format!("within.time: {e}"))?;
    Ok(Sequence {
        id,
        label,
        steps,
        calls: s.within.calls,
        time_ms,
        count: verdicts(s.count.as_ref())?,
    })
}
