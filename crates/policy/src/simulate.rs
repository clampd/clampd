//! `clampd policy simulate` (doc 09 §7): replay logged calls through the
//! engine, as enforced, and report what the bundle would have done.

use std::collections::{BTreeMap, BTreeSet};

use clampd_engine::contracts::decision::Verdict;
use clampd_engine::contracts::primitives::Timestamp;
use clampd_engine::contracts::session::{Baseline, SessionState};
use clampd_engine::decide::{Decided, Engine};
use clampd_engine::policy::UNKNOWN;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::fixtures::{self, CallIn, Place, outcome_name};
use crate::logs::LoggedCall;
use crate::report::{BundleInfo, Count, REPORT_VERSION, SimulatedCall, SimulationReport};

/// Longest argument summary, in characters (OI-38).
pub const SUMMARY_CHARS: usize = 160;
/// The detector whose matches mask a summary.
const SECRET_DETECTOR: &str = "clampd.secret.value";

/// Options of a simulation.
#[derive(Debug, Clone)]
pub struct Options {
    /// Held or denied calls to list.
    pub show: usize,
    /// Replace every summary with a hash.
    pub redact: bool,
    /// Home directory of the replayed calls.
    pub home: String,
    /// Extra workspace roots (temp directories).
    pub extra_roots: Vec<String>,
}

/// The one-line summary of a call's arguments: its main argument when it has
/// one, else compact JSON; cut to [`SUMMARY_CHARS`].
#[must_use]
pub fn summary(args: &Value) -> String {
    const MAIN: [&str; 9] = [
        "command",
        "file_path",
        "notebook_path",
        "url",
        "path",
        "pattern",
        "query",
        "sql",
        "prompt",
    ];
    let text = MAIN
        .iter()
        .find_map(|k| args.get(*k).and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| args.to_string());
    let one_line: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() > SUMMARY_CHARS {
        one_line
            .chars()
            .take(SUMMARY_CHARS - 1)
            .chain(std::iter::once('…'))
            .collect()
    } else {
        one_line
    }
}

fn hashed(args: &Value) -> String {
    let digest = Sha256::digest(args.to_string().as_bytes());
    let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

/// One bundle's view of every call, in replay order.
struct Pass {
    /// `None`: the call could not be evaluated.
    decisions: Vec<Option<Decided>>,
}

/// Replay the sessions through `engine` as enforced: `observe` gets each
/// simulated verdict, so a denied call never changes the session.
fn replay(engine: &Engine, sessions: &[Vec<&LoggedCall>], opts: &Options) -> Pass {
    let mut decisions = Vec::new();
    for calls in sessions {
        let start = calls.first().map_or(0, |c| c.at) - 1;
        let mut state: SessionState = fixtures::new_session(start);
        let mut baseline: Option<Baseline> = None;
        for c in calls {
            let cwd = c.cwd.clone().unwrap_or_else(|| "/".into());
            let place = Place {
                cwd: cwd.clone(),
                root: cwd,
                home: opts.home.clone(),
                extra_roots: opts.extra_roots.clone(),
            };
            let call = CallIn {
                client: &c.client,
                tool: &c.tool,
                args: c.args.clone(),
                text_fields: c.facts.clone(),
            };
            let Some(input) =
                fixtures::input(engine, call, &place, &state, baseline.as_ref(), c.at)
            else {
                // Arguments that cannot be bound (too large or too deep for
                // the call binding) are reported as not evaluated, never
                // guessed.
                decisions.push(None);
                continue;
            };
            let d = engine.decide(&input);
            let o = engine.observe(
                state,
                baseline,
                &d.trace,
                d.decision.verdict,
                Timestamp(c.at),
            );
            state = o.state;
            baseline = Some(o.baseline);
            decisions.push(Some(d));
        }
    }
    Pass { decisions }
}

fn counts(map: BTreeMap<String, u64>) -> Vec<Count> {
    let mut v: Vec<Count> = map
        .into_iter()
        .map(|(name, count)| Count { name, count })
        .collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then(a.name.cmp(&b.name)));
    v
}

/// Simulate `calls` under `engine`, and under `against` when given.
#[must_use]
pub fn simulate(
    engine: &Engine,
    info: BundleInfo,
    against: Option<(&Engine, BundleInfo)>,
    calls: &[LoggedCall],
    skipped: &BTreeMap<String, u64>,
    opts: &Options,
) -> SimulationReport {
    // Sessions in id order; calls by time, then input order.
    let mut by_session: BTreeMap<&str, Vec<&LoggedCall>> = BTreeMap::new();
    for c in calls {
        by_session.entry(c.session.as_str()).or_default().push(c);
    }
    let sessions: Vec<Vec<&LoggedCall>> = by_session
        .into_values()
        .map(|mut v| {
            v.sort_by_key(|c| (c.at, c.order));
            v
        })
        .collect();
    let a = replay(engine, &sessions, opts);
    let b = against.as_ref().map(|(e, _)| replay(e, &sessions, opts));

    let mut skipped = skipped.clone();
    let mut verdicts: BTreeMap<String, u64> = BTreeMap::new();
    let mut detectors: BTreeMap<String, u64> = BTreeMap::new();
    let mut guardrails: BTreeMap<String, u64> = BTreeMap::new();
    let mut unmapped: BTreeMap<String, u64> = BTreeMap::new();
    let mut not_allowed = Vec::new();
    let mut changed = Vec::new();
    let mut after_denied = 0;
    let mut i = 0;
    for calls in &sessions {
        let mut denied_before = false;
        for c in calls {
            let index = i;
            i += 1;
            let Some(decided) = a.decisions.get(index).and_then(Option::as_ref) else {
                *skipped
                    .entry("not evaluated: arguments cannot be bound".into())
                    .or_default() += 1;
                continue;
            };
            let other = b
                .as_ref()
                .and_then(|p| p.decisions.get(index))
                .and_then(Option::as_ref);
            let d = &decided.decision;
            let verdict = outcome_name(decided);
            if denied_before {
                after_denied += 1;
            }
            if d.verdict.effective() == Verdict::Deny {
                denied_before = true;
            }
            *verdicts.entry(verdict.into()).or_default() += 1;
            let fired: BTreeSet<&str> = d.findings.iter().map(|f| f.rule.as_str()).collect();
            for f in &fired {
                *detectors.entry((*f).to_owned()).or_default() += 1;
            }
            for r in &d.reasons {
                if let Some(g) = r.message_key.as_str().strip_prefix("policy.") {
                    *guardrails.entry(g.to_owned()).or_default() += 1;
                }
            }
            if engine.bundle().classify(&c.client, &c.tool).as_str() == UNKNOWN {
                *unmapped.entry(c.tool.clone()).or_default() += 1;
            }
            let secret = fired.contains(SECRET_DETECTOR)
                || other.is_some_and(|o| {
                    o.decision
                        .findings
                        .iter()
                        .any(|f| f.rule.as_str() == SECRET_DETECTOR)
                });
            let row = || SimulatedCall {
                at: c.at,
                session: c.session.clone(),
                tool: c.tool.clone(),
                summary: if opts.redact {
                    hashed(&c.args)
                } else if secret {
                    "«masked: contains a secret»".into()
                } else {
                    summary(&c.args)
                },
                verdict: verdict.into(),
                against: other.map(|o| outcome_name(o).into()),
                findings: fired.iter().map(|f| (*f).to_owned()).collect(),
                reasons: d
                    .reasons
                    .iter()
                    .map(|r| r.message_key.as_str().to_owned())
                    .collect(),
            };
            if !matches!(d.verdict, Verdict::Allow | Verdict::AllowWithObligations)
                && not_allowed.len() < opts.show
            {
                not_allowed.push(row());
            }
            if other.is_some_and(|o| outcome_name(o) != verdict) {
                changed.push(row());
            }
        }
    }
    SimulationReport {
        v: REPORT_VERSION,
        bundle: info,
        against: against.map(|(_, i)| i),
        calls: calls.len() as u64,
        sessions: sessions.len() as u64,
        skipped: counts(skipped),
        verdicts: counts(verdicts),
        detectors: counts(detectors),
        guardrails: counts(guardrails),
        unmapped_tools: counts(unmapped),
        after_denied,
        not_allowed,
        changed,
    }
}
