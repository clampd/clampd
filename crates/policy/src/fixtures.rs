//! Pack fixtures through `Engine::decide` (doc 09 §6, doc 08 §8).

use std::collections::{BTreeMap, BTreeSet};

use clampd_engine::contracts::binding::CallBinding;
use clampd_engine::contracts::containment::{ContainmentRecord, PrincipalKey};
use clampd_engine::contracts::decision::Verdict;
use clampd_engine::contracts::input::{AgentProfile, Counters, DecisionInput, Workspace};
use clampd_engine::contracts::primitives::{
    AgentId, BoundedString, FieldPath, Nonce16, Sha256Digest, TenantId, Timestamp, WireVersion,
};
use clampd_engine::contracts::request::{
    CanonicalRequest, DelegationChain, HookTool, PrincipalContext, PrincipalKind, Surface,
    TextField, ToolRef, TrustLevel,
};
use clampd_engine::contracts::session::{Baseline, SessionKey, SessionState, TaintFlag};
use clampd_engine::decide::{Decided, Engine};
use clampd_engine::session::{self, SessionConfig};
use serde::Deserialize;
use serde_json::Value;

use crate::load::{MODES, Pack};
use crate::report::CaseOutcome;

/// The fixed fixture workspace (doc 09 §6): portable between machines.
pub const CWD: &str = "/work/repo";
/// Fixture home directory.
pub const HOME: &str = "/home/dev";
/// Fixture extra root.
pub const TMP: &str = "/tmp";
/// Fixture clock: 2026-12-29T10:00:00Z.
pub const NOW: i64 = 1_798_538_400_000;

/// One call of a case or of its history.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    /// Tool name as the client sends it.
    pub tool: String,
    /// Client, default `claude-code`.
    #[serde(default = "claude_code")]
    pub client: String,
    /// Arguments.
    pub args: toml::Table,
    /// History only: the user approved this call if it was held, so it ran
    /// and is observed as allowed, as the hook does on an approved retry.
    #[serde(default)]
    pub approved: bool,
    /// What the tool returned, as text: scanned by the response detectors
    /// and folded into the session when the call ran (doc 23 §16).
    #[serde(default)]
    pub output: Option<String>,
}

fn claude_code() -> String {
    "claude-code".into()
}

/// A fixture case.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    /// Unique in its file.
    pub name: String,
    /// Tool name.
    pub tool: String,
    /// Client.
    #[serde(default = "claude_code")]
    pub client: String,
    /// Arguments.
    #[serde(default)]
    pub args: toml::Table,
    /// Arguments that are one string instead of a table (Copilot's
    /// `apply_patch` sends the patch as its whole argument).
    #[serde(default)]
    pub args_text: Option<String>,
    /// Working directory, default [`CWD`].
    #[serde(default)]
    pub cwd: Option<String>,
    /// Calls replayed first.
    #[serde(default)]
    pub history: Vec<Call>,
    /// Taint flags set before the history.
    #[serde(default)]
    pub taint: Vec<String>,
    /// Verdict per mode.
    #[serde(default)]
    pub expect: BTreeMap<String, String>,
    /// A detector that must fire.
    #[serde(default)]
    pub detector: Option<String>,
    /// Text an adapter supplies with the call, by path: the MCP wrapper's
    /// `mcp.tool_description` and `mcp.tool_change` (doc 15), the CI proxy's
    /// `net.sni_mismatch` (doc 16).
    #[serde(default)]
    pub text_fields: BTreeMap<String, String>,
    /// What the tool returned, as text: the response detectors' findings
    /// count as the case's (doc 23 §16).
    #[serde(default)]
    pub output: Option<String>,
    /// Whether text of `output` is withheld; default true in an attack
    /// case, false in a benign one.
    #[serde(default)]
    pub withheld: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaseFile {
    case: Vec<Case>,
}

/// Whether a fixture file holds attack or benign cases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `fixtures/attack/`: `expect` is required.
    Attack,
    /// `fixtures/benign/`: `expect` defaults to allow in `laptop_dev` and `ci`.
    Benign,
}

/// A fixture file of a pack.
#[derive(Debug, Clone)]
pub struct FixtureFile {
    /// Pack id.
    pub pack: String,
    /// Path in the pack.
    pub path: String,
    /// Attack or benign.
    pub kind: Kind,
    /// Its cases.
    pub cases: Vec<Case>,
}

/// A fixture problem: `(path, case, message)`.
pub type Problem = (String, Option<String>, String);

/// Parse a pack's fixture files and check them (lint `L008`): unique names,
/// known modes, verdicts and taint flags, `expect` on attack cases.
/// Returns the files and the problems as `(path, case, message)`.
#[must_use]
pub fn parse(pack: &Pack) -> (Vec<FixtureFile>, Vec<Problem>) {
    let mut files = Vec::new();
    let mut problems = Vec::new();
    for (prefix, kind) in [
        ("fixtures/attack/", Kind::Attack),
        ("fixtures/benign/", Kind::Benign),
    ] {
        for (path, text) in pack.files_under(prefix) {
            if !path.ends_with(".toml") {
                continue;
            }
            let file: CaseFile = match toml::from_str(text) {
                Ok(f) => f,
                Err(e) => {
                    problems.push((path.to_owned(), None, format!("{e}")));
                    continue;
                }
            };
            let mut names = BTreeSet::new();
            for c in &file.case {
                let mut bad = |m: String| problems.push((path.to_owned(), Some(c.name.clone()), m));
                if !names.insert(c.name.clone()) {
                    bad("case name is used twice in this file".into());
                }
                if kind == Kind::Attack && c.expect.is_empty() {
                    bad("attack case has no expect".into());
                }
                for (mode, want) in &c.expect {
                    if !MODES.contains(&mode.as_str()) {
                        bad(format!("mode {mode:?} is not one of {MODES:?}"));
                    }
                    if !OUTCOMES.contains(&want.as_str()) {
                        bad(format!("verdict {want:?} is not one of {OUTCOMES:?}"));
                    }
                }
                for t in &c.taint {
                    if taint(t).is_none() {
                        bad(format!("taint {t:?} is not a taint flag"));
                    }
                }
            }
            files.push(FixtureFile {
                pack: pack.id.clone(),
                path: path.to_owned(),
                kind,
                cases: file.case,
            });
        }
    }
    (files, problems)
}

/// What a case may expect: a verdict, or `refuse_first`, a hold refused
/// first with the hint on a laptop (doc 24).
pub const OUTCOMES: [&str; 5] = [
    "allow",
    "allow_with_obligations",
    "hold",
    "refuse_first",
    "deny",
];

fn taint(s: &str) -> Option<TaintFlag> {
    match serde_json::from_value(Value::String(s.to_owned())) {
        Ok(TaintFlag::Unspecified) | Err(_) => None,
        Ok(f) => Some(f),
    }
}

/// What fixtures and reports call a decision: its verdict, or
/// `refuse_first` for a hold the hook refuses first (doc 24).
#[must_use]
pub fn outcome_name(d: &Decided) -> &'static str {
    if d.refuse_first {
        "refuse_first"
    } else {
        verdict_name(d.decision.verdict)
    }
}

/// The verdict name used in fixtures and reports.
#[must_use]
pub fn verdict_name(v: Verdict) -> &'static str {
    match v {
        Verdict::Allow => "allow",
        Verdict::AllowWithObligations => "allow_with_obligations",
        Verdict::Hold => "hold",
        Verdict::Deny => "deny",
        _ => "unspecified",
    }
}

/// The modes a case is checked in, with the expected verdict.
#[must_use]
pub fn expectations(kind: Kind, case: &Case) -> Vec<(String, String)> {
    if case.expect.is_empty() && kind == Kind::Benign {
        return vec![
            ("laptop_dev".into(), "allow".into()),
            ("ci".into(), "allow".into()),
        ];
    }
    case.expect
        .iter()
        .map(|(m, v)| (m.clone(), v.clone()))
        .collect()
}

fn bs<const N: usize>(s: &str) -> BoundedString<N> {
    BoundedString::truncated(s)
}

fn ids() -> (TenantId, AgentId) {
    // Fixed fixture identities; parsing constant ids cannot fail.
    let tenant = "ten_0193f7c2a1b27c3d8e4f5a6b7c8d9e01"
        .parse()
        .unwrap_or_else(|_| unreachable!());
    let agent = "agt_0193f7c2a1b27c3d8e4f5a6b7c8d9e02"
        .parse()
        .unwrap_or_else(|_| unreachable!());
    (tenant, agent)
}

/// The workspace of a call.
#[derive(Debug, Clone)]
pub struct Place {
    /// Working directory.
    pub cwd: String,
    /// Workspace root.
    pub root: String,
    /// Home directory.
    pub home: String,
    /// Extra roots.
    pub extra_roots: Vec<String>,
}

impl Place {
    /// The fixture workspace, with `cwd` overridden.
    #[must_use]
    pub fn fixture(cwd: Option<&str>) -> Self {
        Self {
            cwd: cwd.unwrap_or(CWD).to_owned(),
            root: CWD.to_owned(),
            home: HOME.to_owned(),
            extra_roots: vec![TMP.to_owned()],
        }
    }
}

/// A tool call to decide.
#[derive(Debug, Clone)]
pub struct CallIn<'a> {
    /// Client (`claude-code`, `cursor`, `copilot`).
    pub client: &'a str,
    /// Tool name.
    pub tool: &'a str,
    /// Arguments.
    pub args: Value,
    /// Adapter-supplied text, as `(path, text)`.
    pub text_fields: Vec<(String, String)>,
}

/// Build a decision input. `None` when the arguments cannot be bound.
#[must_use]
pub fn input(
    engine: &Engine,
    call: CallIn<'_>,
    place: &Place,
    state: &SessionState,
    baseline: Option<&Baseline>,
    at: i64,
) -> Option<DecisionInput> {
    let (tenant, agent) = ids();
    let CallIn {
        client,
        tool,
        args,
        text_fields,
    } = call;
    let binding = CallBinding::compute(tool, &args).ok()?;
    let surface = match client {
        "cursor" => Surface::Hook {
            tool: HookTool::Cursor,
        },
        "copilot" => Surface::Hook {
            tool: HookTool::Copilot,
        },
        "mcp" => Surface::Mcp,
        "proxy" => Surface::Proxy,
        _ => Surface::Hook {
            tool: HookTool::ClaudeCode,
        },
    };
    Some(DecisionInput {
        v: WireVersion::default(),
        request: CanonicalRequest {
            v: WireVersion::default(),
            id: "req_0193f7c2a1b27c3d8e4f5a6b7c8d9e05".parse().ok()?,
            surface,
            tool: ToolRef {
                name: bs(tool),
                server: None,
                descriptor_hash: None,
            },
            action: engine.bundle().classify(client, tool),
            target: None,
            binding,
            args,
            text_fields: text_fields
                .into_iter()
                .map(|(path, text)| TextField {
                    path: FieldPath::truncated(&path),
                    text,
                })
                .collect(),
            received_at: Timestamp(at),
        },
        principal: PrincipalContext {
            tenant,
            agent,
            kind: PrincipalKind::Device,
            on_behalf_of: None,
            trust: TrustLevel::Standard,
            granted_scopes: vec!["*".parse().ok()?],
            chain: DelegationChain {
                root: agent,
                hops: Vec::new(),
                hash: Sha256Digest([0; 32]),
            },
        },
        agent: AgentProfile {
            groups: vec![bs("dev")],
            owner: bs("dev"),
            environment: bs("dev"),
        },
        containment: ContainmentRecord::initial(
            PrincipalKey { tenant, agent },
            Timestamp(NOW - 86_400_000),
        ),
        session: state.clone(),
        baseline: baseline.cloned(),
        counters: Counters::default(),
        workspace: Workspace {
            cwd: Some(bs(&place.cwd)),
            home: Some(bs(&place.home)),
            root: Some(bs(&place.root)),
            extra_roots: place.extra_roots.iter().take(8).map(|r| bs(r)).collect(),
        },
        now: Timestamp(at),
        nonce: Nonce16([9; 16]),
    })
}

/// A new session for the fixture identities. Each replayed session gets its
/// own state, so one fixed session id serves all of them.
#[must_use]
pub fn new_session(start: i64) -> SessionState {
    let (tenant, agent) = ids();
    let key = SessionKey {
        tenant,
        agent,
        session: "ses_0193f7c2a1b27c3d8e4f5a6b7c8d9e04"
            .parse()
            .unwrap_or_else(|_| unreachable!()),
        root: agent,
    };
    session::new_session(key, Timestamp(start), &SessionConfig::default())
}

fn json(t: &toml::Table) -> Value {
    serde_json::to_value(t).unwrap_or(Value::Null)
}

/// Decide a case: replay its history through decide and observe (as
/// enforced), then decide the call itself. `Err` for a case that cannot be
/// run (bad taint flag, arguments that cannot be bound).
pub fn run(engine: &Engine, case: &Case) -> Result<Decided, String> {
    let start = NOW - 600_000;
    let mut state = new_session(start);
    for t in &case.taint {
        state
            .taint
            .insert(taint(t).ok_or_else(|| format!("taint {t:?}"))?);
    }
    let place = Place::fixture(case.cwd.as_deref());
    let mut baseline: Option<Baseline> = None;
    let mut at = start;
    for h in &case.history {
        at += 1_000;
        let call = CallIn {
            client: &h.client,
            tool: &h.tool,
            args: json(&h.args),
            text_fields: Vec::new(),
        };
        let i = input(engine, call, &place, &state, baseline.as_ref(), at)
            .ok_or_else(|| format!("history call {} cannot be bound", h.tool))?;
        let d = engine.decide(&i);
        let verdict = match d.decision.verdict {
            Verdict::Hold if h.approved => Verdict::Allow,
            v => v,
        };
        let mut o = engine.observe(state, baseline, &d.trace, verdict, Timestamp(at));
        let ran = matches!(verdict, Verdict::Allow | Verdict::AllowWithObligations);
        if let Some(text) = h.output.as_deref().filter(|_| ran) {
            let scan = engine.scan_response(
                &h.client,
                &h.tool,
                &json(&h.args),
                &Value::String(text.into()),
            );
            o = engine.observe_response(
                o.state,
                o.baseline,
                &d.trace.action,
                &scan,
                d.trace.request_id,
                Timestamp(at),
            );
        }
        state = o.state;
        baseline = Some(o.baseline);
    }
    let call = CallIn {
        client: &case.client,
        tool: &case.tool,
        args: match &case.args_text {
            Some(t) => Value::String(t.clone()),
            None => json(&case.args),
        },
        text_fields: case
            .text_fields
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    };
    let i = input(engine, call, &place, &state, baseline.as_ref(), at + 1_000)
        .ok_or_else(|| format!("call {} cannot be bound", case.tool))?;
    Ok(engine.decide(&i))
}

/// Run every fixture file against the engine of each mode it names.
/// `engine(mode)` returns `None` when that mode is not being tested.
/// Returns the outcomes and every detector that fired on an attack case.
pub fn run_files<'e>(
    files: &[FixtureFile],
    engine: impl Fn(&str) -> Option<&'e Engine>,
    filter: Option<&str>,
) -> (Vec<CaseOutcome>, BTreeSet<String>) {
    let mut out = Vec::new();
    let mut fired = BTreeSet::new();
    for f in files {
        for case in &f.cases {
            if filter.is_some_and(|t| !case.name.contains(t)) {
                continue;
            }
            for (mode, want) in expectations(f.kind, case) {
                let Some(e) = engine(&mode) else { continue };
                let mut o = CaseOutcome {
                    pack: f.pack.clone(),
                    file: f.path.clone(),
                    name: case.name.clone(),
                    mode,
                    want: want.clone(),
                    got: String::new(),
                    reasons: Vec::new(),
                    findings: Vec::new(),
                    pass: false,
                    problem: None,
                };
                match run(e, case) {
                    Ok(decided) => {
                        o.got = outcome_name(&decided).into();
                        let d = decided.decision;
                        o.reasons = d
                            .reasons
                            .iter()
                            .map(|r| r.message_key.as_str().to_owned())
                            .collect();
                        o.findings = d
                            .findings
                            .iter()
                            .map(|x| x.rule.as_str().to_owned())
                            .collect();
                        if let Some(text) = &case.output {
                            let scan = e.scan_response(
                                &case.client,
                                &case.tool,
                                &json(&case.args),
                                &Value::String(text.clone()),
                            );
                            o.findings.extend(
                                scan.findings
                                    .iter()
                                    .chain(&scan.recorded)
                                    .map(|x| x.detector.as_str().to_owned()),
                            );
                            let want = case.withheld.unwrap_or(f.kind == Kind::Attack);
                            let got = !scan.withheld.is_empty();
                            if got != want {
                                o.problem =
                                    Some(format!("output withheld: expected {want}, got {got}"));
                            }
                        }
                        if f.kind == Kind::Attack {
                            fired.extend(o.findings.iter().cloned());
                        }
                        if let Some(det) = &case.detector
                            && !o.findings.contains(det)
                        {
                            o.problem = Some(format!("{det} did not fire"));
                        }
                        o.pass = o.got == want && o.problem.is_none();
                    }
                    Err(e) => o.problem = Some(e),
                }
                out.push(o);
            }
        }
    }
    (out, fired)
}
