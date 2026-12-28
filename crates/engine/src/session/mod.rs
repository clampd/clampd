//! Session reducer (doc 01 §8): `assess` before policy, `observe` after.
//!
//! Both are pure: event time comes in with the event, there is no clock, IO
//! or float, and every collection is ordered.

pub mod hist;
pub mod risk;
mod rules;

use std::collections::BTreeSet;
use std::str::FromStr;

use crate::contracts::containment::Level;
use crate::contracts::decision::{Severity, Verdict};
use crate::contracts::primitives::{
    ActionClass, DurationMs, Label, RequestId, RuleId, Timestamp, WireVersion,
};
use crate::contracts::session::{
    AgentKey, Baseline, FreqHistogram, MAX_BASELINE_ACTIONS, MAX_ENTRY_LABELS, MAX_PATTERN_WINDOW,
    MAX_TAINT_SOURCES, MinuteBucket, PatternEntry, RiskEma, SessionKey, SessionState, TaintFlag,
    TaintSource,
};
use crate::detect::{Confidence, Finding};

pub use rules::{
    Compiled, MAX_STEPS, SEQUENCE_LABEL_PREFIX, SessionRuleInfo, SessionRules, compile,
    compile_with,
};

const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 86_400_000;

/// Anomaly deltas together add at most this to the per-call risk input
/// (old `anomaly.rs:477-480`).
pub const ANOMALY_CAP_BP: u16 = 4_000;

/// Risk input of a call that completes a sequence (weighted as high).
pub const SEQUENCE_RISK_BP: u16 = 7_000;

/// Session settings; they come from the profile, not from packs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionConfig {
    /// EMA smoothing factor (old 0.3).
    pub alpha_bp: u16,
    /// Inputs below this leave the value unchanged (old 0.01).
    pub floor_bp: u16,
    /// Idle time that halves the value.
    pub half_life: DurationMs,
    /// Crossing this upwards emits [`Signal::RiskHigh`] (old 0.9).
    pub escalate_bp: u16,
    /// Classes (with their children) that are sinks for [`Signal::TaintedSink`].
    pub sinks: Vec<ActionClass>,
    /// Anomaly detectors.
    pub anomaly: AnomalyConfig,
}

/// Anomaly detector settings (doc 01 §8.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnomalyConfig {
    /// Calls this minute above the per-minute percentile.
    pub velocity: bool,
    /// First use of an action class.
    pub new_action: bool,
    /// An hour with little past activity. Off by default (CI runs any time).
    pub off_hours: bool,
    /// A baseline is trusted once it is this old (event time − `first_seen`).
    pub min_age: DurationMs,
    /// … and has learned this many calls.
    pub min_samples: u64,
    /// Velocity percentile (9900 = p99).
    pub percentile_bp: u16,
    /// Off-hours: share of past activity in this hour below which it fires (100 = 1%).
    pub off_hours_bp: u16,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            alpha_bp: 3_000,
            floor_bp: 100,
            half_life: DurationMs(HOUR_MS.unsigned_abs()),
            escalate_bp: 9_000,
            sinks: ["egress", "email.send", "scm.push", "payment"]
                .iter()
                .filter_map(|s| ActionClass::from_str(s).ok())
                .collect(),
            anomaly: AnomalyConfig::default(),
        }
    }
}

impl Default for AnomalyConfig {
    fn default() -> Self {
        Self {
            velocity: true,
            new_action: true,
            off_hours: false,
            min_age: DurationMs(7 * DAY_MS.unsigned_abs()),
            min_samples: 50,
            percentile_bp: 9_900,
            off_hours_bp: 100,
        }
    }
}

/// Which anomaly detector fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AnomalyKind {
    /// Calls this minute above the agent's percentile.
    Velocity,
    /// An action class the agent has never used.
    NewAction,
    /// An hour with under 1% of the agent's activity.
    OffHours,
}

impl AnomalyKind {
    /// Every kind.
    pub const ALL: [Self; 3] = [Self::Velocity, Self::NewAction, Self::OffHours];

    /// The label added to the call.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Velocity => "anomaly.velocity",
            Self::NewAction => "anomaly.new_action",
            Self::OffHours => "anomaly.off_hours",
        }
    }

    /// What it adds to the risk input (old `score_delta`).
    #[must_use]
    pub fn delta_bp(self) -> u16 {
        match self {
            Self::Velocity => 1_500,
            Self::NewAction | Self::OffHours => 1_000,
        }
    }

    fn from_label(label: &str) -> Option<Self> {
        [Self::Velocity, Self::NewAction, Self::OffHours]
            .into_iter()
            .find(|k| k.label() == label)
    }
}

/// An anomaly found by `assess`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anomaly {
    /// Detector.
    pub kind: AnomalyKind,
    /// Severity (velocity by ratio: > 10× high, > 5× medium).
    pub severity: Severity,
    /// Short explanation with the numbers.
    pub why: String,
}

/// A call about to be decided.
#[derive(Debug, Clone, Copy)]
pub struct Call<'a> {
    /// Resolved action class.
    pub action: &'a ActionClass,
    /// Labels from detectors.
    pub labels: &'a BTreeSet<Label>,
    /// Event time.
    pub at: Timestamp,
}

/// What the session adds to a call before policy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionView {
    /// Current taint (for `context.taint`).
    pub taint: BTreeSet<TaintFlag>,
    /// Labels added: `sequence.*` and `anomaly.*`.
    pub labels: BTreeSet<Label>,
    /// Anomalies, in detector order.
    pub anomalies: Vec<Anomaly>,
    /// Sequences this call completes, in rule order.
    pub sequences: Vec<RuleId>,
    /// Risk at the call's time, after decay.
    pub risk_bp: u16,
}

/// Something that happened in the session, for `observe`.
#[derive(Debug, Clone, Copy)]
pub struct Event<'a> {
    /// Request.
    pub request_id: RequestId,
    /// A decided call, or the response of a call that ran.
    pub kind: EventKind,
    /// Resolved action class.
    pub action: &'a ActionClass,
    /// All labels of the call (detectors and `assess`), or those found in the response.
    pub labels: &'a BTreeSet<Label>,
    /// Event time.
    pub at: Timestamp,
    /// Strongest finding, from [`finding_risk_bp`].
    pub finding_risk_bp: u16,
    /// The agent's containment level when the call was decided.
    pub containment: Level,
}

/// Event kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    /// A call and its verdict.
    Call(Verdict),
    /// The response of a call that ran.
    Response,
}

/// A signal for the containment ladder. It never changes a decision already made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signal {
    /// A sink was attempted while the session was tainted (whatever the verdict).
    TaintedSink {
        /// The call's class.
        action: ActionClass,
        /// Taint at that moment.
        taint: BTreeSet<TaintFlag>,
    },
    /// A sequence completed for the first time in this session.
    Sequence {
        /// Sequence.
        id: RuleId,
        /// Its label.
        label: Label,
    },
    /// Risk crossed the escalation threshold upwards.
    RiskHigh {
        /// New value.
        value_bp: u16,
    },
}

/// The result of `observe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// New session state (`seq` + 1).
    pub state: SessionState,
    /// New baseline.
    pub baseline: Baseline,
    /// Signals, in the order they arose.
    pub signals: Vec<Signal>,
}

/// A new, empty session.
#[must_use]
pub fn new_session(key: SessionKey, at: Timestamp, cfg: &SessionConfig) -> SessionState {
    SessionState {
        v: WireVersion::default(),
        key,
        seq: 0,
        taint: BTreeSet::new(),
        taint_sources: Vec::new(),
        risk: RiskEma {
            value_bp: 0,
            alpha_bp: cfg.alpha_bp,
            last_at: at,
        },
        fired: BTreeSet::new(),
        recent: Vec::new(),
        counters: std::collections::BTreeMap::new(),
        refused: Vec::new(),
        created_at: at,
        updated_at: at,
    }
}

/// A new baseline; `first_seen` is `at` and never changes afterwards.
#[must_use]
pub fn new_baseline(key: AgentKey, at: Timestamp) -> Baseline {
    Baseline {
        v: WireVersion::default(),
        key,
        first_seen: at,
        updated_at: at,
        samples: 0,
        per_minute: FreqHistogram::default(),
        minute: MinuteBucket {
            start: minute_of(at),
            calls: 0,
            clean: true,
        },
        hours: [0; 24],
        actions: std::collections::BTreeMap::new(),
    }
}

/// Risk input of the strongest finding: severity weight × confidence.
#[must_use]
pub fn finding_risk_bp(findings: &[Finding]) -> u16 {
    findings
        .iter()
        .map(|f| {
            let sev: u32 = match f.severity {
                Severity::Info => 0,
                Severity::Low => 1_000,
                Severity::Medium => 4_000,
                Severity::High => 7_000,
                Severity::Critical | Severity::Unspecified => 10_000,
            };
            let conf: u32 = match f.confidence {
                Confidence::High => 10_000,
                Confidence::Medium => 7_000,
                Confidence::Low => 4_000,
            };
            u16::try_from(sev * conf / 10_000).unwrap_or(risk::FULL)
        })
        .max()
        .unwrap_or(0)
}

fn minute_of(at: Timestamp) -> Timestamp {
    Timestamp(at.0 - at.0.rem_euclid(MINUTE_MS))
}

fn hour_of(at: Timestamp) -> usize {
    usize::try_from(at.0.rem_euclid(DAY_MS) / HOUR_MS).unwrap_or(0)
}

/// Event time made monotonic per session: a clock going backwards cannot
/// reopen a window.
fn session_time(state: &SessionState, at: Timestamp) -> Timestamp {
    at.max(state.updated_at)
}

fn same_agent(state: &SessionState, b: &Baseline) -> bool {
    b.key.tenant == state.key.tenant && b.key.agent == state.key.agent
}

fn mature(b: &Baseline, at: Timestamp, cfg: &AnomalyConfig) -> bool {
    let age = at.0.saturating_sub(b.first_seen.0);
    u64::try_from(age).is_ok_and(|age| age >= cfg.min_age.0) && b.samples >= cfg.min_samples
}

/// Before policy: taint, sequence and anomaly labels, and decayed risk.
#[must_use]
pub fn assess(
    state: &SessionState,
    baseline: Option<&Baseline>,
    call: &Call<'_>,
    rules: &SessionRules,
    cfg: &SessionConfig,
) -> SessionView {
    let at = session_time(state, call.at);
    let mut view = SessionView {
        taint: state.taint.clone(),
        risk_bp: risk::decayed(&state.risk, at, cfg.half_life.0),
        ..SessionView::default()
    };
    if let Some(b) = baseline.filter(|b| same_agent(state, b) && mature(b, at, &cfg.anomaly)) {
        view.anomalies = anomalies(b, call.action, at, &cfg.anomaly);
    }
    let mut labels = call.labels.clone();
    for a in &view.anomalies {
        if let Ok(l) = Label::from_str(a.kind.label()) {
            labels.insert(l.clone());
            view.labels.insert(l);
        }
    }
    for s in &rules.sequences {
        if completes(s, state, call.action, &labels, at) {
            view.sequences.push(s.id.clone());
            view.labels.insert(s.label.clone());
        }
    }
    view
}

fn completes(
    s: &rules::Sequence,
    state: &SessionState,
    action: &ActionClass,
    labels: &BTreeSet<Label>,
    at: Timestamp,
) -> bool {
    let Some((last, earlier)) = s.steps.split_last() else {
        return false;
    };
    if !last.matches(action, labels) {
        return false;
    }
    // The window counts the calls that could be a step of this sequence:
    // harmless calls in between (a loop of connections, `ls`) do not push
    // an earlier step out of it (OI-119).
    let window = s.calls.saturating_sub(1);
    let mut kept: Vec<&PatternEntry> = state
        .recent
        .iter()
        .rev()
        .filter(|e| {
            s.steps
                .iter()
                .any(|m| m.matches_entry(&e.action, &e.labels))
        })
        .take(window)
        .collect();
    kept.reverse();
    let since =
        at.0.saturating_sub(i64::try_from(s.time_ms).unwrap_or(i64::MAX));
    let mut next = earlier.iter().peekable();
    for e in kept {
        let Some(step) = next.peek() else { break };
        if e.at.0 >= since
            && s.count.contains(&e.verdict.effective())
            && step.matches_entry(&e.action, &e.labels)
        {
            next.next();
        }
    }
    next.peek().is_none()
}

fn anomalies(
    b: &Baseline,
    action: &ActionClass,
    at: Timestamp,
    cfg: &AnomalyConfig,
) -> Vec<Anomaly> {
    let mut out = Vec::new();
    if cfg.velocity {
        let calls = if b.minute.start == minute_of(at) {
            u64::from(b.minute.calls).saturating_add(1)
        } else {
            1
        };
        if let Some(p) = hist::percentile(&b.per_minute, cfg.percentile_bp)
            && calls > p
        {
            let severity = if calls > p.saturating_mul(10) {
                Severity::High
            } else if calls > p.saturating_mul(5) {
                Severity::Medium
            } else {
                Severity::Low
            };
            out.push(Anomaly {
                kind: AnomalyKind::Velocity,
                severity,
                why: format!(
                    "{calls} calls this minute, above p{} of {p}",
                    cfg.percentile_bp / 100
                ),
            });
        }
    }
    if cfg.new_action && !b.actions.contains_key(action) && b.actions.len() < MAX_BASELINE_ACTIONS {
        out.push(Anomaly {
            kind: AnomalyKind::NewAction,
            severity: Severity::Medium,
            why: format!("first use of {action}"),
        });
    }
    if cfg.off_hours {
        let total: u64 = b.hours.iter().map(|h| u64::from(*h)).sum();
        let here = b.hours.get(hour_of(at)).copied().map_or(0, u64::from);
        if total > 0 && u128::from(here) * 10_000 < u128::from(cfg.off_hours_bp) * u128::from(total)
        {
            out.push(Anomaly {
                kind: AnomalyKind::OffHours,
                severity: Severity::Low,
                why: format!("hour {} UTC has {here} of {total} past calls", hour_of(at)),
            });
        }
    }
    out
}

/// After the decision: fold the event into the session and the baseline.
#[must_use]
pub fn observe(
    mut state: SessionState,
    mut baseline: Baseline,
    event: &Event<'_>,
    rules: &SessionRules,
    cfg: &SessionConfig,
) -> Observed {
    let at = session_time(&state, event.at);
    let mut signals = Vec::new();

    // Risk.
    let anomaly_bp = event
        .labels
        .iter()
        .filter_map(|l| AnomalyKind::from_label(l.as_str()))
        .map(AnomalyKind::delta_bp)
        .fold(0u16, u16::saturating_add)
        .min(ANOMALY_CAP_BP);
    let sequence_bp = if event.labels.iter().any(|l| rules.by_label.contains_key(l)) {
        SEQUENCE_RISK_BP
    } else {
        0
    };
    let input = event
        .finding_risk_bp
        .max(sequence_bp)
        .saturating_add(anomaly_bp)
        .min(risk::FULL);
    let before = risk::decayed(&state.risk, at, cfg.half_life.0);
    let after = if input < cfg.floor_bp {
        before
    } else {
        risk::update(before, input, cfg.alpha_bp)
    };
    state.risk = RiskEma {
        value_bp: after,
        alpha_bp: cfg.alpha_bp,
        last_at: at,
    };
    if before < cfg.escalate_bp && after >= cfg.escalate_bp {
        signals.push(Signal::RiskHigh { value_bp: after });
    }

    // Tainted sink (taint before this event).
    if let EventKind::Call(_) = event.kind
        && !state.taint.is_empty()
        && cfg.sinks.iter().any(|s| rules::covers(s, event.action))
    {
        signals.push(Signal::TaintedSink {
            action: event.action.clone(),
            taint: state.taint.clone(),
        });
    }

    // Taint.
    for t in &rules.taints {
        let ran = match event.kind {
            EventKind::Call(v) => t.verdicts.contains(&v.effective()),
            EventKind::Response => true,
        };
        if ran && t.on.matches(event.action, event.labels) {
            add_taint(&mut state, t.flag, event, at);
        }
    }

    match event.kind {
        EventKind::Call(verdict) => {
            // Sequences signal once per session.
            for l in event.labels {
                for &i in rules.by_label.get(l).into_iter().flatten() {
                    if let Some(s) = rules.sequences.get(i)
                        && state.fired.insert(s.id.clone())
                    {
                        signals.push(Signal::Sequence {
                            id: s.id.clone(),
                            label: s.label.clone(),
                        });
                    }
                }
            }
            // A call no sequence step can match is kept only until the
            // next call (its response may still add labels), so harmless
            // calls never fill the stored window either (OI-119).
            if state
                .recent
                .last()
                .is_some_and(|last| !relevant(rules, &last.action, &last.labels))
            {
                state.recent.pop();
            }
            state.recent.push(PatternEntry {
                action: event.action.clone(),
                verdict,
                at,
                labels: kept_labels(rules, event.labels.iter()),
            });
            if state.recent.len() > MAX_PATTERN_WINDOW {
                let excess = state.recent.len() - MAX_PATTERN_WINDOW;
                state.recent.drain(..excess);
            }
            let n = state.counters.entry(event.action.clone()).or_insert(0);
            *n = n.saturating_add(1);
            if same_agent(&state, &baseline) {
                learn(&mut baseline, event, verdict, at);
            }
        }
        EventKind::Response => {
            if let Some(last) = state
                .recent
                .last_mut()
                .filter(|e| &e.action == event.action)
            {
                let merged = kept_labels(rules, last.labels.iter().chain(event.labels.iter()));
                last.labels = merged;
            }
        }
    }

    state.seq = state.seq.saturating_add(1);
    state.updated_at = at;
    Observed {
        state,
        baseline,
        signals,
    }
}

/// Whether some step of some sequence matches this call.
fn relevant(rules: &SessionRules, action: &ActionClass, labels: &[Label]) -> bool {
    rules
        .sequences
        .iter()
        .any(|s| s.steps.iter().any(|m| m.matches_entry(action, labels)))
}

fn kept_labels<'a>(rules: &SessionRules, labels: impl Iterator<Item = &'a Label>) -> Vec<Label> {
    let set: BTreeSet<&Label> = labels.filter(|l| rules.referenced.contains(*l)).collect();
    set.into_iter().take(MAX_ENTRY_LABELS).cloned().collect()
}

/// Keep the first and the latest source of each flag.
fn add_taint(state: &mut SessionState, flag: TaintFlag, event: &Event<'_>, at: Timestamp) {
    state.taint.insert(flag);
    let source = TaintSource {
        flag,
        action: event.action.clone(),
        at,
        request_id: event.request_id,
    };
    let same: Vec<usize> = state
        .taint_sources
        .iter()
        .enumerate()
        .filter(|(_, s)| s.flag == flag)
        .map(|(i, _)| i)
        .collect();
    match same.get(1) {
        Some(&latest) => {
            if let Some(slot) = state.taint_sources.get_mut(latest) {
                *slot = source;
            }
        }
        None if state.taint_sources.len() < MAX_TAINT_SOURCES => state.taint_sources.push(source),
        None => {}
    }
}

/// Count the call in the current minute; learn from it only if it ran and
/// the agent was not contained, so blocked attempts cannot train the baseline.
fn learn(b: &mut Baseline, event: &Event<'_>, verdict: Verdict, at: Timestamp) {
    let ran = matches!(
        verdict.effective(),
        Verdict::Allow | Verdict::AllowWithObligations
    );
    let clean = ran && event.containment.effective() == Level::Observe;
    let minute = minute_of(at).max(b.minute.start);
    if minute != b.minute.start {
        if b.minute.clean && b.minute.calls > 0 {
            hist::observe(&mut b.per_minute, u64::from(b.minute.calls));
        }
        b.minute = MinuteBucket {
            start: minute,
            calls: 0,
            clean: true,
        };
    }
    b.minute.calls = b.minute.calls.saturating_add(1);
    b.minute.clean &= clean;
    if !clean {
        return;
    }
    b.samples = b.samples.saturating_add(1);
    b.updated_at = b.updated_at.max(at);
    if let Some(h) = b.hours.get_mut(hour_of(at)) {
        *h = h.saturating_add(1);
    }
    if let Some(n) = b.actions.get_mut(event.action) {
        *n = n.saturating_add(1);
    } else if b.actions.len() < MAX_BASELINE_ACTIONS {
        b.actions.insert(event.action.clone(), 1);
    }
}
