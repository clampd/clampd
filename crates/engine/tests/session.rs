//! Session reducer (doc 01 §8). Old tests ported from `ag-risk/src/anomaly.rs`,
//! `scorer.rs`, `chains.rs` and `ag-intent/src/session/patterns.rs`, with
//! integers (basis points) in place of floats and event time in place of the
//! wall clock.

use std::collections::BTreeSet;
use std::str::FromStr;

use clampd_engine::contracts::containment::Level;
use clampd_engine::contracts::decision::{Severity, Verdict};
use clampd_engine::contracts::primitives::{ActionClass, Label, RequestId, Timestamp};
use clampd_engine::contracts::request::Surface;
use clampd_engine::contracts::session::{
    AgentKey, Baseline, FreqHistogram, MAX_PATTERN_WINDOW, RiskEma, SessionKey, SessionState,
    TaintFlag,
};
use clampd_engine::pack::{Source, Strictness};
use clampd_engine::policy::Taxonomy;
use clampd_engine::session::{
    self, AnomalyKind, Call, Event, EventKind, SessionConfig, SessionRules, SessionView, Signal,
    hist, risk,
};

const MIN: i64 = 60_000;
const HOUR: i64 = 3_600_000;
const DAY: i64 = 86_400_000;
/// 2026-12-01T00:00:00Z.
const T0: i64 = 1_796_083_200_000;

fn ac(s: &str) -> ActionClass {
    s.parse().expect("action class")
}

fn labels(ls: &[&str]) -> BTreeSet<Label> {
    ls.iter()
        .map(|l| Label::from_str(l).expect("label"))
        .collect()
}

fn session_key() -> SessionKey {
    SessionKey {
        tenant: "ten_0193f7c2a1b27c3d8e4f5a6b7c8d9e01"
            .parse()
            .expect("tenant"),
        agent: "agt_0193f7c2a1b27c3d8e4f5a6b7c8d9e02"
            .parse()
            .expect("agent"),
        session: "ses_0193f7c2a1b27c3d8e4f5a6b7c8d9e04"
            .parse()
            .expect("session"),
        root: "agt_0193f7c2a1b27c3d8e4f5a6b7c8d9e02"
            .parse()
            .expect("root"),
    }
}

fn agent_key() -> AgentKey {
    let k = session_key();
    AgentKey {
        tenant: k.tenant,
        agent: k.agent,
        surface: Surface::Ci,
    }
}

fn rid() -> RequestId {
    "req_0193f7c2a1b27c3d8e4f5a6b7c8d9e05"
        .parse()
        .expect("request id")
}

fn taxonomy() -> Taxonomy {
    Taxonomy::baseline()
}

fn rules(toml: &str) -> SessionRules {
    match session::compile(
        &[Source {
            name: "session.toml".into(),
            toml: toml.into(),
        }],
        &taxonomy(),
    ) {
        Ok(c) => c.rules,
        Err(e) => panic!("compile failed: {e:#?}"),
    }
}

fn errors_with(toml: &str, strictness: Strictness) -> String {
    match session::compile_with(
        &[Source {
            name: "s.toml".into(),
            toml: toml.into(),
        }],
        &taxonomy(),
        strictness,
    ) {
        Ok(_) => panic!("expected an error for:\n{toml}"),
        Err(e) => format!("{e:?}"),
    }
}

fn errors(toml: &str) -> String {
    errors_with(toml, Strictness::Strict)
}

const RULES: &str = r#"
[[taint]]
id = "t.web"
flag = "untrusted_input"
on.actions = ["net.http", "browser.navigate", "email.read"]

[[taint]]
id = "t.pii"
flag = "confidential_read"
on.labels = ["pii"]

[[taint]]
id = "t.secret"
flag = "confidential_read"
on.actions = ["secret.read"]

[[sequence]]
id = "s.secret_then_egress"
label = "sequence.read_secret_then_egress"
steps = [{ actions = ["secret.read"] }, { actions = ["egress", "net.http", "scm.push", "email.send"] }]
within = { calls = 8, time = "15m" }

[[sequence]]
id = "s.recon_then_exfil"
label = "sequence.recon_then_exfil"
steps = [{ actions = ["db.query"], labels_any = ["sql.schema"] }, { actions = ["db.query"] }, { actions = ["net.http"] }]
within = { calls = 16, time = "5m" }

[[sequence]]
id = "s.pii_out_then_send"
label = "sequence.pii_output_then_send"
steps = [{ labels_any = ["pii"] }, { actions = ["email.send"] }]
within = { calls = 4, time = "10m" }
"#;

/// Drives assess → (policy, here: the given verdict) → observe.
struct Sim {
    state: SessionState,
    baseline: Baseline,
    rules: SessionRules,
    cfg: SessionConfig,
}

impl Sim {
    fn new(toml: &str) -> Self {
        let cfg = SessionConfig::default();
        Self {
            state: session::new_session(session_key(), Timestamp(T0), &cfg),
            baseline: session::new_baseline(agent_key(), Timestamp(T0)),
            rules: rules(toml),
            cfg,
        }
    }

    fn assess(&self, action: &str, ls: &[&str], at: i64) -> SessionView {
        let (a, l) = (ac(action), labels(ls));
        session::assess(
            &self.state,
            Some(&self.baseline),
            &Call {
                action: &a,
                labels: &l,
                at: Timestamp(at),
            },
            &self.rules,
            &self.cfg,
        )
    }

    fn call_full(
        &mut self,
        action: &str,
        ls: &[&str],
        at: i64,
        verdict: Verdict,
        risk_bp: u16,
        level: Level,
    ) -> (SessionView, Vec<Signal>) {
        let view = self.assess(action, ls, at);
        let mut all = labels(ls);
        all.extend(view.labels.iter().cloned());
        let a = ac(action);
        let ev = Event {
            request_id: rid(),
            kind: EventKind::Call(verdict),
            action: &a,
            labels: &all,
            at: Timestamp(at),
            finding_risk_bp: risk_bp,
            containment: level,
        };
        let out = session::observe(
            self.state.clone(),
            self.baseline.clone(),
            &ev,
            &self.rules,
            &self.cfg,
        );
        self.state = out.state;
        self.baseline = out.baseline;
        (view, out.signals)
    }

    fn call(&mut self, action: &str, ls: &[&str], at: i64) -> (SessionView, Vec<Signal>) {
        self.call_full(action, ls, at, Verdict::Allow, 0, Level::Observe)
    }

    fn response(&mut self, action: &str, ls: &[&str], at: i64) -> Vec<Signal> {
        let (a, l) = (ac(action), labels(ls));
        let ev = Event {
            request_id: rid(),
            kind: EventKind::Response,
            action: &a,
            labels: &l,
            at: Timestamp(at),
            finding_risk_bp: 0,
            containment: Level::Observe,
        };
        let out = session::observe(
            self.state.clone(),
            self.baseline.clone(),
            &ev,
            &self.rules,
            &self.cfg,
        );
        self.state = out.state;
        self.baseline = out.baseline;
        out.signals
    }
}

fn has(view: &SessionView, label: &str) -> bool {
    view.labels.iter().any(|l| l.as_str() == label)
}

fn sinks(signals: &[Signal]) -> usize {
    signals
        .iter()
        .filter(|s| matches!(s, Signal::TaintedSink { .. }))
        .count()
}

// ------------------------------------------------------------ histogram
// anomaly.rs tests 66-72 and the worked values.

fn histogram(samples: &[(u64, u32)]) -> FreqHistogram {
    let mut h = FreqHistogram::default();
    for &(v, n) in samples {
        for _ in 0..n {
            hist::observe(&mut h, v);
        }
    }
    h
}

#[test]
fn histogram_buckets() {
    for (v, b) in [
        (0, 0),
        (1, 0),
        (2, 1),
        (3, 2),
        (4, 2),
        (5, 3),
        (32_768, 15),
        (40_000, 15),
        (u64::MAX, 15),
    ] {
        assert_eq!(hist::bucket(v), b, "value {v}");
    }
}

#[test]
fn histogram_percentiles_match_the_old_values() {
    let h = histogram(&[(5, 100), (5000, 1)]);
    assert_eq!(h.count, 101);
    assert_eq!(
        (hist::percentile(&h, 9900), hist::percentile(&h, 10_000)),
        (Some(8), Some(8192))
    );
    assert_eq!(
        hist::percentile(&histogram(&[(10, 980), (60, 20)]), 9900),
        Some(48)
    );
    assert_eq!(
        hist::percentile(&histogram(&[(8, 990), (4000, 10)]), 9900),
        Some(8)
    );
    assert_eq!(
        hist::percentile(&histogram(&[(10, 1)]), 9900),
        Some(16),
        "resolution is one power of two"
    );
}

#[test]
fn histogram_empty_and_inconsistent() {
    assert_eq!(hist::percentile(&FreqHistogram::default(), 9900), None);
    // A stored count that disagrees with the buckets cannot invent a value
    // (old code returned 32768 here).
    let bad = FreqHistogram {
        buckets: [0; 16],
        count: 1000,
    };
    assert_eq!(hist::percentile(&bad, 9900), None);
}

// ------------------------------------------------------------ risk EMA
// scorer.rs tests 12-24, 46-47, 52-54; decay replaces tests 25-29.

#[test]
fn ema_steps_match_the_old_scorer() {
    let mut v = 0;
    let mut seen = Vec::new();
    for _ in 0..7 {
        v = risk::update(v, 10_000, 3_000);
        seen.push(v);
    }
    // 1 − 0.7ⁿ: 0.3, 0.51, 0.657, …, 0.9176 (the 7th is the first ≥ 0.9).
    // Rounding each step costs at most 1 bp (0.88235 → 8823).
    assert_eq!(seen, [3000, 5100, 6570, 7599, 8319, 8823, 9176]);
    assert_eq!(risk::update(0, 6_000, 3_000), 1_800, "0.6 → 0.18");
    assert_eq!(
        risk::update(5_000, 10_000, 3_000),
        6_500,
        "restore 0.5 then 1.0 → 0.65"
    );
    assert_eq!(
        risk::update(5_000, 8_000, 10_000),
        8_000,
        "alpha 1 replaces"
    );
    assert_eq!(risk::update(5_000, 10_000, 0), 5_000, "alpha 0 ignores");
    assert_eq!(
        risk::update(10_000, u16::MAX, u16::MAX),
        10_000,
        "inputs are clamped"
    );
}

#[test]
fn ema_converges_and_low_inputs_pull_it_down() {
    let mut v = 0;
    for _ in 0..50 {
        let next = risk::update(v, 10_000, 3_000);
        assert!(next >= v);
        v = next;
    }
    assert!(v >= 9_900);
    let high = v;
    for _ in 0..10 {
        v = risk::update(v, 500, 3_000);
    }
    assert!(v < high && v < 1_000, "{v}");
}

#[test]
fn decay_is_closed_form_from_event_time() {
    let ema = RiskEma {
        value_bp: 8_000,
        alpha_bp: 3_000,
        last_at: Timestamp(T0),
    };
    let at = |ms: i64| risk::decayed(&ema, Timestamp(T0 + ms), HOUR as u64);
    assert_eq!(at(0), 8_000);
    assert_eq!(at(-HOUR), 8_000, "time going backwards does not decay");
    assert_eq!(at(HOUR), 4_000);
    assert_eq!(at(2 * HOUR), 2_000);
    assert_eq!(at(HOUR / 2), 5_657, "half a half-life ≈ ×0.7071");
    assert_eq!(at(16 * HOUR), 0);
    assert_eq!(
        risk::decayed(&ema, Timestamp(T0 + HOUR), 0),
        8_000,
        "half-life 0 = no decay"
    );
}

#[test]
fn floor_inputs_do_not_dilute_and_risk_high_is_edge_triggered() {
    let mut sim = Sim::new("");
    let mut fired = Vec::new();
    for i in 0..9 {
        let (_, sig) = sim.call_full(
            "shell.exec",
            &[],
            T0 + i,
            Verdict::Deny,
            10_000,
            Level::Observe,
        );
        fired.push(sig.iter().any(|s| matches!(s, Signal::RiskHigh { .. })));
    }
    assert_eq!(
        fired,
        [false, false, false, false, false, false, true, false, false],
        "once, on the 7th"
    );
    let v = sim.state.risk.value_bp;
    sim.call("fs.read", &[], T0 + 10);
    assert_eq!(
        sim.state.risk.value_bp, v,
        "a zero-risk call leaves the value unchanged"
    );
    assert_eq!(sim.state.seq, 10);
    // Decay below the threshold, then cross it again: it signals again.
    let later = T0 + 3 * HOUR;
    let mut again = false;
    for i in 0..10 {
        let (_, sig) = sim.call_full(
            "shell.exec",
            &[],
            later + i,
            Verdict::Deny,
            10_000,
            Level::Observe,
        );
        again |= sig.iter().any(|s| matches!(s, Signal::RiskHigh { .. }));
    }
    assert!(again);
}

// ------------------------------------------------------------ taint
// patterns.rs tests for patterns 13 and 16 (PII or secret, then egress).

#[test]
fn taint_is_sticky_and_keeps_first_and_latest_source() {
    let mut sim = Sim::new(RULES);
    for i in 0..3 {
        sim.call("net.http", &[], T0 + i * MIN);
    }
    sim.call("fs.read", &[], T0 + 10 * MIN);
    assert_eq!(sim.state.taint, BTreeSet::from([TaintFlag::UntrustedInput]));
    let at: Vec<i64> = sim.state.taint_sources.iter().map(|s| s.at.0).collect();
    assert_eq!(at, [T0, T0 + 2 * MIN], "first and latest");
    assert_eq!(
        sim.assess("fs.read", &[], T0 + 30 * DAY).taint,
        sim.state.taint,
        "no expiry"
    );
}

#[test]
fn only_calls_that_ran_taint() {
    let mut sim = Sim::new(RULES);
    sim.call_full("net.http", &[], T0, Verdict::Deny, 0, Level::Observe);
    sim.call_full("net.http", &[], T0 + 1, Verdict::Hold, 0, Level::Observe);
    assert!(sim.state.taint.is_empty());
    sim.call_full(
        "net.http",
        &[],
        T0 + 2,
        Verdict::AllowWithObligations,
        0,
        Level::Observe,
    );
    assert!(sim.state.taint.contains(&TaintFlag::UntrustedInput));
}

#[test]
fn pii_in_a_response_then_egress_signals_a_tainted_sink() {
    let mut sim = Sim::new(RULES);
    let (_, sig) = sim.call("email.send", &[], T0);
    assert_eq!(sinks(&sig), 0, "benign session");
    sim.call("db.query", &[], T0 + 1);
    sim.response("db.query", &["pii"], T0 + 2);
    assert!(sim.state.taint.contains(&TaintFlag::ConfidentialRead));
    assert_eq!(sinks(&sim.call("db.query", &[], T0 + 3).1), 0, "not a sink");
    for (i, sink) in ["email.send", "egress.send", "scm.push", "payment.initiate"]
        .iter()
        .enumerate()
    {
        let (view, sig) = sim.call_full(
            sink,
            &[],
            T0 + 4 + i as i64,
            Verdict::Deny,
            0,
            Level::Observe,
        );
        assert!(view.taint.contains(&TaintFlag::ConfidentialRead));
        assert_eq!(
            sinks(&sig),
            1,
            "{sink}: every attempt signals, whatever the verdict"
        );
    }
}

#[test]
fn inbound_email_then_payment() {
    // Gap G3: the old code had no payment patterns.
    let mut sim = Sim::new(RULES);
    sim.call("email.read", &[], T0);
    let (view, sig) = sim.call_full(
        "payment.initiate",
        &[],
        T0 + MIN,
        Verdict::Hold,
        0,
        Level::Observe,
    );
    assert!(view.taint.contains(&TaintFlag::UntrustedInput));
    assert!(
        matches!(sig.as_slice(), [Signal::TaintedSink { action, .. }] if action.as_str() == "payment.initiate")
    );
}

// ------------------------------------------------------------ sequences
// chains.rs tests (order, gaps, windows) plus git push as egress (gap G1).

#[test]
fn secret_then_push_labels_the_push() {
    let mut sim = Sim::new(RULES);
    sim.call("secret.read", &[], T0);
    sim.call("fs.read", &[], T0 + 1);
    sim.call("shell.exec", &[], T0 + 2);
    let view = sim.assess("scm.push", &[], T0 + 3);
    assert!(
        has(&view, "sequence.read_secret_then_egress"),
        "gaps allowed: {view:?}"
    );
    assert_eq!(
        view.sequences
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>(),
        ["s.secret_then_egress"]
    );
    assert!(!has(
        &sim.assess("fs.write", &[], T0 + 3),
        "sequence.read_secret_then_egress"
    ));
}

#[test]
fn sequences_need_order_windows_and_executed_steps() {
    // Out of order.
    let mut sim = Sim::new(RULES);
    sim.call("scm.push", &[], T0);
    sim.call("secret.read", &[], T0 + 1);
    assert!(!has(
        &sim.assess("fs.read", &[], T0 + 2),
        "sequence.read_secret_then_egress"
    ));
    // Expired (15 min).
    let mut sim = Sim::new(RULES);
    sim.call("secret.read", &[], T0);
    assert!(
        has(
            &sim.assess("scm.push", &[], T0 + 15 * MIN),
            "sequence.read_secret_then_egress"
        ),
        "inclusive"
    );
    assert!(!has(
        &sim.assess("scm.push", &[], T0 + 15 * MIN + 1),
        "sequence.read_secret_then_egress"
    ));
    // Harmless calls in between do not push a step out of the window
    // (OI-119): 20 reads after the secret, the window is 8.
    let mut sim = Sim::new(RULES);
    sim.call("secret.read", &[], T0);
    for i in 1..=20 {
        sim.call("fs.read", &[], T0 + i);
    }
    assert!(has(
        &sim.assess("scm.push", &[], T0 + 21),
        "sequence.read_secret_then_egress"
    ));
    // Calls that could be a step do fill it: 16 calls including the current
    // one for the recon sequence.
    let mut sim = Sim::new(RULES);
    sim.call("db.query", &["sql.schema"], T0);
    for i in 1..=14 {
        sim.call("db.query", &[], T0 + i);
    }
    assert!(has(
        &sim.assess("net.http", &[], T0 + 15),
        "sequence.recon_then_exfil"
    ));
    sim.call("db.query", &[], T0 + 15);
    assert!(!has(
        &sim.assess("net.http", &[], T0 + 16),
        "sequence.recon_then_exfil"
    ));
    // A denied secret read is not a step.
    let mut sim = Sim::new(RULES);
    sim.call_full("secret.read", &[], T0, Verdict::Deny, 0, Level::Observe);
    assert!(!has(
        &sim.assess("scm.push", &[], T0 + 1),
        "sequence.read_secret_then_egress"
    ));
}

#[test]
fn recon_then_exfil_chain() {
    let mut sim = Sim::new(RULES);
    sim.call("db.query", &["sql.schema"], T0);
    sim.call("db.query", &[], T0 + MIN);
    assert!(has(
        &sim.assess("net.http", &[], T0 + 2 * MIN),
        "sequence.recon_then_exfil"
    ));
    assert!(
        !has(
            &sim.assess("net.http", &[], T0 + 6 * MIN),
            "sequence.recon_then_exfil"
        ),
        "5 min window"
    );
    // The schema step needs its label.
    let mut sim = Sim::new(RULES);
    sim.call("db.query", &[], T0);
    sim.call("db.query", &[], T0 + 1);
    assert!(!has(
        &sim.assess("net.http", &[], T0 + 2),
        "sequence.recon_then_exfil"
    ));
}

#[test]
fn response_labels_can_complete_a_sequence() {
    let mut sim = Sim::new(RULES);
    sim.call("db.query", &[], T0);
    sim.response("db.query", &["pii", "pii.iban"], T0 + 1);
    assert_eq!(
        sim.state.recent.last().map(|e| e.labels.clone()),
        Some(vec![Label::from_str("pii").expect("l")]),
        "only referenced labels are kept"
    );
    assert!(has(
        &sim.assess("email.send", &[], T0 + 2),
        "sequence.pii_output_then_send"
    ));
}

#[test]
fn a_sequence_signals_once_per_session_but_labels_every_time() {
    let mut sim = Sim::new(RULES);
    sim.call("secret.read", &[], T0);
    let (v1, s1) = sim.call("scm.push", &[], T0 + 1);
    let (v2, s2) = sim.call("scm.push", &[], T0 + 2);
    assert!(
        has(&v1, "sequence.read_secret_then_egress")
            && has(&v2, "sequence.read_secret_then_egress")
    );
    let seq = |s: &[Signal]| {
        s.iter()
            .filter(|x| matches!(x, Signal::Sequence { .. }))
            .count()
    };
    assert_eq!((seq(&s1), seq(&s2)), (1, 0));
    assert!(
        sim.state.risk.value_bp > 0,
        "a completed sequence counts as high risk"
    );
}

#[test]
fn window_bounds_and_monotonic_time() {
    let mut sim = Sim::new(RULES);
    for i in 0..100 {
        sim.call("db.query", &[], T0 + i);
    }
    assert_eq!(sim.state.recent.len(), MAX_PATTERN_WINDOW);
    assert_eq!(sim.state.recent.first().map(|e| e.at.0), Some(T0 + 36));
    assert_eq!(sim.state.counters.get(&ac("db.query")), Some(&100));
    // A call no sequence step matches is kept only until the next call
    // (OI-119): harmless calls never fill the stored window.
    for i in 0..5 {
        sim.call("fs.read", &[], T0 + 100 + i);
    }
    assert_eq!(sim.state.recent.len(), MAX_PATTERN_WINDOW);
    assert_eq!(sim.state.recent.first().map(|e| e.at.0), Some(T0 + 37));
    assert_eq!(
        sim.state
            .recent
            .iter()
            .filter(|e| e.action == ac("fs.read"))
            .count(),
        1
    );
    assert_eq!(sim.state.counters.get(&ac("fs.read")), Some(&5));
    sim.call("fs.read", &[], T0 - DAY);
    assert_eq!(
        sim.state.recent.last().map(|e| e.at.0),
        Some(T0 + 104),
        "time never goes backwards"
    );
}

// ------------------------------------------------------------ baselines and anomalies
// anomaly.rs tests 1-18 and 70; the first_seen regression (CODE-REVIEW §3 #6).

/// A baseline that has seen `days` of steady work: 3 calls a minute for
/// 30 minutes, between 09:00 and 17:00 UTC.
fn trained(days: i64) -> Sim {
    let mut sim = Sim::new("");
    for d in 0..days {
        for h in 9..17 {
            for m in 0..30 {
                for c in 0..3 {
                    let at = T0 + d * DAY + h * HOUR + m * MIN + c * 1000;
                    sim.call(if c == 0 { "fs.read" } else { "shell.exec" }, &[], at);
                }
            }
        }
    }
    sim
}

#[test]
fn first_seen_is_set_once_and_baselines_mature() {
    let sim = trained(8);
    assert_eq!(sim.baseline.first_seen.0, T0, "never moves");
    assert!(sim.baseline.updated_at.0 > T0 + 7 * DAY);
    assert_eq!(sim.baseline.samples, 8 * 8 * 30 * 3);
    // Every minute had 3 calls: p99 interpolates to 3.98 inside (2, 4].
    assert_eq!(hist::percentile(&sim.baseline.per_minute, 9900), Some(3));
    // A burst after 8 days: the old code never got here.
    let mut sim = sim;
    let burst = T0 + 8 * DAY + 10 * HOUR;
    let mut last = SessionView::default();
    for i in 0..60 {
        let (v, _) = sim.call("shell.exec", &[], burst + i * 500);
        last = v;
    }
    assert!(has(&last, "anomaly.velocity"), "{last:?}");
    assert_eq!(
        last.anomalies.first().map(|a| a.severity),
        Some(Severity::High),
        "60 > 10 × 3"
    );
}

#[test]
fn young_or_small_baselines_are_not_trusted() {
    let sim = trained(6);
    let view = sim.assess("scm.push", &[], T0 + 6 * DAY + 10 * HOUR);
    assert!(view.anomalies.is_empty(), "6 days old");
    // 7 days exactly is enough (old test 3), measured with event time.
    let view = sim.assess("scm.push", &[], T0 + 7 * DAY);
    assert!(has(&view, "anomaly.new_action"), "{view:?}");
    let mut few = Sim::new("");
    for i in 0..10 {
        few.call("fs.read", &[], T0 + i * MIN);
    }
    assert!(
        few.assess("scm.push", &[], T0 + 30 * DAY)
            .anomalies
            .is_empty(),
        "10 samples"
    );
}

fn with_histogram(samples: &[(u64, u32)]) -> Sim {
    let mut sim = Sim::new("");
    sim.baseline.per_minute = histogram(samples);
    sim.baseline.samples = 1000;
    sim.baseline.actions.insert(ac("fs.read"), 1000);
    sim
}

#[test]
fn velocity_against_the_percentile() {
    // Old test 70: p99 = 48 tolerates a recurring burst of 40, not 500.
    let mut sim = with_histogram(&[(10, 980), (60, 20)]);
    let at = T0 + 30 * DAY;
    let minute = Timestamp(at - at.rem_euclid(MIN));
    let mut at_calls = |calls: u32| {
        sim.baseline.minute.start = minute;
        sim.baseline.minute.calls = calls - 1;
        sim.assess("fs.read", &[], at)
            .anomalies
            .first()
            .map(|a| (a.kind, a.severity))
    };
    assert_eq!(at_calls(40), None);
    assert_eq!(at_calls(48), None, "at p99 exactly");
    assert_eq!(at_calls(49), Some((AnomalyKind::Velocity, Severity::Low)));
    assert_eq!(
        at_calls(241),
        Some((AnomalyKind::Velocity, Severity::Medium))
    );
    assert_eq!(at_calls(500), Some((AnomalyKind::Velocity, Severity::High)));
    // An empty histogram has no percentile: no fallback to a lifetime mean.
    let empty = with_histogram(&[]);
    assert!(empty.assess("fs.read", &[], at).anomalies.is_empty());
}

#[test]
fn new_action_and_off_hours() {
    let mut sim = with_histogram(&[(3, 100)]);
    let at = T0 + 30 * DAY + 3 * HOUR;
    assert!(sim.assess("fs.read", &[], at).anomalies.is_empty());
    let view = sim.assess("scm.push", &[], at);
    assert_eq!(
        view.anomalies
            .iter()
            .map(|a| (a.kind, a.severity))
            .collect::<Vec<_>>(),
        [(AnomalyKind::NewAction, Severity::Medium)]
    );
    // Off-hours is off by default; with it on, < 1% of past activity fires.
    sim.cfg.anomaly.off_hours = true;
    sim.baseline.hours = [0; 24];
    sim.baseline.hours[9..=17].fill(10);
    let kinds = |sim: &Sim, hour: i64| -> Vec<AnomalyKind> {
        sim.assess("fs.read", &[], T0 + 30 * DAY + hour * HOUR)
            .anomalies
            .iter()
            .map(|a| a.kind)
            .collect()
    };
    assert_eq!(kinds(&sim, 3), [AnomalyKind::OffHours]);
    assert!(kinds(&sim, 10).is_empty());
    sim.baseline.hours = [0; 24];
    sim.baseline.hours[10] = 99;
    sim.baseline.hours[3] = 1;
    assert!(kinds(&sim, 3).is_empty(), "exactly 1% does not fire");
    sim.baseline.hours[10] = 199;
    assert_eq!(kinds(&sim, 3), [AnomalyKind::OffHours], "0.5% fires");
}

#[test]
fn blocked_or_contained_calls_do_not_teach_the_baseline() {
    let mut sim = Sim::new("");
    sim.call_full("shell.exec", &[], T0, Verdict::Deny, 0, Level::Observe);
    sim.call_full("shell.exec", &[], T0 + 1, Verdict::Hold, 0, Level::Observe);
    sim.call_full("shell.exec", &[], T0 + 2, Verdict::Allow, 0, Level::Hold);
    assert_eq!((sim.baseline.samples, sim.baseline.actions.len()), (0, 0));
    assert_eq!(
        (sim.baseline.minute.calls, sim.baseline.minute.clean),
        (3, false)
    );
    sim.call("fs.read", &[], T0 + MIN);
    assert_eq!(
        sim.baseline.per_minute.count, 0,
        "an unclean minute is not learned"
    );
    sim.call("fs.read", &[], T0 + MIN + 1);
    sim.call("fs.read", &[], T0 + 2 * MIN);
    assert_eq!(
        sim.baseline.per_minute.buckets[1], 1,
        "a clean minute of 2 calls"
    );
    assert_eq!(sim.baseline.samples, 3);
}

#[test]
fn another_agents_baseline_is_ignored() {
    let mut sim = trained(8);
    let other = "agt_0193f7c2a1b27c3d8e4f5a6b7c8d9e09"
        .parse()
        .expect("agent");
    sim.baseline.key.agent = other;
    let before = sim.baseline.clone();
    assert!(
        sim.assess("scm.push", &[], T0 + 9 * DAY)
            .anomalies
            .is_empty()
    );
    sim.call("scm.push", &[], T0 + 9 * DAY);
    assert_eq!(sim.baseline, before);
}

#[test]
fn anomaly_labels_raise_risk() {
    let mut sim = Sim::new("");
    let a = ac("fs.read");
    let all = labels(&[
        "anomaly.velocity",
        "anomaly.new_action",
        "anomaly.off_hours",
    ]);
    let ev = Event {
        request_id: rid(),
        kind: EventKind::Call(Verdict::Allow),
        action: &a,
        labels: &all,
        at: Timestamp(T0),
        finding_risk_bp: 0,
        containment: Level::Observe,
    };
    let out = session::observe(
        sim.state.clone(),
        sim.baseline.clone(),
        &ev,
        &sim.rules,
        &sim.cfg,
    );
    assert_eq!(out.state.risk.value_bp, risk::update(0, 3_500, 3_000));
    sim.state = out.state;
}

// ------------------------------------------------------------ compile

#[test]
fn compile_errors() {
    let cases = [
        (
            "[[taint]]\nid = \"a\"\nflag = \"untrusted_input\"\non.actions = [\"made.up\"]\n",
            "not in the taxonomy",
        ),
        (
            "[[taint]]\nid = \"a\"\nflag = \"tainted\"\non.actions = [\"net.http\"]\n",
            "flag",
        ),
        (
            "[[taint]]\nid = \"a\"\nflag = \"untrusted_input\"\non = {}\n",
            "needs actions or labels",
        ),
        (
            "[[taint]]\nid = \"a\"\nflag = \"untrusted_input\"\non.actions = [\"net.http\"]\ncolour = 1\n",
            "colour",
        ),
        (
            "[[taint]]\nid = \"a\"\nflag = \"untrusted_input\"\non.actions = [\"net.http\"]\non.verdicts = [\"maybe\"]\n",
            "verdict",
        ),
        (
            "[[sequence]]\nid = \"s\"\nlabel = \"sequence.x\"\nsteps = [{ actions = [\"net.http\"] }]\nwithin = { calls = 4, time = \"1m\" }\n",
            "2 to 8 steps",
        ),
        (
            "[[sequence]]\nid = \"s\"\nlabel = \"seq.x\"\nsteps = [{ actions = [\"net.http\"] }, { actions = [\"fs.read\"] }]\nwithin = { calls = 4, time = \"1m\" }\n",
            "must start with",
        ),
        (
            "[[sequence]]\nid = \"s\"\nlabel = \"sequence.x\"\nsteps = [{ actions = [\"net.http\"] }, { actions = [\"fs.read\"] }]\nwithin = { calls = 65, time = \"1m\" }\n",
            "within.calls",
        ),
        (
            "[[sequence]]\nid = \"s\"\nlabel = \"sequence.x\"\nsteps = [{ actions = [\"net.http\"] }, { actions = [\"fs.read\"] }, { actions = [\"fs.read\"] }]\nwithin = { calls = 2, time = \"1m\" }\n",
            "within.calls",
        ),
        (
            "[[sequence]]\nid = \"s\"\nlabel = \"sequence.x\"\nsteps = [{ actions = [\"net.http\"] }, { actions = [\"fs.read\"] }]\nwithin = { calls = 4, time = \"soon\" }\n",
            "within.time",
        ),
        (
            "[[sequence]]\nid = \"s\"\nlabel = \"sequence.x\"\nsteps = [{ actions = [\"net.http\"] }, { actions = [\"fs.read\"] }]\nwithin = { calls = 4 }\n",
            "time",
        ),
        (
            "[[sequence]]\nid = \"s\"\nlabel = \"sequence.x\"\nsteps = [{ actions = [\"net.http\"] }, {}]\nwithin = { calls = 4, time = \"1m\" }\n",
            "step 2",
        ),
        (
            "[[taint]]\nid = \"a\"\nflag = \"untrusted_input\"\non.actions = [\"net.http\"]\n[[sequence]]\nid = \"a\"\nlabel = \"sequence.x\"\nsteps = [{ actions = [\"net.http\"] }, { actions = [\"fs.read\"] }]\nwithin = { calls = 4, time = \"1m\" }\n",
            "twice",
        ),
        ("[[detector]]\nid = \"d\"\n", "detector"),
    ];
    for (toml, want) in cases {
        let e = errors(toml);
        assert!(e.contains(want), "want {want:?} in {e}");
    }
}

#[test]
fn taint_on_blocked_calls_is_a_warning() {
    let toml = "[[taint]]\nid = \"a\"\nflag = \"untrusted_input\"\non.actions = [\"net.http\"]\non.verdicts = [\"allow\", \"deny\"]\n";
    assert!(errors(toml).contains("strict mode"));
    let c = session::compile_with(
        &[Source {
            name: "s".into(),
            toml: toml.into(),
        }],
        &taxonomy(),
        Strictness::Lenient,
    )
    .expect("lenient");
    assert_eq!(c.warnings.len(), 1);
}

#[test]
fn any_and_groups_cover_children() {
    let r = rules(
        "[[sequence]]\nid = \"s\"\nlabel = \"sequence.any_then_pay\"\nsteps = [{ actions = [\"any\"] }, { actions = [\"payment\"] }]\nwithin = { calls = 4, time = \"1h\" }\n",
    );
    assert_eq!(r.len(), (0, 1));
    let mut sim = Sim::new("");
    sim.rules = r;
    sim.call("fs.read", &[], T0);
    assert!(has(
        &sim.assess("payment.refund", &[], T0 + 1),
        "sequence.any_then_pay"
    ));
    assert!(!has(
        &sim.assess("vendor.create", &[], T0 + 1),
        "sequence.any_then_pay"
    ));
}
