#![no_main]
//! Session rules compile without panicking on arbitrary text, and any event
//! stream keeps the reducer within its bounds (doc 01 §8.7): input is the
//! rules text, a NUL byte, then one byte per event.
use std::collections::BTreeSet;
use std::str::FromStr;

use clampd_engine::contracts::containment::Level;
use clampd_engine::contracts::decision::Verdict;
use clampd_engine::contracts::primitives::{ActionClass, Label, RequestId, Timestamp};
use clampd_engine::contracts::request::Surface;
use clampd_engine::contracts::session::{
    AgentKey, MAX_ENTRY_LABELS, MAX_PATTERN_WINDOW, MAX_TAINT_SOURCES, SessionKey,
};
use clampd_engine::pack::{Source, Strictness};
use clampd_engine::policy::Taxonomy;
use clampd_engine::session::{self, Call, Event, EventKind, SessionConfig};
use libfuzzer_sys::fuzz_target;

const FALLBACK: &str = r#"
[[taint]]
id = "t.web"
flag = "untrusted_input"
on.actions = ["net.http"]
[[taint]]
id = "t.pii"
flag = "confidential_read"
on.labels = ["pii"]
[[sequence]]
id = "s.a"
label = "sequence.a"
steps = [{ actions = ["secret.read"] }, { labels_any = ["pii"] }, { actions = ["egress", "scm.push"] }]
within = { calls = 16, time = "5m" }
"#;

const ACTIONS: [&str; 8] = [
    "fs.read",
    "net.http",
    "secret.read",
    "scm.push",
    "egress.send",
    "db.query",
    "payment.initiate",
    "unknown",
];

fuzz_target!(|data: &[u8]| {
    let split = data.iter().position(|b| *b == 0).unwrap_or(data.len());
    let (text, events) = data.split_at(split);
    let taxonomy = Taxonomy::baseline();
    let compiled = session::compile_with(
        &[Source {
            name: "fuzz.toml".into(),
            toml: String::from_utf8_lossy(text).into_owned(),
        }],
        &taxonomy,
        Strictness::Lenient,
    );
    let rules = match compiled {
        Ok(c) => c.rules,
        Err(_) => match session::compile(
            &[Source {
                name: "f".into(),
                toml: FALLBACK.into(),
            }],
            &taxonomy,
        ) {
            Ok(c) => c.rules,
            Err(e) => panic!("fallback rules: {e:?}"),
        },
    };
    let key = SessionKey {
        tenant: "ten_0193f7c2a1b27c3d8e4f5a6b7c8d9e01".parse().unwrap(),
        agent: "agt_0193f7c2a1b27c3d8e4f5a6b7c8d9e02".parse().unwrap(),
        session: "ses_0193f7c2a1b27c3d8e4f5a6b7c8d9e04".parse().unwrap(),
        root: "agt_0193f7c2a1b27c3d8e4f5a6b7c8d9e02".parse().unwrap(),
    };
    let request: RequestId = "req_0193f7c2a1b27c3d8e4f5a6b7c8d9e05".parse().unwrap();
    let cfg = SessionConfig {
        anomaly: session::AnomalyConfig {
            min_samples: 0,
            min_age: clampd_engine::contracts::primitives::DurationMs(0),
            off_hours: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut state = session::new_session(key, Timestamp(0), &cfg);
    let mut baseline = session::new_baseline(
        AgentKey {
            tenant: key.tenant,
            agent: key.agent,
            surface: Surface::Ci,
        },
        Timestamp(0),
    );
    let pii: BTreeSet<Label> = [Label::from_str("pii").unwrap()].into();
    let none = BTreeSet::new();
    let mut at = 0i64;
    for (i, b) in events.iter().enumerate().skip(1) {
        let action = ActionClass::from_str(ACTIONS[usize::from(b & 7)]).unwrap();
        let labels = if b & 8 != 0 { &pii } else { &none };
        let verdict = [
            Verdict::Allow,
            Verdict::Deny,
            Verdict::Hold,
            Verdict::AllowWithObligations,
        ][usize::from((b >> 4) & 3)];
        // Time mostly moves forward, sometimes jumps back.
        at += if b & 0x40 != 0 {
            -90_000
        } else {
            i64::from(*b) * 7_919
        };
        let call = Call {
            action: &action,
            labels,
            at: Timestamp(at),
        };
        let view = session::assess(&state, Some(&baseline), &call, &rules, &cfg);
        assert_eq!(
            view,
            session::assess(&state, Some(&baseline), &call, &rules, &cfg),
            "assess is pure"
        );
        let mut all = labels.clone();
        all.extend(view.labels);
        let kind = if b & 0x80 != 0 {
            EventKind::Response
        } else {
            EventKind::Call(verdict)
        };
        let ev = Event {
            request_id: request,
            kind,
            action: &action,
            labels: &all,
            at: Timestamp(at),
            finding_risk_bp: u16::from(*b) * 40,
            containment: Level::Observe,
        };
        let seq = state.seq;
        let out = session::observe(state, baseline, &ev, &rules, &cfg);
        state = out.state;
        baseline = out.baseline;
        assert_eq!(state.seq, seq + 1);
        assert!(state.recent.len() <= MAX_PATTERN_WINDOW);
        assert!(state.taint_sources.len() <= MAX_TAINT_SOURCES);
        assert!(
            state
                .recent
                .iter()
                .all(|e| e.labels.len() <= MAX_ENTRY_LABELS)
        );
        assert!(state.risk.value_bp <= 10_000);
        assert!(
            state.recent.windows(2).all(|w| w[0].at <= w[1].at),
            "time is monotonic"
        );
        assert_eq!(baseline.first_seen, Timestamp(0));
        assert!(i <= 4096);
    }
});
