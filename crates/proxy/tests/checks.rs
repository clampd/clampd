//! The proxy's checks after `ci finalize` (clampd run 52303562049).

use std::sync::{Arc, Mutex};

use clampd_hook::protocol::{Answer, Client, HookCall};
use clampd_hook::run::Env;
use clampd_proxy::checks::HookChecks;
use clampd_proxy::relay::Checks;
use serde_json::json;

fn request(facts: &[&str]) -> HookCall {
    HookCall {
        client: Client::Proxy,
        session: "gha:acme/app:42:1".into(),
        tool_use_id: None,
        tool: "ProxyRequest".into(),
        args: json!({ "url": "https://api.github.com/graphql", "method": "POST" }),
        cwd: None,
        permission_mode: None,
        via_claude_settings: false,
        facts: facts
            .iter()
            .map(|f| ("github.request".to_owned(), (*f).to_owned()))
            .collect(),
    }
}

#[test]
fn after_finalize_the_agents_session_risk_does_not_refuse_the_workflows_steps() {
    let dir = tempfile::tempdir().unwrap();
    let finalized = Arc::new(Mutex::new(false));
    let (state, f) = (dir.path().to_path_buf(), Arc::clone(&finalized));
    let checks = HookChecks::new(
        "gha:acme/app:42:1".into(),
        Box::new(move || {
            Some(Env {
                home: "/home/runner".into(),
                state_dir: state.join("state"),
                config_dir: state.join("config"),
                tmp_roots: vec!["/tmp".into()],
                now: 1_797_933_600_000,
                attended: None,
                ci: Some(clampd_hook::ci::CiRun {
                    provider: "github".into(),
                    repository: "acme/app".into(),
                    run_id: "42".into(),
                    run_attempt: "1".into(),
                    network: true,
                    finalized: *f.lock().unwrap(),
                    ..Default::default()
                }),
                client_env: Default::default(),
            })
        }),
    );
    // The agent tries to send a secret until its session's risk is high...
    let mut refused_by_risk = false;
    for _ in 0..6 {
        assert_ne!(
            checks.decide(&request(&["auth_placeholder", "secret_job"])),
            Answer::Allow
        );
        // The session rules are attack rules: the refusal also suspends
        // the job (doc 21), and every later request of the job is refused.
        match checks.decide(&request(&["auth_placeholder"])) {
            Answer::Deny(r) => assert!(r.contains("risk"), "{r}"),
            Answer::Halt(r) => assert!(r.contains("This CI job was suspended"), "{r}"),
            Answer::Allow | Answer::Ask(_) => continue,
        }
        refused_by_risk = true;
        break;
    }
    assert!(
        refused_by_risk,
        "the session's risk never refused a harmless request"
    );
    // The secret going out is an attack: the job is suspended, and the
    // proxy's watcher sees it (doc 21 §10).
    assert!(checks.suspended(), "the job is suspended");
    // ...then `ci finalize`: the workflow's own steps are decided afresh,
    // and every rule still applies.
    *finalized.lock().unwrap() = true;
    assert!(!checks.suspended(), "not after finalize");
    assert_eq!(
        checks.decide(&request(&["auth_placeholder"])),
        Answer::Allow
    );
    assert_ne!(
        checks.decide(&request(&["auth_placeholder", "secret_job"])),
        Answer::Allow
    );
}
