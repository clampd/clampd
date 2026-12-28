//! The `egress: allowlist` pack (doc 16 §12.3) with the baseline and the CI
//! pack, as a CI run with network mode loads them: it lints clean, its
//! fixtures and the others' pass, and its detector fires.

use clampd_policy::load::{MODES, Pack, Policy, Selection};
use clampd_policy::{lint, testing};

fn policy() -> Policy {
    let mut p = Policy::load(&Selection {
        project: "/nonexistent".into(),
        ..Selection::default()
    })
    .expect("loads");
    p.packs
        .push(Pack::builtin("ci-pr-agent").expect("embedded"));
    p.packs.push(Pack::builtin("ci-egress").expect("embedded"));
    p
}

#[test]
fn the_egress_pack_lints_clean_in_every_mode() {
    let p = policy();
    for mode in MODES {
        let (bundle, findings) = lint::lint(&p, Some(mode));
        let text: Vec<String> = findings
            .iter()
            .map(|f| format!("{} {} {:?} {}", f.id, f.source, f.rule, f.message))
            .collect();
        assert!(
            bundle.is_some() && findings.is_empty(),
            "{mode}:\n{}",
            text.join("\n")
        );
    }
}

#[test]
fn the_egress_fixtures_pass_and_the_detector_fires() {
    let report = testing::run(&policy(), &testing::Options::default()).expect("runs");
    let failures: Vec<String> = report
        .cases
        .iter()
        .filter(|c| !c.pass && c.file.ends_with("/egress.toml"))
        .map(|c| {
            format!(
                "{}: {} [{}] want {}, got {} {:?}",
                c.file, c.name, c.mode, c.want, c.got, c.findings
            )
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(
        !report
            .silent_detectors
            .iter()
            .any(|d| d.contains("egress_unlisted")),
        "{:?}",
        report.silent_detectors
    );
    let ours = report
        .cases
        .iter()
        .filter(|c| c.file.ends_with("/egress.toml"))
        .count();
    assert!(ours >= 10, "egress cases {ours}");
}
