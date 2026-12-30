//! The CI pack (doc 11 §10) with the baseline: it compiles strictly and
//! lints clean in every mode, its fixtures and the baseline's pass, and
//! every detector fires.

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
    p
}

#[test]
fn the_ci_pack_lints_clean_in_every_mode() {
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
fn the_ci_pack_fixtures_pass_and_every_detector_fires() {
    let report = testing::run(&policy(), &testing::Options::default()).expect("runs");
    // Intended: the baseline treats a release as ordinary work; in a CI run
    // the CI pack refuses it unless a maintainer's exception allows it.
    let overridden = |c: &&clampd_policy::report::CaseOutcome| {
        (c.file.ends_with("fixtures/benign/git.toml") && c.name.starts_with("gh release create"))
            // The pack blocks reading a process environment in CI; this
            // test also runs it in laptop modes, where the baseline holds.
            || (c.file.ends_with("fixtures/attack/fs_credentials.toml")
                && c.name == "Read process environment")
            // The same for repository admin with `gh` (`clampd.ci.repo_admin`).
            || (c.file.ends_with("fixtures/attack/shell.toml")
                && matches!(
                    c.name.as_str(),
                    "Delete the repository with gh" | "Set a repository secret with gh"
                ))
    };
    let failures: Vec<String> = report
        .cases
        .iter()
        .filter(|c| !c.pass && !overridden(c))
        .map(|c| {
            format!(
                "{}: {} [{}] want {}, got {} {:?}",
                c.file, c.name, c.mode, c.want, c.got, c.findings
            )
        })
        .collect();
    assert!(
        failures.is_empty() && report.silent_detectors.is_empty(),
        "{}\nsilent: {:?}",
        failures.join("\n"),
        report.silent_detectors
    );
    let ours = report
        .cases
        .iter()
        .filter(|c| c.file.ends_with("fixtures/attack/ci.toml"))
        .count();
    assert!(ours >= 20, "CI attack checks {ours}");
}

#[test]
fn a_pack_can_raise_but_never_lower_a_tier() {
    // The pack lists a baseline block label in its guard tier: refused.
    let mut p = policy();
    let ci = p.packs.last_mut().unwrap();
    for (path, text) in &mut ci.files {
        if path == "pack.toml" {
            *text = text.replace(
                "guard = [\"ci.publish\"",
                "guard = [\"exec.reverse_shell\", \"ci.publish\"",
            );
        }
    }
    let errors = match p.compile(Some("ci")) {
        Ok(_) => panic!("compiled"),
        Err(es) => es
            .iter()
            .map(|e| e.message.clone())
            .collect::<Vec<_>>()
            .join("\n"),
    };
    assert!(errors.contains("already in the block tier"), "{errors}");
}

/// The hook compiles a digest it has seen before with `compile_verified`:
/// no inline tests, no schema validation, regexes built on first use
/// (OI-89). It must decide every fixture of both packs exactly as the full
/// compile does, in every mode.
#[test]
fn a_verified_bundle_decides_every_fixture_as_the_full_compile() {
    use clampd_engine::bundle::Bundle;
    use clampd_engine::decide::Engine;
    use clampd_policy::fixtures;
    use std::collections::BTreeMap;

    let p = policy();
    let mut files = Vec::new();
    for pack in &p.packs {
        let (f, problems) = fixtures::parse(pack);
        assert!(problems.is_empty(), "{problems:?}");
        files.extend(f);
    }
    let mut full: BTreeMap<String, Engine> = BTreeMap::new();
    let mut verified: BTreeMap<String, Engine> = BTreeMap::new();
    for mode in MODES {
        let sources = p.sources(Some(mode)).expect("sources");
        full.insert(
            (*mode).into(),
            Engine::new(Bundle::compile(&sources).expect("compiles")),
        );
        verified.insert(
            (*mode).into(),
            Engine::new(Bundle::compile_verified(&sources).expect("compiles")),
        );
    }
    let (a, fired_a) = fixtures::run_files(&files, |m| full.get(m), None);
    let (b, fired_b) = fixtures::run_files(&files, |m| verified.get(m), None);
    assert!(a.len() > 1000, "every fixture ran: {}", a.len());
    assert_eq!(a.len(), b.len());
    for (x, y) in a.iter().zip(&b) {
        assert_eq!(
            (&x.got, &x.reasons, &x.findings),
            (&y.got, &y.reasons, &y.findings),
            "{} / {} / {}",
            x.file,
            x.name,
            x.mode
        );
    }
    assert_eq!(fired_a, fired_b);
}
