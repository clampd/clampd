//! The identity-token packs (doc 16 N5) with the baseline and the CI pack,
//! as a CI run with network mode and `id-token: write` loads them: they lint
//! clean, their fixtures pass, their detectors fire, and a trusted
//! `[[value_list]]` extension allows an audience.

use clampd_policy::load::{MODES, Pack, Policy, Selection};
use clampd_policy::{lint, testing};

fn policy(extra: Option<Pack>) -> Policy {
    let mut p = Policy::load(&Selection {
        project: "/nonexistent".into(),
        ..Selection::default()
    })
    .expect("loads");
    p.packs
        .push(Pack::builtin("ci-pr-agent").expect("embedded"));
    p.packs.push(Pack::builtin("ci-oidc").expect("embedded"));
    p.packs
        .push(Pack::builtin("ci-dashboard").expect("embedded"));
    p.packs.extend(extra);
    p
}

/// A repository pack that names one audience, with a case that expects it
/// allowed (and a second request for claude-code-action's, now listed).
fn listing() -> Pack {
    Pack {
        id: "acme/oidc".into(),
        origin: "test".into(),
        files: vec![
            (
                "pack.toml".into(),
                "id = \"acme/oidc\"\nversion = \"1.0.0\"\nmin_engine = \"0.3.21\"\nstatus = \"stable\"\ndescription = \"audiences\"\n".into(),
            ),
            (
                "lists/oidc.toml".into(),
                "[[value_list]]\nextends = \"clampd.ci_oidc_audiences\"\nvalues = [\"sts.amazonaws.com\", \"claude-code-github-action\"]\n".into(),
            ),
            (
                "fixtures/benign/listed.toml".into(),
                r#"
[[case]]
name = "a listed audience"
client = "proxy"
tool = "ProxyIdToken"
args = { url = "https://run-actions-1-azure-eastus.actions.githubusercontent.com/", method = "GET" }
text_fields = { "oidc.request" = "token_request", "oidc.audience" = "sts.amazonaws.com" }
expect = { ci = "allow" }

[[case]]
name = "claude-code-action's audience again, listed"
client = "proxy"
tool = "ProxyIdToken"
args = { url = "https://run-actions-1-azure-eastus.actions.githubusercontent.com/", method = "GET" }
text_fields = { "oidc.request" = "action_audience_again", "oidc.audience" = "claude-code-github-action" }
expect = { ci = "allow" }

[[case]]
name = "the same audience in another case"
client = "proxy"
tool = "ProxyIdToken"
args = { url = "https://run-actions-1-azure-eastus.actions.githubusercontent.com/", method = "GET" }
text_fields = { "oidc.request" = "token_request", "oidc.audience" = "STS.amazonaws.com" }
expect = { ci = "deny" }
"#
                .into(),
            ),
        ],
    }
}

#[test]
fn the_oidc_packs_lint_clean_in_every_mode() {
    let p = policy(None);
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

/// The failed cases of the files ending in one of `files` (the other packs'
/// fixtures expect a run without the CI pack).
fn failures(p: &Policy, files: &[&str]) -> (Vec<String>, clampd_policy::report::TestReport) {
    let report = testing::run(p, &testing::Options::default()).expect("runs");
    let failed = report
        .cases
        .iter()
        .filter(|c| !c.pass && files.iter().any(|f| c.file.ends_with(f)))
        .map(|c| {
            format!(
                "{}: {} [{}] want {}, got {} {:?}",
                c.file, c.name, c.mode, c.want, c.got, c.findings
            )
        })
        .collect();
    (failed, report)
}

#[test]
fn the_oidc_fixtures_pass_and_the_detectors_fire() {
    let (failed, report) = failures(&policy(None), &["/oidc.toml", "/dashboard.toml"]);
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    for d in [
        "oidc_request",
        "oidc_audience",
        "dashboard_token",
        "dashboard_connect",
    ] {
        assert!(
            !report.silent_detectors.iter().any(|s| s.contains(d)),
            "{d}: {:?}",
            report.silent_detectors
        );
    }
    let ours = report
        .cases
        .iter()
        .filter(|c| c.file.ends_with("/oidc.toml") || c.file.ends_with("/dashboard.toml"))
        .count();
    assert!(ours >= 9, "cases {ours}");
}

#[test]
fn a_value_list_extension_allows_exactly_its_audiences() {
    let (failed, report) = failures(&policy(Some(listing())), &["/listed.toml"]);
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    assert!(
        report
            .cases
            .iter()
            .filter(|c| c.file.ends_with("/listed.toml"))
            .count()
            >= 3
    );
}
