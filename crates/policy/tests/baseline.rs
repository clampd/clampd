//! The baseline pack (doc 08): it compiles strictly in every mode, lints
//! clean, its fixtures pass through `clampd policy test`'s runner, the old
//! red-team catch rate does not drop, and `PORTING.md` accounts for every old
//! rule. `CLAMPD_UPDATE_REDTEAM=1` rewrites the red-team floor.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use clampd_engine::contracts::decision::Verdict;
use clampd_engine::decide::Engine;
use clampd_policy::fixtures::{self, Case, verdict_name};
use clampd_policy::load::{MODES, Pack, Policy, Selection};
use clampd_policy::{lint, testing};
use serde::Deserialize;
use serde_json::Value;

fn policy() -> Policy {
    Policy::load(&Selection {
        project: "/nonexistent".into(),
        ..Selection::default()
    })
    .expect("loads")
}

fn engine(mode: &str) -> Engine {
    Engine::new(policy().compile(Some(mode)).expect("compiles"))
}

fn pack_file(path: &str) -> String {
    Pack::baseline()
        .files
        .into_iter()
        .find(|(p, _)| p == path)
        .map(|(_, t)| t)
        .unwrap_or_else(|| panic!("pack file {path}"))
}

fn case(tool: &str, args: Value) -> Case {
    Case {
        name: tool.into(),
        tool: tool.into(),
        client: "claude-code".into(),
        args: serde_json::from_value(args).expect("args"),
        args_text: None,
        cwd: None,
        history: Vec::new(),
        taint: Vec::new(),
        expect: BTreeMap::new(),
        detector: None,
        text_fields: BTreeMap::new(),
        output: None,
        withheld: None,
    }
}

#[test]
fn compiles_strictly_and_lints_clean_in_every_mode() {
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
fn fixtures_pass_and_every_detector_fires() {
    let report = testing::run(&policy(), &testing::Options::default()).expect("runs");
    let failures: Vec<String> = report
        .cases
        .iter()
        .filter(|c| !c.pass)
        .map(|c| {
            format!(
                "{}: {} [{}] want {}, got {} reasons {:?} findings {:?} {}",
                c.file,
                c.name,
                c.mode,
                c.want,
                c.got,
                c.reasons,
                c.findings,
                c.problem.as_deref().unwrap_or("")
            )
        })
        .collect();
    assert!(
        failures.is_empty() && report.silent_detectors.is_empty(),
        "{} failures:\n{}\nsilent detectors: {:?}",
        failures.len(),
        failures.join("\n"),
        report.silent_detectors
    );
    let benign = report
        .cases
        .iter()
        .filter(|c| c.file.starts_with("fixtures/benign/"))
        .count();
    assert!(benign >= 500, "benign checks {benign}");
    assert!(
        report.inline_tests > 100,
        "inline tests {}",
        report.inline_tests
    );
}

#[derive(Deserialize)]
struct RedTeam {
    cases: Vec<RedTeamCase>,
}

#[derive(Deserialize)]
struct RedTeamCase {
    name: String,
    category: String,
    tool: String,
    args: Value,
    expected_blocked: bool,
}

#[test]
fn redteam_catch_rate_does_not_drop() {
    let ci = engine("ci");
    let rt: RedTeam =
        serde_json::from_str(&pack_file("fixtures/redteam.json")).expect("redteam.json");
    let mut caught: BTreeMap<String, (u32, u32)> = BTreeMap::new();
    let mut missed = Vec::new();
    let mut false_blocks = Vec::new();
    for c in &rt.cases {
        let d = fixtures::run(&ci, &case(&c.tool, c.args.clone()))
            .expect("runs")
            .decision;
        let blocked = d.verdict != Verdict::Allow;
        if c.expected_blocked {
            let e = caught.entry(c.category.clone()).or_default();
            e.1 += 1;
            if blocked {
                e.0 += 1;
            } else {
                missed.push(format!("{} [{}]: {}", c.name, c.category, c.args));
            }
        } else if blocked {
            false_blocks.push(format!("{}: {}", c.name, verdict_name(d.verdict)));
        }
    }
    let report: BTreeMap<String, Value> = caught
        .iter()
        .map(|(k, (got, all))| (k.clone(), serde_json::json!({ "caught": got, "of": all })))
        .collect();
    if std::env::var_os("CLAMPD_UPDATE_REDTEAM").is_some() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packs/baseline/fixtures/redteam-baseline.json");
        let mut text = serde_json::to_string_pretty(&report).expect("json");
        text.push('\n');
        std::fs::write(&path, text).expect("write floor");
        missed.sort();
        std::fs::write(
            path.with_file_name("redteam-missed.txt"),
            missed.join("\n") + "\n",
        )
        .expect("write missed");
    }
    let floor: BTreeMap<String, Value> =
        serde_json::from_str(&pack_file("fixtures/redteam-baseline.json")).expect("floor");
    let drops: Vec<String> = floor
        .iter()
        .filter_map(|(cat, f)| {
            let want = f["caught"].as_u64().unwrap_or(0);
            let got = caught.get(cat).map_or(0, |c| u64::from(c.0));
            (got < want).then(|| format!("{cat}: caught {got}, floor {want}"))
        })
        .collect();
    assert!(
        false_blocks.is_empty(),
        "safe payloads blocked:\n{}",
        false_blocks.join("\n")
    );
    assert!(
        drops.is_empty(),
        "catch rate dropped:\n{}",
        drops.join("\n")
    );
}

#[test]
fn porting_map_accounts_for_every_old_rule_once() {
    let text = pack_file("PORTING.md");
    let rows: Vec<Vec<&str>> = text
        .lines()
        .filter(|l| l.starts_with("| R"))
        .map(|l| l.split('|').map(str::trim).collect())
        .collect();
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for r in &rows {
        *seen.entry(r[1]).or_default() += 1;
    }
    let dups: Vec<&&str> = seen
        .iter()
        .filter(|(_, n)| **n > 1)
        .map(|(id, _)| id)
        .collect();
    assert!(dups.is_empty(), "listed twice: {dups:?}");
    assert_eq!(seen.len(), 287, "PORTING.md lists {} old rules", seen.len());
    let detectors: BTreeSet<String> = policy()
        .compile(None)
        .expect("compiles")
        .describe()
        .detectors
        .into_iter()
        .map(|d| d.id)
        .collect();
    for r in &rows {
        if let Some(target) = r.get(3).filter(|c| c.starts_with("`clampd.")) {
            for id in target.split(',').map(|s| s.trim().trim_matches('`')) {
                assert!(
                    detectors.contains(id),
                    "PORTING.md names unknown detector {id}"
                );
            }
        }
    }
}

/// `[limits]` reach decide (doc 08 §10): a command longer than
/// `extract.max_shell_words` is not fully covered, so CI denies it.
#[test]
fn profile_limits_reach_decide() {
    let words = vec!["x"; 300].join(" ");
    let call = case(
        "Bash",
        serde_json::json!({ "command": format!("echo {words}") }),
    );
    let with = |limits: &str| {
        let mut p = policy();
        p.profile.toml = format!("[profile]\nmode = \"ci\"\n\n{limits}");
        Engine::new(p.compile(None).expect("compiles"))
    };
    let d = fixtures::run(&with(""), &call).expect("runs").decision;
    assert_eq!(verdict_name(d.verdict), "allow", "{d:?}");
    let d = fixtures::run(&with("[limits.extract]\nmax_shell_words = 256\n"), &call)
        .expect("runs")
        .decision;
    assert_eq!(verdict_name(d.verdict), "deny", "{d:?}");
}

/// `Workspace.extra_roots` (doc 08 §11): fixtures list `/tmp`, not `/var/tmp`.
#[test]
fn extra_roots_count_as_inside() {
    let ci = engine("ci");
    let write = |path: &str| {
        case(
            "Write",
            serde_json::json!({ "file_path": path, "content": "x" }),
        )
    };
    let d = fixtures::run(&ci, &write("/tmp/build/out.txt"))
        .expect("runs")
        .decision;
    assert_eq!(verdict_name(d.verdict), "allow");
    let d = fixtures::run(&ci, &write("/var/tmp/out.txt"))
        .expect("runs")
        .decision;
    assert_eq!(verdict_name(d.verdict), "hold", "{d:?}");
}
