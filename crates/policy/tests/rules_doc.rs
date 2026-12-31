//! `docs/guide/rules.md`, "What Clampd checks and what it does", is
//! generated from the baseline pack and the compiled bundle, so it cannot
//! drift from what the hook does. `CLAMPD_UPDATE_DOCS=1 cargo test -p
//! clampd-policy --test rules_doc` rewrites it; otherwise the test fails
//! when it is out of date.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use clampd_engine::decide::response::RECORD_ONLY_TAG;
use clampd_policy::load::{Policy, Selection};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

const TIERS: [(&str, &str, &str, &str); 4] = [
    ("clampd.tier.block", "block", "blocked", "blocked"),
    (
        "clampd.tier.guard_attended",
        "guard",
        "held for you",
        "blocked",
    ),
    ("clampd.tier.watch_unattended", "watch", "recorded", "held"),
    ("", "note", "recorded", "recorded"),
];

/// Response detectors: what they do to the output they read.
const OUTPUT: [(&str, &str, &str, &str); 2] = [
    (
        "",
        "output",
        "text withheld; later egress, credential reads and pushes held for you",
        "text withheld; later egress, credential reads and pushes blocked",
    ),
    ("", "output", "recorded", "recorded"),
];

fn render() -> String {
    let policy = Policy::load(&Selection {
        project: "/nonexistent".into(),
        ..Selection::default()
    })
    .expect("loads");
    let bundle = policy.compile(None).expect("compiles");
    let d = bundle.describe();
    let reads = |id: &str| -> BTreeSet<String> {
        d.guardrails
            .iter()
            .find(|g| g.id == id)
            .map(|g| g.labels_read.iter().cloned().collect())
            .unwrap_or_default()
    };

    let mut out = String::from(
        "<!-- Generated from the built-in packs by crates/policy/tests/rules_doc.rs. Do not edit. -->\n\
         # What Clampd checks, and what it does\n\n\
         Every tool call a coding agent makes is checked against these rules before it runs. \
         Each rule has a tier. The tier decides what happens on your laptop, where you can answer \
         (Claude Code's own prompt, or `clampd approve`), and where no one is watching \
         (`claude -p`, CI, `bypassPermissions` and `dontAsk`):\n\n\
         | Tier | On your laptop | Unattended |\n|---|---|---|\n\
         | block | blocked | blocked |\n\
         | guard | held for you | blocked |\n\
         | watch | recorded | held |\n\
         | note | recorded | recorded |\n\n\
         In observe mode (`clampd install --observe`) nothing is blocked or held: what would have \
         happened is recorded, and `clampd status` counts it. Some rules also feed combinations, \
         such as reading a credential and then uploading: the combination can hold or block a \
         call that each rule alone would only record. `clampd enforce <rule>` raises a rule's \
         tier; exceptions (`clampd approve CODE --remember`) can lift a hold, never a block. \
         An exception that names a tier (`tier = \"guard\"` or `\"watch\"` instead of \
         `guardrail`) covers that tier attended and unattended, so it also applies in CI; \
         the block tier cannot be named. Limits: [limits.md](limits.md).\n",
    );

    // The detectors of every built-in pack loaded by default (doc 23 D1),
    // the baseline's first.
    let files: Vec<(&str, &str)> = policy
        .packs
        .iter()
        .filter(|p| p.origin == "built-in")
        .flat_map(|p| p.files_under("detectors/"))
        .collect();
    for (file, text) in files {
        let t: toml::Table = text.parse().expect("toml");
        let stem = file
            .strip_prefix("detectors/")
            .and_then(|f| f.strip_suffix(".toml"))
            .unwrap_or("");
        let _ = write!(
            out,
            "\n## {}\n\n| Rule | What it catches | Tier | On your laptop | Unattended | Also feeds | What the agent is told |\n|---|---|---|---|---|---|---|\n",
            match stem {
                "credentials" => "Credentials and secrets",
                "fs" => "Files",
                "network" => "Network",
                "scm" => "Git and source hosting",
                "shell" => "Shell",
                "sql" => "Databases",
                "supply_chain" => "Packages and supply chain",
                "cloud" => "Cloud and Kubernetes (the `clampd/cloud` pack, on by default)",
                "packages" => "Package names (the `clampd/typosquat` pack, on by default)",
                "response" => "Tool output (the `clampd/injection` pack, on by default)",
                other => other,
            }
        );
        let detectors = t
            .get("detector")
            .and_then(toml::Value::as_array)
            .cloned()
            .unwrap_or_default();
        for det in &detectors {
            let s = |k: &str| det.get(k).and_then(toml::Value::as_str).unwrap_or("");
            let labels: BTreeSet<String> = det
                .get("labels")
                .and_then(toml::Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(toml::Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            // A response detector reads what a tool returned: the call
            // already ran, so its match is withheld, and the session's
            // guardrails act on the calls after it (doc 23 §16).
            let record_only = det
                .get("tags")
                .and_then(toml::Value::as_array)
                .is_some_and(|t| t.iter().any(|x| x.as_str() == Some(RECORD_ONLY_TAG)));
            let tier = match (s("phase"), record_only) {
                ("response", true) => &OUTPUT[1],
                ("response", false) => &OUTPUT[0],
                _ => TIERS
                    .iter()
                    .find(|(g, ..)| !g.is_empty() && !reads(g).is_disjoint(&labels))
                    .unwrap_or(&TIERS[3]),
            };
            let feeds: Vec<String> = d
                .guardrails
                .iter()
                .filter(|g| !g.id.starts_with("clampd.tier."))
                .filter(|g| g.labels_read.iter().any(|l| labels.contains(l)))
                .map(|g| format!("`{}`", g.id))
                .collect();
            let hint = det
                .get("corrective")
                .and_then(|c| c.get("hint"))
                .and_then(toml::Value::as_str)
                .unwrap_or("");
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} | {} | {} | {} |",
                s("id"),
                s("title").replace('|', "\\|"),
                tier.1,
                tier.2,
                tier.3,
                if feeds.is_empty() {
                    "-".into()
                } else {
                    feeds.join(", ")
                },
                if hint.is_empty() {
                    "-".into()
                } else {
                    hint.replace('|', "\\|")
                }
            );
        }
    }
    // Combinations: guardrails over several labels, or over what the
    // session did before.
    for (file, heading) in [
        ("combos.toml", "Combinations within one call"),
        ("session.toml", "Combinations across a session"),
    ] {
        let t: toml::Table =
            fs::read_to_string(root().join("packs/baseline/guardrails").join(file))
                .expect("reads")
                .parse()
                .expect("toml");
        let _ = write!(
            out,
            "\n## {heading}\n\n| Rule | What it catches | Where | Effect | Built from |\n|---|---|---|---|---|\n"
        );
        for g in t
            .get("guardrail")
            .and_then(toml::Value::as_array)
            .cloned()
            .unwrap_or_default()
        {
            let s = |k: &str| g.get(k).and_then(toml::Value::as_str).unwrap_or("");
            let cedar = s("cedar");
            let laptop = cedar.contains(r#"["laptop_dev", "managed"].contains(context.mode)"#);
            let unattended = cedar.contains(r#"["ci", "server"].contains(context.mode)"#);
            let where_ = match (laptop, unattended) {
                (true, false) => "on your laptop",
                (false, true) => "unattended",
                _ => "everywhere",
            };
            let effect = match s("effect") {
                "deny" => "blocked",
                "hold" if cedar.contains(r#"@first("refuse")"#) => {
                    "refused once with a hint, then held for approval"
                }
                "hold" => "held for approval",
                other => other,
            };
            let labels: BTreeSet<String> = d
                .guardrails
                .iter()
                .find(|x| x.id == s("id"))
                .map(|x| x.labels_read.iter().cloned().collect())
                .unwrap_or_default();
            let from: Vec<String> = d
                .detectors
                .iter()
                .filter(|x| x.labels.iter().any(|l| labels.contains(l)))
                .map(|x| format!("`{}`", x.id))
                .collect();
            let _ = writeln!(
                out,
                "| `{}` | {} | {where_} | {effect} | {} |",
                s("id"),
                s("title").replace('|', "\\|"),
                if from.is_empty() {
                    "session history".into()
                } else {
                    from.join(", ")
                }
            );
        }
    }
    classes(&mut out);
    out
}

/// What each tool counts as: the taxonomy, with the baseline's Claude Code
/// tools and MCP servers per class (doc 10 §4.3).
fn classes(out: &mut String) {
    let read = |p: &str| -> toml::Table {
        fs::read_to_string(root().join(p))
            .expect("reads")
            .parse()
            .expect("parses")
    };
    let taxonomy = read("crates/engine/src/policy/taxonomy.toml");
    let tools = read("packs/baseline/tools.toml");
    let entries: Vec<&toml::Table> = tools["tool"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(toml::Value::as_table)
        .filter(|t| t["client"].as_str() == Some("claude-code"))
        .collect();
    let _ = writeln!(
        out,
        "\n## What each tool counts as\n\n\
         Each tool call is checked as one of these classes. A tool Clampd has no map for is \
         `unknown`: recorded on your laptop, blocked unattended. Maps for the MCP servers apply \
         when the name you gave the server contains `filesystem`, `playwright` or `github`. To \
         map another tool, see [limits.md](limits.md#tools-clampd-has-no-map-for).\n\n\
         | Class | What it is | Claude Code tools | MCP server tools |\n|---|---|---|---|"
    );
    for c in taxonomy["class"].as_array().expect("classes") {
        let id = c["id"].as_str().expect("id");
        let mine = |e: &&&toml::Table| e["action"].as_str() == Some(id);
        let names: Vec<String> = entries
            .iter()
            .filter(mine)
            .filter_map(|e| e.get("name").and_then(toml::Value::as_str))
            .map(|n| format!("`{n}`"))
            .collect();
        let mut servers: std::collections::BTreeMap<&str, usize> = Default::default();
        for e in entries.iter().filter(mine) {
            if let Some(p) = e.get("pattern").and_then(toml::Value::as_str) {
                let server = p.split("__").nth(1).unwrap_or("").trim_matches('*');
                *servers.entry(server).or_default() += 1;
            }
        }
        let mcp: Vec<String> = servers
            .iter()
            .map(|(s, n)| {
                if *n == 1 {
                    format!("{s} (1)")
                } else {
                    format!("{s} ({n})")
                }
            })
            .collect();
        let _ = writeln!(
            out,
            "| `{id}` | {} | {} | {} |",
            c["description"].as_str().unwrap_or("").replace('|', "\\|"),
            names.join(", "),
            mcp.join(", ")
        );
    }
}

#[test]
fn rules_doc_is_current() {
    let path = root().join("docs/guide/rules.md");
    let want = render();
    if std::env::var_os("CLAMPD_UPDATE_DOCS").is_some() {
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(&path, &want).expect("writes");
        return;
    }
    let have = fs::read_to_string(&path).unwrap_or_default();
    assert!(
        have == want,
        "docs/guide/rules.md is out of date: run CLAMPD_UPDATE_DOCS=1 cargo test -p clampd-policy --test rules_doc"
    );
}
