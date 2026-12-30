//! `clampd status` (doc 10 §9.4) and `clampd watch`. Read only: anyone may
//! run them, an agent included. Neither creates `~/.clampd`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use clampd_hook::Env;
use clampd_hook::changes;
use clampd_hook::install::{self, Record};
use clampd_local::evidence::{self, Record as Evidence};
use clampd_local::{Body, Store};

use crate::approve::printable;
use serde_json::Value;

const DAY_MS: i64 = 86_400_000;

fn s<'a>(r: &'a Evidence, key: &str) -> &'a str {
    r.meta.get(key).and_then(Value::as_str).unwrap_or("")
}

fn rules(r: &Evidence) -> Vec<String> {
    r.meta
        .get("rules")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Per rule over the window: calls where it matched, split by what
/// happened. `would` counts calls the engine would have held or denied but
/// that ran (observe mode); `recorded` counts matches that only recorded.
#[derive(Default)]
struct Counts {
    blocked: u64,
    refused: u64,
    held: u64,
    would: u64,
    recorded: u64,
}

pub(crate) fn status(env: &Env, cwd: &Path, out: &mut dyn Write) -> u8 {
    let mut problems = 0;
    let _ = writeln!(out, "clampd {}", env!("CARGO_PKG_VERSION"));

    // Hooks.
    match Record::load(&env.state_dir) {
        Ok(r) if r.targets.is_empty() => {
            let _ = writeln!(out, "Hook: not installed (`clampd install`)");
        }
        Ok(r) => {
            for t in &r.targets {
                let state = match fs::read_to_string(&t.path) {
                    Ok(text) if install::installed_in(t.scope, &text, Some(&t.command)) => {
                        if install::hash(text.as_bytes()) == t.post_hash {
                            "intact"
                        } else {
                            "intact (the file changed since install)"
                        }
                    }
                    Ok(text) if install::intact_in(t.scope, &text, &t.command) => {
                        "intact (the client dropped Clampd's marker when it rewrote the file; harmless, `clampd install` puts it back)"
                    }
                    Ok(_) => {
                        problems += 1;
                        "MISSING: the entry was removed or changed; run `clampd install`"
                    }
                    Err(_) => {
                        problems += 1;
                        "MISSING: the file is gone; run `clampd install`"
                    }
                };
                let _ = writeln!(
                    out,
                    "Hook: {} {} scope, {}: {state}",
                    t.client,
                    t.scope.as_str(),
                    t.path.display()
                );
            }
        }
        Err(e) => {
            problems += 1;
            let _ = writeln!(out, "Hook: cannot read the install record: {e}");
        }
    }
    // MCP servers (doc 15 §5): not a problem when unwrapped, only shown.
    match crate::mcp::counts(env, cwd) {
        (0, 0) => {}
        (w, 0) => {
            let _ = writeln!(out, "MCP servers: all {w} local ones run through Clampd");
        }
        (w, u) => {
            let _ = writeln!(
                out,
                "MCP servers: {w} run through Clampd, {u} do not (`clampd mcp list`, `clampd mcp wrap`)"
            );
        }
    }
    let link = env.state_dir.join("bin/clampd");
    if fs::symlink_metadata(&link).is_ok_and(|m| m.file_type().is_file()) {
        // A copy (OI-67): say when this clampd is a different build.
        let this = std::env::current_exe().and_then(fs::canonicalize);
        let differs = this.is_ok_and(|t| t != link && fs::read(&t).ok() != fs::read(&link).ok());
        let _ = writeln!(
            out,
            "Binary: {} (a copy){}",
            link.display(),
            if differs {
                "; this clampd is a different build: `clampd install` replaces the copy after a self-test"
            } else {
                ""
            }
        );
    } else if let Ok(target) = fs::read_link(&link) {
        let ok = target.exists();
        if !ok {
            problems += 1;
        }
        if !crate::install::from_package(&target) && crate::install::stable_path(&target).is_none()
        {
            problems += 1;
            let _ = writeln!(
                out,
                "Binary: the link points at a binary that can be rebuilt or deleted under a running hook; run `clampd install` again to install a self-tested copy"
            );
        }
        if crate::install::stable_path(&target).is_some() {
            problems += 1;
            let _ = writeln!(
                out,
                "Binary: the link points into a versioned Homebrew folder, which `brew upgrade` deletes; run `clampd install` again"
            );
        }
        let _ = writeln!(
            out,
            "Binary: {} -> {}{}",
            link.display(),
            target.display(),
            if ok { "" } else { " (MISSING)" }
        );
    }

    // State directory.
    if env.state_dir.exists() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&env.state_dir).map_or(0, |m| m.permissions().mode() & 0o777);
        if mode & 0o077 != 0 {
            problems += 1;
        }
        let _ = writeln!(
            out,
            "State: {} ({:o}{})",
            env.state_dir.display(),
            mode,
            if mode & 0o077 == 0 {
                ", private"
            } else {
                ", NOT private: run chmod 700 on it"
            }
        );
    }

    // Policy for this directory.
    let root = clampd_hook::workspace::root_of(cwd);
    let repo = changes::repo_state(env, &root).unwrap_or("unknown");
    let _ = writeln!(out, "Workspace: {} (.clampd/: {repo})", root.display());
    match changes::current(env, Some(&root)) {
        Ok(b) => {
            let p = b.profile();
            let _ = writeln!(
                out,
                "Policy: compiles; mode {}, {}; bundle {}",
                p.mode.as_str(),
                match p.enforce {
                    clampd_contracts::decision::EnforceMode::Observe =>
                        "observe (nothing is blocked; `clampd enforce --all` to enforce)",
                    _ => "enforce",
                },
                b.digest()
            );
            let packs: Vec<String> = b
                .packs()
                .iter()
                .map(|m| format!("{} {}", m.id, m.version))
                .collect();
            let _ = writeln!(out, "Packs: {}", packs.join(", "));
        }
        Err(e) => {
            problems += 1;
            let _ = writeln!(out, "Policy: DOES NOT COMPILE, every call is denied:\n{e}");
        }
    }

    // Evidence.
    // With the database, so deleted newest records show (doc 26 V5).
    let dir = env.state_dir.join("evidence");
    let db = env.state_dir.join("state.db");
    let store = db.exists().then(|| Store::open(&db).ok()).flatten();
    match evidence::verify(&dir, None, store.as_ref()) {
        Ok(reports) if reports.is_empty() => {
            let _ = writeln!(out, "Evidence: none yet");
        }
        Ok(reports) => {
            for r in &reports {
                let state = match &r.broken {
                    None => "chain intact".to_owned(),
                    Some(b) => {
                        problems += 1;
                        format!("CHAIN BROKEN: {b:?}")
                    }
                };
                let _ = writeln!(out, "Evidence: {} records, {state}", r.records);
            }
        }
        Err(e) => {
            problems += 1;
            let _ = writeln!(out, "Evidence: cannot verify: {e}");
        }
    }

    // Sessions, and what is suspended (doc 21 §2).
    crate::containment::print_sessions(env, out);

    // The last 7 days.
    let since = env.now - 7 * DAY_MS;
    let records: Vec<Evidence> = evidence::read(&dir, Some(evidence::day_of(since)))
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.kind == "decision" && r.at >= since)
        .collect();
    if let Some(last) = records.last() {
        let _ = writeln!(
            out,
            "Last decision: {} ({} ago)",
            changes::date(last.at),
            ago(env.now - last.at)
        );
    }
    let mut verdicts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut per_rule: BTreeMap<String, Counts> = BTreeMap::new();
    for r in &records {
        let v = s(r, "verdict");
        *verdicts.entry(v).or_default() += 1;
        for rule in rules(r) {
            let c = per_rule.entry(rule).or_default();
            match (v, s(r, "engine_verdict")) {
                ("deny", _) => c.blocked += 1,
                ("refused_first", _) => c.refused += 1,
                ("hold" | "held_client_prompt" | "allow_approved", _) => c.held += 1,
                ("observed", _) => c.would += 1,
                _ => c.recorded += 1,
            }
        }
    }
    if records.is_empty() {
        let _ = writeln!(out, "Last 7 days: no decisions");
    } else {
        let list: Vec<String> = verdicts.iter().map(|(k, n)| format!("{k} {n}")).collect();
        let _ = writeln!(
            out,
            "Last 7 days: {} calls: {}",
            records.len(),
            list.join(", ")
        );
    }
    if !per_rule.is_empty() {
        let _ = writeln!(out, "Rules that matched (7 days):");
        let _ = writeln!(
            out,
            "  {:<36} {:>7} {:>7} {:>5} {:>10} {:>8}",
            "rule", "blocked", "refused", "held", "would-stop", "recorded"
        );
        for (rule, c) in &per_rule {
            let _ = writeln!(
                out,
                "  {rule:<36} {:>7} {:>7} {:>5} {:>10} {:>8}",
                c.blocked, c.refused, c.held, c.would, c.recorded
            );
        }
        let _ = writeln!(
            out,
            "  Calls where the rule matched, by what happened to the call (a call can match several rules).\n  refused: refused once with a hint for the agent to fix the call; sent again unchanged, it is held.\n  would-stop: would have been held or denied, but ran in observe mode. recorded: ran; the rule's tier only records here (`clampd enforce <rule>` raises it)."
        );
    }
    let stopped: Vec<&Evidence> = records
        .iter()
        .filter(|r| {
            matches!(
                s(r, "verdict"),
                "observed" | "hold" | "held_client_prompt" | "refused_first" | "deny"
            )
        })
        .collect();
    if !stopped.is_empty() {
        let db = env.state_dir.join("state.db");
        let store = db.exists().then(|| Store::open(&db).ok()).flatten();
        let _ = writeln!(
            out,
            "Stopped or would have stopped (7 days, latest {} of {}; `clampd watch --matched` for more):",
            stopped.len().min(5),
            stopped.len()
        );
        for r in stopped.iter().rev().take(5).rev() {
            for l in line(r, store.as_ref()).lines() {
                let _ = writeln!(out, "  {l}");
            }
        }
    }
    unmapped(&records, out);
    let in_home = records
        .iter()
        .filter(|r| r.meta.get("in_home").is_some())
        .count();
    if in_home > 0 {
        let _ = writeln!(
            out,
            "{in_home} {} came from agents started in your home folder (7 days). Clampd treats nothing there as inside a project, so deletes and writes in your home folder are held. Start agents in a project folder instead.",
            if in_home == 1 { "call" } else { "calls" }
        );
    }
    u8::from(problems > 0)
}

/// Tools with no tool map entry (doc 10 §4.3, OI-66), and how to map one.
fn unmapped(records: &[Evidence], out: &mut dyn Write) {
    let mut tools: BTreeMap<(&str, &str), u64> = BTreeMap::new();
    for r in records {
        if s(r, "class") == "unknown" {
            *tools.entry((s(r, "client"), s(r, "tool"))).or_default() += 1;
        }
    }
    let Some(((client, first), _)) = tools.iter().next() else {
        return;
    };
    let _ = writeln!(
        out,
        "Tools Clampd has no map for (7 days; allowed and recorded on a laptop, blocked unattended):"
    );
    for ((c, t), n) in &tools {
        let calls = if *n == 1 { "call" } else { "calls" };
        let _ = writeln!(out, "  {:<40} {n:>5} {calls} ({c})", printable(t));
    }
    let _ = writeln!(
        out,
        "  To map one, add to ~/.config/clampd/packs/local/tools.toml (with a pack.toml beside it, see docs/guide/limits.md):\n    [[tool]]\n    client = \"{}\"\n    name = \"{}\"\n    action = \"fs.read\"   # what it does: fs.read, fs.write, net.http, egress.send, scm.push, ...",
        toml_str(client),
        toml_str(first)
    );
}

/// Safe inside a TOML basic string and on a terminal.
fn toml_str(s: &str) -> String {
    printable(&s.replace('\\', "\\\\").replace('"', "\\\""))
}

pub(crate) fn ago(ms: i64) -> String {
    let s = ms.max(0) / 1000;
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min", s / 60),
        3600..86_400 => format!("{} h", s / 3600),
        _ => format!("{} days", s / 86_400),
    }
}

/// The call's summary and reason from the local body (masked when it
/// held a secret); empty when erased or not stored.
pub(crate) fn body(store: Option<&Store>, r: &Evidence) -> Details {
    let Some(Ok(Body::Present(b))) = store.map(|s| s.body(&r.body_hash)) else {
        return Details::default();
    };
    let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
    let get = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    Details {
        call: get("summary"),
        reason: get("reason"),
        workspace: get("workspace"),
    }
}

/// From the local body: what the call was, what the agent was told, and
/// the workspace it ran in (empty when erased or not recorded).
#[derive(Default)]
pub(crate) struct Details {
    call: String,
    reason: String,
    pub(crate) workspace: String,
}

/// The workspace's folder name, for a narrow column.
fn short_workspace(w: &str) -> String {
    let name = std::path::Path::new(w)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if name.is_empty() {
        "-".into()
    } else {
        cut(&name, 16)
    }
}

/// Whether a decision is worth showing with `--matched`: a rule matched or
/// it was not a plain allow.
fn matched(r: &Evidence) -> bool {
    !rules(r).is_empty() || s(r, "verdict") != "allow"
}

fn cut(s: &str, n: usize) -> String {
    let s = crate::approve::printable(s);
    if s.chars().count() <= n {
        s
    } else {
        format!(
            "{}…",
            s.chars().take(n.saturating_sub(1)).collect::<String>()
        )
    }
}

/// A decision: time, verdict, session, tool and the call; then the rules
/// and, for anything but a plain allow, the reason the agent was given.
pub(crate) fn line(r: &Evidence, store: Option<&Store>) -> String {
    if r.kind == "containment" {
        let secs = r.at.div_euclid(1000).rem_euclid(86_400);
        let scope = s(r, "scope");
        let what = match scope {
            "*" => "this machine".to_owned(),
            s if s.starts_with("ci:") => s.to_owned(),
            s => format!("session {}", clampd_hook::run::short_id(s)),
        };
        return if s(r, "level") == "suspend" {
            format!(
                "{:02}:{:02}:{:02}Z SUSPENDED {what} by {}: {}",
                secs / 3600,
                secs / 60 % 60,
                secs % 60,
                s(r, "actor"),
                cut(s(r, "reason"), 80)
            )
        } else {
            format!(
                "{:02}:{:02}:{:02}Z RESUMED {what}",
                secs / 3600,
                secs / 60 % 60,
                secs % 60
            )
        };
    }
    let rules = rules(r);
    let secs = r.at.div_euclid(1000).rem_euclid(86_400);
    let Details {
        call,
        reason,
        workspace,
    } = body(store, r);
    let verdict = s(r, "verdict");
    // The id `clampd status` lists and `clampd suspend` takes.
    let ses = match s(r, "ses") {
        "" => "------",
        id => clampd_hook::run::short_id(id),
    };
    let mut out = format!(
        "{:02}:{:02}:{:02}Z {:<18} {:<8} {:<16} {:<10} {}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60,
        verdict,
        ses,
        short_workspace(&workspace),
        s(r, "tool"),
        if call.is_empty() {
            "-".to_owned()
        } else {
            cut(&call, 100)
        },
    );
    if !rules.is_empty() {
        out.push_str(&format!("\n{:>10}matched: {}", "", rules.join(", ")));
        if s(r, "engine_verdict") != verdict && verdict == "observed" {
            out.push_str(&format!(" (would {})", s(r, "engine_verdict")));
        }
    }
    if let Some(c) = r.meta.get("approval").and_then(Value::as_str) {
        out.push_str(&format!("\n{:>10}code: {c} (`clampd approve {c}`)", ""));
    }
    if verdict != "allow" && !reason.is_empty() {
        out.push_str(&format!(
            "\n{:>10}told the agent: {}",
            "",
            cut(&reason, 160)
        ));
    }
    out
}

/// Print the last `last` decisions, then follow new ones until stopped
/// (`follow` false prints and returns: tests, and `--no-follow`).
pub(crate) fn watch(
    env: &Env,
    last: usize,
    follow: bool,
    only_matched: bool,
    out: &mut dyn Write,
) -> u8 {
    let dir = env.state_dir.join("evidence");
    let today = evidence::day_of(env.now);
    let mut seen: BTreeMap<String, u64> = BTreeMap::new();
    let mut first = true;
    let db = env.state_dir.join("state.db");
    let store = db.exists().then(|| Store::open(&db).ok()).flatten();
    loop {
        let records = evidence::read(&dir, Some(today)).unwrap_or_default();
        let fresh: Vec<&Evidence> = records
            .iter()
            .filter(|r| seen.get(&r.src).is_none_or(|&n| r.seq > n))
            .collect();
        let wanted: Vec<&&Evidence> = fresh
            .iter()
            .filter(|r| {
                r.kind == "containment" || (r.kind == "decision" && (!only_matched || matched(r)))
            })
            .collect();
        let skip = if first {
            wanted.len().saturating_sub(last)
        } else {
            0
        };
        for r in wanted.iter().skip(skip) {
            let _ = writeln!(out, "{}", line(r, store.as_ref()));
        }
        for r in &fresh {
            let e = seen.entry(r.src.clone()).or_default();
            *e = (*e).max(r.seq);
        }
        let _ = out.flush();
        if first && !follow {
            return 0;
        }
        if first {
            let _ = writeln!(out, "(watching {}; Ctrl-C to stop)", dir.display());
            first = false;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}
