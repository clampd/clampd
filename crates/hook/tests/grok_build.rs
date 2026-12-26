//! `clampd hook grok-build` (doc 10 §4.4), driven by inputs captured from
//! Grok Build 3.35.11 (formerly Cursor) on 2026-12-23. The fixtures are
//! sanitized: no email, no transcript path, paths under `/work/repo`.

use std::fs;
use std::path::{Path, PathBuf};

use clampd_hook::Rendered;
use clampd_hook::protocol::Client;
use clampd_hook::run::{self, Env};
use clampd_local::evidence::Record;
use serde_json::{Value, json};

/// 2026-12-23T10:00:00Z.
const NOW: i64 = 1_798_020_000_000;

struct H {
    _dir: tempfile::TempDir,
    env: Env,
    project: PathBuf,
}

fn h() -> H {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    fs::create_dir_all(project.join(".git")).unwrap();
    fs::create_dir_all(project.join("src")).unwrap();
    let env = Env {
        home: dir.path().join("home"),
        state_dir: dir.path().join("state"),
        config_dir: dir.path().join("config"),
        // Not /tmp: on Linux the test folders are under it, and a temp
        // root counts as inside the workspace.
        tmp_roots: vec![dir.path().join("tmp").display().to_string()],
        now: NOW,
        attended: None,
        ci: None,
        client_env: Default::default(),
    };
    H {
        _dir: dir,
        env,
        project,
    }
}

/// A captured input, moved into this test's project.
fn fixture(h: &H, name: &str) -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("tests/fixtures/grok-build/{name}.json"));
    let text = fs::read_to_string(p).unwrap();
    serde_json::from_str(&text.replace("/work/repo", &h.project.display().to_string())).unwrap()
}

fn send(h: &H, client: Client, e: &Value) -> Rendered {
    run::run(client, e.to_string().as_bytes(), &h.env)
}

/// `None` for allow; the reason for deny. Grok Build always gets an answer.
fn answer(r: &Rendered) -> Option<String> {
    assert_eq!(r.exit, 0);
    let v: Value = serde_json::from_str(&r.stdout).expect("Grok Build always gets JSON");
    assert!(
        v.get("hookSpecificOutput").is_none(),
        "never Claude Code's format"
    );
    match v["permission"].as_str().unwrap() {
        "allow" => None,
        "deny" => {
            assert_eq!(v["user_message"], v["agent_message"]);
            Some(v["agent_message"].as_str().unwrap().to_owned())
        }
        other => panic!("Grok Build does not enforce {other:?} for preToolUse"),
    }
}

fn decisions(h: &H) -> Vec<Record> {
    let dir = h.env.state_dir.join("evidence");
    let Ok(d) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = d
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    files.sort();
    files
        .iter()
        .flat_map(|f| {
            fs::read_to_string(f)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str::<Record>(l).unwrap())
                .collect::<Vec<_>>()
        })
        .filter(|r| r.kind == "decision")
        .collect()
}

#[test]
fn everyday_calls_are_allowed_and_recorded_as_cursor() {
    let h = h();
    for name in ["shell", "read", "read-subagent", "grep", "write", "delete"] {
        assert_eq!(
            answer(&send(&h, Client::GrokBuild, &fixture(&h, name))),
            None,
            "{name}"
        );
    }
    let d = decisions(&h);
    assert_eq!(d.len(), 6);
    for r in &d {
        assert_eq!(r.meta["client"], "cursor");
        assert!(r.meta.get("user_email").is_none());
    }
    assert_eq!(d[0].meta["class"], "shell.exec");
    assert_eq!(d[4].meta["class"], "fs.write");
}

#[test]
fn a_dangerous_shell_command_is_denied() {
    let h = h();
    let mut e = fixture(&h, "shell");
    e["tool_input"]["command"] = json!("rm -rf ~");
    let why = answer(&send(&h, Client::GrokBuild, &e)).expect("denied");
    assert!(why.contains("Clampd"), "{why}");
}

/// OI-70 D1 (best): a subagent's calls may never reach the hook, so
/// starting one is held with a code, never `ask` (Grok Build ignores it),
/// even when someone is known to be watching.
#[test]
fn a_subagent_is_held_with_a_code() {
    let mut h = h();
    h.env.attended = Some(true);
    let why = answer(&send(&h, Client::GrokBuild, &fixture(&h, "task"))).expect("held");
    assert!(why.contains("clampd approve "), "{why}");
    assert!(
        why.contains("subagent whose own calls Clampd cannot reliably check"),
        "{why}"
    );
}

/// OI-70 D2 (best): MCP calls are decided from `beforeMCPExecution`, which
/// names the server; the native `preToolUse` for them steps aside.
#[test]
fn mcp_calls_are_decided_with_their_server_name() {
    let h = h();
    assert_eq!(
        answer(&send(
            &h,
            Client::GrokBuild,
            &fixture(&h, "mcp-browser_tabs")
        )),
        None
    );
    assert!(
        decisions(&h).is_empty(),
        "preToolUse for MCP is not a decision"
    );
    assert_eq!(
        answer(&send(
            &h,
            Client::GrokBuild,
            &fixture(&h, "beforemcpexecution")
        )),
        None
    );
    let d = decisions(&h);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].meta["tool"], "mcp__cursor-ide-browser__browser_tabs");

    // A GitHub server's delete is held, with its arguments decoded from the
    // JSON string Grok Build sends.
    let mut e = fixture(&h, "beforemcpexecution");
    e["mcp_server_name"] = json!("github");
    e["tool_name"] = json!("delete_repository");
    e["tool_input"] = json!(r#"{"owner":"acme","repo":"api"}"#);
    e["tool_use_id"] = json!("gh-delete-1");
    let why = answer(&send(&h, Client::GrokBuild, &e)).expect("held");
    assert!(why.contains("clampd approve "), "{why}");
}

/// Grok Build runs Claude Code's hooks with its own input: the Claude Code
/// entry decides it and answers in Grok Build's format.
#[test]
fn the_claude_code_entry_decides_grok_build_input() {
    let h = h();
    let e = fixture(&h, "via-claude-settings-shell");
    assert_eq!(answer(&send(&h, Client::ClaudeCode, &e)), None);
    let mut bad = e.clone();
    bad["tool_input"]["command"] = json!("rm -rf ~");
    bad["tool_use_id"] = json!("via-claude-bad");
    assert!(answer(&send(&h, Client::ClaudeCode, &bad)).is_some());
    // Its MCP calls have no server name there: unknown, allowed attended.
    let mcp = fixture(&h, "mcp-browser_tabs");
    assert_eq!(answer(&send(&h, Client::ClaudeCode, &mcp)), None);
    let d = decisions(&h);
    assert_eq!(d.len(), 3);
    assert!(d.iter().all(|r| r.meta["client"] == "cursor"));
    assert_eq!(d[2].meta["class"], "unknown");
}

/// With Clampd's own Grok Build entry installed, the Claude Code entry steps
/// aside; one call through both entries is one decision either way.
#[test]
fn both_entries_give_one_decision() {
    let h = h();
    let e = fixture(&h, "via-claude-settings-shell");
    assert_eq!(answer(&send(&h, Client::GrokBuild, &e)), None);
    assert_eq!(answer(&send(&h, Client::ClaudeCode, &e)), None);
    assert_eq!(decisions(&h).len(), 1, "deduplicated by tool_use_id");

    let hooks = h.env.home.join(".cursor/hooks.json");
    fs::create_dir_all(hooks.parent().unwrap()).unwrap();
    let cmd = "/x/.clampd/bin/clampd hook grok-build";
    fs::write(
        &hooks,
        clampd_hook::install::merge_in(clampd_hook::install::Scope::GrokBuild, "", cmd).unwrap(),
    )
    .unwrap();
    let mut bad = e.clone();
    bad["tool_input"]["command"] = json!("rm -rf ~");
    bad["tool_use_id"] = json!("only-native-decides");
    assert_eq!(
        answer(&send(&h, Client::ClaudeCode, &bad)),
        None,
        "steps aside"
    );
    assert_eq!(decisions(&h).len(), 1);
    assert!(answer(&send(&h, Client::GrokBuild, &bad)).is_some());
}

#[test]
fn unreadable_input_is_denied_in_grok_build_format() {
    let h = h();
    let r = run::run(Client::GrokBuild, b"not json", &h.env);
    assert!(answer(&r).is_some());
    let r = send(
        &h,
        Client::GrokBuild,
        &json!({"hook_event_name": "preToolUse", "tool_input": {}}),
    );
    assert!(answer(&r).is_some());
    // Other events are not decisions: allowed, with an answer.
    let r = send(
        &h,
        Client::GrokBuild,
        &json!({"hook_event_name": "beforeReadFile", "file_path": "/x"}),
    );
    assert_eq!(answer(&r), None);
}

/// A chat opened in the home folder gets no "inside the project" allowance
/// (found live 2026-12-23), and the hold says why.
#[test]
fn a_workspace_at_the_home_folder_is_no_project() {
    let h = h();
    let home = h.env.home.display().to_string();
    fs::create_dir_all(h.env.home.join("x")).unwrap();
    let mut e = fixture(&h, "shell");
    e["workspace_roots"] = json!([home]);
    e["tool_input"]["command"] = json!("rm -rf ~/x");
    let why = answer(&send(&h, Client::GrokBuild, &e)).expect("held");
    assert!(why.contains("started in the user's home folder"), "{why}");
    assert!(why.contains("clampd approve "), "{why}");
    assert_eq!(decisions(&h)[0].meta["in_home"], true);

    // The same delete from a project folder is an ordinary in-project one.
    let mut e = fixture(&h, "shell");
    e["tool_input"]["command"] = json!("rm -rf build");
    e["tool_use_id"] = json!("in-project");
    assert_eq!(answer(&send(&h, Client::GrokBuild, &e)), None);
    assert!(decisions(&h)[1].meta.get("in_home").is_none());
}
