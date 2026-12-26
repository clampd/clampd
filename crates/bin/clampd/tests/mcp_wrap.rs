//! `clampd mcp wrap / unwrap / list` (doc 15 §5) on config files in a
//! throwaway home: what changes, what is kept, backups, and who may run it.

use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

fn clampd(home: &Path, cwd: &Path, args: &[&str], extra: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_clampd"))
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", home)
        .envs(extra.iter().copied())
        .stdin(Stdio::null())
        .output()
        .expect("clampd runs")
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn read(p: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(p).expect("read")).expect("JSON")
}

fn put(p: &Path, v: &Value) {
    fs::create_dir_all(p.parent().expect("parent")).expect("dir");
    fs::write(p, serde_json::to_string_pretty(v).expect("json")).expect("write");
}

struct Home {
    _dir: tempfile::TempDir,
    home: std::path::PathBuf,
    proj: std::path::PathBuf,
    claude: std::path::PathBuf,
    cursor: std::path::PathBuf,
    repo_mcp: std::path::PathBuf,
}

fn home() -> Home {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().to_path_buf();
    let proj = home.join("proj");
    fs::create_dir_all(proj.join(".git")).expect("repo");
    let claude = home.join(".claude.json");
    put(
        &claude,
        &json!({
            "numStartups": 3,
            "mcpServers": {
                "github": {"type": "stdio", "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}},
                "linear": {"type": "http", "url": "https://mcp.linear.app/mcp"}
            },
            "projects": {"/w/app": {"mcpServers": {"fs": {"command": "mcp-fs", "args": ["/w/app"]}}}}
        }),
    );
    let cursor = home.join(".cursor/mcp.json");
    put(
        &cursor,
        &json!({"mcpServers": {"local": {"command": "${workspaceFolder}/bin/s", "args": ["${env:TOKEN}"]}}}),
    );
    let repo_mcp = proj.join(".mcp.json");
    put(
        &repo_mcp,
        &json!({"mcpServers": {"team": {"command": "team-mcp"}}}),
    );
    Home {
        _dir: dir,
        home,
        proj,
        claude,
        cursor,
        repo_mcp,
    }
}

#[test]
fn wrap_rewrites_user_configs_keeps_the_rest_and_unwrap_restores_them() {
    let h = home();
    let before_claude = read(&h.claude);
    let before_cursor = read(&h.cursor);
    let before_repo = fs::read(&h.repo_mcp).expect("repo file");

    let listed = clampd(&h.home, &h.proj, &["mcp", "list", "--project"], &[]);
    let text = out(&listed);
    assert!(text.contains("github: NOT wrapped"), "{text}");
    assert!(text.contains("linear: remote"), "{text}");
    assert!(text.contains("team: NOT wrapped"), "{text}");

    let o = clampd(&h.home, &h.proj, &["mcp", "wrap"], &[]);
    assert!(o.status.success(), "{o:?}");
    let text = out(&o);
    assert!(
        text.contains("Claude Code (~/.claude.json): wrapped github, fs (project /w/app)"),
        "{text}"
    );
    assert!(
        text.contains("Cursor (~/.cursor/mcp.json): wrapped local"),
        "{text}"
    );

    // The command is the stable link, so upgrades never touch the configs.
    let link = h.home.join(".clampd/bin/clampd");
    assert!(link.exists());
    let v = read(&h.claude);
    assert_eq!(v["numStartups"], 3);
    assert_eq!(
        v["mcpServers"]["github"]["command"],
        link.display().to_string()
    );
    assert_eq!(
        v["mcpServers"]["github"]["args"],
        json!([
            "mcp",
            "--name",
            "github",
            "--",
            "npx",
            "-y",
            "@modelcontextprotocol/server-github"
        ])
    );
    assert_eq!(
        v["mcpServers"]["github"]["env"]["GITHUB_TOKEN"],
        "${GITHUB_TOKEN}"
    );
    assert_eq!(
        v["mcpServers"]["linear"],
        before_claude["mcpServers"]["linear"]
    );
    assert_eq!(
        read(&h.cursor)["mcpServers"]["local"]["args"],
        json!([
            "mcp",
            "--name",
            "local",
            "--",
            "${workspaceFolder}/bin/s",
            "${env:TOKEN}"
        ])
    );
    // A repository's file is not touched without --project.
    assert_eq!(fs::read(&h.repo_mcp).expect("repo file"), before_repo);
    // A backup of each file that changed.
    let backups = fs::read_dir(h.home.join(".clampd/backups"))
        .expect("backups")
        .count();
    assert_eq!(backups, 2);

    let listed = out(&clampd(&h.home, &h.proj, &["mcp", "list"], &[]));
    assert!(listed.contains("github: wrapped"), "{listed}");
    // Wrapping again changes nothing.
    let again = out(&clampd(&h.home, &h.proj, &["mcp", "wrap"], &[]));
    assert!(again.contains("No local MCP servers to wrap"), "{again}");

    // Unwrap needs a person at a terminal; the restore itself is the inverse.
    let o = clampd(&h.home, &h.proj, &["mcp", "unwrap"], &[]);
    assert_eq!(o.status.code(), Some(2));
    assert!(out(&o).contains("needs an interactive terminal"));
    let text = fs::read_to_string(&h.claude).expect("read");
    let file = clampd_mcp::config::ConfigFile {
        client: clampd_mcp::config::ConfigClient::ClaudeCode,
        path: h.claude.clone(),
        key: "mcpServers",
        project: false,
    };
    let back = clampd_mcp::config::unwrap(&text, &file, None).expect("unwrap");
    assert_eq!(
        serde_json::from_str::<Value>(&back.text).expect("json"),
        before_claude
    );
    let _ = before_cursor;
}

#[test]
fn project_files_get_a_plain_clampd_and_a_warning() {
    let h = home();
    let o = clampd(&h.home, &h.proj, &["mcp", "wrap", "--project"], &[]);
    assert!(o.status.success(), "{o:?}");
    let text = out(&o);
    assert!(text.contains("wrapped team"), "{text}");
    assert!(text.contains("needs clampd on their PATH"), "{text}");
    assert_eq!(read(&h.repo_mcp)["mcpServers"]["team"]["command"], "clampd");
    // The user's own files are not part of --project.
    assert_eq!(read(&h.claude)["mcpServers"]["github"]["command"], "npx");
}

#[test]
fn an_agent_shell_may_not_wrap_or_unwrap_and_only_one_server_changes_when_named() {
    let h = home();
    for args in [&["mcp", "wrap"][..], &["mcp", "unwrap"]] {
        let o = clampd(&h.home, &h.proj, args, &[("CLAUDECODE", "1")]);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(out(&o).contains("refused inside a coding agent's shell"));
    }
    assert_eq!(read(&h.claude)["mcpServers"]["github"]["command"], "npx");

    let o = clampd(
        &h.home,
        &h.proj,
        &["mcp", "wrap", "--server", "github"],
        &[],
    );
    assert!(o.status.success(), "{o:?}");
    let v = read(&h.claude);
    assert_ne!(v["mcpServers"]["github"]["command"], "npx");
    assert_eq!(
        v["projects"]["/w/app"]["mcpServers"]["fs"]["command"],
        "mcp-fs"
    );
    assert_eq!(
        read(&h.cursor)["mcpServers"]["local"]["command"],
        "${workspaceFolder}/bin/s"
    );
}

#[test]
fn a_file_clampd_cannot_read_is_never_overwritten() {
    let h = home();
    fs::write(&h.cursor, "{ \"mcpServers\": { // a comment\n } }").expect("write");
    let o = clampd(&h.home, &h.proj, &["mcp", "wrap"], &[]);
    assert_eq!(o.status.code(), Some(1));
    assert!(out(&o).contains("invalid JSON"), "{}", out(&o));
    assert_eq!(
        fs::read_to_string(&h.cursor).expect("read"),
        "{ \"mcpServers\": { // a comment\n } }"
    );
    // The other files were still wrapped.
    assert_ne!(read(&h.claude)["mcpServers"]["github"]["command"], "npx");
}

#[test]
fn the_relay_form_needs_a_name() {
    let h = home();
    let o = clampd(&h.home, &h.proj, &["mcp", "--", "cat"], &[]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--name"));
}
