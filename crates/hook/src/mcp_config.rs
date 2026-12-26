//! MCP server entries in clients' config files (doc 15 §5, spike S12 §3):
//! which servers a file has, and the file with them wrapped in
//! `clampd mcp` or unwrapped again. Text in, text out: the binary reads,
//! backs up and writes.
//!
//! A wrapped entry keeps everything but `command` and `args`:
//! `command: X, args: [A…]` becomes
//! `command: <clampd>, args: [mcp, --name, <name>, --, X, A…]`, so the
//! client's variables (`${env:…}`, `${workspaceFolder}`) stay as written
//! and are still expanded by the client. Remote servers (a `url`, or type
//! `http`, `sse` or `streamable-http`) are left as they are.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

/// A client whose MCP config Clampd knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigClient {
    /// Claude Code.
    ClaudeCode,
    /// Claude Desktop.
    ClaudeDesktop,
    /// Cursor.
    Cursor,
    /// VS Code (GitHub Copilot's agent mode).
    VsCode,
}

impl ConfigClient {
    /// The name people know it by.
    #[must_use]
    pub fn title(self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::ClaudeDesktop => "Claude Desktop",
            Self::Cursor => "Cursor",
            Self::VsCode => "VS Code",
        }
    }

    /// When the client reads a changed config.
    #[must_use]
    pub fn reload(self) -> &'static str {
        match self {
            Self::ClaudeCode => "in new sessions",
            Self::ClaudeDesktop => "after you quit and reopen it",
            Self::Cursor | Self::VsCode => "after you restart it (or its MCP servers)",
        }
    }
}

/// One config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigFile {
    /// Whose.
    pub client: ConfigClient,
    /// Where.
    pub path: PathBuf,
    /// `mcpServers`, or VS Code's `servers`.
    pub key: &'static str,
    /// In a repository (often committed), rather than the user's own.
    pub project: bool,
}

/// The config files Clampd knows, user ones first; `root` adds the
/// repository's own files. Missing files are included: the caller skips
/// them.
#[must_use]
pub fn known_files(home: &Path, root: Option<&Path>, macos: bool) -> Vec<ConfigFile> {
    let user = |client, path: PathBuf, key| ConfigFile {
        client,
        path,
        key,
        project: false,
    };
    let mut out = vec![user(
        ConfigClient::ClaudeCode,
        home.join(".claude.json"),
        "mcpServers",
    )];
    if macos {
        out.push(user(
            ConfigClient::ClaudeDesktop,
            home.join("Library/Application Support/Claude/claude_desktop_config.json"),
            "mcpServers",
        ));
    }
    out.push(user(
        ConfigClient::Cursor,
        home.join(".cursor/mcp.json"),
        "mcpServers",
    ));
    out.push(user(
        ConfigClient::VsCode,
        if macos {
            home.join("Library/Application Support/Code/User/mcp.json")
        } else {
            home.join(".config/Code/User/mcp.json")
        },
        "servers",
    ));
    if let Some(root) = root {
        let project = |client, rel: &str, key| ConfigFile {
            client,
            path: root.join(rel),
            key,
            project: true,
        };
        out.push(project(ConfigClient::ClaudeCode, ".mcp.json", "mcpServers"));
        out.push(project(
            ConfigClient::Cursor,
            ".cursor/mcp.json",
            "mcpServers",
        ));
        out.push(project(ConfigClient::VsCode, ".vscode/mcp.json", "servers"));
    }
    out
}

/// What an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Runs through `clampd mcp`.
    Wrapped,
    /// A local (stdio) server that does not.
    Unwrapped,
    /// A remote server: not wrapped (doc 15 §8).
    Remote,
}

/// One server entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// Its name in the config.
    pub name: String,
    /// For Claude Code's per-project entries in `~/.claude.json`, the
    /// project's path; empty for the file's own list.
    pub project: String,
    /// What it is.
    pub state: State,
    /// The server's own command line (unwrapped), for showing.
    pub command: Vec<String>,
}

fn strings(v: Option<&Value>) -> Option<Vec<String>> {
    match v {
        None => Some(Vec::new()),
        Some(Value::Array(a)) => a.iter().map(|x| x.as_str().map(str::to_owned)).collect(),
        Some(_) => None,
    }
}

/// Whether `command` is Clampd: its file name.
fn is_clampd(command: &str) -> bool {
    Path::new(command).file_name().and_then(|n| n.to_str()) == Some("clampd")
}

/// The server's own command line inside a wrapped entry's args.
fn inner(args: &[String]) -> Option<&[String]> {
    if args.first().map(String::as_str) != Some("mcp") {
        return None;
    }
    let dash = args.iter().position(|a| a == "--")?;
    (dash + 1 < args.len()).then(|| &args[dash + 1..])
}

fn state_of(entry: &Map<String, Value>) -> Option<(State, Vec<String>)> {
    let remote = entry.contains_key("url")
        || matches!(
            entry.get("type").and_then(Value::as_str),
            Some("http" | "sse" | "streamable-http" | "streamableHttp")
        );
    if remote {
        return Some((State::Remote, Vec::new()));
    }
    let command = entry.get("command")?.as_str()?.to_owned();
    let args = strings(entry.get("args"))?;
    if is_clampd(&command)
        && let Some(own) = inner(&args)
    {
        return Some((State::Wrapped, own.to_vec()));
    }
    let mut line = vec![command];
    line.extend(args);
    Some((State::Unwrapped, line))
}

/// Every server list in a file: the file's own, and for `~/.claude.json`
/// each project's (`projects.<path>.mcpServers`).
fn lists<'a>(
    root: &'a mut Map<String, Value>,
    file: &ConfigFile,
) -> Vec<(String, &'a mut Map<String, Value>)> {
    let nested = file.client == ConfigClient::ClaudeCode && !file.project;
    let mut out = Vec::new();
    let mut own = None;
    let mut projects = None;
    for (k, v) in root.iter_mut() {
        if k == file.key {
            own = v.as_object_mut();
        } else if nested && k == "projects" {
            projects = v.as_object_mut();
        }
    }
    if let Some(o) = own {
        out.push((String::new(), o));
    }
    if let Some(p) = projects {
        for (path, project) in p.iter_mut() {
            if let Some(list) = project.get_mut(file.key).and_then(Value::as_object_mut) {
                out.push((path.clone(), list));
            }
        }
    }
    out
}

fn load(text: &str) -> Result<Map<String, Value>, String> {
    crate::install::load_strict(text).map_err(|e| e.replace("settings file", "config file"))
}

fn render(m: &Map<String, Value>) -> String {
    let mut s = serde_json::to_string_pretty(m).unwrap_or_else(|_| "{}".into());
    s.push('\n');
    s
}

/// A server's config name as Claude Code puts it in tool names
/// (`mcp__<name>__<tool>`): characters other than letters, digits, `_` and
/// `-` become `_`.
#[must_use]
pub fn tool_name_part(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn find_in(list: Option<&Value>, name: &str) -> Option<State> {
    list?
        .as_object()?
        .iter()
        .find(|(k, _)| tool_name_part(k) == name)
        .and_then(|(_, e)| e.as_object())
        .and_then(state_of)
        .map(|(s, _)| s)
}

/// Whether Claude Code runs the server it names `name` in tool names
/// through `clampd mcp`, by the configs it reads for a session started in
/// `cwd` (doc 15 §6), in its order: this project's entry in
/// `~/.claude.json` (the longest project path `cwd` is in), then the
/// repository's `.mcp.json`, then the user's own list. `false` when none
/// of them names it, or a file cannot be read.
#[must_use]
pub fn claude_code_wraps(home: &Path, cwd: &Path, name: &str) -> bool {
    let user: Option<Value> = std::fs::read_to_string(home.join(".claude.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok());
    let local = user
        .as_ref()
        .and_then(|u| u.get("projects"))
        .and_then(Value::as_object)
        .and_then(|projects| {
            projects
                .iter()
                .filter(|(k, _)| cwd.starts_with(k.as_str()))
                .max_by_key(|(k, _)| k.len())
                .and_then(|(_, p)| find_in(p.get("mcpServers"), name))
        });
    let project = || {
        let text =
            std::fs::read_to_string(crate::workspace::root_of(cwd).join(".mcp.json")).ok()?;
        let v: Value = serde_json::from_str(&text).ok()?;
        find_in(v.get("mcpServers"), name)
    };
    let own = || find_in(user.as_ref()?.get("mcpServers"), name);
    local.or_else(project).or_else(own) == Some(State::Wrapped)
}

/// The lock file a running wrapper holds for one server in one Claude Code
/// session (doc 15 §6): `~/.clampd/mcp/<hash>.lock`. The OS releases the
/// lock when the wrapper exits, crashes or is killed.
#[must_use]
pub fn wrapper_lock(state_dir: &Path, session: &str, name: &str) -> PathBuf {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"clampd/mcp-wrapper/v1\0");
    h.update(session.as_bytes());
    h.update([0u8]);
    h.update(name.as_bytes());
    state_dir
        .join("mcp")
        .join(format!("{}.lock", &hex::encode(h.finalize())[..32]))
}

/// Whether a wrapper holds this lock now. Never creates the file.
#[must_use]
pub fn wrapper_running(lock: &Path) -> bool {
    let Ok(f) = std::fs::File::open(lock) else {
        return false;
    };
    match f.try_lock_shared() {
        Err(std::fs::TryLockError::WouldBlock) => true,
        Ok(()) => {
            let _ = f.unlock();
            false
        }
        Err(std::fs::TryLockError::Error(_)) => false,
    }
}

/// The servers in a config file's text.
///
/// # Errors
/// The text is not a JSON object.
pub fn servers(text: &str, file: &ConfigFile) -> Result<Vec<Server>, String> {
    let mut m = load(text)?;
    let mut out = Vec::new();
    for (project, list) in lists(&mut m, file) {
        for (name, entry) in list.iter() {
            if let Some((state, command)) = entry.as_object().and_then(state_of) {
                out.push(Server {
                    name: name.clone(),
                    project: project.clone(),
                    state,
                    command,
                });
            }
        }
    }
    Ok(out)
}

/// What a wrap or unwrap did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    /// The new text; the same text when nothing changed.
    pub text: String,
    /// The servers changed, as `(project, name)`.
    pub changed: Vec<(String, String)>,
}

fn edit(
    text: &str,
    file: &ConfigFile,
    only: Option<&str>,
    mut f: impl FnMut(&str, &mut Map<String, Value>) -> bool,
) -> Result<Edit, String> {
    let mut m = load(text)?;
    let mut changed = Vec::new();
    for (project, list) in lists(&mut m, file) {
        for (name, entry) in list.iter_mut() {
            if only.is_some_and(|o| o != name) {
                continue;
            }
            if let Some(e) = entry.as_object_mut()
                && f(name, e)
            {
                changed.push((project.clone(), name.clone()));
            }
        }
    }
    Ok(Edit {
        text: if changed.is_empty() {
            text.to_owned()
        } else {
            render(&m)
        },
        changed,
    })
}

/// Wrap every local server (or only the one named `only`) in `clampd mcp`,
/// run as `clampd` (the command to write).
///
/// # Errors
/// The text is not a JSON object.
pub fn wrap(
    text: &str,
    file: &ConfigFile,
    clampd: &str,
    only: Option<&str>,
) -> Result<Edit, String> {
    edit(text, file, only, |name, e| {
        let Some((State::Unwrapped, line)) = state_of(e) else {
            return false;
        };
        let mut args = vec![
            Value::from("mcp"),
            Value::from("--name"),
            Value::from(name),
            Value::from("--"),
        ];
        args.extend(line.into_iter().map(Value::from));
        e.insert("command".into(), Value::from(clampd));
        e.insert("args".into(), Value::Array(args));
        true
    })
}

/// Put every wrapped server (or only `only`) back as it was.
///
/// # Errors
/// The text is not a JSON object.
pub fn unwrap(text: &str, file: &ConfigFile, only: Option<&str>) -> Result<Edit, String> {
    edit(text, file, only, |_, e| {
        let Some((State::Wrapped, line)) = state_of(e) else {
            return false;
        };
        let Some((command, args)) = line.split_first() else {
            return false;
        };
        e.insert("command".into(), Value::from(command.as_str()));
        if args.is_empty() {
            e.remove("args");
        } else {
            e.insert(
                "args".into(),
                Value::Array(args.iter().map(|a| Value::from(a.as_str())).collect()),
            );
        }
        true
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn file(client: ConfigClient, key: &'static str) -> ConfigFile {
        ConfigFile {
            client,
            path: PathBuf::from("/x"),
            key,
            project: false,
        }
    }

    const CLAMPD: &str = "/home/dev/.clampd/bin/clampd";

    #[test]
    fn claude_code_user_and_project_servers_are_wrapped_and_the_rest_kept() {
        let f = file(ConfigClient::ClaudeCode, "mcpServers");
        let text = json!({
            "numStartups": 12,
            "mcpServers": {
                "github": {"type": "stdio", "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}},
                "remote": {"type": "http", "url": "https://mcp.example.com/mcp"}
            },
            "projects": {"/work/app": {"mcpServers": {"fs": {"command": "mcp-fs"}}, "allowedTools": []}}
        })
        .to_string();
        let e = wrap(&text, &f, CLAMPD, None).unwrap();
        assert_eq!(
            e.changed,
            vec![
                (String::new(), "github".into()),
                ("/work/app".into(), "fs".into())
            ]
        );
        let v: Value = serde_json::from_str(&e.text).unwrap();
        assert_eq!(v["numStartups"], 12);
        let gh = &v["mcpServers"]["github"];
        assert_eq!(gh["command"], CLAMPD);
        assert_eq!(
            gh["args"],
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
        assert_eq!(gh["env"]["GITHUB_TOKEN"], "${GITHUB_TOKEN}");
        assert_eq!(gh["type"], "stdio");
        assert_eq!(
            v["mcpServers"]["remote"]["url"],
            "https://mcp.example.com/mcp"
        );
        assert_eq!(
            v["projects"]["/work/app"]["mcpServers"]["fs"]["args"],
            json!(["mcp", "--name", "fs", "--", "mcp-fs"])
        );

        let listed = servers(&e.text, &f).unwrap();
        let states: Vec<_> = listed.iter().map(|s| (s.name.as_str(), s.state)).collect();
        assert!(states.contains(&("github", State::Wrapped)));
        assert!(states.contains(&("remote", State::Remote)));
        assert!(states.contains(&("fs", State::Wrapped)));

        // Wrapping again changes nothing; unwrapping restores the entries.
        assert!(wrap(&e.text, &f, CLAMPD, None).unwrap().changed.is_empty());
        let back = unwrap(&e.text, &f, None).unwrap();
        let back: Value = serde_json::from_str(&back.text).unwrap();
        let orig: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back, orig);
    }

    #[test]
    fn vs_code_uses_servers_and_cursor_variables_stay_as_written() {
        let vs = file(ConfigClient::VsCode, "servers");
        let text = r#"{"inputs":[{"id":"tok","type":"promptString"}],"servers":{"pw":{"type":"stdio","command":"npx","args":["@playwright/mcp"]}}}"#;
        let e = wrap(text, &vs, "clampd", None).unwrap();
        let v: Value = serde_json::from_str(&e.text).unwrap();
        assert_eq!(v["servers"]["pw"]["command"], "clampd");
        assert_eq!(v["inputs"][0]["id"], "tok");

        let cursor = file(ConfigClient::Cursor, "mcpServers");
        let text = r#"{"mcpServers":{"local":{"command":"${workspaceFolder}/bin/server","args":["--token","${env:API_TOKEN}"]}}}"#;
        let e = wrap(text, &cursor, CLAMPD, None).unwrap();
        let v: Value = serde_json::from_str(&e.text).unwrap();
        assert_eq!(
            v["mcpServers"]["local"]["args"],
            json!([
                "mcp",
                "--name",
                "local",
                "--",
                "${workspaceFolder}/bin/server",
                "--token",
                "${env:API_TOKEN}"
            ])
        );
    }

    #[test]
    fn only_the_named_server_changes_and_odd_entries_are_left_alone() {
        let f = file(ConfigClient::ClaudeDesktop, "mcpServers");
        let text = r#"{"mcpServers":{"a":{"command":"x"},"b":{"command":"y"},"c":{"command":"z","args":"not a list"},"d":"nonsense"}}"#;
        let e = wrap(text, &f, CLAMPD, Some("b")).unwrap();
        assert_eq!(e.changed, vec![(String::new(), "b".into())]);
        let e = wrap(text, &f, CLAMPD, None).unwrap();
        assert_eq!(e.changed.len(), 2, "{:?}", e.changed);
        // Nothing to do: the very same text, byte for byte.
        let none = r#"{"mcpServers": {}}"#;
        assert_eq!(wrap(none, &f, CLAMPD, None).unwrap().text, none);
        // Clampd never overwrites a file it cannot read.
        assert!(wrap("{ // comment\n}", &f, CLAMPD, None).is_err());
        // Another program named like Clampd's subcommand is not "wrapped".
        let other =
            r#"{"mcpServers":{"a":{"command":"/usr/bin/clampd","args":["hook","claude-code"]}}}"#;
        assert_eq!(servers(other, &f).unwrap()[0].state, State::Unwrapped);
    }

    #[test]
    fn repository_files_are_listed_only_with_a_root() {
        let home = Path::new("/home/dev");
        let user = known_files(home, None, false);
        assert!(user.iter().all(|f| !f.project));
        assert!(user.iter().all(|f| f.client != ConfigClient::ClaudeDesktop));
        assert!(
            user.iter()
                .any(|f| f.path == home.join(".config/Code/User/mcp.json"))
        );
        let mac = known_files(home, Some(Path::new("/work/app")), true);
        assert!(mac.iter().any(|f| f.client == ConfigClient::ClaudeDesktop));
        assert_eq!(mac.iter().filter(|f| f.project).count(), 3);
    }
}
