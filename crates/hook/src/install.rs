//! The hook installer (doc 10 §9, flow F12 in doc 02b). It never loses
//! settings: unreadable JSON is refused, never replaced (old `clampd-guard`
//! wrote `{}` over it, CODE-REVIEW §3 bug 9); the original bytes are backed
//! up before the first write (I12.1); installing twice equals installing
//! once (I12.2); uninstalling leaves the file as it would be without Clampd
//! (I12.3). Tests ported from `clampd-guard/tests/blackbox.rs`
//! (`hook_install_*`, `hook_uninstall_removes_hooks`).

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// The key and value that mark Clampd's hook entries. Claude Code accepts
/// the extra key (live check, 2026-12-22); entries are also recognised by
/// their exact command, in case a client rewrites the file without it.
pub const MARKER_KEY: &str = "clampd";
/// See [`MARKER_KEY`].
pub const MARKER: &str = "managed-entry-v1";
/// The oldest Claude Code with `onFailure: "block"`.
pub const MIN_CLAUDE_CODE: (u32, u32, u32) = (2, 1, 295);
/// Seconds Claude Code waits for the hook; the hook answers within 5 s.
pub const TIMEOUT_S: u64 = 10;

/// Which settings file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// `~/.claude/settings.json`: every repository (OI-52).
    User,
    /// `<repo>/.claude/settings.json`: declared in the repository.
    Project,
    /// `<repo>/.claude/settings.local.json`: this checkout only, not
    /// committed.
    Local,
    /// `~/.cursor/hooks.json`: Grok Build (formerly Cursor), every
    /// workspace (doc 10 §4.4).
    GrokBuild,
    /// `~/.copilot/hooks/clampd.json` (or under `$COPILOT_HOME`): GitHub
    /// Copilot's user hooks, every folder (doc 10 §4.5).
    Copilot,
}

impl Scope {
    /// For messages.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Project => "project",
            Self::Local => "local",
            Self::GrokBuild | Self::Copilot => "user",
        }
    }
}

/// The Claude Code settings file for a scope.
#[must_use]
pub fn settings_path(scope: Scope, home: &Path, root: &Path) -> PathBuf {
    match scope {
        Scope::User => home.join(".claude/settings.json"),
        Scope::Project => root.join(".claude/settings.json"),
        Scope::Local => root.join(".claude/settings.local.json"),
        Scope::GrokBuild => home.join(".cursor/hooks.json"),
        Scope::Copilot => copilot_hooks_path(home, None),
    }
}

/// Copilot's user hook file for Clampd: `$COPILOT_HOME/hooks/clampd.json`,
/// else `~/.copilot/hooks/clampd.json`.
#[must_use]
pub fn copilot_hooks_path(home: &Path, copilot_home: Option<&Path>) -> PathBuf {
    copilot_home
        .map_or_else(|| home.join(".copilot"), Path::to_path_buf)
        .join("hooks/clampd.json")
}

/// The hook command for a scope's client.
#[must_use]
pub fn command_for(scope: Scope, link: &Path) -> String {
    let c = command(link);
    match scope {
        Scope::GrokBuild => format!("{} grok-build", c.trim_end_matches(" claude-code")),
        Scope::Copilot => format!("{} copilot", c.trim_end_matches(" claude-code")),
        _ => c,
    }
}

/// [`merge`] in the scope's file format.
///
/// # Errors
/// As [`merge`].
pub fn merge_in(scope: Scope, text: &str, command: &str) -> Result<String, String> {
    match scope {
        Scope::GrokBuild => grok::merge(text, command),
        Scope::Copilot => copilot::merge(text, command),
        _ => merge(text, command),
    }
}

/// [`remove`] in the scope's file format.
///
/// # Errors
/// As [`remove`].
pub fn remove_in(scope: Scope, text: &str, command: &str) -> Result<String, String> {
    match scope {
        Scope::GrokBuild => grok::remove(text, command),
        Scope::Copilot => copilot::remove(text, command),
        _ => remove(text, command),
    }
}

/// [`installed`] in the scope's file format. With no command, any entry of
/// Clampd's counts (Grok Build only: the Claude Code entry steps aside).
#[must_use]
pub fn installed_in(scope: Scope, text: &str, command: Option<&str>) -> bool {
    match (scope, command) {
        (Scope::GrokBuild, Some(c)) => {
            grok::merge(text, c).is_ok_and(|t| t == text) && !text.trim().is_empty()
        }
        (Scope::GrokBuild, None) => grok::has_ours(text),
        (Scope::Copilot, Some(c)) => {
            copilot::merge(text, c).is_ok_and(|t| t == text) && !text.trim().is_empty()
        }
        (Scope::Copilot, None) => copilot::has_ours(text),
        (_, Some(c)) => installed(text, c),
        (_, None) => false,
    }
}

/// Grok Build's `hooks.json` (docs.grok.com `agents-window/hooks`):
/// `{"version": 1, "hooks": {"<event>": [{"command", "matcher", "timeout",
/// "failClosed"}]}}`. Entries are recognised by their command (no marker
/// key: the schema is Grok Build's, and an unknown key could be refused).
mod grok {
    use serde_json::{Value, json};

    use super::{TIMEOUT_S, load_strict, render};

    /// `preToolUse` decides every tool; `beforeMCPExecution` decides MCP
    /// tools with the server's name (OI-70 D2).
    pub(super) const EVENTS: [&str; 2] = ["preToolUse", "beforeMCPExecution"];

    pub(super) fn entry(command: &str) -> Value {
        json!({
            "command": command,
            "matcher": "*",
            "timeout": TIMEOUT_S,
            "failClosed": true,
        })
    }

    fn is_ours(h: &Value, command: &str) -> bool {
        h.get("command").and_then(Value::as_str).is_some_and(|c| {
            c == command || (c.contains("clampd") && c.ends_with(" hook grok-build"))
        })
    }

    pub(super) fn has_ours(text: &str) -> bool {
        let Ok(m) = load_strict(text) else {
            return false;
        };
        EVENTS.iter().all(|e| {
            m.get("hooks")
                .and_then(|h| h.get(*e))
                .and_then(Value::as_array)
                .is_some_and(|l| l.iter().any(|h| is_ours(h, "")))
        })
    }

    pub(super) fn merge(text: &str, command: &str) -> Result<String, String> {
        let mut m = load_strict(text)?;
        match m.get("version") {
            None => {
                m.insert("version".into(), json!(1));
            }
            Some(v) if v == &json!(1) => {}
            Some(v) => {
                return Err(format!(
                    "hooks.json has version {v}; Clampd writes version 1"
                ));
            }
        }
        let hooks = m.entry("hooks").or_insert_with(|| json!({}));
        let Value::Object(hooks) = hooks else {
            return Err("`hooks` is not an object; fix hooks.json first".into());
        };
        let mut changed = false;
        for e in EVENTS {
            let list = hooks.entry(e).or_insert_with(|| json!([]));
            let Value::Array(list) = list else {
                return Err(format!("`hooks.{e}` is not a list; fix hooks.json first"));
            };
            if list.iter().any(|h| h == &entry(command)) {
                continue;
            }
            // An outdated entry of ours (another path or timeout) is replaced.
            list.retain(|h| !is_ours(h, command));
            list.push(entry(command));
            changed = true;
        }
        if changed {
            Ok(render(&m))
        } else {
            Ok(text.to_owned())
        }
    }

    pub(super) fn remove(text: &str, command: &str) -> Result<String, String> {
        let mut m = load_strict(text)?;
        let Some(Value::Object(hooks)) = m.get_mut("hooks") else {
            return Ok(text.to_owned());
        };
        let mut changed = false;
        for e in EVENTS {
            if let Some(Value::Array(list)) = hooks.get_mut(e) {
                let before = list.len();
                list.retain(|h| !is_ours(h, command));
                changed |= list.len() != before;
                if list.is_empty() {
                    hooks.remove(e);
                }
            }
        }
        if !changed {
            return Ok(text.to_owned());
        }
        if hooks.is_empty() {
            m.remove("hooks");
            if m.len() == 1 && m.get("version") == Some(&json!(1)) {
                m.remove("version");
            }
        }
        Ok(render(&m))
    }
}

/// Copilot's hook file (GitHub's Copilot CLI hooks reference; spike S10):
/// `{"version": 1, "hooks": {"<event>": [{"type": "command", "bash",
/// "timeoutSec"}]}}`. The file is Clampd's own, but it is merged like any
/// other, so an entry a user added to it is kept. No matcher: every tool.
mod copilot {
    use serde_json::{Value, json};

    use super::{load_strict, render};

    /// Before a tool runs, after it, and the model's copy of a prompt.
    pub(super) const EVENTS: [&str; 3] = ["preToolUse", "postToolUse", "userPromptTransformed"];
    /// A timeout lets the call run (reference), so the longest sensible
    /// limit; the hook answers in about 21 ms and gives up at 5 s.
    pub(super) const TIMEOUT_S: u64 = 30;

    pub(super) fn entry(command: &str) -> Value {
        json!({ "type": "command", "bash": command, "timeoutSec": TIMEOUT_S })
    }

    fn is_ours(h: &Value, command: &str) -> bool {
        h.get("bash")
            .and_then(Value::as_str)
            .is_some_and(|c| c == command || (c.contains("clampd") && c.ends_with(" hook copilot")))
    }

    pub(super) fn has_ours(text: &str) -> bool {
        let Ok(m) = load_strict(text) else {
            return false;
        };
        m.get("hooks")
            .and_then(|h| h.get("preToolUse"))
            .and_then(Value::as_array)
            .is_some_and(|l| l.iter().any(|h| is_ours(h, "")))
    }

    pub(super) fn merge(text: &str, command: &str) -> Result<String, String> {
        let mut m = load_strict(text)?;
        match m.get("version") {
            None => {
                m.insert("version".into(), json!(1));
            }
            Some(v) if v == &json!(1) => {}
            Some(v) => {
                return Err(format!(
                    "the Copilot hook file has version {v}; Clampd writes version 1"
                ));
            }
        }
        let hooks = m.entry("hooks").or_insert_with(|| json!({}));
        let Value::Object(hooks) = hooks else {
            return Err("`hooks` is not an object; fix the Copilot hook file first".into());
        };
        let mut changed = false;
        for e in EVENTS {
            let list = hooks.entry(e).or_insert_with(|| json!([]));
            let Value::Array(list) = list else {
                return Err(format!(
                    "`hooks.{e}` is not a list; fix the Copilot hook file first"
                ));
            };
            if list.iter().any(|h| h == &entry(command)) {
                continue;
            }
            list.retain(|h| !is_ours(h, command));
            list.push(entry(command));
            changed = true;
        }
        if changed {
            Ok(render(&m))
        } else {
            Ok(text.to_owned())
        }
    }

    pub(super) fn remove(text: &str, command: &str) -> Result<String, String> {
        let mut m = load_strict(text)?;
        let Some(Value::Object(hooks)) = m.get_mut("hooks") else {
            return Ok(text.to_owned());
        };
        let mut changed = false;
        for e in EVENTS {
            if let Some(Value::Array(list)) = hooks.get_mut(e) {
                let before = list.len();
                list.retain(|h| !is_ours(h, command));
                changed |= list.len() != before;
                if list.is_empty() {
                    hooks.remove(e);
                }
            }
        }
        if !changed {
            return Ok(text.to_owned());
        }
        if hooks.is_empty() {
            m.remove("hooks");
            if m.len() == 1 && m.get("version") == Some(&json!(1)) {
                m.remove("version");
            }
        }
        Ok(render(&m))
    }
}

/// The hook command for the stable link (quoted when it has spaces).
#[must_use]
pub fn command(link: &Path) -> String {
    let p = link.display().to_string();
    if p.contains(|c: char| c.is_whitespace() || c == '"' || c == '\'') {
        format!("'{}' hook claude-code", p.replace('\'', "'\\''"))
    } else {
        format!("{p} hook claude-code")
    }
}

/// The Claude Code events Clampd installs, and whether a failed hook
/// blocks (doc 10 §9, doc 12 §6). A call is blocked when Clampd cannot
/// decide it; a tool's output and the user's prompt pass, because the
/// tool has already run and a broken hook must not lock the user out.
pub const CLAUDE_EVENTS: [(&str, bool); 3] = [
    ("PreToolUse", true),
    ("PostToolUse", false),
    ("UserPromptSubmit", false),
];

/// The events `ci init` installs besides [`CLAUDE_EVENTS`] (never a
/// laptop's): a session's start decides nothing, and in CI records that the
/// agent started (doc 16 N5), before any project hook or MCP server runs.
/// Not part of [`intact`]: a settings file without it is as installed.
pub const CI_EVENTS: [(&str, bool); 1] = [("SessionStart", false)];

fn entry(command: &str, fail_closed: bool) -> Value {
    let mut e = json!({
        "type": "command",
        "command": command,
        "timeout": TIMEOUT_S,
        MARKER_KEY: MARKER,
    });
    if fail_closed && let Some(o) = e.as_object_mut() {
        o.insert("onFailure".into(), json!("block"));
    }
    e
}

/// A settings group for an event: prompt and session events take no
/// matcher.
fn group(event: &str, command: &str, fail_closed: bool) -> Value {
    if event == "UserPromptSubmit" || event == "SessionStart" {
        json!({ "hooks": [entry(command, fail_closed)] })
    } else {
        json!({ "matcher": "*", "hooks": [entry(command, fail_closed)] })
    }
}

fn is_ours(hook: &Value, command: &str) -> bool {
    hook.get(MARKER_KEY).and_then(Value::as_str) == Some(MARKER)
        || hook.get("command").and_then(Value::as_str) == Some(command)
}

/// Parse settings strictly: an empty or missing file is `{}`; anything
/// else must be a JSON object.
///
/// # Errors
/// Invalid JSON, or not an object: the file is never overwritten.
pub fn load_strict(text: &str) -> Result<Map<String, Value>, String> {
    if text.trim().is_empty() {
        return Ok(Map::new());
    }
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err("the settings file is not a JSON object".into()),
        Err(e) => Err(format!(
            "the settings file has invalid JSON at line {}, column {}: {e}. Fix it first; Clampd never overwrites a file it cannot read",
            e.line(),
            e.column()
        )),
    }
}

fn render(m: &Map<String, Value>) -> String {
    let mut s = serde_json::to_string_pretty(m).unwrap_or_else(|_| "{}".into());
    s.push('\n');
    s
}

/// `text` with Clampd's entries for every event in [`CLAUDE_EVENTS`].
/// Unchanged text (byte for byte) when they are all already there.
///
/// # Errors
/// The text cannot be read as settings, or `hooks` has an unexpected shape.
pub fn merge(text: &str, command: &str) -> Result<String, String> {
    merge_events(text, command, &CLAUDE_EVENTS)
}

/// [`merge`] with the [`CI_EVENTS`] too: the settings `ci init` writes.
///
/// # Errors
/// As [`merge`].
pub fn merge_ci(text: &str, command: &str) -> Result<String, String> {
    let events: Vec<(&str, bool)> = CLAUDE_EVENTS.iter().chain(&CI_EVENTS).copied().collect();
    merge_events(text, command, &events)
}

fn merge_events(text: &str, command: &str, events: &[(&str, bool)]) -> Result<String, String> {
    let mut m = load_strict(text)?;
    let hooks = m.entry("hooks").or_insert_with(|| json!({}));
    let Value::Object(hooks) = hooks else {
        return Err("`hooks` is not an object; fix the settings file first".into());
    };
    let mut changed = false;
    for &(event, fail_closed) in events {
        let list = hooks.entry(event).or_insert_with(|| json!([]));
        let Value::Array(groups) = list else {
            return Err(format!(
                "`hooks.{event}` is not a list; fix the settings file first"
            ));
        };
        let want = group(event, command, fail_closed);
        if groups.iter().any(|g| g == &want) {
            continue;
        }
        // An outdated entry of ours (another path, timeout or version) is replaced.
        strip(groups, command);
        groups.push(want);
        changed = true;
    }
    if changed {
        Ok(render(&m))
    } else {
        Ok(text.to_owned())
    }
}

/// Remove our hooks from an event's groups; drop groups we emptied.
fn strip(groups: &mut Vec<Value>, command: &str) -> bool {
    let mut changed = false;
    groups.retain_mut(|g| {
        let Some(hs) = g.get_mut("hooks").and_then(Value::as_array_mut) else {
            return true;
        };
        let before = hs.len();
        hs.retain(|h| !is_ours(h, command));
        if hs.len() == before {
            return true;
        }
        changed = true;
        !hs.is_empty()
    });
    changed
}

/// `text` without Clampd's entries. Containers Clampd's entry left empty
/// are removed, so a file that only had Clampd becomes `{}`.
///
/// # Errors
/// The text cannot be read as settings.
pub fn remove(text: &str, command: &str) -> Result<String, String> {
    let mut m = load_strict(text)?;
    let Some(Value::Object(hooks)) = m.get_mut("hooks") else {
        return Ok(text.to_owned());
    };
    let mut changed = false;
    for (event, _) in CLAUDE_EVENTS.iter().chain(&CI_EVENTS) {
        let Some(Value::Array(groups)) = hooks.get_mut(*event) else {
            continue;
        };
        if strip(groups, command) {
            changed = true;
            if groups.is_empty() {
                hooks.remove(*event);
            }
        }
    }
    if !changed {
        return Ok(text.to_owned());
    }
    if hooks.is_empty() {
        m.remove("hooks");
    }
    Ok(render(&m))
}

/// Whether the settings text has our entry, exactly as installed.
#[must_use]
pub fn installed(text: &str, command: &str) -> bool {
    merge(text, command).is_ok_and(|t| t == text) && !text.trim().is_empty()
}

/// Whether every event still has our entry, with the marker key the only
/// thing allowed to be missing (OI-124): Claude Code drops keys it does not
/// know when it rewrites its settings (saving another setting), and that
/// must not read as the entry being removed. The command, the timeout,
/// `onFailure` and the matcher must all be as installed.
#[must_use]
pub fn intact(text: &str, command: &str) -> bool {
    fn unmarked(mut g: Value) -> Value {
        if let Some(hs) = g.get_mut("hooks").and_then(Value::as_array_mut) {
            for h in hs {
                if let Some(o) = h.as_object_mut() {
                    o.remove(MARKER_KEY);
                }
            }
        }
        g
    }
    let Ok(m) = load_strict(text) else {
        return false;
    };
    let Some(Value::Object(hooks)) = m.get("hooks") else {
        return false;
    };
    CLAUDE_EVENTS.iter().all(|(event, fail_closed)| {
        let want = unmarked(group(event, command, *fail_closed));
        hooks
            .get(*event)
            .and_then(Value::as_array)
            .is_some_and(|gs| gs.iter().any(|g| unmarked(g.clone()) == want))
    })
}

/// [`intact`] in the scope's file format: Grok Build and Copilot entries
/// carry no marker, so there it is [`installed_in`].
#[must_use]
pub fn intact_in(scope: Scope, text: &str, command: &str) -> bool {
    match scope {
        Scope::GrokBuild | Scope::Copilot => installed_in(scope, text, Some(command)),
        _ => intact(text, command),
    }
}

/// `sha256` of bytes, hex.
#[must_use]
pub fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// `sha256` of a file's contents, hex, read in pieces, and its size; `None`
/// when it is over `max` bytes.
///
/// # Errors
/// It cannot be opened or read.
pub fn hash_file(path: &Path, max: u64) -> std::io::Result<Option<(String, u64)>> {
    use std::io::Read as _;
    let mut f = fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(Some((hex::encode(h.finalize()), size)));
        }
        size += n as u64;
        if size > max {
            return Ok(None);
        }
        h.update(&buf[..n]);
    }
}

/// What `~/.clampd/install.json` records per settings file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Installed {
    /// `claude-code`.
    pub client: String,
    /// Which file.
    pub scope: Scope,
    /// Its path.
    pub path: PathBuf,
    /// The command written.
    pub command: String,
    /// The original bytes' backup; `None` when the file did not exist.
    pub backup: Option<PathBuf>,
    /// `sha256` of the file right after install.
    pub post_hash: String,
    /// When, in Unix milliseconds.
    pub at: i64,
}

/// `~/.clampd/install.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// One entry per settings file; the latest install of a path wins.
    pub targets: Vec<Installed>,
}

impl Record {
    /// Read it; missing is empty.
    ///
    /// # Errors
    /// It exists but cannot be read.
    pub fn load(state_dir: &Path) -> Result<Self, String> {
        let p = state_dir.join("install.json");
        match fs::read_to_string(&p) {
            Ok(t) => serde_json::from_str(&t).map_err(|e| format!("{}: {e}", p.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", p.display())),
        }
    }

    /// Write it.
    ///
    /// # Errors
    /// The file cannot be written.
    pub fn save(&self, state_dir: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        write_atomic(&state_dir.join("install.json"), text.as_bytes())
    }

    /// Replace the entry for `t.path`.
    pub fn put(&mut self, t: Installed) {
        self.targets.retain(|x| x.path != t.path);
        self.targets.push(t);
    }
}

/// Write through a temporary file, `fsync`, rename, then `fsync` the
/// directory, so a crash leaves either the old or the new file.
///
/// # Errors
/// Any step fails.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = path.parent().ok_or("no parent directory")?;
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let tmp = dir.join(format!(
        ".{}.clampd-tmp",
        path.file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default()
    ));
    let res = (|| {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        // Keep the original file's permissions.
        if let Ok(meta) = fs::metadata(path) {
            fs::set_permissions(&tmp, meta.permissions())?;
        }
        fs::rename(&tmp, path)?;
        fs::File::open(dir)?.sync_all()
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res.map_err(|e| format!("{}: {e}", path.display()))
}

/// Parse `claude --version` output (`2.1.352 (Claude Code)`).
#[must_use]
pub fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let v = text.split_whitespace().next()?;
    let mut parts = v.split('.').map(|p| p.parse::<u32>().ok());
    Some((parts.next()??, parts.next()??, parts.next()??))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROK: &str = "/home/dev/.clampd/bin/clampd hook grok-build";

    /// Grok Build: both events, fail closed, idempotent, others' hooks kept,
    /// and removal gives back the file without Clampd.
    #[test]
    fn grok_build_install_and_remove() {
        let mine = r#"{"version": 1, "hooks": {"preToolUse": [{"command": "./audit.sh"}], "stop": [{"command": "./s.sh"}]}}"#;
        let out = merge_in(Scope::GrokBuild, mine, GROK).unwrap();
        let s = v(&out);
        for e in grok::EVENTS {
            let ours = s["hooks"][e]
                .as_array()
                .unwrap()
                .iter()
                .find(|h| h["command"] == GROK)
                .unwrap();
            assert_eq!(ours["failClosed"], true);
            assert_eq!(ours["matcher"], "*");
        }
        assert_eq!(s["hooks"]["preToolUse"][0]["command"], "./audit.sh");
        assert_eq!(
            merge_in(Scope::GrokBuild, &out, GROK).unwrap(),
            out,
            "idempotent"
        );
        assert!(installed_in(Scope::GrokBuild, &out, Some(GROK)));
        assert!(installed_in(Scope::GrokBuild, &out, None));
        assert!(!installed_in(Scope::GrokBuild, mine, None));
        let back = v(&remove_in(Scope::GrokBuild, &out, GROK).unwrap());
        assert_eq!(back, v(mine));
        // A new file gets version 1; removing leaves nothing of ours.
        let fresh = merge_in(Scope::GrokBuild, "", GROK).unwrap();
        assert_eq!(v(&fresh)["version"], 1);
        assert_eq!(
            v(&remove_in(Scope::GrokBuild, &fresh, GROK).unwrap()),
            json!({})
        );
        // An unknown schema version is refused, never rewritten.
        assert!(merge_in(Scope::GrokBuild, r#"{"version": 2}"#, GROK).is_err());
        assert_eq!(
            command_for(Scope::GrokBuild, Path::new("/home/dev/.clampd/bin/clampd")),
            GROK
        );
    }

    const COPILOT: &str = "/home/dev/.clampd/bin/clampd hook copilot";

    #[test]
    fn copilot_install_and_remove() {
        let mine = r#"{"version": 1, "hooks": {"preToolUse": [{"type": "command", "bash": "./audit.sh"}], "sessionEnd": [{"bash": "./s.sh"}]}}"#;
        let out = merge_in(Scope::Copilot, mine, COPILOT).unwrap();
        let s = v(&out);
        for e in copilot::EVENTS {
            let ours = s["hooks"][e]
                .as_array()
                .unwrap()
                .iter()
                .find(|h| h["bash"] == COPILOT)
                .unwrap();
            assert_eq!(ours["type"], "command");
            assert_eq!(ours["timeoutSec"], 30);
            assert!(ours.get("matcher").is_none(), "every tool");
        }
        assert_eq!(s["hooks"]["preToolUse"][0]["bash"], "./audit.sh");
        assert_eq!(
            merge_in(Scope::Copilot, &out, COPILOT).unwrap(),
            out,
            "idempotent"
        );
        assert!(installed_in(Scope::Copilot, &out, Some(COPILOT)));
        assert!(installed_in(Scope::Copilot, &out, None));
        assert!(!installed_in(Scope::Copilot, mine, None));
        assert_eq!(
            v(&remove_in(Scope::Copilot, &out, COPILOT).unwrap()),
            v(mine)
        );
        let fresh = merge_in(Scope::Copilot, "", COPILOT).unwrap();
        assert_eq!(v(&fresh)["version"], 1);
        assert_eq!(
            v(&remove_in(Scope::Copilot, &fresh, COPILOT).unwrap()),
            json!({})
        );
        assert!(merge_in(Scope::Copilot, r#"{"version": 2}"#, COPILOT).is_err());
        assert_eq!(
            command_for(Scope::Copilot, Path::new("/home/dev/.clampd/bin/clampd")),
            COPILOT
        );
        assert_eq!(
            copilot_hooks_path(Path::new("/home/dev"), None),
            Path::new("/home/dev/.copilot/hooks/clampd.json")
        );
        assert_eq!(
            copilot_hooks_path(Path::new("/home/dev"), Some(Path::new("/c"))),
            Path::new("/c/hooks/clampd.json")
        );
    }

    const CMD: &str = "/home/dev/.clampd/bin/clampd hook claude-code";

    fn v(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    /// Old `hook_install_creates_settings`: an empty file gets the entry
    /// (PreToolUse only now: PostToolUse is OI-54).
    #[test]
    fn install_creates_settings() {
        let out = merge("", CMD).unwrap();
        let s = v(&out);
        assert_eq!(s["hooks"]["PreToolUse"][0]["matcher"], "*");
        let h = &s["hooks"]["PreToolUse"][0]["hooks"][0];
        assert_eq!(h["command"], CMD);
        assert_eq!(h["timeout"], 10);
        assert_eq!(h["onFailure"], "block");
        assert_eq!(h[MARKER_KEY], MARKER);
        // Output and prompt hooks mask secrets (doc 12 §6); a failure there
        // passes, so they have no onFailure.
        let post = &s["hooks"]["PostToolUse"][0];
        assert_eq!(post["matcher"], "*");
        assert_eq!(post["hooks"][0]["command"], CMD);
        assert!(post["hooks"][0].get("onFailure").is_none());
        let prompt = &s["hooks"]["UserPromptSubmit"][0];
        assert!(prompt.get("matcher").is_none());
        assert_eq!(prompt["hooks"][0]["command"], CMD);
        assert!(prompt["hooks"][0].get("onFailure").is_none());
        // Installing again changes nothing, byte for byte.
        assert_eq!(merge(&out, CMD).unwrap(), out);
    }

    #[test]
    fn an_install_without_the_output_hooks_is_upgraded() {
        // A 0.2 install: PreToolUse only.
        let old = r#"{"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "/home/dev/.clampd/bin/clampd hook claude-code", "timeout": 10, "onFailure": "block", "clampd": "managed-entry-v1"}]}]}}"#;
        assert!(!installed(old, CMD));
        let new = merge(old, CMD).unwrap();
        let s = v(&new);
        assert_eq!(s["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
        assert_eq!(s["hooks"]["PostToolUse"].as_array().unwrap().len(), 1);
        assert_eq!(s["hooks"]["UserPromptSubmit"].as_array().unwrap().len(), 1);
        assert!(installed(&new, CMD));
    }

    /// Old `hook_install_is_idempotent` (I12.2): byte for byte.
    #[test]
    fn install_is_idempotent() {
        let once = merge("", CMD).unwrap();
        assert_eq!(merge(&once, CMD).unwrap(), once);
        assert!(installed(&once, CMD));
    }

    /// Old `hook_install_preserves_existing_settings`, plus key order and
    /// unknown keys.
    #[test]
    fn install_preserves_existing_settings() {
        let before = r#"{
  "model": "opus",
  "existingKey": "must-survive",
  "hooks": {
    "PreToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": "other-tool"}]}],
    "Stop": [{"hooks": [{"type": "command", "command": "notify"}]}]
  },
  "permissions": {"allow": ["Bash(ls:*)"]}
}"#;
        let out = merge(before, CMD).unwrap();
        let s = v(&out);
        assert_eq!(s["existingKey"], "must-survive");
        assert_eq!(s["hooks"]["PreToolUse"].as_array().unwrap().len(), 2);
        assert_eq!(
            s["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
            "other-tool"
        );
        assert_eq!(s["hooks"]["Stop"][0]["hooks"][0]["command"], "notify");
        let keys: Vec<&String> = s.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["model", "existingKey", "hooks", "permissions"]);
    }

    /// Old `hook_uninstall_removes_hooks`, and I12.3: what Clampd added is
    /// gone, everything else stays.
    #[test]
    fn uninstall_removes_only_ours() {
        let out = merge("", CMD).unwrap();
        assert_eq!(v(&remove(&out, CMD).unwrap()), json!({}));
        let other = r#"{"hooks": {"PreToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": "other-tool"}]}]}}"#;
        let both = merge(other, CMD).unwrap();
        assert_eq!(v(&remove(&both, CMD).unwrap()), v(other));
        // Without the marker (a client rewrote the file), by command.
        let mut u = v(&both);
        u["hooks"]["PreToolUse"][1]["hooks"][0]
            .as_object_mut()
            .unwrap()
            .remove(MARKER_KEY);
        for event in ["PostToolUse", "UserPromptSubmit"] {
            u["hooks"][event][0]["hooks"][0]
                .as_object_mut()
                .unwrap()
                .remove(MARKER_KEY);
        }
        let unmarked = serde_json::to_string_pretty(&u).unwrap();
        assert!(!unmarked.contains(MARKER), "{unmarked}");
        assert_eq!(v(&remove(&unmarked, CMD).unwrap()), v(other));
        // Nothing of ours: unchanged bytes.
        assert_eq!(remove(other, CMD).unwrap(), other);
    }

    /// A laptop's settings have no `SessionStart` entry: a 0.3.21 install
    /// is still as installed. `ci init`'s have it, and are intact too.
    #[test]
    fn session_start_is_cis_only() {
        let laptop = merge("", CMD).unwrap();
        assert!(v(&laptop)["hooks"].get("SessionStart").is_none());
        assert!(installed(&laptop, CMD) && intact(&laptop, CMD));
        let ci = merge_ci("", CMD).unwrap();
        assert!(v(&ci)["hooks"]["SessionStart"][0].get("matcher").is_none());
        assert!(intact(&ci, CMD));
        assert_eq!(merge_ci(&ci, CMD).unwrap(), ci);
        assert_eq!(v(&remove(&ci, CMD).unwrap()), json!({}));
    }

    /// OI-124: a client that rewrites its settings drops the marker; the
    /// entry is still intact. Anything else changed is not.
    #[test]
    fn a_dropped_marker_is_intact_and_nothing_else_is() {
        let other = r#"{"hooks": {"PreToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": "other-tool"}]}]}, "theme": "dark"}"#;
        let ours = merge(other, CMD).unwrap();
        assert!(installed(&ours, CMD) && intact(&ours, CMD));
        let strip = |f: &dyn Fn(&mut Map<String, Value>)| {
            let mut u = v(&ours);
            for (event, _) in CLAUDE_EVENTS {
                for g in u["hooks"][event].as_array_mut().unwrap() {
                    for h in g["hooks"].as_array_mut().unwrap() {
                        if h["command"] == CMD {
                            f(h.as_object_mut().unwrap());
                        }
                    }
                }
            }
            u["skipWorkflowUsageWarning"] = json!(true);
            serde_json::to_string_pretty(&u).unwrap()
        };
        let unmarked = strip(&|h| {
            h.remove(MARKER_KEY);
        });
        assert!(!installed(&unmarked, CMD), "not exactly as installed");
        assert!(intact(&unmarked, CMD), "{unmarked}");
        assert!(intact_in(Scope::User, &unmarked, CMD));
        // Install puts the marker back.
        assert!(installed(&merge(&unmarked, CMD).unwrap(), CMD));
        type Change = fn(&mut Map<String, Value>);
        let changes: [(&str, Change); 3] = [
            ("onFailure dropped", |h| {
                h.remove(MARKER_KEY);
                h.remove("onFailure");
            }),
            ("another command", |h| {
                h.insert("command".into(), json!("/bin/true"));
            }),
            ("another timeout", |h| {
                h.remove(MARKER_KEY);
                h.insert("timeout".into(), json!(1));
            }),
        ];
        for (what, f) in changes {
            assert!(!intact(&strip(&f), CMD), "{what}");
        }
        // An event gone, or the file emptied.
        let mut u = v(&unmarked);
        u["hooks"].as_object_mut().unwrap().remove("PreToolUse");
        assert!(!intact(&serde_json::to_string(&u).unwrap(), CMD));
        assert!(!intact("", CMD) && !intact("{}", CMD) && !intact("{oops", CMD));
    }

    /// CODE-REVIEW §3 bug 9: unreadable settings are refused, never replaced.
    #[test]
    fn invalid_settings_are_refused() {
        for bad in [
            "{\"hooks\": ",
            "[1, 2]",
            "{\"hooks\": []}",
            "{\"hooks\": {\"PreToolUse\": {}}}",
        ] {
            assert!(merge(bad, CMD).is_err(), "{bad}");
        }
        let e = merge("{\n  \"a\": 1,\n  oops\n}", CMD).unwrap_err();
        assert!(e.contains("line 3"), "{e}");
    }

    #[test]
    fn an_outdated_entry_is_replaced_not_duplicated() {
        let old = merge("", "/old/path/clampd hook claude-code").unwrap();
        let out = merge(&old, CMD).unwrap();
        let s = v(&out);
        assert_eq!(
            s["hooks"]["PreToolUse"].as_array().unwrap().len(),
            1,
            "{out}"
        );
        assert_eq!(s["hooks"]["PreToolUse"][0]["hooks"][0]["command"], CMD);
    }

    #[test]
    fn commands_with_spaces_are_quoted() {
        assert_eq!(
            command(Path::new("/Users/a b/.clampd/bin/clampd")),
            "'/Users/a b/.clampd/bin/clampd' hook claude-code"
        );
        assert_eq!(
            command(Path::new("/x/clampd")),
            "/x/clampd hook claude-code"
        );
    }

    #[test]
    fn versions() {
        assert_eq!(parse_version("2.1.352 (Claude Code)\n"), Some((2, 1, 352)));
        assert_eq!(parse_version("nonsense"), None);
        assert!(parse_version("2.1.294 (Claude Code)").unwrap() < MIN_CLAUDE_CODE);
    }

    #[test]
    fn atomic_writes_keep_permissions() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        fs::write(&p, "{}").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        write_atomic(&p, b"{\"a\": 1}").unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), "{\"a\": 1}");
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::read_dir(dir.path()).unwrap().count(),
            1,
            "no temp file left"
        );
    }
}
