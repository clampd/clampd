//! The scripts a call runs (doc 22 §5.2).
//!
//! Before a call: the engine's extractors find the script files a command
//! runs (`shell.script[*]`). Each one is read, with limits, and passed to
//! the engine as a text field (`script.shell:<path>` or `script.code:<path>`)
//! with its state (`script.state`). Shell scripts are searched for the
//! scripts they run in turn, 3 files deep and 8 files in all.
//!
//! After a call: the files a tool wrote are hashed, so a script the agent
//! wrote and then runs is known (`written_then_run`), and one changed since
//! (`modified_after_check`).
//!
//! The files a command sends (`shell.upload_file`, doc 23 §18) are read
//! the same way, 8 at most, and passed as `upload.file:<path>`: a `text`
//! fact, so the PII detectors and `clampd.secret.value` search what
//! `curl -F f=@notes.txt` sends. A missing one is skipped.
//!
//! Evidence records each file's path, hash and state, never its text.

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use clampd_contracts::primitives::Sha256Digest;
use clampd_engine::decide::Engine;
use clampd_engine::extract::{
    self, Binding, Context, ExtractLimits, ExtractSpec, Fact, FactValue, Parser,
};
use clampd_local::Store;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::protocol::{Client, HookCall, ToolOutput};
use crate::run::Env;
use crate::workspace;

/// One file (doc 22 §6).
pub const MAX_FILE: u64 = 64 * 1024;
/// Files read for one call.
pub const MAX_FILES: usize = 8;
/// Nesting: the call's scripts are depth 1.
pub const MAX_DEPTH: usize = 3;
/// A NUL in the first 8 KB: binary.
const BINARY_PROBE: usize = 8 * 1024;
/// Symlinks sent for delete targets and roots (doc 26 V9).
pub const MAX_LINKS: usize = 32;

/// One file a call runs or sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    /// Absolute path, resolved lexically (or as written, when unresolved).
    pub path: String,
    /// SHA-256 of the bytes read; `None` when unread.
    pub sha256: Option<Sha256Digest>,
    /// A script: `written_then_run`, `modified_after_check`,
    /// `unknown_origin` or `unread:<why>`. A file sent: `sent` or
    /// `unread:<why>`.
    pub state: String,
}

/// What the hook adds to a call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Collected {
    /// Text fields for the engine.
    pub fields: Vec<(String, String)>,
    /// The scripts the call runs: for the approval key and evidence.
    pub scripts: Vec<Script>,
    /// The files the call sends: for the approval key and evidence.
    pub uploads: Vec<Script>,
}

impl Collected {
    fn unread(&mut self, path: &str, why: &str) {
        let state = format!("unread:{why}");
        self.fields.push(("script.state".into(), state.clone()));
        self.scripts.push(Script {
            path: path.to_owned(),
            sha256: None,
            state,
        });
    }

    /// The symlinks on the paths of these delete targets and of the roots,
    /// as `fs.link:` fields (doc 26 V9): the engine decides a delete on
    /// where its target really is. A link owned by root (macOS `/tmp`,
    /// `/var`, `/etc`) is the system's, not one an agent made, and is left
    /// out, so those paths keep the names the rules know.
    fn links(&mut self, targets: &[String], place: &Place) {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let roots = place.root.iter().chain(place.extra.iter());
        for t in targets.iter().chain(roots) {
            if !t.starts_with('/') || t.contains(['$', '`']) {
                continue;
            }
            let mut prefix = PathBuf::from("/");
            for part in Path::new(t).components().skip(1) {
                prefix.push(part);
                let Ok(meta) = fs::symlink_metadata(&prefix) else {
                    break;
                };
                if !meta.file_type().is_symlink() || system_owned(&meta) {
                    continue;
                }
                let link = prefix.display().to_string();
                if seen.len() >= MAX_LINKS || !seen.insert(link.clone()) {
                    continue;
                }
                if let Ok(real) = fs::canonicalize(&prefix) {
                    self.fields.push((
                        format!("{}{link}", extract::FS_LINK),
                        real.display().to_string(),
                    ));
                }
            }
        }
    }

    /// The files a command sends (doc 23 §18): read as scripts are, but a
    /// missing one is skipped (the command fails on it, or a `cd` went
    /// elsewhere) and none sets `script.state`.
    fn uploads(&mut self, facts: &extract::Facts, place: &Place, ci: bool) {
        let mut seen = BTreeSet::new();
        for word in strs(facts, Fact::ShellUploadFile) {
            let Some(path) = resolve(&word, place.cwd.as_deref(), &place.home) else {
                continue;
            };
            if !seen.insert(path.clone()) {
                continue;
            }
            let read_now = self.uploads.iter().filter(|u| u.sha256.is_some()).count();
            let result = if read_now >= MAX_FILES {
                Err("budget")
            } else {
                read(&path, place, ci)
            };
            match result {
                Ok(bytes) => {
                    let sha = Sha256Digest(Sha256::digest(&bytes).into());
                    self.fields.push((
                        format!("{}{path}", extract::UPLOAD_FILE),
                        String::from_utf8_lossy(&bytes).into_owned(),
                    ));
                    self.uploads.push(Script {
                        path,
                        sha256: Some(sha),
                        state: "sent".into(),
                    });
                }
                Err("missing") => {}
                Err(why) => self.uploads.push(Script {
                    path,
                    sha256: None,
                    state: format!("unread:{why}"),
                }),
            }
        }
    }

    /// The approval key: the call binding when no script runs and no file
    /// is sent; otherwise it also covers each file's hash, so a changed
    /// file needs a new approval (doc 22 §5.2).
    #[must_use]
    pub fn approval_key(&self, binding: &Sha256Digest) -> Sha256Digest {
        if self.scripts.is_empty() && self.uploads.is_empty() {
            return *binding;
        }
        let mut parts: Vec<(&str, String)> = self
            .scripts
            .iter()
            .chain(&self.uploads)
            .map(|s| {
                let h = s.sha256.map_or_else(|| s.state.clone(), |h| h.to_string());
                (s.path.as_str(), h)
            })
            .collect();
        parts.sort();
        let mut h = Sha256::new();
        h.update(b"clampd.approval.scripts.v1");
        h.update(binding.0);
        for (p, d) in parts {
            h.update(p.len().to_be_bytes());
            h.update(p.as_bytes());
            h.update(d.len().to_be_bytes());
            h.update(d.as_bytes());
        }
        Sha256Digest(h.finalize().into())
    }

    /// For evidence: the scripts as `[{path, sha256, state}]`, never the
    /// text.
    #[must_use]
    pub fn evidence(&self) -> Value {
        Self::evidence_of(&self.scripts)
    }

    /// For evidence: the files sent, in the same form.
    #[must_use]
    pub fn upload_evidence(&self) -> Value {
        Self::evidence_of(&self.uploads)
    }

    fn evidence_of(list: &[Script]) -> Value {
        Value::Array(
            list.iter()
                .map(|s| {
                    json!({
                        "path": s.path,
                        "sha256": s.sha256.map(|h| h.to_string()),
                        "state": s.state,
                    })
                })
                .collect(),
        )
    }
}

/// Where a call runs, as the engine's extractors see it.
struct Place {
    cwd: Option<String>,
    home: String,
    root: Option<String>,
    extra: Vec<String>,
}

impl Place {
    fn of(cwd: Option<&str>, env: &Env) -> Self {
        let root = cwd
            .and_then(|c| workspace::boundary_root(Path::new(c), &env.home))
            .map(|r| r.display().to_string());
        Self {
            cwd: cwd.map(str::to_owned),
            home: env.home.display().to_string(),
            root,
            extra: env.tmp_roots.iter().take(8).cloned().collect(),
        }
    }

    /// The folders a script may be read from through a link (and in CI at
    /// all): the workspace (or the working folder) and the temporary roots.
    fn roots(&self) -> Vec<PathBuf> {
        self.root
            .iter()
            .chain(self.cwd.iter().filter(|_| self.root.is_none()))
            .chain(self.extra.iter())
            .map(|r| fs::canonicalize(r).unwrap_or_else(|_| PathBuf::from(r)))
            .collect()
    }

    fn inside(&self, p: &Path) -> bool {
        self.roots().iter().any(|r| p.starts_with(r))
    }
}

/// Read the scripts a call runs, and find the symlinks on the paths it and
/// they delete (doc 26 V9). Never fails: what cannot be read is recorded as
/// `unread:<why>`, for the rules to decide.
#[must_use]
pub fn collect(
    engine: &Engine,
    call: &HookCall,
    env: &Env,
    store: Option<&Store>,
    session: &str,
) -> Collected {
    let place = Place::of(call.cwd.as_deref(), env);
    let extra: Vec<&str> = place.extra.iter().map(String::as_str).collect();
    let ctx = Context {
        cwd: place.cwd.as_deref(),
        home: Some(&place.home),
        workspace: place.root.as_deref(),
        extra_roots: &extra,
        links: &[],
        control: &[],
    };
    let (_, facts) = engine
        .bundle()
        .extract_call(call.client.name(), &call.tool, &call.args, &ctx);
    // The variables each script is run with (OI-156), so a nested script
    // named through one (`bash "$DIR/x.sh"`) is found.
    let mut envs = extract::ScriptEnvs::default();
    envs.add(&facts);
    // (path, depth, read only if it exists: `shell.script_maybe`, OI-158)
    let mut queue: VecDeque<(String, usize, bool)> = strs(&facts, Fact::ShellScript)
        .into_iter()
        .map(|p| (p, 1, false))
        .chain(
            strs(&facts, Fact::ShellScriptMaybe)
                .into_iter()
                .map(|p| (p, 1, true)),
        )
        .collect();
    let mut out = Collected::default();
    out.uploads(&facts, &place, env.ci.is_some());
    let mut deletes = strs(&facts, Fact::ShellDeleteTarget);
    if queue.is_empty() {
        out.links(&deletes, &place);
        return out;
    }
    let mut seen = BTreeSet::new();
    let mut read_count = 0;
    while let Some((word, depth, maybe)) = queue.pop_front() {
        let Some(path) = resolve(&word, place.cwd.as_deref(), &place.home) else {
            out.unread(&word, "unresolved");
            continue;
        };
        if !seen.insert(path.clone()) {
            continue;
        }
        if read_count >= MAX_FILES {
            out.unread(&path, "budget");
            continue;
        }
        read_count += 1;
        let bytes = match read(&path, &place, env.ci.is_some()) {
            Ok(b) => b,
            // Where a `cd` that happened would not have gone: nothing runs.
            Err("missing") if maybe => {
                read_count -= 1;
                seen.remove(&path);
                continue;
            }
            Err(COMPILED) => {
                out.fields.push(("script.state".into(), COMPILED.into()));
                out.scripts.push(Script {
                    path,
                    sha256: None,
                    state: COMPILED.into(),
                });
                continue;
            }
            Err(why) => {
                out.unread(&path, why);
                continue;
            }
        };
        let sha = Sha256Digest(Sha256::digest(&bytes).into());
        let state = match store.map(|s| s.written(session, &path, env.now)) {
            Some(Ok(Some(h))) if h == sha => "written_then_run",
            Some(Ok(Some(_))) => "modified_after_check",
            _ => "unknown_origin",
        };
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let shell = is_shell(&path, &text);
        let prefix = if shell {
            extract::SCRIPT_SHELL
        } else {
            extract::SCRIPT_CODE
        };
        let mut nested: Vec<(String, bool)> = Vec::new();
        if shell {
            for e in envs.of(&path) {
                let f = extract::script_with_env(true, &path, &text, &ctx, &e);
                envs.add(&f);
                deletes.extend(strs(&f, Fact::ShellDeleteTarget));
                let found = strs(&f, Fact::ShellScript)
                    .into_iter()
                    .map(|n| (n, false))
                    .chain(
                        strs(&f, Fact::ShellScriptMaybe)
                            .into_iter()
                            .map(|n| (n, true)),
                    );
                for n in found {
                    if !nested.contains(&n) {
                        nested.push(n);
                    }
                }
            }
        }
        out.fields.push((format!("{prefix}{path}"), text));
        out.fields.push(("script.state".into(), state.into()));
        out.scripts.push(Script {
            path,
            sha256: Some(sha),
            state: state.into(),
        });
        for (n, maybe) in nested {
            if depth < MAX_DEPTH {
                queue.push_back((n, depth + 1, maybe));
            } else if !maybe {
                out.unread(&n, "depth");
            }
        }
    }
    if !out.scripts.is_empty() && env.ci.as_ref().is_some_and(|r| r.network) {
        out.fields.push(("ci.network".into(), "on".into()));
    }
    out.links(&deletes, &place);
    out
}

/// After a tool ran: record the files it wrote, as hashed now. Best
/// effort: a file that cannot be read is skipped (it is then
/// `unknown_origin` when run).
pub fn record_written(out: &ToolOutput, env: &Env, store: &Store) {
    let Some(spec) = write_spec(out.client, &out.tool) else {
        return;
    };
    let place = Place::of(out.cwd.as_deref(), env);
    let extra: Vec<&str> = place.extra.iter().map(String::as_str).collect();
    let ctx = Context {
        cwd: place.cwd.as_deref(),
        home: Some(&place.home),
        workspace: place.root.as_deref(),
        extra_roots: &extra,
        links: &[],
        control: &[],
    };
    let facts = extract::extract(&spec, &out.args, &ctx, &ExtractLimits::default());
    let session = format!("{}:{}", out.client.name(), out.session);
    for p in strs(&facts, Fact::FsPath).into_iter().take(MAX_FILES) {
        let Some(path) = resolve(&p, place.cwd.as_deref(), &place.home) else {
            continue;
        };
        let Ok(bytes) = read(&path, &place, false) else {
            continue;
        };
        let sha = Sha256Digest(Sha256::digest(&bytes).into());
        let _ = store.record_written(&session, &path, &sha, env.now);
    }
}

/// The tools that write files, and where their paths are.
fn write_spec(client: Client, tool: &str) -> Option<ExtractSpec> {
    let bind = |pointer: &str, parser: Parser| Binding {
        pointer: pointer.to_owned(),
        parser,
    };
    let bindings = match (client, tool) {
        (Client::ClaudeCode | Client::GrokBuild, "Write" | "Edit" | "MultiEdit") => {
            vec![bind("/file_path", Parser::Path)]
        }
        (Client::ClaudeCode, "NotebookEdit") => vec![bind("/notebook_path", Parser::Path)],
        (Client::Copilot, "apply_patch") => vec![bind("", Parser::Patch)],
        _ => return None,
    };
    Some(ExtractSpec { bindings })
}

fn strs(f: &extract::Facts, fact: Fact) -> Vec<String> {
    f.values(fact)
        .filter_map(|v| match v {
            FactValue::Str(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

/// An absolute path, lexically: `~` expanded, joined to the working folder,
/// `.` and `..` removed. `None` for an unresolved word (`?`, a variable).
fn resolve(word: &str, cwd: Option<&str>, home: &str) -> Option<String> {
    if word.is_empty() || word == "?" || word.contains(['$', '`']) {
        return None;
    }
    let expanded = match word.strip_prefix("~/") {
        Some(rest) => format!("{home}/{rest}"),
        None if word == "~" => home.to_owned(),
        None => word.to_owned(),
    };
    let joined = if expanded.starts_with('/') {
        PathBuf::from(expanded)
    } else {
        PathBuf::from(cwd?).join(expanded)
    };
    let mut out = PathBuf::from("/");
    for c in joined.components() {
        match c {
            Component::Normal(n) => out.push(n),
            Component::ParentDir => {
                out.pop();
            }
            _ => {}
        }
    }
    Some(out.display().to_string())
}

/// Why [`read`] did not read a compiled program: not an unread script.
const COMPILED: &str = "compiled";

/// An executable header: ELF, Mach-O (32/64-bit, both byte orders, and
/// universal), Windows PE, WebAssembly.
fn compiled(head: &[u8]) -> bool {
    matches!(
        head,
        [0x7f, b'E', b'L', b'F']
            | [0xfe, 0xed, 0xfa, 0xce | 0xcf]
            | [0xce | 0xcf, 0xfa, 0xed, 0xfe]
            | [0xca, 0xfe, 0xba, 0xbe]
            | [b'M', b'Z', ..]
            | [0x00, b'a', b's', b'm']
    )
}

/// Read one script: a regular file of at most 64 KB that is not binary.
/// Through a link, the target must be inside the workspace or a temporary
/// root; in CI (where the hook can run as root) the file must be too.
fn read(path: &str, place: &Place, ci: bool) -> Result<Vec<u8>, &'static str> {
    let p = Path::new(path);
    let meta = fs::symlink_metadata(p).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => "missing",
        _ => "unreadable",
    })?;
    let target = if meta.file_type().is_symlink() {
        let t = fs::canonicalize(p).map_err(|_| "missing")?;
        if !place.inside(&t) {
            return Err("outside");
        }
        t
    } else {
        if ci && !place.inside(&fs::canonicalize(p).map_err(|_| "missing")?) {
            return Err("outside");
        }
        p.to_path_buf()
    };
    let lmeta = fs::symlink_metadata(&target).map_err(|_| "unreadable")?;
    // Checked before opening: opening a FIFO would wait.
    if !lmeta.is_file() {
        return Err("unreadable");
    }
    let f = fs::File::open(&target).map_err(|_| "unreadable")?;
    let fmeta = f.metadata().map_err(|_| "unreadable")?;
    if !fmeta.is_file() || !same_file(&lmeta, &fmeta) {
        return Err("unreadable");
    }
    // A compiled program (`./target/release/app`) is no script: it is not
    // read, as in 0.3.9 (limits.md: compiled programs are not seen). Its
    // header is checked before its size: most are over the limit.
    let mut bytes = Vec::new();
    (&f).take(4)
        .read_to_end(&mut bytes)
        .map_err(|_| "unreadable")?;
    if compiled(&bytes) {
        return Err(COMPILED);
    }
    (&f).take(MAX_FILE + 1 - bytes.len() as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "unreadable")?;
    if bytes.len() as u64 > MAX_FILE {
        return Err("too_big");
    }
    if bytes.iter().take(BINARY_PROBE).any(|b| *b == 0) {
        return Err("binary");
    }
    Ok(bytes)
}

/// The file opened is the one checked (it was not swapped in between).
#[cfg(unix)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.len() == b.len()
}

/// Owned by root: a link the system made, not the agent.
#[cfg(unix)]
fn system_owned(m: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    m.uid() == 0
}

#[cfg(not(unix))]
fn system_owned(_: &fs::Metadata) -> bool {
    false
}

/// Shell or other code: a shell extension or shebang is shell; a known
/// other language is code; a file with neither is taken as shell (it is
/// run by a shell, as `bash ./configure` is).
fn is_shell(path: &str, text: &str) -> bool {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default();
    match ext {
        "sh" | "bash" | "zsh" | "ksh" | "dash" | "bats" => return true,
        "py" | "rb" | "js" | "mjs" | "cjs" | "ts" | "pl" | "php" | "lua" | "r" | "R" => {
            return false;
        }
        _ => {}
    }
    match text.lines().next().and_then(|l| l.strip_prefix("#!")) {
        Some(line) => line
            .split(|c: char| c == '/' || c.is_whitespace())
            .any(|w| matches!(w, "sh" | "bash" | "zsh" | "ksh" | "dash")),
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_resolve_lexically() {
        let r = |w: &str| resolve(w, Some("/w/p"), "/home/dev");
        assert_eq!(r("build.sh").as_deref(), Some("/w/p/build.sh"));
        assert_eq!(r("./a/../b.sh").as_deref(), Some("/w/p/b.sh"));
        assert_eq!(r("~/x.sh").as_deref(), Some("/home/dev/x.sh"));
        assert_eq!(r("/abs/../y.sh").as_deref(), Some("/y.sh"));
        assert_eq!(r("?"), None);
        assert_eq!(r("$X/a.sh"), None);
        assert_eq!(resolve("a.sh", None, "/h"), None);
    }

    #[test]
    fn the_language_comes_from_extension_then_shebang() {
        assert!(is_shell("/a/b.sh", "echo"));
        assert!(!is_shell("/a/b.py", "#!/bin/sh"));
        assert!(is_shell("/a/configure", "#!/usr/bin/env bash\n"));
        assert!(!is_shell("/a/tool", "#!/usr/bin/env python3\n"));
        assert!(is_shell("/a/tool", "echo hi"));
    }

    #[test]
    fn the_approval_key_covers_the_scripts() {
        let b = Sha256Digest([7; 32]);
        let none = Collected::default();
        assert_eq!(none.approval_key(&b), b);
        let with = |h: u8| Collected {
            fields: Vec::new(),
            scripts: vec![Script {
                path: "/w/a.sh".into(),
                sha256: Some(Sha256Digest([h; 32])),
                state: "unknown_origin".into(),
            }],
            uploads: Vec::new(),
        };
        assert_ne!(with(1).approval_key(&b), b);
        assert_eq!(with(1).approval_key(&b), with(1).approval_key(&b));
        assert_ne!(with(1).approval_key(&b), with(2).approval_key(&b));
        // A file sent changes the key as a script does (doc 23 §18).
        let sent = |h: u8| Collected {
            uploads: vec![Script {
                path: "/w/notes.txt".into(),
                sha256: Some(Sha256Digest([h; 32])),
                state: "sent".into(),
            }],
            ..Collected::default()
        };
        assert_ne!(sent(1).approval_key(&b), b);
        assert_ne!(sent(1).approval_key(&b), sent(2).approval_key(&b));
    }
}
