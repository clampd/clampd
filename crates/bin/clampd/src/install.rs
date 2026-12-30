//! `clampd install` and `clampd uninstall` for Claude Code (doc 10 §9, F12).
//! The settings logic is in `clampd_hook::install`; this is the sequence:
//! check Claude Code's version, link the binary, back up, merge, write
//! atomically, self-test (rolled back on failure), record.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use clampd_hook::Env;
use clampd_hook::changes;
use clampd_hook::install::{self, Installed, Record, Scope};

use crate::approve::Terminal;

/// What the environment says, gathered by the caller (tests set these).
pub(crate) struct Facts {
    /// `claude --version` output, if `claude` runs.
    pub claude_version: Option<String>,
    /// This binary.
    pub exe: PathBuf,
}

pub(crate) fn facts() -> Facts {
    let claude_version = Command::new("claude")
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    let exe = std::env::current_exe()
        .and_then(fs::canonicalize)
        .unwrap_or_default();
    let exe = match stable_path(&exe) {
        Some(p) if p.exists() => p,
        _ => exe,
    };
    Facts {
        claude_version,
        exe,
    }
}

/// A path to this binary that survives upgrades. Homebrew installs into a
/// versioned `<prefix>/Cellar/clampd/<version>/bin/clampd` and deletes it
/// on `brew upgrade`; `<prefix>/opt/clampd/bin/clampd` follows the current
/// version. A link to the versioned path would leave the hook pointing at
/// nothing, and Claude Code blocks every call when the hook fails.
pub(crate) fn stable_path(exe: &Path) -> Option<PathBuf> {
    let parts: Vec<_> = exe.components().collect();
    let n = parts.len();
    if n < 5 {
        return None;
    }
    let name = |i: usize| parts[i].as_os_str().to_str().unwrap_or("");
    if name(n - 5) == "Cellar" && name(n - 4) == "clampd" && name(n - 2) == "bin" {
        let prefix: PathBuf = parts[..n - 5].iter().collect();
        return Some(prefix.join("opt/clampd/bin").join(name(n - 1)));
    }
    None
}

fn link_path(env: &Env) -> PathBuf {
    env.state_dir.join("bin/clampd")
}

fn private_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(())
}

/// True for a package manager's stable path to clampd, which it upgrades
/// in place with a verified release: Homebrew's `<prefix>/opt/clampd/bin/`.
pub(crate) fn from_package(exe: &Path) -> bool {
    let names: Vec<&str> = exe
        .components()
        .map(|c| c.as_os_str().to_str().unwrap_or(""))
        .collect();
    names.ends_with(&["opt", "clampd", "bin", "clampd"])
}

/// Put the hook's binary at `~/.clampd/bin/clampd`, so upgrades never
/// rewrite settings. A package manager's stable path is linked; any other
/// binary is copied, so rebuilding or deleting it does not change a live
/// hook (OI-67). Either way the new one is self-tested before it replaces
/// the old one: a broken build stops here, not in the user's sessions.
pub(crate) fn place(env: &Env, exe: &Path) -> Result<PathBuf, String> {
    private_dir(&env.state_dir)?;
    private_dir(&env.state_dir.join("bin"))?;
    let l = link_path(env);
    let linked = from_package(exe);
    let current = if linked {
        fs::read_link(&l).is_ok_and(|t| t == exe)
    } else {
        fs::symlink_metadata(&l).is_ok_and(|m| m.file_type().is_file()) && same_bytes(&l, exe)
    };
    if current {
        return Ok(l);
    }
    let tmp = env.state_dir.join("bin/.clampd.new");
    let _ = fs::remove_file(&tmp);
    if linked {
        std::os::unix::fs::symlink(exe, &tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    } else {
        use std::os::unix::fs::PermissionsExt as _;
        fs::copy(exe, &tmp)
            .map_err(|e| format!("copy {} to {}: {e}", exe.display(), tmp.display()))?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
    }
    if let Err(e) = self_test(env, &tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "{e} (from {}); the installed binary was not changed",
            exe.display()
        ));
    }
    fs::rename(&tmp, &l).map_err(|e| format!("{}: {e}", l.display()))?;
    Ok(l)
}

fn same_bytes(a: &Path, b: &Path) -> bool {
    matches!((fs::read(a), fs::read(b)), (Ok(x), Ok(y)) if x == y)
}

/// Run the installed command on three recorded events (allow, deny,
/// malformed) in a throwaway home, so the user's state is not touched.
fn self_test(env: &Env, link: &Path) -> Result<(), String> {
    self_test_as(env, link, Scope::User)
}

/// The self-test in the input and output format of the scope's client.
fn self_test_as(env: &Env, link: &Path, scope: Scope) -> Result<(), String> {
    use std::io::Write as _;
    let grok = scope == Scope::GrokBuild;
    let copilot = scope == Scope::Copilot;
    let home = env.state_dir.join(format!("selftest-{}", env.now));
    private_dir(&home)?;
    let event = |cmd: &str| {
        if copilot {
            // As captured from Copilot CLI 1.0.129 (doc 10 §4.5).
            serde_json::json!({
                "sessionId": "00000000-0000-4000-8000-00000000c1a0",
                "timestamp": env.now,
                "cwd": home.display().to_string(),
                "toolCallId": format!("selftest-{cmd}"),
                "toolName": "bash",
                "toolArgs": {"command": cmd, "description": "self-test"},
            })
            .to_string()
        } else if grok {
            // As captured from Grok Build 3.35.11 (doc 10 §4.4).
            serde_json::json!({
                "conversation_id": "00000000-0000-4000-8000-00000000c1a0",
                "session_id": "00000000-0000-4000-8000-00000000c1a0",
                "hook_event_name": "preToolUse",
                "cursor_version": "3.35.11",
                "workspace_roots": [home.display().to_string()],
                "tool_name": "Shell",
                "tool_input": {"command": cmd, "cwd": "", "timeout": 30000},
                "tool_use_id": format!("selftest-{cmd}"),
            })
            .to_string()
        } else {
            serde_json::json!({
                "session_id": "00000000-0000-4000-8000-00000000c1a0",
                "cwd": home.display().to_string(),
                "permission_mode": "default",
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": cmd},
                "tool_use_id": format!("selftest-{cmd}"),
            })
            .to_string()
        }
    };
    let cases = [
        ("allow", event("ls")),
        ("deny", event("rm -rf /")),
        ("malformed", "{not json".to_owned()),
    ];
    let result = (|| {
        for (name, input) in &cases {
            let mut child = Command::new(link)
                .args(["hook", client_arg(scope)])
                .env("HOME", &home)
                .env_remove("XDG_CONFIG_HOME")
                .env_remove("CLAUDE_CODE_SESSION_ATTENDED")
                .env_remove("COPILOT_CLI")
                .env_remove("COPILOT_HOME")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("cannot run {}: {e}", link.display()))?;
            if let Some(mut i) = child.stdin.take() {
                let _ = i.write_all(input.as_bytes());
            }
            let o = child.wait_with_output().map_err(|e| e.to_string())?;
            let out = String::from_utf8_lossy(&o.stdout);
            let ok = o.status.code() == Some(0)
                && match *name {
                    "allow" if grok => out.contains("\"permission\":\"allow\""),
                    "allow" => out.is_empty(),
                    _ if grok => out.contains("\"permission\":\"deny\""),
                    _ => out.contains("\"permissionDecision\":\"deny\""),
                };
            if !ok {
                return Err(format!("self-test {name}: unexpected answer {out:?}"));
            }
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&home);
    result
}

/// The `clampd hook` client for a scope.
fn client_arg(scope: Scope) -> &'static str {
    match scope {
        Scope::GrokBuild => "grok-build",
        Scope::Copilot => "copilot",
        _ => "claude-code",
    }
}

/// The client's name in messages.
fn client_title(scope: Scope) -> &'static str {
    match scope {
        Scope::GrokBuild => "Grok Build",
        Scope::Copilot => "GitHub Copilot",
        _ => "Claude Code",
    }
}

fn scope_path(env: &Env, t: &Terminal<'_>, scope: Scope) -> PathBuf {
    if scope == Scope::Copilot {
        return install::copilot_hooks_path(&env.home, env.client_env.copilot_home.as_deref());
    }
    let root = clampd_hook::workspace::root_of(&t.cwd);
    install::settings_path(scope, &env.home, &root)
}

pub(crate) fn install(
    env: &Env,
    t: &mut Terminal<'_>,
    scope: Scope,
    observe: bool,
    f: &Facts,
) -> u8 {
    let claude = !matches!(scope, Scope::GrokBuild | Scope::Copilot);
    match f.claude_version.as_deref().map(install::parse_version).filter(|_| claude) {
        Some(Some(v)) if v < install::MIN_CLAUDE_CODE => {
            let (a, b, c) = install::MIN_CLAUDE_CODE;
            let _ = writeln!(
                t.out,
                "Claude Code {}.{}.{} is too old: the hook needs {a}.{b}.{c} or later to block calls when it fails (onFailure). Update Claude Code, then run clampd install again. Nothing changed.",
                v.0, v.1, v.2
            );
            return 1;
        }
        Some(Some(_)) => {}
        None if !claude => {}
        _ => t.say("Note: `claude --version` did not run, so the Claude Code version is not checked (the hook needs 2.1.295 or later)."),
    }
    let path = scope_path(env, t, scope);
    // Turning an installed, enforcing hook to observe weakens it: a person
    // at a terminal only, as for `approve` (doc 26 §5). A first install in
    // observe mode loosens nothing, so scripts may run it.
    if observe
        && !t.tty
        && hook_installed(env)
        && matches!(changes::set_enforce(env, true), Ok(Some(_)))
    {
        t.say("clampd install --observe: Clampd is installed and enforcing; switching it to observe needs an interactive terminal. Run it yourself, in your own terminal.");
        return 2;
    }
    match install_at(env, &path, scope, f) {
        Ok(changed) => {
            let _ = writeln!(
                t.out,
                "{} {} hook in {} ({} scope).",
                if changed {
                    "Installed the"
                } else {
                    "Already installed: the"
                },
                client_title(scope),
                path.display(),
                scope.as_str()
            );
        }
        Err(e) => {
            let _ = writeln!(t.out, "Nothing changed: {e}");
            return 1;
        }
    }
    match changes::set_enforce(env, observe) {
        Ok(Some(plan)) => match changes::apply(env, &plan) {
            Ok(()) => {
                let _ = writeln!(t.out, "Set {} in {}.", plan.added, plan.path.display());
            }
            Err(e) => {
                let _ = writeln!(
                    t.out,
                    "The hook is installed, but the profile was not changed: {e}"
                );
                return 1;
            }
        },
        Ok(None) => {}
        Err(e) => {
            let _ = writeln!(
                t.out,
                "The hook is installed, but the profile was not changed: {e}"
            );
            return 1;
        }
    }
    let mode = if observe {
        "observe: calls are checked and recorded, none are blocked; `clampd enforce --all` turns blocking on"
    } else {
        "enforce"
    };
    let _ = writeln!(
        t.out,
        "Mode: {mode}.\n{} `clampd status` shows what is active; `clampd watch` shows decisions as they happen.",
        match scope {
            Scope::GrokBuild =>
                "Grok Build reloads hooks.json when it changes; check its Hooks output channel if calls are not checked.",
            Scope::Copilot =>
                "Copilot reads hooks when a session starts: restart open `copilot` sessions.",
            _ => "Claude Code reads hooks when a session starts: restart open sessions.",
        }
    );
    0
}

/// Install into one settings file. `Ok(false)` when it was already there.
/// Whether a hook Clampd installed, for any client, is still in its
/// settings file. An install record that cannot be read counts as yes.
fn hook_installed(env: &Env) -> bool {
    Record::load(&env.state_dir).map_or(true, |r| {
        r.targets.iter().any(|t| {
            fs::read_to_string(&t.path)
                .is_ok_and(|text| install::installed_in(t.scope, &text, Some(&t.command)))
        })
    })
}

fn install_at(env: &Env, path: &Path, scope: Scope, f: &Facts) -> Result<bool, String> {
    let link = place(env, &f.exe)?;
    let command = install::command_for(scope, &link);
    let original = match fs::read(path) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let text = String::from_utf8(original.clone().unwrap_or_default())
        .map_err(|_| format!("{} is not UTF-8 text", path.display()))?;
    let merged = install::merge_in(scope, &text, &command)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if merged == text && original.is_some() {
        self_test_as(env, &link, scope)?;
        return Ok(false);
    }
    // I12.1: the backup exists before the first write.
    let backup = match &original {
        None => None,
        Some(bytes) => {
            let dir = env.state_dir.join("backups");
            private_dir(&dir)?;
            let p = dir.join(format!("{}-{}.json", env.now, &install::hash(bytes)[..16]));
            install::write_atomic(&p, bytes)?;
            Some(p)
        }
    };
    install::write_atomic(path, merged.as_bytes())?;
    if let Err(e) = self_test_as(env, &link, scope) {
        let restored = match &original {
            Some(bytes) => install::write_atomic(path, bytes),
            None => fs::remove_file(path).map_err(|e| e.to_string()),
        };
        return Err(match restored {
            Ok(()) => format!("{e}; the settings file was restored"),
            Err(r) => {
                format!("{e}; restoring the settings file failed ({r}); the backup is {backup:?}")
            }
        });
    }
    let mut record = Record::load(&env.state_dir)?;
    record.put(Installed {
        client: client_arg(scope).into(),
        scope,
        path: path.to_path_buf(),
        command,
        backup,
        post_hash: install::hash(merged.as_bytes()),
        at: env.now,
    });
    record.save(&env.state_dir)?;
    Ok(true)
}

pub(crate) fn uninstall(env: &Env, t: &mut Terminal<'_>, scope: Scope) -> u8 {
    let path = scope_path(env, t, scope);
    let mut record = match Record::load(&env.state_dir) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(t.out, "clampd: {e}");
            return 2;
        }
    };
    let entry = record.targets.iter().find(|x| x.path == path).cloned();
    let command = entry.as_ref().map_or_else(
        || install::command_for(scope, &link_path(env)),
        |e| e.command.clone(),
    );
    let current = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Forget it too, so the hook stops refusing calls for a hook
            // that is gone on purpose (OI-112).
            if entry.is_some() {
                record.targets.retain(|x| x.path != path);
                if let Err(e) = record.save(&env.state_dir) {
                    let _ = writeln!(t.out, "clampd: {e}");
                    return 2;
                }
            }
            let _ = writeln!(
                t.out,
                "{} does not exist; nothing to remove.",
                path.display()
            );
            return 0;
        }
        Err(e) => {
            let _ = writeln!(t.out, "clampd: {}: {e}", path.display());
            return 2;
        }
    };
    // Unchanged since install: put back the original bytes (I12.3).
    if let Some(e) = &entry
        && install::hash(&current) == e.post_hash
    {
        let what = match &e.backup {
            Some(b) => format!("restore {} from {}", path.display(), b.display()),
            None => format!("delete {} (Clampd created it)", path.display()),
        };
        if t.yes(&format!(
            "{} is unchanged since install. {what}, byte for byte? [y/N] ",
            path.display()
        )) {
            let done = match &e.backup {
                Some(b) => fs::read(b)
                    .map_err(|x| x.to_string())
                    .and_then(|bytes| install::write_atomic(&path, &bytes)),
                None => fs::remove_file(&path).map_err(|x| x.to_string()),
            };
            return finish_uninstall(env, t, &mut record, &path, done);
        }
    }
    let text = String::from_utf8_lossy(&current).into_owned();
    let out = match install::remove_in(scope, &text, &command) {
        Ok(o) => o,
        Err(e) => {
            let _ = writeln!(t.out, "Nothing changed: {}: {e}", path.display());
            return 1;
        }
    };
    if out == text {
        let _ = writeln!(t.out, "{} has no Clampd hook.", path.display());
        return finish_uninstall(env, t, &mut record, &path, Ok(()));
    }
    if !t.yes(&format!(
        "Remove Clampd's hook from {}? [y/N] ",
        path.display()
    )) {
        t.say("Nothing changed.");
        return 1;
    }
    let dir = env.state_dir.join("backups");
    let backed = private_dir(&dir).and_then(|()| {
        install::write_atomic(
            &dir.join(format!(
                "{}-{}.json",
                env.now,
                &install::hash(&current)[..16]
            )),
            &current,
        )
    });
    let done = backed.and_then(|()| install::write_atomic(&path, out.as_bytes()));
    finish_uninstall(env, t, &mut record, &path, done)
}

fn finish_uninstall(
    env: &Env,
    t: &mut Terminal<'_>,
    record: &mut Record,
    path: &Path,
    done: Result<(), String>,
) -> u8 {
    if let Err(e) = done {
        let _ = writeln!(t.out, "clampd: {e}");
        return 2;
    }
    record.targets.retain(|x| x.path != path);
    if let Err(e) = record.save(&env.state_dir) {
        let _ = writeln!(t.out, "clampd: {e}");
        return 2;
    }
    if record.targets.is_empty() {
        let _ = fs::remove_file(link_path(env));
    }
    let _ = writeln!(
        t.out,
        "Removed the Clampd hook from {}. Restart the agent's open sessions. Your evidence and state stay in {}; delete that folder if you no longer want them.",
        path.display(),
        env.state_dir.display()
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_000_000_000;
    const ORIGINAL: &str = "{\"model\": \"opus\"}\n";

    fn env(dir: &tempfile::TempDir) -> Env {
        Env {
            home: dir.path().join("home"),
            state_dir: dir.path().join("home/.clampd"),
            config_dir: dir.path().join("home/.config/clampd"),
            tmp_roots: vec![],
            now: NOW,
            attended: None,
            ci: None,
            client_env: Default::default(),
        }
    }

    fn uninstall_with(env: &Env, answer: &str) -> (u8, String) {
        let mut inp = answer.as_bytes();
        let mut out = Vec::new();
        let mut t = Terminal {
            tty: true,
            agent_shell: false,
            cwd: env.home.clone(),
            input: &mut inp,
            out: &mut out,
        };
        let rc = uninstall(env, &mut t, Scope::User);
        (rc, String::from_utf8(out).unwrap())
    }

    /// The state an install leaves (the self-test needs the real binary,
    /// which the CLI tests use): settings with the entry, a backup and the
    /// record.
    fn installed(env: &Env, original: Option<&str>) -> PathBuf {
        let path = install::settings_path(Scope::User, &env.home, &env.home);
        let command = install::command(&link_path(env));
        let merged = install::merge(original.unwrap_or(""), &command).unwrap();
        let backup = original.map(|o| {
            let b = env.state_dir.join("backups/1-orig.json");
            install::write_atomic(&b, o.as_bytes()).unwrap();
            b
        });
        install::write_atomic(&path, merged.as_bytes()).unwrap();
        let mut r = Record::default();
        r.put(Installed {
            client: "claude-code".into(),
            scope: Scope::User,
            path: path.clone(),
            command,
            backup,
            post_hash: install::hash(merged.as_bytes()),
            at: NOW,
        });
        r.save(&env.state_dir).unwrap();
        path
    }

    /// I12.3: unchanged since install, the original bytes come back.
    #[test]
    fn uninstall_restores_the_backup_byte_for_byte() {
        let dir = tempfile::tempdir().unwrap();
        let env = env(&dir);
        let path = installed(&env, Some(ORIGINAL));
        let (rc, out) = uninstall_with(&env, "y\n");
        assert_eq!(rc, 0, "{out}");
        assert!(out.contains("unchanged since install"), "{out}");
        assert_eq!(fs::read_to_string(&path).unwrap(), ORIGINAL);
        assert!(Record::load(&env.state_dir).unwrap().targets.is_empty());

        // A file Clampd created is deleted.
        let path = installed(&env, None);
        let (rc, out) = uninstall_with(&env, "y\n");
        assert_eq!(rc, 0, "{out}");
        assert!(!path.exists());
    }

    /// Changed since install: only Clampd's entry goes, the user's later
    /// edits stay, and the file before uninstall is backed up.
    #[test]
    fn uninstall_after_edits_removes_only_ours() {
        let dir = tempfile::tempdir().unwrap();
        let env = env(&dir);
        let path = installed(&env, Some(ORIGINAL));
        let mut v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        v["theme"] = "dark".into();
        fs::write(&path, serde_json::to_string_pretty(&v).unwrap()).unwrap();

        let (rc, out) = uninstall_with(&env, "n\n");
        assert_eq!(rc, 1, "{out}");
        assert!(
            fs::read_to_string(&path)
                .unwrap()
                .contains("managed-entry-v1")
        );

        let (rc, out) = uninstall_with(&env, "y\n");
        assert_eq!(rc, 0, "{out}");
        let after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(after, serde_json::json!({"model": "opus", "theme": "dark"}));
        assert_eq!(
            fs::read_dir(env.state_dir.join("backups")).unwrap().count(),
            2
        );
    }

    #[test]
    fn homebrew_installs_link_the_unversioned_path() {
        assert_eq!(
            stable_path(Path::new("/opt/homebrew/Cellar/clampd/0.1.0/bin/clampd")),
            Some(PathBuf::from("/opt/homebrew/opt/clampd/bin/clampd"))
        );
        assert_eq!(
            stable_path(Path::new(
                "/home/linuxbrew/.linuxbrew/Cellar/clampd/0.2.0_1/bin/clampd"
            )),
            Some(PathBuf::from(
                "/home/linuxbrew/.linuxbrew/opt/clampd/bin/clampd"
            ))
        );
        assert_eq!(stable_path(Path::new("/Users/dev/.cargo/bin/clampd")), None);
        assert_eq!(
            stable_path(Path::new("/opt/homebrew/Cellar/other/1/bin/clampd")),
            None
        );
    }

    /// F12: a failing self-test puts the original file back and records
    /// nothing.
    #[test]
    fn a_failed_self_test_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let env = env(&dir);
        let path = install::settings_path(Scope::User, &env.home, &env.home);
        install::write_atomic(&path, ORIGINAL.as_bytes()).unwrap();
        let f = Facts {
            claude_version: None,
            exe: PathBuf::from("/usr/bin/true"),
        };
        // The binary fails before the settings file is touched (OI-67).
        let e = install_at(&env, &path, Scope::User, &f).unwrap_err();
        assert!(
            e.contains("self-test deny") && e.contains("installed binary was not changed"),
            "{e}"
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), ORIGINAL);
        assert!(Record::load(&env.state_dir).unwrap().targets.is_empty());
        // With no file before, none after.
        fs::remove_file(&path).unwrap();
        assert!(install_at(&env, &path, Scope::User, &f).is_err());
        assert!(!path.exists());
    }

    /// A fake hook: `good` answers like clampd (allow `ls`, deny the rest);
    /// `broken` denies everything, as a build whose pack fails to load does.
    fn fake(dir: &Path, name: &str, good: bool) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let p = dir.join(name);
        let allow = if good {
            r#"*'"command":"ls"'*) exit 0 ;;"#
        } else {
            ""
        };
        fs::write(
            &p,
            format!(
                "#!/bin/sh\nread -r line\ncase \"$line\" in\n  {allow}\n  *) echo '{{\"permissionDecision\":\"deny\"}}' ;;\nesac\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    /// OI-67: a binary outside a package manager is copied, so rebuilding
    /// it changes nothing; a broken one is refused and the working copy
    /// stays.
    #[test]
    fn a_build_is_copied_and_a_broken_one_never_replaces_it() {
        let dir = tempfile::tempdir().unwrap();
        let env = env(&dir);
        let bins = tempfile::tempdir().unwrap();
        let good = fake(bins.path(), "good", true);
        let l = place(&env, &good).unwrap();
        assert!(
            fs::symlink_metadata(&l).unwrap().file_type().is_file(),
            "a copy, not a link"
        );
        assert_eq!(fs::read(&l).unwrap(), fs::read(&good).unwrap());

        // "Rebuild" the original into a broken one: the copy is untouched.
        let broken = fake(bins.path(), "broken", false);
        fs::copy(&broken, &good).unwrap();
        assert_ne!(fs::read(&l).unwrap(), fs::read(&good).unwrap());

        // Installing the broken build is refused and leaves the copy.
        let before = fs::read(&l).unwrap();
        let e = place(&env, &good).unwrap_err();
        assert!(
            e.contains("self-test allow") && e.contains("not changed"),
            "{e}"
        );
        assert_eq!(fs::read(&l).unwrap(), before);
        assert!(!env.state_dir.join("bin/.clampd.new").exists());

        // An old-style link to a build is replaced by a copy.
        let fixed = fake(bins.path(), "fixed", true);
        fs::remove_file(&l).unwrap();
        std::os::unix::fs::symlink(&fixed, &l).unwrap();
        place(&env, &fixed).unwrap();
        assert!(fs::symlink_metadata(&l).unwrap().file_type().is_file());
    }

    #[test]
    fn only_a_package_path_is_linked() {
        assert!(from_package(Path::new(
            "/opt/homebrew/opt/clampd/bin/clampd"
        )));
        assert!(from_package(Path::new(
            "/home/linuxbrew/.linuxbrew/opt/clampd/bin/clampd"
        )));
        assert!(!from_package(Path::new(
            "/opt/homebrew/Cellar/clampd/0.1.0/bin/clampd"
        )));
        assert!(!from_package(Path::new(
            "/Users/dev/clampd/target/release/clampd"
        )));
        assert!(!from_package(Path::new("/Users/dev/.cargo/bin/clampd")));
    }
}
