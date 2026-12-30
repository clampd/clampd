//! The commands only a person may run (doc 10 §7, §5.2, §10):
//! `clampd approve [CODE] [--remember]`, `clampd deny CODE`, `clampd trust`
//! and `clampd enforce RULE`. Without a code, `approve` lists the held
//! calls and asks about each.
//!
//! The agent must not run these itself. The baseline blocks the commands
//! (`clampd.shell.clampd_admin`); here they also refuse without a terminal
//! on stdin and stdout (Claude Code's shell tool has none) and inside a
//! coding agent's shell (`CLAUDECODE`). There is no `--yes`.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use clampd_hook::Env;
use clampd_hook::approve::{self, Refused};
use clampd_hook::changes::{self, DEFAULT_DAYS, Scope};
use clampd_local::{Approval, ApprovalStatus, ResolveError};

/// Where the command runs: the checks of §7.3 and the terminal it talks to.
pub(crate) struct Terminal<'a> {
    /// stdin and stdout are terminals.
    pub tty: bool,
    /// Set by a coding agent in the commands it runs.
    pub agent_shell: bool,
    /// The working directory (`trust`, `enforce --repo`).
    pub cwd: PathBuf,
    pub input: &'a mut dyn BufRead,
    pub out: &'a mut dyn Write,
}

impl Terminal<'_> {
    fn raw_line(&mut self, prompt: &str) -> String {
        let _ = write!(self.out, "{prompt}");
        let _ = self.out.flush();
        let mut s = String::new();
        let _ = self.input.read_line(&mut s);
        s.trim().to_owned()
    }

    fn line(&mut self, prompt: &str) -> String {
        self.raw_line(prompt).to_ascii_lowercase()
    }

    /// A line, or `None` at the end of input (Ctrl-D): a terminal delivers
    /// that once, so a loop of questions must stop there, not ask again.
    fn line_or_end(&mut self, prompt: &str) -> Option<String> {
        let _ = write!(self.out, "{prompt}");
        let _ = self.out.flush();
        let mut s = String::new();
        match self.input.read_line(&mut s) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(s.trim().to_ascii_lowercase()),
        }
    }

    pub(crate) fn yes(&mut self, prompt: &str) -> bool {
        matches!(self.line(prompt).as_str(), "y" | "yes")
    }

    pub(crate) fn say(&mut self, text: &str) {
        let _ = writeln!(self.out, "{text}");
    }
}

/// The real terminal and environment.
pub(crate) fn run_real(cmd: Cmd, out: &mut impl Write) -> u8 {
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut t = Terminal {
        tty: std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        agent_shell: std::env::var_os("CLAUDECODE").is_some(),
        cwd: std::env::current_dir().unwrap_or_default(),
        input: &mut input,
        out,
    };
    let Some(env) = crate::hook::env() else {
        eprintln!("clampd: HOME is not set");
        return 2;
    };
    run(cmd, &env, &mut t)
}

/// `--remember` options.
#[derive(Debug, Clone, Default)]
pub(crate) struct Remember {
    /// Write to `~/.config/clampd/` instead of the repository.
    pub user: bool,
    /// One glob instead of the exact value.
    pub pattern: Option<String>,
    /// Lifetime in days (default 30, at most 90).
    pub days: Option<u32>,
    /// Why; asked for when missing.
    pub reason: Option<String>,
}

/// What to do.
pub(crate) enum Cmd {
    Approve {
        code: String,
        remember: Option<Remember>,
    },
    Deny(String),
    /// `approve` without a code: every held call, one by one.
    Pending,
    Trust {
        revoke: bool,
    },
    Enforce {
        rule: String,
        to: Option<String>,
        repo: bool,
    },
    /// `enforce --all`: leave observe mode.
    EnforceAll,
    Install {
        scope: clampd_hook::install::Scope,
        observe: bool,
    },
    Uninstall {
        scope: clampd_hook::install::Scope,
    },
    /// `clampd mcp wrap` (doc 15 §5).
    McpWrap {
        project: bool,
        server: Option<String>,
    },
    /// `clampd mcp unwrap`: weakens, so a person at a terminal only.
    McpUnwrap {
        project: bool,
        server: Option<String>,
    },
    /// `clampd resume` (doc 21): weakens, so a person at a terminal only.
    Resume {
        id: Option<String>,
        all: bool,
    },
}

impl Cmd {
    fn name(&self) -> &'static str {
        match self {
            Self::Approve { .. } | Self::Pending => "approve",
            Self::Deny(_) => "deny",
            Self::Trust { .. } => "trust",
            Self::Enforce { .. } | Self::EnforceAll => "enforce",
            Self::Install { .. } => "install",
            Self::Uninstall { .. } => "uninstall",
            Self::McpWrap { .. } => "mcp wrap",
            Self::McpUnwrap { .. } => "mcp unwrap",
            Self::Resume { .. } => "resume",
        }
    }
}

/// Exit codes: 0 done, 1 nothing changed (unknown code, declined, refused
/// change), 2 not allowed here or unusable state.
pub(crate) fn run(cmd: Cmd, env: &Env, t: &mut Terminal<'_>) -> u8 {
    if t.agent_shell {
        let _ = writeln!(
            t.out,
            "clampd {}: refused inside a coding agent's shell. Run it yourself, in your own terminal.",
            cmd.name()
        );
        return 2;
    }
    // Installing needs no questions, so scripts and CI may run it; it still
    // refuses inside an agent's shell, since `--observe` weakens, and
    // switching an installed hook to observe needs a terminal (install.rs).
    let installing = matches!(cmd, Cmd::Install { .. } | Cmd::McpWrap { .. });
    if !t.tty && !installing {
        let _ = writeln!(
            t.out,
            "clampd {}: needs an interactive terminal (stdin and stdout). Run it yourself, in your own terminal.",
            cmd.name()
        );
        return 2;
    }
    match cmd {
        Cmd::Approve {
            code,
            remember: None,
        } => one(env, t, &code, true),
        Cmd::Approve {
            code,
            remember: Some(r),
        } => remember(env, t, &code, &r),
        Cmd::Deny(code) => one(env, t, &code, false),
        Cmd::Pending => pending(env, t),
        Cmd::Trust { revoke } => trust(env, t, revoke),
        Cmd::Enforce { rule, to, repo } => enforce(env, t, &rule, to.as_deref(), repo),
        Cmd::EnforceAll => enforce_all(env, t),
        Cmd::Install { scope, observe } => {
            crate::install::install(env, t, scope, observe, &crate::install::facts())
        }
        Cmd::Uninstall { scope } => crate::install::uninstall(env, t, scope),
        Cmd::McpWrap { project, server } => {
            crate::mcp::edit(env, t, project, server.as_deref(), true)
        }
        Cmd::McpUnwrap { project, server } => {
            crate::mcp::edit(env, t, project, server.as_deref(), false)
        }
        Cmd::Resume { id, all } => crate::containment::resume(env, t, id.as_deref(), all),
    }
}

fn lookup(env: &Env, t: &mut Terminal<'_>, code: &str) -> Result<Approval, u8> {
    match approve::find(env, code) {
        Ok(Some(a)) => Ok(a),
        Ok(None) | Err(Refused::NoState) => {
            let _ = writeln!(
                t.out,
                "No held call has the code {}. Codes expire after 10 minutes; retry the call to get a new one.",
                printable(code)
            );
            Err(1)
        }
        Err(e) => {
            let _ = writeln!(t.out, "clampd: {e}");
            Err(2)
        }
    }
}

fn one(env: &Env, t: &mut Terminal<'_>, code: &str, approve: bool) -> u8 {
    let a = match lookup(env, t, code) {
        Ok(a) => a,
        Err(rc) => return rc,
    };
    show(env, t, &a);
    if a.status != ApprovalStatus::Pending {
        let _ = writeln!(t.out, "{}.", ResolveError::NotPending(a.status));
        return 1;
    }
    if approve && !t.yes("Approve this call once? [y/N] ") {
        t.say("Not approved; nothing changed.");
        return 1;
    }
    finish(env, t, &a.code, approve)
}

/// `approve CODE --remember`: write the exception, then approve the call
/// once if it is still waiting.
fn remember(env: &Env, t: &mut Terminal<'_>, code: &str, r: &Remember) -> u8 {
    let a = match lookup(env, t, code) {
        Ok(a) => a,
        Err(rc) => return rc,
    };
    show(env, t, &a);
    remember_held(env, t, &a, r)
}

fn remember_held(env: &Env, t: &mut Terminal<'_>, a: &Approval, r: &Remember) -> u8 {
    if a.request.remember.is_empty() {
        t.say("This hold cannot be remembered: no single exemptable rule causes it. Approve it once instead.");
        return 1;
    }
    let scope = if r.user {
        Scope::User
    } else {
        Scope::Repository
    };
    let reason = match &r.reason {
        Some(x) => x.clone(),
        None => t.raw_line("Why is this call fine? (one line, kept with the exception) "),
    };
    let days = r.days.unwrap_or(DEFAULT_DAYS);
    let plan = match changes::remember(env, a, scope, r.pattern.as_deref(), days, &reason) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(t.out, "Nothing changed: {e}");
            return 1;
        }
    };
    let _ = writeln!(
        t.out,
        "\nThis adds to {} ({} scope):\n\n{}",
        plan.path.display(),
        scope.as_str(),
        printable_block(&plan.added)
    );
    if !t.yes(&format!(
        "Allow calls like this until the date above{}? [y/N] ",
        if a.status == ApprovalStatus::Pending {
            ", and approve this one now"
        } else {
            ""
        }
    )) {
        t.say("Nothing changed.");
        return 1;
    }
    if let Err(e) = changes::apply(env, &plan) {
        let _ = writeln!(t.out, "Nothing changed: {e}");
        return 1;
    }
    t.say("Remembered.");
    if a.status == ApprovalStatus::Pending {
        return finish(env, t, &a.code, true);
    }
    0
}

fn finish(env: &Env, t: &mut Terminal<'_>, code: &str, approve: bool) -> u8 {
    match approve::resolve(env, code, approve) {
        Ok(a) if approve => {
            let _ = writeln!(
                t.out,
                "Approved {} once. Tell the agent to retry the same call within 10 minutes.",
                a.code
            );
            0
        }
        Ok(a) => {
            let _ = writeln!(
                t.out,
                "Denied {}. The agent is told so if it retries.",
                a.code
            );
            0
        }
        Err(Refused::Code(e)) => {
            let _ = writeln!(t.out, "Nothing changed: {e}.");
            1
        }
        Err(e) => {
            let _ = writeln!(t.out, "clampd: {e}");
            2
        }
    }
}

fn pending(env: &Env, t: &mut Terminal<'_>) -> u8 {
    let list = match approve::pending(env) {
        Ok(l) => l,
        Err(e) => {
            let _ = writeln!(t.out, "clampd: {e}");
            return 2;
        }
    };
    if list.is_empty() {
        t.say("No held calls.");
        return 0;
    }
    let _ = writeln!(t.out, "{} held call(s).\n", list.len());
    let mut code = 0;
    for a in &list {
        show(env, t, a);
        let can_remember = !a.request.remember.is_empty();
        let prompt = if can_remember {
            "[a]pprove once, [r]emember (approve and allow calls like this for 30 days), [d]eny, [s]kip, [q]uit? (s) "
        } else {
            "[a]pprove once, [d]eny, [s]kip, [q]uit? (s) "
        };
        let Some(answer) = t.line_or_end(prompt) else {
            // Ctrl-D, or no input at all: stop; the rest stay pending.
            t.say("");
            t.say("Stopped; the held calls left are still pending.");
            break;
        };
        match answer.as_str() {
            "a" | "approve" => code = code.max(finish(env, t, &a.code, true)),
            "r" | "remember" if can_remember => {
                code = code.max(remember_held(env, t, a, &Remember::default()));
            }
            "d" | "deny" => code = code.max(finish(env, t, &a.code, false)),
            "q" | "quit" => break,
            _ => t.say("Skipped."),
        }
        t.say("");
    }
    code
}

fn root(t: &Terminal<'_>) -> PathBuf {
    clampd_hook::workspace::root_of(&t.cwd)
}

fn trust(env: &Env, t: &mut Terminal<'_>, revoke: bool) -> u8 {
    let root = root(t);
    if revoke {
        return match changes::trust(env, &root, None) {
            Ok(()) => {
                let _ = writeln!(
                    t.out,
                    "{} is no longer trusted: its .clampd/ can only add rules again.",
                    root.display()
                );
                0
            }
            Err(e) => {
                let _ = writeln!(t.out, "clampd: {e}");
                2
            }
        };
    }
    let (hash, added) = match changes::trust_plan(env, &root) {
        Ok(x) => x,
        Err(e) => {
            let _ = writeln!(t.out, "Nothing changed: {e}");
            return 1;
        }
    };
    let _ = writeln!(t.out, "Trusting {}/.clampd/ lets it:", root.display());
    if added.is_empty() {
        t.say("  (nothing more: everything in it already applies untrusted)");
    }
    for a in &added {
        let _ = writeln!(t.out, "  use {}", printable(a));
    }
    t.say("A profile can change the mode and tiers, tool maps can change how tools are classified, and exceptions can allow held calls. Any change to .clampd/ makes it untrusted again.");
    if !t.yes("Trust it? [y/N] ") {
        t.say("Nothing changed.");
        return 1;
    }
    match changes::trust(env, &root, Some(&hash)) {
        Ok(()) => {
            t.say("Trusted.");
            0
        }
        Err(e) => {
            let _ = writeln!(t.out, "Nothing changed: {e}");
            1
        }
    }
}

fn enforce_all(env: &Env, t: &mut Terminal<'_>) -> u8 {
    let plan = match changes::set_enforce(env, false) {
        Ok(Some(p)) => p,
        Ok(None) => {
            t.say("Already enforcing: nothing to change.");
            return 1;
        }
        Err(e) => {
            let _ = writeln!(t.out, "Nothing changed: {e}");
            return 1;
        }
    };
    let _ = writeln!(
        t.out,
        "In {}: {}.\nCalls the rules hold or deny will then be held or denied, not only recorded. `clampd status` shows what they would have stopped in the last 7 days.",
        plan.path.display(),
        plan.added
    );
    if !t.yes("Enforce? [y/N] ") {
        t.say("Nothing changed.");
        return 1;
    }
    match changes::apply(env, &plan) {
        Ok(()) => {
            t.say("Enforcing.");
            0
        }
        Err(e) => {
            let _ = writeln!(t.out, "clampd: {e}");
            2
        }
    }
}

fn enforce(env: &Env, t: &mut Terminal<'_>, rule: &str, to: Option<&str>, repo: bool) -> u8 {
    let root = root(t);
    let scope = if repo { Scope::Repository } else { Scope::User };
    let r = match changes::enforce(env, Some(&root), rule, to, scope) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(t.out, "Nothing changed: {e}");
            return 1;
        }
    };
    let _ = writeln!(t.out, "In {}:", r.plan.path.display());
    for (l, from, to) in &r.labels {
        let _ = writeln!(t.out, "  {l}: {from} -> {to}");
    }
    if !r.shared.is_empty() {
        let _ = writeln!(
            t.out,
            "These labels also come from: {}. They are raised with it.",
            r.shared.join(", ")
        );
    }
    if !repo && Path::new(&root).join(".clampd/profile.toml").is_file() {
        t.say("Note: this repository has its own profile. When it is trusted, it replaces yours here.");
    }
    if !t.yes("Raise them? [y/N] ") {
        t.say("Nothing changed.");
        return 1;
    }
    match changes::apply(env, &r.plan) {
        Ok(()) => {
            t.say("Raised.");
            0
        }
        Err(e) => {
            let _ = writeln!(t.out, "Nothing changed: {e}");
            1
        }
    }
}

fn show(env: &Env, t: &mut Terminal<'_>, a: &Approval) {
    let r = &a.request;
    let age = minutes(env.now - a.requested_at);
    let left = minutes(a.expires_at - env.now);
    let _ = writeln!(
        t.out,
        "Held call {}  ({}, {age} ago, {} for {left} more)",
        a.code,
        printable(&r.client),
        a.status.as_str()
    );
    let _ = writeln!(t.out, "  {}: {}", printable(&r.tool), printable(&r.summary));
    if !r.reasons.is_empty() {
        let _ = writeln!(t.out, "  Rules: {}", printable(&r.reasons.join(", ")));
    }
}

fn minutes(ms: i64) -> String {
    let s = ms.max(0) / 1000;
    if s < 60 {
        format!("{s} s")
    } else {
        format!("{} min", s / 60)
    }
}

/// Text from the held call, as the terminal shows it: the agent chose the
/// arguments, so control characters (escape sequences that could rewrite
/// the screen) and bidirectional overrides (which reorder text) are
/// replaced.
pub(crate) fn printable(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
            {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .collect()
}

/// A block of text written by clampd from held-call values: each line made
/// printable.
fn printable_block(s: &str) -> String {
    s.lines().map(printable).collect::<Vec<_>>().join(
        "
",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use clampd_hook::{Client, run};
    use serde_json::json;
    use std::path::PathBuf;

    const NOW: i64 = 1_798_000_000_000;

    fn env(dir: &tempfile::TempDir) -> Env {
        let project = dir.path().join("project");
        std::fs::create_dir_all(project.join(".git")).unwrap();
        Env {
            home: PathBuf::from("/home/dev"),
            state_dir: dir.path().join("state"),
            config_dir: dir.path().join("config"),
            tmp_roots: vec!["/tmp".into()],
            now: NOW,
            attended: None,
            ci: None,
            client_env: Default::default(),
        }
    }

    /// Hold a private key read, as the hook does; returns the code.
    fn hold(env: &Env, dir: &tempfile::TempDir, path: &str) -> String {
        let e = json!({
            "session_id": "00000000-0000-4000-8000-000000000001",
            "cwd": dir.path().join("project").display().to_string(),
            "permission_mode": "default",
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": {"file_path": path},
        });
        let r = run::run(Client::ClaudeCode, e.to_string().as_bytes(), env);
        let at = r.stdout.find("clampd approve ").unwrap() + "clampd approve ".len();
        r.stdout[at..at + 5].to_owned()
    }

    fn term(cmd: Cmd, env: &Env, tty: bool, agent: bool, input: &str) -> (u8, String) {
        term_in(cmd, env, PathBuf::from("/nonexistent"), tty, agent, input)
    }

    fn term_in(
        cmd: Cmd,
        env: &Env,
        cwd: PathBuf,
        tty: bool,
        agent: bool,
        input: &str,
    ) -> (u8, String) {
        let mut inp = input.as_bytes();
        let mut out = Vec::new();
        let mut t = Terminal {
            tty,
            agent_shell: agent,
            cwd,
            input: &mut inp,
            out: &mut out,
        };
        let code = run(cmd, env, &mut t);
        (code, String::from_utf8(out).unwrap())
    }

    #[test]
    fn refused_without_a_terminal_or_inside_an_agent() {
        let dir = tempfile::tempdir().unwrap();
        let env = env(&dir);
        let code = hold(&env, &dir, "/home/dev/.ssh/id_rsa");
        let (rc, out) = term(
            Cmd::Approve {
                code: code.clone(),
                remember: None,
            },
            &env,
            false,
            false,
            "y\n",
        );
        assert_eq!(rc, 2, "{out}");
        assert!(out.contains("needs an interactive terminal"), "{out}");
        let (rc, out) = term(
            Cmd::Approve {
                code: code.clone(),
                remember: None,
            },
            &env,
            true,
            true,
            "y\n",
        );
        assert_eq!(rc, 2, "{out}");
        assert!(out.contains("coding agent"), "{out}");
        let (rc, _) = term(Cmd::Pending, &env, false, false, "");
        assert_eq!(rc, 2);
        // Nothing changed.
        assert_eq!(
            approve::find(&env, &code).unwrap().unwrap().status,
            ApprovalStatus::Pending
        );
    }

    #[test]
    fn approve_shows_the_call_and_needs_a_yes() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = env(&dir);
        let code = hold(&env, &dir, "/home/dev/.ssh/id_rsa");
        env.now += 30_000;
        let (rc, out) = term(
            Cmd::Approve {
                code: code.to_lowercase(),
                remember: None,
            },
            &env,
            true,
            false,
            "\n",
        );
        assert_eq!(rc, 1, "{out}");
        assert!(out.contains(&format!("Held call {code}")), "{out}");
        assert!(out.contains("Read: "), "{out}");
        assert!(out.contains(".ssh/id_rsa"), "{out}");
        assert!(out.contains("clampd.fs.credential_file"), "{out}");
        assert!(out.contains("30 s ago"), "{out}");
        assert!(out.contains("Not approved"), "{out}");
        let (rc, out) = term(
            Cmd::Approve {
                code: code.clone(),
                remember: None,
            },
            &env,
            true,
            false,
            "y\n",
        );
        assert_eq!(rc, 0, "{out}");
        assert!(out.contains("Approved"), "{out}");
        assert_eq!(
            approve::find(&env, &code).unwrap().unwrap().status,
            ApprovalStatus::Approved
        );
        // Twice: already approved.
        let (rc, out) = term(
            Cmd::Approve {
                code,
                remember: None,
            },
            &env,
            true,
            false,
            "y\n",
        );
        assert_eq!(rc, 1);
        assert!(out.contains("already approved"), "{out}");
        // Evidence: the resolution is recorded and the chain verifies.
        let reports =
            clampd_local::evidence::verify(&env.state_dir.join("evidence"), None, None).unwrap();
        assert!(
            reports
                .iter()
                .all(clampd_local::evidence::ChainReport::intact),
            "{reports:?}"
        );
    }

    #[test]
    fn deny_and_unknown_codes() {
        let dir = tempfile::tempdir().unwrap();
        let env = env(&dir);
        let (rc, out) = term(Cmd::Deny("ZZZZZ".into()), &env, true, false, "");
        assert_eq!(rc, 1);
        assert!(out.contains("No held call has the code ZZZZZ"), "{out}");
        let code = hold(&env, &dir, "/home/dev/.ssh/id_rsa");
        let (rc, out) = term(Cmd::Deny(code.clone()), &env, true, false, "");
        assert_eq!(rc, 0, "{out}");
        assert_eq!(
            approve::find(&env, &code).unwrap().unwrap().status,
            ApprovalStatus::Denied
        );
    }

    #[test]
    fn approve_without_a_code_lists_and_resolves_each() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = env(&dir);
        let (rc, out) = term(Cmd::Pending, &env, true, false, "");
        assert_eq!((rc, out.trim()), (0, "No held calls."));
        let a = hold(&env, &dir, "/home/dev/.ssh/id_rsa");
        env.now += 1_000;
        let b = hold(&env, &dir, "/home/dev/.ssh/id_ed25519");
        env.now += 1_000;
        let c = hold(&env, &dir, "/home/dev/.aws/credentials");
        let (rc, out) = term(Cmd::Pending, &env, true, false, "a\nd\n\n");
        assert_eq!(rc, 0, "{out}");
        assert!(out.starts_with("3 held call(s)."), "{out}");
        let status = |c: &str| approve::find(&env, c).unwrap().unwrap().status;
        assert_eq!(status(&a), ApprovalStatus::Approved);
        assert_eq!(status(&b), ApprovalStatus::Denied);
        assert_eq!(status(&c), ApprovalStatus::Pending);
    }

    /// OI-101: at the end of input (Ctrl-D) the list stops instead of
    /// asking again, which in a terminal would wait for ever; nothing is
    /// resolved.
    #[test]
    fn approve_without_a_code_stops_at_the_end_of_input() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = env(&dir);
        let a = hold(&env, &dir, "/home/dev/.ssh/id_rsa");
        env.now += 1_000;
        let b = hold(&env, &dir, "/home/dev/.ssh/id_ed25519");
        let (rc, out) = term(Cmd::Pending, &env, true, false, "");
        assert_eq!(rc, 0, "{out}");
        assert!(out.starts_with("2 held call(s)."), "{out}");
        assert!(!out.contains("Skipped."), "{out}");
        assert_eq!(out.matches("[q]uit?").count(), 1, "asked once: {out}");
        assert!(out.contains("still pending"), "{out}");
        let status = |c: &str| approve::find(&env, c).unwrap().unwrap().status;
        assert_eq!(status(&a), ApprovalStatus::Pending);
        assert_eq!(status(&b), ApprovalStatus::Pending);
    }

    #[test]
    fn held_text_cannot_drive_the_terminal() {
        assert_eq!(
            printable("rm x\u{1b}[2K\u{1b}[1Aok \u{202E}gnp.exe\n"),
            "rm x\u{FFFD}[2K\u{FFFD}[1Aok \u{FFFD}gnp.exe\u{FFFD}"
        );
    }

    // ------------------------------------------------ step 5: policy changes

    /// One hook call; returns (decision, reason, last decision record meta).
    fn call(
        env: &Env,
        dir: &tempfile::TempDir,
        session: u8,
        tool: &str,
        args: serde_json::Value,
    ) -> String {
        let e = json!({
            "session_id": format!("00000000-0000-4000-8000-0000000000{session:02}"),
            "cwd": dir.path().join("project").display().to_string(),
            "permission_mode": "default",
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": args,
        });
        run::run(Client::ClaudeCode, e.to_string().as_bytes(), env).stdout
    }

    fn last_decision(env: &Env) -> serde_json::Value {
        let dir = env.state_dir.join("evidence");
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
            .collect();
        files.sort();
        let text = std::fs::read_to_string(files.last().unwrap()).unwrap();
        text.lines()
            .rev()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .find(|r| r["kind"] == "decision")
            .unwrap()
    }

    fn intact(env: &Env) {
        let reports =
            clampd_local::evidence::verify(&env.state_dir.join("evidence"), None, None).unwrap();
        assert!(
            reports
                .iter()
                .all(clampd_local::evidence::ChainReport::intact),
            "{reports:?}"
        );
    }

    const AWS: &str = "/home/dev/.aws/credentials";

    fn remember_opts(user: bool) -> Option<Remember> {
        Some(Remember {
            user,
            reason: Some("the deploy script reads it".into()),
            ..Remember::default()
        })
    }

    #[test]
    fn remember_in_the_user_scope_allows_later_calls_like_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = env(&dir);
        let code = hold(&env, &dir, AWS);
        let (rc, out) = term(
            Cmd::Approve {
                code: code.clone(),
                remember: remember_opts(true),
            },
            &env,
            true,
            false,
            "y\n",
        );
        assert_eq!(rc, 0, "{out}");
        assert!(
            out.contains("guardrail = \"clampd.tier.guard_attended\""),
            "{out}"
        );
        assert!(out.contains("Approved"), "{out}");
        let file = std::fs::read_to_string(env.config_dir.join("exceptions.toml")).unwrap();
        assert!(
            file.contains(AWS) && file.contains("expires = \"2027-01-22\""),
            "{file}"
        );
        // A new session, a day later: allowed by the exception.
        env.now += 86_400_000;
        let r = call(&env, &dir, 2, "Read", json!({ "file_path": AWS }));
        assert_eq!(r, "", "allowed");
        let m = last_decision(&env);
        let id = format!("ex-2026-12-23-{}", code.to_lowercase());
        assert_eq!(m["meta"]["exceptions"], json!([id]));
        // Other credential files are still held.
        let r = call(
            &env,
            &dir,
            2,
            "Read",
            json!({ "file_path": "/home/dev/.aws/config" }),
        );
        assert!(r.contains("clampd approve "), "{r}");
        intact(&env);
    }

    /// Doc 26 V2: a remembered secret is stored as its hash, in the
    /// exception and in the pending approval, and still matches.
    #[test]
    fn remembering_a_secret_stores_only_its_hash() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = env(&dir);
        let secret = "AKIAIOSFODNN7EXAMPLE"; // gitleaks:allow (AWS's documented example)
        let path = dir.path().join("project/src/settings.py");
        let write = json!({ "file_path": path.display().to_string(), "content": format!("KEY = '{secret}'\n") });
        let r = call(&env, &dir, 1, "Write", write.clone());
        let at = r.find("clampd approve ").expect("held") + "clampd approve ".len();
        let code = r[at..at + 5].to_owned();
        let state = |env: &Env| {
            let mut all = Vec::new();
            for f in ["state.db", "state.db-wal"] {
                all.extend(std::fs::read(env.state_dir.join(f)).unwrap_or_default());
            }
            all
        };
        let has = |bytes: &[u8]| bytes.windows(secret.len()).any(|w| w == secret.as_bytes());
        assert!(!has(&state(&env)), "the pending approval keeps no secret");

        let (rc, out) = term(
            Cmd::Approve {
                code: code.clone(),
                remember: Some(Remember {
                    pattern: Some("*".into()),
                    ..remember_opts(true).unwrap()
                }),
            },
            &env,
            true,
            false,
            "y\n",
        );
        assert_ne!(rc, 0);
        assert!(out.contains("cannot be used for a secret"), "{out}");
        let (rc, out) = term(
            Cmd::Approve {
                code,
                remember: remember_opts(true),
            },
            &env,
            true,
            false,
            "y\n",
        );
        assert_eq!(rc, 0, "{out}");
        assert!(!out.contains(secret), "{out}");
        let file = std::fs::read_to_string(env.config_dir.join("exceptions.toml")).unwrap();
        assert!(!file.contains(secret), "{file}");
        assert!(
            file.contains("[exception.hash]") || file.contains("hash = {"),
            "{file}"
        );
        assert!(file.contains("sha256:"), "{file}");
        // Still allowed later, in a new session.
        env.now += 86_400_000;
        assert_eq!(call(&env, &dir, 2, "Write", write), "", "allowed");
    }

    #[test]
    fn remember_in_a_repository_writes_and_trusts_clampd_dir() {
        let dir = tempfile::tempdir().unwrap();
        let env = env(&dir);
        let code = hold(&env, &dir, AWS);
        let (rc, out) = term(
            Cmd::Approve {
                code,
                remember: remember_opts(false),
            },
            &env,
            true,
            false,
            "y\n",
        );
        assert_eq!(rc, 0, "{out}");
        let path = dir.path().join("project/.clampd/exceptions.toml");
        assert!(path.is_file());
        let r = call(&env, &dir, 3, "Read", json!({ "file_path": AWS }));
        assert_eq!(r, "");
        assert_eq!(last_decision(&env)["meta"]["repo"], json!("trusted"));
    }

    #[test]
    fn remember_refuses_an_untrusted_clampd_dir() {
        let dir = tempfile::tempdir().unwrap();
        let env = env(&dir);
        let dot = dir.path().join("project/.clampd");
        std::fs::create_dir_all(&dot).unwrap();
        std::fs::write(dot.join("notes.md"), "someone else's").unwrap();
        let code = hold(&env, &dir, AWS);
        let (rc, out) = term(
            Cmd::Approve {
                code: code.clone(),
                remember: remember_opts(false),
            },
            &env,
            true,
            false,
            "y\n",
        );
        assert_eq!(rc, 1, "{out}");
        assert!(out.contains("not trusted"), "{out}");
        assert!(!dot.join("exceptions.toml").exists());
        assert_eq!(
            approve::find(&env, &code).unwrap().unwrap().status,
            ApprovalStatus::Pending,
            "nothing approved either"
        );
    }

    #[test]
    fn a_hold_no_single_exception_releases_cannot_be_remembered() {
        let dir = tempfile::tempdir().unwrap();
        let env = env(&dir);
        let r = call(
            &env,
            &dir,
            1,
            "Bash",
            json!({ "command": format!("cat {AWS} .env") }),
        );
        assert!(!r.contains("--remember"), "{r}");
        let at = r.find("clampd approve ").unwrap() + 15;
        let code = r[at..at + 5].to_owned();
        let (rc, out) = term(
            Cmd::Approve {
                code,
                remember: remember_opts(true),
            },
            &env,
            true,
            false,
            "y\n",
        );
        assert_eq!(rc, 1);
        assert!(out.contains("cannot be remembered"), "{out}");
    }

    #[test]
    fn trust_shows_what_it_enables_and_revoke_undoes_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = env(&dir);
        let project = dir.path().join("project");
        std::fs::create_dir_all(project.join(".clampd")).unwrap();
        std::fs::write(
            project.join(".clampd/profile.toml"),
            "[profile]\nmode = \"ci\"\n",
        )
        .unwrap();
        let cmd = || Cmd::Trust { revoke: false };
        let (rc, out) = term_in(cmd(), &env, project.join("src"), true, false, "n\n");
        assert_eq!(rc, 1);
        assert!(out.contains("profile.toml"), "{out}");
        let (rc, out) = term_in(cmd(), &env, project.clone(), true, false, "y\n");
        assert_eq!(rc, 0, "{out}");
        call(&env, &dir, 1, "Bash", json!({ "command": "ls" }));
        assert_eq!(last_decision(&env)["meta"]["mode"], json!("ci"));
        let (rc, _) = term_in(Cmd::Trust { revoke: true }, &env, project, true, false, "");
        assert_eq!(rc, 0);
        env.now += 5_000;
        call(&env, &dir, 1, "Bash", json!({ "command": "ls -la" }));
        assert_eq!(last_decision(&env)["meta"]["mode"], json!("laptop_dev"));
        intact(&env);
    }

    /// Spike S6b: a call held before `clampd trust` must be allowed by the
    /// repository's exception after it, in a new session.
    #[test]
    fn a_repository_exception_applies_once_trusted_after_a_hold() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = env(&dir);
        let project = dir.path().join("project");
        std::fs::create_dir_all(project.join(".git")).unwrap();
        std::fs::create_dir_all(project.join(".clampd")).unwrap();
        let dotenv = project.join(".env");
        std::fs::write(&dotenv, "FAKE=1\n").unwrap();
        std::fs::write(
            project.join(".clampd/exceptions.toml"),
            format!(
                "[[exception]]\nid = \"ex-ci-env\"\nguardrail = \"clampd.tier.guard_attended\"\n\
                 detector = \"clampd.fs.dotenv\"\ntool = \"Read\"\nmatch = {{ \"fs.path\" = {:?} }}\n\
                 created = \"2026-12-20\"\nexpires = \"2027-01-31\"\nreason = \"ci reads its fake .env\"\n\
                 created_by = \"maintainer\"\n",
                dotenv.display().to_string()
            ),
        )
        .unwrap();
        let read = || json!({ "file_path": dotenv.display().to_string() });
        assert_ne!(
            call(&env, &dir, 1, "Read", read()),
            "",
            "held while untrusted"
        );
        assert_eq!(last_decision(&env)["meta"]["repo"], json!("untrusted"));
        let (rc, out) = term_in(
            Cmd::Trust { revoke: false },
            &env,
            project,
            true,
            false,
            "y\n",
        );
        assert_eq!(rc, 0, "{out}");
        env.now += 5_000;
        let r = call(&env, &dir, 2, "Read", read());
        assert_eq!(last_decision(&env)["meta"]["repo"], json!("trusted"), "{r}");
        assert_eq!(r, "", "the trusted exception allows it");
    }

    #[test]
    fn enforce_raises_a_rule_in_the_user_profile() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = env(&dir);
        let project = dir.path().join("project");
        assert_eq!(
            call(
                &env,
                &dir,
                1,
                "Bash",
                json!({ "command": "cat /etc/passwd" })
            ),
            ""
        );
        let cmd = || Cmd::Enforce {
            rule: "clampd.fs.account_db".into(),
            to: None,
            repo: false,
        };
        let (rc, out) = term_in(cmd(), &env, project.clone(), true, false, "y\n");
        assert_eq!(rc, 0, "{out}");
        assert!(out.contains("recon.accounts: watch -> guard"), "{out}");
        let profile = std::fs::read_to_string(env.config_dir.join("profile.toml")).unwrap();
        assert!(
            profile.contains("[tiers]\nguard = [\"recon.accounts\"]"),
            "{profile}"
        );
        env.now += 5_000;
        let r = call(
            &env,
            &dir,
            1,
            "Bash",
            json!({ "command": "cat /etc/passwd" }),
        );
        assert!(r.contains("clampd approve "), "now held: {r}");
        // Already raised: nothing to do.
        let (rc, out) = term_in(
            Cmd::Enforce {
                rule: "clampd.fs.account_db".into(),
                to: Some("guard".into()),
                repo: false,
            },
            &env,
            project.clone(),
            true,
            false,
            "y\n",
        );
        assert_eq!(rc, 1);
        assert!(out.contains("already"), "{out}");
        // Unknown rule.
        let (rc, _) = term_in(
            Cmd::Enforce {
                rule: "acme.nope".into(),
                to: None,
                repo: false,
            },
            &env,
            project,
            true,
            false,
            "y\n",
        );
        assert_eq!(rc, 1);
        intact(&env);
    }

    #[test]
    fn enforce_all_leaves_observe_mode() {
        let dir = tempfile::tempdir().unwrap();
        let env = env(&dir);
        let (rc, out) = term(Cmd::EnforceAll, &env, true, false, "y\n");
        assert_eq!((rc, out.contains("Already enforcing")), (1, true), "{out}");
        let plan = changes::set_enforce(&env, true).unwrap().unwrap();
        changes::apply(&env, &plan).unwrap();
        let (rc, out) = term(Cmd::EnforceAll, &env, true, false, "n\n");
        assert_eq!(rc, 1, "{out}");
        let (rc, out) = term(Cmd::EnforceAll, &env, true, false, "y\n");
        assert_eq!(rc, 0, "{out}");
        let profile = std::fs::read_to_string(env.config_dir.join("profile.toml")).unwrap();
        assert!(profile.contains("enforce = \"enforce\""), "{profile}");
        let (rc, _) = term(Cmd::EnforceAll, &env, true, true, "y\n");
        assert_eq!(rc, 2, "refused in an agent's shell");
    }

    /// Doc 21 §2: suspend needs no terminal, resume does; a resume voids
    /// approvals given before it.
    #[test]
    fn suspend_anywhere_resume_at_a_terminal_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = env(&dir);
        let code = hold(&env, &dir, "/home/dev/.ssh/id_rsa");
        let mut out = Vec::new();
        assert_eq!(
            crate::containment::suspend(&env, crate::containment::Target::Last, &mut out),
            0
        );
        let said = String::from_utf8(out).unwrap();
        assert!(said.starts_with("Suspended "), "{said}");
        let short = said.split_whitespace().nth(1).unwrap().to_owned();
        // An approval given while suspended does not carry over.
        let (rc, _) = term(
            Cmd::Approve {
                code: code.clone(),
                remember: None,
            },
            &env,
            true,
            false,
            "y\n",
        );
        assert_eq!(rc, 0);
        for (tty, agent, want) in [
            (false, false, "needs an interactive terminal"),
            (true, true, "refused inside"),
        ] {
            let (rc, out) = term(
                Cmd::Resume {
                    id: Some(short.clone()),
                    all: false,
                },
                &env,
                tty,
                agent,
                "y\n",
            );
            assert_eq!(rc, 2, "{out}");
            assert!(out.contains(want), "{out}");
        }
        let (rc, out) = term(
            Cmd::Resume {
                id: Some(short.clone()),
                all: false,
            },
            &env,
            true,
            false,
            "y\n",
        );
        assert_eq!(rc, 0, "{out}");
        assert!(out.contains(&format!("Resumed {short}")), "{out}");
        env.now += 10_000;
        let again = hold(&env, &dir, "/home/dev/.ssh/id_rsa");
        assert_ne!(again, code, "held again, with a new code");
        // An unknown or active session is not resumed.
        let (rc, out) = term(
            Cmd::Resume {
                id: Some(short),
                all: false,
            },
            &env,
            true,
            false,
            "y\n",
        );
        assert_eq!(rc, 1, "{out}");
    }
}
