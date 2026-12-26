//! `clampd mcp --name <name> -- <command> [args…]` (doc 15): run an MCP
//! server behind Clampd. Started by the MCP client from its config, not by
//! people.

use std::ffi::OsString;
use std::sync::Arc;

use clampd_mcp::serve::{self, Server};
use clampd_mcp::{HookChecks, Relay};

/// The session the wrapper decides in: the client's own when it says
/// (Claude Code's `CLAUDE_CODE_SESSION_ID`, the hook's `session_id`, spike
/// S12 §2), otherwise one for this MCP session.
fn session() -> String {
    std::env::var("CLAUDE_CODE_SESSION_ID")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
            format!("mcp-{}", hex(&clampd_hook::ids::random::<8>(now)))
        })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The working directory calls are decided with: the project Claude Code
/// names, otherwise the one the client started the server in.
fn cwd() -> Option<String> {
    std::env::var_os("CLAUDE_PROJECT_DIR")
        .filter(|d| !d.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .filter(|d| d.is_absolute())
        .map(|d| d.display().to_string())
}

/// The key a server's pins are kept under (doc 15 §3): its name and command
/// line, so two servers with the same name do not share pins.
fn server_id(name: &str, command: &[OsString]) -> String {
    let parts: Vec<String> = std::iter::once(name.to_owned())
        .chain(command.iter().map(|c| c.to_string_lossy().into_owned()))
        .collect();
    let digest = clampd_contracts::CallBinding::compute("mcp.server", &serde_json::json!(parts))
        .map(|b| clampd_contracts::primitives::Sha256Digest(*b.digest()).to_string())
        .unwrap_or_default();
    format!(
        "{}:{}",
        clampd_mcp::relay::server_name(name),
        &digest[..digest.len().min(16)]
    )
}

/// Take this server's wrapper lock; held until the returned file is
/// dropped (or the process ends).
fn hold_lock(session: &str, name: &str) -> Option<std::fs::File> {
    let env = crate::hook::env()?;
    let path = clampd_hook::mcp_config::wrapper_lock(
        &env.state_dir,
        session,
        &clampd_mcp::relay::server_name(name),
    );
    std::fs::create_dir_all(path.parent()?).ok()?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .ok()?;
    f.try_lock().ok()?;
    Some(f)
}

pub(crate) fn run(name: &str, command: &[OsString]) -> u8 {
    let Some((program, args)) = command.split_first() else {
        eprintln!("clampd mcp: give the server's command after --");
        return 2;
    };
    // In a Claude Code session, hold this server's lock while running, so
    // the hook leaves its calls to this wrapper (doc 15 §6).
    let _lock = std::env::var("CLAUDE_CODE_SESSION_ID")
        .ok()
        .filter(|s| !s.is_empty())
        .and_then(|s| hold_lock(&s, name));
    let checks = HookChecks::new(Box::new(crate::hook::env));
    let relay = Arc::new(Relay::new(
        name,
        server_id(name, command),
        session(),
        cwd(),
        checks,
    ));
    let server = Server {
        command: program.clone(),
        args: args.to_vec(),
    };
    match serve::serve(relay, &server, std::io::stdin(), std::io::stdout()) {
        Ok(code) => u8::try_from(code.clamp(0, 255)).unwrap_or(1),
        Err(e) => {
            eprintln!(
                "clampd mcp: could not start {}: {e}",
                program.to_string_lossy()
            );
            1
        }
    }
}

/// `clampd mcp wrap|unwrap|list` (doc 15 §5).
#[derive(clap::Subcommand)]
pub(crate) enum Action {
    /// Run your MCP servers through Clampd: rewrites each local server's
    /// entry in Claude Code, Claude Desktop, Cursor and VS Code configs
    /// (a backup is kept). You, in your own terminal.
    Wrap {
        /// This repository's .mcp.json, .cursor/mcp.json and
        /// .vscode/mcp.json instead (often committed: everyone who uses them
        /// then needs clampd).
        #[arg(long)]
        project: bool,
        /// Only this server (its name in the config).
        #[arg(long)]
        server: Option<String>,
    },
    /// Put wrapped MCP servers back as they were. You, in your own terminal.
    Unwrap {
        /// This repository's files instead.
        #[arg(long)]
        project: bool,
        /// Only this server.
        #[arg(long)]
        server: Option<String>,
    },
    /// Show which MCP servers run through Clampd.
    List {
        /// Also this repository's files.
        #[arg(long)]
        project: bool,
    },
}

fn files(
    env: &clampd_hook::Env,
    cwd: &std::path::Path,
    project: bool,
    also_user: bool,
) -> Vec<clampd_mcp::config::ConfigFile> {
    let root = project.then(|| clampd_hook::workspace::root_of(cwd));
    clampd_mcp::config::known_files(&env.home, root.as_deref(), cfg!(target_os = "macos"))
        .into_iter()
        .filter(|f| {
            if project {
                f.project || also_user
            } else {
                !f.project
            }
        })
        .collect()
}

fn shown(path: &std::path::Path, home: &std::path::Path) -> String {
    path.strip_prefix(home).map_or_else(
        |_| path.display().to_string(),
        |p| format!("~/{}", p.display()),
    )
}

/// Wrap (or unwrap) the servers in each known config file: back up, check
/// the file did not change since it was read (Claude Code rewrites
/// `~/.claude.json` while it runs), write atomically.
pub(crate) fn edit(
    env: &clampd_hook::Env,
    t: &mut crate::approve::Terminal<'_>,
    project: bool,
    server: Option<&str>,
    wrapping: bool,
) -> u8 {
    use clampd_hook::install::{hash, write_atomic};
    let command = if !wrapping {
        String::new()
    } else if project {
        // A committed file must not name this user's home: other people
        // run it too, with clampd on their PATH.
        "clampd".to_owned()
    } else {
        match crate::install::place(env, &crate::install::facts().exe) {
            Ok(link) => link.display().to_string(),
            Err(e) => {
                t.say(&format!("clampd mcp wrap: {e}"));
                return 2;
            }
        }
    };
    let mut changed_any = false;
    let mut failed = false;
    for f in files(env, &t.cwd.clone(), project, false) {
        let Ok(original) = std::fs::read(&f.path) else {
            continue;
        };
        let name = shown(&f.path, &env.home);
        let Ok(text) = String::from_utf8(original.clone()) else {
            t.say(&format!("{name}: not UTF-8 text; left as it is"));
            failed = true;
            continue;
        };
        let result = if wrapping {
            clampd_mcp::config::wrap(&text, &f, &command, server)
        } else {
            clampd_mcp::config::unwrap(&text, &f, server)
        };
        let e = match result {
            Ok(e) => e,
            Err(why) => {
                t.say(&format!("{name}: {why}"));
                failed = true;
                continue;
            }
        };
        if e.changed.is_empty() {
            continue;
        }
        let dir = env.state_dir.join("backups");
        let backup = dir.join(format!("{}-mcp-{}.json", env.now, &hash(&original)[..16]));
        let saved = std::fs::create_dir_all(&dir)
            .map_err(|e| e.to_string())
            .and_then(|()| write_atomic(&backup, &original));
        if let Err(why) = saved {
            t.say(&format!(
                "{name}: could not back it up ({why}); left as it is"
            ));
            failed = true;
            continue;
        }
        if std::fs::read(&f.path).ok().as_deref() != Some(original.as_slice()) {
            t.say(&format!(
                "{name}: it changed while Clampd was editing it ({} writes it while running); left as it is. Run the command again.",
                f.client.title()
            ));
            failed = true;
            continue;
        }
        if let Err(why) = write_atomic(&f.path, e.text.as_bytes()) {
            t.say(&format!("{name}: {why}"));
            failed = true;
            continue;
        }
        changed_any = true;
        let names: Vec<String> = e
            .changed
            .iter()
            .map(|(p, n)| {
                if p.is_empty() {
                    n.clone()
                } else {
                    format!("{n} (project {p})")
                }
            })
            .collect();
        t.say(&format!(
            "{} ({name}): {} {}. This takes effect {}. Backup: {}",
            f.client.title(),
            if wrapping { "wrapped" } else { "unwrapped" },
            names.join(", "),
            f.client.reload(),
            backup.display()
        ));
    }
    if !changed_any && !failed {
        t.say(match (wrapping, server) {
            (true, Some(_)) => "No local MCP server by that name to wrap.",
            (true, None) => {
                "No local MCP servers to wrap (`clampd mcp list` shows what Clampd found)."
            }
            (false, Some(_)) => "No wrapped MCP server by that name.",
            (false, None) => "No wrapped MCP servers.",
        });
    }
    if wrapping && changed_any && project {
        t.say("These files may be committed: everyone who uses them needs clampd on their PATH, or the servers will not start.");
    }
    if failed { 1 } else { 0 }
}

/// `clampd mcp list`.
pub(crate) fn list(
    env: &clampd_hook::Env,
    cwd: &std::path::Path,
    project: bool,
    out: &mut dyn std::io::Write,
) -> u8 {
    use clampd_mcp::config::State;
    let mut any = false;
    for f in files(env, cwd, project, true) {
        let Ok(text) = std::fs::read_to_string(&f.path) else {
            continue;
        };
        let name = shown(&f.path, &env.home);
        match clampd_mcp::config::servers(&text, &f) {
            Ok(servers) if servers.is_empty() => {}
            Ok(servers) => {
                any = true;
                let _ = writeln!(out, "{} ({name}):", f.client.title());
                for s in servers {
                    let state = match s.state {
                        State::Wrapped => "wrapped",
                        State::Unwrapped => "NOT wrapped (`clampd mcp wrap`)",
                        State::Remote => "remote, not wrapped (only local servers can be)",
                    };
                    let place = if s.project.is_empty() {
                        String::new()
                    } else {
                        format!(" [project {}]", s.project)
                    };
                    let _ = writeln!(out, "  {}{place}: {state}", s.name);
                }
            }
            Err(e) => {
                any = true;
                let _ = writeln!(out, "{} ({name}): {e}", f.client.title());
            }
        }
    }
    if !any {
        let _ = writeln!(
            out,
            "No MCP servers found in Claude Code, Claude Desktop, Cursor or VS Code configs."
        );
    }
    0
}

/// Wrapped and not-wrapped local servers in the user's configs, for
/// `clampd status`.
pub(crate) fn counts(env: &clampd_hook::Env, cwd: &std::path::Path) -> (usize, usize) {
    use clampd_mcp::config::State;
    let mut n = (0, 0);
    for f in files(env, cwd, false, false) {
        let Ok(text) = std::fs::read_to_string(&f.path) else {
            continue;
        };
        for s in clampd_mcp::config::servers(&text, &f).unwrap_or_default() {
            match s.state {
                State::Wrapped => n.0 += 1,
                State::Unwrapped => n.1 += 1,
                State::Remote => {}
            }
        }
    }
    n
}
