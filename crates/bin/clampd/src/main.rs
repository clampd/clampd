//! `clampd` command-line entry point.
//!
//! Modes (`hook`, `ci`, `proxy`, `mcp`, `cli`, `worker`) are added milestone by
//! milestone (doc 06, the implementation plan). M1 step 8 adds the
//! policy commands (doc 09).

#![forbid(unsafe_code)]

mod approve;
mod audit;
mod ci;
mod ci_network;
mod ci_step;
mod containment;
mod hook;
mod install;
mod mcp;
mod policy;
mod proxy;
mod receipt;
mod status;

use std::io::Write as _;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "clampd",
    version,
    about = "Decide, hold, contain and prove AI agent tool calls"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Approve a held call once; without a code, go through every held
    /// call (you, in your own terminal; doc 10 §7).
    Approve {
        /// The code from the agent's message.
        code: Option<String>,
        /// Also allow calls like this one, for 30 days by default.
        #[arg(long, requires = "code")]
        remember: bool,
        /// With --remember: write to ~/.config/clampd/ instead of the repository.
        #[arg(long, requires = "remember")]
        user: bool,
        /// With --remember: a glob instead of the exact value (one value only).
        #[arg(long, requires = "remember")]
        pattern: Option<String>,
        /// With --remember: days it lasts (at most 90).
        #[arg(long, requires = "remember")]
        days: Option<u32>,
        /// With --remember: why the call is fine (asked for when missing).
        #[arg(long, requires = "remember")]
        reason: Option<String>,
    },
    /// Check the local evidence (doc 10 §8).
    #[command(subcommand)]
    Audit(audit::Command),
    /// Deny a held call (you, in your own terminal).
    Deny {
        /// The code from the agent's message.
        code: String,
    },
    /// Set up and finish a CI job around an agent (doc 11; the GitHub
    /// Action runs these).
    #[command(subcommand)]
    Ci(ci::Command),
    /// Decide one coding-agent tool call (run by the agent's hook, doc 10).
    Hook {
        /// The client: claude-code, copilot or grok-build (also `cursor`).
        client: String,
    },
    /// MCP servers behind Clampd (doc 15): `clampd mcp wrap` sets them up;
    /// `clampd mcp --name <name> -- <command>` is what a wrapped entry runs
    /// (started by the MCP client, not by people), and its tool calls are
    /// decided like hook calls.
    #[command(args_conflicts_with_subcommands = true)]
    Mcp {
        #[command(subcommand)]
        action: Option<mcp::Action>,
        /// The server's name in the client's config (tools are decided as
        /// mcp__<name>__<tool>).
        #[arg(long)]
        name: Option<String>,
        /// The server's command and arguments, after --.
        #[arg(last = true)]
        command: Vec<std::ffi::OsString>,
    },
    /// The network proxy (doc 16): decides each connection the agent's
    /// processes open. Started by `clampd ci init --network`, not by people.
    #[command(hide = true)]
    Proxy {
        /// The address to listen on.
        #[arg(long)]
        listen: std::net::SocketAddr,
        /// Send every connection here instead of its original destination
        /// (for tests on a machine without the redirect rules).
        #[arg(long)]
        to: Option<std::net::SocketAddr>,
        /// Also run the job's DNS resolver here, UDP and TCP (doc 16 §10.2):
        /// each name is decided, and connections are checked against its
        /// answers.
        #[arg(long, requires = "upstream")]
        dns: Option<std::net::SocketAddr>,
        /// Where the resolver forwards the names it allows.
        #[arg(long, requires = "dns")]
        upstream: Option<std::net::SocketAddr>,
        /// Started by `ci init --network`: the session and the checkout
        /// come from the root-owned marker, not the environment.
        #[arg(long)]
        system: bool,
    },
    /// Check, test and simulate policy (doc 09).
    #[command(subcommand)]
    Policy(policy::Command),
    /// Trust this repository's .clampd/ in full, as it is now (you, in your
    /// own terminal; doc 10 §5.2).
    Trust {
        /// Stop trusting it.
        #[arg(long)]
        revoke: bool,
    },
    /// Raise a rule's labels one tier, or to --to (you, in your own
    /// terminal; doc 10 §10).
    Enforce {
        /// A detector id, as in `clampd policy lint`.
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        rule: Option<String>,
        /// Leave observe mode: enforce every rule at its tier.
        #[arg(long)]
        all: bool,
        /// The tier: watch, guard or block.
        #[arg(long)]
        to: Option<String>,
        /// Write the repository's trusted profile instead of yours.
        #[arg(long)]
        repo: bool,
    },
    /// Install the Claude Code hook (user scope: every repository), or with
    /// --grok-build the Grok Build (formerly Cursor) hook, or with --copilot
    /// the GitHub Copilot hook.
    Install {
        /// This repository's .claude/settings.json instead (committed).
        #[arg(long, conflicts_with_all = ["local", "grok_build", "copilot"])]
        project: bool,
        /// Grok Build's ~/.cursor/hooks.json instead (every workspace).
        #[arg(long, conflicts_with_all = ["local", "copilot"])]
        grok_build: bool,
        /// Copilot's ~/.copilot/hooks/clampd.json instead (every folder).
        #[arg(long, conflicts_with = "local")]
        copilot: bool,
        /// This checkout's .claude/settings.local.json instead (not committed).
        #[arg(long)]
        local: bool,
        /// Check and record every call but block none, until
        /// `clampd enforce --all`.
        #[arg(long)]
        observe: bool,
    },
    /// Remove the Claude Code hook, or with --grok-build or --copilot that
    /// client's hook (you, in your own terminal).
    Uninstall {
        /// From this repository's .claude/settings.json.
        #[arg(long, conflicts_with_all = ["local", "grok_build", "copilot"])]
        project: bool,
        /// From Grok Build's ~/.cursor/hooks.json.
        #[arg(long, conflicts_with_all = ["local", "copilot"])]
        grok_build: bool,
        /// From Copilot's ~/.copilot/hooks/clampd.json.
        #[arg(long, conflicts_with = "local")]
        copilot: bool,
        /// From this checkout's .claude/settings.local.json.
        #[arg(long)]
        local: bool,
    },
    /// Suspend an agent session, or every session on this machine: its
    /// calls are refused and the agent is told to stop (doc 21).
    Suspend {
        /// A session id from `clampd status` (the 6 characters it shows).
        id: Option<String>,
        /// The session with the most recent call.
        #[arg(long, conflicts_with_all = ["id", "all"])]
        last: bool,
        /// Every session on this machine, and new ones.
        #[arg(long, conflicts_with = "id")]
        all: bool,
    },
    /// Resume a suspended session, or the machine (you, in your own
    /// terminal).
    Resume {
        /// A suspended session's id from `clampd status`.
        id: Option<String>,
        /// The machine (after `clampd suspend --all`).
        #[arg(long, conflicts_with = "id")]
        all: bool,
    },
    /// What is installed and active here, and what the rules did in the
    /// last 7 days. Exit 1 when something needs attention.
    Status,
    /// Show decisions as they happen.
    Watch {
        /// Decisions from today to show first.
        #[arg(long, default_value_t = 20)]
        last: usize,
        /// Print and exit instead of following.
        #[arg(long)]
        no_follow: bool,
        /// Only calls a rule matched, or that were not plain allows.
        #[arg(long)]
        matched: bool,
    },
    /// Print the version.
    Version,
}

/// Stack for the command thread. Cedar refuses to evaluate when
/// `stacker::remaining_stack()` reports less than 100 KiB, and on a static
/// musl build the main thread's stack is misreported, so on Linux every
/// command that compiles the policy failed with "recursion limit reached"
/// (found 2026-12-23 recording the site's demo). A spawned thread's stack
/// is known exactly.
const STACK: usize = 32 * 1024 * 1024;

fn main() -> ExitCode {
    match std::thread::Builder::new()
        .name("clampd".into())
        .stack_size(STACK)
        .spawn(run)
    {
        Ok(t) => t.join().unwrap_or(ExitCode::from(2)),
        Err(e) => {
            eprintln!("clampd: cannot start: {e}");
            ExitCode::from(2)
        }
    }
}

fn run() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return ExitCode::from(code);
        }
    };
    // The MCP relay writes stdout from its own threads: no lock held here.
    if let Command::Mcp {
        action: None,
        name,
        command,
    } = &cli.command
    {
        let Some(name) = name else {
            eprintln!(
                "clampd mcp: give --name <name> -- <command>, or a subcommand (wrap, unwrap, list)"
            );
            return ExitCode::from(2);
        };
        return ExitCode::from(mcp::run(name, command));
    }
    // The proxy runs until stopped, and never writes stdout.
    if let Command::Proxy {
        listen,
        to,
        dns,
        upstream,
        system,
    } = &cli.command
    {
        let dns = dns.zip(*upstream);
        return ExitCode::from(proxy::run(*listen, *to, dns, *system));
    }
    let out = std::io::stdout();
    let mut out = out.lock();
    let code = match cli.command {
        Command::Version => {
            let _ = writeln!(out, "clampd {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Command::Approve {
            code,
            remember,
            user,
            pattern,
            days,
            reason,
        } => approve::run_real(
            match code {
                None => approve::Cmd::Pending,
                Some(code) => approve::Cmd::Approve {
                    code,
                    remember: remember.then_some(approve::Remember {
                        user,
                        pattern,
                        days,
                        reason,
                    }),
                },
            },
            &mut out,
        ),
        Command::Trust { revoke } => approve::run_real(approve::Cmd::Trust { revoke }, &mut out),
        Command::Enforce {
            rule,
            all,
            to,
            repo,
        } => approve::run_real(
            match rule {
                Some(rule) if !all => approve::Cmd::Enforce { rule, to, repo },
                _ => approve::Cmd::EnforceAll,
            },
            &mut out,
        ),
        Command::Install {
            project,
            local,
            grok_build,
            copilot,
            observe,
        } => approve::run_real(
            approve::Cmd::Install {
                scope: scope(project, local, grok_build, copilot),
                observe,
            },
            &mut out,
        ),
        Command::Uninstall {
            project,
            local,
            grok_build,
            copilot,
        } => approve::run_real(
            approve::Cmd::Uninstall {
                scope: scope(project, local, grok_build, copilot),
            },
            &mut out,
        ),
        Command::Status => match hook::env() {
            Some(env) => {
                status::status(&env, &std::env::current_dir().unwrap_or_default(), &mut out)
            }
            None => 2,
        },
        Command::Watch {
            last,
            no_follow,
            matched,
        } => match hook::env() {
            Some(env) => status::watch(&env, last, !no_follow, matched, &mut out),
            None => 2,
        },
        Command::Deny { code } => approve::run_real(approve::Cmd::Deny(code), &mut out),
        Command::Suspend { id, last, all } => match hook::env() {
            Some(env) => containment::suspend(
                &env,
                match (id, last, all) {
                    (_, _, true) => containment::Target::All,
                    (_, true, _) => containment::Target::Last,
                    (Some(id), _, _) => containment::Target::Id(id),
                    (None, false, false) => containment::Target::Missing,
                },
                &mut out,
            ),
            None => 2,
        },
        Command::Resume { id, all } => {
            approve::run_real(approve::Cmd::Resume { id, all }, &mut out)
        }
        Command::Audit(cmd) => audit::run(cmd, &mut out),
        Command::Ci(cmd) => ci::run(cmd, &mut out),
        Command::Hook { client } => hook::run(&client, &mut out),
        Command::Mcp {
            action: Some(mcp::Action::Wrap { project, server }),
            ..
        } => approve::run_real(approve::Cmd::McpWrap { project, server }, &mut out),
        Command::Mcp {
            action: Some(mcp::Action::Unwrap { project, server }),
            ..
        } => approve::run_real(approve::Cmd::McpUnwrap { project, server }, &mut out),
        Command::Mcp {
            action: Some(mcp::Action::List { project }),
            ..
        } => match hook::env() {
            Some(env) => mcp::list(
                &env,
                &std::env::current_dir().unwrap_or_default(),
                project,
                &mut out,
            ),
            None => 2,
        },
        // The relay ran before stdout was locked (above).
        Command::Mcp { action: None, .. } | Command::Proxy { .. } => 2,
        Command::Policy(cmd) => policy::run(cmd, &mut out),
    };
    let _ = out.flush();
    ExitCode::from(code)
}

fn scope(
    project: bool,
    local: bool,
    grok_build: bool,
    copilot: bool,
) -> clampd_hook::install::Scope {
    use clampd_hook::install::Scope;
    if copilot {
        return Scope::Copilot;
    }
    match (project, local, grok_build) {
        (_, _, true) => Scope::GrokBuild,
        (true, _, _) => Scope::Project,
        (_, true, _) => Scope::Local,
        _ => Scope::User,
    }
}
