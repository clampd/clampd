//! `clampd hook <client>` (doc 10 §4): one hook call, run by the client,
//! not by people.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use clampd_hook::protocol::MAX_INPUT;
use clampd_hook::{Client, Env, guard};

/// Temp directories, as named and as the real path (as in `simulate`).
fn tmp_roots() -> Vec<String> {
    roots_of([std::env::temp_dir(), PathBuf::from("/tmp")])
}

fn roots_of(dirs: [PathBuf; 2]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in dirs {
        for p in [Some(t.clone()), std::fs::canonicalize(&t).ok()]
            .into_iter()
            .flatten()
        {
            let s = p.display().to_string().trim_end_matches('/').to_owned();
            if !s.is_empty() && !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

pub(crate) fn env() -> Option<Env> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    // `ci init --network` (doc 16 §10.1): run through `sudo`, which passes
    // the agent's variables through, so nothing comes from the environment:
    // the job's values are the root-owned marker's.
    if let Some(run) =
        clampd_hook::ci::CiRun::load(&[clampd_hook::ci::SYSTEM_MARKER.into()]).filter(|r| r.network)
    {
        return Some(Env {
            state_dir: PathBuf::from(clampd_hook::ci::SYSTEM_STATE),
            config_dir: PathBuf::from(clampd_hook::ci::SYSTEM_CONFIG),
            home: PathBuf::from(&run.home),
            tmp_roots: roots_of([PathBuf::from(&run.temp), PathBuf::from("/tmp")]),
            now,
            attended: Some(false),
            ci: Some(run),
            client_env: clampd_hook::run::ClientEnv::default(),
        });
    }
    let home = PathBuf::from(std::env::var_os("HOME").filter(|h| !h.is_empty())?);
    // A `ci init --system` run: state and the user policy are root-owned
    // (doc 11 §6). Only root can create the marker, so no variable an agent
    // or a repository sets can move them.
    let system = std::path::Path::new(clampd_hook::ci::SYSTEM_MARKER).exists();
    let config = if system {
        PathBuf::from(clampd_hook::ci::SYSTEM_CONFIG)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .filter(|h| !h.is_empty())
            .map_or_else(|| home.join(".config"), PathBuf::from)
            .join("clampd")
    };
    let state_dir = if system {
        PathBuf::from(clampd_hook::ci::SYSTEM_STATE)
    } else {
        home.join(".clampd")
    };
    let ci = clampd_hook::ci::CiRun::load(&clampd_hook::ci::CiRun::paths(&state_dir));
    Some(Env {
        state_dir,
        config_dir: config,
        home,
        tmp_roots: tmp_roots(),
        now,
        attended: match std::env::var("CLAUDE_CODE_SESSION_ATTENDED").as_deref() {
            Ok("1") => Some(true),
            Ok("0") => Some(false),
            _ => None,
        },
        ci,
        client_env: client_env(),
    })
}

/// What the environment says about the client (doc 10 §4.5).
fn client_env() -> clampd_hook::run::ClientEnv {
    let set = |k: &str| {
        std::env::var(k).is_ok_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true"))
    };
    clampd_hook::run::ClientEnv {
        copilot: std::env::var("COPILOT_CLI").as_deref() == Ok("1"),
        ci_variable: set("CI") || set("GITHUB_ACTIONS"),
        copilot_home: std::env::var_os("COPILOT_HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from),
    }
}

/// The deadline; debug builds read `CLAMPD_HOOK_DEADLINE_MS` so tests of
/// the timeout path run quickly.
fn deadline() -> std::time::Duration {
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var("CLAMPD_HOOK_DEADLINE_MS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return std::time::Duration::from_millis(ms);
    }
    guard::DEADLINE
}

pub(crate) fn run(client: &str, out: &mut impl Write) -> u8 {
    let Some(client) = Client::from_name(client) else {
        eprintln!("clampd: unknown client {client:?}; supported: claude-code, grok-build, copilot");
        return 2;
    };
    // One byte more than the limit, so an oversized input is seen as such.
    let mut input = Vec::new();
    let read = std::io::stdin()
        .lock()
        .take(MAX_INPUT as u64 + 1)
        .read_to_end(&mut input);
    let rendered = match (read, env()) {
        (Ok(_), Some(env)) => guard::run_guarded(client, input, env, deadline()),
        _ => clampd_hook::protocol::render(
            client,
            &clampd_hook::protocol::Answer::Deny(
                "Clampd could not read this hook call or HOME is not set, so it is blocked.".into(),
            ),
        ),
    };
    let _ = out.write_all(rendered.stdout.as_bytes());
    rendered.exit
}
