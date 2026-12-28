//! Suspending and resuming (doc 21 §2, §11): what `clampd suspend` and
//! `resume` do with the store and the evidence. Who may run them (anyone
//! may suspend; only a person at a terminal may resume) is checked by the
//! binary.

use std::fs;
use std::io::Write as _;

use clampd_local::containment::{FLAG_FILE, MACHINE};
use clampd_local::evidence::Kind;
use serde_json::{Map, json};

pub use clampd_local::containment::Contained;

use crate::approve::Refused;
use crate::run::{Env, Local, user_mode_is_managed};

fn record(local: &Local, env: &Env, scope: &str, level: &str, reason: &str, epoch: u64) {
    let mut meta = Map::new();
    meta.insert("scope".into(), json!(scope));
    meta.insert("level".into(), json!(level));
    meta.insert("actor".into(), json!("user"));
    meta.insert("reason".into(), json!(reason));
    meta.insert("epoch".into(), json!(epoch));
    local.append(Kind::Containment, env.now, meta, b"");
}

fn open(env: &Env) -> (Local, Option<String>) {
    let mut fails = Vec::new();
    let local = Local::open(env, user_mode_is_managed(&env.config_dir), &mut fails);
    let why = fails.into_iter().next().map(|f| f.detail);
    (local, why)
}

/// Suspend a session id, or the machine ([`MACHINE`]), and record it.
/// Returns the epoch; 0 when only the machine's flag file could be written
/// (the state database is unusable, OI-151).
///
/// # Errors
/// The store failed (and, for the machine, the flag file too).
pub fn suspend(env: &Env, scope: &str, reason: &str, client: Option<&str>) -> Result<u64, Refused> {
    let (mut local, why) = open(env);
    let written = match local.store.as_mut() {
        Some(s) => s
            .suspend(scope, "user", reason, client, env.now)
            .map_err(|e| Refused::Store(e.to_string())),
        None => Err(Refused::Store(why.unwrap_or_default())),
    };
    match written {
        Ok(epoch) => {
            record(&local, env, scope, "suspend", reason, epoch);
            Ok(epoch)
        }
        Err(e) if scope == MACHINE => write_flag(env, reason).map(|()| 0).map_err(|_| e),
        Err(e) => Err(e),
    }
}

fn write_flag(env: &Env, reason: &str) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    fs::create_dir_all(&env.state_dir)?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(env.state_dir.join(FLAG_FILE))?;
    f.write_all(reason.as_bytes())
}

/// Resume a session id, or the machine, and record it. `None` when it was
/// not suspended.
///
/// # Errors
/// The store failed (for the machine: and its flag file could not be
/// removed either).
pub fn resume(env: &Env, scope: &str) -> Result<Option<u64>, Refused> {
    let (mut local, why) = open(env);
    let done = match local.store.as_mut() {
        Some(s) => s
            .resume(scope, "user", env.now)
            .map_err(|e| Refused::Store(e.to_string())),
        None => Err(Refused::Store(why.unwrap_or_default())),
    };
    match done {
        Ok(Some(epoch)) => {
            record(&local, env, scope, "observe", "resumed", epoch);
            Ok(Some(epoch))
        }
        Ok(None) => Ok(None),
        Err(e) if scope == MACHINE => match fs::remove_file(env.state_dir.join(FLAG_FILE)) {
            Ok(()) => Ok(Some(0)),
            Err(n) if n.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(e),
        },
        Err(e) => Err(e),
    }
}

/// What is suspended now: rows of the store, and the machine's flag file
/// when the store cannot say.
///
/// # Errors
/// The store failed and there is no flag file.
pub fn suspended(env: &Env) -> Result<Vec<Contained>, Refused> {
    let flag = clampd_local::containment::machine_flag(&env.state_dir);
    let db = env.state_dir.join("state.db");
    let rows = if db.exists() {
        clampd_local::Store::open(&db)
            .and_then(|s| s.containments(env.now))
            .map_err(|e| Refused::Store(e.to_string()))
    } else {
        Ok(Vec::new())
    };
    let mut rows = match (rows, &flag) {
        (Ok(r), _) => r,
        (Err(_), Some(_)) => Vec::new(),
        (Err(e), None) => return Err(e),
    };
    rows.retain(|c| c.suspended);
    if let Some(reason) = flag
        && !rows.iter().any(|c| c.scope == MACHINE)
    {
        rows.push(Contained {
            scope: MACHINE.to_owned(),
            suspended: true,
            epoch: 0,
            since: 0,
            actor: "user".to_owned(),
            reason,
            client: None,
        });
    }
    Ok(rows)
}
