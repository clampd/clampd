//! Resolving held calls (doc 10 §7.1): what `clampd approve` and `deny`
//! do with the store and the evidence. Who may run them (a person
//! at a terminal, §7.3) is checked by the binary.

use clampd_local::evidence::Kind;
use clampd_local::{Approval, ResolveError, Store};
use serde_json::{Map, json};

use crate::run::{Env, Local, user_mode_is_managed};

/// Why a code could not be resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// No state database: nothing has been held on this machine.
    NoState,
    /// The store failed.
    Store(String),
    /// The code cannot be resolved.
    Code(ResolveError),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoState => f.write_str("no call has been held on this machine"),
            Self::Store(e) => write!(f, "the state database could not be used: {e}"),
            Self::Code(e) => e.fmt(f),
        }
    }
}

fn store(env: &Env) -> Result<Store, Refused> {
    let path = env.state_dir.join("state.db");
    if !path.exists() {
        return Err(Refused::NoState);
    }
    Store::open(&path).map_err(|e| Refused::Store(e.to_string()))
}

/// Held calls waiting for the user, oldest first.
///
/// # Errors
/// No state database, or the store failed.
pub fn pending(env: &Env) -> Result<Vec<Approval>, Refused> {
    match store(env) {
        Err(Refused::NoState) => Ok(Vec::new()),
        Err(e) => Err(e),
        Ok(s) => s
            .open_approvals(env.now)
            .map_err(|e| Refused::Store(e.to_string())),
    }
}

/// The approval with this code, if any.
///
/// # Errors
/// No state database, or the store failed.
pub fn find(env: &Env, code: &str) -> Result<Option<Approval>, Refused> {
    store(env)?
        .approval(code)
        .map_err(|e| Refused::Store(e.to_string()))
}

/// Approve (once) or deny a held call, and record it in evidence.
///
/// # Errors
/// No state database, the store failed, or the code is unknown, expired or
/// already resolved.
pub fn resolve(env: &Env, code: &str, approve: bool) -> Result<Approval, Refused> {
    if !env.state_dir.join("state.db").exists() {
        return Err(Refused::NoState);
    }
    let managed = user_mode_is_managed(&env.config_dir);
    let mut fails = Vec::new();
    let mut local = Local::open(env, managed, &mut fails);
    let Some(store) = local.store.as_mut() else {
        return Err(Refused::Store(
            fails.first().map(|f| f.detail.clone()).unwrap_or_default(),
        ));
    };
    let a = store
        .resolve(code, approve, "user", env.now)
        .map_err(|e| Refused::Store(e.to_string()))?
        .map_err(Refused::Code)?;
    let mut meta = Map::new();
    meta.insert("approval".into(), json!(a.code));
    meta.insert("state".into(), json!(a.status.as_str()));
    meta.insert("by".into(), json!("user"));
    meta.insert("bnd".into(), json!(a.request.binding.to_string()));
    local.append(Kind::ApprovalResolved, env.now, meta, b"");
    Ok(a)
}
