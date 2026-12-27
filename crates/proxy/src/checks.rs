//! The proxy's checks through the hook (doc 16 §9): decisions by
//! [`clampd_hook::run::decide`], records by
//! [`clampd_hook::run::record_connection`], with a fresh [`Env`] each time
//! (the time, and a CI marker written since).

use clampd_hook::protocol::{Answer, HookCall};
use clampd_hook::run::Env;
use serde_json::{Map, Value, json};

use crate::connect::{Closed, Connection};
use crate::relay::Checks;

/// The checks of the hook.
pub struct HookChecks {
    env: Box<dyn Fn() -> Option<Env> + Send + Sync>,
    session: String,
}

impl std::fmt::Debug for HookChecks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HookChecks")
    }
}

impl HookChecks {
    /// Checks for this session that build their environment with `env`;
    /// `None` (no `HOME`) refuses every connection.
    #[must_use]
    pub fn new(session: String, env: Box<dyn Fn() -> Option<Env> + Send + Sync>) -> Self {
        Self { env, session }
    }

    fn record(&self, conn: Option<&Connection>, mut meta: Map<String, Value>) {
        let Some(env) = (self.env)() else { return };
        if let Some(c) = conn {
            meta.insert("dest".into(), json!(c.dest.to_string()));
            meta.insert("name".into(), json!(c.name));
        }
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            clampd_hook::run::record_connection(&env, &self.session, meta);
        }));
    }
}

impl Checks for HookChecks {
    fn decide(&self, call: &HookCall) -> Answer {
        let Some(env) = (self.env)() else {
            return Answer::Deny("HOME is not set".into());
        };
        // A panic in a check must not stop the proxy: the connection is refused.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            clampd_hook::run::decide(call, &env)
        }))
        .unwrap_or_else(|_| Answer::Deny("internal error".into()))
    }

    fn closed(&self, conn: &Connection, closed: &Closed) {
        let mut meta = Map::new();
        meta.insert("event".into(), json!("closed"));
        meta.insert("bytes_out".into(), json!(closed.bytes_out));
        meta.insert("bytes_in".into(), json!(closed.bytes_in));
        meta.insert("ms".into(), json!(closed.ms));
        self.record(Some(conn), meta);
    }

    fn failed(&self, conn: Option<&Connection>, why: &str) {
        let mut meta = Map::new();
        meta.insert("event".into(), json!("reset"));
        meta.insert("why".into(), json!(why));
        self.record(conn, meta);
    }
}
