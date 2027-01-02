//! The proxy's checks through the hook (doc 16 §9): decisions by
//! [`clampd_hook::run::decide`], records by
//! [`clampd_hook::run::record_connection`], with a fresh [`Env`] each time
//! (the time, and a CI marker written since).

use clampd_hook::protocol::{Answer, HookCall};
use clampd_hook::run::Env;
use serde_json::{Map, Value, json};

use crate::connect::{Closed, Connection};
use crate::relay::Checks;

/// A line on stderr (the proxy's log); never panics if stderr is gone.
fn log(line: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "clampd proxy: {line}");
}

/// The session the proxy decides in once the run is finalized.
#[must_use]
pub fn after_finalize(session: &str) -> String {
    format!("{session}:after-finalize")
}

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
        let started = std::time::Instant::now();
        // After `ci finalize` the agent is done: the workflow's own later
        // steps (the evidence upload) are decided in a session of their
        // own, so the agent's session risk does not refuse them; every rule
        // still applies (clampd run 52303562049).
        let after;
        let call = match env.ci.as_ref() {
            Some(run) if run.finalized => {
                let mut c = call.clone();
                c.session = after_finalize(&call.session);
                after = c;
                &after
            }
            _ => call,
        };
        // A panic in a check must not stop the proxy: the connection is refused.
        let answer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            clampd_hook::run::decide(call, &env)
        }))
        .unwrap_or_else(|_| Answer::Deny("internal error".into()));
        // One line per decision in the proxy's root-only log, for the
        // operator (names and addresses only); the decision record is the
        // evidence.
        log(&format!(
            "{} {} {} {} in {} ms",
            if answer == Answer::Allow {
                "allowed"
            } else {
                "refused"
            },
            call.tool,
            call.args.get("url").and_then(Value::as_str).unwrap_or("-"),
            call.args
                .get("ip_url")
                .and_then(Value::as_str)
                .unwrap_or("-"),
            started.elapsed().as_millis(),
        ));
        if let Answer::Deny(why) | Answer::Ask(why) | Answer::Halt(why) = &answer {
            log(&format!(
                "  because: {}",
                why.lines().next().unwrap_or_default()
            ));
        }
        answer
    }

    fn closed(&self, conn: &Connection, closed: &Closed) {
        let mut meta = Map::new();
        meta.insert("event".into(), json!("closed"));
        meta.insert("bytes_out".into(), json!(closed.bytes_out));
        meta.insert("bytes_in".into(), json!(closed.bytes_in));
        meta.insert("ms".into(), json!(closed.ms));
        if closed.runner {
            meta.insert("by".into(), json!("runner"));
        }
        self.record(Some(conn), meta);
    }

    fn suspended(&self) -> bool {
        let Some(env) = (self.env)() else {
            return false;
        };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            clampd_hook::run::suspended(clampd_hook::protocol::Client::Proxy, &self.session, &env)
        }))
        .unwrap_or(false)
    }

    fn passed(&self, conn: &Connection, why: &str) {
        log(&format!(
            "passed {} {}: {why}",
            conn.dest,
            conn.name.as_deref().unwrap_or("-")
        ));
        let mut meta = Map::new();
        meta.insert("event".into(), json!("passed"));
        meta.insert("why".into(), json!(why));
        self.record(Some(conn), meta);
    }

    fn failed(&self, conn: Option<&Connection>, why: &str) {
        log(&format!(
            "reset {} {}: {why}",
            conn.map_or_else(|| "-".to_owned(), |c| c.dest.to_string()),
            conn.and_then(|c| c.name.as_deref()).unwrap_or("-"),
        ));
        let mut meta = Map::new();
        meta.insert("event".into(), json!("reset"));
        meta.insert("why".into(), json!(why));
        self.record(conn, meta);
    }
}
