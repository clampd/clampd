//! `clampd suspend`, `clampd resume` and the sessions list of `clampd
//! status` (doc 21 §2, §11). Suspending only tightens, so anyone may run it
//! (scripts, hotkeys; an agent's own `clampd suspend` is held by the
//! `clampd.shell.clampd_suspend` rule); resuming is a terminal command, like
//! `approve`.

use std::collections::BTreeMap;
use std::io::Write;

use clampd_hook::Env;
use clampd_hook::containment::{self, Contained};
use clampd_hook::run::short_id;
use clampd_local::Store;
use clampd_local::containment::MACHINE;
use clampd_local::evidence::{self, Record as Evidence};
use serde_json::Value;

use crate::approve::Terminal;
use crate::status::{ago, body};

const DAY_MS: i64 = 86_400_000;

/// A session seen in the last 24 hours, or one still suspended.
pub(crate) struct Row {
    /// The session id (`ses_…`), or a CI run's scope (`ci:…`).
    pub id: String,
    pub client: String,
    pub workspace: String,
    /// Its last call, if one was recorded in the last 24 hours.
    pub last: Option<i64>,
    pub suspended: Option<Contained>,
}

fn meta<'a>(r: &'a Evidence, key: &str) -> &'a str {
    r.meta.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Sessions with a call in the last 24 hours, newest first, then sessions
/// suspended earlier; and the machine's suspension, if any.
pub(crate) fn sessions(env: &Env) -> (Vec<Row>, Option<Contained>, Option<String>) {
    let since = env.now - DAY_MS;
    let dir = env.state_dir.join("evidence");
    let db = env.state_dir.join("state.db");
    let store = db.exists().then(|| Store::open(&db).ok()).flatten();
    let mut by_id: BTreeMap<String, Row> = BTreeMap::new();
    for r in evidence::read(&dir, Some(evidence::day_of(since)))
        .unwrap_or_default()
        .iter()
        .filter(|r| r.kind == "decision" && r.at >= since && !meta(r, "ses").is_empty())
    {
        let row = by_id
            .entry(meta(r, "ses").to_owned())
            .or_insert_with(|| Row {
                id: meta(r, "ses").to_owned(),
                client: String::new(),
                workspace: String::new(),
                last: None,
                suspended: None,
            });
        row.client = meta(r, "client").to_owned();
        row.last = Some(r.at);
        let w = body(store.as_ref(), r).workspace;
        if !w.is_empty() {
            row.workspace = w;
        }
    }
    let (held, problem) = match containment::suspended(env) {
        Ok(h) => (h, None),
        Err(e) => (Vec::new(), Some(e.to_string())),
    };
    let mut machine = None;
    for c in held {
        if c.scope == MACHINE {
            machine = Some(c);
            continue;
        }
        let row = by_id.entry(c.scope.clone()).or_insert_with(|| Row {
            id: c.scope.clone(),
            client: c.client.clone().unwrap_or_default(),
            workspace: String::new(),
            last: None,
            suspended: None,
        });
        row.suspended = Some(c);
    }
    let mut rows: Vec<Row> = by_id.into_values().collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.last.unwrap_or(i64::MIN)));
    (rows, machine, problem)
}

fn short_place(env: &Env, w: &str) -> String {
    if w.is_empty() {
        return "-".to_owned();
    }
    let home = env.home.display().to_string();
    match w.strip_prefix(&home) {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("~{rest}"),
        _ => w.to_owned(),
    }
}

fn hhmm(ms: i64) -> String {
    let m = ms.div_euclid(60_000).rem_euclid(24 * 60);
    format!("{:02}:{:02} UTC", m / 60, m % 60)
}

fn shown_id(id: &str) -> &str {
    if id.starts_with("ci:") {
        id
    } else {
        short_id(id)
    }
}

fn state(c: Option<&Contained>) -> String {
    match c {
        None => "active".to_owned(),
        Some(c) if c.since > 0 => format!("suspended {} by {}", hhmm(c.since), c.actor),
        Some(c) => format!("suspended by {}", c.actor),
    }
}

/// The list `status` and a bare `suspend` print.
pub(crate) fn print_sessions(env: &Env, out: &mut dyn Write) {
    let (rows, machine, problem) = sessions(env);
    if let Some(m) = &machine {
        let _ = writeln!(
            out,
            "MACHINE SUSPENDED: every agent call is refused{}. To continue: clampd resume --all",
            if m.reason.is_empty() {
                String::new()
            } else {
                format!(" ({})", crate::approve::printable(&m.reason))
            }
        );
    }
    if let Some(p) = problem {
        let _ = writeln!(out, "Suspensions: cannot read them: {p}");
    }
    if rows.is_empty() {
        let _ = writeln!(out, "Sessions (last 24 h): none");
        return;
    }
    let _ = writeln!(out, "Sessions (last 24 h):");
    let _ = writeln!(
        out,
        "  {:<8} {:<12} {:<24} {:<10} STATE",
        "ID", "CLIENT", "WHERE", "LAST CALL"
    );
    for r in &rows {
        let _ = writeln!(
            out,
            "  {:<8} {:<12} {:<24} {:<10} {}",
            shown_id(&r.id),
            if r.client.is_empty() { "-" } else { &r.client },
            crate::approve::printable(&short_place(env, &r.workspace)),
            r.last
                .map_or_else(|| "-".to_owned(), |t| format!("{} ago", ago(env.now - t))),
            state(r.suspended.as_ref()),
        );
    }
}

/// The one row `needle` names: the whole id, or a unique prefix or suffix
/// of it (the 6 characters `status` shows).
fn find<'a>(rows: &'a [Row], needle: &str) -> Result<&'a Row, String> {
    let n = needle.trim().to_ascii_lowercase();
    if n.is_empty() {
        return Err("give a session id from `clampd status`".to_owned());
    }
    if let Some(r) = rows.iter().find(|r| r.id.to_ascii_lowercase() == n) {
        return Ok(r);
    }
    let hits: Vec<&Row> = rows
        .iter()
        .filter(|r| {
            let id = r.id.to_ascii_lowercase();
            id.ends_with(&n) || id.starts_with(&n)
        })
        .collect();
    match hits.as_slice() {
        [one] => Ok(one),
        [] => Err(format!(
            "no session {needle:?} in the last 24 hours (see `clampd status`)"
        )),
        _ => Err(format!(
            "{needle:?} matches {} sessions: give more of the id",
            hits.len()
        )),
    }
}

/// What `clampd suspend` names.
pub(crate) enum Target {
    Id(String),
    Last,
    All,
    /// None: refuse, and print the list.
    Missing,
}

/// `clampd suspend`. Exit 0 suspended (or already), 1 no such session,
/// 2 the store could not be written.
pub(crate) fn suspend(env: &Env, target: Target, out: &mut dyn Write) -> u8 {
    let (rows, _, _) = sessions(env);
    let row = match &target {
        Target::All => None,
        Target::Missing => {
            let _ = writeln!(
                out,
                "clampd suspend: name a session (an ID below), --last for the most recent, or --all for every session on this machine."
            );
            print_sessions(env, out);
            return 1;
        }
        Target::Last => match rows.iter().find(|r| r.last.is_some()) {
            Some(r) => Some(r),
            None => {
                let _ = writeln!(
                    out,
                    "clampd suspend: no session made a call in the last 24 hours."
                );
                return 1;
            }
        },
        Target::Id(id) => match find(&rows, id) {
            Ok(r) => Some(r),
            Err(e) => {
                let _ = writeln!(out, "clampd suspend: {e}");
                return 1;
            }
        },
    };
    let (scope, client) = match row {
        None => (MACHINE, None),
        Some(r) => (
            r.id.as_str(),
            (!r.client.is_empty()).then_some(r.client.as_str()),
        ),
    };
    if let Some(r) = row
        && r.suspended.is_some()
    {
        let _ = writeln!(
            out,
            "{} is already suspended. To continue: clampd resume {}",
            shown_id(&r.id),
            shown_id(&r.id)
        );
        return 0;
    }
    match containment::suspend(env, scope, "with clampd suspend", client) {
        Ok(epoch) => {
            match row {
                None => {
                    let _ = writeln!(
                        out,
                        "Suspended this machine: every session, and new ones. To continue: clampd resume --all{}",
                        if epoch == 0 {
                            "\n(The state database could not be used; only the flag file was written. It still stops every call.)"
                        } else {
                            ""
                        }
                    );
                }
                Some(r) => {
                    let _ = writeln!(
                        out,
                        "Suspended {} ({}, {}). Its calls are refused and the agent is told to stop. To continue: clampd resume {}",
                        shown_id(&r.id),
                        if r.client.is_empty() { "-" } else { &r.client },
                        crate::approve::printable(&short_place(env, &r.workspace)),
                        shown_id(&r.id)
                    );
                }
            }
            0
        }
        Err(e) => {
            let _ = writeln!(out, "clampd suspend: {e}");
            2
        }
    }
}

/// `clampd resume`, at a terminal (checked by `approve::run`).
pub(crate) fn resume(env: &Env, t: &mut Terminal<'_>, id: Option<&str>, all: bool) -> u8 {
    let (rows, machine, _) = sessions(env);
    let (scope, shown) = match (id, all) {
        (_, true) => (MACHINE.to_owned(), "this machine".to_owned()),
        (Some(id), false) => {
            // Only suspended sessions: a resume of an active one is a typo.
            let held: Vec<Row> = rows.into_iter().filter(|r| r.suspended.is_some()).collect();
            match find(&held, id) {
                Ok(r) => (r.id.clone(), shown_id(&r.id).to_owned()),
                Err(_) => {
                    t.say(&format!(
                        "clampd resume: no suspended session {id:?} (see `clampd status`)."
                    ));
                    return 1;
                }
            }
        }
        (None, false) => {
            t.say("clampd resume: name a suspended session (an ID from `clampd status`), or --all for the machine.");
            return 1;
        }
    };
    if scope == MACHINE && machine.is_none() {
        t.say("This machine is not suspended. (Suspended sessions are resumed one by one: clampd resume <id>.)");
        return 1;
    }
    t.say("Calls approved or answered before the suspension do not carry over: held calls need a new approval.");
    if !t.yes(&format!("Resume {shown}? [y/N] ")) {
        t.say("Nothing changed.");
        return 1;
    }
    match containment::resume(env, &scope) {
        Ok(Some(_)) => {
            t.say(&format!("Resumed {shown}."));
            0
        }
        Ok(None) => {
            t.say(&format!("{shown} was not suspended."));
            1
        }
        Err(e) => {
            t.say(&format!("clampd resume: {e}"));
            2
        }
    }
}
