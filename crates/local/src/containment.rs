//! Suspended sessions and the suspended machine (design doc 21 §7, OI-117).
//!
//! One row per scope: [`MACHINE`] (`*`: the machine, or the CI job) or a
//! session id. A row is `suspend` or `observe` (resumed). Every change raises
//! one epoch shared by all scopes, and records when it happened: approvals
//! and remembered answers older than the last change of a call's scopes are
//! void (doc 21 §8).
//!
//! The machine's suspension is also kept in a flag file next to the
//! database, so it stops calls even when SQLite cannot be read (OI-151).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::store::{Result, SESSION_TTL_MS};
use crate::{Millis, Store, fsutil};

/// The scope of the whole machine (on a CI runner: the job).
pub const MACHINE: &str = "*";

/// The flag file's name, next to `state.db`.
pub const FLAG_FILE: &str = "suspended";

/// A scope's containment as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contained {
    /// [`MACHINE`] or a session id.
    pub scope: String,
    /// Suspended. A stored level this build does not know reads as
    /// suspended: unknown is never "allow" (doc 03 §2.4).
    pub suspended: bool,
    /// The epoch of the last change.
    pub epoch: u64,
    /// When it last changed (ms).
    pub since: Millis,
    /// `user`, or the rule that suspended it.
    pub actor: String,
    /// Why, as shown in refusals and `clampd status`.
    pub reason: String,
    /// The client of the session, for the sessions list.
    pub client: Option<String>,
}

/// What applies to one call: the machine's row and its session's row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Containment {
    /// The machine's row, if any.
    pub machine: Option<Contained>,
    /// The session's row, if any.
    pub session: Option<Contained>,
}

impl Containment {
    /// The suspension in force, the machine's first.
    #[must_use]
    pub fn suspended(&self) -> Option<&Contained> {
        [&self.machine, &self.session]
            .into_iter()
            .flatten()
            .find(|c| c.suspended)
    }

    /// When either scope last changed; approvals and remembered answers
    /// from before it are void. `Millis::MIN` when neither ever changed.
    #[must_use]
    pub fn changed_at(&self) -> Millis {
        [&self.machine, &self.session]
            .into_iter()
            .flatten()
            .map(|c| c.since)
            .max()
            .unwrap_or(Millis::MIN)
    }
}

const COLUMNS: &str = "scope, level, epoch, since, actor, reason, client";

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Contained> {
    let level: String = r.get(1)?;
    let epoch: i64 = r.get(2)?;
    Ok(Contained {
        scope: r.get(0)?,
        suspended: level != "observe",
        epoch: u64::try_from(epoch).unwrap_or(0),
        since: r.get(3)?,
        actor: r.get(4)?,
        reason: r.get(5)?,
        client: r.get(6)?,
    })
}

/// The flag file for the database at `db`.
#[must_use]
pub fn flag_path(db: &Path) -> PathBuf {
    db.parent()
        .map_or_else(|| PathBuf::from(FLAG_FILE), |d| d.join(FLAG_FILE))
}

/// The machine's suspension from the flag file alone, without SQLite: the
/// reason, if the file exists. A file that exists but cannot be read still
/// counts as suspended; a path that cannot exist (no state directory, or a
/// file in its place) does not.
#[must_use]
pub fn machine_flag(state_dir: &Path) -> Option<String> {
    let path = state_dir.join(FLAG_FILE);
    fs::symlink_metadata(&path).ok()?;
    Some(
        fs::read_to_string(&path)
            .map(|r| r.trim().to_owned())
            .unwrap_or_default(),
    )
}

impl Store {
    /// The machine's row and the row of `session`, live ones only.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn containment(&self, session: &str, now: Millis) -> Result<Containment> {
        let get = |scope: &str| {
            self.conn()
                .query_row(
                    &format!(
                        "SELECT {COLUMNS} FROM containment WHERE scope = ?1 AND expires_at > ?2"
                    ),
                    params![scope, now],
                    row,
                )
                .optional()
        };
        Ok(Containment {
            machine: get(MACHINE)?,
            session: if session == MACHINE {
                None
            } else {
                get(session)?
            },
        })
    }

    /// Suspend `scope` ([`MACHINE`] or a session id); returns the new epoch.
    /// A suspension never expires on its own. Suspending the machine also
    /// writes the flag file.
    ///
    /// # Errors
    /// SQLite or file failure.
    pub fn suspend(
        &mut self,
        scope: &str,
        actor: &str,
        reason: &str,
        client: Option<&str>,
        now: Millis,
    ) -> Result<u64> {
        if scope == MACHINE {
            let path = flag_path(self.path());
            fsutil::private_file(&path)?;
            let mut f = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&path)?;
            f.write_all(reason.as_bytes())?;
        }
        self.change(scope, "suspend", actor, reason, client, Millis::MAX, now)
    }

    /// Resume `scope`: the row becomes `observe` with a new epoch, kept a
    /// day so the approvals it voids stay void. `None` when it was not
    /// suspended (nothing changes then). Resuming the machine removes the
    /// flag file.
    ///
    /// # Errors
    /// SQLite or file failure.
    pub fn resume(&mut self, scope: &str, actor: &str, now: Millis) -> Result<Option<u64>> {
        let current = self.containment(scope, now)?;
        let was = if scope == MACHINE {
            current.machine
        } else {
            current.session
        };
        let flag = flag_path(self.path());
        let flagged = scope == MACHINE && flag.exists();
        if !was.as_ref().is_some_and(|c| c.suspended) && !flagged {
            return Ok(None);
        }
        let client = was.and_then(|c| c.client);
        let epoch = self.change(
            scope,
            "observe",
            actor,
            "resumed",
            client.as_deref(),
            now.saturating_add(SESSION_TTL_MS),
            now,
        )?;
        if scope == MACHINE {
            match fs::remove_file(&flag) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Some(epoch))
    }

    /// Every live row, newest change first, for `clampd status`.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn containments(&self, now: Millis) -> Result<Vec<Contained>> {
        let mut stmt = self.conn().prepare(&format!(
            "SELECT {COLUMNS} FROM containment WHERE expires_at > ?1 ORDER BY since DESC"
        ))?;
        let rows = stmt.query_map(params![now], row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    #[allow(clippy::too_many_arguments)]
    fn change(
        &mut self,
        scope: &str,
        level: &str,
        actor: &str,
        reason: &str,
        client: Option<&str>,
        expires_at: Millis,
        now: Millis,
    ) -> Result<u64> {
        let tx = self
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let top: i64 =
            tx.query_row("SELECT COALESCE(MAX(epoch), 0) FROM containment", [], |r| {
                r.get(0)
            })?;
        let epoch = top.saturating_add(1);
        tx.execute(
            "INSERT INTO containment (scope, level, epoch, since, actor, reason, client, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (scope) DO UPDATE SET level = excluded.level, epoch = excluded.epoch,
               since = excluded.since, actor = excluded.actor, reason = excluded.reason,
               client = COALESCE(excluded.client, containment.client),
               expires_at = excluded.expires_at",
            params![scope, level, epoch, now, actor, reason, client, expires_at],
        )?;
        tx.commit()?;
        Ok(u64::try_from(epoch).unwrap_or(0))
    }
}
