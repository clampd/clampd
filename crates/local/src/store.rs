//! `state.db`: the hook's local state (doc 10 §6, a subset of doc 03 §7).

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clampd_contracts::primitives::Sha256Digest;
use clampd_contracts::session::{AgentKey, Baseline, SessionKey, SessionState};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::{Millis, fsutil};

/// Sessions are dropped 24 hours after their last call (doc 03 §10).
pub const SESSION_TTL_MS: Millis = 24 * 3_600_000;
/// Remembered hook answers are kept 10 minutes (doc 10 §4).
pub const DECISION_TTL_MS: Millis = 10 * 60_000;
/// Expired rows are removed at most once an hour (doc 10 §6).
const PRUNE_EVERY_MS: Millis = 3_600_000;
/// SQLite waits this long for another process's lock (doc 10 §4).
const BUSY_TIMEOUT: Duration = Duration::from_millis(2000);

/// Forward-only migrations; index + 1 is the schema version.
const MIGRATIONS: &[&str] = &[
    r"
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE sessions (
  tenant BLOB NOT NULL, agent BLOB NOT NULL, session TEXT NOT NULL, root BLOB NOT NULL,
  seq INTEGER NOT NULL, state BLOB NOT NULL,
  updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  PRIMARY KEY (tenant, agent, session, root)
) WITHOUT ROWID;
CREATE INDEX sessions_expiry ON sessions(expires_at);

CREATE TABLE baselines (
  tenant BLOB NOT NULL, agent BLOB NOT NULL, surface TEXT NOT NULL,
  first_seen INTEGER NOT NULL, updated_at INTEGER NOT NULL, samples INTEGER NOT NULL,
  features BLOB NOT NULL,
  PRIMARY KEY (tenant, agent, surface)
) WITHOUT ROWID;

CREATE TABLE approvals_local (
  code TEXT PRIMARY KEY, client TEXT NOT NULL, session TEXT NOT NULL, binding TEXT NOT NULL,
  spec TEXT NOT NULL, state INTEGER NOT NULL, state_detail TEXT,
  requested_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX approvals_call ON approvals_local(session, binding);

CREATE TABLE evidence_bodies (
  body_hash BLOB PRIMARY KEY, body BLOB NOT NULL, at INTEGER NOT NULL, erased_at INTEGER
) WITHOUT ROWID;
CREATE INDEX evidence_bodies_at ON evidence_bodies(at);

CREATE TABLE decisions (
  client TEXT NOT NULL, session TEXT NOT NULL, call_key TEXT NOT NULL,
  outcome BLOB NOT NULL, at INTEGER NOT NULL,
  PRIMARY KEY (client, session, call_key)
) WITHOUT ROWID;
CREATE INDEX decisions_at ON decisions(at);

CREATE TABLE trusted_repos (
  root TEXT PRIMARY KEY, tree_hash TEXT NOT NULL, trusted_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE verified_bundles (
  digest TEXT PRIMARY KEY, verified_at INTEGER NOT NULL
) WITHOUT ROWID;
",
    r"
CREATE TABLE mcp_tools (
  server TEXT NOT NULL, tool TEXT NOT NULL, hash TEXT NOT NULL,
  first_seen INTEGER NOT NULL, pinned_at INTEGER NOT NULL,
  PRIMARY KEY (server, tool)
) WITHOUT ROWID;
",
    // Doc 21 §7: suspended sessions and the suspended machine ('*').
    r"
CREATE TABLE containment (
  scope TEXT PRIMARY KEY, level TEXT NOT NULL, epoch INTEGER NOT NULL,
  since INTEGER NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL, client TEXT,
  expires_at INTEGER NOT NULL
) WITHOUT ROWID;
",
    // Doc 22 §5.4: files the agent wrote (so a script it then runs is
    // `written_then_run`), and facts parsed from a script, by its hash and
    // everything else the parse depends on.
    r"
CREATE TABLE written_files (
  session TEXT NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL, at INTEGER NOT NULL,
  PRIMARY KEY (session, path)
) WITHOUT ROWID;
CREATE INDEX written_files_at ON written_files(at);

CREATE TABLE script_facts (
  key TEXT PRIMARY KEY, facts BLOB NOT NULL, at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX script_facts_at ON script_facts(at);
",
    // Doc 26 V5: the last record of each evidence chain, so a chain whose
    // newest records or files were deleted no longer verifies as intact.
    r"
CREATE TABLE evidence_heads (
  src TEXT PRIMARY KEY, seq INTEGER NOT NULL, hash BLOB NOT NULL, at INTEGER NOT NULL
) WITHOUT ROWID;
",
];

/// Written files and parsed scripts are kept 24 hours (doc 22 §5.4).
pub const SCRIPT_TTL_MS: Millis = 24 * 3_600_000;

/// Why a store call failed. The hook maps every variant to its fail matrix
/// (doc 01b §4); none of them is an allow.
#[derive(Debug)]
pub enum StoreError {
    /// SQLite failed, including a lock held past the busy timeout.
    Sqlite(rusqlite::Error),
    /// Creating the directory or file failed.
    Io(std::io::Error),
    /// A stored row does not decode.
    Corrupt(String),
    /// The database was written by a newer Clampd.
    NewerSchema {
        /// Version in the file.
        found: u32,
        /// Newest this build knows.
        known: u32,
    },
    /// Another process saved the session first (compare-and-swap on `seq`).
    Conflict,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(e) => write!(f, "state database: {e}"),
            Self::Io(e) => write!(f, "state database: {e}"),
            Self::Corrupt(what) => write!(f, "state database: unreadable {what}"),
            Self::NewerSchema { found, known } => write!(
                f,
                "state database has schema {found}, this clampd knows up to {known}: upgrade clampd"
            ),
            Self::Conflict => f.write_str("session changed by another call; retry"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl StoreError {
    /// True when the error is a lock held by another process past the
    /// busy timeout.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        matches!(
            self,
            Self::Sqlite(rusqlite::Error::SqliteFailure(e, _))
                if matches!(e.code, rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
        )
    }
}

pub(crate) type Result<T> = std::result::Result<T, StoreError>;

/// A session as stored, with the `seq` to pass back to [`Store::save_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    /// The session.
    pub state: SessionState,
    /// Its `seq` when read.
    pub seq: u64,
}

/// What [`Store::save_session`] writes.
#[derive(Debug, Clone, Copy)]
pub struct SavedSession<'a> {
    /// The new state (from `Engine::observe`).
    pub state: &'a SessionState,
    /// The new baseline.
    pub baseline: &'a Baseline,
    /// `seq` read by [`Store::session`]; `None` when there was no row.
    pub expected_seq: Option<u64>,
}

/// An evidence body as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// The body.
    Present(Vec<u8>),
    /// Erased at this time (02b F11); the evidence record stays.
    Erased(Millis),
    /// Not in this database.
    Missing,
}

/// The local state database.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
    path: PathBuf,
}

impl Store {
    /// Open or create the database: owner-only directory and file, WAL,
    /// `busy_timeout = 2000`, foreign keys on, migrations applied.
    ///
    /// # Errors
    /// I/O or SQLite failure, or a schema newer than this build.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fsutil::private_dir(dir)?;
        }
        fsutil::private_file(path)?;
        let conn = Connection::open(path)?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let mut store = Self {
            conn,
            path: path.to_path_buf(),
        };
        store.migrate()?;
        Ok(store)
    }

    /// Path of the database file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn migrate(&mut self) -> Result<()> {
        let known = u32::try_from(MIGRATIONS.len()).unwrap_or(u32::MAX);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let has_meta: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta')",
            [],
            |r| r.get(0),
        )?;
        let found: u32 = if has_meta {
            tx.query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .map(|v| {
                v.parse()
                    .map_err(|_| StoreError::Corrupt("schema_version".into()))
            })
            .transpose()?
            .unwrap_or(0)
        } else {
            0
        };
        if found > known {
            return Err(StoreError::NewerSchema { found, known });
        }
        for sql in MIGRATIONS.iter().skip(found as usize) {
            tx.execute_batch(sql)?;
        }
        if found < known {
            tx.execute(
                "INSERT INTO meta (key, value) VALUES ('schema_version', ?1)
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![known.to_string()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Schema version of the open database.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn schema_version(&self) -> Result<u32> {
        let v: String = self.conn.query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |r| r.get(0),
        )?;
        v.parse()
            .map_err(|_| StoreError::Corrupt("schema_version".into()))
    }

    /// This device's evidence source id (`dev-` + 16 hex), created once.
    ///
    /// # Errors
    /// SQLite failure, or no system randomness.
    pub fn source_id(&self) -> Result<String> {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes)
            .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
        let fresh = format!("dev-{}", hex::encode(bytes));
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES ('source_id', ?1) ON CONFLICT (key) DO NOTHING",
            params![fresh],
        )?;
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key = 'source_id'", [], |r| {
                r.get(0)
            })?)
    }

    /// True at most once per `period_ms` for `key`, across processes: the
    /// first caller in a period records `now` and gets true (used for daily
    /// evidence pruning).
    ///
    /// # Errors
    /// SQLite failure.
    pub fn once_every(&mut self, key: &str, period_ms: Millis, now: Millis) -> Result<bool> {
        let key = format!("once:{key}");
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let last: Option<String> = tx
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()?;
        let due = last
            .and_then(|v| v.parse::<Millis>().ok())
            .is_none_or(|l| now < l || now.saturating_sub(l) >= period_ms);
        if due {
            tx.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![key, now.to_string()],
            )?;
        }
        tx.commit()?;
        Ok(due)
    }

    // ------------------------------------------------------------ sessions

    /// The session and its `seq`, unless absent or expired.
    ///
    /// # Errors
    /// SQLite failure or an undecodable row.
    pub fn session(&self, key: &SessionKey, now: Millis) -> Result<Option<Stored>> {
        let row: Option<(i64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT seq, state FROM sessions
                 WHERE tenant = ?1 AND agent = ?2 AND session = ?3 AND root = ?4 AND expires_at > ?5",
                params![
                    key.tenant.as_bytes().as_slice(),
                    key.agent.as_bytes().as_slice(),
                    key.session.to_string(),
                    key.root.as_bytes().as_slice(),
                    now
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(seq, state)| {
            Ok(Stored {
                state: serde_json::from_slice(&state)
                    .map_err(|e| StoreError::Corrupt(format!("session: {e}")))?,
                seq: u64::try_from(seq).map_err(|_| StoreError::Corrupt("session seq".into()))?,
            })
        })
        .transpose()
    }

    /// The agent's baseline for a surface.
    ///
    /// # Errors
    /// SQLite failure or an undecodable row.
    pub fn baseline(&self, key: &AgentKey) -> Result<Option<Baseline>> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT features FROM baselines WHERE tenant = ?1 AND agent = ?2 AND surface = ?3",
                params![
                    key.tenant.as_bytes().as_slice(),
                    key.agent.as_bytes().as_slice(),
                    surface_text(key)?
                ],
                |r| r.get(0),
            )
            .optional()?;
        row.map(|b| {
            serde_json::from_slice(&b).map_err(|e| StoreError::Corrupt(format!("baseline: {e}")))
        })
        .transpose()
    }

    /// Save a session and its agent's baseline in one transaction. The
    /// session row is written only if its `seq` is still `expected_seq`
    /// (absent when `None`); otherwise [`StoreError::Conflict`] and nothing
    /// changes. Expired rows are pruned in the same transaction, at most
    /// once an hour.
    ///
    /// # Errors
    /// [`StoreError::Conflict`], SQLite failure.
    pub fn save_session(&mut self, save: SavedSession<'_>, now: Millis) -> Result<()> {
        let s = save.state;
        let key = &s.key;
        let state = serde_json::to_vec(s).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let seq = i64::try_from(s.seq).map_err(|_| StoreError::Corrupt("seq".into()))?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ids = params![
            key.tenant.as_bytes().as_slice(),
            key.agent.as_bytes().as_slice(),
            key.session.to_string(),
            key.root.as_bytes().as_slice(),
        ];
        let current: Option<i64> = tx
            .query_row(
                "SELECT seq FROM sessions WHERE tenant = ?1 AND agent = ?2 AND session = ?3 AND root = ?4",
                ids,
                |r| r.get(0),
            )
            .optional()?;
        let expected = save
            .expected_seq
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StoreError::Conflict)?;
        if current != expected {
            // An expired row may be replaced as if absent.
            let expired: bool = current.is_some()
                && expected.is_none()
                && tx.query_row(
                    "SELECT expires_at <= ?5 FROM sessions
                     WHERE tenant = ?1 AND agent = ?2 AND session = ?3 AND root = ?4",
                    params![
                        key.tenant.as_bytes().as_slice(),
                        key.agent.as_bytes().as_slice(),
                        key.session.to_string(),
                        key.root.as_bytes().as_slice(),
                        now
                    ],
                    |r| r.get(0),
                )?;
            if !expired {
                return Err(StoreError::Conflict);
            }
        }
        tx.execute(
            "INSERT INTO sessions (tenant, agent, session, root, seq, state, updated_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (tenant, agent, session, root) DO UPDATE SET
               seq = excluded.seq, state = excluded.state,
               updated_at = excluded.updated_at, expires_at = excluded.expires_at",
            params![
                key.tenant.as_bytes().as_slice(),
                key.agent.as_bytes().as_slice(),
                key.session.to_string(),
                key.root.as_bytes().as_slice(),
                seq,
                state,
                now,
                now.saturating_add(SESSION_TTL_MS)
            ],
        )?;
        let b = save.baseline;
        tx.execute(
            "INSERT INTO baselines (tenant, agent, surface, first_seen, updated_at, samples, features)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (tenant, agent, surface) DO UPDATE SET
               updated_at = excluded.updated_at, samples = excluded.samples, features = excluded.features",
            params![
                b.key.tenant.as_bytes().as_slice(),
                b.key.agent.as_bytes().as_slice(),
                surface_text(&b.key)?,
                b.first_seen.0,
                b.updated_at.0,
                i64::try_from(b.samples).unwrap_or(i64::MAX),
                serde_json::to_vec(b).map_err(|e| StoreError::Corrupt(e.to_string()))?
            ],
        )?;
        prune_in(&tx, now)?;
        tx.commit()?;
        Ok(())
    }

    // ------------------------------------------------------------ idempotency

    /// The answer already given for this call, if it was given within
    /// `within_ms` (doc 10 §4: the tool-use id for 10 minutes, else the
    /// binding for 2 seconds) and after `newer_than`: an answer from before
    /// the last suspension or resume is never given again (doc 21 §8).
    ///
    /// # Errors
    /// SQLite failure.
    pub fn seen(
        &self,
        client: &str,
        session: &str,
        call_key: &str,
        within_ms: Millis,
        newer_than: Millis,
        now: Millis,
    ) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row(
                "SELECT outcome FROM decisions
                 WHERE client = ?1 AND session = ?2 AND call_key = ?3 AND at > ?4 AND at > ?5",
                params![
                    client,
                    session,
                    call_key,
                    now.saturating_sub(within_ms.min(DECISION_TTL_MS)),
                    newer_than
                ],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Remember the answer given for a call. Returns the answer another
    /// process stored first, if one did within the same window and after
    /// `newer_than`: the caller returns that one and writes no evidence.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn remember(
        &mut self,
        key: (&str, &str, &str),
        outcome: &[u8],
        within_ms: Millis,
        newer_than: Millis,
        now: Millis,
    ) -> Result<Option<Vec<u8>>> {
        let (client, session, call_key) = key;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let earlier: Option<Vec<u8>> = tx
            .query_row(
                "SELECT outcome FROM decisions
                 WHERE client = ?1 AND session = ?2 AND call_key = ?3 AND at > ?4 AND at > ?5",
                params![
                    client,
                    session,
                    call_key,
                    now.saturating_sub(within_ms.min(DECISION_TTL_MS)),
                    newer_than
                ],
                |r| r.get(0),
            )
            .optional()?;
        if earlier.is_some() {
            return Ok(earlier);
        }
        tx.execute(
            "INSERT INTO decisions (client, session, call_key, outcome, at) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (client, session, call_key) DO UPDATE SET outcome = excluded.outcome, at = excluded.at",
            params![client, session, call_key, outcome, now],
        )?;
        tx.commit()?;
        Ok(None)
    }

    // ------------------------------------------------------------ scripts (doc 22)

    /// Record a file the agent wrote in this session, as hashed after the
    /// write.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn record_written(
        &self,
        session: &str,
        path: &str,
        sha256: &Sha256Digest,
        now: Millis,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO written_files (session, path, sha256, at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (session, path) DO UPDATE SET sha256 = excluded.sha256, at = excluded.at",
            params![session, path, sha256.to_string(), now],
        )?;
        Ok(())
    }

    /// The hash a file had when the agent last wrote it in this session,
    /// within the last 24 hours.
    ///
    /// # Errors
    /// SQLite failure or an unreadable hash.
    pub fn written(&self, session: &str, path: &str, now: Millis) -> Result<Option<Sha256Digest>> {
        let h: Option<String> = self
            .conn
            .query_row(
                "SELECT sha256 FROM written_files WHERE session = ?1 AND path = ?2 AND at > ?3",
                params![session, path, now.saturating_sub(SCRIPT_TTL_MS)],
                |r| r.get(0),
            )
            .optional()?;
        h.map(|h| {
            h.parse()
                .map_err(|_| StoreError::Corrupt("written file hash".into()))
        })
        .transpose()
    }

    /// Facts parsed earlier from a script, by the key the caller made of
    /// the file's hash and what the parse depends on. Only the parse is
    /// reused: the decision is always made again.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn script_facts(&self, key: &Sha256Digest, now: Millis) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row(
                "SELECT facts FROM script_facts WHERE key = ?1 AND at > ?2",
                params![key.to_string(), now.saturating_sub(SCRIPT_TTL_MS)],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Store a script's parsed facts.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn put_script_facts(&self, key: &Sha256Digest, facts: &[u8], now: Millis) -> Result<()> {
        self.conn.execute(
            "INSERT INTO script_facts (key, facts, at) VALUES (?1, ?2, ?3)
             ON CONFLICT (key) DO UPDATE SET facts = excluded.facts, at = excluded.at",
            params![key.to_string(), facts, now],
        )?;
        Ok(())
    }

    // ------------------------------------------------------------ trust and bundles

    /// Trust a repository's `.clampd/` at this tree hash (doc 10 §5.2).
    ///
    /// # Errors
    /// SQLite failure.
    pub fn trust(&self, root: &str, tree_hash: &Sha256Digest, now: Millis) -> Result<()> {
        self.conn.execute(
            "INSERT INTO trusted_repos (root, tree_hash, trusted_at) VALUES (?1, ?2, ?3)
             ON CONFLICT (root) DO UPDATE SET tree_hash = excluded.tree_hash, trusted_at = excluded.trusted_at",
            params![root, tree_hash.to_string(), now],
        )?;
        Ok(())
    }

    /// Forget trust for a repository. Returns whether it was trusted.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn untrust(&self, root: &str) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM trusted_repos WHERE root = ?1", params![root])?
            > 0)
    }

    /// The tree hash a repository was trusted at.
    ///
    /// # Errors
    /// SQLite failure or an unreadable hash.
    pub fn trusted_hash(&self, root: &str) -> Result<Option<Sha256Digest>> {
        let h: Option<String> = self
            .conn
            .query_row(
                "SELECT tree_hash FROM trusted_repos WHERE root = ?1",
                params![root],
                |r| r.get(0),
            )
            .optional()?;
        h.map(|h| {
            h.parse()
                .map_err(|_| StoreError::Corrupt("trusted tree hash".into()))
        })
        .transpose()
    }

    /// Whether the repository is trusted at exactly this tree hash; a
    /// change after trust is not trusted.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn is_trusted(&self, root: &str, tree_hash: &Sha256Digest) -> Result<bool> {
        Ok(self.trusted_hash(root)?.as_ref() == Some(tree_hash))
    }

    /// The pinned descriptor hash of each tool of an MCP server (doc 15 §3),
    /// by tool name. Empty for a server never listed.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn mcp_pins(&self, server: &str) -> Result<std::collections::BTreeMap<String, String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT tool, hash FROM mcp_tools WHERE server = ?1")?;
        let rows = stmt.query_map(params![server], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Pin a tool's descriptor hash; the first time it was seen is kept.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn mcp_pin(&self, server: &str, tool: &str, hash: &str, now: Millis) -> Result<()> {
        self.conn.execute(
            "INSERT INTO mcp_tools (server, tool, hash, first_seen, pinned_at) VALUES (?1, ?2, ?3, ?4, ?4)
             ON CONFLICT (server, tool) DO UPDATE SET hash = excluded.hash, pinned_at = excluded.pinned_at",
            params![server, tool, hash, now],
        )?;
        Ok(())
    }

    /// Record that a bundle with this digest compiled and passed its inline
    /// tests (doc 10 §5.3, OI-46).
    ///
    /// # Errors
    /// SQLite failure.
    pub fn mark_verified(&self, digest: &Sha256Digest, now: Millis) -> Result<()> {
        self.conn.execute(
            "INSERT INTO verified_bundles (digest, verified_at) VALUES (?1, ?2) ON CONFLICT (digest) DO NOTHING",
            params![digest.to_string(), now],
        )?;
        Ok(())
    }

    /// Whether a bundle digest was verified before.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn is_verified(&self, digest: &Sha256Digest) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM verified_bundles WHERE digest = ?1)",
            params![digest.to_string()],
            |r| r.get(0),
        )?)
    }

    // ------------------------------------------------------------ evidence bodies

    /// Store an evidence body under its hash. Storing the same body again
    /// keeps the first row (and an erasure stays erased).
    ///
    /// # Errors
    /// SQLite failure.
    pub fn put_body(&self, hash: &Sha256Digest, body: &[u8], at: Millis) -> Result<()> {
        self.conn.execute(
            "INSERT INTO evidence_bodies (body_hash, body, at) VALUES (?1, ?2, ?3)
             ON CONFLICT (body_hash) DO NOTHING",
            params![hash.0.as_slice(), body, at],
        )?;
        Ok(())
    }

    /// An evidence body.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn body(&self, hash: &Sha256Digest) -> Result<Body> {
        let row: Option<(Vec<u8>, Option<i64>)> = self
            .conn
            .query_row(
                "SELECT body, erased_at FROM evidence_bodies WHERE body_hash = ?1",
                params![hash.0.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(match row {
            None => Body::Missing,
            Some((_, Some(at))) => Body::Erased(at),
            Some((b, None)) => Body::Present(b),
        })
    }

    /// Erase a body's content, keeping a tombstone. Returns false if there
    /// was nothing to erase. Use [`crate::evidence::erase`] to also record
    /// the erasure in the chain.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn erase_body(&self, hash: &Sha256Digest, now: Millis) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE evidence_bodies SET body = x'', erased_at = ?2 WHERE body_hash = ?1 AND erased_at IS NULL",
            params![hash.0.as_slice(), now],
        )? > 0)
    }

    /// Record `(seq, hash)` as the last record of source `src`'s evidence
    /// chain. A lower `seq` than the one kept is ignored.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn set_evidence_head(
        &self,
        src: &str,
        seq: u64,
        hash: &Sha256Digest,
        at: Millis,
    ) -> Result<()> {
        let seq = i64::try_from(seq).unwrap_or(i64::MAX);
        self.conn.execute(
            "INSERT INTO evidence_heads (src, seq, hash, at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (src) DO UPDATE SET seq = excluded.seq, hash = excluded.hash, at = excluded.at
             WHERE excluded.seq >= evidence_heads.seq",
            params![src, seq, hash.0.as_slice(), at],
        )?;
        Ok(())
    }

    /// When the head of source `src`'s chain was recorded: the time of its
    /// last synced record (OI-180).
    ///
    /// # Errors
    /// SQLite failure.
    pub fn evidence_head_at(&self, src: &str) -> Result<Option<Millis>> {
        Ok(self
            .conn
            .query_row(
                "SELECT at FROM evidence_heads WHERE src = ?1",
                params![src],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// The last record of every evidence chain, as [`Self::set_evidence_head`]
    /// recorded it: `(src, seq, hash)`.
    ///
    /// # Errors
    /// SQLite failure, or a stored hash that is not 32 bytes.
    pub fn evidence_heads(&self) -> Result<Vec<(String, u64, Sha256Digest)>> {
        let mut st = self
            .conn
            .prepare("SELECT src, seq, hash FROM evidence_heads ORDER BY src")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (src, seq, hash) = row?;
            let hash: [u8; 32] = hash
                .try_into()
                .map_err(|_| StoreError::Corrupt(format!("evidence head of {src}")))?;
            out.push((src, u64::try_from(seq).unwrap_or(0), Sha256Digest(hash)));
        }
        Ok(out)
    }

    /// Remove bodies stored before `before` (evidence retention).
    ///
    /// # Errors
    /// SQLite failure.
    pub fn prune_bodies(&self, before: Millis) -> Result<usize> {
        Ok(self
            .conn
            .execute("DELETE FROM evidence_bodies WHERE at < ?1", params![before])?)
    }

    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    pub(crate) fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }
}

/// The surface as compact JSON (`{"hook":{"tool":"claude_code"}}`): it is
/// an enum with data, so its text form is the key.
fn surface_text(key: &AgentKey) -> Result<String> {
    serde_json::to_string(&key.surface).map_err(|e| StoreError::Corrupt(format!("surface: {e}")))
}

/// Remove expired sessions, remembered answers, approvals, resumed
/// containment rows, written files and parsed scripts, at most once an hour
/// (`meta.last_prune`).
fn prune_in(tx: &rusqlite::Transaction<'_>, now: Millis) -> Result<()> {
    let last: Option<String> = tx
        .query_row("SELECT value FROM meta WHERE key = 'last_prune'", [], |r| {
            r.get(0)
        })
        .optional()?;
    let last: Millis = last.and_then(|v| v.parse().ok()).unwrap_or(Millis::MIN);
    if now.saturating_sub(last) < PRUNE_EVERY_MS && now >= last {
        return Ok(());
    }
    tx.execute("DELETE FROM sessions WHERE expires_at <= ?1", params![now])?;
    tx.execute(
        "DELETE FROM decisions WHERE at <= ?1",
        params![now.saturating_sub(DECISION_TTL_MS)],
    )?;
    tx.execute(
        "DELETE FROM approvals_local WHERE expires_at <= ?1",
        params![now],
    )?;
    tx.execute(
        "DELETE FROM containment WHERE expires_at <= ?1",
        params![now],
    )?;
    let scripts_before = now.saturating_sub(SCRIPT_TTL_MS);
    tx.execute(
        "DELETE FROM written_files WHERE at <= ?1",
        params![scripts_before],
    )?;
    tx.execute(
        "DELETE FROM script_facts WHERE at <= ?1",
        params![scripts_before],
    )?;
    tx.execute(
        "INSERT INTO meta (key, value) VALUES ('last_prune', ?1)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        params![now.to_string()],
    )?;
    Ok(())
}
