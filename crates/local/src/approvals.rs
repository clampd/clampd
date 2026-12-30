//! Local approvals (doc 10 §7.1): a held call gets a short code; the user
//! approves or denies it in a terminal; the agent's retry of the exact same
//! call is allowed once.

use std::fmt;

use clampd_contracts::primitives::Sha256Digest;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::store::{Result, StoreError};
use crate::{Millis, Store};

/// Pending approvals expire after 10 minutes, and approved ones 10 minutes
/// after approval if unused.
pub const APPROVAL_TTL_MS: Millis = 10 * 60_000;

/// 31 characters without look-alikes: no `I`, `O`, `0`, `1` or `8`.
pub const CODE_ALPHABET: &[u8; 31] = b"ABCDEFGHJKLMNPQRSTUVWXYZ2345679";
const CODE_LEN: usize = 5;

/// State of a local approval. Stored as an integer; an unknown value reads
/// as `Unspecified`, which is not approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    /// Unknown: treated as not approved.
    Unspecified = 0,
    /// Waiting for the user.
    Pending = 1,
    /// Approved and not yet used.
    Approved = 2,
    /// Denied by the user.
    Denied = 3,
    /// Approved and consumed by the retry (single use).
    Used = 4,
    /// Refused once with the rule's hint (`@first("refuse")`, doc 24); the
    /// same call again makes it pending, with the same code. Not listed for
    /// the user, who has not seen it.
    Refused = 5,
}

impl ApprovalStatus {
    /// Lower-case name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Used => "used",
            Self::Refused => "refused",
        }
    }

    fn from_i64(v: i64) -> Self {
        match v {
            1 => Self::Pending,
            2 => Self::Approved,
            3 => Self::Denied,
            4 => Self::Used,
            5 => Self::Refused,
            _ => Self::Unspecified,
        }
    }
}

/// What the hook knows about a held call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    /// Client (`claude-code`, `cursor`, `copilot`).
    pub client: String,
    /// The client's session id.
    pub session: String,
    /// `b2` binding of the call: the approval covers exactly this call.
    pub binding: Sha256Digest,
    /// Tool name as the client sent it.
    pub tool: String,
    /// Masked one-line summary (at most 160 characters, as in `simulate`).
    pub summary: String,
    /// Why it was held.
    pub reasons: Vec<String>,
    /// Exceptions that would let this exact call through (`clampd approve
    /// --remember`); empty when no single exception can.
    #[serde(default)]
    pub remember: Vec<RememberDraft>,
    /// The workspace root of the call, for repository exceptions.
    #[serde(default)]
    pub root: Option<String>,
}

/// One exception the user may write for a held call (doc 10 §7.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberDraft {
    /// The hold guardrail it suppresses.
    pub guardrail: String,
    /// Its tier, when it is a tier guardrail (doc 11 §8.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    /// The detector whose finding made it fire.
    pub detector: String,
    /// `(fact, value)` pairs the detector matched; with `hashed`, each
    /// value is its `sha256:` hash, never the secret itself (doc 26 V2).
    pub matches: Vec<(String, String)>,
    /// The values are hashes: the exception is written with `hash`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hashed: bool,
}

/// A stored approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// The code the user types.
    pub code: String,
    /// The held call.
    pub request: ApprovalRequest,
    /// State.
    pub status: ApprovalStatus,
    /// Who resolved it (`user` or an approver name) and any note.
    pub detail: Option<String>,
    /// Requested at.
    pub requested_at: Millis,
    /// Last change.
    pub updated_at: Millis,
    /// Expires at.
    pub expires_at: Millis,
}

/// Why resolving an approval failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    /// No approval has this code (or it expired and was removed).
    NotFound,
    /// Already resolved.
    NotPending(ApprovalStatus),
    /// Expired before a decision.
    Expired,
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("no open approval has this code"),
            Self::NotPending(s) => write!(f, "this approval is already {}", s.as_str()),
            Self::Expired => f.write_str("this approval expired; retry the call to get a new code"),
        }
    }
}

impl std::error::Error for ResolveError {}

const COLUMNS: &str = "code, spec, state, state_detail, requested_at, updated_at, expires_at";

/// `code, spec, state, state_detail, requested_at, updated_at, expires_at`.
type Row = (String, String, i64, Option<String>, i64, i64, i64);

fn row_to_approval(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
    ))
}

fn decode(row: Row) -> Result<Approval> {
    let (code, spec, state, detail, requested_at, updated_at, expires_at) = row;
    Ok(Approval {
        code,
        request: serde_json::from_str(&spec)
            .map_err(|e| StoreError::Corrupt(format!("approval: {e}")))?,
        status: ApprovalStatus::from_i64(state),
        detail,
        requested_at,
        updated_at,
        expires_at,
    })
}

/// Normalize a code the user typed: trim, uppercase.
fn normalize(code: &str) -> String {
    code.trim().to_ascii_uppercase()
}

fn new_code() -> Result<String> {
    // Rejection sampling keeps every character equally likely.
    let mut code = String::with_capacity(CODE_LEN);
    let mut buf = [0u8; 16];
    while code.len() < CODE_LEN {
        getrandom::fill(&mut buf)
            .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
        for b in buf {
            if code.len() == CODE_LEN {
                break;
            }
            // 248 = 8 * 31: values at or above it are dropped.
            if b < 248 {
                code.push(char::from(CODE_ALPHABET[usize::from(b % 31)]));
            }
        }
    }
    Ok(code)
}

impl Store {
    /// The latest approval for this exact call in any known state, unless expired
    /// or requested before `newer_than` (the last suspension or resume of
    /// the call's scopes, doc 21 §8): the hook checks it before opening a
    /// new one, and a call with none is refused first when its rules allow
    /// it (doc 24).
    ///
    /// # Errors
    /// SQLite failure or an undecodable row.
    pub fn approval_for(
        &self,
        session: &str,
        binding: &Sha256Digest,
        newer_than: Millis,
        now: Millis,
    ) -> Result<Option<Approval>> {
        let row = self
            .conn()
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM approvals_local
                     WHERE session = ?1 AND binding = ?2 AND expires_at > ?3 AND state IN (1, 2, 3, 4, 5)
                       AND requested_at > ?4
                     ORDER BY requested_at DESC LIMIT 1"
                ),
                params![session, binding.to_string(), now, newer_than],
                row_to_approval,
            )
            .optional()?;
        row.map(decode).transpose()
    }

    /// Open an approval for a held call, or return the one already open for
    /// the same session and binding since `newer_than`, so retries while
    /// pending keep one code; one from before a suspension or resume is
    /// never reused. A refused-first one becomes pending, keeping its code.
    ///
    /// # Errors
    /// SQLite failure, or no system randomness.
    pub fn open_approval(
        &mut self,
        req: &ApprovalRequest,
        newer_than: Millis,
        now: Millis,
    ) -> Result<Approval> {
        self.open_as(req, newer_than, now, ApprovalStatus::Pending)
    }

    /// Record that a held call was refused first (doc 24), or return the
    /// approval already there for it, as [`Store::open_approval`] does.
    ///
    /// # Errors
    /// SQLite failure, or no system randomness.
    pub fn refuse_first(
        &mut self,
        req: &ApprovalRequest,
        newer_than: Millis,
        now: Millis,
    ) -> Result<Approval> {
        self.open_as(req, newer_than, now, ApprovalStatus::Refused)
    }

    fn open_as(
        &mut self,
        req: &ApprovalRequest,
        newer_than: Millis,
        now: Millis,
        state: ApprovalStatus,
    ) -> Result<Approval> {
        let spec = serde_json::to_string(req).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let tx = self
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM approvals_local WHERE expires_at <= ?1",
            params![now],
        )?;
        let existing = tx
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM approvals_local
                     WHERE session = ?1 AND binding = ?2 AND state IN (1, 2, 3, 5)
                       AND requested_at > ?3
                     ORDER BY requested_at DESC LIMIT 1"
                ),
                params![req.session, req.binding.to_string(), newer_than],
                row_to_approval,
            )
            .optional()?;
        if let Some(row) = existing {
            let mut a = decode(row)?;
            if a.status == ApprovalStatus::Refused && state == ApprovalStatus::Pending {
                // Shown to the user from now: a fresh request and lifetime.
                a.status = ApprovalStatus::Pending;
                a.requested_at = now;
                a.updated_at = now;
                a.expires_at = now.saturating_add(APPROVAL_TTL_MS);
                tx.execute(
                    "UPDATE approvals_local SET state = 1, requested_at = ?2, updated_at = ?2, expires_at = ?3
                     WHERE code = ?1 AND state = 5",
                    params![a.code, now, a.expires_at],
                )?;
            }
            tx.commit()?;
            return Ok(a);
        }
        let mut code = new_code()?;
        for _ in 0..32 {
            let taken: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM approvals_local WHERE code = ?1)",
                params![code],
                |r| r.get(0),
            )?;
            if !taken {
                break;
            }
            code = new_code()?;
        }
        let expires_at = now.saturating_add(APPROVAL_TTL_MS);
        tx.execute(
            "INSERT INTO approvals_local
               (code, client, session, binding, spec, state, requested_at, updated_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, ?8)",
            params![
                code,
                req.client,
                req.session,
                req.binding.to_string(),
                spec,
                state as i64,
                now,
                expires_at
            ],
        )?;
        tx.commit()?;
        Ok(Approval {
            code,
            request: req.clone(),
            status: state,
            detail: None,
            requested_at: now,
            updated_at: now,
            expires_at,
        })
    }

    /// An approval by code (as typed: case and spaces do not matter),
    /// including expired ones not yet pruned.
    ///
    /// # Errors
    /// SQLite failure or an undecodable row.
    pub fn approval(&self, code: &str) -> Result<Option<Approval>> {
        let row = self
            .conn()
            .query_row(
                &format!("SELECT {COLUMNS} FROM approvals_local WHERE code = ?1"),
                params![normalize(code)],
                row_to_approval,
            )
            .optional()?;
        row.map(decode).transpose()
    }

    /// Open (pending) approvals, oldest first, for `clampd inbox`.
    ///
    /// # Errors
    /// SQLite failure or an undecodable row.
    pub fn open_approvals(&self, now: Millis) -> Result<Vec<Approval>> {
        let mut stmt = self.conn().prepare(&format!(
            "SELECT {COLUMNS} FROM approvals_local WHERE state = 1 AND expires_at > ?1 ORDER BY requested_at, code"
        ))?;
        let rows = stmt.query_map(params![now], row_to_approval)?;
        rows.map(|r| decode(r?)).collect()
    }

    /// Approve or deny a pending approval. An approval is valid for
    /// [`APPROVAL_TTL_MS`] from now; a denial is kept as long, so the retry
    /// is told it was denied.
    ///
    /// # Errors
    /// The outer error is a store failure; the inner one says why the code
    /// cannot be resolved.
    pub fn resolve(
        &mut self,
        code: &str,
        approve: bool,
        by: &str,
        now: Millis,
    ) -> Result<std::result::Result<Approval, ResolveError>> {
        let code = normalize(code);
        let tx = self
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = tx
            .query_row(
                &format!("SELECT {COLUMNS} FROM approvals_local WHERE code = ?1"),
                params![code],
                row_to_approval,
            )
            .optional()?;
        let Some(row) = row else {
            return Ok(Err(ResolveError::NotFound));
        };
        let mut a = decode(row)?;
        if a.status != ApprovalStatus::Pending {
            return Ok(Err(ResolveError::NotPending(a.status)));
        }
        if a.expires_at <= now {
            return Ok(Err(ResolveError::Expired));
        }
        a.status = if approve {
            ApprovalStatus::Approved
        } else {
            ApprovalStatus::Denied
        };
        a.detail = Some(by.to_owned());
        a.updated_at = now;
        a.expires_at = now.saturating_add(APPROVAL_TTL_MS);
        let changed = tx.execute(
            "UPDATE approvals_local SET state = ?2, state_detail = ?3, updated_at = ?4, expires_at = ?5
             WHERE code = ?1 AND state = 1",
            params![code, a.status as i64, by, now, a.expires_at],
        )?;
        if changed != 1 {
            return Ok(Err(ResolveError::NotFound));
        }
        tx.commit()?;
        Ok(Ok(a))
    }

    /// Use an approved approval for the retry. Exactly one caller gets
    /// `true`; a second retry, an expired approval or any other state gets
    /// `false`.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn consume(&self, code: &str, now: Millis) -> Result<bool> {
        Ok(self.conn().execute(
            "UPDATE approvals_local SET state = 4, updated_at = ?2
             WHERE code = ?1 AND state = 2 AND expires_at > ?2",
            params![normalize(code), now],
        )? == 1)
    }
}
