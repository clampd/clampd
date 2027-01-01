//! Local state and evidence for `clampd hook` and the CLI (design doc 10 §6,
//! §8; doc 03 §6, §7).
//!
//! - [`Store`]: `~/.clampd/state.db` (SQLite, WAL): sessions and baselines
//!   with a compare-and-swap on `seq`, the idempotency table, approvals,
//!   repository trust, verified bundle digests and erasable evidence bodies.
//! - [`containment`]: suspended sessions and the suspended machine (doc 21).
//! - [`evidence`]: one JSONL file per day, each record hash-chained to the
//!   previous one; [`evidence::verify`] recomputes the chain.
//!
//! Synchronous on purpose: a hook is one short process (OI-45). The caller
//! passes `now`, so tests control time and nothing here reads the clock.

#![forbid(unsafe_code)]

mod approvals;
pub mod containment;
pub mod evidence;
mod fsutil;
mod store;

pub use approvals::{
    APPROVAL_TTL_MS, Approval, ApprovalRequest, ApprovalStatus, CODE_ALPHABET, RememberDraft,
    ResolveError,
};
pub use store::{
    Body, DECISION_TTL_MS, SCRIPT_TTL_MS, SESSION_TTL_MS, SavedSession, Store, StoreError, Stored,
};

/// Unix milliseconds, UTC (doc 03 §1).
pub use clampd_evidence::Millis;
