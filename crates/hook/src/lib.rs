//! `clampd hook <client>`: decide a coding agent's tool call before it runs
//! (design doc 10).
//!
//! - [`protocol`]: parse the client's hook input and render the answer.
//! - [`workspace`]: the workspace root, policy layers and repository trust.
//! - [`run`]: one call end to end: policy, session, decision, approvals,
//!   idempotency and evidence.
//! - [`guard`]: the deadline and panic guard around a call.

#![forbid(unsafe_code)]

pub mod approve;
pub mod changes;
pub mod ci;
pub mod containment;
pub mod guard;
pub mod ids;
pub mod install;
pub mod mcp_config;
pub mod procs;
pub mod protocol;
pub mod redact;
pub mod regular;
pub mod run;
pub mod scripts;
pub mod url;
pub mod workspace;

pub use protocol::{Client, Rendered};
pub use run::Env;
