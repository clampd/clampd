//! `clampd mcp -- <command> [args…]`: the MCP wrapper (design doc 15).
//!
//! The wrapper starts the real MCP server as its child and relays JSON-RPC
//! on stdio both ways. A `tools/call` is decided as `mcp__<name>__<tool>`
//! by the same engine, policy layers, approvals and evidence as a hook call
//! ([`clampd_hook::run::decide`]); a hold or deny is answered by the
//! wrapper itself as a tool result with `isError: true`, which the model
//! reads (spike S12 §1). Tool results have their secrets masked.
//!
//! - [`config`]: server entries in clients' config files (`clampd mcp wrap`).
//! - [`frame`]: newline-delimited messages, with a size limit.
//! - [`relay`]: what happens to each message, without any process or IO.
//! - [`serve`]: the child process and the two pumps.

#![forbid(unsafe_code)]

pub use clampd_hook::mcp_config as config;
pub mod frame;
pub mod relay;
pub mod serve;

pub use relay::{Checks, HookChecks, Out, Relay};
