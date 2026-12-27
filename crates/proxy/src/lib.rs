//! Clampd's network proxy (design doc 16): every connection an agent's
//! processes open on a CI runner, redirected here by root-owned nftables
//! rules, is decided by the same engine and policy as the hook's tool calls,
//! then tunnelled unchanged or reset.
//!
//! - [`sni`]: the server name in a TLS ClientHello, read without consuming it.
//! - [`connect`]: a connection as the call the engine decides.
//! - [`dest`]: where a redirected connection was going (Linux).
//! - [`relay`]: accept, decide, tunnel or reset.
//! - [`checks`]: decisions and records through the hook.

pub mod checks;
pub mod connect;
pub mod dest;
pub mod relay;
pub mod sni;
