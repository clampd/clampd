//! Clampd's network proxy (design doc 16): every connection an agent's
//! processes open on a CI runner, redirected here by root-owned nftables
//! rules, is decided by the same engine and policy as the hook's tool calls,
//! then tunnelled unchanged or reset.
//!
//! - [`sni`]: the server name in a TLS ClientHello, read without consuming it.
//! - [`connect`]: a connection as the call the engine decides.
//! - [`dns`]: the DNS messages of the job's resolver, read and refused.
//! - [`dest`]: where a redirected connection was going (Linux).
//! - [`relay`]: accept, decide, tunnel or reset.
//! - [`resolver`]: the job's DNS resolver: decide each name, remember answers.
//! - [`checks`]: decisions and records through the hook.
//! - [`oidc`]: the job's OIDC token host, its requests as facts.
//! - [`owner`]: which process holds a redirected connection's socket.
//! - [`https`]: one HTTPS request of Clampd's own (the receipt), checked
//!   against the web roots.

pub mod api;
pub mod ca;
pub mod checks;
pub mod connect;
pub mod dest;
pub mod dns;
pub mod github;
pub mod https;
pub mod intercept;
pub mod oidc;
pub mod owner;
pub mod relay;
pub mod resolver;
pub mod runner;
pub mod sni;
