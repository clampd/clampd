//! Identifiers for local hook calls (doc 10 §4.1).
//!
//! Contracts use UUIDv7 ids. Clients send their own ids (Claude Code's
//! session id is a UUIDv4), so stable ids are derived by hashing and setting
//! the version and variant bits. They only need to be stable and distinct;
//! nothing reads a time out of them.

use clampd_contracts::primitives::{AgentId, Nonce16, RequestId, SessionId, TenantId};
use sha2::{Digest, Sha256};

/// The tenant of every local call.
pub const LOCAL_TENANT: &str = "ten_00000000000070008000000000000001";

fn v7(mut b: [u8; 16]) -> [u8; 16] {
    b[6] = 0x70 | (b[6] & 0x0f);
    b[8] = 0x80 | (b[8] & 0x3f);
    b
}

fn derived(domain: &str, parts: &[&str]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    for p in parts {
        h.update([0u8]);
        h.update(p.as_bytes());
    }
    let d = h.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    v7(b)
}

/// The local tenant.
#[must_use]
pub fn tenant() -> TenantId {
    TenantId::from_bytes(v7([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1]))
        .unwrap_or_else(|_| unreachable!("v7 bits are set"))
}

/// This device's agent id, from its evidence source id.
#[must_use]
pub fn agent(device: &str) -> AgentId {
    AgentId::from_bytes(derived("clampd/agent", &[device]))
        .unwrap_or_else(|_| unreachable!("v7 bits are set"))
}

/// A session id for a client's session.
#[must_use]
pub fn session(client: &str, session: &str) -> SessionId {
    SessionId::from_bytes(derived("clampd/session", &[client, session]))
        .unwrap_or_else(|_| unreachable!("v7 bits are set"))
}

/// A fresh request id: the time in the first 48 bits, then randomness.
#[must_use]
pub fn request(now: i64, random: [u8; 10]) -> RequestId {
    let mut b = [0u8; 16];
    let ms = u64::try_from(now).unwrap_or(0).to_be_bytes();
    b[..6].copy_from_slice(&ms[2..]);
    b[6..].copy_from_slice(&random);
    RequestId::from_bytes(v7(b)).unwrap_or_else(|_| unreachable!("v7 bits are set"))
}

/// System randomness, or a hash of the time when the system has none: a
/// request id or nonce only needs to be unique, not secret.
#[must_use]
pub fn random<const N: usize>(now: i64) -> [u8; N] {
    let mut b = [0u8; N];
    if getrandom::fill(&mut b).is_err() {
        let d = Sha256::digest(now.to_be_bytes());
        for (i, x) in b.iter_mut().enumerate() {
            *x = d[i % d.len()];
        }
    }
    b
}

/// A fresh nonce.
#[must_use]
pub fn nonce(now: i64) -> Nonce16 {
    Nonce16(random(now))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_valid_and_stable() {
        assert_eq!(tenant().to_string(), LOCAL_TENANT);
        let s = session("claude-code", "00000000-0000-4000-8000-000000000001");
        assert_eq!(
            s,
            session("claude-code", "00000000-0000-4000-8000-000000000001")
        );
        assert_ne!(s, session("cursor", "00000000-0000-4000-8000-000000000001"));
        assert_ne!(
            s,
            session("claude-code", "00000000-0000-4000-8000-000000000002")
        );
        // Separated parts: ("ab","c") and ("a","bc") differ.
        assert_ne!(session("ab", "c"), session("a", "bc"));
        assert_ne!(agent("dev-1"), agent("dev-2"));
        let r = request(1_797_933_600_000, [0xff; 10]);
        assert!(r.to_string().starts_with("req_01a29d318d007"), "{r}");
    }
}
