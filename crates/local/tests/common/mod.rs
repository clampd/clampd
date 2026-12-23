//! Shared test values.
#![allow(dead_code, unreachable_pub)]

use clampd_engine::contracts::primitives::{Sha256Digest, Timestamp};
use clampd_engine::contracts::request::{HookTool, Surface};
use clampd_engine::contracts::session::{AgentKey, Baseline, SessionKey, SessionState};
use clampd_engine::session::{self, SessionConfig};
use clampd_local::Store;

/// 2026-12-22T10:00:00Z.
pub const NOW: i64 = 1_797_933_600_000;

pub fn key(session: &str) -> SessionKey {
    let agent = "agt_0193f7c2a1b27c3d8e4f5a6b7c8d9e02".parse().unwrap();
    SessionKey {
        tenant: "ten_0193f7c2a1b27c3d8e4f5a6b7c8d9e01".parse().unwrap(),
        agent,
        session: session.parse().unwrap(),
        root: agent,
    }
}

pub fn state(session: &str) -> SessionState {
    session::new_session(key(session), Timestamp(NOW), &SessionConfig::default())
}

pub fn baseline() -> Baseline {
    let k = key("ses_0193f7c2a1b27c3d8e4f5a6b7c8d9e04");
    session::new_baseline(
        AgentKey {
            tenant: k.tenant,
            agent: k.agent,
            surface: Surface::Hook {
                tool: HookTool::ClaudeCode,
            },
        },
        Timestamp(NOW),
    )
}

pub fn digest(n: u8) -> Sha256Digest {
    Sha256Digest([n; 32])
}

pub fn open(dir: &tempfile::TempDir) -> Store {
    Store::open(&dir.path().join("state.db")).unwrap()
}
