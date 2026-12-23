#![no_main]
//! `Engine::decide` with the baseline pack never panics and always returns a
//! real verdict, whatever the tool call (doc 08 §8). Input: one byte picks
//! the tool and mode, the rest is the JSON arguments, or a raw string put in
//! the tool's main argument when it is not a JSON object.
use std::sync::OnceLock;

use clampd_engine::bundle::{Bundle, BundleSources};
use clampd_engine::contracts::binding::CallBinding;
use clampd_engine::contracts::containment::{ContainmentRecord, PrincipalKey};
use clampd_engine::contracts::decision::Verdict;
use clampd_engine::contracts::input::{AgentProfile, Counters, DecisionInput, Workspace};
use clampd_engine::contracts::primitives::{
    AgentId, BoundedString, Nonce16, Sha256Digest, TenantId, Timestamp, WireVersion,
};
use clampd_engine::contracts::request::{
    CanonicalRequest, DelegationChain, HookTool, PrincipalContext, PrincipalKind, Surface, ToolRef,
    TrustLevel,
};
use clampd_engine::contracts::session::SessionKey;
use clampd_engine::decide::Engine;
use clampd_engine::pack::Source;
use clampd_engine::session::{self, SessionConfig};
use libfuzzer_sys::fuzz_target;
use serde_json::{Map, Value};

const NOW: i64 = 1_798_538_400_000;
const TOOLS: [(&str, &str); 8] = [
    ("Bash", "command"),
    ("Read", "file_path"),
    ("Write", "content"),
    ("Edit", "file_path"),
    ("WebFetch", "url"),
    ("Grep", "path"),
    ("Task", "prompt"),
    ("mcp__db__query", "sql"),
];
const MODES: [&str; 2] = ["laptop_dev", "ci"];

fn engines() -> &'static [Engine; 2] {
    static E: OnceLock<[Engine; 2]> = OnceLock::new();
    E.get_or_init(|| {
        MODES.map(|mode| {
            let mut s = BundleSources::with_profile(Source {
                name: "profile.toml".into(),
                toml: format!("[profile]\nmode = \"{mode}\"\n"),
            });
            s.add_pack(clampd_packs::baseline())
                .expect("baseline pack files");
            Engine::new(Bundle::compile(&s).expect("baseline pack compiles"))
        })
    })
}

fn bs<const N: usize>(s: &str) -> BoundedString<N> {
    BoundedString::truncated(s)
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let (tool, key) = TOOLS[usize::from(pick) % TOOLS.len()];
    let engine = &engines()[usize::from(pick >> 7)];
    let text = String::from_utf8_lossy(rest);
    let args = match serde_json::from_str::<Value>(&text) {
        Ok(v @ Value::Object(_)) => v,
        _ => {
            let mut m = Map::new();
            m.insert(key.into(), Value::String(text.into_owned()));
            if tool == "Write" {
                m.insert("file_path".into(), Value::String("/work/repo/x.txt".into()));
            }
            Value::Object(m)
        }
    };
    let Ok(binding) = CallBinding::compute(tool, &args) else {
        return;
    };
    let tenant: TenantId = "ten_0193f7c2a1b27c3d8e4f5a6b7c8d9e01"
        .parse()
        .expect("tenant");
    let agent: AgentId = "agt_0193f7c2a1b27c3d8e4f5a6b7c8d9e02"
        .parse()
        .expect("agent");
    let key = SessionKey {
        tenant: tenant.clone(),
        agent: agent.clone(),
        session: "ses_0193f7c2a1b27c3d8e4f5a6b7c8d9e04"
            .parse()
            .expect("session"),
        root: agent.clone(),
    };
    let input = DecisionInput {
        v: WireVersion::default(),
        request: CanonicalRequest {
            v: WireVersion::default(),
            id: "req_0193f7c2a1b27c3d8e4f5a6b7c8d9e05"
                .parse()
                .expect("request"),
            surface: Surface::Hook {
                tool: HookTool::ClaudeCode,
            },
            tool: ToolRef {
                name: bs(tool),
                server: None,
                descriptor_hash: None,
            },
            action: engine.bundle().classify("claude-code", tool),
            target: None,
            binding,
            args,
            text_fields: Vec::new(),
            received_at: Timestamp(NOW),
        },
        principal: PrincipalContext {
            tenant: tenant.clone(),
            agent: agent.clone(),
            kind: PrincipalKind::Device,
            on_behalf_of: None,
            trust: TrustLevel::Standard,
            granted_scopes: vec!["*".parse().expect("scope")],
            chain: DelegationChain {
                root: agent.clone(),
                hops: Vec::new(),
                hash: Sha256Digest([0; 32]),
            },
        },
        agent: AgentProfile {
            groups: vec![bs("dev")],
            owner: bs("dev"),
            environment: bs("dev"),
        },
        containment: ContainmentRecord::initial(
            PrincipalKey { tenant, agent },
            Timestamp(NOW - 86_400_000),
        ),
        session: session::new_session(key, Timestamp(NOW - 1_000), &SessionConfig::default()),
        baseline: None,
        counters: Counters::default(),
        workspace: Workspace {
            cwd: Some(bs("/work/repo")),
            home: Some(bs("/home/dev")),
            root: Some(bs("/work/repo")),
            extra_roots: vec![bs("/tmp")],
        },
        now: Timestamp(NOW),
        nonce: Nonce16([9; 16]),
    };
    let decided = engine.decide(&input);
    assert!(
        matches!(
            decided.decision.verdict,
            Verdict::Allow | Verdict::AllowWithObligations | Verdict::Hold | Verdict::Deny
        ),
        "verdict {:?}",
        decided.decision.verdict
    );
});
