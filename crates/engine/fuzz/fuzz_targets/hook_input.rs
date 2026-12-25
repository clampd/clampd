//! Hook input parsing and rendering (doc 10 §16): any bytes parse or are
//! refused without a panic; a decision point always has a tool; every
//! answer renders as the documented JSON, an output or a prompt included.
#![no_main]

use clampd_hook::protocol::{self, Answer, Client, Parsed};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let client = Client::ClaudeCode;
    match protocol::parse(client, data) {
        Ok(Parsed::Call(c)) => {
            assert!(!c.tool.is_empty());
            assert!(c.cwd.as_deref().is_none_or(|p| p.starts_with('/')));
            let v: serde_json::Value = serde_json::from_slice(data).expect("parsed input is JSON");
            assert_eq!(v["hook_event_name"], "PreToolUse");
            let r = protocol::render(client, &Answer::Deny(c.tool.clone()));
            let out: serde_json::Value = serde_json::from_str(&r.stdout).expect("deny is JSON");
            assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "deny");
            assert_eq!(
                out["hookSpecificOutput"]["permissionDecisionReason"],
                c.tool.as_str()
            );
            assert_eq!(r.exit, 0);
            let r = protocol::render(client, &Answer::Ask(c.tool.clone()));
            let out: serde_json::Value = serde_json::from_str(&r.stdout).expect("ask is JSON");
            assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "ask");
            assert_eq!(r.exit, 0);
        }
        Ok(Parsed::Output(o)) => {
            let v: serde_json::Value = serde_json::from_slice(data).expect("parsed input is JSON");
            assert_eq!(v["hook_event_name"], "PostToolUse");
            assert_eq!(v["tool_response"], o.response);
            let r = protocol::render_masked_output(&o.response, &o.tool);
            let out: serde_json::Value = serde_json::from_str(&r.stdout).expect("output is JSON");
            assert_eq!(out["hookSpecificOutput"]["updatedToolOutput"], o.response);
            assert_eq!(r.exit, 0);
        }
        Ok(Parsed::Prompt(p)) => {
            let v: serde_json::Value = serde_json::from_slice(data).expect("parsed input is JSON");
            assert_eq!(v["hook_event_name"], "UserPromptSubmit");
            let r = protocol::render_blocked_prompt(&p.prompt);
            let out: serde_json::Value = serde_json::from_str(&r.stdout).expect("block is JSON");
            assert_eq!(out["decision"], "block");
            assert_eq!(out["reason"], p.prompt.as_str());
            assert_eq!(r.exit, 0);
        }
        Ok(Parsed::NotADecision) => {
            let v: serde_json::Value = serde_json::from_slice(data).expect("parsed input is JSON");
            assert_ne!(v["hook_event_name"], "PreToolUse");
        }
        Err(_) => {}
    }
    let allow = protocol::render(client, &Answer::Allow);
    assert!(allow.stdout.is_empty() && allow.exit == 0);
});
