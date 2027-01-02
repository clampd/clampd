//! Hook input parsing and rendering (doc 10 §16): any bytes parse or are
//! refused without a panic; a decision point always has a tool; every
//! answer renders as the documented JSON of its client, an output or a
//! prompt included. The first byte picks the entry (Claude Code, Grok
//! Build, Copilot) and whether Copilot ran it.
#![no_main]

use clampd_hook::protocol::{self, Answer, Client, Parsed};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let Some((&pick, data)) = data.split_first() else {
        return;
    };
    let client = [Client::ClaudeCode, Client::GrokBuild, Client::Copilot][usize::from(pick % 3)];
    let under_copilot = pick & 0x80 != 0;
    match protocol::parse(client, data, under_copilot) {
        Ok(Parsed::Call(c)) => {
            assert!(!c.tool.is_empty());
            assert!(c.cwd.as_deref().is_none_or(|p| p.starts_with('/')));
            // The protocol the answer is written in (as run.rs picks it).
            let answer_client = if c.client == Client::Copilot && c.via_claude_settings {
                Client::ClaudeCode
            } else {
                c.client
            };
            let r = protocol::render(answer_client, &Answer::Deny(c.tool.clone()));
            let out: Value = serde_json::from_str(&r.stdout).expect("deny is JSON");
            match answer_client {
                Client::ClaudeCode => {
                    assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "deny");
                }
                Client::GrokBuild => assert_eq!(out["permission"], "deny"),
                Client::Copilot => {
                    assert_eq!(out["permissionDecision"], "deny");
                    assert_eq!(out["permissionDecisionReason"], c.tool.as_str());
                }
                Client::Mcp => unreachable!("no hook input parses as the MCP wrapper"),
                Client::Proxy => unreachable!("no hook input parses as the network proxy"),
            }
            assert_eq!(r.exit, 0);
        }
        Ok(Parsed::Output(o)) => {
            let v: Value = serde_json::from_slice(data).expect("parsed input is JSON");
            // Each format's own key: Claude Code's, Copilot's through
            // Claude Code's settings, Copilot's native.
            let key = match (o.client, o.via_claude_settings) {
                (Client::Copilot, true) => "tool_result",
                (Client::Copilot, false) => "toolResult",
                _ => "tool_response",
            };
            assert_eq!(v.get(key), Some(&o.response));
            let r = match o.client {
                Client::Copilot => protocol::render_copilot_masked_output(&o.response, &o.tool),
                _ => protocol::render_masked_output(&o.response, &o.tool),
            };
            let out: Value = serde_json::from_str(&r.stdout).expect("output is JSON");
            match o.client {
                Client::Copilot => assert!(!out["modifiedResult"]["textResultForLlm"].is_null()),
                _ => assert_eq!(out["hookSpecificOutput"]["updatedToolOutput"], o.response),
            }
            assert_eq!(r.exit, 0);
        }
        Ok(Parsed::Prompt(p)) => {
            let r = match p.client {
                Client::Copilot => protocol::render_copilot_masked_prompt(&p.prompt),
                _ => protocol::render_blocked_prompt(&p.prompt),
            };
            let out: Value = serde_json::from_str(&r.stdout).expect("prompt answer is JSON");
            match p.client {
                Client::Copilot => assert_eq!(out["modifiedTransformedPrompt"], p.prompt.as_str()),
                _ => {
                    assert_eq!(out["decision"], "block");
                    assert_eq!(out["reason"], p.prompt.as_str());
                }
            }
            assert_eq!(r.exit, 0);
        }
        // Claude Code's session start: nothing to decide (doc 16 N5).
        Ok(Parsed::SessionStart) => {
            let v: Value = serde_json::from_slice(data).expect("parsed input is JSON");
            assert_eq!(v["hook_event_name"], "SessionStart");
        }
        Ok(Parsed::NotADecision) => {
            let v: Value = serde_json::from_slice(data).expect("parsed input is JSON");
            if client == Client::ClaudeCode && v.get("cursor_version").is_none() {
                assert_ne!(v["hook_event_name"], "PreToolUse");
            }
        }
        Err(_) => {}
    }
    let allow = protocol::render(client, &Answer::Allow);
    assert_eq!(allow.exit, 0);
});
