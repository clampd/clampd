//! The MCP wrapper's framing and relay (doc 15 §2): any bytes from either
//! side are read without a panic or a hang; with a policy that denies every
//! call, no `tools/call` ever reaches the server, however it is spelled; and
//! everything sent on either way is JSON. The first byte of each line picks
//! the side it comes from.
#![no_main]

use std::collections::BTreeMap;
use std::io::BufReader;

use clampd_hook::protocol::{Answer, HookCall};
use clampd_mcp::frame::{self, Line};
use clampd_mcp::relay::{Checks, Out, Pending, Relay};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

struct DenyAll;

impl Checks for DenyAll {
    fn decide(&self, _: &HookCall) -> Answer {
        Answer::Deny("denied".into())
    }
    fn mask(&self, _: &Pending, _: &Value) -> Option<Value> {
        None
    }
    fn pins(&self, _: &str) -> Option<BTreeMap<String, String>> {
        Some(BTreeMap::new())
    }
    fn pin(&self, _: &str, _: &str, _: &str) {}
    fn scan(&self, _: &HookCall, _: &[(String, String)]) -> BTreeMap<String, Vec<String>> {
        BTreeMap::new()
    }
}

/// Whether a message, or any message of a batch, is a `tools/call`.
fn has_call(v: &Value) -> bool {
    match v {
        Value::Array(a) => a.iter().any(has_call),
        Value::Object(o) => o.get("method").and_then(Value::as_str) == Some("tools/call"),
        _ => false,
    }
}

fuzz_target!(|data: &[u8]| {
    let relay = Relay::new("fuzz", "srv".into(), "s".into(), None, DenyAll);
    let mut r = BufReader::with_capacity(7, data);
    loop {
        let line = match frame::read_line(&mut r, 2048) {
            Ok(Line::Text(l)) => l,
            Ok(Line::TooLong) => continue,
            Ok(Line::Eof) | Err(_) => break,
        };
        assert!(line.len() <= 2048);
        let Some((&pick, body)) = line.split_first() else {
            continue;
        };
        if pick & 1 == 0 {
            for out in relay.from_client(body) {
                match out {
                    Out::Server(b) => {
                        let v: Value = serde_json::from_slice(&b).expect("JSON to the server");
                        assert!(!has_call(&v), "a call reached the server: {v}");
                    }
                    Out::Client(b) => {
                        let _: Value = serde_json::from_slice(&b).expect("JSON to the client");
                    }
                }
            }
        } else if let Some(b) = relay.from_server(body) {
            let _: Value = serde_json::from_slice(&b).expect("JSON to the client");
        }
    }
    assert_eq!(relay.pending(), 0, "nothing was allowed");
});
