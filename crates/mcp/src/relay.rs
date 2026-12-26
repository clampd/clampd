//! What the wrapper does with each message (doc 15 §2), with no process or
//! IO, so every rule here is tested directly.
//!
//! - From the client: a `tools/call` is decided; allowed, it goes to the
//!   server as the wrapper parsed it; held or denied, the wrapper answers
//!   it. Everything else goes to the server unchanged, methods the wrapper
//!   does not know included (`server/discover`, spike S12 §2).
//! - From the server: the answer to an allowed `tools/call` has its
//!   secrets masked. Everything else goes to the client unchanged.
//! - A line that is not JSON is dropped either way: the wrapper cannot
//!   tell what it is, and passing it could pass a secret or a call.

use std::collections::HashMap;
use std::sync::Mutex;

use clampd_hook::Env;
use clampd_hook::protocol::{Answer, Client, HookCall};
use serde_json::{Value, json};

/// The checks a relay runs: the hook's engine in the binary, fakes in tests.
pub trait Checks: Send + Sync {
    /// Decide one call.
    fn decide(&self, call: &HookCall) -> Answer;
    /// The result of an allowed call with its secrets masked, or `None` to
    /// pass it as it is.
    fn mask(&self, call: &Pending, result: &Value) -> Option<Value>;
}

/// An allowed call waiting for the server's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    /// `mcp__<name>__<tool>`.
    pub tool: String,
    /// The session the call was decided in.
    pub session: String,
    /// The working directory it was decided with.
    pub cwd: Option<String>,
}

/// Where a message goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    /// To the server (the child's stdin).
    Server(Vec<u8>),
    /// To the client (the wrapper's stdout).
    Client(Vec<u8>),
}

/// One wrapped server, for the life of the MCP session.
#[derive(Debug)]
pub struct Relay<C> {
    name: String,
    session: String,
    cwd: Option<String>,
    checks: C,
    pending: Mutex<HashMap<String, Pending>>,
}

/// The name in tool names: what the user called the server in the client's
/// config, with characters other than letters, digits, `_` and `-` made
/// `_`, as Claude Code does (`mcp__<server>__<tool>`).
#[must_use]
pub fn server_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn rpc_result(id: &Value, text: &str) -> Vec<u8> {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "content": [{ "type": "text", "text": text }], "isError": true },
    })
    .to_string()
    .into_bytes()
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Vec<u8> {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
        .to_string()
        .into_bytes()
}

/// The key of a request id: its JSON text, so `1` and `"1"` differ.
fn id_key(id: &Value) -> String {
    id.to_string()
}

impl<C: Checks> Relay<C> {
    /// A relay for the server the user named `name`, in `session`, deciding
    /// calls with `cwd` as the working directory.
    #[must_use]
    pub fn new(name: &str, session: String, cwd: Option<String>, checks: C) -> Self {
        Self {
            name: server_name(name),
            session,
            cwd,
            checks,
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// The checks this relay runs.
    pub fn checks(&self) -> &C {
        &self.checks
    }

    /// A line from the client.
    #[must_use]
    pub fn from_client(&self, line: &[u8]) -> Vec<Out> {
        if line.iter().all(u8::is_ascii_whitespace) {
            return Vec::new();
        }
        let Ok(v) = serde_json::from_slice::<Value>(line) else {
            return Vec::new();
        };
        match v {
            // A batch (protocol 2025-03-26 only): each message on its own;
            // their answers then come back one by one.
            Value::Array(items) if items.iter().any(is_call) => items
                .into_iter()
                .flat_map(|m| self.message(m, None))
                .collect(),
            other => self.message(other, Some(line)),
        }
    }

    fn message(&self, m: Value, raw: Option<&[u8]>) -> Vec<Out> {
        if !is_call(&m) {
            let bytes = raw.map_or_else(|| m.to_string().into_bytes(), <[u8]>::to_vec);
            return vec![Out::Server(bytes)];
        }
        // A `tools/call` without an id is not a request: nothing to answer.
        let Some(id) = m.get("id").filter(|i| !i.is_null()).cloned() else {
            return Vec::new();
        };
        let params = m.get("params");
        let Some(tool) = params.and_then(|p| p.get("name")).and_then(Value::as_str) else {
            return vec![Out::Client(rpc_error(
                &id,
                -32602,
                "Clampd could not read this tools/call: it has no tool name.",
            ))];
        };
        let args = params
            .and_then(|p| p.get("arguments"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let full = format!("mcp__{}__{}", self.name, tool);
        // Claude Code's own call id, the one its hook gets (spike S12 §1).
        let tool_use_id = params
            .and_then(|p| p.get("_meta"))
            .and_then(|m| m.get("claudecode/toolUseId"))
            .and_then(Value::as_str)
            .map_or_else(|| format!("rpc:{}", id_key(&id)), str::to_owned);
        let call = HookCall {
            client: Client::Mcp,
            session: self.session.clone(),
            tool_use_id: Some(tool_use_id),
            tool: full.clone(),
            args,
            cwd: self.cwd.clone(),
            permission_mode: None,
            via_claude_settings: false,
        };
        match self.checks.decide(&call) {
            Answer::Allow => {
                if let Ok(mut p) = self.pending.lock() {
                    p.insert(
                        id_key(&id),
                        Pending {
                            tool: full,
                            session: self.session.clone(),
                            cwd: self.cwd.clone(),
                        },
                    );
                }
                // The message as decided, never other bytes that a server's
                // parser might read differently.
                vec![Out::Server(m.to_string().into_bytes())]
            }
            Answer::Deny(reason) | Answer::Ask(reason) => {
                vec![Out::Client(rpc_result(&id, &reason))]
            }
        }
    }

    /// A line from the server: what to send the client, if anything.
    #[must_use]
    pub fn from_server(&self, line: &[u8]) -> Option<Vec<u8>> {
        if line.iter().all(u8::is_ascii_whitespace) {
            return None;
        }
        let v = serde_json::from_slice::<Value>(line).ok()?;
        match v {
            Value::Array(items) => {
                let (out, changed) =
                    items
                        .into_iter()
                        .fold((Vec::new(), false), |(mut out, changed), m| {
                            let (m, c) = self.answer(m);
                            out.push(m);
                            (out, changed || c)
                        });
                Some(if changed {
                    Value::Array(out).to_string().into_bytes()
                } else {
                    line.to_vec()
                })
            }
            m => {
                let (m, changed) = self.answer(m);
                Some(if changed {
                    m.to_string().into_bytes()
                } else {
                    line.to_vec()
                })
            }
        }
    }

    /// A server message, masked when it answers an allowed call.
    fn answer(&self, mut m: Value) -> (Value, bool) {
        if m.get("method").is_some() {
            return (m, false);
        }
        let Some(id) = m.get("id") else {
            return (m, false);
        };
        let Some(pending) = self
            .pending
            .lock()
            .ok()
            .and_then(|mut p| p.remove(&id_key(id)))
        else {
            return (m, false);
        };
        for key in ["result", "error"] {
            if let Some(part) = m.get(key)
                && let Some(masked) = self.checks.mask(&pending, part)
            {
                m[key] = masked;
                return (m, true);
            }
        }
        (m, false)
    }

    /// Calls sent to the server and not answered yet.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.pending.lock().map_or(0, |p| p.len())
    }
}

fn is_call(m: &Value) -> bool {
    m.get("method").and_then(Value::as_str) == Some("tools/call")
}

/// The checks of the hook: [`clampd_hook::run::decide`] and
/// [`clampd_hook::redact::mcp_result`], with a fresh [`Env`] for each call
/// (the time, and a CI marker written since).
pub struct HookChecks {
    env: Box<dyn Fn() -> Option<Env> + Send + Sync>,
}

impl std::fmt::Debug for HookChecks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HookChecks")
    }
}

impl HookChecks {
    /// Checks that build their environment with `env`; `None` (no `HOME`)
    /// denies every call.
    #[must_use]
    pub fn new(env: Box<dyn Fn() -> Option<Env> + Send + Sync>) -> Self {
        Self { env }
    }
}

impl Checks for HookChecks {
    fn decide(&self, call: &HookCall) -> Answer {
        let Some(env) = (self.env)() else {
            return Answer::Deny(format!(
                "Clampd could not check this {} call because HOME is not set, so it is blocked. Tell the user.",
                call.tool
            ));
        };
        // A panic in a check must not end the session: the call is blocked.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            clampd_hook::run::decide(call, &env)
        }))
        .unwrap_or_else(|_| {
            Answer::Deny(format!(
                "Clampd could not check this {} call because of an internal error, so it is blocked. Tell the user.",
                call.tool
            ))
        })
    }

    fn mask(&self, call: &Pending, result: &Value) -> Option<Value> {
        let env = (self.env)()?;
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            clampd_hook::redact::mcp_result(
                &call.tool,
                &call.session,
                call.cwd.as_deref(),
                result,
                &env,
            )
        }))
        .ok()
        .flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Denies `deploy`, masks `SECRET`, and records every call.
    #[derive(Default)]
    struct Fake {
        calls: Mutex<Vec<HookCall>>,
    }

    impl Checks for Fake {
        fn decide(&self, call: &HookCall) -> Answer {
            self.calls.lock().unwrap().push(call.clone());
            if call.tool.ends_with("__deploy") {
                Answer::Deny(
                    "Clampd is holding this call. Ask the user to run `clampd approve K7Q2M`."
                        .into(),
                )
            } else {
                Answer::Allow
            }
        }
        fn mask(&self, _call: &Pending, result: &Value) -> Option<Value> {
            let s = result.to_string();
            s.contains("SECRET")
                .then(|| serde_json::from_str(&s.replace("SECRET", "«masked»")).unwrap())
        }
    }

    fn relay() -> Relay<Fake> {
        Relay::new("my server", "s1".into(), Some("/w".into()), Fake::default())
    }

    fn json(b: &[u8]) -> Value {
        serde_json::from_slice(b).unwrap()
    }

    #[test]
    fn a_held_call_is_answered_by_the_wrapper_as_an_error_result() {
        let r = relay();
        let out = r.from_client(
            br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"deploy","arguments":{"env":"prod"}}}"#,
        );
        let [Out::Client(b)] = out.as_slice() else {
            panic!("{out:?}")
        };
        let v = json(b);
        assert_eq!(v["id"], 4);
        assert_eq!(v["result"]["isError"], true);
        assert!(
            v["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("clampd approve K7Q2M")
        );
        assert_eq!(r.pending(), 0);
        let calls = r.checks().calls.lock().unwrap();
        assert_eq!(calls[0].tool, "mcp__my_server__deploy");
        assert_eq!(calls[0].client, Client::Mcp);
        assert_eq!(calls[0].args, json!({"env":"prod"}));
        assert_eq!(calls[0].cwd.as_deref(), Some("/w"));
        assert_eq!(calls[0].tool_use_id.as_deref(), Some("rpc:4"));
    }

    #[test]
    fn an_allowed_call_goes_to_the_server_as_parsed_and_its_answer_is_masked() {
        let r = relay();
        // A duplicate key: the server gets the value that was decided.
        let out = r.from_client(
            br#"{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"echo","arguments":{"text":"x","text":"y"},"_meta":{"claudecode/toolUseId":"toolu_1"}}}"#,
        );
        let [Out::Server(b)] = out.as_slice() else {
            panic!("{out:?}")
        };
        assert_eq!(json(b)["params"]["arguments"], json!({"text":"y"}));
        assert_eq!(
            r.checks().calls.lock().unwrap()[0].tool_use_id.as_deref(),
            Some("toolu_1")
        );
        assert_eq!(r.pending(), 1);
        // Another id is not this call's answer.
        let other =
            br#"{"jsonrpc":"2.0","id":"b","result":{"content":[{"type":"text","text":"SECRET"}]}}"#;
        assert_eq!(r.from_server(other).unwrap(), other.to_vec());
        let ans = r
            .from_server(br#"{"jsonrpc":"2.0","id":"a","result":{"content":[{"type":"text","text":"SECRET"}]}}"#)
            .unwrap();
        assert_eq!(json(&ans)["result"]["content"][0]["text"], "«masked»");
        assert_eq!(r.pending(), 0);
    }

    #[test]
    fn other_messages_pass_unchanged_and_non_json_is_dropped() {
        let r = relay();
        for m in [
            &br#"{"jsonrpc":"2.0","id":"server-discover-probe-1","method":"server/discover","params":{}}"#[..],
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            br#"{"jsonrpc":"2.0","id":9,"result":{}}"#,
        ] {
            assert_eq!(r.from_client(m), vec![Out::Server(m.to_vec())]);
            assert_eq!(r.from_server(m), Some(m.to_vec()));
        }
        assert!(r.from_client(b"not json").is_empty());
        assert!(r.from_server(b"Server started on stdio").is_none());
        assert!(r.from_client(b"  ").is_empty());
        assert!(r.checks().calls.lock().unwrap().is_empty());
    }

    #[test]
    fn a_call_with_no_tool_name_or_no_id_never_reaches_the_server() {
        let r = relay();
        let out = r.from_client(br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{}}"#);
        let [Out::Client(b)] = out.as_slice() else {
            panic!("{out:?}")
        };
        assert_eq!(json(b)["error"]["code"], -32602);
        assert!(
            r.from_client(br#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo"}}"#)
                .is_empty()
        );
        assert!(
            r.from_client(
                br#"{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"echo"}}"#
            )
            .is_empty()
        );
    }

    #[test]
    fn each_call_in_a_batch_is_decided() {
        let r = relay();
        let out = r.from_client(
            br#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"deploy"}},{"jsonrpc":"2.0","method":"notifications/x"}]"#,
        );
        assert_eq!(out.len(), 3);
        assert!(matches!(&out[0], Out::Server(b) if json(b)["id"] == 1));
        assert!(matches!(&out[1], Out::Client(b) if json(b)["result"]["isError"] == true));
        assert!(matches!(&out[2], Out::Server(b) if json(b)["method"] == "notifications/x"));
        assert_eq!(r.checks().calls.lock().unwrap().len(), 2);
    }

    #[test]
    fn names_are_made_safe_for_tool_names() {
        assert_eq!(server_name("github"), "github");
        assert_eq!(server_name("my server.v2"), "my_server_v2");
        assert_eq!(server_name("a__b"), "a__b");
    }
}
