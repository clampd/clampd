//! Client protocols (doc 10 §4.1, §4.2, §4.4, §4.5; spikes S2, S10): Claude
//! Code, and Grok Build (formerly Cursor) and GitHub Copilot from live
//! captures.

use serde_json::{Value, json};

/// Largest hook input read from stdin (doc 10 §4).
pub const MAX_INPUT: usize = 4 * 1024 * 1024;

/// A supported client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Client {
    /// Claude Code.
    ClaudeCode,
    /// Grok Build (formerly Cursor), Agents Window hooks (doc 10 §4.4).
    GrokBuild,
    /// GitHub Copilot CLI hooks (doc 10 §4.5).
    Copilot,
    /// The MCP wrapper, `clampd mcp` (doc 15): calls to a wrapped server's
    /// tools, from any MCP client. Never a hook entry.
    Mcp,
    /// The network proxy (doc 16): connections the agent's processes open.
    /// Never a hook entry.
    Proxy,
}

impl Client {
    /// The name on the command line and in evidence.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            // The name tool maps use (`client = "cursor"`), which users know.
            Self::GrokBuild => "cursor",
            Self::Copilot => "copilot",
            Self::Mcp => "mcp",
            Self::Proxy => "proxy",
        }
    }

    /// The client named on the command line.
    #[must_use]
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "claude-code" => Some(Self::ClaudeCode),
            "grok-build" | "cursor" => Some(Self::GrokBuild),
            "copilot" => Some(Self::Copilot),
            _ => None,
        }
    }
}

/// One pre-call event, as the engine needs it.
#[derive(Debug, Clone, PartialEq)]
pub struct HookCall {
    /// Client.
    pub client: Client,
    /// The client's session id ("" when absent).
    pub session: String,
    /// The client's call id, for idempotency.
    pub tool_use_id: Option<String>,
    /// Tool name.
    pub tool: String,
    /// Tool arguments.
    pub args: Value,
    /// Working directory.
    pub cwd: Option<String>,
    /// Claude Code `permission_mode`.
    pub permission_mode: Option<String>,
    /// Grok Build or Copilot input that arrived through Claude Code's
    /// settings (both run those hooks too).
    pub via_claude_settings: bool,
    /// Text an adapter supplies with the call, as `(path, text)`: the MCP
    /// wrapper's `mcp.tool_description` and `mcp.tool_change` (doc 15), the
    /// CI proxy's `net.sni_mismatch` (doc 16). Empty for hook input.
    pub facts: Vec<(String, String)>,
}

/// What the parser made of the input.
#[derive(Debug, Clone, PartialEq)]
pub enum Parsed {
    /// A call to decide.
    Call(HookCall),
    /// A tool's output to mask before the model reads it (Claude Code
    /// `PostToolUse`, doc 12 §6).
    Output(ToolOutput),
    /// A prompt to check before it reaches the model (Claude Code
    /// `UserPromptSubmit`, doc 12 §6).
    Prompt(PromptEvent),
    /// A session started (Claude Code `SessionStart`): nothing to decide;
    /// in CI it marks the agent started (doc 16 N5).
    SessionStart,
    /// A valid event that is not a decision point: answered with no output.
    NotADecision,
}

/// A tool's output (Claude Code `PostToolUse`, Copilot `postToolUse`).
#[derive(Debug, Clone, PartialEq)]
pub struct ToolOutput {
    /// The client that ran the tool.
    pub client: Client,
    /// Copilot input through Claude Code's settings.
    pub via_claude_settings: bool,
    /// The client's session id ("" when absent).
    pub session: String,
    /// The client's call id.
    pub tool_use_id: Option<String>,
    /// Tool name.
    pub tool: String,
    /// The output exactly as the client sent it; a masked copy keeps its
    /// shape, which Claude Code requires (S7).
    pub response: Value,
    /// The tool's input (`Null` when absent): which files it wrote
    /// (doc 22 §5.2).
    pub args: Value,
    /// Working directory.
    pub cwd: Option<String>,
}

/// A prompt the user submitted (Claude Code `UserPromptSubmit`), or the
/// model's copy of it (Copilot `userPromptTransformed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptEvent {
    /// The client.
    pub client: Client,
    /// The client's session id ("" when absent).
    pub session: String,
    /// The prompt text.
    pub prompt: String,
    /// Working directory.
    pub cwd: Option<String>,
}

/// Why the input could not be read. The hook denies (doc 10 §16: the old
/// guard allowed unreadable input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable(pub &'static str);

fn text(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::to_owned)
}

/// Parse a hook event for the entry `client`. `under_copilot` is true when
/// Copilot ran the hook (`COPILOT_CLI=1`, spike S10 §7.6).
///
/// # Errors
/// Input that is not a JSON object, or a call without a tool name or
/// arguments.
pub fn parse(client: Client, input: &[u8], under_copilot: bool) -> Result<Parsed, Unreadable> {
    if input.len() > MAX_INPUT {
        return Err(Unreadable("hook input is larger than 4 MiB"));
    }
    let v: Value =
        serde_json::from_slice(input).map_err(|_| Unreadable("hook input is not JSON"))?;
    if !v.is_object() {
        return Err(Unreadable("hook input is not a JSON object"));
    }
    match client {
        // Grok Build runs Claude Code's hooks with its own input.
        Client::ClaudeCode if v.get("cursor_version").is_some() => parse_grok_build(&v, true),
        // Copilot runs Claude Code's hooks with Claude-style input of its own.
        Client::ClaudeCode if under_copilot || v.get("tool_result").is_some() => {
            parse_copilot_claude_style(&v)
        }
        Client::ClaudeCode => parse_claude_code(&v),
        Client::GrokBuild => parse_grok_build(&v, false),
        Client::Copilot => parse_copilot(&v),
        Client::Mcp => Err(Unreadable("the MCP wrapper takes no hook input")),
        Client::Proxy => Err(Unreadable("the network proxy takes no hook input")),
    }
}

/// A call's arguments: a string holding a JSON object is that object (doc
/// 27 A2), so `{"command":"rm -rf ~"}` sent as text is decided as the
/// command it is. Any other string stays a string (Copilot's
/// `apply_patch` sends its patch as one).
fn args_of(v: &Value) -> Value {
    if let Value::String(s) = v
        && let Ok(o @ Value::Object(_)) = serde_json::from_str::<Value>(s)
    {
        return o;
    }
    v.clone()
}

fn parse_claude_code(v: &Value) -> Result<Parsed, Unreadable> {
    match v.get("hook_event_name").and_then(Value::as_str) {
        Some("PreToolUse") => {}
        Some("PostToolUse") => {
            return Ok(match (text(v, "tool_name"), v.get("tool_response")) {
                (Some(tool), Some(response)) => Parsed::Output(ToolOutput {
                    client: Client::ClaudeCode,
                    via_claude_settings: false,
                    session: text(v, "session_id").unwrap_or_default(),
                    tool_use_id: text(v, "tool_use_id").filter(|t| !t.is_empty()),
                    tool,
                    response: response.clone(),
                    args: v.get("tool_input").cloned().unwrap_or(Value::Null),
                    cwd: text(v, "cwd").filter(|c| c.starts_with('/')),
                }),
                // Nothing to mask: the output passes as it is.
                _ => Parsed::NotADecision,
            });
        }
        Some("UserPromptSubmit") => {
            return Ok(match text(v, "prompt") {
                Some(prompt) => Parsed::Prompt(PromptEvent {
                    client: Client::ClaudeCode,
                    session: text(v, "session_id").unwrap_or_default(),
                    prompt,
                    cwd: text(v, "cwd").filter(|c| c.starts_with('/')),
                }),
                None => Parsed::NotADecision,
            });
        }
        Some("SessionStart") => return Ok(Parsed::SessionStart),
        Some(_) => return Ok(Parsed::NotADecision),
        None => return Err(Unreadable("hook input has no hook_event_name")),
    }
    let tool = text(v, "tool_name")
        .filter(|t| !t.is_empty())
        .ok_or(Unreadable("hook input has no tool_name"))?;
    let args = v
        .get("tool_input")
        .map(args_of)
        .ok_or(Unreadable("hook input has no tool_input"))?;
    Ok(Parsed::Call(HookCall {
        client: Client::ClaudeCode,
        session: text(v, "session_id").unwrap_or_default(),
        tool_use_id: text(v, "tool_use_id").filter(|t| !t.is_empty()),
        tool,
        args,
        cwd: text(v, "cwd").filter(|c| c.starts_with('/')),
        permission_mode: text(v, "permission_mode"),
        via_claude_settings: false,
        facts: Vec::new(),
    }))
}

/// Grok Build's Agents Window input (live capture 2026-12-23, doc 10
/// §4.4). `preToolUse` for every tool; `beforeMCPExecution` for MCP tools,
/// which alone names the server. Through the native entry an MCP tool's
/// `preToolUse` is passed, because its `beforeMCPExecution` decides it;
/// through Claude Code's settings (which have no such event) it is decided
/// as `MCP:<tool>`, unmapped. There is no `cwd`: the workspace is the root
/// in `workspace_roots` that holds the call's path, else the first.
fn parse_grok_build(v: &Value, via_claude_settings: bool) -> Result<Parsed, Unreadable> {
    let event = v
        .get("hook_event_name")
        .and_then(Value::as_str)
        .ok_or(Unreadable("hook input has no hook_event_name"))?;
    let named = text(v, "tool_name")
        .filter(|t| !t.is_empty())
        .ok_or(Unreadable("hook input has no tool_name"));
    let (tool, args) = match event {
        "preToolUse" | "PreToolUse" => {
            let tool = named?;
            if tool.starts_with("MCP:") && !via_claude_settings {
                return Ok(Parsed::NotADecision);
            }
            let args = v
                .get("tool_input")
                .map(args_of)
                .ok_or(Unreadable("hook input has no tool_input"))?;
            (tool, args)
        }
        "beforeMCPExecution" if !via_claude_settings => {
            let server = text(v, "mcp_server_name")
                .filter(|s| !s.is_empty())
                .ok_or(Unreadable("MCP hook input has no mcp_server_name"))?;
            let tool = format!("mcp__{server}__{}", named?);
            // `tool_input` is a JSON string here.
            let args = v
                .get("tool_input")
                .map(args_of)
                .ok_or(Unreadable("hook input has no tool_input"))?;
            (tool, args)
        }
        _ => return Ok(Parsed::NotADecision),
    };
    let roots: Vec<&str> = v
        .get("workspace_roots")
        .and_then(Value::as_array)
        .map(|r| {
            r.iter()
                .filter_map(Value::as_str)
                .filter(|p| p.starts_with('/'))
                .collect()
        })
        .unwrap_or_default();
    let path = ["file_path", "path", "cwd"]
        .iter()
        .find_map(|k| args.get(k).and_then(Value::as_str))
        .filter(|p| p.starts_with('/'));
    let cwd = path
        .and_then(|p| {
            roots
                .iter()
                .find(|r| p == **r || p.starts_with(&format!("{}/", r.trim_end_matches('/'))))
        })
        .or_else(|| roots.first())
        .map(|r| (*r).to_owned());
    let session = text(v, "session_id")
        .or_else(|| text(v, "conversation_id"))
        .unwrap_or_default();
    Ok(Parsed::Call(HookCall {
        client: Client::GrokBuild,
        session,
        tool_use_id: text(v, "tool_use_id").filter(|t| !t.is_empty()),
        tool,
        args,
        cwd,
        permission_mode: None,
        via_claude_settings,
        facts: Vec::new(),
    }))
}

/// Copilot's native input (spike S10 §7, §7a). It names no event, so the
/// event is told by its fields: `toolResult` after a tool, `toolArgs`
/// before one, `transformedPrompt` for the model's copy of a prompt.
/// Anything else (`userPromptSubmitted`, a failed tool's `error`, session
/// events, `permissionRequest`) is not a decision point.
fn parse_copilot(v: &Value) -> Result<Parsed, Unreadable> {
    let session = text(v, "sessionId").unwrap_or_default();
    let cwd = text(v, "cwd").filter(|c| c.starts_with('/'));
    let tool_use_id = text(v, "toolCallId").filter(|t| !t.is_empty());
    if let Some(prompt) = text(v, "transformedPrompt") {
        return Ok(Parsed::Prompt(PromptEvent {
            client: Client::Copilot,
            session,
            prompt,
            cwd,
        }));
    }
    // `permissionRequest` (`toolInput`, `permissionSuggestions`) is not
    // installed and not a decision point; a call without `toolArgs` is.
    if v.get("error").is_some()
        || v.get("toolName").is_none()
        || v.get("permissionSuggestions").is_some()
        || (v.get("toolInput").is_some() && v.get("toolArgs").is_none())
    {
        return Ok(Parsed::NotADecision);
    }
    let tool = text(v, "toolName")
        .filter(|t| !t.is_empty())
        .ok_or(Unreadable("hook input has no toolName"))?;
    if let Some(result) = v.get("toolResult") {
        return Ok(Parsed::Output(ToolOutput {
            client: Client::Copilot,
            via_claude_settings: false,
            session,
            tool_use_id,
            tool,
            response: result.clone(),
            args: match v.get("toolArgs") {
                Some(Value::String(s)) => serde_json::from_str(s).unwrap_or(Value::Null),
                Some(other) => other.clone(),
                None => Value::Null,
            },
            cwd,
        }));
    }
    let args = v
        .get("toolArgs")
        .map(args_of)
        .ok_or(Unreadable("hook input has no toolArgs"))?;
    Ok(Parsed::Call(HookCall {
        client: Client::Copilot,
        session,
        tool_use_id,
        tool,
        args,
        cwd,
        permission_mode: None,
        via_claude_settings: false,
        facts: Vec::new(),
    }))
}

/// Copilot's tool names, from the Claude-style names it sends to Claude
/// Code's hooks (spike S10 §7a.1).
fn copilot_tool(claude_style: &str) -> String {
    match claude_style {
        "Bash" => "bash",
        "Read" => "view",
        "Glob" => "glob",
        "Edit" => "apply_patch",
        "WebFetch" => "web_fetch",
        other => other,
    }
    .to_owned()
}

/// Copilot input through Claude Code's settings: `hook_event_name`,
/// `tool_name`, `tool_input`, and `tool_result` (not `tool_response`).
/// Decided as Copilot, with Copilot's tool names.
fn parse_copilot_claude_style(v: &Value) -> Result<Parsed, Unreadable> {
    let session = text(v, "session_id").unwrap_or_default();
    let cwd = text(v, "cwd").filter(|c| c.starts_with('/'));
    let tool_use_id = text(v, "tool_use_id").filter(|t| !t.is_empty());
    match v.get("hook_event_name").and_then(Value::as_str) {
        Some("PreToolUse") => {
            let tool = text(v, "tool_name")
                .filter(|t| !t.is_empty())
                .ok_or(Unreadable("hook input has no tool_name"))?;
            let args = v
                .get("tool_input")
                .map(args_of)
                .ok_or(Unreadable("hook input has no tool_input"))?;
            Ok(Parsed::Call(HookCall {
                client: Client::Copilot,
                session,
                tool_use_id,
                tool: copilot_tool(&tool),
                args,
                cwd,
                permission_mode: None,
                via_claude_settings: true,
                facts: Vec::new(),
            }))
        }
        Some("PostToolUse") => Ok(match (text(v, "tool_name"), v.get("tool_result")) {
            (Some(tool), Some(result)) => Parsed::Output(ToolOutput {
                client: Client::Copilot,
                via_claude_settings: true,
                session,
                tool_use_id,
                tool: copilot_tool(&tool),
                response: result.clone(),
                args: v.get("tool_input").cloned().unwrap_or(Value::Null),
                cwd,
            }),
            _ => Parsed::NotADecision,
        }),
        // A prompt is checked as Claude Code's: Copilot's own entry masks it.
        Some(_) => parse_claude_code(v),
        None => Err(Unreadable("hook input has no hook_event_name")),
    }
}

/// The answer to give the client.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Answer {
    /// Let the call run.
    Allow,
    /// Block it, with a reason the model reads.
    Deny(String),
    /// Ask the person at the keyboard in the client's own prompt, showing
    /// the reason (Claude Code `ask`, doc 10 §7.4).
    Ask(String),
    /// Block it and stop the agent: the session is suspended (doc 21 §5).
    /// Claude Code ends the turn (`continue: false`, spike S15); clients
    /// without a stop field get a deny, and every later call is refused.
    Halt(String),
}

/// What the hook process writes and its exit code.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Rendered {
    /// Standard output.
    pub stdout: String,
    /// Exit code.
    pub exit: u8,
}

/// Render an answer for the client. Claude Code: allow is exit 0 with no
/// output; deny is the documented JSON with exit 0 (S2 finding 1).
#[must_use]
pub fn render(client: Client, answer: &Answer) -> Rendered {
    match (client, answer) {
        // The MCP wrapper reads the answer itself (doc 15 §2); rendered so
        // the hook's idempotency record keeps working.
        (Client::Mcp | Client::Proxy, _) => Rendered {
            stdout: serde_json::to_string(answer).unwrap_or_default(),
            exit: 0,
        },
        // Grok Build: an answer every time, because with `failClosed` no
        // output blocks; `ask` is not enforced for `preToolUse`, so the
        // hook never asks there (holds are codes).
        (Client::GrokBuild, Answer::Allow) => Rendered {
            stdout: json!({ "permission": "allow" }).to_string() + "\n",
            exit: 0,
        },
        (
            Client::GrokBuild,
            Answer::Deny(reason) | Answer::Ask(reason) | Answer::Halt(reason),
        ) => Rendered {
            stdout: json!({
                "permission": "deny",
                "user_message": reason,
                "agent_message": reason,
            })
            .to_string()
                + "\n",
            exit: 0,
        },
        // Copilot: allow is no output; `ask` is not used (OI-102 D1), so a
        // hold is a deny with its code.
        (Client::Copilot, Answer::Allow) => Rendered {
            stdout: String::new(),
            exit: 0,
        },
        (Client::Copilot, Answer::Deny(reason) | Answer::Ask(reason) | Answer::Halt(reason)) => {
            Rendered {
            stdout: json!({
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            })
            .to_string()
                + "\n",
            exit: 0,
            }
        }
        (Client::ClaudeCode, Answer::Allow) => Rendered {
            stdout: String::new(),
            exit: 0,
        },
        // Spike S15: `continue: false` ends Claude Code's turn after the
        // deny; the model gets no further turn and the user sees the reason.
        (Client::ClaudeCode, Answer::Halt(reason)) => Rendered {
            stdout: json!({
                "continue": false,
                "stopReason": reason,
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            })
            .to_string()
                + "\n",
            exit: 0,
        },
        (Client::ClaudeCode, Answer::Deny(reason) | Answer::Ask(reason)) => Rendered {
            stdout: json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": if matches!(answer, Answer::Ask(_)) { "ask" } else { "deny" },
                    "permissionDecisionReason": reason,
                }
            })
            .to_string()
                + "\n",
            exit: 0,
        },
    }
}

/// Claude Code's answer to a masked tool output: the same shape with the
/// values replaced, and a note for the model (S7, doc 12 §6).
#[must_use]
pub fn render_masked_output(masked: &Value, note: &str) -> Rendered {
    Rendered {
        stdout: json!({
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "updatedToolOutput": masked,
                "additionalContext": note,
            }
        })
        .to_string()
            + "\n",
        exit: 0,
    }
}

/// Copilot's answer to a masked tool output: `modifiedResult` in Copilot's
/// own format, also for its input through Claude Code's settings, where
/// Claude Code's `updatedToolOutput` is ignored (spike S10 §7a.3). `masked`
/// is `toolResult` (or `tool_result`) with its strings masked.
#[must_use]
pub fn render_copilot_masked_output(masked: &Value, note: &str) -> Rendered {
    let field = |a: &str, b: &str| masked.get(a).or_else(|| masked.get(b)).cloned();
    let text = field("textResultForLlm", "text_result_for_llm")
        .unwrap_or_else(|| Value::String(masked.to_string()));
    let kind = field("resultType", "result_type").unwrap_or_else(|| json!("success"));
    Rendered {
        stdout: json!({
            "modifiedResult": { "resultType": kind, "textResultForLlm": text },
            "additionalContext": note,
        })
        .to_string()
            + "\n",
        exit: 0,
    }
}

/// Copilot's answer to a prompt with a secret: the model's copy, masked
/// (`userPromptTransformed`, spike S10 §7.4). The prompt is not blocked:
/// Copilot drops a config hook's answer to `userPromptSubmitted`.
#[must_use]
pub fn render_copilot_masked_prompt(masked: &str) -> Rendered {
    Rendered {
        stdout: json!({ "modifiedTransformedPrompt": masked }).to_string() + "\n",
        exit: 0,
    }
}

/// Claude Code's answer to a prompt with a secret: blocked, the reason
/// shown to the user, and the prompt left out of the block message.
#[must_use]
pub fn render_blocked_prompt(reason: &str) -> Rendered {
    Rendered {
        stdout: json!({
            "decision": "block",
            "reason": reason,
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "suppressOriginalPrompt": true,
            }
        })
        .to_string()
            + "\n",
        exit: 0,
    }
}
