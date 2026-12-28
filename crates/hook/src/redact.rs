//! Masking secrets in a tool's output, and blocking a prompt that has one
//! (doc 12 §6, OI-83; spike S7).
//!
//! Only the policy's `redact` detectors are compiled, never the whole
//! bundle. The tool has already run, so a failure here never blocks: the
//! output passes unmasked and the failure goes to evidence. A prompt is
//! blocked only when a secret was found in it; in Copilot, whose prompt
//! cannot be blocked, the model's copy is masked instead (doc 10 §4.5).

use std::path::Path;

use clampd_engine::detect::redact::{Masked, Redactor};
use clampd_local::Store;
use clampd_local::evidence::Kind;
use serde_json::{Map, Value, json};

use crate::protocol::{self, Client, PromptEvent, Rendered, ToolOutput};
use crate::run::{CI_PACK, Env, Fail, Local};
use crate::workspace::{self, Layer};

/// The note the model reads next to a masked output.
const NOTE: &str = "Clampd masked secret values in this output (shown as «masked: …»). \
Do not try to read them another way; if the task needs one, ask the user to provide it \
through an environment variable.";

/// No answer: the output or prompt passes as it is.
fn pass() -> Rendered {
    protocol::render(Client::ClaudeCode, &protocol::Answer::Allow)
}

/// `PostToolUse`: the masked output in its own shape, or nothing.
#[must_use]
pub fn output(out: &ToolOutput, env: &Env, managed: bool) -> Rendered {
    // Copilot input through Claude Code's settings: Copilot's own entry
    // masks it, and one record is enough.
    if out.via_claude_settings && crate::run::copilot_entry_installed(env) {
        return pass();
    }
    let mut fails = Vec::new();
    let local = Local::open(env, managed, &mut fails);
    // Files the tool wrote, so a script the agent then runs is known
    // (doc 22 §5.2). Best effort, before masking decides anything.
    if let Some(store) = local.store.as_ref() {
        crate::scripts::record_written(out, env, store);
    }
    let redactor = redactor(out.cwd.as_deref(), env, local.store.as_ref(), &mut fails);
    record_fails(&local, env, out.client, &fails);
    let Some((redactor, observe)) = redactor else {
        return pass();
    };
    let mut masked = Vec::new();
    let new = mask_value(&redactor, &out.response, &mut masked);
    if masked.is_empty() {
        return pass();
    }
    let mut meta = record_meta(out.client, "mask_output", &out.session, &masked);
    meta.insert("tool".into(), json!(out.tool));
    if let Some(id) = &out.tool_use_id {
        meta.insert("tool_use_id".into(), json!(id));
    }
    meta.insert("observed".into(), json!(observe));
    local.append(Kind::Redacted, env.now, meta, b"");
    if observe {
        // Observe mode: recorded as it would have been masked, passed as is.
        return pass();
    }
    match out.client {
        Client::Copilot => protocol::render_copilot_masked_output(&new, NOTE),
        _ => protocol::render_masked_output(&new, NOTE),
    }
}

/// An MCP tool result from the wrapper (doc 15 §2): its strings masked,
/// with the note for the model added as one more text item, or `None` when
/// nothing was masked (or in observe mode, or when masking failed: the tool
/// has already run).
#[must_use]
pub fn mcp_result(
    tool: &str,
    session: &str,
    cwd: Option<&str>,
    result: &Value,
    env: &Env,
) -> Option<Value> {
    let managed = crate::run::user_mode_is_managed(&env.config_dir);
    let mut fails = Vec::new();
    let local = Local::open(env, managed, &mut fails);
    let redactor = redactor(cwd, env, local.store.as_ref(), &mut fails);
    record_fails(&local, env, Client::Mcp, &fails);
    let (redactor, observe) = redactor?;
    let mut masked = Vec::new();
    let mut new = mask_value(&redactor, result, &mut masked);
    if masked.is_empty() {
        return None;
    }
    let mut meta = record_meta(Client::Mcp, "mask_output", session, &masked);
    meta.insert("tool".into(), json!(tool));
    meta.insert("observed".into(), json!(observe));
    local.append(Kind::Redacted, env.now, meta, b"");
    if observe {
        return None;
    }
    if let Some(content) = new.get_mut("content").and_then(Value::as_array_mut) {
        content.push(json!({ "type": "text", "text": NOTE }));
    }
    Some(new)
}

/// `UserPromptSubmit`: blocked with a masked copy to send again, or nothing.
/// Copilot's `userPromptTransformed`: the model's copy, masked.
#[must_use]
pub fn prompt(p: &PromptEvent, env: &Env, managed: bool) -> Rendered {
    let mut fails = Vec::new();
    let local = Local::open(env, managed, &mut fails);
    let redactor = redactor(p.cwd.as_deref(), env, local.store.as_ref(), &mut fails);
    record_fails(&local, env, p.client, &fails);
    let Some((redactor, observe)) = redactor else {
        return pass();
    };
    let Some((copy, masked)) = redactor.redact(&p.prompt) else {
        return pass();
    };
    let action = if p.client == Client::Copilot {
        "mask_prompt"
    } else {
        "block_prompt"
    };
    let mut meta = record_meta(p.client, action, &p.session, &masked);
    meta.insert("observed".into(), json!(observe));
    local.append(Kind::Redacted, env.now, meta, b"");
    if observe {
        return pass();
    }
    match p.client {
        Client::Copilot => protocol::render_copilot_masked_prompt(&copy),
        _ => protocol::render_blocked_prompt(&blocked_reason(&kinds(&masked), &copy)),
    }
}

/// What the user reads when their prompt is blocked.
#[must_use]
pub fn blocked_reason(kinds: &[String], copy: &str) -> String {
    format!(
        "Clampd did not send your message: it has a secret in it ({}). \
Here it is with the secret masked; copy it and send it again:\n\n{copy}\n\n\
Your typed text may still be in Claude Code's local history on this computer.",
        kinds.join(", ")
    )
}

/// Every string in a JSON value, masked; keys and the shape are kept.
#[must_use]
pub fn mask_value(r: &Redactor, v: &Value, masked: &mut Vec<Masked>) -> Value {
    match v {
        Value::String(s) => match r.redact(s) {
            Some((t, m)) => {
                masked.extend(m);
                Value::String(t)
            }
            None => v.clone(),
        },
        Value::Array(a) => Value::Array(a.iter().map(|x| mask_value(r, x, masked)).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| (k.clone(), mask_value(r, x, masked)))
                .collect(),
        ),
        _ => v.clone(),
    }
}

/// The kinds masked, each once, in order.
fn kinds(masked: &[Masked]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for m in masked {
        if !out.contains(&m.kind) {
            out.push(m.kind.clone());
        }
    }
    out
}

fn record_meta(
    client: Client,
    action: &str,
    session: &str,
    masked: &[Masked],
) -> Map<String, Value> {
    let mut meta = Map::new();
    meta.insert("client".into(), json!(client.name()));
    meta.insert("action".into(), json!(action));
    meta.insert("session".into(), json!(session));
    meta.insert("count".into(), json!(masked.len()));
    meta.insert("kinds".into(), json!(kinds(masked)));
    let mut detectors: Vec<&str> = masked.iter().map(|m| m.detector.as_str()).collect();
    detectors.sort_unstable();
    detectors.dedup();
    meta.insert("detectors".into(), json!(detectors));
    meta
}

fn record_fails(local: &Local, env: &Env, client: Client, fails: &[Fail]) {
    for f in fails {
        let mut meta = Map::new();
        meta.insert("client".into(), json!(client.name()));
        meta.insert("stage".into(), json!("redact"));
        meta.insert("failure".into(), json!(f.failure));
        meta.insert("action".into(), json!(f.action));
        local.append(Kind::FailApplied, env.now, meta, f.detail.as_bytes());
    }
}

/// The built-in packs' `redact` detectors, the CI pack included: what the
/// CI proxy searches request bodies to GitHub with (doc 16 §11.3a). No user
/// or repository layer: in network mode those are files the agent can
/// change.
#[must_use]
pub fn builtin_redactor() -> Option<Redactor> {
    let mut policy = workspace::policy(&[]);
    if let Some(p) = clampd_policy::load::Pack::builtin(CI_PACK) {
        policy.packs.insert(1.min(policy.packs.len()), p);
    }
    policy
        .sources(None)
        .ok()
        .and_then(|s| Redactor::compile(&s.detectors).ok())
}

/// The `redact` detectors of the user's policy and a trusted repository's,
/// with the built-in packs. An untrusted repository's layer is left out: a
/// pattern from it could mask (hide) output the user needs.
fn redactor(
    cwd: Option<&str>,
    env: &Env,
    store: Option<&Store>,
    fails: &mut Vec<Fail>,
) -> Option<(Redactor, bool)> {
    let mut layers: Vec<Layer> = Vec::new();
    match workspace::read_layer("user", &env.config_dir) {
        Ok(l) => layers.push(l),
        Err(e) => fails.push(Fail::new("policy_unreadable", "drop_user_policy", e)),
    }
    if let Some(root) = cwd.map(|c| workspace::root_of(Path::new(c)))
        && let Ok(Some(hash)) = workspace::repo_hash(&root, &env.state_dir)
        && store
            .and_then(|s| s.is_trusted(&root.display().to_string(), &hash).ok())
            .unwrap_or(false)
    {
        match workspace::read_layer("repository", &root.join(".clampd")) {
            Ok(l) => layers.push(l),
            Err(e) => fails.push(Fail::new("policy_unreadable", "drop_repository_policy", e)),
        }
    }
    // The layers as read, then the built-in packs alone: a broken pack of
    // the user's must not leave every secret unmasked.
    let all: Vec<&Layer> = layers.iter().collect();
    // Observe mode is the user's or repository's choice, kept even when a
    // broken pack sends masking to the built-in packs.
    let observe = workspace::policy(&all).observes();
    for (i, cand) in [all, Vec::new()].iter().enumerate() {
        let last = i == 1;
        let action = if last {
            "pass_unmasked"
        } else {
            "use_builtin_packs"
        };
        let mut policy = workspace::policy(cand);
        if env.ci.is_some()
            && let Some(p) = clampd_policy::load::Pack::builtin(CI_PACK)
        {
            policy.packs.insert(1.min(policy.packs.len()), p);
        }
        let compiled = policy
            .sources(None)
            .and_then(|s| Redactor::compile(&s.detectors));
        match compiled {
            Ok(r) => return Some((r, observe)),
            Err(e) => fails.push(Fail::new("bundle_invalid", action, first(&e))),
        }
        if cand.is_empty() {
            break;
        }
    }
    None
}

fn first(e: &[clampd_engine::pack::CompileError]) -> String {
    e.iter()
        .take(3)
        .map(|e| format!("{}: {}", e.source, e.message))
        .collect::<Vec<_>>()
        .join("; ")
}
