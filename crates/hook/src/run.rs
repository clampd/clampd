//! One hook call, end to end (doc 10 §4).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use clampd_contracts::CallBinding;
use clampd_contracts::containment::{ContainmentRecord, Level, PrincipalKey};
use clampd_contracts::decision::{Corrective, Decision, EnforceMode, Reason, ReasonCode, Verdict};
use clampd_contracts::input::{AgentProfile, Counters, DecisionInput, Workspace};
use clampd_contracts::primitives::{
    AgentId, BoundedString, Epoch, Sha256Digest, Timestamp, WireVersion,
};
use clampd_contracts::request::{
    CanonicalRequest, DelegationChain, HookTool, PrincipalContext, PrincipalKind, Surface, ToolRef,
    TrustLevel,
};
use clampd_contracts::session::{AgentKey, SessionKey};
use clampd_engine::bundle::{self, Bundle, BundleSources, ENGINE_VERSION};
use clampd_engine::decide::Engine;
use clampd_engine::pack::CompileError;
use clampd_engine::session::{self, SessionConfig};
use clampd_local::containment::{self, MACHINE};
use clampd_local::evidence::{Durability, Entry, EvidenceLog, Kind};
use clampd_local::{
    ApprovalRequest, ApprovalStatus, RememberDraft, SavedSession, Store, StoreError,
};
use clampd_policy::load::Policy;
use clampd_policy::simulate::summary;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::ids;
use crate::protocol::{self, Answer, Client, HookCall, Parsed, Rendered};
use crate::workspace::{self, Layer};

/// Remembered answers keyed by the client's call id last this long.
const CALL_ID_WINDOW_MS: i64 = 10 * 60_000;
/// Without a call id, the same binding within this window is the same call.
const BINDING_WINDOW_MS: i64 = 2_000;
/// Evidence retention (doc 10 §8).
pub const KEEP_DAYS: u32 = 30;
const DAY_MS: i64 = 86_400_000;
/// The detector whose findings mask an evidence summary (as in simulate).
const SECRET_DETECTOR: &str = "clampd.secret.value";

/// Where the hook reads and writes, and the time. Built from the process
/// environment by the binary, and by tests directly.
#[derive(Debug, Clone)]
pub struct Env {
    /// The user's home directory (for `~` in paths).
    pub home: PathBuf,
    /// `~/.clampd`: `state.db` and `evidence/`.
    pub state_dir: PathBuf,
    /// `~/.config/clampd`: the user's policy layer.
    pub config_dir: PathBuf,
    /// Temporary directories, as named and resolved (extra workspace roots).
    pub tmp_roots: Vec<String>,
    /// Now, in Unix milliseconds.
    pub now: i64,
    /// Whether the client says a person is at the keyboard (Claude Code:
    /// `CLAUDE_CODE_SESSION_ATTENDED`, `1` interactive and `0` under `-p`,
    /// seen in the live check of 2026-12-22). `None` when it says nothing:
    /// holds then use approval codes, which work everywhere.
    pub attended: Option<bool>,
    /// The CI run marker (doc 11 §6), when `clampd ci init` wrote one:
    /// nobody can approve, and the session starts with untrusted input.
    pub ci: Option<crate::ci::CiRun>,
    /// What the environment says about the client beyond its input.
    pub client_env: ClientEnv,
}

/// Client facts from the hook's environment (doc 10 §4.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientEnv {
    /// `COPILOT_CLI=1`: Copilot ran this hook (spike S10 §7.6), also one in
    /// Claude Code's settings.
    pub copilot: bool,
    /// `CI` or `GITHUB_ACTIONS` is set to true: a Copilot session there has
    /// nobody to approve, as in Copilot's cloud agent (OI-102 D2).
    pub ci_variable: bool,
    /// `COPILOT_HOME`, where Copilot keeps its user hooks instead of
    /// `~/.copilot`.
    pub copilot_home: Option<PathBuf>,
}

/// Whether nobody is there to approve (doc 11 §8.1, OI-74): a CI run, a
/// permission mode that asks nobody, or a client that says nobody is at the
/// keyboard. Claude Code under `claude-code-action` runs in `auto` with
/// `CLAUDE_CODE_SESSION_ATTENDED=0` (spike S6).
fn unattended(call: &HookCall, env: &Env) -> bool {
    env.ci.is_some()
        || matches!(
            call.permission_mode.as_deref(),
            Some("bypassPermissions" | "dontAsk")
        )
        || env.attended == Some(false)
        || (call.client == Client::ClaudeCode
            && call.permission_mode.as_deref() == Some("auto")
            && env.attended != Some(true))
        || (call.client == Client::Copilot && env.client_env.ci_variable)
}

/// Permission modes in which Claude Code shows a hook's `ask` to the user
/// (live check, doc 10 §7.4). `bypassPermissions`, `dontAsk` and any mode
/// not listed get approval codes.
const PROMPT_MODES: [&str; 3] = ["default", "acceptEdits", "plan"];

/// Whether a hold is shown as the client's own prompt (OI-48).
fn client_prompt(_entry: Client, call: &HookCall, env: &Env) -> bool {
    // The client that made the call, not the entry that ran: Grok Build
    // input through Claude Code's settings must never be answered `ask`.
    call.client == Client::ClaudeCode
        && env.attended == Some(true)
        && call
            .permission_mode
            .as_deref()
            .is_some_and(|m| PROMPT_MODES.contains(&m))
}

/// What went wrong on the way, applied per the fail matrix (doc 01b §4)
/// and written to evidence as `fail_applied`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fail {
    pub(crate) failure: &'static str,
    pub(crate) action: &'static str,
    pub(crate) detail: String,
}

impl Fail {
    pub(crate) fn new(failure: &'static str, action: &'static str, detail: String) -> Self {
        Self {
            failure,
            action,
            detail,
        }
    }
}

/// State and evidence for this call; either may be unavailable.
pub(crate) struct Local {
    pub(crate) store: Option<Store>,
    log: Option<EvidenceLog>,
    device: String,
}

impl Local {
    pub(crate) fn open(env: &Env, managed: bool, fails: &mut Vec<Fail>) -> Self {
        let store = match Store::open(&env.state_dir.join("state.db")) {
            Ok(s) => Some(s),
            Err(e) => {
                fails.push(Fail {
                    failure: "state_unavailable",
                    action: if managed {
                        "deny"
                    } else {
                        "decide_without_session"
                    },
                    detail: e.to_string(),
                });
                None
            }
        };
        let device = store
            .as_ref()
            .and_then(|s| s.source_id().ok())
            .unwrap_or_else(|| "dev-nostate".to_owned());
        let durability = if managed {
            Durability::Full
        } else {
            Durability::Plain
        };
        let log = EvidenceLog::new(&env.state_dir.join("evidence"), &device, durability).ok();
        Self { store, log, device }
    }

    /// The session and baseline keys of a client's session on this device.
    pub(crate) fn keys(&self, client: Client, session: &str) -> (SessionKey, AgentKey) {
        let agent = ids::agent(&self.device);
        let key = SessionKey {
            tenant: ids::tenant(),
            agent,
            session: ids::session(client.name(), session),
            root: agent,
        };
        let agent_key = AgentKey {
            tenant: key.tenant,
            agent,
            surface: surface(client),
        };
        (key, agent_key)
    }

    pub(crate) fn append(&self, kind: Kind, at: i64, meta: Map<String, Value>, body: &[u8]) {
        if let Some(log) = &self.log {
            // Evidence never changes the answer (doc 10 §8); a failure here
            // shows in `clampd audit verify` and `clampd status`.
            let _ = log.append(
                &Entry {
                    kind,
                    ten: ids::LOCAL_TENANT,
                    at,
                    meta,
                    body,
                },
                self.store.as_ref(),
            );
        }
    }
}

/// Append a `connection` record for the network proxy (doc 16 §9): a
/// connection it closed or reset. `meta` holds where it went and what
/// happened; the client and session are added here.
pub fn record_connection(env: &Env, session: &str, mut meta: Map<String, Value>) {
    let managed = user_mode_is_managed(&env.config_dir);
    let mut fails = Vec::new();
    let local = Local::open(env, managed, &mut fails);
    meta.insert("client".into(), Value::from(Client::Proxy.name()));
    meta.insert("session".into(), Value::from(session));
    local.append(Kind::Connection, env.now, meta, b"");
}

/// The declared mode of the user's profile: `managed` makes every failure a
/// deny. Read without the store, so it also works when nothing else does.
#[must_use]
pub fn user_mode_is_managed(config_dir: &Path) -> bool {
    std::fs::read_to_string(config_dir.join("profile.toml"))
        .ok()
        .and_then(|t| t.parse::<toml::Table>().ok())
        .and_then(|t| t.get("profile")?.get("mode")?.as_str().map(str::to_owned))
        .is_some_and(|m| m == "managed")
}

/// Decide one hook call. Never panics on bad input; the binary adds the
/// deadline and panic guard ([`crate::guard`]).
#[must_use]
pub fn run(client: Client, input: &[u8], env: &Env) -> Rendered {
    #[cfg(debug_assertions)]
    match std::env::var("CLAMPD_HOOK_FAULT").as_deref() {
        Ok("panic") => panic!("injected fault"),
        Ok("hang") => std::thread::sleep(std::time::Duration::from_secs(60)),
        _ => {}
    }
    let managed = user_mode_is_managed(&env.config_dir);
    let mut fails = Vec::new();
    let call = match protocol::parse(client, input, env.client_env.copilot) {
        Ok(Parsed::Call(c)) => c,
        // Masking runs only the redact detectors (doc 12 §6, OI-83).
        Ok(Parsed::Output(o)) => return crate::redact::output(&o, env, managed),
        Ok(Parsed::Prompt(p)) => return crate::redact::prompt(&p, env, managed),
        Ok(Parsed::SessionStart) => {
            mark_agent_started(None, env);
            return protocol::render(client, &Answer::Allow);
        }
        Ok(Parsed::NotADecision) => return protocol::render(client, &Answer::Allow),
        Err(why) => {
            let local = Local::open(env, managed, &mut fails);
            let mut meta = Map::new();
            meta.insert("client".into(), json!(client.name()));
            meta.insert("failure".into(), json!("unreadable_input"));
            meta.insert("action".into(), json!("deny"));
            meta.insert("detail".into(), json!(why.0));
            local.append(Kind::FailApplied, env.now, meta, b"");
            return protocol::render(
                client,
                &Answer::Deny(format!(
                    "Clampd could not read this hook call ({}), so it is blocked.",
                    why.0
                )),
            );
        }
    };
    // Grok Build input through Claude Code's settings: when Clampd's own
    // Grok Build entry is installed, that one decides (it fails closed and
    // sees MCP servers), so this one steps aside (doc 10 §4.4).
    if call.via_claude_settings
        && call.client == Client::GrokBuild
        && grok_build_entry_installed(env)
    {
        return protocol::render(Client::GrokBuild, &Answer::Allow);
    }
    // The same for Copilot (doc 10 §4.5): its own entry decides.
    if call.via_claude_settings && call.client == Client::Copilot && copilot_entry_installed(env) {
        return protocol::render(Client::ClaudeCode, &Answer::Allow);
    }
    // Clampd's own entry was removed or changed since `clampd install`
    // (spike S11): refuse the call until the user reinstalls. This only
    // fires while the client still calls the hook; Claude Code reloads its
    // settings when the file changes, so there a removed entry is simply no
    // longer called (S11b, OI-112).
    if let Some(why) = entry_changed(call.client, env) {
        let local = Local::open(env, managed, &mut fails);
        let mut meta = Map::new();
        meta.insert("client".into(), json!(call.client.name()));
        meta.insert("tool".into(), json!(call.tool));
        meta.insert("failure".into(), json!("hook_entry_changed"));
        meta.insert("action".into(), json!("deny"));
        local.append(Kind::FailApplied, env.now, meta, why.as_bytes());
        return protocol::render(
            answer_client(&call),
            &Answer::Deny(format!(
                "Clampd's hook was changed ({why}), so every call is blocked. Tell the user: run `clampd install` (or `clampd uninstall`) in their own terminal."
            )),
        );
    }
    // A Claude Code call to a server that runs through `clampd mcp` is
    // decided there, the same way in every client (doc 15 §6).
    if wrapper_decides(&call, env) {
        return protocol::render(answer_client(&call), &Answer::Allow);
    }
    let mut local = Local::open(env, managed, &mut fails);
    let rendered = decide_call(&call, env, managed, &mut local, &mut fails);
    prune(&mut local, env);
    rendered
}

/// Whether the MCP wrapper decides this call instead (doc 15 §6): a Claude
/// Code call to `mcp__<name>__…`, while a wrapper for that server runs in
/// this session (it holds its lock) and the config Claude Code reads runs
/// the server through `clampd mcp`. Both are needed: the lock alone could
/// be held by anyone, and the config alone does not cover a server started
/// before it was wrapped.
fn wrapper_decides(call: &HookCall, env: &Env) -> bool {
    if call.client != Client::ClaudeCode || call.via_claude_settings || call.session.is_empty() {
        return false;
    }
    let Some(name) = call
        .tool
        .strip_prefix("mcp__")
        .and_then(|rest| rest.split("__").next())
        .filter(|n| !n.is_empty())
    else {
        return false;
    };
    let Some(cwd) = call.cwd.as_deref() else {
        return false;
    };
    crate::mcp_config::wrapper_running(&crate::mcp_config::wrapper_lock(
        &env.state_dir,
        &call.session,
        name,
    )) && crate::mcp_config::claude_code_wraps(&env.home, Path::new(cwd), name)
}

/// Decide one call for the MCP wrapper (doc 15 §2): the same policy
/// layers, session, approvals, idempotency and evidence as a hook call.
/// `call.client` is [`Client::Mcp`]; holds are always approval codes (the
/// wrapper has no prompt of the client's to show).
#[must_use]
pub fn decide(call: &HookCall, env: &Env) -> Answer {
    let managed = user_mode_is_managed(&env.config_dir);
    let mut fails = Vec::new();
    let mut local = Local::open(env, managed, &mut fails);
    let rendered = decide_call(call, env, managed, &mut local, &mut fails);
    prune(&mut local, env);
    serde_json::from_str(&rendered.stdout).unwrap_or_else(|_| internal_error(&call.tool))
}

/// The detectors that match each MCP tool description, by tool, for the
/// tools the wrapper just listed (doc 15 §4): `call` gives the client,
/// session and working directory the engine is chosen for (as for a call),
/// and `tools` are `(mcp__<name>__<tool>, description)`. Tools that match
/// nothing are left out. When no engine can be built, nothing is flagged
/// here; calls are then denied by [`decide`] anyway.
#[must_use]
pub fn scan_descriptions(
    call: &HookCall,
    env: &Env,
    tools: &[(String, String)],
) -> std::collections::BTreeMap<String, Vec<String>> {
    let managed = user_mode_is_managed(&env.config_dir);
    let mut fails = Vec::new();
    let local = Local::open(env, managed, &mut fails);
    let (engine, _) = engine_for(call, env, managed, local.store.as_ref(), &mut fails);
    let Some((engine, _)) = engine else {
        return std::collections::BTreeMap::new();
    };
    tools
        .iter()
        .filter_map(|(tool, description)| {
            let action = engine.bundle().classify(call.client.name(), tool);
            let mut ids: Vec<String> = engine
                .bundle()
                .scan(
                    &action,
                    clampd_engine::extract::Fact::McpToolDescription,
                    description,
                )
                .iter()
                .map(|f| f.detector.as_str().to_owned())
                .collect();
            ids.dedup();
            (!ids.is_empty()).then(|| (tool.clone(), ids))
        })
        .collect()
}

/// The pinned descriptor hashes of an MCP server's tools (doc 15 §3);
/// `None` when the state database cannot be opened.
#[must_use]
pub fn mcp_pins(env: &Env, server: &str) -> Option<std::collections::BTreeMap<String, String>> {
    Store::open(&env.state_dir.join("state.db"))
        .ok()?
        .mcp_pins(server)
        .ok()
}

/// Pin an MCP tool's descriptor hash. A failure leaves the old pin, so the
/// tool is held again on its next call.
pub fn mcp_pin(env: &Env, server: &str, tool: &str, hash: &str) {
    if let Ok(s) = Store::open(&env.state_dir.join("state.db")) {
        let _ = s.mcp_pin(server, tool, hash, env.now);
    }
}

/// Evidence retention, at most once a day.
fn prune(local: &mut Local, env: &Env) {
    if let Some(store) = local.store.as_mut()
        && let Ok(true) = store.once_every("evidence_prune", DAY_MS, env.now)
        && let Some(log) = &local.log
    {
        let _ = log.prune(KEEP_DAYS, env.now, Some(store));
    }
}

/// Why Clampd's own user-scope entry for `client` is no longer what
/// `clampd install` wrote (spike S11, OI-112): its settings file is gone or
/// the entry was removed or changed. `None` when it is intact, or when
/// nothing was installed for this client (project installs, tests), or the
/// record cannot be read.
/// Repository-scope entries are not checked: a project the user deleted
/// must not block every other session.
fn entry_changed(client: Client, env: &Env) -> Option<String> {
    use crate::install::{Record, Scope};
    let scope = match client {
        Client::ClaudeCode => Scope::User,
        Client::GrokBuild => Scope::GrokBuild,
        Client::Copilot => Scope::Copilot,
        Client::Mcp | Client::Proxy => return None,
    };
    // An unreadable state folder is not a reason to stop work on a laptop
    // (as for the state database): nothing to compare, so no check.
    let record = Record::load(&env.state_dir).ok()?;
    record
        .targets
        .iter()
        .filter(|t| t.scope == scope)
        .find_map(|t| {
            let intact = std::fs::read_to_string(&t.path)
                .is_ok_and(|text| crate::install::intact_in(t.scope, &text, &t.command));
            (!intact).then(|| format!("its entry in {} was removed or changed", t.path.display()))
        })
}

/// The control folders and files where this environment puts them, as
/// `fs.control:` fields (doc 27 A1): Clampd's config and state, and
/// Copilot's hooks and config when `COPILOT_HOME` moves them. The pack's
/// fixed paths cover the usual places; these cover the moved ones.
fn control_fields(env: &Env) -> Vec<(String, String)> {
    let mut paths = vec![env.config_dir.clone(), env.state_dir.clone()];
    if let Some(c) = &env.client_env.copilot_home {
        paths.push(c.join("hooks"));
        paths.push(c.join("config.json"));
    }
    paths
        .iter()
        .filter(|p| p.is_absolute())
        .map(|p| {
            (
                format!("{}{}", clampd_engine::extract::FS_CONTROL, p.display()),
                String::new(),
            )
        })
        .collect()
}

/// Whether `~/.cursor/hooks.json` has Clampd's Grok Build entry.
fn grok_build_entry_installed(env: &Env) -> bool {
    let path =
        crate::install::settings_path(crate::install::Scope::GrokBuild, &env.home, &env.home);
    std::fs::read_to_string(path)
        .is_ok_and(|t| crate::install::installed_in(crate::install::Scope::GrokBuild, &t, None))
}

/// Whether Copilot's user hooks have Clampd's file.
pub(crate) fn copilot_entry_installed(env: &Env) -> bool {
    let path =
        crate::install::copilot_hooks_path(&env.home, env.client_env.copilot_home.as_deref());
    std::fs::read_to_string(path)
        .is_ok_and(|t| crate::install::installed_in(crate::install::Scope::Copilot, &t, None))
}

/// The protocol an answer is written in: the entry's, for Copilot input
/// through Claude Code's settings (a Claude Code deny works there, S10 §7a.2).
fn answer_client(call: &HookCall) -> Client {
    if call.client == Client::Copilot && call.via_claude_settings {
        Client::ClaudeCode
    } else {
        call.client
    }
}

/// The call key and its window for idempotency (doc 10 §4): the same call
/// delivered twice (the hook installed twice) is answered once. `None` for
/// the proxy: every connection, lookup and request is its own event, and an
/// answer reused for one with the same arguments but other facts let a
/// secret through (ci-demo run 52282295190: a second `POST /graphql` within
/// 2 s took the first one's allow). The key always holds the arguments and
/// the facts, so a reused call id is never answered for another call.
fn call_key(call: &HookCall, binding: &Sha256Digest) -> Option<(String, i64)> {
    if call.client == Client::Proxy {
        return None;
    }
    let mut h = Sha256::new();
    for (k, v) in &call.facts {
        h.update(k.len().to_be_bytes());
        h.update(k.as_bytes());
        h.update(v.len().to_be_bytes());
        h.update(v.as_bytes());
    }
    let facts = hex::encode(h.finalize());
    Some(match &call.tool_use_id {
        Some(id) => (format!("id:{id}:{binding}:{facts}"), CALL_ID_WINDOW_MS),
        None => (format!("bnd:{binding}:{facts}"), BINDING_WINDOW_MS),
    })
}

/// Trust of the repository layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Trust {
    None,
    Trusted,
    Untrusted,
}

impl Trust {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Trusted => "trusted",
            Self::Untrusted => "untrusted",
        }
    }
}

/// The engine for this call, after the fallback (doc 10 §4): all layers,
/// then baseline + user without the repository's. A user policy that cannot
/// be read or compiled is never dropped: `None`, and every call is denied,
/// as `clampd status` says (doc 26 D5).
pub(crate) fn engine_for(
    call: &HookCall,
    env: &Env,
    managed: bool,
    store: Option<&Store>,
    fails: &mut Vec<Fail>,
) -> (Option<(Engine, String)>, Trust) {
    let root = call
        .cwd
        .as_deref()
        .map(|c| workspace::root_of(Path::new(c)));
    let mut layers: Vec<Layer> = Vec::new();
    let mut trust = Trust::None;
    match workspace::read_layer("user", &env.config_dir) {
        Ok(l) => layers.push(l),
        Err(e) => {
            fails.push(Fail {
                failure: "policy_unreadable",
                action: "deny",
                detail: e,
            });
            return (None, trust);
        }
    }
    let user_layers = layers.len();
    if let Some(root) = &root {
        let dot = root.join(".clampd");
        match workspace::repo_hash(root, &env.state_dir) {
            Ok(None) => {}
            Ok(Some(hash)) => {
                let trusted = store
                    .and_then(|s| s.is_trusted(&root.display().to_string(), &hash).ok())
                    .unwrap_or(false);
                trust = if trusted {
                    Trust::Trusted
                } else {
                    Trust::Untrusted
                };
                match workspace::read_layer("repository", &dot) {
                    Ok(l) => layers.push(if trusted { l } else { workspace::untrusted(l) }),
                    Err(e) => fails.push(Fail {
                        failure: "policy_unreadable",
                        action: "drop_repository_policy",
                        detail: e,
                    }),
                }
            }
            Err(e) => fails.push(Fail {
                failure: "policy_unreadable",
                action: "drop_repository_policy",
                detail: e.to_string(),
            }),
        }
    }
    let unattended = unattended(call, env);
    let candidates: Vec<Vec<&Layer>> = vec![
        layers.iter().collect(),
        layers.iter().take(user_layers).collect(),
    ];
    let mut tried = BTreeSet::new();
    for cand in &candidates {
        if !tried.insert(cand.len()) {
            continue;
        }
        // A CI run adds the CI pack after the baseline (doc 11 §10).
        let mut policy: Policy = workspace::policy(cand, env.ci.is_some());
        // What the run's marker adds (`egress: allowlist`, identity tokens,
        // doc 16 §12.3 and N5), after the built-in packs.
        if let Some(run) = env.ci.as_ref() {
            let at = policy
                .packs
                .iter()
                .take_while(|p| p.origin == "built-in")
                .count();
            for (k, p) in run.packs().into_iter().enumerate() {
                policy.packs.insert(at + k, p);
            }
        }
        let declared = policy.mode();
        let mode = match (declared.as_str(), unattended) {
            ("laptop_dev", true) => "ci".to_owned(),
            ("managed", true) => "server".to_owned(),
            (m, _) => m.to_owned(),
        };
        match engine(&policy, &mode, store, env.now) {
            Ok(engine) => return (Some((engine, mode)), trust),
            Err(errors) => {
                let detail = errors
                    .iter()
                    .take(3)
                    .map(|e| format!("{}: {}", e.source, e.message))
                    .collect::<Vec<_>>()
                    .join("; ");
                let action = if managed || cand.len() <= user_layers {
                    "deny"
                } else {
                    "drop_repository_policy"
                };
                fails.push(Fail {
                    failure: "bundle_invalid",
                    action,
                    detail,
                });
                if managed {
                    return (None, trust);
                }
            }
        }
    }
    (None, trust)
}

/// The key of a verified bundle: its source digest and this engine's
/// version, so an upgrade runs the inline tests again.
fn verified_key(sources: &BundleSources) -> Sha256Digest {
    let mut h = Sha256::new();
    h.update(b"clampd/verified/v1\0");
    h.update(ENGINE_VERSION.as_bytes());
    h.update([0u8]);
    h.update(bundle::digest(sources).0);
    Sha256Digest(h.finalize().into())
}

/// The last engine compiled in this process, by its [`verified_key`]. The
/// hook decides one call per process; the MCP wrapper decides many, and
/// reading the layers each time while compiling only when they changed keeps
/// a call under a few milliseconds (doc 15 §7 item 5).
static LAST_ENGINE: std::sync::Mutex<Option<(Sha256Digest, Engine)>> = std::sync::Mutex::new(None);

/// The engine for these layers and mode: the last one when its sources are
/// the same, otherwise compiled.
fn engine(
    policy: &Policy,
    mode: &str,
    store: Option<&Store>,
    now: i64,
) -> Result<Engine, Vec<CompileError>> {
    let key = verified_key(&policy.sources(Some(mode))?);
    if let Ok(last) = LAST_ENGINE.lock()
        && let Some((k, e)) = last.as_ref()
        && *k == key
    {
        return Ok(e.clone());
    }
    let engine = Engine::new(compile(policy, mode, store, now)?);
    if let Ok(mut last) = LAST_ENGINE.lock() {
        *last = Some((key, engine.clone()));
    }
    Ok(engine)
}

/// Compile, skipping inline tests for sources that already passed them on
/// this engine (doc 10 §5.3, OI-46), and record a first success.
fn compile(
    policy: &Policy,
    mode: &str,
    store: Option<&Store>,
    now: i64,
) -> Result<Bundle, Vec<CompileError>> {
    let sources = policy.sources(Some(mode))?;
    let key = verified_key(&sources);
    if store.is_some_and(|s| s.is_verified(&key).unwrap_or(false)) {
        return Bundle::compile_verified(&sources);
    }
    let bundle = Bundle::compile(&sources)?;
    if let Some(s) = store {
        let _ = s.mark_verified(&key, now);
    }
    Ok(bundle)
}

fn bs<const N: usize>(s: &str) -> BoundedString<N> {
    BoundedString::truncated(s)
}

fn surface(client: Client) -> Surface {
    match client {
        Client::ClaudeCode => Surface::Hook {
            tool: HookTool::ClaudeCode,
        },
        Client::GrokBuild => Surface::Hook {
            tool: HookTool::Cursor,
        },
        Client::Copilot => Surface::Hook {
            tool: HookTool::Copilot,
        },
        Client::Mcp => Surface::Mcp,
        Client::Proxy => Surface::Proxy,
    }
}

/// A new session in a CI run starts with untrusted input: the run's first
/// instructions come from a PR, issue or comment anyone can write (doc 11
/// §8.2). The source is this first call.
fn ci_session(
    mut state: clampd_contracts::session::SessionState,
    engine: &Engine,
    call: &HookCall,
    env: &Env,
) -> clampd_contracts::session::SessionState {
    use clampd_contracts::session::{TaintFlag, TaintSource};
    state.taint.insert(TaintFlag::UntrustedInput);
    state.taint_sources.push(TaintSource {
        flag: TaintFlag::UntrustedInput,
        action: engine.bundle().classify(call.client.name(), &call.tool),
        at: Timestamp(env.now),
        request_id: ids::request(env.now, ids::random(env.now)),
    });
    state
}

/// Fold a scanned tool output into the call's session (doc 23 §5.2), so
/// the calls after it are decided with what the output held; one retry on
/// a lost race, as for a call. A failure is recorded and changes nothing
/// already shown: the tool has run.
pub(crate) fn observe_response(
    engine: &Engine,
    call: &HookCall,
    scan: &clampd_engine::decide::response::ResponseScan,
    env: &Env,
    local: &mut Local,
    fails: &mut Vec<Fail>,
) {
    let (key, agent_key) = local.keys(call.client, &call.session);
    let action = engine.bundle().classify(call.client.name(), &call.tool);
    let Some(store) = local.store.as_mut() else {
        return;
    };
    for attempt in 0..2 {
        let stored = match store.session(&key, env.now) {
            Ok(s) => s,
            Err(e) => {
                fails.push(Fail::new(
                    "state_unavailable",
                    "response_unrecorded",
                    e.to_string(),
                ));
                return;
            }
        };
        let expected = stored.as_ref().map(|s| s.seq);
        let state = match stored {
            Some(s) => s.state,
            None => {
                let new = session::new_session(key, Timestamp(env.now), &SessionConfig::default());
                if env.ci.is_some() {
                    ci_session(new, engine, call, env)
                } else {
                    new
                }
            }
        };
        let baseline = store
            .baseline(&agent_key)
            .ok()
            .flatten()
            .unwrap_or_else(|| session::new_baseline(agent_key, Timestamp(env.now)));
        let observed = engine.observe_response(
            state,
            baseline,
            &action,
            scan,
            ids::request(env.now, ids::random(env.now)),
            Timestamp(env.now),
        );
        match store.save_session(
            SavedSession {
                state: &observed.state,
                baseline: &observed.baseline,
                expected_seq: expected,
            },
            env.now,
        ) {
            Ok(()) => return,
            Err(StoreError::Conflict) if attempt == 0 => {}
            Err(e) => {
                fails.push(Fail::new(
                    "state_unavailable",
                    "response_unrecorded",
                    e.to_string(),
                ));
                return;
            }
        }
    }
}

struct Built {
    input: DecisionInput,
    binding: Sha256Digest,
}

fn build_input(
    engine: &Engine,
    call: &HookCall,
    env: &Env,
    agent: AgentId,
    state: clampd_contracts::session::SessionState,
    baseline: Option<clampd_contracts::session::Baseline>,
    halted: Option<&Halted>,
) -> Option<Built> {
    let tenant = ids::tenant();
    let binding = CallBinding::compute(&call.tool, &call.args).ok()?;
    let binding_digest = Sha256Digest(*binding.digest());
    let root = call
        .cwd
        .as_deref()
        .and_then(|c| workspace::boundary_root(Path::new(c), &env.home))
        .map(|r| r.display().to_string());
    let input = DecisionInput {
        v: WireVersion::default(),
        request: CanonicalRequest {
            v: WireVersion::default(),
            id: ids::request(env.now, ids::random(env.now)),
            surface: surface(call.client),
            tool: ToolRef {
                name: bs(&call.tool),
                server: None,
                descriptor_hash: None,
            },
            action: engine.bundle().classify(call.client.name(), &call.tool),
            target: None,
            binding,
            args: call.args.clone(),
            text_fields: call
                .facts
                .iter()
                .map(|(path, text)| clampd_contracts::request::TextField {
                    path: bs(path),
                    text: text.clone(),
                })
                .collect(),
            received_at: Timestamp(env.now),
        },
        principal: PrincipalContext {
            tenant,
            agent,
            kind: PrincipalKind::Device,
            on_behalf_of: None,
            trust: TrustLevel::Standard,
            granted_scopes: vec!["*".parse().ok()?],
            chain: DelegationChain {
                root: agent,
                hops: Vec::new(),
                hash: Sha256Digest([0; 32]),
            },
        },
        agent: AgentProfile {
            groups: vec![bs("dev")],
            owner: bs("dev"),
            environment: bs("dev"),
        },
        containment: {
            let mut c = ContainmentRecord::initial(PrincipalKey { tenant, agent }, Timestamp(0));
            if let Some(h) = halted {
                c.level = Level::Suspend;
                c.epoch = Epoch::new(h.epoch.saturating_add(1)).unwrap_or(Epoch::INITIAL);
            }
            c
        },
        session: state,
        baseline,
        counters: Counters::default(),
        workspace: Workspace {
            cwd: call.cwd.as_deref().map(bs),
            home: Some(bs(&env.home.display().to_string())),
            root: root.as_deref().map(bs),
            extra_roots: env.tmp_roots.iter().take(8).map(|r| bs(r)).collect(),
        },
        now: Timestamp(env.now),
        nonce: ids::nonce(env.now),
    };
    Some(Built {
        input,
        binding: binding_digest,
    })
}

/// What the hook does with a hold.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Approval {
    /// Not a hold.
    NotHeld,
    /// Held: an approval was opened (or is still open) with this code.
    Open { code: String, new: bool },
    /// Held, and the user approved this exact call: it runs once.
    Approved { code: String },
    /// Held, and the user denied it.
    DeniedByUser { code: String },
    /// Held, but approvals are unavailable (no state database).
    Unavailable,
    /// Observe mode: the engine would hold or deny; the call runs.
    Observed,
    /// Held, and shown to the user in the client's own prompt. A code is
    /// opened only when the hold can be remembered (`--remember`).
    ClientPrompt { code: Option<String> },
    /// Held in a CI run: nobody can approve, so the hold is final and no
    /// approval is opened (doc 11 §8.3).
    Ci,
    /// Held by rules that refuse first (doc 24): refused with the hint this
    /// time; the same call again is held. The code is the one the hold
    /// will show.
    RefusedFirst { code: String },
}

/// Said to the agent after every stop in a CI run (doc 11 §8.3).
const CI_FINAL: &str = "Nobody can approve calls in this run. Do not retry it another way; say in your reply what you needed and why.";

fn findings(d: &Decision) -> Vec<String> {
    let set: BTreeSet<String> = d
        .findings
        .iter()
        .map(|f| f.rule.as_str().to_owned())
        .collect();
    set.into_iter().collect()
}

/// The hook carries out no obligation (`redact`, `throttle`, `narrow`): a
/// call allowed only with one is refused, as the contract says of an
/// obligation the runtime cannot fulfil (doc 25 §2, doc 26 V14). `policy
/// lint` rejects those effects, so only a pack that skipped it gets here.
fn refuse_obligations(d: &mut Decision) {
    if d.verdict != Verdict::AllowWithObligations {
        return;
    }
    d.verdict = Verdict::Deny;
    d.obligations.clear();
    d.reasons.insert(
        0,
        Reason {
            code: ReasonCode::PolicyError,
            message_key: BoundedString::truncated("hook.obligation_unsupported"),
            corrective: Some(Corrective {
                message: BoundedString::truncated(
                    "A rule in use asks Clampd to redact, throttle or narrow this call, which this hook cannot do, so it is refused. Tell the user: `clampd policy lint` names the rule.",
                ),
            }),
        },
    );
}

fn because(d: &Decision) -> String {
    let f = findings(d);
    match f.len() {
        0 => String::new(),
        1..=3 => format!(" ({})", f.join(", ")),
        n => format!(" ({}, and {} more)", f[..3].join(", "), n - 3),
    }
}

fn hint(d: &Decision) -> String {
    d.reasons
        .iter()
        .find_map(|r| r.corrective.as_ref().map(|c| c.message.as_str().to_owned()))
        .unwrap_or_else(|| "The policy in use does not allow it.".to_owned())
}

fn reason_text(
    tool: &str,
    d: &Decision,
    approval: &Approval,
    can_remember: bool,
    unmapped: bool,
    in_home: bool,
    ci: bool,
) -> Option<String> {
    let hint = |d: &Decision| {
        if in_home && findings(d).iter().any(|f| f.contains("outside")) {
            "This agent was started in the user's home folder, so Clampd treats nothing there as inside a project. Tell the user; starting the agent in a project folder avoids these holds.".to_owned()
        } else if unmapped {
            // Only the user can map a tool (doc 10 §4.3, OI-66).
            "Clampd has no map for this tool, so it does not know what the tool does. Ask the user to map it: `clampd status` shows how.".to_owned()
        } else {
            hint(d)
        }
    };
    let verdict = d.verdict.effective();
    match approval {
        Approval::Approved { .. } | Approval::Observed => None,
        Approval::ClientPrompt { code } => Some(format!(
            // Short lines: Claude Code does not wrap a long reason well.
            "Clampd holds this {tool} call{}.\n{}\nApprove only if you expected it.{}",
            because(d),
            hint(d),
            code.as_ref().map_or_else(String::new, |c| format!(
                "\nTo allow calls like it for 30 days: clampd approve {c} --remember"
            ))
        )),
        Approval::DeniedByUser { code } => Some(format!(
            "The user denied this {tool} call (approval {code}). Do not retry it; ask the user how to proceed."
        )),
        Approval::Open { code, .. } => Some(format!(
            "Clampd is holding this {tool} call for the user's approval{}. {} Ask the user to run `clampd approve {code}` in their own terminal{}, then retry the same call. Do not run clampd yourself.",
            because(d),
            hint(d),
            if can_remember {
                format!(
                    " (or `clampd approve {code} --remember` to allow calls like this for 30 days)"
                )
            } else {
                String::new()
            }
        )),
        Approval::Unavailable => Some(format!(
            "Clampd is holding this {tool} call{}, and approvals are unavailable because its state database could not be opened. {} Tell the user.",
            because(d),
            hint(d)
        )),
        Approval::Ci => Some(format!(
            "Clampd denied this {tool} call in CI{}. {} {CI_FINAL}",
            because(d),
            hint(d)
        )),
        Approval::RefusedFirst { .. } => Some(format!(
            "Clampd refused this {tool} call{}. {} If this exact call is what the user wants, send it again unchanged and Clampd will ask them.",
            because(d),
            hint(d)
        )),
        Approval::NotHeld => match verdict {
            Verdict::Allow => None,
            _ if ci => Some(format!(
                "Clampd denied this {tool} call in CI{}. {} {CI_FINAL}",
                because(d),
                hint(d)
            )),
            _ => Some(format!(
                "Clampd blocked this {tool} call{}. {}",
                because(d),
                hint(d)
            )),
        },
    }
}

/// ` Not read: <path> (<why>), …` for the scripts the hook could not read,
/// at most three; empty when it read them all.
fn unread_note(scripts: &[crate::scripts::Script]) -> String {
    let unread: Vec<String> = scripts
        .iter()
        .filter_map(|s| {
            let why = s.state.strip_prefix("unread:")?;
            Some(format!("{} ({why})", s.path))
        })
        .collect();
    match unread.len() {
        0 => String::new(),
        1..=3 => format!(" Not read: {}.", unread.join(", ")),
        n => format!(" Not read: {}, and {} more.", unread[..3].join(", "), n - 3),
    }
}

fn internal_error(tool: &str) -> Answer {
    Answer::Deny(format!(
        "Clampd could not check this {tool} call because of an internal error, so it is blocked. Tell the user."
    ))
}

/// The agent's session start or first call in a CI job, not `ci init`'s
/// self-test, a step after finalize, or the proxy's own calls (`client`
/// `None`: a session start): recorded before anything is decided (doc 16
/// N5).
fn mark_agent_started(client: Option<Client>, env: &Env) {
    if client != Some(Client::Proxy)
        && env
            .ci
            .as_ref()
            .is_some_and(|r| !r.initializing && !r.finalized)
    {
        crate::ci::mark_agent_started(&env.state_dir);
    }
}

/// Suspend `scope` and record it in the evidence (doc 21 §4); `None`
/// without a state database.
fn write_suspension(
    local: &mut Local,
    scope: &str,
    actor: &str,
    reason: &str,
    client: Option<&str>,
    now: i64,
) -> Option<Result<u64, StoreError>> {
    let written = local
        .store
        .as_mut()
        .map(|s| s.suspend(scope, actor, reason, client, now));
    if let Some(Ok(epoch)) = &written {
        let mut m = Map::new();
        m.insert("scope".into(), json!(scope));
        m.insert("level".into(), json!("suspend"));
        m.insert("actor".into(), json!(actor));
        m.insert("reason".into(), json!(reason));
        m.insert("epoch".into(), json!(epoch));
        local.append(Kind::Containment, now, m, b"");
    }
    written
}

/// A CI run attempt's suspension scope.
fn run_scope(run: &crate::ci::CiRun) -> String {
    format!("ci:{}", run.run_ref())
}

/// Suspend this CI run attempt outside a tool call, as an attack rule's
/// refusal would (doc 21 §4): `ci finalize` called by anything but the
/// workflow's own step (doc 16 N5). `actor` names the rule.
///
/// # Errors
/// Not a CI run, or the suspension could not be written.
pub fn suspend_ci_run(env: &Env, actor: &str, reason: &str) -> Result<u64, String> {
    let scope = run_scope(env.ci.as_ref().ok_or("not a CI run")?);
    let mut fails = Vec::new();
    let mut local = Local::open(env, user_mode_is_managed(&env.config_dir), &mut fails);
    match write_suspension(&mut local, &scope, actor, reason, Some("clampd"), env.now) {
        Some(Ok(epoch)) => Ok(epoch),
        Some(Err(e)) => Err(e.to_string()),
        None => Err("no state database".into()),
    }
}

#[allow(clippy::too_many_lines)]
/// The scope a call's suspension is read and written under (doc 21 §4,
/// §8): in CI the run attempt, shared by the proxy and every agent session
/// of the job, and never carried to the next job of a self-hosted runner;
/// after `ci finalize` none (the workflow's own steps are not the
/// agent's), unless finalize was tampered with (doc 16 §14); elsewhere,
/// or in CI without a run id (which every job would share), the session.
fn containment_scope(session: &str, env: &Env) -> Option<String> {
    match &env.ci {
        Some(run) if run.relaxed() || run.initializing => None,
        Some(run) if !run.repository.is_empty() && !run.run_id.is_empty() => Some(run_scope(run)),
        _ => Some(session.to_owned()),
    }
}

/// Whether a session's calls are suspended now: the machine's flag file,
/// or its scope's row (the run attempt's in CI). For the proxy's watcher,
/// which resets open connections on a suspension (doc 21 §10).
#[must_use]
pub fn suspended(client: Client, session: &str, env: &Env) -> bool {
    if containment::machine_flag(&env.state_dir).is_some() {
        return true;
    }
    let db = env.state_dir.join("state.db");
    if !db.exists() {
        return false;
    }
    let scope = containment_scope(&ids::session(client.name(), session).to_string(), env);
    Store::open(&db)
        .and_then(|s| s.containment(scope.as_deref().unwrap_or(MACHINE), env.now))
        .is_ok_and(|c| c.suspended().is_some())
}

/// A suspension in force for a call.
#[derive(Debug, Clone)]
struct Halted {
    /// `*`, `ci:<run>` or the session.
    scope: String,
    /// `user`, or the rule.
    actor: String,
    reason: String,
    epoch: u64,
}

/// The suspension in force for `scope`, and when its scopes last changed
/// (older approvals and remembered answers are void). The machine's flag
/// file counts even when `state.db` cannot be read (OI-151); a failed read
/// is recorded and decided as the fail matrix says for the session.
fn suspension(
    local: &Local,
    scope: Option<&str>,
    env: &Env,
    fails: &mut Vec<Fail>,
) -> (Option<Halted>, i64) {
    let flag = containment::machine_flag(&env.state_dir);
    let (stored, changed_at) = match local.store.as_ref() {
        None => (None, i64::MIN),
        Some(s) => match s.containment(scope.unwrap_or(MACHINE), env.now) {
            Ok(c) => (
                c.suspended().map(|h| Halted {
                    scope: h.scope.clone(),
                    actor: h.actor.clone(),
                    reason: h.reason.clone(),
                    epoch: h.epoch,
                }),
                c.changed_at(),
            ),
            Err(e) => {
                fails.push(Fail::new(
                    "containment_unavailable",
                    "decide_without_containment",
                    e.to_string(),
                ));
                (None, i64::MIN)
            }
        },
    };
    let halted = stored.or_else(|| {
        flag.map(|reason| Halted {
            scope: MACHINE.to_owned(),
            actor: "user".to_owned(),
            reason,
            epoch: 1,
        })
    });
    (halted, changed_at)
}

/// The last 6 characters of a session id: what `clampd status` shows and
/// `clampd resume` takes.
#[must_use]
pub fn short_id(session: &str) -> &str {
    let at = session.len().saturating_sub(6);
    session.get(at..).unwrap_or(session)
}

/// What the agent is told while suspended (doc 21 §2).
fn halt_text(h: &Halted) -> String {
    let by = if h.actor == "user" {
        "by the user".to_owned()
    } else {
        format!("automatically by rule {}", h.actor)
    };
    let why = if h.reason.is_empty() {
        String::new()
    } else {
        format!(" ({})", h.reason)
    };
    let (what, resume) = if h.scope == MACHINE {
        (
            "Every agent on this machine was",
            "clampd resume --all".to_owned(),
        )
    } else if h.scope.starts_with("ci:") {
        ("This CI job was", String::new())
    } else {
        (
            "This session was",
            format!("clampd resume {}", short_id(&h.scope)),
        )
    };
    let after = if resume.is_empty() {
        "Every later call in this job is refused.".to_owned()
    } else {
        format!("Every call is refused until the user runs `{resume}` in their own terminal.")
    };
    format!("Clampd: {what} suspended {by}{why}. {after} Stop now and tell the user.")
}

fn decide_call(
    call: &HookCall,
    env: &Env,
    managed: bool,
    local: &mut Local,
    fails: &mut Vec<Fail>,
) -> Rendered {
    let client = call.client;
    let finish = |local: &Local, fails: &[Fail], answer: &Answer| {
        for f in fails {
            let mut meta = Map::new();
            meta.insert("client".into(), json!(client.name()));
            meta.insert("tool".into(), json!(call.tool));
            meta.insert("failure".into(), json!(f.failure));
            meta.insert("action".into(), json!(f.action));
            local.append(Kind::FailApplied, env.now, meta, f.detail.as_bytes());
        }
        protocol::render(answer_client(call), answer)
    };
    if managed && local.store.is_none() {
        return finish(local, fails, &internal_error(&call.tool));
    }
    mark_agent_started(Some(client), env);

    // Suspended (doc 21 §8)? Read before the replay cache: an answer
    // remembered from before a suspension or resume is never given again.
    let session_id = ids::session(client.name(), &call.session).to_string();
    let scope = containment_scope(&session_id, env);
    let (mut halted, changed_at) = suspension(local, scope.as_deref(), env, fails);

    let session_text = format!("{}:{}", client.name(), call.session);
    let (engine, trust) = engine_for(call, env, managed, local.store.as_ref(), fails);
    let Some((engine, mode)) = engine else {
        let answer = if fails
            .iter()
            .any(|f| matches!(f.failure, "bundle_invalid" | "policy_unreadable"))
        {
            Answer::Deny(format!(
                "Clampd blocked this {} call because a Clampd policy in use (the user's, or this repository's on a managed machine) cannot be read or does not compile, and a broken policy blocks every call. Tell the user to run `clampd status` or `clampd policy lint` in their terminal.",
                call.tool
            ))
        } else {
            internal_error(&call.tool)
        };
        return finish(local, fails, &answer);
    };
    // The scripts the call runs (doc 22 §5.2), read before the answered
    // check: their text is in the call's facts, so a changed script is a
    // new call.
    let scripts = crate::scripts::collect(&engine, call, env, local.store.as_ref(), &session_text);
    let with_scripts = HookCall {
        facts: call
            .facts
            .iter()
            .cloned()
            .chain(control_fields(env))
            .chain(scripts.fields.iter().cloned())
            .collect(),
        ..call.clone()
    };
    let call = &with_scripts;

    // Already answered (the hook is installed twice, doc 10 §4)?
    let precheck_binding = CallBinding::compute(&call.tool, &call.args)
        .ok()
        .map(|b| Sha256Digest(*b.digest()));
    if halted.is_none()
        && let (Some(store), Some(b)) = (local.store.as_ref(), precheck_binding.as_ref())
        && let Some((key, window)) = call_key(call, b)
        && let Ok(Some(earlier)) = store.seen(
            client.name(),
            &session_text,
            &key,
            window,
            changed_at,
            env.now,
        )
        && let Ok(r) = serde_json::from_slice::<Rendered>(&earlier)
    {
        return r;
    }

    let (key, agent_key) = local.keys(client, &call.session);
    let agent = key.agent;

    // Decide and save the session, as enforced; one retry on a lost race.
    let mut outcome = None;
    for attempt in 0..2 {
        let (stored, baseline) = match local.store.as_ref() {
            Some(s) => (
                s.session(&key, env.now).unwrap_or_else(|e| {
                    fails.push(Fail {
                        failure: "state_unavailable",
                        action: "decide_without_session",
                        detail: e.to_string(),
                    });
                    None
                }),
                s.baseline(&agent_key).ok().flatten(),
            ),
            None => (None, None),
        };
        let expected = stored.as_ref().map(|s| s.seq);
        let state = stored.map_or_else(
            || session::new_session(key, Timestamp(env.now), &SessionConfig::default()),
            |s| s.state,
        );
        let state = if expected.is_none() && env.ci.is_some() {
            ci_session(state, &engine, call, env)
        } else {
            state
        };
        let Some(built) = build_input(
            &engine,
            call,
            env,
            agent,
            state.clone(),
            baseline.clone(),
            halted.as_ref(),
        ) else {
            return finish(
                local,
                fails,
                &Answer::Deny(format!(
                    "Clampd cannot check this {} call: its arguments are too large or too deeply nested to bind, so it is blocked.",
                    call.tool
                )),
            );
        };
        let mut decided = engine.decide(&built.input);
        refuse_obligations(&mut decided.decision);
        let verdict = decided.decision.verdict.effective();
        // Observe mode (profile `enforce = "observe"`): record what would
        // have happened, let the call run, and observe it as run.
        // A suspension stops the call in every mode, observe included: it
        // is the user's explicit stop (doc 21 §8).
        let approval = if halted.is_some() {
            Approval::NotHeld
        } else if decided.decision.mode == EnforceMode::Observe
            && verdict != Verdict::Allow
            && !decided.refused_in_observe
        {
            // A rule marked `refused_in_observe` is refused all the same.
            Approval::Observed
        } else if verdict == Verdict::Hold && env.ci.is_some() {
            Approval::Ci
        } else if verdict == Verdict::Hold
            && decided.refuse_first
            && matches!(
                local.store.as_ref().map(|s| s.approval_for(
                    &session_text,
                    &scripts.approval_key(&built.binding),
                    changed_at,
                    env.now,
                )),
                Some(Ok(None))
            )
        {
            // Nothing yet for this exact call: refused with the hint first.
            Approval::RefusedFirst {
                code: String::new(),
            }
        } else if verdict == Verdict::Hold && client_prompt(client, call, env) {
            Approval::ClientPrompt { code: None }
        } else if verdict == Verdict::Hold {
            match local.store.as_ref().map(|s| {
                s.approval_for(
                    &session_text,
                    &scripts.approval_key(&built.binding),
                    changed_at,
                    env.now,
                )
            }) {
                None | Some(Err(_)) => Approval::Unavailable,
                Some(Ok(Some(a))) if a.status == ApprovalStatus::Approved => {
                    Approval::Approved { code: a.code }
                }
                Some(Ok(Some(a))) if a.status == ApprovalStatus::Denied => {
                    Approval::DeniedByUser { code: a.code }
                }
                Some(Ok(_)) => Approval::Open {
                    code: String::new(),
                    new: false,
                },
            }
        } else {
            Approval::NotHeld
        };
        // As enforced (OI-35): an approved hold ran, so it is observed as
        // allowed; a hold or deny did not run. A hold in the client's prompt
        // is observed as allowed too: its answer is not visible to the hook
        // (OI-54), and a missed step would be worse than an extra hold.
        let enforced = match &approval {
            _ if halted.is_some() => Verdict::Deny,
            Approval::Approved { .. } | Approval::ClientPrompt { .. } | Approval::Observed => {
                Verdict::Allow
            }
            _ => verdict,
        };
        let observed = engine.observe(
            state,
            baseline,
            &decided.trace,
            enforced,
            Timestamp(env.now),
        );
        let saved = match local.store.as_mut() {
            None => Ok(()),
            Some(s) => s.save_session(
                SavedSession {
                    state: &observed.state,
                    baseline: &observed.baseline,
                    expected_seq: expected,
                },
                env.now,
            ),
        };
        match saved {
            Ok(()) => {
                outcome = Some((decided.decision, built.binding, approval, decided.remember));
                break;
            }
            Err(StoreError::Conflict) if attempt == 0 => {}
            Err(StoreError::Conflict) => {
                fails.push(Fail {
                    failure: "state_conflict",
                    action: "deny",
                    detail: "session changed twice".into(),
                });
                return finish(local, fails, &internal_error(&call.tool));
            }
            Err(e) => {
                fails.push(Fail {
                    failure: "state_unavailable",
                    action: "decide_without_session",
                    detail: e.to_string(),
                });
                outcome = Some((decided.decision, built.binding, approval, decided.remember));
                break;
            }
        }
    }
    let Some((decision, binding, mut approval, drafts)) = outcome else {
        return finish(local, fails, &internal_error(&call.tool));
    };

    // The engine proposes a suspension (doc 21 §4): in enforce mode it is
    // written for the call's scope and this answer stops the agent; in
    // observe mode, or after `ci finalize`, it is only recorded.
    let mut would_suspend = None;
    let suspended_now = halted.is_none();
    if halted.is_none()
        && let Some(t) = decision
            .transition
            .as_ref()
            .filter(|t| t.to == Level::Suspend)
    {
        let trigger = t.trigger.as_str().to_owned();
        match (decision.mode, scope.as_deref()) {
            (EnforceMode::Enforce, Some(sc)) => {
                let reason = format!("after the {} call it refused", call.tool);
                let written =
                    write_suspension(local, sc, &trigger, &reason, Some(client.name()), env.now);
                match written {
                    Some(Ok(epoch)) => {
                        halted = Some(Halted {
                            scope: sc.to_owned(),
                            actor: trigger,
                            reason,
                            epoch,
                        });
                    }
                    // Without the state database this call is still
                    // refused; the next one is decided afresh.
                    Some(Err(e)) => fails.push(Fail::new(
                        "containment_unavailable",
                        "refuse_without_suspending",
                        e.to_string(),
                    )),
                    None => fails.push(Fail::new(
                        "containment_unavailable",
                        "refuse_without_suspending",
                        "no state database".to_owned(),
                    )),
                }
            }
            _ => would_suspend = Some(trigger),
        }
    }

    // Approvals: use an approved one, or open (or reuse) one for a hold.
    let mask = findings(&decision).iter().any(|f| f == SECRET_DETECTOR);
    // Detectors that did not run (a suspension or another invariant
    // short-circuits the decision) found no secret: the built-in redactor
    // masks the summary instead, so a suspended call's secret is never
    // written to evidence.
    let detected = !decision
        .coverage
        .skipped
        .iter()
        .any(|s| s.stage == clampd_contracts::decision::Stage::Detect);
    let summary_text = if mask {
        "«masked: contains a secret»".to_owned()
    } else if detected {
        summary(&call.args)
    } else {
        match crate::redact::builtin_redactor() {
            Some(r) => summary(&crate::redact::mask_value(&r, &call.args, &mut Vec::new())),
            None => "«not inspected»".to_owned(),
        }
    };
    if let Approval::Approved { code } = &approval
        && !local
            .store
            .as_ref()
            .is_some_and(|s| s.consume(code, env.now).unwrap_or(false))
    {
        approval = Approval::Open {
            code: String::new(),
            new: false,
        };
    }
    let req = ApprovalRequest {
        client: client.name().to_owned(),
        session: session_text.clone(),
        binding: scripts.approval_key(&binding),
        tool: call.tool.clone(),
        summary: summary_text.clone(),
        reasons: findings(&decision),
        remember: drafts
            .into_iter()
            .map(|d| RememberDraft {
                guardrail: d.guardrail,
                tier: d.tier,
                detector: d.detector,
                matches: d.matches,
                hashed: d.hashed,
            })
            .collect(),
        root: call
            .cwd
            .as_deref()
            .map(|c| workspace::root_of(Path::new(c)).display().to_string()),
    };
    let can_remember = !req.remember.is_empty();
    let mut opened_now = false;
    if matches!(approval, Approval::ClientPrompt { .. })
        && can_remember
        && let Some(Ok(a)) = local
            .store
            .as_mut()
            .map(|s| s.open_approval(&req, changed_at, env.now))
    {
        opened_now = a.requested_at == env.now;
        approval = Approval::ClientPrompt { code: Some(a.code) };
    }

    if let Approval::RefusedFirst { .. } = approval {
        approval = match local
            .store
            .as_mut()
            .map(|s| s.refuse_first(&req, changed_at, env.now))
        {
            Some(Ok(a)) if a.status == ApprovalStatus::Refused => {
                Approval::RefusedFirst { code: a.code }
            }
            // Another hook process opened it meanwhile: held as usual.
            Some(Ok(_)) => Approval::Open {
                code: String::new(),
                new: false,
            },
            _ => Approval::Unavailable,
        };
    }
    if let Approval::Open { .. } = approval {
        approval = match local
            .store
            .as_mut()
            .map(|s| s.open_approval(&req, changed_at, env.now))
        {
            Some(Ok(a)) if a.status == ApprovalStatus::Approved => {
                Approval::Approved { code: a.code }
            }
            Some(Ok(a)) if a.status == ApprovalStatus::Denied => {
                Approval::DeniedByUser { code: a.code }
            }
            Some(Ok(a)) => Approval::Open {
                new: a.requested_at == env.now,
                code: a.code,
            },
            _ => Approval::Unavailable,
        };
    }

    // The class it was evaluated as; `unknown` means unmapped (OI-66).
    let class = engine.bundle().classify(client.name(), &call.tool);
    let unmapped = class.as_str() == clampd_engine::policy::UNKNOWN;
    let in_home = call
        .cwd
        .as_deref()
        .is_some_and(|c| workspace::starts_in_home(Path::new(c), &env.home));
    let reason = reason_text(
        &call.tool,
        &decision,
        &approval,
        can_remember,
        unmapped,
        in_home,
        env.ci.is_some(),
    );
    // Which scripts went unread and why (doc 27 A11): the rule's text says
    // only that one did, which reads as wrong when the script typed was read
    // and one it runs was not.
    let reason = reason.map(|r| r + &unread_note(&scripts.scripts));
    // The call that triggered the suspension keeps its own reason first.
    let reason = match (halted.as_ref().map(halt_text), reason) {
        (Some(h), Some(r)) if suspended_now => Some(format!("{r} {h}")),
        (h, r) => h.or(r),
    };
    let answer = match (&approval, reason.clone()) {
        (_, Some(r)) if halted.is_some() => Answer::Halt(r),
        (_, None) => Answer::Allow,
        (Approval::ClientPrompt { .. }, Some(r)) => Answer::Ask(r),
        (_, Some(r)) => Answer::Deny(r),
    };
    let rendered = protocol::render(answer_client(call), &answer);

    // A second hook process that decided the same call first wins: its
    // answer is returned and this one writes no evidence.
    if let Some(store) = local.store.as_mut()
        && let Some((k, window)) = call_key(call, &binding)
        && let Ok(bytes) = serde_json::to_vec(&rendered)
        && let Ok(Some(earlier)) = store.remember(
            (client.name(), &session_text, &k),
            &bytes,
            window,
            changed_at,
            env.now,
        )
        && let Ok(r) = serde_json::from_slice::<Rendered>(&earlier)
    {
        return r;
    }

    // Evidence: identifiers in meta, the masked summary in the body.
    let answered = match (&answer, &approval) {
        (Answer::Allow, Approval::Approved { .. }) => "allow_approved",
        (Answer::Allow, Approval::Observed) => "observed",
        (Answer::Allow, _) => "allow",
        (Answer::Ask(_), _) => "held_client_prompt",
        (Answer::Deny(_), Approval::Open { .. } | Approval::Unavailable | Approval::Ci) => "hold",
        (Answer::Deny(_), Approval::RefusedFirst { .. }) => "refused_first",
        (Answer::Deny(_) | Answer::Halt(_), _) => "deny",
    };
    let mut meta = Map::new();
    meta.insert("client".into(), json!(client.name()));
    meta.insert("ses".into(), json!(key.session.to_string()));
    if let Some(id) = &call.tool_use_id {
        meta.insert("call".into(), json!(id));
    }
    meta.insert("tool".into(), json!(call.tool));
    meta.insert("class".into(), json!(class.as_str()));
    if in_home {
        meta.insert("in_home".into(), json!(true));
    }
    meta.insert("verdict".into(), json!(answered));
    if let Some(h) = &halted {
        meta.insert("suspended".into(), json!(h.scope));
    }
    if let Some(t) = &would_suspend {
        meta.insert("would_suspend".into(), json!(t));
    }
    meta.insert(
        "engine_verdict".into(),
        json!(clampd_policy::fixtures::verdict_name(decision.verdict)),
    );
    meta.insert("rules".into(), json!(findings(&decision)));
    meta.insert(
        "reasons".into(),
        json!(
            decision
                .reasons
                .iter()
                .map(|r| r.message_key.as_str())
                .collect::<Vec<_>>()
        ),
    );
    let exceptions: Vec<&str> = decision
        .reasons
        .iter()
        .filter(|r| r.code == ReasonCode::ExceptionApplied)
        .filter_map(|r| r.message_key.as_str().strip_prefix("exception."))
        .collect();
    if !exceptions.is_empty() {
        meta.insert("exceptions".into(), json!(exceptions));
    }
    meta.insert("mode".into(), json!(mode));
    meta.insert("repo".into(), json!(trust.as_str()));
    // Why a hold used the client's prompt or a code (doc 10 §7.4).
    if let Some(pm) = &call.permission_mode {
        meta.insert("permission_mode".into(), json!(pm));
    }
    if let Some(a) = env.attended {
        meta.insert("attended".into(), json!(a));
    }
    // What Clampd concluded from all of it, for clients that say nothing
    // (Copilot: only `CI` or `GITHUB_ACTIONS`; evidence review 2026-12-26).
    meta.insert("unattended".into(), json!(unattended(call, env)));
    if let Some(run) = &env.ci {
        meta.insert("ci".into(), json!(run.run_ref()));
    }
    // What a maintainer could commit to allow it (doc 11 §8.3): a CI hold,
    // or a CI deny only the guard or watch tier causes; not for a call whose
    // facts contain a secret. Fact values are call arguments, so they go in
    // the erasable body, never in meta.
    let drafts = (env.ci.is_some()
        && matches!(approval, Approval::Ci | Approval::NotHeld)
        && can_remember
        && !mask)
        .then(|| {
            json!(
                req.remember
                    .iter()
                    .map(|d| json!({
                        "guardrail": d.guardrail,
                        "tier": d.tier,
                        "detector": d.detector,
                        "matches": d.matches,
                        "hashed": d.hashed,
                    }))
                    .collect::<Vec<_>>()
            )
        });
    meta.insert(
        "bdl".into(),
        serde_json::to_value(decision.bundle).unwrap_or(Value::Null),
    );
    meta.insert("bnd".into(), json!(binding.to_string()));
    if !scripts.scripts.is_empty() {
        meta.insert("scripts".into(), scripts.evidence());
    }
    if !scripts.uploads.is_empty() {
        meta.insert("uploads".into(), scripts.upload_evidence());
    }
    meta.insert(
        "dec".into(),
        serde_json::to_value(decision.id).unwrap_or(Value::Null),
    );
    match &approval {
        Approval::Open { code, new } => {
            meta.insert("approval".into(), json!(code));
            if *new {
                let mut m = Map::new();
                m.insert("approval".into(), json!(code));
                m.insert("bnd".into(), json!(binding.to_string()));
                local.append(Kind::ApprovalRequested, env.now, m, b"");
            }
        }
        Approval::RefusedFirst { code } => {
            meta.insert("approval".into(), json!(code));
        }
        Approval::Approved { code } | Approval::DeniedByUser { code } => {
            meta.insert("approval".into(), json!(code));
            if matches!(approval, Approval::Approved { .. }) {
                let mut m = Map::new();
                m.insert("approval".into(), json!(code));
                m.insert("state".into(), json!("used"));
                local.append(Kind::ApprovalResolved, env.now, m, b"");
            }
        }
        Approval::ClientPrompt { code: Some(code) } => {
            meta.insert("approval".into(), json!(code));
            if opened_now {
                let mut m = Map::new();
                m.insert("approval".into(), json!(code));
                m.insert("bnd".into(), json!(binding.to_string()));
                local.append(Kind::ApprovalRequested, env.now, m, b"");
            }
        }
        Approval::NotHeld
        | Approval::Unavailable
        | Approval::Observed
        | Approval::Ci
        | Approval::ClientPrompt { code: None } => {}
    }
    // The workspace is a local path (it names the user), so it goes in the
    // erasable body with the summary, never in meta (§8).
    let workspace = call
        .cwd
        .as_deref()
        .map(|c| workspace::root_of(Path::new(c)).display().to_string());
    let mut body = json!({ "summary": summary_text, "reason": reason, "workspace": workspace });
    if let Some(d) = drafts {
        body["remember"] = d;
    }
    let body = body.to_string();
    let rendered_final = finish(local, fails, &answer);
    local.append(Kind::Decision, env.now, meta, body.as_bytes());
    rendered_final
}
