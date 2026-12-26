//! `clampd mcp --name <name> -- <command> [args…]` (doc 15): run an MCP
//! server behind Clampd. Started by the MCP client from its config, not by
//! people.

use std::ffi::OsString;
use std::sync::Arc;

use clampd_mcp::serve::{self, Server};
use clampd_mcp::{HookChecks, Relay};

/// The session the wrapper decides in: the client's own when it says
/// (Claude Code's `CLAUDE_CODE_SESSION_ID`, the hook's `session_id`, spike
/// S12 §2), otherwise one for this MCP session.
fn session() -> String {
    std::env::var("CLAUDE_CODE_SESSION_ID")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
            format!("mcp-{}", hex(&clampd_hook::ids::random::<8>(now)))
        })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The working directory calls are decided with: the project Claude Code
/// names, otherwise the one the client started the server in.
fn cwd() -> Option<String> {
    std::env::var_os("CLAUDE_PROJECT_DIR")
        .filter(|d| !d.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .filter(|d| d.is_absolute())
        .map(|d| d.display().to_string())
}

/// The key a server's pins are kept under (doc 15 §3): its name and command
/// line, so two servers with the same name do not share pins.
fn server_id(name: &str, command: &[OsString]) -> String {
    let parts: Vec<String> = std::iter::once(name.to_owned())
        .chain(command.iter().map(|c| c.to_string_lossy().into_owned()))
        .collect();
    let digest = clampd_contracts::CallBinding::compute("mcp.server", &serde_json::json!(parts))
        .map(|b| clampd_contracts::primitives::Sha256Digest(*b.digest()).to_string())
        .unwrap_or_default();
    format!(
        "{}:{}",
        clampd_mcp::relay::server_name(name),
        &digest[..digest.len().min(16)]
    )
}

pub(crate) fn run(name: &str, command: &[OsString]) -> u8 {
    let Some((program, args)) = command.split_first() else {
        eprintln!("clampd mcp: give the server's command after --");
        return 2;
    };
    let checks = HookChecks::new(Box::new(crate::hook::env));
    let relay = Arc::new(Relay::new(
        name,
        server_id(name, command),
        session(),
        cwd(),
        checks,
    ));
    let server = Server {
        command: program.clone(),
        args: args.to_vec(),
    };
    match serve::serve(relay, &server, std::io::stdin(), std::io::stdout()) {
        Ok(code) => u8::try_from(code.clamp(0, 255)).unwrap_or(1),
        Err(e) => {
            eprintln!(
                "clampd mcp: could not start {}: {e}",
                program.to_string_lossy()
            );
            1
        }
    }
}
