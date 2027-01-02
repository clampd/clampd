//! A connection as the engine decides it (doc 16 §9): the call `ProxyConnect`
//! from client `proxy`, with the TLS server name as `url` and the original
//! destination as `ip_url`. The baseline binds both to the URL parser, so
//! `url.host` holds the name and the IP, `url.ip` the IP, and the network
//! rules that WebFetch and `curl` get apply unchanged.

use std::net::{IpAddr, SocketAddr};

use clampd_hook::protocol::{Client, HookCall};
use serde_json::json;

/// The tool name the baseline maps to `net.connect`.
pub const TOOL: &str = "ProxyConnect";

/// One connection a process opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    /// The server name from the ClientHello, when there was one.
    pub name: Option<String>,
    /// Where the process meant to connect (the original destination).
    pub dest: SocketAddr,
}

/// What became of an allowed connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closed {
    /// Bytes from the process to the upstream.
    pub bytes_out: u64,
    /// Bytes from the upstream to the process.
    pub bytes_in: u64,
    /// How long it was open.
    pub ms: u64,
    /// The runner's own, to GitHub: tunnelled undecided
    /// ([`crate::runner`]).
    pub runner: bool,
}

fn url_for(host: &str, port: u16) -> String {
    format!("https://{host}:{port}/")
}

fn ip_text(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

/// The call for this connection, in this session.
#[must_use]
pub fn to_call(conn: &Connection, session: &str, cwd: Option<&str>) -> HookCall {
    let mut args = json!({ "ip_url": url_for(&ip_text(conn.dest.ip()), conn.dest.port()) });
    if let Some(name) = &conn.name {
        args["url"] = json!(url_for(name, conn.dest.port()));
    }
    HookCall {
        client: Client::Proxy,
        session: session.to_owned(),
        // Every connection is its own call: the hook never answers a proxy
        // call from its replay cache (`run::call_key`).
        tool_use_id: None,
        tool: TOOL.to_owned(),
        args,
        cwd: cwd.map(str::to_owned),
        permission_mode: None,
        via_claude_settings: false,
        // The name alone, for rules on names (`egress: allowlist`): the
        // address is in `ip_url` (doc 16 §12.3).
        facts: vec![(
            "net.name".to_owned(),
            conn.name.clone().unwrap_or_else(|| "-".to_owned()),
        )],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_named_connection_has_both_urls() {
        let c = Connection {
            name: Some("api.github.com".into()),
            dest: "140.82.121.6:443".parse().unwrap(),
        };
        let call = to_call(&c, "gha:1:1", None);
        assert_eq!(call.client, Client::Proxy);
        assert_eq!(call.tool, TOOL);
        assert_eq!(call.args["url"], "https://api.github.com:443/");
        assert_eq!(call.args["ip_url"], "https://140.82.121.6:443/");
        assert_eq!(call.tool_use_id, None);
    }

    #[test]
    fn no_name_and_ipv6() {
        let c = Connection {
            name: None,
            dest: "[2606:50c0:8000::154]:22".parse().unwrap(),
        };
        let call = to_call(&c, "s", Some("/work"));
        assert!(call.args.get("url").is_none());
        assert_eq!(call.args["ip_url"], "https://[2606:50c0:8000::154]:22/");
        assert_eq!(call.cwd.as_deref(), Some("/work"));
    }
}
