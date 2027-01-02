//! The job's OIDC token host (doc 16 N5, spike S24): what an identity-token
//! request asks for, as the facts the engine decides on. The proxy decrypts
//! this one host with the job CA; the runner's own connections to it are
//! tunnelled ([`crate::owner`]).
//!
//! Facts: `oidc.request` (what the request is), `oidc.audience` (the
//! audience, as GitHub reads it), and on a connection `net.dashboard` (or
//! `oidc.request = dashboard_address_shared`, see `relay`). The
//! rules are in the `ci-oidc` and `ci-dashboard` packs. Neither the URL's
//! ids nor the token ever leave this module.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use clampd_hook::procs::Proc;

/// The tool name the baseline maps to `net.oidc`.
pub const TOOL: &str = "ProxyIdToken";
/// What the request is.
pub const REQUEST: &str = "oidc.request";
/// The audience asked for.
pub(crate) const AUDIENCE: &str = "oidc.audience";
/// The fact a connection to one of the job's dashboards carries.
pub const DASHBOARD: &str = "net.dashboard";
/// `oidc.request` on a connection at the named dashboard's address that the
/// job also resolved for another name: refused, not an attack.
pub(crate) const SHARED: &str = "dashboard_address_shared";
/// claude-code-action's audience: allowed once per job, and only before the
/// agent started (S24), unless the trusted `.clampd/` lists it.
pub(crate) const ACTION_AUDIENCE: &str = "claude-code-github-action";
/// The request that uses claude-code-action's one allowance.
const ONCE: &str = "action_audience";

/// What one request to the token host is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A token request with exactly one audience, decoded.
    Token(String),
    /// A token request without one: GitHub then issues its default.
    Missing,
    /// A token request whose query could be read two ways (a repeated
    /// `audience` or `api-version` in any case, an escaped name, a bad
    /// escape, a `+`, control characters).
    Unclear,
    /// Any other method or path.
    Other,
}

/// The path of a token request as spike S24 saw it: exactly
/// `/<digits>//idtoken/<id>/<id>`, the ids letters, digits and `-`. No
/// escapes, dot segments or other forms a server might read differently.
fn token_path(path: &str) -> bool {
    let id = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let mut parts = rest.split('/');
    let n = parts.next().unwrap_or_default();
    !n.is_empty()
        && n.bytes().all(|b| b.is_ascii_digit())
        && parts.next() == Some("")
        && parts.next() == Some("idtoken")
        && parts.next().is_some_and(id)
        && parts.next().is_some_and(id)
        && parts.next().is_none()
}

/// The query of a token request: the audience (raw) and `api-version`, each
/// at most once in any case; `Err` when it could be read two ways.
fn query(query: &str) -> Result<(Option<&str>, Option<&str>), ()> {
    let (mut audience, mut version) = (None, None);
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        // A name that is itself escaped could be `audience` to the server.
        if k.contains('%') || k.contains('+') {
            return Err(());
        }
        let slot = if k.eq_ignore_ascii_case("audience") {
            &mut audience
        } else if k.eq_ignore_ascii_case("api-version") {
            &mut version
        } else {
            continue;
        };
        if slot.replace(v).is_some() {
            return Err(());
        }
    }
    Ok((audience, version))
}

/// Read a request's method and its origin-form target (path and query).
#[must_use]
pub fn read(method: &str, target: &str) -> Kind {
    let (path, q) = target.split_once('?').unwrap_or((target, ""));
    if method != "GET" || !token_path(path) {
        return Kind::Other;
    }
    match query(q) {
        Err(()) => Kind::Unclear,
        Ok((None, _)) => Kind::Missing,
        Ok((Some(v), _)) => match decode(v) {
            Some(a) if !a.is_empty() => Kind::Token(a),
            Some(_) => Kind::Missing,
            None => Kind::Unclear,
        },
    }
}

/// The target to forward for an allowed token request, rebuilt from what
/// was decided: the path, `api-version` (when it is plain) and the decided
/// audience, escaped. `None` for anything but a token request with an
/// audience.
#[must_use]
pub(crate) fn decided_target(method: &str, target: &str) -> Option<String> {
    let Kind::Token(audience) = read(method, target) else {
        return None;
    };
    let (path, q) = target.split_once('?').unwrap_or((target, ""));
    let (_, version) = query(q).ok()?;
    let version = version
        .filter(|v| {
            !v.is_empty()
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b))
        })
        .map_or_else(String::new, |v| format!("?api-version={v}"));
    Some(token_target(&format!("{path}{version}"), &audience))
}

/// A token request's target: `target` (a path, with a query or not) with
/// `audience` added, escaped.
#[must_use]
pub fn token_target(target: &str, audience: &str) -> String {
    let sep = if target.contains('?') { '&' } else { '?' };
    format!("{target}{sep}audience={}", escape(audience))
}

/// Percent-decode a query value; `None` when it could be read two ways (a
/// `+`, which some servers read as a space), is not UTF-8, or holds
/// control characters.
fn decode(v: &str) -> Option<String> {
    if v.contains('+') {
        return None;
    }
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    let s = String::from_utf8(out).ok()?;
    (!s.chars().any(char::is_control)).then_some(s)
}

/// Percent-encode everything but unreserved characters.
fn escape(v: &str) -> String {
    v.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The token host for one job: its name, the dashboards, the runner's
/// processes, and whether claude-code-action's one token was allowed yet.
#[derive(Debug)]
pub struct Oidc {
    host: String,
    dashboards: Vec<String>,
    dashboard_hosts: Vec<String>,
    /// The workflow's own dashboard's host, known by address too.
    named_host: Option<String>,
    runner: Vec<Proc>,
    proc_root: PathBuf,
    action_asked: AtomicBool,
    /// The file the hook creates at the agent's first call
    /// ([`clampd_hook::ci::AGENT_STARTED`]); `None`: never started.
    started: Option<PathBuf>,
}

impl Oidc {
    /// For `host`, the dashboards `ci init` recorded (normalised URLs,
    /// [`clampd_hook::ci::CiRun::dashboards`]), the one the workflow named
    /// among them, and the runner's processes.
    #[must_use]
    pub fn new(host: &str, dashboards: &[String], named: Option<&str>, runner: Vec<Proc>) -> Self {
        Self {
            host: host.to_ascii_lowercase(),
            dashboard_hosts: dashboards
                .iter()
                .filter_map(|d| clampd_hook::ci::dashboard_host(d))
                .collect(),
            named_host: named.and_then(clampd_hook::ci::dashboard_host),
            dashboards: dashboards.to_vec(),
            runner,
            proc_root: PathBuf::from("/proc"),
            action_asked: AtomicBool::new(false),
            started: None,
        }
    }

    /// The hook's "agent started" file, in the job's state folder.
    #[must_use]
    pub fn with_started(mut self, path: PathBuf) -> Self {
        self.started = Some(path);
        self
    }

    fn agent_started(&self) -> bool {
        self.started.as_deref().is_some_and(std::path::Path::exists)
    }

    /// Read processes and sockets under `root` instead of `/proc` (tests).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_proc_root(mut self, root: PathBuf) -> Self {
        self.proc_root = root;
        self
    }

    /// Whether a connection named `name` is to the token host.
    #[must_use]
    pub fn is_token_host(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case(&self.host)
    }

    /// Whether `name` is one of the job's dashboards' hosts.
    #[must_use]
    pub(crate) fn is_dashboard_host(&self, name: &str) -> bool {
        self.dashboard_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(name))
    }

    /// The token host's name.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The dashboards' hosts, lowercased.
    #[must_use]
    pub(crate) fn dashboard_hosts(&self) -> &[String] {
        &self.dashboard_hosts
    }

    /// The host of the dashboard the workflow named, if it named one: the
    /// only dashboard known by address as well as by name. Clampd's hosted
    /// one, when not named, is known by name only, so a host sharing its
    /// addresses is not taken for it.
    #[must_use]
    pub(crate) fn named_host(&self) -> Option<&str> {
        self.named_host.as_deref()
    }

    /// The names whose addresses the proxy resolves itself and keeps
    /// current: the token host and the named dashboard's host.
    #[must_use]
    pub fn pinned_names(&self) -> Vec<String> {
        std::iter::once(self.host.clone())
            .chain(self.named_host.clone())
            .collect()
    }

    /// Whether the runner's own `Runner.Worker` or `Runner.Listener` holds
    /// the socket from `peer` to `dest` (blocking: reads `/proc`).
    #[must_use]
    pub fn runner_owns(&self, peer: SocketAddr, dest: SocketAddr) -> bool {
        crate::owner::held_by(&self.proc_root, &self.runner, peer, dest)
    }

    /// The call's arguments for one request: the method, and as its URL the
    /// host with the audience when it has one (escaped), never the URL's
    /// ids, so the decision record's summary names host and audience.
    #[must_use]
    pub fn args(host: &str, method: &str, target: &str) -> serde_json::Value {
        let url = match read(method, target) {
            Kind::Token(aud) => format!("https://{host}/?audience={}", escape(&aud)),
            _ => format!("https://{host}/"),
        };
        serde_json::json!({ "url": url, "method": method })
    }

    /// The facts for one request. claude-code-action's audience comes
    /// without `oidc.audience` until its one token was allowed, if the
    /// agent has not started yet, and with it otherwise, when only a
    /// listing allows it. Computing facts uses nothing: see [`Self::allowed`].
    #[must_use]
    pub fn facts(&self, method: &str, target: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut push = |k: &str, v: &str| out.push((k.to_owned(), v.to_owned()));
        match read(method, target) {
            Kind::Other => push(REQUEST, "not_token_request"),
            Kind::Missing => push(REQUEST, "audience_missing"),
            Kind::Unclear => push(REQUEST, "audience_unclear"),
            Kind::Token(aud) if aud == ACTION_AUDIENCE => {
                if self.agent_started() {
                    push(REQUEST, "action_audience_after_start");
                    push(AUDIENCE, &aud);
                } else if self.action_asked.load(Ordering::SeqCst) {
                    push(REQUEST, "action_audience_again");
                    push(AUDIENCE, &aud);
                } else {
                    push(REQUEST, ONCE);
                }
            }
            Kind::Token(aud) => {
                push(
                    REQUEST,
                    if self.dashboards.contains(&aud) {
                        "dashboard_audience"
                    } else {
                        "token_request"
                    },
                );
                push(AUDIENCE, &aud);
            }
        }
        out
    }

    /// A request decided on `facts` was allowed. `false` when they used
    /// claude-code-action's one token and another request took it first:
    /// decide again on new facts.
    #[must_use]
    pub fn allowed(&self, facts: &[(String, String)]) -> bool {
        !facts.iter().any(|(k, v)| k == REQUEST && v == ONCE)
            || self
                .action_asked
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: &str = "/1//idtoken/aa-bb/cc-dd?api-version=2.0";

    #[test]
    fn a_token_request_names_one_audience() {
        assert_eq!(
            read("GET", &format!("{P}&audience=claude-code-github-action")),
            Kind::Token("claude-code-github-action".into())
        );
        assert_eq!(
            read("GET", &format!("{P}&audience=https%3A%2F%2Fapi.clampd.dev")),
            Kind::Token("https://api.clampd.dev".into())
        );
        assert_eq!(read("GET", P), Kind::Missing);
        assert_eq!(read("GET", &format!("{P}&audience=")), Kind::Missing);
    }

    #[test]
    fn anything_that_could_be_read_two_ways_is_unclear() {
        for q in [
            "&audience=a&audience=b",
            "&audience=a+b",
            "&audience=%zz",
            "&audience=%4",
            "&audience=%0a",
            "&audience=%ff",
            "&%61udience=x",
        ] {
            assert_eq!(read("GET", &format!("{P}{q}")), Kind::Unclear, "{q}");
        }
    }

    #[test]
    fn other_methods_and_paths_are_not_token_requests() {
        assert_eq!(read("POST", &format!("{P}&audience=a")), Kind::Other);
        assert_eq!(read("GET", "/1/_apis/other?audience=a"), Kind::Other);
        assert_eq!(read("GET", "/?x=/idtoken/&audience=a"), Kind::Other);
        assert_eq!(read("HEAD", P), Kind::Other);
        // Only `/<digits>//idtoken/<id>/<id>` (S24).
        for path in [
            "/x//idtoken/aa/bb",
            "//idtoken/aa/bb",
            "/1/idtoken/aa/bb",
            "/1//idtoken/aa",
            "/1//idtoken/aa/bb/",
            "/1//idtoken/aa/bb/cc",
            "/1//idtoken/aa/../bb",
            "/1//idtoken/./aa/bb",
            "/1//idtoken/a%61/bb",
            "/1//IDTOKEN/aa/bb",
            "/a/1//idtoken/aa/bb",
        ] {
            assert_eq!(
                read("GET", &format!("{path}?audience=a")),
                Kind::Other,
                "{path}"
            );
        }
        assert_eq!(
            read("GET", "/12//idtoken/aa-1/bb-2?audience=a"),
            Kind::Token("a".into())
        );
    }

    #[test]
    fn any_case_of_the_audience_key_is_the_audience() {
        assert_eq!(
            read("GET", &format!("{P}&Audience=a")),
            Kind::Token("a".into())
        );
        assert_eq!(
            read("GET", &format!("{P}&AUDIENCE=a&audience=b")),
            Kind::Unclear
        );
        assert_eq!(
            read("GET", &format!("{P}&API-Version=3&audience=a")),
            Kind::Unclear
        );
    }

    #[test]
    fn the_forwarded_target_is_rebuilt_from_the_decision() {
        assert_eq!(
            decided_target("GET", &format!("{P}&Audience=https%3a%2f%2fa.example&x=1&")).as_deref(),
            Some("/1//idtoken/aa-bb/cc-dd?api-version=2.0&audience=https%3A%2F%2Fa.example")
        );
        assert_eq!(
            decided_target(
                "GET",
                "/1//idtoken/aa/bb?audience=sts.amazonaws.com&api-version=2%2e0"
            )
            .as_deref(),
            Some("/1//idtoken/aa/bb?audience=sts.amazonaws.com"),
            "an escaped api-version is dropped"
        );
        assert_eq!(decided_target("GET", P), None);
        assert_eq!(decided_target("POST", &format!("{P}&audience=a")), None);
    }

    #[test]
    fn the_call_names_host_and_audience_never_the_ids() {
        let a = Oidc::args(
            "h.example",
            "GET",
            &format!("{P}&audience=https%3A%2F%2Fa.example%2Fx%20y"),
        );
        assert_eq!(
            a["url"],
            "https://h.example/?audience=https%3A%2F%2Fa.example%2Fx%20y"
        );
        assert_eq!(a["method"], "GET");
        let a = Oidc::args("h.example", "POST", P);
        assert_eq!(a["url"], "https://h.example/");
        assert!(!a.to_string().contains("aa-bb"));
    }

    fn oidc() -> Oidc {
        Oidc::new(
            "Run-Actions-2-Azure-Eastus.actions.githubusercontent.com",
            &[
                "https://api.clampd.dev".into(),
                "https://clampd.acme.example/x".into(),
            ],
            Some("https://clampd.acme.example/x"),
            Vec::new(),
        )
    }

    fn f(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn claude_code_actions_audience_is_used_once_when_allowed() {
        let o = oidc();
        let q = format!("{P}&audience={ACTION_AUDIENCE}");
        let once = f(&[(REQUEST, "action_audience")]);
        let again = f(&[
            (REQUEST, "action_audience_again"),
            (AUDIENCE, ACTION_AUDIENCE),
        ]);
        // Facts alone, or a refused request, use nothing.
        assert_eq!(o.facts("GET", &q), once);
        assert_eq!(o.facts("GET", &q), once);
        // Two decided at once: the first allowed takes it, the other is
        // decided again.
        assert!(o.allowed(&once));
        assert!(!o.allowed(&once));
        assert_eq!(o.facts("GET", &q), again);
        assert!(o.allowed(&again));
        assert_eq!(o.facts("GET", &q), again);
    }

    #[test]
    fn a_token_target_adds_the_audience_escaped() {
        assert_eq!(
            token_target("/1//idtoken/a/b?api-version=2.0", "https://d.example/x"),
            "/1//idtoken/a/b?api-version=2.0&audience=https%3A%2F%2Fd.example%2Fx"
        );
        assert_eq!(token_target("/p", "a b"), "/p?audience=a%20b");
    }

    #[test]
    fn claude_code_actions_audience_only_before_the_agent_starts() {
        let d = tempfile::tempdir().unwrap();
        let flag = d.path().join(clampd_hook::ci::AGENT_STARTED);
        let q = format!("{P}&audience={ACTION_AUDIENCE}");
        let late = f(&[
            (REQUEST, "action_audience_after_start"),
            (AUDIENCE, ACTION_AUDIENCE),
        ]);
        // Started first: refused, and the once is not used by it.
        let o = oidc().with_started(flag.clone());
        clampd_hook::ci::mark_agent_started(d.path());
        assert_eq!(o.facts("GET", &q), late);
        assert_eq!(o.facts("GET", &q), late);
        // Before the start: the once; after the start: refused.
        std::fs::remove_file(&flag).unwrap();
        let o = oidc().with_started(flag.clone());
        assert_eq!(o.facts("GET", &q), f(&[(REQUEST, "action_audience")]));
        clampd_hook::ci::mark_agent_started(d.path());
        assert_eq!(o.facts("GET", &q), late);
    }

    #[test]
    fn the_dashboards_and_other_audiences() {
        let o = oidc();
        let dash = format!("{P}&audience=https%3A%2F%2Fclampd.acme.example%2Fx");
        assert_eq!(
            o.facts("GET", &dash),
            f(&[
                (REQUEST, "dashboard_audience"),
                (AUDIENCE, "https://clampd.acme.example/x")
            ])
        );
        assert_eq!(
            o.facts("GET", &format!("{P}&audience=sts.amazonaws.com")),
            f(&[(REQUEST, "token_request"), (AUDIENCE, "sts.amazonaws.com")])
        );
        assert_eq!(o.facts("GET", P), f(&[(REQUEST, "audience_missing")]));
        assert!(o.is_dashboard_host("API.clampd.dev"));
        assert!(o.is_dashboard_host("clampd.acme.example"));
        assert!(!o.is_dashboard_host("clampd.dev"));
        assert_eq!(o.named_host(), Some("clampd.acme.example"));
        assert_eq!(
            o.pinned_names(),
            [
                "run-actions-2-azure-eastus.actions.githubusercontent.com",
                "clampd.acme.example"
            ]
        );
        assert!(o.is_token_host("run-actions-2-azure-eastus.actions.githubusercontent.com"));
        assert!(!o.is_token_host("results-receiver.actions.githubusercontent.com"));
    }
}
