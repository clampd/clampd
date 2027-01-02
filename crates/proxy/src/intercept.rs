//! GitHub's own hosts, decrypted (doc 16 §11): TLS toward the agent's
//! process with a leaf of the job CA, HTTP/1.1, and each request decided
//! as the call `ProxyRequest` with what [`crate::github`] found. An allowed
//! request goes to GitHub with the real token in the placeholder's place;
//! a refused one gets a 403 with the rule's hint and never leaves. The
//! job's OIDC token host (doc 16 N5) is served the same way, each request
//! decided as `ProxyIdToken` with what [`crate::oidc`] found, and forwarded
//! rebuilt from what was decided.
//!
//! Upstream certificates are checked against the public web roots, never
//! the system store, where the job CA is installed.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use clampd_engine::detect::redact::Redactor;
use clampd_hook::protocol::{Answer, Client, HookCall};
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use crate::ca::{JobCa, provider};
use crate::github::{self, Job, PackScan, Push, Secrets};
use crate::oidc::Oidc;
use crate::relay::Checks;

/// The tool name the baseline maps to `net.github`.
pub const TOOL: &str = "ProxyRequest";

/// The fact the proxy supplies for each request (`github.request`).
pub const FACT: &str = "github.request";

/// The most bytes of a write's body read before it is decided; a larger
/// one is refused as `unscanned`.
pub const MAX_BODY: usize = 32 << 20;

/// The most bytes of a push read before it is decided.
pub const MAX_PUSH: usize = 64 << 20;

type Error = Box<dyn std::error::Error + Send + Sync>;
type Body = BoxBody<Bytes, Error>;

/// What the proxy holds for GitHub's hosts in one job. The token and the
/// secret values are in memory only and never printed.
pub struct GitHub {
    ca: JobCa,
    token: String,
    placeholder: String,
    job: Job,
    secrets: Secrets,
    redactor: Option<Redactor>,
    upstream: Arc<rustls::ClientConfig>,
    /// The job's OIDC token host, when it has `id-token: write` (doc 16 N5).
    oidc: Option<Oidc>,
    /// How long to wait for GitHub to accept.
    pub connect_timeout: Duration,
}

impl std::fmt::Debug for GitHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHub")
            .field("job", &self.job)
            .finish_non_exhaustive()
    }
}

/// A client configuration that trusts Mozilla's roots only (never the
/// system store, where the job CA is installed).
///
/// # Errors
/// The TLS configuration could not be built.
pub fn web_config() -> Result<Arc<rustls::ClientConfig>, String> {
    client_config(rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    })
}

/// A client TLS configuration trusting only `roots` (HTTP/1.1): GitHub's
/// upstream, and the seam tests use to trust a test CA in place of
/// [`web_config`].
///
/// # Errors
/// The TLS configuration could not be built.
pub fn client_config(roots: rustls::RootCertStore) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut c = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(c))
}

impl GitHub {
    /// GitHub's hosts for this job: the CA, the real token and the
    /// placeholder the agent holds, the job (repository, branches), the
    /// job's secret values, and the secret patterns.
    ///
    /// # Errors
    /// The TLS configuration could not be built.
    pub fn new(
        ca: JobCa,
        token: String,
        placeholder: String,
        job: Job,
        secrets: Secrets,
        redactor: Option<Redactor>,
    ) -> Result<Self, String> {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Self::with_roots(ca, token, placeholder, job, secrets, redactor, roots)
    }

    /// As [`GitHub::new`], with other upstream roots (tests).
    ///
    /// # Errors
    /// As [`GitHub::new`].
    pub fn with_roots(
        ca: JobCa,
        token: String,
        placeholder: String,
        job: Job,
        secrets: Secrets,
        redactor: Option<Redactor>,
        roots: rustls::RootCertStore,
    ) -> Result<Self, String> {
        Ok(Self {
            ca,
            token,
            placeholder,
            job,
            secrets,
            redactor,
            upstream: client_config(roots)?,
            oidc: None,
            connect_timeout: Duration::from_secs(10),
        })
    }

    /// The job CA (its certificate is installed for the agent).
    #[must_use]
    pub fn ca(&self) -> &JobCa {
        &self.ca
    }

    /// Also decrypt the job's OIDC token host, which the CA must cover.
    #[must_use]
    pub fn with_oidc(mut self, oidc: Oidc) -> Self {
        self.oidc = Some(oidc);
        self
    }

    /// The job's OIDC token host, if it is decrypted.
    #[must_use]
    pub fn oidc(&self) -> Option<&Oidc> {
        self.oidc.as_ref()
    }
}

/// The most bytes of credentials read.
pub const MAX_CREDENTIALS: usize = 1 << 20;

/// The job's credentials as `ci init` gets them on its standard input and
/// hands them to the proxy on its own: `{"token": "...", "secrets": ...}`,
/// `secrets` a list of values or an object of them (`toJSON(secrets)`;
/// non-text values are left out). Never printed.
pub struct Credentials {
    /// The real `GITHUB_TOKEN`.
    pub token: String,
    /// The job's secret values (the token among them).
    pub secrets: Vec<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Credentials({} secrets)", self.secrets.len())
    }
}

impl Credentials {
    /// Read them.
    ///
    /// # Errors
    /// Not that JSON, too long, or no token.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_CREDENTIALS {
            return Err("the credentials are longer than 1 MiB".into());
        }
        let v: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| "the credentials are not JSON".to_owned())?;
        let token = v
            .get("token")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or("the credentials have no token")?
            .to_owned();
        let mut secrets: Vec<String> = match v.get("secrets") {
            Some(serde_json::Value::Array(a)) => a
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect(),
            Some(serde_json::Value::Object(o)) => o
                .values()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect(),
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(_) => return Err("`secrets` is not a list or an object".into()),
        };
        secrets.push(token.clone());
        Ok(Self { token, secrets })
    }

    /// As one line of JSON, for the proxy's standard input.
    #[must_use]
    pub fn to_json(&self) -> String {
        json!({ "token": self.token, "secrets": self.secrets }).to_string()
    }
}

/// One decrypted connection: where it was going, and its session.
#[derive(Debug, Clone)]
pub struct Target {
    /// The server name (one of GitHub's hosts).
    pub host: String,
    /// The original destination.
    pub dest: SocketAddr,
    /// The session (`gha:<run>:<attempt>`).
    pub session: String,
    /// The job's workspace.
    pub cwd: Option<String>,
}

/// Serve one connection to GitHub's hosts, or to the OIDC token host, until
/// either side closes.
///
/// # Errors
/// The job CA does not cover the host, or the TLS handshake failed.
pub async fn serve<C: Checks>(
    gh: Arc<GitHub>,
    client: TcpStream,
    target: Target,
    checks: Arc<C>,
) -> Result<(), String> {
    let config = gh
        .ca
        .server_config(&target.host)
        .ok_or_else(|| format!("the job CA does not cover {}", target.host))?;
    let tls = tokio_rustls::TlsAcceptor::from(config)
        .accept(client)
        .await
        .map_err(|e| format!("TLS toward the client: {e}"))?;
    let upstream: Arc<Mutex<Option<SendRequest<Body>>>> = Arc::new(Mutex::new(None));
    let target = Arc::new(target);
    let service = hyper::service::service_fn(move |req| {
        let (gh, target, checks, upstream) = (
            Arc::clone(&gh),
            Arc::clone(&target),
            Arc::clone(&checks),
            Arc::clone(&upstream),
        );
        async move {
            let oidc = gh.oidc.as_ref().filter(|o| o.is_token_host(&target.host));
            Ok::<_, Infallible>(match oidc {
                Some(o) => id_token(&gh, o, &target, checks, &upstream, req).await,
                None => request(&gh, &target, checks, &upstream, req).await,
            })
        }
    });
    hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(tls), service)
        .await
        .map_err(|e| format!("HTTP: {e}"))
}

fn text(status: StatusCode, body: String) -> Response<Body> {
    let mut r = Response::new(
        Full::new(Bytes::from(body))
            .map_err(|never| match never {})
            .boxed(),
    );
    *r.status_mut() = status;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

/// Headers that belong to one hop only.
const HOP: [&str; 6] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authorization",
    "te",
    "upgrade",
];

/// A 421 when the request's `Host` is not the connection's name.
fn misdirected(req: &Request<Incoming>, target: &Target) -> Option<Response<Body>> {
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(|h| h.strip_suffix(":443").unwrap_or(h))
        .is_some_and(|h| h.eq_ignore_ascii_case(&target.host));
    (!host_ok).then(|| {
        text(
            StatusCode::MISDIRECTED_REQUEST,
            format!(
                "Clampd: this connection is to {}; the request names another host",
                target.host
            ),
        )
    })
}

/// Decide a call on the blocking pool; `Some(403)` unless it is allowed
/// (anything but an allow refuses, and so does a decision that failed).
async fn refused<C: Checks>(checks: Arc<C>, call: HookCall, host: &str) -> Option<Response<Body>> {
    let answer = tokio::task::spawn_blocking(move || checks.decide(&call))
        .await
        .unwrap_or_else(|_| Answer::Deny("the decision failed".into()));
    match answer {
        Answer::Allow => None,
        Answer::Deny(why) | Answer::Ask(why) | Answer::Halt(why) => Some(text(
            StatusCode::FORBIDDEN,
            format!("Clampd refused this request to {host}: {why}\n"),
        )),
    }
}

/// One request to the OIDC token host (doc 16 N5): decided on what it asks
/// for, never on its ids (the call's URL is the host alone), then
/// forwarded rebuilt from the decision, its `Authorization` the runner's
/// request token.
async fn id_token<C: Checks>(
    gh: &GitHub,
    oidc: &Oidc,
    target: &Target,
    checks: Arc<C>,
    upstream: &Mutex<Option<SendRequest<Body>>>,
    req: Request<Incoming>,
) -> Response<Body> {
    if let Some(r) = misdirected(&req, target) {
        return r;
    }
    let method = req.method().as_str().to_owned();
    let path = req
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
    // Decided again when claude-code-action's one token went to another
    // request decided at the same time: then the facts say so.
    loop {
        let facts = oidc.facts(&method, &path);
        let call = HookCall {
            client: Client::Proxy,
            session: target.session.clone(),
            tool_use_id: None,
            tool: crate::oidc::TOOL.to_owned(),
            // The host and the audience, for the record; never the URL's ids.
            args: Oidc::args(&target.host, &method, &path),
            cwd: target.cwd.clone(),
            permission_mode: None,
            via_claude_settings: false,
            facts: facts.clone(),
        };
        if let Some(r) = refused(Arc::clone(&checks), call, &target.host).await {
            return r;
        }
        if oidc.allowed(&facts) {
            break;
        }
    }
    // What goes out is what was decided: the path, api-version and the
    // audience, never a query the server might read another way.
    let Some(uri) = crate::oidc::decided_target(&method, &path).and_then(|t| t.parse().ok()) else {
        return text(
            StatusCode::FORBIDDEN,
            format!(
                "Clampd refused this request to {}: not a token request with an audience\n",
                target.host
            ),
        );
    };
    let (mut parts, body) = req.into_parts();
    for h in HOP {
        parts.headers.remove(h);
    }
    parts.uri = uri;
    let out = Request::from_parts(parts, body.map_err(Error::from).boxed());
    match send(gh, target, upstream, out).await {
        Ok(resp) => resp.map(|b| b.map_err(Error::from).boxed()),
        Err(e) => text(
            StatusCode::BAD_GATEWAY,
            format!("Clampd: {}: {e}\n", target.host),
        ),
    }
}

async fn request<C: Checks>(
    gh: &GitHub,
    target: &Target,
    checks: Arc<C>,
    upstream: &Mutex<Option<SendRequest<Body>>>,
    req: Request<Incoming>,
) -> Response<Body> {
    if let Some(r) = misdirected(&req, target) {
        return r;
    }
    let method = req.method().as_str().to_owned();
    let path = req
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
    let (auth, swapped) = github::swap(
        req.headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
        &gh.placeholder,
        &gh.token,
    );
    let (mut parts, body) = req.into_parts();
    let push = path
        .split('?')
        .next()
        .unwrap_or_default()
        .ends_with("/git-receive-pack");
    let write = !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS");

    // A write's body is read before anything is decided or sent.
    let mut tokens: Vec<&'static str> = Vec::new();
    let mut buffered: Option<Bytes> = None;
    let mut incoming = Some(body);
    if write {
        let limit = if push { MAX_PUSH } else { MAX_BODY };
        match incoming.take().map(|b| Limited::new(b, limit)) {
            Some(b) => match b.collect().await {
                Ok(c) => buffered = Some(c.to_bytes()),
                Err(_) => tokens.push("unscanned"),
            },
            None => tokens.push("unscanned"),
        }
    }
    let mut pushes = None;
    if let Some(body) = &buffered {
        if push {
            match github::push_commands(body) {
                Push::Commands(cmds, at) => {
                    let hash_len = if body[..at].windows(20).any(|w| w == b"object-format=sha256") {
                        32
                    } else {
                        20
                    };
                    let pack = &body[at..];
                    if !pack.is_empty() {
                        match github::scan_pack(pack, &gh.secrets, hash_len, github::MAX_INFLATED) {
                            PackScan::Clean => {}
                            PackScan::Secret => tokens.push("secret_job"),
                            PackScan::TooLarge | PackScan::Bad => tokens.push("unscanned"),
                        }
                    }
                    pushes = Some(cmds);
                }
                Push::Incomplete | Push::Bad => tokens.push("unscanned"),
            }
        } else {
            if gh.secrets.found(body) {
                tokens.push("secret_job");
            }
            if let Some(r) = &gh.redactor
                && r.redact(&String::from_utf8_lossy(body)).is_some()
            {
                tokens.push("secret_pattern");
            }
        }
    }
    if gh.secrets.found(path.as_bytes()) {
        tokens.push("secret_job");
    }
    let req_view = github::Request {
        method: &method,
        host: &target.host,
        path: &path,
        body: buffered.as_deref(),
    };
    tokens.extend(github::classify(&req_view, &gh.job, pushes.as_deref()));
    tokens.push(match auth {
        github::Auth::None => "auth_none",
        github::Auth::Placeholder => "auth_placeholder",
        github::Auth::Job => "auth_job",
        github::Auth::Foreign => "auth_foreign",
    });
    tokens.sort_unstable();
    tokens.dedup();

    let call = HookCall {
        client: Client::Proxy,
        session: target.session.clone(),
        tool_use_id: None,
        tool: TOOL.to_owned(),
        args: json!({
            "url": format!("https://{}{}", target.host, path.split('?').next().unwrap_or("/")),
            "method": method,
        }),
        cwd: target.cwd.clone(),
        permission_mode: None,
        via_claude_settings: false,
        facts: tokens
            .iter()
            .map(|t| (FACT.to_owned(), (*t).to_owned()))
            .collect(),
    };
    if let Some(r) = refused(checks, call, &target.host).await {
        return r;
    }
    if tokens.contains(&"unscanned") {
        // Allowed by policy (observe mode), but the body is gone.
        return text(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Clampd: this request's body could not be read in full, so it was not sent\n".into(),
        );
    }

    // Forward: the real token, no hop-by-hop headers, origin-form target.
    for h in HOP {
        parts.headers.remove(h);
    }
    if let Some(v) = swapped.and_then(|v| HeaderValue::from_str(&v).ok()) {
        parts.headers.insert(header::AUTHORIZATION, v);
    }
    if let Ok(uri) = path.parse() {
        parts.uri = uri;
    }
    let body: Body = match (buffered, incoming) {
        (Some(b), _) => Full::new(b).map_err(|never| match never {}).boxed(),
        (None, Some(b)) => b.map_err(Error::from).boxed(),
        (None, None) => Full::new(Bytes::new())
            .map_err(|never| match never {})
            .boxed(),
    };
    let out = Request::from_parts(parts, body);
    match send(gh, target, upstream, out).await {
        Ok(resp) => resp.map(|b| b.map_err(Error::from).boxed()),
        Err(e) => text(StatusCode::BAD_GATEWAY, format!("Clampd: GitHub: {e}\n")),
    }
}

/// Send on this connection's upstream, opening it first if needed.
async fn send(
    gh: &GitHub,
    target: &Target,
    upstream: &Mutex<Option<SendRequest<Body>>>,
    req: Request<Body>,
) -> Result<Response<Incoming>, String> {
    let mut slot = upstream.lock().await;
    if slot.as_ref().is_none_or(SendRequest::is_closed) {
        let sender =
            crate::https::open(&gh.upstream, target.dest, &target.host, gh.connect_timeout).await?;
        *slot = Some(sender);
    }
    let sender = slot.as_mut().ok_or("no connection")?;
    sender.ready().await.map_err(|e| e.to_string())?;
    sender.send_request(req).await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_read_as_a_list_or_as_secrets_json() {
        let c = Credentials::parse(br#"{"token":" t0k ","secrets":["a","b"]}"#).unwrap();
        assert_eq!((c.token.as_str(), c.secrets.len()), ("t0k", 3));
        let c = Credentials::parse(
            br#"{"token":"t","secrets":{"github_token":"t","API_KEY":"k","n":1}}"#,
        )
        .unwrap();
        let mut s = c.secrets.clone();
        s.sort();
        assert_eq!(s, ["k", "t", "t"]);
        assert_eq!(
            Credentials::parse(br#"{"token":"t"}"#).unwrap().secrets,
            ["t"]
        );
        for bad in [
            &b"{}"[..],
            br#"{"token":""}"#,
            b"nope",
            br#"{"token":"t","secrets":3}"#,
        ] {
            assert!(Credentials::parse(bad).is_err());
        }
        let back = Credentials::parse(c.to_json().as_bytes()).unwrap();
        assert_eq!(back.token, "t");
        assert_eq!(format!("{c:?}"), "Credentials(3 secrets)");
    }
}
