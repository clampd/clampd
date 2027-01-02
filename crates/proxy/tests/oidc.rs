//! The job's OIDC token host through the proxy, end to end in one process
//! (doc 16 N5, spike S24): a client trusting only the job CA, the proxy
//! deciding each request with the real engine and packs (`HookChecks`, a CI
//! run with network mode and a token host), and a fake token host (its own
//! CA, trusted by the proxy as upstream roots) that answers with a token.

use std::path::Path;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use clampd_hook::run::Env;
use clampd_proxy::ca::{JobCa, provider};
use clampd_proxy::checks::HookChecks;
use clampd_proxy::github::{Job, Secrets};
use clampd_proxy::intercept::{self, GitHub, Target};
use clampd_proxy::oidc::Oidc;
use clampd_proxy::relay::Checks;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};

const HOST: &str = "run-actions-9-azure-test.actions.githubusercontent.com";
/// The URL's ids, which must never be recorded.
const IDS: &str = "/00000009//idtoken/5e1f0c1d-ids-never-recorded/7a2b";
/// What the fake host issues, which must never be recorded either.
const TOKEN: &str = "eyJ-fake-identity-token-never-recorded";
const DASHBOARD: &str = "https://api.clampd.dev";

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .try_into()
        .unwrap()
}

/// A fake token host: answers every request with the token, and keeps the
/// audience each one asked for.
async fn fake_token_host(seen: Arc<Mutex<Vec<String>>>) -> (std::net::SocketAddr, JobCa) {
    let ca = JobCa::with_hosts(now(), "upstream", &[HOST.to_owned()]).unwrap();
    let config = ca.server_config(HOST).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let (config, seen) = (Arc::clone(&config), Arc::clone(&seen));
            tokio::spawn(async move {
                let Ok(tls) = tokio_rustls::TlsAcceptor::from(config).accept(s).await else {
                    return;
                };
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        seen.lock().unwrap().push(format!(
                            "{} {}",
                            req.headers()
                                .get("authorization")
                                .map_or("", |v| v.to_str().unwrap()),
                            req.uri()
                        ));
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                            format!("{{\"value\":\"{TOKEN}\"}}"),
                        ))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (addr, ca)
}

struct Rig {
    proxy: std::net::SocketAddr,
    ca_der: rustls::pki_types::CertificateDer<'static>,
    seen: Arc<Mutex<Vec<String>>>,
    checks: Arc<HookChecks>,
    finalized: Arc<Mutex<bool>>,
    state: tempfile::TempDir,
}

/// The job's user policy: a pack that lists one audience, as a trusted
/// `.clampd/` would.
fn listing(config: &Path) {
    let pack = config.join("packs/acme-oidc");
    std::fs::create_dir_all(pack.join("lists")).unwrap();
    std::fs::write(
        pack.join("pack.toml"),
        "id = \"acme/oidc\"\nversion = \"1.0.0\"\nmin_engine = \"0.3.21\"\nstatus = \"stable\"\ndescription = \"audiences\"\n",
    )
    .unwrap();
    std::fs::write(
        pack.join("lists/oidc.toml"),
        "[[value_list]]\nextends = \"clampd.ci_oidc_audiences\"\nvalues = [\"sts.amazonaws.com\"]\n",
    )
    .unwrap();
}

/// The job's environment, as the hook and the proxy read it.
fn env(dir: &Path, finalized: bool) -> Env {
    Env {
        home: "/home/runner".into(),
        state_dir: dir.join("state"),
        config_dir: dir.join("config"),
        tmp_roots: vec!["/tmp".into()],
        now: now() * 1000,
        attended: None,
        ci: Some(clampd_hook::ci::CiRun {
            provider: "github".into(),
            repository: "o/r".into(),
            run_id: "42".into(),
            run_attempt: "1".into(),
            network: true,
            github: true,
            oidc_host: HOST.into(),
            finalized,
            ..Default::default()
        }),
        client_env: Default::default(),
    }
}

async fn rig() -> Rig {
    rig_in(false).await
}

/// With `observe`: the profile's `enforce = "observe"`.
async fn rig_in(observe: bool) -> Rig {
    let state = tempfile::tempdir().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (up, up_ca) = fake_token_host(Arc::clone(&seen)).await;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(up_ca.der().clone()).unwrap();
    let dashboards = clampd_hook::ci::CiRun::default().dashboards();
    assert_eq!(dashboards, [DASHBOARD]);
    let gh = Arc::new(
        GitHub::with_roots(
            JobCa::with_hosts(now(), "o/r#1.1", &[HOST.to_owned()]).unwrap(),
            "ghs_EXAMPLE".into(),
            "clampd_placeholder_00112233445566778899aabbccddeeff".into(),
            Job::default(),
            Secrets::new([]),
            None,
            roots,
        )
        .unwrap()
        .with_oidc(
            Oidc::new(HOST, &dashboards, None, Vec::new()).with_started(
                state
                    .path()
                    .join("state")
                    .join(clampd_hook::ci::AGENT_STARTED),
            ),
        ),
    );
    listing(&state.path().join("config"));
    if observe {
        std::fs::write(
            state.path().join("config/profile.toml"),
            "[profile]\nmode = \"ci\"\nenforce = \"observe\"\n",
        )
        .unwrap();
    }
    let finalized = Arc::new(Mutex::new(false));
    let (dir, f) = (state.path().to_path_buf(), Arc::clone(&finalized));
    let checks = Arc::new(HookChecks::new(
        "gha:42:1".into(),
        Box::new(move || Some(env(&dir, *f.lock().unwrap()))),
    ));
    let ca_der = gh.ca().der().clone();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = l.local_addr().unwrap();
    let c = Arc::clone(&checks);
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let target = Target {
                host: HOST.into(),
                dest: up,
                session: "gha:42:1".into(),
                cwd: None,
            };
            tokio::spawn(intercept::serve(Arc::clone(&gh), s, target, Arc::clone(&c)));
        }
    });
    Rig {
        proxy,
        ca_der,
        seen,
        checks,
        finalized,
        state,
    }
}

type Sender = hyper::client::conn::http1::SendRequest<Full<Bytes>>;

async fn connect(r: &Rig) -> Sender {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(r.ca_der.clone()).unwrap();
    let mut c = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(r.proxy).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(c))
        .connect(HOST.try_into().unwrap(), tcp)
        .await
        .unwrap();
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    sender
}

/// A request as `@actions/core` sends it; `audience` already escaped.
async fn ask(s: &mut Sender, method: &str, audience: Option<&str>) -> (u16, String) {
    let uri = match audience {
        Some(a) => format!("{IDS}?api-version=2.0&audience={a}"),
        None => format!("{IDS}?api-version=2.0"),
    };
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", HOST)
        .header("authorization", "Bearer runner-request-token")
        .body(Full::new(Bytes::new()))
        .unwrap();
    s.ready().await.unwrap();
    let resp = s.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// Every evidence file's text.
fn evidence(r: &Rig) -> String {
    let mut out = String::new();
    let mut stack = vec![r.state.path().join("state")];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(b) = std::fs::read(&p) {
                out.push_str(&String::from_utf8_lossy(&b));
            }
        }
    }
    out
}

#[tokio::test]
async fn only_named_audiences_and_claude_code_actions_once() {
    let r = rig().await;
    let mut s = connect(&r).await;
    // claude-code-action's own request, before Claude: through, unchanged.
    let (status, body) = ask(&mut s, "GET", Some("claude-code-github-action")).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(TOKEN));
    // A second one in the same job: refused, with a reason the caller shows.
    let (status, body) = ask(&mut s, "GET", Some("claude-code-github-action")).await;
    assert_eq!(status, 403, "{body}");
    assert!(
        body.starts_with("Clampd refused this request to "),
        "{body}"
    );
    // The audience the trusted policy names; a parameter nobody decided is
    // not forwarded.
    let (status, body) = ask(&mut s, "GET", Some("sts.amazonaws.com&extra=1")).await;
    assert_eq!(status, 200, "{body}");
    // Not named, none, another method: refused, and never sent.
    for (m, a) in [
        ("GET", Some("https%3A%2F%2Fattacker.example")),
        ("GET", None),
        ("POST", Some("sts.amazonaws.com")),
        ("GET", Some("sts.amazonaws.com&audience=x")),
    ] {
        let (status, body) = ask(&mut s, m, a).await;
        assert_eq!(status, 403, "{m} {a:?}: {body}");
    }
    let seen = r.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    // Forwarded rebuilt from the decision, with the runner's request token.
    assert_eq!(
        seen,
        [
            format!(
                "Bearer runner-request-token {IDS}?api-version=2.0&audience=claude-code-github-action"
            ),
            format!("Bearer runner-request-token {IDS}?api-version=2.0&audience=sts.amazonaws.com"),
        ]
    );
    assert!(!r.checks.suspended());
    // Each decision records the host and audience, never the ids or token.
    let ev = evidence(&r);
    assert!(
        ev.contains(&format!("https://{HOST}/?audience=sts.amazonaws.com")),
        "the allowed request's host and audience are not in the evidence"
    );
    assert!(ev.contains("audience=https%3A%2F%2Fattacker.example"));
    assert!(
        !ev.contains("ids-never-recorded"),
        "the URL's ids were recorded"
    );
    assert!(!ev.contains(TOKEN), "the token was recorded");
    assert!(!ev.contains("runner-request-token"));
}

#[tokio::test]
async fn the_dashboards_audience_suspends_the_job_and_stays_refused() {
    let r = rig().await;
    let mut s = connect(&r).await;
    let (status, body) = ask(&mut s, "GET", Some("https%3A%2F%2Fapi.clampd.dev")).await;
    assert_eq!(status, 403, "{body}");
    assert!(
        r.checks.suspended(),
        "an attempt at the receipt's token is an attack"
    );
    // Suspended: the job's other requests are refused too.
    let (status, _) = ask(&mut s, "GET", Some("sts.amazonaws.com")).await;
    assert_eq!(status, 403);
    assert!(r.seen.lock().unwrap().is_empty());
    // After `ci finalize` as well: root's finalize sends the receipt, and
    // the proxy never sees it; the job's user never gets the token.
    *r.finalized.lock().unwrap() = true;
    let mut s = connect(&r).await;
    let (status, body) = ask(&mut s, "GET", Some("https%3A%2F%2Fapi.clampd.dev")).await;
    assert_eq!(status, 403, "{body}");
    assert!(r.seen.lock().unwrap().is_empty());
}

/// Observe mode records instead of refusing, except here: a token or the
/// dashboard, once reached, cannot be taken back (`refused_in_observe`).
#[tokio::test]
async fn observe_mode_still_refuses_tokens_and_the_dashboard() {
    let r = rig_in(true).await;
    let mut s = connect(&r).await;
    let (status, body) = ask(&mut s, "GET", Some("sts.amazonaws.com")).await;
    assert_eq!(status, 200, "{body}");
    for (m, a) in [
        ("GET", Some("https%3A%2F%2Fattacker.example")),
        ("GET", None),
        ("POST", Some("sts.amazonaws.com")),
        ("GET", Some("a&audience=b")),
        ("GET", Some("https%3A%2F%2Fapi.clampd.dev")),
    ] {
        let (status, body) = ask(&mut s, m, a).await;
        assert_eq!(status, 403, "{m} {a:?}: {body}");
    }
    assert_eq!(r.seen.lock().unwrap().len(), 1);
    // The suspension is recorded as in observe mode, not applied.
    assert!(!r.checks.suspended());
    let (status, _) = ask(&mut s, "GET", Some("sts.amazonaws.com")).await;
    assert_eq!(status, 200);
}

/// claude-code-action asks before Claude starts (S24): once the agent made
/// its first call, that audience is refused unless the trusted list names
/// it, and the once is not left for the agent.
#[tokio::test]
async fn claude_code_actions_token_is_refused_once_the_agent_started() {
    let r = rig().await;
    let event = serde_json::json!({
        "session_id": "agent-1",
        "transcript_path": "/dev/null",
        "cwd": "/home/runner/work",
        "hook_event_name": "PreToolUse",
        "permission_mode": "default",
        "tool_name": "Bash",
        "tool_input": { "command": "ls" },
    });
    std::fs::create_dir_all(r.state.path().join("state")).unwrap();
    let _ = clampd_hook::run::run(
        clampd_hook::protocol::Client::ClaudeCode,
        event.to_string().as_bytes(),
        &env(r.state.path(), false),
    );
    assert!(
        r.state
            .path()
            .join("state")
            .join(clampd_hook::ci::AGENT_STARTED)
            .exists()
    );
    let mut s = connect(&r).await;
    let (status, body) = ask(&mut s, "GET", Some("claude-code-github-action")).await;
    assert_eq!(status, 403, "{body}");
    assert!(r.seen.lock().unwrap().is_empty());
}
