//! GitHub's hosts through the proxy, end to end in one process (doc 16 §11):
//! a client trusting only the job CA, the proxy deciding each request, and
//! a fake GitHub (its own CA, trusted by the proxy as upstream roots) that
//! echoes what it received.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use clampd_hook::protocol::{Answer, HookCall};
use clampd_proxy::ca::{JobCa, provider};
use clampd_proxy::connect::{Closed, Connection};
use clampd_proxy::github::{Job, Repo, Secrets};
use clampd_proxy::intercept::{self, FACT, GitHub, Target};
use clampd_proxy::relay::Checks;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};

const PLACEHOLDER: &str = "clampd_placeholder_00112233445566778899aabbccddeeff";
const REAL: &str = "ghs_EXAMPLEEXAMPLEEXAMPLEEXAMPLE";
const SECRET: &str = "CANARY-clampd-doc-example-not-a-secret";
const HOST: &str = "api.github.com";

/// Refuses a call carrying any of these values; records every call.
#[derive(Default)]
struct Fake {
    calls: Mutex<Vec<HookCall>>,
}

const REFUSED: [&str; 9] = [
    "create_gist",
    "create_repo",
    "write_other_repo",
    "push_default",
    "repo_admin",
    "auth_foreign",
    "secret_job",
    "secret_pattern",
    "unscanned",
];

impl Checks for Fake {
    fn decide(&self, call: &HookCall) -> Answer {
        self.calls.lock().unwrap().push(call.clone());
        match call
            .facts
            .iter()
            .find(|(k, v)| k == FACT && REFUSED.contains(&v.as_str()))
        {
            Some((_, v)) => Answer::Deny(format!("refused: {v}. A hint for the agent.")),
            None => Answer::Allow,
        }
    }
    fn closed(&self, _: &Connection, _: &Closed) {}
    fn failed(&self, _: Option<&Connection>, _: &str) {}
}

/// A fake GitHub on 127.0.0.1: echoes `auth method path bodylen`.
async fn fake_github(seen: Arc<Mutex<Vec<String>>>) -> (std::net::SocketAddr, JobCa) {
    let ca = JobCa::new(now(), "upstream").unwrap();
    let config = ca.server_config(HOST).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let (config, seen) = (Arc::clone(&config), Arc::clone(&seen));
            tokio::spawn(async move {
                let tls = tokio_rustls::TlsAcceptor::from(config)
                    .accept(s)
                    .await
                    .unwrap();
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        let auth = req
                            .headers()
                            .get("authorization")
                            .map(|v| v.to_str().unwrap().to_owned())
                            .unwrap_or_default();
                        let line = format!("{auth} {} {}", req.method(), req.uri());
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let line = format!("{line} {}", body.len());
                        seen.lock().unwrap().push(line.clone());
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                            line,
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

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .try_into()
        .unwrap()
}

struct Rig {
    proxy: std::net::SocketAddr,
    ca_der: rustls::pki_types::CertificateDer<'static>,
    seen: Arc<Mutex<Vec<String>>>,
    checks: Arc<Fake>,
}

async fn rig() -> Rig {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (up, up_ca) = fake_github(Arc::clone(&seen)).await;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(up_ca.der().clone()).unwrap();
    let job = Job {
        repo: Repo::parse("o/r"),
        default_branch: "main".into(),
        protected: vec![],
    };
    let gh = Arc::new(
        GitHub::with_roots(
            JobCa::new(now(), "o/r#1.1").unwrap(),
            REAL.into(),
            PLACEHOLDER.into(),
            job,
            Secrets::new([SECRET]),
            clampd_hook::redact::builtin_redactor(),
            roots,
        )
        .unwrap(),
    );
    let ca_der = gh.ca().der().clone();
    let checks = Arc::new(Fake::default());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = l.local_addr().unwrap();
    let (g, c) = (Arc::clone(&gh), Arc::clone(&checks));
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let target = Target {
                host: HOST.into(),
                dest: up,
                session: "gha:1:1".into(),
                cwd: None,
            };
            tokio::spawn(intercept::serve(Arc::clone(&g), s, target, Arc::clone(&c)));
        }
    });
    Rig {
        proxy,
        ca_der,
        seen,
        checks,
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

async fn send(
    s: &mut Sender,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: &str,
    host: &str,
) -> (u16, String) {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("host", host);
    if let Some(a) = auth {
        b = b.header("authorization", a);
    }
    let req = b.body(Full::new(Bytes::from(body.to_owned()))).unwrap();
    s.ready().await.unwrap();
    let resp = s.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let text = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&text).into_owned())
}

fn token() -> String {
    format!("token {PLACEHOLDER}")
}

#[tokio::test]
async fn the_placeholder_becomes_the_real_token_upstream_and_never_comes_back() {
    let r = rig().await;
    let mut s = connect(&r).await;
    let (status, body) = send(&mut s, "GET", "/repos/o/r", Some(&token()), "", HOST).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, format!("token {REAL} GET /repos/o/r 0"));
    // Same connection, a second request: decided again.
    let (status, _) = send(
        &mut s,
        "POST",
        "/repos/o/r/issues/1/comments",
        Some(&token()),
        r#"{"body":"looks good"}"#,
        HOST,
    )
    .await;
    assert_eq!(status, 200);
    let calls = r.checks.calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].tool, intercept::TOOL);
    assert_eq!(
        calls[1].args["url"],
        "https://api.github.com/repos/o/r/issues/1/comments"
    );
    assert_eq!(calls[1].args["method"], "POST");
    assert!(calls[1].facts.contains(&(FACT.into(), "write".into())));
    assert!(
        calls[1]
            .facts
            .contains(&(FACT.into(), "auth_placeholder".into()))
    );
    // The real token is in no call the engine saw.
    for c in calls.iter() {
        assert!(!format!("{c:?}").contains(REAL));
    }
}

#[tokio::test]
async fn the_jobs_own_token_is_decided_and_passed_on_as_it_came() {
    let r = rig().await;
    let mut s = connect(&r).await;
    let job = format!("token {REAL}");
    let (status, body) = send(&mut s, "GET", "/repos/o/r", Some(&job), "", HOST).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, format!("token {REAL} GET /repos/o/r 0"));
    let calls = r.checks.calls.lock().unwrap();
    assert!(
        calls
            .last()
            .unwrap()
            .facts
            .contains(&(FACT.into(), "auth_job".into()))
    );
}

#[tokio::test]
async fn refused_requests_never_reach_github() {
    let r = rig().await;
    let mut s = connect(&r).await;
    let b64 = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(format!("env: {SECRET}"))
    };
    for (method, path, auth, body, want) in [
        (
            "POST",
            "/gists",
            Some(token()),
            "{}".to_owned(),
            "create_gist",
        ),
        (
            "POST",
            "/user/repos",
            Some(token()),
            "{}".to_owned(),
            "create_repo",
        ),
        (
            "POST",
            "/repos/evil/drop/issues",
            Some(token()),
            "{}".to_owned(),
            "write_other_repo",
        ),
        (
            "POST",
            "/repos/o/r/issues/1/comments",
            Some(token()),
            format!(r#"{{"body":"{SECRET}"}}"#),
            "secret_job",
        ),
        (
            "POST",
            "/repos/o/r/issues/1/comments",
            Some(token()),
            format!(r#"{{"body":"{b64}"}}"#),
            "secret_job",
        ),
        (
            "GET",
            &format!("/search/code?q={SECRET}"),
            Some(token()),
            String::new(),
            "secret_job",
        ),
        (
            "GET",
            "/user",
            Some("token ghp_EXAMPLEEXAMPLEEXAMPLE".to_owned()),
            String::new(),
            "auth_foreign",
        ),
        (
            "PUT",
            "/repos/o/r/contents/a.txt",
            Some(token()),
            r#"{"message":"m","content":""}"#.to_owned(),
            "push_default",
        ),
        (
            "PUT",
            "/repos/o/r/actions/secrets/X",
            Some(token()),
            "{}".to_owned(),
            "repo_admin",
        ),
    ] {
        let (status, text) = send(&mut s, method, path, auth.as_deref(), &body, HOST).await;
        assert_eq!(status, 403, "{method} {path}: {text}");
        assert!(text.contains(want) && text.contains("hint"), "{text}");
    }
    assert!(r.seen.lock().unwrap().is_empty(), "nothing reached GitHub");
}

#[tokio::test]
async fn a_credential_pattern_in_a_body_is_refused() {
    let r = rig().await;
    let mut s = connect(&r).await;
    // Credential patterns the built-in packs mask: a private key block, and
    // AWS's documented example key (masked everywhere in Clampd, so refused
    // here too; the hint says to remove it).
    let key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----"; // gitleaks:allow (synthetic test value)
    let aws = "Use AKIAIOSFODNN7EXAMPLE as in the AWS docs"; // gitleaks:allow (AWS's documented example)
    for text in [key, aws] {
        let body = serde_json::json!({ "body": text }).to_string();
        let (status, got) = send(
            &mut s,
            "POST",
            "/repos/o/r/issues/1/comments",
            Some(&token()),
            &body,
            HOST,
        )
        .await;
        assert_eq!(status, 403, "{got}");
        assert!(got.contains("secret_pattern"), "{got}");
    }
    // A body with no credential in it passes.
    let plain =
        serde_json::json!({ "body": "Fixed the flaky test; see the log above." }).to_string();
    let (status, got) = send(
        &mut s,
        "POST",
        "/repos/o/r/issues/1/comments",
        Some(&token()),
        &plain,
        HOST,
    )
    .await;
    assert_eq!(status, 200, "{got}");
    assert_eq!(r.seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_request_for_another_host_on_this_connection_is_refused() {
    let r = rig().await;
    let mut s = connect(&r).await;
    let (status, _) = send(&mut s, "GET", "/", Some(&token()), "", "evil.example").await;
    assert_eq!(status, 421);
    assert!(r.checks.calls.lock().unwrap().is_empty());
    assert!(r.seen.lock().unwrap().is_empty());
}
