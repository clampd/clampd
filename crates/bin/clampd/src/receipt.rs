//! The dashboard's receipt (clampd-design doc 29 §3.3, §6.4; doc 16 N5),
//! sent by `ci finalize` itself after the evidence bundle is written: the
//! job's OIDC token for the dashboard's audience vouches for the run, the
//! job and the manifest's digest. In network mode `ci finalize` runs as
//! root, whose connections the proxy never sees, and reads the runner's
//! identity-token variables from the verified step's environment, so no
//! process of the job's user ever holds the dashboard's token.
//!
//! It never fails the job: the outcome is one line of the summary and the
//! `receipt` output. Neither the token nor an answer's body is ever shown.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use clampd_hook::ci::CiRun;
use clampd_hook::url::HttpsUrl;
use clampd_proxy::https::{self, Ask};
use serde_json::{Value, json};

/// Where the dashboard takes receipts.
pub(crate) const PATH: &str = "/v1/ci/receipts";
/// One deadline for the token request and the receipt.
pub(crate) const DEADLINE: Duration = Duration::from_secs(10);

/// The runner's identity-token variables, as the step has them.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct IdToken {
    /// `ACTIONS_ID_TOKEN_REQUEST_URL`.
    pub url: String,
    /// `ACTIONS_ID_TOKEN_REQUEST_TOKEN`.
    pub token: String,
}

/// The host only: the URL's path holds the job's ids.
impl std::fmt::Debug for IdToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match HttpsUrl::parse(&self.url) {
            Ok(u) => write!(f, "IdToken({})", u.host),
            Err(_) => f.write_str("IdToken(?)"),
        }
    }
}

/// How the receipt's requests reach their hosts: the TLS roots, and
/// addresses given instead of looking names up (tests).
struct Net {
    config: https::Tls,
    addresses: HashMap<String, SocketAddr>,
}

/// What became of the receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The dashboard took it.
    Sent,
    /// Not sent, and why (a short kind, never a token or a body).
    NotSent(String),
}

impl Outcome {
    /// The `receipt` output's value.
    pub(crate) fn output(&self) -> String {
        match self {
            Self::Sent => "sent".into(),
            Self::NotSent(why) => format!("not sent: {why}"),
        }
    }

    /// The summary's line.
    pub(crate) fn line(&self, dashboard: &str) -> String {
        let host = clampd_hook::ci::dashboard_host(dashboard).unwrap_or_default();
        match self {
            Self::Sent => format!("Receipt sent to {host}."),
            Self::NotSent(why) => format!("Receipt to {host} not sent: {why}."),
        }
    }
}

/// The receipt's body.
pub(crate) fn body(run: &CiRun, digest: &str) -> Value {
    json!({
        "v": 1,
        "run": run.run_ref(),
        "job": run.job,
        "manifest": format!("sha256:{digest}"),
    })
}

/// Send the receipt for `run`'s dashboard (normalised, not empty) on the
/// public web roots. `ids`: the runner's variables, when the step has them;
/// in network mode their URL must name the token host `ci init` recorded.
pub(crate) fn send_for(run: &CiRun, digest: &str, ids: Option<&IdToken>) -> Outcome {
    let Ok(config) = clampd_proxy::intercept::web_config() else {
        return Outcome::NotSent("no TLS configuration".into());
    };
    let net = Net {
        config,
        addresses: HashMap::new(),
    };
    let token_host = (!run.oidc_host.is_empty()).then_some(run.oidc_host.as_str());
    send(&net, run, digest, ids, token_host)
}

/// [`send_for`] on `net`. `token_host`: the host the token URL must name.
fn send(
    net: &Net,
    run: &CiRun,
    digest: &str,
    ids: Option<&IdToken>,
    token_host: Option<&str>,
) -> Outcome {
    let Some(ids) = ids else {
        return Outcome::NotSent("the job needs permissions: id-token: write".into());
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return Outcome::NotSent(format!("no runtime: {e}")),
    };
    rt.block_on(async {
        match tokio::time::timeout(DEADLINE, exchange(net, run, digest, ids, token_host)).await {
            Ok(Ok(())) => Outcome::Sent,
            Ok(Err(why)) => Outcome::NotSent(why),
            Err(_) => Outcome::NotSent(format!("no answer in {} s", DEADLINE.as_secs())),
        }
    })
}

async fn exchange(
    net: &Net,
    run: &CiRun,
    digest: &str,
    ids: &IdToken,
    token_host: Option<&str>,
) -> Result<(), String> {
    let HttpsUrl { host, port, path } =
        HttpsUrl::parse(&ids.url).map_err(|e| format!("ACTIONS_ID_TOKEN_REQUEST_URL: {e}"))?;
    if token_host.is_some_and(|t| !t.eq_ignore_ascii_case(&host)) {
        return Err("ACTIONS_ID_TOKEN_REQUEST_URL names another host than ci init recorded".into());
    }
    // The runner's plain token path, with no audience yet: read as the
    // proxy reads a token request, so only the dashboard's audience is
    // added and nothing else in the URL can change what is asked.
    if clampd_proxy::oidc::read("GET", &path) != clampd_proxy::oidc::Kind::Missing {
        return Err(
            "ACTIONS_ID_TOKEN_REQUEST_URL is not the runner's token path without an audience"
                .into(),
        );
    }
    let bearer = format!("Bearer {}", ids.token);
    let reply = https::request(
        &net.config,
        address(net, &host, port).await?,
        &host,
        port,
        Ask {
            method: "GET",
            path: &clampd_proxy::oidc::token_target(&path, &run.dashboard),
            headers: &[("authorization", &bearer), ("accept", "application/json")],
            body: Vec::new(),
        },
    )
    .await
    .map_err(|e| format!("the identity token: {e}"))?;
    if reply.status != 200 {
        return Err(format!("the identity token: HTTP {}", reply.status));
    }
    let token = serde_json::from_slice::<Value>(&reply.body)
        .ok()
        .and_then(|v| v.get("value").and_then(Value::as_str).map(str::to_owned))
        .filter(|t| !t.is_empty())
        .ok_or("the identity token: no token in the answer")?;

    let HttpsUrl {
        host,
        port,
        path: base,
    } = HttpsUrl::parse(&run.dashboard).map_err(|e| format!("dashboard: {e}"))?;
    let bearer = format!("Bearer {token}");
    let target = format!("{}{PATH}", base.trim_end_matches('/'));
    let reply = https::request(
        &net.config,
        address(net, &host, port).await?,
        &host,
        port,
        Ask {
            method: "POST",
            path: &target,
            headers: &[
                ("authorization", &bearer),
                ("content-type", "application/json"),
            ],
            body: body(run, digest).to_string().into_bytes(),
        },
    )
    .await?;
    if (200..300).contains(&reply.status) {
        Ok(())
    } else {
        Err(format!("HTTP {}", reply.status))
    }
}

async fn address(net: &Net, host: &str, port: u16) -> Result<SocketAddr, String> {
    match net.addresses.get(host) {
        Some(a) => Ok(*a),
        None => https::resolve(host, port).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TOKEN_HOST: &str = "t.example";
    const DASHBOARD_HOST: &str = "d.example";

    /// A TLS server for `host` that answers every request with `status` and
    /// `body`, and keeps each request's text.
    fn server(
        rt: &tokio::runtime::Runtime,
        ca: &clampd_proxy::ca::JobCa,
        host: &str,
        status: &'static str,
        body: &'static str,
    ) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
        let config = ca.server_config(host).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let l = rt
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let addr = l.local_addr().unwrap();
        let s = Arc::clone(&seen);
        rt.spawn(async move {
            while let Ok((tcp, _)) = l.accept().await {
                let Ok(mut tls) = tokio_rustls::TlsAcceptor::from(Arc::clone(&config)).accept(tcp).await else {
                    continue;
                };
                let mut buf = vec![0u8; 16 * 1024];
                let mut n = 0;
                // Headers, then the body by its length.
                while let Ok(k) = tls.read(&mut buf[n..]).await {
                    if k == 0 {
                        break;
                    }
                    n += k;
                    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let len = text[..end]
                            .lines()
                            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                            .unwrap_or(0);
                        if n >= end + 4 + len {
                            break;
                        }
                    }
                }
                s.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let reply = format!(
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nlocation: https://elsewhere.example/\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(reply.as_bytes()).await;
                let _ = tls.shutdown().await;
            }
        });
        (addr, seen)
    }

    struct Rig {
        _rt: tokio::runtime::Runtime,
        net: Net,
        token_seen: Arc<Mutex<Vec<String>>>,
        dashboard_seen: Arc<Mutex<Vec<String>>>,
    }

    fn rig(token: (&'static str, &'static str), dashboard: &'static str) -> Rig {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let ca = clampd_proxy::ca::JobCa::with_hosts(
            i64::try_from(now).unwrap(),
            "test",
            &[TOKEN_HOST.into(), DASHBOARD_HOST.into()],
        )
        .unwrap();
        let (t, token_seen) = server(&rt, &ca, TOKEN_HOST, token.0, token.1);
        let (d, dashboard_seen) = server(&rt, &ca, DASHBOARD_HOST, dashboard, "");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        Rig {
            net: Net {
                config: clampd_proxy::intercept::client_config(roots).unwrap(),
                addresses: HashMap::from([(TOKEN_HOST.into(), t), (DASHBOARD_HOST.into(), d)]),
            },
            _rt: rt,
            token_seen,
            dashboard_seen,
        }
    }

    fn run() -> CiRun {
        CiRun {
            repository: "o/r".into(),
            run_id: "42".into(),
            run_attempt: "2".into(),
            job: "review".into(),
            dashboard: format!("https://{DASHBOARD_HOST}/api"),
            ..CiRun::default()
        }
    }

    fn ids() -> IdToken {
        IdToken {
            url: format!("https://{TOKEN_HOST}/00000001//idtoken/aa/bb?api-version=2.0"),
            token: "runner-request-token".into(),
        }
    }

    const OK_TOKEN: (&str, &str) = ("200 OK", r#"{"value":"the.id.token"}"#);

    #[test]
    fn the_receipt_goes_with_the_token_for_the_dashboards_audience() {
        let r = rig(OK_TOKEN, "201 Created");
        let out = send(&r.net, &run(), "ab12", Some(&ids()), Some(TOKEN_HOST));
        assert_eq!(out, Outcome::Sent);
        assert_eq!(out.line(&run().dashboard), "Receipt sent to d.example.");
        let token = r.token_seen.lock().unwrap()[0].clone();
        assert!(
            token.starts_with("GET /00000001//idtoken/aa/bb?api-version=2.0&audience=https%3A%2F%2Fd.example%2Fapi HTTP/1.1\r\n"),
            "{token}"
        );
        assert!(
            token
                .to_ascii_lowercase()
                .contains("authorization: bearer runner-request-token")
        );
        let post = r.dashboard_seen.lock().unwrap()[0].clone();
        assert!(
            post.starts_with("POST /api/v1/ci/receipts HTTP/1.1\r\n"),
            "{post}"
        );
        assert!(
            post.to_ascii_lowercase()
                .contains("authorization: bearer the.id.token")
        );
        assert!(post.to_ascii_lowercase().contains("host: d.example\r\n"));
        let body: Value = serde_json::from_str(post.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(
            body,
            json!({"v": 1, "run": "o/r#42.2", "job": "review", "manifest": "sha256:ab12"})
        );
    }

    #[test]
    fn a_receipt_that_cannot_go_is_one_reason_never_a_token() {
        // No id-token: write.
        let r = rig(OK_TOKEN, "201 Created");
        assert_eq!(
            send(&r.net, &run(), "ab12", None, None),
            Outcome::NotSent("the job needs permissions: id-token: write".into())
        );
        // The token URL names another host than ci init recorded.
        let out = send(&r.net, &run(), "ab12", Some(&ids()), Some("other.example"));
        assert!(
            matches!(&out, Outcome::NotSent(w) if w.contains("another host")),
            "{out:?}"
        );
        // The token URL is not the plain token path, or already asks for an
        // audience.
        for url in [
            format!("https://{TOKEN_HOST}/00000001//idtoken/aa/bb?api-version=2.0&audience=x"),
            format!("https://{TOKEN_HOST}/00000001/other/aa/bb?api-version=2.0"),
            format!("https://{TOKEN_HOST}/00000001//idtoken/aa/bb?Audience=x&audience=y"),
        ] {
            let bad = IdToken {
                url,
                token: ids().token,
            };
            let out = send(&r.net, &run(), "ab12", Some(&bad), None);
            assert_eq!(
                out,
                Outcome::NotSent(
                    "ACTIONS_ID_TOKEN_REQUEST_URL is not the runner's token path without an audience"
                        .into()
                )
            );
        }
        assert!(r.token_seen.lock().unwrap().is_empty());
        // The token host refuses; the dashboard redirects (never followed).
        let r = rig(("403 Forbidden", "secret body"), "201 Created");
        let out = send(&r.net, &run(), "ab12", Some(&ids()), None);
        assert_eq!(out, Outcome::NotSent("the identity token: HTTP 403".into()));
        assert!(r.dashboard_seen.lock().unwrap().is_empty());
        assert_eq!(format!("{:?}", ids()), "IdToken(t.example)");
        let r = rig(OK_TOKEN, "302 Found");
        let out = send(&r.net, &run(), "ab12", Some(&ids()), None);
        assert_eq!(out, Outcome::NotSent("HTTP 302".into()));
        assert_eq!(out.output(), "not sent: HTTP 302");
        for text in [
            out.output(),
            out.line(&run().dashboard),
            format!("{:?}", ids()),
        ] {
            assert!(!text.contains("aa/bb"), "{text}");
            assert!(
                !text.contains("the.id.token") && !text.contains("runner-request-token"),
                "{text}"
            );
        }
    }
}
