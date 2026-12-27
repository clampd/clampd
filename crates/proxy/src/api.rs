//! The one GitHub API call the proxy makes itself (OI-123 best): the
//! branches GitHub protects in the job's repository, read with the real
//! token when the proxy starts, before the agent. Verified against the
//! public web roots, as every upstream.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;

use crate::github::Repo;

/// The API host.
pub const API: &str = "api.github.com";

/// The most pages read (100 branches each).
pub const MAX_PAGES: usize = 10;

/// The names in one page of `GET /repos/{o}/{r}/branches?protected=true`.
///
/// # Errors
/// Not a JSON list of objects with a `name`.
pub fn names(page: &[u8]) -> Result<Vec<String>, String> {
    let v: serde_json::Value = serde_json::from_slice(page).map_err(|e| e.to_string())?;
    let list = v.as_array().ok_or("not a list of branches")?;
    list.iter()
        .map(|b| {
            b.get("name")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| "a branch without a name".to_owned())
        })
        .collect()
}

/// Whether a `Link` header has a next page.
#[must_use]
pub fn has_next(link: Option<&str>) -> bool {
    link.is_some_and(|l| l.split(',').any(|p| p.contains("rel=\"next\"")))
}

/// The protected branches of `repo`, reading `addr` (GitHub's API, or a
/// test server) with `config`.
///
/// # Errors
/// GitHub could not be reached or answered other than 200, or a page did
/// not read; more than [`MAX_PAGES`] pages.
pub async fn protected_branches(
    config: Arc<rustls::ClientConfig>,
    addr: &str,
    token: &str,
    repo: &Repo,
) -> Result<Vec<String>, String> {
    let tcp = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(addr))
        .await
        .map_err(|_| "timed out".to_owned())?
        .map_err(|e| e.to_string())?;
    let name = ServerName::try_from(API).map_err(|e| e.to_string())?;
    let tls = tokio_rustls::TlsConnector::from(config)
        .connect(name, tcp)
        .await
        .map_err(|e| format!("TLS: {e}"))?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut all = Vec::new();
    for page in 1..=MAX_PAGES {
        let req = Request::get(format!(
            "/repos/{}/{}/branches?protected=true&per_page=100&page={page}",
            repo.owner, repo.name
        ))
        .header("host", API)
        .header("authorization", format!("Bearer {token}"))
        .header("accept", "application/vnd.github+json")
        .header("user-agent", "clampd")
        .header("x-github-api-version", "2022-11-28")
        .body(Empty::<Bytes>::new())
        .map_err(|e| e.to_string())?;
        sender.ready().await.map_err(|e| e.to_string())?;
        let resp = tokio::time::timeout(Duration::from_secs(15), sender.send_request(req))
            .await
            .map_err(|_| "timed out".to_owned())?
            .map_err(|e| e.to_string())?;
        let status = resp.status();
        let next = has_next(resp.headers().get("link").and_then(|v| v.to_str().ok()));
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        if status != StatusCode::OK {
            return Err(format!("GitHub answered {status}"));
        }
        all.extend(names(&body)?);
        if !next {
            return Ok(all);
        }
    }
    Err(format!("more than {MAX_PAGES} pages of protected branches"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_of_branches_reads() {
        let page = br#"[{"name":"main","protected":true,"commit":{}},{"name":"release/1.x","protected":true}]"#;
        assert_eq!(names(page).unwrap(), ["main", "release/1.x"]);
        assert_eq!(names(b"[]").unwrap(), Vec::<String>::new());
        assert!(names(br#"{"message":"Not Found"}"#).is_err());
        assert!(names(br#"[{"protected":true}]"#).is_err());
    }

    #[test]
    fn the_next_page_is_found_in_link() {
        let l = r#"<https://api.github.com/repositories/1/branches?page=2>; rel="next", <https://api.github.com/repositories/1/branches?page=5>; rel="last""#;
        assert!(has_next(Some(l)));
        assert!(!has_next(Some(r#"<https://x/?page=1>; rel="prev""#)));
        assert!(!has_next(None));
    }
}
