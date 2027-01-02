//! One HTTPS request of Clampd's own (doc 16 N5: the receipt `ci finalize`
//! sends), on the proxy's TLS and HTTP/1.1 client: certificates checked
//! against the public web roots ([`crate::intercept::web_config`]), never
//! the system store where the job CA is installed; no redirect is followed;
//! the answer's body is capped.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::Request;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;

/// A client TLS configuration ([`crate::intercept::web_config`]).
pub type Tls = Arc<rustls::ClientConfig>;

/// The most of an answer's body read.
pub(crate) const MAX_BODY: usize = 64 * 1024;

/// An answer: its status and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The HTTP status.
    pub status: u16,
    /// The body, at most 64 KiB.
    pub body: Vec<u8>,
}

/// The first address `host` resolves to.
///
/// # Errors
/// It does not resolve.
pub async fn resolve(host: &str, port: u16) -> Result<SocketAddr, String> {
    tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("{host}: {e}"))?
        .next()
        .ok_or_else(|| format!("{host}: no address"))
}

/// An HTTP/1.1 connection over TLS to `dest`, checked as `host`.
pub(crate) async fn open<B>(
    config: &Arc<rustls::ClientConfig>,
    dest: SocketAddr,
    host: &str,
    timeout: Duration,
) -> Result<SendRequest<B>, String>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(dest))
        .await
        .map_err(|_| "timed out".to_owned())?
        .map_err(|e| e.to_string())?;
    let name = ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
    let tls = tokio_rustls::TlsConnector::from(Arc::clone(config))
        .connect(name, tcp)
        .await
        .map_err(|e| format!("TLS: {e}"))?;
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

/// One request: the method, the path with its query, and headers besides
/// `Host` (set from the target) and `Content-Length`.
#[derive(Debug, Clone)]
pub struct Ask<'a> {
    /// `GET`, `POST`.
    pub method: &'a str,
    /// Origin-form: path and query.
    pub path: &'a str,
    /// Other headers.
    pub headers: &'a [(&'a str, &'a str)],
    /// The body.
    pub body: Vec<u8>,
}

/// Send one request to `dest`, checked as `host` (with `port` in `Host`
/// unless it is 443), and read the answer. A redirect is an answer like
/// any other: never followed.
///
/// # Errors
/// The connection, TLS or the exchange failed, or the body is too large.
pub async fn request(
    config: &Arc<rustls::ClientConfig>,
    dest: SocketAddr,
    host: &str,
    port: u16,
    ask: Ask<'_>,
) -> Result<Reply, String> {
    let authority = if port == 443 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let mut b = Request::builder()
        .method(ask.method)
        .uri(ask.path)
        .header(hyper::header::HOST, authority);
    for (k, v) in ask.headers {
        b = b.header(*k, *v);
    }
    let req = b
        .body(Full::new(Bytes::from(ask.body)))
        .map_err(|e| format!("the request: {e}"))?;
    let mut sender = open(config, dest, host, Duration::from_secs(10)).await?;
    sender.ready().await.map_err(|e| e.to_string())?;
    let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let body = Limited::new(resp.into_body(), MAX_BODY)
        .collect()
        .await
        .map_err(|e| format!("the answer: {e}"))?
        .to_bytes()
        .to_vec();
    Ok(Reply { status, body })
}
