//! URL facts from the WHATWG parser (doc 01 §5a.2). The parser normalizes
//! IPv4 forms such as `0x7f.1` and `2130706433`, lowercases and IDNA-encodes
//! hosts, and resolves dot segments in the path.

use super::{Fact, FactValue, Out, Parser};
use url::{Host, Url};

/// Record a URL. `strict`: a parse error is a failure (a bound argument);
/// otherwise it is ignored (a word that only looked like a URL).
pub(super) fn record(s: &str, source: &str, out: &mut Out<'_>, strict: bool) {
    let url = match Url::parse(s.trim()) {
        Ok(u) => u,
        Err(e) => {
            if strict {
                out.fail(Parser::Url, source, &e.to_string());
            }
            return;
        }
    };
    out.push_str(Fact::UrlFull, url.as_str(), source);
    out.push_str(Fact::UrlScheme, url.scheme(), source);
    match url.host() {
        Some(Host::Domain(d)) => out.push_str(Fact::UrlHost, d, source),
        Some(Host::Ipv4(ip)) => {
            let ip = ip.to_string();
            out.push_str(Fact::UrlHost, &ip, source);
            out.push_str(Fact::UrlIp, &ip, source);
        }
        Some(Host::Ipv6(ip)) => {
            let text = url
                .host_str()
                .unwrap_or_default()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned();
            out.push_str(Fact::UrlHost, &text, source);
            out.push_str(Fact::UrlIp, &text, source);
            // An IPv4-mapped address reaches the IPv4 host: report both.
            if let Some(v4) = ip.to_ipv4_mapped() {
                out.push_str(Fact::UrlIp, &v4.to_string(), source);
            }
        }
        None => {}
    }
    if let Some(port) = url.port_or_known_default() {
        out.push(Fact::UrlPort, FactValue::Int(i64::from(port)), source);
    }
    out.push_str(Fact::UrlPath, url.path(), source);
    // A file URL names a local file: record its path too, so the file
    // detectors judge it (`curl file:///etc/shadow` is a credential read).
    if url.scheme() == "file" {
        super::path::record(&percent_decode(url.path()), source, out);
    }
}

/// Decode `%XX` escapes; invalid escapes and non-UTF-8 results are kept as
/// written.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        match (
            b.get(i),
            b.get(i + 1).copied().and_then(hex),
            b.get(i + 2).copied().and_then(hex),
        ) {
            (Some(b'%'), Some(h), Some(l)) => {
                out.push(u8::try_from(h * 16 + l).unwrap_or(b'?'));
                i += 3;
            }
            (Some(&c), _, _) => {
                out.push(c);
                i += 1;
            }
            (None, _, _) => break,
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_owned())
}
