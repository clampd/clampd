//! The one reader of the `https://` URLs CI mode is given (doc 16 N5): the
//! dashboard's, the job's identity-token URL, and the receipt's requests.

/// An `https://` URL to a host name: no credentials, fragment or spaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsUrl {
    /// The host, lower case: a DNS name ([`crate::ci::allow_host`]).
    pub host: String,
    /// The port (443 when none is given).
    pub port: u16,
    /// The path with its query; `/` when the URL has none.
    pub path: String,
}

impl HttpsUrl {
    /// Read `url`.
    ///
    /// # Errors
    /// Not an `https://` URL to a host name, or it holds credentials, a
    /// fragment, spaces or a bad port.
    pub fn parse(url: &str) -> Result<Self, String> {
        let rest = url
            .get(..8)
            .filter(|s| s.eq_ignore_ascii_case("https://"))
            .map(|_| &url[8..])
            .ok_or("not an https:// URL")?;
        if rest.bytes().any(|b| b.is_ascii_whitespace() || b == b'#') {
            return Err("spaces or a fragment in the URL".into());
        }
        let at = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(at);
        if authority.contains('@') {
            return Err("credentials in the URL".into());
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => match p.parse::<u16>() {
                Ok(n) if n > 0 && p.bytes().all(|b| b.is_ascii_digit()) => (h, n),
                _ => return Err("bad port".into()),
            },
            None => (authority, 443),
        };
        let host = host.to_ascii_lowercase();
        if crate::ci::allow_host(&host).as_deref() != Some(host.as_str()) {
            return Err("the host is not a DNS name".into());
        }
        let path = if path.is_empty() {
            "/".to_owned()
        } else if path.starts_with('?') {
            format!("/{path}")
        } else {
            path.to_owned()
        };
        Ok(Self { host, port, path })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(url: &str) -> (String, u16, String) {
        let u = HttpsUrl::parse(url).unwrap();
        (u.host, u.port, u.path)
    }

    #[test]
    fn urls_split_into_host_port_and_target() {
        assert_eq!(
            parts("https://T.example/1//idtoken/a/b?api-version=2.0"),
            (
                "t.example".into(),
                443,
                "/1//idtoken/a/b?api-version=2.0".into()
            )
        );
        assert_eq!(
            parts("https://d.example:8443"),
            ("d.example".into(), 8443, "/".into())
        );
        assert_eq!(
            parts("HTTPS://d.example?x=1"),
            ("d.example".into(), 443, "/?x=1".into())
        );
        for bad in [
            "http://d.example/",
            "https://",
            "https://u@d.example/",
            "https://d.example/#f",
            "https://d.example/a b",
            "https://d.example:x/",
            "https://d.example:0/",
            "https://d.example:99999/",
            "https://localhost/",
            "https://10.0.0.1/",
            "https:/d.example",
        ] {
            assert!(HttpsUrl::parse(bad).is_err(), "{bad}");
        }
    }
}
