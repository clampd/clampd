//! The server name in a TLS ClientHello (doc 16 §9), read from bytes the
//! client sent and that are still in the socket (`peek`). Total on any input:
//! never panics, never reads past the slice.

/// What the first bytes of a connection say about its server name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sni {
    /// A ClientHello naming this host (lowercase, a valid DNS name).
    Name(String),
    /// A ClientHello with no server name.
    Absent,
    /// A ClientHello whose server name is not a valid DNS name.
    Invalid,
    /// Not a TLS ClientHello (plain HTTP, SSH, anything else).
    NotTls,
    /// The start of a ClientHello: more bytes are needed.
    Incomplete,
}

/// The longest DNS name.
const MAX_NAME: usize = 253;

/// Read the server name from the first bytes of a connection.
#[must_use]
pub fn server_name(data: &[u8]) -> Sni {
    let mut r = Reader { data, at: 0 };
    // TLS record: content type 22 (handshake), version, length.
    let Some(kind) = r.u8() else {
        return Sni::Incomplete;
    };
    if kind != 22 {
        return Sni::NotTls;
    }
    let Some(major) = r.u8() else {
        return Sni::Incomplete;
    };
    if major != 3 {
        return Sni::NotTls;
    }
    if r.skip(1).is_none() {
        return Sni::Incomplete;
    }
    let Some(record_len) = r.u16() else {
        return Sni::Incomplete;
    };
    // The rest is read within the first record (a ClientHello that spans
    // records is incomplete here; clients send one record).
    let end = (r.at + usize::from(record_len)).min(data.len());
    let complete = r.at + usize::from(record_len) <= data.len();
    let mut r = Reader {
        data: &data[..end],
        at: r.at,
    };
    let more = || {
        if complete {
            Sni::NotTls
        } else {
            Sni::Incomplete
        }
    };
    // Handshake: type 1 (ClientHello), 3-byte length.
    let Some(hs) = r.u8() else { return more() };
    if hs != 1 {
        return Sni::NotTls;
    }
    if r.skip(3).is_none() {
        return more();
    }
    // version, random, session id, cipher suites, compression methods
    if r.skip(2 + 32).is_none() {
        return more();
    }
    let Some(sid) = r.u8() else { return more() };
    if r.skip(usize::from(sid)).is_none() {
        return more();
    }
    let Some(suites) = r.u16() else { return more() };
    if r.skip(usize::from(suites)).is_none() {
        return more();
    }
    let Some(comp) = r.u8() else { return more() };
    if r.skip(usize::from(comp)).is_none() {
        return more();
    }
    // No extensions at all: a ClientHello without a name.
    let Some(ext_len) = r.u16() else {
        return if complete {
            Sni::Absent
        } else {
            Sni::Incomplete
        };
    };
    let ext_end = r.at + usize::from(ext_len);
    while r.at + 4 <= ext_end {
        let (Some(typ), Some(len)) = (r.u16(), r.u16()) else {
            return more();
        };
        if typ != 0 {
            if r.skip(usize::from(len)).is_none() {
                return more();
            }
            continue;
        }
        // server_name: list length, then entries of type, length, name.
        let Some(_list) = r.u16() else { return more() };
        let Some(name_type) = r.u8() else {
            return more();
        };
        let Some(name_len) = r.u16() else {
            return more();
        };
        if name_type != 0 {
            return Sni::Invalid;
        }
        let Some(name) = r.take(usize::from(name_len)) else {
            return more();
        };
        return valid(name).map_or(Sni::Invalid, Sni::Name);
    }
    if complete || r.at >= ext_end {
        Sni::Absent
    } else {
        Sni::Incomplete
    }
}

/// A DNS name as the client sent it, lowercased; `None` if it is not one.
fn valid(name: &[u8]) -> Option<String> {
    if name.is_empty() || name.len() > MAX_NAME {
        return None;
    }
    let s = std::str::from_utf8(name).ok()?.to_ascii_lowercase();
    let labels_ok = s.trim_end_matches('.').split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    labels_ok.then_some(s)
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.data.get(self.at..end)?;
        self.at = end;
        Some(s)
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal ClientHello with these extensions.
    fn hello(exts: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([7u8; 32]); // random
        body.push(0); // session id
        body.extend([0, 2, 0x13, 0x01]); // one cipher suite
        body.extend([1, 0]); // null compression
        body.extend(u16::try_from(exts.len()).unwrap().to_be_bytes());
        body.extend(exts);
        let mut hs = vec![1];
        hs.extend(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
        hs.extend(body);
        let mut rec = vec![22, 3, 1];
        rec.extend(u16::try_from(hs.len()).unwrap().to_be_bytes());
        rec.extend(hs);
        rec
    }

    fn sni_ext(name: &[u8]) -> Vec<u8> {
        let mut entry = vec![0];
        entry.extend(u16::try_from(name.len()).unwrap().to_be_bytes());
        entry.extend(name);
        let mut data = u16::try_from(entry.len()).unwrap().to_be_bytes().to_vec();
        data.extend(entry);
        let mut ext = vec![0, 0];
        ext.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
        ext.extend(data);
        ext
    }

    #[test]
    fn reads_the_name_after_other_extensions() {
        let mut exts = vec![0, 0x2b, 0, 3, 2, 3, 4]; // supported_versions
        exts.extend(sni_ext(b"API.GitHub.com"));
        assert_eq!(
            server_name(&hello(&exts)),
            Sni::Name("api.github.com".into())
        );
    }

    #[test]
    fn reads_a_real_client_hello() {
        // From Python's ssl (OpenSSL) for api.github.com, captured offline.
        let real = include_bytes!("testdata/openssl_client_hello.bin");
        assert_eq!(server_name(real), Sni::Name("api.github.com".into()));
        // The name is read as soon as its bytes are in, before the rest.
        assert_eq!(
            server_name(&real[..real.len() - 1]),
            Sni::Name("api.github.com".into())
        );
        assert_eq!(server_name(&real[..60]), Sni::Incomplete);
    }

    #[test]
    fn a_hello_without_a_name_or_without_extensions() {
        assert_eq!(server_name(&hello(&[0, 0x2b, 0, 3, 2, 3, 4])), Sni::Absent);
        assert_eq!(server_name(&hello(&[])), Sni::Absent);
    }

    #[test]
    fn every_prefix_is_incomplete_and_never_panics() {
        let full = hello(&sni_ext(b"example.com"));
        for n in 0..full.len() {
            assert_eq!(server_name(&full[..n]), Sni::Incomplete, "prefix {n}");
        }
        assert_eq!(server_name(&full), Sni::Name("example.com".into()));
    }

    #[test]
    fn other_protocols_and_bad_names() {
        assert_eq!(
            server_name(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
            Sni::NotTls
        );
        assert_eq!(server_name(b"SSH-2.0-OpenSSH_9.9\r\n"), Sni::NotTls);
        assert_eq!(server_name(&hello(&sni_ext(b"ev il.com"))), Sni::Invalid);
        assert_eq!(server_name(&hello(&sni_ext(b"a\0b.com"))), Sni::Invalid);
        assert_eq!(server_name(&hello(&sni_ext(&[b'a'; 300]))), Sni::Invalid);
        assert_eq!(server_name(&hello(&sni_ext(b""))), Sni::Invalid);
    }

    #[test]
    fn lengths_that_point_past_the_data() {
        let mut bad = hello(&sni_ext(b"example.com"));
        // claim a session id longer than the record
        bad[5 + 4 + 2 + 32] = 0xff;
        assert_ne!(server_name(&bad), Sni::Name("example.com".into()));
    }
}
