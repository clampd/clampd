//! The DNS messages the job's resolver reads and writes (doc 16 §10.2): the
//! question of a query, the A and AAAA answers of a response, and a refusal.
//! Pure and total on any input (a fuzz target, like [`crate::sni`]): bytes
//! from the agent's processes and from the upstream are never trusted.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The longest DNS name, in text.
const MAX_NAME: usize = 253;
/// Header length.
const HEADER: usize = 12;
/// Record types read from answers.
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
/// Response codes.
const RCODE_SERVFAIL: u8 = 2;
const RCODE_REFUSED: u8 = 5;

/// A query's single question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The message id.
    pub id: u16,
    /// The name asked about: lowercase, no trailing dot, a valid DNS name.
    pub name: String,
    /// The record type asked for (1 A, 28 AAAA, 16 TXT, ...).
    pub qtype: u16,
    /// Where the question ends: header and question are `packet[..end]`.
    end: usize,
}

/// Why a message is not a query the resolver answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bad {
    /// Shorter than a header, or cut off in the question: nothing to answer.
    Short,
    /// A response, or an opcode other than a standard query: dropped.
    NotQuery,
    /// A query that cannot be decided (no question or several, a compressed
    /// or invalid name, the root): answered with a refusal.
    Refuse,
}

/// Read a query.
///
/// # Errors
/// [`Bad`] says whether to drop the message or refuse it.
pub fn query(packet: &[u8]) -> Result<Query, Bad> {
    if packet.len() < HEADER {
        return Err(Bad::Short);
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = packet[2];
    // QR set (a response) or an opcode other than 0 (QUERY).
    if flags & 0x80 != 0 || (flags >> 3) & 0x0f != 0 {
        return Err(Bad::NotQuery);
    }
    if u16::from_be_bytes([packet[4], packet[5]]) != 1 {
        return Err(Bad::Refuse);
    }
    let mut at = HEADER;
    let mut name = String::new();
    loop {
        let Some(&len) = packet.get(at) else {
            return Err(Bad::Short);
        };
        at += 1;
        if len == 0 {
            break;
        }
        // A pointer (0xc0) or a reserved label type: a client has no reason
        // to compress its only question.
        if len > 63 {
            return Err(Bad::Refuse);
        }
        let Some(label) = packet.get(at..at + usize::from(len)) else {
            return Err(Bad::Short);
        };
        at += usize::from(len);
        if !label_ok(label) {
            return Err(Bad::Refuse);
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(label.iter().map(|b| char::from(b.to_ascii_lowercase())));
        if name.len() > MAX_NAME {
            return Err(Bad::Refuse);
        }
    }
    let Some(tail) = packet.get(at..at + 4) else {
        return Err(Bad::Short);
    };
    if name.is_empty() {
        return Err(Bad::Refuse);
    }
    Ok(Query {
        id,
        name,
        qtype: u16::from_be_bytes([tail[0], tail[1]]),
        end: at + 4,
    })
}

fn label_ok(label: &[u8]) -> bool {
    !label.is_empty()
        && label[0] != b'-'
        && label[label.len() - 1] != b'-'
        && label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
}

/// A refusal of this query: its id and question, `REFUSED`.
#[must_use]
pub fn refused(packet: &[u8], q: &Query) -> Vec<u8> {
    reply(packet, q, RCODE_REFUSED)
}

/// A failure answer for this query (the upstream did not answer).
#[must_use]
pub fn servfail(packet: &[u8], q: &Query) -> Vec<u8> {
    reply(packet, q, RCODE_SERVFAIL)
}

/// A refusal of a query [`query`] could not read, if it has a header: the
/// id kept, no question.
#[must_use]
pub fn refused_bare(packet: &[u8]) -> Option<Vec<u8>> {
    let h = packet.get(..HEADER)?;
    let mut out = vec![0u8; HEADER];
    out[..2].copy_from_slice(&h[..2]);
    out[2] = 0x80 | (h[2] & 0x79); // QR, opcode and RD kept
    out[3] = 0x80 | RCODE_REFUSED; // RA
    Some(out)
}

fn reply(packet: &[u8], q: &Query, rcode: u8) -> Vec<u8> {
    let mut out = packet[..q.end].to_vec();
    out[2] = 0x80 | (packet[2] & 0x79);
    out[3] = 0x80 | rcode;
    // One question, nothing else (an EDNS record is not echoed).
    out[4..12].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    out
}

/// A response's answers to `q`, read from the upstream's reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answers {
    /// The response code (0: no error).
    pub rcode: u8,
    /// Every A and AAAA record in the answer section, through any CNAME.
    pub ips: Vec<IpAddr>,
}

/// Read a response to `q`; `None` if it is not one (wrong id, not a
/// response, a different question, cut off or malformed). A response that
/// is not one is never passed on.
#[must_use]
pub fn answers(packet: &[u8], q: &Query) -> Option<Answers> {
    let h = packet.get(..HEADER)?;
    if u16::from_be_bytes([h[0], h[1]]) != q.id || h[2] & 0x80 == 0 {
        return None;
    }
    if u16::from_be_bytes([h[4], h[5]]) != 1 {
        return None;
    }
    let ancount = u16::from_be_bytes([h[6], h[7]]);
    let mut at = HEADER;
    let asked = read_name(packet, &mut at)?;
    if !asked.eq_ignore_ascii_case(&q.name) {
        return None;
    }
    let qtype = packet.get(at..at + 2)?;
    if u16::from_be_bytes([qtype[0], qtype[1]]) != q.qtype {
        return None;
    }
    at += 4;
    let mut ips = Vec::new();
    for _ in 0..ancount {
        read_name(packet, &mut at)?;
        let rr = packet.get(at..at + 10)?;
        let typ = u16::from_be_bytes([rr[0], rr[1]]);
        let class = u16::from_be_bytes([rr[2], rr[3]]);
        let len = usize::from(u16::from_be_bytes([rr[8], rr[9]]));
        at += 10;
        let data = packet.get(at..at + len)?;
        at += len;
        if class != 1 {
            continue;
        }
        match (typ, data.len()) {
            (TYPE_A, 4) => ips.push(IpAddr::V4(Ipv4Addr::new(
                data[0], data[1], data[2], data[3],
            ))),
            (TYPE_AAAA, 16) => {
                let mut b = [0u8; 16];
                b.copy_from_slice(data);
                ips.push(IpAddr::V6(Ipv6Addr::from(b)));
            }
            (TYPE_A | TYPE_AAAA, _) => return None,
            _ => {}
        }
    }
    Some(Answers {
        rcode: h[3] & 0x0f,
        ips,
    })
}

/// A name at `*at` (compression pointers followed, each to an earlier
/// offset, so no loop), as lowercase text; `*at` moves past it.
fn read_name(packet: &[u8], at: &mut usize) -> Option<String> {
    let mut name = String::new();
    let mut pos = *at;
    let mut jumped = false;
    loop {
        let len = *packet.get(pos)?;
        if len & 0xc0 == 0xc0 {
            let target = usize::from(u16::from_be_bytes([len & 0x3f, *packet.get(pos + 1)?]));
            if !jumped {
                *at = pos + 2;
                jumped = true;
            }
            // Only backwards: every jump makes progress towards the start.
            if target >= pos {
                return None;
            }
            pos = target;
            continue;
        }
        if len > 63 {
            return None;
        }
        pos += 1;
        if len == 0 {
            break;
        }
        let label = packet.get(pos..pos + usize::from(len))?;
        pos += usize::from(len);
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(label.iter().map(|b| char::from(b.to_ascii_lowercase())));
        if name.len() > MAX_NAME {
            return None;
        }
    }
    if !jumped {
        *at = pos;
    }
    Some(name)
}

/// A recursive query for `name` of type `qtype` (class IN), with an EDNS
/// record; `None` for a name that is not one.
#[must_use]
pub(crate) fn question(id: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut p = id.to_be_bytes().to_vec();
    p.extend([0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    for l in name.trim_end_matches('.').split('.') {
        let len = u8::try_from(l.len())
            .ok()
            .filter(|n| (1..=63).contains(n))?;
        p.push(len);
        p.extend(l.as_bytes());
    }
    p.push(0);
    p.extend(qtype.to_be_bytes());
    p.extend([0, 1]);
    p.extend([0, 0, 41, 4, 0xd0, 0, 0, 0, 0, 0, 0]); // OPT
    Some(p)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A query for `name` of type `qtype`, with an EDNS record as
    /// `systemd-resolved` sends one.
    pub(crate) fn ask(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        super::question(id, name, qtype).unwrap()
    }

    /// A response to `query` with a CNAME to `alias` then these addresses,
    /// names compressed as real servers do.
    pub(crate) fn respond(query: &[u8], ips: &[IpAddr]) -> Vec<u8> {
        let q = super::query(query).unwrap();
        let mut p = query[..q.end].to_vec();
        p[2] = 0x81;
        p[3] = 0x80;
        let count = u16::try_from(ips.len() + 1).unwrap();
        p[6..8].copy_from_slice(&count.to_be_bytes());
        p[8..12].copy_from_slice(&[0, 0, 0, 0]);
        // CNAME: owner -> question name (pointer 12), data "edge" + pointer 12.
        let cname_at = p.len() + 12;
        p.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 7]);
        p.extend([4, b'e', b'd', b'g', b'e', 0xc0, 12]);
        let edge = u8::try_from(cname_at).unwrap();
        for ip in ips {
            p.extend([0xc0, edge]);
            match ip {
                IpAddr::V4(v4) => {
                    p.extend([0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                    p.extend(v4.octets());
                }
                IpAddr::V6(v6) => {
                    p.extend([0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
                    p.extend(v6.octets());
                }
            }
        }
        p
    }

    #[test]
    fn a_query_is_read() {
        let p = ask(0x1234, "API.GitHub.com", 1);
        let q = query(&p).unwrap();
        assert_eq!(q.id, 0x1234);
        assert_eq!(q.name, "api.github.com");
        assert_eq!(q.qtype, 1);
    }

    #[test]
    fn what_is_dropped_and_what_is_refused() {
        assert_eq!(query(&[0; 5]), Err(Bad::Short));
        let mut p = ask(1, "a.com", 1);
        p[2] |= 0x80;
        assert_eq!(query(&p), Err(Bad::NotQuery));
        let mut p = ask(1, "a.com", 1);
        p[2] |= 0x20; // opcode 4, NOTIFY
        assert_eq!(query(&p), Err(Bad::NotQuery));
        let mut p = ask(1, "a.com", 1);
        p[5] = 2;
        assert_eq!(query(&p), Err(Bad::Refuse));
        // A pointer in a query.
        let mut p = ask(1, "a.com", 1);
        p[12] = 0xc0;
        assert_eq!(query(&p), Err(Bad::Refuse));
        // A label with a byte a name cannot have.
        assert_eq!(query(&ask(1, "a b.com", 1)), Err(Bad::Refuse));
        // The root.
        let mut p = 1u16.to_be_bytes().to_vec();
        p.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1]);
        assert_eq!(query(&p), Err(Bad::Refuse));
        // Cut off in the question.
        let p = ask(1, "a.com", 1);
        assert_eq!(query(&p[..15]), Err(Bad::Short));
    }

    #[test]
    fn a_long_name_is_refused() {
        let label = "a".repeat(63);
        let name = [label.as_str(); 4].join(".");
        assert_eq!(query(&ask(1, &name, 1)), Err(Bad::Refuse));
        let ok = [label.as_str(); 3].join(".");
        assert!(query(&ask(1, &ok, 1)).is_ok());
    }

    #[test]
    fn a_refusal_keeps_the_id_and_question() {
        let p = ask(77, "webhook.site", 16);
        let q = query(&p).unwrap();
        let r = refused(&p, &q);
        assert_eq!(&r[..2], &77u16.to_be_bytes());
        assert_eq!(r[2] & 0x80, 0x80);
        assert_eq!(r[2] & 0x01, 0x01, "RD kept");
        assert_eq!(r[3] & 0x0f, 5);
        assert_eq!(&r[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&r[12..], &p[12..q.end]);
        let bare = refused_bare(&p[..12]).unwrap();
        assert_eq!(bare[3] & 0x0f, 5);
        assert!(refused_bare(&p[..11]).is_none());
        assert_eq!(servfail(&p, &q)[3] & 0x0f, 2);
    }

    #[test]
    fn answers_through_a_cname() {
        let p = ask(9, "api.github.com", 1);
        let q = query(&p).unwrap();
        let ips: Vec<IpAddr> = vec![
            "140.82.121.6".parse().unwrap(),
            "2606:50c0:8000::154".parse().unwrap(),
        ];
        let a = answers(&respond(&p, &ips), &q).unwrap();
        assert_eq!(a.rcode, 0);
        assert_eq!(a.ips, ips);
    }

    #[test]
    fn a_response_that_is_not_ours_is_rejected() {
        let p = ask(9, "api.github.com", 1);
        let q = query(&p).unwrap();
        let ip = ["1.2.3.4".parse().unwrap()];
        let mut r = respond(&p, &ip);
        r[1] ^= 1;
        assert!(answers(&r, &q).is_none(), "wrong id");
        let other = query(&ask(9, "evil.com", 1)).unwrap();
        assert!(answers(&respond(&p, &ip), &other).is_none(), "wrong name");
        let r = respond(&p, &ip);
        for n in 0..r.len() {
            assert!(answers(&r[..n], &q).is_none(), "cut at {n}");
        }
    }

    #[test]
    fn a_pointer_loop_ends() {
        let p = ask(9, "a.com", 1);
        let q = query(&p).unwrap();
        let mut r = p[..q.end].to_vec();
        r[2] = 0x81;
        r[7] = 1;
        let here = u8::try_from(r.len()).unwrap();
        r.extend([0xc0, here]); // points at itself
        r.extend([0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert!(answers(&r, &q).is_none());
    }

    #[test]
    fn an_a_record_of_the_wrong_size_is_rejected() {
        let p = ask(9, "a.com", 1);
        let q = query(&p).unwrap();
        let mut r = p[..q.end].to_vec();
        r[2] = 0x81;
        r[7] = 1;
        r.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 3, 1, 2, 3]);
        assert!(answers(&r, &q).is_none());
    }
}
