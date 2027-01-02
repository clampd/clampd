//! The job's DNS resolver (doc 16 §10.2): every name a process looks up is
//! decided first (`ProxyResolve`, so the DNS-tunnel, metadata and
//! exfiltration rules apply to the name), a refused one gets `REFUSED`, an
//! allowed one is forwarded to the runner's own upstream, and the answer is
//! remembered so a connection that names a host can be checked against the
//! IPs this resolver gave for it.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clampd_hook::protocol::{Answer, Client, HookCall};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::dns::{self, Bad, Query};
use crate::relay::Checks;

/// The tool name the baseline maps to `net.resolve`.
pub const TOOL: &str = clampd_hook::ci::RESOLVE_TOOL;

/// Why a lookup was answered undecided: GitHub's own name in a suspended
/// job.
pub const SUSPENDED_GITHUB: &str =
    "dns: GitHub's own name, answered in a suspended job for the runner";

/// Names remembered for one job; past this, new names are not remembered
/// (and their connections fail the name check: closed, not open).
const MAX_NAMES: usize = 65_536;
/// Addresses remembered for one name.
const MAX_IPS: usize = 256;
/// The largest DNS message read (UDP from a client, either way over TCP).
const MAX_MESSAGE: usize = 65_535;

/// What this resolver answered, for the job: name → every IP it gave; and
/// the names the proxy resolves itself ([`Resolver::pin`]), each with its
/// latest answer only.
#[derive(Debug, Default)]
pub struct Resolved {
    names: Mutex<HashMap<String, HashSet<IpAddr>>>,
    pinned: Mutex<HashMap<String, HashSet<IpAddr>>>,
}

impl Resolved {
    /// Remember that `name` resolved to `ips`.
    pub fn remember(&self, name: &str, ips: &[IpAddr]) {
        if ips.is_empty() {
            return;
        }
        let Ok(mut names) = self.names.lock() else {
            return;
        };
        if !names.contains_key(name) && names.len() >= MAX_NAMES {
            return;
        }
        let set = names.entry(name.to_owned()).or_default();
        for ip in ips {
            if set.len() >= MAX_IPS {
                break;
            }
            set.insert(canonical(*ip));
        }
    }

    /// `name`'s addresses are now exactly `ips` (the proxy's own lookup):
    /// an address it no longer gives is no longer the name's. An empty
    /// answer keeps the last one.
    pub fn pin(&self, name: &str, ips: &[IpAddr]) {
        if ips.is_empty() {
            return;
        }
        if let Ok(mut pinned) = self.pinned.lock() {
            pinned.insert(
                name.to_owned(),
                ips.iter().take(MAX_IPS).map(|ip| canonical(*ip)).collect(),
            );
        }
    }

    /// Whether this resolver gave `ip` for `name`, or `name` is pinned to
    /// it. A name that is itself this IP (a ClientHello naming an address)
    /// also counts.
    #[must_use]
    pub fn gave(&self, name: &str, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        if name.parse::<IpAddr>().is_ok_and(|n| canonical(n) == ip) {
            return true;
        }
        self.gave_any(&[name], ip)
    }

    /// Whether this resolver gave `ip` for any of `names`, or one is pinned
    /// to it: is this address one of GitHub's, as this job resolved them
    /// (doc 16 §11.3).
    #[must_use]
    pub fn gave_any(&self, names: &[&str], ip: IpAddr) -> bool {
        let ip = canonical(ip);
        let has = |m: &Mutex<HashMap<String, HashSet<IpAddr>>>| {
            m.lock().is_ok_and(|n| {
                names
                    .iter()
                    .any(|name| n.get(*name).is_some_and(|s| s.contains(&ip)))
            })
        };
        has(&self.names) || has(&self.pinned)
    }

    /// Whether the job resolved `ip` for a name other than `except`: an
    /// allowed host that shares the address (a CDN's, say).
    #[must_use]
    pub fn shared(&self, ip: IpAddr, except: &[String]) -> bool {
        let ip = canonical(ip);
        self.names.lock().is_ok_and(|n| {
            n.iter().any(|(name, ips)| {
                ips.contains(&ip) && !except.iter().any(|e| e.eq_ignore_ascii_case(name))
            })
        })
    }

    /// Remember the names of a hosts file (`/etc/hosts`, read at start):
    /// the system resolves them without asking any resolver.
    pub fn seed_hosts(&self, text: &str) {
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or_default();
            let mut words = line.split_whitespace();
            let Some(ip) = words.next().and_then(|w| w.parse::<IpAddr>().ok()) else {
                continue;
            };
            for name in words {
                self.remember(&name.to_ascii_lowercase(), &[ip]);
            }
        }
    }
}

/// An IPv4 address mapped into IPv6 is the IPv4 address.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// A line in the proxy's log (stderr); never panics.
fn log(line: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "clampd proxy: {line}");
}

/// The text of a record type for the call (`A`, `TXT`, or its number).
fn type_text(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        255 => "ANY".into(),
        n => n.to_string(),
    }
}

/// The call for a lookup of `q`, in this session.
#[must_use]
pub fn to_call(q: &Query, session: &str, cwd: Option<&str>) -> HookCall {
    HookCall {
        client: Client::Proxy,
        session: session.to_owned(),
        tool_use_id: None,
        tool: TOOL.to_owned(),
        args: json!({ "url": format!("https://{}/", q.name), "type": type_text(q.qtype) }),
        cwd: cwd.map(str::to_owned),
        permission_mode: None,
        via_claude_settings: false,
        facts: Vec::new(),
    }
}

/// The resolver for one session (one CI job).
pub struct Resolver {
    session: String,
    cwd: Option<String>,
    upstream: SocketAddr,
    resolved: Arc<Resolved>,
    /// How long to wait for the upstream, each try (two tries over UDP).
    pub timeout: Duration,
    /// How long a TCP client may stay idle between queries.
    pub idle: Duration,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver")
            .field("session", &self.session)
            .field("upstream", &self.upstream)
            .finish_non_exhaustive()
    }
}

impl Resolver {
    /// A resolver for this session that forwards allowed queries to
    /// `upstream` and remembers answers in `resolved`.
    #[must_use]
    pub fn new(
        session: String,
        cwd: Option<String>,
        upstream: SocketAddr,
        resolved: Arc<Resolved>,
    ) -> Self {
        Self {
            session,
            cwd,
            upstream,
            resolved,
            timeout: Duration::from_secs(3),
            idle: Duration::from_secs(10),
        }
    }

    /// Answer queries on this UDP socket, forever.
    pub async fn serve_udp<C: Checks>(self: Arc<Self>, sock: UdpSocket, checks: Arc<C>) {
        let sock = Arc::new(sock);
        let mut buf = vec![0u8; MAX_MESSAGE];
        loop {
            // A UDP error is about one datagram (an ICMP error, a
            // truncation): the socket goes on.
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            };
            let packet = buf[..n].to_vec();
            let (me, checks, sock) = (Arc::clone(&self), Arc::clone(&checks), Arc::clone(&sock));
            tokio::spawn(async move {
                if let Some(reply) = me.answer(&packet, false, &checks).await {
                    let _ = sock.send_to(&reply, from).await;
                }
            });
        }
    }

    /// Answer queries on TCP connections to this listener.
    ///
    /// # Errors
    /// The listener's error, when it is not one that clears up.
    pub async fn serve_tcp<C: Checks>(
        self: Arc<Self>,
        listener: TcpListener,
        checks: Arc<C>,
    ) -> io::Result<()> {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let (me, checks) = (Arc::clone(&self), Arc::clone(&checks));
                    tokio::spawn(async move { me.tcp_client(stream, checks).await });
                }
                Err(e) if e.raw_os_error().is_some_and(|c| c == 24 || c == 23) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => {}
                Err(e) => return Err(e),
            }
        }
    }

    async fn tcp_client<C: Checks>(&self, mut stream: TcpStream, checks: Arc<C>) {
        loop {
            let Ok(Some(packet)) = tokio::time::timeout(self.idle, read_framed(&mut stream))
                .await
                .unwrap_or(Ok(None))
            else {
                return;
            };
            let Some(reply) = self.answer(&packet, true, &checks).await else {
                return;
            };
            if write_framed(&mut stream, &reply).await.is_err() {
                return;
            }
        }
    }

    /// The reply to one message; `None` to send nothing.
    async fn answer<C: Checks>(
        &self,
        packet: &[u8],
        tcp: bool,
        checks: &Arc<C>,
    ) -> Option<Vec<u8>> {
        let q = match dns::query(packet) {
            Ok(q) => q,
            Err(Bad::Short | Bad::NotQuery) => return None,
            Err(Bad::Refuse) => {
                checks.failed(None, "dns: a query that cannot be decided");
                return dns::refused_bare(packet);
            }
        };
        // GitHub's own names stay answered in a suspended job: the runner's
        // lookups come through the system resolver like the agent's, so
        // they cannot be told apart, and the runner must still reach GitHub
        // (S25 run 3). The agent's connections to them are still refused.
        let c = Arc::clone(checks);
        let runners = crate::runner::is_github_own(&q.name)
            && tokio::task::spawn_blocking(move || c.suspended())
                .await
                .unwrap_or(false);
        if runners {
            checks.passed(
                &crate::connect::Connection {
                    name: Some(q.name.clone()),
                    dest: self.upstream,
                },
                SUSPENDED_GITHUB,
            );
        }
        let call = to_call(&q, &self.session, self.cwd.as_deref());
        let c = Arc::clone(checks);
        let allowed = runners
            || matches!(
                tokio::task::spawn_blocking(move || c.decide(&call)).await,
                Ok(Answer::Allow)
            );
        if !allowed {
            return Some(dns::refused(packet, &q));
        }
        let started = std::time::Instant::now();
        let forwarded = self.forward(packet, &q, tcp).await;
        let ms = started.elapsed().as_millis();
        match forwarded {
            Some((reply, a)) => {
                if ms > 500 {
                    log(&format!(
                        "dns {} {}: upstream took {ms} ms",
                        q.name,
                        type_text(q.qtype)
                    ));
                }
                self.resolved.remember(&q.name, &a.ips);
                Some(reply)
            }
            None => {
                log(&format!(
                    "dns {} {}: no answer from {} in {ms} ms ({})",
                    q.name,
                    type_text(q.qtype),
                    self.upstream,
                    if tcp { "tcp" } else { "udp" }
                ));
                Some(dns::servfail(packet, &q))
            }
        }
    }

    /// Ask the upstream for `names`' addresses (A and AAAA) and pin each
    /// name to them ([`Resolved::pin`]), as the proxy's own lookups, never
    /// decided as the job's: a connection to them is then known for what it
    /// is even when the job never asked for the name (doc 16 N5). A name
    /// that does not resolve now keeps its last addresses and is tried
    /// again next time.
    pub async fn pin(&self, names: &[String]) {
        for (n, name) in names.iter().enumerate() {
            let mut ips = Vec::new();
            for qtype in [1u16, 28] {
                let id = u16::try_from(n)
                    .unwrap_or(0)
                    .wrapping_mul(2)
                    .wrapping_add(qtype)
                    ^ 0x5a5a;
                let Some(packet) = dns::question(id, name, qtype) else {
                    continue;
                };
                let Ok(q) = dns::query(&packet) else { continue };
                if let Some((_, a)) = self.forward(&packet, &q, false).await {
                    ips.extend(a.ips);
                }
            }
            self.resolved.pin(&name.to_ascii_lowercase(), &ips);
        }
    }

    /// Ask the upstream; its reply only when it answers this query.
    async fn forward(
        &self,
        packet: &[u8],
        q: &Query,
        tcp: bool,
    ) -> Option<(Vec<u8>, dns::Answers)> {
        if tcp {
            let ask = async {
                let mut s = TcpStream::connect(self.upstream).await.ok()?;
                write_framed(&mut s, packet).await.ok()?;
                read_framed(&mut s).await.ok().flatten()
            };
            let reply = tokio::time::timeout(self.timeout, ask)
                .await
                .ok()
                .flatten()?;
            let a = dns::answers(&reply, q)?;
            return Some((reply, a));
        }
        let local: SocketAddr = if self.upstream.is_ipv4() {
            "0.0.0.0:0".parse().ok()?
        } else {
            "[::]:0".parse().ok()?
        };
        let sock = UdpSocket::bind(local).await.ok()?;
        sock.connect(self.upstream).await.ok()?;
        let mut buf = vec![0u8; MAX_MESSAGE];
        for _ in 0..2 {
            sock.send(packet).await.ok()?;
            let deadline = tokio::time::Instant::now() + self.timeout;
            // Datagrams that are not the answer (a late reply, a forgery)
            // are skipped until the deadline.
            while let Ok(Ok(n)) = tokio::time::timeout_at(deadline, sock.recv(&mut buf)).await {
                if let Some(a) = dns::answers(&buf[..n], q) {
                    return Some((buf[..n].to_vec(), a));
                }
            }
        }
        None
    }
}

/// One length-prefixed DNS message over TCP; `None` at a clean end.
async fn read_framed(s: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 2];
    match s.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let mut msg = vec![0u8; usize::from(u16::from_be_bytes(len))];
    s.read_exact(&mut msg).await?;
    Ok(Some(msg))
}

async fn write_framed(s: &mut TcpStream, msg: &[u8]) -> io::Result<()> {
    let len = u16::try_from(msg.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    let mut out = len.to_be_bytes().to_vec();
    out.extend(msg);
    s.write_all(&out).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::{Closed, Connection};
    use crate::dns::tests::{ask, respond};

    #[derive(Default)]
    struct Fake {
        deny: Vec<&'static str>,
        suspended: bool,
        calls: Mutex<Vec<HookCall>>,
        passed: Mutex<Vec<String>>,
    }

    impl Checks for Fake {
        fn decide(&self, call: &HookCall) -> Answer {
            self.calls.lock().unwrap().push(call.clone());
            let url = call.args["url"].as_str().unwrap_or_default();
            if self.deny.iter().any(|d| url.contains(d)) {
                Answer::Deny("refused".into())
            } else {
                Answer::Allow
            }
        }
        fn closed(&self, _: &Connection, _: &Closed) {}
        fn failed(&self, _: Option<&Connection>, _: &str) {}
        fn suspended(&self) -> bool {
            self.suspended
        }
        fn passed(&self, conn: &Connection, _: &str) {
            self.passed.lock().unwrap().push(conn.name.clone().unwrap());
        }
    }

    /// A UDP socket and a TCP listener on the same free port. The port the
    /// system picks for UDP may be taken on TCP by another test: then
    /// another one is tried.
    async fn udp_and_tcp() -> (UdpSocket, SocketAddr, TcpListener) {
        let mut last = None;
        for _ in 0..20 {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = udp.local_addr().unwrap();
            match TcpListener::bind(addr).await {
                Ok(tcp) => return (udp, addr, tcp),
                Err(e) => last = Some(e),
            }
        }
        panic!("no port free on both UDP and TCP: {last:?}");
    }

    /// A fake upstream on UDP and TCP (same port) answering every query
    /// with 192.0.2.7; how many queries reached it.
    async fn upstream() -> (SocketAddr, Arc<Mutex<u32>>) {
        let (udp, addr, tcp) = udp_and_tcp().await;
        let seen = Arc::new(Mutex::new(0));
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let s = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let (n, from) = udp.recv_from(&mut buf).await.unwrap();
                *s.lock().unwrap() += 1;
                // A stray datagram first: the resolver must skip it.
                udp.send_to(b"junk", from).await.unwrap();
                udp.send_to(&respond(&buf[..n], &[ip]), from).await.unwrap();
            }
        });
        let s = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let (mut c, _) = tcp.accept().await.unwrap();
                *s.lock().unwrap() += 1;
                let q = read_framed(&mut c).await.unwrap().unwrap();
                write_framed(&mut c, &respond(&q, &[ip])).await.unwrap();
            }
        });
        (addr, seen)
    }

    async fn resolver(fake: Arc<Fake>) -> (SocketAddr, Arc<Resolved>, Arc<Mutex<u32>>) {
        let (up, seen) = upstream().await;
        let resolved = Arc::new(Resolved::default());
        let r = Arc::new(Resolver::new("s".into(), None, up, Arc::clone(&resolved)));
        let (udp, addr, tcp) = udp_and_tcp().await;
        tokio::spawn(Arc::clone(&r).serve_udp(udp, Arc::clone(&fake)));
        tokio::spawn(async move { r.serve_tcp(tcp, fake).await });
        (addr, resolved, seen)
    }

    async fn udp_ask(at: SocketAddr, packet: &[u8]) -> Vec<u8> {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.send_to(packet, at).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), s.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        buf.truncate(n);
        buf
    }

    /// S25 run 3: in a suspended job (every decision refuses), GitHub's own
    /// names are still answered, undecided and recorded, for the runner;
    /// any other name is refused.
    #[tokio::test]
    async fn a_suspended_job_still_resolves_githubs_own_names() {
        let fake = Arc::new(Fake {
            deny: vec![""],
            suspended: true,
            ..Fake::default()
        });
        let (at, _, seen) = resolver(Arc::clone(&fake)).await;
        let own = "results-receiver.actions.githubusercontent.com";
        let reply = udp_ask(at, &ask(5, own, 1)).await;
        assert_eq!(reply[3] & 0x0f, 0, "answered");
        let reply = udp_ask(at, &ask(6, "drop.example", 1)).await;
        assert_eq!(reply[3] & 0x0f, 5, "REFUSED");
        assert_eq!(*seen.lock().unwrap(), 1);
        assert_eq!(*fake.passed.lock().unwrap(), [own]);
        assert_eq!(
            fake.calls.lock().unwrap().len(),
            1,
            "only the other decided"
        );
    }

    #[tokio::test]
    async fn an_allowed_name_is_answered_and_remembered() {
        let fake = Arc::new(Fake::default());
        let (at, resolved, seen) = resolver(Arc::clone(&fake)).await;
        let p = ask(5, "api.github.com", 1);
        let reply = udp_ask(at, &p).await;
        let q = dns::query(&p).unwrap();
        let a = dns::answers(&reply, &q).unwrap();
        assert_eq!(a.ips, vec!["192.0.2.7".parse::<IpAddr>().unwrap()]);
        assert!(resolved.gave("api.github.com", "192.0.2.7".parse().unwrap()));
        assert!(resolved.gave("api.github.com", "::ffff:192.0.2.7".parse().unwrap()));
        assert!(!resolved.gave("api.github.com", "192.0.2.8".parse().unwrap()));
        assert!(!resolved.gave("other.com", "192.0.2.7".parse().unwrap()));
        assert_eq!(*seen.lock().unwrap(), 1);
        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls[0].tool, TOOL);
        assert_eq!(calls[0].client, Client::Proxy);
        assert_eq!(calls[0].args["url"], "https://api.github.com/");
        assert_eq!(calls[0].args["type"], "A");
    }

    #[tokio::test]
    async fn pinned_names_are_asked_upstream_and_never_decided() {
        let (up, seen) = upstream().await;
        let resolved = Arc::new(Resolved::default());
        let r = Resolver::new("s".into(), None, up, Arc::clone(&resolved));
        r.pin(&["T.Actions.example".into(), "bad..name".into()])
            .await;
        assert!(resolved.gave("t.actions.example", "192.0.2.7".parse().unwrap()));
        assert_eq!(
            *seen.lock().unwrap(),
            2,
            "A and AAAA, and nothing for a bad name"
        );
    }

    #[test]
    fn a_pinned_name_has_its_latest_addresses_only() {
        let r = Resolved::default();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        r.pin("d.example", &[ip("192.0.2.1"), ip("192.0.2.2")]);
        r.pin("d.example", &[ip("192.0.2.3")]);
        assert!(!r.gave("d.example", ip("192.0.2.1")));
        assert!(r.gave("d.example", ip("192.0.2.3")));
        r.pin("d.example", &[]);
        assert!(r.gave("d.example", ip("192.0.2.3")));
        // What the job resolved is kept apart: a host sharing the address.
        assert!(!r.shared(ip("192.0.2.3"), &["d.example".into()]));
        r.remember("cdn.example", &[ip("192.0.2.3")]);
        r.remember("d.example", &[ip("192.0.2.4")]);
        assert!(r.shared(ip("192.0.2.3"), &["d.example".into()]));
        assert!(!r.shared(ip("192.0.2.4"), &["D.example".into()]));
    }

    #[tokio::test]
    async fn a_refused_name_never_reaches_the_upstream() {
        let fake = Arc::new(Fake {
            deny: vec!["x.example"],
            ..Fake::default()
        });
        let (at, resolved, seen) = resolver(fake).await;
        let name = "6d79207365637265742069732068756e74657232aa.x.example";
        let reply = udp_ask(at, &ask(6, name, 16)).await;
        assert_eq!(&reply[..2], &6u16.to_be_bytes());
        assert_eq!(reply[3] & 0x0f, 5, "REFUSED");
        assert_eq!(*seen.lock().unwrap(), 0);
        assert!(!resolved.gave(name, "192.0.2.7".parse().unwrap()));
    }

    #[tokio::test]
    async fn an_unreadable_query_is_refused_undecided() {
        let fake = Arc::new(Fake::default());
        let (at, _, seen) = resolver(Arc::clone(&fake)).await;
        let mut p = ask(8, "a.com", 1);
        p[12] = 0xc0; // a pointer in the question
        let reply = udp_ask(at, &p).await;
        assert_eq!(reply[3] & 0x0f, 5);
        assert_eq!(*seen.lock().unwrap(), 0);
        assert!(fake.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn tcp_queries_are_decided_too() {
        let fake = Arc::new(Fake {
            deny: vec!["webhook.site"],
            ..Fake::default()
        });
        let (at, resolved, _) = resolver(fake).await;
        let mut c = TcpStream::connect(at).await.unwrap();
        write_framed(&mut c, &ask(1, "registry.npmjs.org", 28))
            .await
            .unwrap();
        let r = read_framed(&mut c).await.unwrap().unwrap();
        assert_eq!(r[3] & 0x0f, 0);
        // A second query on the same connection.
        write_framed(&mut c, &ask(2, "abc.webhook.site", 1))
            .await
            .unwrap();
        let r = read_framed(&mut c).await.unwrap().unwrap();
        assert_eq!(r[3] & 0x0f, 5);
        assert!(resolved.gave("registry.npmjs.org", "192.0.2.7".parse().unwrap()));
    }

    #[tokio::test]
    async fn no_upstream_is_a_failure_answer() {
        let resolved = Arc::new(Resolved::default());
        // Nothing listens there.
        let dead = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let mut r = Resolver::new("s".into(), None, dead, resolved);
        r.timeout = Duration::from_millis(50);
        let r = Arc::new(r);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = udp.local_addr().unwrap();
        tokio::spawn(r.serve_udp(udp, Arc::new(Fake::default())));
        let reply = udp_ask(at, &ask(3, "a.com", 1)).await;
        assert_eq!(reply[3] & 0x0f, 2, "SERVFAIL");
    }

    #[test]
    fn a_hosts_file_is_remembered() {
        let r = Resolved::default();
        r.seed_hosts("127.0.0.1 localhost\n# x\n10.1.2.3  Build.Local  b # c\nnot an ip\n");
        assert!(r.gave("build.local", "10.1.2.3".parse().unwrap()));
        assert!(r.gave("b", "10.1.2.3".parse().unwrap()));
        assert!(r.gave("localhost", "127.0.0.1".parse().unwrap()));
        assert!(
            r.gave("10.9.9.9", "10.9.9.9".parse().unwrap()),
            "a name that is the IP"
        );
    }
}
