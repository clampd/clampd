//! `clampd proxy` end to end (doc 16 §9): the real engine and baseline
//! decide each connection by its TLS server name and IP; allowed ones are
//! tunnelled unchanged, refused ones reset before the upstream sees them,
//! and both are recorded as `connection` evidence. With `--dns`, names are
//! decided too, and a connection must go to an IP the resolver gave.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::Value;

/// A ClientHello naming `name` (enough for the proxy; not a real handshake).
fn hello(name: &[u8]) -> Vec<u8> {
    fn len16(n: usize) -> [u8; 2] {
        u16::try_from(n).unwrap().to_be_bytes()
    }
    let mut entry = vec![0];
    entry.extend(len16(name.len()));
    entry.extend(name);
    let mut data = len16(entry.len()).to_vec();
    data.extend(entry);
    let mut ext = vec![0, 0];
    ext.extend(len16(data.len()));
    ext.extend(data);
    let mut body = vec![3, 3];
    body.extend([7u8; 32]);
    body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
    body.extend(len16(ext.len()));
    body.extend(ext);
    let mut hs = vec![1];
    hs.extend(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
    hs.extend(body);
    let mut rec = vec![22, 3, 1];
    rec.extend(len16(hs.len()));
    rec.extend(hs);
    rec
}

/// An upstream that echoes; how many connections it accepted.
fn echo() -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let n = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&n);
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            count.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(k) = s.read(&mut buf) {
                    if k == 0 || s.write_all(&buf[..k]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, n)
}

struct Proxy(Child, SocketAddr, Option<SocketAddr>);

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(home: &Path, to: SocketAddr) -> Proxy {
    start_with(home, to, &[])
}

/// The address after `marker` in a line, up to a space or a comma.
fn addr_after(line: &str, marker: &str) -> Option<SocketAddr> {
    line.split(marker)
        .nth(1)?
        .split([',', ' '])
        .next()?
        .trim()
        .parse()
        .ok()
}

fn start_with(home: &Path, to: SocketAddr, extra: &[String]) -> Proxy {
    let mut child = Command::new(env!("CARGO_BIN_EXE_clampd"))
        .args(["proxy", "--listen", "127.0.0.1:0", "--to"])
        .arg(to.to_string())
        .args(extra)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("clampd proxy runs");
    let err = child.stderr.take().unwrap();
    // Owned at once, so a failure below still stops the process.
    let mut proxy = Proxy(child, SocketAddr::from(([0, 0, 0, 0], 0)), None);
    let mut err = BufReader::new(err);
    loop {
        let mut line = String::new();
        assert!(err.read_line(&mut line).unwrap() > 0, "the proxy stopped");
        if let Some(a) = addr_after(&line, "resolving on ") {
            proxy.2 = Some(a);
        }
        if let Some(a) = addr_after(&line, "listening on ") {
            proxy.1 = a;
            return proxy;
        }
    }
}

fn records(home: &Path) -> Vec<Value> {
    let Ok(d) = std::fs::read_dir(home.join(".clampd/evidence")) else {
        return Vec::new();
    };
    d.filter_map(|e| std::fs::read_to_string(e.ok()?.path()).ok())
        .flat_map(|t| {
            t.lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .collect::<Vec<_>>()
        })
        .filter(|r| r["kind"] == "connection")
        .collect()
}

/// A record shows up once the proxy has written it.
fn wait_for(home: &Path, n: usize) -> Vec<Value> {
    for _ in 0..100 {
        let r = records(home);
        if r.len() >= n {
            return r;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    records(home)
}

#[test]
fn the_proxy_tunnels_an_allowed_connection_and_resets_a_refused_one() {
    let home = tempfile::tempdir().unwrap();
    let (up, accepted) = echo();
    let proxy = start(home.path(), up);
    let t = Some(Duration::from_secs(10));

    // Allowed: the GitHub API. The bytes come back unchanged.
    let mut c = TcpStream::connect(proxy.1).unwrap();
    c.set_read_timeout(t).unwrap();
    let mut msg = hello(b"api.github.com");
    msg.extend(b" then application data");
    c.write_all(&msg).unwrap();
    let mut back = vec![0u8; msg.len()];
    c.read_exact(&mut back).unwrap();
    assert_eq!(back, msg);
    drop(c);
    let recs = wait_for(home.path(), 1);
    let closed = recs
        .iter()
        .find(|r| r["meta"]["event"] == "closed")
        .expect("closed record");
    assert_eq!(closed["meta"]["client"], "proxy");
    assert_eq!(closed["meta"]["name"], "api.github.com");
    assert_eq!(closed["meta"]["bytes_out"], msg.len());
    assert_eq!(closed["meta"]["bytes_in"], msg.len());
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    // Refused: a request bin (held on a laptop; a tunnel has nobody to ask).
    let mut c = TcpStream::connect(proxy.1).unwrap();
    c.set_read_timeout(t).unwrap();
    c.write_all(&hello(b"abc123.webhook.site")).unwrap();
    let mut buf = [0u8; 16];
    let r = c.read(&mut buf);
    assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "never reached the upstream"
    );

    // The refusal is a decision, recorded as one.
    let decisions = std::fs::read_dir(home.path().join(".clampd/evidence"))
        .unwrap()
        .filter_map(|e| std::fs::read_to_string(e.ok()?.path()).ok())
        .collect::<String>();
    assert!(
        decisions.contains("clampd.net.exfil_service"),
        "the refusal names its rule"
    );
}

/// A DNS query for `name`, type `qtype`.
fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut p = id.to_be_bytes().to_vec();
    p.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for l in name.split('.') {
        p.push(u8::try_from(l.len()).unwrap());
        p.extend(l.as_bytes());
    }
    p.extend([0]);
    p.extend(qtype.to_be_bytes());
    p.extend([0, 1]);
    p
}

/// An upstream resolver that answers every query with one A record,
/// 127.0.0.1; how many queries reached it.
fn upstream_dns() -> (SocketAddr, Arc<AtomicUsize>) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = s.local_addr().unwrap();
    let n = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&n);
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((k, from)) = s.recv_from(&mut buf) {
            count.fetch_add(1, Ordering::SeqCst);
            let mut r = buf[..k].to_vec();
            r[2] |= 0x80;
            r[3] = 0x80;
            r[7] = 1;
            r.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            let _ = s.send_to(&r, from);
        }
    });
    (addr, n)
}

fn ask(at: SocketAddr, packet: &[u8]) -> Vec<u8> {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.send_to(packet, at).unwrap();
    let mut buf = [0u8; 1500];
    let k = s.recv(&mut buf).unwrap();
    buf[..k].to_vec()
}

fn evidence(home: &Path) -> String {
    std::fs::read_dir(home.join(".clampd/evidence"))
        .unwrap()
        .filter_map(|e| std::fs::read_to_string(e.ok()?.path()).ok())
        .collect()
}

#[test]
fn the_resolver_decides_names_and_the_proxy_checks_ips_against_it() {
    let home = tempfile::tempdir().unwrap();
    let (up, accepted) = echo();
    let (dns_up, asked) = upstream_dns();
    let proxy = start_with(
        home.path(),
        up,
        &[
            "--dns".into(),
            "127.0.0.1:0".into(),
            "--upstream".into(),
            dns_up.to_string(),
        ],
    );
    let dns = proxy.2.expect("the resolver's address");
    let t = Some(Duration::from_secs(10));

    // An allowed name is forwarded and answered.
    let r = ask(dns, &query(1, "api.github.com", 1));
    assert_eq!(r[3] & 0x0f, 0, "NOERROR");
    assert_eq!(&r[r.len() - 4..], &[127, 0, 0, 1]);
    assert_eq!(asked.load(Ordering::SeqCst), 1);

    // Data in a name is refused before it leaves.
    let tunnel = "6d79207365637265742069732068756e74657232aa.t.example";
    let r = ask(dns, &query(2, tunnel, 16));
    assert_eq!(r[3] & 0x0f, 5, "REFUSED");
    assert_eq!(asked.load(Ordering::SeqCst), 1, "never forwarded");

    // A connection to the IP the resolver gave for its name goes through.
    let mut c = TcpStream::connect(proxy.1).unwrap();
    c.set_read_timeout(t).unwrap();
    let msg = hello(b"api.github.com");
    c.write_all(&msg).unwrap();
    let mut back = vec![0u8; msg.len()];
    c.read_exact(&mut back).unwrap();
    assert_eq!(back, msg);
    drop(c);

    // A name never resolved here (`curl --resolve`, DNS over HTTPS): reset.
    let mut c = TcpStream::connect(proxy.1).unwrap();
    c.set_read_timeout(t).unwrap();
    c.write_all(&hello(b"pinned.example.org")).unwrap();
    let mut buf = [0u8; 16];
    let r = c.read(&mut buf);
    assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    let ev = evidence(home.path());
    assert!(ev.contains("clampd.net.dns_tunnel"), "the tunnel's rule");
    assert!(
        ev.contains("clampd.net.sni_mismatch"),
        "the pinned IP's rule"
    );
}
