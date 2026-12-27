//! `clampd proxy` end to end (doc 16 §9): the real engine and baseline
//! decide each connection by its TLS server name and IP; allowed ones are
//! tunnelled unchanged, refused ones reset before the upstream sees them,
//! and both are recorded as `connection` evidence.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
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

struct Proxy(Child, SocketAddr);

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(home: &Path, to: SocketAddr) -> Proxy {
    let mut child = Command::new(env!("CARGO_BIN_EXE_clampd"))
        .args(["proxy", "--listen", "127.0.0.1:0", "--to"])
        .arg(to.to_string())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("clampd proxy runs");
    let mut line = String::new();
    BufReader::new(child.stderr.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let addr = line
        .split("listening on ")
        .nth(1)
        .and_then(|r| r.split(',').next())
        .and_then(|a| a.parse().ok())
        .unwrap_or_else(|| panic!("no address in {line:?}"));
    Proxy(child, addr)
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
