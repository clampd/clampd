//! Accept redirected connections, decide each one, then tunnel it unchanged
//! or reset it (doc 16 §3, §9). Every failure resets: no destination, a
//! decision that errs or panics, an upstream that cannot be reached.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clampd_hook::protocol::{Answer, HookCall};
use tokio::net::{TcpListener, TcpStream};

use crate::connect::{Closed, Connection, to_call};
use crate::github;
use crate::intercept::{self, GitHub, Target};
use crate::resolver::Resolved;
use crate::runner::Runner;
use crate::sni::{Sni, server_name};

/// What the proxy needs from Clampd. The real one decides through the
/// hook's engine and writes evidence; tests use a fake.
pub trait Checks: Send + Sync + 'static {
    /// Decide one connection's call (blocking; runs on the blocking pool).
    fn decide(&self, call: &HookCall) -> Answer;
    /// An allowed connection closed.
    fn closed(&self, conn: &Connection, closed: &Closed);
    /// A connection was reset without a policy decision (no destination,
    /// an invalid server name, a decision that failed, no upstream).
    fn failed(&self, conn: Option<&Connection>, why: &str);
    /// The job is suspended now (blocking; polled by [`watch_suspension`]).
    fn suspended(&self) -> bool {
        false
    }
    /// Something was let through without a decision (the runner's own
    /// lookups in a suspended job, [`crate::resolver`]).
    fn passed(&self, conn: &Connection, why: &str) {
        let _ = (conn, why);
    }
}

/// Why open connections were reset when the job was suspended (doc 21 §10).
pub const SUSPENDED: &str = "suspended";

/// Poll `checks.suspended()` every `every` and publish changes on `tx`:
/// what [`Proxy::with_stop`] listens to. Runs until every receiver is gone.
pub async fn watch_suspension<C: Checks>(
    checks: Arc<C>,
    tx: tokio::sync::watch::Sender<bool>,
    every: Duration,
) {
    loop {
        let c = Arc::clone(&checks);
        let now = tokio::task::spawn_blocking(move || c.suspended())
            .await
            .unwrap_or(false);
        tx.send_if_modified(|was| std::mem::replace(was, now) != now);
        if tx.is_closed() {
            return;
        }
        tokio::time::sleep(every).await;
    }
}

/// Resolves once the job is suspended after the connection was allowed;
/// never without a watcher. The value seen when the connection starts is
/// ignored: its own decision, just made, is newer than the watcher's last
/// poll. After `ci finalize` lifts a suspension for the workflow's own
/// steps, the watcher still says suspended for up to a poll, and the
/// evidence upload was reset (clampd run 52356141537).
async fn stopped(stop: Option<tokio::sync::watch::Receiver<bool>>) {
    if let Some(mut rx) = stop {
        rx.mark_unchanged();
        while rx.changed().await.is_ok() {
            if *rx.borrow_and_update() {
                return;
            }
        }
    }
    std::future::pending().await
}

/// Where a redirected connection was going.
pub type Destination = dyn Fn(&TcpStream) -> io::Result<SocketAddr> + Send + Sync;

/// The fact a named connection to an IP the job resolver never gave for
/// that name carries (rule `clampd.net.sni_mismatch`).
pub const SNI_MISMATCH: &str = "net.sni_mismatch";

/// Why a connection the policy refused was reset (its decision record
/// names the rule).
pub const REFUSED: &str = "refused by the policy";

/// Names whose addresses are GitHub's, for the check on traffic the proxy
/// does not decrypt (SSH is `ssh.github.com` on 443, or github.com on 22).
const GITHUB_NAMES: [&str; 5] = [
    "github.com",
    "api.github.com",
    "uploads.github.com",
    "codeload.github.com",
    "ssh.github.com",
];

/// A connection's facts for the job's OIDC token host and dashboards (doc
/// 16 N5), as `not_intercepted` mirrors GitHub's: at the token host's
/// addresses, anything but HTTPS naming it (which is decrypted, or the
/// runner's own) is traffic the proxy cannot read. Naming a dashboard, or
/// at the named dashboard's addresses under any name, it is a connection
/// to the dashboard (`net.dashboard`, an attack), unless the address is
/// also one the job resolved for another, allowed, name: then it is
/// refused as `dashboard_address_shared`, not taken for an attack.
fn oidc_facts(
    o: &crate::oidc::Oidc,
    resolved: Option<&Resolved>,
    conn: &Connection,
    https_port: u16,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let ip = conn.dest.ip();
    let name = conn.name.as_deref();
    let gave = |host: &str| resolved.is_some_and(|r| r.gave_any(&[host], ip));
    if gave(o.host())
        && !(name.is_some_and(|n| o.is_token_host(n)) && conn.dest.port() == https_port)
    {
        out.push((crate::oidc::REQUEST.into(), "not_intercepted".into()));
    }
    if let Some(d) = name.filter(|n| o.is_dashboard_host(n)) {
        out.push((crate::oidc::DASHBOARD.into(), d.to_ascii_lowercase()));
    } else if let Some(d) = o.named_host().filter(|h| gave(h)) {
        if resolved.is_some_and(|r| r.shared(ip, o.dashboard_hosts())) {
            if out.is_empty() {
                out.push((crate::oidc::REQUEST.into(), crate::oidc::SHARED.into()));
            }
        } else {
            out.push((crate::oidc::DASHBOARD.into(), d.to_owned()));
        }
    }
    out
}

/// The ClientHello is read from at most this many bytes.
const PEEK_MAX: usize = 16 * 1024;

/// The proxy for one session (one CI job).
pub struct Proxy {
    session: String,
    cwd: Option<String>,
    dest: Box<Destination>,
    /// The job resolver's answers: a connection naming a host must go to an
    /// IP it gave for that host (doc 16 §10.2). `None`: no name check.
    resolved: Option<Arc<Resolved>>,
    /// GitHub's hosts, decrypted (doc 16 §11). `None`: tunnelled as any.
    github: Option<Arc<GitHub>>,
    /// How long to wait for the client's first bytes. A client that waits
    /// for the server to speak first is decided on its IP alone.
    pub peek_timeout: Duration,
    /// How long to wait for the upstream to accept.
    pub connect_timeout: Duration,
    /// The port decrypted hosts are reached on: HTTPS, 443 (tests use
    /// their fake upstream's).
    pub https_port: u16,
    /// Set when the job is suspended: open connections are reset.
    stop: Option<tokio::sync::watch::Receiver<bool>>,
    /// The runner's recorded processes, whose connections to GitHub are
    /// left alone. `None`: none are.
    runner: Option<Arc<Runner>>,
}

impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proxy")
            .field("session", &self.session)
            .field("peek_timeout", &self.peek_timeout)
            .finish_non_exhaustive()
    }
}

impl Proxy {
    /// A proxy for this session. `dest` finds each connection's original
    /// destination ([`crate::dest::original_destination`] on a runner).
    #[must_use]
    pub fn new(session: String, cwd: Option<String>, dest: Box<Destination>) -> Self {
        Self {
            session,
            cwd,
            dest,
            resolved: None,
            github: None,
            peek_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(10),
            https_port: 443,
            stop: None,
            runner: None,
        }
    }

    /// Leave the runner's own connections to GitHub alone (doc 16 N5).
    #[must_use]
    pub fn with_runner(mut self, runner: Runner) -> Self {
        self.runner = Some(Arc::new(runner));
        self
    }

    /// Reset open connections when `stop` turns true (a suspension, doc 21
    /// §10); new ones are refused by their decision anyway.
    #[must_use]
    pub fn with_stop(mut self, stop: tokio::sync::watch::Receiver<bool>) -> Self {
        self.stop = Some(stop);
        self
    }

    /// Check each named connection against the job resolver's answers.
    #[must_use]
    pub fn with_resolved(mut self, resolved: Arc<Resolved>) -> Self {
        self.resolved = Some(resolved);
        self
    }

    /// Decrypt GitHub's hosts and decide each request (doc 16 §11).
    #[must_use]
    pub fn with_github(mut self, github: Arc<GitHub>) -> Self {
        self.github = Some(github);
        self
    }

    /// Serve connections until the listener fails for good.
    ///
    /// # Errors
    /// Never returns `Ok`; returns the listener's error only when it is
    /// not one that clears up (out of file descriptors clears up).
    pub async fn serve<C: Checks>(
        self: Arc<Self>,
        listener: TcpListener,
        checks: Arc<C>,
    ) -> io::Result<()> {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let (me, checks) = (Arc::clone(&self), Arc::clone(&checks));
                    tokio::spawn(async move { me.handle(stream, checks).await });
                }
                // Too many open connections: wait, then accept again.
                Err(e) if e.raw_os_error().is_some_and(|c| c == 24 || c == 23) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => {}
                Err(e) => return Err(e),
            }
        }
    }

    async fn handle<C: Checks>(&self, stream: TcpStream, checks: Arc<C>) {
        let started = Instant::now();
        let dest = match (self.dest)(&stream) {
            Ok(d) => d,
            Err(e) => {
                checks.failed(None, &format!("no original destination: {e}"));
                return reset(stream);
            }
        };
        let (name, silent) = match self.first_bytes(&stream, dest, &*checks).await {
            Some(First::Named(n)) => (Some(n), false),
            Some(First::Other) => (None, false),
            Some(First::Silent) => (None, true),
            None => return reset(stream),
        };
        let conn = Connection { name, dest };
        // The runner's own connection to GitHub: as it is, whatever the
        // job's state, recorded.
        if self.runners(&conn, &stream).await {
            return self
                .tunnel(stream, conn, checks, false, started, true)
                .await;
        }
        if !self.allowed(&conn, &checks).await {
            checks.failed(Some(&conn), REFUSED);
            return reset(stream);
        }
        // GitHub's hosts over HTTPS, and the job's OIDC token host unless
        // the runner itself opened the connection: decrypted, each request
        // decided.
        if let (Some(gh), Some(host)) = (&self.github, &conn.name)
            && self.decrypts(gh, host, dest)
        {
            let target = Target {
                host: host.to_ascii_lowercase(),
                dest,
                session: self.session.clone(),
                cwd: self.cwd.clone(),
            };
            let started = Instant::now();
            let served = tokio::select! {
                r = intercept::serve(Arc::clone(gh), stream, target, Arc::clone(&checks)) => r,
                () = stopped(self.stop.clone()) => Err(SUSPENDED.to_owned()),
            };
            if let Err(e) = served {
                checks.failed(Some(&conn), &e);
                return;
            }
            let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            checks.closed(
                &conn,
                &Closed {
                    bytes_out: 0,
                    bytes_in: 0,
                    ms,
                    runner: false,
                },
            );
            return;
        }
        self.tunnel(stream, conn, checks, silent, started, false)
            .await;
    }

    /// Relay `stream` to its destination unchanged until either side
    /// closes. `runner`: the runner's own ([`Self::runners`]), never reset
    /// by a suspension.
    async fn tunnel<C: Checks>(
        &self,
        stream: TcpStream,
        mut conn: Connection,
        checks: Arc<C>,
        silent: bool,
        started: Instant,
        runner: bool,
    ) {
        let dest = conn.dest;
        let stop = if runner { None } else { self.stop.clone() };
        let upstream =
            match tokio::time::timeout(self.connect_timeout, TcpStream::connect(dest)).await {
                Ok(Ok(u)) => u,
                Ok(Err(e)) => {
                    checks.failed(Some(&conn), &format!("upstream: {e}"));
                    return reset(stream);
                }
                Err(_) => {
                    checks.failed(Some(&conn), "upstream: timed out");
                    return reset(stream);
                }
            };
        // Decided on the IP alone because the client said nothing: a server
        // that speaks first (SSH, SMTP) is tunnelled as it is; a client that
        // speaks first after all is decided again on what it sends, before
        // any byte goes through, so waiting never dodges a rule on its name.
        if silent {
            tokio::select! {
                biased;
                r = upstream.readable() => {
                    if r.is_err() {
                        return reset(stream);
                    }
                }
                r = stream.readable() => {
                    if r.is_err() {
                        return reset(stream);
                    }
                    match self.first_bytes(&stream, dest, &*checks).await {
                        Some(First::Named(n)) => {
                            conn.name = Some(n);
                            if !self.allowed(&conn, &checks).await {
                                checks.failed(Some(&conn), REFUSED);
                                return reset(stream);
                            }
                        }
                        Some(First::Other | First::Silent) => {}
                        None => return reset(stream),
                    }
                }
            }
        }
        let (mut a, mut b) = (stream, upstream);
        let copied = tokio::select! {
            r = tokio::io::copy_bidirectional(&mut a, &mut b) => Some(r.unwrap_or((0, 0))),
            () = stopped(stop) => None,
        };
        let Some((bytes_out, bytes_in)) = copied else {
            checks.failed(Some(&conn), SUSPENDED);
            reset(b);
            return reset(a);
        };
        let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        checks.closed(
            &conn,
            &Closed {
                bytes_out,
                bytes_in,
                ms,
                runner,
            },
        );
    }

    /// Whether a connection named `host` is decrypted: GitHub's hosts and
    /// the OIDC token host, on [`Proxy::https_port`]. The runner's own
    /// connections never get here ([`Self::runners`]).
    fn decrypts(&self, gh: &GitHub, host: &str, dest: SocketAddr) -> bool {
        dest.port() == self.https_port
            && (github::is_github(host) || gh.oidc().is_some_and(|o| o.is_token_host(host)))
    }

    /// Whether the runner's recorded `Runner.Worker` or `Runner.Listener`
    /// holds the socket of a connection named for one of GitHub's own hosts
    /// or the job's token host (doc 16 N5; S24 condition 2, S25 run 3).
    /// Anything that cannot be read is not the runner's.
    async fn runners(&self, conn: &Connection, stream: &TcpStream) -> bool {
        let (Some(runner), Some(name)) = (&self.runner, &conn.name) else {
            return false;
        };
        let token_host = self
            .github
            .as_ref()
            .and_then(|g| g.oidc())
            .is_some_and(|o| o.is_token_host(name));
        if !(crate::runner::is_github_own(name) || token_host) {
            return false;
        }
        let Ok(peer) = stream.peer_addr() else {
            return false;
        };
        let (runner, dest) = (Arc::clone(runner), conn.dest);
        tokio::task::spawn_blocking(move || runner.owns(peer, dest))
            .await
            .unwrap_or(false)
    }

    /// Decide on the blocking pool; anything but an allow refuses (a hold
    /// has nobody to ask in a tunnel, doc 16 §3), and so does a failure.
    async fn allowed<C: Checks>(&self, conn: &Connection, checks: &Arc<C>) -> bool {
        let mut call = to_call(conn, &self.session, self.cwd.as_deref());
        if let (Some(r), Some(name)) = (&self.resolved, &conn.name)
            && !r.gave(name, conn.dest.ip())
        {
            // `curl --resolve`, a hard-coded IP, a resolver of its own
            // (DNS over HTTPS), domain fronting: the name says one host,
            // the IP was never given for it here.
            call.facts.push((SNI_MISMATCH.into(), "unresolved".into()));
        }
        // GitHub's addresses, but not HTTPS to one of its hosts: SSH with a
        // key the agent brought, or another name at GitHub's address. The
        // rules above would never see it (doc 16 §11.3).
        if let (Some(_), Some(r)) = (&self.github, &self.resolved) {
            let decrypted = conn
                .name
                .as_deref()
                .is_some_and(|n| github::is_github(n) && conn.dest.port() == self.https_port);
            if !decrypted && r.gave_any(&GITHUB_NAMES, conn.dest.ip()) {
                call.facts
                    .push((intercept::FACT.into(), "not_intercepted".into()));
            }
        }
        if let Some(o) = self.github.as_ref().and_then(|g| g.oidc()) {
            call.facts.extend(oidc_facts(
                o,
                self.resolved.as_deref(),
                conn,
                self.https_port,
            ));
        }
        let c = Arc::clone(checks);
        match tokio::task::spawn_blocking(move || c.decide(&call)).await {
            Ok(a) => a == Answer::Allow,
            Err(_) => {
                checks.failed(Some(conn), "the decision failed");
                false
            }
        }
    }

    /// What the client's first bytes say, from bytes still in the socket
    /// (nothing consumed). `None`: reset (recorded here).
    async fn first_bytes<C: Checks>(
        &self,
        stream: &TcpStream,
        dest: SocketAddr,
        checks: &C,
    ) -> Option<First> {
        let fail = |why: &str| {
            checks.failed(Some(&Connection { name: None, dest }), why);
            None
        };
        let deadline = tokio::time::Instant::now() + self.peek_timeout;
        let mut buf = vec![0u8; PEEK_MAX];
        loop {
            let n = match tokio::time::timeout_at(deadline, stream.peek(&mut buf)).await {
                Ok(Ok(0)) => return None, // closed before a byte: nothing to record
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return fail(&format!("reading the first bytes: {e}")),
                Err(_) => return Some(First::Silent),
            };
            match server_name(&buf[..n]) {
                Sni::Name(name) => return Some(First::Named(name)),
                Sni::Absent | Sni::NotTls => return Some(First::Other),
                Sni::Invalid => return fail("the ClientHello names an invalid server name"),
                Sni::Incomplete if n < PEEK_MAX && tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                // A hello that stalls, or is too long to read: no name to
                // decide on, and TLS is coming, so refused.
                Sni::Incomplete => return fail("an incomplete ClientHello"),
            }
        }
    }
}

/// What a client's first bytes said.
enum First {
    /// A ClientHello naming this host.
    Named(String),
    /// Another protocol, or a ClientHello without a name.
    Other,
    /// Nothing before the timeout.
    Silent,
}

/// Close with a reset, so the client sees a refusal at once.
fn reset(stream: TcpStream) {
    let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
    drop(stream);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Default)]
    struct Fake {
        deny: Vec<&'static str>,
        panic_on: Option<&'static str>,
        calls: Mutex<Vec<HookCall>>,
        closed: Mutex<Vec<(Connection, Closed)>>,
        failed: Mutex<Vec<String>>,
    }

    impl Checks for Fake {
        fn decide(&self, call: &HookCall) -> Answer {
            self.calls.lock().unwrap().push(call.clone());
            let url = call.args["url"].as_str().unwrap_or_default().to_owned();
            if self.panic_on.is_some_and(|p| url.contains(p)) {
                panic!("decision failed");
            }
            if self.deny.iter().any(|d| url.contains(d)) {
                Answer::Deny("refused".into())
            } else {
                Answer::Allow
            }
        }
        fn closed(&self, conn: &Connection, closed: &Closed) {
            self.closed.lock().unwrap().push((conn.clone(), *closed));
        }
        fn failed(&self, _: Option<&Connection>, why: &str) {
            self.failed.lock().unwrap().push(why.to_owned());
        }
    }

    /// A ClientHello for `name` (see `sni::tests`).
    fn hello(name: &[u8]) -> Vec<u8> {
        let mut entry = vec![0];
        entry.extend(u16::try_from(name.len()).unwrap().to_be_bytes());
        entry.extend(name);
        let mut data = u16::try_from(entry.len()).unwrap().to_be_bytes().to_vec();
        data.extend(entry);
        let mut ext = vec![0, 0];
        ext.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
        ext.extend(data);
        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend(u16::try_from(ext.len()).unwrap().to_be_bytes());
        body.extend(ext);
        let mut hs = vec![1];
        hs.extend(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
        hs.extend(body);
        let mut rec = vec![22, 3, 1];
        rec.extend(u16::try_from(hs.len()).unwrap().to_be_bytes());
        rec.extend(hs);
        rec
    }

    /// An upstream that echoes, a proxy in front of it; the proxy's address.
    async fn setup(fake: Arc<Fake>, peek: Duration) -> (SocketAddr, Arc<Mutex<u32>>) {
        setup_with(fake, peek, None).await
    }

    async fn setup_with(
        fake: Arc<Fake>,
        peek: Duration,
        resolved: Option<Arc<Resolved>>,
    ) -> (SocketAddr, Arc<Mutex<u32>>) {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        let accepted = Arc::new(Mutex::new(0));
        let count = Arc::clone(&accepted);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = up.accept().await {
                *count.lock().unwrap() += 1;
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let lst = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lst.local_addr().unwrap();
        let mut proxy = Proxy::new("gha:1:1".into(), None, Box::new(move |_| Ok(up_addr)));
        proxy.peek_timeout = peek;
        if let Some(r) = resolved {
            proxy = proxy.with_resolved(r);
        }
        tokio::spawn(Arc::new(proxy).serve(lst, fake));
        (addr, accepted)
    }

    async fn settle() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    /// Doc 21 §10: a suspension resets the job's open tunnels, through the
    /// watcher polling `Checks::suspended`.
    #[tokio::test]
    async fn a_suspension_resets_open_connections() {
        #[derive(Default)]
        struct Stoppable {
            inner: Fake,
            on: std::sync::atomic::AtomicBool,
        }
        impl Checks for Stoppable {
            fn decide(&self, call: &HookCall) -> Answer {
                self.inner.decide(call)
            }
            fn closed(&self, conn: &Connection, closed: &Closed) {
                self.inner.closed(conn, closed);
            }
            fn failed(&self, conn: Option<&Connection>, why: &str) {
                self.inner.failed(conn, why);
            }
            fn suspended(&self) -> bool {
                self.on.load(std::sync::atomic::Ordering::SeqCst)
            }
        }
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = up.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let checks = Arc::new(Stoppable::default());
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(watch_suspension(
            Arc::clone(&checks),
            tx,
            Duration::from_millis(20),
        ));
        let lst = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lst.local_addr().unwrap();
        let proxy =
            Proxy::new("gha:1:1".into(), None, Box::new(move |_| Ok(up_addr))).with_stop(rx);
        tokio::spawn(Arc::new(proxy).serve(lst, Arc::clone(&checks)));

        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello(b"example.com")).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = c.read(&mut buf).await.unwrap();
        assert!(n > 0, "the tunnel echoes");
        checks.on.store(true, std::sync::atomic::Ordering::SeqCst);
        let closed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match c.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
        assert!(closed.is_ok(), "the tunnel was not closed");
        settle().await;
        assert_eq!(
            checks.inner.failed.lock().unwrap().as_slice(),
            [SUSPENDED.to_owned()]
        );
        assert!(checks.inner.closed.lock().unwrap().is_empty());
    }

    /// After `ci finalize` the watcher may still say suspended for up to a
    /// poll: a connection its own decision allowed is not reset for that.
    #[tokio::test]
    async fn a_stale_suspension_does_not_reset_a_new_connection() {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = up.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let fake = Arc::new(Fake::default());
        let (tx, rx) = tokio::sync::watch::channel(true);
        let lst = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lst.local_addr().unwrap();
        let proxy =
            Proxy::new("gha:1:1".into(), None, Box::new(move |_| Ok(up_addr))).with_stop(rx);
        tokio::spawn(Arc::new(proxy).serve(lst, Arc::clone(&fake)));
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello(b"example.com")).await.unwrap();
        let mut buf = vec![0u8; 4096];
        assert!(c.read(&mut buf).await.unwrap() > 0, "the tunnel echoes");
        tx.send(false).unwrap();
        settle().await;
        c.write_all(b"still here").await.unwrap();
        assert!(c.read(&mut buf).await.unwrap() > 0, "not reset");
        assert!(fake.failed.lock().unwrap().is_empty());
        // A suspension after it started still resets it.
        tx.send(true).unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match c.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
        assert!(closed.is_ok());
    }

    #[tokio::test]
    async fn a_name_the_resolver_never_gave_for_this_ip_is_flagged() {
        let fake = Arc::new(Fake::default());
        let resolved = Arc::new(Resolved::default());
        resolved.remember("api.github.com", &["127.0.0.1".parse().unwrap()]);
        resolved.remember("evil.example", &["192.0.2.9".parse().unwrap()]);
        let (addr, _) = setup_with(Arc::clone(&fake), Duration::from_secs(2), Some(resolved)).await;
        for name in ["api.github.com", "evil.example", "never.example"] {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(&hello(name.as_bytes())).await.unwrap();
            let mut b = [0u8; 1];
            let _ = c.read(&mut b).await;
        }
        settle().await;
        let calls = fake.calls.lock().unwrap();
        let flagged: Vec<bool> = calls
            .iter()
            .map(|c| {
                c.facts
                    .contains(&(SNI_MISMATCH.into(), "unresolved".into()))
            })
            .collect();
        // Resolved to this IP; resolved, but elsewhere (fronting); never.
        assert_eq!(flagged, [false, true, true]);
    }

    #[tokio::test]
    async fn traffic_to_githubs_addresses_the_proxy_cannot_read_is_flagged() {
        use crate::ca::JobCa;
        use crate::github::{Job, Secrets};
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        tokio::spawn(async move { while up.accept().await.is_ok() {} });
        let resolved = Arc::new(Resolved::default());
        // GitHub's address, as this job resolved it; another host elsewhere.
        resolved.remember("github.com", &[up_addr.ip()]);
        resolved.remember("evil.example", &[up_addr.ip()]);
        let gh = GitHub::new(
            JobCa::new(1_798_400_000, "o/r#1.1").unwrap(),
            "real".into(),
            "placeholder".into(),
            Job::default(),
            Secrets::new([]),
            None,
        )
        .unwrap();
        let fake = Arc::new(Fake::default());
        let lst = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lst.local_addr().unwrap();
        let mut proxy = Proxy::new("gha:1:1".into(), None, Box::new(move |_| Ok(up_addr)))
            .with_resolved(resolved)
            .with_github(Arc::new(gh));
        proxy.peek_timeout = Duration::from_millis(200);
        tokio::spawn(Arc::new(proxy).serve(lst, Arc::clone(&fake)));
        // Not port 443, so not decrypted: github.com's name, another name at
        // its address, and a client that says nothing first (SSH).
        for first in [Some(&b"github.com"[..]), Some(b"evil.example"), None] {
            let mut c = TcpStream::connect(addr).await.unwrap();
            if let Some(name) = first {
                c.write_all(&hello(name)).await.unwrap();
            }
            let mut b = [0u8; 1];
            let _ = tokio::time::timeout(Duration::from_millis(500), c.read(&mut b)).await;
        }
        settle().await;
        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls.len(), 3);
        for c in calls.iter() {
            assert!(
                c.facts
                    .contains(&(intercept::FACT.into(), "not_intercepted".into())),
                "{:?}",
                c.args
            );
        }
    }

    /// Doc 16 N5 (S24 condition 2, S25 run 3): a connection to GitHub the
    /// runner's recorded process holds is tunnelled as it came, never
    /// decided, decrypted or reset by a suspension, and still recorded; a
    /// reused pid is not the runner. `/proc` is a fake made for the client's
    /// real socket.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_runners_own_connection_to_github_is_left_alone() {
        use crate::ca::JobCa;
        use crate::github::{Job, Secrets};
        use crate::oidc::Oidc;
        use clampd_hook::procs::Proc;
        const HOST: &str = "run-actions-9-azure-test.actions.githubusercontent.com";
        fn hex(a: SocketAddr) -> String {
            let SocketAddr::V4(v4) = a else {
                unreachable!()
            };
            format!(
                "{:08X}:{:04X}",
                u32::from_ne_bytes(v4.ip().octets()),
                v4.port()
            )
        }
        for (start, runners) in [(5555_u64, true), (6000, false)] {
            // Every decision refuses, as in a suspended job.
            let fake = Arc::new(Fake {
                deny: vec![""],
                ..Fake::default()
            });
            let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up_addr = up.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = up.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = s.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            let _ = s.write_all(&buf[..n]).await;
                        }
                    });
                }
            });
            let root = tempfile::tempdir().unwrap();
            let gh = GitHub::new(
                JobCa::with_hosts(1_798_400_000, "o/r#1.1", &[HOST.to_owned()]).unwrap(),
                "real".into(),
                "placeholder".into(),
                Job::default(),
                Secrets::new([]),
                None,
            )
            .unwrap()
            .with_oidc(Oidc::new(HOST, &[], None));
            let runner = Runner::new(vec![Proc {
                pid: 900,
                start: 5555,
            }])
            .with_proc_root(root.path().to_path_buf());
            let (tx, rx) = tokio::sync::watch::channel(false);
            let lst = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = lst.local_addr().unwrap();
            let mut proxy = Proxy::new("gha:1:1".into(), None, Box::new(move |_| Ok(up_addr)))
                .with_github(Arc::new(gh))
                .with_runner(runner)
                .with_stop(rx);
            // The fake upstream's port stands in for 443.
            proxy.https_port = up_addr.port();
            proxy.peek_timeout = Duration::from_secs(2);
            tokio::spawn(Arc::new(proxy).serve(lst, Arc::clone(&fake)));
            let mut c = TcpStream::connect(addr).await.unwrap();
            // The client's socket, held by pid 900 (started at `start`).
            let me = c.local_addr().unwrap();
            std::fs::create_dir_all(root.path().join("net")).unwrap();
            std::fs::write(
                root.path().join("net/tcp"),
                format!(
                    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   1: {} {} 01 00000000:00000000 00:00000000 00000000  1001        0 77 1 0 20 4 30 10 -1\n",
                    hex(me),
                    hex(up_addr)
                ),
            )
            .unwrap();
            let p = root.path().join("900");
            std::fs::create_dir_all(p.join("fd")).unwrap();
            std::fs::write(
                p.join("stat"),
                format!(
                    "900 (Runner.Worker) S 1 900 900 0 -1 0 0 0 0 0 0 0 0 0 20 0 9 0 {start} 100 10"
                ),
            )
            .unwrap();
            std::os::unix::fs::symlink("socket:[77]", p.join("fd/7")).unwrap();
            let msg = hello(HOST.as_bytes());
            c.write_all(&msg).await.unwrap();
            let mut back = vec![0u8; msg.len()];
            let r = tokio::time::timeout(Duration::from_secs(2), c.read_exact(&mut back)).await;
            if runners {
                // Tunnelled untouched, never decided, refused or decrypted.
                assert!(matches!(r, Ok(Ok(_))), "{r:?}");
                assert_eq!(back, msg, "the hello went through untouched");
                // A suspension does not reset it.
                tx.send(true).unwrap();
                settle().await;
                c.write_all(b"more").await.unwrap();
                let mut more = [0u8; 4];
                let r = tokio::time::timeout(Duration::from_secs(2), c.read_exact(&mut more)).await;
                assert!(matches!(r, Ok(Ok(_))), "{r:?}");
                drop(c);
                settle().await;
                assert!(fake.calls.lock().unwrap().is_empty());
                let closed = fake.closed.lock().unwrap();
                assert_eq!(closed.len(), 1, "still recorded");
                assert!(closed[0].1.runner);
            } else {
                // A reused pid is not the runner: decided, and refused.
                settle().await;
                assert_eq!(fake.calls.lock().unwrap().len(), 1);
                assert!(!matches!(r, Ok(Ok(_))), "{r:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_connection_to_a_dashboard_carries_the_fact() {
        use crate::ca::JobCa;
        use crate::github::{Job, Secrets};
        use crate::oidc::Oidc;
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        tokio::spawn(async move { while up.accept().await.is_ok() {} });
        let gh = GitHub::new(
            JobCa::new(1_798_400_000, "o/r#1.1").unwrap(),
            "real".into(),
            "placeholder".into(),
            Job::default(),
            Secrets::new([]),
            None,
        )
        .unwrap()
        .with_oidc(Oidc::new(
            "t.actions.githubusercontent.com",
            &["https://clampd.acme.example/api".into()],
            Some("https://clampd.acme.example/api"),
        ));
        let fake = Arc::new(Fake::default());
        let lst = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lst.local_addr().unwrap();
        let proxy = Proxy::new("gha:1:1".into(), None, Box::new(move |_| Ok(up_addr)))
            .with_github(Arc::new(gh));
        tokio::spawn(Arc::new(proxy).serve(lst, Arc::clone(&fake)));
        for name in [&b"Clampd.Acme.example"[..], b"example.com"] {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(&hello(name)).await.unwrap();
            let mut b = [0u8; 1];
            let _ = tokio::time::timeout(Duration::from_millis(300), c.read(&mut b)).await;
        }
        settle().await;
        let calls = fake.calls.lock().unwrap();
        let dash = |c: &HookCall| c.facts.iter().any(|(k, _)| k == crate::oidc::DASHBOARD);
        assert!(
            calls[0]
                .facts
                .contains(&(crate::oidc::DASHBOARD.into(), "clampd.acme.example".into()))
        );
        assert!(!dash(&calls[1]));
    }

    #[test]
    fn the_token_hosts_and_dashboards_addresses_are_kept_to_their_names() {
        use crate::oidc::{DASHBOARD, Oidc, REQUEST, SHARED};
        let o = Oidc::new(
            "t.actions.githubusercontent.com",
            &[
                "https://api.clampd.dev".into(),
                "https://clampd.acme.example".into(),
            ],
            Some("https://clampd.acme.example"),
        );
        let r = Resolved::default();
        r.pin(
            "t.actions.githubusercontent.com",
            &["192.0.2.30".parse().unwrap()],
        );
        // The job resolved the hosted dashboard, and a CDN host that shares
        // an address with the named one.
        r.remember("api.clampd.dev", &["192.0.2.40".parse().unwrap()]);
        r.pin(
            "clampd.acme.example",
            &["192.0.2.20".parse().unwrap(), "192.0.2.21".parse().unwrap()],
        );
        r.remember("cdn.example", &["192.0.2.21".parse().unwrap()]);
        let c = |name: Option<&str>, dest: &str| Connection {
            name: name.map(str::to_owned),
            dest: dest.parse().unwrap(),
        };
        let facts = |conn: Connection| oidc_facts(&o, Some(&r), &conn, 443);
        let unread = (REQUEST.to_owned(), "not_intercepted".to_owned());
        let dash = |d: &str| (DASHBOARD.to_owned(), d.to_owned());
        // The token host by name on 443: decrypted (or the runner's).
        assert!(facts(c(Some("T.actions.githubusercontent.com"), "192.0.2.30:443")).is_empty());
        // No name, another name, another port at its address; v4-mapped.
        for conn in [
            c(None, "192.0.2.30:443"),
            c(Some("alias.example"), "192.0.2.30:443"),
            c(Some("t.actions.githubusercontent.com"), "192.0.2.30:80"),
            c(None, "[::ffff:192.0.2.30]:443"),
        ] {
            assert_eq!(facts(conn), std::slice::from_ref(&unread));
        }
        // Either dashboard by name anywhere.
        assert_eq!(
            facts(c(Some("API.clampd.dev"), "198.51.100.1:443")),
            [dash("api.clampd.dev")]
        );
        assert_eq!(
            facts(c(Some("clampd.acme.example"), "198.51.100.1:443")),
            [dash("clampd.acme.example")]
        );
        // The named one by address under any name.
        assert_eq!(
            facts(c(None, "192.0.2.20:22")),
            [dash("clampd.acme.example")]
        );
        assert_eq!(
            facts(c(Some("other.example"), "192.0.2.20:443")),
            [dash("clampd.acme.example")]
        );
        // An address it shares with a host the job resolved: refused, not
        // an attack.
        assert_eq!(
            facts(c(Some("cdn.example"), "192.0.2.21:443")),
            [(REQUEST.to_owned(), SHARED.to_owned())]
        );
        // The hosted one, not named, by name only.
        assert!(facts(c(Some("cdn2.example"), "192.0.2.40:443")).is_empty());
        // Elsewhere, nothing; without the resolver, only names count.
        assert!(facts(c(Some("example.com"), "198.51.100.1:443")).is_empty());
        assert!(oidc_facts(&o, None, &c(None, "192.0.2.30:443"), 443).is_empty());
    }

    #[tokio::test]
    async fn without_github_nothing_is_flagged_as_not_intercepted() {
        let fake = Arc::new(Fake::default());
        let resolved = Arc::new(Resolved::default());
        resolved.remember("github.com", &["127.0.0.1".parse().unwrap()]);
        let (addr, _) = setup_with(Arc::clone(&fake), Duration::from_secs(2), Some(resolved)).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello(b"github.com")).await.unwrap();
        let mut b = [0u8; 1];
        let _ = c.read(&mut b).await;
        settle().await;
        assert!(
            !fake.calls.lock().unwrap()[0]
                .facts
                .iter()
                .any(|(k, _)| k == intercept::FACT)
        );
    }

    #[tokio::test]
    async fn an_allowed_connection_is_tunnelled_unchanged_and_counted() {
        let fake = Arc::new(Fake::default());
        let (addr, _) = setup(Arc::clone(&fake), Duration::from_secs(2)).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut msg = hello(b"api.github.com");
        msg.extend(b" and then some data");
        c.write_all(&msg).await.unwrap();
        let mut back = vec![0u8; msg.len()];
        c.read_exact(&mut back).await.unwrap();
        assert_eq!(back, msg, "the bytes arrive unchanged, the hello included");
        drop(c);
        settle().await;
        let calls = fake.calls.lock().unwrap();
        let url = calls[0].args["url"].as_str().unwrap();
        let ip_url = calls[0].args["ip_url"].as_str().unwrap();
        assert!(url.starts_with("https://api.github.com:"), "{url}");
        assert!(ip_url.starts_with("https://127.0.0.1:"), "{ip_url}");
        assert_eq!(
            url.rsplit(':').next(),
            ip_url.rsplit(':').next(),
            "same port"
        );
        let closed = fake.closed.lock().unwrap();
        assert_eq!(closed[0].1.bytes_out, msg.len() as u64);
        assert_eq!(closed[0].1.bytes_in, msg.len() as u64);
    }

    #[tokio::test]
    async fn a_refused_connection_is_reset_and_never_reaches_the_upstream() {
        let fake = Arc::new(Fake {
            deny: vec!["webhook.site"],
            ..Fake::default()
        });
        let (addr, accepted) = setup(Arc::clone(&fake), Duration::from_secs(2)).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello(b"abc.webhook.site")).await.unwrap();
        let mut buf = [0u8; 16];
        let r = c.read(&mut buf).await;
        assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
        settle().await;
        assert_eq!(*accepted.lock().unwrap(), 0);
        assert!(fake.closed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_client_that_waits_for_the_server_is_decided_on_its_ip() {
        let fake = Arc::new(Fake::default());
        let (addr, accepted) = setup(Arc::clone(&fake), Duration::from_millis(150)).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        settle().await;
        settle().await;
        c.write_all(b"220?").await.unwrap();
        let mut back = [0u8; 4];
        c.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"220?");
        let calls = fake.calls.lock().unwrap();
        assert!(calls[0].args.get("url").is_none());
        assert_eq!(*accepted.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn waiting_before_the_hello_does_not_dodge_its_name() {
        let fake = Arc::new(Fake {
            deny: vec!["webhook.site"],
            ..Fake::default()
        });
        let (addr, accepted) = setup(Arc::clone(&fake), Duration::from_millis(100)).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        settle().await;
        settle().await; // past the peek timeout: decided on the IP, allowed
        c.write_all(&hello(b"abc.webhook.site")).await.unwrap();
        let mut buf = [0u8; 16];
        let r = c.read(&mut buf).await;
        assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls.len(), 2, "decided again on the name");
        let url = calls[1].args["url"].as_str().unwrap();
        assert!(url.starts_with("https://abc.webhook.site:"), "{url}");
        assert!(
            fake.closed.lock().unwrap().is_empty(),
            "no byte went through"
        );
        // The upstream was connected (to see who speaks first) but got nothing.
        assert!(*accepted.lock().unwrap() <= 1);
    }

    #[tokio::test]
    async fn a_hello_that_stalls_is_reset() {
        let fake = Arc::new(Fake::default());
        let (addr, accepted) = setup(Arc::clone(&fake), Duration::from_millis(150)).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        let h = hello(b"api.github.com");
        c.write_all(&h[..20]).await.unwrap();
        let mut buf = [0u8; 16];
        let r = c.read(&mut buf).await;
        assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
        assert!(fake.calls.lock().unwrap().is_empty(), "never decided");
        assert_eq!(*accepted.lock().unwrap(), 0);
        let failed = fake.failed.lock().unwrap();
        assert!(
            failed.iter().any(|f| f.contains("incomplete")),
            "{failed:?}"
        );
    }

    #[tokio::test]
    async fn an_invalid_name_or_a_failed_decision_resets() {
        let fake = Arc::new(Fake {
            panic_on: Some("boom.example"),
            ..Fake::default()
        });
        let (addr, accepted) = setup(Arc::clone(&fake), Duration::from_secs(2)).await;
        for name in [&b"bad name.example"[..], b"boom.example"] {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(&hello(name)).await.unwrap();
            let mut buf = [0u8; 16];
            let r = c.read(&mut buf).await;
            assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
        }
        settle().await;
        assert_eq!(*accepted.lock().unwrap(), 0);
        let failed = fake.failed.lock().unwrap();
        assert!(
            failed.iter().any(|f| f.contains("invalid server name")),
            "{failed:?}"
        );
        assert!(
            failed.iter().any(|f| f.contains("decision failed")),
            "{failed:?}"
        );
    }
}
