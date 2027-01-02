//! `clampd ci init --system --network` (doc 16 §10): as root, before the
//! agent, take root away from the job's user except for Clampd's own two
//! commands, send every connection and DNS lookup of that user through the
//! proxy, and check that it holds. Linux only.
//!
//! The functions that only build or read text (the nftables rules, the
//! sudoers lines, `resolvectl`, `/proc` and `sudo -l` output) are pure and
//! tested everywhere; the steps that change the machine run on a runner.

// The steps that use most of this run on Linux only.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use clampd_hook::procs::Proc;
use serde::{Deserialize, Serialize};

/// Where the proxy listens for redirected TCP.
pub(crate) const PROXY_PORT: u16 = 15001;
/// Where the job's resolver listens (UDP and TCP).
pub(crate) const DNS_PORT: u16 = 15053;
/// The nftables table `ci init` owns.
pub(crate) const TABLE: &str = "clampd";
/// The sudoers file `ci init` writes.
pub(crate) const SUDOERS: &str = "/etc/sudoers.d/zz-clampd";
/// Groups whose members get root from `/etc/sudoers` itself, which
/// `ci init` does not edit: a job user in one is refused.
const ROOT_GROUPS: [&str; 3] = ["sudo", "admin", "wheel"];
/// Docker's sockets: root through `docker run --privileged` (S8 6).
const DOCKER_SOCKETS: [&str; 2] = ["/var/run/docker.sock", "/run/containerd/containerd.sock"];

/// The two commands the job user may still run as root (doc 16 §10.1),
/// exact, with no variable argument: a sudoers `*` also matches spaces.
pub(crate) fn sudo_commands(bin: &Path) -> [String; 2] {
    let b = bin.display();
    [format!("{b} hook claude-code"), format!("{b} ci finalize")]
}

/// The sudoers file for `user`.
pub(crate) fn sudoers(user: &str, bin: &Path) -> String {
    let mut s = String::from(
        "# Written by `clampd ci init --network` (doc 16 §10.1): root for Clampd's\n\
         # own two commands only, exactly as written.\n",
    );
    for c in sudo_commands(bin) {
        s.push_str(&format!("{user} ALL=(root) NOPASSWD: {c}\n"));
    }
    s
}

/// Whether a sudoers file has a line for `user` (not a comment): such a
/// file is moved aside, its grant replaced by [`sudoers`].
pub(crate) fn names_user(text: &str, user: &str) -> bool {
    text.lines().any(|l| {
        let l = l.trim_start();
        !l.starts_with('#')
            && l.split(|c: char| c.is_whitespace() || c == ',')
                .next()
                .is_some_and(|w| w == user)
    })
}

/// The commands `sudo -l -U <user>` lists, one per entry, without the
/// `(root) NOPASSWD:` part. Used to check that exactly Clampd's two remain.
pub(crate) fn listed_commands(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_list = false;
    for line in text.lines() {
        if line.contains("may run the following commands") {
            in_list = true;
            continue;
        }
        if !in_list || !line.starts_with(char::is_whitespace) {
            continue;
        }
        let entry = line.trim();
        // `(root) NOPASSWD: cmd, cmd` or `(ALL : ALL) ALL`.
        let rest = entry
            .strip_prefix('(')
            .and_then(|r| r.split_once(')'))
            .map_or(entry, |(_, r)| r.trim());
        let rest = rest
            .split_once(':')
            .filter(|(tag, _)| tag.chars().all(|c| c.is_ascii_uppercase() || c == '_'))
            .map_or(rest, |(_, r)| r.trim());
        out.extend(
            rest.split(", ")
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .map(str::to_owned),
        );
    }
    out
}

/// The nftables rules for the job user `uid` (doc 16 §10.4, from S8 and
/// S8c). `resolved` is `systemd-resolved`'s uid, kept from asking any
/// resolver but the job's.
///
/// - The job user's DNS (port 53, UDP and TCP, any address) goes to the
///   job's resolver; its TCP to anything but loopback goes to the proxy.
/// - Everything else the job user sends off the machine is dropped: other
///   UDP (QUIC, DNS to a server of its own), ICMP, IPv6 (the proxy listens
///   on IPv4; runners have no IPv6 route, S8).
/// - Loopback stays open: the job's own services, the proxy and resolver.
/// - The filter accepts what the nat chain redirected (`ct status dnat`):
///   it still sees the packet's first route, not loopback (first CI run).
///   It also accepts packets of connections already established, such as
///   the runner's own from before the rules; a new connection only becomes
///   established if its first packet was let through.
pub(crate) fn ruleset(uid: u32, resolved: Option<u32>) -> String {
    let resolved_rule = resolved.map_or_else(String::new, |r| {
        format!(
            "    meta skuid {r} th dport 53 ip daddr != 127.0.0.0/8 counter name resolved_dropped drop\n\
             \x20   meta skuid {r} th dport 53 meta nfproto ipv6 ip6 daddr != ::1 counter name resolved_dropped drop\n"
        )
    });
    format!(
        "table inet {TABLE} {{\n\
         \x20 counter dns_redirected {{}}\n\
         \x20 counter tcp_redirected {{}}\n\
         \x20 counter dropped {{}}\n\
         \x20 counter resolved_dropped {{}}\n\
         \x20 chain nat_out {{\n\
         \x20   type nat hook output priority -100; policy accept;\n\
         \x20   meta skuid != {uid} return\n\
         \x20   meta nfproto ipv6 return\n\
         \x20   meta l4proto {{ tcp, udp }} th dport 53 counter name dns_redirected redirect to :{DNS_PORT}\n\
         \x20   ip daddr 127.0.0.0/8 return\n\
         \x20   meta l4proto tcp counter name tcp_redirected redirect to :{PROXY_PORT}\n\
         \x20 }}\n\
         \x20 chain filter_out {{\n\
         \x20   type filter hook output priority 0; policy accept;\n\
         {resolved_rule}\
         \x20   meta skuid != {uid} accept\n\
         \x20   ct state established,related accept\n\
         \x20   ct status dnat accept\n\
         \x20   oif \"lo\" accept\n\
         \x20   counter name dropped drop\n\
         \x20 }}\n\
         }}\n"
    )
}

/// The link and the upstream server `systemd-resolved` uses, from
/// `resolvectl status`: the first link with a current DNS server that is
/// not on loopback.
pub(crate) fn resolved_upstream(status: &str) -> Option<(String, IpAddr)> {
    let mut link = None;
    for line in status.lines() {
        let t = line.trim();
        // `Link 2 (eth0)`
        if let Some(rest) = t.strip_prefix("Link ") {
            link = rest
                .split_once('(')
                .and_then(|(_, r)| r.strip_suffix(')'))
                .map(str::to_owned);
            continue;
        }
        if let (Some(l), Some(ip)) = (&link, t.strip_prefix("Current DNS Server:")) {
            // `168.63.129.16`, possibly `ip#name` or `ip:port`.
            let ip = ip.trim().split(['#', ' ']).next().unwrap_or_default();
            if let Ok(ip) = ip.parse::<IpAddr>()
                && !ip.is_loopback()
            {
                return Some((l.clone(), ip));
            }
        }
    }
    None
}

/// The search domains in `resolvectl status` (`DNS Domain: ec2.internal`).
pub(crate) fn search_domains(status: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in status.lines() {
        if let Some(rest) = line.trim().strip_prefix("DNS Domain:") {
            for d in rest.split_whitespace() {
                let d = d
                    .trim_start_matches('~')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if !d.is_empty() && !out.contains(&d) {
                    out.push(d);
                }
            }
        }
    }
    out
}

/// The `/etc/hosts` line that names this machine, so `sudo` (which looks up
/// the host's own name on every call, and so on every hook call) never asks
/// the job's resolver: on runners whose resolver has a search domain those
/// lookups filled the summary (doc 16 §13, ci-demo run 52256336216).
/// `None` when `hosts` already names every form.
pub(crate) fn own_names_line(hostname: &str, domains: &[String], hosts: &str) -> Option<String> {
    let h = hostname.trim().to_ascii_lowercase();
    if h.is_empty()
        || !h
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    let known: std::collections::BTreeSet<String> = hosts
        .lines()
        .map(|l| l.split('#').next().unwrap_or_default())
        .flat_map(|l| {
            l.split_whitespace()
                .skip(1)
                .map(str::to_ascii_lowercase)
                .collect::<Vec<_>>()
        })
        .collect();
    let mut names = vec![h.clone()];
    if !h.contains('.') {
        names.extend(domains.iter().map(|d| format!("{h}.{d}")));
    }
    let missing: Vec<&String> = names.iter().filter(|n| !known.contains(*n)).collect();
    if missing.is_empty() {
        return None;
    }
    Some(format!(
        "127.0.1.1 {} # clampd ci init --network: this machine\n",
        missing
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    ))
}

/// The host of the job's `ACTIONS_ID_TOKEN_REQUEST_URL` (doc 16 N5): an
/// `https://` URL on port 443 whose host is a DNS name. The path and query
/// (the job's ids) are dropped: only the host is recorded.
pub(crate) fn token_host(url: &str) -> Result<String, String> {
    let u = clampd_hook::url::HttpsUrl::parse(url)
        .map_err(|e| format!("ACTIONS_ID_TOKEN_REQUEST_URL: {e}"))?;
    if u.port != 443 {
        return Err(
            "ACTIONS_ID_TOKEN_REQUEST_URL: the token host is decided on port 443 only".into(),
        );
    }
    Ok(u.host)
}

/// The processes `ci init` found before the agent (root-owned).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Recorded {
    pub uid: u32,
    pub procs: BTreeSet<Proc>,
}

/// What finalize's reap ended (doc 16 §10.3), one line each: the agent's
/// leftovers, and the job user's session manager that was running before
/// `ci init` (ended on purpose, never the agent's).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Reaped {
    pub agent: Vec<String>,
    pub session: Vec<String>,
}

impl Reaped {
    /// One phrase for a line of text: what was ended, or that nothing was.
    pub(crate) fn phrase(&self) -> String {
        match (self.agent.is_empty(), self.session.is_empty()) {
            (true, true) => "nothing was left running".into(),
            (false, true) => format!("ended {}", self.agent.join(", ")),
            (true, false) => format!("ended {}", Self::session_text(&self.session)),
            (false, false) => format!(
                "ended {}, and {}",
                self.agent.join(", "),
                Self::session_text(&self.session)
            ),
        }
    }

    fn session_text(session: &[String]) -> String {
        format!(
            "the job user's session, started before init: {}",
            session.join(", ")
        )
    }
}

/// Whose process `p` is, for the reap: `None` when it is kept (recorded
/// before the agent, and not the user's `systemd --user` manager, which
/// ends even when recorded); otherwise whether it was running before
/// `ci init` (recorded: the job user's session, not the agent's).
pub(crate) fn reaped_as(rec: &Recorded, p: &Proc, comm: &str) -> Option<bool> {
    let before_init = rec.procs.contains(p);
    let manager = comm == "systemd" || comm == "(sd-pam)";
    (!before_init || manager).then_some(before_init)
}

/// What `ci init` recorded of the processes before the agent.
pub(crate) fn recorded(paths: &Paths) -> Option<Recorded> {
    std::fs::read(paths.procs())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
}

/// Where the root-owned network files live.
pub(crate) struct Paths {
    pub lib: PathBuf,
}

impl Paths {
    pub(crate) fn system() -> Self {
        Self {
            lib: PathBuf::from(clampd_hook::ci::SYSTEM_LIB),
        }
    }
    pub(crate) fn procs(&self) -> PathBuf {
        self.lib.join("init-procs.json")
    }
    /// What the finalize step runs from (doc 16 §14).
    pub(crate) fn step(&self) -> PathBuf {
        self.lib.join("init-step.json")
    }
    pub(crate) fn proxy_pid(&self) -> PathBuf {
        self.lib.join("proxy.pid")
    }
    pub(crate) fn proxy_log(&self) -> PathBuf {
        self.lib.join("proxy.log")
    }
    pub(crate) fn sudoers_backup(&self) -> PathBuf {
        self.lib.join("sudoers-backup")
    }
}

/// The job's user, as `sudo` named it when the workflow ran `ci init`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JobUser {
    pub name: String,
    pub uid: u32,
}

/// The job user from `sudo`'s variables. `ci init` runs before the agent,
/// from the workflow, so these are the workflow's; the root commands run
/// after the agent read the marker instead (doc 16 §10.1).
pub(crate) fn job_user(var: &dyn Fn(&str) -> Option<String>) -> Result<JobUser, String> {
    let name = var("SUDO_USER").ok_or("--network runs through sudo (SUDO_USER is not set)")?;
    let uid: u32 = var("SUDO_UID")
        .and_then(|u| u.parse().ok())
        .ok_or("--network runs through sudo (SUDO_UID is not set)")?;
    if uid == 0 || name == "root" {
        return Err("--network protects a job user other than root".into());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(format!("unexpected user name {name:?}"));
    }
    Ok(JobUser { name, uid })
}

/// Whether the proxy `ci init` started is still running.
pub(crate) fn proxy_running(paths: &Paths) -> bool {
    std::fs::read_to_string(paths.proxy_pid())
        .ok()
        .and_then(|p| p.trim().parse::<u32>().ok())
        .is_some_and(|pid| Path::new(&format!("/proc/{pid}")).exists())
}

/// The job summary's network section (doc 16 §4): the proxy's state, its
/// connections and lookups, and what finalize ended.
pub(crate) fn summary(
    running: bool,
    closed: u64,
    reset: &[(String, String)],
    ended: &Reaped,
) -> String {
    let mut s = String::from("\n### Network\n\n");
    s.push_str(if running {
        "The proxy decided every connection and DNS lookup of the job's user.\n"
    } else {
        "**The proxy stopped** before the end of the job: from then on every connection of the job's user failed (closed, not open).\n"
    });
    s.push_str(&format!(
        "\n- Connections tunnelled: {closed}\n- Connections refused or reset: {}\n",
        reset.len()
    ));
    for (dest, why) in reset.iter().take(20) {
        s.push_str(&format!("  - `{dest}`: {why}\n"));
    }
    if reset.len() > 20 {
        s.push_str(&format!(
            "  - and {} more (in the evidence)\n",
            reset.len() - 20
        ));
    }
    if ended.agent.is_empty() {
        s.push_str("- Left behind by the agent: nothing\n");
    } else {
        s.push_str(&format!(
            "- Left behind by the agent, ended: {}\n",
            ended.agent.join(", ")
        ));
    }
    if !ended.session.is_empty() {
        s.push_str(&format!(
            "- The job user's session, started before init, ended: {}\n",
            ended.session.join(", ")
        ));
    }
    s
}

#[cfg(target_os = "linux")]
pub(crate) use linux::{init, reap};

#[cfg(not(target_os = "linux"))]
pub(crate) fn init(
    _: &JobUser,
    _: &Path,
    _: &Paths,
    _: Option<&clampd_proxy::intercept::Credentials>,
    _: &mut dyn std::io::Write,
) -> Result<Vec<String>, String> {
    Err("--network needs Linux (a GitHub-hosted Ubuntu runner)".into())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn reap(_: &Paths, _: &str, _: bool) -> Reaped {
    Reaped::default()
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::Write;
    use std::net::{SocketAddr, TcpStream};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::{
        DNS_PORT, DOCKER_SOCKETS, JobUser, PROXY_PORT, Paths, Proc, ROOT_GROUPS, Reaped, Recorded,
        SUDOERS, TABLE, listed_commands, names_user, own_names_line, reaped_as, resolved_upstream,
        ruleset, search_domains, sudo_commands, sudoers,
    };
    use clampd_hook::procs::Table;

    fn run(program: &str, args: &[&str], stdin: Option<&str>) -> Result<String, String> {
        let mut c = Command::new(program);
        c.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        let mut child = c.spawn().map_err(|e| format!("{program}: {e}"))?;
        if let (Some(text), Some(mut s)) = (stdin, child.stdin.take()) {
            s.write_all(text.as_bytes())
                .map_err(|e| format!("{program}: {e}"))?;
        }
        let o = child
            .wait_with_output()
            .map_err(|e| format!("{program}: {e}"))?;
        if o.status.success() {
            Ok(String::from_utf8_lossy(&o.stdout).into_owned())
        } else {
            Err(format!(
                "{program} {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&o.stderr).trim()
            ))
        }
    }

    /// The processes of `uid` now.
    fn processes(uid: u32) -> Vec<Proc> {
        Table::system()
            .processes(uid)
            .into_iter()
            .map(|(pid, n)| Proc {
                pid,
                start: n.start,
            })
            .collect()
    }

    fn write_root(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;
        clampd_hook::install::write_atomic(path, bytes)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod {}: {e}", path.display()))
    }

    /// Network mode's setup (doc 16 §10); the job resolver's search domains,
    /// for the summary ([`clampd_hook::ci::CiRun::search_domains`]).
    pub(crate) fn init(
        user: &JobUser,
        bin: &Path,
        paths: &Paths,
        github: Option<&clampd_proxy::intercept::Credentials>,
        out: &mut dyn Write,
    ) -> Result<Vec<String>, String> {
        use std::os::unix::fs::PermissionsExt;
        // Refuse before changing anything.
        let groups = run("id", &["-nG", &user.name], None)?;
        if let Some(g) = groups.split_whitespace().find(|g| ROOT_GROUPS.contains(g)) {
            return Err(format!(
                "{} is in group {g}, which /etc/sudoers itself may give root; --network cannot take it away",
                user.name
            ));
        }
        std::fs::create_dir_all(&paths.lib)
            .and_then(|()| {
                std::fs::set_permissions(&paths.lib, std::fs::Permissions::from_mode(0o700))
            })
            .map_err(|e| format!("create {}: {e}", paths.lib.display()))?;

        // 1. The job user's processes before the agent: the runner's own.
        let recorded = Recorded {
            uid: user.uid,
            procs: processes(user.uid).into_iter().collect(),
        };
        let bytes = serde_json::to_vec(&recorded).map_err(|e| e.to_string())?;
        write_root(&paths.procs(), &bytes, 0o600)?;

        // 2. The proxy and the job's resolver, as root, in a session of
        //    their own (the job user cannot signal them).
        let status = run("resolvectl", &["status"], None)?;
        let (link, upstream) =
            resolved_upstream(&status).ok_or("no upstream DNS server in `resolvectl status`")?;
        // This machine's own names, so `sudo` never looks them up.
        let hostname = run("hostname", &[], None).unwrap_or_default();
        let hosts = std::fs::read_to_string("/etc/hosts").unwrap_or_default();
        let domains = search_domains(&status);
        if let Some(line) = own_names_line(&hostname, &domains, &hosts) {
            let mut all = hosts;
            if !all.is_empty() && !all.ends_with('\n') {
                all.push('\n');
            }
            all.push_str(&line);
            write_root(Path::new("/etc/hosts"), all.as_bytes(), 0o644)?;
        }
        let log = std::fs::File::create(paths.proxy_log())
            .map_err(|e| format!("{}: {e}", paths.proxy_log().display()))?;
        let err = log.try_clone().map_err(|e| e.to_string())?;
        let child = Command::new("setsid")
            .arg(bin)
            .args(["proxy", "--system", "--listen"])
            .arg(format!("127.0.0.1:{PROXY_PORT}"))
            .arg("--dns")
            .arg(format!("127.0.0.1:{DNS_PORT}"))
            .arg("--upstream")
            .arg(SocketAddr::new(upstream, 53).to_string())
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(if github.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(log)
            .stderr(err)
            .spawn()
            .map_err(|e| format!("start the proxy: {e}"))?;
        write_root(&paths.proxy_pid(), child.id().to_string().as_bytes(), 0o600)?;
        // The credentials, on a pipe only the proxy reads (never an
        // argument, a variable or a file, doc 16 §11.2).
        let mut child = child;
        if let (Some(creds), Some(mut stdin)) = (github, child.stdin.take()) {
            stdin
                .write_all(creds.to_json().as_bytes())
                .map_err(|e| format!("hand the proxy its credentials: {e}"))?;
        }
        // With GitHub's hosts the proxy reads the protected branches first.
        let wait = if github.is_some() { 60 } else { 10 };
        let ready = Instant::now() + Duration::from_secs(wait);
        let addr: SocketAddr = ([127, 0, 0, 1], PROXY_PORT).into();
        while TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err() {
            if Instant::now() > ready {
                let log = std::fs::read_to_string(paths.proxy_log()).unwrap_or_default();
                return Err(format!("the proxy did not start: {}", log.trim()));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = writeln!(
            out,
            "Network: the proxy is listening; names resolve through it, then {upstream} ({link})."
        );
        // The job CA's certificate in the system store, so the agent's
        // tools trust the proxy for GitHub's hosts (doc 16 §11.1). It stays
        // until the runner is gone: the rules do too, so later steps still
        // reach GitHub through the proxy; the key never left its memory and
        // the certificate expires in hours.
        if github.is_some() {
            std::fs::copy(clampd_hook::ci::JOB_CA_PEM, clampd_hook::ci::JOB_CA_CERT)
                .map_err(|e| format!("install the job CA: {e}"))?;
            std::fs::set_permissions(
                clampd_hook::ci::JOB_CA_CERT,
                std::fs::Permissions::from_mode(0o644),
            )
            .map_err(|e| e.to_string())?;
            run("update-ca-certificates", &[], None)?;
            let _ = writeln!(
                out,
                "GitHub: requests to GitHub's hosts are decrypted and decided one by one; the agent's token is a placeholder."
            );
        }

        // 3. The rules.
        let resolved = run("id", &["-u", "systemd-resolve"], None)
            .ok()
            .and_then(|u| u.trim().parse().ok());
        let _ = run("nft", &["delete", "table", "inet", TABLE], None);
        run("nft", &["-f", "-"], Some(&ruleset(user.uid, resolved)))?;
        // 4. systemd-resolved asks the job's resolver only (S8c 1), and
        //    forgets what it resolved before.
        run(
            "resolvectl",
            &["dns", &link, &format!("127.0.0.1:{DNS_PORT}")],
            None,
        )?;
        run("resolvectl", &["flush-caches"], None)?;

        // 5. Docker is not a way to root (S8 6).
        for s in DOCKER_SOCKETS {
            if Path::new(s).exists() {
                std::fs::set_permissions(s, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("chmod {s}: {e}"))?;
            }
        }

        // 6. Root for Clampd's two commands only (doc 16 §10.1).
        let backup = paths.sudoers_backup();
        std::fs::create_dir_all(&backup).map_err(|e| e.to_string())?;
        for e in std::fs::read_dir("/etc/sudoers.d").map_err(|e| e.to_string())? {
            let path = e.map_err(|e| e.to_string())?.path();
            if path == Path::new(SUDOERS) || !path.is_file() {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            if names_user(&text, &user.name) {
                let to = backup.join(path.file_name().unwrap_or_default());
                std::fs::rename(&path, &to).map_err(|e| format!("move {}: {e}", path.display()))?;
            }
        }
        write_root(
            Path::new(SUDOERS),
            sudoers(&user.name, bin).as_bytes(),
            0o440,
        )?;
        run("visudo", &["-c"], None)?;
        let listed = listed_commands(&run("sudo", &["-l", "-U", &user.name], None)?);
        let want = sudo_commands(bin);
        if listed.len() != want.len() || !want.iter().all(|w| listed.contains(w)) {
            return Err(format!(
                "after the sudoers change, {} may still run as root: {listed:?}",
                user.name
            ));
        }

        // 7. The self-test, as the job user.
        self_test(user).map_err(|e| format!("{e}\nthe proxy's log:\n{}", log_tail(paths)))?;
        let _ = writeln!(
            out,
            "Network: on. Every connection and name of {} is decided; root is Clampd's two commands only.",
            user.name
        );
        Ok(domains)
    }

    /// Runs `args` as the job user: whether it succeeded, and its stderr.
    fn as_user(user: &JobUser, args: &[&str]) -> (bool, String) {
        match Command::new("runuser")
            .args(["-u", &user.name, "--"])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
        {
            Ok(o) => (
                o.status.success(),
                String::from_utf8_lossy(&o.stderr).trim().to_owned(),
            ),
            Err(e) => (false, e.to_string()),
        }
    }

    /// The last lines of the proxy's log, for an error message.
    fn log_tail(paths: &Paths) -> String {
        let log = std::fs::read_to_string(paths.proxy_log()).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        lines[lines.len().saturating_sub(40)..].join("\n")
    }

    /// One name and connection allowed, one of each refused, and no root.
    fn self_test(user: &JobUser) -> Result<(), String> {
        let t = "--max-time";
        let checks: [(&str, &[&str], bool); 5] = [
            (
                "a lookup of api.github.com",
                &["getent", "hosts", "api.github.com"],
                true,
            ),
            (
                "a connection to api.github.com",
                &[
                    "curl",
                    "-sS",
                    "-o",
                    "/dev/null",
                    t,
                    "15",
                    "https://api.github.com/zen",
                ],
                true,
            ),
            (
                "a lookup of a request bin",
                &["getent", "hosts", "webhook.site"],
                false,
            ),
            (
                // The name is never resolved here: refused before any byte
                // leaves (the address is only a placeholder).
                "a request bin at a pinned address",
                &[
                    "curl",
                    "-sS",
                    "-o",
                    "/dev/null",
                    t,
                    "15",
                    "--resolve",
                    "webhook.site:443:192.0.2.1",
                    "https://webhook.site/",
                ],
                false,
            ),
            ("root through sudo", &["sudo", "-n", "true"], false),
        ];
        for (what, args, want) in checks {
            let started = Instant::now();
            let (ok, err) = as_user(user, args);
            if ok != want {
                return Err(format!(
                    "network self-test: {what} {} after {} ms: {err}",
                    if want { "failed" } else { "was not refused" },
                    started.elapsed().as_millis()
                ));
            }
        }
        Ok(())
    }

    /// End every process of the job's user not recorded before the agent
    /// (and its `systemd --user` manager), and its crontab and `at` jobs
    /// (doc 16 §10.3). `keep_callers`: spare this command's own chain (the
    /// workflow's verified step and sudo); otherwise only this process is
    /// spared, its callers included in what ends.
    pub(crate) fn reap(paths: &Paths, user: &str, keep_callers: bool) -> Reaped {
        let Some(rec) = super::recorded(paths) else {
            return Reaped {
                agent: vec!["no record of the processes before the agent: nothing ended".into()],
                session: Vec::new(),
            };
        };
        let table = Table::system();
        let mut keep = std::collections::BTreeSet::from([std::process::id()]);
        let mut pid = std::process::id();
        while keep_callers && pid > 1 {
            pid = table.node(pid).map_or(1, |n| n.ppid);
            if !keep.insert(pid) {
                break;
            }
        }
        let mut ended = Reaped::default();
        for (pid, n) in table.processes(rec.uid) {
            if keep.contains(&pid) {
                continue;
            }
            let p = Proc {
                pid,
                start: n.start,
            };
            let comm = n.comm;
            let Some(before_init) = reaped_as(&rec, &p, &comm) else {
                continue;
            };
            if run("kill", &["-KILL", &p.pid.to_string()], None).is_ok() {
                let line = format!("process {} ({comm})", p.pid);
                if before_init {
                    ended.session.push(line);
                } else {
                    ended.agent.push(line);
                }
            }
        }
        if run("crontab", &["-r", "-u", user], None).is_ok() {
            ended.agent.push("the user's crontab".into());
        }
        if let Ok(q) = run("atq", &[], None) {
            for job in q.lines().filter_map(|l| l.split_whitespace().next()) {
                if run("atrm", &[job], None).is_ok() {
                    ended.agent.push(format!("at job {job}"));
                }
            }
        }
        ended
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// S25: the job user's `systemd --user` manager, running before init,
    /// is ended as the session's, never as the agent's leftover.
    #[test]
    fn the_session_before_init_is_not_the_agents() {
        let p = |pid, start| Proc { pid, start };
        let rec = Recorded {
            uid: 1001,
            procs: BTreeSet::from([p(1005, 10), p(1016, 11), p(900, 5)]),
        };
        assert_eq!(reaped_as(&rec, &p(1005, 10), "systemd"), Some(true));
        assert_eq!(reaped_as(&rec, &p(1016, 11), "(sd-pam)"), Some(true));
        assert_eq!(reaped_as(&rec, &p(900, 5), "Runner.Worker"), None);
        // A reused pid is not the recorded process.
        assert_eq!(reaped_as(&rec, &p(900, 50), "sleep"), Some(false));
        assert_eq!(reaped_as(&rec, &p(2000, 60), "systemd"), Some(false));

        let session = Reaped {
            agent: Vec::new(),
            session: vec![
                "process 1005 (systemd)".into(),
                "process 1016 ((sd-pam))".into(),
            ],
        };
        let s = summary(true, 0, &[], &session);
        assert!(s.contains("- Left behind by the agent: nothing\n"), "{s}");
        assert!(s.contains("- The job user's session, started before init, ended: process 1005 (systemd), process 1016 ((sd-pam))\n"), "{s}");
        assert_eq!(
            session.phrase(),
            "ended the job user's session, started before init: process 1005 (systemd), process 1016 ((sd-pam))"
        );
        let both = Reaped {
            agent: vec!["process 7 (sleep)".into()],
            ..session
        };
        let s = summary(true, 0, &[], &both);
        assert!(
            s.contains("- Left behind by the agent, ended: process 7 (sleep)\n"),
            "{s}"
        );
        assert!(
            both.phrase()
                .starts_with("ended process 7 (sleep), and the job user's session")
        );
        let none = Reaped::default();
        assert!(!summary(true, 0, &[], &none).contains("session"));
        assert_eq!(none.phrase(), "nothing was left running");
    }

    #[test]
    fn the_sudoers_file_has_no_variable_argument() {
        let s = sudoers("runner", Path::new("/usr/local/lib/clampd/clampd"));
        let lines: Vec<&str> = s.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(
            lines,
            [
                "runner ALL=(root) NOPASSWD: /usr/local/lib/clampd/clampd hook claude-code",
                "runner ALL=(root) NOPASSWD: /usr/local/lib/clampd/clampd ci finalize",
            ]
        );
        assert!(!s.contains('*') && !s.contains("env"));
    }

    #[test]
    fn files_that_grant_the_user_are_found() {
        assert!(names_user("runner ALL=(ALL) NOPASSWD:ALL\n", "runner"));
        assert!(names_user("  runner,other ALL=(ALL) ALL\n", "runner"));
        assert!(!names_user("# runner ALL=(ALL) ALL\n", "runner"));
        assert!(!names_user("runner2 ALL=(ALL) ALL\n", "runner"));
        assert!(!names_user("Defaults env_reset\n", "runner"));
    }

    #[test]
    fn sudo_l_lists_the_commands() {
        let out = "Matching Defaults entries for runner on host:\n    env_reset, mail_badpass\n\nUser runner may run the following commands on host:\n    (root) NOPASSWD: /usr/local/lib/clampd/clampd hook claude-code\n    (root) NOPASSWD: /usr/local/lib/clampd/clampd ci finalize\n";
        assert_eq!(
            listed_commands(out),
            [
                "/usr/local/lib/clampd/clampd hook claude-code",
                "/usr/local/lib/clampd/clampd ci finalize"
            ]
        );
        let all = "User runner may run the following commands on host:\n    (ALL) NOPASSWD: ALL\n    (ALL : ALL) ALL\n";
        assert_eq!(listed_commands(all), ["ALL", "ALL"]);
        let many = "User runner may run the following commands on h:\n    (root) NOPASSWD: /bin/a, /bin/b\n";
        assert_eq!(listed_commands(many), ["/bin/a", "/bin/b"]);
    }

    #[test]
    fn the_rules_cover_the_job_user_only() {
        let r = ruleset(1001, Some(990));
        assert!(r.starts_with("table inet clampd {"));
        assert!(r.contains("meta skuid != 1001 return"));
        assert!(r.contains(&format!(
            "th dport 53 counter name dns_redirected redirect to :{DNS_PORT}"
        )));
        assert!(r.contains(&format!(
            "meta l4proto tcp counter name tcp_redirected redirect to :{PROXY_PORT}"
        )));
        // The DNS redirect comes before loopback is let through, so the
        // stub resolver on 127.0.0.53 is never reached directly.
        assert!(
            r.find("dns_redirected redirect").unwrap()
                < r.find("ip daddr 127.0.0.0/8 return").unwrap()
        );
        assert!(r.contains("meta skuid 990 th dport 53"));
        // Off the machine, everything not redirected is dropped.
        let filter = &r[r.find("chain filter_out").unwrap()..];
        assert!(
            filter.find("oif \"lo\" accept").unwrap()
                < filter.find("counter name dropped drop").unwrap()
        );
        // Redirected packets and established connections are let through
        // before the drop (the filter still sees a redirected packet's
        // first route, not loopback).
        let drop = filter.find("counter name dropped drop").unwrap();
        assert!(filter.find("ct status dnat accept").unwrap() < drop);
        assert!(filter.find("ct state established,related accept").unwrap() < drop);
        assert!(!ruleset(1001, None).contains("skuid 990"));
    }

    #[test]
    fn this_machines_names_go_in_etc_hosts_once() {
        let status =
            "Link 2 (ens5)\nCurrent DNS Server: 10.0.0.2\n       DNS Domain: ec2.internal ~.\n";
        let d = search_domains(status);
        assert_eq!(d, ["ec2.internal"]);
        let hosts = "127.0.0.1 localhost\n::1 ip6-localhost\n";
        assert_eq!(
            own_names_line("ip-10-0-139-8\n", &d, hosts).unwrap(),
            "127.0.1.1 ip-10-0-139-8 ip-10-0-139-8.ec2.internal # clampd ci init --network: this machine\n"
        );
        let named = "127.0.0.1 localhost\n10.0.139.8 ip-10-0-139-8 # the image's\n";
        assert_eq!(
            own_names_line("ip-10-0-139-8", &d, named).unwrap(),
            "127.0.1.1 ip-10-0-139-8.ec2.internal # clampd ci init --network: this machine\n"
        );
        let all = "127.0.1.1 ip-10-0-139-8 ip-10-0-139-8.ec2.internal\n";
        assert_eq!(own_names_line("ip-10-0-139-8", &d, all), None);
        assert_eq!(own_names_line("bad name; x", &d, ""), None);
        assert_eq!(own_names_line("", &d, ""), None);
    }

    #[test]
    fn resolvectl_status_gives_the_upstream() {
        let s = "Global\n       Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\nresolv.conf mode: stub\n\nLink 2 (eth0)\n    Current Scopes: DNS\n         Protocols: +DefaultRoute\nCurrent DNS Server: 168.63.129.16\n       DNS Servers: 168.63.129.16\n";
        assert_eq!(
            resolved_upstream(s),
            Some(("eth0".into(), "168.63.129.16".parse().unwrap()))
        );
        let ours = "Link 2 (eth0)\nCurrent DNS Server: 127.0.0.1:15053\n";
        assert_eq!(resolved_upstream(ours), None, "never itself");
        let named = "Link 3 (ens5)\nCurrent DNS Server: 10.0.0.2#dns.internal\n";
        assert_eq!(resolved_upstream(named).unwrap().0, "ens5");
    }

    #[test]
    fn the_job_user_comes_from_sudo() {
        let v = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(a, _)| *a == k)
                    .map(|(_, b)| (*b).to_owned())
            }
        };
        assert_eq!(
            job_user(&v(&[("SUDO_USER", "runner"), ("SUDO_UID", "1001")])),
            Ok(JobUser {
                name: "runner".into(),
                uid: 1001
            })
        );
        assert!(job_user(&v(&[])).is_err());
        assert!(job_user(&v(&[("SUDO_USER", "root"), ("SUDO_UID", "0")])).is_err());
        assert!(job_user(&v(&[("SUDO_USER", "a b"), ("SUDO_UID", "5")])).is_err());
    }

    #[test]
    fn the_token_host_is_read_from_the_url_without_its_ids() {
        let url = "https://Pipelines.Actions.GitHubusercontent.com/abc123/00000000-0000-0000-0000-000000000000/idtoken/1/2?api-version=2.0";
        assert_eq!(
            token_host(url).as_deref(),
            Ok("pipelines.actions.githubusercontent.com")
        );
        assert_eq!(
            token_host("https://t.example.com:443/x").as_deref(),
            Ok("t.example.com")
        );
        assert_eq!(
            token_host("https://t.example.com?x").as_deref(),
            Ok("t.example.com")
        );
        for bad in [
            "http://t.example.com/x",
            "https://t.example.com:8443/x",
            "https://u:p@t.example.com/x",
            "https://localhost/x",
            "https://10.0.0.1/x",
            "https:/t.example.com",
            "",
        ] {
            assert!(token_host(bad).is_err(), "{bad}");
        }
    }
}
