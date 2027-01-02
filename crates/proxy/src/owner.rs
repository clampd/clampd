//! Which process holds a redirected connection's socket (doc 16 N5, spike
//! S24 condition 2): the runner's own `Runner.Worker` and `Runner.Listener`
//! talk to the OIDC token host too, and their connections are tunnelled,
//! never decrypted. Read as root from `/proc`: the client's socket is the
//! TCP entry from the connection's peer to its original destination, and
//! a recorded process holds it when one of its descriptors is that socket.
//! A process counts only while its start time is the recorded one, so a
//! reused pid is not the runner. Anything that cannot be read is "not the
//! runner": the connection is then decrypted and decided.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use clampd_hook::procs::{Proc, stat_fields};

/// One address of `/proc/net/tcp` or `tcp6`: hex words as the kernel
/// prints them (each in the machine's byte order), `:`, the hex port.
fn address(text: &str) -> Option<SocketAddr> {
    let (ip, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let mut bytes = Vec::with_capacity(16);
    for i in (0..ip.len()).step_by(8) {
        let word = u32::from_str_radix(ip.get(i..i + 8)?, 16).ok()?;
        bytes.extend(word.to_ne_bytes());
    }
    let ip = match bytes.len() {
        4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?)),
        16 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)),
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// An address with an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`, how a
/// dual-stack socket's IPv4 peer shows in `tcp6`) as the IPv4 one.
fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

/// The inode of the socket from `local` to `remote` in a `/proc/net/tcp`
/// or `tcp6` table, the addresses compared in canonical form.
#[must_use]
fn socket_inode(table: &str, local: SocketAddr, remote: SocketAddr) -> Option<u64> {
    let (local, remote) = (canonical(local), canonical(remote));
    table.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        (canonical(address(f.get(1)?)?) == local && canonical(address(f.get(2)?)?) == remote)
            .then(|| f.get(9)?.parse().ok())
            .flatten()
    })
}

/// Whether one of `procs`, still the process recorded, holds the socket
/// from `peer` to `dest`.
#[must_use]
pub(crate) fn held_by(root: &Path, procs: &[Proc], peer: SocketAddr, dest: SocketAddr) -> bool {
    if procs.is_empty() {
        return false;
    }
    // An IPv4 client on a dual-stack socket is listed in `tcp6`, mapped.
    let tables: &[&str] = if canonical(peer).is_ipv4() {
        &["net/tcp", "net/tcp6"]
    } else {
        &["net/tcp6"]
    };
    let Some(inode) = tables.iter().find_map(|t| {
        std::fs::read_to_string(root.join(t))
            .ok()
            .and_then(|text| socket_inode(&text, peer, dest))
    }) else {
        return false;
    };
    let want = format!("socket:[{inode}]");
    procs.iter().any(|p| {
        let dir = root.join(p.pid.to_string());
        let same = std::fs::read_to_string(dir.join("stat"))
            .ok()
            .and_then(|s| stat_fields(&s))
            .is_some_and(|(_, start)| start == p.start);
        same && std::fs::read_dir(dir.join("fd")).is_ok_and(|fds| {
            fds.filter_map(Result::ok)
                .filter_map(|e| std::fs::read_link(e.path()).ok())
                .any(|l| l.as_os_str() == want.as_str())
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `/proc/net/tcp` line as a little-endian Linux prints it.
    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:3A99 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1 0 100 0 0 10 0\n\
   1: 0401000A:D431 6982551E:01BB 01 00000000:00000000 00:00000000 00000000  1001        0 4242 1 0 20 4 30 10 -1\n";

    fn le() -> bool {
        cfg!(target_endian = "little")
    }

    #[test]
    fn the_clients_socket_is_found_by_both_ends() {
        if !le() {
            return;
        }
        let peer: SocketAddr = "10.0.1.4:54321".parse().unwrap();
        let dest: SocketAddr = "30.85.130.105:443".parse().unwrap();
        assert_eq!(socket_inode(TCP, peer, dest), Some(4242));
        // The proxy's side, or another destination, is not it.
        assert_eq!(socket_inode(TCP, dest, peer), None);
        let other: SocketAddr = "30.85.130.106:443".parse().unwrap();
        assert_eq!(socket_inode(TCP, peer, other), None);
        assert_eq!(socket_inode("garbage\nmore", peer, dest), None);
    }

    #[test]
    fn ipv6_addresses_read() {
        if !le() {
            return;
        }
        assert_eq!(
            address("0000000000000000FFFF00000100007F:0050"),
            Some("[::ffff:127.0.0.1]:80".parse().unwrap())
        );
        assert_eq!(
            address("00000000000000000000000001000000:01BB"),
            Some("[::1]:443".parse().unwrap())
        );
        assert_eq!(address("12:zz"), None);
    }

    /// A fake `/proc`: the table, and `pid` with `start` holding `inode`.
    #[cfg(unix)]
    fn fake(pid: u32, start: u64, inode: u64) -> tempfile::TempDir {
        fake_in("net/tcp", TCP, pid, start, inode)
    }

    #[cfg(unix)]
    fn fake_in(table: &str, text: &str, pid: u32, start: u64, inode: u64) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("net")).unwrap();
        std::fs::write(d.path().join(table), text).unwrap();
        let p = d.path().join(pid.to_string());
        std::fs::create_dir_all(p.join("fd")).unwrap();
        std::fs::write(
            p.join("stat"),
            format!("{pid} (Runner.Worker) S 1 {pid} {pid} 0 -1 0 0 0 0 0 0 0 0 0 20 0 9 0 {start} 100 10"),
        )
        .unwrap();
        std::os::unix::fs::symlink("/dev/null", p.join("fd/0")).unwrap();
        std::os::unix::fs::symlink(format!("socket:[{inode}]"), p.join("fd/7")).unwrap();
        d
    }

    #[cfg(unix)]
    #[test]
    fn the_recorded_runner_holds_it_and_a_reused_pid_does_not() {
        if !le() {
            return;
        }
        let peer: SocketAddr = "10.0.1.4:54321".parse().unwrap();
        let dest: SocketAddr = "30.85.130.105:443".parse().unwrap();
        let d = fake(900, 5555, 4242);
        let worker = Proc {
            pid: 900,
            start: 5555,
        };
        assert!(held_by(d.path(), &[worker], peer, dest));
        // The same pid, started later: another process.
        assert!(!held_by(
            d.path(),
            &[Proc {
                pid: 900,
                start: 6000
            }],
            peer,
            dest
        ));
        // Another pid, nothing recorded, another socket.
        assert!(!held_by(
            d.path(),
            &[Proc {
                pid: 901,
                start: 5555
            }],
            peer,
            dest
        ));
        assert!(!held_by(d.path(), &[], peer, dest));
        let other = fake(900, 5555, 1111);
        assert!(!held_by(other.path(), &[worker], peer, dest));
        // An unreadable table: not the runner.
        assert!(!held_by(Path::new("/nonexistent"), &[worker], peer, dest));
    }

    /// The same connection from a dual-stack socket: `tcp6`, v4-mapped.
    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0000000000000000FFFF00000401000A:D431 0000000000000000FFFF00006982551E:01BB 01 00000000:00000000 00:00000000 00000000  1001        0 4343 1 0 20 4 30 10 -1\n";

    #[cfg(unix)]
    #[test]
    fn an_ipv4_client_on_a_dual_stack_socket_is_found_in_tcp6() {
        if !le() {
            return;
        }
        let peer: SocketAddr = "10.0.1.4:54321".parse().unwrap();
        let dest: SocketAddr = "30.85.130.105:443".parse().unwrap();
        assert_eq!(socket_inode(TCP6, peer, dest), Some(4343));
        let mapped: SocketAddr = "[::ffff:10.0.1.4]:54321".parse().unwrap();
        assert_eq!(socket_inode(TCP, mapped, dest), Some(4242));
        let d = fake_in("net/tcp6", TCP6, 900, 5555, 4343);
        let worker = Proc {
            pid: 900,
            start: 5555,
        };
        assert!(held_by(d.path(), &[worker], peer, dest));
        assert!(held_by(d.path(), &[worker], mapped, dest));
        assert!(!held_by(
            d.path(),
            &[Proc { pid: 900, start: 1 }],
            peer,
            dest
        ));
    }
}
