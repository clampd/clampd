//! `clampd proxy` (doc 16 §9): the network proxy. On a CI runner
//! `clampd ci init --network` starts it as root behind nftables rules
//! (step 3); `--to` sends every connection to one address instead of its
//! original destination, for tests on a machine without the rules. With
//! `--dns` it also runs the job's resolver (doc 16 §10.2).

use std::net::SocketAddr;
use std::sync::Arc;

use clampd_proxy::checks::HookChecks;
use clampd_proxy::relay::Proxy;
use clampd_proxy::resolver::{Resolved, Resolver};

/// One CI job is one session (doc 16 §3); elsewhere a random one.
fn session() -> String {
    match (
        std::env::var("GITHUB_RUN_ID"),
        std::env::var("GITHUB_RUN_ATTEMPT"),
    ) {
        (Ok(id), Ok(attempt)) if !id.is_empty() => format!("gha:{id}:{attempt}"),
        _ => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
            let b: [u8; 8] = clampd_hook::ids::random(now);
            format!(
                "proxy-{}",
                b.iter().map(|x| format!("{x:02x}")).collect::<String>()
            )
        }
    }
}

/// `dns`: the resolver's address and its upstream.
pub(crate) fn run(
    listen: SocketAddr,
    to: Option<SocketAddr>,
    dns: Option<(SocketAddr, SocketAddr)>,
    system: bool,
) -> u8 {
    // `--system`: the job as `ci init --network` recorded it.
    let marked = if system {
        match clampd_hook::ci::CiRun::load(&[clampd_hook::ci::SYSTEM_MARKER.into()]) {
            Some(r) if r.network => Some(r),
            _ => {
                eprintln!("clampd proxy: --system needs the marker of `ci init --network`");
                return 2;
            }
        }
    } else {
        None
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("clampd proxy: {e}");
            return 1;
        }
    };
    rt.block_on(async move {
        let listener = match tokio::net::TcpListener::bind(listen).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("clampd proxy: cannot listen on {listen}: {e}");
                return 1;
            }
        };
        let addr = listener.local_addr().unwrap_or(listen);
        let (session, cwd) = match &marked {
            Some(r) => (
                format!("gha:{}:{}", r.run_id, r.run_attempt),
                Some(r.workspace.clone()),
            ),
            None => (session(), std::env::var("GITHUB_WORKSPACE").ok()),
        };
        let checks = Arc::new(HookChecks::new(session.clone(), Box::new(crate::hook::env)));
        let resolved = match dns {
            Some((at, upstream)) => {
                // TCP on the port UDP got (the same one when `at` names it).
                let bound = async {
                    let udp = tokio::net::UdpSocket::bind(at).await?;
                    let tcp = tokio::net::TcpListener::bind(udp.local_addr()?).await?;
                    std::io::Result::Ok((udp, tcp))
                };
                let (udp, tcp) = match bound.await {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("clampd proxy: cannot run the resolver on {at}: {e}");
                        return 1;
                    }
                };
                let at = udp.local_addr().unwrap_or(at);
                let resolved = Arc::new(Resolved::default());
                // Names the system resolves from the hosts file, never
                // asking a resolver.
                if let Ok(hosts) = std::fs::read_to_string("/etc/hosts") {
                    resolved.seed_hosts(&hosts);
                }
                let r = Arc::new(Resolver::new(
                    session.clone(),
                    cwd.clone(),
                    upstream,
                    Arc::clone(&resolved),
                ));
                tokio::spawn(Arc::clone(&r).serve_udp(udp, Arc::clone(&checks)));
                let c = Arc::clone(&checks);
                tokio::spawn(async move {
                    if let Err(e) = r.serve_tcp(tcp, c).await {
                        eprintln!("clampd proxy: the resolver's TCP listener: {e}");
                    }
                });
                eprintln!("clampd proxy: resolving on {at} through {upstream}");
                Some(resolved)
            }
            None => None,
        };
        eprintln!("clampd proxy: listening on {addr}, session {session}");
        let dest: Box<clampd_proxy::relay::Destination> = match to {
            Some(fixed) => Box::new(move |_| Ok(fixed)),
            None => Box::new(|s: &tokio::net::TcpStream| {
                let d = clampd_proxy::dest::original_destination(s)?;
                // Redirected traffic never goes to loopback (the rules let
                // it through unredirected): a loopback destination is a
                // connection straight to the proxy, which would relay to
                // itself.
                if d.ip().is_loopback() {
                    return Err(std::io::Error::other("a connection to the proxy itself"));
                }
                Ok(d)
            }),
        };
        let mut proxy = Proxy::new(session, cwd, dest);
        if let Some(r) = resolved {
            proxy = proxy.with_resolved(r);
        }
        match Arc::new(proxy).serve(listener, checks).await {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("clampd proxy: {e}");
                1
            }
        }
    })
}
