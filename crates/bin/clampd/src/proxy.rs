//! `clampd proxy` (doc 16 §9): the network proxy. On a CI runner
//! `clampd ci init --network` starts it as root behind nftables rules
//! (step 3); `--to` sends every connection to one address instead of its
//! original destination, for tests on a machine without the rules.

use std::net::SocketAddr;
use std::sync::Arc;

use clampd_proxy::checks::HookChecks;
use clampd_proxy::relay::Proxy;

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

pub(crate) fn run(listen: SocketAddr, to: Option<SocketAddr>) -> u8 {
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
        let session = session();
        eprintln!("clampd proxy: listening on {addr}, session {session}");
        let dest: Box<clampd_proxy::relay::Destination> = match to {
            Some(fixed) => Box::new(move |_| Ok(fixed)),
            None => Box::new(clampd_proxy::dest::original_destination),
        };
        let cwd = std::env::var("GITHUB_WORKSPACE").ok();
        let proxy = Arc::new(Proxy::new(session.clone(), cwd, dest));
        let checks = Arc::new(HookChecks::new(session, Box::new(crate::hook::env)));
        match proxy.serve(listener, checks).await {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("clampd proxy: {e}");
                1
            }
        }
    })
}
