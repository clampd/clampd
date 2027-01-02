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

/// GitHub's hosts for this job (doc 16 §11): the credentials from the
/// standard input (from `ci init`, once), the job CA, whose certificate is
/// written for `ci init` to install, and the protected branches, read with
/// the real token before the agent starts; and the job's OIDC token host
/// when `ci init` recorded one (doc 16 N5).
async fn github(run: &clampd_hook::ci::CiRun) -> Result<clampd_proxy::intercept::GitHub, String> {
    use clampd_proxy::github::{Job, Repo, Secrets};
    use clampd_proxy::intercept::{Credentials, GitHub, MAX_CREDENTIALS, web_config};
    use std::io::Read;
    if run.placeholder.is_empty() {
        return Err("the marker has no placeholder".into());
    }
    let repo = Repo::parse(&run.repository)
        .ok_or_else(|| format!("{:?} is not owner/name", run.repository))?;
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(u64::try_from(MAX_CREDENTIALS).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("reading the credentials: {e}"))?;
    let creds = Credentials::parse(&bytes)?;
    bytes.fill(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    // The job's OIDC token host too, when it has one (doc 16 N5).
    let token_host: Vec<String> = run
        .oidc()
        .then(|| run.oidc_host.clone())
        .into_iter()
        .collect();
    let ca = clampd_proxy::ca::JobCa::with_hosts(now, &run.run_ref(), &token_host)?;
    clampd_hook::install::write_atomic(
        std::path::Path::new(clampd_hook::ci::JOB_CA_PEM),
        ca.pem().as_bytes(),
    )?;
    let config = web_config()?;
    let mut last = String::new();
    let mut protected = None;
    for attempt in 0..3 {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        match clampd_proxy::api::protected_branches(
            std::sync::Arc::clone(&config),
            "api.github.com:443",
            &creds.token,
            &repo,
        )
        .await
        {
            Ok(b) => {
                protected = Some(b);
                break;
            }
            Err(e) => last = e,
        }
    }
    let protected = protected.ok_or_else(|| format!("reading the protected branches: {last}"))?;
    eprintln!(
        "clampd proxy: decrypting GitHub's hosts for {}; default branch {:?}, {} protected",
        run.repository,
        run.default_branch,
        protected.len()
    );
    let job = Job {
        repo: Some(repo),
        default_branch: run.default_branch.clone(),
        protected,
    };
    let secrets = Secrets::new(creds.secrets.iter().map(String::as_str));
    let gh = GitHub::new(
        ca,
        creds.token,
        run.placeholder.clone(),
        job,
        secrets,
        clampd_hook::redact::builtin_redactor(),
    )?;
    if !run.oidc() {
        return Ok(gh);
    }
    eprintln!(
        "clampd proxy: deciding identity-token requests to {}",
        run.oidc_host
    );
    Ok(gh.with_oidc(
        clampd_proxy::oidc::Oidc::new(
            &run.oidc_host,
            &run.dashboards(),
            run.named_dashboard().as_deref(),
        )
        .with_started(
            std::path::Path::new(clampd_hook::ci::SYSTEM_STATE)
                .join(clampd_hook::ci::AGENT_STARTED),
        ),
    ))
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
        // GitHub's hosts first: `ci init` takes the open port to mean
        // ready, and then installs the CA certificate this writes.
        let github = match marked.as_ref().filter(|r| r.github) {
            Some(run) => match github(run).await {
                Ok(gh) => Some(Arc::new(gh)),
                Err(e) => {
                    eprintln!("clampd proxy: GitHub's hosts: {e}");
                    return 1;
                }
            },
            None => None,
        };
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
        let (resolved, resolver) = match dns {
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
                let (c, served) = (Arc::clone(&checks), Arc::clone(&r));
                tokio::spawn(async move {
                    if let Err(e) = served.serve_tcp(tcp, c).await {
                        eprintln!("clampd proxy: the resolver's TCP listener: {e}");
                    }
                });
                eprintln!("clampd proxy: resolving on {at} through {upstream}");
                (Some(resolved), Some(r))
            }
            None => (None, None),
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
        // A suspension resets the job's open connections (doc 21 §10).
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(clampd_proxy::relay::watch_suspension(
            Arc::clone(&checks),
            stop_tx,
            std::time::Duration::from_secs(1),
        ));
        // The token host's and the named dashboard's addresses, known from
        // the start and kept current (doc 16 N5): a connection to them by
        // address, or under another name, is refused.
        if let (Some(r), Some(o)) = (resolver, github.as_ref().and_then(|g| g.oidc())) {
            let names = o.pinned_names();
            r.pin(&names).await;
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                    r.pin(&names).await;
                }
            });
        }
        let mut proxy = Proxy::new(session, cwd, dest).with_stop(stop_rx);
        if let Some(r) = resolved {
            proxy = proxy.with_resolved(r);
        }
        if let Some(gh) = github {
            proxy = proxy.with_github(gh);
        }
        // The runner's own connections to GitHub are left alone (doc 16
        // N5): a suspended job stays cancellable, and its log reaches GitHub.
        if let Some(run) = &marked {
            eprintln!(
                "clampd proxy: the runner's {} recorded processes reach GitHub's own hosts undecided",
                run.runner.len()
            );
            proxy = proxy.with_runner(clampd_proxy::runner::Runner::new(run.runner.clone()));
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
