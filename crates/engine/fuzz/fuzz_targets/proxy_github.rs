//! What the CI proxy reads from requests to GitHub (doc 16 §11.3) on any
//! bytes: the push commands, a pushed pack, the secret search and the
//! request classifier never panic or loop, and a pack is never searched
//! past its bound.

#![no_main]

use clampd_proxy::github::{
    self, Job, PackScan, Push, Repo, Request, Secrets, classify, push_commands, scan_pack,
};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn secrets() -> &'static Secrets {
    static S: OnceLock<Secrets> = OnceLock::new();
    S.get_or_init(|| Secrets::new(["CANARY-clampd-doc-example-not-a-secret"]))
}

fuzz_target!(|data: &[u8]| {
    let job = Job {
        repo: Repo::parse("o/r"),
        default_branch: "main".into(),
        protected: vec!["release".into()],
    };
    let cmds = match push_commands(data) {
        Push::Commands(cmds, at) => {
            assert!(!cmds.is_empty() && at <= data.len());
            let scan = scan_pack(&data[at..], secrets(), 20, 1 << 20);
            assert!(matches!(
                scan,
                PackScan::Clean | PackScan::Secret | PackScan::TooLarge | PackScan::Bad
            ));
            Some(cmds)
        }
        Push::Incomplete | Push::Bad => None,
    };
    let _ = scan_pack(data, secrets(), 32, 1 << 20);
    let _ = secrets().found(data);
    // The bytes as a path and as a body, on each host.
    let text = String::from_utf8_lossy(data);
    let (path, body) = text.split_once('\n').unwrap_or((&text, ""));
    for host in github::HOSTS {
        for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
            let req = Request { method, host, path, body: Some(body.as_bytes()) };
            let _ = classify(&req, &job, cmds.as_deref());
        }
        let _ = github::repo_of(host, path);
    }
    let _ = github::swap(Some(&text), "placeholder-0123456789", "real");
});
