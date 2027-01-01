//! The shared vectors (`vectors/chains.json`, doc 29 §2), which clampd-local's
//! writer test produces and checks too; the dashboard's WebAssembly build
//! checks the same file.

use std::collections::BTreeMap;

use clampd_contracts::primitives::Sha256Digest;
use clampd_evidence::{Walker, verify_manifest};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[test]
fn every_vector_gets_its_verdict() {
    let v: Value = serde_json::from_str(include_str!("../vectors/chains.json")).unwrap();
    let src = v["src"].as_str().unwrap();
    let chains = v["chains"].as_array().unwrap();
    assert!(chains.len() >= 9, "the vector file lost chains");
    for c in chains {
        let name = c["name"].as_str().unwrap();
        let e = &c["expect"];
        let mut w = Walker::new(src);
        let mut broke = None;
        for (n, line) in c["lines"].as_array().unwrap().iter().enumerate() {
            if let Err(b) = w.push(line.as_str().unwrap().as_bytes()) {
                broke = Some((n + 1, b));
                break;
            }
        }
        let s = w.state();
        assert_eq!(s.records, e["records"].as_u64().unwrap(), "{name}");
        match (e.get("broken"), broke) {
            (None, None) => {
                assert_eq!(s.first_seq, e["first_seq"].as_u64(), "{name}");
                assert_eq!(s.last_seq, e["last_seq"].as_u64(), "{name}");
                assert_eq!(s.starts_mid_chain, e["first_seq"] != 1, "{name}");
            }
            (Some(want), Some((line, b))) => {
                assert_eq!(line as u64, want["line"].as_u64().unwrap(), "{name}");
                assert_eq!(b.seq, want["seq"].as_u64(), "{name}");
                assert_eq!(b.reason, want["reason"].as_str().unwrap(), "{name}");
            }
            (want, got) => panic!("{name}: expected {want:?}, got {got:?}"),
        }
    }
}

fn digest(b: &[u8]) -> Sha256Digest {
    Sha256Digest(Sha256::digest(b).into())
}

/// As `clampd ci finalize` writes it: plain hex, the manifest not listed.
#[test]
fn a_manifest_matches_only_the_files_it_lists_unchanged() {
    let files: [(&str, &[u8]); 2] = [
        ("evidence-ci-1-20270101.jsonl", b"{}\n"),
        ("bodies.jsonl", b""),
    ];
    let listed: Vec<Value> = files
        .iter()
        .map(|(n, b)| serde_json::json!({ "name": n, "sha256": hex::encode(Sha256::digest(b)) }))
        .collect();
    let manifest = serde_json::to_vec_pretty(&serde_json::json!({
        "v": 1, "run": "acme/app#42.1", "chain": "intact (1 records)", "files": listed,
    }))
    .unwrap();
    let got: BTreeMap<String, Sha256Digest> = files
        .iter()
        .map(|(n, b)| ((*n).to_owned(), digest(b)))
        .collect();
    let r = verify_manifest(&manifest, &got);
    assert!(r.ok(), "{r:?}");
    assert_eq!(r.manifest.unwrap().run, "acme/app#42.1");

    let mut changed = got.clone();
    changed.insert("bodies.jsonl".into(), digest(b"x"));
    assert_eq!(
        verify_manifest(&manifest, &changed).problems,
        ["changed: bodies.jsonl"]
    );
    let mut extra = got.clone();
    extra.insert("notes.txt".into(), digest(b""));
    assert_eq!(
        verify_manifest(&manifest, &extra).problems,
        ["not in the manifest: notes.txt"]
    );
    let mut gone = got.clone();
    gone.remove("bodies.jsonl");
    assert_eq!(
        verify_manifest(&manifest, &gone).problems,
        ["missing: bodies.jsonl"]
    );
    let r = verify_manifest(b"not json", &got);
    assert!(!r.ok() && r.manifest.is_none());
}

/// Any chunking gives the same lines, a line over MAX_LINE is reported, and
/// nothing of it is kept.
#[test]
fn a_line_feed_gives_the_same_lines_for_any_chunk_size() {
    use clampd_evidence::{Fed, LineFeed, MAX_LINE};
    let text = b"one\ntwo\n\nfour\nlast";
    let want: Vec<(usize, Vec<u8>)> = vec![
        (1, b"one".to_vec()),
        (2, b"two".to_vec()),
        (3, vec![]),
        (4, b"four".to_vec()),
        (5, b"last".to_vec()),
    ];
    for size in 1..=text.len() {
        let mut got = Vec::new();
        let mut f = LineFeed::new();
        let mut take = |x: Fed<'_>| {
            if let Fed::Line(n, l) = x {
                got.push((n, l.to_vec()));
            }
            true
        };
        for c in text.chunks(size) {
            assert!(f.push(c, &mut take));
        }
        assert!(f.finish(&mut take));
        assert_eq!(got, want, "chunk size {size}");
    }

    let long = vec![b'x'; MAX_LINE + 1];
    let mut seen = Vec::new();
    let mut f = LineFeed::new();
    for c in long.chunks(4096) {
        f.push(c, |x| {
            seen.push(matches!(x, Fed::TooLong(_)));
            true
        });
    }
    f.push(b"\nok\n", |x| {
        seen.push(match x {
            Fed::TooLong(n) => n == 1,
            Fed::Line(n, l) => n == 2 && l == b"ok",
        });
        true
    });
    assert_eq!(seen, [true, true]);
    // A break stops the feed.
    let mut f = LineFeed::new();
    let mut n = 0;
    assert!(!f.push(b"a\nb\nc\n", |_| {
        n += 1;
        n < 2
    }));
    assert_eq!(n, 2);
}
