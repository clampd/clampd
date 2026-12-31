//! Evidence chain: append, verify, tampering, crashes, erasure, retention
//! (doc 03 §6, doc 10 §8, doc 10 §16 "Evidence: chain verify, a broken link
//! found, erasure").

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use clampd_local::evidence::{self, Durability, Entry, EvidenceLog, Kind, Record};
use common::*;
use serde_json::{Map, json};

const DAY: i64 = 86_400_000;
const TEN: &str = "ten_0193f7c2a1b27c3d8e4f5a6b7c8d9e01";

fn meta(verdict: &str) -> Map<String, serde_json::Value> {
    let mut m = Map::new();
    m.insert("verdict".into(), json!(verdict));
    m.insert("rules".into(), json!(["clampd.tier.guard_attended"]));
    m
}

fn entry<'a>(at: i64, body: &'a [u8]) -> Entry<'a> {
    Entry {
        kind: Kind::Decision,
        ten: TEN,
        at,
        meta: meta("hold"),
        body,
    }
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    v.sort();
    v
}

fn lines(p: &Path) -> Vec<String> {
    fs::read_to_string(p)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn one(dir: &Path, store: Option<&clampd_local::Store>) -> evidence::ChainReport {
    let mut r = evidence::verify(dir, None, store).unwrap();
    assert_eq!(r.len(), 1, "{r:?}");
    r.remove(0)
}

#[test]
fn records_chain_across_days_and_verify() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let ev = dir.path().join("evidence");
    let log = EvidenceLog::new(&ev, "dev-0123456789abcdef", Durability::Plain).unwrap();
    let mut recs = Vec::new();
    for i in 0..3 {
        recs.push(
            log.append(&entry(NOW + i, b"Read /x"), Some(&store))
                .unwrap(),
        );
    }
    recs.push(log.append(&entry(NOW + DAY, b""), Some(&store)).unwrap());
    assert_eq!(recs.iter().map(|r| r.seq).collect::<Vec<_>>(), [1, 2, 3, 4]);
    assert_eq!(recs[0].prev, evidence::genesis("dev-0123456789abcdef", NOW));
    assert!(recs.windows(2).all(|w| w[1].prev == w[0].hash));
    let names: Vec<String> = files(&ev)
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        [
            "evidence-dev-0123456789abcdef-20261222.jsonl",
            "evidence-dev-0123456789abcdef-20261223.jsonl"
        ]
    );
    // The line format is the record, fields in the documented order.
    let first = &lines(&files(&ev)[0])[0];
    assert!(
        first
            .starts_with(r#"{"v":1,"src":"dev-0123456789abcdef","seq":1,"kind":"decision","ten":"#),
        "{first}"
    );
    let r = one(&ev, Some(&store));
    assert!(r.intact(), "{r:?}");
    assert_eq!(
        (r.records, r.first_seq, r.last_seq, r.files),
        (4, Some(1), Some(4), 2)
    );
    assert_eq!(r.head, Some(recs[3].hash));
    assert!(!r.starts_mid_chain && !r.torn_tail);
    assert_eq!(r.missing_bodies, 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&files(&ev)[0]).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&ev).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}

#[test]
fn a_changed_record_is_found() {
    let dir = tempfile::tempdir().unwrap();
    let log = EvidenceLog::new(dir.path(), "dev-a", Durability::Plain).unwrap();
    for i in 0..5 {
        log.append(&entry(NOW + i, b""), None).unwrap();
    }
    let f = &files(dir.path())[0];
    let text = fs::read_to_string(f).unwrap();
    // Turn the third record's hold into an allow, keeping its hashes.
    let mut ls: Vec<String> = text.lines().map(str::to_owned).collect();
    ls[2] = ls[2].replace(r#""verdict":"hold""#, r#""verdict":"allow""#);
    fs::write(f, ls.join("\n") + "\n").unwrap();
    let r = one(dir.path(), None);
    let b = r.broken.as_ref().unwrap();
    assert_eq!(
        (b.line, b.seq, b.reason.as_str()),
        (3, Some(3), "record was changed (hash mismatch)")
    );
    assert_eq!(
        r.records, 2,
        "records after the break are not counted as verified"
    );

    // Recomputing that record's hash breaks the link to the next one instead.
    let mut rec: Record = serde_json::from_str(&ls[2]).unwrap();
    rec.hash = evidence::record_hash(&rec).unwrap();
    ls[2] = serde_json::to_string(&rec).unwrap();
    fs::write(f, ls.join("\n") + "\n").unwrap();
    let b = one(dir.path(), None).broken.unwrap();
    assert_eq!(
        (b.line, b.reason.as_str()),
        (4, "does not link to the previous record")
    );
}

#[test]
fn deleted_records_and_deleted_days_are_found() {
    let dir = tempfile::tempdir().unwrap();
    let log = EvidenceLog::new(dir.path(), "dev-a", Durability::Plain).unwrap();
    for d in 0..3 {
        for i in 0..2 {
            log.append(&entry(NOW + d * DAY + i, b""), None).unwrap();
        }
    }
    let fs_ = files(dir.path());
    // Remove the middle day: the chain jumps from seq 2 to seq 5.
    let saved = fs::read(&fs_[1]).unwrap();
    fs::remove_file(&fs_[1]).unwrap();
    let b = one(dir.path(), None).broken.unwrap();
    assert_eq!(
        (b.seq, b.reason.as_str()),
        (Some(5), "records missing or out of order")
    );
    fs::write(&fs_[1], saved).unwrap();
    assert!(one(dir.path(), None).intact());
    // Remove one line inside a day.
    let mut ls = lines(&fs_[0]);
    ls.remove(0);
    fs::write(&fs_[0], ls.join("\n") + "\n").unwrap();
    // The first record is now seq 2: that reads as pruned, and verify says so.
    let r = one(dir.path(), None);
    assert!(
        r.intact() && r.starts_mid_chain && r.first_seq == Some(2),
        "{r:?}"
    );
    // But a removed line in the middle is a break.
    let mut ls = lines(&fs_[2]);
    let last = ls.pop().unwrap();
    ls.pop();
    ls.push(last);
    fs::write(&fs_[2], ls.join("\n") + "\n").unwrap();
    assert!(one(dir.path(), None).broken.is_some());
}

/// Doc 26 V5: with the database, deleting the newest records, the newest
/// day or every file is found; without it, it cannot be.
#[test]
fn deleting_the_end_of_the_chain_is_found_with_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let ev = dir.path().join("ev");
    let log = EvidenceLog::new(&ev, "dev-a", Durability::Plain).unwrap();
    for d in 0..2 {
        for i in 0..3 {
            log.append(&entry(NOW + d * DAY + i, b""), Some(&store))
                .unwrap();
        }
    }
    assert!(one(&ev, Some(&store)).intact());
    let fs_ = files(&ev);
    let saved = fs::read(&fs_[1]).unwrap();

    // The newest two records.
    let mut ls = lines(&fs_[1]);
    ls.truncate(1);
    fs::write(&fs_[1], ls.join("\n") + "\n").unwrap();
    assert!(one(&ev, None).intact(), "no store: cannot tell");
    let b = one(&ev, Some(&store)).broken.unwrap();
    assert_eq!((b.seq, b.line), (Some(5), 2), "{b:?}");
    assert!(
        b.reason.contains("stops at record 4, it reached 6"),
        "{b:?}"
    );

    // The newest day.
    fs::remove_file(&fs_[1]).unwrap();
    let b = one(&ev, Some(&store)).broken.unwrap();
    assert!(b.reason.contains("stops at record 3"), "{b:?}");

    // The last record changed and its own hash recomputed: it still links
    // to the one before, but is not the record the database names.
    fs::write(&fs_[1], &saved).unwrap();
    let mut ls = lines(&fs_[1]);
    let mut last: Record = serde_json::from_str(ls.last().unwrap()).unwrap();
    last.meta.insert("verdict".into(), json!("allow"));
    last.hash = evidence::record_hash(&last).unwrap();
    *ls.last_mut().unwrap() = serde_json::to_string(&last).unwrap();
    fs::write(&fs_[1], ls.join("\n") + "\n").unwrap();
    let b = one(&ev, Some(&store)).broken.unwrap();
    assert_eq!(b.reason, "the last record is not the one that was written");

    // Every file.
    for f in files(&ev) {
        fs::remove_file(f).unwrap();
    }
    let r = evidence::verify(&ev, None, Some(&store)).unwrap();
    assert_eq!(r.len(), 1, "{r:?}");
    assert!(
        r[0].broken.as_ref().unwrap().reason.contains("every file"),
        "{r:?}"
    );
    assert!(evidence::verify(&ev, None, None).unwrap().is_empty());
}

#[test]
fn a_forged_first_record_is_found() {
    let dir = tempfile::tempdir().unwrap();
    let log = EvidenceLog::new(dir.path(), "dev-a", Durability::Plain).unwrap();
    log.append(&entry(NOW, b""), None).unwrap();
    let f = &files(dir.path())[0];
    let mut rec: Record = serde_json::from_str(&lines(f)[0]).unwrap();
    rec.at += 1; // a different time needs a different genesis
    rec.hash = evidence::record_hash(&rec).unwrap();
    fs::write(f, serde_json::to_string(&rec).unwrap() + "\n").unwrap();
    let b = one(dir.path(), None).broken.unwrap();
    assert_eq!(b.reason, "first record does not start the chain");
}

#[test]
fn a_crash_mid_write_is_repaired_and_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let log = EvidenceLog::new(dir.path(), "dev-a", Durability::Full).unwrap();
    log.append(&entry(NOW, b""), None).unwrap();
    let f = files(dir.path())[0].clone();
    let mut text = fs::read(&f).unwrap();
    text.extend_from_slice(br#"{"v":1,"src":"dev-a","seq":2,"ki"#);
    fs::write(&f, &text).unwrap();
    let r = one(dir.path(), None);
    assert!(
        r.intact() && r.torn_tail,
        "a torn tail is reported, not a break: {r:?}"
    );

    let rec = log.append(&entry(NOW + 5, b""), None).unwrap();
    let ls = lines(&f);
    assert_eq!(ls.len(), 3);
    let recovered: Record = serde_json::from_str(&ls[1]).unwrap();
    assert_eq!(recovered.kind, "recovered");
    assert_eq!(recovered.meta["truncated_bytes"], json!(32));
    assert_eq!((recovered.seq, rec.seq), (2, 3));
    let r = one(dir.path(), None);
    assert!(r.intact() && !r.torn_tail && r.records == 3, "{r:?}");
}

#[test]
fn an_unreadable_last_line_is_skipped_by_the_writer_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let log = EvidenceLog::new(dir.path(), "dev-a", Durability::Plain).unwrap();
    log.append(&entry(NOW, b""), None).unwrap();
    let f = files(dir.path())[0].clone();
    let mut text = fs::read_to_string(&f).unwrap();
    text.push_str("garbage\n");
    fs::write(&f, text).unwrap();
    // The hook keeps writing (evidence never blocks the agent)...
    let rec = log.append(&entry(NOW + 1, b""), None).unwrap();
    assert_eq!(rec.seq, 2);
    // ...and verify points at the damage.
    let b = one(dir.path(), None).broken.unwrap();
    assert_eq!((b.line, b.reason.as_str()), (2, "unreadable record"));
}

#[test]
fn erasure_keeps_the_chain_and_is_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let ev = dir.path().join("ev");
    let log = EvidenceLog::new(&ev, "dev-a", Durability::Plain).unwrap();
    let rec = log
        .append(
            &entry(NOW, b"Read /home/dev/.aws/credentials"),
            Some(&store),
        )
        .unwrap();
    assert!(evidence::erase(&log, &store, &rec.body_hash, TEN, NOW + 10).unwrap());
    assert!(!evidence::erase(&log, &store, &rec.body_hash, TEN, NOW + 11).unwrap());
    let r = one(&ev, Some(&store));
    assert!(r.intact(), "{r:?}");
    assert_eq!((r.records, r.erased_bodies), (2, 1));
    let tomb: Record = serde_json::from_str(&lines(&files(&ev)[0])[1]).unwrap();
    assert_eq!(tomb.kind, "erasure");
    assert_eq!(tomb.meta["body"], json!(rec.body_hash.to_string()));
}

#[test]
fn altered_and_missing_bodies_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let ev = dir.path().join("ev");
    let log = EvidenceLog::new(&ev, "dev-a", Durability::Plain).unwrap();
    let a = log.append(&entry(NOW, b"body a"), Some(&store)).unwrap();
    log.append(&entry(NOW + 1, b"body b"), None).unwrap(); // not stored
    let c = rusqlite::Connection::open(store.path()).unwrap();
    c.execute(
        "UPDATE evidence_bodies SET body = x'00' WHERE body_hash = ?1",
        [a.body_hash.0.as_slice()],
    )
    .unwrap();
    let r = one(&ev, Some(&store));
    assert_eq!((r.altered_bodies, r.missing_bodies), (1, 1));
    assert!(!r.intact());
}

#[test]
fn retention_prunes_old_days_and_verify_starts_mid_chain() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let ev = dir.path().join("ev");
    let log = EvidenceLog::new(&ev, "dev-a", Durability::Plain).unwrap();
    for d in 0..5 {
        log.append(&entry(NOW + d * DAY, b"x"), Some(&store))
            .unwrap();
    }
    let removed = log.prune(2, NOW + 4 * DAY, Some(&store)).unwrap();
    assert_eq!(removed.len(), 2, "{removed:?}");
    let r = one(&ev, Some(&store));
    assert!(r.intact() && r.starts_mid_chain, "{r:?}");
    assert_eq!((r.first_seq, r.records), (Some(3), 3));
    // The newest file is never pruned, so the chain head survives.
    assert_eq!(log.prune(0, NOW + 100 * DAY, None).unwrap().len(), 2);
    assert_eq!(files(&ev).len(), 1);
    assert_eq!(
        log.append(&entry(NOW + 100 * DAY, b""), None).unwrap().seq,
        6
    );
    // `since` skips earlier days in the same way.
    let r = evidence::verify(&ev, Some(20_400_000), None).unwrap();
    assert!(r.is_empty());
}

#[test]
fn a_clock_that_goes_back_appends_to_the_newest_day() {
    let dir = tempfile::tempdir().unwrap();
    let log = EvidenceLog::new(dir.path(), "dev-a", Durability::Plain).unwrap();
    log.append(&entry(NOW + DAY, b""), None).unwrap();
    log.append(&entry(NOW, b""), None).unwrap();
    assert_eq!(files(dir.path()).len(), 1);
    assert!(one(dir.path(), None).intact());
}

#[test]
fn parallel_writers_keep_one_chain() {
    let dir = tempfile::tempdir().unwrap();
    let ev = dir.path().to_path_buf();
    let threads: Vec<_> = (0..8)
        .map(|t| {
            let ev = ev.clone();
            std::thread::spawn(move || {
                // Each thread is its own writer, like a separate hook process.
                let log = EvidenceLog::new(&ev, "dev-a", Durability::Plain).unwrap();
                for i in 0..25 {
                    log.append(&entry(NOW + t * 100 + i, b""), None).unwrap();
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    let r = one(&ev, None);
    assert!(r.intact(), "{r:?}");
    assert_eq!((r.records, r.last_seq), (200, Some(200)));
}

#[test]
fn source_ids_are_checked() {
    let dir = tempfile::tempdir().unwrap();
    for bad in ["", "a/b", "../x", "a b", &"x".repeat(65)] {
        assert!(
            EvidenceLog::new(dir.path(), bad, Durability::Plain).is_err(),
            "{bad:?}"
        );
    }
}

/// OI-180: in `dev` a record that allowed a call waits for the next synced
/// record, or for the last sync to be 10 s old; the store's head moves only
/// with a synced record, so a power cut that loses the unsynced lines is
/// not read as records cut from the end. `managed` syncs every record.
#[test]
fn allowed_records_wait_for_a_sync_and_the_head_follows_synced_ones() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let ev = dir.path().join("ev");
    let log = EvidenceLog::new(&ev, "dev-a", Durability::Plain).unwrap();
    let allow = |at: i64| Entry {
        kind: Kind::Decision,
        ten: TEN,
        at,
        meta: meta("allow"),
        body: b"",
    };
    let head = |s: &clampd_local::Store| {
        let h = s.evidence_heads().unwrap();
        (h[0].1, s.evidence_head_at("dev-a").unwrap())
    };
    log.append(&entry(NOW, b""), Some(&store)).unwrap();
    log.append(&allow(NOW + 1_000), Some(&store)).unwrap();
    log.append(&allow(NOW + 2_000), Some(&store)).unwrap();
    assert_eq!(head(&store), (1, Some(NOW)), "the allows wait");
    assert!(one(&ev, Some(&store)).intact());

    // A power cut lost the two unsynced lines: still intact.
    let f = files(&ev).remove(0);
    let saved = fs::read(&f).unwrap();
    fs::write(&f, lines(&f)[0].clone() + "\n").unwrap();
    assert!(one(&ev, Some(&store)).intact());
    fs::write(&f, &saved).unwrap();

    // Ten seconds after the last sync an allow is synced, and a stop always.
    log.append(&allow(NOW + 10_000), Some(&store)).unwrap();
    assert_eq!(head(&store), (4, Some(NOW + 10_000)));
    log.append(&allow(NOW + 11_000), Some(&store)).unwrap();
    log.append(&entry(NOW + 12_000, b""), Some(&store)).unwrap();
    assert_eq!(head(&store), (6, Some(NOW + 12_000)));
    // Without the store, every record is synced.
    log.append(&allow(NOW + 13_000), None).unwrap();
    assert!(one(&ev, Some(&store)).intact());

    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let ev = dir.path().join("ev");
    let log = EvidenceLog::new(&ev, "dev-a", Durability::Full).unwrap();
    log.append(&entry(NOW, b""), Some(&store)).unwrap();
    log.append(&allow(NOW + 1_000), Some(&store)).unwrap();
    assert_eq!(
        head(&store),
        (2, Some(NOW + 1_000)),
        "managed syncs every record"
    );
}
