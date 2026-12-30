//! `state.db` behaviour the hook relies on (doc 10 §4, §5, §6).

mod common;

use clampd_local::{
    ApprovalRequest, ApprovalStatus, Body, ResolveError, SESSION_TTL_MS, SavedSession, Store,
    StoreError,
};
use common::*;

const SES: &str = "ses_0193f7c2a1b27c3d8e4f5a6b7c8d9e04";

#[test]
fn opens_owner_only_with_wal_and_migrates_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("clampd").join("state.db");
    let s = Store::open(&path).unwrap();
    assert_eq!(s.schema_version().unwrap(), 5);
    let mode: String = rusqlite_mode(&path);
    assert_eq!(mode, "wal");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(m(&path), 0o600);
        assert_eq!(m(path.parent().unwrap()), 0o700);
    }
    let src = s.source_id().unwrap();
    drop(s);
    // An existing directory is not changed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let shared = dir.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
        drop(Store::open(&shared.join("state.db")).unwrap());
        assert_eq!(
            std::fs::metadata(&shared).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }
    let s = Store::open(&path).unwrap(); // second open: no migration error
    assert_eq!(s.source_id().unwrap(), src, "the device id is created once");
    assert!(src.starts_with("dev-") && src.len() == 20);
}

fn rusqlite_mode(path: &std::path::Path) -> String {
    let c = rusqlite::Connection::open(path).unwrap();
    c.query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn a_newer_schema_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    drop(Store::open(&path).unwrap());
    let c = rusqlite::Connection::open(&path).unwrap();
    c.execute(
        "UPDATE meta SET value = '99' WHERE key = 'schema_version'",
        [],
    )
    .unwrap();
    drop(c);
    match Store::open(&path) {
        Err(StoreError::NewerSchema {
            found: 99,
            known: 5,
        }) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn sessions_save_with_compare_and_swap() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(&dir);
    let k = key(SES);
    assert_eq!(s.session(&k, NOW).unwrap(), None);
    let mut st = state(SES);
    let b = baseline();
    s.save_session(
        SavedSession {
            state: &st,
            baseline: &b,
            expected_seq: None,
        },
        NOW,
    )
    .unwrap();
    let got = s.session(&k, NOW).unwrap().unwrap();
    assert_eq!((got.seq, &got.state), (0, &st));
    assert_eq!(s.baseline(&b.key).unwrap().as_ref(), Some(&b));

    // A writer that read seq 0 wins; a second writer that also read 0 loses.
    st.seq = 1;
    s.save_session(
        SavedSession {
            state: &st,
            baseline: &b,
            expected_seq: Some(0),
        },
        NOW + 1,
    )
    .unwrap();
    let mut stale = st.clone();
    stale.seq = 1;
    let e = s.save_session(
        SavedSession {
            state: &stale,
            baseline: &b,
            expected_seq: Some(0),
        },
        NOW + 2,
    );
    assert!(matches!(e, Err(StoreError::Conflict)), "{e:?}");
    // Inserting where a live row exists is a conflict too.
    let e = s.save_session(
        SavedSession {
            state: &stale,
            baseline: &b,
            expected_seq: None,
        },
        NOW + 2,
    );
    assert!(matches!(e, Err(StoreError::Conflict)), "{e:?}");
    assert_eq!(s.session(&k, NOW + 3).unwrap().unwrap().seq, 1);
}

#[test]
fn sessions_expire_a_day_after_the_last_call() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(&dir);
    let k = key(SES);
    let st = state(SES);
    s.save_session(
        SavedSession {
            state: &st,
            baseline: &baseline(),
            expected_seq: None,
        },
        NOW,
    )
    .unwrap();
    assert!(s.session(&k, NOW + SESSION_TTL_MS - 1).unwrap().is_some());
    let later = NOW + SESSION_TTL_MS;
    assert_eq!(s.session(&k, later).unwrap(), None);
    // An expired row is replaced as if absent, and pruning removes it.
    s.save_session(
        SavedSession {
            state: &st,
            baseline: &baseline(),
            expected_seq: None,
        },
        later,
    )
    .unwrap();
    assert!(s.session(&k, later).unwrap().is_some());
}

#[test]
fn idempotent_answers_and_the_race_between_two_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(&dir);
    let id = ("claude-code", "ses-1", "toolu_01");
    assert_eq!(
        s.seen(id.0, id.1, id.2, 600_000, i64::MIN, NOW).unwrap(),
        None
    );
    assert_eq!(
        s.remember(id, b"deny:x", 600_000, i64::MIN, NOW).unwrap(),
        None
    );
    assert_eq!(
        s.seen(id.0, id.1, id.2, 600_000, i64::MIN, NOW + 1)
            .unwrap()
            .as_deref(),
        Some(&b"deny:x"[..])
    );
    // A second hook that decided the same call gets the first answer back.
    assert_eq!(
        s.remember(id, b"allow", 600_000, i64::MIN, NOW + 2)
            .unwrap()
            .as_deref(),
        Some(&b"deny:x"[..])
    );
    // A binding key only counts within 2 s.
    let bk = ("claude-code", "ses-1", "bnd:sha256:aa");
    s.remember(bk, b"allow", 2_000, i64::MIN, NOW).unwrap();
    assert!(
        s.seen(bk.0, bk.1, bk.2, 2_000, i64::MIN, NOW + 1_999)
            .unwrap()
            .is_some()
    );
    assert!(
        s.seen(bk.0, bk.1, bk.2, 2_000, i64::MIN, NOW + 2_000)
            .unwrap()
            .is_none()
    );
    // Nothing is remembered for more than 10 minutes, whatever is asked.
    assert!(
        s.seen(id.0, id.1, id.2, i64::MAX, i64::MIN, NOW + 600_000)
            .unwrap()
            .is_none()
    );
}

#[test]
fn trust_is_for_one_tree_hash() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(&dir);
    let root = "/work/repo";
    assert!(!s.is_trusted(root, &digest(1)).unwrap());
    s.trust(root, &digest(1), NOW).unwrap();
    assert!(s.is_trusted(root, &digest(1)).unwrap());
    assert!(
        !s.is_trusted(root, &digest(2)).unwrap(),
        "a change after trust is not trusted"
    );
    assert!(!s.is_trusted("/work/other", &digest(1)).unwrap());
    s.trust(root, &digest(2), NOW + 1).unwrap();
    assert_eq!(s.trusted_hash(root).unwrap(), Some(digest(2)));
    assert!(s.untrust(root).unwrap());
    assert!(!s.untrust(root).unwrap());
    assert!(!s.is_trusted(root, &digest(2)).unwrap());
}

#[test]
fn verified_bundle_digests() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(&dir);
    assert!(!s.is_verified(&digest(7)).unwrap());
    s.mark_verified(&digest(7), NOW).unwrap();
    s.mark_verified(&digest(7), NOW + 1).unwrap();
    assert!(s.is_verified(&digest(7)).unwrap());
    assert!(!s.is_verified(&digest(8)).unwrap());
}

#[test]
fn bodies_are_erasable_and_stay_erased() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(&dir);
    let h = digest(3);
    assert_eq!(s.body(&h).unwrap(), Body::Missing);
    s.put_body(&h, b"Read ~/.aws/credentials", NOW).unwrap();
    assert_eq!(
        s.body(&h).unwrap(),
        Body::Present(b"Read ~/.aws/credentials".to_vec())
    );
    assert!(s.erase_body(&h, NOW + 5).unwrap());
    assert!(!s.erase_body(&h, NOW + 6).unwrap());
    s.put_body(&h, b"again", NOW + 7).unwrap();
    assert_eq!(
        s.body(&h).unwrap(),
        Body::Erased(NOW + 5),
        "storing again does not undo an erasure"
    );
    assert_eq!(s.prune_bodies(NOW + 1).unwrap(), 1);
    assert_eq!(s.body(&h).unwrap(), Body::Missing);
}

#[test]
fn a_lock_held_by_another_process_times_out_as_busy() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let mut s = Store::open(&path).unwrap();
    let other = rusqlite::Connection::open(&path).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let start = std::time::Instant::now();
    let st = state(SES);
    let e = s
        .save_session(
            SavedSession {
                state: &st,
                baseline: &baseline(),
                expected_seq: None,
            },
            NOW,
        )
        .unwrap_err();
    let waited = start.elapsed();
    assert!(e.is_busy(), "{e:?}");
    assert!(
        waited >= std::time::Duration::from_millis(1900),
        "{waited:?}"
    );
    assert!(
        waited < std::time::Duration::from_secs(4),
        "the hook's 5 s deadline holds: {waited:?}"
    );
    other.execute_batch("ROLLBACK").unwrap();
    s.save_session(
        SavedSession {
            state: &st,
            baseline: &baseline(),
            expected_seq: None,
        },
        NOW,
    )
    .unwrap();
}

fn request(binding: u8) -> ApprovalRequest {
    ApprovalRequest {
        client: "claude-code".into(),
        session: "ses-1".into(),
        binding: digest(binding),
        tool: "Read".into(),
        summary: "Read /home/dev/.aws/credentials".into(),
        reasons: vec!["policy.clampd.tier.guard_attended".into()],
        remember: Vec::new(),
        root: None,
    }
}

#[test]
fn hold_approve_retry_allows_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(&dir);
    let a = s.open_approval(&request(1), i64::MIN, NOW).unwrap();
    assert_eq!(a.status, ApprovalStatus::Pending);
    assert_eq!(a.code.len(), 5);
    assert!(
        a.code
            .bytes()
            .all(|b| clampd_local::CODE_ALPHABET.contains(&b)),
        "{}",
        a.code
    );
    // A retry while pending keeps the same code.
    assert_eq!(
        s.open_approval(&request(1), i64::MIN, NOW + 1_000)
            .unwrap()
            .code,
        a.code
    );
    assert_eq!(s.open_approvals(NOW + 1_000).unwrap().len(), 1);

    // The user types it in lower case with spaces.
    let typed = format!(" {} ", a.code.to_lowercase());
    let ok = s
        .resolve(&typed, true, "user", NOW + 60_000)
        .unwrap()
        .unwrap();
    assert_eq!(ok.status, ApprovalStatus::Approved);
    assert_eq!(ok.expires_at, NOW + 60_000 + clampd_local::APPROVAL_TTL_MS);
    assert!(s.open_approvals(NOW + 60_000).unwrap().is_empty());

    // The retry finds it, consumes it once; a second retry does not.
    let found = s
        .approval_for("ses-1", &digest(1), i64::MIN, NOW + 61_000)
        .unwrap()
        .unwrap();
    assert_eq!(found.status, ApprovalStatus::Approved);
    assert!(s.consume(&found.code, NOW + 61_000).unwrap());
    assert!(!s.consume(&found.code, NOW + 61_001).unwrap());
    // Used is still seen, so the same call again is not refused first.
    assert_eq!(
        s.approval_for("ses-1", &digest(1), i64::MIN, NOW + 61_002)
            .unwrap()
            .map(|a| a.status),
        Some(ApprovalStatus::Used)
    );
    // The next hold of the same call opens a new approval.
    let again = s
        .open_approval(&request(1), i64::MIN, NOW + 62_000)
        .unwrap();
    assert_eq!(again.status, ApprovalStatus::Pending);
}

#[test]
fn a_call_refused_first_is_held_with_the_same_code_when_sent_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(&dir);
    let r = s.refuse_first(&request(1), i64::MIN, NOW).unwrap();
    assert_eq!(r.status, ApprovalStatus::Refused);
    // The user has not seen it: not listed, and its code cannot be approved.
    assert!(s.open_approvals(NOW + 1).unwrap().is_empty());
    assert_eq!(
        s.resolve(&r.code, true, "user", NOW + 1).unwrap(),
        Err(ResolveError::NotPending(ApprovalStatus::Refused))
    );
    assert_eq!(
        s.approval_for("ses-1", &digest(1), i64::MIN, NOW + 1)
            .unwrap()
            .map(|a| a.status),
        Some(ApprovalStatus::Refused)
    );
    // Refusing again changes nothing.
    assert_eq!(s.refuse_first(&request(1), i64::MIN, NOW + 2).unwrap(), r);
    // The same call again: pending from now, with the same code.
    let held = s.open_approval(&request(1), i64::MIN, NOW + 5_000).unwrap();
    assert_eq!(held.code, r.code);
    assert_eq!(held.status, ApprovalStatus::Pending);
    assert_eq!(held.requested_at, NOW + 5_000);
    assert_eq!(held.expires_at, NOW + 5_000 + clampd_local::APPROVAL_TTL_MS);
    assert_eq!(s.open_approvals(NOW + 5_001).unwrap(), vec![held.clone()]);
    assert!(
        s.resolve(&r.code, true, "user", NOW + 6_000)
            .unwrap()
            .is_ok()
    );
}

#[test]
fn a_refusal_lasts_as_long_as_an_approval() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(&dir);
    s.refuse_first(&request(1), i64::MIN, NOW).unwrap();
    let later = NOW + clampd_local::APPROVAL_TTL_MS;
    assert_eq!(
        s.approval_for("ses-1", &digest(1), i64::MIN, later)
            .unwrap(),
        None
    );
    assert_eq!(
        s.refuse_first(&request(1), i64::MIN, later).unwrap().status,
        ApprovalStatus::Refused
    );
}

#[test]
fn an_approval_covers_only_its_own_call() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(&dir);
    let a = s.open_approval(&request(1), i64::MIN, NOW).unwrap();
    s.resolve(&a.code, true, "user", NOW + 1).unwrap().unwrap();
    assert_eq!(
        s.approval_for("ses-1", &digest(2), i64::MIN, NOW + 2)
            .unwrap(),
        None,
        "other arguments"
    );
    assert_eq!(
        s.approval_for("ses-2", &digest(1), i64::MIN, NOW + 2)
            .unwrap(),
        None,
        "other session"
    );
    let b = s.open_approval(&request(2), i64::MIN, NOW + 3).unwrap();
    assert_ne!(a.code, b.code);
}

#[test]
fn denied_and_expired_approvals() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(&dir);
    let a = s.open_approval(&request(1), i64::MIN, NOW).unwrap();
    let d = s.resolve(&a.code, false, "user", NOW + 1).unwrap().unwrap();
    assert_eq!(d.status, ApprovalStatus::Denied);
    // The retry is told it was denied, and cannot consume it.
    assert_eq!(
        s.approval_for("ses-1", &digest(1), i64::MIN, NOW + 2)
            .unwrap()
            .unwrap()
            .status,
        ApprovalStatus::Denied
    );
    assert!(!s.consume(&a.code, NOW + 2).unwrap());
    assert_eq!(
        s.resolve(&a.code, true, "user", NOW + 3).unwrap(),
        Err(ResolveError::NotPending(ApprovalStatus::Denied))
    );
    assert_eq!(
        s.resolve("ZZZZZ", true, "user", NOW).unwrap(),
        Err(ResolveError::NotFound)
    );

    // Pending for 10 minutes, then it cannot be approved.
    let p = s.open_approval(&request(5), i64::MIN, NOW).unwrap();
    let late = NOW + clampd_local::APPROVAL_TTL_MS;
    assert_eq!(
        s.resolve(&p.code, true, "user", late).unwrap(),
        Err(ResolveError::Expired)
    );
    // Approved but unused for 10 minutes: not usable.
    let q = s.open_approval(&request(6), i64::MIN, NOW).unwrap();
    s.resolve(&q.code, true, "user", NOW + 1).unwrap().unwrap();
    assert!(
        !s.consume(&q.code, NOW + 1 + clampd_local::APPROVAL_TTL_MS)
            .unwrap()
    );
}

#[test]
fn an_unknown_stored_state_is_not_approved() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let mut s = Store::open(&path).unwrap();
    let a = s.open_approval(&request(1), i64::MIN, NOW).unwrap();
    let c = rusqlite::Connection::open(&path).unwrap();
    c.execute("UPDATE approvals_local SET state = 42", [])
        .unwrap();
    assert_eq!(
        s.approval(&a.code).unwrap().unwrap().status,
        ApprovalStatus::Unspecified
    );
    assert!(!s.consume(&a.code, NOW + 1).unwrap());
    assert_eq!(
        s.approval_for("ses-1", &digest(1), i64::MIN, NOW + 1)
            .unwrap(),
        None
    );
}

#[test]
fn once_every_is_once_per_period() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(&dir);
    assert!(s.once_every("prune", 1_000, NOW).unwrap());
    assert!(!s.once_every("prune", 1_000, NOW + 999).unwrap());
    assert!(s.once_every("other", 1_000, NOW + 999).unwrap());
    assert!(s.once_every("prune", 1_000, NOW + 1_000).unwrap());
    assert!(
        s.once_every("prune", 1_000, NOW - 5).unwrap(),
        "a clock that went back runs it"
    );
}

#[test]
fn mcp_pins_keep_the_first_sighting_and_survive_an_upgrade() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    // A database from before the MCP wrapper (schema 1).
    drop(Store::open(&path).unwrap());
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "DROP TABLE mcp_tools; DROP TABLE containment;
             DROP TABLE written_files; DROP TABLE script_facts; DROP TABLE evidence_heads;
             UPDATE meta SET value = '1' WHERE key = 'schema_version';",
        )
        .unwrap();
    }
    let s = Store::open(&path).unwrap();
    assert_eq!(s.schema_version().unwrap(), 5);
    assert!(s.mcp_pins("srv").unwrap().is_empty());
    s.mcp_pin("srv", "echo", "h1", 10).unwrap();
    s.mcp_pin("srv", "deploy", "h2", 10).unwrap();
    s.mcp_pin("other", "echo", "x", 10).unwrap();
    s.mcp_pin("srv", "echo", "h3", 20).unwrap();
    let pins = s.mcp_pins("srv").unwrap();
    assert_eq!(pins.len(), 2);
    assert_eq!(pins["echo"], "h3");
    let c = rusqlite::Connection::open(&path).unwrap();
    let (first, pinned): (i64, i64) = c
        .query_row(
            "SELECT first_seen, pinned_at FROM mcp_tools WHERE server = 'srv' AND tool = 'echo'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((first, pinned), (10, 20));
}

// ------------------------------------------------------------ containment (doc 21 §7)

use clampd_local::containment::{self, MACHINE};

#[test]
fn a_database_from_0_3_7_gains_the_containment_table() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    drop(Store::open(&path).unwrap());
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "DROP TABLE containment; DROP TABLE written_files; DROP TABLE script_facts; DROP TABLE evidence_heads;
             UPDATE meta SET value = '2' WHERE key = 'schema_version';",
        )
        .unwrap();
    }
    let mut s = Store::open(&path).unwrap();
    assert_eq!(s.schema_version().unwrap(), 5);
    s.suspend(SES, "user", "by hand", Some("claude-code"), NOW)
        .unwrap();
    assert!(s.containment(SES, NOW).unwrap().suspended().is_some());
}

#[test]
fn suspend_and_resume_raise_one_epoch_and_record_when() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::open(&dir.path().join("state.db")).unwrap();
    assert_eq!(
        s.containment(SES, NOW).unwrap(),
        containment::Containment::default()
    );
    assert_eq!(s.containment(SES, NOW).unwrap().changed_at(), i64::MIN);

    let e1 = s
        .suspend(SES, "user", "by hand", Some("claude-code"), NOW)
        .unwrap();
    let c = s.containment(SES, NOW + 1).unwrap();
    let held = c.suspended().unwrap();
    assert_eq!(
        (held.scope.as_str(), held.epoch, held.since),
        (SES, e1, NOW)
    );
    assert_eq!(held.client.as_deref(), Some("claude-code"));

    // Another session is not affected.
    let other = "ses_0193f7c2a1b27c3d8e4f5a6b7c8d9e05";
    assert!(s.containment(other, NOW + 1).unwrap().suspended().is_none());

    let e2 = s.resume(SES, "user", NOW + 5).unwrap().unwrap();
    assert!(e2 > e1);
    let c = s.containment(SES, NOW + 6).unwrap();
    assert!(c.suspended().is_none());
    // The resume is a change: approvals from before it are void.
    assert_eq!(c.changed_at(), NOW + 5);
    // Resuming again changes nothing.
    assert_eq!(s.resume(SES, "user", NOW + 7).unwrap(), None);
    // The resumed row is kept a day, then pruned with the sessions.
    assert!(
        s.containment(SES, NOW + 5 + SESSION_TTL_MS + 1)
            .unwrap()
            .session
            .is_none()
    );
}

#[test]
fn the_machine_covers_every_session_and_has_a_flag_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::open(&dir.path().join("state.db")).unwrap();
    assert_eq!(containment::machine_flag(dir.path()), None);
    s.suspend(MACHINE, "user", "stop everything", None, NOW)
        .unwrap();
    let c = s.containment(SES, NOW).unwrap();
    assert_eq!(c.suspended().unwrap().scope, MACHINE);
    assert_eq!(
        containment::machine_flag(dir.path()).as_deref(),
        Some("stop everything")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join(containment::FLAG_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // A suspension never expires on its own.
    assert!(
        s.containment(SES, NOW + 365 * SESSION_TTL_MS)
            .unwrap()
            .suspended()
            .is_some()
    );
    s.resume(MACHINE, "user", NOW + 1).unwrap().unwrap();
    assert_eq!(containment::machine_flag(dir.path()), None);
    assert!(s.containment(SES, NOW + 2).unwrap().suspended().is_none());
}

#[test]
fn a_flag_file_left_behind_is_resumed_too() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::open(&dir.path().join("state.db")).unwrap();
    std::fs::write(dir.path().join(containment::FLAG_FILE), "old").unwrap();
    assert!(containment::machine_flag(dir.path()).is_some());
    assert!(s.resume(MACHINE, "user", NOW).unwrap().is_some());
    assert_eq!(containment::machine_flag(dir.path()), None);
}

#[test]
fn an_unknown_stored_level_reads_as_suspended() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let mut s = Store::open(&path).unwrap();
    s.suspend(SES, "user", "x", None, NOW).unwrap();
    s.resume(SES, "user", NOW + 1).unwrap();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("UPDATE containment SET level = 'quarantine_v9'", [])
        .unwrap();
    assert!(s.containment(SES, NOW + 2).unwrap().suspended().is_some());
}

// ---------------------------------------------------------------- scripts (doc 22)

#[test]
fn a_database_from_0_3_9_gains_the_script_tables() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    drop(Store::open(&path).unwrap());
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "DROP TABLE written_files; DROP TABLE script_facts; DROP TABLE evidence_heads;
             UPDATE meta SET value = '3' WHERE key = 'schema_version';",
        )
        .unwrap();
    }
    let s = Store::open(&path).unwrap();
    assert_eq!(s.schema_version().unwrap(), 5);
    s.record_written(SES, "/w/test.sh", &digest(1), NOW)
        .unwrap();
    assert_eq!(s.written(SES, "/w/test.sh", NOW).unwrap(), Some(digest(1)));
}

/// Doc 26 V5: a database from 0.3.13 (schema 4) gains the evidence heads;
/// a head only moves forward.
#[test]
fn a_database_from_0_3_13_gains_the_evidence_heads() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    drop(Store::open(&path).unwrap());
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "DROP TABLE evidence_heads;
             UPDATE meta SET value = '4' WHERE key = 'schema_version';",
        )
        .unwrap();
    }
    let s = Store::open(&path).unwrap();
    assert_eq!(s.schema_version().unwrap(), 5);
    assert!(s.evidence_heads().unwrap().is_empty());
    s.set_evidence_head("dev-a", 7, &digest(7), NOW).unwrap();
    s.set_evidence_head("dev-a", 3, &digest(3), NOW + 1)
        .unwrap();
    s.set_evidence_head("dev-b", 1, &digest(1), NOW).unwrap();
    assert_eq!(
        s.evidence_heads().unwrap(),
        vec![
            ("dev-a".into(), 7, digest(7)),
            ("dev-b".into(), 1, digest(1))
        ]
    );
}

#[test]
fn written_files_are_per_session_latest_and_kept_a_day() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(&dir);
    s.record_written(SES, "/w/a.sh", &digest(1), NOW).unwrap();
    s.record_written(SES, "/w/a.sh", &digest(2), NOW + 5)
        .unwrap();
    assert_eq!(s.written(SES, "/w/a.sh", NOW + 5).unwrap(), Some(digest(2)));
    assert_eq!(s.written("other", "/w/a.sh", NOW + 5).unwrap(), None);
    assert_eq!(s.written(SES, "/w/b.sh", NOW + 5).unwrap(), None);
    let later = NOW + 5 + clampd_local::SCRIPT_TTL_MS;
    assert_eq!(s.written(SES, "/w/a.sh", later).unwrap(), None);
}

#[test]
fn parsed_scripts_are_reused_for_a_day() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(&dir);
    assert_eq!(s.script_facts(&digest(7), NOW).unwrap(), None);
    s.put_script_facts(&digest(7), b"facts-1", NOW).unwrap();
    s.put_script_facts(&digest(7), b"facts-2", NOW + 1).unwrap();
    assert_eq!(
        s.script_facts(&digest(7), NOW + 1).unwrap().as_deref(),
        Some(&b"facts-2"[..])
    );
    assert_eq!(s.script_facts(&digest(8), NOW + 1).unwrap(), None);
    let later = NOW + 1 + clampd_local::SCRIPT_TTL_MS;
    assert_eq!(s.script_facts(&digest(7), later).unwrap(), None);
}
