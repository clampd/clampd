//! Hash-chained evidence (doc 03 §6, doc 10 §8).
//!
//! One JSONL file per UTC day, `evidence-<src>-<yyyymmdd>.jsonl`. Each record
//! carries the hash of the one before it:
//!
//! ```text
//! hash = sha256("clampd/evidence/v1" ‖ 0x00 ‖ prev ‖ u64be(seq)
//!               ‖ JCS({v, src, seq, kind, ten, at, meta}) ‖ body_hash)
//! genesis prev = sha256("clampd/evidence/genesis" ‖ src ‖ i64be(at of record 1))
//! ```
//!
//! `prev`, `hash` and `body_hash` are raw 32 bytes inside the hash and
//! `sha256:<hex>` in the file. The body (a masked summary) is stored in
//! `state.db` under `body_hash` and can be erased; a record without a body
//! has the hash of the empty string.
//!
//! Writers take an exclusive lock on `<dir>/.lock`, so parallel hook
//! processes append one at a time. A line cut short by a crash is truncated
//! by the next writer, which first appends a `recovered` record saying so.
//! Old bug designed out (CODE-REVIEW §3 #8): every record is written before
//! the hook answers, with no queue to lose or repeat it.
//!
//! Each record is synced before the answer, except, in `dev`, one that
//! allowed a call: it is synced with the next record that is, or at once
//! when the last sync is [`SYNC_EVERY_MS`] old (OI-180, spike S23). The
//! store's chain head moves only with a synced record, so a power cut that
//! loses unsynced lines never reads as records cut from the end.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use clampd_contracts::canonical::write_jcs;
use clampd_contracts::primitives::Sha256Digest;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::store::StoreError;
use crate::{Body, Millis, Store, fsutil};

const MS_PER_DAY: Millis = 86_400_000;
const LOCK_FILE: &str = ".lock";
/// The newest file is read from its end in steps of this size.
const TAIL_CHUNK: u64 = 64 * 1024;

/// How hard to sync each record (S3 decision 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    /// `dev`: flush the data to the disk (`fdatasync`); a record that only
    /// allowed a call waits up to [`SYNC_EVERY_MS`] (OI-180).
    Plain,
    /// `managed`: full sync of every record, including metadata
    /// (`F_FULLFSYNC` on macOS).
    Full,
}

/// The longest a `dev` record that allowed a call waits for its sync: a
/// power cut loses at most this much of them (OI-180, spike S23).
pub const SYNC_EVERY_MS: Millis = 10_000;

/// What a record is about (doc 03 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A hook decision.
    Decision,
    /// An approval was opened.
    ApprovalRequested,
    /// An approval was approved, denied or used.
    ApprovalResolved,
    /// The fail matrix answered instead of the engine.
    FailApplied,
    /// A body was erased.
    Erasure,
    /// The writer repaired the log after a crash.
    Recovered,
    /// The user changed policy: trusted a repository, remembered an
    /// approval as an exception, or raised a tier.
    PolicyChanged,
    /// Secrets were masked in a tool's output, or a prompt with a secret
    /// was blocked (doc 12 §6), or text that looked like instructions to
    /// an AI agent was withheld from or found in a tool's output (doc 23
    /// §16). Kinds and rules only, never the text.
    Redacted,
    /// The network proxy closed or reset a connection (doc 16): where it
    /// went, bytes each way, or why it was reset. Never its content.
    Connection,
    /// A session or the machine was suspended or resumed (doc 21): the
    /// scope, level, epoch and who; the reason in the body.
    Containment,
}

impl Kind {
    /// The name in the file.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Decision => "decision",
            Self::ApprovalRequested => "approval_requested",
            Self::ApprovalResolved => "approval_resolved",
            Self::FailApplied => "fail_applied",
            Self::Erasure => "erasure",
            Self::Recovered => "recovered",
            Self::PolicyChanged => "policy_changed",
            Self::Redacted => "redacted",
            Self::Connection => "connection",
            Self::Containment => "containment",
        }
    }
}

/// One line of an evidence file. Field order is the file's.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// Version: 1.
    pub v: u32,
    /// Source (device id).
    pub src: String,
    /// Position in the chain, from 1.
    pub seq: u64,
    /// What it records; any string is hashed as is.
    pub kind: String,
    /// Tenant.
    pub ten: String,
    /// Unix milliseconds.
    pub at: Millis,
    /// Identifiers only, never personal data or call arguments.
    pub meta: Map<String, Value>,
    /// Hash of the body.
    pub body_hash: Sha256Digest,
    /// Hash of the previous record (or the genesis value).
    pub prev: Sha256Digest,
    /// This record's hash.
    pub hash: Sha256Digest,
}

/// What to append.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry<'a> {
    /// Kind.
    pub kind: Kind,
    /// Tenant.
    pub ten: &'a str,
    /// Time of the event.
    pub at: Millis,
    /// Identifiers.
    pub meta: Map<String, Value>,
    /// Erasable body; empty for none.
    pub body: &'a [u8],
}

/// Why evidence could not be written or read.
#[derive(Debug)]
pub enum EvidenceError {
    /// File system.
    Io(io::Error),
    /// Storing the body failed.
    Store(StoreError),
    /// The meta object cannot be canonicalized (a float that is not finite).
    Meta(String),
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "evidence: {e}"),
            Self::Store(e) => write!(f, "evidence body: {e}"),
            Self::Meta(e) => write!(f, "evidence meta: {e}"),
        }
    }
}

impl std::error::Error for EvidenceError {}

impl From<io::Error> for EvidenceError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<StoreError> for EvidenceError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

/// The evidence directory of one source.
#[derive(Debug, Clone)]
pub struct EvidenceLog {
    dir: PathBuf,
    src: String,
    durability: Durability,
}

impl EvidenceLog {
    /// A log in `dir` for source `src` (letters, digits and `-` `_` `.`).
    ///
    /// # Errors
    /// The directory cannot be created, or `src` is not a valid source id.
    pub fn new(dir: &Path, src: &str, durability: Durability) -> Result<Self, EvidenceError> {
        if src.is_empty()
            || src.len() > 64
            || !src
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(EvidenceError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "evidence source id must be 1-64 letters, digits, '-', '_' or '.'",
            )));
        }
        fsutil::private_dir(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            src: src.to_owned(),
            durability,
        })
    }

    /// The directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Append one record (and store its body first, so a record never
    /// names a body that was not written). Returns the record.
    ///
    /// # Errors
    /// I/O failure, body store failure, or a meta value JCS cannot encode.
    pub fn append(
        &self,
        entry: &Entry<'_>,
        store: Option<&Store>,
    ) -> Result<Record, EvidenceError> {
        let lock = fsutil::private_append(&self.dir.join(LOCK_FILE))?;
        lock.lock()?;
        let result = self.append_locked(entry, store);
        drop(lock); // releases the lock
        result
    }

    fn append_locked(
        &self,
        entry: &Entry<'_>,
        store: Option<&Store>,
    ) -> Result<Record, EvidenceError> {
        let files = day_files(&self.dir, Some(&self.src))?;
        let newest_day = files.last().map(|(d, _)| *d);
        let torn = match files.last() {
            Some((_, newest)) => truncate_torn_tail(&mut fsutil::private_append(newest)?)?,
            None => 0,
        };
        let mut head = last_record(&files, &self.src)?;
        if torn > 0 {
            let mut meta = Map::new();
            meta.insert(
                "file".into(),
                json!(files.last().map(|(_, p)| file_name(p))),
            );
            meta.insert("truncated_bytes".into(), json!(torn));
            let rec = self.write_one(
                true,
                &Entry {
                    kind: Kind::Recovered,
                    ten: entry.ten,
                    at: entry.at,
                    meta,
                    body: b"",
                },
                head,
                newest_day,
                None,
            )?;
            head = Some((rec.seq, rec.hash));
        }
        let sync = self.syncs(entry, store);
        let rec = self.write_one(sync, entry, head, newest_day, store)?;
        // After the record is on disk, so a crash between the two leaves the
        // database behind the chain, never ahead of it (doc 26 V5). Syncing
        // a file flushes its earlier lines too.
        if sync && let Some(store) = store {
            store.set_evidence_head(&self.src, rec.seq, &rec.hash, rec.at)?;
        }
        Ok(rec)
    }

    /// Whether `entry` is synced before the answer: always, except a `dev`
    /// record that allowed a call while the last sync is recent. Without
    /// the store, or with a clock behind the last sync, it is synced.
    fn syncs(&self, entry: &Entry<'_>, store: Option<&Store>) -> bool {
        let allowed = entry.kind == Kind::Decision
            && entry.meta.get("verdict").and_then(Value::as_str) == Some("allow");
        if self.durability == Durability::Full || !allowed {
            return true;
        }
        match store.map(|s| s.evidence_head_at(&self.src)) {
            Some(Ok(Some(at))) => entry.at < at || entry.at - at >= SYNC_EVERY_MS,
            _ => true,
        }
    }

    fn write_one(
        &self,
        sync: bool,
        entry: &Entry<'_>,
        head: Option<(u64, Sha256Digest)>,
        newest_day: Option<u32>,
        store: Option<&Store>,
    ) -> Result<Record, EvidenceError> {
        let body_hash = Sha256Digest(Sha256::digest(entry.body).into());
        if !entry.body.is_empty()
            && let Some(store) = store
        {
            store.put_body(&body_hash, entry.body, entry.at)?;
        }
        let (seq, prev) = match head {
            Some((seq, hash)) => (seq + 1, hash),
            None => (1, genesis(&self.src, entry.at)),
        };
        let mut rec = Record {
            v: 1,
            src: self.src.clone(),
            seq,
            kind: entry.kind.as_str().to_owned(),
            ten: entry.ten.to_owned(),
            at: entry.at,
            meta: entry.meta.clone(),
            body_hash,
            prev,
            hash: Sha256Digest([0; 32]),
        };
        rec.hash = record_hash(&rec).map_err(EvidenceError::Meta)?;
        // A clock that went back still appends to the newest file.
        let day = newest_day.map_or(day_of(entry.at), |d| d.max(day_of(entry.at)));
        let path = self
            .dir
            .join(format!("evidence-{}-{day:08}.jsonl", self.src));
        let mut line = serde_json::to_vec(&rec).map_err(|e| EvidenceError::Meta(e.to_string()))?;
        line.push(b'\n');
        // A new day's file: the last day's unsynced lines are synced first,
        // as syncing this file does not reach them.
        if let Some(d) = newest_day.filter(|d| *d < day) {
            let last = self.dir.join(format!("evidence-{}-{d:08}.jsonl", self.src));
            self.sync(&fsutil::private_append(&last)?)?;
        }
        let mut f = fsutil::private_append(&path)?;
        f.write_all(&line)?;
        if sync {
            self.sync(&f)?;
        }
        Ok(rec)
    }

    fn sync(&self, f: &File) -> io::Result<()> {
        match self.durability {
            Durability::Plain => f.sync_data(),
            Durability::Full => f.sync_all(),
        }
    }

    /// Delete day files older than `keep_days` days before `now`'s day, and
    /// bodies stored before that day. Returns the files removed.
    ///
    /// # Errors
    /// I/O or store failure.
    pub fn prune(
        &self,
        keep_days: u32,
        now: Millis,
        store: Option<&Store>,
    ) -> Result<Vec<PathBuf>, EvidenceError> {
        let lock = fsutil::private_append(&self.dir.join(LOCK_FILE))?;
        lock.lock()?;
        let today = now.div_euclid(MS_PER_DAY);
        let cutoff_days = today - Millis::from(keep_days);
        let cutoff = day_of(cutoff_days * MS_PER_DAY);
        let mut removed = Vec::new();
        let files = day_files(&self.dir, Some(&self.src))?;
        // Never remove the newest file: it holds the chain head.
        for (day, path) in files.iter().take(files.len().saturating_sub(1)) {
            if *day < cutoff {
                fs::remove_file(path)?;
                removed.push(path.clone());
            }
        }
        if let Some(store) = store {
            store.prune_bodies(cutoff_days * MS_PER_DAY)?;
        }
        drop(lock);
        Ok(removed)
    }
}

/// Erase a body and record the erasure in the chain (02b F11). Returns
/// false, and records nothing, if the body was absent or already erased.
///
/// # Errors
/// Store or evidence failure.
pub fn erase(
    log: &EvidenceLog,
    store: &Store,
    body_hash: &Sha256Digest,
    ten: &str,
    now: Millis,
) -> Result<bool, EvidenceError> {
    if !store.erase_body(body_hash, now)? {
        return Ok(false);
    }
    let mut meta = Map::new();
    meta.insert("body".into(), json!(body_hash.to_string()));
    log.append(
        &Entry {
            kind: Kind::Erasure,
            ten,
            at: now,
            meta,
            body: b"",
        },
        Some(store),
    )?;
    Ok(true)
}

/// The genesis `prev` of a source whose first record is at `at`.
#[must_use]
pub fn genesis(src: &str, at: Millis) -> Sha256Digest {
    let mut h = Sha256::new();
    h.update(b"clampd/evidence/genesis");
    h.update(src.as_bytes());
    h.update(at.to_be_bytes());
    Sha256Digest(h.finalize().into())
}

/// The hash a record should have.
///
/// # Errors
/// A meta value JCS cannot encode.
pub fn record_hash(r: &Record) -> Result<Sha256Digest, String> {
    let header = json!({
        "v": r.v, "src": r.src, "seq": r.seq, "kind": r.kind, "ten": r.ten, "at": r.at,
        "meta": Value::Object(r.meta.clone()),
    });
    let mut jcs = String::new();
    write_jcs(&header, &mut jcs).map_err(|e| format!("{e:?}"))?;
    let mut h = Sha256::new();
    h.update(b"clampd/evidence/v1");
    h.update([0u8]);
    h.update(r.prev.0);
    h.update(r.seq.to_be_bytes());
    h.update(jcs.as_bytes());
    h.update(r.body_hash.0);
    Ok(Sha256Digest(h.finalize().into()))
}

// ---------------------------------------------------------------- files

/// `yyyymmdd` of a UTC instant.
#[must_use]
pub fn day_of(at: Millis) -> u32 {
    let (y, m, d) = civil_from_days(at.div_euclid(MS_PER_DAY));
    let y = y.clamp(0, 9999);
    u32::try_from(y * 10_000 + i64::from(m) * 100 + i64::from(d)).unwrap_or(0)
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian
/// (H. Hinnant's `civil_from_days`).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// `(src, day)` from `evidence-<src>-<yyyymmdd>.jsonl`.
fn parse_name(name: &str) -> Option<(&str, u32)> {
    let stem = name.strip_prefix("evidence-")?.strip_suffix(".jsonl")?;
    let (src, day) = stem.rsplit_once('-')?;
    if src.is_empty() || day.len() != 8 || !day.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((src, day.parse().ok()?))
}

/// Day files, oldest first; only `src`'s when given.
fn day_files(dir: &Path, src: Option<&str>) -> io::Result<Vec<(u32, PathBuf)>> {
    let mut out = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some((s, day)) = parse_name(name)
            && src.is_none_or(|want| want == s)
        {
            out.push((day, entry.path()));
        }
    }
    out.sort();
    Ok(out)
}

/// Day files in `dir`, oldest first: `(yyyymmdd, path)`.
///
/// # Errors
/// The directory cannot be read.
pub fn files(dir: &Path) -> io::Result<Vec<(u32, PathBuf)>> {
    day_files(dir, None)
}

/// Records from day `since` (`yyyymmdd`) on, in file order. Lines that do
/// not parse (a torn tail) are skipped; `verify` reports them.
///
/// # Errors
/// The directory or a file cannot be read.
pub fn read(dir: &Path, since: Option<u32>) -> io::Result<Vec<Record>> {
    let mut out = Vec::new();
    for (day, path) in day_files(dir, None)? {
        if since.is_some_and(|s| day < s) {
            continue;
        }
        for line in fs::read_to_string(&path)?.lines() {
            if let Ok(r) = serde_json::from_str::<Record>(line) {
                out.push(r);
            }
        }
    }
    Ok(out)
}

/// Cut a last line that has no newline (a crash mid-write). Returns the
/// bytes removed.
fn truncate_torn_tail(f: &mut File) -> io::Result<u64> {
    let len = f.metadata()?.len();
    if len == 0 {
        return Ok(0);
    }
    let mut buf = vec![0u8; 4096];
    let mut pos = len;
    let keep = loop {
        let start = pos.saturating_sub(buf.len() as u64);
        let n = usize::try_from(pos - start).unwrap_or(0);
        f.seek(SeekFrom::Start(start))?;
        f.read_exact(&mut buf[..n])?;
        if pos == len && buf[n - 1] == b'\n' {
            return Ok(0);
        }
        if let Some(i) = buf[..n].iter().rposition(|&b| b == b'\n') {
            break start + i as u64 + 1;
        }
        if start == 0 {
            break 0;
        }
        pos = start;
    };
    f.set_len(keep)?;
    Ok(len - keep)
}

/// The last readable record of `src`: from the newest file backwards, so
/// a damaged line is skipped (and later reported by [`verify`]).
fn last_record(files: &[(u32, PathBuf)], src: &str) -> io::Result<Option<(u64, Sha256Digest)>> {
    for (_, path) in files.iter().rev() {
        let mut f = File::open(path)?;
        let len = f.metadata()?.len();
        // Usually the last line is readable: read only the end of the file.
        let start = len.saturating_sub(TAIL_CHUNK);
        let mut text = Vec::new();
        f.seek(SeekFrom::Start(start))?;
        f.read_to_end(&mut text)?;
        if let Some(r) = last_parsed(&text, start == 0, src) {
            return Ok(Some(r));
        }
        if start > 0 {
            let mut all = Vec::new();
            f.seek(SeekFrom::Start(0))?;
            f.read_to_end(&mut all)?;
            if let Some(r) = last_parsed(&all, true, src) {
                return Ok(Some(r));
            }
        }
    }
    Ok(None)
}

fn last_parsed(text: &[u8], whole: bool, src: &str) -> Option<(u64, Sha256Digest)> {
    let mut lines: Vec<&[u8]> = text
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .collect();
    if !whole && !lines.is_empty() {
        lines.remove(0); // may start mid-line
    }
    lines.iter().rev().find_map(|l| {
        serde_json::from_slice::<Record>(l)
            .ok()
            .filter(|r| r.src == src && r.v == 1)
            .map(|r| (r.seq, r.hash))
    })
}

// ---------------------------------------------------------------- verify

/// Where a chain first stops being valid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Break {
    /// File name.
    pub file: String,
    /// Line number, from 1.
    pub line: usize,
    /// The record's `seq`, when it was readable.
    pub seq: Option<u64>,
    /// What is wrong.
    pub reason: String,
}

/// The result of checking one source's chain.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct ChainReport {
    /// Source id.
    pub src: String,
    /// Day files read.
    pub files: usize,
    /// Records that verified.
    pub records: u64,
    /// First and last `seq` verified.
    pub first_seq: Option<u64>,
    /// Last `seq` verified.
    pub last_seq: Option<u64>,
    /// Hash of the last verified record.
    pub head: Option<Sha256Digest>,
    /// The chain starts after record 1: earlier days were pruned (or
    /// skipped with `since`), so its first `prev` is taken as given.
    pub starts_mid_chain: bool,
    /// First break, if any; records after it are not verified.
    pub broken: Option<Break>,
    /// The newest file ends in a partial line (a crash during a write; the
    /// next append repairs it).
    pub torn_tail: bool,
    /// Bodies erased (tombstones).
    pub erased_bodies: u64,
    /// Bodies the database does not have (only counted with a store).
    pub missing_bodies: u64,
    /// Bodies whose content does not match their hash.
    pub altered_bodies: u64,
}

impl ChainReport {
    /// No break and no altered body.
    #[must_use]
    pub fn intact(&self) -> bool {
        self.broken.is_none() && self.altered_bodies == 0
    }
}

/// Recompute every chain in `dir`, from day `since` (`yyyymmdd`) on.
/// Bodies are checked against `store` when given, and so is each chain's
/// end: a chain that stops before the last record the store recorded, or a
/// source whose files are gone, is broken (doc 26 V5).
///
/// # Errors
/// The directory or a file cannot be read.
pub fn verify(
    dir: &Path,
    since: Option<u32>,
    store: Option<&Store>,
) -> Result<Vec<ChainReport>, EvidenceError> {
    let files = day_files(dir, None)?;
    let mut by_src: std::collections::BTreeMap<String, Vec<(u32, PathBuf)>> = Default::default();
    for (day, path) in files {
        let name = file_name(&path);
        if let Some((src, _)) = parse_name(&name) {
            let skipped = since.is_some_and(|s| day < s);
            if !skipped {
                by_src.entry(src.to_owned()).or_default().push((day, path));
            }
        }
    }
    let heads = match store {
        Some(s) => s.evidence_heads()?,
        None => Vec::new(),
    };
    let mut out = Vec::new();
    for (src, files) in &by_src {
        let end = heads
            .iter()
            .find(|(s, _, _)| s == src)
            .map(|(_, seq, hash)| (*seq, *hash));
        out.push(verify_chain(src, files, store, end)?);
    }
    // A chain the store knows whose every file is gone. With `since`, its
    // files may only be skipped.
    if since.is_none() {
        for (src, seq, _) in heads.iter().filter(|(s, _, _)| !by_src.contains_key(s)) {
            out.push(ChainReport {
                src: src.clone(),
                broken: Some(Break {
                    file: String::new(),
                    line: 0,
                    seq: None,
                    reason: format!(
                        "every file of this chain is missing; it ended at record {seq}"
                    ),
                }),
                ..Default::default()
            });
        }
    }
    Ok(out)
}

fn verify_chain(
    src: &str,
    files: &[(u32, PathBuf)],
    store: Option<&Store>,
    end: Option<(u64, Sha256Digest)>,
) -> Result<ChainReport, EvidenceError> {
    let mut rep = ChainReport {
        src: src.to_owned(),
        files: files.len(),
        ..Default::default()
    };
    let mut expect: Option<(u64, Sha256Digest)> = None;
    let mut last_place = (String::new(), 0);
    let empty = Sha256Digest(Sha256::digest(b"").into());
    for (i, (_, path)) in files.iter().enumerate() {
        let name = file_name(path);
        let data = fs::read(path)?;
        let last_file = i + 1 == files.len();
        let complete = data.last().is_none_or(|&b| b == b'\n');
        if !complete && last_file {
            rep.torn_tail = true;
        }
        let mut lines: Vec<&[u8]> = data.split(|&b| b == b'\n').collect();
        if complete {
            lines.pop(); // the empty piece after the final newline
        } else if last_file {
            lines.pop(); // the partial line is reported as torn, not as a break
        }
        for (n, line) in lines.iter().enumerate() {
            let fail = |seq: Option<u64>, reason: &str| Break {
                file: name.clone(),
                line: n + 1,
                seq,
                reason: reason.to_owned(),
            };
            let rec: Record = match serde_json::from_slice(line) {
                Ok(r) => r,
                Err(_) => {
                    rep.broken = Some(fail(None, "unreadable record"));
                    return Ok(rep);
                }
            };
            let why = if rec.v != 1 {
                Some("unknown record version")
            } else if rec.src != src {
                Some("record from another source")
            } else {
                match expect {
                    None if rec.seq == 1 && rec.prev != genesis(src, rec.at) => {
                        Some("first record does not start the chain")
                    }
                    None => None,
                    Some((seq, _)) if rec.seq != seq + 1 => Some("records missing or out of order"),
                    Some((_, hash)) if rec.prev != hash => {
                        Some("does not link to the previous record")
                    }
                    Some(_) => None,
                }
            }
            .or_else(|| {
                (record_hash(&rec).ok() != Some(rec.hash))
                    .then_some("record was changed (hash mismatch)")
            });
            if let Some(why) = why {
                rep.broken = Some(fail(Some(rec.seq), why));
                return Ok(rep);
            }
            if expect.is_none() {
                rep.first_seq = Some(rec.seq);
                rep.starts_mid_chain = rec.seq != 1;
            }
            expect = Some((rec.seq, rec.hash));
            last_place = (name.clone(), n + 1);
            rep.records += 1;
            rep.last_seq = Some(rec.seq);
            rep.head = Some(rec.hash);
            if rec.body_hash != empty
                && let Some(store) = store
            {
                match store.body(&rec.body_hash)? {
                    Body::Present(b) => {
                        if Sha256Digest(Sha256::digest(&b).into()) != rec.body_hash {
                            rep.altered_bodies += 1;
                        }
                    }
                    Body::Erased(_) => rep.erased_bodies += 1,
                    Body::Missing => rep.missing_bodies += 1,
                }
            }
        }
    }
    if let Some((seq, hash)) = end {
        let (file, line) = last_place;
        let reason = match rep.last_seq {
            Some(last) if last < seq => Some(format!(
                "records missing at the end: the chain stops at record {last}, it reached {seq}"
            )),
            Some(last) if last == seq && rep.head != Some(hash) => {
                Some("the last record is not the one that was written".to_owned())
            }
            None => Some(format!("no records; the chain reached record {seq}")),
            Some(_) => None,
        };
        if let Some(reason) = reason {
            rep.broken = Some(Break {
                file,
                line: line + 1,
                seq: Some(rep.last_seq.map_or(1, |l| l + 1)),
                reason,
            });
        }
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_are_utc_calendar_days() {
        assert_eq!(day_of(0), 19_700_101);
        assert_eq!(day_of(-1), 19_691_231);
        assert_eq!(day_of(1_797_933_600_000), 20_261_222); // 2026-12-22T10:00Z
        assert_eq!(day_of(951_782_400_000), 20_000_229); // leap day
    }

    #[test]
    fn names_round_trip() {
        assert_eq!(
            parse_name("evidence-dev-ab12-20261222.jsonl"),
            Some(("dev-ab12", 20_261_222))
        );
        assert_eq!(parse_name("evidence--20261222.jsonl"), None);
        assert_eq!(parse_name("evidence-x-2026122.jsonl"), None);
        assert_eq!(parse_name("notes.txt"), None);
    }
}
