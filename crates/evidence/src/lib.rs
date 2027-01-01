//! Evidence chains without IO (doc 03 §6, doc 29 §2): what a record is, the
//! hash it must have, the checks that make a chain, and a CI bundle's
//! manifest. `clampd-local` reads and writes the files; the dashboard runs the
//! same checks as WebAssembly (spike S24).
//!
//! ```text
//! hash = sha256("clampd/evidence/v1" ‖ 0x00 ‖ prev ‖ u64be(seq)
//!               ‖ JCS({v, src, seq, kind, ten, at, meta}) ‖ body_hash)
//! genesis prev = sha256("clampd/evidence/genesis" ‖ src ‖ i64be(at of record 1))
//! ```
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]

use std::collections::BTreeMap;

use clampd_contracts::canonical::write_jcs;
use clampd_contracts::primitives::Sha256Digest;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// Unix milliseconds, UTC (doc 03 §1).
pub type Millis = i64;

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

/// Why a line breaks the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Broken {
    /// The record's `seq`, when it was readable.
    pub seq: Option<u64>,
    /// What is wrong.
    pub reason: &'static str,
}

/// Checks one source's records in order, one line at a time, keeping only
/// the last `seq` and hash. A chain whose first record is not record 1
/// starts mid-chain (earlier days pruned or skipped): its first `prev` is
/// taken as given.
#[derive(Debug, Clone)]
pub struct Walker {
    src: String,
    expect: Option<(u64, Sha256Digest)>,
    records: u64,
    first_seq: Option<u64>,
}

/// Where a walk has got to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WalkState {
    /// Records that verified.
    pub records: u64,
    /// First `seq` verified.
    pub first_seq: Option<u64>,
    /// Last `seq` verified.
    pub last_seq: Option<u64>,
    /// Hash of the last verified record.
    pub head: Option<Sha256Digest>,
    /// The first verified record is not record 1.
    pub starts_mid_chain: bool,
}

impl Walker {
    /// A walk of `src`'s chain.
    #[must_use]
    pub fn new(src: &str) -> Self {
        Self {
            src: src.to_owned(),
            expect: None,
            records: 0,
            first_seq: None,
        }
    }

    /// Check the next line (without its newline); the record when it
    /// verifies. After a break the walk is over: the caller stops.
    ///
    /// # Errors
    /// Why this line breaks the chain.
    pub fn push(&mut self, line: &[u8]) -> Result<Record, Broken> {
        let rec: Record = serde_json::from_slice(line).map_err(|_| Broken {
            seq: None,
            reason: "unreadable record",
        })?;
        let why = if rec.v != 1 {
            Some("unknown record version")
        } else if rec.src != self.src {
            Some("record from another source")
        } else {
            match self.expect {
                None if rec.seq == 1 && rec.prev != genesis(&self.src, rec.at) => {
                    Some("first record does not start the chain")
                }
                None => None,
                Some((seq, _)) if rec.seq != seq.saturating_add(1) => {
                    Some("records missing or out of order")
                }
                Some((_, hash)) if rec.prev != hash => Some("does not link to the previous record"),
                Some(_) => None,
            }
        }
        .or_else(|| {
            (record_hash(&rec).ok() != Some(rec.hash))
                .then_some("record was changed (hash mismatch)")
        });
        if let Some(reason) = why {
            return Err(Broken {
                seq: Some(rec.seq),
                reason,
            });
        }
        self.first_seq.get_or_insert(rec.seq);
        self.expect = Some((rec.seq, rec.hash));
        self.records += 1;
        Ok(rec)
    }

    /// The walk so far.
    #[must_use]
    pub fn state(&self) -> WalkState {
        WalkState {
            records: self.records,
            first_seq: self.first_seq,
            last_seq: self.expect.map(|(s, _)| s),
            head: self.expect.map(|(_, h)| h),
            starts_mid_chain: self.first_seq.is_some_and(|s| s != 1),
        }
    }
}

/// The longest line [`LineFeed`] keeps; a record is a few hundred bytes, so a
/// longer one is not a record and the chain is broken there.
pub const MAX_LINE: usize = 1 << 20;

/// Cuts a file given in chunks of any size into lines for a [`Walker`],
/// keeping only the current partial line (spike S24: never a whole file in
/// memory). Lines are numbered from 1; a final line without a newline is
/// handed over at [`LineFeed::finish`], as a file's last line.
#[derive(Debug, Default)]
pub struct LineFeed {
    partial: Vec<u8>,
    line: usize,
    too_long: bool,
}

/// What a feed asks its caller to do with a line.
#[derive(Debug)]
pub enum Fed<'a> {
    /// A whole line (without its newline) and its number.
    Line(usize, &'a [u8]),
    /// Line `n` is longer than [`MAX_LINE`]: not a record.
    TooLong(usize),
}

impl LineFeed {
    /// A feed at the start of a file.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The next chunk; `each` gets every line it completes, and returns
    /// false to stop (a break).
    pub fn push(&mut self, chunk: &[u8], mut each: impl FnMut(Fed<'_>) -> bool) -> bool {
        let mut rest = chunk;
        while let Some(i) = rest.iter().position(|&b| b == b'\n') {
            let (head, tail) = rest.split_at(i);
            rest = tail.get(1..).unwrap_or_default();
            self.line += 1;
            let go = if self.too_long || self.partial.len() + head.len() > MAX_LINE {
                each(Fed::TooLong(self.line))
            } else if self.partial.is_empty() {
                each(Fed::Line(self.line, head))
            } else {
                self.partial.extend_from_slice(head);
                let line = std::mem::take(&mut self.partial);
                each(Fed::Line(self.line, &line))
            };
            self.partial.clear();
            self.too_long = false;
            if !go {
                return false;
            }
        }
        if self.partial.len() + rest.len() > MAX_LINE {
            self.too_long = true;
            self.partial.clear();
        } else if !self.too_long {
            self.partial.extend_from_slice(rest);
        }
        true
    }

    /// The end of the file: its last line when it had no newline.
    pub fn finish(mut self, mut each: impl FnMut(Fed<'_>) -> bool) -> bool {
        if self.too_long {
            return each(Fed::TooLong(self.line + 1));
        }
        if self.partial.is_empty() {
            return true;
        }
        let line = std::mem::take(&mut self.partial);
        each(Fed::Line(self.line + 1, &line))
    }
}

/// A CI bundle's manifest, as `clampd ci finalize` writes it: each file's
/// SHA-256 in plain hex (not the records' `sha256:` form).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Manifest {
    /// Version: 1.
    pub v: u32,
    /// The run, `owner/repo#run_id.attempt`.
    pub run: String,
    /// What finalize found: `intact (N records)` or why not.
    pub chain: String,
    /// The bundle's other files.
    pub files: Vec<ManifestFile>,
}

/// One file of a bundle.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ManifestFile {
    /// File name, no folders.
    pub name: String,
    /// SHA-256, plain hex.
    pub sha256: String,
}

/// A manifest checked against the files received.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManifestReport {
    /// The manifest, when it could be read.
    pub manifest: Option<Manifest>,
    /// What does not match; empty when all does.
    pub problems: Vec<String>,
}

impl ManifestReport {
    /// Readable, and every file listed, present and unchanged, and nothing else.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.manifest.is_some() && self.problems.is_empty()
    }
}

/// Check `manifest` against each received file's SHA-256, computed by the
/// caller while it reads the file (the manifest itself not among them).
#[must_use]
pub fn verify_manifest(
    manifest: &[u8],
    digests: &BTreeMap<String, Sha256Digest>,
) -> ManifestReport {
    let m: Manifest = match serde_json::from_slice(manifest) {
        Ok(m) => m,
        Err(_) => {
            return ManifestReport {
                manifest: None,
                problems: vec!["the manifest is not readable".into()],
            };
        }
    };
    let mut problems = Vec::new();
    if m.v != 1 {
        problems.push(format!("unknown manifest version {}", m.v));
    }
    let mut listed = BTreeMap::new();
    for f in &m.files {
        if listed.insert(f.name.as_str(), f.sha256.as_str()).is_some() {
            problems.push(format!("listed twice: {}", f.name));
        }
    }
    for (name, got) in digests {
        match listed.remove(name.as_str()) {
            None => problems.push(format!("not in the manifest: {name}")),
            Some(want) if want != hex::encode(got.0) => problems.push(format!("changed: {name}")),
            Some(_) => {}
        }
    }
    for name in listed.keys() {
        problems.push(format!("missing: {name}"));
    }
    ManifestReport {
        manifest: Some(m),
        problems,
    }
}
