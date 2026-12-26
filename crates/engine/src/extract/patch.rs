//! The `*** Begin Patch` format (doc 10 §4.5, OI-102 D3), as Copilot's
//! `apply_patch` sends it (spike S10) and OpenAI's Codex CLI uses:
//!
//! ```text
//! *** Begin Patch
//! *** Add File: hello.txt
//! +hi
//! *** Update File: src/a.rs
//! *** Move to: src/b.rs
//! @@ fn main
//!  context
//! -old
//! +new
//! *** Delete File: old.txt
//! *** End Patch
//! ```
//!
//! Each file named is a `fs.path` (relative to `cwd`). The lines a patch
//! adds are its `text`, one fact per file, so content detectors see what is
//! written and not what is removed. Anything the parser does not know is a
//! parse failure, never clean; the patch's own text is then scanned as is.

use super::{Fact, Out, Parser, path};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Block {
    None,
    Add,
    Update,
    Delete,
}

/// Returns true when the patch parsed with no failure, so its added lines
/// can stand in for its text.
pub(super) fn record(patch: &str, source: &str, out: &mut Out<'_>) -> bool {
    let before = out.facts.failures.len();
    let mut lines = patch.lines().map(|l| l.strip_suffix('\r').unwrap_or(l));
    match lines.by_ref().find(|l| !l.trim().is_empty()) {
        Some(first) if first.trim_end() == "*** Begin Patch" => {}
        _ => {
            out.fail(Parser::Patch, source, "a patch starts with *** Begin Patch");
            return false;
        }
    }
    let mut block = Block::None;
    let mut added = String::new();
    let mut files = 0usize;
    let mut ended = false;
    for line in lines {
        if ended {
            if !line.trim().is_empty() {
                out.fail(Parser::Patch, source, "text after *** End Patch");
            }
            continue;
        }
        if let Some(head) = line.strip_prefix("*** ") {
            let head = head.trim_end();
            let file = |prefix: &str| head.strip_prefix(prefix).map(str::trim);
            if head == "End Patch" {
                ended = true;
                flush(&mut added, source, out);
                block = Block::None;
            } else if head == "End of File" {
                if block != Block::Update {
                    out.fail(Parser::Patch, source, "*** End of File outside an update");
                }
            } else if let Some(p) = file("Add File:") {
                flush(&mut added, source, out);
                block = start(p, Block::Add, source, out, &mut files);
            } else if let Some(p) = file("Update File:") {
                flush(&mut added, source, out);
                block = start(p, Block::Update, source, out, &mut files);
            } else if let Some(p) = file("Delete File:") {
                flush(&mut added, source, out);
                block = start(p, Block::Delete, source, out, &mut files);
            } else if let Some(p) = file("Move to:") {
                if block == Block::Update && !p.is_empty() {
                    path::record(p, source, out);
                } else {
                    out.fail(Parser::Patch, source, "*** Move to: outside an update");
                }
            } else {
                out.fail(Parser::Patch, source, "unknown *** line");
            }
            continue;
        }
        match block {
            Block::Add | Block::Update if line.starts_with('+') => {
                added.push_str(&line[1..]);
                added.push('\n');
            }
            Block::Update if line.starts_with(['-', ' ', '@']) || line.is_empty() => {}
            Block::Add if line.is_empty() => {}
            Block::Delete | Block::None if line.trim().is_empty() => {}
            _ => out.fail(Parser::Patch, source, "a line outside a file's hunk"),
        }
    }
    if !ended {
        out.fail(Parser::Patch, source, "a patch ends with *** End Patch");
        flush(&mut added, source, out);
    }
    if files == 0 {
        out.fail(Parser::Patch, source, "a patch names no file");
    }
    out.facts.failures.len() == before
}

fn start(p: &str, block: Block, source: &str, out: &mut Out<'_>, files: &mut usize) -> Block {
    if p.is_empty() {
        out.fail(Parser::Patch, source, "a file line names no path");
        return Block::None;
    }
    *files += 1;
    path::record(p, source, out);
    block
}

fn flush(added: &mut String, source: &str, out: &mut Out<'_>) {
    if !added.is_empty() {
        out.push_str(Fact::Text, added, source);
        added.clear();
    }
}
