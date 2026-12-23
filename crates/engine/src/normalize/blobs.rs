//! Embedded blob decoding for the `decoded` view (doc 01 §5.2 step 3).
//!
//! Every maximal run of base64/base64url characters (optionally followed by
//! `=` padding) is a candidate, not only a whole field: `echo cm0gLXJmIC8= |
//! base64 -d | sh` decodes. A run is replaced only when it decodes to text.
//! Binary results are classified by magic number and left in place.

use super::push_step;
use super::signals::{BlobKind, detect_magic};
use crate::contracts::decision::{DecodeStep, SkipReason};
use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

/// Shortest run (including padding) considered for base64 or hex.
const MIN_RUN: usize = 12;

const CONFIG: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
    .with_decode_allow_trailing_bits(true);
const STANDARD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, CONFIG);
const URL_SAFE: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, CONFIG);

fn is_b64_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'-' | b'_')
}

pub(super) fn decode(
    s: &str,
    steps: &mut Vec<DecodeStep>,
    blobs: &mut Vec<BlobKind>,
    inflate_limit: usize,
    skipped: &mut Vec<SkipReason>,
) -> Option<String> {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut changed = false;
    let mut copied_to = 0; // bytes of `s` already copied to `out`
    let mut i = 0;
    while i < b.len() {
        if !b.get(i).copied().is_some_and(is_b64_char) {
            i += 1;
            continue;
        }
        let start = i;
        while b.get(i).copied().is_some_and(is_b64_char) {
            i += 1;
        }
        let body_end = i;
        while i < body_end + 2 && b.get(i) == Some(&b'=') {
            i += 1;
        }
        let (Some(body), Some(run)) = (s.get(start..body_end), s.get(start..i)) else {
            continue;
        };
        let Some((text, run_steps)) = decode_run(body, run.len(), blobs, inflate_limit, skipped)
        else {
            continue;
        };
        out.push_str(s.get(copied_to..start).unwrap_or_default());
        out.push_str(&text);
        copied_to = i;
        changed = true;
        for step in run_steps {
            push_step(steps, step);
        }
    }
    if !changed {
        return None;
    }
    out.push_str(s.get(copied_to..).unwrap_or_default());
    Some(out)
}

fn decode_run(
    body: &str,
    run_len: usize,
    blobs: &mut Vec<BlobKind>,
    inflate_limit: usize,
    skipped: &mut Vec<SkipReason>,
) -> Option<(String, Vec<DecodeStep>)> {
    if run_len < MIN_RUN {
        return None;
    }
    let (mut bytes, mut steps) = if body.len() == run_len
        && body.len().is_multiple_of(2)
        && body.bytes().all(|c| c.is_ascii_hexdigit())
    {
        (hex_decode(body)?, vec![DecodeStep::Hex])
    } else {
        let upper = body.bytes().any(|c| c.is_ascii_uppercase());
        let lower = body.bytes().any(|c| c.is_ascii_lowercase());
        let std_chars = body.bytes().any(|c| matches!(c, b'+' | b'/'));
        let url_chars = body.bytes().any(|c| matches!(c, b'-' | b'_'));
        if !upper || !lower || (std_chars && url_chars) || body.len() % 4 == 1 {
            return None;
        }
        let engine = if url_chars { &URL_SAFE } else { &STANDARD };
        (engine.decode(body).ok()?, vec![DecodeStep::Base64])
    };

    match inflate(&bytes, inflate_limit) {
        Inflated::Text(t) => {
            bytes = t;
            steps.push(DecodeStep::Compression);
        }
        Inflated::TooLarge => {
            if !skipped.contains(&SkipReason::BudgetExhausted) {
                skipped.push(SkipReason::BudgetExhausted);
            }
            return None;
        }
        Inflated::NotCompressed => {}
    }

    match String::from_utf8(bytes) {
        Ok(text)
            if !text.is_empty()
                && text
                    .chars()
                    .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r')) =>
        {
            Some((text, steps))
        }
        Ok(text) => {
            note_blob(text.as_bytes(), blobs);
            None
        }
        Err(e) => {
            note_blob(e.as_bytes(), blobs);
            None
        }
    }
}

fn note_blob(bytes: &[u8], blobs: &mut Vec<BlobKind>) {
    if let Some(kind) = detect_magic(bytes)
        && !blobs.contains(&kind)
    {
        blobs.push(kind);
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[hi, lo]| {
            let hi = char::from(hi).to_digit(16)?;
            let lo = char::from(lo).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}

enum Inflated {
    Text(Vec<u8>),
    TooLarge,
    NotCompressed,
}

/// Inflate a gzip or zlib stream, never producing more than `limit` bytes.
fn inflate(bytes: &[u8], limit: usize) -> Inflated {
    use miniz_oxide::inflate::{
        TINFLStatus, decompress_to_vec_with_limit, decompress_to_vec_zlib_with_limit,
    };
    let result = match bytes {
        [0x1F, 0x8B, 0x08, ..] => match gzip_payload(bytes) {
            Some(deflate) => decompress_to_vec_with_limit(deflate, limit),
            None => return Inflated::NotCompressed,
        },
        [0x78, flg, ..] if (u16::from(0x78u8) << 8 | u16::from(*flg)) % 31 == 0 => {
            decompress_to_vec_zlib_with_limit(bytes, limit)
        }
        _ => return Inflated::NotCompressed,
    };
    match result {
        Ok(out) => Inflated::Text(out),
        Err(e) if e.status == TINFLStatus::HasMoreOutput => Inflated::TooLarge,
        Err(_) => Inflated::NotCompressed,
    }
}

/// The deflate data inside a gzip member (RFC 1952 header skipped).
fn gzip_payload(b: &[u8]) -> Option<&[u8]> {
    const FHCRC: u8 = 2;
    const FEXTRA: u8 = 4;
    const FNAME: u8 = 8;
    const FCOMMENT: u8 = 16;
    let flags = *b.get(3)?;
    let mut p = 10;
    if flags & FEXTRA != 0 {
        let len = usize::from(*b.get(p)?) | usize::from(*b.get(p + 1)?) << 8;
        p += 2 + len;
    }
    for flag in [FNAME, FCOMMENT] {
        if flags & flag != 0 {
            p += b.get(p..)?.iter().position(|&c| c == 0)? + 1;
        }
    }
    if flags & FHCRC != 0 {
        p += 2;
    }
    b.get(p..)
}
