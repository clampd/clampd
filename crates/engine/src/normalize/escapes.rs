//! Escape decoding for the `decoded` view (doc 01 §5.2 step 1).
//!
//! One left-to-right scan, no regex: `%XX` runs, HTML entities, `\xNN` runs,
//! `\NNN` octal, `\uXXXX` (with surrogate pairs) and `\u{X…}`. Byte runs are
//! decoded as UTF-8 where valid; bytes that are not valid UTF-8 stay as their
//! original escape text.

use super::push_step;
use crate::contracts::decision::DecodeStep;

pub(super) fn decode(s: &str, steps: &mut Vec<DecodeStep>) -> Option<String> {
    let b = s.as_bytes();
    if !b.iter().any(|&c| matches!(c, b'%' | b'\\' | b'&')) {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let consumed = match c {
            b'%' => byte_run(b, i, b"%", &mut out).inspect(|_| push_step(steps, DecodeStep::Url)),
            b'\\' => backslash(b, i, &mut out, steps),
            b'&' => entity(b, i, &mut out).inspect(|_| push_step(steps, DecodeStep::Html)),
            _ => None,
        };
        match consumed {
            Some(n) => i += n,
            None => {
                out.push(c);
                i += 1;
            }
        }
    }
    // Every byte written is either copied from valid UTF-8 input, a whole
    // valid UTF-8 run, ASCII, or an encoded `char`, so this cannot fail.
    let decoded = String::from_utf8(out).ok()?;
    (decoded != s).then_some(decoded)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn hex_byte(b: &[u8], at: usize) -> Option<u8> {
    Some(hex_val(*b.get(at)?)? << 4 | hex_val(*b.get(at + 1)?)?)
}

/// A run of `<prefix>HH` escapes starting at `i`, decoded as UTF-8 where
/// valid. Returns the number of input bytes consumed.
fn byte_run(b: &[u8], i: usize, prefix: &[u8], out: &mut Vec<u8>) -> Option<usize> {
    let unit = prefix.len() + 2;
    let mut bytes = Vec::new();
    let mut j = i;
    while b.get(j..j + prefix.len()) == Some(prefix) {
        match hex_byte(b, j + prefix.len()) {
            Some(v) => {
                bytes.push(v);
                j += unit;
            }
            None => break,
        }
    }
    if bytes.is_empty() {
        return None;
    }
    let mut k = 0; // index of the next decoded byte
    for chunk in bytes.utf8_chunks() {
        out.extend_from_slice(chunk.valid().as_bytes());
        k += chunk.valid().len();
        for _ in chunk.invalid() {
            // Keep the original escape text for a byte that is not UTF-8.
            out.extend_from_slice(b.get(i + k * unit..i + (k + 1) * unit).unwrap_or_default());
            k += 1;
        }
    }
    Some(j - i)
}

fn backslash(b: &[u8], i: usize, out: &mut Vec<u8>, steps: &mut Vec<DecodeStep>) -> Option<usize> {
    match *b.get(i + 1)? {
        b'x' => byte_run(b, i, b"\\x", out).inspect(|_| push_step(steps, DecodeStep::Hex)),
        b'u' => unicode_escape(b, i, out).inspect(|_| push_step(steps, DecodeStep::UnicodeEscape)),
        d @ b'0'..=b'3' => {
            let d2 = *b.get(i + 2)?;
            let d3 = *b.get(i + 3)?;
            if !(b'0'..=b'7').contains(&d2) || !(b'0'..=b'7').contains(&d3) {
                return None;
            }
            let v = (d - b'0') * 64 + (d2 - b'0') * 8 + (d3 - b'0');
            if !v.is_ascii() {
                return None;
            }
            out.push(v);
            push_step(steps, DecodeStep::Hex);
            Some(4)
        }
        _ => None,
    }
}

fn push_char(out: &mut Vec<u8>, c: char) {
    let mut buf = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

/// Up to `max` hex digits starting at `at`: (value, digits read).
fn hex_digits(b: &[u8], at: usize, max: usize) -> (u32, usize) {
    let mut v: u32 = 0;
    let mut n = 0;
    while n < max {
        match b.get(at + n).copied().and_then(hex_val) {
            Some(d) => {
                v = v * 16 + u32::from(d);
                n += 1;
            }
            None => break,
        }
    }
    (v, n)
}

/// `\uXXXX`, a `\uXXXX\uXXXX` surrogate pair, or `\u{X…}` (1–6 digits).
fn unicode_escape(b: &[u8], i: usize, out: &mut Vec<u8>) -> Option<usize> {
    if b.get(i + 2) == Some(&b'{') {
        let (v, n) = hex_digits(b, i + 3, 6);
        if n == 0 || b.get(i + 3 + n) != Some(&b'}') {
            return None;
        }
        push_char(out, char::from_u32(v)?);
        return Some(n + 4);
    }
    let (hi, n) = hex_digits(b, i + 2, 4);
    if n != 4 {
        return None;
    }
    if (0xD800..0xDC00).contains(&hi) {
        // High surrogate: needs a following low surrogate.
        if b.get(i + 6..i + 8) != Some(b"\\u") {
            return None;
        }
        let (lo, n2) = hex_digits(b, i + 8, 4);
        if n2 != 4 || !(0xDC00..0xE000).contains(&lo) {
            return None;
        }
        push_char(
            out,
            char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))?,
        );
        return Some(12);
    }
    push_char(out, char::from_u32(hi)?);
    Some(6)
}

const NAMED: [(&[u8], char); 17] = [
    (b"amp", '&'),
    (b"lt", '<'),
    (b"gt", '>'),
    (b"quot", '"'),
    (b"apos", '\''),
    (b"nbsp", '\u{00A0}'),
    (b"colon", ':'),
    (b"sol", '/'),
    (b"bsol", '\\'),
    (b"lpar", '('),
    (b"rpar", ')'),
    (b"period", '.'),
    (b"comma", ','),
    (b"excl", '!'),
    (b"num", '#'),
    (b"dollar", '$'),
    (b"Tab", '\t'),
];

/// `&name;`, `&#DDD;` or `&#xHH;`. The `;` is optional for numeric entities.
fn entity(b: &[u8], i: usize, out: &mut Vec<u8>) -> Option<usize> {
    if b.get(i + 1) == Some(&b'#') {
        let hex = matches!(b.get(i + 2), Some(b'x' | b'X'));
        let start = if hex { i + 3 } else { i + 2 };
        let (v, n) = if hex {
            hex_digits(b, start, 6)
        } else {
            let mut v: u32 = 0;
            let mut n = 0;
            while n < 7 {
                match b.get(start + n) {
                    Some(d @ b'0'..=b'9') => {
                        v = v * 10 + u32::from(d - b'0');
                        n += 1;
                    }
                    _ => break,
                }
            }
            (v, n)
        };
        if n == 0 || v == 0 {
            return None;
        }
        let c = char::from_u32(v)?;
        let mut end = start + n;
        if b.get(end) == Some(&b';') {
            end += 1;
        }
        push_char(out, c);
        return Some(end - i);
    }
    let semi = b.get(i + 1..)?.iter().take(8).position(|&c| c == b';')?;
    let name = b.get(i + 1..i + 1 + semi)?;
    let (_, c) = NAMED.iter().find(|(n, _)| *n == name)?;
    push_char(out, *c);
    Some(semi + 2)
}
