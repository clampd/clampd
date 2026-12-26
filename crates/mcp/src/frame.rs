//! MCP's stdio framing: one JSON-RPC message per line, no embedded
//! newlines (MCP specification, transports).

use std::io::{self, BufRead};

/// The largest message read, either way. A tool result can be large (a
/// file, a page); past this the line is dropped.
pub const MAX_LINE: usize = 64 * 1024 * 1024;

/// One read.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    /// A message, without its newline (and without a `\r` before it).
    Text(Vec<u8>),
    /// A line longer than the limit; its bytes were read and dropped.
    TooLong,
    /// The other side closed the stream.
    Eof,
}

/// Read one line of at most `max` bytes. A last line without a newline
/// counts as a line.
///
/// # Errors
/// Errors of the underlying reader.
pub fn read_line(r: &mut impl BufRead, max: usize) -> io::Result<Line> {
    let mut out = Vec::new();
    let mut too_long = false;
    let mut any = false;
    loop {
        let buf = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            return Ok(if !any {
                Line::Eof
            } else if too_long {
                Line::TooLong
            } else {
                Line::Text(trim_cr(out))
            });
        }
        any = true;
        let (chunk, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (&buf[..i], Some(i + 1)),
            None => (buf, None),
        };
        if !too_long {
            if out.len() + chunk.len() > max {
                too_long = true;
                out = Vec::new();
            } else {
                out.extend_from_slice(chunk);
            }
        }
        let used = done.unwrap_or(buf.len());
        r.consume(used);
        if done.is_some() {
            return Ok(if too_long {
                Line::TooLong
            } else {
                Line::Text(trim_cr(out))
            });
        }
    }
}

fn trim_cr(mut v: Vec<u8>) -> Vec<u8> {
    if v.last() == Some(&b'\r') {
        v.pop();
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(input: &[u8], max: usize) -> Vec<Line> {
        // A tiny buffer, so lines cross reads.
        let mut r = io::BufReader::with_capacity(3, input);
        let mut out = Vec::new();
        loop {
            let l = read_line(&mut r, max).unwrap();
            if l == Line::Eof {
                return out;
            }
            out.push(l);
        }
    }

    #[test]
    fn lines_cross_reads_and_keep_their_bytes() {
        assert_eq!(
            all(b"{\"a\":1}\n\r\n{\"b\":2}\r\nlast", 100),
            vec![
                Line::Text(b"{\"a\":1}".to_vec()),
                Line::Text(Vec::new()),
                Line::Text(b"{\"b\":2}".to_vec()),
                Line::Text(b"last".to_vec()),
            ]
        );
    }

    #[test]
    fn a_long_line_is_dropped_and_the_next_one_read() {
        assert_eq!(
            all(b"0123456789\nok\n0123456789", 5),
            vec![Line::TooLong, Line::Text(b"ok".to_vec()), Line::TooLong]
        );
    }
}
