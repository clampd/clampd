//! Reading a file the job's user can write, as root (doc 16 N5, §14): only
//! a regular file, never through a link (unless asked), never blocking on a
//! pipe or device, the type checked on the open handle, and capped in size.

use std::fs::File;
use std::io::Read as _;
use std::path::Path;

use sha2::{Digest, Sha256};

/// Open `path` for reading: a regular file only, checked on the handle.
/// `follow`: follow a last link (only for kernel links such as
/// `/proc/<pid>/exe`, which the job's user cannot point elsewhere).
///
/// # Errors
/// It cannot be opened, or it is not a regular file.
pub fn open(path: &Path, follow: bool) -> Result<File, String> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(if follow {
            libc::O_NONBLOCK
        } else {
            libc::O_NOFOLLOW | libc::O_NONBLOCK
        });
    }
    #[cfg(not(unix))]
    let _ = follow;
    let f = o
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let m = f
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !m.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    Ok(f)
}

/// A regular file's bytes, at most `max`, never through a link.
///
/// # Errors
/// See [`open`]; or it is over `max` bytes.
pub fn read(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    open(path, false)?
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() as u64 > max {
        return Err(format!("{} is over {max} bytes", path.display()));
    }
    Ok(bytes)
}

/// A regular file's sha256 (hex), read in pieces, and its size. `follow`:
/// see [`open`].
///
/// # Errors
/// See [`open`]; or it is over `max` bytes.
pub fn hash(path: &Path, max: u64, follow: bool) -> Result<(String, u64), String> {
    let mut f = open(path, follow)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut size = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            return Ok((hex::encode(h.finalize()), size));
        }
        size += n as u64;
        if size > max {
            return Err(format!("{} is over {max} bytes", path.display()));
        }
        h.update(&buf[..n]);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn only_a_small_regular_file_is_read_never_a_link_or_a_pipe() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("f");
        std::fs::write(&file, b"abc").unwrap();
        assert_eq!(read(&file, 3).unwrap(), b"abc");
        assert!(read(&file, 2).is_err());
        assert_eq!(hash(&file, 3, false).unwrap().1, 3);
        assert!(hash(&file, 2, false).is_err());
        let link = d.path().join("l");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(read(&link, 10).is_err());
        assert!(hash(&link, 10, false).is_err());
        assert!(hash(&link, 10, true).is_ok(), "followed only when asked");
        // A FIFO with no writer would block an open without O_NONBLOCK.
        let fifo = d.path().join("p");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(read(&fifo, 10).is_err());
        assert!(hash(&fifo, 10, true).is_err());
        assert!(read(d.path(), 10).is_err(), "not a directory");
    }
}
