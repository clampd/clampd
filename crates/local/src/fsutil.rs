//! Owner-only directories and files.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

/// Create `dir` (and missing parents) owner-only (0700 on Unix). An
/// existing directory is left as it is: it may be one the user owns for
/// other reasons (`clampd status` reports a loose `~/.clampd`).
pub(crate) fn private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)?;
    Ok(())
}

/// Open `path` for appending, creating it owner-only (0600 on Unix).
pub(crate) fn private_append(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.create(true).append(true).read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

/// Create `path` owner-only if it does not exist, and tighten it if it does.
pub(crate) fn private_file(path: &Path) -> io::Result<()> {
    drop(private_append(path)?);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)?.permissions().mode() & 0o777;
        if mode != 0o600 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}
