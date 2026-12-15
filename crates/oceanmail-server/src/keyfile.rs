//! Owner-only key files: the one set of file rules for every Server key kept
//! on disk (oceanmail-server #37).
//!
//! Lab and development only (ADR-027 decision 3, owner question Q25): no
//! production Server keeps keys this way until the HSM custody decision.
//! Users today: the Station CA (`stations/ca.rs`), the key directory signing
//! key (`keys/signer.rs`), the Wharf mail key (`mail/crypto.rs`), the
//! mailcow SMTP relay password (`mail/submit.rs`), the mailcow master-user
//! password (`mailcow/imap.rs`) and the mailcow API key (`mailcow/api.rs`).
//!
//! The rules:
//! - a key directory is created `0700`, a key file `0600`, and an existing
//!   key file is never overwritten;
//! - at load (that is, at start), a key file or key directory that group or
//!   others can access in any way is refused, and the error names the path,
//!   its mode and the `chmod` that fixes it.
//!
//! On non-Unix platforms the modes are not set or checked.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

/// Mode a key file is created with.
pub const FILE_MODE: u32 = 0o600;
/// Mode a key directory is created with.
pub const DIR_MODE: u32 = 0o700;

/// Create `dir` (and any missing parents) with mode `0700` if it does not
/// exist, then check that it is owner-only.
pub fn create_owner_only_dir(dir: &Path, what: &str) -> io::Result<()> {
    if !dir.exists() {
        let mut b = fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(DIR_MODE);
        }
        b.create(dir)?;
    }
    check_owner_only(dir, what)
}

/// Write `contents` to a new file at `path` with mode `0600`. Fails with
/// [`io::ErrorKind::AlreadyExists`] if the file exists: a key is never
/// overwritten.
pub fn write_new(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(FILE_MODE);
    }
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

/// Check that group and others have no access to `path` (a key file or a
/// key directory). `what` names it in the error, e.g. "Station CA key".
/// Fails with [`io::ErrorKind::PermissionDenied`] otherwise.
#[cfg(unix)]
pub fn check_owner_only(path: &Path, what: &str) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::metadata(path)?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        let fix = if meta.is_dir() { DIR_MODE } else { FILE_MODE };
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{what} {path} has mode {mode:04o}, but group and others must have no access \
                 (lab key on disk, Q25); fix it with `chmod {fix:o} {path}`",
                path = path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn check_owner_only(_path: &Path, _what: &str) -> io::Result<()> {
    Ok(())
}

/// Read a key file after checking that it is owner-only.
pub fn read_owner_only(path: &Path, what: &str) -> io::Result<String> {
    check_owner_only(path, what)?;
    fs::read_to_string(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> std::path::PathBuf {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).unwrap();
        std::env::temp_dir().join(format!("om-keyfile-{}", crate::stations::ca::hex(&b)))
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    fn chmod(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn creates_owner_only_and_reads_back() {
        let dir = tmp().join("nested");
        create_owner_only_dir(&dir, "test key directory").unwrap();
        let file = dir.join("test.key");
        write_new(&file, b"secret\n").unwrap();
        #[cfg(unix)]
        {
            assert_eq!(mode(&dir), 0o700);
            assert_eq!(mode(&file), 0o600);
        }
        assert_eq!(read_owner_only(&file, "test key").unwrap(), "secret\n");
        // An existing directory is accepted as long as it is owner-only.
        create_owner_only_dir(&dir, "test key directory").unwrap();
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn never_overwrites_a_key() {
        let dir = tmp();
        create_owner_only_dir(&dir, "test key directory").unwrap();
        let file = dir.join("test.key");
        write_new(&file, b"first").unwrap();
        let err = write_new(&file, b"second").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(read_owner_only(&file, "test key").unwrap(), "first");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_readable_file_with_clear_text() {
        let dir = tmp();
        create_owner_only_dir(&dir, "test key directory").unwrap();
        let file = dir.join("test.key");
        write_new(&file, b"secret").unwrap();
        for loose in [0o644, 0o640, 0o604, 0o620, 0o610] {
            chmod(&file, loose);
            let err = read_owner_only(&file, "test key").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{loose:o}");
            let text = err.to_string();
            assert!(text.starts_with("test key "), "{text}");
            assert!(text.contains(&file.display().to_string()), "{text}");
            assert!(text.contains(&format!("mode {loose:04o}")), "{text}");
            assert!(
                text.contains(&format!("chmod 600 {}", file.display())),
                "{text}"
            );
        }
        // 0400 (owner read only) is fine.
        chmod(&file, 0o400);
        assert!(read_owner_only(&file, "test key").is_ok());
        chmod(&file, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_group_or_world_readable_directory() {
        let dir = tmp();
        create_owner_only_dir(&dir, "test key directory").unwrap();
        for loose in [0o750, 0o705, 0o755, 0o711] {
            chmod(&dir, loose);
            let err = create_owner_only_dir(&dir, "test key directory").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{loose:o}");
            let text = err.to_string();
            assert!(text.contains(&format!("mode {loose:04o}")), "{text}");
            assert!(
                text.contains(&format!("chmod 700 {}", dir.display())),
                "{text}"
            );
        }
        chmod(&dir, 0o700);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_file_is_an_error() {
        let err = read_owner_only(&tmp().join("missing.key"), "test key").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
