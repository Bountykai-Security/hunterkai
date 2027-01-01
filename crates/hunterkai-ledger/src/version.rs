//! The schema version of the state directory.
//!
//! The state directory (`paths`) holds files that later versions of HunterKai may lay out
//! differently. A small file, [`VERSION_FILE`], at the top of the state directory says which
//! layout it has: the decimal version and a newline, for example `1`. It is read when the
//! directory is opened ([`check`], called by [`StateStore::open`](crate::StateStore::open)):
//!
//! * a **missing** file means version 1, the first layout;
//! * a version **up to** [`STATE_VERSION`] is accepted;
//! * a **newer** version is refused with [`LedgerError::StateVersionNewer`]: an older HunterKai
//!   must not read, and above all must not write, a layout it does not know;
//! * a file that is not a version (not a regular file, too long, not a positive decimal number)
//!   is refused with [`LedgerError::StateVersionUnusable`], never guessed at.
//!
//! The file is written, atomically, when it is missing and the directory is writable; a
//! directory that cannot be written is still opened, since a missing file already means
//! version 1. The file carries no MAC: it holds no result, and a person who can edit it can
//! also delete the MAC key.

use std::fs;
use std::path::Path;

use crate::error::{LedgerError, io};
use crate::filesystem;

/// The state version this HunterKai writes and reads.
pub const STATE_VERSION: u32 = 1;

/// File name of the version file inside the state directory.
pub const VERSION_FILE: &str = "state-version";

/// The longest version file read: a version is at most 20 digits and a newline.
const VERSION_FILE_LIMIT: u64 = 64;

/// What the version file of a state directory says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FoundVersion {
    /// No version file: the directory has version 1.
    Missing,
    /// A version file with this version.
    Declared(u64),
}

impl FoundVersion {
    /// The version the directory has.
    pub fn version(self) -> u64 {
        match self {
            FoundVersion::Missing => 1,
            FoundVersion::Declared(v) => v,
        }
    }
}

/// The text of a version file: the version in decimal and a newline.
pub fn version_text(version: u32) -> String {
    format!("{version}\n")
}

/// Parse the content of a version file: a positive whole number in ASCII digits, with at most
/// surrounding whitespace.
pub fn parse_version(text: &[u8]) -> Result<u64, String> {
    let text = std::str::from_utf8(text).map_err(|_| "it is not text".to_string())?;
    let digits = text.trim();
    if digits.is_empty() {
        return Err("it is empty".into());
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("it does not hold a whole number".into());
    }
    match digits.parse::<u64>() {
        Ok(0) => Err("version 0 never existed".into()),
        Ok(v) => Ok(v),
        Err(_) => Err("the number is too large".into()),
    }
}

/// Read the version file of the state directory at `root`.
pub fn read(root: &Path) -> Result<FoundVersion, LedgerError> {
    let path = root.join(VERSION_FILE);
    let unusable = |reason: &str| LedgerError::StateVersionUnusable {
        path: path.clone(),
        reason: reason.to_string(),
    };
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_file() => {}
        Ok(_) => return Err(unusable("it is not a regular file")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(FoundVersion::Missing),
        Err(e) => return Err(io("inspect", &path)(e)),
    }
    let bytes = match filesystem::read_bounded(&path, VERSION_FILE_LIMIT) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(FoundVersion::Missing),
        Err(LedgerError::TooLarge { .. }) => return Err(unusable("it is too long")),
        Err(e) => return Err(e),
    };
    parse_version(&bytes)
        .map(FoundVersion::Declared)
        .map_err(|reason| unusable(&reason))
}

/// Check the state directory at `root` before anything else reads it: accept version 1 up to
/// [`STATE_VERSION`], refuse a newer one, and write the version file when it is missing.
pub fn check(root: &Path) -> Result<u32, LedgerError> {
    let found = read(root)?;
    let version = found.version();
    if version > u64::from(STATE_VERSION) {
        return Err(LedgerError::StateVersionNewer {
            path: root.to_path_buf(),
            found: version,
            supported: STATE_VERSION,
        });
    }
    if found == FoundVersion::Missing {
        // Best effort: a missing file already means version 1.
        let _ = filesystem::write_atomic(
            &root.join(VERSION_FILE),
            version_text(STATE_VERSION).as_bytes(),
            true,
        );
    }
    Ok(STATE_VERSION)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    #[test]
    fn versions_parse_as_whole_positive_numbers() {
        assert_eq!(parse_version(b"1"), Ok(1));
        assert_eq!(parse_version(b"1\n"), Ok(1));
        assert_eq!(parse_version(b" 12 \r\n"), Ok(12));
        assert_eq!(parse_version(b"18446744073709551615"), Ok(u64::MAX));
        for bad in [
            &b""[..],
            b"\n",
            b"0",
            b"00",
            b"-1",
            b"+1",
            b"1.0",
            b"v1",
            b"1 2",
            b"0x1",
            b"18446744073709551616",
            b"\xff\xfe",
            b"1\0",
        ] {
            assert!(parse_version(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_missing_file_means_version_one_and_is_written() {
        let t = TestDir::new("state-version-missing");
        assert_eq!(read(t.path()).unwrap(), FoundVersion::Missing);
        assert_eq!(FoundVersion::Missing.version(), 1);
        assert_eq!(check(t.path()).unwrap(), STATE_VERSION);
        assert_eq!(
            fs::read_to_string(t.path().join(VERSION_FILE)).unwrap(),
            "1\n"
        );
        assert_eq!(read(t.path()).unwrap(), FoundVersion::Declared(1));
        // The second start reads what the first wrote.
        assert_eq!(check(t.path()).unwrap(), STATE_VERSION);
    }

    #[test]
    fn the_current_version_is_accepted_and_left_alone() {
        let t = TestDir::new("state-version-current");
        fs::write(t.path().join(VERSION_FILE), "1").unwrap();
        assert_eq!(check(t.path()).unwrap(), STATE_VERSION);
        assert_eq!(
            fs::read_to_string(t.path().join(VERSION_FILE)).unwrap(),
            "1"
        );
    }

    #[test]
    fn a_newer_version_is_refused_with_a_clear_message() {
        let t = TestDir::new("state-version-newer");
        fs::write(t.path().join(VERSION_FILE), "2\n").unwrap();
        let err = check(t.path()).unwrap_err();
        assert!(
            matches!(
                err,
                LedgerError::StateVersionNewer {
                    found: 2,
                    supported: STATE_VERSION,
                    ..
                }
            ),
            "{err:?}"
        );
        let message = err.to_string();
        assert!(message.contains("newer"), "{message}");
        assert!(message.contains("state version 2"), "{message}");
        assert!(message.contains("HUNTERKAI_STATE_DIR"), "{message}");
        // Nothing was changed.
        assert_eq!(
            fs::read_to_string(t.path().join(VERSION_FILE)).unwrap(),
            "2\n"
        );
        fs::write(t.path().join(VERSION_FILE), "18446744073709551615").unwrap();
        assert!(matches!(
            check(t.path()),
            Err(LedgerError::StateVersionNewer { .. })
        ));
    }

    #[test]
    fn a_file_that_is_not_a_version_is_refused_not_guessed() {
        let t = TestDir::new("state-version-unusable");
        for content in [&b"one"[..], b"0", b"", b"1\n2\n", b"\xff"] {
            fs::write(t.path().join(VERSION_FILE), content).unwrap();
            assert!(
                matches!(
                    check(t.path()),
                    Err(LedgerError::StateVersionUnusable { .. })
                ),
                "{content:?}"
            );
        }
        fs::write(t.path().join(VERSION_FILE), "1".repeat(200)).unwrap();
        let err = check(t.path()).unwrap_err();
        assert!(err.to_string().contains("too long"), "{err}");
    }

    #[test]
    fn a_directory_in_place_of_the_file_is_refused() {
        let t = TestDir::new("state-version-directory");
        fs::create_dir(t.path().join(VERSION_FILE)).unwrap();
        let err = check(t.path()).unwrap_err();
        assert!(
            matches!(err, LedgerError::StateVersionUnusable { .. }),
            "{err:?}"
        );
        assert!(err.to_string().contains("regular file"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_the_file_is_refused() {
        let t = TestDir::new("state-version-link");
        let target = t.path().join("elsewhere");
        fs::write(&target, "1").unwrap();
        std::os::unix::fs::symlink(&target, t.path().join(VERSION_FILE)).unwrap();
        assert!(matches!(
            check(t.path()),
            Err(LedgerError::StateVersionUnusable { .. })
        ));
    }
}
