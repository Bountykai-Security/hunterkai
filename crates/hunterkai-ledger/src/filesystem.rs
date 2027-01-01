//! File-system helpers: private directories, atomic writes, bounded reads.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::{LedgerError, io};

/// Lowercase hex of `n` random bytes from the operating system.
pub(crate) fn random_hex(n: usize) -> Result<String, LedgerError> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).map_err(|e| LedgerError::Random(e.to_string()))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Create `dir` and its parents. New directories get mode 0700 on Unix; on Windows they inherit
/// the parent's access control list (the user profile is private by default).
pub(crate) fn create_private_dir_all(dir: &Path) -> Result<(), LedgerError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(io("create directory", dir))
}

/// Open a new file to write it and read it again; `private` files get mode 0600 on Unix.
fn create_new(path: &Path, private: bool) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    opts.open(path)
}

/// Write a new file that must not exist yet, and flush it to disk.
pub(crate) fn write_new(path: &Path, bytes: &[u8], private: bool) -> io::Result<()> {
    let mut f = create_new(path, private)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Rename with a few retries: on Windows a virus scanner or indexer may hold the target briefly.
fn rename_retrying(from: &Path, to: &Path) -> io::Result<()> {
    let mut delay = Duration::from_millis(5);
    let mut attempt = 0;
    loop {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e) if attempt < 6 && e.kind() == io::ErrorKind::PermissionDenied => {
                attempt += 1;
                std::thread::sleep(delay);
                delay *= 2;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Replace `path` atomically: write a temporary file in the same directory, flush it, then rename
/// it over the target. Readers see the old content or the new, never a mix.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], private: bool) -> Result<(), LedgerError> {
    let (dir, tmp) = temporary_of(path)?;
    if let Err(e) = write_new(&tmp, bytes, private) {
        let _ = fs::remove_file(&tmp);
        return Err(io("write", &tmp)(e));
    }
    publish(dir, &tmp, path)
}

/// [`write_atomic`] for content that is written piece by piece, so that it is never whole in
/// memory: `fill` writes it to the temporary file, and `check` reads that file again, from its
/// start, before it replaces the target. When either fails, the target stays as it was.
pub(crate) fn write_atomic_with<T, E: From<LedgerError>>(
    path: &Path,
    private: bool,
    fill: impl FnOnce(&mut File) -> Result<T, E>,
    check: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<T, E> {
    let (dir, tmp) = temporary_of(path)?;
    let written = (|| {
        let failed = |e| E::from(io("write", &tmp)(e));
        let mut file = create_new(&tmp, private).map_err(failed)?;
        let value = fill(&mut file)?;
        file.sync_all().map_err(failed)?;
        file.seek(SeekFrom::Start(0)).map_err(failed)?;
        check(&mut file).map_err(failed)?;
        Ok(value)
    })();
    match written {
        Ok(value) => {
            publish(dir, &tmp, path)?;
            Ok(value)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// The directory of `path`, and a name in it for a temporary file nobody else uses.
fn temporary_of(path: &Path) -> Result<(&Path, PathBuf), LedgerError> {
    let dir = path
        .parent()
        .ok_or_else(|| LedgerError::Invalid(format!("{path:?} has no parent directory")))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        random_hex(6)?
    ));
    Ok((dir, tmp))
}

/// Rename the finished temporary file `tmp` in `dir` over `path`.
fn publish(dir: &Path, tmp: &Path, path: &Path) -> Result<(), LedgerError> {
    if let Err(e) = rename_retrying(tmp, path) {
        let _ = fs::remove_file(tmp);
        return Err(io("replace", path)(e));
    }
    #[cfg(unix)]
    {
        // Make the rename itself durable.
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Read a whole file of at most `limit` bytes. `Ok(None)` when it does not exist.
pub(crate) fn read_bounded(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, LedgerError> {
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io("open", path)(e)),
    };
    let mut buf = Vec::new();
    f.take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(io("read", path))?;
    if buf.len() as u64 > limit {
        return Err(LedgerError::TooLarge {
            path: path.to_path_buf(),
            limit,
        });
    }
    Ok(Some(buf))
}

/// Remove a file; a missing file is not an error.
pub(crate) fn remove_if_exists(path: &Path) -> Result<(), LedgerError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io("remove", path)(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    #[test]
    fn atomic_writes_replace_and_leave_no_temporaries() {
        let t = TestDir::new("filesystem-atomic");
        let p = t.path().join("a.json");
        write_atomic(&p, b"one", true).unwrap();
        write_atomic(&p, b"two", true).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");
        let names: Vec<String> = fs::read_dir(t.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["a.json".to_string()]);
    }

    #[test]
    fn content_written_in_pieces_replaces_the_target_only_when_all_of_it_is_there() {
        let t = TestDir::new("filesystem-pieces");
        let p = t.path().join("a.json");
        let write = |pieces: &[&[u8]], fails: bool, damaged: bool| {
            write_atomic_with::<usize, LedgerError>(
                &p,
                true,
                |out| {
                    for piece in pieces {
                        out.write_all(piece).unwrap();
                    }
                    if fails {
                        return Err(LedgerError::Invalid("planted by a test".into()));
                    }
                    Ok(pieces.len())
                },
                |file| {
                    let mut seen = Vec::new();
                    file.read_to_end(&mut seen)?;
                    assert_eq!(seen, pieces.concat(), "the check reads what was written");
                    if damaged {
                        return Err(io::Error::other("planted by a test"));
                    }
                    Ok(())
                },
            )
        };
        assert_eq!(write(&[b"one", b" two"], false, false).unwrap(), 2);
        assert_eq!(fs::read(&p).unwrap(), b"one two");
        assert!(write(&[b"three"], true, false).is_err());
        assert!(write(&[b"three"], false, true).is_err());
        assert_eq!(fs::read(&p).unwrap(), b"one two");
        assert_eq!(fs::read_dir(t.path()).unwrap().count(), 1);
    }

    #[test]
    fn bounded_reads() {
        let t = TestDir::new("filesystem-read");
        let p = t.path().join("f");
        assert!(read_bounded(&p, 10).unwrap().is_none());
        fs::write(&p, b"0123456789").unwrap();
        assert_eq!(read_bounded(&p, 10).unwrap().unwrap().len(), 10);
        assert!(matches!(
            read_bounded(&p, 9),
            Err(LedgerError::TooLarge { limit: 9, .. })
        ));
        remove_if_exists(&p).unwrap();
        remove_if_exists(&p).unwrap();
    }

    #[test]
    fn random_hex_is_hex_and_varies() {
        let a = random_hex(16).unwrap();
        let b = random_hex(16).unwrap();
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[cfg(unix)]
    #[test]
    fn private_files_and_directories_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let t = TestDir::new("filesystem-perms");
        let d = t.path().join("state").join("inner");
        create_private_dir_all(&d).unwrap();
        assert_eq!(fs::metadata(&d).unwrap().permissions().mode() & 0o077, 0);
        let p = d.join("k");
        write_atomic(&p, b"x", true).unwrap();
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o077, 0);
    }
}
