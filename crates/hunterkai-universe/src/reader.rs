//! Bounded reads that never follow a symbolic link and never open a special file.
//!
//! A path is opened only after `lstat` shows a regular file, and the opened handle must still be
//! a regular file (on Unix, the same inode). So a symbolic link, a FIFO (which could block
//! forever) or a device is never opened, and a link that resolves outside the scan root is
//! never read. The checks assume, as the whole walk does, that the tree does not change while
//! it is scanned. On Unix the inode check also turns a link swapped in between the two checks
//! into an error rather than a wrong read; the standard library offers no file identity to
//! compare on Windows.

use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Component, Path};

/// The largest buffer reserved up front; bigger files grow the buffer as they are read.
const INITIAL_CAPACITY_MAX: u64 = 8 * 1024 * 1024;

/// Why a bounded read failed.
#[derive(Debug)]
pub(crate) enum ReadFailure {
    /// The file holds more bytes than the cap.
    TooLarge,
    /// The file could not be opened or read, or is not a regular file.
    Io(io::Error),
}

/// Open a regular file without following a symbolic link at `path`.
fn open_regular(path: &Path) -> io::Result<(File, Metadata)> {
    let before = fs::symlink_metadata(path)?;
    if !before.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file (links and special files are never opened)",
        ));
    }
    let file = File::open(path)?;
    let after = file.metadata()?;
    if !after.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the opened handle is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != after.dev() || before.ino() != after.ino() {
            return Err(io::Error::other("the file changed while it was opened"));
        }
    }
    Ok((file, after))
}

/// Read a whole regular file, refusing more than `cap` bytes.
pub(crate) fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, ReadFailure> {
    let (file, meta) = open_regular(path).map_err(ReadFailure::Io)?;
    if meta.len() > cap {
        return Err(ReadFailure::TooLarge);
    }
    let reserve = usize::try_from(meta.len().min(INITIAL_CAPACITY_MAX)).unwrap_or(0);
    let mut buf = Vec::with_capacity(reserve);
    file.take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(ReadFailure::Io)?;
    if buf.len() as u64 > cap {
        return Err(ReadFailure::TooLarge);
    }
    Ok(buf)
}

/// Read at most the first `n` bytes of a regular file.
pub(crate) fn read_prefix(path: &Path, n: usize) -> io::Result<Vec<u8>> {
    let (file, _) = open_regular(path)?;
    let mut buf = Vec::with_capacity(n);
    file.take(n as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

/// [`read_prefix`] of a file below `root` that a Git tree or a list names (`path`, with forward
/// slashes) and the walk did not reach. Such a name can say anything, so every part of it must be
/// one plain name (no `..`, no drive), and every directory on the way a real one: no link is
/// followed, and nothing outside `root` is looked at.
pub(crate) fn read_prefix_below(root: &Path, path: &str, n: usize) -> io::Result<Vec<u8>> {
    let refused = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a path through directories",
        )
    };
    let mut at = root.to_path_buf();
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        let mut components = Path::new(part).components();
        let plain = matches!(components.next(), Some(Component::Normal(name)) if name == part)
            && components.next().is_none();
        if !plain {
            return Err(refused());
        }
        at.push(part);
        if parts.peek().is_some() && !fs::symlink_metadata(&at)?.file_type().is_dir() {
            return Err(refused());
        }
    }
    read_prefix(&at, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_and_prefixes() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f.txt");
        fs::write(&p, b"0123456789").unwrap();
        assert_eq!(read_capped(&p, 10).unwrap(), b"0123456789");
        assert!(matches!(read_capped(&p, 9), Err(ReadFailure::TooLarge)));
        assert!(matches!(read_capped(&p, 0), Err(ReadFailure::TooLarge)));
        assert_eq!(read_prefix(&p, 4).unwrap(), b"0123");
        assert_eq!(read_prefix(&p, 100).unwrap(), b"0123456789");
        let empty = dir.path().join("empty");
        fs::write(&empty, b"").unwrap();
        assert_eq!(read_capped(&empty, 0).unwrap(), b"");
    }

    #[test]
    fn refuses_directories_and_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            read_capped(dir.path(), 100),
            Err(ReadFailure::Io(_))
        ));
        assert!(read_prefix(&dir.path().join("missing"), 4).is_err());
    }

    #[test]
    fn named_paths_are_read_inside_the_root_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(root.join("bin")).unwrap();
        for file in ["run", "root/run", "root/bin/run"] {
            fs::write(dir.path().join(file), file).unwrap();
        }
        let read = |path: &str| {
            read_prefix_below(&root, path, 100)
                .ok()
                .map(|bytes| String::from_utf8(bytes).unwrap())
        };
        assert_eq!(read("run").as_deref(), Some("root/run"));
        assert_eq!(read("bin/run").as_deref(), Some("root/bin/run"));
        assert_eq!(read_prefix_below(&root, "bin/run", 4).unwrap(), b"root");
        let absolute = dir.path().join("run").to_string_lossy().replace('\\', "/");
        for refused in [
            "",
            "/",
            "/run",
            "bin",
            "bin/",
            "bin//run",
            "bin/./run",
            "bin/../run",
            "../run",
            "..\\run",
            "bin\\run",
            "run/run",
            "C:run",
            "missing",
            "missing/run",
            absolute.as_str(),
        ] {
            assert_eq!(read(refused), None, "{refused:?}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("..", root.join("up")).unwrap();
            std::os::unix::fs::symlink("bin", root.join("again")).unwrap();
            std::os::unix::fs::symlink("run", root.join("bin/link")).unwrap();
            for refused in ["up/run", "up/root/run", "again/run", "bin/link"] {
                assert_eq!(read(refused), None, "{refused:?}");
            }
        }
    }

    #[test]
    fn refuses_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        fs::write(&target, b"secret").unwrap();
        let link = dir.path().join("link.txt");
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&target, &link).is_ok();
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_file(&target, &link).is_ok();
        #[cfg(not(any(unix, windows)))]
        let made = false;
        if !made {
            if cfg!(unix) {
                panic!("symbolic links must be testable on Unix");
            }
            eprintln!("skipping: this Windows account cannot create symbolic links");
            return;
        }
        assert!(matches!(read_capped(&link, 100), Err(ReadFailure::Io(_))));
        assert!(read_prefix(&link, 4).is_err());
    }
}
