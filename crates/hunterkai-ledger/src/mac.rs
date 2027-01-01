//! The per-user MAC key and the MAC sidecar of every state file.
//!
//! The key is 32 random bytes from the operating system, stored once per user as `mac.key` in
//! the state directory (mode 0600 on Unix; on Windows the user profile's access control applies).
//! Every state file `F` has a sidecar `F.mac` holding a keyed BLAKE3 MAC over a scope string,
//! which names the file's place (`<repository id>/runs/<scan id>/coverage.json`), and the
//! content. A file copied to another place, edited, truncated or written without the key fails
//! verification. A file that fails is dropped and reported, never trusted.

use std::cell::Cell;
use std::fmt;
use std::fs;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{LedgerError, io};
use crate::filesystem;

/// File name of the key inside the state directory.
pub const KEY_FILE: &str = "mac.key";

/// Key length in bytes.
pub const KEY_LEN: usize = 32;

/// Suffix of a sidecar file.
pub const SIDECAR_SUFFIX: &str = ".mac";

/// Format tag of a sidecar.
pub(crate) const SIDECAR_FORMAT: &str = "hunterkai-mac-v1";

const DOMAIN: &[u8] = b"hunterkai-state-mac-v1";
const SIDECAR_LIMIT: u64 = 4 * 1024;

/// The per-user MAC key. Its bytes never appear in `Debug` output or any message.
#[derive(Clone, PartialEq, Eq)]
pub struct MacKey([u8; KEY_LEN]);

impl fmt::Debug for MacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacKey(<redacted>)")
    }
}

enum KeyFile {
    Missing,
    /// Shorter than a key: another process is writing it (only without hard-link support).
    Partial,
    Ready(MacKey),
}

fn read_key_file(path: &Path) -> Result<KeyFile, LedgerError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(KeyFile::Missing),
        Err(e) => return Err(io("inspect", path)(e)),
    };
    if !meta.file_type().is_file() {
        return Err(LedgerError::BadKey {
            path: path.to_path_buf(),
            reason: "not a regular file".into(),
        });
    }
    let bytes = filesystem::read_bounded(path, KEY_LEN as u64 + 64)?.unwrap_or_default();
    if bytes.len() < KEY_LEN {
        return Ok(KeyFile::Partial);
    }
    let key: [u8; KEY_LEN] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| LedgerError::BadKey {
            path: path.to_path_buf(),
            reason: format!("expected {KEY_LEN} bytes, found {}", bytes.len()),
        })?;
    restrict_permissions(path);
    Ok(KeyFile::Ready(MacKey(key)))
}

/// Tighten the key file to owner-only access where the platform allows it.
fn restrict_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path)
            && meta.permissions().mode() & 0o077 != 0
        {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn create_key_file(path: &Path) -> Result<(), LedgerError> {
    let mut key = [0u8; KEY_LEN];
    getrandom::fill(&mut key).map_err(|e| LedgerError::Random(e.to_string()))?;
    let dir = path
        .parent()
        .ok_or_else(|| LedgerError::Invalid(format!("{path:?} has no parent directory")))?;
    // Publish the key with a hard link from a complete temporary file, so no reader ever sees a
    // partial key and two processes racing to create it agree on one.
    let tmp = dir.join(format!(
        ".{KEY_FILE}.tmp-{}-{}",
        std::process::id(),
        filesystem::random_hex(6)?
    ));
    filesystem::write_new(&tmp, &key, true).map_err(io("write", &tmp))?;
    let linked = fs::hard_link(&tmp, path);
    let _ = fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(_) => match filesystem::write_new(path, &key, true) {
            // No hard links on this file system: create the file directly.
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(io("write", path)(e)),
        },
    }
}

impl MacKey {
    /// Load this user's key from `state_root`, creating it (and the directory) on first use.
    pub fn load_or_create(state_root: &Path) -> Result<MacKey, LedgerError> {
        filesystem::create_private_dir_all(state_root)?;
        let path = state_root.join(KEY_FILE);
        let mut waited = 0;
        loop {
            match read_key_file(&path)? {
                KeyFile::Ready(key) => return Ok(key),
                KeyFile::Missing => create_key_file(&path)?,
                KeyFile::Partial if waited < 50 => {
                    waited += 1;
                    std::thread::sleep(Duration::from_millis(20));
                }
                KeyFile::Partial => {
                    return Err(LedgerError::BadKey {
                        path,
                        reason: format!("shorter than {KEY_LEN} bytes"),
                    });
                }
            }
        }
    }

    /// A key from raw bytes (tests and tools that manage keys themselves).
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> MacKey {
        MacKey(bytes)
    }

    /// The MAC of `content` at `scope`, with `extra` bound in (used by the disposition log for
    /// its entry count and head hash).
    pub(crate) fn mac(&self, scope: &str, extra: &str, content: &[u8]) -> blake3::Hash {
        let mut h = self.mac_of_length(scope, extra, content.len() as u64);
        h.update(content);
        h.finalize()
    }

    /// The MAC at `scope` of content of `length` bytes, which the caller adds.
    fn mac_of_length(&self, scope: &str, extra: &str, length: u64) -> blake3::Hasher {
        let mut h = blake3::Hasher::new_keyed(&self.0);
        for part in [DOMAIN, scope.as_bytes(), extra.as_bytes()] {
            h.update(&(part.len() as u64).to_le_bytes());
            h.update(part);
        }
        h.update(&length.to_le_bytes());
        h
    }
}

/// The content of a `.mac` sidecar.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Sidecar {
    pub format: String,
    pub scope: String,
    /// Bytes of the file covered by the MAC.
    pub length: u64,
    pub mac: String,
    /// Disposition log only: entries covered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries: Option<u64>,
    /// Disposition log only: hash of the last covered entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
}

impl Sidecar {
    /// The text bound into the MAC besides scope and content.
    pub(crate) fn extra(&self) -> String {
        match (self.entries, &self.head) {
            (Some(n), Some(h)) => format!("entries={n};head={h}"),
            _ => String::new(),
        }
    }

    pub(crate) fn new(
        key: &MacKey,
        scope: &str,
        content: &[u8],
        log: Option<(u64, String)>,
    ) -> Sidecar {
        let mut s = Sidecar::without_mac(scope, content.len() as u64, log);
        s.mac = key.mac(scope, &s.extra(), content).to_hex().to_string();
        s
    }

    fn without_mac(scope: &str, length: u64, log: Option<(u64, String)>) -> Sidecar {
        Sidecar {
            format: SIDECAR_FORMAT.into(),
            scope: scope.into(),
            length,
            mac: String::new(),
            entries: log.as_ref().map(|(n, _)| *n),
            head: log.map(|(_, h)| h),
        }
    }

    /// True when this sidecar is well formed, belongs to `scope` and its MAC matches `content`
    /// (constant-time comparison).
    pub(crate) fn verifies(&self, key: &MacKey, scope: &str, content: &[u8]) -> bool {
        if self.format != SIDECAR_FORMAT || self.scope != scope {
            return false;
        }
        if self.length != content.len() as u64 {
            return false;
        }
        match blake3::Hash::from_hex(&self.mac) {
            Ok(expected) => key.mac(scope, &self.extra(), content) == expected,
            Err(_) => false,
        }
    }
}

/// `F.mac` for a file `F`.
pub(crate) fn sidecar_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(SIDECAR_SUFFIX);
    PathBuf::from(s)
}

/// Read and parse a sidecar. `Ok(None)` when it does not exist; a malformed one is `Err`.
pub(crate) fn read_sidecar(path: &Path) -> Result<Option<Sidecar>, LedgerError> {
    let Some(bytes) = filesystem::read_bounded(&sidecar_path(path), SIDECAR_LIMIT)? else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|source| LedgerError::Parse {
            path: sidecar_path(path),
            source,
        })
}

/// Write `content` to `path` and its sidecar, each atomically.
pub(crate) fn write_with_mac(
    key: &MacKey,
    scope: &str,
    path: &Path,
    content: &[u8],
) -> Result<(), LedgerError> {
    filesystem::write_atomic(path, content, true)?;
    write_sidecar(path, &Sidecar::new(key, scope, content, None))
}

fn write_sidecar(path: &Path, sidecar: &Sidecar) -> Result<(), LedgerError> {
    let json = serde_json::to_vec(sidecar).map_err(|source| LedgerError::Parse {
        path: sidecar_path(path),
        source,
    })?;
    filesystem::write_atomic(&sidecar_path(path), &json, true)
}

/// Bytes of a file written or read at a time.
const CHUNK: usize = 256 * 1024;

/// Counts and hashes what is written to a file.
struct Digest<'a> {
    out: &'a mut fs::File,
    hash: blake3::Hasher,
    length: u64,
}

impl Write for Digest<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.out.write(bytes)?;
        self.hash.update(bytes.get(..n).unwrap_or(bytes));
        self.length = self.length.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// [`write_with_mac`] for content that `fill` writes piece by piece, so that it is never whole in
/// memory. The MAC starts with the content's length, which is known only at the end, so it is
/// taken from the file once it is written. The file must then still hold exactly the bytes that
/// `fill` wrote, or nothing is replaced: the MAC never covers anything else.
pub(crate) fn write_with_mac_in_pieces<T, E: From<LedgerError>>(
    key: &MacKey,
    scope: &str,
    path: &Path,
    fill: impl FnOnce(&mut dyn Write) -> Result<T, E>,
) -> Result<T, E> {
    let written = Cell::new(None);
    let mut sidecar = None;
    let value = filesystem::write_atomic_with::<T, E>(
        path,
        true,
        |file| {
            let digest = Digest {
                out: file,
                hash: blake3::Hasher::new(),
                length: 0,
            };
            let mut out = BufWriter::with_capacity(CHUNK, digest);
            let value = fill(&mut out)?;
            out.flush().map_err(|e| E::from(io("write", path)(e)))?;
            let digest = out.get_ref();
            written.set(Some((digest.hash.finalize(), digest.length)));
            Ok(value)
        },
        |file| {
            let (hash, length) = written.get().unwrap_or((blake3::hash(b""), 0));
            let mut s = Sidecar::without_mac(scope, length, None);
            let mut mac = key.mac_of_length(scope, &s.extra(), length);
            let mut read_back = blake3::Hasher::new();
            let mut chunk = vec![0u8; CHUNK];
            loop {
                let n = match file.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                };
                let bytes = chunk.get(..n).unwrap_or_default();
                mac.update(bytes);
                read_back.update(bytes);
            }
            if read_back.finalize() != hash {
                return Err(io::Error::other(
                    "the file does not hold what was written to it",
                ));
            }
            s.mac = mac.finalize().to_hex().to_string();
            sidecar = Some(s);
            Ok(())
        },
    )?;
    if let Some(sidecar) = &sidecar {
        write_sidecar(path, sidecar)?;
    }
    Ok(value)
}

/// Remove a file and its sidecar (best effort): what "dropping" an untrusted file means.
pub(crate) fn drop_file(path: &Path) {
    let _ = filesystem::remove_if_exists(path);
    let _ = filesystem::remove_if_exists(&sidecar_path(path));
}

/// Read `path` (at most `limit` bytes) and verify its sidecar. `Ok(None)` when the file does
/// not exist. A file without a valid sidecar, or whose MAC fails, is dropped and reported.
pub(crate) fn read_verified(
    key: &MacKey,
    scope: &str,
    path: &Path,
    limit: u64,
) -> Result<Option<Vec<u8>>, LedgerError> {
    let Some(content) = filesystem::read_bounded(path, limit)? else {
        // A sidecar without its file is debris of an interrupted write.
        let _ = filesystem::remove_if_exists(&sidecar_path(path));
        return Ok(None);
    };
    let sidecar = match read_sidecar(path) {
        Ok(Some(s)) => s,
        Ok(None) => {
            drop_file(path);
            return Err(LedgerError::MacMissing {
                path: path.to_path_buf(),
            });
        }
        Err(_) => {
            drop_file(path);
            return Err(LedgerError::MacMismatch {
                path: path.to_path_buf(),
            });
        }
    };
    if !sidecar.verifies(key, scope, &content) {
        drop_file(path);
        return Err(LedgerError::MacMismatch {
            path: path.to_path_buf(),
        });
    }
    Ok(Some(content))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    #[test]
    fn the_key_is_created_once_and_reused() {
        let t = TestDir::new("mac-key");
        let root = t.path().join("state");
        let a = MacKey::load_or_create(&root).unwrap();
        let b = MacKey::load_or_create(&root).unwrap();
        assert_eq!(a, b);
        assert_eq!(fs::read(root.join(KEY_FILE)).unwrap().len(), KEY_LEN);
        assert_eq!(format!("{a:?}"), "MacKey(<redacted>)");
        let names: Vec<String> = fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![KEY_FILE.to_string()], "no temporary left");
    }

    #[test]
    fn racing_creators_agree_on_one_key() {
        let t = TestDir::new("mac-race");
        let root = t.path().join("state");
        let keys: Vec<MacKey> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| s.spawn(|| MacKey::load_or_create(&root).unwrap()))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(keys.windows(2).all(|w| w[0] == w[1]));
    }

    #[test]
    fn a_damaged_key_is_refused() {
        let t = TestDir::new("mac-bad");
        let root = t.path().join("state");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join(KEY_FILE), [7u8; KEY_LEN + 1]).unwrap();
        assert!(matches!(
            MacKey::load_or_create(&root),
            Err(LedgerError::BadKey { .. })
        ));
    }

    #[test]
    fn sidecars_bind_scope_content_and_key() {
        let t = TestDir::new("mac-sidecar");
        let key = MacKey::from_bytes([1; KEY_LEN]);
        let other = MacKey::from_bytes([2; KEY_LEN]);
        let p = t.path().join("coverage.json");
        write_with_mac(&key, "repo/runs/a/coverage.json", &p, b"{}").unwrap();
        assert_eq!(
            read_verified(&key, "repo/runs/a/coverage.json", &p, 100).unwrap(),
            Some(b"{}".to_vec())
        );
        // Wrong scope (a file copied elsewhere) and wrong key both fail, and drop the file.
        assert!(matches!(
            read_verified(&key, "repo/runs/b/coverage.json", &p, 100),
            Err(LedgerError::MacMismatch { .. })
        ));
        assert!(!p.exists() && !sidecar_path(&p).exists());
        write_with_mac(&key, "s", &p, b"{}").unwrap();
        assert!(read_verified(&other, "s", &p, 100).is_err());
        // Missing file: nothing to read.
        assert_eq!(read_verified(&key, "s", &p, 100).unwrap(), None);
    }

    #[test]
    fn content_written_in_pieces_has_the_mac_of_the_whole() {
        let t = TestDir::new("mac-pieces");
        let key = MacKey::from_bytes([4; KEY_LEN]);
        let whole = t.path().join("whole.json");
        let pieces = t.path().join("pieces.json");
        for content in [Vec::new(), b"{}".to_vec(), vec![b'x'; 700_001]] {
            write_with_mac(&key, "s", &whole, &content).unwrap();
            write_with_mac_in_pieces::<(), LedgerError>(&key, "s", &pieces, |out| {
                for piece in content.chunks(100_000) {
                    out.write_all(piece).unwrap();
                }
                Ok(())
            })
            .unwrap();
            assert_eq!(fs::read(&pieces).unwrap(), content);
            assert_eq!(
                fs::read(sidecar_path(&pieces)).unwrap(),
                fs::read(sidecar_path(&whole)).unwrap()
            );
            assert_eq!(
                read_verified(&key, "s", &pieces, 1 << 20).unwrap(),
                Some(content)
            );
        }
        // Content that cannot be written leaves the file and its MAC as they were.
        let before = fs::read(sidecar_path(&whole)).unwrap();
        let failed = write_with_mac_in_pieces::<(), LedgerError>(&key, "s", &whole, |_| {
            Err(LedgerError::Invalid("planted by a test".into()))
        });
        assert!(matches!(failed, Err(LedgerError::Invalid(_))));
        assert_eq!(fs::read(sidecar_path(&whole)).unwrap(), before);
        assert!(read_verified(&key, "s", &whole, 1 << 20).unwrap().is_some());
    }

    #[test]
    fn tampering_is_detected_and_the_file_dropped() {
        let t = TestDir::new("mac-tamper");
        let key = MacKey::from_bytes([3; KEY_LEN]);
        let p = t.path().join("scan.json");
        write_with_mac(&key, "s", &p, b"{\"a\":1}").unwrap();
        fs::write(&p, b"{\"a\":2}").unwrap();
        assert!(matches!(
            read_verified(&key, "s", &p, 100),
            Err(LedgerError::MacMismatch { .. })
        ));
        assert!(!p.exists());
        // A file without its sidecar.
        fs::write(&p, b"{}").unwrap();
        assert!(matches!(
            read_verified(&key, "s", &p, 100),
            Err(LedgerError::MacMissing { .. })
        ));
        assert!(!p.exists());
        // A garbage sidecar.
        write_with_mac(&key, "s", &p, b"{}").unwrap();
        fs::write(sidecar_path(&p), b"not json").unwrap();
        assert!(matches!(
            read_verified(&key, "s", &p, 100),
            Err(LedgerError::MacMismatch { .. })
        ));
    }
}
