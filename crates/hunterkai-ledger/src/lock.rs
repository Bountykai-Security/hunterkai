//! Lock files: the per-repository scan lock and the ledger lock.
//!
//! A lock is a file `<name>.lock` held with the operating system's exclusive advisory lock
//! (`flock` on Unix, `LockFileEx` on Windows), plus an owner record `<name>.lock.owner` with the
//! holder's process id, host, purpose and start time.
//!
//! Who holds a lock is decided by the operating system, never by reading the owner record: the
//! OS releases the lock when its holder exits, even after `kill -9`. A lock whose holder died is
//! therefore **stale**: its owner record is still there, but the OS lock is free. The next
//! process takes the OS lock (atomically, so two processes can never both break a stale lock),
//! reports the dead holder ([`LockGuard::broke_stale`]) and writes its own owner record. The lock
//! file itself is never deleted, so no process can lock a file that another is about to remove.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{LedgerError, io};
use crate::filesystem;

/// Suffix of the owner record next to a lock file.
pub const OWNER_SUFFIX: &str = ".owner";

/// The holder of a lock, as recorded in its owner file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockOwner {
    pub pid: u32,
    pub host: String,
    /// What the lock protects (`scan`, `ledger`).
    pub purpose: String,
    /// RFC 3339 UTC time the lock was taken.
    pub acquired_at: String,
    /// Random token telling this holder apart from an earlier one with the same pid.
    #[serde(default)]
    pub nonce: String,
}

/// This machine's host name (diagnostics only; locking never depends on it).
pub fn host_name() -> String {
    let name = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_default();
    let name: String = name.chars().filter(|c| !c.is_control()).take(255).collect();
    if name.is_empty() {
        "unknown-host".to_string()
    } else {
        name
    }
}

fn owner_path(lock: &Path) -> PathBuf {
    let mut s = lock.as_os_str().to_os_string();
    s.push(OWNER_SUFFIX);
    PathBuf::from(s)
}

/// The recorded owner of the lock at `lock`, if any. Diagnostics only: a recorded owner may be
/// dead (a stale lock).
pub fn read_owner(lock: &Path) -> Option<LockOwner> {
    let bytes = filesystem::read_bounded(&owner_path(lock), 4096).ok()??;
    serde_json::from_slice(&bytes).ok()
}

/// A held lock. Dropping it removes the owner record and releases the OS lock.
#[derive(Debug)]
pub struct LockGuard {
    file: File,
    path: PathBuf,
    me: LockOwner,
    stale: Option<LockOwner>,
}

impl LockGuard {
    /// Take the lock at `path` now, or fail with [`LedgerError::Busy`] naming the holder.
    pub fn try_acquire(path: &Path, purpose: &str) -> Result<LockGuard, LedgerError> {
        if let Some(dir) = path.parent() {
            filesystem::create_private_dir_all(dir)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(io("open lock file", path))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(LedgerError::Busy {
                    lock: purpose.to_string(),
                    owner: read_owner(path).map(Box::new),
                });
            }
            Err(TryLockError::Error(e)) => return Err(io("lock", path)(e)),
        }
        // We hold the OS lock. An owner record left behind belongs to a holder that died.
        let stale = read_owner(path);
        let me = LockOwner {
            pid: std::process::id(),
            host: host_name(),
            purpose: purpose.to_string(),
            acquired_at: crate::time::now_rfc3339(),
            nonce: filesystem::random_hex(8)?,
        };
        let record = serde_json::to_vec(&me).map_err(|source| LedgerError::Parse {
            path: owner_path(path),
            source,
        })?;
        filesystem::write_atomic(&owner_path(path), &record, true)?;
        Ok(LockGuard {
            file,
            path: path.to_path_buf(),
            me,
            stale,
        })
    }

    /// Take the lock at `path`, waiting up to `timeout` for another holder to release it.
    pub fn acquire(
        path: &Path,
        purpose: &str,
        timeout: Duration,
    ) -> Result<LockGuard, LedgerError> {
        let start = Instant::now();
        let mut delay = Duration::from_millis(2);
        loop {
            match LockGuard::try_acquire(path, purpose) {
                Err(LedgerError::Busy { owner, .. }) => {
                    let waited = start.elapsed();
                    if waited >= timeout {
                        return Err(LedgerError::LockTimeout {
                            lock: purpose.to_string(),
                            waited_ms: u64::try_from(waited.as_millis()).unwrap_or(u64::MAX),
                            owner,
                        });
                    }
                    std::thread::sleep(delay.min(timeout - waited));
                    delay = (delay * 2).min(Duration::from_millis(100));
                }
                other => return other,
            }
        }
    }

    /// This holder's record.
    pub fn owner(&self) -> &LockOwner {
        &self.me
    }

    /// The record of a holder that died without releasing the lock, if this acquisition broke
    /// such a stale lock.
    pub fn broke_stale(&self) -> Option<&LockOwner> {
        self.stale.as_ref()
    }

    /// Release the lock now (dropping the guard does the same).
    pub fn release(self) {
        drop(self);
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        // Remove the owner record while still holding the OS lock, and only if it is ours.
        if read_owner(&self.path).is_some_and(|o| o.nonce == self.me.nonce) {
            let _ = filesystem::remove_if_exists(&owner_path(&self.path));
        }
        let _ = self.file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    #[test]
    fn a_held_lock_is_busy_and_names_its_holder() {
        let t = TestDir::new("lock-busy");
        let p = t.path().join("scan.lock");
        let a = LockGuard::try_acquire(&p, "scan").unwrap();
        assert!(a.broke_stale().is_none());
        assert_eq!(a.owner().pid, std::process::id());
        match LockGuard::try_acquire(&p, "scan") {
            Err(LedgerError::Busy { lock, owner }) => {
                assert_eq!(lock, "scan");
                let owner = owner.unwrap();
                assert_eq!(owner.pid, std::process::id());
                assert_eq!(owner.nonce, a.owner().nonce);
            }
            other => panic!("expected Busy, got {other:?}"),
        }
        a.release();
        assert!(read_owner(&p).is_none(), "release removes the owner record");
        let b = LockGuard::try_acquire(&p, "scan").unwrap();
        assert!(b.broke_stale().is_none(), "a released lock is not stale");
    }

    #[test]
    fn a_stale_lock_is_broken_and_reported() {
        let t = TestDir::new("lock-stale");
        let p = t.path().join("ledger.lock");
        std::fs::write(&p, b"").unwrap();
        // A holder that died without cleaning up: its record stays, its OS lock is gone.
        let dead = LockOwner {
            pid: 4_000_000,
            host: "elsewhere".into(),
            purpose: "ledger".into(),
            acquired_at: "2026-01-01T00:00:00Z".into(),
            nonce: "dead".into(),
        };
        std::fs::write(owner_path(&p), serde_json::to_vec(&dead).unwrap()).unwrap();
        let g = LockGuard::try_acquire(&p, "ledger").unwrap();
        assert_eq!(g.broke_stale(), Some(&dead));
        assert_eq!(read_owner(&p).unwrap().nonce, g.owner().nonce);
        // A garbage owner record does not block either.
        drop(g);
        std::fs::write(owner_path(&p), b"\xff garbage").unwrap();
        let g = LockGuard::try_acquire(&p, "ledger").unwrap();
        assert!(g.broke_stale().is_none());
    }

    #[test]
    fn waiting_acquires_after_release_or_times_out() {
        let t = TestDir::new("lock-wait");
        let p = t.path().join("ledger.lock");
        let held = LockGuard::try_acquire(&p, "ledger").unwrap();
        match LockGuard::acquire(&p, "ledger", Duration::from_millis(50)) {
            Err(LedgerError::LockTimeout { owner, .. }) => assert!(owner.is_some()),
            other => panic!("expected a timeout, got {other:?}"),
        }
        let p2 = p.clone();
        let waiter = std::thread::spawn(move || {
            LockGuard::acquire(&p2, "ledger", Duration::from_secs(30)).map(|g| g.owner().clone())
        });
        std::thread::sleep(Duration::from_millis(100));
        drop(held);
        let owner = waiter.join().unwrap().unwrap();
        assert_eq!(owner.pid, std::process::id());
    }

    #[test]
    fn host_names_are_printable() {
        let h = host_name();
        assert!(!h.is_empty());
        assert!(!h.chars().any(char::is_control));
    }
}
