//! Errors of the state directory, the locks, the disposition log and the ledger builder.
//!
//! Paths in messages are printed with `{:?}`, which escapes control and bidirectional
//! characters, so a hostile file name cannot rewrite the terminal through an error message.

use std::path::PathBuf;

use hunterkai_core::ledger::ConservationError;

use crate::lock::LockOwner;

/// Everything that can go wrong in this crate.
#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    /// A file-system operation failed.
    #[error("could not {op} {path:?}: {source}")]
    Io {
        op: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// No state directory could be found (no override, no home directory).
    #[error(
        "no state directory: set {} to an absolute path, or make a home directory available",
        crate::paths::STATE_DIR_ENV
    )]
    NoStateDir,
    /// The state directory lies inside the tree being scanned, where the scanned repository could
    /// write it.
    #[error("the state directory {state:?} lies inside the scanned tree {root:?}")]
    StateInsideTree { state: PathBuf, root: PathBuf },
    /// A scan id or state file name that is not a safe single path component.
    #[error(
        "invalid name {0:?}: use 1 to 128 of A-Z a-z 0-9 . _ -, starting and ending with a letter or digit"
    )]
    InvalidName(String),
    /// An occurrence id that is not `hk1-` followed by 24 lowercase hex digits.
    #[error("invalid occurrence id {0:?}")]
    InvalidOccurrenceId(String),
    /// A value that breaks a documented limit or rule.
    #[error("{0}")]
    Invalid(String),
    /// A file larger than its read limit.
    #[error("{path:?} is larger than {limit} bytes")]
    TooLarge { path: PathBuf, limit: u64 },
    /// The per-user MAC key cannot be used.
    #[error("the MAC key {path:?} is unusable: {reason}")]
    BadKey { path: PathBuf, reason: String },
    /// A state file without its MAC sidecar. The file was dropped.
    #[error("{path:?} has no MAC record; it was dropped and is not trusted")]
    MacMissing { path: PathBuf },
    /// A state file whose MAC does not verify. The file was dropped.
    #[error("{path:?} failed its MAC check; it was dropped and is not trusted")]
    MacMismatch { path: PathBuf },
    /// The disposition log failed verification. It is kept for inspection but not used.
    #[error("the disposition log {path:?} failed verification: {detail}")]
    Tampered { path: PathBuf, detail: String },
    /// The state directory has a newer layout than this HunterKai reads.
    #[error(
        "the state directory {path:?} was written by a newer HunterKai (state version {found}; \
         this one reads up to state version {supported}): upgrade HunterKai, or set {} to \
         another directory",
        crate::paths::STATE_DIR_ENV
    )]
    StateVersionNewer {
        path: PathBuf,
        found: u64,
        supported: u32,
    },
    /// The state directory's version file is not a version.
    #[error(
        "the version file {path:?} of the state directory is unusable: {reason}; remove it only \
         if you know the state directory was written by this version of HunterKai"
    )]
    StateVersionUnusable { path: PathBuf, reason: String },
    /// A verified state file that does not parse (a bug, or a file from another version).
    #[error("could not parse {path:?}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    /// Another process holds the lock.
    #[error("the {lock} lock is held{}", owner_text(owner.as_deref()))]
    Busy {
        lock: String,
        owner: Option<Box<LockOwner>>,
    },
    /// The lock stayed busy for the whole wait.
    #[error("waited {waited_ms} ms for the {lock} lock{}", owner_text(owner.as_deref()))]
    LockTimeout {
        lock: String,
        waited_ms: u64,
        owner: Option<Box<LockOwner>>,
    },
    /// The operating system's random number generator failed.
    #[error("the operating system's random number generator failed: {0}")]
    Random(String),
    /// The assembled coverage ledger does not add up.
    #[error(transparent)]
    Conservation(#[from] ConservationError),
    /// The ledger builder was fed inconsistent stage results (an engine bug).
    #[error("ledger builder: {0}")]
    Builder(String),
}

fn owner_text(owner: Option<&LockOwner>) -> String {
    match owner {
        Some(o) => format!(
            " by process {} on host {:?} (purpose {:?}, since {})",
            o.pid, o.host, o.purpose, o.acquired_at
        ),
        None => " by another process".to_string(),
    }
}

/// Map an I/O error to [`LedgerError::Io`].
pub(crate) fn io(
    op: &'static str,
    path: &std::path::Path,
) -> impl FnOnce(std::io::Error) -> LedgerError {
    let path = path.to_path_buf();
    move |source| LedgerError::Io { op, path, source }
}
