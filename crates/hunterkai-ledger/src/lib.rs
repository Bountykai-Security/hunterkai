//! Run state outside the scanned tree, the coverage-ledger builder and the disposition log.
//!
//! * [`StateStore`] opens the per-user state directory ([`paths`] has the per-platform
//!   locations), keyed by repository id, with `runs/<scan id>/` holding the findings, coverage
//!   ledger, scan record and reports of the last [`RUNS_KEPT`] runs.
//! * Every state file carries a MAC under a per-user key ([`MacKey`]) and is verified on read; a
//!   file that fails is dropped with an error, never trusted.
//! * [`version`] holds the schema version of the state directory, a small version file that is
//!   read when the directory is opened: a newer version is refused, a missing one means
//!   version 1.
//! * [`LockGuard`] implements the per-repository scan lock and the ledger lock (lock files with
//!   process id and host; a stale lock is broken safely).
//! * [`DispositionLog`] is the append-only, hash-chained disposition log.
//! * [`in_tree`] reads and writes `.hunterkai/dismissals/` and `.hunterkai/baseline.json`, and
//!   turns them into ledger rows when the repository is not trusted.
//! * [`LedgerBuilder`] assembles the [`hunterkai_core::ledger::CoverageLedger`] from the stages of
//!   a scan and checks its conservation.
//!
//! The engine is the only writer of everything here. Nothing in this crate runs code from the
//! scanned repository or opens a network connection.

pub mod builder;
pub mod disposition;
pub mod error;
pub mod in_tree;
pub mod lock;
pub mod mac;
pub mod paths;
pub mod store;
pub mod time;
pub mod version;

mod filesystem;

pub use builder::LedgerBuilder;
pub use disposition::{
    DispositionEntry, DispositionInput, DispositionLog, DispositionSource, LogStatus,
};
pub use error::LedgerError;
pub use in_tree::{Baseline, BaselineEntry, Dismissal, InTreeConfig, load_in_tree_config};
pub use lock::{LockGuard, LockOwner};
pub use mac::MacKey;
pub use paths::{RepoId, ScanId, default_state_root};
pub use store::{RUNS_KEPT, RepoState, ReportKind, RunDir, ScanRecord, StateStore};
pub use version::STATE_VERSION;

/// A temporary directory for unit tests, removed on drop.
#[cfg(test)]
pub(crate) mod testdir {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    pub(crate) struct TestDir(PathBuf);

    impl TestDir {
        pub(crate) fn new(tag: &str) -> TestDir {
            static N: AtomicU64 = AtomicU64::new(0);
            let n = N.fetch_add(1, Ordering::SeqCst);
            let suffix = crate::filesystem::random_hex(4).unwrap();
            let p = std::env::temp_dir().join(format!(
                "hunterkai-ledger-{tag}-{}-{n}-{suffix}",
                std::process::id()
            ));
            std::fs::create_dir_all(&p).unwrap();
            TestDir(p)
        }

        pub(crate) fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
