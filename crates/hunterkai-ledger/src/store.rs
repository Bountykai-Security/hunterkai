//! The state directory: one per user, outside every scanned tree.
//!
//! ```text
//! <state root>/
//!   state-version                        schema version of this layout ([`crate::version`])
//!   mac.key                              per-user MAC key
//!   repos/<repository id>/
//!     scan.lock, scan.lock.owner         one scan at a time per repository
//!     ledger.lock, ledger.lock.owner     one disposition-log writer at a time
//!     ledger/dispositions.jsonl(.mac)    append-only, hash-chained disposition log
//!     runs/<scan id>/                    the last RUNS_KEPT runs
//!       findings.jsonl(.mac)             one finding record per line
//!       coverage.json(.mac)              the coverage ledger
//!       scan.json(.mac)                  what the scan was (ScanRecord)
//!       report.{sarif,json,md,txt}(.mac) rendered reports
//! ```
//!
//! Every file is written atomically with a MAC sidecar and verified on read; a file that fails is
//! dropped with an error and never trusted.

use std::cmp::Ordering;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use hunterkai_core::Derivation;
use hunterkai_core::config::Mode;
use hunterkai_core::ledger::{CoverageLedger, UniverseKind};
use hunterkai_core::record::Finding;
use serde::{Deserialize, Serialize};

use crate::disposition::DispositionLog;
use crate::error::{LedgerError, io};
use crate::lock::LockGuard;
use crate::mac::{self, MacKey};
use crate::paths::{self, RepoId, ScanId};

/// Runs kept per repository; older ones are removed when a new run starts.
pub const RUNS_KEPT: usize = 20;

pub const FINDINGS_FILE: &str = "findings.jsonl";
pub const COVERAGE_FILE: &str = "coverage.json";
pub const SCAN_FILE: &str = "scan.json";

/// What `scan.json` says the local ledger covers.
pub const LEDGER_SCOPE: &str = "this clone";

const FINDINGS_LIMIT: u64 = 512 * 1024 * 1024;
const COVERAGE_LIMIT: u64 = 256 * 1024 * 1024;
const SCAN_LIMIT: u64 = 1024 * 1024;
const REPORT_LIMIT: u64 = 256 * 1024 * 1024;

/// A rendered report kept with its run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReportKind {
    Sarif,
    Json,
    Markdown,
    Text,
}

impl ReportKind {
    pub fn file_name(self) -> &'static str {
        match self {
            ReportKind::Sarif => "report.sarif",
            ReportKind::Json => "report.json",
            ReportKind::Markdown => "report.md",
            ReportKind::Text => "report.txt",
        }
    }
}

/// `scan.json`: what one scan was. It holds no absolute path, only the repository id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanRecord {
    pub schema: String,
    pub scan_id: String,
    pub engine_version: String,
    pub spec_hash: String,
    /// Always `interactive` in this version.
    pub configuration: String,
    pub mode: Mode,
    /// Whether the user marked the repository trusted (in-tree configuration honoured).
    pub trusted: bool,
    pub universe: UniverseKind,
    /// The commit scanned, when the universe came from Git.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    pub started_at: String,
    pub finished_at: String,
    pub wall_ms: u64,
    /// Always [`LEDGER_SCOPE`]: a local ledger covers one clone.
    pub ledger_scope: String,
    /// How the results were derived: `cold` for every scan today.
    #[serde(default)]
    pub derivation: Derivation,
    /// The scheme of the run's occurrence ids ([`hunterkai_core::occurrence::OCCURRENCE_SCHEME`]);
    /// a record that names none was written with
    /// [`hunterkai_core::occurrence::UNNAMED_OCCURRENCE_SCHEME`] ids.
    #[serde(default = "unnamed_occurrence_scheme")]
    pub occurrence_scheme: String,
}

/// The occurrence-id scheme of a record that names none.
fn unnamed_occurrence_scheme() -> String {
    hunterkai_core::occurrence::UNNAMED_OCCURRENCE_SCHEME.to_string()
}

impl ScanRecord {
    /// A record for `scan_id` with this engine's defaults.
    pub fn new(scan_id: &ScanId) -> ScanRecord {
        ScanRecord {
            schema: hunterkai_core::SCHEMA_VERSION.to_string(),
            scan_id: scan_id.as_str().to_string(),
            engine_version: hunterkai_core::ENGINE_VERSION.to_string(),
            spec_hash: String::new(),
            configuration: "interactive".to_string(),
            mode: Mode::Offline,
            trusted: false,
            universe: UniverseKind::Filesystem,
            commit: None,
            started_at: String::new(),
            finished_at: String::new(),
            wall_ms: 0,
            ledger_scope: LEDGER_SCOPE.to_string(),
            derivation: Derivation::Cold,
            occurrence_scheme: hunterkai_core::occurrence::OCCURRENCE_SCHEME.to_string(),
        }
    }
}

/// The state directory of this user.
#[derive(Clone, Debug)]
pub struct StateStore {
    root: PathBuf,
    key: MacKey,
}

impl StateStore {
    /// Open (creating if needed) the state directory at `root`: check its schema version
    /// ([`crate::version::check`]: a newer version is refused, a missing one means version 1),
    /// then load its MAC key.
    pub fn open(root: impl Into<PathBuf>) -> Result<StateStore, LedgerError> {
        let root = root.into();
        crate::filesystem::create_private_dir_all(&root)?;
        crate::version::check(&root)?;
        let key = MacKey::load_or_create(&root)?;
        Ok(StateStore { root, key })
    }

    /// Open the default state directory ([`paths::default_state_root`]).
    pub fn open_default() -> Result<StateStore, LedgerError> {
        StateStore::open(paths::default_state_root().ok_or(LedgerError::NoStateDir)?)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The state of the repository whose tree is rooted at `scan_root`. Fails when the state
    /// directory lies inside that tree.
    pub fn repository(&self, scan_root: &Path) -> Result<RepoState, LedgerError> {
        paths::ensure_outside(&self.root, scan_root)?;
        self.repository_by_id(RepoId::for_root(scan_root)?)
    }

    /// The state of a repository by id.
    pub fn repository_by_id(&self, id: RepoId) -> Result<RepoState, LedgerError> {
        let dir = self.root.join("repos").join(id.as_str());
        crate::filesystem::create_private_dir_all(&dir)?;
        Ok(RepoState {
            dir,
            id,
            key: self.key.clone(),
        })
    }
}

/// The state of one repository.
#[derive(Clone, Debug)]
pub struct RepoState {
    dir: PathBuf,
    id: RepoId,
    key: MacKey,
}

impl RepoState {
    pub fn id(&self) -> &RepoId {
        &self.id
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Take this repository's scan lock now; [`LedgerError::Busy`] when another scan runs.
    pub fn lock_scan(&self) -> Result<LockGuard, LedgerError> {
        LockGuard::try_acquire(&self.dir.join("scan.lock"), "scan")
    }

    /// Take this repository's ledger lock, waiting up to `timeout`.
    ///
    /// [`DispositionLog`] methods take this lock themselves for each call; do not hold the guard
    /// while calling them, or they wait for it until their timeout. The lock is not re-entrant.
    pub fn lock_ledger(&self, timeout: Duration) -> Result<LockGuard, LedgerError> {
        LockGuard::acquire(&self.dir.join("ledger.lock"), "ledger", timeout)
    }

    /// The disposition log.
    pub fn dispositions(&self) -> DispositionLog {
        DispositionLog::new(
            self.dir.join("ledger").join(crate::disposition::LOG_FILE),
            self.dir.join("ledger.lock"),
            format!("{}/ledger/{}", self.id, crate::disposition::LOG_FILE),
            self.key.clone(),
        )
    }

    fn runs_dir(&self) -> PathBuf {
        self.dir.join("runs")
    }

    /// Create the directory of a new run, then remove the oldest runs beyond [`RUNS_KEPT`].
    /// Hold the scan lock while doing this.
    pub fn create_run(&self, scan_id: &ScanId) -> Result<RunDir, LedgerError> {
        let runs = self.runs_dir();
        crate::filesystem::create_private_dir_all(&runs)?;
        let dir = runs.join(scan_id.as_str());
        fs::create_dir(&dir).map_err(io("create run directory", &dir))?;
        self.prune_runs(RUNS_KEPT, Some(scan_id))?;
        Ok(self.run_dir(scan_id))
    }

    /// An existing run, or `None`.
    pub fn run(&self, scan_id: &ScanId) -> Option<RunDir> {
        let dir = self.runs_dir().join(scan_id.as_str());
        fs::symlink_metadata(&dir)
            .is_ok_and(|m| m.is_dir())
            .then(|| self.run_dir(scan_id))
    }

    fn run_dir(&self, scan_id: &ScanId) -> RunDir {
        RunDir {
            dir: self.runs_dir().join(scan_id.as_str()),
            scope: format!("{}/runs/{}", self.id, scan_id),
            scan_id: scan_id.clone(),
            key: self.key.clone(),
        }
    }

    /// Run ids, oldest first (by creation time, then by id).
    pub fn runs(&self) -> Result<Vec<ScanId>, LedgerError> {
        let runs = self.runs_dir();
        let entries = match fs::read_dir(&runs) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io("list", &runs)(e)),
        };
        let mut found: Vec<(SystemTime, ScanId)> = Vec::new();
        for entry in entries {
            let entry = entry.map_err(io("list", &runs))?;
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
            let Some(id) = entry.file_name().to_str().and_then(|n| ScanId::new(n).ok()) else {
                continue;
            };
            let when = meta
                .created()
                .or_else(|_| meta.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            found.push((when, id));
        }
        found.sort_by(|a, b| match a.0.cmp(&b.0) {
            Ordering::Equal => a.1.cmp(&b.1),
            o => o,
        });
        Ok(found.into_iter().map(|(_, id)| id).collect())
    }

    /// Remove the oldest runs so that at most `keep` remain, never removing `current`. Returns
    /// the removed ids.
    pub fn prune_runs(
        &self,
        keep: usize,
        current: Option<&ScanId>,
    ) -> Result<Vec<ScanId>, LedgerError> {
        let runs = self.runs()?;
        let excess = runs.len().saturating_sub(keep);
        let mut removed = Vec::new();
        for id in runs.into_iter() {
            if removed.len() >= excess {
                break;
            }
            if Some(&id) == current {
                continue;
            }
            let dir = self.runs_dir().join(id.as_str());
            fs::remove_dir_all(&dir).map_err(io("remove run directory", &dir))?;
            removed.push(id);
        }
        Ok(removed)
    }
}

/// The directory of one run.
#[derive(Clone, Debug)]
pub struct RunDir {
    dir: PathBuf,
    scope: String,
    scan_id: ScanId,
    key: MacKey,
}

impl RunDir {
    pub fn scan_id(&self) -> &ScanId {
        &self.scan_id
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn write(&self, name: &str, content: &[u8]) -> Result<(), LedgerError> {
        paths::check_name(name)?;
        mac::write_with_mac(
            &self.key,
            &format!("{}/{name}", self.scope),
            &self.dir.join(name),
            content,
        )
    }

    fn read(&self, name: &str, limit: u64) -> Result<Option<Vec<u8>>, LedgerError> {
        paths::check_name(name)?;
        mac::read_verified(
            &self.key,
            &format!("{}/{name}", self.scope),
            &self.dir.join(name),
            limit,
        )
    }

    fn parse<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
        bytes: &[u8],
    ) -> Result<T, LedgerError> {
        serde_json::from_slice(bytes).map_err(|source| LedgerError::Parse {
            path: self.dir.join(name),
            source,
        })
    }

    /// Why `name` could not be written as JSON: the disk's reason, or the value's.
    fn not_written(&self, name: &str, source: serde_json::Error) -> LedgerError {
        let path = self.dir.join(name);
        if source.is_io() {
            io("write", &path)(source.into())
        } else {
            LedgerError::Parse { path, source }
        }
    }

    fn to_json<T: Serialize>(&self, name: &str, value: &T) -> Result<Vec<u8>, LedgerError> {
        let mut v = serde_json::to_vec_pretty(value).map_err(|source| LedgerError::Parse {
            path: self.dir.join(name),
            source,
        })?;
        v.push(b'\n');
        Ok(v)
    }

    /// Write `findings.jsonl`, one record per line.
    pub fn write_findings(&self, findings: &[Finding]) -> Result<(), LedgerError> {
        self.write_file_in_pieces(FINDINGS_FILE, |out| {
            let mut line = Vec::new();
            for f in findings {
                line.clear();
                serde_json::to_writer(&mut line, f)
                    .map_err(|e| self.not_written(FINDINGS_FILE, e))?;
                line.push(b'\n');
                out.write_all(&line)
                    .map_err(io("write", &self.dir.join(FINDINGS_FILE)))?;
            }
            Ok(())
        })
    }

    /// Read and verify `findings.jsonl`. `Ok(None)` when the run has none.
    pub fn read_findings(&self) -> Result<Option<Vec<Finding>>, LedgerError> {
        let Some(bytes) = self.read(FINDINGS_FILE, FINDINGS_LIMIT)? else {
            return Ok(None);
        };
        let mut out = Vec::new();
        for line in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            out.push(self.parse(FINDINGS_FILE, line)?);
        }
        Ok(Some(out))
    }

    /// Write `coverage.json`.
    pub fn write_coverage(&self, ledger: &CoverageLedger) -> Result<(), LedgerError> {
        self.write_file_in_pieces(COVERAGE_FILE, |out| {
            serde_json::to_writer_pretty(&mut *out, ledger)
                .map_err(|e| self.not_written(COVERAGE_FILE, e))?;
            out.write_all(b"\n")
                .map_err(io("write", &self.dir.join(COVERAGE_FILE)))
        })
    }

    /// Read and verify `coverage.json`.
    pub fn read_coverage(&self) -> Result<Option<CoverageLedger>, LedgerError> {
        self.read(COVERAGE_FILE, COVERAGE_LIMIT)?
            .map(|b| self.parse(COVERAGE_FILE, &b))
            .transpose()
    }

    /// Write `scan.json`.
    pub fn write_scan(&self, scan: &ScanRecord) -> Result<(), LedgerError> {
        let json = self.to_json(SCAN_FILE, scan)?;
        self.write(SCAN_FILE, &json)
    }

    /// Read and verify `scan.json`.
    pub fn read_scan(&self) -> Result<Option<ScanRecord>, LedgerError> {
        self.read(SCAN_FILE, SCAN_LIMIT)?
            .map(|b| self.parse(SCAN_FILE, &b))
            .transpose()
    }

    /// Write another state file of this run, atomically and with its MAC: for example the
    /// engine's evidence for slices, or the claim atoms judges submitted. `name` must be a safe
    /// single path component ([`paths::check_name`]) other than the names above.
    pub fn write_file(&self, name: &str, content: &[u8]) -> Result<(), LedgerError> {
        self.write(name, content)
    }

    /// [`RunDir::write_file`] for content that `fill` writes piece by piece, so that it is never
    /// whole in memory. The file replaces an earlier one only when all of it was written.
    pub fn write_file_in_pieces<T, E: From<LedgerError>>(
        &self,
        name: &str,
        fill: impl FnOnce(&mut dyn Write) -> Result<T, E>,
    ) -> Result<T, E> {
        paths::check_name(name)?;
        mac::write_with_mac_in_pieces(
            &self.key,
            &format!("{}/{name}", self.scope),
            &self.dir.join(name),
            fill,
        )
    }

    /// Write another state file of this run as one line of JSON, piece by piece.
    pub fn write_json<T: Serialize>(&self, name: &str, value: &T) -> Result<(), LedgerError> {
        self.write_file_in_pieces(name, |out| {
            serde_json::to_writer(&mut *out, value).map_err(|e| self.not_written(name, e))?;
            out.write_all(b"\n")
                .map_err(io("write", &self.dir.join(name)))
        })
    }

    /// Read and verify a state file written with [`RunDir::write_file`], refusing more than
    /// `limit` bytes. `Ok(None)` when the run has no such file; a file whose MAC fails is dropped
    /// with an error, as for every state file.
    pub fn read_file(&self, name: &str, limit: u64) -> Result<Option<Vec<u8>>, LedgerError> {
        self.read(name, limit)
    }

    /// Keep a rendered report with the run.
    pub fn write_report(&self, kind: ReportKind, content: &[u8]) -> Result<(), LedgerError> {
        self.write(kind.file_name(), content)
    }

    /// [`RunDir::write_report`] for a report that `fill` writes piece by piece.
    pub fn write_report_in_pieces<T, E: From<LedgerError>>(
        &self,
        kind: ReportKind,
        fill: impl FnOnce(&mut dyn Write) -> Result<T, E>,
    ) -> Result<T, E> {
        self.write_file_in_pieces(kind.file_name(), fill)
    }

    /// Read and verify a kept report.
    pub fn read_report(&self, kind: ReportKind) -> Result<Option<Vec<u8>>, LedgerError> {
        self.read(kind.file_name(), REPORT_LIMIT)
    }
}
