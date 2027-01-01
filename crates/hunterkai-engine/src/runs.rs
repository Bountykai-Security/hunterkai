//! Finished runs in the state directory.
//!
//! A run is complete once its `scan.json` is written (the scan writes it last). Every state file
//! is read through `hunterkai-ledger`, which verifies its MAC: a file that fails is never used.
//! A run is found by its scan id in any repository of the state directory, or as the latest
//! complete run of a root.

use std::fs;
use std::path::Path;
use std::time::Duration;

use hunterkai_core::ClaimType;
use hunterkai_core::ledger::CoverageLedger;
use hunterkai_core::record::Finding;
use hunterkai_ledger::{LedgerError, RepoId, RepoState, RunDir, ScanId, ScanRecord, StateStore};
use serde::de::DeserializeOwned;

use crate::evidence::{EVIDENCE_FILE, JUDGEMENTS_FILE, Judgements, RunEvidence};
use crate::scan::{ScanOutcome, tier_counts};

/// Largest `evidence.json` read.
const EVIDENCE_LIMIT: u64 = 1024 * 1024 * 1024;
/// Largest `judgements.json` read.
const JUDGEMENTS_LIMIT: u64 = 256 * 1024 * 1024;
/// How long a submission waits for the repository's ledger lock.
const LEDGER_LOCK_WAIT: Duration = Duration::from_secs(30);

/// Why a run could not be used.
#[derive(Debug)]
pub enum RunError {
    /// No complete run with this id (or of this root).
    Unknown(String),
    /// The run exists but its state could not be read or verified.
    Damaged(String),
}

/// One complete run, loaded.
pub struct LoadedRun {
    pub scan_id: String,
    pub repo: RepoState,
    pub run: RunDir,
    pub record: ScanRecord,
    /// The findings as the scan recorded them, in display-id order.
    pub scanned: Vec<Finding>,
    /// The coverage ledger as the scan recorded it.
    pub scanned_ledger: CoverageLedger,
    pub evidence: RunEvidence,
    pub judgements: Judgements,
}

impl LoadedRun {
    /// A run from a scan that just finished.
    pub fn from_outcome(o: ScanOutcome) -> LoadedRun {
        LoadedRun {
            scan_id: o.scan_id,
            repo: o.repo,
            run: o.run,
            record: o.record,
            scanned: o.findings,
            scanned_ledger: o.ledger,
            evidence: o.evidence,
            judgements: Judgements::default(),
        }
    }

    /// The findings with the tiers the engine now records (judgements applied).
    pub fn findings(&self) -> Vec<Finding> {
        let mut f = self.scanned.clone();
        self.judgements.apply(&mut f);
        f
    }

    /// The ledger, with candidates recounted when judgements changed tiers.
    pub fn ledger(&self, findings: &[Finding]) -> CoverageLedger {
        let mut l = self.scanned_ledger.clone();
        if !self.judgements.findings.is_empty() {
            l.candidates = tier_counts(
                findings
                    .iter()
                    .filter(|f| f.claim_type == ClaimType::Flow)
                    .map(|f| &f.tier),
            );
        }
        l
    }

    /// The index of a finding by display id (`HK-0001`) or occurrence id (`hk1-...`).
    pub fn find(&self, reference: &str) -> Option<usize> {
        self.scanned
            .iter()
            .position(|f| f.id == reference || f.occurrence_id == reference)
    }

    /// Engine-written notes the scan recorded for a finding.
    pub fn notes(&self, id: &str) -> &[String] {
        self.evidence.notes.get(id).map_or(&[], Vec::as_slice)
    }

    /// Record new judgements: re-read the stored ones under the repository's ledger lock, let
    /// `update` change them, and write them back atomically.
    pub fn update_judgements(
        &mut self,
        update: impl FnOnce(&mut Judgements),
    ) -> Result<(), LedgerError> {
        let _guard = self.repo.lock_ledger(LEDGER_LOCK_WAIT)?;
        let mut current = read_json::<Judgements>(&self.run, JUDGEMENTS_FILE, JUDGEMENTS_LIMIT)?
            .unwrap_or_default();
        crate::claims::upgrade_judgements(
            &self.scan_id,
            &self.scanned,
            &self.evidence,
            &mut current,
        );
        update(&mut current);
        let mut bytes = serde_json::to_vec(&current).map_err(|e| {
            LedgerError::Invalid(format!("the judgements could not be serialized: {e}"))
        })?;
        bytes.push(b'\n');
        self.run.write_file(JUDGEMENTS_FILE, &bytes)?;
        self.judgements = current;
        Ok(())
    }
}

fn read_json<T: DeserializeOwned>(
    run: &RunDir,
    name: &str,
    limit: u64,
) -> Result<Option<T>, LedgerError> {
    match run.read_file(name, limit)? {
        Some(bytes) => {
            serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|source| LedgerError::Parse {
                    path: run.dir().join(name),
                    source,
                })
        }
        None => Ok(None),
    }
}

/// True for text in the scan-id form of `docs/rpc.md` that is also a safe directory name.
pub fn valid_scan_id(s: &str) -> bool {
    ScanId::new(s).is_ok()
}

/// The run with this scan id, in any repository of the state directory.
pub fn find_run(
    store: &StateStore,
    scan_id: &str,
) -> Result<Option<(RepoState, RunDir)>, RunError> {
    let Ok(id) = ScanId::new(scan_id) else {
        return Ok(None);
    };
    let repos = store.root().join("repos");
    let entries = match fs::read_dir(&repos) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(RunError::Damaged(format!(
                "the state directory cannot be listed: {e}"
            )));
        }
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .collect();
    names.sort();
    for name in names {
        let Some(repo_id) = RepoId::parse(&name) else {
            continue;
        };
        if !fs::symlink_metadata(repos.join(&name).join("runs").join(id.as_str()))
            .is_ok_and(|m| m.is_dir())
        {
            continue;
        }
        let repo = store
            .repository_by_id(repo_id)
            .map_err(|e| RunError::Damaged(e.to_string()))?;
        if let Some(run) = repo.run(&id) {
            return Ok(Some((repo, run)));
        }
    }
    Ok(None)
}

/// The latest complete run of the tree rooted at `root`.
pub fn latest_run(
    store: &StateStore,
    root: &Path,
) -> Result<Option<(RepoState, RunDir)>, RunError> {
    let Ok(canonical) = fs::canonicalize(root) else {
        return Ok(None);
    };
    let repo_id = RepoId::of_canonical(&canonical);
    if !fs::symlink_metadata(store.root().join("repos").join(repo_id.as_str()))
        .is_ok_and(|m| m.is_dir())
    {
        return Ok(None);
    }
    let repo = store
        .repository_by_id(repo_id)
        .map_err(|e| RunError::Damaged(e.to_string()))?;
    let runs = repo.runs().map_err(|e| RunError::Damaged(e.to_string()))?;
    for id in runs.iter().rev() {
        if let Some(run) = repo.run(id)
            && matches!(run.read_scan(), Ok(Some(_)))
        {
            return Ok(Some((repo, run)));
        }
    }
    Ok(None)
}

/// Load a complete run.
pub fn load(repo: RepoState, run: RunDir) -> Result<LoadedRun, RunError> {
    let damaged = |what: &str, e: LedgerError| RunError::Damaged(format!("{what}: {e}"));
    let scan_id = run.scan_id().as_str().to_string();
    let record = run
        .read_scan()
        .map_err(|e| damaged("scan.json", e))?
        .ok_or_else(|| RunError::Unknown(format!("the scan {scan_id} did not complete")))?;
    let scanned = run
        .read_findings()
        .map_err(|e| damaged("findings.jsonl", e))?
        .ok_or_else(|| RunError::Damaged("the run has no findings file".into()))?;
    let scanned_ledger = run
        .read_coverage()
        .map_err(|e| damaged("coverage.json", e))?
        .ok_or_else(|| RunError::Damaged("the run has no coverage ledger".into()))?;
    let evidence = read_json::<RunEvidence>(&run, EVIDENCE_FILE, EVIDENCE_LIMIT)
        .map_err(|e| damaged("evidence.json", e))?
        .ok_or_else(|| RunError::Damaged("the run has no evidence file".into()))?;
    let mut judgements = read_json::<Judgements>(&run, JUDGEMENTS_FILE, JUDGEMENTS_LIMIT)
        .map_err(|e| damaged("judgements.json", e))?
        .unwrap_or_default();
    // Tiers recorded under older outcome rules are derived again from the recorded atoms.
    crate::claims::upgrade_judgements(&scan_id, &scanned, &evidence, &mut judgements);
    Ok(LoadedRun {
        scan_id,
        repo,
        run,
        record,
        scanned,
        scanned_ledger,
        evidence,
        judgements,
    })
}
