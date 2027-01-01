//! Review records: a person's dismissals (`.hunterkai/dismissals/<occurrence id>.json`) and the
//! baseline (`.hunterkai/baseline.json`), written, removed and listed by the engine alone.
//!
//! The records live in the repository, so a team shares them through version control, and a scan
//! honours them only in a trusted repository ([`crate::trust`]). Each holds while the finding's
//! cone signature is unchanged: a change to the witness, its guards or its sanitizers reopens
//! the finding, and the listings here say so (`lapsed`). Each also records the finding's scope:
//! a record written for a finding in test scope lapses once the finding is in production scope
//! ([`in_tree::record_covers`]).
//!
//! * **Dismiss** ([`dismiss`]) writes one file for one finding of a completed scan of the root:
//!   the occurrence id, the cone signature, the guards and sanitizers the person saw, the reason,
//!   who and when, the engine version and how the person confirmed it. The client must state the
//!   confirmation (`terminal` or `ci-yes`); this engine never asks, and the MCP server never calls
//!   it. Each dismissal and removal is also appended to the repository's disposition log in the
//!   state directory (outside the tree), which records who did what and is hash-chained.
//! * **Baseline** ([`write_baseline`]) writes every open or already baselined finding of a scan,
//!   by occurrence id with its rule id and cone signature: no code, no snippet, no secret. An
//!   entry already in the baseline with the same cone signature keeps when and by whom it was
//!   added. A scan in which a stage failed is refused: its findings are not complete, so the new
//!   baseline would drop accepted findings.
//! * **Listings** ([`list_dismissals`], [`show_baseline`]) compare the records with the latest
//!   (or a given) scan of the root: `active` (the finding is there with the same cone
//!   signature), `lapsed` (it is there, but its evidence changed, or the record was written in
//!   test scope and the finding is in production scope now, so it is open again),
//!   `no-finding` (the scan does not report it) or `not-checked` (no scan of the root yet). They
//!   also say when a stage of that scan failed (`failures`): `no-finding` then does not mean that
//!   the finding is gone.
//!
//! Every input is checked before anything touches the file system: finding references must be a
//! display id (`HK-0001`) or an occurrence id (`hk1-` and 24 hex digits), so no reference can
//! name a path; reasons and names are bounded and hold no control or bidirectional formatting
//! characters. Writes are atomic and never follow a symbolic link, and the read-modify-write of
//! each record runs under the repository's ledger lock, so concurrent writers leave one valid
//! file.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hunterkai_core::Disposition;
use hunterkai_core::ledger::CoverageLedger;
use hunterkai_core::record::{Finding, FindingScope};
use hunterkai_ledger::in_tree::{self, BASELINE_FILE, DISMISSALS_DIR, IN_TREE_DIR};
use hunterkai_ledger::{
    Baseline, BaselineEntry, Dismissal, DispositionInput, DispositionSource, LedgerError, RepoId,
    RepoState, StateStore,
};
use serde::{Deserialize, Serialize};

use crate::rpc::RpcError;
use crate::runs::{self, LoadedRun, RunError};
use crate::trust::{LAPSED_CONE_CHANGED, LAPSED_SCOPE_CHANGED};

/// Longest reason, in characters.
pub const MAX_REASON_CHARS: usize = 4_096;
/// Longest author name, in characters.
pub const MAX_AUTHOR_CHARS: usize = 256;
/// Largest page of a listing.
pub const MAX_PAGE: usize = 1_000;
/// Default page of a listing.
pub const DEFAULT_PAGE: usize = 100;
/// Guards and sanitizers copied into a dismissal (the record lists at most this many).
const MAX_LISTED_CHECKS: usize = 256;
/// Characters of each guard or sanitizer description copied into a dismissal.
const MAX_CHECK_CHARS: usize = 256;
/// How long a writer waits for the repository's ledger lock.
const LOCK_WAIT: Duration = Duration::from_secs(30);

/// Error code of `record_failed`.
pub const RECORD_FAILED: i64 = -32009;

/// A review record could not be written, removed or read as a record.
pub fn record_failed(message: impl Into<String>) -> RpcError {
    RpcError {
        code: RECORD_FAILED,
        kind: "record_failed",
        message: message.into(),
    }
}

/// How the person confirmed a dismissal or a baseline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Confirmation {
    /// The person answered yes on a terminal.
    Terminal,
    /// The person's own command passed `--yes` on a run without a terminal (CI).
    CiYes,
}

impl Confirmation {
    /// The serialized name.
    pub fn id(self) -> &'static str {
        match self {
            Confirmation::Terminal => "terminal",
            Confirmation::CiYes => "ci-yes",
        }
    }

    /// Parse `terminal` or `ci-yes`.
    pub fn parse(s: &str) -> Option<Confirmation> {
        match s {
            "terminal" => Some(Confirmation::Terminal),
            "ci-yes" => Some(Confirmation::CiYes),
            _ => None,
        }
    }
}

/// What the in-tree review records did in one scan (part of the scan summary).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewCounts {
    /// Findings a dismissal or an inline ignore marker covers (`human_dismissed`).
    pub dismissed: u64,
    /// Findings the baseline accepts (`baselined`).
    pub baselined: u64,
    /// Dismissals and baseline entries whose finding's evidence, or the number of findings just
    /// like it, changed, or that were written in test scope for a finding in production scope now:
    /// the finding is open again.
    pub lapsed: u64,
}

impl ReviewCounts {
    /// The counts of a finished scan.
    pub fn of(findings: &[Finding], ledger: &CoverageLedger) -> ReviewCounts {
        let count = |d: Disposition| findings.iter().filter(|f| f.disposition == d).count() as u64;
        ReviewCounts {
            dismissed: count(Disposition::HumanDismissed),
            baselined: count(Disposition::Baselined),
            lapsed: ledger
                .config
                .iter()
                .filter(|r| r.state == LAPSED_CONE_CHANGED || r.state == LAPSED_SCOPE_CHANGED)
                .count() as u64,
        }
    }
}

/// Why a review request failed.
#[derive(Debug)]
pub enum ReviewError {
    /// A parameter is not valid.
    Invalid(String),
    /// No scan with this id.
    UnknownScan(String),
    /// No completed scan of the root.
    NoScanOfRoot,
    /// No finding with this reference in the scan.
    UnknownFinding(String),
    /// A stage of the scan failed, so its findings are not complete.
    Incomplete(String),
    /// The state directory or the run could not be used.
    Damaged(String),
    /// The record could not be written or removed.
    Write(String),
}

impl ReviewError {
    /// The JSON-RPC error of this failure.
    pub fn to_rpc(&self) -> RpcError {
        match self {
            ReviewError::Invalid(m) => RpcError::invalid_params(m.clone()),
            ReviewError::UnknownScan(id) => RpcError::unknown_scan(id),
            ReviewError::NoScanOfRoot => RpcError::no_scan_of_root(),
            ReviewError::UnknownFinding(r) => RpcError::unknown_finding(r),
            ReviewError::Incomplete(m) => RpcError::not_applicable(m.clone()),
            ReviewError::Damaged(m) => {
                RpcError::internal(format!("the run state cannot be used: {m}"))
            }
            ReviewError::Write(m) => record_failed(m.clone()),
        }
    }
}

impl std::fmt::Display for ReviewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_rpc().message)
    }
}

fn write_error(what: &str, e: LedgerError) -> ReviewError {
    ReviewError::Write(format!("{what}: {e}"))
}

/// True for a display id (`HK-` and 4 to 9 digits) or an occurrence id.
pub fn is_finding_ref(s: &str) -> bool {
    if let Some(digits) = s.strip_prefix("HK-") {
        return (4..=9).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit());
    }
    hunterkai_ledger::disposition::is_occurrence_id(s)
}

/// Characters a reason or a name may not hold: control characters and the bidirectional
/// formatting characters that could make a terminal show text in another order.
fn forbidden_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}')
}

/// Check one piece of text a person gave: trimmed, 1 to `max` characters, no forbidden
/// characters.
pub fn check_text(what: &str, value: &str, max: usize) -> Result<String, ReviewError> {
    let v = value.trim();
    if v.is_empty() {
        return Err(ReviewError::Invalid(format!("{what} is empty")));
    }
    if v.chars().count() > max {
        return Err(ReviewError::Invalid(format!(
            "{what} is longer than {max} characters"
        )));
    }
    if v.chars().any(forbidden_char) {
        return Err(ReviewError::Invalid(format!(
            "{what} holds a control or bidirectional formatting character"
        )));
    }
    Ok(v.to_string())
}

/// A canonical scan root and its repository state; the state directory must lie outside it.
fn open_root(store: &StateStore, root: &Path) -> Result<(PathBuf, RepoState), ReviewError> {
    let canonical = std::fs::canonicalize(root)
        .map_err(|e| ReviewError::Invalid(format!("the root cannot be opened: {e}")))?;
    if !canonical.is_dir() {
        return Err(ReviewError::Invalid("the root is not a directory".into()));
    }
    let repo = store.repository(&canonical).map_err(|e| match e {
        LedgerError::StateInsideTree { .. } => ReviewError::Invalid(
            "the state directory lies inside the root; state must live outside it".into(),
        ),
        other => ReviewError::Damaged(other.to_string()),
    })?;
    Ok((canonical, repo))
}

fn run_error(e: RunError) -> ReviewError {
    match e {
        RunError::Unknown(m) => ReviewError::UnknownScan(m),
        RunError::Damaged(m) => ReviewError::Damaged(m),
    }
}

/// The run a request names: `scan_id` (which must be a scan of `root`), or the latest completed
/// scan of `root`. `Ok(None)` when the root has no completed scan and none was named.
fn run_of(
    store: &StateStore,
    root: &Path,
    repo_id: &RepoId,
    scan_id: Option<&str>,
) -> Result<Option<LoadedRun>, ReviewError> {
    match scan_id {
        Some(id) => {
            if !runs::valid_scan_id(id) {
                return Err(ReviewError::Invalid(
                    "scan_id is not a valid scan id".into(),
                ));
            }
            let (repo, dir) = runs::find_run(store, id)
                .map_err(run_error)?
                .ok_or_else(|| ReviewError::UnknownScan(id.to_string()))?;
            if repo.id() != repo_id {
                return Err(ReviewError::Invalid(
                    "the scan is not a scan of this root".into(),
                ));
            }
            runs::load(repo, dir).map(Some).map_err(|e| match e {
                RunError::Unknown(_) => ReviewError::UnknownScan(id.to_string()),
                other => run_error(other),
            })
        }
        None => match runs::latest_run(store, root).map_err(run_error)? {
            Some((repo, dir)) => runs::load(repo, dir).map(Some).map_err(run_error),
            None => Ok(None),
        },
    }
}

fn require_run(
    store: &StateStore,
    root: &Path,
    repo_id: &RepoId,
    scan_id: Option<&str>,
) -> Result<LoadedRun, ReviewError> {
    run_of(store, root, repo_id, scan_id)?.ok_or(ReviewError::NoScanOfRoot)
}

/// A finding as listings and outcomes show it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingBrief {
    /// Display id in the scan.
    pub id: String,
    pub title: String,
    pub tier: hunterkai_core::Tier,
    pub class: hunterkai_core::VulnClass,
    /// Repository path (raw; escape before display).
    pub path: String,
    pub line: u32,
    pub cone_signature: String,
    pub disposition: Disposition,
    #[serde(default, skip_serializing_if = "FindingScope::is_production")]
    pub scope: FindingScope,
}

impl FindingBrief {
    fn of(f: &Finding) -> FindingBrief {
        FindingBrief {
            id: f.id.clone(),
            title: f.title.clone(),
            tier: f.tier,
            class: f.class,
            path: f.location.path.clone(),
            line: f.location.span.start_line,
            cone_signature: f.cone_signature.clone(),
            disposition: f.disposition,
            scope: f.scope,
        }
    }
}

/// Whether the disposition log outside the tree recorded the change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalState {
    pub recorded: bool,
    /// Why it was not recorded (the record in the tree was written anyway).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn journal(repo: &RepoState, input: DispositionInput) -> JournalState {
    match repo.dispositions().append(input, LOCK_WAIT) {
        Ok(_) => JournalState {
            recorded: true,
            reason: None,
        },
        Err(e) => JournalState {
            recorded: false,
            reason: Some(e.to_string()),
        },
    }
}

/// A dismissal to record.
#[derive(Clone, Debug)]
pub struct DismissRequest<'a> {
    /// The repository root (absolute).
    pub root: &'a Path,
    /// A display id or an occurrence id.
    pub reference: &'a str,
    /// The scan the reference belongs to (default: the latest completed scan of the root).
    pub scan_id: Option<&'a str>,
    pub reason: &'a str,
    pub author: &'a str,
    pub confirmation: Confirmation,
}

/// What [`dismiss`] wrote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DismissOutcome {
    pub scan_id: String,
    pub occurrence_id: String,
    /// The file, relative to the root.
    pub path: String,
    /// A dismissal of this finding was already there and was replaced.
    pub replaced: bool,
    pub cone_signature: String,
    pub author: String,
    pub time: String,
    pub engine_version: String,
    pub confirmation: Confirmation,
    pub finding: FindingBrief,
    /// The scan was trusted: a scan like it honours the dismissal.
    pub scan_trusted: bool,
    pub journal: JournalState,
}

fn dismissal_path(occurrence_id: &str) -> String {
    format!("{IN_TREE_DIR}/{DISMISSALS_DIR}/{occurrence_id}.json")
}

fn bounded_checks(items: &[String]) -> Vec<String> {
    items
        .iter()
        .take(MAX_LISTED_CHECKS)
        .map(|s| s.chars().take(MAX_CHECK_CHARS).collect())
        .collect()
}

/// Drop guards and sanitizers from the end of the longer list until the record fits in a
/// dismissal file a scan reads ([`in_tree::MAX_DISMISSAL_BYTES`]). The cone signature covers
/// every check on the chop whatever the lists hold, so a shorter list never weakens the record;
/// it only shows less of the evidence. The reason and the author are bounded on their own and
/// always fit.
fn fit_dismissal(d: &mut Dismissal) {
    let limit = in_tree::MAX_DISMISSAL_BYTES;
    let mut size = in_tree::dismissal_file_bytes(d);
    while size > limit {
        let list = if d.guards.len() >= d.sanitizers.len() {
            &mut d.guards
        } else {
            &mut d.sanitizers
        };
        let Some(item) = list.pop() else {
            return;
        };
        // An estimate of the item's share of the file (quotes, escapes, indent, comma, line
        // break); the exact size is measured again once the estimate says it fits.
        let share = serde_json::to_string(&item).map_or(0, |s| s.len() as u64) + 8;
        size = size.saturating_sub(share);
        if size <= limit {
            size = in_tree::dismissal_file_bytes(d);
        }
    }
}

/// Dismiss one finding: write `.hunterkai/dismissals/<occurrence id>.json`.
pub fn dismiss(
    store: &StateStore,
    req: &DismissRequest<'_>,
) -> Result<DismissOutcome, ReviewError> {
    if !is_finding_ref(req.reference) {
        return Err(ReviewError::Invalid(
            "id must be a finding id (HK-0001) or an occurrence id (hk1-...)".into(),
        ));
    }
    let reason = check_text("the reason", req.reason, MAX_REASON_CHARS)?;
    let author = check_text("the author", req.author, MAX_AUTHOR_CHARS)?;
    let (root, repo) = open_root(store, req.root)?;
    let run = require_run(store, &root, repo.id(), req.scan_id)?;
    let i = run
        .find(req.reference)
        .ok_or_else(|| ReviewError::UnknownFinding(req.reference.to_string()))?;
    let findings = run.findings();
    let f = findings
        .get(i)
        .ok_or_else(|| ReviewError::UnknownFinding(req.reference.to_string()))?;
    let time = hunterkai_ledger::time::now_rfc3339();
    let mut record = Dismissal {
        occurrence_id: f.occurrence_id.clone(),
        cone_signature: f.cone_signature.clone(),
        guards: bounded_checks(&f.guards_on_chop),
        sanitizers: bounded_checks(&f.sanitizers_on_chop),
        disposition: Disposition::HumanDismissed,
        reason: reason.clone(),
        author: author.clone(),
        time: time.clone(),
        engine_version: hunterkai_core::ENGINE_VERSION.to_string(),
        confirmation: req.confirmation.id().to_string(),
        scope: f.scope,
    };
    fit_dismissal(&mut record);
    let rel = dismissal_path(&f.occurrence_id);
    let replaced = {
        let _lock = repo
            .lock_ledger(LOCK_WAIT)
            .map_err(|e| write_error("the repository's ledger lock", e))?;
        let replaced = std::fs::symlink_metadata(root.join(&rel)).is_ok();
        in_tree::write_dismissal(&root, &record)
            .map_err(|e| write_error("the dismissal could not be written", e))?;
        replaced
    };
    let journal = journal(
        &repo,
        DispositionInput {
            occurrence_id: f.occurrence_id.clone(),
            disposition: Disposition::HumanDismissed,
            source: DispositionSource::Dismissal,
            trusted: true,
            who: author.clone(),
            when: time.clone(),
            reason,
            cone_signature: Some(f.cone_signature.clone()),
        },
    );
    Ok(DismissOutcome {
        scan_id: run.scan_id.clone(),
        occurrence_id: f.occurrence_id.clone(),
        path: rel,
        replaced,
        cone_signature: f.cone_signature.clone(),
        author,
        time,
        engine_version: hunterkai_core::ENGINE_VERSION.to_string(),
        confirmation: req.confirmation,
        finding: FindingBrief::of(f),
        scan_trusted: run.record.trusted,
        journal,
    })
}

/// What [`remove_dismissal`] did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveOutcome {
    pub occurrence_id: String,
    /// The file, relative to the root.
    pub path: String,
    /// A dismissal file was there and is gone.
    pub removed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal: Option<JournalState>,
}

/// Remove the dismissal of one finding. `reference` is an occurrence id, or a display id of the
/// named (or latest) scan of the root. Removing a dismissal only ever reopens a finding, so it
/// needs no confirmation.
pub fn remove_dismissal(
    store: &StateStore,
    root: &Path,
    reference: &str,
    scan_id: Option<&str>,
    author: &str,
) -> Result<RemoveOutcome, ReviewError> {
    if !is_finding_ref(reference) {
        return Err(ReviewError::Invalid(
            "id must be a finding id (HK-0001) or an occurrence id (hk1-...)".into(),
        ));
    }
    let author = check_text("the author", author, MAX_AUTHOR_CHARS)?;
    let (root, repo) = open_root(store, root)?;
    let occurrence_id = if hunterkai_ledger::disposition::is_occurrence_id(reference) {
        reference.to_string()
    } else {
        let run = require_run(store, &root, repo.id(), scan_id)?;
        let i = run
            .find(reference)
            .ok_or_else(|| ReviewError::UnknownFinding(reference.to_string()))?;
        run.scanned
            .get(i)
            .map(|f| f.occurrence_id.clone())
            .ok_or_else(|| ReviewError::UnknownFinding(reference.to_string()))?
    };
    let rel = dismissal_path(&occurrence_id);
    let removed = {
        let _lock = repo
            .lock_ledger(LOCK_WAIT)
            .map_err(|e| write_error("the repository's ledger lock", e))?;
        let existed = std::fs::symlink_metadata(root.join(&rel)).is_ok();
        in_tree::remove_dismissal(&root, &occurrence_id)
            .map_err(|e| write_error("the dismissal could not be removed", e))?;
        existed
    };
    let journal = removed.then(|| {
        journal(
            &repo,
            DispositionInput {
                occurrence_id: occurrence_id.clone(),
                disposition: Disposition::Open,
                source: DispositionSource::Dismissal,
                trusted: true,
                who: author,
                when: hunterkai_ledger::time::now_rfc3339(),
                reason: "dismissal removed".into(),
                cone_signature: None,
            },
        )
    });
    Ok(RemoveOutcome {
        occurrence_id,
        path: rel,
        removed,
        journal,
    })
}

/// Where a review record stands against a scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecordState {
    /// The finding is in the scan with the same cone signature.
    Active,
    /// The finding is in the scan, but its evidence, its scope or the number of findings just like
    /// it changed: it is open again.
    Lapsed,
    /// The scan does not report the finding (fixed, moved, or the code changed).
    NoFinding,
    /// The root has no completed scan to compare with.
    NotChecked,
    /// The file is not a valid record (a bad name, size, JSON or field, or a symbolic link).
    Invalid,
    /// More dismissal files than the engine reads: none of them is honoured.
    Capped,
}

/// Counts of a listing by state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateCounts {
    pub active: u64,
    pub lapsed: u64,
    pub no_finding: u64,
    pub not_checked: u64,
    pub invalid: u64,
    pub capped: u64,
}

impl StateCounts {
    fn add(&mut self, s: RecordState) {
        let slot = match s {
            RecordState::Active => &mut self.active,
            RecordState::Lapsed => &mut self.lapsed,
            RecordState::NoFinding => &mut self.no_finding,
            RecordState::NotChecked => &mut self.not_checked,
            RecordState::Invalid => &mut self.invalid,
            RecordState::Capped => &mut self.capped,
        };
        *slot += 1;
    }
}

/// Where a record of `occurrence_id`, written with the cone signature `cone` for a finding in
/// scope `scope`, stands against the findings of a scan.
fn state_against(
    by_occurrence: Option<&BTreeMap<&str, &Finding>>,
    occurrence_id: &str,
    cone: &str,
    scope: FindingScope,
) -> (RecordState, Option<FindingBrief>) {
    let Some(map) = by_occurrence else {
        return (RecordState::NotChecked, None);
    };
    match map.get(occurrence_id) {
        None => (RecordState::NoFinding, None),
        Some(f) if f.cone_signature == cone && in_tree::record_covers(scope, f.scope) => {
            (RecordState::Active, Some(FindingBrief::of(f)))
        }
        Some(f) => (RecordState::Lapsed, Some(FindingBrief::of(f))),
    }
}

/// One dismissal file in a listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DismissalEntry {
    /// The file, relative to the root (repository data: escape before display).
    pub path: String,
    pub state: RecordState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrence_id: Option<String>,
    /// Repository data: escape before display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Repository data: escape before display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cone_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation: Option<String>,
    /// The scope of the finding when it was dismissed; absent for production.
    #[serde(default, skip_serializing_if = "FindingScope::is_production")]
    pub scope: FindingScope,
    /// The finding in the compared scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding: Option<FindingBrief>,
}

/// The dismissals of a root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DismissalList {
    /// The scan compared with, if the root has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_id: Option<String>,
    /// That scan was trusted, so it honoured the active dismissals.
    pub scan_trusted: bool,
    /// One sentence for each stage of that scan that failed ([`hunterkai_report::scan_failures`]):
    /// a finding can be missing from it and still be in the code. Absent when none did.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
    pub total: u64,
    pub offset: u64,
    pub counts: StateCounts,
    pub dismissals: Vec<DismissalEntry>,
}

fn non_empty(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_string())
}

/// What failed in the scan a listing compares with, if there is one.
fn failures_of(run: Option<&LoadedRun>) -> Vec<String> {
    run.map(|r| hunterkai_report::scan_failures(&r.scanned_ledger))
        .unwrap_or_default()
}

/// List the dismissal files of a root against its latest (or the named) scan.
pub fn list_dismissals(
    store: &StateStore,
    root: &Path,
    scan_id: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<DismissalList, ReviewError> {
    let (root, repo) = open_root(store, root)?;
    let run = run_of(store, &root, repo.id(), scan_id)?;
    let findings = run.as_ref().map(LoadedRun::findings);
    let by_occurrence: Option<BTreeMap<&str, &Finding>> = findings
        .as_ref()
        .map(|fs| fs.iter().map(|f| (f.occurrence_id.as_str(), f)).collect());
    // Read as a trusted repository would be: the records are shown, never applied here.
    let cfg = in_tree::load_in_tree_config(&root, true);
    let mut entries: Vec<DismissalEntry> = Vec::new();
    for d in &cfg.dismissals {
        let (state, finding) = state_against(
            by_occurrence.as_ref(),
            &d.occurrence_id,
            &d.cone_signature,
            d.scope,
        );
        entries.push(DismissalEntry {
            path: dismissal_path(&d.occurrence_id),
            state,
            occurrence_id: Some(d.occurrence_id.clone()),
            reason: Some(d.reason.clone()),
            author: Some(d.author.clone()),
            time: Some(d.time.clone()),
            cone_signature: Some(d.cone_signature.clone()),
            engine_version: non_empty(&d.engine_version),
            confirmation: non_empty(&d.confirmation),
            scope: d.scope,
            finding,
        });
    }
    let dismissals_prefix = format!("{IN_TREE_DIR}/{DISMISSALS_DIR}");
    for r in &cfg.rows {
        let state = match r.state.as_str() {
            in_tree::state::IGNORED_INVALID => RecordState::Invalid,
            in_tree::state::IGNORED_CAPPED => RecordState::Capped,
            _ => continue,
        };
        if r.path == IN_TREE_DIR || r.path.starts_with(&dismissals_prefix) {
            entries.push(DismissalEntry {
                path: r.path.clone(),
                state,
                occurrence_id: None,
                reason: None,
                author: None,
                time: None,
                cone_signature: None,
                engine_version: None,
                confirmation: None,
                scope: FindingScope::Production,
                finding: None,
            });
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let mut counts = StateCounts::default();
    for e in &entries {
        counts.add(e.state);
    }
    let total = entries.len() as u64;
    let page = entries
        .into_iter()
        .skip(offset)
        .take(limit.min(MAX_PAGE))
        .collect();
    Ok(DismissalList {
        scan_id: run.as_ref().map(|r| r.scan_id.clone()),
        scan_trusted: run.as_ref().is_some_and(|r| r.record.trusted),
        failures: failures_of(run.as_ref()),
        total,
        offset: offset as u64,
        counts,
        dismissals: page,
    })
}

/// A baseline to write.
#[derive(Clone, Debug)]
pub struct BaselineRequest<'a> {
    pub root: &'a Path,
    /// The scan whose findings to accept (default: the latest completed scan of the root).
    pub scan_id: Option<&'a str>,
    pub author: &'a str,
    pub confirmation: Confirmation,
}

/// What [`write_baseline`] wrote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineOutcome {
    pub scan_id: String,
    /// The file, relative to the root.
    pub path: String,
    /// Entries in the new baseline.
    pub entries: u64,
    /// Entries new in this baseline.
    pub added: u64,
    /// Entries kept from the previous baseline (same occurrence id and cone signature).
    pub kept: u64,
    /// Entries of the previous baseline that are not in the new one.
    pub dropped: u64,
    /// Findings left out because a person dismissed them (`human_dismissed`).
    pub dismissed: u64,
    /// Findings left out because the engine refuted them with a certificate
    /// (`refuted_with_engine_certificate`).
    pub refuted: u64,
    /// Entries for findings in test scope.
    pub test_scope: u64,
    /// The scan was trusted: a scan like it honours the baseline.
    pub scan_trusted: bool,
    pub confirmation: Confirmation,
}

/// Write `.hunterkai/baseline.json` from a scan: every open or already baselined finding. Nothing
/// is written from a scan in which a stage failed ([`hunterkai_report::scan_failures`]).
pub fn write_baseline(
    store: &StateStore,
    req: &BaselineRequest<'_>,
) -> Result<BaselineOutcome, ReviewError> {
    let author = check_text("the author", req.author, MAX_AUTHOR_CHARS)?;
    let (root, repo) = open_root(store, req.root)?;
    let run = require_run(store, &root, repo.id(), req.scan_id)?;
    let failures = hunterkai_report::scan_failures(&run.scanned_ledger);
    if !failures.is_empty() {
        return Err(ReviewError::Incomplete(format!(
            "no baseline was written from scan {}, because it is not complete. {}",
            run.scan_id,
            failures.join(" ")
        )));
    }
    let findings = run.findings();
    let now = hunterkai_ledger::time::now_rfc3339();
    let _lock = repo
        .lock_ledger(LOCK_WAIT)
        .map_err(|e| write_error("the repository's ledger lock", e))?;
    let previous = in_tree::load_in_tree_config(&root, true)
        .baseline
        .unwrap_or_default();
    let mut baseline = Baseline::default();
    let (mut added, mut kept, mut dismissed, mut refuted, mut test_scope) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    for f in &findings {
        match f.disposition {
            Disposition::Open | Disposition::Baselined => {}
            Disposition::HumanDismissed => {
                dismissed += 1;
                continue;
            }
            Disposition::RefutedWithEngineCertificate => {
                refuted += 1;
                continue;
            }
        }
        let entry = match previous.findings.get(&f.occurrence_id) {
            Some(e)
                if e.cone_signature == f.cone_signature
                    && in_tree::record_covers(e.scope, f.scope) =>
            {
                kept += 1;
                e.clone()
            }
            _ => {
                added += 1;
                BaselineEntry {
                    rule_id: f.rule_id.clone(),
                    cone_signature: f.cone_signature.clone(),
                    added_at: now.clone(),
                    added_by: author.clone(),
                    scope: f.scope,
                }
            }
        };
        if f.scope == FindingScope::Test {
            test_scope += 1;
        }
        baseline.findings.insert(f.occurrence_id.clone(), entry);
    }
    let dropped = previous
        .findings
        .keys()
        .filter(|id| !baseline.findings.contains_key(*id))
        .count() as u64;
    in_tree::write_baseline(&root, &baseline)
        .map_err(|e| write_error("the baseline could not be written", e))?;
    Ok(BaselineOutcome {
        scan_id: run.scan_id.clone(),
        path: format!("{IN_TREE_DIR}/{BASELINE_FILE}"),
        entries: baseline.findings.len() as u64,
        added,
        kept,
        dropped,
        dismissed,
        refuted,
        test_scope,
        scan_trusted: run.record.trusted,
        confirmation: req.confirmation,
    })
}

/// One entry of the baseline in a listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineView {
    pub occurrence_id: String,
    pub rule_id: String,
    pub cone_signature: String,
    pub added_at: String,
    pub added_by: String,
    /// The scope of the finding when it was accepted; absent for production.
    #[serde(default, skip_serializing_if = "FindingScope::is_production")]
    pub scope: FindingScope,
    pub state: RecordState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding: Option<FindingBrief>,
}

/// Whether the baseline file is there and valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileState {
    Absent,
    Valid,
    Invalid,
}

/// The baseline of a root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineList {
    /// The file, relative to the root.
    pub path: String,
    pub file: FileState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_id: Option<String>,
    pub scan_trusted: bool,
    /// What failed in that scan, as in [`DismissalList::failures`]. Absent when nothing did.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
    pub total: u64,
    pub offset: u64,
    pub counts: StateCounts,
    pub entries: Vec<BaselineView>,
}

/// Show the baseline of a root against its latest (or the named) scan.
pub fn show_baseline(
    store: &StateStore,
    root: &Path,
    scan_id: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<BaselineList, ReviewError> {
    let (root, repo) = open_root(store, root)?;
    let run = run_of(store, &root, repo.id(), scan_id)?;
    let findings = run.as_ref().map(LoadedRun::findings);
    let by_occurrence: Option<BTreeMap<&str, &Finding>> = findings
        .as_ref()
        .map(|fs| fs.iter().map(|f| (f.occurrence_id.as_str(), f)).collect());
    let rel = format!("{IN_TREE_DIR}/{BASELINE_FILE}");
    let cfg = in_tree::load_in_tree_config(&root, true);
    let file = match (&cfg.baseline, cfg.rows.iter().any(|r| r.path == rel)) {
        (Some(_), _) => FileState::Valid,
        (None, true) => FileState::Invalid,
        (None, false) if cfg.rows.iter().any(|r| r.path == IN_TREE_DIR) => FileState::Invalid,
        (None, false) => FileState::Absent,
    };
    let mut entries: Vec<BaselineView> = Vec::new();
    if let Some(b) = &cfg.baseline {
        for (id, e) in &b.findings {
            let (state, finding) =
                state_against(by_occurrence.as_ref(), id, &e.cone_signature, e.scope);
            entries.push(BaselineView {
                occurrence_id: id.clone(),
                rule_id: e.rule_id.clone(),
                cone_signature: e.cone_signature.clone(),
                added_at: e.added_at.clone(),
                added_by: e.added_by.clone(),
                scope: e.scope,
                state,
                finding,
            });
        }
    }
    let mut counts = StateCounts::default();
    for e in &entries {
        counts.add(e.state);
    }
    let total = entries.len() as u64;
    let page = entries
        .into_iter()
        .skip(offset)
        .take(limit.min(MAX_PAGE))
        .collect();
    Ok(BaselineList {
        path: rel,
        file,
        scan_id: run.as_ref().map(|r| r.scan_id.clone()),
        scan_trusted: run.as_ref().is_some_and(|r| r.record.trusted),
        failures: failures_of(run.as_ref()),
        total,
        offset: offset as u64,
        counts,
        entries: page,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finding_references_name_no_path() {
        for ok in ["HK-0001", "HK-123456789", "hk1-0123456789abcdef01234567"] {
            assert!(is_finding_ref(ok), "{ok}");
        }
        for bad in [
            "",
            "HK-1",
            "HK-0001/../../x",
            "../../etc/passwd",
            "hk1-../../../../x",
            "hk1-0123456789ABCDEF01234567",
            "hk1-0123456789abcdef0123456",
            "HK-0001\0",
            "HK-1234567890",
            "C:\\windows",
            "hk1-0123456789abcdef01234567.json",
        ] {
            assert!(!is_finding_ref(bad), "{bad:?}");
        }
    }

    #[test]
    fn texts_are_trimmed_bounded_and_plain() {
        assert_eq!(check_text("r", "  ok  ", 10).unwrap(), "ok");
        assert!(check_text("r", "   ", 10).is_err());
        assert!(check_text("r", &"x".repeat(11), 10).is_err());
        assert!(check_text("r", "a\u{1b}[31mred", 100).is_err());
        assert!(check_text("r", "two\nlines", 100).is_err());
        assert!(check_text("r", "abc\u{202e}fed", 100).is_err());
        assert!(check_text("r", "naïve ünïcode ✓", 100).is_ok());
    }

    fn record(guards: Vec<String>, sanitizers: Vec<String>, reason: String) -> Dismissal {
        Dismissal {
            occurrence_id: "hk1-0123456789abcdef01234567".into(),
            cone_signature: "cone1-0123456789abcdef01234567".into(),
            guards,
            sanitizers,
            disposition: Disposition::HumanDismissed,
            reason,
            author: "\u{1f464}".repeat(MAX_AUTHOR_CHARS),
            time: "2026-11-29T10:00:00Z".into(),
            engine_version: hunterkai_core::ENGINE_VERSION.into(),
            confirmation: "terminal".into(),
            scope: FindingScope::Production,
        }
    }

    #[test]
    fn a_dismissal_with_every_field_at_its_bound_fits_the_file_a_scan_reads() {
        // A hostile repository's chop: the most checks, each as long as a dismissal keeps it,
        // in four-byte characters, next to the longest reason and author; quotes and
        // backslashes double when escaped.
        let long: Vec<String> = (0..2 * MAX_LISTED_CHECKS)
            .map(|i| format!("{i}\"\\{}", "\u{1f512}".repeat(MAX_CHECK_CHARS)))
            .collect();
        let reason = "\\\"\u{1f4ac}".repeat(MAX_REASON_CHARS / 3);
        let mut d = record(bounded_checks(&long), bounded_checks(&long), reason);
        assert!(in_tree::dismissal_file_bytes(&d) > in_tree::MAX_DISMISSAL_BYTES);
        let before = d.clone();
        fit_dismissal(&mut d);
        assert!(in_tree::dismissal_file_bytes(&d) <= in_tree::MAX_DISMISSAL_BYTES);
        // What is kept is the start of each list, unchanged; the reason and author stay whole.
        assert!(!d.guards.is_empty() && !d.sanitizers.is_empty());
        assert!(before.guards.starts_with(&d.guards));
        assert!(before.sanitizers.starts_with(&d.sanitizers));
        assert_eq!((&d.reason, &d.author), (&before.reason, &before.author));
        let t = tempfile::tempdir().unwrap();
        in_tree::write_dismissal(t.path(), &d).unwrap();
        assert_eq!(in_tree::load_in_tree_config(t.path(), true).dismissals, [d]);

        // A record that already fits is left as it is.
        let small = record(vec!["is_admin".into()], Vec::new(), "ok".into());
        let mut same = small.clone();
        fit_dismissal(&mut same);
        assert_eq!(same, small);
    }

    #[test]
    fn confirmations_parse_their_names_only() {
        assert_eq!(
            Confirmation::parse("terminal"),
            Some(Confirmation::Terminal)
        );
        assert_eq!(Confirmation::parse("ci-yes"), Some(Confirmation::CiYes));
        assert_eq!(Confirmation::parse("yes"), None);
        assert_eq!(Confirmation::parse("mcp"), None);
        assert_eq!(Confirmation::CiYes.id(), "ci-yes");
    }
}
