//! Verify bundles: what a scan claims, written so that anyone can re-derive it cold.
//!
//! Every scan writes `verify.json` in its run state, and rewrites it whenever a judge's claims
//! are recorded. The bundle holds what the scan saw and what it concluded:
//!
//! * the **tree**: the commit `HEAD` names when the root holds a `.git` directory (read from
//!   files; Git never runs), how the universe was listed (by the walk alone, or guided by Git's
//!   listing of the repository's index), the universe hash (every file's path, kind, size,
//!   content hash and status before analysis, and every skipped directory) and the content hash
//!   of each analysed file;
//! * the **engine version** and the **pipeline key** (the spec packs, the misuse rules and the
//!   test-scope rule), and the scan **configuration** that can change results;
//! * the **candidates**: every finding as the scan recorded it, by occurrence id, with its tier,
//!   blocking cause, cone signature, disposition and scope;
//! * the **claims**: each judge's claim atoms with the engine's results, the slice node ids they
//!   could cite, and the tier the engine recorded.
//!
//! [`verify`] scans a checkout again with the bundle's configuration, listing its universe the
//! way the scan did, and compares: the pipeline, the tree, every candidate, and every claim,
//! whose atoms it re-checks against the new scan's evidence (node ids are mapped by their place
//! in the finding's slice) and whose tier it derives again from those results. A stored verdict
//! is never an input, only an expectation: any difference is listed, and the result is `ok` only
//! when there is none.
//!
//! The bundle carries a `digest` (BLAKE3 over its canonical JSON with an empty digest) that
//! catches an edited or damaged bundle file. It is not a signature: anyone can recompute it. What
//! makes a bundle trustworthy is the cold re-derivation: one whose findings or claim results differ
//! from what the checkout gives does not pass. It cannot show which judge submitted the claims.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use hunterkai_core::atoms::{ClaimAtom, NodeRef};
use hunterkai_core::config::{DEFAULT_MAX_SOURCE_BYTES, Mode, ScanConfig};
use hunterkai_core::ledger::UniverseKind;
use hunterkai_core::record::{Finding, FindingScope};
use hunterkai_core::{BlockingCause, ClaimType, Derivation, Disposition, Tier, VulnClass};
use hunterkai_ledger::{LedgerError, RunDir};
use hunterkai_report::escape::term_inline;
use hunterkai_universe::listing::LAYER_GIT;
use hunterkai_universe::{GitListingOptions, Universe};
use serde::{Deserialize, Serialize};

use crate::claims::{self, ClaimContext, ObjectionState};
use crate::evidence::{AtomCheck, FlowEvidence, Judge, JudgeRole, NotJudged};
use crate::progress::Progress;
use crate::runs::LoadedRun;
use crate::scan::{self, Engine, ScanOutcome};

/// File name of the bundle inside a run directory.
pub const BUNDLE_FILE: &str = "verify.json";
/// The `format` of every bundle.
pub const BUNDLE_FORMAT: &str = "hunterkai-verify-bundle";
/// The bundle format version this engine writes and reads.
pub const BUNDLE_VERSION: u32 = 1;
/// Largest bundle read.
pub const MAX_BUNDLE_BYTES: u64 = 256 * 1024 * 1024;
/// Differences listed in one result; the rest are counted.
pub const MAX_LISTED_DIFFERENCES: usize = 500;
/// Atoms in one submission of a bundle.
const MAX_ATOMS: usize = 256;
/// Version of the test-scope rule, part of the pipeline key.
const TEST_SCOPE_RULE: &str = "test-scope-v4";
/// Largest `.git/HEAD` or loose ref read.
const MAX_REF_BYTES: u64 = 4096;
/// Largest `.git/packed-refs` read.
const MAX_PACKED_REFS_BYTES: u64 = 16 * 1024 * 1024;

/// What decides a run's results besides the code: the engine, its spec packs, its misuse rules
/// and its test-scope rule. The key also covers the occurrence-id scheme
/// ([`hunterkai_core::occurrence::OCCURRENCE_SCHEME`]), which names the findings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineKey {
    /// `pipe1-` and 24 hex digits over everything below and the engine version.
    pub key: String,
    pub spec_hash: String,
    pub rules_hash: String,
}

/// The pipeline key of this engine with a spec set of hash `spec_hash`.
pub fn pipeline_key(spec_hash: &str) -> PipelineKey {
    let rules_hash = hunterkai_misuse::builtin_rules_hash();
    let digest = hunterkai_core::hash::hash_fields(&[
        "pipeline-v1",
        hunterkai_core::ENGINE_VERSION,
        hunterkai_core::SCHEMA_VERSION,
        spec_hash,
        rules_hash,
        TEST_SCOPE_RULE,
        hunterkai_core::occurrence::OCCURRENCE_SCHEME,
    ])
    .to_hex();
    PipelineKey {
        key: format!("pipe1-{}", &digest[..24]),
        spec_hash: spec_hash.to_string(),
        rules_hash: rules_hash.to_string(),
    }
}

/// The scan configuration that can change results.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleConfig {
    pub mode: Mode,
    pub trusted: bool,
    pub max_file_bytes: u64,
    pub max_depth: u32,
    pub include_vendored: bool,
    pub excludes: Vec<String>,
    /// The scan read a route policy kept outside the tree (`ScanConfig::policy_file`), whose
    /// violations are findings. The bundle keeps the user's own path out: `verify` is given the
    /// file again. Absent (`false`) when the scan named none.
    #[serde(default, skip_serializing_if = "is_false")]
    pub outside_policy: bool,
    /// `blake3-` and the hash of that policy's bytes (line endings normalised to LF), as the
    /// scan read it: `verify` compares it with the policy it is given, so another policy is a
    /// listed difference even when it gives the same findings. Absent when the scan named no
    /// such policy or could not read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outside_policy_hash: Option<String>,
    /// The scan's analysed-source budget (`ScanConfig::max_source_bytes`), when it is not the
    /// default. Absent for the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_source_bytes: Option<u64>,
    /// The flow analysis's values budget the scan set (`ScanConfig::max_program_values`).
    /// Absent when the scan left it to the analysis's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_program_values: Option<u64>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_filesystem(kind: &UniverseKind) -> bool {
    *kind == UniverseKind::Filesystem
}

impl BundleConfig {
    /// The parts of `c` that can change results.
    pub fn of(c: &ScanConfig) -> BundleConfig {
        BundleConfig {
            mode: c.mode,
            trusted: c.trusted,
            max_file_bytes: c.max_file_bytes,
            max_depth: c.max_depth,
            include_vendored: c.include_vendored,
            excludes: c.excludes.clone(),
            outside_policy: c.policy_file.is_some(),
            outside_policy_hash: None,
            max_source_bytes: (c.max_source_bytes != DEFAULT_MAX_SOURCE_BYTES)
                .then_some(c.max_source_bytes),
            max_program_values: c.max_program_values,
        }
    }

    /// A scan configuration with these values and the defaults for the rest (no route policy
    /// kept outside the tree: [`verify`] adds the one it is given).
    pub fn to_scan_config(&self) -> ScanConfig {
        ScanConfig {
            mode: self.mode,
            trusted: self.trusted,
            max_file_bytes: self.max_file_bytes,
            max_depth: self.max_depth,
            include_vendored: self.include_vendored,
            excludes: self.excludes.clone(),
            max_source_bytes: self.max_source_bytes.unwrap_or(DEFAULT_MAX_SOURCE_BYTES),
            max_program_values: self.max_program_values,
            ..ScanConfig::default()
        }
    }
}

/// One analysed file and its content hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeFile {
    /// Repository path (raw; escape before display).
    pub path: String,
    /// LF-normalised BLAKE3 of the content (empty when the file could not be read).
    pub hash: String,
}

/// The scanned tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeState {
    /// The commit `HEAD` names, when the root holds a `.git` directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// `univ1-` and 64 hex digits over every file and skipped directory of the universe.
    pub universe_hash: String,
    /// How the universe was listed: [`UniverseKind::Git`] when Git's listing of the repository's
    /// index guided the walk (it decides which skipped directories are counted, and so the
    /// universe hash); absent ([`UniverseKind::Filesystem`]) when the walk ran alone.
    /// [`verify`] lists the universe the same way.
    #[serde(default, skip_serializing_if = "is_filesystem")]
    pub universe: UniverseKind,
    /// Files in the universe, inside skipped directories included.
    pub files: u64,
    /// Every file sent to analysis, in path order.
    pub analysed: Vec<TreeFile>,
}

/// One finding as the scan recorded it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleCandidate {
    pub id: String,
    pub occurrence_id: String,
    pub rule_id: String,
    pub class: VulnClass,
    pub claim_type: ClaimType,
    /// The tier the scan gave it, before any judgement.
    pub tier: Tier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_cause: Option<BlockingCause>,
    pub cone_signature: String,
    pub disposition: Disposition,
    #[serde(default, skip_serializing_if = "FindingScope::is_production")]
    pub scope: FindingScope,
    /// Repository path (raw; escape before display).
    pub path: String,
    pub line: u32,
}

impl BundleCandidate {
    fn of(f: &Finding) -> BundleCandidate {
        BundleCandidate {
            id: f.id.clone(),
            occurrence_id: f.occurrence_id.clone(),
            rule_id: f.rule_id.clone(),
            class: f.class,
            claim_type: f.claim_type,
            tier: f.tier,
            blocking_cause: f.blocking_cause,
            cone_signature: f.cone_signature.clone(),
            disposition: f.disposition,
            scope: f.scope,
            path: f.location.path.clone(),
            line: f.location.span.start_line,
        }
    }
}

/// One judge's submission for one finding, with the engine's results.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleSubmission {
    pub judge: Judge,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub atoms: Vec<ClaimAtom>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_judged: Option<NotJudged>,
    /// The engine's check of each atom, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub results: Vec<AtomCheck>,
}

/// The claims about one finding and the tier the engine recorded.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleClaims {
    /// Display id in the scan.
    pub finding: String,
    pub occurrence_id: String,
    /// The witness id the atoms could cite.
    pub witness: String,
    /// The slice's node ids, in slice order: the nodes the atoms could cite.
    pub nodes: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hunter: Option<BundleSubmission>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skeptic: Option<BundleSubmission>,
    pub tier: Tier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_cause: Option<BlockingCause>,
}

/// A verify bundle (`verify.json`). See the module documentation and `docs/rpc.md`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyBundle {
    pub format: String,
    pub version: u32,
    pub schema: String,
    pub scan_id: String,
    pub engine_version: String,
    /// How the bundle's scan derived its results: `cold` for every scan today. `verify`
    /// always re-derives cold, whatever this says.
    #[serde(default)]
    pub derivation: Derivation,
    pub pipeline: PipelineKey,
    pub config: BundleConfig,
    pub tree: TreeState,
    pub candidates: Vec<BundleCandidate>,
    pub claims: Vec<BundleClaims>,
    /// The version of the outcome rules that derived the claims' tiers (the run's judgements
    /// version), written with the claims. A bundle with claims but without it was written under
    /// the first version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judgements: Option<u32>,
    /// BLAKE3 over the bundle's compact JSON with this field empty (`bundle1-` and 64 hex).
    pub digest: String,
}

impl VerifyBundle {
    /// The digest of this bundle's content.
    pub fn compute_digest(&self) -> String {
        let mut copy = self.clone();
        copy.digest = String::new();
        let bytes = serde_json::to_vec(&copy).unwrap_or_default();
        format!("bundle1-{}", blake3::hash(&bytes).to_hex())
    }

    /// Set the digest to match the content.
    pub fn seal(&mut self) {
        self.digest = self.compute_digest();
    }

    /// True when the digest matches the content.
    pub fn digest_holds(&self) -> bool {
        self.digest == self.compute_digest()
    }

    /// The bundle with the hash of the route policy kept outside the tree that its scan read
    /// (`None` when it read none), sealed again.
    pub fn with_outside_policy_hash(mut self, hash: Option<String>) -> VerifyBundle {
        self.config.outside_policy_hash = hash.filter(|_| self.config.outside_policy);
        self.seal();
        self
    }

    /// The bundle as one line of JSON, with a final newline.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let mut bytes =
            serde_json::to_vec(self).map_err(|e| format!("the bundle cannot be written: {e}"))?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

/// The universe hash: every file's path, kind, size, content hash and status before analysis,
/// and every skipped directory with its rule and file count.
pub fn universe_hash(universe: &Universe) -> String {
    let mut h = blake3::Hasher::new();
    let mut field = |s: &str| {
        h.update(&(s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    };
    field("universe-v1");
    for f in &universe.files {
        field("file");
        field(&f.path);
        field(&serde_json::to_string(&f.kind).unwrap_or_default());
        field(&f.size.to_string());
        field(f.hash.as_deref().unwrap_or("-"));
        match &f.status {
            Some(s) => field(&serde_json::to_string(s).unwrap_or_default()),
            None => field("pending"),
        }
    }
    for d in &universe.skipped_dirs {
        field("dir");
        field(&d.path);
        field(&serde_json::to_string(&d.rule).unwrap_or_default());
        field(&d.files.to_string());
    }
    format!("univ1-{}", h.finalize().to_hex())
}

/// The tree state of a universe.
pub fn tree_state(root: &Path, universe: &Universe) -> TreeState {
    TreeState {
        commit: head_commit(root),
        universe_hash: universe_hash(universe),
        universe: universe.kind,
        files: universe.file_count(),
        analysed: universe
            .files
            .iter()
            .filter(|f| f.is_pending())
            .map(|f| TreeFile {
                path: f.path.clone(),
                hash: f.hash.clone().unwrap_or_default(),
            })
            .collect(),
    }
}

/// The bundle of a scan that just finished (no claims yet).
pub fn build_bundle(
    scan_id: &str,
    config: &ScanConfig,
    spec_hash: &str,
    tree: TreeState,
    findings: &[Finding],
) -> VerifyBundle {
    let mut b = VerifyBundle {
        format: BUNDLE_FORMAT.to_string(),
        version: BUNDLE_VERSION,
        schema: hunterkai_core::SCHEMA_VERSION.to_string(),
        scan_id: scan_id.to_string(),
        engine_version: hunterkai_core::ENGINE_VERSION.to_string(),
        derivation: Derivation::Cold,
        pipeline: pipeline_key(spec_hash),
        config: BundleConfig::of(config),
        tree,
        candidates: findings.iter().map(BundleCandidate::of).collect(),
        claims: Vec::new(),
        judgements: None,
        digest: String::new(),
    };
    b.seal();
    b
}

/// The claims of a run, from its recorded judgements, in display-id order.
pub fn claims_of(run: &LoadedRun) -> Vec<BundleClaims> {
    let mut ids: Vec<&String> = run.judgements.findings.keys().collect();
    ids.sort_by(|a, b| crate::evidence::display_order(a, b));
    let submission = |s: &crate::evidence::Submission| BundleSubmission {
        judge: s.judge.clone(),
        atoms: s.atoms.clone(),
        not_judged: s.not_judged,
        results: s.checks.clone(),
    };
    ids.into_iter()
        .filter_map(|id| {
            let j = run.judgements.findings.get(id)?;
            let f = run.scanned.iter().find(|f| &f.id == id)?;
            let ev = run.evidence.flow(id);
            Some(BundleClaims {
                finding: id.clone(),
                occurrence_id: f.occurrence_id.clone(),
                witness: ev.map(|e| e.witness.clone()).unwrap_or_default(),
                nodes: ev.map_or_else(Vec::new, |e| e.nodes.iter().map(|n| n.node).collect()),
                hunter: j.hunter.as_ref().map(submission),
                skeptic: j.skeptic.as_ref().map(submission),
                tier: j.tier,
                blocking_cause: j.blocking_cause,
            })
        })
        .collect()
}

/// Why a bundle could not be read or a verification could not run.
#[derive(Debug)]
pub enum VerifyError {
    /// The run has no bundle: an earlier engine version recorded it, or its bundle failed its
    /// MAC check and was dropped.
    Missing,
    /// The bundle cannot be read or is not a valid bundle.
    Invalid(String),
    /// The run state could not be read.
    Damaged(String),
    /// The scan of the checkout was refused (root missing, lock held, ...).
    ScanRefused(String),
    /// The scan of the checkout failed.
    ScanFailed(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::Missing => f.write_str(
                "this scan has no verify bundle in its run state (an earlier engine version \
                 recorded it, or its bundle failed its integrity check and was dropped); scan \
                 again",
            ),
            VerifyError::Invalid(m)
            | VerifyError::Damaged(m)
            | VerifyError::ScanRefused(m)
            | VerifyError::ScanFailed(m) => f.write_str(m),
        }
    }
}

/// Parse and check a bundle's bytes: the format, the version, the scan id and every claim atom
/// (read as strictly as `submit_claims` reads them). The digest is checked by the caller.
pub fn parse_bundle(bytes: &[u8]) -> Result<VerifyBundle, VerifyError> {
    let b: VerifyBundle = serde_json::from_slice(bytes).map_err(|e| {
        VerifyError::Invalid(format!("the bundle is not a valid verify bundle: {e}"))
    })?;
    if b.format != BUNDLE_FORMAT {
        return Err(VerifyError::Invalid(
            "the file is not a HunterKai verify bundle".into(),
        ));
    }
    if b.version != BUNDLE_VERSION {
        return Err(VerifyError::Invalid(format!(
            "bundle format version {} is not supported by this engine (it reads version \
             {BUNDLE_VERSION})",
            b.version
        )));
    }
    if !crate::runs::valid_scan_id(&b.scan_id) {
        return Err(VerifyError::Invalid(
            "the bundle's scan id is not valid".into(),
        ));
    }
    // The engine records each finding once and claims only about its own findings, at most one
    // entry per finding: anything else was not written by it.
    let mut listed: BTreeMap<&str, ()> = BTreeMap::new();
    for c in &b.candidates {
        if listed.insert(c.occurrence_id.as_str(), ()).is_some() {
            return Err(VerifyError::Invalid(format!(
                "the bundle lists the finding {} more than once",
                term_inline(&c.occurrence_id, 64)
            )));
        }
    }
    let mut claimed: BTreeMap<&str, ()> = BTreeMap::new();
    for c in &b.claims {
        if !listed.contains_key(c.occurrence_id.as_str()) {
            return Err(VerifyError::Invalid(format!(
                "the bundle holds claims about {}, a finding it does not list",
                term_inline(&c.occurrence_id, 64)
            )));
        }
        if claimed.insert(c.occurrence_id.as_str(), ()).is_some() {
            return Err(VerifyError::Invalid(format!(
                "the bundle holds the claims about {} more than once",
                term_inline(&c.occurrence_id, 64)
            )));
        }
    }
    for (i, c) in b.claims.iter().enumerate() {
        for s in [&c.hunter, &c.skeptic].into_iter().flatten() {
            if s.atoms.is_empty() {
                continue;
            }
            let value = serde_json::to_value(&s.atoms)
                .map_err(|e| VerifyError::Invalid(format!("claims[{i}]: {e}")))?;
            claims::parse_atoms(&value, MAX_ATOMS)
                .map_err(|e| VerifyError::Invalid(format!("claims[{i}]: {e}")))?;
        }
    }
    Ok(b)
}

/// Read a bundle file (at most [`MAX_BUNDLE_BYTES`]).
pub fn read_bundle_file(path: &Path) -> Result<VerifyBundle, VerifyError> {
    let meta = fs::metadata(path)
        .map_err(|e| VerifyError::Invalid(format!("the bundle cannot be read: {e}")))?;
    if !meta.is_file() {
        return Err(VerifyError::Invalid("the bundle is not a file".into()));
    }
    if meta.len() > MAX_BUNDLE_BYTES {
        return Err(VerifyError::Invalid(format!(
            "the bundle is larger than {MAX_BUNDLE_BYTES} bytes"
        )));
    }
    let bytes = fs::read(path)
        .map_err(|e| VerifyError::Invalid(format!("the bundle cannot be read: {e}")))?;
    if bytes.len() as u64 > MAX_BUNDLE_BYTES {
        return Err(VerifyError::Invalid(format!(
            "the bundle is larger than {MAX_BUNDLE_BYTES} bytes"
        )));
    }
    parse_bundle(&bytes)
}

/// Write a run's bundle (atomically, with its MAC).
pub fn write_bundle(run: &RunDir, bundle: &VerifyBundle) -> Result<(), LedgerError> {
    let bytes = bundle.to_bytes().map_err(LedgerError::Invalid)?;
    run.write_file(BUNDLE_FILE, &bytes)
}

/// The bundle of a stored run, with its claims taken from the run's recorded judgements (the
/// authority on claims) and its digest sealed.
pub fn bundle_of_run(run: &LoadedRun) -> Result<VerifyBundle, VerifyError> {
    let bytes = run
        .run
        .read_file(BUNDLE_FILE, MAX_BUNDLE_BYTES)
        .map_err(|e| VerifyError::Damaged(format!("{BUNDLE_FILE}: {e}")))?
        .ok_or(VerifyError::Missing)?;
    let mut b = parse_bundle(&bytes)?;
    b.claims = claims_of(run);
    b.judgements = (!b.claims.is_empty()).then_some(run.judgements.version);
    b.seal();
    Ok(b)
}

/// Rewrite a run's bundle with the claims its judgements now hold.
pub fn refresh_claims(run: &LoadedRun) -> Result<(), VerifyError> {
    let b = bundle_of_run(run)?;
    write_bundle(&run.run, &b).map_err(|e| VerifyError::Damaged(e.to_string()))
}

/// What a difference is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DifferenceKind {
    /// The bundle's digest does not match its content.
    Bundle,
    /// Another engine version re-derived it.
    Engine,
    /// Another pipeline (spec packs, rules, test-scope rule) re-derived it.
    Pipeline,
    /// The checkout is not the scanned tree.
    Tree,
    /// An analysed file differs, appeared or is gone.
    File,
    /// A finding of the bundle is not re-derived.
    MissingFinding,
    /// The checkout gives a finding the bundle does not have.
    NewFinding,
    /// A finding is re-derived with another value.
    ChangedFinding,
    /// The finding a claim is about is not re-derived with its evidence.
    ClaimEvidence,
    /// A claim atom's result differs.
    ClaimAtom,
    /// The tier the claims give differs.
    ClaimTier,
    /// The re-derivation could not use the configuration the scan used: a route policy kept
    /// outside the tree that was not given again, or a trusted scan re-derived for a caller
    /// that does not trust the checkout.
    Config,
}

/// One difference between a bundle and its re-derivation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Difference {
    pub kind: DifferenceKind,
    /// What differs: an occurrence id, a path, or the name of a bundle field.
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found: Option<String>,
    /// Engine-written.
    pub detail: String,
}

/// What was compared.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checked {
    pub candidates: u64,
    pub claims: u64,
    pub atoms: u64,
    pub files: u64,
}

/// The result of [`verify`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyOutcome {
    /// True when the re-derivation was complete and matches the bundle exactly.
    pub ok: bool,
    /// The bundle's scan.
    pub scan_id: String,
    /// The scan of the checkout that re-derived it.
    pub rescan_id: String,
    pub differences_total: u64,
    /// At most [`MAX_LISTED_DIFFERENCES`].
    pub differences: Vec<Difference>,
    pub checked: Checked,
    /// One sentence for each stage of the re-derivation that failed
    /// ([`hunterkai_report::scan_failures`]): what it would have found was not compared. Absent
    /// when none did.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
}

struct Diffs {
    all: Vec<Difference>,
}

impl Diffs {
    fn push(
        &mut self,
        kind: DifferenceKind,
        subject: &str,
        field: Option<&str>,
        expected: Option<String>,
        found: Option<String>,
        detail: impl Into<String>,
    ) {
        self.all.push(Difference {
            kind,
            subject: subject.to_string(),
            field: field.map(str::to_string),
            expected,
            found,
            detail: detail.into(),
        });
    }
}

fn json_name<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(_) => String::new(),
    }
}

/// The route policy kept outside the tree that the re-derivation read, against the one the scan
/// read (when the bundle names it by hash).
fn compare_policy(expected: &BundleConfig, found: &BundleConfig, d: &mut Diffs) {
    let Some(want) = expected.outside_policy_hash.as_ref() else {
        return;
    };
    if found.outside_policy_hash.as_ref() == Some(want) {
        return;
    }
    d.push(
        DifferenceKind::Config,
        "policy_file",
        Some("hash"),
        Some(want.clone()),
        Some(
            found
                .outside_policy_hash
                .clone()
                .unwrap_or_else(|| "no policy could be read".into()),
        ),
        "the route policy kept outside the tree that was given is not the one the scan read",
    );
}

/// How the re-derivation listed the universe, against the scan: when the two universes were
/// listed two ways (Git's listing guided the scan, and Git could not list the checkout) and so
/// cannot be compared by hash, a `config` difference with subject `universe` says why. Two ways
/// that gave the same universe are no difference.
fn compare_listing(expected: &TreeState, rescan: &ScanOutcome, d: &mut Diffs) {
    let found = &rescan.bundle.tree;
    if expected.universe == found.universe || expected.universe_hash == found.universe_hash {
        return;
    }
    // The ledger row that says why the walk ran alone: `universe:git:<reason>`.
    let prefix = format!("{LAYER_GIT}:");
    let why = rescan
        .ledger
        .layers
        .iter()
        .find_map(|l| l.name.strip_prefix(prefix.as_str()));
    let found_text = match why {
        Some(code) => format!("{} ({code})", json_name(&found.universe)),
        None => json_name(&found.universe),
    };
    d.push(
        DifferenceKind::Config,
        "universe",
        None,
        Some(json_name(&expected.universe)),
        Some(found_text),
        "the scan listed its files with Git's listing of the repository's index, and the \
         re-derivation could not, so the universe hashes are not compared; the analysed files \
         still are",
    );
}

fn compare_tree(expected: &TreeState, found: &TreeState, d: &mut Diffs) {
    if let (Some(a), Some(b)) = (&expected.commit, &found.commit)
        && a != b
    {
        d.push(
            DifferenceKind::Tree,
            "commit",
            None,
            Some(a.clone()),
            Some(b.clone()),
            "the checkout is at another commit",
        );
    }
    if expected.universe_hash == found.universe_hash {
        return;
    }
    // Universes listed two ways have different hashes whatever the files: `compare_listing`
    // says so instead, and the analysed files are still compared one by one.
    if expected.universe == found.universe {
        d.push(
            DifferenceKind::Tree,
            "universe",
            None,
            Some(expected.universe_hash.clone()),
            Some(found.universe_hash.clone()),
            "the checkout's files are not the scanned files",
        );
    }
    let before: BTreeMap<&str, &str> = expected
        .analysed
        .iter()
        .map(|f| (f.path.as_str(), f.hash.as_str()))
        .collect();
    let after: BTreeMap<&str, &str> = found
        .analysed
        .iter()
        .map(|f| (f.path.as_str(), f.hash.as_str()))
        .collect();
    for (path, hash) in &before {
        match after.get(path) {
            None => d.push(
                DifferenceKind::File,
                path,
                None,
                Some((*hash).to_string()),
                None,
                "an analysed file is gone",
            ),
            Some(h) if h != hash => d.push(
                DifferenceKind::File,
                path,
                None,
                Some((*hash).to_string()),
                Some((*h).to_string()),
                "an analysed file changed",
            ),
            Some(_) => {}
        }
    }
    for (path, hash) in &after {
        if !before.contains_key(path) {
            d.push(
                DifferenceKind::File,
                path,
                None,
                None,
                Some((*hash).to_string()),
                "a file is analysed that the scan did not have",
            );
        }
    }
}

fn compare_candidates(expected: &[BundleCandidate], found: &[Finding], d: &mut Diffs) {
    let now: BTreeMap<&str, &Finding> = found
        .iter()
        .map(|f| (f.occurrence_id.as_str(), f))
        .collect();
    let mut seen: BTreeMap<&str, ()> = BTreeMap::new();
    for c in expected {
        seen.insert(c.occurrence_id.as_str(), ());
        let Some(f) = now.get(c.occurrence_id.as_str()) else {
            d.push(
                DifferenceKind::MissingFinding,
                &c.occurrence_id,
                None,
                Some(format!("{} ({}) at {}:{}", c.id, c.rule_id, c.path, c.line)),
                None,
                "the checkout does not give this finding",
            );
            continue;
        };
        let fields: [(&str, String, String); 8] = [
            ("rule_id", c.rule_id.clone(), f.rule_id.clone()),
            ("class", json_name(&c.class), json_name(&f.class)),
            (
                "claim_type",
                json_name(&c.claim_type),
                json_name(&f.claim_type),
            ),
            ("tier", json_name(&c.tier), json_name(&f.tier)),
            (
                "blocking_cause",
                c.blocking_cause.map(|b| json_name(&b)).unwrap_or_default(),
                f.blocking_cause.map(|b| json_name(&b)).unwrap_or_default(),
            ),
            (
                "cone_signature",
                c.cone_signature.clone(),
                f.cone_signature.clone(),
            ),
            (
                "disposition",
                json_name(&c.disposition),
                json_name(&f.disposition),
            ),
            ("scope", c.scope.id().to_string(), f.scope.id().to_string()),
        ];
        for (field, a, b) in fields {
            if a != b {
                d.push(
                    DifferenceKind::ChangedFinding,
                    &c.occurrence_id,
                    Some(field),
                    Some(a),
                    Some(b),
                    format!(
                        "{} at {}:{} is re-derived with another {field}",
                        c.id, c.path, c.line
                    ),
                );
            }
        }
    }
    for f in found {
        if !seen.contains_key(f.occurrence_id.as_str()) {
            d.push(
                DifferenceKind::NewFinding,
                &f.occurrence_id,
                None,
                None,
                Some(format!(
                    "{} ({}) at {}:{}",
                    f.id, f.rule_id, f.location.path, f.location.span.start_line
                )),
                "the checkout gives a finding the bundle does not have",
            );
        }
    }
}

/// The atoms of a submission with their node references and witness moved to the re-derived
/// scan: a node of the bundle's slice becomes the node at the same place of the new slice; a node
/// outside the slice becomes node 0 (never valid), and a reference to another scan stays as it
/// was, so an atom that failed before fails again.
fn remap(
    atoms: &[ClaimAtom],
    bundle_scan: &str,
    claim: &BundleClaims,
    rescan: &str,
    ev: &FlowEvidence,
) -> Vec<ClaimAtom> {
    let node = |r: &NodeRef| -> NodeRef {
        if r.scan_id != bundle_scan {
            return r.clone();
        }
        let mapped = claim
            .nodes
            .iter()
            .position(|n| *n == r.node)
            .and_then(|i| ev.nodes.get(i))
            .map_or(0, |n| n.node);
        NodeRef {
            scan_id: rescan.to_string(),
            node: mapped,
        }
    };
    let witness = |w: &String| -> String {
        if *w == claim.witness {
            ev.witness.clone()
        } else {
            w.clone()
        }
    };
    atoms
        .iter()
        .map(|a| match a {
            ClaimAtom::Flows {
                source,
                sink,
                class,
                witness: w,
            } => ClaimAtom::Flows {
                source: node(source),
                sink: node(sink),
                class: *class,
                witness: witness(w),
            },
            ClaimAtom::SourceControlled { source, spec_atom } => ClaimAtom::SourceControlled {
                source: node(source),
                spec_atom: spec_atom.clone(),
            },
            ClaimAtom::ReachesPosition { sink, position } => ClaimAtom::ReachesPosition {
                sink: node(sink),
                position: *position,
            },
            ClaimAtom::NoClassSanitizer { witness: w, class } => ClaimAtom::NoClassSanitizer {
                witness: witness(w),
                class: *class,
            },
            ClaimAtom::Unguarded {
                witness: w,
                guard_kinds,
            } => ClaimAtom::Unguarded {
                witness: witness(w),
                guard_kinds: guard_kinds.clone(),
            },
            ClaimAtom::PathFeasible {
                witness: w,
                condition,
            } => ClaimAtom::PathFeasible {
                witness: witness(w),
                condition: condition.clone(),
            },
            ClaimAtom::PolicyViolation { route, policy_atom } => ClaimAtom::PolicyViolation {
                route: node(route),
                policy_atom: policy_atom.clone(),
            },
            ClaimAtom::NeutralizerAt { node: n, mechanism } => ClaimAtom::NeutralizerAt {
                node: node(n),
                mechanism: mechanism.clone(),
            },
            ClaimAtom::Decline { .. } | ClaimAtom::JudgementNote { .. } => a.clone(),
        })
        .collect()
}

fn compare_claims(
    bundle: &VerifyBundle,
    rescan: &ScanOutcome,
    checked: &mut Checked,
    d: &mut Diffs,
) {
    let by_occurrence: BTreeMap<&str, &Finding> = rescan
        .findings
        .iter()
        .map(|f| (f.occurrence_id.as_str(), f))
        .collect();
    // Claims whose tiers were derived under older outcome rules are derived again under the
    // current ones; a tier that differs only for that reason is listed, and this says why.
    let rules = bundle.judgements.unwrap_or(1);
    if !bundle.claims.is_empty() && rules < crate::evidence::JUDGEMENTS_VERSION {
        d.push(
            DifferenceKind::Engine,
            "judgements",
            None,
            Some(rules.to_string()),
            Some(crate::evidence::JUDGEMENTS_VERSION.to_string()),
            "the claims' tiers were derived under older outcome rules; the engine derives them \
             under the current ones",
        );
    }
    for claim in &bundle.claims {
        checked.claims += 1;
        let subject = claim.occurrence_id.as_str();
        let Some(f) = by_occurrence.get(subject) else {
            d.push(
                DifferenceKind::ClaimEvidence,
                subject,
                None,
                Some(claim.finding.clone()),
                None,
                "the finding the claims are about is not re-derived",
            );
            continue;
        };
        let Some(ev) = rescan.evidence.flow(&f.id) else {
            d.push(
                DifferenceKind::ClaimEvidence,
                subject,
                None,
                Some(claim.witness.clone()),
                None,
                "the finding is re-derived without a witness",
            );
            continue;
        };
        if claim.nodes.len() != ev.nodes.len() {
            d.push(
                DifferenceKind::ClaimEvidence,
                subject,
                Some("nodes"),
                Some(claim.nodes.len().to_string()),
                Some(ev.nodes.len().to_string()),
                "the finding's slice is re-derived with another number of nodes",
            );
        }
        let ctx = ClaimContext {
            scan_id: &rescan.scan_id,
            finding: f,
            evidence: ev,
            scan_nodes: rescan.evidence.nodes,
        };
        let base = (f.tier, f.blocking_cause);
        let mut redo = |role: JudgeRole,
                        s: &BundleSubmission|
         -> (Vec<ClaimAtom>, Vec<AtomCheck>) {
            let atoms = remap(&s.atoms, &bundle.scan_id, claim, &rescan.scan_id, ev);
            let checks = ctx.check_atoms(role, &atoms);
            checked.atoms += atoms.len() as u64;
            if s.results.len() != s.atoms.len() {
                d.push(
                    DifferenceKind::ClaimAtom,
                    subject,
                    Some("results"),
                    Some(s.atoms.len().to_string()),
                    Some(s.results.len().to_string()),
                    "the bundle records another number of results than atoms",
                );
            }
            for (i, check) in checks.iter().enumerate() {
                let recorded = s.results.get(i).map(|r| r.verified);
                if recorded != Some(check.verified) {
                    d.push(
                        DifferenceKind::ClaimAtom,
                        subject,
                        Some(&format!("atoms[{i}]")),
                        recorded.map(|v| if v { "verified" } else { "not verified" }.to_string()),
                        Some(
                            if check.verified {
                                "verified"
                            } else {
                                "not verified"
                            }
                            .to_string(),
                        ),
                        format!(
                            "the engine re-checks this {} atom with another result",
                            match role {
                                JudgeRole::Hunter => "hunter",
                                JudgeRole::Skeptic => "skeptic",
                            }
                        ),
                    );
                }
            }
            (atoms, checks)
        };
        let guarded = !f.guards_on_chop.is_empty();
        let hunter = claim.hunter.as_ref().map(|s| {
            let (atoms, checks) = redo(JudgeRole::Hunter, s);
            match s.not_judged {
                Some(reason) => claims::not_judged_outcome(base, reason),
                None => claims::hunter_outcome(base, &s.judge, &atoms, &checks, guarded),
            }
        });
        let objection = claim.skeptic.as_ref().map_or(ObjectionState::None, |s| {
            let (atoms, _) = redo(JudgeRole::Skeptic, s);
            if s.not_judged.is_none() {
                ctx.objection_state(&atoms)
            } else {
                ObjectionState::None
            }
        });
        let (tier, cause) = claims::combine(base, hunter, &objection);
        if tier != claim.tier || cause != claim.blocking_cause {
            let name = |t: Tier, c: Option<BlockingCause>| match c {
                Some(c) => format!("{} ({})", json_name(&t), json_name(&c)),
                None => json_name(&t),
            };
            d.push(
                DifferenceKind::ClaimTier,
                subject,
                Some("tier"),
                Some(name(claim.tier, claim.blocking_cause)),
                Some(name(tier, cause)),
                format!(
                    "the claims about {} give another tier when the engine derives it again",
                    claim.finding
                ),
            );
        }
    }
}

/// Scan `root` again with the bundle's configuration and compare everything the bundle says
/// with what the scan derives.
///
/// `trusted` is the caller's own decision about the checkout, as for a scan: a bundle is data
/// anyone can hand over, so it never makes its re-derivation trusted. A bundle of a trusted scan
/// re-derives trusted only when the caller trusts the checkout too; otherwise the checkout's
/// in-tree review records are ignored and a `config` difference says so.
///
/// The universe is listed the way the bundle says its scan listed it, with the first `git` on
/// this process's search path when that was with Git's listing ([`verify_with_git`] names
/// another).
pub fn verify(
    engine: &Engine,
    bundle: &VerifyBundle,
    root: &Path,
    policy_file: Option<&Path>,
    trusted: bool,
    progress: &dyn Progress,
) -> Result<(VerifyOutcome, ScanOutcome), VerifyError> {
    verify_with_git(engine, bundle, root, policy_file, trusted, None, progress)
}

/// [`verify`], with `git` naming the Git program the re-derivation may run (an absolute path
/// outside the checkout; `None`: the first `git` on this process's search path).
///
/// A bundle whose universe the walk built alone re-derives with Git's listing turned off, so the
/// same tree gives the same universe hash wherever Git is. A bundle whose universe Git's listing
/// guided re-derives with it; when Git cannot list the checkout (missing, too old, failing or
/// past a bound), a `config` difference with subject `universe` says so, and the universe hashes
/// are not compared, since they were built two ways.
pub fn verify_with_git(
    engine: &Engine,
    bundle: &VerifyBundle,
    root: &Path,
    policy_file: Option<&Path>,
    trusted: bool,
    git: Option<&Path>,
    progress: &dyn Progress,
) -> Result<(VerifyOutcome, ScanOutcome), VerifyError> {
    let mut d = Diffs { all: Vec::new() };
    if !bundle.digest_holds() {
        d.push(
            DifferenceKind::Bundle,
            "digest",
            None,
            Some(bundle.digest.clone()),
            Some(bundle.compute_digest()),
            "the bundle was changed after the engine wrote it",
        );
    }
    if bundle.engine_version != hunterkai_core::ENGINE_VERSION {
        d.push(
            DifferenceKind::Engine,
            "engine_version",
            None,
            Some(bundle.engine_version.clone()),
            Some(hunterkai_core::ENGINE_VERSION.to_string()),
            "another engine version re-derives the bundle",
        );
    }
    let specs = scan::builtin_specs().map_err(VerifyError::ScanFailed)?;
    let now = pipeline_key(specs.pipeline_hash());
    if bundle.pipeline != now {
        d.push(
            DifferenceKind::Pipeline,
            "pipeline",
            None,
            Some(bundle.pipeline.key.clone()),
            Some(now.key),
            "another pipeline (spec packs, misuse rules or test-scope rule) re-derives the bundle",
        );
    }
    let mut config = bundle.config.to_scan_config();
    if bundle.config.trusted && !trusted {
        config.trusted = false;
        d.push(
            DifferenceKind::Config,
            "trusted",
            None,
            Some("trusted".into()),
            Some("not trusted".into()),
            "the scan was trusted, and this checkout was not trusted for the re-derivation, so \
             its in-tree dismissals, baseline and ignore markers were not honoured",
        );
    }
    if bundle.config.outside_policy {
        match policy_file {
            Some(file) => config.policy_file = Some(file.to_string_lossy().into_owned()),
            None => d.push(
                DifferenceKind::Config,
                "policy_file",
                None,
                Some("a route policy kept outside the tree".into()),
                Some("none".into()),
                "the scan read a route policy kept outside the tree, and none was given to \
                 re-derive it with",
            ),
        }
    }
    let listing = GitListingOptions {
        enabled: bundle.tree.universe == UniverseKind::Git,
        git: git.map(Path::to_path_buf),
        ..GitListingOptions::default()
    };
    let rescan =
        scan::scan_with_listing(engine, root, &config, None, &listing, progress).map_err(|e| {
            match e {
                scan::ScanError::Refused(m) => VerifyError::ScanRefused(m),
                scan::ScanError::Failed(m) => VerifyError::ScanFailed(m),
            }
        })?;
    let mut checked = Checked {
        candidates: bundle.candidates.len() as u64,
        files: bundle.tree.analysed.len() as u64,
        ..Checked::default()
    };
    if policy_file.is_some() {
        compare_policy(&bundle.config, &rescan.bundle.config, &mut d);
    }
    compare_listing(&bundle.tree, &rescan, &mut d);
    compare_tree(&bundle.tree, &rescan.bundle.tree, &mut d);
    compare_candidates(&bundle.candidates, &rescan.findings, &mut d);
    compare_claims(bundle, &rescan, &mut checked, &mut d);
    let total = d.all.len() as u64;
    d.all.truncate(MAX_LISTED_DIFFERENCES);
    let failures = rescan.summary.failures.clone();
    let outcome = VerifyOutcome {
        ok: total == 0 && failures.is_empty(),
        scan_id: bundle.scan_id.clone(),
        rescan_id: rescan.scan_id.clone(),
        differences_total: total,
        differences: d.all,
        checked,
        failures,
    };
    Ok((outcome, rescan))
}

/// The engine-rendered summary of an outcome: plain text, every repository string escaped.
pub fn outcome_text(o: &VerifyOutcome, max_chars: usize) -> (String, bool) {
    use std::fmt::Write as _;
    let mut s = String::new();
    let c = &o.checked;
    if !o.failures.is_empty() {
        let _ = writeln!(
            s,
            "verify: the re-derivation of scan {} was not complete. {}",
            term_inline(&o.scan_id, 128),
            term_inline(&o.failures.join(" "), 2_000)
        );
    }
    if o.ok {
        let _ = writeln!(
            s,
            "verify: scan {} was re-derived as scan {} with no difference: {} findings, {} claims \
             and {} claim atoms re-checked over {} analysed files. This says the results follow \
             from the code; it does not mean the code is secure.",
            term_inline(&o.scan_id, 128),
            term_inline(&o.rescan_id, 128),
            c.candidates,
            c.claims,
            c.atoms,
            c.files
        );
    } else if o.differences_total == 0 {
        let _ = writeln!(
            s,
            "verify: what was re-derived, as scan {}, has no difference. This does not say that \
             the results follow from the code.",
            term_inline(&o.rescan_id, 128)
        );
    } else {
        let _ = writeln!(
            s,
            "verify: scan {} re-derived as scan {} differs in {} {}:",
            term_inline(&o.scan_id, 128),
            term_inline(&o.rescan_id, 128),
            o.differences_total,
            if o.differences_total == 1 {
                "place"
            } else {
                "places"
            }
        );
        for diff in &o.differences {
            let mut line = format!(
                "  {} {}",
                json_name(&diff.kind),
                term_inline(&diff.subject, 400)
            );
            if let Some(field) = &diff.field {
                let _ = write!(line, " {}", term_inline(field, 64));
            }
            let _ = write!(line, ": {}", diff.detail);
            if diff.expected.is_some() || diff.found.is_some() {
                let show = |v: &Option<String>| {
                    v.as_deref()
                        .map_or_else(|| "nothing".to_string(), |x| term_inline(x, 400))
                };
                let _ = write!(
                    line,
                    " (expected {}, found {})",
                    show(&diff.expected),
                    show(&diff.found)
                );
            }
            let _ = writeln!(s, "{line}");
        }
        let listed = o.differences.len() as u64;
        if o.differences_total > listed {
            let _ = writeln!(s, "  and {} more differences", o.differences_total - listed);
        }
    }
    crate::evidence::cut_chars(&s, max_chars)
}

/// The commit `HEAD` names, read from the files of a `.git` directory at the root (never through
/// a symbolic link, never running Git). `None` when there is no such directory, `HEAD` names a
/// branch with no commit yet, or anything is not as Git writes it.
pub fn head_commit(root: &Path) -> Option<String> {
    let git = root.join(".git");
    if !fs::symlink_metadata(&git).ok()?.file_type().is_dir() {
        return None;
    }
    let head = read_small(&git.join("HEAD"), MAX_REF_BYTES)?;
    let head = head.trim();
    if is_commit_id(head) {
        return Some(head.to_string());
    }
    let name = head.strip_prefix("ref: ")?.trim();
    if !is_ref_name(name) {
        return None;
    }
    let mut loose = git.clone();
    for part in name.split('/') {
        loose.push(part);
        if fs::symlink_metadata(&loose)
            .ok()
            .is_some_and(|m| m.file_type().is_symlink())
        {
            return None;
        }
    }
    if let Some(text) = read_small(&loose, MAX_REF_BYTES) {
        let id = text.trim();
        return is_commit_id(id).then(|| id.to_string());
    }
    let packed = read_small(&git.join("packed-refs"), MAX_PACKED_REFS_BYTES)?;
    packed.lines().find_map(|line| {
        let (id, r) = line.split_once(' ')?;
        (r.trim() == name && is_commit_id(id)).then(|| id.to_string())
    })
}

/// A regular file (not a link) of at most `limit` bytes, as UTF-8.
fn read_small(path: &Path, limit: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > limit {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    if bytes.len() as u64 > limit {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// 40 or 64 lowercase hex digits.
fn is_commit_id(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A branch reference as Git writes it: `refs/heads/...` of plain components.
fn is_ref_name(s: &str) -> bool {
    s.len() <= 255
        && s.starts_with("refs/")
        && s.split('/').all(|c| {
            !c.is_empty()
                && c != "."
                && c != ".."
                && !c.starts_with('.')
                && c.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> TreeState {
        TreeState {
            commit: None,
            universe_hash: "univ1-a".into(),
            universe: UniverseKind::Filesystem,
            files: 1,
            analysed: vec![TreeFile {
                path: "app.py".into(),
                hash: "h".into(),
            }],
        }
    }

    fn bundle() -> VerifyBundle {
        build_bundle(
            "s-0000000000000001",
            &ScanConfig::default(),
            "specs1-x",
            tree(),
            &[],
        )
    }

    #[test]
    fn a_sealed_bundle_holds_its_digest_and_an_edit_breaks_it() {
        let mut b = bundle();
        assert!(b.digest_holds());
        assert!(b.digest.starts_with("bundle1-"));
        let bytes = b.to_bytes().unwrap();
        let back = parse_bundle(&bytes).unwrap();
        assert_eq!(back, b);
        b.tree.files = 2;
        assert!(!b.digest_holds());
    }

    #[test]
    fn foreign_and_hostile_bundles_are_refused() {
        let mut b = bundle();
        b.format = "something-else".into();
        assert!(parse_bundle(&b.to_bytes().unwrap()).is_err());
        let mut b = bundle();
        b.version = 2;
        assert!(parse_bundle(&b.to_bytes().unwrap()).is_err());
        let mut b = bundle();
        b.scan_id = "../../etc".into();
        assert!(parse_bundle(&b.to_bytes().unwrap()).is_err());
        // Unknown fields, deep nesting and garbage are refused, never a panic.
        let mut v = serde_json::to_value(bundle()).unwrap();
        v["extra"] = serde_json::json!(1);
        assert!(parse_bundle(v.to_string().as_bytes()).is_err());
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(parse_bundle(deep.as_bytes()).is_err());
        assert!(parse_bundle(b"\xff\xfe").is_err());
        assert!(parse_bundle(b"").is_err());
    }

    #[test]
    fn an_outside_policy_is_recorded_without_its_path() {
        // Without one, the config holds no `outside_policy` key, as bundles always did.
        let plain = serde_json::to_value(&bundle().config).unwrap();
        assert!(plain.get("outside_policy").is_none(), "{plain}");
        let file = "/home/me/.config/hunterkai/policies/repo/policy.yaml";
        let config = ScanConfig {
            policy_file: Some(file.into()),
            ..ScanConfig::default()
        };
        let b = build_bundle("s-0000000000000001", &config, "specs1-x", tree(), &[]);
        let bytes = b.to_bytes().unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains(file));
        let back = parse_bundle(&bytes).unwrap();
        assert!(back.config.outside_policy);
        // The re-derivation's configuration names no file: `verify` adds the one it is given.
        assert_eq!(back.config.to_scan_config().policy_file, None);
    }

    #[test]
    fn memory_budgets_are_recorded_when_a_scan_sets_them() {
        // At the defaults the config holds neither key, as bundles always did.
        let plain = serde_json::to_value(BundleConfig::of(&ScanConfig::default())).unwrap();
        assert!(plain.get("max_source_bytes").is_none(), "{plain}");
        assert!(plain.get("max_program_values").is_none(), "{plain}");
        let config = ScanConfig {
            max_source_bytes: 4096,
            max_program_values: Some(5000),
            ..ScanConfig::default()
        };
        let b = build_bundle("s-0000000000000001", &config, "specs1-x", tree(), &[]);
        let back = parse_bundle(&b.to_bytes().unwrap()).unwrap();
        assert_eq!(back.config.max_source_bytes, Some(4096));
        assert_eq!(back.config.max_program_values, Some(5000));
        // The re-derivation runs under the same budgets.
        let again = back.config.to_scan_config();
        assert_eq!(again.max_source_bytes, 4096);
        assert_eq!(again.max_program_values, Some(5000));
        let plain = BundleConfig::of(&ScanConfig::default()).to_scan_config();
        assert_eq!(plain.max_source_bytes, DEFAULT_MAX_SOURCE_BYTES);
        assert_eq!(plain.max_program_values, None);
    }

    #[test]
    fn the_pipeline_key_covers_specs_and_rules() {
        let a = pipeline_key("specs1-a");
        let b = pipeline_key("specs1-b");
        assert_ne!(a.key, b.key);
        assert!(a.key.starts_with("pipe1-"));
        assert!(a.rules_hash.starts_with("rules1-"));
        assert_eq!(a, pipeline_key("specs1-a"));
    }

    #[test]
    fn tree_differences_name_each_file() {
        let before = tree();
        let mut after = tree();
        after.universe_hash = "univ1-b".into();
        after.analysed[0].hash = "h2".into();
        after.analysed.push(TreeFile {
            path: "new.py".into(),
            hash: "n".into(),
        });
        let mut d = Diffs { all: Vec::new() };
        compare_tree(&before, &after, &mut d);
        let kinds: Vec<(DifferenceKind, &str)> =
            d.all.iter().map(|x| (x.kind, x.subject.as_str())).collect();
        assert_eq!(
            kinds,
            vec![
                (DifferenceKind::Tree, "universe"),
                (DifferenceKind::File, "app.py"),
                (DifferenceKind::File, "new.py"),
            ]
        );
    }

    #[test]
    fn the_listing_of_the_universe_is_recorded_only_when_git_guided_it() {
        // A walked universe writes no `universe` key: such bundles read as they always did.
        let walked = serde_json::to_value(tree()).unwrap();
        assert!(walked.get("universe").is_none(), "{walked}");
        let back: TreeState = serde_json::from_value(walked).unwrap();
        assert_eq!(back.universe, UniverseKind::Filesystem);
        let mut listed = tree();
        listed.universe = UniverseKind::Git;
        let value = serde_json::to_value(&listed).unwrap();
        assert_eq!(value["universe"], "git");
        assert_eq!(serde_json::from_value::<TreeState>(value).unwrap(), listed);
        // A sealed bundle covers it: changing how the universe was listed breaks the digest.
        let mut b = bundle();
        b.tree.universe = UniverseKind::Git;
        assert!(!b.digest_holds());
    }

    #[test]
    fn universes_listed_two_ways_are_not_compared_by_hash() {
        let mut before = tree();
        before.universe = UniverseKind::Git;
        let mut after = tree();
        after.universe_hash = "univ1-b".into();
        let mut d = Diffs { all: Vec::new() };
        compare_tree(&before, &after, &mut d);
        assert!(d.all.is_empty(), "{:?}", d.all);
        // The analysed files still are.
        after.analysed[0].hash = "h2".into();
        compare_tree(&before, &after, &mut d);
        let kinds: Vec<(DifferenceKind, &str)> =
            d.all.iter().map(|x| (x.kind, x.subject.as_str())).collect();
        assert_eq!(kinds, vec![(DifferenceKind::File, "app.py")]);
    }

    #[test]
    fn head_commits_are_read_only_as_git_writes_them() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(head_commit(dir.path()), None);
        let git = dir.path().join(".git");
        fs::create_dir_all(git.join("refs/heads")).unwrap();
        let id = "0123456789abcdef0123456789abcdef01234567";
        fs::write(git.join("HEAD"), format!("{id}\n")).unwrap();
        assert_eq!(head_commit(dir.path()).as_deref(), Some(id));
        fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        assert_eq!(head_commit(dir.path()), None);
        fs::write(git.join("refs/heads/main"), format!("{id}\n")).unwrap();
        assert_eq!(head_commit(dir.path()).as_deref(), Some(id));
        fs::remove_file(git.join("refs/heads/main")).unwrap();
        fs::write(
            git.join("packed-refs"),
            format!("# pack-refs with: peeled\n{id} refs/heads/main\n"),
        )
        .unwrap();
        assert_eq!(head_commit(dir.path()).as_deref(), Some(id));
        for hostile in [
            "ref: refs/heads/../../../outside",
            "ref: /etc/passwd",
            "ref: refs/heads/a\\..\\b",
            "not a ref",
        ] {
            fs::write(git.join("HEAD"), hostile).unwrap();
            assert_eq!(head_commit(dir.path()), None, "{hostile}");
        }
        fs::write(git.join("HEAD"), "x".repeat(10_000)).unwrap();
        assert_eq!(head_commit(dir.path()), None);
    }

    #[test]
    fn a_differing_outcome_lists_each_difference_escaped() {
        let o = VerifyOutcome {
            ok: false,
            scan_id: "s-1".into(),
            rescan_id: "s-2".into(),
            differences_total: 2,
            differences: vec![Difference {
                kind: DifferenceKind::File,
                subject: "evil\u{1b}[31m.py".into(),
                field: None,
                expected: Some("a".into()),
                found: None,
                detail: "an analysed file is gone".into(),
            }],
            checked: Checked::default(),
            failures: Vec::new(),
        };
        let (text, cut) = outcome_text(&o, 10_000);
        assert!(!cut);
        assert!(text.contains("differs in 2 places"));
        assert!(text.contains("and 1 more differences"));
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn a_rederivation_that_was_not_complete_never_reads_as_a_match() {
        let mut o = VerifyOutcome {
            ok: false,
            scan_id: "s-1".into(),
            rescan_id: "s-2".into(),
            differences_total: 0,
            differences: Vec::new(),
            checked: Checked::default(),
            failures: vec!["The search for data flows failed.".into()],
        };
        let (text, _) = outcome_text(&o, 10_000);
        assert!(
            text.starts_with(
                "verify: the re-derivation of scan s-1 was not complete. The search for data \
                 flows failed.\n"
            ),
            "{text}"
        );
        assert!(text.contains("This does not say that the results follow from the code."));
        assert!(!text.contains("with no difference"), "{text}");
        // A summary without a failure has no such field, and one without the field has none.
        o.failures.clear();
        let mut value = serde_json::to_value(&o).unwrap();
        assert!(value.get("failures").is_none(), "{value}");
        value["failures"] = serde_json::json!(["x"]);
        let back: VerifyOutcome = serde_json::from_value(value).unwrap();
        assert_eq!(back.failures, ["x"]);
    }
}
