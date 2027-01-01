//! One scan, end to end: universe, parse and lower (in supervised workers), flow, misuse,
//! tiering, finding records, coverage ledger, reports and run state.
//!
//! ```text
//! universe ─▶ workers: parse ─▶ lower ─▶ misuse ─▶ flow (bind, taint, witnesses)
//!          ─▶ tiers ─▶ records ─▶ dispositions ─▶ slices ─▶ ledger ─▶ run state and reports
//! ```
//!
//! * The scan takes the repository's scan lock and creates `runs/<scan id>/` in the state
//!   directory, which must lie outside the scanned tree.
//! * The analysis workers ([`crate::supervisor`]) parse, lower and check every code,
//!   workflow, configuration and manifest file. A crashing file costs a worker and is a `crashed`
//!   row; nothing a file does stops the scan.
//! * The flow analysis runs on all lowered modules with the built-in spec packs, and the route
//!   inventory ([`crate::inventory`]) runs on the program it binds. Should either ever fail, the
//!   scan still completes, with its layers marked `unavailable` in the ledger. The reports and
//!   the scan summary then say what failed ([`ScanSummary::failures`]), and no command that ran
//!   the scan ends like one that ran a clean scan.
//! * The route policy is read before the analysis (its declared checks shape the inventory);
//!   when one is in force, each violation is a finding held at Plausible.
//! * Run state is written through `hunterkai-ledger`, every file atomically with its MAC:
//!   `findings.jsonl`, `coverage.json`, `evidence.json`, `inventory.json`, `meta.json`,
//!   `verify.json` (the verify bundle, [`crate::verify`]), `timings.json`, the reports, and
//!   `scan.json` last, which marks the run complete.
//! * Every scan also writes `profile.json` ([`crate::profile`]), where its time and memory went
//!   per stage and per flow sub-stage: a measurement of the run, never part of a deterministic
//!   output.
//! * A diff scan ([`scan_with_diff`]) reads its change set on a thread while the workers run,
//!   then selects the findings that touch it ([`crate::diff`]); the selection travels in the
//!   report metadata, so every report of the run lists the selected findings only.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use hunterkai_core::atoms::SinkPosition;
use hunterkai_core::config::{Mode, ScanConfig};
use hunterkai_core::inventory::RouteInventory;
use hunterkai_core::ledger::{
    CandidateTotals, ClassRow, ConfigRow, CoverageLedger, FileStatus, FileTotals, UniverseKind,
};
use hunterkai_core::record::{Finding, FindingScope};
use hunterkai_core::{ByteRange, Derivation, FileKind, Lang, LangFamily, Tier};
use hunterkai_flow::FlowOptions;
use hunterkai_ir::{Export, ExportTarget, Module, ValueKind};
use hunterkai_ledger::{
    LedgerError, RepoState, ReportKind, RunDir, ScanId, ScanRecord, StateStore,
};
use hunterkai_misuse::{MisuseFinding, ProjectUses, RefusedName, SecretSpan};
use hunterkai_report::{ColumnTable, LineShape, ScanMeta};
use hunterkai_specs::SpecSet;
use hunterkai_universe::changes::end_python_lines;
use hunterkai_universe::{GitListingOptions, Universe, UniverseFile, UniverseOptions};
use serde::{Deserialize, Serialize};

use crate::budgets::{self, SourceBudget};
use crate::coverage::{self, NOT_ANALYSED_LOCKFILE, ScanAccount};
use crate::development;
use crate::diff::{self, DiffRequest, DiffSummary};
use crate::evidence::{
    self, EVIDENCE_FILE, EVIDENCE_VERSION, RedactedFiles, RunEvidence, SliceInput, TIMINGS_FILE,
};
use crate::graph;
use crate::inline::InlineIgnore;
use crate::inventory::findings::{self as policy_findings, PolicyContext};
use crate::inventory::policy::{self, PolicyInput};
use crate::inventory::{self, InventoryOptions, LedgerAccount};
use crate::packages;
use crate::parallel;
use crate::pool_size;
use crate::profile::{PROFILE_FILE, ProfileInput, ProfileWork, ScanProfiler, ScanStage};
use crate::program_facts::ProgramFacts;
use crate::progress::{Phase, Progress, Update};
use crate::records::{self, FileTexts};
use crate::references;
use crate::release::{IR_RELEASE, RESULT_RELEASE, Releases};
use crate::reports::{self, ReportFormat, ReportRequest};
use crate::review::ReviewCounts;
use crate::seeds::SeedData;
use crate::setting_defaults;
use crate::start_files;
use crate::supervisor::{self, PoolConfig, PoolStats, RestartBudget};
use crate::test_data::{self, ModuleUses};
use crate::test_scope::{self, BuildExcluded, TestScope};
use crate::tiering::HeldRules;
use crate::trust::InTree;
use crate::verify::{self, VerifyBundle};
use crate::wire::{FileJob, JobSettings, NativePath};

/// File name of the report metadata inside a run directory.
pub const META_FILE: &str = "meta.json";

/// Most worker processes of one scan.
pub const MAX_WORKERS: usize = 64;

/// How long one file may parse before the parse is stopped (a capped row).
pub const PARSE_LIMIT: Duration = Duration::from_secs(30);

/// How long slow files may take each of the scan's threads ([`crate::pool_size::threads`]) before
/// the queries of the code rules get less time on each further file (see [`crate::supervisor`]).
pub const SLOW_FILES_BUDGET: Duration = Duration::from_secs(180);

/// [`SLOW_FILES_BUDGET`]. Debug builds read `HUNTERKAI_SLOW_FILES_BUDGET_MS` so tests can spend it
/// quickly; release builds have no such override.
fn slow_files_budget() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var("HUNTERKAI_SLOW_FILES_BUDGET_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        return Duration::from_millis(ms);
    }
    SLOW_FILES_BUDGET
}

/// How long the supervisor waits for a worker's answer on one file before stopping it.
pub const FILE_LIMIT: Duration = Duration::from_secs(60);

/// After this long on one file a worker ends itself, in case its supervisor is gone.
pub const WATCHDOG: Duration = Duration::from_secs(120);

/// How long the supervisor waits for one file: [`FILE_LIMIT`]. Debug builds read
/// `HUNTERKAI_FILE_LIMIT_MS` so tests can drive the hang path quickly (with the workers' fault
/// injection, see [`crate::worker`]); release builds have no such override.
fn file_limit() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var("HUNTERKAI_FILE_LIMIT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        return Duration::from_millis(ms.max(1));
    }
    FILE_LIMIT
}

/// How long a new worker may take to load its rules and report ready.
pub const STARTUP_LIMIT: Duration = Duration::from_secs(60);

/// How long the supervisor waits for a new worker to report ready: [`STARTUP_LIMIT`]. Debug
/// builds read `HUNTERKAI_WORKER_STARTUP_MS` so tests can drive the slow-start path quickly;
/// release builds have no such override.
fn startup_limit() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var("HUNTERKAI_WORKER_STARTUP_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        return Duration::from_millis(ms.max(1));
    }
    STARTUP_LIMIT
}

/// Worker restarts after crashes allowed in every scan, however few files it has analysed.
pub const RESTART_FLOOR: u32 = 16;

/// Files analysed without a crash that earn one more worker restart. One per file: a scan keeps
/// isolating crashing files until the workers crash on more files than they analyse.
pub const FILES_PER_RESTART: u32 = 1;

/// The restarts every scan allows: [`RESTART_FLOOR`]. Debug builds read
/// `HUNTERKAI_RESTART_FLOOR` so tests can reach systematic failure with few files; release builds
/// have no such override.
fn restart_floor() -> u32 {
    #[cfg(debug_assertions)]
    if let Some(n) = std::env::var("HUNTERKAI_RESTART_FLOOR")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
    {
        return n;
    }
    RESTART_FLOOR
}

/// The smallest memory cap of a worker process, in MiB: a worker needs about this much for its
/// rules, its 64 MiB analysis stack and one ordinary file. A smaller configured cap is raised to
/// it.
pub const MIN_WORKER_MEMORY_MIB: u64 = 256;

/// The memory cap of each worker process, in MiB: the configured
/// [`ScanConfig::max_memory_mib`], at least [`MIN_WORKER_MEMORY_MIB`].
pub fn worker_memory_mib(config: &ScanConfig) -> u64 {
    config.max_memory_mib.max(MIN_WORKER_MEMORY_MIB)
}

/// The built-in spec packs, loaded once per process.
pub fn builtin_specs() -> Result<&'static SpecSet, String> {
    static SPECS: OnceLock<Result<SpecSet, String>> = OnceLock::new();
    SPECS
        .get_or_init(|| SpecSet::builtin().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(Clone::clone)
}

/// The position each sink atom requires, by atom id.
fn sink_positions(specs: &SpecSet) -> BTreeMap<String, Option<SinkPosition>> {
    specs
        .packs()
        .iter()
        .flat_map(|p| p.sinks.iter())
        .map(|s| (s.id.clone(), s.position))
        .collect()
}

/// What a scan needs from its process.
pub struct Engine {
    /// The state directory.
    pub state: StateStore,
    /// The engine binary, run as `<program> worker` for the analysis workers.
    pub worker_program: PathBuf,
}

/// Counts by tier, strongest first, without zero counts.
pub fn tier_counts<'a>(tiers: impl Iterator<Item = &'a Tier>) -> CandidateTotals {
    let mut by: BTreeMap<Tier, u64> = BTreeMap::new();
    for t in tiers {
        *by.entry(*t).or_default() += 1;
    }
    let by_tier: Vec<(Tier, u64)> = by.into_iter().filter(|(_, n)| *n > 0).collect();
    CandidateTotals {
        total: by_tier.iter().map(|(_, n)| n).sum(),
        by_tier,
    }
}

/// The summary a scan returns (`docs/rpc.md`, section 3.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    pub schema: String,
    pub engine_version: String,
    pub mode: Mode,
    pub trusted: bool,
    pub universe: UniverseKind,
    /// How the results were derived: `cold` for every scan today (`warm` is reserved for a
    /// later cache).
    #[serde(default)]
    pub derivation: Derivation,
    pub files: FileTotals,
    pub findings: CandidateTotals,
    pub candidates: CandidateTotals,
    pub wall_ms: u64,
    /// Findings in test scope, by tier: counted in `findings`, left out of the default views
    /// ([`crate::test_scope`]).
    #[serde(default)]
    pub test_scope: CandidateTotals,
    /// What the in-tree review records did ([`crate::review`]).
    #[serde(default)]
    pub review: ReviewCounts,
    /// Set for a diff scan: what it compared and what it selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<DiffSummary>,
    /// Sinks reached by taint whose (sink, class) group got no witness, so no finding: the
    /// ledger's `sinks_without_witness` rows. Absent when there are none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub sinks_without_witness: u64,
    /// The scheme of the run's occurrence ids
    /// ([`hunterkai_core::occurrence::OCCURRENCE_SCHEME`]).
    #[serde(default)]
    pub occurrence_scheme: String,
    /// Python and JavaScript/TypeScript files of the tree, analysed or not
    /// ([`hunterkai_report::source_files`]). Zero: there was no program to check. Absent in a
    /// summary an earlier engine wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_files: Option<u64>,
    /// Sentences a client shows beside the counts, which would mislead without them
    /// ([`hunterkai_report::scan_notices`]), those of `failures` first, and the rules held for
    /// review among the findings outside test scope, in a diff scan among those it selected
    /// ([`hunterkai_report::held_rules_statement`]). Absent when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<String>,
    /// One sentence for each stage of the scan that failed and left findings out
    /// ([`hunterkai_report::scan_failures`]). Absent when none did.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl ScanSummary {
    /// The summary of a finished run. `meta` says what a diff scan compared and selected, and which
    /// rules are held for a part of their findings.
    pub fn of(
        record: &ScanRecord,
        findings: &[Finding],
        ledger: &CoverageLedger,
        meta: &ScanMeta,
    ) -> ScanSummary {
        let diff = meta.diff.as_ref();
        // A report of a diff scan has the selected findings only.
        let reported =
            |f: &&Finding| diff.is_none_or(|scope| scope.selection(&f.occurrence_id).is_some());
        ScanSummary {
            schema: hunterkai_core::SCHEMA_VERSION.to_string(),
            engine_version: record.engine_version.clone(),
            mode: record.mode,
            trusted: record.trusted,
            universe: record.universe,
            derivation: record.derivation,
            files: ledger.totals,
            findings: tier_counts(findings.iter().map(|f| &f.tier)),
            candidates: ledger.candidates.clone(),
            wall_ms: record.wall_ms,
            test_scope: tier_counts(
                findings
                    .iter()
                    .filter(|f| f.scope == FindingScope::Test)
                    .map(|f| &f.tier),
            ),
            review: ReviewCounts::of(findings, ledger),
            diff: diff.map(|scope| diff::summary(scope, findings)),
            sinks_without_witness: ledger.sinks_without_witness.len() as u64,
            occurrence_scheme: record.occurrence_scheme.clone(),
            source_files: Some(hunterkai_report::source_files(ledger)),
            notices: hunterkai_report::scan_notices(ledger)
                .into_iter()
                .chain(hunterkai_report::held_rules_statement(
                    findings
                        .iter()
                        .filter(|f| f.scope != FindingScope::Test)
                        .filter(reported),
                    &meta.held_through_functions,
                ))
                .collect(),
            failures: hunterkai_report::scan_failures(ledger),
        }
    }
}

/// Measurements of one run (`timings.json`). Not part of any deterministic record.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Timings {
    pub wall_ms: u64,
    pub universe_ms: u64,
    pub analysis_ms: u64,
    pub flow_ms: u64,
    pub records_ms: u64,
    pub write_ms: u64,
    /// Files in the universe.
    pub files: u64,
    /// Files sent to the analysis workers.
    pub analysed_files: u64,
    /// The analysis workers the scan may use at a time ([`crate::pool_size`]).
    pub workers: u32,
    /// Threads that read, sniffed and hashed the universe's files: the scan's thread count when
    /// it gives one, otherwise one per core, and one for a small tree
    /// ([`hunterkai_universe::read_threads`]).
    #[serde(default)]
    pub io_threads: u32,
    pub workers_started: u32,
    pub worker_restarts: u32,
    pub worker_crashes: u32,
    pub worker_hangs: u32,
    /// Workers that stopped at the memory cap.
    pub worker_memory_stops: u32,
    pub files_isolated: u32,
    /// A diff scan: how long reading the change set took, on its own thread while the workers
    /// ran.
    #[serde(default)]
    pub change_set_ms: u64,
    /// A diff scan: how long the scan waited for the change set after the analysis, and spent
    /// selecting findings.
    #[serde(default)]
    pub diff_ms: u64,
}

/// A finished scan.
pub struct ScanOutcome {
    pub scan_id: String,
    pub summary: ScanSummary,
    pub findings: Vec<Finding>,
    pub ledger: CoverageLedger,
    pub evidence: RunEvidence,
    pub record: ScanRecord,
    pub timings: Timings,
    pub repo: RepoState,
    pub run: RunDir,
    /// The run's verify bundle, as written to its run state.
    pub bundle: VerifyBundle,
    /// The route inventory, with the route policy's state.
    pub routes: RouteInventory,
}

/// Why a scan did not complete.
#[derive(Debug)]
pub enum ScanError {
    /// The scan could not run: the root is missing or not a directory, the state directory lies
    /// inside it, the scan lock is held, or an exclude pattern is invalid.
    Refused(String),
    /// The engine failed (an engine bug, or the state directory could not be written).
    Failed(String),
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScanError::Refused(m) | ScanError::Failed(m) => f.write_str(m),
        }
    }
}

fn state_error(e: LedgerError) -> ScanError {
    ScanError::Failed(format!("the run state could not be written: {e}"))
}

impl From<LedgerError> for ScanError {
    fn from(e: LedgerError) -> ScanError {
        state_error(e)
    }
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// The display name of a root: its last component.
fn root_name(root: &Path) -> String {
    root.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Whether a test asked for `stage` to fail (`HUNTERKAI_SCAN_FAULTS`, names separated by `;`), so
/// that tests can drive what a scan does then: `imports` (the import resolution), `flows` (the
/// search for data flows) or `routes` (the route inventory). Debug builds only.
#[cfg(debug_assertions)]
pub(crate) fn injected_fault(stage: &str) -> bool {
    std::env::var("HUNTERKAI_SCAN_FAULTS").is_ok_and(|v| v.split(';').any(|f| f == stage))
}

/// Release builds inject nothing.
#[cfg(not(debug_assertions))]
#[inline(always)]
pub(crate) fn injected_fault(_stage: &str) -> bool {
    false
}

/// How the scanned modules refer to each other, as adjacency lists by report index.
#[derive(Default)]
struct ReportLinks {
    /// `imports[k]` lists the reports whose modules the module of report `k` imports.
    imports: Vec<Vec<usize>>,
    /// `loads[k]` lists the reports whose modules the module of report `k` imports or names
    /// in a string, and the prefix groups it loads from (`hunterkai_flow::ModuleLinks::loads`):
    /// the modules reached from it are the modules that run when it does. Entries past the
    /// reports are the prefix groups, in the order of `hunterkai_flow::ModuleLinks`.
    loads: Vec<Vec<usize>>,
    /// `named[k]` lists the reports whose modules the module of report `k` imports, or names in a
    /// string that is no entry of a collection (`hunterkai_flow::ModuleLinks::named_outright`).
    named: Vec<Vec<usize>>,
    /// Per report, the loads of its module whose target the code does not say
    /// (`hunterkai_flow::ModuleLinks::computed_loads`).
    computed_loads: Vec<u64>,
    /// Per report, the names in the imports of its module that lead to no module of the scan
    /// (`hunterkai_flow::ModuleLinks::unresolved`).
    unresolved: Vec<Vec<hunterkai_ir::Text>>,
    /// The bounds the naming of modules in strings reached (`hunterkai_flow::ModuleLinks::capped`).
    capped: Vec<hunterkai_flow::CappedStage>,
}

/// The imports and the names of modules in strings between the scanned modules. Each report
/// keeps its module: the modules are lent to the resolution and put back. `None` when the
/// resolution failed: then nothing is known to be reached through an import, and the callers
/// say so.
fn report_links(
    reports: &mut [crate::files::FileReport],
    specs: &SpecSet,
    opts: &FlowOptions,
) -> Option<ReportLinks> {
    let mut owners: Vec<usize> = Vec::new();
    let mut modules: Vec<Module> = Vec::new();
    for (k, r) in reports.iter_mut().enumerate() {
        if let Some(m) = r.module.take() {
            owners.push(k);
            modules.push(m);
        }
    }
    let resolved = if injected_fault("imports") {
        None
    } else {
        catch_unwind(AssertUnwindSafe(|| {
            hunterkai_flow::module_links(&modules, specs, opts)
        }))
        .ok()
    };
    let n = reports.len();
    let lent = modules.len();
    // Node `i` of a module graph as a node of the report graph: a module's report, or, past the
    // modules, the same prefix group past the reports.
    let node = |i: usize| -> Option<usize> {
        match i.checked_sub(lent) {
            None => owners.get(i).copied(),
            Some(group) => n.checked_add(group),
        }
    };
    let by_report = |edges: &[Vec<usize>]| -> Vec<Vec<usize>> {
        let groups = edges.len().saturating_sub(lent);
        let mut out: Vec<Vec<usize>> = vec![Vec::new(); n.saturating_add(groups)];
        for (i, targets) in edges.iter().enumerate() {
            let Some(from) = node(i).and_then(|k| out.get_mut(k)) else {
                continue;
            };
            from.extend(targets.iter().filter_map(|&j| node(j)));
        }
        out
    };
    let links = resolved.map(|l| {
        let mut computed_loads = vec![0u64; n];
        for (&k, &loads) in owners.iter().zip(&l.computed_loads) {
            if let Some(slot) = computed_loads.get_mut(k) {
                *slot = loads;
            }
        }
        let imports = by_report(&l.imports);
        let loads = by_report(&l.loads());
        let named = by_report(&l.named_outright());
        let mut unresolved = vec![Vec::new(); n];
        for (&k, names) in owners.iter().zip(l.unresolved) {
            if let Some(slot) = unresolved.get_mut(k) {
                *slot = names;
            }
        }
        ReportLinks {
            imports,
            loads,
            named,
            computed_loads,
            unresolved,
            capped: l.capped,
        }
    });
    for (k, m) in owners.into_iter().zip(modules) {
        if let Some(r) = reports.get_mut(k) {
            r.module = Some(m);
        }
    }
    links
}

/// The reports (by index) marked by `marked` that production code (every module not marked)
/// imports, directly or through other marked modules.
fn imported_by_production(
    reports: &[crate::files::FileReport],
    edges: &[Vec<usize>],
    marked: &dyn Fn(usize, &crate::files::FileReport) -> bool,
) -> Vec<usize> {
    let roots = reports
        .iter()
        .enumerate()
        .filter(|(k, r)| r.module.is_some() && !marked(*k, r))
        .map(|(k, _)| k);
    let reached = test_scope::reached_from(edges, roots);
    reports
        .iter()
        .enumerate()
        .filter(|(k, r)| r.module.is_some() && marked(*k, r) && reached.get(*k) == Some(&true))
        .map(|(k, _)| k)
        .collect()
}

/// Does the file name of a module, or a class it defines, say that it holds fixtures or helpers of
/// tests? The uses between the modules decide whether it does (`test_scope::fixtures_of_tests`).
/// One that a host runs by its place is a part of the application, though no code uses it.
fn is_fixture_module(path: &str, module: Option<&Module>, own: &OwnPackages<'_>) -> bool {
    (hunterkai_misuse::is_fixture_module_path(path)
        || hunterkai_misuse::is_test_helper_path(path)
        || module.is_some_and(|module| own.defines_factory(module)))
        && !(hunterkai_misuse::is_function_path(path) && module.is_some_and(exports_function))
}

/// Does a module export a function under a name that a host asks for?
fn exports_function(module: &Module) -> bool {
    // `module.exports = (request, response) => ...`. An object holds the names it exports.
    let is_whole = |export: &Export| {
        let ExportTarget::Value { value } = export.target else {
            return false;
        };
        let body = module.functions.first();
        let value = body.and_then(|body| body.values.get(value as usize));
        &*export.name == "*"
            && value.is_some_and(|value| !matches!(value.kind, ValueKind::Container { .. }))
    };
    let is_one = |name: &str| hunterkai_misuse::is_function_export(name);
    if module.lang == Some(Lang::Python) {
        module.bindings.iter().any(|binding| is_one(&binding.name))
    } else {
        let mut exports = module.exports.iter();
        exports.any(|export| is_one(&export.name) || is_whole(export))
    }
}

/// The names by which Python code of the scan can import code of the scan, worked out when a
/// module imports a package that makes data for tests: one of these may be the project's own.
struct OwnPackages<'a> {
    universe: &'a Universe,
    names: OnceCell<BTreeSet<&'a str>>,
}

impl<'a> OwnPackages<'a> {
    fn new(universe: &'a Universe) -> Self {
        OwnPackages {
            universe,
            names: OnceCell::new(),
        }
    }

    /// Does a Python module define a class that makes data for tests, with a package for that?
    fn defines_factory(&self, module: &Module) -> bool {
        let imports_package = || {
            module.imports.iter().any(|import| {
                hunterkai_misuse::is_test_data_package(&import.module)
                    && !self.has(import.module.split('.').next().unwrap_or_default())
            })
        };
        module.lang == Some(Lang::Python)
            && !module.classes.is_empty()
            && imports_package()
            && module.classes.iter().any(|class| {
                let function = module.functions.get(class.def_func as usize);
                let bases = class.bases.iter();
                bases
                    .filter_map(|&base| last_name(module, function?.values.get(base as usize)?))
                    .any(hunterkai_misuse::is_test_data_class)
            })
    }

    /// Can `name`, the first part of a module's name, be one of the scan? Python looks for it in
    /// the folder the program starts from, which may be any that is no package by itself.
    fn has(&self, name: &str) -> bool {
        let names = self.names.get_or_init(|| {
            let folder_of = |path: &'a str| path.rsplit_once('/').map_or("", |(folder, _)| folder);
            let files = || self.universe.files.iter().map(|f| f.path.as_str());
            let packages: BTreeSet<&str> = files()
                .filter_map(|path| path.strip_suffix("/__init__.py"))
                .collect();
            let mut names: BTreeSet<&str> = BTreeSet::new();
            let mut folders: BTreeSet<&str> = BTreeSet::new();
            for path in files().filter_map(|path| path.strip_suffix(".py")) {
                let mut path = path.strip_suffix("/__init__").unwrap_or(path);
                while !path.is_empty() && folders.insert(path) {
                    if !packages.contains(folder_of(path)) {
                        names.insert(path.rsplit('/').next().unwrap_or(path));
                    }
                    path = folder_of(path);
                }
            }
            names
        });
        names.contains(name)
    }
}

/// The last part of the name by which a value of a module speaks of a class.
fn last_name<'m>(module: &'m Module, value: &'m hunterkai_ir::Value) -> Option<&'m str> {
    match &value.kind {
        ValueKind::Global { name } | ValueKind::Field { name, .. } => Some(name),
        ValueKind::Import { import } => {
            let import = module.imports.get(*import as usize)?;
            Some(import.member.as_ref().unwrap_or(&import.local))
        }
        ValueKind::Class { class } => Some(&module.classes.get(*class as usize)?.name),
        _ => None,
    }
}

/// The modules that are fixtures and helpers of tests (`test_scope::fixtures_of_tests`), without
/// those with a sign that is weaker than the name of a module of fixtures and that something
/// starts by itself. What such a one uses is used by production code.
///
/// `reports` holds the module of each node that is one.
fn unstarted_fixtures_of_tests(
    universe: &Universe,
    reports: &[crate::files::FileReport],
    roles: &mut [Option<test_scope::ModuleRole<'_>>],
    edges: &[Vec<usize>],
) -> Vec<usize> {
    let fixtures = test_scope::fixtures_of_tests(roles, edges);
    let asked: BTreeSet<&str> = fixtures
        .iter()
        .filter_map(|&k| roles.get(k).copied().flatten())
        .map(|role| role.path)
        .filter(|path| !hunterkai_misuse::is_fixture_module_path(path))
        .collect();
    let started = if asked.is_empty() {
        BTreeSet::new()
    } else {
        // What a test starts is no code of the application.
        let modules = reports.iter().zip(&*roles).filter_map(|(r, role)| {
            let role = (*role).filter(|role| !role.test_code)?;
            Some((role.path, r.module.as_ref()?))
        });
        let texts = modules
            .flat_map(|(path, module)| packages::texts_in(module).map(move |text| (path, text)));
        start_files::started(universe, &asked, texts)
    };
    if started.is_empty() {
        return fixtures;
    }
    for role in roles.iter_mut().flatten() {
        role.fixture_name &= !started.contains(role.path);
    }
    test_scope::fixtures_of_tests(roles, edges)
}

/// What the analysis workers found, gathered per file.
#[derive(Default)]
struct Gathered {
    modules: Vec<Module>,
    secrets: BTreeMap<String, Vec<SecretSpan>>,
    misuse: Vec<(String, MisuseFinding)>,
    ignores: BTreeMap<String, Vec<InlineIgnore>>,
    /// The names that a file only refuses the value of.
    refused: BTreeMap<String, Vec<RefusedName>>,
    partial: BTreeMap<String, Vec<ByteRange>>,
    /// Project configuration files whose module-path aliases were not all read, as ledger
    /// `config` rows.
    config: Vec<ConfigRow>,
}

/// Run one scan of `root`.
pub fn scan(
    engine: &Engine,
    root: &Path,
    config: &ScanConfig,
    progress: &dyn Progress,
) -> Result<ScanOutcome, ScanError> {
    scan_with_diff(engine, root, config, None, progress)
}

/// Run one scan of `root`; with `diff`, a diff scan: the whole tree is analysed, and the reports
/// list the findings that touch the change set (`docs/engine-design.md`, section 10).
pub fn scan_with_diff(
    engine: &Engine,
    root: &Path,
    config: &ScanConfig,
    diff: Option<&DiffRequest>,
    progress: &dyn Progress,
) -> Result<ScanOutcome, ScanError> {
    scan_with_listing(
        engine,
        root,
        config,
        diff,
        &GitListingOptions::default(),
        progress,
    )
}

/// Run one scan of `root` (a diff scan with `diff`, as [`scan_with_diff`]), with `listing`
/// saying how the file universe may use Git's listing (`hunterkai_universe::listing`): whether
/// at all, and which Git program to run (by default the first `git` on this process's search
/// path).
pub fn scan_with_listing(
    engine: &Engine,
    root: &Path,
    config: &ScanConfig,
    diff: Option<&DiffRequest>,
    listing: &GitListingOptions,
    progress: &dyn Progress,
) -> Result<ScanOutcome, ScanError> {
    if let Some(request) = diff {
        request.check().map_err(ScanError::Refused)?;
    }
    let started = Instant::now();
    let mut profile = ScanProfiler::start();
    let started_at = hunterkai_ledger::time::now_rfc3339();
    let specs = builtin_specs().map_err(|e| ScanError::Failed(format!("spec packs: {e}")))?;

    let canonical = std::fs::canonicalize(root)
        .map_err(|e| ScanError::Refused(format!("the scan root cannot be opened: {e}")))?;
    if !canonical.is_dir() {
        return Err(ScanError::Refused(
            "the scan root is not a directory".into(),
        ));
    }
    let repo = engine.state.repository(&canonical).map_err(|e| match e {
        LedgerError::StateInsideTree { .. } => ScanError::Refused(
            "the state directory lies inside the scanned tree; state must live outside it".into(),
        ),
        other => ScanError::Failed(format!("the state directory cannot be used: {other}")),
    })?;
    let _lock = repo.lock_scan().map_err(|e| match e {
        LedgerError::Busy { .. } => {
            ScanError::Refused(format!("another scan of this tree is running ({e})"))
        }
        other => ScanError::Failed(format!("the scan lock cannot be taken: {other}")),
    })?;
    let (scan_id, run) = create_run(&repo)?;
    let id = scan_id.as_str().to_string();
    let report = |phase: Phase, done: u64, total: Option<u64>| {
        progress.update(Update {
            scan_id: id.clone(),
            phase,
            done,
            total,
        });
    };
    report(Phase::Started, 0, None);

    profile.enter(ScanStage::Universe);
    // Universe.
    let t = Instant::now();
    let universe_options = UniverseOptions {
        git: listing.clone(),
        ..UniverseOptions::default()
    };
    let shared_universe = Arc::new(
        hunterkai_universe::enumerate_with_options(&canonical, config, &universe_options)
            .map_err(|e| ScanError::Refused(e.to_string()))?,
    );
    let universe: &Universe = &shared_universe;
    // Git applied but could not guide the walk: the ledger's `universe:git:<reason>` row says
    // so too.
    if let Some(message) = universe.git.fallback_message() {
        eprintln!("hunterkai-engine: {message}");
    }
    // A diff scan reads its change set while the analysis runs.
    let pending_changes =
        diff.map(|request| diff::start(Arc::clone(&shared_universe), request, config.trusted));
    let file_count = universe.file_count();
    report(Phase::Universe, file_count, Some(file_count));
    let universe_ms = ms(t.elapsed());
    let io_threads = hunterkai_universe::read_threads(config, universe.files.len());

    profile.enter(ScanStage::Configuration);
    // In-tree configuration and analysis jobs. The route policy comes first: the checks it
    // declares shape the route inventory.
    let mut in_tree = InTree::load(&canonical, config.trusted);
    let loaded_policy = policy::load(&PolicyInput {
        root: &canonical,
        trusted: config.trusted,
        policy_file: config.policy_file.as_deref().map(Path::new),
    });
    let mut statuses: Vec<Option<FileStatus>> = vec![None; universe.files.len()];
    let mut jobs: Vec<FileJob> = Vec::new();
    // The files to analyse go to the workers in universe order (path order) while their bytes
    // fit in the scan's analysed-source budget (`crate::budgets`).
    let mut source_budget = SourceBudget::new(config.max_source_bytes);
    // The code of a packed script stays unread, but a key of a known format opens the same service
    // wherever it stands: the text is searched for one, as that of a file of no known language.
    let mut packed_budget = SourceBudget::new(config.max_source_bytes);
    for (i, f) in universe.files.iter().enumerate() {
        if !f.is_pending() {
            if crate::files::is_packed_script(f.status.as_ref()) && packed_budget.admit(f.size) {
                jobs.push(FileJob {
                    id: u32::try_from(i).unwrap_or(u32::MAX),
                    path: f.path.clone(),
                    abs: NativePath::new(&f.abs),
                    kind: FileKind::Other,
                    size: f.size,
                    hash: f.hash.clone(),
                    imported_by_production: false,
                    answers: Vec::new(),
                    reported: Vec::new(),
                });
            }
            continue;
        }
        let analysed = f.kind.is_code()
            || matches!(
                f.kind,
                FileKind::Workflow | FileKind::Config | FileKind::Manifest
            );
        if analysed && !source_budget.admit(f.size) {
            statuses[i] = Some(source_budget.status());
        } else if analysed {
            jobs.push(FileJob {
                id: u32::try_from(i).unwrap_or(u32::MAX),
                path: f.path.clone(),
                abs: NativePath::new(&f.abs),
                kind: f.kind,
                size: f.size,
                hash: f.hash.clone(),
                imported_by_production: false,
                answers: Vec::new(),
                reported: Vec::new(),
            });
        } else {
            let what = if f.kind == FileKind::Lockfile {
                NOT_ANALYSED_LOCKFILE
            } else {
                f.kind.as_str()
            };
            statuses[i] = Some(FileStatus::NotAnalysed {
                what: what.to_string(),
            });
        }
    }

    // The misuse rule catalog (class statements, secret masking) compiles while the workers run.
    let prewarm = std::thread::Builder::new()
        .name("rule-catalog".into())
        .spawn(move || coverage::builtin_class_rows(specs).len())
        .ok();

    profile.enter(ScanStage::Workers);
    // Parse, lower and misuse rules, in supervised workers.
    let t = Instant::now();
    let total_jobs = jobs.len() as u64;
    report(Phase::Parse, 0, Some(total_jobs));
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let threads = pool_size::threads(config, cores);
    let source_bytes = jobs.iter().map(|j| j.size).fold(0, u64::saturating_add);
    let workers = pool_size::workers(config, cores, source_bytes);
    let memory_mib = worker_memory_mib(config);
    let pool = PoolConfig {
        program: engine.worker_program.clone(),
        workers,
        most_workers: threads,
        max_batch_files: 16,
        max_batch_bytes: 8 << 20,
        file_limit: file_limit(),
        startup_limit: startup_limit(),
        slow_files_budget: slow_files_budget(),
        restarts: RestartBudget {
            floor: restart_floor(),
            files_per_restart: FILES_PER_RESTART,
        },
        memory_cap: memory_mib.saturating_mul(1024 * 1024),
        settings: JobSettings {
            max_depth: config.max_depth,
            parse_limit_ms: ms(PARSE_LIMIT),
            query_limit_ms: ms(hunterkai_misuse::QUERY_LIMIT),
            watchdog_ms: ms(WATCHDOG),
            questions: Vec::new(),
        },
    };
    let never = AtomicBool::new(false);
    let (mut worker_reports, mut stats) = supervisor::analyse_files(
        &jobs,
        &pool,
        &|done| report(Phase::Parse, done, Some(total_jobs)),
        &never,
    );
    // The module-path aliases of the project's configuration files, in universe order (reports
    // come back in job order, and jobs are in universe order).
    let mut flow_options = FlowOptions {
        path_aliases: worker_reports
            .iter_mut()
            .flat_map(|r| std::mem::take(&mut r.path_aliases))
            .collect(),
        // The flow analysis shares its work out over the scan's threads.
        threads,
        ..FlowOptions::default()
    };
    // The values the flow analysis's program holds (`crate::budgets`); the import resolution
    // below builds its program under the same bound.
    flow_options.bounds.max_program_values = budgets::program_values(config);
    // Test, fixture and example files that production code imports are checked again with the
    // misuse rules that skip such paths: a `tests/` path must not hide code the application runs.
    // Not when the workers already failed systematically (a fresh pool would fail the same way):
    // those files keep the rows they have, and the misuse layer row says the check is capped.
    // The same imports keep such files out of test scope (`crate::test_scope`).
    let report_path = |r: &crate::files::FileReport| {
        universe
            .files
            .get(r.id as usize)
            .map_or("", |f| f.path.as_str())
    };
    profile.enter(ScanStage::Imports);
    // TypeScript sources the project's build leaves out, from what its configuration files and
    // package manifests say. Whether production code imports or names them is known with the
    // imports.
    let build_facts: BTreeMap<String, crate::files::BuildFacts> = worker_reports
        .iter_mut()
        .filter_map(|r| {
            let facts = r.build.take()?;
            Some((report_path(r).to_string(), facts))
        })
        .collect();
    let mut build_excluded = BuildExcluded::left_out_by_build(
        universe.files.iter().map(|f| (f.path.as_str(), f.kind)),
        &build_facts,
    );
    drop(build_facts);
    let own_packages = OwnPackages::new(universe);
    let test_modules = worker_reports
        .iter()
        .any(|r| r.module.is_some() && test_scope::is_test_path(report_path(r)));
    // Secrets in the classes of test cases and factories, wherever these lie.
    let test_data = test_data::may_decide(
        worker_reports.iter().filter_map(|r| r.module.as_ref()),
        worker_reports
            .iter()
            .filter(|r| !r.non_production && !test_scope::is_test_path(report_path(r)))
            .flat_map(|r| r.misuse.iter().map(|m| (report_path(r), m))),
    );
    let needs_imports = !build_excluded.files().is_empty()
        || test_modules
        || test_data.any()
        || worker_reports.iter().any(|r| {
            let path = report_path(r);
            r.module.is_some() && hunterkai_misuse::is_test_helper_path(path)
        })
        || worker_reports.iter().any(|r| {
            let says_fixtures =
                || is_fixture_module(report_path(r), r.module.as_ref(), &own_packages);
            r.module.is_some() && (r.non_production || (!r.misuse.is_empty() && says_fixtures()))
        });
    let (mut links, imports_failed) = if needs_imports {
        match report_links(&mut worker_reports, specs, &flow_options) {
            Some(links) => (links, false),
            None => (ReportLinks::default(), true),
        }
    } else {
        (ReportLinks::default(), false)
    };
    // Without the imports, no file on a non-production path is known to be imported by
    // production code, so none of them is checked again with the production misuse rules.
    let imports_unresolved = if imports_failed {
        worker_reports
            .iter()
            .filter(|r| r.module.is_some() && r.non_production)
            .count() as u64
    } else {
        0
    };
    if imports_failed {
        eprintln!(
            "hunterkai-engine: the imports between modules could not be resolved, so test, \
             fixture and example files that production code imports were not told apart from \
             test code (the test-scope ledger row is capped)"
        );
    }
    if imports_unresolved > 0 {
        eprintln!(
            "hunterkai-engine: {imports_unresolved} test, fixture or example files were not \
             checked again with the production misuse rules, though production code may import \
             them: the imports between modules could not be resolved (the misuse ledger row is \
             capped)"
        );
    }
    let imported =
        imported_by_production(&worker_reports, &links.imports, &|_, r| r.non_production);
    // A module production code names in a string (one it loads by name) runs when production
    // code does, as one it imports: it is not test code either.
    let imported_test_paths: Vec<String> =
        imported_by_production(&worker_reports, &links.loads, &|_, r| {
            test_scope::is_test_path(report_path(r))
        })
        .into_iter()
        .filter_map(|k| worker_reports.get(k).map(|r| report_path(r).to_string()))
        .collect();
    // A file the build leaves out that production code imports or names, directly or through
    // other files that are not production code, runs with it. A file without a module cannot be
    // told.
    if !build_excluded.files().is_empty() {
        let reached: BTreeSet<&str> =
            imported_by_production(&worker_reports, &links.loads, &|_, r| {
                let path = report_path(r);
                test_scope::is_test_path(path) || build_excluded.contains(path)
            })
            .into_iter()
            .filter_map(|k| worker_reports.get(k).map(report_path))
            .collect();
        let lowered: BTreeSet<&str> = worker_reports
            .iter()
            .filter(|r| r.module.is_some())
            .map(report_path)
            .collect();
        build_excluded.retain(|path| lowered.contains(path) && !reached.contains(path));
    }
    // Modules that read as fixtures or helpers of tests and that tests alone use, by path, with
    // their language. The rules for production code ran on them, as on any file; what these found
    // there is left out once the routes are known.
    let mut roles: Vec<Option<test_scope::ModuleRole<'_>>> = worker_reports
        .iter()
        .map(|r| {
            let path = report_path(r);
            r.module.is_some().then(|| test_scope::ModuleRole {
                path,
                test_code: r.non_production || test_scope::is_test_path(path),
                build_tool: hunterkai_misuse::is_build_tool_path(path),
                fixture_name: is_fixture_module(path, r.module.as_ref(), &own_packages),
            })
        })
        .collect();
    // Code may import a module by a name that leads to no file by itself. Without all these uses
    // nothing is left out for what the tests alone use, so they are asked where that matters.
    let with_findings = || worker_reports.iter().filter(|r| !r.misuse.is_empty());
    let is_asked = test_data.any()
        || roles
            .iter()
            .flatten()
            .any(|m| m.fixture_name && !m.test_code)
        || with_findings().any(|r| hunterkai_misuse::speaks_of_seeds(report_path(r)));
    let uses = if is_asked {
        let named: Vec<Option<packages::ModuleUse<'_>>> = worker_reports
            .iter()
            .zip(&roles)
            .map(|(r, role)| Some((r.module.as_ref()?, role.as_ref()?.test_code)))
            .collect();
        let link = |edges: &mut _| packages::link(universe, &named, &links.unresolved, edges);
        let linked = link(&mut links.loads);
        match test_data.settings {
            true => linked.and(link(&mut links.named)),
            false => linked,
        }
    } else {
        Ok(())
    };
    let test_fixtures: BTreeMap<&str, LangFamily> = match uses {
        Ok(()) => unstarted_fixtures_of_tests(universe, &worker_reports, &mut roles, &links.loads)
            .into_iter()
            .filter_map(|k| {
                let r = worker_reports.get(k)?;
                Some((report_path(r), r.module.as_ref()?.lang?.family()))
            })
            .collect(),
        Err(_) => BTreeMap::new(),
    };
    // The programs that fill the database for development and tests, as far as the uses between
    // the modules tell. The other files are asked once the test scope is known.
    let mut seeds = match uses {
        Ok(()) => SeedData::find(
            universe,
            &roles,
            &links.loads,
            with_findings().map(report_path),
        ),
        Err(_) => SeedData::default(),
    };
    let module_uses = (test_data.any() && !imports_failed && uses.is_ok()).then(|| ModuleUses {
        modules: roles
            .iter()
            .map(|role| role.map(|role| (role.path.to_string(), role.test_code)))
            .collect(),
        uses: std::mem::take(&mut links.loads),
        named: std::mem::take(&mut links.named),
    });
    drop(roles);
    let computed_by_report = std::mem::take(&mut links.computed_loads);
    let mut link_capped = std::mem::take(&mut links.capped);
    link_capped.extend(uses.err().map(|e| e.capped()));
    drop(links);
    let imported_unchecked = if stats.stopped {
        imported.len() as u64
    } else {
        0
    };
    if imported_unchecked > 0 {
        eprintln!(
            "hunterkai-engine: {imported_unchecked} test or fixture files that production code \
             imports were not checked again with the production misuse rules: the analysis \
             workers had stopped"
        );
    }
    profile.enter(ScanStage::ImportedTestCode);
    if !imported.is_empty() && !stats.stopped {
        let again: Vec<FileJob> = imported
            .iter()
            .filter_map(|&k| jobs.get(k))
            .map(|job| FileJob {
                imported_by_production: true,
                ..job.clone()
            })
            .collect();
        let (reports, more) = supervisor::analyse_files(&again, &pool, &|_| {}, &never);
        stats.absorb(&more);
        for (&k, r) in imported.iter().zip(reports) {
            if let Some(slot) = worker_reports.get_mut(k) {
                *slot = r;
            }
        }
    }
    // The test scope is known once the imports are, before the flow analysis: sources in test
    // code start root causes of their own there, and calls in production code never resolve to
    // test code. It is empty for the analysis when the imports were not all known, since a test
    // path production code imports cannot be told apart.
    let mut tests = TestScope::new(
        universe.files.iter().map(|f| f.path.as_str()),
        imported_test_paths.iter().map(String::as_str),
        stats.stopped || imports_failed,
    );
    if stats.stopped || imports_failed {
        build_excluded.imports_incomplete();
    }
    // Loads in production code whose module the code does not say: such a load may run a module
    // on a test path that stays in test scope. Counted when the scan has modules on test paths.
    let computed_loads: Option<u64> = test_modules.then(|| {
        worker_reports
            .iter()
            .zip(&computed_by_report)
            .filter(|(r, _)| r.module.is_some() && !tests.contains(report_path(r)))
            .map(|(_, &loads)| loads)
            .fold(0u64, u64::saturating_add)
    });
    flow_options.test_code_files = tests.test_code_files();
    flow_options.test_scope_files = tests.scope_files();
    profile.enter(ScanStage::SettingDefaults);
    let settings_unasked = setting_defaults::check_again(
        &jobs,
        &mut worker_reports,
        &imported,
        universe,
        &pool,
        &mut stats,
        &never,
    );
    if settings_unasked > 0 {
        eprintln!(
            "hunterkai-engine: {settings_unasked} files with findings that a setting holds back \
             were not checked against what the other files give the setting: the analysis \
             workers had stopped (the misuse ledger row is capped)"
        );
    }
    profile.enter(ScanStage::Gather);
    let analysis_ms = ms(t.elapsed());
    let mut g = Gathered::default();
    // A misuse finding can depend on a use elsewhere in the project. Files and directories no
    // worker read count too: a use they may hold keeps such findings.
    let mut project_uses = ProjectUses::default();
    for (f, early) in universe.files.iter().zip(&statuses) {
        if let Some(status) = f.status.as_ref().or(early.as_ref()) {
            project_uses.add_file(f.kind, status, None);
        }
    }
    for dir in &universe.skipped_dirs {
        project_uses.add_skipped_dir(dir.rule);
    }
    for r in worker_reports {
        let i = r.id as usize;
        let Some(f) = universe.files.get(i) else {
            continue;
        };
        if !f.is_pending() {
            // A packed script keeps its row, and says nothing about the project.
            if !r.secrets.is_empty() {
                g.secrets.insert(f.path.clone(), r.secrets);
            }
            let found = r.misuse.into_iter().map(|m| (f.path.clone(), m));
            g.misuse.extend(found);
            continue;
        }
        match &r.status {
            FileStatus::Partial { ranges, .. } => {
                g.partial.insert(f.path.clone(), ranges.clone());
            }
            // The local rules failed on a file whose module the flow analysis reads: no part of
            // the file counts as analysed completely.
            FileStatus::Crashed { .. } if r.module.is_some() => {
                let whole_file = ByteRange {
                    start: 0,
                    end: u32::MAX,
                };
                g.partial.insert(f.path.clone(), vec![whole_file]);
            }
            _ => {}
        }
        project_uses.add_file(f.kind, &r.status, r.project_uses.as_deref());
        statuses[i] = Some(r.status);
        if let Some(m) = r.module {
            g.modules.push(m);
        }
        flow_options.decisions.extend(r.decisions);
        if !r.secrets.is_empty() {
            g.secrets.insert(f.path.clone(), r.secrets);
        }
        g.misuse
            .extend(r.misuse.into_iter().map(|m| (f.path.clone(), m)));
        in_tree.add_inline(&f.path, &r.ignores, r.ignores_capped);
        if !r.ignores.is_empty() {
            g.ignores.insert(f.path.clone(), r.ignores);
        }
        if !r.refused.is_empty() {
            g.refused.insert(f.path.clone(), r.refused);
        }
        if let Some(state) = r.config_state {
            g.config.push(ConfigRow {
                path: f.path.clone(),
                state,
            });
        }
    }
    references::find(
        &mut project_uses,
        g.misuse.iter().map(|(_, m)| m),
        universe,
        &tests,
    );
    g.misuse.retain(|(path, m)| project_uses.keeps(path, m));
    let settings = development::ask(
        g.misuse.iter().map(|(path, m)| (path.as_str(), m)),
        &g.refused,
        universe,
        &tests,
    );
    for (path, m) in &mut g.misuse {
        settings.hold(path, m);
    }
    link_capped.extend(development::capped(&settings));
    if let Some(uses) = module_uses.filter(|_| !stats.stopped) {
        let findings = g.misuse.iter_mut().map(|(path, m)| (path.as_str(), m));
        let secrets =
            test_data::decide(findings, &g.modules, specs, &flow_options, &uses, test_data);
        tests.add_secrets(secrets);
    }
    seeds.ask(universe, &tests);
    for (path, m) in &mut g.misuse {
        seeds.hold(path, m);
    }
    link_capped.extend(seeds.capped());
    report(Phase::Lower, g.modules.len() as u64, Some(total_jobs));

    profile.enter(ScanStage::Flow);
    let flow_watch = profile.watch_flow();
    // Flow, and the route inventory on the program it binds.
    let t = Instant::now();
    report(Phase::Bind, 0, None);
    let module_count = g.modules.len() as u64;
    let lowering_bounds = coverage::lowering_bounds(&g.modules);
    let inventory_options = InventoryOptions {
        declared_checks: loaded_policy.declared_checks(),
        ..InventoryOptions::default()
    };
    // The lowered modules and the analysis's own tables are freed on threads of their own while
    // the scan builds its records and writes its reports; the scan waits for them before it
    // returns, when `releases` is dropped (`crate::release`).
    let releases = Releases::new();
    let (mut flow, route_build) = match inventory::analyse_releasing(
        &g.modules,
        specs,
        &flow_options,
        &inventory_options,
        &releases,
    ) {
        Some((flow, build)) => (Some(flow), build),
        None => (None, None),
    };
    profile.flow_done(flow_watch);
    // What the ids and signatures of the findings read of the program, while the IR is here.
    let pointers = flow.iter().flat_map(|f| &f.assists);
    let mut facts = ProgramFacts::read(
        flow.as_ref().map_or(&[], |f| &f.candidates),
        pointers
            .map(|p| (p.location.path.as_str(), p.location.span))
            .chain(g.misuse.iter().map(|(path, m)| (path.as_str(), m.span))),
        route_build.as_ref().map(|b| &b.inventory),
        &g.modules,
        &g.secrets,
    );
    releases.later(IR_RELEASE, std::mem::take(&mut g.modules));
    // The files whose modules the program's values budget left out of the flow analysis.
    if let Some(flow) = &flow {
        budgets::mark_left_out_modules(
            &mut statuses,
            universe,
            &flow.left_out_modules,
            flow_options.bounds.max_program_values,
        );
    }
    profile.enter(ScanStage::RoutePolicy);
    let mut routes = route_build
        .as_ref()
        .map_or_else(RouteInventory::empty, |b| b.inventory.clone());
    routes.policy = loaded_policy.summary.clone();
    let in_force = loaded_policy.in_force().filter(|_| route_build.is_some());
    let (violations, policy_work) = match in_force {
        Some(p) => {
            let (v, work) = policy::violations(&routes, p);
            (v, Some(work))
        }
        None => (Vec::new(), None),
    };
    routes.policy.violations = u32::try_from(violations.len()).unwrap_or(u32::MAX);
    // The policy has read the paths as they are; from here on they are only shown.
    link_capped.extend(records::mask_names(&mut routes, flow.as_mut(), &g.misuse));
    // A file that registers a route runs with the application, whatever its name says, so what
    // the rules found in these files stays when some route may not be known. A framework without
    // a model leaves the routes of its own language unknown.
    let all_read = route_build.as_ref().is_some_and(|b| b.knows_every_route())
        && flow.as_ref().is_some_and(|f| f.left_out_modules.is_empty());
    if all_read && !test_fixtures.is_empty() {
        let unread: BTreeSet<LangFamily> = flow
            .iter()
            .flat_map(|flow| inventory::with_unread_routes(flow, specs))
            .map(|framework| framework.family)
            .collect();
        let registering: BTreeSet<&str> = routes
            .routes
            .iter()
            .map(|r| r.registration.path.as_str())
            .chain(routes.unresolved.iter().map(|u| u.location.path.as_str()))
            .collect();
        let of_tests: BTreeSet<&str> = test_fixtures
            .iter()
            .filter(|(path, language)| !unread.contains(language) && !registering.contains(*path))
            .map(|(path, _)| *path)
            .collect();
        let before = g.misuse.len();
        g.misuse.retain(|(path, m)| {
            !of_tests.contains(path.as_str()) || !hunterkai_misuse::is_production_only(&m.rule_id)
        });
        // A flow into a helper of tests is in test scope for the same reasons.
        let left_out = before - g.misuse.len();
        tests = tests.with_modules_of_tests(&of_tests, left_out as u64, |path| {
            hunterkai_misuse::is_test_helper_path(path)
        });
    }
    let flow_ms = ms(t.elapsed());
    report(
        Phase::Misuse,
        g.misuse.len() as u64,
        Some(g.misuse.len() as u64),
    );

    profile.enter(ScanStage::Records);
    // Records, tiers, dispositions and slices.
    if let Some(t) = prewarm {
        let _ = t.join();
    }
    let t = Instant::now();
    let candidate_count = flow.as_ref().map_or(0, |f| f.candidates.len());
    report(
        Phase::Tier,
        0,
        Some((candidate_count + g.misuse.len()) as u64),
    );
    let texts = FileTexts::new(universe, &g.secrets);
    facts.read_checks(&texts);
    let mut drafts = Vec::with_capacity(candidate_count + g.misuse.len());
    if let Some(flow) = &flow {
        drafts.extend(parallel::map(threads, candidate_count, |i| {
            let c = &flow.candidates[i];
            let test_source = tests.only_source_is_test_code(&c.sink.path, &c.source.path);
            records::flow_draft(i, c, test_source, &facts, &texts)
        }));
    }
    for (path, m) in &g.misuse {
        let partial = g.partial.get(path).map_or(&[][..], Vec::as_slice);
        let statement = texts.reported_statement(path, &m.span, &facts);
        drafts.push(records::misuse_draft(path, m, partial, statement));
    }
    if let Some(flow) = &flow {
        for p in &flow.assists {
            let partial = g
                .partial
                .get(&p.location.path)
                .map_or(&[][..], Vec::as_slice);
            drafts.push(records::assist_draft(p, &texts, partial, &facts));
        }
    }
    // One finding per violation of the route policy in force, with the notes explain prints.
    let policy_start = drafts.len();
    let mut policy_notes_list: Vec<Vec<String>> = Vec::new();
    if let Some(p) = in_force {
        let cx = PolicyContext {
            inventory: &routes,
            policy: p,
            source: routes.policy.source.as_deref().unwrap_or_default(),
            partial: &g.partial,
        };
        let (policy_drafts, notes) = policy_findings::drafts(&cx, &violations, &texts);
        drafts.extend(policy_drafts);
        policy_notes_list = notes;
    }
    records::assign_occurrence_ids(&mut drafts);
    let policy_notes: BTreeMap<String, Vec<String>> = drafts
        .get(policy_start..)
        .unwrap_or_default()
        .iter()
        .map(|d| d.finding.occurrence_id.clone())
        .zip(policy_notes_list)
        .collect();
    let held_rules = HeldRules::of(specs, &hunterkai_misuse::rules());
    let (mut findings, origins) = records::number(drafts, &held_rules);
    // The scope first: a review record written for a finding in test scope never covers one in
    // production scope (`crate::trust`).
    let test_findings = tests.assign(&mut findings);
    let mut notes = in_tree.apply(&mut findings, &g.ignores);
    for f in &findings {
        if let Some(n) = policy_notes.get(&f.occurrence_id) {
            notes
                .entry(f.id.clone())
                .or_default()
                .extend(n.iter().cloned());
        }
    }
    profile.enter(ScanStage::Slices);
    let positions = sink_positions(specs);
    let mut inputs = Vec::new();
    let mut next_node = 1u32;
    if let Some(flow) = &flow {
        for (f, origin) in findings.iter().zip(&origins) {
            let Some(c) = origin.and_then(|i| flow.candidates.get(i)) else {
                continue;
            };
            inputs.push(SliceInput {
                finding: f,
                candidate: c,
                first_node: next_node,
                sink_position: positions.get(&c.sink_atom).copied().flatten(),
                partial: &g.partial,
                checks: origin.and_then(|i| flow.chop_checks.get(i)),
            });
            next_node = next_node.saturating_add(evidence::slice_nodes(f));
        }
    }
    let redacted = RedactedFiles::default();
    let flows = parallel::map(threads, inputs.len(), |i| {
        evidence::build_slice(&inputs[i], &texts, &redacted)
    });
    drop(inputs);
    drop(redacted);
    drop(texts);
    profile.enter(ScanStage::Graph);
    // The call graph and check sites the graph queries read.
    let run_graph = graph::build(&findings, &origins, flow.as_ref(), &flows);
    profile.enter(ScanStage::Diff);
    // A diff scan: the findings that touch the change set.
    let waited = Instant::now();
    let mut change_set_ms = 0;
    let diff_scope = match (diff, pending_changes) {
        (Some(request), Some(pending)) => {
            let (changes, took) = pending.finish();
            change_set_ms = ms(took);
            let base = diff::read_base_results(request.base_results.as_deref());
            let mut scope =
                diff::select(request, &changes, &base, &findings, &origins, flow.as_ref());
            scope.unread_workflows = diff::unread_workflows(&changes, universe, &statuses);
            Some(scope)
        }
        _ => None,
    };
    let diff_ms = ms(waited.elapsed());
    profile.enter(ScanStage::Ledger);
    let classes: Vec<ClassRow> =
        policy_findings::with_policy_classes(coverage::builtin_class_rows(specs), specs);
    // The trust decisions about in-tree configuration come last, so they stand for any path both
    // lists name; the route policy's rows say more about its files than trust alone does.
    let mut config_rows = std::mem::take(&mut g.config);
    config_rows.extend(in_tree.rows());
    config_rows.extend(loaded_policy.rows.iter().cloned());
    let mut ledger = coverage::build_ledger(&ScanAccount {
        universe,
        statuses: &statuses,
        config: config_rows,
        flow: flow.as_ref(),
        jobs: total_jobs,
        modules: module_count,
        misuse_findings: g.misuse.len() as u64,
        imported_unchecked,
        imports_unresolved,
        settings_unasked,
        link_capped: &link_capped,
        pool_stopped: stats.stopped,
        source_bytes_left_out: source_budget.left_out(),
        worker_memory_mib: memory_mib,
        worker_memory_enforced: stats.memory_cap_unenforced.is_none(),
        findings: &findings,
        classes: &classes,
        lowering_bounds,
    })
    .map_err(|e| ScanError::Failed(format!("the coverage ledger does not add up: {e}")))?;
    // The calls in production code that lost a target in test code, when the flow analysis had
    // test code to leave out.
    let calls_left_out = flow
        .as_ref()
        .filter(|_| !flow_options.test_code_files.is_empty())
        .map(|f| f.counters.test_code_calls_left_out);
    tests.add_ledger_rows(&mut ledger, test_findings, calls_left_out);
    if let Some(loads) = computed_loads {
        tests.add_computed_loads_row(&mut ledger, loads);
    }
    build_excluded.add_ledger_row(&mut ledger);
    if let Some(scope) = &diff_scope {
        ledger.layers.extend(diff::ledger_rows(scope));
    }
    inventory::account(
        &mut ledger,
        &LedgerAccount {
            build: route_build.as_ref(),
            policy_work,
        },
    );
    profile.enter(ScanStage::Columns);
    let columns = column_table(universe, &findings);
    profile.enter(ScanStage::VerifyBundle);
    // The route policy kept outside the tree, named by hash only: its path is the user's own.
    let outside_policy_hash = routes
        .policy
        .hash
        .clone()
        .filter(|_| routes.policy.source.as_deref() == Some(policy::OUTSIDE_SOURCE));
    let bundle = verify::build_bundle(
        &id,
        config,
        specs.pipeline_hash(),
        verify::tree_state(&canonical, universe),
        &findings,
    )
    .with_outside_policy_hash(outside_policy_hash);
    let (flow_counters, flow_capped) = flow
        .as_ref()
        .map(|f| (f.counters.clone(), f.capped.clone()))
        .unzip();
    releases.later(RESULT_RELEASE, flow);
    let records_ms = ms(t.elapsed());

    profile.enter(ScanStage::RunState);
    // Run state.
    let t = Instant::now();
    // The pool may have grown beyond the workers it started with.
    let workers = workers.max(stats.slots);
    report(Phase::Write, 0, None);
    let wall_ms = ms(started.elapsed());
    let finished_at = hunterkai_ledger::time::now_rfc3339();
    let mut record = ScanRecord::new(&scan_id);
    record.spec_hash = specs.pipeline_hash().to_string();
    record.mode = config.mode;
    record.trusted = config.trusted;
    record.universe = universe.kind;
    record.started_at = started_at.clone();
    record.finished_at = finished_at.clone();
    record.wall_ms = wall_ms;
    let meta = ScanMeta {
        scan_id: id.clone(),
        engine_version: hunterkai_core::ENGINE_VERSION.to_string(),
        spec_hash: record.spec_hash.clone(),
        configuration: record.configuration.clone(),
        mode: config.mode,
        derivation: record.derivation,
        root_name: root_name(&canonical),
        started_at,
        finished_at,
        wall_ms,
        columns,
        diff: diff_scope,
        occurrence_scheme: record.occurrence_scheme.clone(),
        held_through_functions: held_rules.through_functions(),
    };
    let evidence = RunEvidence {
        version: EVIDENCE_VERSION,
        meta: meta.clone(),
        flows,
        notes,
        nodes: next_node.saturating_sub(1),
    };
    // Each file is written by itself and none reads another, so they are written side by side: on
    // a small tree most of this time is spent waiting for the disk.
    parallel::all(
        threads,
        vec![
            Box::new(|| run.write_findings(&findings).map_err(state_error)),
            Box::new(|| write_json(&run, EVIDENCE_FILE, &evidence)),
            Box::new(|| write_json(&run, graph::GRAPH_FILE, &run_graph)),
            Box::new(|| run.write_coverage(&ledger).map_err(state_error)),
            Box::new(|| inventory::store::write(&run, &routes)),
            Box::new(|| write_json(&run, META_FILE, &meta)),
            Box::new(|| verify::write_bundle(&run, &bundle).map_err(state_error)),
        ],
    )?;
    drop(run_graph);
    profile.enter(ScanStage::Reports);
    let write_report = |kind: ReportKind, format: ReportFormat| {
        run.write_report_in_pieces(kind, |out| {
            reports::write_with_routes(
                format,
                &findings,
                &ledger,
                &meta,
                &ReportRequest::default(),
                Some(&routes),
                threads,
                out,
            )
            .map_err(|e| ScanError::Failed(format!("the {} report failed: {e}", format.as_str())))
        })
        .map(|_| ())
    };
    parallel::all(
        threads,
        vec![
            Box::new(|| write_report(ReportKind::Json, ReportFormat::Json)),
            Box::new(|| write_report(ReportKind::Sarif, ReportFormat::Sarif)),
            Box::new(|| write_report(ReportKind::Markdown, ReportFormat::Markdown)),
            Box::new(|| write_report(ReportKind::Text, ReportFormat::Text)),
        ],
    )?;
    let timings = Timings {
        wall_ms,
        universe_ms,
        analysis_ms,
        flow_ms,
        records_ms,
        write_ms: ms(t.elapsed()),
        files: file_count,
        analysed_files: total_jobs,
        workers: u32::try_from(workers).unwrap_or(u32::MAX),
        io_threads: u32::try_from(io_threads).unwrap_or(u32::MAX),
        workers_started: stats.started,
        worker_restarts: stats.restarts,
        worker_crashes: stats.crashes,
        worker_hangs: stats.hangs,
        worker_memory_stops: stats.memory_stops,
        files_isolated: stats.isolated,
        change_set_ms,
        diff_ms,
    };
    write_json(&run, TIMINGS_FILE, &timings)?;
    // The profile ends here: what follows is its own write and the scan record.
    let profile = profile.finish(&ProfileInput {
        scan_id: &id,
        pipeline_key: specs.pipeline_hash(),
        workers,
        pool: &stats,
        flow: flow_counters,
        flow_capped: flow_capped.unwrap_or_default(),
        work: ProfileWork {
            files: file_count,
            analysed_files: total_jobs,
            modules: module_count,
            candidates: candidate_count as u64,
        },
    });
    write_json(&run, PROFILE_FILE, &profile)?;
    run.write_scan(&record).map_err(state_error)?;
    log_pool(&stats);
    report(Phase::Done, file_count, Some(file_count));
    let summary = ScanSummary::of(&record, &findings, &ledger, &meta);
    Ok(ScanOutcome {
        scan_id: id,
        summary,
        findings,
        ledger,
        evidence,
        record,
        timings,
        repo,
        run,
        bundle,
        routes,
    })
}

/// The shapes of the lines the findings point at (lengths and character widths, no text), so
/// that every SARIF report of the run, rendered now or later from the stored run, gives
/// character columns. Each file is read once, through the universe, and only while its bytes
/// still have the hash the universe recorded, and its lines end where the analysis ends them.
fn column_table(universe: &Universe, findings: &[Finding]) -> ColumnTable {
    let by_path: BTreeMap<&str, &UniverseFile> = universe
        .files
        .iter()
        .map(|f| (f.path.as_str(), f))
        .collect();
    let mut table = ColumnTable::new();
    for (path, numbers) in ColumnTable::lines_of(findings) {
        let Some((file, Ok(mut bytes))) =
            by_path.get(path).map(|f| (*f, hunterkai_universe::read(f)))
        else {
            continue;
        };
        end_python_lines(file.kind, &mut bytes);
        let mut wanted = numbers.iter().copied().peekable();
        for (n, line) in (1u32..).zip(bytes.split(|&b| b == b'\n')) {
            let Some(&next) = wanted.peek() else {
                break;
            };
            if n == next {
                table.insert(path, n, LineShape::of(line));
                wanted.next();
            }
        }
    }
    table
}

fn log_pool(stats: &PoolStats) {
    if stats.crashes > 0 || stats.hangs > 0 || stats.stopped {
        eprintln!(
            "hunterkai-engine: analysis workers: {} crashed, {} stopped answering, {} stopped at \
             the memory cap, {} restarted, {} files run alone{}",
            stats.crashes,
            stats.hangs,
            stats.memory_stops,
            stats.restarts,
            stats.isolated,
            if stats.stopped {
                "; the pool stopped early"
            } else {
                ""
            }
        );
    }
    if let Some(why) = &stats.memory_cap_unenforced {
        eprintln!("hunterkai-engine: the analysis workers' memory cap is not enforced: {why}");
    }
}

/// Create the run directory under a fresh scan id.
fn create_run(repo: &RepoState) -> Result<(ScanId, RunDir), ScanError> {
    let mut last = None;
    for _ in 0..8 {
        let id = ScanId::generate(hunterkai_ledger::time::unix_now()).map_err(state_error)?;
        match repo.create_run(&id) {
            Ok(run) => return Ok((id, run)),
            Err(e) => last = Some(e),
        }
    }
    Err(state_error(last.unwrap_or(LedgerError::Invalid(
        "no run directory could be created".into(),
    ))))
}

/// Write an engine-private JSON state file of a run.
pub fn write_json<T: Serialize>(run: &RunDir, name: &str, value: &T) -> Result<(), ScanError> {
    run.write_json(name, value).map_err(state_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_counts_are_in_rank_order_without_zeros() {
        let tiers = [
            Tier::Plausible,
            Tier::Candidate,
            Tier::MisusePresent,
            Tier::Candidate,
        ];
        let c = tier_counts(tiers.iter());
        assert_eq!(c.total, 4);
        assert_eq!(
            c.by_tier,
            vec![
                (Tier::MisusePresent, 1),
                (Tier::Candidate, 2),
                (Tier::Plausible, 1)
            ]
        );
        assert_eq!(tier_counts([].iter()), CandidateTotals::default());
    }

    #[test]
    fn the_builtin_specs_load_and_name_sink_positions() {
        let specs = builtin_specs().unwrap();
        let positions = sink_positions(specs);
        assert!(!positions.is_empty());
    }
}
