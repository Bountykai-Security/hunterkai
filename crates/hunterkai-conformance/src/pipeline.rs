//! The analysis pipeline of one scan, run through the libraries: universe, parse, lower, flow
//! and misuse.
//!
//! This mirrors what a scan does with every file, without the engine binary: the universe
//! decides which files are read, code files are parsed and lowered into one program, the flow
//! analysis runs over the whole program, and the misuse rules run on every file that is read.
//! Test, fixture and example files that production code imports are checked again with the
//! misuse rules that skip such paths, as a scan does; so are files whose findings a setting
//! holds back, with what the other files give the setting. The flow analysis gets the test scope
//! a scan gives it (`hunterkai_engine::test_scope`). The TypeScript sources the project's build
//! leaves out are found as a scan finds them. Each file ends with exactly one status, as its
//! ledger row would.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use hunterkai_core::config::ScanConfig;
use hunterkai_core::ledger::{DirRow, FileStatus, PartialReason};
use hunterkai_core::project::PathAlias;
use hunterkai_core::{ByteRange, FileKind, Lang, LangFamily};
use hunterkai_engine::development;
use hunterkai_engine::files::{self as engine_files, BuildFacts};
use hunterkai_engine::references;
use hunterkai_engine::setting_defaults::ask_environment;
use hunterkai_engine::test_data::{self, ModuleUses};
use hunterkai_engine::test_scope::{self, BuildExcluded, TestScope};
use hunterkai_flow::{FlowOptions, FlowResult, ModuleLinks};
use hunterkai_ir::Module;
use hunterkai_javascript::tsconfig;
use hunterkai_misuse::{
    CheckOptions, FileInput, MisuseFinding, ProjectUses, RefusedName, ReportedUse, SettingQuestion,
    SettingQuestions, SettingSurvey,
};
use hunterkai_parse::Parsed;
use hunterkai_specs::SpecSet;
use hunterkai_universe::Universe;

/// Stack size of the threads that run an analysis. Lowering recurses once per level of
/// nesting up to a fixed limit; this leaves room to spare in unoptimised test builds.
pub const ANALYSIS_STACK_BYTES: usize = 64 * 1024 * 1024;

/// One file of a scan and the status its ledger row would carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileOutcome {
    /// Path relative to the scan root, forward slashes.
    pub path: String,
    pub kind: FileKind,
    pub status: FileStatus,
}

/// A misuse finding together with the file it was found in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MisuseHit {
    /// Path relative to the scan root, forward slashes.
    pub path: String,
    pub finding: MisuseFinding,
}

/// Everything one scan produced.
#[derive(Clone, Debug)]
pub struct Scan {
    /// One entry per file row, in path order.
    pub files: Vec<FileOutcome>,
    /// Directories skipped as a whole, in path order.
    pub skipped_dirs: Vec<DirRow>,
    /// The flow analysis over every lowered module.
    pub flow: FlowResult,
    /// Misuse findings of every file that was read, in path order.
    pub misuse: Vec<MisuseHit>,
    /// The lowered modules the flow analysis ran over, in path order.
    pub modules: Vec<Module>,
    /// The TypeScript sources the project's build leaves out, sorted
    /// (`hunterkai_engine::test_scope::BuildExcluded`); they stay in production scope.
    pub build_excluded: Vec<String>,
    /// The files in test scope, as the scan's findings get their scope from it.
    pub test_scope: TestScope,
}

/// Why a scan could not run at all. Problems with single files are statuses, never errors.
#[derive(Debug)]
pub enum PipelineError {
    /// The universe could not be built (the root is missing or not a directory).
    Universe(String),
    /// The analysis thread could not be started or did not finish.
    Thread(String),
    /// The spec packs could not be loaded.
    Specs(String),
    /// A scan directory could not be prepared (copying a case or running its setup steps).
    Setup(String),
}

impl std::fmt::Display for PipelineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PipelineError::Universe(e) => write!(f, "cannot enumerate the scan root: {e}"),
            PipelineError::Thread(e) => write!(f, "the analysis thread failed: {e}"),
            PipelineError::Specs(e) => write!(f, "the spec packs do not load: {e}"),
            PipelineError::Setup(e) => write!(f, "the scan directory could not be prepared: {e}"),
        }
    }
}

impl std::error::Error for PipelineError {}

/// Run `work` on a thread with [`ANALYSIS_STACK_BYTES`] of stack and return its result.
pub fn with_analysis_stack<T, F>(work: F) -> Result<T, PipelineError>
where
    F: FnOnce() -> T + Send,
    T: Send,
{
    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .name("hunterkai-conformance-analysis".into())
            .stack_size(ANALYSIS_STACK_BYTES)
            .spawn_scoped(scope, work)
            .map_err(|e| PipelineError::Thread(e.to_string()))?;
        handle
            .join()
            .map_err(|_| PipelineError::Thread("the analysis panicked".into()))
    })
}

/// A parsed and lowered code file.
struct LoweredFile {
    units: Vec<Parsed>,
    module: Option<Module>,
    status: FileStatus,
}

/// Parse and lower one code file. A file that cannot be parsed keeps a crashed status.
fn lower_file(path: &str, kind: FileKind, bytes: &[u8], max_depth: u32) -> LoweredFile {
    let units = match hunterkai_parse::parse_file(kind, bytes, max_depth) {
        Ok(units) => units,
        Err(e) => {
            return LoweredFile {
                units: Vec::new(),
                module: None,
                status: FileStatus::Crashed {
                    detail: format!("parse: {e}"),
                },
            };
        }
    };
    let module = match kind {
        FileKind::Source(Lang::Python) => units
            .first()
            .map(|unit| hunterkai_python::lower(unit, bytes, path)),
        _ => Some(hunterkai_javascript::lower(&units, bytes, path)),
    };
    let status = code_status(&units, module.as_ref());
    LoweredFile {
        units,
        module,
        status,
    }
}

/// Analysed, or partial with the first reason that applies: depth-limit cut-offs, then parse
/// errors, then ranges the lowerer itself could not lower, then names whose text may say something
/// else than what the language reads (without a range).
fn code_status(units: &[Parsed], module: Option<&Module>) -> FileStatus {
    let mut ranges: Vec<ByteRange> = Vec::new();
    let mut depth = false;
    let mut errors = false;
    for unit in units {
        depth |= !unit.depth_cutoffs.is_empty();
        errors |= !unit.error_ranges.is_empty();
        ranges.extend(unit.depth_cutoffs.iter().copied());
        ranges.extend(unit.error_ranges.iter().copied());
    }
    if let Some(m) = module {
        ranges.extend(m.partial_ranges.iter().copied());
    }
    if ranges.is_empty() && !module.is_some_and(|m| m.respelled_names) {
        return FileStatus::Analysed;
    }
    ranges.sort();
    ranges.dedup();
    let reason = if depth {
        PartialReason::DepthLimit
    } else if errors {
        PartialReason::ParseErrors
    } else {
        PartialReason::UnsupportedConstructs
    };
    FileStatus::Partial { reason, ranges }
}

/// Scan a directory with the default scan configuration. The flow analysis runs with `flow`,
/// whose test code and test scope are those of the directory, as a scan finds them.
///
/// Must run on a thread with a large stack (see [`with_analysis_stack`]).
pub fn scan_directory(
    root: &Path,
    specs: &SpecSet,
    flow: &FlowOptions,
) -> Result<Scan, PipelineError> {
    let cfg = ScanConfig::default();
    let universe = hunterkai_universe::enumerate(root, &cfg)
        .map_err(|e| PipelineError::Universe(e.to_string()))?;
    let mut files: Vec<FileOutcome> = Vec::new();
    let mut modules: Vec<Module> = Vec::new();
    let mut misuse: Vec<MisuseHit> = Vec::new();
    // Module-path aliases of the project's own tsconfig.json and jsconfig.json files.
    let mut aliases: Vec<PathAlias> = Vec::new();
    // Code files on test, fixture and example paths, which production-only rules skipped.
    let mut non_production: BTreeSet<String> = BTreeSet::new();
    let mut waiting: BTreeMap<String, Vec<SettingQuestion>> = BTreeMap::new();
    // The names that a file only refuses the value of.
    let mut refused: BTreeMap<String, Vec<RefusedName>> = BTreeMap::new();
    // The uses in the project that some misuse findings depend on, as a scan gathers them.
    let mut project_uses = ProjectUses::default();
    for dir in &universe.skipped_dirs {
        project_uses.add_skipped_dir(dir.rule);
    }
    // What the project's configuration files and package manifests say about its build.
    let mut build_facts: BTreeMap<String, BuildFacts> = BTreeMap::new();
    let mut opts = flow.clone();
    for file in &universe.files {
        if let Some(status) = &file.status {
            project_uses.add_file(file.kind, status, None);
            // A packed script is searched for keys of known formats all the same.
            if engine_files::is_packed_script(Some(status))
                && let Ok(bytes) = file.read()
            {
                let input = FileInput {
                    path: &file.path,
                    kind: FileKind::Other,
                    bytes: &bytes,
                    units: &[],
                };
                let report = hunterkai_misuse::check_file_with(&input, &CheckOptions::default());
                misuse.extend(report.findings.into_iter().map(|finding| MisuseHit {
                    path: file.path.clone(),
                    finding,
                }));
            }
            files.push(FileOutcome {
                path: file.path.clone(),
                kind: file.kind,
                status: status.clone(),
            });
            continue;
        }
        let mut bytes = match file.read() {
            Ok(bytes) => bytes,
            Err(e) => {
                let status = FileStatus::Crashed {
                    detail: format!("read: {e}"),
                };
                project_uses.add_file(file.kind, &status, None);
                files.push(FileOutcome {
                    path: file.path.clone(),
                    kind: file.kind,
                    status,
                });
                continue;
            }
        };
        if tsconfig::is_project_config(&file.path) {
            aliases.extend(tsconfig::path_aliases(&file.path, &bytes));
        }
        if let Some(facts) = engine_files::build_facts(&file.path, &bytes) {
            build_facts.insert(file.path.clone(), facts);
        }
        let (units, status) = if file.kind.is_code() {
            engine_files::blank_nul_bytes(file.kind, &mut bytes);
            let lowered = lower_file(&file.path, file.kind, &bytes, cfg.max_depth);
            modules.extend(lowered.module);
            (lowered.units, lowered.status)
        } else {
            (Vec::new(), FileStatus::Analysed)
        };
        let input = FileInput {
            path: &file.path,
            kind: file.kind,
            bytes: &bytes,
            units: &units,
        };
        let report = hunterkai_misuse::check_file_with(&input, &CheckOptions::default());
        project_uses.add_file(file.kind, &status, report.project_uses.as_deref());
        opts.decisions.extend(hunterkai_misuse::decisions_of(
            &file.path,
            &units,
            &bytes,
            &report.secrets,
        ));
        if report.non_production && file.kind.is_code() {
            non_production.insert(file.path.clone());
        }
        if !report.questions.is_empty() {
            waiting.insert(file.path.clone(), report.questions);
        }
        if !report.refused.is_empty() {
            refused.insert(file.path.clone(), report.refused);
        }
        misuse.extend(report.findings.into_iter().map(|finding| MisuseHit {
            path: file.path.clone(),
            finding,
        }));
        files.push(FileOutcome {
            path: file.path.clone(),
            kind: file.kind,
            status,
        });
    }
    opts.path_aliases.extend(aliases);
    // The test paths, for the test scope below.
    let test_paths: BTreeSet<String> = modules
        .iter()
        .filter(|m| test_scope::is_test_path(&m.path))
        .map(|m| m.path.clone())
        .collect();
    let mut build_excluded = BuildExcluded::left_out_by_build(
        universe.files.iter().map(|f| (f.path.as_str(), f.kind)),
        &build_facts,
    );
    let is_test_code = |path: &str| non_production.contains(path) || test_paths.contains(path);
    let findings = misuse
        .iter()
        .map(|hit| (hit.path.as_str(), &hit.finding))
        .filter(|(path, _)| !is_test_code(path));
    let test_data = test_data::may_decide(modules.iter(), findings);
    let links = if non_production.is_empty()
        && !test_data.any()
        && test_paths.is_empty()
        && build_excluded.files().is_empty()
    {
        ModuleLinks::default()
    } else {
        hunterkai_flow::module_links(&modules, specs, &opts)
    };
    let loads = links.loads();
    let imported = imported_by_production(&modules, &non_production, &links.imports);
    for path in &imported {
        let Some(file) = universe.files.iter().find(|f| f.path == *path) else {
            continue;
        };
        let Ok(bytes) = file.read() else { continue };
        let lowered = lower_file(&file.path, file.kind, &bytes, cfg.max_depth);
        let input = FileInput {
            path: &file.path,
            kind: file.kind,
            bytes: &bytes,
            units: &lowered.units,
        };
        let options = CheckOptions {
            include_non_production: true,
            ..CheckOptions::default()
        };
        let report = hunterkai_misuse::check_file_with(&input, &options);
        misuse.retain(|hit| hit.path != *path);
        misuse.extend(report.findings.into_iter().map(|finding| MisuseHit {
            path: path.clone(),
            finding,
        }));
        waiting.insert(path.clone(), report.questions);
    }
    let imported: BTreeSet<String> = imported.into_iter().collect();
    let production: BTreeSet<&str> = modules
        .iter()
        .map(|m| m.path.as_str())
        .filter(|p| !non_production.contains(*p) || imported.contains(*p))
        .collect();
    waiting.retain(|_, questions| !questions.is_empty());
    if !waiting.is_empty() {
        check_with_settings(
            &universe,
            cfg.max_depth,
            &waiting,
            &production,
            &imported,
            &mut misuse,
        );
    }
    // Back in path order; each file's findings keep their own order.
    misuse.sort_by(|a, b| a.path.cmp(&b.path));
    // The test scope, as a scan finds it: root causes in test code stay apart, and calls in
    // production code never resolve to test code. A module production code names in a string
    // runs when it does, as one it imports.
    let imported_tests = imported_by_production(&modules, &test_paths, &loads);
    // A file the build leaves out that production code imports or names, directly or through
    // other files that are not production code, runs with it, as in a scan.
    if !build_excluded.files().is_empty() {
        let marked: BTreeSet<String> = test_paths
            .iter()
            .chain(build_excluded.files())
            .cloned()
            .collect();
        let reached: BTreeSet<String> = imported_by_production(&modules, &marked, &loads)
            .into_iter()
            .collect();
        let lowered: BTreeSet<&str> = modules.iter().map(|m| m.path.as_str()).collect();
        build_excluded.retain(|path| lowered.contains(path) && !reached.contains(path));
    }
    let mut scope = TestScope::new(
        universe.files.iter().map(|f| f.path.as_str()),
        imported_tests.iter().map(String::as_str),
        false,
    );
    references::find(
        &mut project_uses,
        misuse.iter().map(|hit| &hit.finding),
        &universe,
        &scope,
    );
    misuse.retain(|hit| project_uses.keeps(&hit.path, &hit.finding));
    let settings = development::ask(
        misuse.iter().map(|hit| (hit.path.as_str(), &hit.finding)),
        &refused,
        &universe,
        &scope,
    );
    for hit in &mut misuse {
        settings.hold(&hit.path, &mut hit.finding);
    }
    if test_data.any() {
        let uses = ModuleUses {
            modules: modules
                .iter()
                .map(|m| Some((m.path.clone(), is_test_code(&m.path))))
                .collect(),
            uses: loads,
            named: links.named_outright(),
        };
        let findings = misuse
            .iter_mut()
            .map(|hit| (hit.path.as_str(), &mut hit.finding));
        let secrets = test_data::decide(findings, &modules, specs, &opts, &uses, test_data);
        scope.add_secrets(secrets);
    }
    opts.test_code_files = scope.test_code_files();
    opts.test_scope_files = scope.scope_files();
    let flow = hunterkai_flow::analyze(&modules, specs, &opts);
    Ok(Scan {
        files,
        skipped_dirs: universe.skipped_dirs.clone(),
        flow,
        misuse,
        modules,
        build_excluded: build_excluded.files().to_vec(),
        test_scope: scope,
    })
}

/// Check the files whose findings a setting holds back again, with what the other files give the
/// setting. `waiting` are those files with their questions, `production` the modules that are
/// asked, `imported` the ones among them on test paths.
fn check_with_settings(
    universe: &Universe,
    max_depth: u32,
    waiting: &BTreeMap<String, Vec<SettingQuestion>>,
    production: &BTreeSet<&str>,
    imported: &BTreeSet<String>,
    misuse: &mut Vec<MisuseHit>,
) {
    let mut survey = SettingSurvey::new(waiting.values().flatten().cloned());
    let questions = SettingQuestions::new(survey.questions());
    for (i, file) in universe.files.iter().enumerate() {
        if !production.contains(file.path.as_str()) {
            continue;
        }
        let Ok(bytes) = file.read() else {
            survey.add_unread(i);
            continue;
        };
        if !questions.mentioned_in(&bytes) {
            continue;
        }
        let input = FileInput {
            path: &file.path,
            kind: file.kind,
            bytes: &bytes,
            units: &lower_file(&file.path, file.kind, &bytes, max_depth).units,
        };
        let reported: Vec<ReportedUse> = misuse
            .iter()
            .filter(|hit| hit.path == file.path)
            .map(|hit| ReportedUse {
                problem: hit.finding.fix_note.clone(),
                range: hit.finding.span.bytes(),
            })
            .collect();
        survey.add(i, questions.answers(&input, &reported));
    }
    for (i, answers) in ask_environment(universe, &questions)
        .into_iter()
        .enumerate()
    {
        // Numbered after the files of the universe.
        match answers {
            Some(answers) => survey.add(universe.files.len() + i, answers),
            None => survey.add_unread(universe.files.len() + i),
        }
    }
    for (i, file) in universe.files.iter().enumerate() {
        let Some(questions) = waiting.get(&file.path) else {
            continue;
        };
        let answers = survey.answers_for(i, questions);
        let Ok(bytes) = file.read() else { continue };
        if answers.is_empty() {
            continue;
        }
        let input = FileInput {
            path: &file.path,
            kind: file.kind,
            bytes: &bytes,
            units: &lower_file(&file.path, file.kind, &bytes, max_depth).units,
        };
        let options = CheckOptions {
            include_non_production: imported.contains(&file.path),
            answers,
            ..CheckOptions::default()
        };
        let report = hunterkai_misuse::check_file_with(&input, &options);
        misuse.retain(|hit| hit.path != file.path);
        misuse.extend(report.findings.into_iter().map(|finding| MisuseHit {
            path: file.path.clone(),
            finding,
        }));
    }
}

/// The paths in `non_production` (non-production or test paths) that production code (every
/// other module) reaches along `edges` (adjacency lists by module index: imports, or the graph of
/// `hunterkai_flow::ModuleLinks::loads`, whose nodes past the modules are prefix groups),
/// directly or through other such files.
fn imported_by_production(
    modules: &[Module],
    non_production: &BTreeSet<String>,
    edges: &[Vec<usize>],
) -> Vec<String> {
    if non_production.is_empty() {
        return Vec::new();
    }
    let scoped = |i: usize| {
        modules
            .get(i)
            .is_some_and(|m| non_production.contains(&m.path))
    };
    let mut reached = vec![false; modules.len().max(edges.len())];
    let mut stack: Vec<usize> = (0..modules.len()).filter(|&i| !scoped(i)).collect();
    for &i in &stack {
        reached[i] = true;
    }
    while let Some(i) = stack.pop() {
        for &j in edges.get(i).map_or(&[][..], Vec::as_slice) {
            if let Some(seen) = reached.get_mut(j)
                && !*seen
            {
                *seen = true;
                stack.push(j);
            }
        }
    }
    let mut out: Vec<String> = (0..modules.len())
        .filter(|&i| reached[i] && scoped(i))
        .filter_map(|i| modules.get(i).map(|m| m.path.clone()))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// A snippet of a spec row, lowered as one file of a one-file program.
pub struct SnippetScan {
    /// The file name the snippet was lowered under (`snippet.py`, `snippet.js`, `snippet.tsx`,
    /// `snippet.vue`, `snippet.svelte`, or the path its row names).
    pub path: String,
    /// The status the snippet's file would have (a valid snippet is analysed).
    pub status: FileStatus,
    pub flow: FlowResult,
}

/// Lower one snippet and run the flow analysis over it.
///
/// Python snippets are Python files. A JavaScript-family snippet that starts with markup is a
/// component: a Vue single-file component when it has a `<template>` block, a Svelte component
/// otherwise. Other JavaScript-family snippets are JavaScript (JSX included) when they parse
/// cleanly as such, and TSX otherwise, so a snippet may use TypeScript syntax.
/// Must run on a thread with a large stack (see [`with_analysis_stack`]).
pub fn scan_snippet(
    family: LangFamily,
    source: &str,
    specs: &SpecSet,
    flow: &FlowOptions,
) -> SnippetScan {
    let (path, kind) = snippet_file(family, source, ScanConfig::default().max_depth);
    scan_as(path, kind, source, specs, flow)
}

/// Lower one snippet as the file at `path` ([`hunterkai_specs::AtomTests::file`]), in the
/// language of its extension, and run the flow analysis over it.
/// Must run on a thread with a large stack (see [`with_analysis_stack`]).
pub fn scan_snippet_at(
    path: &str,
    source: &str,
    specs: &SpecSet,
    flow: &FlowOptions,
) -> SnippetScan {
    scan_as(path, FileKind::from_path(path), source, specs, flow)
}

fn scan_as(
    path: &str,
    kind: FileKind,
    source: &str,
    specs: &SpecSet,
    flow: &FlowOptions,
) -> SnippetScan {
    let max_depth = ScanConfig::default().max_depth;
    let lowered = lower_file(path, kind, source.as_bytes(), max_depth);
    let modules: Vec<Module> = lowered.module.into_iter().collect();
    let flow = hunterkai_flow::analyze(&modules, specs, flow);
    SnippetScan {
        path: path.to_string(),
        status: lowered.status,
        flow,
    }
}

/// The file name and kind a snippet is lowered under (see [`scan_snippet`]).
fn snippet_file(family: LangFamily, source: &str, max_depth: u32) -> (&'static str, FileKind) {
    match family {
        LangFamily::Python => ("snippet.py", FileKind::Source(Lang::Python)),
        LangFamily::Js if source.trim_start().starts_with('<') => {
            if source.contains("<template") {
                ("snippet.vue", FileKind::Vue)
            } else {
                ("snippet.svelte", FileKind::Svelte)
            }
        }
        LangFamily::Js => {
            let clean_js = hunterkai_parse::parse(Lang::JavaScript, source.as_bytes(), max_depth)
                .is_ok_and(|parsed| !parsed.is_partial());
            if clean_js {
                ("snippet.js", FileKind::Source(Lang::JavaScript))
            } else {
                ("snippet.tsx", FileKind::Source(Lang::Tsx))
            }
        }
    }
}

/// The module a module-loader row's snippets load, next to the snippet: its path, kind and
/// source. Python snippets load it as `hunterkai_test_modules.target`, or by the path
/// `hunterkai_test_modules/target.py`; JavaScript snippets as `./hunterkai_test_modules/target`.
pub fn loader_target(family: LangFamily) -> (&'static str, FileKind, &'static str) {
    match family {
        LangFamily::Python => (
            "hunterkai_test_modules/target.py",
            FileKind::Source(Lang::Python),
            "VALUE = 1\n",
        ),
        LangFamily::Js => (
            "hunterkai_test_modules/target.js",
            FileKind::Source(Lang::JavaScript),
            "module.exports = { value: 1 };\n",
        ),
    }
}

/// What the snippet of a module-loader row loads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoaderScan {
    /// The file name the snippet was lowered under (see [`scan_snippet`]).
    pub path: String,
    /// The status the snippet's file would have (a valid snippet is analysed).
    pub status: FileStatus,
    /// True when the target module ([`loader_target`]) runs when the snippet's module does
    /// (`hunterkai_flow::ModuleLinks::loads`).
    pub loads_target: bool,
    /// The snippet's loads whose module name starts with a value the code does not fix
    /// (`hunterkai_flow::ModuleLinks::computed_loads`).
    pub computed_loads: u64,
}

/// Lower one snippet next to the target module ([`loader_target`]) and find whether the
/// snippet's module loads it, as a scan's test scope does. Must run on a thread with a large
/// stack (see [`with_analysis_stack`]).
pub fn scan_loader_snippet(
    family: LangFamily,
    source: &str,
    specs: &SpecSet,
    flow: &FlowOptions,
) -> LoaderScan {
    let max_depth = ScanConfig::default().max_depth;
    let (path, kind) = snippet_file(family, source, max_depth);
    let lowered = lower_file(path, kind, source.as_bytes(), max_depth);
    let (target_path, target_kind, target_source) = loader_target(family);
    let target = lower_file(
        target_path,
        target_kind,
        target_source.as_bytes(),
        max_depth,
    );
    let mut modules: Vec<Module> = Vec::new();
    let mut add = |m: Option<Module>| {
        m.map(|m| {
            modules.push(m);
            modules.len() - 1
        })
    };
    let snippet_at = add(lowered.module);
    let target_at = add(target.module);
    let links = hunterkai_flow::module_links(&modules, specs, flow);
    let loads_target = match (snippet_at, target_at) {
        (Some(s), Some(t)) => test_scope::reached_from(&links.loads(), [s]).get(t) == Some(&true),
        _ => false,
    };
    let computed_loads = snippet_at
        .and_then(|s| links.computed_loads.get(s).copied())
        .unwrap_or(0);
    LoaderScan {
        path: path.to_string(),
        status: lowered.status,
        loads_target,
        computed_loads,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snippet_files_take_the_language_of_their_syntax() {
        let specs = SpecSet::builtin_with_test_pack().expect("built-in packs load");
        let opts = FlowOptions::default();
        let js =
            with_analysis_stack(|| scan_snippet(LangFamily::Js, "const a = 1;\n", &specs, &opts))
                .expect("analysis thread");
        assert_eq!(js.path, "snippet.js");
        assert_eq!(js.status, FileStatus::Analysed);
        let ts = with_analysis_stack(|| {
            scan_snippet(LangFamily::Js, "const a: number = 1;\n", &specs, &opts)
        })
        .expect("analysis thread");
        assert_eq!(ts.path, "snippet.tsx");
        assert_eq!(ts.status, FileStatus::Analysed);
    }

    #[test]
    fn component_snippets_are_vue_or_svelte_files() {
        let specs = SpecSet::builtin_with_test_pack().expect("built-in packs load");
        let opts = FlowOptions::default();
        let vue = with_analysis_stack(|| {
            scan_snippet(
                LangFamily::Js,
                "<template><p>{{ a }}</p></template>
<script setup>
const a = 1;
</script>
",
                &specs,
                &opts,
            )
        })
        .expect("analysis thread");
        assert_eq!(vue.path, "snippet.vue");
        assert_eq!(vue.status, FileStatus::Analysed);
        let svelte = with_analysis_stack(|| {
            scan_snippet(
                LangFamily::Js,
                "<script>
  const a = 1;
</script>
<p>{a}</p>
",
                &specs,
                &opts,
            )
        })
        .expect("analysis thread");
        assert_eq!(svelte.path, "snippet.svelte");
        assert_eq!(svelte.status, FileStatus::Analysed);
    }

    #[test]
    fn broken_snippets_are_partial_not_errors() {
        let specs = SpecSet::builtin_with_test_pack().expect("built-in packs load");
        let opts = FlowOptions::default();
        let scan =
            with_analysis_stack(|| scan_snippet(LangFamily::Python, "def f(:\n", &specs, &opts))
                .expect("analysis thread");
        assert!(matches!(
            scan.status,
            FileStatus::Partial {
                reason: PartialReason::ParseErrors,
                ..
            }
        ));
    }
}
