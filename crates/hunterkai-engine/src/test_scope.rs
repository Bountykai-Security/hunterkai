//! Test scope: which findings lie in test, fixture or example code.
//!
//! Test code is analysed like every other file, and its findings are recorded like every other
//! finding, but a synthetic secret in a fixture or a flow inside a unit test is not a finding
//! about the application. Such findings carry `scope: "test"`; the default views (the reports,
//! the `findings` method) and so the default exit code leave them out, and `include_tests` (the
//! CLI's `--include-tests`) lists them.
//!
//! # The rule
//!
//! A file is in test scope when its repository path, compared ASCII case-insensitively, has
//!
//! * a directory component named in [`TEST_DIRS`] (`tests/`, `__tests__/`, `fixtures/`,
//!   `examples/`, ...), or
//! * a file name of a test module: `test_*.py`, `*_test.py`, `conftest.py`, `tests.py`, or a name
//!   with a `.test.` or `.spec.` part (`app.test.ts`, `user.spec.js`),
//!
//! **and** no production module imports it or names it in a string, directly or through other
//! test-scope files. The imports are the ones the binder resolves, so naming a module
//! `tests/db.py` does not hide it when the application imports it. A module the application
//! loads by a name written in its code (`importlib.import_module("tests.plugin")`,
//! `import("./__tests__/plugin.js")`, a dotted path in a settings module) runs as one it imports
//! does, so a string in a module that names another one, as a dotted module name, a relative
//! specifier or a file path, links them like an import (`hunterkai_flow::module_links`). So does
//! a load whose name starts with text the code fixes (`import_module("tests.plugins." + name)`,
//! `` import(`./__tests__/plugins/${name}.js`) ``): it links every module whose name or path
//! starts with that text, a JavaScript specifier read through the project's path aliases too.
//!
//! A finding is in test scope when
//!
//! * every file it names (its location, its source and each listed witness step) is in test
//!   scope;
//! * every import of the scan is known and its location is in test scope. For a flow the
//!   location is the sink. No production module imports a file in test scope, so the rule takes
//!   its code to run only under a test runner: a sink there would then never run in the
//!   application, whatever data reaches it. The two limits below say where that is wrong; or
//! * every import is known and its source is in test code: a file in test scope that is a test
//!   module or lies in a test or fixture directory, not one that is only in an example
//!   directory ([`EXAMPLE_DIRS`]). By the same reasoning such a source produces no data in the
//!   application. The flow analysis keeps the root causes of sources in test code apart from those
//!   of the production sources of the same atom ([`TestScope::test_code_files`]), so every
//!   production source keeps a witness of its own and this rule never hides a production flow. An
//!   example stands for an application that uses the code, so a flow from it stays a production
//!   finding.
//!
//! A secret in a file outside test scope is in test scope as well when the class around it is one
//! of a test: `crate::test_data` finds these places ([`TestScope::add_secrets`]).
//!
//! Any other flow stays a production finding, a flow that passes through a test helper on its
//! way between production code included. The flow analysis also gets every file in test scope
//! ([`TestScope::scope_files`]): a call in production code never resolves to a function test
//! code defines, so a stub a unit test hands to a production object adds no step to a
//! production flow. When the imports could not all be resolved, a test path that production
//! code imports cannot be told apart, so only the first rule applies and the flow analysis gets
//! no test code. Misuse findings, review pointers and route policy findings name one file, their
//! location, so every rule gives them the scope of that file.
//!
//! # Hostile repositories
//!
//! The rule reads nothing but paths, the resolved imports and the module names written in the
//! code. No file in the scanned tree, and no in-tree configuration, trusted or not, can add a
//! pattern, remove one or mark a file as test code (a test runner's own configuration
//! included), so a repository cannot hide production code it imports, or loads by a name it
//! writes out, by calling it a test.
//!
//! The first limit is code on a test path that runs in production without an import: a file that a
//! framework serves by its path, such as `app/api/test/route.ts` in Next.js, or a server that
//! `package.json` starts, such as `examples/server.js`. No module imports it, so it counts as test
//! code, and its findings are counted and not listed.
//!
//! The second limit is a module the application loads from a test path by a name that starts with a
//! value the code does not fix (read from configuration or the environment, or a parameter):
//! nothing in the code names it, so it counts as test code, and the flow analysis leaves the
//! calls into it from production code out. The `test-scope:computed-module-loads` row counts
//! such loads in production code, with the others whose module the code does not say
//! (`hunterkai_flow::ModuleLinks::computed_loads`), and the `test-scope:calls-left-out` row every call in
//! production code that lost a target in test code this way, so such a module never disappears
//! without a trace.
//!
//! The coverage ledger counts what the rule did: the `test-scope` layer row counts the files in
//! test scope (`capped` when the analysis workers stopped before every import was known, or the
//! imports could not be resolved), `test-scope:findings` the findings,
//! `test-scope:imported-by-production` the files on test paths that stay in production scope
//! because production code imports them or names them, and, when the flow analysis had test
//! code, `test-scope:calls-left-out` the calls in production code that lost a target in test
//! code. When the scan has modules on test paths, `test-scope:computed-module-loads` counts the
//! loads in production code whose module the code does not say (`capped`, with none counted,
//! when the imports were not all known).
//!
//! # Files the build leaves out
//!
//! A TypeScript source (`.ts`, `.tsx`, `.mts` or `.cts`, not a declaration file) that is not on
//! a test path is *left out by the build* ([`BuildExcluded`]) when
//!
//! 1. the directory nearest to it that holds `tsconfig*.json` or `jsconfig*.json` files holds
//!    only configurations that read and exclude it, with a pattern other than one naming their
//!    output directories (`outDir`, `declarationDir`);
//! 2. no configuration of the scan selects it: none lists it in `files`, and none includes it
//!    without excluding it. A configuration without `files` and `include` includes every file
//!    below its directory, and one that extends another without an `include` of its own
//!    includes its whole directory and whatever any other configuration includes. A list that
//!    starts an entry with `${configDir}` names other files for each configuration that
//!    inherits it: when an `include` of the scan does, a configuration that inherits its
//!    `include` includes every file, and when a `files` list does, one that inherits its
//!    `files` selects every file;
//! 3. no package manifest names it, as an entry point or in a script (from the manifest's
//!    directory, or from one the script changes to), with or without its extension;
//! 4. production code neither imports nor names it, directly or through other files that are
//!    not production code; and
//! 5. every import of the scan is known.
//!
//! Such files stay in production scope, in every scan: a compiler exclusion only means the
//! compiler does not check them, and other tools may still build and run them. That production
//! code reads their text (a server that shows code samples, say) does not change this: the same
//! code may also run them by a path it builds, in a child process, or from a copy it writes, and
//! nothing in the code rules that out. When the scan has a project configuration, the
//! `test-scope:build-excluded-kept` row counts them. It is `capped`, with no
//! file counted, when a configuration or manifest went past a limit of its reader, the scan has
//! more than [`MAX_BUILD_CONFIGS`] configurations or as many manifests, matching the paths took
//! more than [`MAX_BUILD_MATCH_STEPS`] steps, or the imports were not all known. A configuration
//! or manifest that could not be read is taken to select, or name, every file below its
//! directory.
//!
//! # The other path rule
//!
//! The misuse rules' `non-production` path set (`hunterkai_misuse::is_non_production_path`),
//! which the route inventory and the production-only misuse rules read, is wider: mocks, demos
//! and build-tool scripts too. Every conventional form this rule names is in it as well, except a
//! `specs/` directory; a unit test pins that relation.
//!
//! Neither reads the name of a module of fixtures (`memberFixtures.ts`) as test code, since a
//! league has fixtures too, or a class that makes data for tests, since a command can fill a demo
//! site with it. For the misuse rules, the uses between the modules decide about such a file
//! ([`fixtures_of_tests`]). They decide about a module of helpers for tests that lies beside the
//! code (`orderTestHelpers.js`) too, and a flow that ends in one that tests alone use is in test
//! scope ([`TestScope::with_modules_of_tests`]). Two more things keep such a module in production:
//! something starts it by itself (`crate::start_files`), or it registers a route, or may. When
//! some module is left, `test-scope:modules-of-tests` counts them, and
//! `test-scope:modules-of-tests:findings` what the production-only misuse rules found there and
//! the scan left out.

use std::collections::{BTreeMap, BTreeSet};

use hunterkai_core::ledger::{CoverageLedger, LayerRow};
use hunterkai_core::record::{Finding, FindingScope};
use hunterkai_core::{FileKind, Lang, VulnClass};
use hunterkai_javascript::package_json::{self, NameMatcher, PackageNames};
use hunterkai_javascript::tsconfig::{
    self, BuildSelection, MAX_BUILD_CONFIGS, MatchSteps, SelectionMatcher,
};

use crate::files::BuildFacts;

/// Directory names that hold test, fixture or example code.
pub const TEST_DIRS: &[&str] = &[
    "test",
    "tests",
    "__tests__",
    "spec",
    "specs",
    "fixtures",
    "__fixtures__",
    "testdata",
    "test-data",
    "test_data",
    "example",
    "examples",
];

/// The directory names of [`TEST_DIRS`] that hold example code, not test code: an example shows
/// how an application uses the code, so a source there stands for one in an application.
pub const EXAMPLE_DIRS: &[&str] = &["example", "examples"];

/// File names that are test modules whatever their directory.
pub const TEST_FILE_NAMES: &[&str] = &["conftest.py", "tests.py"];

/// The layer row that counts the files in test scope.
pub const LAYER_FILES: &str = "test-scope";
/// The layer row that counts the findings in test scope.
pub const LAYER_FINDINGS: &str = "test-scope:findings";
/// The layer row that counts test-path files kept in production scope by an import or a name.
pub const LAYER_IMPORTED: &str = "test-scope:imported-by-production";
/// The layer row that counts the calls in production code that lost a target in test code.
pub const LAYER_CALLS_LEFT_OUT: &str = "test-scope:calls-left-out";
/// The layer row that counts the TypeScript sources the build leaves out, which stay in
/// production scope ([`BuildExcluded`]).
pub const LAYER_BUILD_EXCLUDED_KEPT: &str = "test-scope:build-excluded-kept";
/// The layer row that counts the loads in production code whose module the code does not say
/// ([`TestScope::add_computed_loads_row`]).
pub const LAYER_COMPUTED_LOADS: &str = "test-scope:computed-module-loads";
/// The layer row that counts the modules off test paths that tests alone use.
pub const LAYER_MODULES_OF_TESTS: &str = "test-scope:modules-of-tests";
/// The layer row that counts the misuse findings left out of those modules.
pub const LAYER_LEFT_OUT_OF_THEM: &str = "test-scope:modules-of-tests:findings";
/// Most path-matching steps ([`MatchSteps`]) the rule for files the build leaves out spends in
/// one scan; past it the rule decides nothing for the scan.
pub const MAX_BUILD_MATCH_STEPS: u64 = 1 << 28;

/// True when the repository path (forward slashes) looks like test, fixture or example code.
pub fn is_test_path(path: &str) -> bool {
    test_path(path, true)
}

/// True when the repository path (forward slashes) looks like test code: a test module, or a
/// file in a test or fixture directory. A file that is only in an example directory
/// ([`EXAMPLE_DIRS`]) is not.
pub fn is_test_code_path(path: &str) -> bool {
    test_path(path, false)
}

/// [`is_test_path`], or [`is_test_code_path`] without `examples`.
fn test_path(path: &str, examples: bool) -> bool {
    let lower = path.to_ascii_lowercase();
    let mut parts = lower.rsplit('/');
    let name = parts.next().unwrap_or("");
    if parts.any(|dir| TEST_DIRS.contains(&dir) && (examples || !EXAMPLE_DIRS.contains(&dir))) {
        return true;
    }
    if TEST_FILE_NAMES.contains(&name) {
        return true;
    }
    if let Some(stem) = name.strip_suffix(".py")
        && (stem.starts_with("test_") || stem.ends_with("_test"))
    {
        return true;
    }
    // `name.test.js`, `name.spec.tsx`, `name.test.d.ts`: a `.test.` or `.spec.` part after the
    // first character, followed by an extension.
    name.get(1..)
        .is_some_and(|rest| rest.contains(".test.") || rest.contains(".spec."))
}

/// The files of one scan that are in test scope.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TestScope {
    /// Paths in test scope.
    files: BTreeSet<String>,
    /// Paths on test paths kept in production scope because production code imports them.
    imported: BTreeSet<String>,
    /// Paths off test paths of helpers that tests alone use
    /// ([`TestScope::with_modules_of_tests`]).
    helpers: BTreeSet<String>,
    /// The number of all modules off test paths that tests alone use, and of the findings left out
    /// of them.
    modules_of_tests: (u64, u64),
    /// The imports were not all known (the analysis workers stopped early, or the imports could
    /// not be resolved): only the rule that every named file is in test scope applies.
    incomplete: bool,
    /// The secrets in test scope whose file is not: per path, the first bytes of the findings.
    secrets: BTreeMap<String, BTreeSet<u32>>,
}

impl TestScope {
    /// The test scope of a scan: `paths` are every file of the universe; `imported` are the test
    /// paths production code imports; `incomplete` says the imports were not all resolved.
    pub fn new<'a>(
        paths: impl IntoIterator<Item = &'a str>,
        imported: impl IntoIterator<Item = &'a str>,
        incomplete: bool,
    ) -> TestScope {
        let imported: BTreeSet<String> = imported
            .into_iter()
            .filter(|p| is_test_path(p))
            .map(str::to_string)
            .collect();
        let files = paths
            .into_iter()
            .filter(|p| is_test_path(p) && !imported.contains(*p))
            .map(str::to_string)
            .collect();
        TestScope {
            files,
            imported,
            helpers: BTreeSet::new(),
            modules_of_tests: (0, 0),
            incomplete,
            secrets: BTreeMap::new(),
        }
    }

    /// Put the findings of secrets that start at these bytes of these files into test scope
    /// (`crate::test_data::decide`).
    pub fn add_secrets(&mut self, places: impl IntoIterator<Item = (String, u32)>) {
        for (path, start) in places {
            self.secrets.entry(path).or_default().insert(start);
        }
    }

    /// With the modules at `paths`, which lie on no test path, as those that tests alone use
    /// ([`fixtures_of_tests`]). The scan left `findings` of the rules for production code out of
    /// them. Those that `is_helper` picks are helpers of tests by their names. A flow that ends
    /// in one never happens when the application runs, so it is in test scope. One that starts
    /// there keeps its scope: the flow analysis did not know of the helpers, so the flow may stand
    /// for one from production code too. The other findings keep the scope their path gives them,
    /// since a key in a provider's own format is one wherever it lies. Nothing changes when the
    /// imports were not all known.
    pub fn with_modules_of_tests(
        mut self,
        paths: &BTreeSet<&str>,
        findings: u64,
        is_helper: impl Fn(&str) -> bool,
    ) -> TestScope {
        self.modules_of_tests = (paths.len() as u64, findings);
        if !self.incomplete {
            let helpers = paths.iter().filter(|path| is_helper(path));
            self.helpers = helpers.map(|path| path.to_string()).collect();
        }
        self
    }

    /// True when the file is in test scope.
    pub fn contains(&self, path: &str) -> bool {
        self.files.contains(path)
    }

    /// True when the finding of a secret at `start` in the file at `path` is in test scope,
    /// though its file may not be.
    pub fn contains_secret(&self, path: &str, start: u32) -> bool {
        let secrets = self.secrets.get(path);
        self.contains(path) || secrets.is_some_and(|starts| starts.contains(&start))
    }

    /// True when the file is test code: in test scope, and a test module or in a test or
    /// fixture directory ([`is_test_code_path`]).
    pub fn is_test_code(&self, path: &str) -> bool {
        self.contains(path) && is_test_code_path(path)
    }

    /// The files that are test code ([`TestScope::is_test_code`]), sorted, for the flow analysis
    /// (`hunterkai_flow::FlowOptions::test_code_files`). None when the imports were not all known.
    pub fn test_code_files(&self) -> Vec<String> {
        if self.incomplete {
            return Vec::new();
        }
        self.files
            .iter()
            .filter(|p| is_test_code_path(p))
            .cloned()
            .collect()
    }

    /// Every file in test scope, sorted, for the flow analysis
    /// (`hunterkai_flow::FlowOptions::test_scope_files`). None when the imports were not all
    /// known.
    pub fn scope_files(&self) -> Vec<String> {
        if self.incomplete {
            return Vec::new();
        }
        self.files.iter().cloned().collect()
    }

    /// Files in test scope, helpers of tests included.
    pub fn file_count(&self) -> u64 {
        self.files.union(&self.helpers).count() as u64
    }

    /// The scope of a finding: test when every file it names is in test scope, or when every
    /// import is known and its location (a flow's sink) is in test scope or its source is in
    /// test code (see the module docs). A flow into a helper of tests is in test scope too.
    pub fn scope_of(&self, f: &Finding) -> FindingScope {
        let every_file = std::iter::once(f.location.path.as_str())
            .chain(f.source.iter().map(|s| s.path.as_str()))
            .chain(f.witness.iter().map(|w| w.location.path.as_str()))
            .all(|p| self.contains(p));
        let start = f.location.span.start_byte;
        let is_secret = f.class == VulnClass::HardcodedSecret;
        let location = !self.incomplete
            && (self.contains(&f.location.path)
                || is_secret && self.contains_secret(&f.location.path, start));
        let source = !self.incomplete
            && f.source
                .as_ref()
                .is_some_and(|s| self.is_test_code(&s.path));
        let helper = f.source.is_some() && self.helpers.contains(&f.location.path);
        if every_file || location || source || helper {
            FindingScope::Test
        } else {
            FindingScope::Production
        }
    }

    /// True when a flow into `sink` is in test scope only because its source, at `source`, is in
    /// test code: a production flow into the same sink may stand next to it, as a finding of its
    /// own.
    pub fn only_source_is_test_code(&self, sink: &str, source: &str) -> bool {
        !self.incomplete
            && !self.contains(sink)
            && !self.helpers.contains(sink)
            && self.is_test_code(source)
    }

    /// Set the scope of every finding; returns how many are in test scope.
    pub fn assign(&self, findings: &mut [Finding]) -> u64 {
        let mut n = 0u64;
        for f in findings.iter_mut() {
            f.scope = self.scope_of(f);
            if f.scope == FindingScope::Test {
                n += 1;
            }
        }
        n
    }

    /// Append the test-scope rows to the ledger's layers: `findings` findings in test scope,
    /// and `calls_left_out` calls in production code that lost a target in test code, when the
    /// flow analysis had test code (no row otherwise). Two more count the modules off test paths
    /// that tests alone use and what was left out of them, when there is one.
    pub fn add_ledger_rows(
        &self,
        ledger: &mut CoverageLedger,
        findings: u64,
        calls_left_out: Option<u64>,
    ) {
        let row = |name: &str, state: &str, work: u64| LayerRow {
            name: name.to_string(),
            state: state.to_string(),
            wall_ms: 0,
            work,
        };
        let files_state = if self.incomplete { "capped" } else { "ran" };
        let rows = [
            row(LAYER_FILES, files_state, self.file_count()),
            row(LAYER_FINDINGS, "ran", findings),
            row(LAYER_IMPORTED, "ran", self.imported.len() as u64),
        ];
        let left_out = calls_left_out.map(|n| row(LAYER_CALLS_LEFT_OUT, "ran", n));
        let (modules, left_out_of_them) = self.modules_of_tests;
        let of_tests = (modules > 0).then(|| {
            [
                row(LAYER_MODULES_OF_TESTS, "ran", modules),
                row(LAYER_LEFT_OUT_OF_THEM, "ran", left_out_of_them),
            ]
        });
        for r in rows
            .into_iter()
            .chain(left_out)
            .chain(of_tests.into_iter().flatten())
        {
            set_layer(ledger, r);
        }
    }

    /// Append the `test-scope:computed-module-loads` row: `loads` loads in production code (in
    /// files not in test scope) whose module the code does not say
    /// (`hunterkai_flow::ModuleLinks::computed_loads`). Such a load may run a module on a test
    /// path that stays in test scope. The scan writes the row when it has modules on test
    /// paths. It is `capped`, with no load counted, when the imports were not all known.
    pub fn add_computed_loads_row(&self, ledger: &mut CoverageLedger, loads: u64) {
        let (state, work) = if self.incomplete {
            ("capped", 0)
        } else {
            ("ran", loads)
        };
        set_layer(
            ledger,
            LayerRow {
                name: LAYER_COMPUTED_LOADS.to_string(),
                state: state.to_string(),
                wall_ms: 0,
                work,
            },
        );
    }
}

/// Put `row` into the ledger's layers, in place of a row of the same name.
fn set_layer(ledger: &mut CoverageLedger, row: LayerRow) {
    match ledger.layers.iter_mut().find(|l| l.name == row.name) {
        Some(existing) => *existing = row,
        None => ledger.layers.push(row),
    }
}

/// The TypeScript sources of one scan that the project's build leaves out (see the module
/// docs). They stay in production scope; the coverage ledger counts them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuildExcluded {
    /// The files, sorted.
    files: Vec<String>,
    /// The scan has a project configuration file, so the rule had something to decide.
    applies: bool,
    /// The rule could not decide, so no file is listed.
    capped: bool,
}

impl BuildExcluded {
    /// The TypeScript sources among `files` (every file of the scan, with its kind) that the
    /// project's build leaves out according to its configuration files and package manifests
    /// (conditions 1 to 3 of the module docs). `facts` holds what their readers gave, by path; a
    /// configuration file or manifest of the scan without facts was not read.
    pub fn left_out_by_build<'a>(
        files: impl IntoIterator<Item = (&'a str, FileKind)>,
        facts: &BTreeMap<String, BuildFacts>,
    ) -> BuildExcluded {
        BuildExcluded::decide(files, facts, MAX_BUILD_MATCH_STEPS)
    }

    /// [`BuildExcluded::left_out_by_build`] with a budget of `budget` matching steps.
    fn decide<'a>(
        files: impl IntoIterator<Item = (&'a str, FileKind)>,
        facts: &BTreeMap<String, BuildFacts>,
        budget: u64,
    ) -> BuildExcluded {
        let files: Vec<(&str, FileKind)> = files.into_iter().collect();
        let mut configs: Vec<SelectionMatcher> = Vec::new();
        // The configurations of each directory, by index in `configs`.
        let mut config_dirs: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        let mut manifests: Vec<NameMatcher> = Vec::new();
        let mut applies = false;
        let mut capped = false;
        for &(path, _) in &files {
            let config = tsconfig::is_project_config(path);
            if !config && !package_json::is_package_manifest(path) {
                continue;
            }
            applies |= config;
            let dir = parent(path);
            let matcher = match facts.get(path) {
                Some(BuildFacts::Limit(_)) => {
                    capped = true;
                    continue;
                }
                Some(BuildFacts::Selection(selection)) if config => Ok(selection.matcher()),
                Some(BuildFacts::Package(names)) if !config => Err(names.matcher()),
                // Not read: what the file selects or names is unknown.
                _ if config => Ok(BuildSelection {
                    dir: dir.to_string(),
                    unreadable: true,
                    ..BuildSelection::default()
                }
                .matcher()),
                _ => Err(PackageNames {
                    dir: dir.to_string(),
                    unreadable: true,
                    ..PackageNames::default()
                }
                .matcher()),
            };
            match matcher {
                Ok(selection) => {
                    config_dirs.entry(dir).or_default().push(configs.len());
                    configs.push(selection);
                }
                Err(names) => manifests.push(names),
            }
        }
        let mut out = BuildExcluded {
            files: Vec::new(),
            applies,
            capped: capped
                || configs.len() > MAX_BUILD_CONFIGS
                || manifests.len() > MAX_BUILD_CONFIGS,
        };
        if !out.applies || out.capped {
            return out;
        }
        let mut steps = MatchSteps::new(budget);
        for &(path, kind) in &files {
            if !matches!(kind, FileKind::Source(Lang::TypeScript | Lang::Tsx)) || is_test_path(path)
            {
                continue;
            }
            match left_out(path, &configs, &config_dirs, &manifests, &mut steps) {
                Some(true) => out.files.push(path.to_string()),
                Some(false) => {}
                None => {
                    out.files.clear();
                    out.capped = true;
                    return out;
                }
            }
        }
        out.files.sort();
        out.files.dedup();
        out
    }

    /// Keep only the files for which `keep` holds: the caller drops those production code
    /// imports or names (condition 4 of the module docs), and those it cannot tell.
    pub fn retain(&mut self, keep: impl Fn(&str) -> bool) {
        self.files.retain(|f| keep(f));
    }

    /// The imports were not all known, so no file is decided (condition 5 of the module docs):
    /// the row is capped.
    pub fn imports_incomplete(&mut self) {
        if self.applies {
            self.files.clear();
            self.capped = true;
        }
    }

    /// The files, sorted.
    pub fn files(&self) -> &[String] {
        &self.files
    }

    /// True when the file at `path` is one of the files.
    pub fn contains(&self, path: &str) -> bool {
        self.files
            .binary_search_by(|f| f.as_str().cmp(path))
            .is_ok()
    }

    /// Append the `test-scope:build-excluded-kept` row to the ledger's layers, when the scan has
    /// a project configuration file.
    pub fn add_ledger_row(&self, ledger: &mut CoverageLedger) {
        if !self.applies {
            return;
        }
        let row = LayerRow {
            name: LAYER_BUILD_EXCLUDED_KEPT.to_string(),
            state: if self.capped { "capped" } else { "ran" }.to_string(),
            wall_ms: 0,
            work: self.files.len() as u64,
        };
        match ledger.layers.iter_mut().find(|l| l.name == row.name) {
            Some(existing) => *existing = row,
            None => ledger.layers.push(row),
        }
    }
}

/// Conditions 1 to 3 of the module docs for the file at `path`; `None` when `steps` ran out.
fn left_out(
    path: &str,
    configs: &[SelectionMatcher],
    config_dirs: &BTreeMap<&str, Vec<usize>>,
    manifests: &[NameMatcher],
    steps: &mut MatchSteps,
) -> Option<bool> {
    // 1. Every configuration of the nearest directory that has any excludes it as a source.
    let Some(nearest) = ancestors(path).find_map(|dir| config_dirs.get(dir)) else {
        return Some(false);
    };
    for &i in nearest {
        let Some(config) = configs.get(i) else {
            return Some(false);
        };
        if !config.excludes_as_source(path, steps)? {
            return Some(false);
        }
    }
    // 2. No configuration selects it.
    let mut included = false;
    for config in configs {
        if config.lists(path) {
            return Some(false);
        }
        if config.includes(path, steps)? {
            if !config.excludes(path, steps)? {
                return Some(false);
            }
            included = true;
        }
    }
    // A template in `files` or `include` names other files for the configurations that inherit
    // the list, wherever they are.
    if configs.iter().any(SelectionMatcher::has_template_files)
        && configs.iter().any(SelectionMatcher::inherits_files)
    {
        // Listed files are never excluded.
        return Some(false);
    }
    if included || configs.iter().any(SelectionMatcher::has_template_include) {
        // A configuration with an inherited `include` may include it as another one does.
        for config in configs.iter().filter(|c| c.inherits_include()) {
            if !config.excludes(path, steps)? {
                return Some(false);
            }
        }
    }
    // 3. No package manifest names it.
    for names in manifests {
        if names.names(path, steps)? {
            return Some(false);
        }
    }
    Some(true)
}

/// The directory of `path` (`""` at the scan root).
fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// The directories above the file at `path`, nearest first, the scan root last.
fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    let mut next = Some(parent(path));
    std::iter::from_fn(move || {
        let dir = next?;
        next = (!dir.is_empty()).then(|| parent(dir));
        Some(dir)
    })
}

/// The nodes reached from the `roots` along `edges` (adjacency lists by index), roots included.
/// Iterative, so a long import chain cannot exhaust the stack.
pub fn reached_from(edges: &[Vec<usize>], roots: impl IntoIterator<Item = usize>) -> Vec<bool> {
    let mut reached = vec![false; edges.len()];
    let mut stack: Vec<usize> = Vec::new();
    for r in roots {
        if let Some(seen) = reached.get_mut(r)
            && !*seen
        {
            *seen = true;
            stack.push(r);
        }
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
    reached
}

/// What [`fixtures_of_tests`] reads of a module.
#[derive(Clone, Copy, Debug)]
pub struct ModuleRole<'a> {
    /// Its repository path.
    pub path: &'a str,
    /// The path is that of test, fixture, example or build-tool code.
    pub test_code: bool,
    /// The path is that of a build tool's script or settings: no code of the application, and
    /// no test either. What it uses, it may ship.
    pub build_tool: bool,
    /// The file name alone reads as that of a module of test fixtures or helpers
    /// (`memberFixtures.ts`), or the module defines a class that only makes data for tests.
    pub fixture_name: bool,
}

impl ModuleRole<'_> {
    /// Is it code that tests the application or shows how to use it?
    pub fn is_test(&self) -> bool {
        self.test_code && !self.build_tool
    }
}

/// The modules, by index, that are fixtures of tests: their file name or a class says so, test
/// code uses them, directly or through other modules, and production code does not. `modules`
/// holds the role of each node that is a module; `edges` are the uses between the nodes, imports
/// and names in strings.
///
/// The name or the class alone proves nothing. A module that nothing uses stays production code,
/// since a job or a framework may run it, and so does one that has a test named after it
/// (`syncFixtures.test.ts`), since tests are written for code, not for fixtures. What such a
/// module uses is used by production code.
pub fn fixtures_of_tests(modules: &[Option<ModuleRole<'_>>], edges: &[Vec<usize>]) -> Vec<usize> {
    let role = |k: usize| modules.get(k).copied().flatten();
    let having = |wanted: &dyn Fn(usize, ModuleRole<'_>) -> bool| -> Vec<usize> {
        (0..modules.len())
            .filter(|&k| role(k).is_some_and(|m| wanted(k, m)))
            .collect()
    };
    let mut fixtures = having(&|_, m| m.fixture_name && !m.test_code);
    if fixtures.is_empty() {
        return fixtures;
    }
    let tests = having(&|_, m| m.is_test());
    let mut tested: BTreeSet<usize> = BTreeSet::new();
    for test in tests.iter().copied() {
        for &k in edges.get(test).map_or(&[][..], Vec::as_slice) {
            let own = |m: ModuleRole<'_>| {
                m.fixture_name && role(test).is_some_and(|t| is_named_after(t.path, m.path))
            };
            if role(k).is_some_and(own) {
                tested.insert(k);
            }
        }
    }
    let by_tests = reached_from(edges, tests);
    fixtures.retain(|k| by_tests.get(*k) == Some(&true) && !tested.contains(k));
    let production = having(&|k, m| !m.test_code && fixtures.binary_search(&k).is_err());
    let by_production = reached_from(edges, production);
    fixtures.retain(|k| by_production.get(*k) != Some(&true));
    fixtures
}

/// Does the file name of `test` hold that of `module` without its extension as a word, as the
/// name of a test does that is written for the module (`syncFixtures.test.ts`,
/// `test_syncFixtures.py`)?
pub(crate) fn is_named_after(test: &str, module: &str) -> bool {
    let file_name = |path: &str| {
        path.rsplit('/')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase()
    };
    let (test, module) = (file_name(test), file_name(module));
    let word = module.rsplit_once('.').map_or(module.as_str(), |(w, _)| w);
    let ends = |c: Option<char>| c.is_none_or(|c| !c.is_alphanumeric());
    !word.is_empty()
        && test.match_indices(word).any(|(at, _)| {
            let before = test.get(..at).and_then(|t| t.chars().next_back());
            let after = test.get(at + word.len()..).and_then(|t| t.chars().next());
            ends(before) && ends(after)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::record::{Location, StepKind, WitnessStep};
    use hunterkai_core::{
        AttemptOutcome, ClaimType, Disposition, EdgeTier, PathCondition, Severity, Span, Tier,
        VulnClass,
    };

    #[test]
    fn conventional_test_locations_and_names_are_test_paths() {
        for p in [
            "tests/test_app.py",
            "pkg/tests/helpers.py",
            "test/util.js",
            "src/__tests__/a.js",
            "spec/models/user_spec.rb",
            "app/fixtures/keys.json",
            "examples/client.py",
            "docs/example/run.js",
            "pkg/testdata/sample.py",
            "api/test-data/exports/keys.json",
            "api/test_data/keys.yaml",
            "Tests/Upper.py",
            "test_views.py",
            "app/views_test.py",
            "conftest.py",
            "app/tests.py",
            "src/app.test.ts",
            "src/App.Spec.tsx",
            "src/types.test.d.ts",
        ] {
            assert!(is_test_path(p), "{p}");
        }
    }

    #[test]
    fn production_names_that_only_resemble_tests_are_not_test_paths() {
        for p in [
            "src/testing_utils.py",
            "src/contest.py",
            "app/latest.py",
            "tests",
            "src/attest.js",
            "src/test.js",
            "src/spec.ts",
            "app/test_helpers.js",
            "app/specification/model.py",
            "app/latest-data/keys.json",
            "app/test-data.json",
            "app/examples.py",
            ".test.js",
            "",
        ] {
            assert!(!is_test_path(p), "{p}");
        }
    }

    #[test]
    fn the_test_scope_rule_stays_within_the_misuse_non_production_paths() {
        // Two rules read paths: this one, which only hides findings from the default views, and
        // the misuse rules' `non-production` path set (rules/misuse/common.yaml), which the route
        // inventory and the production-only misuse rules use. Every conventional form this rule
        // names, as projects write it, is non-production code there too, so a route the
        // inventory lists is never in a file whose findings this rule hides. The one exception
        // is a `specs/` directory, which this rule reads as test code and the path set does not.
        let mut forms: Vec<String> = TEST_DIRS
            .iter()
            .filter(|d| **d != "specs")
            .flat_map(|d| [format!("{d}/a.py"), format!("pkg/{d}/b/c.js")])
            .collect();
        forms.extend(TEST_FILE_NAMES.iter().map(|n| format!("pkg/{n}")));
        forms.extend(
            [
                "test_views.py",
                "app/views_test.py",
                "src/app.test.ts",
                "src/user.spec.js",
                "web/page.test.tsx",
            ]
            .map(String::from),
        );
        for p in &forms {
            assert!(is_test_path(p), "{p}");
            assert!(
                hunterkai_misuse::is_non_production_path(p),
                "{p} is test scope here but production for the misuse rules"
            );
        }
        assert!(is_test_path("specs/a.js"));
        assert!(!hunterkai_misuse::is_non_production_path("specs/a.js"));
    }

    /// The paths of `modules` that are fixtures of tests; each module comes with the modules it
    /// uses.
    fn fixtures<'a>(modules: &[(&'a str, &[&str])]) -> Vec<&'a str> {
        let roles: Vec<Option<ModuleRole<'_>>> = modules
            .iter()
            .map(|(path, _)| {
                Some(ModuleRole {
                    path,
                    test_code: hunterkai_misuse::is_non_production_path(path),
                    build_tool: hunterkai_misuse::is_build_tool_path(path),
                    fixture_name: hunterkai_misuse::is_fixture_module_path(path),
                })
            })
            .collect();
        let edges: Vec<Vec<usize>> = modules
            .iter()
            .map(|(_, uses)| {
                uses.iter()
                    .map(|u| modules.iter().position(|(path, _)| path == u).unwrap())
                    .collect()
            })
            .collect();
        fixtures_of_tests(&roles, &edges)
            .into_iter()
            .map(|k| modules[k].0)
            .collect()
    }

    #[test]
    fn a_module_named_for_fixtures_is_test_code_where_tests_alone_use_it() {
        let named = "src/memberFixtures.ts";
        let through = "src/orders.fixture.ts";
        // Used by a test, directly and through another such module.
        let with_server = |uses: &[&str]| {
            fixtures(&[
                (named, &[through]),
                (through, &[]),
                ("src/members.test.ts", &[named]),
                ("src/server.ts", uses),
            ])
        };
        assert_eq!(with_server(&[]), [named, through]);
        // Production code uses one of them, and so what that one uses.
        assert!(with_server(&[named]).is_empty());
        assert_eq!(with_server(&[through]), [named]);
        // Nothing uses it, or nothing but the build, which is no test.
        assert!(fixtures(&[(named, &[]), ("src/members.test.ts", &[])]).is_empty());
        for (user, is_test) in [
            ("gulpfile.js", false),
            ("webpack.config.js", false),
            ("jest.config.js", true),
        ] {
            let found = fixtures(&[(named, &[]), (user, &[named])]);
            assert_eq!(!found.is_empty(), is_test, "{user}");
        }
        // Any other name.
        for name in ["src/fixturesPanel.ts", "src/member_fixtures.py"] {
            assert!(fixtures(&[(name, &[]), ("src/members.test.ts", &[name])]).is_empty());
        }
    }

    #[test]
    fn names_of_helpers_for_tests() {
        for name in [
            "src/test-utils.ts",
            "src/testUtils.js",
            "src/testing/../test_helpers.js",
            "web/orderTestHelpers.tsx",
            "app/billing_test_utils.py",
            "src/invoice-tests-util.ts",
            "src/render.test-helper.mjs",
        ] {
            assert!(hunterkai_misuse::is_test_helper_path(name), "{name}");
        }
        for name in [
            "src/utils.ts",
            "src/latest-utils.ts",
            "src/attestUtils.ts",
            "src/contest_helpers.py",
            "src/test.js",
            "src/testimonials.ts",
            "gateways/test_gateway.js",
            "test-utils/route.ts",
            "src/test-utils.json",
            "gateways/test.py",
        ] {
            assert!(!hunterkai_misuse::is_test_helper_path(name), "{name}");
        }
    }

    #[test]
    fn a_module_with_a_test_of_its_own_is_no_fixture() {
        let job = "jobs/syncFixtures.ts";
        let parser = "lib/leagueFixtures.ts";
        for test in [
            "jobs/syncFixtures.test.ts",
            "tests/SyncFixtures.spec.ts",
            "jobs/__tests__/syncFixtures.ts",
            "tests/test_syncFixtures.py",
        ] {
            // What the job uses runs with it, though only a test names it besides.
            let modules: &[(&str, &[&str])] = &[
                (job, &[parser]),
                (parser, &[]),
                (test, &[job]),
                ("tests/parser.test.ts", &[parser]),
            ];
            assert!(fixtures(modules).is_empty(), "{test}");
        }
        for test in [
            "jobs/resyncFixtures.test.ts",
            "jobs/syncFixturesAll.test.ts",
        ] {
            assert_eq!(fixtures(&[(job, &[]), (test, &[job])]), [job], "{test}");
        }
    }

    fn finding(path: &str, source: Option<&str>, steps: &[&str]) -> Finding {
        let loc = |p: &str| Location {
            path: p.into(),
            span: Span::default(),
            symbol: None,
            snippet: None,
        };
        Finding {
            id: "HK-0001".into(),
            occurrence_id: "hk1-000000000000000000000001".into(),
            rule_id: "py.sql-injection".into(),
            class: VulnClass::SqlInjection,
            cwe: vec![89],
            severity: Severity::Critical,
            claim_type: ClaimType::Flow,
            tier: Tier::Candidate,
            blocking_cause: None,
            edge_tier: None,
            title: String::new(),
            message: String::new(),
            location: loc(path),
            source: source.map(loc),
            witness: steps
                .iter()
                .map(|p| WitnessStep {
                    kind: StepKind::Assign,
                    location: loc(p),
                    note: String::new(),
                    edge: EdgeTier::Strict,
                })
                .collect(),
            atoms: vec![],
            guards_on_chop: vec![],
            sanitizers_on_chop: vec![],
            cone_signature: "cone1-0".into(),
            region_complete: true,
            path_condition: PathCondition::Unchecked,
            attempt: AttemptOutcome::NotAttempted,
            disposition: Disposition::Open,
            alt_witnesses: 0,
            other_sources: vec![],
            fix_note: String::new(),
            precision: String::new(),
            secret: None,
            scope: FindingScope::Production,
        }
    }

    /// Unit tests, a fixture, and the application's own modules.
    fn scope() -> TestScope {
        TestScope::new(
            [
                "tests/test_a.py",
                "tests/conftest.py",
                "app/views.py",
                "app/db.py",
            ],
            [],
            false,
        )
    }

    #[test]
    fn a_finding_whose_every_file_is_test_code_is_test_scope() {
        let inside = finding(
            "tests/test_a.py",
            Some("tests/conftest.py"),
            &["tests/conftest.py", "tests/test_a.py"],
        );
        assert_eq!(scope().scope_of(&inside), FindingScope::Test);
        // A misuse finding names its location only.
        assert_eq!(
            scope().scope_of(&finding("tests/conftest.py", None, &[])),
            FindingScope::Test
        );
        assert_eq!(
            scope().scope_of(&finding("app/db.py", None, &[])),
            FindingScope::Production
        );
    }

    #[test]
    fn a_sink_in_test_code_is_test_scope_whatever_reaches_it() {
        // Request data of a production route, through production code, into a sink a unit test
        // holds: that sink runs only under a test runner.
        let into_test = finding(
            "tests/test_a.py",
            Some("app/views.py"),
            &["app/views.py", "app/db.py", "tests/test_a.py"],
        );
        assert_eq!(scope().scope_of(&into_test), FindingScope::Test);
        let through_production = finding(
            "tests/test_a.py",
            Some("tests/test_a.py"),
            &["app/db.py", "tests/test_a.py"],
        );
        assert_eq!(scope().scope_of(&through_production), FindingScope::Test);
        let production = finding("app/db.py", Some("app/views.py"), &["app/views.py"]);
        let mut all = vec![into_test, production];
        assert_eq!(scope().assign(&mut all), 1);
        assert_eq!(all[0].scope, FindingScope::Test);
        assert_eq!(all[1].scope, FindingScope::Production);
    }

    #[test]
    fn production_endpoints_stay_production_through_a_test_helper() {
        let through_test = finding(
            "app/db.py",
            Some("app/views.py"),
            &["app/views.py", "tests/conftest.py", "app/db.py"],
        );
        assert_eq!(scope().scope_of(&through_test), FindingScope::Production);
    }

    #[test]
    fn a_sink_in_a_test_path_production_imports_stays_production() {
        let scope = TestScope::new(
            ["app/main.py", "tests/db.py", "tests/test_db.py"],
            ["tests/db.py"],
            false,
        );
        let into_imported = finding(
            "tests/db.py",
            Some("app/main.py"),
            &["app/main.py", "tests/db.py"],
        );
        assert_eq!(scope.scope_of(&into_imported), FindingScope::Production);
        let into_test = finding(
            "tests/test_db.py",
            Some("app/main.py"),
            &["app/main.py", "tests/db.py", "tests/test_db.py"],
        );
        assert_eq!(scope.scope_of(&into_test), FindingScope::Test);
    }

    #[test]
    fn a_flow_from_a_source_in_test_code_is_test_scope() {
        // A handler a unit test defines reads request data into production code: that source
        // never produces data in the application.
        let from_test = finding(
            "app/db.py",
            Some("tests/test_a.py"),
            &["tests/test_a.py", "app/views.py", "app/db.py"],
        );
        assert_eq!(scope().scope_of(&from_test), FindingScope::Test);
        // A production source through the same code stays production.
        let from_production = finding("app/db.py", Some("app/views.py"), &["app/views.py"]);
        assert_eq!(scope().scope_of(&from_production), FindingScope::Production);
        // Only the source decides for the first; a sink in test scope decides by itself.
        let by_source = |s: &TestScope, sink, source| s.only_source_is_test_code(sink, source);
        assert!(by_source(&scope(), "app/db.py", "tests/test_a.py"));
        assert!(!by_source(&scope(), "app/db.py", "app/views.py"));
        assert!(!by_source(&scope(), "tests/conftest.py", "tests/test_a.py"));
        // Without every import, test code is not told apart.
        let mut incomplete = scope();
        incomplete.incomplete = true;
        assert!(!by_source(&incomplete, "app/db.py", "tests/test_a.py"));
    }

    #[test]
    fn a_flow_from_an_example_application_stays_production() {
        // An example shows how an application uses the code: a flow from it into the code is a
        // finding about that code. A sink inside the example is still test scope.
        let scope = TestScope::new(
            ["examples/demo.py", "lib/store.py", "examples/test_demo.py"],
            [],
            false,
        );
        let into_library = finding(
            "lib/store.py",
            Some("examples/demo.py"),
            &["examples/demo.py", "lib/store.py"],
        );
        assert_eq!(scope.scope_of(&into_library), FindingScope::Production);
        let into_example = finding(
            "examples/demo.py",
            Some("lib/store.py"),
            &["lib/store.py", "examples/demo.py"],
        );
        assert_eq!(scope.scope_of(&into_example), FindingScope::Test);
        // A test module in an example directory is test code.
        let from_example_test = finding(
            "lib/store.py",
            Some("examples/test_demo.py"),
            &["examples/test_demo.py", "lib/store.py"],
        );
        assert_eq!(scope.scope_of(&from_example_test), FindingScope::Test);
    }

    #[test]
    fn a_source_in_a_test_path_production_imports_stays_production() {
        let scope = TestScope::new(
            ["app/main.py", "tests/db.py", "tests/test_db.py"],
            ["tests/db.py"],
            false,
        );
        let from_imported = finding("app/main.py", Some("tests/db.py"), &["tests/db.py"]);
        assert_eq!(scope.scope_of(&from_imported), FindingScope::Production);
        assert!(!scope.is_test_code("tests/db.py"));
        assert!(scope.is_test_code("tests/test_db.py"));
    }

    #[test]
    fn test_code_is_test_scope_outside_example_directories() {
        for p in [
            "tests/helpers.py",
            "pkg/test/util.js",
            "src/__tests__/a.js",
            "spec/models/user.rb",
            "app/fixtures/keys.py",
            "pkg/testdata/sample.py",
            "examples/test_demo.py",
            "examples/tests/demo.py",
            "examples/app.test.ts",
            "docs/example/conftest.py",
        ] {
            assert!(is_test_code_path(p), "{p}");
            assert!(is_test_path(p), "{p}");
        }
        for p in [
            "examples/demo.py",
            "docs/example/run.js",
            "Examples/Client.py",
            "app/views.py",
            "app/examples.py",
        ] {
            assert!(!is_test_code_path(p), "{p}");
        }
        assert!(is_test_path("examples/demo.py"));
        // The files the flow analysis gets: sorted, without example code, and none without every
        // import.
        let files = [
            "tests/test_b.py",
            "examples/demo.py",
            "app/views.py",
            "tests/test_a.py",
        ];
        let scope = TestScope::new(files, [], false);
        assert_eq!(
            scope.test_code_files(),
            vec!["tests/test_a.py".to_string(), "tests/test_b.py".to_string()]
        );
        // Every file in test scope, example code included.
        assert_eq!(
            scope.scope_files(),
            vec![
                "examples/demo.py".to_string(),
                "tests/test_a.py".to_string(),
                "tests/test_b.py".to_string()
            ]
        );
        let partial = TestScope::new(files, [], true);
        assert!(partial.test_code_files().is_empty());
        assert!(partial.scope_files().is_empty());
    }

    #[test]
    fn a_flow_that_ends_in_a_helper_of_tests_is_test_scope() {
        let files = [
            "app/views.py",
            "app/render-test-utils.ts",
            "tests/test_a.py",
        ];
        let helper = files[1];
        let paths = BTreeSet::from([helper, "app/factories.py"]);
        let is_helper = |path: &str| path == helper;
        let scope = TestScope::new(files, [], false).with_modules_of_tests(&paths, 3, is_helper);
        let of = |sink: &str, source| scope.scope_of(&finding(sink, source, &[]));
        assert_eq!(of(helper, Some(files[0])), FindingScope::Test);
        // The flow may stand for one from production code too.
        assert_eq!(of(files[0], Some(helper)), FindingScope::Production);
        assert_eq!(of(files[0], Some(files[0])), FindingScope::Production);
        // A finding about the file alone keeps the scope of its path.
        assert_eq!(of(helper, None), FindingScope::Production);
        assert!(scope.only_source_is_test_code(files[0], files[2]));
        assert!(!scope.only_source_is_test_code(helper, files[2]));
        assert_eq!(scope.file_count(), 2);
        // Nothing is one when the imports were not all known.
        let partial = TestScope::new(files, [], true).with_modules_of_tests(&paths, 3, is_helper);
        let flow = finding(helper, Some(files[0]), &[]);
        assert_eq!(partial.scope_of(&flow), FindingScope::Production);
        assert_eq!(partial.file_count(), 1);
    }

    #[test]
    fn without_every_import_only_a_finding_wholly_in_test_code_is_test_scope() {
        // Which test paths production code imports is not known: `tests/test_a.py` may be one.
        let scope = TestScope::new(["tests/test_a.py", "app/views.py"], [], true);
        let into_test = finding(
            "tests/test_a.py",
            Some("app/views.py"),
            &["app/views.py", "tests/test_a.py"],
        );
        assert_eq!(scope.scope_of(&into_test), FindingScope::Production);
        let from_test = finding(
            "app/views.py",
            Some("tests/test_a.py"),
            &["tests/test_a.py", "app/views.py"],
        );
        assert_eq!(scope.scope_of(&from_test), FindingScope::Production);
        let inside = finding("tests/test_a.py", Some("tests/test_a.py"), &[]);
        assert_eq!(scope.scope_of(&inside), FindingScope::Test);
    }

    #[test]
    fn a_test_path_that_production_imports_stays_in_production_scope() {
        // A repository that names its database module `tests/db.py` cannot hide it: the
        // application imports it.
        let scope = TestScope::new(
            ["app/main.py", "tests/db.py", "tests/test_db.py"],
            ["tests/db.py", "app/main.py"],
            false,
        );
        assert!(!scope.contains("tests/db.py"));
        assert!(scope.contains("tests/test_db.py"));
        assert!(!scope.contains("app/main.py"));
        let rows_of = |calls_left_out: Option<u64>| {
            let mut ledger = CoverageLedger::default();
            scope.add_ledger_rows(&mut ledger, 3, calls_left_out);
            ledger
                .layers
                .iter()
                .map(|l| (l.name.clone(), l.state.clone(), l.work))
                .collect::<Vec<(String, String, u64)>>()
        };
        let expected = |extra: &[(&str, u64)]| {
            [
                ("test-scope", 1),
                ("test-scope:findings", 3),
                ("test-scope:imported-by-production", 1),
            ]
            .iter()
            .chain(extra)
            .map(|&(name, work)| (name.to_string(), "ran".to_string(), work))
            .collect::<Vec<(String, String, u64)>>()
        };
        assert_eq!(rows_of(None), expected(&[]));
        // With test code in the flow analysis, the calls it left out are counted, none included.
        assert_eq!(
            rows_of(Some(2)),
            expected(&[("test-scope:calls-left-out", 2)])
        );
        assert_eq!(
            rows_of(Some(0)),
            expected(&[("test-scope:calls-left-out", 0)])
        );
        let partial = TestScope::new(["tests/a.py"], [], true);
        let mut ledger = CoverageLedger::default();
        partial.add_ledger_rows(&mut ledger, 0, None);
        assert_eq!(ledger.layers[0].state, "capped");
    }

    #[test]
    fn reachability_follows_chains_and_ignores_bad_indices() {
        let edges = vec![vec![1], vec![2, 99], vec![0], vec![]];
        assert_eq!(reached_from(&edges, [0]), vec![true, true, true, false]);
        assert_eq!(
            reached_from(&edges, [3, 42]),
            vec![false, false, false, true]
        );
        // A long chain is walked without recursion.
        let n = 200_000;
        let chain: Vec<Vec<usize>> = (0..n).map(|i| vec![i + 1]).collect();
        assert!(reached_from(&chain, [0]).into_iter().all(|r| r));
    }

    /// What the readers give for each configuration file and manifest of `files`.
    fn facts_of(files: &[(&str, &str)]) -> BTreeMap<String, BuildFacts> {
        files
            .iter()
            .filter_map(|(path, text)| {
                crate::files::build_facts(path, text.as_bytes()).map(|f| (path.to_string(), f))
            })
            .collect()
    }

    /// The rule over `files` (path and text), with every configuration file and manifest read.
    fn build_rule(files: &[(&str, &str)]) -> BuildExcluded {
        let facts = facts_of(files);
        BuildExcluded::left_out_by_build(
            files.iter().map(|(p, _)| (*p, FileKind::from_path(p))),
            &facts,
        )
    }

    fn left_out_files(files: &[(&str, &str)]) -> Vec<String> {
        build_rule(files).files().to_vec()
    }

    /// A project whose configuration leaves `snippets/` out of the build.
    const EXCLUDING: (&str, &str) = (
        "tsconfig.json",
        r#"{"compilerOptions": {"outDir": "dist"}, "exclude": ["snippets", "dist"]}"#,
    );
    const SERVER: (&str, &str) = ("src/server.ts", "export const port = 8080;\n");
    const SNIPPET: (&str, &str) = ("snippets/variant.ts", "export const n = 1;\n");

    #[test]
    fn a_source_every_nearest_configuration_excludes_and_nothing_selects_is_left_out() {
        assert_eq!(
            left_out_files(&[EXCLUDING, SERVER, SNIPPET]),
            vec!["snippets/variant.ts"]
        );
        // Declaration files, JavaScript and test paths are not considered.
        let others = [
            EXCLUDING,
            ("snippets/types.d.ts", "export type A = string;\n"),
            ("snippets/plain.js", "module.exports = 1;\n"),
            ("snippets/__tests__/variant.ts", "export const n = 1;\n"),
            ("snippets/view.tsx", "export const v = 1;\n"),
            ("snippets/esm.mts", "export const v = 1;\n"),
        ];
        assert_eq!(
            left_out_files(&others),
            vec!["snippets/esm.mts", "snippets/view.tsx"]
        );
    }

    #[test]
    fn a_nearer_configuration_without_the_exclusion_keeps_a_source_in_the_build() {
        let nested = ("snippets/tsconfig.json", "{}");
        assert!(left_out_files(&[EXCLUDING, SNIPPET, nested]).is_empty());
        // Every configuration of the nearest directory must exclude it.
        let sibling = (
            "tsconfig.build.json",
            r#"{"extends": "./tsconfig.json", "exclude": ["**/*.spec.ts"]}"#,
        );
        assert!(left_out_files(&[EXCLUDING, SNIPPET, sibling]).is_empty());
        let unreadable = ("jsconfig.json", "{");
        assert!(left_out_files(&[EXCLUDING, SNIPPET, unreadable]).is_empty());
        // A configuration file that was not read counts as unreadable.
        let facts = facts_of(&[EXCLUDING]);
        let unread = BuildExcluded::left_out_by_build(
            [
                ("tsconfig.json", FileKind::Config),
                ("tsconfig.app.json", FileKind::Config),
                ("snippets/variant.ts", FileKind::from_path("x.ts")),
            ],
            &facts,
        );
        assert!(unread.files().is_empty());
    }

    #[test]
    fn a_source_another_configuration_selects_stays_in_the_build() {
        let tools = (
            "tools/tsconfig.json",
            r#"{"include": ["../snippets/**/*.ts"]}"#,
        );
        assert!(left_out_files(&[EXCLUDING, SNIPPET, tools]).is_empty());
        let listed = (
            "tools/tsconfig.json",
            r#"{"files": ["../snippets/variant.ts"]}"#,
        );
        assert!(left_out_files(&[EXCLUDING, SNIPPET, listed]).is_empty());
        // A configuration in another directory that extends a base without an include of its
        // own may inherit one that covers the file.
        let base = (
            "tsconfig.json",
            r#"{"include": ["**/*"], "exclude": ["snippets"]}"#,
        );
        let inheriting = (
            "app/tsconfig.json",
            r#"{"extends": "../tsconfig.json", "exclude": ["dist"]}"#,
        );
        assert!(left_out_files(&[base, SNIPPET, inheriting]).is_empty());
        let own_include = (
            "app/tsconfig.json",
            r#"{"extends": "../tsconfig.json", "include": ["src"]}"#,
        );
        assert_eq!(
            left_out_files(&[base, SNIPPET, own_include]),
            vec!["snippets/variant.ts"]
        );
    }

    #[test]
    fn a_list_from_the_configuration_directory_moves_with_the_configuration_that_inherits_it() {
        // The base's own lists do not name the snippet: they are relative to `config/`. Those of
        // a configuration that inherits them start at its own directory.
        let include = (
            "config/tsconfig.base.json",
            r#"{"include": ["${configDir}/snippets"]}"#,
        );
        assert_eq!(
            left_out_files(&[EXCLUDING, SNIPPET, include]),
            vec!["snippets/variant.ts"]
        );
        let inherits = (
            "tools/tsconfig.json",
            r#"{"extends": "../config/tsconfig.base.json"}"#,
        );
        assert!(left_out_files(&[EXCLUDING, SNIPPET, include, inherits]).is_empty());
        // Its own exclusion, or an `include` of its own, still decides.
        for own in [
            r#"{"extends": "../config/tsconfig.base.json", "exclude": ["../snippets"]}"#,
            r#"{"extends": "../config/tsconfig.base.json", "include": ["src"]}"#,
        ] {
            assert_eq!(
                left_out_files(&[EXCLUDING, SNIPPET, include, ("tools/tsconfig.json", own)]),
                vec!["snippets/variant.ts"],
                "{own}"
            );
        }
        // A listed file is selected whatever the exclusions say.
        let files = (
            "config/tsconfig.base.json",
            r#"{"files": ["${configDir}/snippets/variant.ts"]}"#,
        );
        assert_eq!(
            left_out_files(&[EXCLUDING, SNIPPET, files]),
            vec!["snippets/variant.ts"]
        );
        let excludes = (
            "tools/tsconfig.json",
            r#"{"extends": "../config/tsconfig.base.json", "exclude": ["../snippets"]}"#,
        );
        assert!(left_out_files(&[EXCLUDING, SNIPPET, files, excludes]).is_empty());
        let own_files = (
            "tools/tsconfig.json",
            r#"{"extends": "../config/tsconfig.base.json", "files": ["a.ts"],
                "exclude": ["../snippets"]}"#,
        );
        assert_eq!(
            left_out_files(&[EXCLUDING, SNIPPET, files, own_files]),
            vec!["snippets/variant.ts"]
        );
    }

    #[test]
    fn a_source_a_package_manifest_names_stays_in_the_build() {
        for manifest in [
            r#"{"scripts": {"variant": "ts-node snippets/variant.ts"}}"#,
            r#"{"main": "snippets/variant.js"}"#,
            r#"{"bin": {"variant": "./snippets/variant"}}"#,
            r#"{"exports": {"./snippets/*": "./snippets/*.js"}}"#,
            "{",
        ] {
            let files = [EXCLUDING, SNIPPET, ("package.json", manifest)];
            assert!(left_out_files(&files).is_empty(), "{manifest}");
        }
        let unrelated = ("package.json", r#"{"main": "dist/server.js"}"#);
        assert_eq!(
            left_out_files(&[EXCLUDING, SNIPPET, unrelated]),
            vec!["snippets/variant.ts"]
        );
    }

    #[test]
    fn an_exclusion_of_the_build_output_alone_leaves_no_source_out() {
        let config = (
            "tsconfig.json",
            r#"{"compilerOptions": {"outDir": "out", "declarationDir": "types"},
                "exclude": ["out", "types/**/*"]}"#,
        );
        let files = [
            config,
            ("out/generated.ts", "export const n = 1;\n"),
            ("types/model.ts", "export const n = 1;\n"),
        ];
        assert!(left_out_files(&files).is_empty());
    }

    #[test]
    fn the_rule_decides_nothing_past_a_limit_and_says_so() {
        let row = |rule: &BuildExcluded| {
            let mut ledger = CoverageLedger::default();
            rule.add_ledger_row(&mut ledger);
            ledger
                .layers
                .iter()
                .map(|l| (l.name.clone(), l.state.clone(), l.work))
                .collect::<Vec<_>>()
        };
        let kept = |state: &str, work: u64| {
            vec![(
                LAYER_BUILD_EXCLUDED_KEPT.to_string(),
                state.to_string(),
                work,
            )]
        };
        assert_eq!(
            row(&build_rule(&[EXCLUDING, SERVER, SNIPPET])),
            kept("ran", 1)
        );
        // Without a project configuration there is nothing to decide and no row.
        assert!(row(&build_rule(&[SERVER, SNIPPET])).is_empty());
        // A reader limit.
        let many: Vec<String> = (0..=tsconfig::MAX_FILES_ENTRIES)
            .map(|i| format!("\"src/{i}.ts\""))
            .collect();
        let past = format!("{{\"files\": [{}]}}", many.join(","));
        let limited = build_rule(&[EXCLUDING, SNIPPET, ("lib/tsconfig.json", past.as_str())]);
        assert_eq!(row(&limited), kept("capped", 0));
        // Too many configuration files.
        let paths: Vec<String> = (0..=MAX_BUILD_CONFIGS)
            .map(|i| format!("pkg{i}/tsconfig.json"))
            .collect();
        let mut files: Vec<(&str, &str)> = paths.iter().map(|p| (p.as_str(), "{}")).collect();
        files.extend([EXCLUDING, SNIPPET]);
        assert_eq!(row(&build_rule(&files)), kept("capped", 0));
        // The matching budget.
        let facts = facts_of(&[EXCLUDING, SNIPPET]);
        let starved = BuildExcluded::decide(
            [EXCLUDING, SNIPPET]
                .iter()
                .map(|(p, _)| (*p, FileKind::from_path(p))),
            &facts,
            3,
        );
        assert_eq!(row(&starved), kept("capped", 0));
        // Imports that were not all known.
        let mut incomplete = build_rule(&[EXCLUDING, SNIPPET]);
        incomplete.imports_incomplete();
        assert_eq!(row(&incomplete), kept("capped", 0));
        // Files production code imports or names are dropped by the caller.
        let mut reached = build_rule(&[EXCLUDING, SNIPPET]);
        assert!(reached.contains("snippets/variant.ts"));
        reached.retain(|p| p != "snippets/variant.ts");
        assert_eq!(row(&reached), kept("ran", 0));
    }

    #[test]
    fn ancestors_run_from_the_nearest_directory_to_the_scan_root() {
        assert_eq!(
            ancestors("a/b/c.ts").collect::<Vec<_>>(),
            vec!["a/b", "a", ""]
        );
        assert_eq!(ancestors("c.ts").collect::<Vec<_>>(), vec![""]);
    }
}
