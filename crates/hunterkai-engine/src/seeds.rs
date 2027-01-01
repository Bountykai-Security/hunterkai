//! What the files of a scan say about a program that fills the database.
//!
//! The project declares the program (`hunterkai_misuse::SeedProgram`), the uses between the
//! modules say what belongs to it and who else runs that, and the other files say whether
//! somebody runs it where others reach the application (`hunterkai_misuse::seed_runs`).

use std::collections::{BTreeMap, BTreeSet};

use hunterkai_core::{BlockingCause, VulnClass};
use hunterkai_flow::CappedStage;
use hunterkai_javascript::tsconfig::parse_jsonc;
use hunterkai_misuse::{MisuseFinding, SeedProgram, SeedRuns};
use hunterkai_universe::{Universe, UniverseFile};

use crate::start_files::{can_start_programs, is_left_out, text_of};
use crate::test_scope::{ModuleRole, TestScope, is_named_after, reached_from};

/// Most programs a scan reads. A project has one for each of its databases.
const MAX_PROGRAMS: usize = 64;

/// Put before the message of a finding held for this reason.
const NOTE: &str = "Data for development: the project declares the program that this belongs to as \
                    the one that fills its database, the tests use it too, and HunterKai found \
                    nothing that runs it where others reach the application. Whoever fills \
                    another database with it gets this there too.";

/// The programs of a scan that fill a database with data to develop and test with.
#[derive(Debug, Default)]
pub struct SeedData {
    programs: Vec<SeedProgram>,
    /// Every module that runs with one of them, and with nothing else but tests.
    modules: BTreeSet<String>,
    /// There were too many programs or scripts to compare, so that some or no findings are held.
    is_capped: bool,
}

impl SeedData {
    /// The programs that the project declares, as far as findings lie in them (`found_in` are
    /// the paths of the files with findings), with the modules that belong to them:
    /// those that the program uses, directly or through others, or whose folder it names, when
    /// their own names speak of such programs too.
    ///
    /// `modules` holds the role of each node that is a module; `edges` are the uses between the
    /// nodes, imports and names in strings. A module that production code uses is no part of the
    /// program, and a program none of whose modules a test uses is left out: what fills the
    /// database of the tests is no secret of anybody, while a program that nothing else uses can
    /// be the one that sets up a new system.
    pub fn find<'p>(
        universe: &Universe,
        modules: &[Option<ModuleRole<'_>>],
        edges: &[Vec<usize>],
        found_in: impl IntoIterator<Item = &'p str>,
    ) -> SeedData {
        let mut out = SeedData::default();
        let found: BTreeSet<&str> = found_in
            .into_iter()
            .filter(|path| hunterkai_misuse::speaks_of_seeds(path))
            .collect();
        if found.is_empty() {
            return out;
        }
        let mut by_path: BTreeMap<&str, usize> = BTreeMap::new();
        for (node, module) in modules.iter().enumerate() {
            if let Some(module) = module.filter(|m| !m.test_code) {
                by_path.insert(module.path, node);
            }
        }
        let declared = universe
            .files
            .iter()
            .filter(|f| hunterkai_misuse::may_declare_seeds(&f.path) && !is_left_out(f))
            .filter_map(|f| Some(SeedProgram::declared_in(&f.path, &f.read().ok()?)))
            .flatten()
            .filter(|program| by_path.contains_key(program.path()));
        for (number, program) in declared.enumerate() {
            if number >= MAX_PROGRAMS {
                out.is_capped = true;
                break;
            }
            let text = universe.get(program.path()).and_then(|f| f.read().ok());
            let text = text.map(|t| String::from_utf8_lossy(&t).into_owned());
            let folders = program.folders(&text.unwrap_or_default());
            let members = members(&program, &folders, modules, edges, &by_path);
            if members.iter().any(|path| found.contains(path.as_str())) {
                out.modules.extend(members);
                out.programs.push(program);
            }
        }
        out
    }

    /// Ask the other files of the scan who runs the programs. Files in test scope are not asked.
    /// Without an answer no finding is held.
    pub fn ask(&mut self, universe: &Universe, tests: &TestScope) {
        if self.programs.is_empty() {
            return;
        }
        let test_scope: BTreeSet<String> = tests.scope_files().into_iter().collect();
        let asked = |f: &&UniverseFile| {
            !is_left_out(f) && !test_scope.contains(&f.path) && !self.modules.contains(&f.path)
        };
        let is_manifest = |f: &&UniverseFile| f.path.rsplit('/').next() == Some("package.json");
        let read = |f| -> (&str, Option<Vec<u8>>) {
            let f: &UniverseFile = f;
            (f.path.as_str(), text_of(f).ok())
        };
        // These may hold comments.
        let read_tasks = |f| {
            let (path, text) = read(f);
            let tasks = text.and_then(|t| parse_jsonc(&t));
            (path, tasks.map(|t| t.to_string().into_bytes()))
        };
        let files = || universe.files.iter().filter(asked);
        let lists_tasks = |f: &&UniverseFile| hunterkai_misuse::lists_tasks(&f.path);
        // The file that declares a program names it.
        let can_run = |f: &&UniverseFile| {
            can_start_programs(f) && !hunterkai_misuse::may_declare_seeds(&f.path)
        };
        let runs = hunterkai_misuse::seed_runs(
            &self.programs,
            files()
                .filter(is_manifest)
                .map(read)
                .chain(files().filter(lists_tasks).map(read_tasks)),
            files().filter(can_run).map(read),
        );
        if runs != SeedRuns::ForDevelopment {
            self.programs.clear();
            self.modules.clear();
            self.is_capped |= runs == SeedRuns::TooMuch;
        }
    }

    /// The row that says that there was too much to compare, so that a finding that lies in such
    /// a program may not be held for that reason.
    pub fn capped(&self) -> Option<CappedStage> {
        self.is_capped.then(|| CappedStage {
            stage: "seed-programs".to_string(),
            bound: "comparisons".to_string(),
            hits: 1,
        })
    }

    /// Hold a finding in the file at `path` at Plausible when it lies in such a program, and say
    /// why in its message. A hard-coded secret stays as it is: it may be the password with which
    /// somebody signs in to a new system.
    pub fn hold(&self, path: &str, finding: &mut MisuseFinding) {
        if finding.blocking_cause.is_none()
            && finding.class != VulnClass::HardcodedSecret
            && hunterkai_misuse::is_production_only(&finding.rule_id)
            && self.modules.contains(path)
        {
            finding.blocking_cause = Some(BlockingCause::AssumedSafeUse);
            finding.message = format!("{NOTE} {}", finding.message);
        }
    }
}

/// The modules of one program. Empty when production code uses the program itself, or when no
/// test uses any of them.
fn members(
    program: &SeedProgram,
    folders: &BTreeSet<String>,
    modules: &[Option<ModuleRole<'_>>],
    edges: &[Vec<usize>],
    by_path: &BTreeMap<&str, usize>,
) -> BTreeSet<String> {
    let Some(&first) = by_path.get(program.path()) else {
        return BTreeSet::new();
    };
    let role = |node: usize| modules.get(node).copied().flatten();
    let belongs =
        |node: &usize| role(*node).is_some_and(|m| !m.test_code && program.may_hold(m.path));
    let named = by_path.iter().filter(|(path, _)| {
        path.rsplit_once('/')
            .is_some_and(|(folder, _)| folders.contains(folder))
    });
    let mut open: Vec<usize> = named.map(|(_, &node)| node).filter(belongs).collect();
    open.push(first);
    let mut parts: BTreeSet<usize> = BTreeSet::new();
    while let Some(node) = open.pop() {
        if parts.insert(node) {
            let used = edges.get(node).map_or(&[][..], Vec::as_slice);
            open.extend(used.iter().copied().filter(belongs));
        }
    }
    let having = |wanted: fn(&ModuleRole<'_>) -> bool| {
        (0..modules.len()).filter(move |&node| role(node).is_some_and(|m| wanted(&m)))
    };
    let production = having(|m| !m.test_code).filter(|node| !parts.contains(node));
    let by_production = reached_from(edges, production);
    // A test that is written for the program says nothing about who else runs it.
    let is_own = |test: &usize| {
        let named_after = |part: &usize| {
            let paths = role(*test).zip(role(*part));
            paths.is_some_and(|(test, part)| is_named_after(test.path, part.path))
        };
        let used = edges.get(*test).map_or(&[][..], Vec::as_slice);
        used.iter()
            .filter(|node| parts.contains(node))
            .any(named_after)
    };
    let by_tests = reached_from(edges, having(|m| m.is_test()).filter(|test| !is_own(test)));
    if by_production.get(first) == Some(&true) {
        return BTreeSet::new();
    }
    parts.retain(|&node| by_production.get(node) != Some(&true));
    if !parts.iter().any(|&node| by_tests.get(node) == Some(&true)) {
        return BTreeSet::new();
    }
    parts
        .into_iter()
        .filter_map(|node| Some(role(node)?.path.to_string()))
        .collect()
}
