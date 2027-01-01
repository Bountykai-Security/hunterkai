//! Secrets that a library, or the name of a settings module, says are test data.
//!
//! The path of a file says whether it is test code ([`crate::test_scope`]). Two kinds of classes
//! say it for what is in them, wherever their file lies:
//!
//! * A class that descends from the test case of a test framework (`unittest.TestCase` and what
//!   other libraries build on it). What stands in its body belongs to a test.
//! * A class that descends from a factory (factory_boy). The library replaces the fixtures of
//!   tests, so the values that such a class declares, and those a call hands to it, belong to
//!   records that somebody made up. A method of the class can do anything else, such as open a
//!   connection.
//!
//! The classes of the libraries are data (`test_data` in `rules/misuse/common.yaml`). The classes
//! of the scan that descend from them are found through imports and the classes in between
//! ([`hunterkai_flow::library_classes`]); a base class of unknown origin decides nothing.
//!
//! What follows for a secret depends on who uses its module, by the same uses between modules as
//! the test scope:
//!
//! | The secret is | tests alone use the module | nothing does | other code does |
//! |---|---|---|---|
//! | in a test case | test scope | test scope | as it is |
//! | declared by a factory, or handed to one where factories are defined | test scope | Plausible | Plausible |
//! | handed to a factory in another module | test scope | as it is | as it is |
//! | in settings named for tests | test scope | test scope | see below |
//!
//! Settings that a project writes for its tests are often called so, too (`testing_config.py`), and
//! a test runner is told their name on a command line or in the environment. So the name counts
//! until something else uses the module. Code that imports it, or names it outright, runs with it,
//! and the secret stays as it is. Code that has its name in a collection only (a script that packs
//! files, a table with one entry for each environment), or that imports a module by a name it
//! builds, may never run with it, and a file of a container, a process manager or a shell that names
//! it may be one for tests: then the secret is held at Plausible. A path that code joins from parts,
//! and a name that it builds for any other loader, are not read. The file has to say first that the
//! secret does not stand beside the address of another machine ([`DevelopmentSign::TestSettings`]).
//!
//! Other code can read what a test case holds, so nothing follows there. From a factory it only
//! gets the records, and whether one of them is an account of the running application is not
//! known, so such a secret is held at Plausible, and its message says so. That a factory is used
//! by nothing proves nothing either: its module may be a program of its own. Where the module is one
//! of fixtures by itself ([`fixtures_of_tests`]), the scan leaves out what the rules for production
//! code find in it, these secrets among them. A module without a factory that hands a value to one
//! makes a record for itself, the first administrator perhaps, so that value stays as it is. Nobody
//! asks whether other code reads a value from the class (`PersonFactory.password`).
//!
//! Only secrets are asked about. A key in the format of a provider is never held for a factory,
//! since nobody makes one up for a record.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use hunterkai_core::{BlockingCause, Span, VulnClass};
use hunterkai_flow::{FlowOptions, library_classes};
use hunterkai_ir::Module;
use hunterkai_misuse::{
    DevelopmentSign, MisuseFinding, TEST_SETTINGS_NOTE, TestData, is_build_tool_path, test_data,
};
use hunterkai_specs::SpecSet;

use crate::test_scope::{ModuleRole, fixtures_of_tests, reached_from};

/// What the message of a secret held for a factory says before the message of its rule.
const NOTE: &str = "The value belongs to a record that a factory for tests makes, so it looks \
                    like test data; HunterKai cannot confirm that only tests make this record.";

/// The modules of a scan and the uses between them.
#[derive(Clone, Debug, Default)]
pub struct ModuleUses {
    /// Per node that is a module, its path and whether that is the path of test code
    /// ([`ModuleRole::test_code`]).
    pub modules: Vec<Option<(String, bool)>>,
    /// The nodes each node uses: imports and names in strings, as for
    /// [`crate::test_scope::fixtures_of_tests`].
    pub uses: Vec<Vec<usize>>,
    /// Those of them that a node imports, or names in a string that is no entry of a collection.
    pub named: Vec<Vec<usize>>,
}

/// What [`decide`] may have to decide.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Asked {
    /// A class or a call stands around a secret, and a module of the scan imports a library with
    /// classes of test data.
    pub classes: bool,
    /// A secret lies in settings that are for tests by the name of their file.
    pub settings: bool,
}

impl Asked {
    /// Is there anything to decide?
    pub fn any(self) -> bool {
        self.classes || self.settings
    }
}

/// What may [`decide`] have to decide about the secrets among `findings` (each with the path of its
/// file) in a scan of these modules?
pub fn may_decide<'a>(
    modules: impl Iterator<Item = &'a Module>,
    findings: impl Iterator<Item = (&'a str, &'a MisuseFinding)>,
) -> Asked {
    let Some(data) = test_data() else {
        return Asked::default();
    };
    let mut secrets: BTreeMap<&str, Vec<Span>> = BTreeMap::new();
    let mut settings = false;
    for (path, finding) in findings.filter(|(_, m)| is_secret(m)) {
        secrets.entry(path).or_default().push(finding.span);
        settings = settings || is_in_test_settings(finding).is_some();
    }
    for own in secrets.values_mut() {
        own.sort_unstable_by_key(|s| s.start_byte);
    }
    let (mut is_asked, mut is_imported) = (false, false);
    for module in modules {
        let own = secrets.get(module.path.as_str());
        is_asked = is_asked || own.is_some_and(|own| any_has_surroundings(module, own));
        let mut imports = module.imports.iter();
        is_imported =
            is_imported || imports.any(|i| data.is_imported_by(&i.module, i.member.as_deref()));
    }
    Asked {
        classes: is_asked && is_imported,
        settings,
    }
}

fn is_secret(finding: &MisuseFinding) -> bool {
    finding.class == VulnClass::HardcodedSecret
}

/// Does a class or a call of the module stand around one of the places (sorted by their start)?
fn any_has_surroundings(module: &Module, places: &[Span]) -> bool {
    let calls = module.functions.iter().flat_map(|f| &f.calls);
    let spans = calls.map(|c| c.span);
    let mut spans = spans.chain(module.classes.iter().map(|c| c.span));
    spans.any(|span| {
        let from = places.partition_point(|p| p.start_byte < span.start_byte);
        let started = places.iter().skip(from);
        let mut started = started.take_while(|p| p.start_byte < span.end_byte);
        started.any(|p| span.contains(p))
    })
}

/// Hold the secrets among `findings` (each with the path of its file) that may be test data and
/// give the places of those in test scope: path and first byte. `modules` are the modules of the
/// scan, `uses` the uses between them, and `asked` is what [`may_decide`] said.
pub fn decide<'f>(
    findings: impl Iterator<Item = (&'f str, &'f mut MisuseFinding)>,
    modules: &[Module],
    specs: &SpecSet,
    opts: &FlowOptions,
    uses: &ModuleUses,
    asked: Asked,
) -> Vec<(String, u32)> {
    let Some(data) = test_data() else {
        return Vec::new();
    };
    let mut findings: Vec<(&str, &mut MisuseFinding)> =
        findings.filter(|(_, m)| is_secret(m)).collect();
    let mut in_tests = Vec::new();
    if asked.settings {
        in_tests = decide_settings(data, &mut findings, uses);
    }
    if asked.classes {
        in_tests.extend(decide_classes(data, findings, modules, specs, opts, uses));
    }
    in_tests
}

/// Does the secret lie in settings that are for tests by the name of their file, as far as the
/// file shows? Then: does a file that starts programs name them?
fn is_in_test_settings(finding: &MisuseFinding) -> Option<bool> {
    finding.development.iter().find_map(|sign| match sign {
        DevelopmentSign::TestSettings { started } => Some(*started),
        _ => None,
    })
}

/// The part of [`decide`] about settings that are for tests by the name of their file.
fn decide_settings(
    data: &TestData,
    findings: &mut [(&str, &mut MisuseFinding)],
    uses: &ModuleUses,
) -> Vec<(String, u32)> {
    let nodes = || uses.modules.iter().enumerate();
    // What such settings use says nothing about who runs with them. What a build tool uses, it may
    // ship.
    let code = |with_build_tools: bool| {
        nodes().filter_map(move |(k, node)| {
            let (path, test_code) = node.as_ref()?;
            let is_code = !test_code || with_build_tools && is_build_tool_path(path);
            (is_code && !data.is_settings(path)).then_some(k)
        })
    };
    let runs = reached_from(&uses.uses, code(true));
    let runs_named = reached_from(&uses.named, code(false));
    let by_path: BTreeMap<&str, usize> = nodes()
        .filter_map(|(k, node)| Some((node.as_ref()?.0.as_str(), k)))
        .collect();
    let mut in_tests = Vec::new();
    for (path, finding) in findings {
        let Some(started) = is_in_test_settings(finding) else {
            continue;
        };
        finding.development.clear();
        let Some(&node) = by_path.get(*path) else {
            continue;
        };
        if runs.get(node) == Some(&false) && !started {
            in_tests.push((path.to_string(), finding.span.start_byte));
        } else if runs_named.get(node) == Some(&false) && finding.blocking_cause.is_none() {
            finding.blocking_cause = Some(BlockingCause::AssumedSafeUse);
            finding.message = format!("{TEST_SETTINGS_NOTE} {}", finding.message);
        }
    }
    in_tests
}

/// The part of [`decide`] about the classes of test libraries.
fn decide_classes(
    data: &TestData,
    findings: Vec<(&str, &mut MisuseFinding)>,
    modules: &[Module],
    specs: &SpecSet,
    opts: &FlowOptions,
    uses: &ModuleUses,
) -> Vec<(String, u32)> {
    let by_path: BTreeMap<&str, usize> = modules
        .iter()
        .enumerate()
        .map(|(i, m)| (m.path.as_str(), i))
        .collect();
    let mut places: Vec<Vec<Span>> = vec![Vec::new(); modules.len()];
    let mut secrets: Vec<(&str, usize, &mut MisuseFinding)> = Vec::new();
    for (path, finding) in findings {
        if let Some(&module) = by_path.get(path)
            && let Some(own) = places.get_mut(module)
        {
            own.push(finding.span);
            secrets.push((path, module, finding));
        }
    }
    let asked = |class: &str| data.is_case(class) || data.is_factory(class);
    let resolved = catch_unwind(AssertUnwindSafe(|| {
        library_classes(modules, specs, opts, &asked, &places)
    }));
    let Ok(classes) = resolved else {
        eprintln!(
            "hunterkai-engine: the classes of test cases and factories could not be resolved, so \
             the secrets in them stay as they are"
        );
        return Vec::new();
    };
    let users = Users::of(data, uses, &by_path, &classes.of_modules);
    let is_factory = |class: &String| data.is_factory(class);
    let mut around: Vec<_> = classes.around.iter().map(|own| own.iter()).collect();
    let mut in_tests = Vec::new();
    for (path, module, finding) in secrets {
        let Some(around) = around.get_mut(module).and_then(Iterator::next) else {
            continue;
        };
        let is_case = around.within.iter().any(|c| data.is_case(c));
        let is_declared = around.declared.iter().any(is_factory);
        let is_handed =
            around.called.iter().any(is_factory) && data.takes_values(around.method.as_deref());
        if !is_case && !is_declared && !is_handed {
            continue;
        }
        let user = users.of_module(path);
        let defines_factories = || {
            let own = classes.of_modules.get(module);
            own.is_some_and(|own| own.iter().any(is_factory))
        };
        let is_made = is_declared || is_handed && defines_factories();
        if user == User::Tests || is_case && user == User::Nobody {
            in_tests.push((path.to_string(), finding.span.start_byte));
        } else if is_made && finding.blocking_cause.is_none() && data.is_by_name(&finding.rule_id) {
            finding.blocking_cause = Some(BlockingCause::AssumedSafeUse);
            finding.message = format!("{NOTE} {}", finding.message);
        }
    }
    in_tests
}

/// Who uses a module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum User {
    /// Test code, and nothing else: it is test code itself, or test code uses it.
    Tests,
    /// Nothing that the scan shows.
    Nobody,
    /// Code outside the tests.
    Code,
}

/// Who uses each module of a scan.
struct Users<'a> {
    by_path: BTreeMap<&'a str, User>,
}

impl<'a> Users<'a> {
    /// `of_modules` are the library classes that the classes of each module descend from.
    fn of(
        data: &TestData,
        uses: &'a ModuleUses,
        modules: &BTreeMap<&str, usize>,
        of_modules: &[Vec<String>],
    ) -> Users<'a> {
        // A file in which a test runner looks for tests, and finds some, is one of tests.
        let classes = |path: &str| modules.get(path).and_then(|&m| of_modules.get(m));
        let roles: Vec<Option<ModuleRole<'_>>> = uses
            .modules
            .iter()
            .map(|node| {
                let (path, test_code) = node.as_ref()?;
                let own = classes(path).map_or(&[][..], Vec::as_slice);
                let is_run = data.is_case_file(path) && own.iter().any(|c| data.is_case(c));
                Some(ModuleRole {
                    path,
                    test_code: *test_code || is_run,
                    build_tool: is_build_tool_path(path),
                    fixture_name: !own.is_empty(),
                })
            })
            .collect();
        let of_tests = fixtures_of_tests(&roles, &uses.uses);
        let code = roles.iter().enumerate();
        let code = code.filter(|(_, role)| role.is_some_and(|r| !r.is_test()));
        let runs = reached_from(&uses.uses, code.map(|(k, _)| k));
        let mut used = vec![false; roles.len()];
        for (from, targets) in uses.uses.iter().enumerate() {
            if runs.get(from) == Some(&true) {
                for &to in targets.iter().filter(|&&to| to != from) {
                    if let Some(used) = used.get_mut(to) {
                        *used = true;
                    }
                }
            }
        }
        let by_path = roles
            .iter()
            .enumerate()
            .filter_map(|(k, role)| {
                let role = role.as_ref()?;
                let user = if of_tests.binary_search(&k).is_ok() {
                    User::Tests
                } else if used.get(k) != Some(&false) {
                    User::Code
                } else if role.test_code {
                    User::Tests
                } else {
                    User::Nobody
                };
                Some((role.path, user))
            })
            .collect();
        Users { by_path }
    }

    fn of_module(&self, path: &str) -> User {
        self.by_path.get(path).copied().unwrap_or(User::Code)
    }
}
