//! Settings that run on a developer's own computer, not where the application serves others.
//!
//! `DEBUG = True`, a published signing key and a fixed password are a weakness of the settings
//! that a deployed application runs with. A project often keeps others beside them, for the
//! people who work on it. No one line tells the two apart, so a rule whose finding depends on it
//! (`development` in its data) leaves the decision to the file the finding lies in, and every
//! such rule gets the same one.
//!
//! The check of a file notes what the file says about itself ([`DevelopmentSign`]): the class
//! around the finding, the module or the folder of its project is named for development, or the
//! module lets no host name in but those of its own machine. That is a hint, never a proof: a
//! file called `local.py` can be all the settings there are. So once every file was checked,
//! [`DevelopmentSettings`] asks the other files of the scan. The hint counts only when the
//! project has other settings to run with, or when nothing starts a server with these, and when
//! no code uses them for whoever says nothing:
//!
//! | Sign | It counts when |
//! |---|---|
//! | a class (`class DevSettings`) | a module of the same folder has a class for production, and no code uses this one, a class made of it or the name of its environment |
//! | a settings module (`settings/local.py`) | the folder has one for production, or other settings while no file names this one, and no code uses this one |
//! | another module of settings (`config/dev.py`) | the folder has one for production, and no code uses this one |
//! | the project's folder (`dev_site/settings.py`) | nothing outside the folder imports or names the module or its server modules |
//! | the folder of a project for tests (`testsite/settings.py`) | the same, and the settings of a test runner name the module |
//! | the settings of the tests, which the module chooses for the whole program | no code for production imports the module, and no server module names it |
//! | only local host names | no code uses the module, and nothing but a command line names it, unless there are settings for production beside it |
//! | a default that the module refuses to start with | no other file reads the constant that holds it, unless only to refuse it |
//! | a value that the module only refuses | no other file reads the constant that holds it, or a collection with the constant, unless only to refuse it |
//!
//! Code that asks for the settings of development by name does not count as a use, nor does a
//! branch beside another one that loads the module for production (`python.rs` says how that
//! shows). Anything else does: a use that is not understood contradicts the sign.
//!
//! A finding it counts for is held at Plausible, and its message says why. It never disappears,
//! and a sign that some file contradicts leaves the finding as it is: listed. The other files
//! are read as text, once and only when a finding has such a sign, so a name in a text for
//! people contradicts a sign as well. Which constants a file only refuses is said when that file
//! is checked ([`refused_imports`]).
//!
//! What a service hands out (an access key, a mail password) works from every computer, so the
//! rules leave such a credential out by its name, and so is one next to the address of another
//! machine. A secret in a provider's own format is never held.

mod project;
mod python;
mod started;

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::LazyLock;

use hunterkai_core::{FileKind, Lang};
use hunterkai_parse::Node;
use rustc_hash::FxHashSet;
use serde::{Deserialize, Serialize};

pub use self::project::{DevelopmentSettings, TEST_SETTINGS_NOTE};
use crate::Capped;
use crate::catalog::{Body, Catalog};
use crate::code::{VALUE_USE_BOUND, note_bound};
use crate::config::Entry;
use crate::context::UnitContext;
use crate::index::DefKind;
use crate::lazy_regex::Regex;
use crate::names::normalize_name;
use crate::settings::{self, RefusedName};
use crate::syntax::{list_elements, name_of, named_children, string_literal};
use crate::value_uses::{Walk, module_constant, occurrences_of};

/// The words and names that speak of development settings (the `development_settings` block of
/// the rule files). Regexes run over normalised names unless said otherwise.
#[derive(Debug)]
pub(crate) struct Development {
    /// Names of settings modules for development.
    pub modules: Regex,
    /// Names of the folder of a project that is there to develop the code around it.
    pub projects: Regex,
    /// Names of the folder of a project that a package has for its tests.
    pub test_projects: Regex,
    /// File names of the settings of a test runner.
    pub test_runners: Vec<String>,
    /// File names of settings that a test runner shares with other tools, each with the names, as
    /// written, of its own sections.
    pub test_sections: BTreeMap<String, Regex>,
    /// File names of the settings of a package that is made for other projects, each with the
    /// text, as written, that says so.
    pub package_files: BTreeMap<String, Regex>,
    /// File names, as written, of services that one computer starts.
    pub compose_files: Regex,
    /// Commands of the command line of a project that start nothing.
    pub checking_commands: Regex,
    /// Settings, as written, that list the only host names the application answers.
    pub served_hosts: Vec<String>,
    /// The host names of a machine for itself, as written.
    pub local_hosts: Regex,
    /// Code, as written, that may change the settings of a module after they were assigned.
    pub rewriters: Regex,
    /// Names of the modules a server loads the application from.
    pub server_modules: Vec<String>,
    /// File names of the command line of a project, which no server loads.
    pub command_lines: Vec<String>,
    /// The variables from which a framework reads the name of its settings module.
    pub settings_variables: Vec<String>,
    /// Names of functions, tables and settings that choose the settings of an environment by its
    /// name (`create_app("development")`, `configs["development"]`, `STAGE = "dev"`).
    pub choosers: Regex,
    /// Names of files that somebody copies and fills in before the application starts.
    pub templates: Regex,
    /// Functions, by their last name, whose second argument is what they give when there is
    /// nothing to read.
    pub readers: Vec<String>,
    /// Code, as written, with which a program runs itself with the settings of the tests.
    pub test_runs: Regex,
    /// Code, as written, with which a program gets a client for other machines.
    pub remote_clients: Regex,
    /// Names of the settings and arguments that say which machine to connect to.
    pub host_names: Regex,
}

impl Development {
    /// Does the text name another machine than the one it is read on: a host name with a dot,
    /// or an address, that is none of a machine for itself? `db`, a name without a dot, is one
    /// of the machines a developer starts beside the application.
    fn is_another_machine(&self, text: &str) -> bool {
        let host = host_of(text);
        host.contains('.') && !self.local_hosts.is_match(host)
    }
}

/// The host in the text of an address: `db.example.com` in `postgres://app@db.example.com/shop`.
fn host_of(text: &str) -> &str {
    let rest = text.split_once("://").map_or(text, |(_, rest)| rest);
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    let host = authority.rsplit('@').next().unwrap_or(authority);
    host.split(':').next().unwrap_or(host)
}

/// What a file says about the settings a finding lies in: a hint that they are for development.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DevelopmentSign {
    /// The class around it is named for development. Repository text.
    Class(String),
    /// The module is named for development.
    Module,
    /// The module lets only the host names of its own machine in.
    LocalHosts,
    /// The module makes the program run with the settings of the tests.
    TestRun,
    /// The folder of the project it belongs to is named for development.
    Project,
    /// The module compares the value when it is loaded, and ends the program rather than run
    /// with it. The name is that of the constant that holds it, for the one setting it is the
    /// default of; None when no constant does. Repository text.
    RefusedAtStart(Option<String>),
    /// The module knows the value only to refuse it. The names are those of the constant that
    /// holds it and of the collections that hold the constant.
    OnlyRefused(Vec<RefusedName>),
    /// The file is one of settings for tests by its name, and the value does not stand beside the
    /// address of another machine. The engine decides by who uses the module
    /// (`crates/hunterkai-engine/src/test_data.rs`).
    TestSettings {
        /// A file of a container, a process manager or a shell names the module.
        /// [`DevelopmentSettings::hold`] fills this in and leaves the sign on the finding.
        started: bool,
    },
}

/// The matches of a rule that settings for development hold at Plausible.
#[derive(Debug)]
pub(crate) struct DevelopmentRule {
    /// Every one holds for them.
    pub when: Vec<crate::predicates::Predicate>,
    /// Functions, as written, that end a program. With one, the rule asks of every match whether
    /// the module refuses to start with it.
    pub exits: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// What a file says about itself

/// What a module says about all the settings in it, and whether a work bound left a question
/// open: that sign is not given.
#[derive(Debug, Default)]
pub(crate) struct ModuleSigns {
    signs: Vec<DevelopmentSign>,
    /// The module may sign in to another machine.
    has_remote_client: bool,
    is_bounded: bool,
}

/// The addresses of other machines in one block of settings, one dict or one list of arguments.
#[derive(Debug, Default)]
pub(crate) struct Machines {
    /// The first words of the names they stand under.
    first_words: FxHashSet<String>,
    /// A work bound was hit: there may be more.
    is_bounded: bool,
}

/// What the code around the match at `range` and the path of its file say. Python only: the
/// signs are those of modules and classes of settings. `is_secret` for a match that is one. The
/// second answer is true when a work bound left a question open: that sign is not given.
pub(crate) fn signs(
    cat: &Catalog,
    path: &str,
    unit: &UnitContext<'_>,
    range: &Range<usize>,
    is_secret: bool,
) -> (Vec<DevelopmentSign>, bool) {
    let (Some(words), Lang::Python) = (Words::of(cat), unit.lang()) else {
        return (Vec::new(), false);
    };
    let of_module = unit.development_signs(|| module_signs(&words, path, unit));
    let classes = unit
        .index()
        .scope_names(range.start, range.end, Some(DefKind::Class));
    let mut out: Vec<DevelopmentSign> = classes
        .into_iter()
        .filter(|c| words.is_for_development(c))
        .map(DevelopmentSign::Class)
        .collect();
    out.extend(of_module.signs.iter().cloned());
    if out.is_empty() {
        return (out, of_module.is_bounded);
    }
    let mut w = Walk::new(unit);
    if is_secret && opens_another_machine(words.development, &mut w, range) {
        out.clear();
    }
    // A program that runs with the settings of the tests may still sign in somewhere else.
    if is_secret && of_module.has_remote_client {
        out.retain(|sign| *sign != DevelopmentSign::TestRun);
    }
    out.sort();
    (out, of_module.is_bounded || w.bounded())
}

fn module_signs(words: &Words<'_>, path: &str, unit: &UnitContext<'_>) -> ModuleSigns {
    let mut w = Walk::new(unit);
    let mut signs = Vec::new();
    if let Some(module) = ModuleName::of(path) {
        if words.is_development_module(&module) {
            signs.push(DevelopmentSign::Module);
        }
        if words.project_folder(&module).is_some() && !words.is_production_module(&module) {
            signs.push(DevelopmentSign::Project);
        }
    }
    if answers_only_itself(words.development, &mut w) {
        signs.push(DevelopmentSign::LocalHosts);
    }
    let text = String::from_utf8_lossy(unit.src);
    if words.development.test_runs.is_match(&text) {
        signs.push(DevelopmentSign::TestRun);
    }
    ModuleSigns {
        signs,
        has_remote_client: words.development.remote_clients.is_match(&text),
        is_bounded: w.bounded(),
    }
}

/// Does the secret at `range`, in settings that are for tests by the name of their file, belong to
/// nothing but the tests, as far as the file shows: no address of another machine stands beside
/// it? The second answer is true when a work bound left that open; then the first is no.
pub(crate) fn of_test_settings(
    cat: &Catalog,
    unit: &UnitContext<'_>,
    range: &Range<usize>,
) -> (bool, bool) {
    let Some(development) = cat.development.as_ref() else {
        return (false, false);
    };
    let mut w = Walk::new(unit);
    let is_own = !opens_another_machine(development, &mut w, range);
    (is_own, w.bounded())
}

/// Does the entry of a configuration file say that the application connects to another machine
/// (`host = db.internal`)? A listening address and the reserved domains of examples name none.
pub(crate) fn names_other_machine(cat: &Catalog, entry: &Entry) -> bool {
    let (Some(development), Some(tests)) = (&cat.development, &cat.test_data) else {
        return true;
    };
    let text = entry.text();
    development.host_names.is_match(&normalize_name(&entry.key))
        && development.is_another_machine(&text)
        && !tests.invented_hosts.is_match(host_of(&text))
}

/// Does the module compare the secret at `value` when it is loaded, and end the program rather
/// than run with it, or does it know the value only to refuse it? The second answer is true when a
/// work bound left that open.
pub(crate) fn refusal<'a>(
    cat: &Catalog,
    unit: &UnitContext<'a>,
    value: Node<'a>,
    exits: &[String],
) -> (Option<DevelopmentSign>, bool) {
    let Some(configuration) = cat.configuration.as_ref().filter(|_| !exits.is_empty()) else {
        return (None, false);
    };
    let mut w = Walk::new(unit);
    let refused = settings::refused_at_start(&mut w, value, exits, configuration);
    let sign = refused
        .map(|r| DevelopmentSign::RefusedAtStart(r.constant))
        .or_else(|| settings::only_refused(&mut w, value, exits).map(DevelopmentSign::OnlyRefused));
    (sign, w.bounded())
}

/// The names that the file imports and only refuses, as [`refusal`] asks it of the module that
/// defines them ([`crate::MisuseReport::refused`]).
pub(crate) fn refused_imports(
    cat: &Catalog,
    units: &[UnitContext<'_>],
    capped: &mut Vec<Capped>,
) -> Vec<RefusedName> {
    let mut out = BTreeSet::new();
    let asking = cat.rules.iter().filter_map(|rule| match &rule.body {
        Body::Code(code) => Some((&rule.id, &code.development.as_ref()?.exits)),
        _ => None,
    });
    for (rule, exits) in asking.filter(|(_, exits)| !exits.is_empty()) {
        for unit in units.iter().filter(|unit| unit.lang() == Lang::Python) {
            let mut w = Walk::new(unit);
            out.extend(settings::refused_imports(&mut w, exits));
            if w.bounded() {
                note_bound(capped, rule, VALUE_USE_BOUND);
            }
        }
    }
    out.into_iter().collect()
}

/// Does the module let only the host names of its own machine in? The list has to be written
/// down whole at the top of the module, once, and nothing after it may change it: the name does
/// not occur again, no later `import *` brings another one, and no code rewrites the names of
/// the module. An empty list is no sign: it is what a new project starts with.
fn answers_only_itself(d: &Development, w: &mut Walk<'_, '_>) -> bool {
    let unit = w.unit();
    let text = String::from_utf8_lossy(unit.src);
    // How often the name occurs is an answer and no bound of the question.
    const ANY_NUMBER: usize = usize::MAX - 1;
    d.served_hosts.iter().any(|setting| {
        let places = occurrences_of(w, setting.as_bytes(), ANY_NUMBER);
        let Some([name]) = places.as_deref() else {
            return false;
        };
        let name = name.node;
        let Some(assignment) = unit
            .parent(name)
            .filter(|p| p.kind() == "assignment" && is_left_of(*p, name))
        else {
            return false;
        };
        let module = unit
            .parent(assignment)
            .filter(|s| s.kind() == "expression_statement")
            .and_then(|s| unit.parent(s))
            .filter(|m| m.kind() == "module");
        let hosts = assignment
            .child_by_field_name("right")
            .and_then(list_elements);
        let (Some(module), Some(hosts)) = (module, hosts) else {
            return false;
        };
        let local = |host: &Node<'_>| {
            string_literal(*host, unit.src, unit.lang())
                .is_some_and(|h| d.local_hosts.is_match(&h.value))
        };
        !hosts.is_empty()
            && hosts.iter().all(local)
            && !imports_every_name_after(module, assignment.end_byte())
            && !d.rewriters.is_match(&text)
    })
}

fn is_left_of(assignment: Node<'_>, name: Node<'_>) -> bool {
    assignment
        .child_by_field_name("left")
        .is_some_and(|l| l.id() == name.id())
}

/// Does an `import *` stand behind this place, at the top of the module or in a statement there
/// (`try: from local_settings import *`)?
fn imports_every_name_after(module: Node<'_>, at: usize) -> bool {
    let mut open: Vec<Node<'_>> = named_children(module)
        .into_iter()
        .filter(|n| n.start_byte() >= at)
        .collect();
    while let Some(node) = open.pop() {
        match node.kind() {
            "wildcard_import" => return true,
            // Statements that hold others which run with the module.
            "import_from_statement"
            | "try_statement"
            | "if_statement"
            | "with_statement"
            | "for_statement"
            | "while_statement"
            | "block"
            | "else_clause"
            | "elif_clause"
            | "except_clause"
            | "finally_clause"
            | "match_statement"
            | "case_clause" => {
                open.extend(named_children(node));
            }
            _ => {}
        }
    }
    false
}

/// Most nodes read of one value that may hold the name of a machine.
const MAX_VALUE_NODES: usize = 64;
/// Most nodes between a secret and what holds it.
const MAX_CLIMB: usize = 64;

/// Does the secret at `range` stand beside the address of another machine: in one dict or object
/// (`{"HOST": "db.example.com", "PASSWORD": "..."}`), among the arguments of one call or the
/// parameters of one function, or in settings of one block whose names start with the same word
/// (`DB_HOST`, `DB_ROOT_PASSWORD`)? It may open that machine, from wherever somebody uses it. A
/// secret nested too deep to tell is taken for one that does, and the question is bounded.
fn opens_another_machine(d: &Development, w: &mut Walk<'_, '_>, range: &Range<usize>) -> bool {
    let unit = w.unit();
    let root = unit.parsed.root();
    let mut node = root.named_descendant_for_byte_range(range.start, range.end);
    for _ in 0..MAX_CLIMB {
        let Some(own) = node else { return false };
        let Some(parent) = unit.parent(own) else {
            return false;
        };
        let is_block = matches!(
            parent.kind(),
            "block" | "module" | "program" | "statement_block" | "class_body"
        );
        if is_block
            || matches!(
                parent.kind(),
                "dictionary" | "argument_list" | "parameters" | "lambda_parameters" | "object"
            )
        {
            let machines = unit.machines_in(parent.id(), || machines_in(d, unit, parent));
            if machines.is_bounded {
                w.hit_bound();
                return true;
            }
            if is_block {
                let mut own = bindings_in(own).into_iter();
                let own = own.find(|b| b.start_byte() <= range.start && b.end_byte() >= range.end);
                return own
                    .and_then(|b| bound(b, unit))
                    .is_some_and(|(name, _)| machines.first_words.contains(first_word(&name)));
            }
            if !machines.first_words.is_empty() {
                return true;
            }
        }
        node = Some(parent);
    }
    w.hit_bound();
    true
}

/// The first word of a normalised name of several; empty for one that is a single word.
fn first_word(name: &str) -> &str {
    name.split_once('_').map_or("", |(first, _)| first)
}

fn machines_in<'a>(d: &Development, unit: &UnitContext<'a>, holder: Node<'a>) -> Machines {
    let mut w = Walk::new(unit);
    let mut out = Machines::default();
    for held in named_children(holder).into_iter().flat_map(bindings_in) {
        if !w.spend(1) {
            break;
        }
        if let Some((name, value)) = bound(held, unit)
            && d.host_names.is_match(&name)
            && names_another_machine(d, &mut w, value)
        {
            out.first_words.insert(first_word(&name).to_string());
        }
    }
    out.is_bounded = w.bounded();
    out
}

/// Does a text of the value name another machine (`"db.example.com"`, `getenv("HOST",
/// "db.example.com")`), or that of a constant in it? Yes, and the question bounded, for a value
/// too large to tell.
fn names_another_machine<'a>(d: &Development, w: &mut Walk<'_, 'a>, value: Node<'a>) -> bool {
    let unit = w.unit();
    let mut open = vec![value];
    for _ in 0..MAX_VALUE_NODES {
        let Some(node) = open.pop() else { return false };
        match string_literal(node, unit.src, unit.lang()) {
            Some(text) if d.is_another_machine(&text.value) => return true,
            Some(_) => {}
            None => {
                open.extend(module_constant(w, node));
                open.extend(named_children(node));
            }
        }
    }
    w.hit_bound();
    true
}

/// The nodes in a statement of a block that may each give a name a value: the declarators of a
/// JavaScript declaration, also of an exported one, and otherwise the statement itself.
fn bindings_in(statement: Node<'_>) -> Vec<Node<'_>> {
    let declaration = match statement.kind() {
        "export_statement" => statement.child_by_field_name("declaration"),
        _ => Some(statement),
    };
    match declaration {
        Some(d) if matches!(d.kind(), "lexical_declaration" | "variable_declaration") => {
            let mut declarators = named_children(d);
            declarators.retain(|c| c.kind() == "variable_declarator");
            declarators
        }
        Some(d) => vec![d],
        None => vec![statement],
    }
}

/// The name, normalised, that a statement, a dict entry, an argument or a parameter gives a
/// value, and the value.
fn bound<'t>(node: Node<'t>, unit: &UnitContext<'_>) -> Option<(String, Node<'t>)> {
    let (binding, name, value) = match node.kind() {
        "expression_statement" => (node.named_child(0)?, "left", "right"),
        "variable_declarator" | "public_field_definition" => (node, "name", "value"),
        "field_definition" => (node, "property", "value"),
        "pair" => (node, "key", "value"),
        "keyword_argument" | "default_parameter" | "typed_default_parameter" => {
            (node, "name", "value")
        }
        _ => return None,
    };
    let name = name_of(binding.child_by_field_name(name)?, unit.src, unit.lang())?;
    Some((normalize_name(&name), binding.child_by_field_name(value)?))
}

/// The words of the rule files, and the path set of settings modules.
#[derive(Clone, Copy)]
struct Words<'c> {
    development: &'c Development,
    /// Names of the classes, files and folders for development or tests, and for production.
    places: &'c Regex,
    production: &'c Regex,
    /// Names of objects that hold settings (`config`).
    objects: &'c Regex,
    settings_modules: &'c globset::GlobSet,
}

impl<'c> Words<'c> {
    fn of(cat: &'c Catalog) -> Option<Words<'c>> {
        let configuration = cat.configuration.as_ref()?;
        Some(Words {
            development: cat.development.as_ref()?,
            places: &configuration.development_places,
            production: &configuration.production_places,
            objects: &configuration.objects,
            settings_modules: cat.settings_modules.as_ref()?,
        })
    }

    /// Does the name of a class, a module or an environment speak of development or tests?
    fn is_for_development(&self, name: &str) -> bool {
        self.places.is_match(&normalize_name(name))
    }

    fn is_production(&self, name: &str) -> bool {
        self.production.is_match(&normalize_name(name))
    }

    /// The environments that the name of a class or a module for development speaks of, by the
    /// start that all their names share.
    fn environments(&self, name: &str) -> Vec<String> {
        normalize_name(name)
            .split('_')
            .filter(|word| self.places.is_match(word))
            .map(|word| short_environment(word).to_string())
            .collect()
    }

    /// Is the module, by its own name, one of settings for development or tests?
    fn is_for_nobody_else(&self, module: &ModuleName<'_>) -> bool {
        self.is_development_module(module) || self.is_for_development(module.stem())
    }

    /// Is this a settings module by its path (`settings.py`, `settings/base.py`)?
    fn is_settings_module(&self, module: &ModuleName<'_>) -> bool {
        self.settings_modules.is_match(module.path())
    }

    /// Is it a settings module, or does its name or that of its folder speak of settings
    /// (`config/local.py`)?
    fn holds_settings(&self, module: &ModuleName<'_>) -> bool {
        let speaks = |name: &str| {
            normalize_name(name)
                .split('_')
                .any(|word| self.objects.is_match(word))
        };
        self.is_settings_module(module)
            || speaks(module.stem())
            || module.folder().is_some_and(speaks)
    }

    /// Is the module one of settings for development, by its own name? A settings module needs
    /// only the word (`settings/dev_docker.py`); any other may be one for tests as well.
    fn is_development_module(&self, module: &ModuleName<'_>) -> bool {
        if self.is_settings_module(module) {
            let stem = normalize_name(module.stem());
            return self.development.modules.is_match(&stem);
        }
        self.is_for_development(module.stem()) && self.holds_settings(module)
    }

    /// Is the module one of settings for production, by its own name?
    fn is_production_module(&self, module: &ModuleName<'_>) -> bool {
        self.is_production(module.stem()) && self.holds_settings(module)
    }

    /// For a module of settings that is the project's own (`dev_site/settings.py`, or one of
    /// `dev_site/settings/`): the number of its name's parts that name the project's folder,
    /// when that one is named for development.
    fn project_folder(&self, module: &ModuleName<'_>) -> Option<usize> {
        const SETTINGS: &str = "settings";
        let parts = module.parts.as_slice();
        let last = parts.len().checked_sub(1)?;
        let project = if parts.last() == Some(&SETTINGS) {
            last
        } else if last.checked_sub(1).and_then(|i| parts.get(i)) == Some(&SETTINGS) {
            last - 1
        } else {
            return None;
        };
        let folder = normalize_name(project.checked_sub(1).and_then(|i| parts.get(i))?);
        let is_named = self.development.projects.is_match(&folder) || self.is_test_project(&folder);
        is_named.then_some(project)
    }

    /// Is this the name of the folder of a project that a package has for its tests?
    fn is_test_project(&self, folder: &str) -> bool {
        let folder = normalize_name(folder);
        self.development.test_projects.is_match(&folder)
    }
}

/// The name of a Python module by its path: `site/settings/local.py` and
/// `site/settings/local/__init__.py` are `site.settings.local`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ModuleName<'p> {
    parts: Vec<&'p str>,
}

impl<'p> ModuleName<'p> {
    fn of(path: &'p str) -> Option<ModuleName<'p>> {
        let mut parts: Vec<&str> = path.strip_suffix(".py")?.split('/').collect();
        if parts.last() == Some(&"__init__") {
            parts.pop();
        }
        (!parts.is_empty()).then_some(ModuleName { parts })
    }

    fn stem(&self) -> &'p str {
        self.parts.last().copied().unwrap_or_default()
    }

    /// The name of the folder the module lies in.
    fn folder(&self) -> Option<&'p str> {
        self.parts.iter().rev().nth(1).copied()
    }

    /// The parts of the package it belongs to.
    fn package(&self) -> &[&'p str] {
        self.parts.split_last().map_or(&[], |(_, rest)| rest)
    }

    /// The path of the module as one file.
    fn path(&self) -> String {
        format!("{}.py", self.parts.join("/"))
    }
}

/// The start that all names of an environment share: `dev` of `development`.
fn short_environment(word: &str) -> &str {
    const DEVELOPMENT: &str = "dev";
    if word.starts_with(DEVELOPMENT) {
        DEVELOPMENT
    } else {
        word
    }
}

/// A file of the scan, for what it says about settings.
struct Source<'t> {
    path: &'t str,
    text: &'t str,
    /// Python code, whatever the file is called.
    is_python: bool,
    /// The module it is, for a file with the ending of one.
    module: Option<ModuleName<'t>>,
    /// A module a server loads the application from.
    is_server_module: bool,
    /// The command line of a project.
    is_command_line: bool,
    /// The settings of a test runner.
    is_test_runner: bool,
}

/// A dotted name or a path.
static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::later(r"[A-Za-z_]\w*(?:[./][A-Za-z_]\w*)*"));

/// The last part of a dotted name or of a path.
fn last_name(name: &str) -> &str {
    name.rsplit(['.', '/']).next().unwrap_or(name)
}

impl<'t> Source<'t> {
    fn new(words: &Words<'_>, path: &'t str, kind: FileKind, text: &'t str) -> Source<'t> {
        let module = ModuleName::of(path);
        let file_name = path.rsplit('/').next().unwrap_or(path);
        let d = words.development;
        let is_script = is_server_script(path);
        Source {
            path,
            text,
            is_python: is_script || kind == FileKind::Source(Lang::Python),
            is_server_module: is_script
                || module
                    .as_ref()
                    .is_some_and(|m| d.server_modules.iter().any(|s| s == m.stem())),
            is_command_line: d.command_lines.iter().any(|c| c == file_name),
            is_test_runner: d.test_runners.iter().any(|r| r == file_name),
            module,
        }
    }

    /// The parts, from the top of the scan, of the module that this one imports as `names`
    /// behind `dots`. None when the dots lead out of the scan.
    fn absolute(&self, dots: usize, names: Vec<&'t str>) -> Option<Vec<&'t str>> {
        const PACKAGE_FILE: &str = "__init__.py";
        let Some(up) = dots.checked_sub(1) else {
            return Some(names);
        };
        let module = self.module.as_ref()?;
        // One dot is the package of the module, or the package itself in its own file.
        let package = if self.path.ends_with(PACKAGE_FILE) {
            module.parts.as_slice()
        } else {
            module.package()
        };
        let kept = package.len().checked_sub(up)?;
        let mut parts = package.get(..kept)?.to_vec();
        parts.extend(names);
        Some(parts)
    }
}

/// Python code that a web server loads the application from, with an ending of its own.
fn is_server_script(path: &str) -> bool {
    path.ends_with(".wsgi")
}
