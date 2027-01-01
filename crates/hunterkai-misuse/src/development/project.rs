//! What the other files of a scan say about settings for development.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use hunterkai_core::{BlockingCause, FileKind, Lang};

use super::python::{self, Import, Named, Naming, PythonText, Wanted};
use super::started::Started;
use super::{DevelopmentSign, ModuleName, NAME, Source, Words, is_server_script, last_name};
use crate::MisuseFinding;
use crate::catalog::catalog;
use crate::lazy_regex::Regex;
use crate::settings::{Holding, RefusedName};

/// Most comparisons of a name in one file with a module that findings lie in, over a whole scan.
const MAX_COMPARISONS: usize = 1 << 22;

/// The findings of a scan that lie in settings for development, as far as their own files say,
/// and what the other files say about these settings. Add every file that is not in test scope,
/// then ask for each finding ([`DevelopmentSettings::hold`]).
#[derive(Debug, Default)]
pub struct DevelopmentSettings {
    places: Vec<Place>,
    /// The number of each place, by the path of its file.
    by_path: BTreeMap<String, usize>,
    /// The numbers of the places by the last part of their names, by their folder, and by the
    /// name of their project's folder when that is one for development.
    by_stem: HashMap<String, Vec<usize>>,
    by_folder: HashMap<Vec<String>, Vec<usize>>,
    by_project: HashMap<String, Vec<usize>>,
    /// Those of the projects that are named for tests. A few names are, so a file is searched for
    /// each of them once, however many projects there are.
    test_projects: BTreeMap<String, Vec<usize>>,
    /// The numbers of the places by the name of the folder they lie in.
    by_package: HashMap<String, Vec<usize>>,
    /// The environments for development that code chooses for whoever says nothing.
    chosen: HashSet<String>,
    /// What the files that start the application say about its environment.
    started: Started,
    /// The environments for development that it runs in for one of these reasons. Worked out on
    /// the first question.
    all_chosen: OnceCell<HashSet<String>>,
    /// Any name by which a file elsewhere can speak of them. None: every file may.
    mentions: Option<regex::Regex>,
    classes: Classes,
    /// What the files say about the projects that are named for tests.
    packages: Packages,
    /// The constants that hold a default the program refuses to start with, or a value it only
    /// refuses, and the collections of such values, each with the files that define one and how
    /// it holds the value there.
    defaults: BTreeMap<String, BTreeSet<(Holding, String)>>,
    /// Those that another file reads for more than to refuse the value.
    read_elsewhere: BTreeSet<RefusedName>,
    /// The names that each file only refuses, by its path.
    refused: BTreeMap<String, Vec<RefusedName>>,
    for_tests: TestModules,
    budget: Budget,
    /// Some file may say anything: nobody could read it, or there was too much to compare.
    is_open: bool,
}

/// The comparisons made so far.
#[derive(Debug, Default)]
struct Budget(usize);

impl Budget {
    /// One more; false when that is too many.
    fn spend(&mut self) -> bool {
        self.0 = self.0.saturating_add(1);
        !self.is_spent()
    }

    fn is_spent(&self) -> bool {
        self.0 > MAX_COMPARISONS
    }
}

/// One module that findings with a sign lie in.
#[derive(Debug, Default)]
struct Place {
    path: String,
    parts: Vec<String>,
    /// A settings module by its path, rather than some module of settings.
    is_settings: bool,
    /// How many of `parts` name the folder of its project, when that is one for development.
    project: Option<usize>,
    /// That folder is named for tests, not for development.
    is_test_project: bool,
    /// The settings of a test runner name the module.
    tested: bool,
    /// For such a project: a file that starts programs where others reach them runs its command
    /// line, or puts it into an image.
    started: bool,
    /// The first part of every module that its settings may name.
    names: BTreeSet<String>,
    /// The folder has another settings module that is not for development or tests.
    has_other_settings: bool,
    /// The folder has a module of settings for production.
    has_production: bool,
    /// The folder has a class of settings for production.
    has_production_class: bool,
    /// Code for production uses the module without being asked for it: imports it, or names it
    /// in a text.
    used: bool,
    /// Code loads the module for whoever asks for its environment.
    asked: bool,
    /// Code for production imports it, without being asked for it.
    imported: bool,
    /// Code outside the project's folder imports it, whoever asks for it.
    imported_outside: bool,
    /// Some file that may start a server names the module.
    named: bool,
    /// The same, outside the project's folder, or it names a server module of that folder.
    named_outside: bool,
    /// A server module names it.
    served: bool,
}

/// The settings modules that are for tests by the name of their file, and the files that start
/// programs with them. Nothing else is asked about these, so they are no [`Place`].
#[derive(Debug, Default)]
struct TestModules {
    /// The parts of their names, by the last one.
    by_stem: BTreeMap<String, BTreeSet<Vec<String>>>,
    /// Those that such a file names.
    started: BTreeSet<Vec<String>>,
}

/// What the files say about classes of settings for development, by their names alone: two
/// classes of one name share what is said about either.
#[derive(Debug, Default)]
struct Classes {
    /// Some finding lies in one.
    are_asked: bool,
    /// Classes, each with those of its bases that are for development.
    bases: BTreeMap<String, BTreeSet<String>>,
    /// Those that code uses, or that a class not for development is made of.
    used: BTreeSet<String>,
    /// `used`, with the classes that others of them are made of. Worked out on the first
    /// question.
    contradicted: OnceCell<BTreeSet<String>>,
}

/// What a scan with a project that is named for tests holds beside it.
#[derive(Debug, Default)]
struct Packages {
    /// Some finding lies in the settings of such a project.
    are_asked: bool,
    /// The folders of packages that are made for other projects.
    built_in: BTreeSet<String>,
    /// The folders that hold Python code, directly or below them.
    with_code: BTreeSet<String>,
    /// The folders with the command line of a project.
    with_command_line: BTreeSet<String>,
    /// A file that starts programs for others than who works on the code runs the command line of
    /// a project, and names no folder of one.
    run_command_line: bool,
}

/// A text that may be the dotted name of a module.
static QUOTED_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::later(r#"["']([A-Za-z_]\w*)(?:\.[A-Za-z_]\w*)*["']"#));

/// The folder of a file or folder; empty for one at the root of the scan.
fn folder_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

/// The folder `path` and those above it, up to the root of the scan.
fn folders_from(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(path), |folder| {
        (!folder.is_empty()).then(|| folder_of(folder))
    })
}

/// Does `text` hold this name as a word?
fn has_name(text: &str, name: &str) -> bool {
    let is_part = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
    text.match_indices(name).any(|(at, _)| {
        let before = text.get(..at).and_then(|t| t.chars().next_back());
        let after = text.get(at + name.len()..).and_then(|t| t.chars().next());
        !before.is_some_and(is_part) && !after.is_some_and(is_part)
    })
}

impl Packages {
    /// Add what a file says by being there. True when it can start programs for others than who
    /// works on the code.
    fn add(&mut self, words: &Words<'_>, source: &Source<'_>) -> bool {
        let folder = folder_of(source.path);
        let file_name = source.path.rsplit('/').next().unwrap_or(source.path);
        let package_file = words.development.package_files.get(file_name);
        if package_file.is_some_and(|says| says.is_match(source.text)) {
            self.built_in.insert(folder.to_string());
        }
        if source.is_python {
            if source.is_command_line {
                self.with_command_line.insert(folder.to_string());
            }
            let mut folder = folder;
            while !folder.is_empty() && self.with_code.insert(folder.to_string()) {
                folder = folder_of(folder);
            }
        }
        !source.is_python
            && !source.is_test_runner
            && !words.development.compose_files.is_match(file_name)
            && !crate::is_for_development(source.path)
    }

    /// May a file that runs the command line of a project, and names no folder of one, mean the
    /// project in the folder `own`? Not when the command line lies in a folder that is named for
    /// tests too, since whoever runs it has to go there.
    fn may_run(&self, words: &Words<'_>, own: &str) -> bool {
        let folder = folders_from(own).find(|folder| self.with_command_line.contains(*folder));
        let is_apart = |folder: &str| folder.split('/').any(|name| words.is_test_project(name));
        self.run_command_line && !folder.is_some_and(is_apart)
    }

    /// Does a package that is made for others lie around the project in the folder `own`, and is
    /// one of `names` a part of it outside of the project?
    fn lie_beside(&self, own: &str, names: &BTreeSet<String>) -> bool {
        let is_beside = |folder: String| {
            let within = own.strip_prefix(folder.as_str());
            self.with_code.contains(&folder)
                && !within.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        folders_from(own)
            .filter(|folder| self.built_in.contains(*folder))
            .any(|folder| {
                names.iter().any(|name| {
                    ["", "src/"].iter().any(|source| {
                        is_beside(
                            format!("{folder}/{source}{name}")
                                .trim_start_matches('/')
                                .into(),
                        )
                    })
                })
            })
    }
}

/// Does the text of a start file run the command line of a project, for more than to read or to
/// test the code?
pub(super) fn runs_command_line(words: &Words<'_>, text: &str) -> bool {
    words.development.command_lines.iter().any(|name| {
        text.match_indices(name.as_str()).any(|(at, _)| {
            let after = text.get(at + name.len()..).unwrap_or_default();
            let after =
                after.trim_start_matches(|c: char| c.is_whitespace() || "\"'`,\\".contains(c));
            let is_word = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
            let end = after.find(|c| !is_word(c)).unwrap_or(after.len());
            let command = after.get(..end).unwrap_or_default();
            !words.development.checking_commands.is_match(command)
        })
    })
}

/// The sections of a TOML or an INI file whose names match `wanted`, and everything else. Each line
/// that begins with a bracket ends the section before it, also where it only goes on with a list.
fn split_sections(text: &str, wanted: &Regex) -> (String, String) {
    let (mut own, mut others) = (String::new(), String::new());
    let mut is_own = false;
    for line in text.split_inclusive('\n') {
        if let Some(header) = line.trim_start().strip_prefix('[') {
            let name = header.split(']').next().unwrap_or_default();
            is_own = wanted.is_match(name.trim_start_matches('[').trim());
        }
        if is_own { &mut own } else { &mut others }.push_str(line);
    }
    (own, others)
}

/// A line that is a comment, in the files that start a program.
pub(super) static COMMENT_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::later(r"(?m)^[ \t]*#.*$"));

impl DevelopmentSettings {
    /// The settings these findings, each with the path of its file, lie in.
    pub fn of<'f>(findings: impl IntoIterator<Item = (&'f str, &'f MisuseFinding)>) -> Self {
        let mut out = DevelopmentSettings::default();
        let Some(words) = Words::of(catalog()) else {
            return out;
        };
        let mut names: BTreeSet<String> = BTreeSet::new();
        for (path, finding) in findings {
            if finding.development.is_empty() || finding.blocking_cause.is_some() {
                continue;
            }
            let Some(module) = ModuleName::of(path) else {
                continue;
            };
            let is_for_tests =
                |s: &DevelopmentSign| matches!(s, DevelopmentSign::TestSettings { .. });
            if finding.development.iter().any(is_for_tests) {
                out.for_tests.add(&module);
            }
            if finding.development.iter().all(is_for_tests) {
                continue;
            }
            for sign in &finding.development {
                match sign {
                    DevelopmentSign::Class(class) => {
                        out.classes.are_asked = true;
                        out.classes.bases.entry(class.clone()).or_default();
                    }
                    DevelopmentSign::RefusedAtStart(Some(constant)) => {
                        names.insert(constant.clone());
                        out.add_constant(constant, Holding::Alone, path);
                    }
                    DevelopmentSign::OnlyRefused(constants) => {
                        for constant in constants {
                            names.insert(constant.name.clone());
                            out.add_constant(&constant.name, constant.held, path);
                        }
                    }
                    _ => {}
                }
            }
            if out.by_path.contains_key(path) {
                continue;
            }
            let mut place = Place {
                path: path.to_string(),
                parts: module.parts.iter().map(|p| p.to_string()).collect(),
                is_settings: words.is_settings_module(&module),
                project: words.project_folder(&module),
                ..Place::default()
            };
            place.is_test_project = place
                .project_name()
                .is_some_and(|folder| words.is_test_project(folder));
            out.packages.are_asked |= place.is_test_project;
            let number = out.places.len();
            out.by_path.insert(path.to_string(), number);
            let stem = module.stem().to_string();
            names.extend(words.environments(&stem));
            names.insert(stem.clone());
            out.by_stem.entry(stem).or_default().push(number);
            let folder = out.by_folder.entry(place.package().to_vec()).or_default();
            folder.push(number);
            if let Some(project) = place.project_name() {
                names.insert(project.clone());
                let same = out.by_project.entry(project.clone()).or_default();
                same.push(number);
                if place.is_test_project {
                    // Whoever runs its command line may go into a folder around it, which can have
                    // another such name.
                    let mut folders: BTreeSet<&String> = place.parts.iter().collect();
                    folders.retain(|folder| words.is_test_project(folder));
                    for folder in folders {
                        let same = out.test_projects.entry(folder.clone()).or_default();
                        same.push(number);
                    }
                }
            }
            if let Some(folder) = place.package().last() {
                names.insert(folder.clone());
                let same = out.by_package.entry(folder.clone()).or_default();
                same.push(number);
            }
            out.places.push(place);
        }
        let names: Vec<String> = names.iter().map(|n| regex::escape(n)).collect();
        out.mentions = regex::Regex::new(&names.join("|")).ok();
        out
    }

    /// The file at `path` defines a constant that no other file may read, unless to refuse it.
    fn add_constant(&mut self, constant: &str, held: Holding, path: &str) {
        let files = self.defaults.entry(constant.to_string()).or_default();
        files.insert((held, path.to_string()));
    }

    /// The names that the file at `path` only refuses ([`crate::MisuseReport::refused`]). Say this
    /// before the text of the file is added.
    pub fn add_refused(&mut self, path: &str, names: &[RefusedName]) {
        if !names.is_empty() {
            self.refused.insert(path.to_string(), names.to_vec());
        }
    }

    /// True when no finding lies in such settings, so that no file has to be read.
    pub fn is_empty(&self) -> bool {
        self.places.is_empty() && self.for_tests.by_stem.is_empty()
    }

    /// Was there more to compare than one scan may? Then no finding is held.
    pub fn is_capped(&self) -> bool {
        self.budget.is_spent()
    }

    /// Can the text of this file say something about settings: is it Python code, or a file
    /// that may start a server (of a container, a process manager, a shell)?
    pub fn reads(path: &str, kind: FileKind) -> bool {
        let name = path.rsplit('/').next().unwrap_or(path);
        match kind {
            // What a process manager for Node.js starts, which may be Python as well
            // (https://pm2.keymetrics.io/docs/usage/application-declaration/).
            FileKind::Source(Lang::JavaScript) => name.ends_with(".config.js"),
            FileKind::Source(Lang::Python)
            | FileKind::Config
            | FileKind::Iac
            | FileKind::Workflow
            | FileKind::Manifest => true,
            FileKind::Other | FileKind::Template => match name.rsplit_once('.') {
                None | Some(("", _)) => true,
                Some((_, extension)) => {
                    is_server_script(path)
                        || matches!(
                            extension.to_ascii_lowercase().as_str(),
                            "sh" | "bash"
                                | "zsh"
                                | "service"
                                | "conf"
                                | "bat"
                                | "cmd"
                                | "ps1"
                                | "j2"
                        )
                }
            },
            _ => false,
        }
    }

    /// Read one file of the scan for what it says about the settings. A file nobody could read
    /// (`None`) may contradict every sign.
    pub fn add_text(&mut self, path: &str, kind: FileKind, text: Option<&[u8]>) {
        let Some(words) = Words::of(catalog()) else {
            return;
        };
        let Some(text) = text else {
            self.is_open = true;
            return;
        };
        if self.is_open {
            return;
        }
        let text = String::from_utf8_lossy(text);
        if may_start(path, kind) {
            self.for_tests.add_start(&text, &mut self.budget);
            self.is_open |= self.is_capped();
        }
        let source = Source::new(&words, path, kind, &text);
        self.started.add(&words, &source);
        if self.packages.are_asked {
            if self.packages.add(&words, &source) {
                self.add_start_file(&words, &source, kind);
            }
            let place = self.by_path.get(path).and_then(|i| self.places.get_mut(*i));
            if let Some(place) = place.filter(|p| p.is_test_project) {
                let found = QUOTED_NAME.captures_iter(&text);
                let first = found.filter_map(|name| Some(name.get(1)?.as_str().to_string()));
                place.names = first.collect();
            }
        }
        if self.places.is_empty() || !self.concerns(&source) {
            return;
        }
        if source.is_python {
            self.add_python(&words, &source);
        } else {
            self.add_other(&words, &source);
        }
        self.is_open |= self.is_capped();
    }

    /// A file that starts programs where others reach them: does it run the command line of a
    /// project that is named for tests, or put such a project into an image?
    fn add_start_file(&mut self, words: &Words<'_>, source: &Source<'_>, kind: FileKind) {
        let text = COMMENT_LINE.replace_all(source.text, "");
        let file_name = source.path.rsplit('/').next().unwrap_or(source.path);
        let d = words.development;
        // The settings of a package hold tasks, and in the sections of a test runner what it runs
        // for the tests.
        let tests = d
            .test_sections
            .get(file_name)
            .filter(|_| d.package_files.contains_key(file_name));
        let runs = match tests {
            Some(sections) => runs_command_line(words, &split_sections(&text, sections).1),
            None => runs_command_line(words, &text),
        };
        if !runs && kind != FileKind::Iac {
            return;
        }
        let mut is_named = false;
        for (folder, places) in &self.test_projects {
            let lies_in = source.path.split('/').any(|part| part == folder);
            if !lies_in && !has_name(&text, folder) {
                continue;
            }
            is_named = true;
            for &i in places {
                if !self.budget.spend() {
                    self.is_open = true;
                    return;
                }
                if let Some(place) = self.places.get_mut(i) {
                    place.started = true;
                }
            }
        }
        self.packages.run_command_line |= runs && !is_named;
    }

    /// Can the file say something about the settings: does it lie beside them, does its text
    /// hold a name of theirs, or can it use a class of settings under a name of its own?
    fn concerns(&self, source: &Source<'_>) -> bool {
        let owned = |parts: &[&str]| parts.iter().map(|p| p.to_string()).collect::<Vec<_>>();
        let beside = source.module.as_ref().is_some_and(|m| {
            self.by_folder.contains_key(&owned(m.package()))
                || self.by_folder.contains_key(&owned(&m.parts))
        });
        beside
            || self.classes.are_asked
            || self
                .mentions
                .as_ref()
                .is_none_or(|r| r.is_match(source.text))
    }

    fn add_python(&mut self, words: &Words<'_>, source: &Source<'_>) {
        let read = python::read(words, source, self);
        if read.is_cut {
            self.is_open = true;
            return;
        }
        let refused = self.refused.get(source.path).map(Vec::as_slice);
        for constant in &read.constants {
            for (held, file) in self.defaults.get(*constant).into_iter().flatten() {
                let name = RefusedName {
                    name: constant.to_string(),
                    held: *held,
                };
                if file != source.path && !refused.unwrap_or_default().contains(&name) {
                    self.read_elsewhere.insert(name);
                }
            }
        }
        self.classes.add(words, &read);
        self.chosen.extend(read.chosen.iter().cloned());
        self.add_neighbour(words, source, &read);
        // What settings for development or tests are made of is for them as well.
        if let Some(module) = &source.module
            && words.is_for_nobody_else(module)
        {
            return;
        }
        for import in &read.imports {
            self.add_import(words, source, import);
        }
        for used in &read.uses {
            if let Named::Module { name, how } = used.what {
                self.add_name(words, source, name, how, used.is_asked);
            }
        }
        self.add_choice(words, source, &read);
    }

    /// A file that is no code. One that a test runner shares with other tools names a module for
    /// the runner only in the runner's own sections: a task beside them may start a server.
    fn add_other(&mut self, words: &Words<'_>, source: &Source<'_>) {
        let text = COMMENT_LINE.replace_all(source.text, "");
        let file_name = source.path.rsplit('/').next().unwrap_or(source.path);
        let Some(sections) = words.development.test_sections.get(file_name) else {
            self.add_names(words, source, &text);
            return;
        };
        let (own, others) = split_sections(&text, sections);
        self.add_names(words, source, &others);
        let runner = Source {
            is_test_runner: true,
            module: None,
            ..*source
        };
        self.add_names(words, &runner, &own);
    }

    /// A file of a container, a process manager or a shell names modules by two parts at least,
    /// or as the value of the variable from which a framework reads the name of its settings.
    fn add_names(&mut self, words: &Words<'_>, source: &Source<'_>, text: &str) {
        // `- name: DJANGO_SETTINGS_MODULE`, and the value on the next line.
        const VALUE: &str = "value";
        // Where the name of the variable ends, or the word `value` behind it.
        let mut variable: Option<usize> = None;
        let mut value: Option<usize> = None;
        for found in NAME.find_iter(text) {
            let name = found.as_str().trim_end_matches(".py");
            let last = last_name(name);
            let is_behind = |end: usize| {
                let between = text.get(end..found.start());
                between.is_some_and(|b| !b.contains(char::is_alphanumeric))
            };
            let is_first = variable.take().is_some_and(is_behind);
            let is_next = value.take().is_some_and(is_behind);
            let how = if is_first || is_next {
                Naming::Settings
            } else {
                Naming::Name
            };
            let variables = &words.development.settings_variables;
            if variables.iter().any(|v| v == name) {
                variable = Some(found.end());
            } else if is_first && name == VALUE {
                value = Some(found.end());
            }
            if self.classes.are_asked
                && last.starts_with(char::is_uppercase)
                && words.is_for_development(last)
            {
                self.classes.used.insert(last.to_string());
            }
            let has_parts = name.contains(['.', '/']);
            if (has_parts || how == Naming::Settings) && self.module(last) {
                self.add_name(words, source, name, how, false);
            }
        }
    }

    /// What a module says about the settings beside it by being there.
    fn add_neighbour(&mut self, words: &Words<'_>, source: &Source<'_>, read: &PythonText<'_>) {
        let Some(module) = &source.module else { return };
        let owned = |parts: &[&str]| parts.iter().map(|p| p.to_string()).collect::<Vec<_>>();
        let gives_settings = !words.is_for_nobody_else(module) && read.assigns_settings;
        let beside = self.by_folder.get(&owned(module.package()));
        let is_settings = words.is_settings_module(module);
        let is_production = words.is_production_module(module);
        let has_class = read.classes.iter().any(|c| words.is_production(c.name));
        for &i in beside.into_iter().flatten() {
            if !self.budget.spend() {
                return;
            }
            let Some(place) = self.places.get_mut(i) else {
                continue;
            };
            place.has_production_class |= has_class;
            if place.path != source.path {
                place.has_production |= is_production;
                place.has_other_settings |= is_settings && gives_settings;
            }
        }
        // The package that holds them (`settings/__init__.py`) is one of them too, when it
        // gives settings a value.
        let inside = self.by_folder.get(&owned(&module.parts));
        for &i in inside.into_iter().flatten() {
            if !self.budget.spend() {
                return;
            }
            if let Some(place) = self.places.get_mut(i) {
                place.has_other_settings |= gives_settings;
            }
        }
    }

    fn add_import(&mut self, words: &Words<'_>, source: &Source<'_>, import: &Import<'_>) {
        let from = source.module.as_ref();
        let names: BTreeSet<&str> = import.names.iter().copied().collect();
        let modules = names
            .into_iter()
            .map(|name| (Some(name), name))
            .chain(import.from.last().map(|last| (None, *last)));
        for (name, last) in modules {
            for &i in self.by_stem.get(last).into_iter().flatten() {
                if !self.budget.spend() {
                    return;
                }
                let Some(place) = self.places.get_mut(i) else {
                    continue;
                };
                let count = import.from.len() + usize::from(name.is_some());
                let parts = || name.into_iter().chain(import.from.iter().rev().copied());
                if place.path == source.path || !is_called(&place.parts, parts, count, from) {
                    continue;
                }
                place.imported_outside |= !place.holds(from);
                place.imported |= !import.is_asked;
                place.used |= !import.is_asked;
                place.asked |= import.is_asked;
            }
            let mut above = import.from.iter().rev().copied();
            let folder = if name.is_some() {
                above.next()
            } else {
                above.nth(1)
            };
            self.add_start(words, source, folder, last);
        }
    }

    /// The file holds the name of a module, in a text. `is_asked`: only for whoever asks for
    /// settings for development.
    fn add_name(
        &mut self,
        words: &Words<'_>,
        source: &Source<'_>,
        name: &str,
        how: Naming,
        is_asked: bool,
    ) {
        if source.is_command_line {
            return;
        }
        let from = source.module.as_ref();
        let parts = || name.rsplit(['.', '/']);
        let count = parts().count();
        let last = last_name(name);
        for &i in self.by_stem.get(last).into_iter().flatten() {
            if !self.budget.spend() {
                return;
            }
            let Some(place) = self.places.get_mut(i) else {
                continue;
            };
            if place.path == source.path {
                continue;
            }
            // A server module beside it may call it by the name of a folder above the scan
            // (`shop.settings`, where the scan starts in `shop`), and so may the variable.
            let is_beside = source.is_server_module
                && from.is_some_and(|m| m.package().iter().eq(place.package()));
            let is_value = how == Naming::Settings && ends_alike(&place.parts, parts);
            if !(is_beside || is_value || is_called(&place.parts, parts, count, from)) {
                continue;
            }
            place.named = true;
            place.tested |= source.is_test_runner;
            place.named_outside |= !source.is_test_runner && !place.holds(from);
            if source.is_python {
                place.asked |= is_asked;
                place.used |= !is_asked;
                place.served |= !is_asked && source.is_server_module;
            }
        }
        self.add_start(words, source, parts().nth(1), last);
    }

    /// The file names the module `last` of the folder `folder`: a server module of a project for
    /// development (`dev_site.wsgi`, `dev_site/asgi.py`)?
    fn add_start(
        &mut self,
        words: &Words<'_>,
        source: &Source<'_>,
        folder: Option<&str>,
        last: &str,
    ) {
        if !words.development.server_modules.iter().any(|s| s == last) {
            return;
        }
        let places = folder.and_then(|folder| self.by_project.get(folder));
        for &i in places.into_iter().flatten() {
            if !self.budget.spend() {
                return;
            }
            if let Some(place) = self.places.get_mut(i) {
                place.named_outside |= !place.holds(source.module.as_ref());
            }
        }
    }

    /// Some code loads a module by a name that it makes from the environment
    /// (`"site.settings." + stage`), so that a choice of the environment, wherever it is made, is
    /// one of the module. A package that makes such a choice itself loads its modules by it.
    fn add_choice(&mut self, words: &Words<'_>, source: &Source<'_>, read: &PythonText<'_>) {
        if source.is_command_line {
            return;
        }
        let openings: BTreeSet<&str> = read.openings.iter().copied().collect();
        for opening in openings {
            let places = self.by_package.get(last_name(opening));
            for &i in places.into_iter().flatten() {
                if !self.budget.spend() {
                    return;
                }
                if let Some(place) = self.places.get_mut(i) {
                    place.asked |= ends_alike(place.package(), || opening.rsplit(['.', '/']));
                }
            }
        }
        let Some(module) = source.module.as_ref().filter(|_| !read.chosen.is_empty()) else {
            return;
        };
        let package: Vec<String> = module.parts.iter().map(|p| p.to_string()).collect();
        for &i in self.by_folder.get(&package).into_iter().flatten() {
            if !self.budget.spend() {
                return;
            }
            if let Some(place) = self.places.get_mut(i) {
                place.used |= is_chosen(words, place, &read.chosen);
            }
        }
    }

    /// The environments for development that the code or a file that starts the application
    /// chooses.
    fn environments(&self) -> &HashSet<String> {
        self.all_chosen.get_or_init(|| {
            let all = self.chosen.iter().chain(self.started.environments());
            all.cloned().collect()
        })
    }

    /// Does the application run with the module for whoever says nothing?
    fn is_used(&self, place: &Place) -> bool {
        let chosen = self.environments();
        let is_chosen = || Words::of(catalog()).is_some_and(|w| is_chosen(&w, place, chosen));
        place.used || place.asked && is_chosen()
    }

    /// Hold the finding of the file at `path` at Plausible when a sign of it counts, now that
    /// every file was added. A finding that something else holds stays as it is.
    pub fn hold(&self, path: &str, finding: &mut MisuseFinding) {
        let mut signs = std::mem::take(&mut finding.development);
        signs.retain(|sign| {
            let is_for_tests = matches!(sign, DevelopmentSign::TestSettings { .. });
            if is_for_tests {
                let started = self.is_open || self.for_tests.is_started(path);
                let sign = DevelopmentSign::TestSettings { started };
                finding.development.push(sign);
            }
            !is_for_tests
        });
        let place = self.by_path.get(path).and_then(|i| self.places.get(*i));
        let Some(place) = place.filter(|_| !self.is_open) else {
            return;
        };
        if finding.blocking_cause.is_some() {
            return;
        }
        if let Some(sign) = signs.iter().find(|s| self.confirms(place, s)) {
            finding.blocking_cause = Some(BlockingCause::AssumedSafeUse);
            finding.message = format!("{} {}", note(sign, place), finding.message);
        }
    }

    /// Is a project that is named for tests there for those of a package? A test runner names the
    /// settings of any project, so the package has to be there too, and nothing may run the
    /// command line of the project where others reach it.
    fn is_for_tests(&self, place: &Place) -> bool {
        let own = place.project.and_then(|count| place.parts.get(..count));
        let Some((words, own)) = Words::of(catalog()).zip(own) else {
            return false;
        };
        let own = own.join("/");
        place.tested
            && !place.started
            && !self.packages.may_run(&words, &own)
            && self.packages.lie_beside(&own, &place.names)
    }

    fn confirms(&self, place: &Place, sign: &DevelopmentSign) -> bool {
        match sign {
            DevelopmentSign::Class(name) => {
                place.has_production_class
                    && !self
                        .classes
                        .contradicted(self.environments())
                        .contains(name)
            }
            DevelopmentSign::Module => {
                !self.is_used(place)
                    && (place.has_production
                        || place.is_settings && place.has_other_settings && !place.named)
            }
            DevelopmentSign::LocalHosts => {
                let is_started = place.named || self.started.has_service;
                !self.is_used(place) && (place.has_production || !is_started)
            }
            DevelopmentSign::TestRun => !place.imported && !place.served,
            DevelopmentSign::Project => {
                !place.imported_outside
                    && !place.named_outside
                    && !self.started.may_start_any
                    && (!place.is_test_project || self.is_for_tests(place))
            }
            DevelopmentSign::RefusedAtStart(constant) => constant.as_ref().is_none_or(|name| {
                let name = RefusedName {
                    name: name.clone(),
                    held: Holding::Alone,
                };
                !self.read_elsewhere.contains(&name)
            }),
            DevelopmentSign::OnlyRefused(names) => {
                !names.iter().any(|name| self.read_elsewhere.contains(name))
            }
            // The engine asks who uses the module.
            DevelopmentSign::TestSettings { .. } => false,
        }
    }
}

/// Is the environment that the name of the module speaks of one of these?
fn is_chosen(words: &Words<'_>, place: &Place, chosen: &HashSet<String>) -> bool {
    let stem = place.parts.last().map_or("", String::as_str);
    words.environments(stem).iter().any(|e| chosen.contains(e))
}

impl Wanted for DevelopmentSettings {
    fn module(&self, last: &str) -> bool {
        self.by_stem.contains_key(last)
            || !self.by_project.is_empty()
                && Words::of(catalog()).is_some_and(|w| {
                    let servers = &w.development.server_modules;
                    servers.iter().any(|s| s == last)
                })
    }

    fn constant(&self, name: &str) -> bool {
        self.defaults.contains_key(name)
    }
}

/// The sentences put before the message of a finding in settings named for tests, when something
/// outside the tests names the file but may never run with it.
pub const TEST_SETTINGS_NOTE: &str = "Settings for tests: the file is named for a test run. Code \
    outside the tests lists it or picks settings by a name that it builds, or a file that starts \
    programs names it, and HunterKai does not know whether the application runs with it where \
    others reach it.";

/// The sentences put before the message of a finding held for this sign.
fn note(sign: &DevelopmentSign, place: &Place) -> &'static str {
    match sign {
        DevelopmentSign::TestSettings { .. } => TEST_SETTINGS_NOTE,
        DevelopmentSign::Class(_) => {
            "Settings for development: the class around this is named for development, and the \
             code has another one for production. HunterKai does not know which of them runs \
             where others reach the application."
        }
        DevelopmentSign::Module => {
            "Settings for development: the file is named for development, and it has other \
             settings beside it. HunterKai does not know which of them run where others reach \
             the application."
        }
        DevelopmentSign::LocalHosts if place.named => {
            "Settings for development: the module answers only the host names of its own \
             computer, and it has settings for production beside it. HunterKai does not know \
             which of them run where others reach the application."
        }
        DevelopmentSign::LocalHosts => {
            "Settings for development: the module answers only the host names of its own \
             computer, and HunterKai found no other file that starts a server with it. It looks \
             for a start through the command line of the project in unit files of systemd only."
        }
        DevelopmentSign::TestRun => {
            "Settings for development: this program runs with the settings of the tests, and \
             HunterKai found no other code that uses it."
        }
        DevelopmentSign::Project if place.is_test_project => {
            "Settings for development: the folder of this project is named for tests, a package \
             lies beside it, a test runner names these settings, and HunterKai found nothing else \
             outside the folder that names them or their server module, or that runs the command \
             line of the project. Whoever types that command may still run with them."
        }
        DevelopmentSign::Project => {
            "Settings for development: the folder of this project is named for development, and \
             HunterKai found nothing outside it that names these settings or their server \
             module. The project's own command line may still run with them."
        }
        DevelopmentSign::RefusedAtStart(_) => {
            "The program compares this value when it starts and ends rather than run with it, \
             unless a setting says otherwise. HunterKai does not know what the setting says \
             where others reach the application."
        }
        DevelopmentSign::OnlyRefused(_) => {
            "The module compares this value only to refuse it, so it looks like a published value \
             that nobody may use. HunterKai cannot confirm that nothing else accepts it."
        }
    }
}

/// May the file start a program where others reach it: is it one of a container, a process manager
/// or a shell, and neither one that a test runner reads nor a workflow, which runs the tests?
fn may_start(path: &str, kind: FileKind) -> bool {
    !matches!(kind, FileKind::Source(_) | FileKind::Workflow)
        && !crate::is_non_production_path(path)
}

impl TestModules {
    fn add(&mut self, module: &ModuleName<'_>) {
        let parts = module.parts.iter().map(|p| p.to_string()).collect();
        let same = self.by_stem.entry(module.stem().to_string()).or_default();
        same.insert(parts);
    }

    /// Read a file that may start a program for the names of these modules. A name of one part
    /// (`APP_SETTINGS=testing_config`) counts when it has two words: then it speaks of settings by
    /// itself, and `testing` alone may be anything.
    fn add_start(&mut self, text: &str, budget: &mut Budget) {
        if !self.by_stem.keys().any(|stem| text.contains(stem.as_str())) {
            return;
        }
        let text = COMMENT_LINE.replace_all(text, "");
        for found in NAME.find_iter(&text) {
            let name = found.as_str().trim_end_matches(".py");
            let parts = || name.rsplit(['.', '/']);
            let last = last_name(name);
            let says_settings = last.contains('_') || parts().nth(1).is_some();
            let modules = self.by_stem.get(last).filter(|_| says_settings);
            for module in modules.into_iter().flatten() {
                if !budget.spend() {
                    return;
                }
                if ends_alike(module, parts) {
                    self.started.insert(module.clone());
                }
            }
        }
    }

    fn is_started(&self, path: &str) -> bool {
        ModuleName::of(path).is_some_and(|module| {
            let parts: Vec<String> = module.parts.iter().map(|p| p.to_string()).collect();
            self.started.contains(&parts)
        })
    }
}

impl Place {
    fn package(&self) -> &[String] {
        self.parts.split_last().map_or(&[], |(_, rest)| rest)
    }

    /// The name of the project's folder, when that is one for development.
    fn project_name(&self) -> Option<&String> {
        self.project
            .and_then(|n| n.checked_sub(1))
            .and_then(|i| self.parts.get(i))
    }

    /// Is the module in the folder of this one's project for development?
    fn holds(&self, module: Option<&ModuleName<'_>>) -> bool {
        let (Some(n), Some(module)) = (self.project, module) else {
            return false;
        };
        module.parts.len() > n && self.parts.iter().take(n).eq(module.parts.iter().take(n))
    }
}

/// Is a module with these parts called by a name of `count` parts, given from the last one, that
/// is read in the module `from`? The scan may start above or below the folder that Python starts
/// at, so the end of the longer name counts; one word alone names a module only from the same
/// folder down.
fn is_called<'n, I: Iterator<Item = &'n str>>(
    parts: &[String],
    name: impl Fn() -> I,
    count: usize,
    from: Option<&ModuleName<'_>>,
) -> bool {
    if count.min(parts.len()) > 1 {
        return ends_alike(parts, name);
    }
    // The last word is all there is of one of the two: a name of one word is that of a module
    // beside or above the place it is read in.
    let package = parts.split_last().map_or(&[][..], |(_, rest)| rest);
    count == 1
        && ends_alike(parts, name)
        && from.is_none_or(|m| {
            m.parts.len() > package.len() && package.iter().zip(&m.parts).all(|(a, b)| a == b)
        })
}

/// Are the last parts of the two names, as many as the shorter one has, the same?
fn ends_alike<'n, I: Iterator<Item = &'n str>>(parts: &[String], name: impl Fn() -> I) -> bool {
    !parts.is_empty() && name().zip(parts.iter().rev()).all(|(a, b)| a == b)
}

impl Classes {
    fn add(&mut self, words: &Words<'_>, read: &PythonText<'_>) {
        if !self.are_asked {
            return;
        }
        for class in &read.classes {
            let is_development = words.is_for_development(class.name);
            for base in &class.bases {
                if !words.is_for_development(base) {
                    continue;
                }
                if is_development {
                    let bases = self.bases.entry(class.name.to_string()).or_default();
                    bases.insert(base.to_string());
                } else {
                    self.used.insert(base.to_string());
                }
            }
        }
        for used in &read.uses {
            if let Named::Class(name) = used.what
                && !used.is_asked
            {
                self.used.insert(name.to_string());
            }
        }
    }

    /// The classes that code uses for whoever says nothing, and all that those are made of.
    /// `chosen` are the environments it gets.
    fn contradicted(&self, chosen: &HashSet<String>) -> &BTreeSet<String> {
        self.contradicted.get_or_init(|| {
            let words = Words::of(catalog());
            let environments =
                |class: &str| words.map(|w| w.environments(class)).unwrap_or_default();
            let is_chosen = |class: &&String| {
                let all = environments(class);
                all.iter().any(|e| chosen.contains(e))
            };
            let mut open: Vec<&String> = self.used.iter().collect();
            open.extend(self.bases.keys().filter(is_chosen));
            let mut out = BTreeSet::new();
            while let Some(class) = open.pop() {
                if out.insert(class.clone()) {
                    open.extend(self.bases.get(class).into_iter().flatten());
                }
            }
            out
        })
    }
}
