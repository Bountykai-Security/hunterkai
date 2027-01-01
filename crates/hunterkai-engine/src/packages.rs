//! What the modules of a project import by names that lead to no file by themselves.
//!
//! In a project of several npm packages one imports another by the name its `package.json` gives
//! it (`@shop/mail/text/welcome`), or by the one that the manifest of the user gives it
//! (`"store": "workspace:@shop/db@*"`), and the package manager links that name to the folder. A
//! package also has names for modules of its own (`#lib/tokens`, the `imports` of the manifest).
//! The flow analysis takes such a name for a library. The test scope has to know who uses a
//! module, so [`link`] adds these uses to the ones between the modules.
//!
//! The names count in imports and re-exports, and in any other string that leads to a module of
//! the package. What comes after the name of the package is a file in it, or what the `exports` of
//! the manifest say it is; the name alone stands for the entry points. A name may also lead to
//! what a build writes, which is no file of the scan. Where production code imports one that the
//! manifest maps to such a file, it counts as a user of every module of the package, since a
//! bundle holds what it likes. Without such an entry the name is a path, and a compiler keeps the
//! names of files, so the code counts as a user of the modules with that file name. A test does
//! not: that it uses a module is taken only from a name that leads to it.
//!
//! The settings of a bundler, a path that the program adds at run time and a folder that a build
//! writes lead to modules too, and the scan reads none of them. So where production code imports
//! a name that nothing explains, and that is no library in the manifests of the project, it
//! counts as a user of the modules off test paths with that file name.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use hunterkai_core::{FileKind, LangFamily};
use hunterkai_flow::CappedStage;
use hunterkai_ir::{Const, ExportTarget, Module, StrPart, Text, ValueKind};
use hunterkai_javascript::package_json::is_package_manifest;
use hunterkai_universe::Universe;
use serde_json::Value;

/// Most comparisons over a whole scan: of a name in a module with an entry of a manifest, and of
/// that module with one that the name leads to.
const MAX_COMPARISONS: usize = 1 << 22;

/// Longest name of a module and longest path in a manifest, in bytes. macOS takes no longer path.
const MAX_PATH_BYTES: usize = 1024;

/// The extensions of modules, which an import may leave out or give as that of the built file.
const EXTENSIONS: [&str; 11] = [
    ".d.ts", ".tsx", ".ts", ".mts", ".cts", ".jsx", ".js", ".mjs", ".cjs", ".vue", ".svelte",
];

/// The manifest keys that name what the package's own name stands for.
const ENTRY_KEYS: [&str; 6] = ["main", "module", "browser", "types", "typings", "source"];

/// The manifest keys that list the packages which a package uses.
const DEPENDENCY_KEYS: [&str; 4] = [
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
];

/// A module, and whether it is test code.
pub type ModuleUse<'a> = (&'a Module, bool);

/// There were too many names and packages to compare, or too long ones, so that some uses are
/// missing.
#[derive(Debug, PartialEq, Eq)]
pub struct TooManyNames;

impl TooManyNames {
    /// The row that says so.
    pub fn capped(&self) -> CappedStage {
        CappedStage {
            stage: "test-scope:package-names".to_string(),
            bound: "comparisons".to_string(),
            hits: 1,
        }
    }
}

/// How many comparisons may still be made.
struct Budget(usize);

impl Budget {
    fn spend(&mut self, comparisons: usize) -> Result<(), TooManyNames> {
        self.0 = self.0.checked_sub(comparisons).ok_or(TooManyNames)?;
        Ok(())
    }
}

/// What names stand for: the name, with `*` for any text, and the file.
type Entries = Vec<(Rc<str>, String)>;

/// One npm package of the project.
#[derive(Debug)]
struct Package {
    /// The folder of its manifest, from the scan root.
    folder: String,
    /// The names below the package's. The empty one is the package itself.
    entries: Entries,
    /// The names that its own modules may use (`#lib/*`).
    imports: Entries,
}

/// Add to `edges`, the uses between the nodes of a scan, those of modules that name a package of
/// the project or import what no file explains. `modules` holds the module of each node that is
/// one, and more nodes are added. `unresolved` holds for each node the names in its imports that
/// the resolver found no module for (`hunterkai_flow::ModuleLinks::unresolved`).
///
/// # Errors
///
/// When the project has too many names to compare. Some uses are then missing.
pub fn link(
    universe: &Universe,
    modules: &[Option<ModuleUse<'_>>],
    unresolved: &[Vec<Text>],
    edges: &mut Vec<Vec<usize>>,
) -> Result<(), TooManyNames> {
    link_within(
        universe,
        modules,
        unresolved,
        edges,
        Budget(MAX_COMPARISONS),
    )
}

fn link_within(
    universe: &Universe,
    modules: &[Option<ModuleUse<'_>>],
    unresolved: &[Vec<Text>],
    edges: &mut Vec<Vec<usize>>,
    mut left: Budget,
) -> Result<(), TooManyNames> {
    let packages = Packages::read(universe)?;
    let project = Project::new(universe, &packages, modules);
    let mut uses: HashMap<&str, Vec<Use<'_>>> = HashMap::new();
    // The nodes that stand for several modules.
    let mut groups: BTreeMap<Group<'_>, usize> = BTreeMap::new();
    for (node, module) in modules.iter().enumerate() {
        let Some((module, test_code)) = *module else {
            continue;
        };
        let mut used: Vec<Use<'_>> = Vec::new();
        // The names of files nobody has found yet, each with whether the resolver says so.
        let mut unexplained: Vec<(&str, bool)> = Vec::new();
        let missing = unresolved.get(node).map_or(&[][..], Vec::as_slice);
        let is_missing = |name: &str| missing.binary_search_by(|m| (**m).cmp(name)).is_ok();
        if module.lang.map(|l| l.family()) == Some(LangFamily::Js) {
            // Each name once, with whether the module imports it.
            let mut names: BTreeMap<&str, bool> = BTreeMap::new();
            for (name, is_import) in names_in(module) {
                if is_import && name.len() > MAX_PATH_BYTES {
                    return Err(TooManyNames);
                }
                if is_import || is_part(name) && project.may_name(name) {
                    *names.entry(name).or_default() |= is_import;
                }
            }
            for (name, is_import) in names {
                let found = if name.starts_with('#') {
                    project.uses_of_own(module, name, &mut left)?
                } else if project.may_name(name) {
                    if !uses.contains_key(name) {
                        uses.insert(name, project.uses_of(name, &mut left)?);
                    }
                    uses.get(name).cloned()
                } else {
                    None
                };
                match found {
                    Some(found) => {
                        // Many packages may have one name.
                        left.spend(found.len())?;
                        used.extend(found.into_iter().filter(|used| match used {
                            Use::Modules(_) => true,
                            Use::AnyOf(_) => is_import && !test_code,
                        }));
                    }
                    None if is_import && !packages.is_library(name) => {
                        let is_missing = is_missing(name);
                        unexplained.extend(file_names(name).map(|name| (name, is_missing)));
                    }
                    None => {}
                }
            }
        } else {
            let imports = module.imports.iter();
            unexplained.extend(imports.flat_map(|import| {
                let last = import.module.rsplit('.').next();
                let names = last.into_iter().chain(import.member.as_deref());
                let is_missing = is_missing(&import.module);
                names.map(move |name| (name, is_missing))
            }));
        }
        if !test_code && !unexplained.is_empty() {
            let known: BTreeSet<&str> = edges
                .get(node)
                .into_iter()
                .flatten()
                .filter_map(|&target| (*modules.get(target)?).map(|(module, _)| module))
                .flat_map(|module| names_of(&module.path))
                .collect();
            // A file with this name that the module uses explains the name, unless that leads to
            // none: a module may import two files of one name.
            let names = unexplained.into_iter();
            let names = names.filter(|(name, is_missing)| *is_missing || !known.contains(name));
            used.extend(names.filter_map(|(name, _)| project.anywhere(name)));
        }
        let mut targets: Vec<usize> = Vec::new();
        for used in used {
            match used {
                Use::Modules(found) => {
                    left.spend(found.len())?;
                    targets.extend(found.iter());
                }
                Use::AnyOf(group) => targets.push(*groups.entry(group).or_insert_with(|| {
                    edges.push(project.modules_of(group));
                    edges.len() - 1
                })),
            }
        }
        if let Some(edges) = edges.get_mut(node) {
            edges.extend(targets.into_iter().filter(|&target| target != node));
            edges.sort_unstable();
            edges.dedup();
        }
    }
    Ok(())
}

/// Can this text be the name of something in a package? Any word may be the name of a package, so
/// one that nobody imports has to go on.
fn is_part(name: &str) -> bool {
    name.len() <= MAX_PATH_BYTES && split_name(name).is_some_and(|(_, rest)| !rest.is_empty())
}

/// What a name leads to.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Use<'n> {
    Modules(Rc<[usize]>),
    /// Some of these, but the files do not say which.
    AnyOf(Group<'n>),
}

/// Modules that a name may lead to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Group<'n> {
    /// Those of the package in this folder.
    Package(&'n str),
    /// Those of the package in the first with the file name in the second.
    Named(&'n str, &'n str),
    /// Those of the scan with this file name, off test paths.
    Anywhere(&'n str),
}

struct Project<'a> {
    universe: &'a Universe,
    packages: &'a Packages,
    /// The nodes by the paths of their modules without the extension.
    by_stem: BTreeMap<&'a str, Vec<usize>>,
    /// The modules of each package by its folder, without those of a package below it.
    inside: BTreeMap<&'a str, Vec<usize>>,
    /// The same by the folder and the file name without the extension. An `index` has the name of
    /// its folder too.
    by_name: BTreeMap<(&'a str, &'a str), Vec<usize>>,
    /// The modules off test paths by that name.
    anywhere: BTreeMap<&'a str, Vec<usize>>,
}

impl<'a> Project<'a> {
    fn new(
        universe: &'a Universe,
        packages: &'a Packages,
        modules: &[Option<ModuleUse<'a>>],
    ) -> Self {
        let folders = packages.all.iter().map(|p| p.folder.as_str());
        let mut inside: BTreeMap<&str, Vec<usize>> =
            folders.map(|folder| (folder, Vec::new())).collect();
        let mut by_name: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
        let mut by_stem: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        let mut anywhere: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (node, module) in modules.iter().enumerate() {
            let Some((module, test_code)) = *module else {
                continue;
            };
            by_stem.entry(stem(&module.path)).or_default().push(node);
            if !test_code {
                for name in names_of(&module.path) {
                    anywhere.entry(name).or_default().push(node);
                }
            }
            for folder in folders_above(&module.path) {
                if let Some(all) = inside.get_mut(folder) {
                    all.push(node);
                    for name in file_names(&module.path) {
                        by_name.entry((folder, name)).or_default().push(node);
                    }
                    break;
                }
            }
        }
        Project {
            universe,
            packages,
            by_stem,
            inside,
            by_name,
            anywhere,
        }
    }

    fn modules_of(&self, group: Group<'_>) -> Vec<usize> {
        let modules = match group {
            Group::Package(folder) => self.inside.get(folder),
            Group::Named(folder, name) => self.by_name.get(&(folder, name)),
            Group::Anywhere(name) => self.anywhere.get(name),
        };
        modules.cloned().unwrap_or_default()
    }

    /// The modules with this file name, when there are any.
    fn anywhere<'n>(&self, name: &'n str) -> Option<Use<'n>> {
        self.anywhere
            .contains_key(name)
            .then_some(Use::AnyOf(Group::Anywhere(name)))
    }

    /// Can `name` be one of a package, or of something in it?
    fn may_name(&self, name: &str) -> bool {
        name.starts_with('#')
            || split_name(name).is_some_and(|(package, _)| self.packages.has(package))
    }

    /// What `name` leads to in each package it may be of.
    fn uses_of<'n>(
        &'n self,
        name: &'n str,
        left: &mut Budget,
    ) -> Result<Vec<Use<'n>>, TooManyNames> {
        let Some((package, rest)) = split_name(name) else {
            return Ok(Vec::new());
        };
        let mut uses = Vec::new();
        for package in self.packages.called(package) {
            let mut files = files_of(&package.entries, rest, left)?;
            let is_entry = rest.is_empty() || !files.is_empty();
            if files.is_empty() {
                files.push(if rest.is_empty() { "index" } else { rest }.to_string());
            }
            let name = if is_entry {
                None
            } else {
                file_names(rest).next()
            };
            uses.extend(self.use_of(package, &files, name));
        }
        Ok(uses)
    }

    /// What `name`, one that starts with `#`, leads to for a module: the nearest manifest above
    /// it says so. None when that has no such name.
    fn uses_of_own<'n>(
        &'n self,
        module: &Module,
        name: &str,
        left: &mut Budget,
    ) -> Result<Option<Vec<Use<'n>>>, TooManyNames> {
        let package = folders_above(&module.path).find_map(|folder| self.packages.at(folder));
        let Some(package) = package else {
            return Ok(None);
        };
        let files = files_of(&package.imports, name, left)?;
        Ok((!files.is_empty()).then(|| self.use_of(package, &files, None).into_iter().collect()))
    }

    /// The modules at `files` of a package. Where none is there, some of the package: those with
    /// the file name `name`, or any.
    fn use_of<'n>(
        &self,
        package: &'n Package,
        files: &[String],
        name: Option<&'n str>,
    ) -> Option<Use<'n>> {
        let files: Vec<String> = files
            .iter()
            .filter_map(|file| join(&package.folder, file))
            .collect();
        let mut found: Vec<usize> = files.iter().flat_map(|f| self.modules_at(f)).collect();
        if !found.is_empty() {
            found.sort_unstable();
            found.dedup();
            return Some(Use::Modules(found.into()));
        }
        // A style sheet or another file that runs no module. A script that no stage reads, such as
        // a bundle, holds modules that nobody can tell.
        let runs_nothing = |file: &String| {
            let file = self.universe.get(file);
            file.is_some_and(|f| !f.kind.is_code() && f.kind != FileKind::Declarations)
        };
        if files.iter().all(runs_nothing) {
            return None;
        }
        Some(Use::AnyOf(match name {
            Some(name) => Group::Named(&package.folder, name),
            None => Group::Package(&package.folder),
        }))
    }

    /// The modules that an import of the path `file` can mean.
    fn modules_at(&self, file: &str) -> Vec<usize> {
        let index = format!("{file}/index");
        [stem(file), file, index.trim_start_matches('/')]
            .iter()
            .find_map(|path| self.by_stem.get(path))
            .cloned()
            .unwrap_or_default()
    }
}

/// The files that `name` stands for in `entries`.
fn files_of(
    entries: &[(Rc<str>, String)],
    name: &str,
    left: &mut Budget,
) -> Result<Vec<String>, TooManyNames> {
    left.spend(entries.len().saturating_add(1))?;
    let mut files = Vec::new();
    for (entry, file) in entries {
        let Some((before, after)) = entry.split_once('*') else {
            if **entry == *name {
                files.push(file.clone());
            }
            continue;
        };
        let any = name
            .strip_prefix(before)
            .and_then(|rest| rest.strip_suffix(after));
        if let Some(any) = any {
            // Every star of the file stands for the same text.
            let stars = file.matches('*').count();
            if file.len().saturating_add(stars.saturating_mul(any.len())) > MAX_PATH_BYTES {
                return Err(TooManyNames);
            }
            files.push(file.replace('*', any));
        }
    }
    Ok(files)
}

/// What a manifest says that the name of a package it uses stands for.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Meaning {
    /// The package in this folder of the scan.
    Folder(String),
    /// The package with this other name.
    Name(String),
    /// The package with that name, which is one of the project.
    Itself,
    /// What a registry or another place holds under that name.
    Library,
}

impl Meaning {
    /// Of the dependency `value` in the manifest in `folder`
    /// (<https://docs.npmjs.com/cli/configuring-npm/package-json#dependencies>, and
    /// <https://pnpm.io/workspaces> for `workspace:`).
    fn of(value: &str, folder: &str) -> Meaning {
        let at_folder = |path: &str| join(folder, path).map_or(Meaning::Library, Meaning::Folder);
        // `@shop/db@^1.0.0`: the version comes after the last `@`, and a scope starts with one.
        let named = |text: &str| match text.rfind('@') {
            Some(at) if at > 0 => text.get(..at).map(str::to_string),
            _ => None,
        };
        for scheme in ["file:", "link:", "portal:"] {
            if let Some(path) = value.strip_prefix(scheme) {
                return at_folder(path);
            }
        }
        if let Some(rest) = value.strip_prefix("workspace:") {
            return if rest.starts_with(['.', '/']) {
                at_folder(rest)
            } else {
                named(rest).map_or(Meaning::Itself, Meaning::Name)
            };
        }
        if let Some(rest) = value.strip_prefix("npm:") {
            return Meaning::Name(named(rest).unwrap_or_else(|| rest.to_string()));
        }
        if value.starts_with('.') {
            return at_folder(value);
        }
        Meaning::Library
    }
}

/// What the manifests say about one name of a package that they use. Each may say something else,
/// so what a name in the code asks for is worked out once.
#[derive(Debug, Default)]
struct UsedName {
    /// What the name stands for, only what leads to a package of the project.
    meanings: BTreeSet<Meaning>,
    /// It never stands for something of the project itself.
    is_library: bool,
}

/// The packages of the project.
#[derive(Debug, Default)]
struct Packages {
    all: Vec<Package>,
    /// Their numbers by their folders, and by their names. Two may have the same name.
    by_folder: BTreeMap<String, usize>,
    by_name: BTreeMap<String, Vec<usize>>,
    /// What the manifests say about the packages they use, by the names they give them.
    used: BTreeMap<String, UsedName>,
}

impl Packages {
    fn read(universe: &Universe) -> Result<Packages, TooManyNames> {
        let mut out = Packages::default();
        let mut used_names: BTreeMap<String, BTreeSet<Meaning>> = BTreeMap::new();
        let manifests = universe.files.iter();
        for file in manifests.filter(|f| is_package_manifest(&f.path)) {
            let text = file.read().ok();
            let manifest = text.and_then(|t| serde_json::from_slice::<Value>(&t).ok());
            let Some(manifest) = manifest else {
                continue;
            };
            let folder = file.path.rsplit_once('/').map_or("", |(folder, _)| folder);
            let package = Package {
                folder: folder.to_string(),
                entries: read_entries(&manifest),
                imports: read_imports(&manifest),
            };
            let mut entries = package.entries.iter().chain(&package.imports);
            if entries.any(|(name, file)| name.len().max(file.len()) > MAX_PATH_BYTES) {
                return Err(TooManyNames);
            }
            let number = out.all.len();
            out.by_folder.insert(folder.to_string(), number);
            if let Some(name) = manifest.get("name").and_then(Value::as_str) {
                out.by_name
                    .entry(name.to_string())
                    .or_default()
                    .push(number);
            }
            let used = DEPENDENCY_KEYS
                .iter()
                .filter_map(|key| manifest.get(key)?.as_object());
            for (name, value) in used.flatten() {
                let meaning = value
                    .as_str()
                    .map_or(Meaning::Library, |v| Meaning::of(v, folder));
                used_names.entry(name.clone()).or_default().insert(meaning);
            }
            out.all.push(package);
        }
        for (name, mut meanings) in used_names {
            let is_one = |meaning: &Meaning| matches!(meaning, Meaning::Library | Meaning::Name(_));
            let is_library = meanings.iter().all(is_one);
            meanings.retain(|meaning| out.meant(meaning).next().is_some());
            let used = UsedName {
                meanings,
                is_library,
            };
            out.used.insert(name, used);
        }
        Ok(out)
    }

    /// The numbers of the packages that a manifest means by another name.
    fn meant(&self, meaning: &Meaning) -> impl Iterator<Item = &usize> {
        let (folder, others) = match meaning {
            Meaning::Folder(folder) => (self.by_folder.get(folder), None),
            Meaning::Name(other) => (None, self.by_name.get(other)),
            Meaning::Itself | Meaning::Library => (None, None),
        };
        folder.into_iter().chain(others.into_iter().flatten())
    }

    fn at(&self, folder: &str) -> Option<&Package> {
        self.all.get(*self.by_folder.get(folder)?)
    }

    /// Is this the name of a package of the project, or another one that a manifest gives it?
    fn has(&self, name: &str) -> bool {
        self.called(name).next().is_some()
    }

    /// The packages of the project that a module may mean by this name.
    fn called(&self, name: &str) -> impl Iterator<Item = &Package> {
        let named = self.by_name.get(name).into_iter().flatten();
        let meanings = self.used.get(name).into_iter().flat_map(|u| &u.meanings);
        named
            .chain(meanings.flat_map(|meaning| self.meant(meaning)))
            .filter_map(|&number| self.all.get(number))
    }

    /// Does `name` lead into a library that a manifest of the project names?
    fn is_library(&self, name: &str) -> bool {
        split_name(name)
            .and_then(|(package, _)| self.used.get(package))
            .is_some_and(|used| used.is_library)
    }
}

/// What the names of a package stand for, as its manifest says.
fn read_entries(manifest: &Value) -> Entries {
    let mut out: Entries = Vec::new();
    for key in ENTRY_KEYS {
        if let Some(file) = manifest.get(key).and_then(Value::as_str) {
            out.push(("".into(), file.to_string()));
        }
    }
    read_files(manifest.get("exports"), &mut out);
    out
}

/// What the names stand for that a package gives modules of its own
/// (<https://nodejs.org/api/packages.html#subpath-imports>). One may also stand for a library.
fn read_imports(manifest: &Value) -> Entries {
    let mut out: Entries = Vec::new();
    let names = manifest.get("imports").and_then(Value::as_object);
    for (name, files) in names.into_iter().flatten() {
        let name: Rc<str> = name.as_str().into();
        let first = out.len();
        read_files(Some(files), &mut out);
        for (entry, _) in out.iter_mut().skip(first) {
            *entry = Rc::clone(&name);
        }
    }
    out.retain(|(_, file)| file.starts_with('.'));
    out
}

/// Add the names below a package's and their files, from the `exports` of a manifest.
fn read_files(exports: Option<&Value>, out: &mut Entries) {
    let mut open: Vec<(Rc<str>, &Value)> = exports.map(|e| ("".into(), e)).into_iter().collect();
    while let Some((name, value)) = open.pop() {
        match value {
            Value::String(file) => out.push((name, file.clone())),
            Value::Array(files) => open.extend(files.iter().map(|file| (name.clone(), file))),
            Value::Object(entries) => {
                for (key, value) in entries {
                    // A key that starts with a dot is a name below the package's, any other a
                    // condition.
                    let name = match key.strip_prefix('.') {
                        Some(rest) => rest.trim_start_matches('/').into(),
                        None => name.clone(),
                    };
                    open.push((name, value));
                }
            }
            _ => {}
        }
    }
}

/// The names that a module writes whole and that may be those of packages, each with whether the
/// module imports it.
fn names_in(module: &Module) -> impl Iterator<Item = (&str, bool)> {
    let imports = module.imports.iter().map(|import| &*import.module);
    let exports = module
        .exports
        .iter()
        .filter_map(|export| match &export.target {
            ExportTarget::ReExport { module, .. } => Some(&**module),
            _ => None,
        });
    let loads = module.dynamic_imports.iter().filter_map(|load| {
        let function = module.functions.get(load.func as usize)?;
        text_of(function.values.get(load.specifier as usize)?)
    });
    let strings = module
        .functions
        .iter()
        .flat_map(|function| &function.values)
        .filter_map(text_of);
    let imported = imports.chain(exports).chain(loads);
    imported
        .map(|name| (name, true))
        .chain(strings.map(|name| (name, false)))
}

/// The texts that the code of a module works with: its string constants, and the fixed parts of
/// those it puts together.
pub fn texts_in(module: &Module) -> impl Iterator<Item = &str> {
    let values = module
        .functions
        .iter()
        .flat_map(|function| &function.values);
    values.flat_map(|value| {
        let parts = match &value.kind {
            ValueKind::Concat { parts } => parts.as_slice(),
            _ => &[],
        };
        let parts = parts.iter().filter_map(|part| match part {
            StrPart::Lit { text } => Some(&**text),
            StrPart::Val { .. } => None,
        });
        text_of(value).into_iter().chain(parts)
    })
}

/// The text of a string constant.
fn text_of(value: &hunterkai_ir::Value) -> Option<&str> {
    match &value.kind {
        ValueKind::Const {
            value: Const::Str(text),
        } => Some(&**text),
        _ => None,
    }
}

/// The name of the package in `name`, and the rest of it (`@shop/mail/text` is `text` in
/// `@shop/mail`).
fn split_name(name: &str) -> Option<(&str, &str)> {
    let from = if name.starts_with('@') {
        name.find('/')? + 1
    } else {
        0
    };
    let end = name.get(from..)?.find('/').map(|at| from + at);
    match end {
        Some(end) => Some((name.get(..end)?, name.get(end + 1..)?.trim_end_matches('/'))),
        None => Some((name, "")),
    }
}

/// `file`, a path in `folder`, from the scan root. None for one that leaves it.
fn join(folder: &str, file: &str) -> Option<String> {
    let mut parts: Vec<&str> = folder.split('/').filter(|p| !p.is_empty()).collect();
    for part in file.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// The file name of `path` without the extension of a module, and the name of the folder that
/// an `index` stands for.
fn file_names(path: &str) -> impl Iterator<Item = &str> {
    let mut parts = stem(path).rsplit('/');
    let name = parts.next().filter(|name| !name.is_empty());
    let folder = parts.next().filter(|_| name == Some("index"));
    name.into_iter().chain(folder)
}

/// The names by which code can speak of the module at `path`: those of [`file_names`], and for
/// Python the last part of its dotted name.
fn names_of(path: &str) -> impl Iterator<Item = &str> {
    let python = path.strip_suffix(".py").map(|path| {
        let module = path.strip_suffix("/__init__").unwrap_or(path);
        module.rsplit('/').next().unwrap_or(module)
    });
    let script = python.is_none().then(|| file_names(path));
    python.into_iter().chain(script.into_iter().flatten())
}

/// The folders that hold `path`, from the nearest to the root of the scan (empty).
fn folders_above(path: &str) -> impl Iterator<Item = &str> {
    let first = (!path.is_empty()).then(|| path.rsplit_once('/').map_or("", |(folder, _)| folder));
    std::iter::successors(first, move |folder| {
        (!folder.is_empty()).then(|| folder.rsplit_once('/').map_or("", |(folder, _)| folder))
    })
}

/// `path` without the extension of a module.
fn stem(path: &str) -> &str {
    EXTENSIONS
        .iter()
        .find_map(|extension| path.strip_suffix(extension))
        .unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_that_of_a_package_and_the_rest() {
        for (name, want) in [
            ("db", Some(("db", ""))),
            ("mail/text/welcome", Some(("mail", "text/welcome"))),
            ("@shop/mail", Some(("@shop/mail", ""))),
            ("@shop/mail/", Some(("@shop/mail", ""))),
            (
                "@shop/mail/text/welcome.js",
                Some(("@shop/mail", "text/welcome.js")),
            ),
            ("@shop", None),
        ] {
            assert_eq!(split_name(name), want, "{name}");
        }
    }

    #[test]
    fn a_manifest_says_what_the_names_stand_for() {
        let entries = |manifest: &str| {
            let mut entries = read_entries(&serde_json::from_str(manifest).unwrap());
            entries.sort();
            entries
        };
        let pairs = |all: &[(&str, &str)]| -> Entries {
            all.iter()
                .map(|(name, file)| (Rc::from(*name), file.to_string()))
                .collect()
        };
        assert_eq!(entries("{}"), []);
        assert_eq!(
            entries(r#"{"main": "a.js", "browser": {"fs": false}, "exports": "./b.js"}"#),
            pairs(&[("", "./b.js"), ("", "a.js")])
        );
        assert_eq!(
            entries(
                r#"{"exports": {
                    ".": {"import": {"types": "./a.d.ts", "default": "./a.mjs"}, "require": null},
                    "./text/*": ["./src/text/*.ts", "./dist/text/*.js"]
                }}"#
            ),
            pairs(&[
                ("", "./a.d.ts"),
                ("", "./a.mjs"),
                ("text/*", "./dist/text/*.js"),
                ("text/*", "./src/text/*.ts"),
            ])
        );
        let imports = r##"{"imports": {"#lib/*": {"default": "./src/*.ts"}, "#color": "ansi"}}"##;
        assert_eq!(
            read_imports(&serde_json::from_str(imports).unwrap()),
            pairs(&[("#lib/*", "./src/*.ts")])
        );
    }

    #[test]
    fn a_manifest_gives_a_package_it_uses_a_name() {
        let name = |name: &str| Meaning::Name(name.to_string());
        let folder = |folder: &str| Meaning::Folder(folder.to_string());
        for (value, want) in [
            ("^1.2.0", Meaning::Library),
            ("*", Meaning::Library),
            ("git+https://host/shop/db.git", Meaning::Library),
            ("workspace:*", Meaning::Itself),
            ("workspace:^1.0.0", Meaning::Itself),
            ("workspace:@shop/db@*", name("@shop/db")),
            ("workspace:../db", folder("packages/db")),
            ("npm:@shop/db@1.0.0", name("@shop/db")),
            ("npm:@shop/db", name("@shop/db")),
            ("file:../db", folder("packages/db")),
            ("link:./db", folder("packages/web/db")),
            ("../db", folder("packages/db")),
            ("file:../../../db", Meaning::Library),
        ] {
            assert_eq!(Meaning::of(value, "packages/web"), want, "{value}");
        }
    }

    /// A manifest with a name that stands for four modules, and what `link` does for `users`
    /// modules that each write the name `mentions` times when it may make `limit` comparisons.
    fn link_users(users: usize, mentions: usize, limit: usize) -> Result<Vec<usize>, TooManyNames> {
        let tree = tempfile::tempdir().unwrap();
        let files = ["a", "b", "c", "d"].map(|name| format!("lib/{name}.js"));
        let exports = files
            .each_ref()
            .map(|file| format!("\"./{file}\""))
            .join(", ");
        let manifest = format!(r#"{{"name": "p", "exports": {{"./x": [{exports}]}}}}"#);
        std::fs::write(tree.path().join("package.json"), manifest).unwrap();
        let config = hunterkai_core::config::ScanConfig::default();
        let universe = hunterkai_universe::enumerate(tree.path(), &config).unwrap();
        let module = |path: &str, imports: usize| Module {
            path: path.to_string(),
            lang: Some(hunterkai_core::Lang::JavaScript),
            imports: vec![
                hunterkai_ir::Import {
                    local: "x".into(),
                    module: "p/x".into(),
                    member: None,
                    kind: hunterkai_ir::ImportKind::Require,
                    func: 0,
                    span: Default::default(),
                };
                imports
            ],
            ..Module::default()
        };
        let mut modules: Vec<Module> = files.iter().map(|file| module(file, 0)).collect();
        modules.extend((0..users).map(|user| module(&format!("user{user}.js"), mentions)));
        let modules: Vec<Option<ModuleUse<'_>>> =
            modules.iter().map(|module| Some((module, false))).collect();
        let mut edges = vec![Vec::new(); modules.len()];
        link_within(&universe, &modules, &[], &mut edges, Budget(limit))?;
        Ok(edges.iter().skip(files.len()).map(Vec::len).collect())
    }

    #[test]
    fn a_name_that_stands_for_many_modules_counts_once_in_a_module() {
        // Four entries and the name itself to compare, and for each user the package and four
        // modules.
        assert_eq!(link_users(1, 1000, 10), Ok(vec![4]));
        assert_eq!(link_users(3, 1000, 20), Ok(vec![4, 4, 4]));
        assert_eq!(link_users(3, 1000, 19), Err(TooManyNames));
    }

    #[test]
    fn a_name_keeps_only_what_leads_to_a_package_of_the_project() {
        let tree = tempfile::tempdir().unwrap();
        let write = |folder: &str, manifest: &str| {
            std::fs::create_dir_all(tree.path().join(folder)).unwrap();
            std::fs::write(tree.path().join(folder).join("package.json"), manifest).unwrap();
        };
        write("db", r#"{"name": "@shop/db"}"#);
        for number in 0..50 {
            let manifest = format!(
                r#"{{"name": "p{number}", "dependencies": {{"x": "npm:library-{number}", "store": "npm:library-{number}"}}}}"#
            );
            write(&format!("packages/p{number}"), &manifest);
        }
        write(
            "web",
            r#"{"dependencies": {"store": "workspace:@shop/db@*"}}"#,
        );
        let config = hunterkai_core::config::ScanConfig::default();
        let universe = hunterkai_universe::enumerate(tree.path(), &config).unwrap();
        let packages = Packages::read(&universe).unwrap();
        // Every mention of the name in the code goes through these.
        let count = |name: &str| packages.used.get(name).map(|used| used.meanings.len());
        assert_eq!((count("x"), count("store")), (Some(0), Some(1)));
        assert!(!packages.has("x") && packages.has("store"));
        assert!(packages.is_library("x/1") && packages.is_library("store/1"));
        let folders: Vec<&str> = packages
            .called("store")
            .map(|p| p.folder.as_str())
            .collect();
        assert_eq!(folders, ["db"]);
    }

    #[test]
    fn a_file_of_a_package_stays_below_the_root() {
        assert_eq!(join("a/b", "./c/../d.ts").as_deref(), Some("a/b/d.ts"));
        assert_eq!(join("", "index").as_deref(), Some("index"));
        assert_eq!(join("a", "../../c"), None);
        assert_eq!(stem("a/b.d.ts"), "a/b");
        assert_eq!(stem("a/b.helper"), "a/b.helper");
        assert_eq!(file_names("a/b.js").collect::<Vec<_>>(), ["b"]);
        assert_eq!(file_names("a/index.ts").collect::<Vec<_>>(), ["index", "a"]);
    }
}
