//! Modules a module names in a string, next to the ones it imports.
//!
//! A module can be loaded by a name written in the code rather than by an import statement:
//! `importlib.import_module("pkg.handlers")`, `__import__("pkg.handlers")`,
//! `import("./handlers.js")`, a dotted path in a settings module that a framework loads, a file
//! path handed to a loader. Such a module runs when the module that names it does, though the
//! binder resolves no import to it. The engine's test scope (`docs/engine-design.md`, section 1)
//! treats a module production code names this way like one it imports, so a module on a test
//! path that the application loads by name stays production code.
//!
//! A string names a module of the scan when it is written whole in the module as one string
//! constant and is
//!
//! * in a Python module, a dotted name the binder resolves as an import of that module would
//!   be resolved, or a name inside such a module (`pkg.handlers.Shell` names `pkg.handlers`),
//!   with the packages that hold it (`pkg/__init__.py`), which loading it runs first;
//! * in a JavaScript or TypeScript module, a relative specifier (`./x`, `../x`) the binder
//!   resolves as an import of that module would be resolved;
//! * in either, the path of a module's file, relative to the scan's root or to the directory of
//!   the module that names it (`tests/handlers.py`, `./handlers/shell.js`), or the name of a file
//!   there (`testing_config.py`).
//!
//! No library is special-cased: any string of these shapes counts, whatever reads it, so a name
//! that only resembles a module keeps that module linked, never the other way round. A name
//! the lowering folds from constants (`".".join(["pkg", "handlers"])`) is one string constant
//! too.
//!
//! # Loads by a name the code builds
//!
//! A call that a `module_loaders` spec row names (`importlib.import_module(name)`,
//! `require(path)`), and a JavaScript `import()` expression, loads the module its argument
//! names. The callee is found by the API paths its name has before binding: an imported or
//! built-in name, a field of one, the result of calling one, or a module-level name bound to
//! one of these. When the name the argument holds starts with text the code fixes and goes on
//! with a value it does not (`"pkg.plugins." + name`, `` `./plugins/${name}.js` ``), the load
//! can run any module of the scan whose name or path starts with that text, so it links them
//! all ([`ModuleLinks::prefixed`]):
//!
//! * the fixed text is the argument's constant parts up to the first part the code does not
//!   fix: a string literal, the text of a template literal before its first substitution, the
//!   left literals of `+`, and string constants read through a module-level name or an
//!   enclosing variable bound to one. A name that a function of the module assigns too
//!   (`global PREFIX`, `nonlocal prefix`) may hold other text by then: it ends the fixed text,
//!   and a load whose name starts with it links what its constant covers and is counted too. A
//!   merge of values (a branch, `a or b`) gives each of its inputs;
//! * in a Python module, a prefix written like a dotted name (`pkg.plugins.`, `pkg.plug`, or
//!   `.plugins.` relative to a package) covers each module whose name, or a dotted suffix of
//!   whose name (as imports are resolved), starts with it, with the packages that hold it. A
//!   relative name starts from the package the call names, where the loader takes one
//!   (`import_module(".plugins." + name, package="pkg")`): a string constant, the module's own
//!   `__package__`, or `__name__` in a package's `__init__.py`. For any other loader it starts
//!   from the module's package;
//! * a prefix of a file path or a relative specifier (`./plugins/`, `../lib/plugin-`) covers
//!   each module whose path starts with it, read against the module's directory and, unless it
//!   is relative, against the scan root. A last segment of `.` or `..` may still become a step
//!   up (`.` followed by `./x`), so it covers the parent directory whole;
//! * in a JavaScript or TypeScript module, a prefix that is no relative or absolute path is also
//!   read through the project's path aliases ([`FlowOptions::path_aliases`]) that apply to the
//!   module: for each alias whose pattern a specifier with this start may match, it covers each
//!   module whose path starts with a target of the alias, up to where the unknown text goes
//!   (`@/plugins/` covers `src/plugins/` when `@/*` maps to `src/*`);
//! * fixed text longer than [`MAX_NAME_BYTES`] is cut there, which only covers more.
//!
//! A prefix of none of these shapes names a library, not a module of the scan. A name that is
//! fixed whole links like a string constant and, in a JavaScript or TypeScript module, like an
//! import of that specifier, through the project's path aliases too. A load whose name starts
//! with a value the code does not fix (read from configuration or the environment, or a
//! parameter) can run any module; the code does not say which, so such a load is counted
//! ([`ModuleLinks::computed_loads`]) and the engine reports the count in its
//! `test-scope:computed-module-loads` ledger row. So is a load whose argument a spread may
//! hold, one whose fixed start is a dotted name of more than [`MAX_SEGMENTS`] segments or holds
//! a control character, one by a relative name whose package the code does not fix, one by a
//! relative path that starts from the module the program was started with
//! (`require.main.require`), one whose
//! fixed start more aliases or targets may match than an import
//! tries, and one whose fixed start is that of the source-root convention (`@/x`, `~/x`) when no
//! alias says which directory it stands for.
//!
//! The prefixes are kept as groups, each listing the modules it covers once
//! ([`PrefixGroup`]): a group covers the groups whose prefixes start with its own, so the links
//! grow with the modules and the prefixes, never with their product.

use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use hunterkai_core::LangFamily;
use hunterkai_ir::{
    BindingTarget, Call, Const, Function, Module, SpreadKind, StoreTarget, StrPart, Text, ValueId,
    ValueKind,
};
use hunterkai_specs::{ModuleLoaderRule, SpecSet};

use crate::bounds::{Bound, HitLog};
use crate::imports::resolve_imports;
use crate::options::FlowOptions;
use crate::paths::PathId;
use crate::program::Program;
use crate::resolve::{Env, JS_SOURCE_EXTS, MAX_ALIAS_TARGETS, MAX_ALIAS_TRIES, Tables};
use crate::result::CappedStage;

/// Longest string read as a module name or a path, in bytes.
const MAX_NAME_BYTES: usize = 512;

/// The longest name a file or a directory can have on common file systems, in bytes.
const FILE_NAME_BYTES: usize = 255;

/// Most dotted segments of a name read as a module name.
const MAX_SEGMENTS: usize = 32;

/// Most fields between a name and the callee of a load (`importlib.util.spec_from_file_location`
/// has two): no loader of a spec pack has more.
const MAX_FIELDS: usize = hunterkai_specs::MAX_LOADER_PATH_DOTS;

/// How the modules of a scan refer to each other, as lists per module (by index into the
/// caller's modules) of module indices, sorted, without duplicates and without the module
/// itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModuleLinks {
    /// The modules each module imports or re-exports from ([`crate::module_imports`]).
    pub imports: Vec<Vec<usize>>,
    /// The names of the imports and re-exports of each module, and in JavaScript of its loads by
    /// a name the code fixes whole, that lead to no module of the scan: libraries, and what only
    /// the settings of a build explain. Sorted, without duplicates.
    pub unresolved: Vec<Vec<Text>>,
    /// The modules each module names in a string, or loads by a name it fixes whole (see the
    /// module docs).
    pub named: Vec<Vec<usize>>,
    /// Those of [`ModuleLinks::named`] that each module only lists: every string that names them
    /// is an entry of a collection (`("pkg/testing.py", "setup.py")`,
    /// `{"testing": "pkg.testing"}`), and the module neither imports them nor loads them by a
    /// name. Such a list may be read by a loader, or by a script that packs files.
    pub listed: Vec<Vec<usize>>,
    /// The prefix groups each module loads from by a name that starts with fixed text (indices
    /// into [`ModuleLinks::prefix_groups`]), sorted.
    pub prefixed: Vec<Vec<usize>>,
    /// Every fixed prefix a load of the scan starts with, with the modules it covers.
    pub prefix_groups: Vec<PrefixGroup>,
    /// Per module, the loads whose module the code does not say: the name starts with a value
    /// it does not fix, mostly (see the module docs for the others).
    pub computed_loads: Vec<u64>,
    /// The bounds of naming modules in strings that were reached
    /// ([`Bound::NamedModuleBytes`], [`Bound::NamedModuleSegments`],
    /// [`Bound::NamedEqualModules`], [`Bound::NamedAliasTries`],
    /// [`Bound::NamedAliasTargets`]), as ledger rows, sorted. The bounds the resolution of
    /// imports and callees reaches are left out: the analysis reports them for the same ones.
    /// It resolves no plain string, so what a string's resolution reaches is reported here.
    pub capped: Vec<CappedStage>,
}

/// The modules of the scan one fixed prefix of a load covers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrefixGroup {
    /// The modules whose name or path starts with the prefix and with no longer prefix of
    /// another group, with the packages that loading them runs (indices into the caller's
    /// modules), sorted.
    pub modules: Vec<usize>,
    /// The groups whose prefixes start with this one (indices into
    /// [`ModuleLinks::prefix_groups`]), sorted: they cover modules this prefix covers too.
    pub groups: Vec<usize>,
}

impl ModuleLinks {
    /// The modules each module imports, or names in a string that is no entry of a collection
    /// ([`ModuleLinks::listed`]), sorted, without duplicates.
    pub fn named_outright(&self) -> Vec<Vec<usize>> {
        let n = self.imports.len().max(self.named.len());
        let of = |lists: &[Vec<usize>], i: usize| lists.get(i).cloned().unwrap_or_default();
        (0..n)
            .map(|i| {
                let listed = of(&self.listed, i);
                let mut own = of(&self.named, i);
                own.retain(|target| listed.binary_search(target).is_err());
                own.extend(of(&self.imports, i));
                own.sort_unstable();
                own.dedup();
                own
            })
            .collect()
    }

    /// The modules that run when each module does, as a graph: entry `i` for each of the `n`
    /// modules lists the modules it imports or names and, as `n + g`, the prefix groups `g` it
    /// loads from; entry `n + g` lists the modules group `g` covers and, as `n + h`, its nested
    /// groups. The modules reached from a module along the graph are the modules that run when
    /// it does.
    pub fn loads(&self) -> Vec<Vec<usize>> {
        let n = self
            .imports
            .len()
            .max(self.named.len())
            .max(self.prefixed.len());
        let mut out: Vec<Vec<usize>> = (0..n)
            .map(|i| {
                let mut targets: Vec<usize> = self
                    .imports
                    .get(i)
                    .into_iter()
                    .chain(self.named.get(i))
                    .flatten()
                    .copied()
                    .chain(self.prefixed.get(i).into_iter().flatten().map(|&g| n + g))
                    .collect();
                targets.sort_unstable();
                targets.dedup();
                targets
            })
            .collect();
        out.extend(self.prefix_groups.iter().map(|g| {
            let mut members: Vec<usize> = g
                .modules
                .iter()
                .copied()
                .chain(g.groups.iter().map(|&h| n + h))
                .collect();
            members.sort_unstable();
            members.dedup();
            members
        }));
        out
    }
}

/// The imports of each module of `modules` ([`crate::module_imports`]), the modules it names in
/// a string and the modules it loads by a name it builds (see the module docs), resolved over
/// one program.
pub fn module_links(modules: &[Module], specs: &SpecSet, opts: &FlowOptions) -> ModuleLinks {
    let prog = Program::with_bounds(modules, &opts.bounds);
    let hits = HitLog::default();
    let env = Env {
        prog: &prog,
        specs,
        opts,
        hits: &hits,
    };
    let mut t = Tables::new(&env);
    let imports = resolve_imports(&env, &mut t);
    let loads = program_loads(&env, &mut t);
    // The analysis resolves the same imports and callees, and reports the bounds that
    // reached. The bounds of the names themselves are reported here.
    let mut reached = hits.take();
    reached.retain(|b| b.stage() == Bound::NamedModuleBytes.stage());
    let mut missing = imports.unresolved;
    let (named, mut listed) = program_named(&env, &mut t, &loads.whole, &mut missing);
    for (own, imported) in listed.iter_mut().zip(&imports.targets) {
        own.retain(|target| !imported.contains(target));
    }
    reached.merge(hits.take());
    let capped = reached
        .finish()
        .into_iter()
        .map(|(b, hits)| {
            // The analysis writes the imports' rows of these names, so a string has its own.
            let b = match b {
                Bound::EqualModules => Bound::NamedEqualModules,
                Bound::AliasTries => Bound::NamedAliasTries,
                Bound::AliasTargets => Bound::NamedAliasTargets,
                b => b,
            };
            CappedStage {
                stage: b.row_stage(),
                bound: b.name().to_string(),
                hits,
            }
        })
        .collect::<Vec<_>>();
    let members = group_members(&env, &mut t, &loads.groups);
    let caller = caller_indices(&prog, modules);
    let n = modules.len();
    let mut prefixed: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut computed_loads: Vec<u64> = vec![0; n];
    let mut unresolved: Vec<Vec<Text>> = vec![Vec::new(); n];
    for (mi, mut names) in missing.into_iter().enumerate() {
        let from = caller.get(mi).copied().flatten();
        if let Some(slot) = from.and_then(|from| unresolved.get_mut(from)) {
            names.sort_unstable();
            names.dedup();
            *slot = names;
        }
    }
    for (mi, (groups, computed)) in loads.prefixed.into_iter().zip(loads.computed).enumerate() {
        let Some(from) = caller.get(mi).copied().flatten() else {
            continue;
        };
        if let Some(slot) = prefixed.get_mut(from) {
            *slot = groups.into_iter().map(|g| g as usize).collect();
        }
        if let Some(slot) = computed_loads.get_mut(from) {
            *slot = computed;
        }
    }
    let prefix_groups = members
        .into_iter()
        .map(|group| {
            let mut modules: Vec<usize> = group
                .covered
                .into_iter()
                .filter_map(|m| caller.get(m as usize).copied().flatten())
                .collect();
            modules.sort_unstable();
            modules.dedup();
            let groups: Vec<usize> = group.nested.into_iter().map(|g| g as usize).collect();
            PrefixGroup { modules, groups }
        })
        .collect();
    ModuleLinks {
        imports: in_caller_order(&caller, n, imports.targets),
        unresolved,
        named: in_caller_order(&caller, n, named),
        listed: in_caller_order(&caller, n, listed),
        prefixed,
        prefix_groups,
        computed_loads,
        capped,
    }
}

/// For each module of the program (by program index), its index in the caller's `modules`.
pub(crate) fn caller_indices(prog: &Program<'_>, modules: &[Module]) -> Vec<Option<usize>> {
    let caller_index: FxHashMap<*const Module, usize> = modules
        .iter()
        .enumerate()
        .map(|(i, m)| (std::ptr::from_ref(m), i))
        .collect();
    prog.mods
        .iter()
        .map(|md| caller_index.get(&std::ptr::from_ref(*md)).copied())
        .collect()
}

/// Lists by program module index, as `n` lists by index into the caller's modules.
fn in_caller_order(caller: &[Option<usize>], n: usize, lists: Vec<Vec<u32>>) -> Vec<Vec<usize>> {
    let index_of = |m: u32| -> Option<usize> { caller.get(m as usize).copied().flatten() };
    let mut out: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (mi, targets) in lists.into_iter().enumerate() {
        let Some(from) = index_of(mi as u32) else {
            continue;
        };
        let mut found: Vec<usize> = targets.into_iter().filter_map(index_of).collect();
        found.sort_unstable();
        found.dedup();
        if let Some(slot) = out.get_mut(from) {
            *slot = found;
        }
    }
    out
}

/// For each module of the program (by program index), the modules of the program it names in a
/// string, or in a name one of its loads fixes whole (`whole`, by program index), and those of
/// them that it names in entries of collections alone, both sorted, without duplicates and
/// without itself. The names of the loads that lead to none are added to `unresolved`, by
/// program index.
fn program_named(
    env: &Env<'_, '_>,
    t: &mut Tables,
    whole: &[Vec<String>],
    unresolved: &mut [Vec<Text>],
) -> (Vec<Vec<u32>>, Vec<Vec<u32>>) {
    let prog = env.prog;
    let by_path: FxHashMap<&str, u32> = prog
        .mods
        .iter()
        .enumerate()
        .map(|(i, m)| (m.path.as_str(), i as u32))
        .collect();
    let extensions: FxHashSet<&str> = by_path.keys().filter_map(|p| extension(p)).collect();
    let mut out: Vec<Vec<u32>> = vec![Vec::new(); prog.mods.len()];
    let mut listed: Vec<Vec<u32>> = vec![Vec::new(); prog.mods.len()];
    for (mi, md) in prog.mods.iter().enumerate() {
        let m = mi as u32;
        let Some(fam) = prog.fam.get(mi).copied().flatten() else {
            continue;
        };
        let mut seen: FxHashSet<&str> = FxHashSet::default();
        let mut targets: Vec<u32> = Vec::new();
        // The modules that each string names, with whether every place where the string stands is
        // an entry of a collection.
        let mut naming: FxHashMap<&str, (Vec<u32>, bool)> = FxHashMap::default();
        let constants = md.functions.iter().enumerate().flat_map(|(k, f)| {
            let values = f.values.iter().enumerate();
            values.filter_map(move |(id, v)| match &v.kind {
                ValueKind::Const {
                    value: Const::Str(s),
                } => Some((Some((k, id)), s.as_str())),
                _ => None,
            })
        });
        let loaded = whole.get(mi).into_iter().flatten().map(String::as_str);
        if fam == LangFamily::Js {
            // A load resolves its specifier as an import of the module would.
            for s in loaded.clone() {
                let found = t.js_modules(env, s, m).unwrap_or_default();
                if found.is_empty()
                    && let Some(missing) = unresolved.get_mut(mi)
                {
                    missing.push(s.into());
                }
                targets.extend(found);
            }
        }
        let mut others: FxHashSet<u32> = targets.iter().copied().collect();
        // The entries of the collections of the function read last, by its place.
        let mut entries: Option<(usize, FxHashSet<ValueId>)> = None;
        for (place, s) in constants.chain(loaded.map(|s| (None, s))) {
            if s.len() > MAX_NAME_BYTES {
                if could_name_a_module(fam, &extensions, s) {
                    env.hits.note(Bound::NamedModuleBytes, m);
                }
                continue;
            }
            if s.is_empty() {
                continue;
            }
            let mut is_entry = || {
                let Some((k, id)) = place else {
                    return false;
                };
                if entries.as_ref().is_none_or(|(of, _)| *of != k) {
                    entries = md.functions.get(k).map(|f| (k, entries_of(f)));
                }
                let id = u32::try_from(id).ok();
                let of_function = entries.as_ref().map(|(_, entries)| entries);
                id.is_some_and(|id| of_function.is_some_and(|e| e.contains(&id)))
            };
            if !seen.insert(s) {
                if let Some((_, is_listed)) = naming.get_mut(s) {
                    *is_listed = *is_listed && is_entry();
                }
                continue;
            }
            let mut found: Vec<u32> = Vec::new();
            let is_file = s.contains('/') || extension(s).is_some_and(|e| extensions.contains(e));
            let files = is_file.then_some(&by_path);
            named_by(env, t, files, fam, m, s, &mut found);
            if !found.is_empty() {
                naming.insert(s, (found, is_entry()));
            }
        }
        let mut only_listed: Vec<u32> = Vec::new();
        for (found, is_listed) in naming.values() {
            targets.extend_from_slice(found);
            match is_listed {
                true => only_listed.extend_from_slice(found),
                false => others.extend(found),
            }
        }
        targets.retain(|&target| target != m);
        targets.sort_unstable();
        targets.dedup();
        only_listed.retain(|target| *target != m && !others.contains(target));
        only_listed.sort_unstable();
        only_listed.dedup();
        out[mi] = targets;
        listed[mi] = only_listed;
    }
    (out, listed)
}

/// The values of a function that are entries of collections.
fn entries_of(f: &Function) -> FxHashSet<ValueId> {
    let collections = f.values.iter().filter_map(|v| match &v.kind {
        ValueKind::Container { entries, .. } => Some(entries),
        _ => None,
    });
    collections.flatten().map(|entry| entry.value).collect()
}

/// Add to `out` the modules string `s`, written in module `m` of family `fam`, names. `files` are
/// the modules by their path, when the string can be the path or the name of a file.
fn named_by(
    env: &Env<'_, '_>,
    t: &mut Tables,
    files: Option<&FxHashMap<&str, u32>>,
    fam: LangFamily,
    m: u32,
    s: &str,
    out: &mut Vec<u32>,
) {
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return;
    }
    match fam {
        LangFamily::Python if is_dotted_name(s) => out.extend(python_named(env, t, m, s)),
        LangFamily::Python if dotted_segments(s).is_some_and(|n| n > MAX_SEGMENTS) => {
            env.hits.note(Bound::NamedModuleSegments, m);
        }
        LangFamily::Js if s.starts_with("./") || s.starts_with("../") => {
            out.extend(t.js_modules(env, s, m).unwrap_or_default());
        }
        _ => {}
    }
    if let Some(files) = files {
        let prog = env.prog;
        let dir = prog
            .mods
            .get(m as usize)
            .and_then(|md| md.path.rsplit_once('/'))
            .map_or("", |(d, _)| d);
        for path in [normalize("", s), normalize(dir, s)].into_iter().flatten() {
            if let Some(&target) = files.get(path.as_str()) {
                out.push(target);
            }
        }
    }
}

/// The modules a dotted name written in Python module `m` names: the longest prefix of it that
/// resolves as an import of `m` would, with the packages that hold those modules.
fn python_named(env: &Env<'_, '_>, t: &mut Tables, m: u32, s: &str) -> SmallVec<[u32; 4]> {
    let mut out: SmallVec<[u32; 4]> = SmallVec::new();
    let mut name = s;
    loop {
        let found = t.py_modules(env, name, m);
        if !found.is_empty() {
            for &target in &found {
                out.push(target);
                packages_of(env, t, target, &mut out);
            }
            return out;
        }
        match name.rsplit_once('.') {
            Some((head, _)) => name = head,
            None => return out,
        }
    }
}

/// Add to `out` the packages that loading Python module `target` runs first: `a` and `a.b`
/// for `a.b.c`.
fn packages_of(env: &Env<'_, '_>, t: &Tables, target: u32, out: &mut impl Extend<u32>) {
    let mut prefix = env.prog.module(target).module_name.as_str();
    while let Some((parent, _)) = prefix.rsplit_once('.') {
        out.extend(t.py_module_exact(parent).unwrap_or_default());
        prefix = parent;
    }
}

/// True for a dotted name of Python identifiers (`pkg.handlers.Shell`), of at most
/// [`MAX_SEGMENTS`] segments.
fn is_dotted_name(s: &str) -> bool {
    dotted_segments(s).is_some_and(|n| n <= MAX_SEGMENTS)
}

/// The number of segments of a dotted name of Python identifiers, whatever its length; `None`
/// for any other string.
fn dotted_segments(s: &str) -> Option<usize> {
    let mut segments = 0usize;
    for seg in s.split('.') {
        segments += 1;
        if !is_identifier(seg) {
            return None;
        }
    }
    Some(segments)
}

/// The extension of the last segment of a path (`py` for `pkg/handlers.py`), if it has one.
fn extension(path: &str) -> Option<&str> {
    let file = path.rsplit('/').next().unwrap_or(path);
    file.rsplit_once('.').map(|(_, ext)| ext)
}

/// True when a string longer than [`MAX_NAME_BYTES`], written in a module of family `fam`, has
/// the shape of what [`named_by`] resolves: in Python a dotted name, in JavaScript a relative
/// specifier, in either the path of a file with the extension of a module of the scan
/// (`extensions`). Any other long string (prose, markup, an address or embedded data, which
/// start with a scheme, a token) names no module whatever its length, so passing it over leaves
/// nothing out. Neither does a segment longer than a file name can be.
fn could_name_a_module(fam: LangFamily, extensions: &FxHashSet<&str>, s: &str) -> bool {
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let nameable = |mut segments: std::str::Split<'_, char>| {
        segments.all(|segment| segment.len() <= FILE_NAME_BYTES)
    };
    if fam == LangFamily::Python && dotted_segments(s).is_some() {
        return nameable(s.split('.'));
    }
    let relative = fam == LangFamily::Js && (s.starts_with("./") || s.starts_with("../"));
    let file = s.contains('/') && extension(s).is_some_and(|ext| extensions.contains(ext));
    (relative || file) && !has_scheme(s) && nameable(s.split('/'))
}

/// True when `s` starts with a scheme and its colon (`https:`, `data:`).
fn has_scheme(s: &str) -> bool {
    s.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    })
}

/// True for one Python identifier.
fn is_identifier(seg: &str) -> bool {
    let mut chars = seg.chars();
    chars
        .next()
        .is_some_and(|first| first == '_' || first.is_alphabetic())
        && chars.all(|c| c == '_' || c.is_alphanumeric())
}

/// `rel` joined to the directory `dir` (forward slashes), with `.` and `..` steps resolved and a
/// leading `/` dropped. `None` when it climbs above the root.
fn normalize(dir: &str, rel: &str) -> Option<String> {
    let mut out: Vec<&str> = Vec::new();
    for seg in dir.split('/').chain(rel.split('/')) {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop()?;
            }
            seg => out.push(seg),
        }
    }
    Some(out.join("/"))
}

/// Where a fixed prefix of a load is matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum PrefixSpace {
    /// The paths of the modules of the scan.
    Path,
    /// The dotted names of the Python modules of the scan and their dotted suffixes
    /// ([`Program::py_suffix`]).
    PythonName,
}

/// The loads of the program's modules (see the module docs), by program module index.
#[derive(Default)]
struct ProgramLoads {
    /// Per module: the names its loads fix whole.
    whole: Vec<Vec<String>>,
    /// Per module: the groups it loads from (indices into `groups`), sorted.
    prefixed: Vec<Vec<u32>>,
    /// Every fixed prefix of a load with where it is matched, sorted, without duplicates.
    groups: Vec<(PrefixSpace, String)>,
    /// Per module: the loads whose name starts with a value the code does not fix.
    computed: Vec<u64>,
}

/// What a load's argument says about the name it loads.
#[derive(Clone, Debug, PartialEq, Eq)]
enum LoadName {
    /// The whole name is fixed.
    Whole(String),
    /// The name starts with this fixed text and goes on with a value the code does not fix.
    Prefix(String),
    /// The name starts with a value the code does not fix.
    Computed,
}

/// The loads of every module of the program: what each one's name says, the prefix groups and
/// the loads counted as computed.
fn program_loads(env: &Env<'_, '_>, t: &mut Tables) -> ProgramLoads {
    let prog = env.prog;
    let n = prog.mods.len();
    let mut whole: Vec<Vec<String>> = vec![Vec::new(); n];
    let mut keys: Vec<Vec<(PrefixSpace, String)>> = vec![Vec::new(); n];
    let mut computed: Vec<u64> = vec![0; n];
    for (mi, md) in prog.mods.iter().enumerate() {
        let m = mi as u32;
        let Some(fam) = prog.fam.get(mi).copied().flatten() else {
            continue;
        };
        // Each load's argument with its function, `None` when a spread hides the argument, and the
        // call with its rule, `None` for an `import()` expression.
        type Site<'c> = Option<(&'c Call, &'c ModuleLoaderRule)>;
        let mut arguments: Vec<(&Function, Option<ValueId>, Site<'_>)> = Vec::new();
        if env.specs.has_module_loaders(fam) {
            for (fi, f) in md.functions.iter().enumerate() {
                let Some(g) = prog.gfn(m, fi as u32) else {
                    continue;
                };
                for call in &f.calls {
                    let Some(rule) = loader_rule(env, t, fam, m, g, f, call) else {
                        continue;
                    };
                    let keyword = rule.keyword.as_deref();
                    if let Some(argument) = argument_at(call, rule.arg, keyword) {
                        arguments.push((f, argument, Some((call, rule))));
                    }
                }
            }
        }
        for d in &md.dynamic_imports {
            if let Some(f) = md.function(d.func) {
                arguments.push((f, Some(d.specifier), None));
            }
        }
        if arguments.is_empty() {
            continue;
        }
        let reassigned = Reassigned::of(md);
        for (f, argument, site) in arguments {
            let Some(v) = argument else {
                computed[mi] += 1;
                continue;
            };
            let (package, package_settled) = match site {
                Some((call, rule)) => package_of(env, m, f, call, rule, &reassigned),
                None => (Package::Own, true),
            };
            let from_entry = site.is_some_and(|(_, rule)| rule.from_entry);
            let mut readable = true;
            for (name, settled) in load_names(env, m, f, v, &reassigned) {
                readable &= settled;
                if let LoadName::Whole(s) | LoadName::Prefix(s) = &name
                    && s.starts_with('.')
                {
                    // The code does not say which module the program starts with. That is often
                    // one at the root, so a fixed start is read from there too.
                    readable &= package_settled && !from_entry;
                    if from_entry && matches!(name, LoadName::Prefix(_)) {
                        keys[mi].extend(path_prefix("", s).map(|p| (PrefixSpace::Path, p)));
                    }
                }
                match name {
                    LoadName::Whole(s) => {
                        if fam == LangFamily::Python && s.starts_with('.') {
                            readable &= match package.absolute(md, &s) {
                                Some(PythonPrefix::Name(name)) => {
                                    // `.` on its own names the package itself.
                                    whole[mi].push(name.trim_end_matches('.').to_string());
                                    true
                                }
                                Some(PythonPrefix::NotAName) => true,
                                Some(PythonPrefix::TooLong) | None => false,
                            };
                        }
                        whole[mi].push(s);
                    }
                    LoadName::Prefix(p) => {
                        readable &= prefix_keys(env, md, fam, &p, &package, &mut keys[mi]);
                    }
                    LoadName::Computed => readable = false,
                }
            }
            if !readable {
                computed[mi] += 1;
            }
        }
    }
    let mut groups: Vec<(PrefixSpace, String)> = keys.iter().flatten().cloned().collect();
    groups.sort_unstable();
    groups.dedup();
    let prefixed = keys
        .iter()
        .map(|of_module| {
            let mut ids: Vec<u32> = of_module
                .iter()
                .filter_map(|k| groups.binary_search(k).ok())
                .map(|i| i as u32)
                .collect();
            ids.sort_unstable();
            ids.dedup();
            ids
        })
        .collect();
    ProgramLoads {
        whole,
        prefixed,
        groups,
        computed,
    }
}

/// The module-loader rule of `call`, a call of function `f` (global id `g`) of module `m`, found
/// by the API paths of its callee as written (see the module docs).
fn loader_rule<'p>(
    env: &Env<'p, '_>,
    t: &mut Tables,
    fam: LangFamily,
    m: u32,
    g: u32,
    f: &Function,
    call: &Call,
) -> Option<&'p ModuleLoaderRule> {
    let paths = callee_paths(env, t, m, g, f, call.callee);
    paths
        .into_iter()
        .find_map(|p| env.specs.module_loader(fam, t.paths.get(p)))
}

/// The API paths of the callee `callee` of a call in function `f` (global id `g`) of module `m`,
/// before binding: a name (imported, built-in, or bound at module level to a call or a name),
/// a field of one, or the result of calling one.
fn callee_paths(
    env: &Env<'_, '_>,
    t: &mut Tables,
    m: u32,
    g: u32,
    f: &Function,
    callee: ValueId,
) -> SmallVec<[PathId; 4]> {
    match f.values.get(callee as usize).map(|v| &v.kind) {
        Some(ValueKind::Call { call }) => {
            let mut out: SmallVec<[PathId; 4]> = SmallVec::new();
            if let Some(inner) = f.calls.get(*call as usize) {
                for p in reference_paths(env, t, g, f, inner.callee) {
                    out.extend(t.paths.call(p));
                }
            }
            out
        }
        Some(ValueKind::Global { name }) => {
            let out = name_paths(env, t, g, callee);
            if out.is_empty() {
                bound_paths(env, t, m, name)
            } else {
                out
            }
        }
        Some(_) => reference_paths(env, t, g, f, callee),
        None => SmallVec::new(),
    }
}

/// The API paths of a name read (`Global`, `Import`, `Capture`) as the binder resolves it, or of
/// a field of one (`importlib.import_module`, `importlib.util.spec_from_file_location`), at most
/// [`MAX_FIELDS`] deep.
fn reference_paths(
    env: &Env<'_, '_>,
    t: &mut Tables,
    g: u32,
    f: &Function,
    v: ValueId,
) -> SmallVec<[PathId; 4]> {
    let mut fields: SmallVec<[&str; MAX_FIELDS]> = SmallVec::new();
    let mut base = v;
    while let Some(ValueKind::Field { base: b, name }) =
        f.values.get(base as usize).map(|x| &x.kind)
    {
        if fields.len() == MAX_FIELDS {
            return SmallVec::new();
        }
        fields.push(name);
        base = *b;
    }
    let mut out = name_paths(env, t, g, base);
    for name in fields.iter().rev() {
        out = out
            .into_iter()
            .filter_map(|p| t.paths.append(p, name))
            .collect();
    }
    out
}

/// The API paths the binder gives value `v` of function `g` when it is a name read (`Global`,
/// `Import`, `Capture`), without what flows into it.
fn name_paths(env: &Env<'_, '_>, t: &mut Tables, g: u32, v: ValueId) -> SmallVec<[PathId; 4]> {
    let Some(node) = env.prog.node(g, v) else {
        return SmallVec::new();
    };
    t.resolve_value(env, node)
        .map(|r| r.facts.paths.iter().copied().collect())
        .unwrap_or_default()
}

/// The API paths of a module-level name of module `m` bound to a name, a field of one, or the
/// result of calling one (`load = importlib.import_module`, `const load = createRequire(url)`).
fn bound_paths(env: &Env<'_, '_>, t: &mut Tables, m: u32, name: &str) -> SmallVec<[PathId; 4]> {
    let prog = env.prog;
    let mut out: SmallVec<[PathId; 4]> = SmallVec::new();
    let md = prog.module(m);
    let (Some(body), Some(bg)) = (md.body(), prog.gfn(m, 0)) else {
        return out;
    };
    let Some(bound) = prog
        .bindings_by_name
        .get(m as usize)
        .and_then(|b| b.get(name))
    else {
        return out;
    };
    for &i in bound {
        let Some(BindingTarget::Value { value }) = md.bindings.get(i as usize).map(|b| &b.target)
        else {
            continue;
        };
        match body.values.get(*value as usize).map(|v| &v.kind) {
            Some(ValueKind::Call { call }) => {
                if let Some(inner) = body.calls.get(*call as usize) {
                    for p in reference_paths(env, t, bg, body, inner.callee) {
                        out.extend(t.paths.call(p));
                    }
                }
            }
            Some(
                ValueKind::Global { .. }
                | ValueKind::Import { .. }
                | ValueKind::Capture { .. }
                | ValueKind::Field { .. },
            ) => out.extend(reference_paths(env, t, bg, body, *value)),
            _ => {}
        }
    }
    out
}

/// The argument of `call` at `arg`, or passed by `keyword`: `Some(Some(value))`, `Some(None)`
/// when a spread argument may hold it, `None` when the call has no such argument.
fn argument_at(call: &Call, arg: u32, keyword: Option<&str>) -> Option<Option<ValueId>> {
    let mut position = 0u32;
    let mut keyword_spread = false;
    for a in &call.args {
        match (&a.keyword, a.spread) {
            (None, None) => {
                if position == arg {
                    return Some(Some(a.value));
                }
                position += 1;
            }
            (Some(k), None) => {
                if keyword == Some(k.as_str()) {
                    return Some(Some(a.value));
                }
            }
            // The positions from here on are not known.
            (_, Some(SpreadKind::Positional)) => return Some(None),
            (_, Some(SpreadKind::Keyword)) => keyword_spread = true,
        }
    }
    (keyword_spread && keyword.is_some()).then_some(None)
}

/// The package a relative name of a load starts from.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Package {
    /// The package of the module that holds the load.
    Own,
    /// The package the call names.
    Named(String),
    /// The loader needs a package, and the code does not fix the one the call names.
    Unknown,
}

impl Package {
    /// The absolute dotted text that `p`, the start of a name loaded in Python module `md`,
    /// stands for ([`python_prefix`]); `None` when `p` is relative to a package the code does
    /// not fix.
    fn absolute(&self, md: &Module, p: &str) -> Option<PythonPrefix> {
        match self {
            Package::Own => Some(python_prefix(own_package(md), p)),
            Package::Named(name) => Some(python_prefix(name, p)),
            Package::Unknown if p.starts_with('.') => None,
            Package::Unknown => Some(python_prefix("", p)),
        }
    }
}

/// The package the relative names of `call`, a load in function `f` of module `m` by `rule`,
/// start from. False with one that is read from one of the `reassigned` names, which may hold
/// another package by then.
fn package_of(
    env: &Env<'_, '_>,
    m: u32,
    f: &Function,
    call: &Call,
    rule: &ModuleLoaderRule,
    reassigned: &Reassigned<'_>,
) -> (Package, bool) {
    let Some(package) = &rule.package else {
        return (Package::Own, true);
    };
    let Some(Some(v)) = argument_at(call, package.arg, package.keyword.as_deref()) else {
        return (Package::Unknown, true);
    };
    let settled = !reassigned.holds(env.prog.module(m), f, v);
    if let Some(name) = string_constant(env, m, f, v) {
        let readable = name.len() <= MAX_NAME_BYTES
            && name.split('.').count() <= MAX_SEGMENTS
            && !name.chars().any(char::is_control);
        return if readable {
            (Package::Named(name.to_string()), settled)
        } else {
            (Package::Unknown, true)
        };
    }
    let Some(ValueKind::Global { name }) = f.values.get(v as usize).map(|x| &x.kind) else {
        return (Package::Unknown, true);
    };
    let rebound = env
        .prog
        .bindings_by_name
        .get(m as usize)
        .is_some_and(|b| b.contains_key(name.as_str()));
    let package = match name.as_str() {
        "__package__" if !rebound => Package::Own,
        "__name__" if !rebound && is_package(env.prog.module(m)) => Package::Own,
        _ => Package::Unknown,
    };
    (package, settled)
}

/// True for the module of a Python package itself, its `__init__.py`.
fn is_package(md: &Module) -> bool {
    md.path == "__init__.py" || md.path.ends_with("/__init__.py")
}

/// The dotted name of the package Python module `md` belongs to: its own name when it is a
/// package, `""` for a top-level module.
fn own_package(md: &Module) -> &str {
    let name = md.module_name.as_str();
    if is_package(md) {
        name
    } else {
        name.rsplit_once('.').map_or("", |(parent, _)| parent)
    }
}

/// The names of a module that its functions assign, besides the module's or the enclosing
/// function's own code: what such a name holds when it is read depends on the calls made before.
#[derive(Default)]
struct Reassigned<'a> {
    /// Module-level names a function assigns (`global PREFIX`).
    globals: FxHashSet<&'a str>,
    /// Variables of enclosing functions a nested function assigns (`nonlocal prefix`).
    captured: FxHashSet<&'a str>,
    /// The values the module's own code binds to `globals`, which it reads without the name.
    values: FxHashSet<ValueId>,
}

impl<'a> Reassigned<'a> {
    fn of(md: &'a Module) -> Reassigned<'a> {
        let mut out = Reassigned::default();
        for (i, f) in md.functions.iter().enumerate() {
            for store in &f.stores {
                match &store.target {
                    StoreTarget::Global { name } if i > 0 => {
                        out.globals.insert(name.as_str());
                    }
                    StoreTarget::Capture { capture } => {
                        let captured = f.captures.get(*capture as usize);
                        out.captured.extend(captured.map(|c| c.name.as_str()));
                    }
                    _ => {}
                }
            }
        }
        for b in &md.bindings {
            if let BindingTarget::Value { value } = b.target
                && out.globals.contains(b.name.as_str())
            {
                out.values.insert(value);
            }
        }
        out
    }

    /// True when value `v` of function `f` of module `md` is what such a name holds.
    fn holds(&self, md: &Module, f: &Function, v: ValueId) -> bool {
        match f.values.get(v as usize).map(|x| &x.kind) {
            Some(ValueKind::Global { name }) => self.globals.contains(name.as_str()),
            Some(ValueKind::Capture { capture }) => f
                .captures
                .get(*capture as usize)
                .is_some_and(|c| self.captured.contains(c.name.as_str())),
            _ => self.values.contains(&v) && md.body().is_some_and(|b| std::ptr::eq(b, f)),
        }
    }
}

/// The names value `v` of function `f` of module `m`, a load's argument, may hold: one per input
/// of a merge (a branch, `a or b`), one otherwise. False with a name that starts with one of the
/// `reassigned` names, which may start another way by then.
fn load_names(
    env: &Env<'_, '_>,
    m: u32,
    f: &Function,
    v: ValueId,
    reassigned: &Reassigned<'_>,
) -> SmallVec<[(LoadName, bool); 2]> {
    match f.values.get(v as usize).map(|x| &x.kind) {
        Some(ValueKind::Phi { inputs } | ValueKind::Select { inputs }) => inputs
            .iter()
            .map(|&input| load_name(env, m, f, input, reassigned))
            .collect(),
        _ => std::iter::once(load_name(env, m, f, v, reassigned)).collect(),
    }
}

/// The name value `v` of function `f` of module `m` holds, as far as the code fixes it
/// ([`load_names`]).
fn load_name(
    env: &Env<'_, '_>,
    m: u32,
    f: &Function,
    v: ValueId,
    reassigned: &Reassigned<'_>,
) -> (LoadName, bool) {
    let md = env.prog.module(m);
    if let Some(s) = string_constant(env, m, f, v) {
        let name = if s.len() > MAX_NAME_BYTES {
            LoadName::Prefix(cut(s).to_string())
        } else {
            LoadName::Whole(s.to_string())
        };
        return (name, !reassigned.holds(md, f, v));
    }
    let Some(ValueKind::Concat { parts }) = f.values.get(v as usize).map(|x| &x.kind) else {
        return (LoadName::Computed, true);
    };
    let mut text = String::new();
    let mut settled = true;
    for part in parts {
        let piece = match part {
            StrPart::Lit { text } => Some(text.as_str()),
            StrPart::Val { value } if reassigned.holds(md, f, *value) => {
                if text.is_empty() {
                    settled = false;
                    string_constant(env, m, f, *value)
                } else {
                    None
                }
            }
            StrPart::Val { value } => string_constant(env, m, f, *value),
        };
        let Some(piece) = piece else {
            let name = if text.is_empty() {
                LoadName::Computed
            } else {
                LoadName::Prefix(text)
            };
            return (name, settled);
        };
        if text.len() + piece.len() > MAX_NAME_BYTES {
            let room = MAX_NAME_BYTES - text.len();
            text.push_str(cut_at(piece, room));
            // An address or embedded data names no module of the scan, whatever its length.
            if !has_scheme(&text) {
                env.hits.note(Bound::NamedModuleBytes, m);
            }
            return (LoadName::Prefix(text), settled);
        }
        text.push_str(piece);
    }
    (LoadName::Whole(text), settled)
}

/// The string constant value `v` of function `f` of module `m` holds: a constant, or a name
/// bound at module level, or a variable of an enclosing function, bound to one.
fn string_constant<'a>(env: &Env<'_, 'a>, m: u32, f: &'a Function, v: ValueId) -> Option<&'a str> {
    let prog = env.prog;
    match &f.values.get(v as usize)?.kind {
        ValueKind::Const {
            value: Const::Str(s),
        } => Some(s),
        ValueKind::Global { name } => {
            let md = prog.module(m);
            let body = md.body()?;
            let bound = prog.bindings_by_name.get(m as usize)?.get(name.as_str())?;
            let mut found: Option<&'a str> = None;
            for &i in bound {
                let BindingTarget::Value { value } = md.bindings.get(i as usize)?.target else {
                    return None;
                };
                let s = const_str(body, value)?;
                if found.is_some_and(|other| other != s) {
                    return None;
                }
                found = Some(s);
            }
            found
        }
        ValueKind::Capture { capture } => {
            let (of, ov) = f.captures.get(*capture as usize)?.outer?;
            const_str(prog.module(m).function(of)?, ov)
        }
        _ => None,
    }
}

/// The text of value `v` of function `f` when it is a string constant.
fn const_str(f: &Function, v: ValueId) -> Option<&str> {
    match &f.values.get(v as usize)?.kind {
        ValueKind::Const {
            value: Const::Str(s),
        } => Some(s),
        _ => None,
    }
}

/// `s` cut to [`MAX_NAME_BYTES`] bytes.
fn cut(s: &str) -> &str {
    cut_at(s, MAX_NAME_BYTES)
}

/// `s` cut to at most `max` bytes, on a character boundary.
fn cut_at(s: &str, max: usize) -> &str {
    let mut end = max.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or_default()
}

/// Add to `out` where the fixed prefix `p` of a load in module `md` of family `fam` is matched
/// (see the module docs); a relative Python name starts from `package`. False when the prefix
/// does not say every module it may name: it holds a control character, a dotted name of more
/// than [`MAX_SEGMENTS`] segments, a start more aliases may match than are tried, or a
/// source-root convention no alias explains, or it is relative to a package the code does not
/// fix.
fn prefix_keys(
    env: &Env<'_, '_>,
    md: &Module,
    fam: LangFamily,
    p: &str,
    package: &Package,
    out: &mut Vec<(PrefixSpace, String)>,
) -> bool {
    if p.chars().any(char::is_control) {
        return false;
    }
    let dir = md.path.rsplit_once('/').map_or("", |(d, _)| d);
    if fam == LangFamily::Python {
        match package.absolute(md, p) {
            Some(PythonPrefix::Name(name)) => out.push((PrefixSpace::PythonName, name)),
            Some(PythonPrefix::NotAName) => {}
            Some(PythonPrefix::TooLong) | None => return false,
        }
    }
    let relative = p == "." || p == ".." || p.starts_with("./") || p.starts_with("../");
    if fam == LangFamily::Js && relative {
        out.extend(path_prefix(dir, p).map(|r| (PrefixSpace::Path, r)));
    } else if fam == LangFamily::Js && p.starts_with('/') {
        out.extend(path_prefix("", p).map(|r| (PrefixSpace::Path, r)));
    } else {
        if p.contains('/') {
            for r in [path_prefix("", p), path_prefix(dir, p)]
                .into_iter()
                .flatten()
            {
                out.push((PrefixSpace::Path, r));
            }
        }
        if fam == LangFamily::Js {
            return alias_keys(env, md, p, out);
        }
    }
    true
}

/// Add to `out` the path prefixes the project's path aliases give the fixed start `p` of a
/// specifier in module `md` (see the module docs), the aliases in the order an import tries them.
/// False when more aliases or targets may match than an import tries, or when `p` starts the
/// way the source-root convention does (`@/x`, `~/x`) and no alias matches it.
fn alias_keys(
    env: &Env<'_, '_>,
    md: &Module,
    p: &str,
    out: &mut Vec<(PrefixSpace, String)>,
) -> bool {
    let aliases = &env.opts.path_aliases;
    let mut matching: Vec<(usize, usize, usize, &str)> = aliases
        .iter()
        .enumerate()
        .filter(|(_, a)| a.applies_to(&md.path))
        .filter_map(|(i, a)| {
            let start = capture_start(&a.pattern, p)?;
            Some((a.scope.len(), a.specificity(), i, start))
        })
        .collect();
    if matching.is_empty() {
        return !["@/", "~/"]
            .iter()
            .any(|root| p.starts_with(root) || root.starts_with(p));
    }
    matching.sort_by(|x, y| y.0.cmp(&x.0).then(y.1.cmp(&x.1)).then(x.2.cmp(&y.2)));
    let mut every = matching.len() <= MAX_ALIAS_TRIES;
    for &(_, _, i, start) in matching.iter().take(MAX_ALIAS_TRIES) {
        let targets = &aliases[i].targets;
        every &= targets.len() <= MAX_ALIAS_TARGETS;
        for target in targets.iter().take(MAX_ALIAS_TARGETS) {
            let text = match target.split_once('*') {
                Some((head, _)) => format!("{head}{start}"),
                // One file: a `.js` name stands for the TypeScript source too.
                None => JS_SOURCE_EXTS
                    .iter()
                    .find_map(|ext| target.strip_suffix(ext))
                    .unwrap_or(target)
                    .to_string(),
            };
            out.extend(path_prefix("", &text).map(|r| (PrefixSpace::Path, r)));
        }
    }
    every
}

/// What the `*` of the alias pattern `pattern` stands for starts with, in every specifier that
/// starts with `p` and matches the pattern; `None` when no such specifier does.
fn capture_start<'p>(pattern: &str, p: &'p str) -> Option<&'p str> {
    let Some((head, tail)) = pattern.split_once('*') else {
        return pattern.starts_with(p).then_some("");
    };
    let Some(rest) = p.strip_prefix(head) else {
        return head.starts_with(p).then_some("");
    };
    // The end of the fixed text may already be the pattern's own tail.
    rest.char_indices()
        .map(|(i, _)| i)
        .find(|&i| rest.get(i..).is_some_and(|end| tail.starts_with(end)))
        .and_then(|i| rest.get(..i))
        .or(Some(rest))
}

/// What the fixed prefix of a load in a Python module says about the modules it can load.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PythonPrefix {
    /// The absolute dotted prefix of their names.
    Name(String),
    /// The prefix is not written like a dotted name, or climbs above the top package: it names
    /// no module of the scan.
    NotAName,
    /// A dotted name of more than [`MAX_SEGMENTS`] segments: past the bound, the load is counted.
    TooLong,
}

/// The absolute dotted prefix the fixed prefix `p` of a load in a Python module stands for,
/// when it is written like a dotted name: segments joined by dots, the last one possibly cut
/// short or empty (`pkg.plugins.`, `pkg.plug`), at most [`MAX_SEGMENTS`] of them. A loader takes
/// any directory name as a package, so a segment is any text without a path separator or white
/// space. Leading dots make it relative to `package`, one more level up for each further dot.
fn python_prefix(package: &str, p: &str) -> PythonPrefix {
    let rest = p.trim_start_matches('.');
    let dots = p.len() - rest.len();
    let segments: SmallVec<[&str; 8]> = rest.split('.').take(MAX_SEGMENTS + 1).collect();
    let last = segments.len().saturating_sub(1);
    let shaped = segments.iter().enumerate().all(|(i, seg)| {
        if seg.is_empty() {
            i == last
        } else {
            !seg.chars()
                .any(|c| c == '/' || c == '\\' || c.is_whitespace())
        }
    });
    if !shaped {
        return PythonPrefix::NotAName;
    }
    if segments.len() > MAX_SEGMENTS {
        return PythonPrefix::TooLong;
    }
    if dots == 0 {
        return if rest.is_empty() {
            PythonPrefix::NotAName
        } else {
            PythonPrefix::Name(rest.to_string())
        };
    }
    let mut package = package;
    for _ in 1..dots {
        if package.is_empty() {
            return PythonPrefix::NotAName;
        }
        package = package.rsplit_once('.').map_or("", |(parent, _)| parent);
    }
    match (package.is_empty(), rest.is_empty()) {
        (true, true) => PythonPrefix::NotAName,
        (true, false) => PythonPrefix::Name(rest.to_string()),
        (false, _) => PythonPrefix::Name(format!("{package}.{rest}")),
    }
}

/// The path prefix the fixed start `rel` of a file path or specifier written in a module of
/// directory `dir` covers: its complete segments joined to `dir`, with `.` and `..` steps
/// resolved, then its last, partial segment as written. A partial last segment `.` or `..` may
/// still become a step up, so it covers the parent directory whole (or the scan root). `None`
/// when the complete segments climb above the scan root.
fn path_prefix(dir: &str, rel: &str) -> Option<String> {
    let (head, tail) = rel.rsplit_once('/').unwrap_or(("", rel));
    let mut segments: Vec<&str> = Vec::new();
    for seg in dir.split('/').chain(head.split('/')) {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop()?;
            }
            seg => segments.push(seg),
        }
    }
    let tail = if tail == "." || tail == ".." {
        segments.pop();
        ""
    } else {
        tail
    };
    let mut out = segments.join("/");
    if !out.is_empty() {
        out.push('/');
    }
    out.push_str(tail);
    Some(out)
}

/// The modules of the scan one prefix group covers itself, and the groups nested in it.
#[derive(Clone, Debug, Default)]
struct Members {
    /// Modules (by program index) whose name or path starts with the group's prefix and with no
    /// longer prefix of another group, with the packages that hold them.
    covered: Vec<u32>,
    /// Groups whose prefixes start with this group's prefix, and with no longer one between.
    nested: Vec<u32>,
}

/// For each group (a prefix with where it is matched, sorted as `groups` is), the modules it
/// covers itself and the groups nested in it.
fn group_members(
    env: &Env<'_, '_>,
    t: &mut Tables,
    groups: &[(PrefixSpace, String)],
) -> Vec<Members> {
    let prog = env.prog;
    let mut members: Vec<Members> = vec![Members::default(); groups.len()];
    let ids: Vec<u32> = (0..prog.mods.len() as u32).collect();
    for space in [PrefixSpace::Path, PrefixSpace::PythonName] {
        let prefixes: Vec<(u32, &str)> = groups
            .iter()
            .enumerate()
            .filter(|(_, (s, _))| *s == space)
            .map(|(i, (_, p))| (i as u32, p.as_str()))
            .collect();
        if prefixes.is_empty() {
            continue;
        }
        let mut keys: Vec<(&str, &[u32])> = match space {
            PrefixSpace::Path => prog
                .mods
                .iter()
                .zip(ids.chunks(1))
                .map(|(md, id)| (md.path.as_str(), id))
                .collect(),
            PrefixSpace::PythonName => prog
                .py_suffix
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_slice()))
                .collect(),
        };
        keys.sort_unstable();
        nest(&prefixes, &keys, &mut members);
        if space == PrefixSpace::PythonName {
            // Loading a module runs the packages that hold it first.
            for &(g, _) in &prefixes {
                let Some(group) = members.get_mut(g as usize) else {
                    continue;
                };
                let direct = group.covered.clone();
                for target in direct {
                    packages_of(env, t, target, &mut group.covered);
                }
            }
        }
    }
    for group in &mut members {
        group.covered.sort_unstable();
        group.covered.dedup();
        group.nested.sort_unstable();
        group.nested.dedup();
    }
    members
}

/// Attach each of the sorted `keys` to the longest of the sorted `prefixes` it starts with, and
/// each prefix to the longest other prefix it starts with. The strings that start with a prefix
/// sort together, right after it, so one merged pass that keeps the prefixes still open on a
/// stack does it.
fn nest(prefixes: &[(u32, &str)], keys: &[(&str, &[u32])], members: &mut [Members]) {
    let mut open: Vec<(u32, &str)> = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    loop {
        // The next string in sorted order: a prefix (its group) or a key (its modules). A
        // prefix equal to a key comes first, so it covers the key.
        let (s, item) = match (prefixes.get(i), keys.get(j)) {
            (Some(&(g, p)), Some(&(k, _))) if p <= k => (p, Ok(g)),
            (_, Some(&(k, covered))) => (k, Err(covered)),
            (Some(&(g, p)), None) => (p, Ok(g)),
            (None, None) => break,
        };
        while open.last().is_some_and(|&(_, p)| !s.starts_with(p)) {
            open.pop();
        }
        let parent = open.last().and_then(|&(g, _)| members.get_mut(g as usize));
        match item {
            Ok(g) => {
                if let Some(parent) = parent {
                    parent.nested.push(g);
                }
                open.push((g, s));
                i += 1;
            }
            Err(covered) => {
                if let Some(parent) = parent {
                    parent.covered.extend_from_slice(covered);
                }
                j += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::testkit::{FnBuilder, ModuleBuilder, lit, specs, val};
    use hunterkai_core::Span;
    use hunterkai_core::project::PathAlias;
    use hunterkai_ir::DynamicImport;

    /// The paths each module names, by path.
    fn named_of(modules: &[Module]) -> Vec<(&str, Vec<&str>)> {
        let specs = SpecSet::new(Vec::new()).unwrap();
        let links = module_links(modules, &specs, &FlowOptions::default());
        modules
            .iter()
            .zip(&links.named)
            .map(|(m, targets)| {
                (
                    m.path.as_str(),
                    targets.iter().map(|&i| modules[i].path.as_str()).collect(),
                )
            })
            .collect()
    }

    /// A Python module whose body holds the given string constants.
    fn python_with(path: &str, strings: &[&str]) -> Module {
        let mut m = ModuleBuilder::python(path);
        {
            let mut b = m.body();
            for s in strings {
                b.str(s);
            }
        }
        m.build()
    }

    #[test]
    fn python_names_reach_the_module_its_packages_and_files() {
        let modules = vec![
            python_with(
                "app/loader.py",
                &[
                    "tests.plugins.shell",
                    "tests.handlers.Shell.run",
                    "fixtures/seed.py",
                    "../app/settings.py",
                    "json",
                    "not a module",
                    "tests..broken",
                    "app.loader",
                ],
            ),
            python_with("app/settings.py", &[]),
            python_with("tests/__init__.py", &[]),
            python_with("tests/plugins/__init__.py", &[]),
            python_with("tests/plugins/shell.py", &[]),
            python_with("tests/handlers.py", &[]),
            python_with("tests/other.py", &[]),
            python_with("fixtures/seed.py", &[]),
        ];
        let named = named_of(&modules);
        assert_eq!(
            named[0],
            (
                "app/loader.py",
                vec![
                    "app/settings.py",
                    "tests/__init__.py",
                    "tests/plugins/__init__.py",
                    "tests/plugins/shell.py",
                    "tests/handlers.py",
                    "fixtures/seed.py",
                ]
            )
        );
        assert!(named[1..].iter().all(|(_, t)| t.is_empty()), "{named:?}");
    }

    #[test]
    fn a_file_name_alone_reaches_the_file_beside_the_module() {
        let mut pier = ModuleBuilder::js("pier/start.js");
        pier.body().str("testing.config.js");
        let modules = vec![
            python_with("berths/__init__.py", &[]),
            python_with("berths/app.py", &["testing_config.py", "tables.sql", ".py"]),
            python_with("berths/testing_config.py", &[]),
            python_with("ferries/__init__.py", &[]),
            python_with("ferries/app.py", &["testing_config.py"]),
            pier.build(),
            ModuleBuilder::js("pier/testing.config.js").build(),
        ];
        let named = named_of(&modules)
            .into_iter()
            .filter(|(_, t)| !t.is_empty());
        assert_eq!(
            named.collect::<Vec<_>>(),
            [
                ("berths/app.py", vec!["berths/testing_config.py"]),
                ("pier/start.js", vec!["pier/testing.config.js"]),
            ]
        );
    }

    #[test]
    fn a_module_that_is_only_an_entry_of_a_collection_is_listed() {
        let mut packed = ModuleBuilder::python("tools/pack.py");
        packed.import_from("berths.config", "SIZE");
        {
            let mut b = packed.body();
            let files = [
                b.str("berths/testing_config.py"),
                b.str("berths/config.py"),
                b.str("berths/__init__.py"),
            ];
            b.list(&files);
        }
        let mut chosen = ModuleBuilder::python("berths/start.py");
        {
            let mut b = chosen.body();
            let testing = b.str("berths.testing_config");
            b.obj(&[("testing", testing)]);
        }
        // The same name in a collection and alone.
        let mut both = ModuleBuilder::python("berths/serve.py");
        {
            let mut b = both.body();
            let testing = b.str("berths.testing_config");
            b.list(&[testing]);
            b.str("berths.testing_config");
        }
        let modules = vec![
            packed.build(),
            chosen.build(),
            both.build(),
            python_with("berths/__init__.py", &[]),
            python_with("berths/config.py", &[]),
            python_with("berths/testing_config.py", &[]),
        ];
        let specs = SpecSet::new(Vec::new()).unwrap();
        let links = module_links(&modules, &specs, &FlowOptions::default());
        let paths = |targets: &[usize]| -> Vec<&str> {
            targets.iter().map(|&i| modules[i].path.as_str()).collect()
        };
        let (package, testing) = ("berths/__init__.py", "berths/testing_config.py");
        assert_eq!(
            links.listed.iter().map(|t| paths(t)).collect::<Vec<_>>(),
            [
                // Its import of `berths.config` runs the package.
                vec![testing],
                vec![package, testing],
                vec![],
                vec![],
                vec![],
                vec![]
            ]
        );
        assert_eq!(
            paths(&links.named[0]),
            [package, "berths/config.py", testing]
        );
        assert_eq!(paths(&links.named[2]), [package, testing]);
    }

    #[test]
    fn javascript_specifiers_and_paths_resolve_like_imports() {
        let mut app = ModuleBuilder::js("src/app.js");
        {
            let mut b = app.body();
            for s in [
                "./plugins/shell",
                "../src/__tests__/stub.js",
                "lodash",
                "/api/users",
            ] {
                b.str(s);
            }
        }
        let modules = vec![
            app.build(),
            ModuleBuilder::js("src/plugins/shell.js").build(),
            ModuleBuilder::js("src/__tests__/stub.js").build(),
            ModuleBuilder::js("api/users.js").build(),
        ];
        let named = named_of(&modules);
        assert_eq!(
            named[0],
            (
                "src/app.js",
                vec!["src/plugins/shell.js", "src/__tests__/stub.js"]
            )
        );
        // Imports stay apart: the module imports nothing.
        let specs = SpecSet::new(Vec::new()).unwrap();
        let links = module_links(&modules, &specs, &FlowOptions::default());
        assert!(links.imports.iter().all(Vec::is_empty));
        assert_eq!(links.loads()[0], vec![1, 2]);
    }

    #[test]
    fn the_names_that_lead_to_no_module_are_listed() {
        let mut job = ModuleBuilder::python("jobs/nightly.py");
        job.import_from("shop", "orders");
        job.import_from("shared", "tokens");
        job.import_module("json");
        let modules = vec![
            job.build(),
            ModuleBuilder::python("shop/orders.py").build(),
            ModuleBuilder::python("lib/tokens.py").build(),
        ];
        let specs = SpecSet::new(Vec::new()).unwrap();
        let links = module_links(&modules, &specs, &FlowOptions::default());
        assert_eq!(links.imports[0], vec![1]);
        let names: Vec<&str> = links.unresolved[0].iter().map(|name| &**name).collect();
        assert_eq!(names, ["json", "shared"]);
        assert!(links.unresolved[1..].iter().all(Vec::is_empty));
    }

    #[test]
    fn names_are_bounded_and_never_name_the_module_itself() {
        let long = "a.".repeat(MAX_SEGMENTS) + "b";
        let modules = vec![
            python_with("a.py", &[&long, "a", "a.x", "./a.py"]),
            python_with("b.py", &["a.z"]),
        ];
        let named = named_of(&modules);
        assert_eq!(named[0], ("a.py", vec![]));
        assert_eq!(named[1], ("b.py", vec!["a.py"]));
        assert!(!is_dotted_name(&long));
        assert_eq!(dotted_segments(&long), Some(MAX_SEGMENTS + 1));
        assert!(is_dotted_name("_pkg.mod2.Name"));
        assert!(!is_dotted_name("2pkg"));
        assert!(!is_dotted_name(""));
        assert_eq!(normalize("a/b", "../../c").as_deref(), Some("c"));
        assert_eq!(normalize("a", "../../c"), None);
        assert_eq!(normalize("", "/x/./y").as_deref(), Some("x/y"));
    }

    #[test]
    fn a_name_past_its_bounds_writes_a_row_and_other_long_strings_do_not() {
        let specs = SpecSet::new(Vec::new()).unwrap();
        let rows = |strings: &[&str]| {
            let modules = vec![python_with("a.py", strings), python_with("b.py", &[])];
            module_links(&modules, &specs, &FlowOptions::default()).capped
        };
        let row = |stage: &str, bound: &str, hits: u64| CappedStage {
            stage: stage.to_string(),
            bound: bound.to_string(),
            hits,
        };
        let deep = "a.".repeat(MAX_SEGMENTS) + "b";
        let long_path = "d/".repeat(MAX_NAME_BYTES / 2) + "b.py";
        assert_eq!(
            rows(&[&deep, &long_path]),
            vec![
                row("named-modules", "max_name_bytes", 1),
                row("named-modules", "max_segments", 1),
            ]
        );
        // Prose and short names reach no bound.
        let prose = "word ".repeat(MAX_NAME_BYTES);
        assert!(rows(&[&prose, "a.b", "./b.py"]).is_empty());
        // Nor do long strings that name no module whatever their length: addresses, embedded
        // data, tokens and paths of other files.
        let url = format!(
            "https://cdn.example.test/{}b.py",
            "d/".repeat(MAX_NAME_BYTES)
        );
        let data = format!(
            "data:image/png;base64,{}",
            "iVBO/Rw0".repeat(MAX_NAME_BYTES)
        );
        let encoded = "iVBO/Rw0".repeat(MAX_NAME_BYTES);
        let token = "eyJhbGci".repeat(MAX_NAME_BYTES);
        let picture = "d/".repeat(MAX_NAME_BYTES) + "logo.png";
        assert_eq!(rows(&[&url, &data, &encoded, &token, &picture]), vec![]);
    }

    #[test]
    fn a_long_javascript_string_is_a_name_only_as_a_specifier_or_a_module_file() {
        let specs = SpecSet::new(Vec::new()).unwrap();
        let capped = |s: &str| {
            let mut app = ModuleBuilder::js("src/app.js");
            app.body().str(s);
            let modules = vec![app.build(), ModuleBuilder::js("src/shell.js").build()];
            !module_links(&modules, &specs, &FlowOptions::default())
                .capped
                .is_empty()
        };
        let steps = "d/".repeat(MAX_NAME_BYTES);
        assert!(capped(&format!("./{steps}shell")));
        assert!(capped(&format!("{steps}shell.js")));
        // Dotted names name modules in Python only.
        assert!(!capped(&("a.".repeat(MAX_NAME_BYTES) + "b")));
        assert!(!capped(&format!("{steps}shell")));
    }

    #[test]
    fn a_name_more_modules_share_than_are_kept_writes_its_own_row() {
        let specs = SpecSet::new(Vec::new()).unwrap();
        let links = |services: usize, imported: bool| {
            let mut main = ModuleBuilder::python("main.py");
            if imported {
                main.import_module("jobs.handlers");
            } else {
                main.body().str("jobs.handlers");
            }
            let mut modules = vec![main.build()];
            for i in 0..services {
                let path = format!("svc{i}/jobs/handlers.py");
                modules.push(ModuleBuilder::python(&path).build());
            }
            let l = module_links(&modules, &specs, &FlowOptions::default());
            (l.imports[0].len(), l.named[0].len(), l.capped)
        };
        let row = CappedStage {
            stage: "named-modules".to_string(),
            bound: "max_equal_modules".to_string(),
            hits: 1,
        };
        assert_eq!(links(4, false), (0, 4, vec![]));
        assert_eq!(links(7, false), (0, 4, vec![row]));
        // The analysis resolves the imports too, and reports their bounds itself.
        assert_eq!(links(7, true), (4, 0, vec![]));
    }

    #[test]
    fn a_load_past_the_bounds_of_a_name_writes_the_rows_of_the_names() {
        let row = |bound: &str| CappedStage {
            stage: "named-modules".to_string(),
            bound: bound.to_string(),
            hits: 1,
        };
        // Fixed text longer than is read of a name: it covers what its first bytes do.
        let capped = |fixed: &str| {
            let modules = vec![
                js_require("src/server.js", fixed),
                ModuleBuilder::js("src/fixtures/a.js").build(),
            ];
            let links = module_links(
                &modules,
                &specs(&[LOADERS, JS_LOADERS]),
                &FlowOptions::default(),
            );
            links.capped
        };
        let steps = "d/".repeat(MAX_NAME_BYTES);
        assert_eq!(capped(&format!("./{steps}")), vec![row("max_name_bytes")]);
        assert_eq!(capped("./fixtures/"), vec![]);
        // Embedded code is no name.
        assert_eq!(capped(&format!("data:text/javascript,{steps}")), vec![]);
        // A specifier fixed whole that more aliases match than an import tries.
        let patterns: Vec<String> = (0..=MAX_ALIAS_TRIES)
            .map(|i| format!("{}*", "a".repeat(i + 1)))
            .collect();
        let many: Vec<(&str, &str, &[&str])> = patterns
            .iter()
            .map(|p| ("", p.as_str(), &["src/none/*"][..]))
            .collect();
        let whole = |aliases: &[(&str, &str, &[&str])]| {
            let modules = vec![js_importer(
                "src/server.ts",
                &[],
                &[&"a".repeat(MAX_ALIAS_TRIES + 1)],
            )];
            module_links(&modules, &specs(&[LOADERS, JS_LOADERS]), &aliased(aliases)).capped
        };
        assert_eq!(whole(&many), vec![row("max_alias_tries")]);
        assert_eq!(whole(&many[1..]), vec![]);
        let targets = vec!["src/none/*"; MAX_ALIAS_TARGETS + 1];
        assert_eq!(
            whole(&[("", "a*", &targets)]),
            vec![row("max_alias_targets")]
        );
    }

    const LOADERS: &str = r#"
pack: python/loaders
family: python
version: 1
module_loaders:
  - id: demo.import-module
    paths: ["importlib.import_module"]
    arg: 0
    keyword: name
    package: {arg: 1, keyword: package}
  - id: demo.run-path
    paths: ["runpy.run_path"]
    arg: 0
    keyword: path_name
"#;

    const JS_LOADERS: &str = r#"
pack: js/loaders
family: js
version: 1
module_loaders:
  - id: demo.require
    paths: [require]
    arg: 0
  - id: demo.created-require
    paths: ["module.createRequire()"]
    arg: 0
  - id: demo.entry-require
    paths: ["require.main.require"]
    arg: 0
    from_entry: true
"#;

    /// Where each module's loads reach (by path, the module itself left out), and its count of
    /// loads with a name the code does not fix.
    fn reach(modules: &[Module]) -> Vec<(&str, Vec<&str>, u64)> {
        let specs = specs(&[LOADERS, JS_LOADERS]);
        let links = module_links(modules, &specs, &FlowOptions::default());
        let graph = links.loads();
        modules
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let mut seen = vec![false; graph.len()];
                let mut stack = vec![i];
                seen[i] = true;
                while let Some(x) = stack.pop() {
                    for &y in &graph[x] {
                        if !seen[y] {
                            seen[y] = true;
                            stack.push(y);
                        }
                    }
                }
                let reached: Vec<&str> = (0..modules.len())
                    .filter(|&k| k != i && seen[k])
                    .map(|k| modules[k].path.as_str())
                    .collect();
                (m.path.as_str(), reached, links.computed_loads[i])
            })
            .collect()
    }

    /// A Python module whose body calls `importlib.import_module` once with each argument
    /// `args` makes.
    fn python_loader(path: &str, args: impl FnOnce(&mut FnBuilder<'_>) -> Vec<ValueId>) -> Module {
        let mut m = ModuleBuilder::python(path);
        let importlib = m.import_module("importlib");
        {
            let mut b = m.body();
            for arg in args(&mut b) {
                let base = b.import(importlib);
                let load = b.field(base, "import_module");
                b.call(load, &[arg]);
            }
        }
        m.build()
    }

    /// A JavaScript module whose body calls `require(prefix + name)`.
    fn js_require(path: &str, prefix: &str) -> Module {
        let mut m = ModuleBuilder::js(path);
        {
            let mut b = m.body();
            let name = b.global("name");
            let arg = b.concat(&[lit(prefix), val(name)]);
            let require = b.global("require");
            b.call(require, &[arg]);
        }
        m.build()
    }

    #[test]
    fn a_python_load_with_a_fixed_prefix_reaches_every_module_the_prefix_covers() {
        let modules = vec![
            python_loader("app/main.py", |b| {
                let name = b.global("plugin_name");
                vec![b.concat(&[lit("tests.plugins."), val(name)])]
            }),
            python_with("tests/__init__.py", &[]),
            python_with("tests/plugins/__init__.py", &[]),
            python_with("tests/plugins/shell.py", &[]),
            python_with("tests/plugins/nested/deep.py", &[]),
            python_with("tests/other.py", &[]),
            python_with("src/tests/plugins/copy.py", &[]),
        ];
        let got = reach(&modules);
        assert_eq!(
            got[0],
            (
                "app/main.py",
                vec![
                    "tests/__init__.py",
                    "tests/plugins/__init__.py",
                    "tests/plugins/shell.py",
                    "tests/plugins/nested/deep.py",
                    "src/tests/plugins/copy.py",
                ],
                0
            )
        );
        // The other modules load nothing.
        assert!(
            got[1..].iter().all(|(_, r, c)| r.is_empty() && *c == 0),
            "{got:?}"
        );
    }

    #[test]
    fn a_name_the_code_does_not_fix_is_counted_and_reaches_nothing() {
        let modules = vec![
            python_loader("app/main.py", |b| {
                let configured = b.global("configured_name");
                let suffixed = b.concat(&[val(configured), lit(".plugin")]);
                let whole = b.str("tests.plugins.shell");
                let folded = b.concat(&[lit("json"), lit(".decoder")]);
                vec![configured, suffixed, whole, folded]
            }),
            python_with("tests/plugins/shell.py", &[]),
            python_with("tests/plugins/other.py", &[]),
        ];
        let got = reach(&modules);
        // The name fixed whole names its module; the two computed names are counted.
        assert_eq!(got[0], ("app/main.py", vec!["tests/plugins/shell.py"], 2));
    }

    #[test]
    fn a_module_level_constant_and_a_merge_give_the_prefixes_they_hold() {
        let mut m = ModuleBuilder::python("app/main.py");
        m.import_module("importlib");
        let prefix = m.body().str("tests.handlers.");
        m.bind_value("PREFIX", prefix);
        let f = m.func("load", &["name"]);
        {
            let mut b = m.f(f);
            let name = b.param(0);
            let p = b.global("PREFIX");
            let built = b.concat(&[val(p), val(name)]);
            let other = b.concat(&[lit("fixtures/"), val(name)]);
            let either = b.phi(&[built, other]);
            let base = b.global("importlib");
            let load = b.field(base, "import_module");
            b.call(load, &[either]);
        }
        let modules = vec![
            m.build(),
            python_with("tests/handlers/a.py", &[]),
            python_with("fixtures/b.py", &[]),
            python_with("tests/c.py", &[]),
        ];
        let got = reach(&modules);
        assert_eq!(
            got[0],
            (
                "app/main.py",
                vec!["tests/handlers/a.py", "fixtures/b.py"],
                0
            )
        );
    }

    /// `PREFIX = "tests.handlers."` and `load(name)`, which imports `lead + PREFIX + name`; with
    /// `configure`, `configure(value)` assigns `PREFIX` too.
    fn loader_with_a_module_level_prefix(lead: &str, configure: bool) -> Module {
        let mut m = ModuleBuilder::python("app/main.py");
        m.import_module("importlib");
        let prefix = m.body().str("tests.handlers.");
        m.bind_value("PREFIX", prefix);
        if configure {
            let f = m.func("configure", &["value"]);
            let mut b = m.f(f);
            let value = b.param(0);
            b.store_global("PREFIX", value);
        }
        let f = m.func("load", &["name"]);
        {
            let mut b = m.f(f);
            let name = b.param(0);
            let p = b.global("PREFIX");
            let built = if lead.is_empty() {
                b.concat(&[val(p), val(name)])
            } else {
                b.concat(&[lit(lead), val(p), val(name)])
            };
            let base = b.global("importlib");
            let load = b.field(base, "import_module");
            b.call(load, &[built]);
        }
        m.build()
    }

    #[test]
    fn a_prefix_that_a_function_assigns_too_is_linked_and_counted() {
        let got = |lead: &str, configure: bool| {
            let modules = vec![
                loader_with_a_module_level_prefix(lead, configure),
                python_with("tests/handlers/a.py", &[]),
                python_with("lib/tests/handlers/b.py", &[]),
                python_with("lib/other.py", &[]),
            ];
            let first = reach(&modules).swap_remove(0);
            (first.1.join(" "), first.2)
        };
        let handlers = "tests/handlers/a.py lib/tests/handlers/b.py".to_string();
        assert_eq!(got("", false), (handlers.clone(), 0));
        assert_eq!(got("", true), (handlers, 1));
        // After fixed text, the name only ends it: the load reaches all that the text covers.
        let nested = "lib/tests/handlers/b.py".to_string();
        assert_eq!(got("lib.", false), (nested.clone(), 0));
        assert_eq!(got("lib.", true), (format!("{nested} lib/other.py"), 0));
    }

    #[test]
    fn a_load_from_the_entry_module_is_counted_when_its_path_is_relative() {
        let loader = |prefix: &str| {
            let mut m = ModuleBuilder::js("src/lib/load.js");
            {
                let mut b = m.body();
                let name = b.global("name");
                let arg = b.concat(&[lit(prefix), val(name)]);
                let require = b.global("require");
                let main = b.field(require, "main");
                let load = b.field(main, "require");
                b.call(load, &[arg]);
            }
            let modules = vec![
                m.build(),
                ModuleBuilder::js("fixtures/a.js").build(),
                ModuleBuilder::js("src/lib/fixtures/b.js").build(),
                ModuleBuilder::js("src/fixtures/c.js").build(),
            ];
            let first = reach(&modules).swap_remove(0);
            (first.1.join(" "), first.2)
        };
        assert_eq!(
            loader("./fixtures/"),
            ("fixtures/a.js src/lib/fixtures/b.js".to_string(), 1)
        );
        assert_eq!(loader("left-pad/"), (String::new(), 0));
    }

    #[test]
    fn relative_python_prefixes_start_at_the_module_package() {
        let prefix =
            |path: &str, p: &str| match python_prefix(own_package(&python_with(path, &[])), p) {
                PythonPrefix::Name(name) => Some(name),
                PythonPrefix::NotAName | PythonPrefix::TooLong => None,
            };
        assert_eq!(
            prefix("pkg/sub/loader.py", ".plugins.").as_deref(),
            Some("pkg.sub.plugins.")
        );
        assert_eq!(
            prefix("pkg/sub/__init__.py", ".").as_deref(),
            Some("pkg.sub.")
        );
        assert_eq!(prefix("pkg/sub/loader.py", "..x").as_deref(), Some("pkg.x"));
        assert_eq!(prefix("top.py", "."), None);
        assert_eq!(prefix("top.py", "...x"), None);
        assert_eq!(prefix("a.py", "pkg.plug").as_deref(), Some("pkg.plug"));
        assert_eq!(
            prefix("a.py", "my-plugins.").as_deref(),
            Some("my-plugins.")
        );
        assert_eq!(prefix("a.py", "pkg..x"), None);
        assert_eq!(prefix("a.py", "my plugins."), None);
        assert_eq!(prefix("a.py", "plugins/"), None);
        assert_eq!(
            python_prefix("", &"a.".repeat(MAX_SEGMENTS)),
            PythonPrefix::TooLong
        );
        assert_eq!(
            python_prefix("", &"a b.".repeat(MAX_SEGMENTS)),
            PythonPrefix::NotAName
        );
        assert!(prefix("a.py", &"a.".repeat(MAX_SEGMENTS - 1)).is_some());
    }

    #[test]
    fn a_relative_load_starts_from_the_package_the_call_names() {
        // `load(name, package)` in a module of the package `app`; `package` is made by `make`.
        let load =
            |path: &str, name: &str, make: &dyn Fn(&mut FnBuilder<'_>) -> Option<ValueId>| {
                let mut m = ModuleBuilder::python(path);
                let importlib = m.import_module("importlib");
                {
                    let mut b = m.body();
                    let name = if name.ends_with('.') {
                        let tail = b.global("plugin_name");
                        b.concat(&[lit(name), val(tail)])
                    } else {
                        b.str(name)
                    };
                    let mut args = vec![name];
                    args.extend(make(&mut b));
                    let base = b.import(importlib);
                    let import = b.field(base, "import_module");
                    b.call(import, &args);
                }
                let modules = vec![
                    m.build(),
                    python_with("tests/plugins/shell.py", &[]),
                    python_with("tests/other.py", &[]),
                    python_with("app/plugins/own.py", &[]),
                ];
                reach_with(&modules, &FlowOptions::default())
            };
        let one = |path: &str| (vec![path.to_string()], 0);
        let counted = (Vec::new(), 1);
        let named = |package: &str| {
            let package = package.to_string();
            move |b: &mut FnBuilder<'_>| Some(b.str(&package))
        };
        let global = |name: &'static str| move |b: &mut FnBuilder<'_>| Some(b.global(name));
        let app = "app/main.py";
        // The package argument, never the calling module's own package.
        assert_eq!(
            load(app, ".", &named("tests.plugins")),
            one("tests/plugins/shell.py")
        );
        assert_eq!(
            load(app, ".plugins.", &named("tests")),
            one("tests/plugins/shell.py")
        );
        assert_eq!(
            load(app, "..plugins.", &named("tests.cases")),
            one("tests/plugins/shell.py")
        );
        assert_eq!(
            load(app, ".shell", &named("tests.plugins")),
            one("tests/plugins/shell.py")
        );
        assert_eq!(load(app, ".other", &named("tests.plugins")), (vec![], 0));
        // The module's own package, by the names Python gives it.
        assert_eq!(
            load(app, ".plugins.", &global("__package__")),
            one("app/plugins/own.py")
        );
        assert_eq!(
            load("app/__init__.py", ".plugins.", &global("__name__")),
            one("app/plugins/own.py")
        );
        // A module that is no package, a computed package, none at all, and one past a bound.
        assert_eq!(load(app, ".plugins.", &global("__name__")), counted);
        assert_eq!(load(app, ".plugins.", &global("PACKAGE")), counted);
        assert_eq!(load(app, ".shell", &global("PACKAGE")), counted);
        assert_eq!(load(app, ".plugins.", &|_| None), counted);
        let deep = "a.".repeat(MAX_SEGMENTS);
        assert_eq!(load(app, ".plugins.", &named(&deep)), counted);
        // An absolute name needs no package.
        assert_eq!(
            load(app, "tests.plugins.", &global("PACKAGE")),
            one("tests/plugins/shell.py")
        );
        assert_eq!(
            load(app, "tests.plugins.shell", &|_| None),
            one("tests/plugins/shell.py")
        );
    }

    #[test]
    fn path_prefixes_keep_their_partial_last_segment() {
        let at = |dir: &str, rel: &str| path_prefix(dir, rel);
        assert_eq!(at("src", "./plugins/").as_deref(), Some("src/plugins/"));
        assert_eq!(at("src", "./plugin-").as_deref(), Some("src/plugin-"));
        assert_eq!(at("src/a", "../lib/").as_deref(), Some("src/lib/"));
        assert_eq!(at("", "./").as_deref(), Some(""));
        // A last `.` or `..` may still step up: the parent directory, whole.
        assert_eq!(at("src/a", ".").as_deref(), Some("src/"));
        assert_eq!(at("src/a", "./..").as_deref(), Some("src/"));
        assert_eq!(at("src", "..").as_deref(), Some(""));
        assert_eq!(at("", "..").as_deref(), Some(""));
        assert_eq!(at("", "../x/"), None);
        assert_eq!(at("", "/scripts/run-").as_deref(), Some("scripts/run-"));
    }

    #[test]
    fn javascript_requires_and_dynamic_imports_reach_what_their_prefix_covers() {
        let mut server = ModuleBuilder::js("src/server.js");
        let (template, computed) = {
            let mut b = server.body();
            let name = b.global("pluginName");
            let path = b.concat(&[lit("./__tests__/plugins/"), val(name), lit(".js")]);
            let require = b.global("require");
            b.call(require, &[path]);
            let template = b.concat(&[lit("../fixtures/"), val(name)]);
            let computed = b.global("configuredPath");
            (template, computed)
        };
        let mut server = server.build();
        for specifier in [template, computed] {
            server.dynamic_imports.push(DynamicImport {
                func: 0,
                specifier,
                span: Span::default(),
            });
        }
        let modules = vec![
            server,
            ModuleBuilder::js("src/__tests__/plugins/shell.js").build(),
            ModuleBuilder::js("src/__tests__/other.js").build(),
            ModuleBuilder::js("fixtures/seed.js").build(),
            ModuleBuilder::js("src/fixtures/seed.js").build(),
        ];
        let got = reach(&modules);
        assert_eq!(
            got[0],
            (
                "src/server.js",
                vec!["src/__tests__/plugins/shell.js", "fixtures/seed.js"],
                1
            )
        );
    }

    /// The aliases of a project whose configuration at `scope` maps each pattern to its targets.
    fn aliased(aliases: &[(&str, &str, &[&str])]) -> FlowOptions {
        FlowOptions {
            path_aliases: aliases
                .iter()
                .map(|(scope, pattern, targets)| PathAlias {
                    scope: scope.to_string(),
                    pattern: pattern.to_string(),
                    targets: targets.iter().map(|t| t.to_string()).collect(),
                })
                .collect(),
            ..FlowOptions::default()
        }
    }

    /// What the loads of the first of `modules` reach, and how many of them are counted.
    fn reach_with(modules: &[Module], opts: &FlowOptions) -> (Vec<String>, u64) {
        let links = module_links(modules, &specs(&[LOADERS, JS_LOADERS]), opts);
        let graph = links.loads();
        let mut seen = vec![false; graph.len()];
        let mut stack = vec![0];
        while let Some(x) = stack.pop() {
            for &y in &graph[x] {
                if !std::mem::replace(&mut seen[y], true) {
                    stack.push(y);
                }
            }
        }
        let reached = (1..modules.len())
            .filter(|&k| seen[k])
            .map(|k| modules[k].path.clone())
            .collect();
        (reached, links.computed_loads[0])
    }

    /// A TypeScript module that loads each prefix followed by a value with `import()`.
    fn js_importer(path: &str, prefixes: &[&str], whole: &[&str]) -> Module {
        let mut m = ModuleBuilder::js(path);
        let specifiers: Vec<ValueId> = {
            let mut b = m.body();
            let name = b.global("name");
            let mut out: Vec<ValueId> = prefixes
                .iter()
                .map(|p| b.concat(&[lit(p), val(name)]))
                .collect();
            out.extend(whole.iter().map(|s| b.str(s)));
            out
        };
        let mut m = m.build();
        for specifier in specifiers {
            m.dynamic_imports.push(DynamicImport {
                func: 0,
                specifier,
                span: Span::default(),
            });
        }
        m
    }

    #[test]
    fn path_aliases_give_a_specifier_the_modules_it_covers() {
        let modules = |prefixes: &[&str], whole: &[&str]| {
            vec![
                js_importer("web/src/server.ts", prefixes, whole),
                ModuleBuilder::js("web/src/fixtures/routes/ping.ts").build(),
                ModuleBuilder::js("web/src/fixtures/routes/nested/list.ts").build(),
                ModuleBuilder::js("web/src/fixtures/seed.ts").build(),
                ModuleBuilder::js("web/lib/fixtures/routes/old.ts").build(),
                ModuleBuilder::js("web/settings/index.ts").build(),
            ]
        };
        let opts = aliased(&[
            ("web", "@/*", &["web/src/*", "web/lib/*"]),
            ("web", "settings", &["web/settings/index.js"]),
            ("other", "@/*", &["web/*"]),
        ]);
        let of = |prefixes: &[&str], whole: &[&str]| reach_with(&modules(prefixes, whole), &opts);
        let paths =
            |items: &[&str]| -> Vec<String> { items.iter().map(|p| p.to_string()).collect() };
        // Every target of the alias, up to where the unknown text goes.
        assert_eq!(
            of(&["@/fixtures/routes/"], &[]),
            (
                paths(&[
                    "web/src/fixtures/routes/ping.ts",
                    "web/src/fixtures/routes/nested/list.ts",
                    "web/lib/fixtures/routes/old.ts",
                ]),
                0
            )
        );
        assert_eq!(
            of(&["@/fixtures/routes/p"], &[]),
            (paths(&["web/src/fixtures/routes/ping.ts"]), 0)
        );
        // A start that ends before the alias's own text does may still go on as the alias.
        let every = of(&["@"], &[]);
        assert_eq!((every.0.len(), every.1), (4, 0));
        // An alias without a wildcard is one file.
        assert_eq!(of(&["set"], &[]), (paths(&["web/settings/index.ts"]), 0));
        // A specifier fixed whole resolves as an import of it does: the first target that exists.
        assert_eq!(
            of(&[], &["@/fixtures/routes/ping"]),
            (paths(&["web/src/fixtures/routes/ping.ts"]), 0)
        );
        assert_eq!(
            of(&[], &["@/fixtures/routes/old", "settings"]),
            (
                paths(&["web/lib/fixtures/routes/old.ts", "web/settings/index.ts"]),
                0
            )
        );
        // Another directory, and a library, cover nothing.
        assert_eq!(of(&["@/routes/", "lodash/"], &["react"]), (vec![], 0));
        // `baseUrl` on its own is the alias `*`.
        let base = aliased(&[("web", "*", &["web/src/*"])]);
        assert_eq!(
            reach_with(&modules(&["fixtures/s"], &[]), &base),
            (paths(&["web/src/fixtures/seed.ts"]), 0)
        );
    }

    #[test]
    fn a_source_root_specifier_without_an_alias_is_counted() {
        let modules = |prefix: &str| {
            vec![
                js_importer("src/server.ts", &[prefix], &[]),
                ModuleBuilder::js("src/fixtures/routes/ping.ts").build(),
            ]
        };
        let none = FlowOptions::default();
        for prefix in ["@/fixtures/routes/", "~/fixtures/", "@"] {
            assert_eq!(reach_with(&modules(prefix), &none), (vec![], 1), "{prefix}");
        }
        for library in ["@scope/pkg/", "lodash/"] {
            assert_eq!(
                reach_with(&modules(library), &none),
                (vec![], 0),
                "{library}"
            );
        }
        // An alias of another part of the project does not apply to the module.
        let other = aliased(&[("web", "@/*", &["src/*"])]);
        assert_eq!(reach_with(&modules("@/fixtures/routes/"), &other).1, 1);
        // More aliases than an import tries: the ones tried link, and the load is counted.
        let patterns: Vec<String> = (0..=MAX_ALIAS_TRIES)
            .map(|i| format!("@p{i:02}/*"))
            .collect();
        let many: Vec<(&str, &str, &[&str])> = patterns
            .iter()
            .map(|p| ("", p.as_str(), &["src/*"][..]))
            .collect();
        assert_eq!(
            reach_with(&modules("@"), &aliased(&many)),
            (vec!["src/fixtures/routes/ping.ts".to_string()], 1)
        );
        assert_eq!(
            reach_with(&modules("@"), &aliased(&many[1..])),
            (vec!["src/fixtures/routes/ping.ts".to_string()], 0)
        );
    }

    #[test]
    fn alias_patterns_split_the_fixed_text_of_a_specifier() {
        assert_eq!(capture_start("@/*", "@/a/b"), Some("a/b"));
        assert_eq!(capture_start("@/*", "@"), Some(""));
        assert_eq!(capture_start("@/*", "@x"), None);
        assert_eq!(capture_start("*", "lib/"), Some("lib/"));
        assert_eq!(capture_start("config", "con"), Some(""));
        assert_eq!(capture_start("config", "config/x"), None);
        // `theme.c` may end in the pattern's own `.css`, or go on.
        assert_eq!(capture_start("@/*.css", "@/theme.c"), Some("theme"));
        assert_eq!(capture_start("@/*.css", "@/theme.x"), Some("theme.x"));
        assert_eq!(capture_start("@/*\u{e9}", "@/\u{e9}"), Some(""));
    }

    #[test]
    fn a_created_require_bound_at_module_level_is_a_loader() {
        let mut m = ModuleBuilder::js("src/loader.js");
        let create = m.import_named("createRequire", "module", "createRequire");
        let bound = {
            let mut b = m.body();
            let c = b.import(create);
            let url = b.str("file:///srv/app/src/loader.js");
            b.call(c, &[url])
        };
        m.bind_value("load", bound);
        let f = m.func("loadPlugin", &["name"]);
        {
            let mut b = m.f(f);
            let name = b.param(0);
            let path = b.concat(&[lit("./plugins/"), val(name)]);
            let load = b.global("load");
            b.call(load, &[path]);
        }
        let modules = vec![
            m.build(),
            ModuleBuilder::js("src/plugins/a.js").build(),
            ModuleBuilder::js("src/other.js").build(),
        ];
        let got = reach(&modules);
        assert_eq!(got[0], ("src/loader.js", vec!["src/plugins/a.js"], 0));
    }

    #[test]
    fn calls_no_loader_row_names_load_nothing() {
        let mut m = ModuleBuilder::js("src/app.js");
        {
            let mut b = m.body();
            let name = b.global("name");
            let arg = b.concat(&[lit("./plugins/"), val(name)]);
            let other = b.global("loadConfig");
            b.call(other, &[arg]);
        }
        let modules = vec![m.build(), ModuleBuilder::js("src/plugins/a.js").build()];
        assert_eq!(reach(&modules)[0], ("src/app.js", vec![], 0));
        // Without module-loader rows a loader call is an ordinary call.
        let none = SpecSet::new(Vec::new()).unwrap();
        let links = module_links(
            &[js_require("src/app.js", "./plugins/")],
            &none,
            &FlowOptions::default(),
        );
        assert!(links.prefixed.iter().all(Vec::is_empty));
        assert_eq!(links.computed_loads, vec![0]);
    }

    #[test]
    fn spread_arguments_and_prefixes_past_the_bounds_are_counted() {
        let mut m = ModuleBuilder::python("app/main.py");
        let importlib = m.import_module("importlib");
        {
            let mut b = m.body();
            let names = b.global("names");
            let base = b.import(importlib);
            let load = b.field(base, "import_module");
            b.call_spread(load, names);
            let long = "tests.".repeat(MAX_SEGMENTS);
            for prefix in ["tests.\u{1}", long.as_str(), "test plugins."] {
                let arg = b.concat(&[lit(prefix), val(names)]);
                let base = b.import(importlib);
                let load = b.field(base, "import_module");
                b.call(load, &[arg]);
            }
            // No argument: nothing is loaded.
            let base = b.import(importlib);
            let load = b.field(base, "import_module");
            b.call(load, &[]);
        }
        let modules = vec![m.build(), python_with("tests/a.py", &[])];
        // The spread, the control character and the name past the segment bound are counted; a
        // prefix with a space names no module, as a library name does not.
        assert_eq!(reach(&modules)[0], ("app/main.py", vec![], 3));
    }

    #[test]
    fn nested_prefixes_share_their_modules_instead_of_copying_them() {
        // Module `i` loads from the directory under its own, so every prefix starts with the one
        // before it: the groups nest, and each module is listed by one group only.
        let depth = 40;
        let mut modules: Vec<Module> = Vec::new();
        for i in 0..depth {
            let dir = "d/".repeat(i);
            modules.push(js_require(&format!("{dir}m.js"), "./d/"));
            modules.push(ModuleBuilder::js(&format!("{dir}d/x.js")).build());
        }
        let specs = specs(&[LOADERS, JS_LOADERS]);
        let links = module_links(&modules, &specs, &FlowOptions::default());
        assert_eq!(links.prefix_groups.len(), depth);
        let listed: usize = links.prefix_groups.iter().map(|g| g.modules.len()).sum();
        assert_eq!(listed, 2 * depth - 1);
        assert!(
            links
                .prefix_groups
                .iter()
                .all(|g| g.groups.len() <= 1 && g.modules.len() <= 2),
            "{:?}",
            links.prefix_groups
        );
        let got = reach(&modules);
        // The outermost loader reaches every other module, the innermost only its own `x`.
        assert_eq!(got[0].1.len(), 2 * depth - 1);
        assert_eq!(
            got[2 * (depth - 1)].1,
            vec![modules[2 * depth - 1].path.as_str()]
        );
    }

    #[test]
    fn hostile_loads_never_panic() {
        let mut m = ModuleBuilder::js("x.js");
        let huge = "a".repeat(5 * MAX_NAME_BYTES);
        {
            let mut b = m.body();
            let v = b.global("v");
            for text in [
                huge.clone(),
                "../".repeat(200),
                "\u{e9}".repeat(MAX_NAME_BYTES),
            ] {
                let arg = b.concat(&[lit(&text), val(v)]);
                let require = b.global("require");
                b.call(require, &[arg]);
            }
            let whole = b.str(&huge);
            let require = b.global("require");
            b.call(require, &[whole]);
        }
        let mut m = m.build();
        for (func, specifier) in [(99, 0), (0, 9999)] {
            m.dynamic_imports.push(DynamicImport {
                func,
                specifier,
                span: Span::default(),
            });
        }
        let modules = vec![m, Module::default()];
        let specs = specs(&[LOADERS, JS_LOADERS]);
        let a = module_links(&modules, &specs, &FlowOptions::default());
        let b = module_links(&modules, &specs, &FlowOptions::default());
        assert_eq!(a, b);
        // The specifier that is not a value of its function is counted; the other loads are
        // prefixes of library names or of paths above the scan root.
        assert_eq!(a.computed_loads, vec![1, 0]);
        assert_eq!(cut_at("\u{e9}", 1), "");
        assert_eq!(cut("abc"), "abc");
    }
}
