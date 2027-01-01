//! Name resolution: imports to modules of the scan or to external API paths, exports and
//! re-exports, module-level names, captured variables and builtins.
//!
//! * **Python** import specifiers are absolute dotted names. They match modules of the scan by
//!   dotted suffix (`app.models` matches `src.app.models`), preferring an exact name, then the
//!   candidate sharing the longest dotted prefix with the importing module. Ties stay ambiguous
//!   and give several targets. A module that the interpreter has loaded before any code of the
//!   project runs (`os`, [`hunterkai_ir::interpreter`]) is never one of the scan.
//! * **JavaScript/TypeScript** relative specifiers resolve against the importing file: the exact
//!   file, then the extensions `.ts .tsx .js .jsx .mjs .cjs .mts .cts .vue .svelte`, then a
//!   `.js`-style specifier mapped to its TypeScript source, then `/index.*`. A bare specifier
//!   matching a path alias of the project ([`FlowOptions::path_aliases`], from `tsconfig.json`
//!   `paths` and `baseUrl`) resolves to the first alias target that is a module of the scan,
//!   and keeps its library API path as well. `@/x` and `~/x` (the common source-root alias
//!   convention) match a unique module path suffix. Every other bare specifier is an external
//!   library and becomes an API path.

use hashbrown::HashTable;
use hunterkai_core::LangFamily;
use hunterkai_ir::interpreter::is_loaded_at_startup;
use hunterkai_ir::{BindingTarget, ExportTarget, ImportKind, StoreTarget, Text, ValueKind};
use hunterkai_specs::SpecSet;
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::bounds::{Bound, HitLog};
use crate::facts::{Ent, Facts, NameTable, SlotKey, SlotTable, hash_of};
use crate::options::FlowOptions;
use crate::paths::{PathId, PathMemo, PathTable, UNKNOWN};
use crate::program::Program;

const JS_EXTS: [&str; 10] = [
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte",
];
pub(crate) const JS_SOURCE_EXTS: [&str; 4] = [".js", ".jsx", ".mjs", ".cjs"];
/// Most matching path aliases tried for one specifier.
pub(crate) const MAX_ALIAS_TRIES: usize = 16;
/// Most targets tried per path alias.
pub(crate) const MAX_ALIAS_TARGETS: usize = 16;

/// True for a specifier that names a package or an alias rather than a file (`lodash`,
/// `@app/db`), as opposed to a relative or absolute path or the `@/`, `~/` conventions.
fn is_bare_specifier(spec: &str) -> bool {
    !(spec == "."
        || spec == ".."
        || spec.starts_with("./")
        || spec.starts_with("../")
        || spec.starts_with('/')
        || spec.starts_with("@/")
        || spec.starts_with("~/"))
}

/// Read-only inputs of the analysis, and the log where its stages note the work bounds they
/// reach (which only collects, and never changes what a stage decides).
pub(crate) struct Env<'p, 'a> {
    pub prog: &'p Program<'a>,
    pub specs: &'p SpecSet,
    pub opts: &'p FlowOptions,
    pub hits: &'p HitLog,
}

impl Env<'_, '_> {
    pub fn cap(&self) -> usize {
        self.opts.bounds.max_paths_per_value.max(1)
    }

    pub fn max_depth(&self) -> u32 {
        self.opts.bounds.max_resolution_depth
    }

    /// Most modules that [`Tables::py_modules`] gives for one specifier.
    pub fn max_modules(&self) -> usize {
        self.opts.k_max as usize + 1
    }
}

/// What a name resolves to: facts known directly, plus nodes whose facts (and taint) flow in.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Res {
    pub facts: Facts,
    pub nodes: SmallVec<[u32; 2]>,
    /// The name may stand for something else as well: a bound cut the look-up short, or what a
    /// CommonJS module exports as a whole does not show the name.
    pub partial: bool,
    /// TypeScript code hands the name on as a type somewhere on the way (`import type`, `export
    /// type *`): it stands for nothing when the program runs.
    pub as_type: bool,
}

impl Res {
    pub fn is_empty(&self) -> bool {
        self.facts.is_empty() && self.nodes.is_empty()
    }

    fn absorb(&mut self, other: Res, cap: usize) {
        self.partial |= other.partial;
        self.as_type |= other.as_type;
        self.facts.merge(&other.facts, cap);
        for n in other.nodes {
            if !self.nodes.contains(&n) {
                self.nodes.push(n);
            }
        }
    }

    fn ent(e: Ent) -> Res {
        Res {
            facts: Facts::ent(e),
            ..Res::default()
        }
    }

    fn path(p: PathId) -> Res {
        Res {
            facts: Facts::path(p),
            ..Res::default()
        }
    }

    /// The answer of a look-up that was not made: `partial` when a bound was the reason, and
    /// not the look-up being under way already.
    fn cut(partial: bool) -> Res {
        Res {
            partial,
            ..Res::default()
        }
    }
}

/// The resolutions of the `Global`, `Import` and `Capture` value nodes, by node: an index per
/// value node into the resolutions, so a lookup is two array reads. The values that read one
/// name resolve to the same, so each resolution is kept once.
#[derive(Default)]
pub(crate) struct ResTable {
    /// Per value node: index into `distinct`, or [`ResTable::NONE`].
    index: Vec<u32>,
    distinct: Vec<Res>,
    /// The places of `distinct` by resolution, until [`ResTable::settle`].
    places: HashTable<u32>,
}

impl ResTable {
    const NONE: u32 = u32::MAX;

    /// A table for `values` value nodes, with no resolution yet.
    pub fn with_values(values: usize) -> ResTable {
        ResTable {
            index: vec![Self::NONE; values],
            ..ResTable::default()
        }
    }

    /// The resolution of a node, if it has one.
    #[inline]
    pub fn get(&self, node: &u32) -> Option<&Res> {
        let i = *self.index.get(*node as usize)?;
        self.distinct.get(i as usize)
    }

    /// Record the resolution of `node`, replacing an earlier one. A node outside the table is
    /// ignored.
    pub fn insert(&mut self, node: u32, res: Res) {
        let Some(slot) = self.index.get_mut(node as usize) else {
            return;
        };
        let distinct = &mut self.distinct;
        let hash = hash_of(&res);
        *slot = match self.places.find(hash, |&i| distinct[i as usize] == res) {
            Some(&i) => i,
            None => {
                let i = distinct.len() as u32;
                distinct.push(res);
                self.places
                    .insert_unique(hash, i, |&i| hash_of(&distinct[i as usize]));
                i
            }
        };
    }

    /// Every node is recorded: give back what only recording needs.
    pub fn settle(&mut self) {
        self.places = HashTable::new();
        self.distinct.shrink_to_fit();
    }

    /// Every (node, resolution), in node order.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &Res)> {
        self.index
            .iter()
            .enumerate()
            .filter_map(|(n, &i)| Some((n as u32, self.distinct.get(i as usize)?)))
    }
}

/// Calls one outermost member or export lookup may make. Star imports and re-exports can
/// branch at every level; this keeps hostile module graphs from exploding.
const MAX_RESOLVE_STEPS: u32 = 4096;

/// A frame of member or export resolution: (kind, module, name id).
type Frame = (u8, u32, u32);
const MEMBER: u8 = 0;
const EXPORT: u8 = 1;

/// A remembered answer of a top-level resolution ([`Tables::resolve_global`], or
/// [`Tables::resolve_import`] from the top level), given again instead of resolving again.
///
/// An answer is remembered only when it was computed from the top level without a cut (cycle,
/// depth or step budget) and without deriving a path over the length bound. Resolving again
/// would then do the same work or less (the caches it reads only fill up), create no path,
/// name or slot, count no path over the bound, and give the same answer, provided that no
/// module-level name slot was created since: the one thing these resolutions read without
/// creating it. `globals` is the slot table's count of those slots after the answer was
/// computed.
#[derive(Clone)]
struct Remembered {
    res: Res,
    globals: u32,
}

/// Cycle cut and work bound of member and export resolution.
#[derive(Default)]
struct Guard {
    /// Frames on the current resolution stack.
    active: FxHashSet<Frame>,
    /// Frames entered since the outermost one started.
    steps: u32,
    /// A lookup was cut (cycle, depth or budget) since the flag was last cleared: the answer
    /// being computed may be partial and is not cached.
    cut: bool,
}

impl Guard {
    fn enter(&mut self, f: Frame) -> bool {
        if self.active.is_empty() {
            self.steps = 0;
        }
        self.steps += 1;
        if self.steps > MAX_RESOLVE_STEPS || !self.active.insert(f) {
            self.cut = true;
            return false;
        }
        true
    }

    /// True when the outermost resolution has taken more than [`MAX_RESOLVE_STEPS`] steps:
    /// why [`Guard::enter`] refused a frame that is not on the stack.
    fn out_of_steps(&self) -> bool {
        self.steps > MAX_RESOLVE_STEPS
    }

    fn leave(&mut self, f: Frame) {
        self.active.remove(&f);
    }
}

/// Modules of the scan an import specifier names.
type Modules = SmallVec<[u32; 2]>;

/// Tables shared by every stage: paths, names, slots and resolution caches.
pub(crate) struct Tables {
    pub paths: PathTable,
    pub names: NameTable,
    pub slots: SlotTable,
    /// Graph node id of slot 0 (slots follow the values).
    pub slot_base: u32,
    member_cache: FxHashMap<(u32, u32), Res>,
    /// [`Tables::py_modules`] by importer, then specifier.
    py_cache: FxHashMap<u32, FxHashMap<String, Modules>>,
    /// [`Tables::js_modules`] by importer, then specifier.
    js_cache: FxHashMap<u32, FxHashMap<String, Option<Modules>>>,
    /// The path aliases that apply to each importer, as an index into `alias_lists` (computed
    /// on first use): importers under the same configuration files share one list.
    alias_list_of: Vec<u32>,
    /// Distinct lists of the indices of the aliases that apply to an importer, in index order.
    alias_lists: Vec<Vec<u32>>,
    alias_list_ids: FxHashMap<Vec<u32>, u32>,
    /// [`Tables::js_alias_modules`] by alias list, then specifier: the answer depends on the
    /// importer only through the aliases that apply to it.
    alias_answers: FxHashMap<u32, FxHashMap<String, Option<Modules>>>,
    /// Answers of [`Tables::resolve_global`] by module, then name (see [`Remembered`]).
    global_answers: FxHashMap<u32, FxHashMap<String, Remembered>>,
    /// Answers of [`Tables::resolve_import`] from the top level by (module, import).
    import_answers: FxHashMap<(u32, u32), Remembered>,
    /// Python module name -> modules with exactly that name.
    py_exact: FxHashMap<String, SmallVec<[u32; 2]>>,
    /// Per path: whether it is a dotted suffix of a Python module name of the scan
    /// ([`Program::py_suffix`]): 0 not asked yet, 1 no, 2 yes.
    py_suffix_of: Vec<u8>,
    /// Per path: whether a call of it gives back a way to run the function it gets
    /// (`runs-function` rows of the spec data).
    pub run_functions: PathMemo<()>,
    /// Per value node: whether the callers of a function choose what it holds
    /// (`bind::given_by_callers`), from the first call of one of `run_functions` until binding
    /// is over.
    pub given_by_callers: Option<Vec<bool>>,
    guard: Guard,
}

fn common_prefix_segments(a: &str, b: &str) -> usize {
    a.split('.')
        .zip(b.split('.'))
        .take_while(|(x, y)| x == y)
        .count()
}

/// Normalise a `/`-separated path with `.` and `..` segments. `None` when it leaves the root.
fn normalize(path: &str) -> Option<String> {
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop()?;
            }
            s => out.push(s),
        }
    }
    Some(out.join("/"))
}

impl Tables {
    pub fn new(env: &Env<'_, '_>) -> Tables {
        let mut t = Tables {
            paths: PathTable::new(env.specs, env.opts.bounds.max_path_bytes),
            names: NameTable::default(),
            slots: SlotTable::default(),
            slot_base: env.prog.n_values,
            member_cache: FxHashMap::default(),
            py_cache: FxHashMap::default(),
            js_cache: FxHashMap::default(),
            alias_list_of: Vec::new(),
            alias_lists: Vec::new(),
            alias_list_ids: FxHashMap::default(),
            alias_answers: FxHashMap::default(),
            global_answers: FxHashMap::default(),
            import_answers: FxHashMap::default(),
            py_exact: FxHashMap::default(),
            py_suffix_of: Vec::new(),
            run_functions: PathMemo::new(),
            given_by_callers: None,
            guard: Guard::default(),
        };
        for (mi, m) in env.prog.mods.iter().enumerate() {
            if env.prog.fam[mi] == Some(LangFamily::Python) {
                t.py_exact
                    .entry(m.module_name.clone())
                    .or_default()
                    .push(mi as u32);
            }
        }
        t.create_static_slots(env);
        t
    }

    /// Graph node of a slot.
    pub fn slot_node(&self, slot: u32) -> u32 {
        self.slot_base + slot
    }

    /// Slot index of a graph node, if it is a slot.
    pub fn node_slot(&self, node: u32) -> Option<u32> {
        node.checked_sub(self.slot_base)
            .filter(|s| (*s as usize) < self.slots.len())
    }

    pub fn n_nodes(&self) -> u32 {
        self.slot_base + self.slots.len() as u32
    }

    fn global_slot(&mut self, module: u32, name: &str) -> u32 {
        let name = self.names.intern(name);
        self.slots.get_or_create(SlotKey::Global { module, name })
    }

    /// Module-level names, exports, `global` stores and captured-variable stores are known
    /// before binding: create their slots with their stored values.
    fn create_static_slots(&mut self, env: &Env<'_, '_>) {
        let prog = env.prog;
        for (mi, m) in prog.mods.iter().enumerate() {
            let mi = mi as u32;
            let Some(body) = prog.gfn(mi, 0) else {
                continue;
            };
            for b in &m.bindings {
                if let BindingTarget::Value { value } = b.target
                    && let Some(n) = prog.node(body, value)
                {
                    let s = self.global_slot(mi, &b.name);
                    self.slots.add_static_source(s, n);
                }
            }
            for e in &m.exports {
                if let ExportTarget::Value { value } = e.target
                    && let Some(n) = prog.node(body, value)
                {
                    let s = self.global_slot(mi, &e.name);
                    self.slots.add_static_source(s, n);
                }
            }
            for fi in 0..m.functions.len() as u32 {
                let Some(g) = prog.gfn(mi, fi) else { continue };
                let f = prog.func(g);
                for st in &f.stores {
                    let Some(vn) = prog.node(g, st.value) else {
                        continue;
                    };
                    match &st.target {
                        StoreTarget::Global { name } => {
                            let s = self.global_slot(mi, name);
                            self.slots.add_static_source(s, vn);
                        }
                        StoreTarget::Capture { capture } => {
                            if let Some(s) = self.capture_slot(env, g, *capture) {
                                self.slots.add_static_source(s, vn);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    /// The slot of a captured variable: keyed by the outer function and the name.
    pub fn capture_slot(&mut self, env: &Env<'_, '_>, g: u32, capture: u32) -> Option<u32> {
        let prog = env.prog;
        let f = prog.func(g);
        let cap = f.captures.get(capture as usize)?;
        let m = prog.fn_module(g);
        let outer = match cap.outer {
            Some((of, _)) => prog.gfn(m, of)?,
            None => return Some(self.global_slot(m, &cap.name)),
        };
        let name = self.names.intern(&cap.name);
        Some(
            self.slots
                .get_or_create(SlotKey::Capture { func: outer, name }),
        )
    }

    /// Python modules of the scan an absolute dotted name refers to.
    ///
    /// A module matches by its full name or by a dotted suffix (`src.app.models` matches
    /// `app.models`: `src` is a source root). A one-segment name (`import json`) matches a
    /// longer module name only from a plausible source root: the dropped prefix is not a
    /// package of the scan and the importer lives under it, so a scan module `pkg/json.py`
    /// never captures an import of a library of the same name.
    ///
    /// The name of a module the interpreter has loaded already matches none, unless it has the
    /// leading dot of a relative import (`.io`): then it is the full name of the module meant.
    pub fn py_modules(
        &mut self,
        env: &Env<'_, '_>,
        spec: &str,
        importer: u32,
    ) -> SmallVec<[u32; 2]> {
        let prog = env.prog;
        let Some(cands) = prog.py_suffix.get(spec) else {
            let own = spec.strip_prefix('.').filter(|s| is_loaded_at_startup(s));
            return own
                .and_then(|name| self.py_module_exact(name))
                .unwrap_or_default();
        };
        if is_loaded_at_startup(spec) {
            return SmallVec::new();
        }
        if let Some(r) = self.py_cache.get(&importer).and_then(|c| c.get(spec)) {
            return r.clone();
        }
        let mut out: SmallVec<[u32; 2]> = SmallVec::new();
        let imp_name = prog
            .mods
            .get(importer as usize)
            .map(|m| m.module_name.as_str())
            .unwrap_or("");
        let single = !spec.contains('.');
        let plausible = |m: u32| -> bool {
            let name = prog.module(m).module_name.as_str();
            if name == spec || !single {
                return true;
            }
            let Some(prefix) = name.strip_suffix(spec).and_then(|p| p.strip_suffix('.')) else {
                return false;
            };
            !self.py_exact.contains_key(prefix)
                && imp_name
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('.'))
        };
        let cands: Vec<u32> = cands.iter().copied().filter(|&m| plausible(m)).collect();
        {
            let rank = |m: u32| {
                let md = prog.module(m);
                let exact = md.module_name == spec;
                let common = common_prefix_segments(&md.module_name, imp_name);
                (!exact, std::cmp::Reverse(common))
            };
            let mut sorted: Vec<u32> = cands;
            sorted.sort_by(|a, b| {
                rank(*a).cmp(&rank(*b)).then_with(|| {
                    let (ma, mb) = (prog.module(*a), prog.module(*b));
                    ma.module_name
                        .len()
                        .cmp(&mb.module_name.len())
                        .then_with(|| ma.path.cmp(&mb.path))
                })
            });
            if let Some(&best) = sorted.first() {
                let best_rank = rank(best);
                let limit = env.max_modules();
                for m in sorted {
                    if rank(m) == best_rank {
                        if out.len() < limit {
                            out.push(m);
                        } else {
                            env.hits.note(Bound::EqualModules, importer);
                        }
                    }
                }
            }
        }
        self.py_cache
            .entry(importer)
            .or_default()
            .insert(spec.to_string(), out.clone());
        out
    }

    /// Python module with exactly this dotted name (no suffix matching). The empty name is that
    /// of the folder the scan starts in, whose code is the `__init__.py` there.
    pub fn py_module_exact(&self, name: &str) -> Option<SmallVec<[u32; 2]>> {
        self.py_exact.get(name).cloned()
    }

    /// Python modules of the scan that `from package import ...` in module `importer` takes names
    /// from.
    ///
    /// The folder the scan starts in may be a package itself, and it has no name there: the
    /// package of `from . import views` in one of its files, or of `from .. import views` one
    /// folder down, is the empty name. That is this folder and no other one.
    pub fn py_package(
        &mut self,
        env: &Env<'_, '_>,
        package: &str,
        importer: u32,
    ) -> SmallVec<[u32; 2]> {
        match package {
            "" => self.py_module_exact("").unwrap_or_default(),
            _ => self.py_modules(env, package, importer),
        }
    }

    /// Python modules of the scan that `from package import name` in module `importer` means
    /// when the package itself has no such name: its submodules. See [`Tables::py_package`].
    pub fn py_submodules(
        &mut self,
        env: &Env<'_, '_>,
        package: &str,
        name: &str,
        importer: u32,
    ) -> SmallVec<[u32; 2]> {
        match package {
            "" => self.py_module_exact(name).unwrap_or_default(),
            _ => self.py_modules(env, &format!("{package}.{name}"), importer),
        }
    }

    /// Whether path `p` is a dotted suffix of a Python module name of the scan (a key of
    /// [`Program::py_suffix`]), remembered per path: path strings and the program never change.
    pub fn is_py_suffix(&mut self, env: &Env<'_, '_>, p: PathId) -> bool {
        const NO: u8 = 1;
        const YES: u8 = 2;
        match self.py_suffix_of.get(p as usize) {
            Some(&NO) => return false,
            Some(&YES) => return true,
            _ => {}
        }
        let found = env.prog.py_suffix.contains_key(self.paths.get(p));
        if (p as usize) < self.paths.len() {
            if self.py_suffix_of.len() <= p as usize {
                self.py_suffix_of.resize(self.paths.len(), 0);
            }
            self.py_suffix_of[p as usize] = if found { YES } else { NO };
        }
        found
    }

    /// JS/TS modules of the scan a specifier refers to. `None` for external libraries; an
    /// empty list for a relative specifier with no file in the scan.
    pub fn js_modules(
        &mut self,
        env: &Env<'_, '_>,
        spec: &str,
        importer: u32,
    ) -> Option<SmallVec<[u32; 2]>> {
        if let Some(r) = self.js_cache.get(&importer).and_then(|c| c.get(spec)) {
            return r.clone();
        }
        let prog = env.prog;
        let imp_path = prog
            .mods
            .get(importer as usize)
            .map(|m| m.path.as_str())
            .unwrap_or("");
        let r = if spec == "." || spec == ".." || spec.starts_with("./") || spec.starts_with("../")
        {
            let dir = imp_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            let joined = if dir.is_empty() {
                spec.to_string()
            } else {
                format!("{dir}/{spec}")
            };
            Some(match normalize(&joined) {
                Some(p) => self.js_candidates(env, &p),
                None => SmallVec::new(),
            })
        } else if let Some(rest) = spec.strip_prefix('/') {
            Some(match normalize(rest) {
                Some(p) => self.js_candidates(env, &p),
                None => SmallVec::new(),
            })
        } else if let Some(found) = self.js_alias_modules(env, spec, importer) {
            Some(found)
        } else if let Some(rest) = spec.strip_prefix("@/").or_else(|| spec.strip_prefix("~/")) {
            let found = normalize(rest)
                .map(|p| self.js_alias_candidates(env, &p))
                .unwrap_or_default();
            if found.is_empty() { None } else { Some(found) }
        } else {
            None
        };
        self.js_cache
            .entry(importer)
            .or_default()
            .insert(spec.to_string(), r.clone());
        r
    }

    fn js_candidates(&self, env: &Env<'_, '_>, p: &str) -> SmallVec<[u32; 2]> {
        let by = &env.prog.js_by_path;
        let mut out: SmallVec<[u32; 2]> = SmallVec::new();
        if let Some(&m) = by.get(p) {
            out.push(m);
            return out;
        }
        for ext in JS_EXTS {
            if let Some(&m) = by.get(format!("{p}{ext}").as_str()) {
                out.push(m);
                return out;
            }
        }
        for src in JS_SOURCE_EXTS {
            if let Some(stem) = p.strip_suffix(src) {
                for ext in JS_EXTS {
                    if let Some(&m) = by.get(format!("{stem}{ext}").as_str()) {
                        out.push(m);
                        return out;
                    }
                }
            }
        }
        for ext in JS_EXTS {
            let cand = if p.is_empty() {
                format!("index{ext}")
            } else {
                format!("{p}/index{ext}")
            };
            if let Some(&m) = by.get(cand.as_str()) {
                out.push(m);
                return out;
            }
        }
        out
    }

    /// A bare specifier through the project's path aliases (`compilerOptions.paths` and
    /// `baseUrl`): the aliases of the configuration nearest to the importer first, then the most
    /// specific pattern; each alias's targets in order. The first target that is a module of
    /// the scan wins; `None` when no alias resolves the specifier.
    fn js_alias_modules(
        &mut self,
        env: &Env<'_, '_>,
        spec: &str,
        importer: u32,
    ) -> Option<SmallVec<[u32; 2]>> {
        let aliases = &env.opts.path_aliases;
        if aliases.is_empty() {
            return None;
        }
        let list = self.alias_list(env, importer);
        if let Some(r) = self.alias_answers.get(&list).and_then(|a| a.get(spec)) {
            return r.clone();
        }
        let mut cands: Vec<(usize, usize, usize, &str)> = Vec::new();
        for &i in self
            .alias_lists
            .get(list as usize)
            .map_or(&[][..], Vec::as_slice)
        {
            let i = i as usize;
            if let Some(cap) = aliases[i].capture(spec) {
                cands.push((aliases[i].scope.len(), aliases[i].specificity(), i, cap));
            }
        }
        cands.sort_by(|x, y| y.0.cmp(&x.0).then(y.1.cmp(&x.1)).then(x.2.cmp(&y.2)));
        let mut answer = None;
        // The aliases and targets past the bounds are not tried; that matters only when none
        // tried resolves the specifier.
        let mut cut_targets = false;
        'tries: for &(_, _, i, cap) in cands.iter().take(MAX_ALIAS_TRIES) {
            cut_targets |= aliases[i].targets.len() > MAX_ALIAS_TARGETS;
            for target in aliases[i].targets.iter().take(MAX_ALIAS_TARGETS) {
                let Some(p) = normalize(&target.replacen('*', cap, 1)) else {
                    continue;
                };
                let found = self.js_candidates(env, &p);
                if !found.is_empty() {
                    answer = Some(found);
                    break 'tries;
                }
            }
        }
        if answer.is_none() {
            if cands.len() > MAX_ALIAS_TRIES {
                env.hits.note(Bound::AliasTries, importer);
            }
            if cut_targets {
                env.hits.note(Bound::AliasTargets, importer);
            }
        }
        self.alias_answers
            .entry(list)
            .or_default()
            .insert(spec.to_string(), answer.clone());
        answer
    }

    /// The index in `alias_lists` of the aliases that apply to module `importer`.
    fn alias_list(&mut self, env: &Env<'_, '_>, importer: u32) -> u32 {
        const UNSET: u32 = u32::MAX;
        if let Some(&l) = self.alias_list_of.get(importer as usize)
            && l != UNSET
        {
            return l;
        }
        let path = env
            .prog
            .mods
            .get(importer as usize)
            .map(|m| m.path.as_str())
            .unwrap_or("");
        let list: Vec<u32> = env
            .opts
            .path_aliases
            .iter()
            .enumerate()
            .filter(|(_, a)| a.applies_to(path))
            .map(|(i, _)| i as u32)
            .collect();
        let id = match self.alias_list_ids.get(&list) {
            Some(&id) => id,
            None => {
                let id = self.alias_lists.len() as u32;
                self.alias_lists.push(list.clone());
                self.alias_list_ids.insert(list, id);
                id
            }
        };
        if (importer as usize) < env.prog.mods.len() {
            if self.alias_list_of.len() <= importer as usize {
                self.alias_list_of.resize(env.prog.mods.len(), UNSET);
            }
            self.alias_list_of[importer as usize] = id;
        }
        id
    }

    /// `@/x` style aliases: a unique module whose path, without extension, ends with `/x` (or
    /// `/x/index`).
    fn js_alias_candidates(&self, env: &Env<'_, '_>, p: &str) -> SmallVec<[u32; 2]> {
        if p.is_empty() {
            return SmallVec::new();
        }
        let mut found: Vec<u32> = Vec::new();
        let tails = [format!("/{p}"), format!("/{p}/index")];
        for (path, &m) in env.prog.js_by_path.iter() {
            let stem = JS_EXTS
                .iter()
                .find_map(|e| path.strip_suffix(e))
                .unwrap_or(path);
            if tails.iter().any(|t| stem.ends_with(t.as_str())) || stem == p {
                found.push(m);
            }
        }
        found.sort_unstable();
        found.dedup();
        if found.len() == 1 {
            found.into_iter().collect()
        } else {
            SmallVec::new()
        }
    }

    /// The remembered answer of a top-level resolution, if it still holds.
    fn recall(&self, r: Option<&Remembered>) -> Option<Res> {
        r.filter(|r| r.globals == self.slots.globals() && self.guard.active.is_empty())
            .map(|r| r.res.clone())
    }

    /// Run a resolution from the top level: its answer, and whether it may be remembered (see
    /// [`Remembered`]).
    fn resolve_from_top(
        &mut self,
        resolve: impl FnOnce(&mut Tables) -> Res,
    ) -> (Res, Option<Remembered>) {
        let top = self.guard.active.is_empty();
        let outer_cut = std::mem::take(&mut self.guard.cut);
        let too_long = self.paths.too_long;
        let res = resolve(self);
        let clean = top && !self.guard.cut && self.paths.too_long == too_long;
        self.guard.cut |= outer_cut;
        let remembered = clean.then(|| Remembered {
            res: res.clone(),
            globals: self.slots.globals(),
        });
        (res, remembered)
    }

    /// The stages that resolve names in bulk are done: forget the remembered answers and the
    /// paths derived by name id (see [`Remembered`] and [`PathTable::member_canonical`]).
    pub fn binding_done(&mut self) {
        self.global_answers = FxHashMap::default();
        self.import_answers = FxHashMap::default();
        self.given_by_callers = None;
        self.paths.forget_named_derivations();
    }

    /// What an import binding refers to.
    pub fn resolve_import(&mut self, env: &Env<'_, '_>, m: u32, imp: u32, depth: u32) -> Res {
        if depth > 0 {
            return self.import_uncached(env, m, imp, depth);
        }
        if let Some(res) = self.recall(self.import_answers.get(&(m, imp))) {
            return res;
        }
        let (res, remembered) = self.resolve_from_top(|t| t.import_uncached(env, m, imp, 0));
        if let Some(r) = remembered {
            self.import_answers.insert((m, imp), r);
        }
        res
    }

    fn import_uncached(&mut self, env: &Env<'_, '_>, m: u32, imp: u32, depth: u32) -> Res {
        let prog = env.prog;
        let Some(import) = prog.mods.get(m as usize).and_then(|md| md.import(imp)) else {
            return Res::default();
        };
        if depth > env.max_depth() {
            env.hits.note(Bound::ResolutionDepth, m);
            self.guard.cut = true;
            return Res {
                partial: true,
                ..Res::path(UNKNOWN)
            };
        }
        let cap = env.cap();
        let mut res = Res {
            as_type: prog.module(m).type_only_imports.binary_search(&imp).is_ok(),
            ..Res::default()
        };
        match prog.fam[m as usize] {
            Some(LangFamily::Python) => match import.kind {
                ImportKind::Star => {}
                ImportKind::Member => {
                    let member = import.member.as_deref().unwrap_or(&import.local);
                    let mods = self.py_package(env, &import.module, m);
                    if !mods.is_empty() {
                        for md in mods {
                            let r = self.resolve_member(env, md, member, depth + 1);
                            res.absorb(r, cap);
                        }
                    }
                    if res.is_empty() {
                        let subs = self.py_submodules(env, &import.module, member, m);
                        for s in subs {
                            res.facts.add_ent(Ent::Module(s), cap);
                        }
                    }
                    if res.is_empty() {
                        // Without a package name the path starts with a dot, so what the scan
                        // does not have is never read as a library.
                        let full = format!("{}.{}", import.module, member);
                        let p = self.paths.intern(&full);
                        res.facts.add_path(p, cap);
                    }
                }
                _ => {
                    let local = import.local.as_str();
                    let target = if import.module == local
                        || import.module.starts_with(&format!("{local}."))
                    {
                        local
                    } else {
                        import.module.as_str()
                    };
                    let mods = self.py_modules(env, target, m);
                    for md in &mods {
                        res.facts.add_ent(Ent::Module(*md), cap);
                    }
                    if mods.is_empty() {
                        let p = self.paths.intern(target);
                        res.facts.add_path(p, cap);
                    }
                }
            },
            Some(LangFamily::Js) => match self.js_modules(env, &import.module, m) {
                None => {
                    if let Some(p) = self.js_library_path(env, import) {
                        res.facts.add_path(p, cap);
                    }
                }
                Some(mods) if mods.is_empty() => {
                    res.facts.add_path(UNKNOWN, cap);
                }
                Some(mods) => {
                    for md in mods {
                        let r = self.js_import_from(env, md, import.kind, import, depth);
                        res.absorb(r, cap);
                    }
                    // A bare specifier resolved through a project path alias keeps its library
                    // API path too: the scanned project's own configuration cannot turn a
                    // library import (`child_process`) into a harmless local module.
                    if is_bare_specifier(&import.module)
                        && let Some(p) = self.js_library_path(env, import)
                    {
                        res.facts.add_path(p, cap);
                    }
                }
            },
            None => {}
        }
        res
    }

    /// The API path a JavaScript import of a library binds: the module, or its member.
    fn js_library_path(
        &mut self,
        env: &Env<'_, '_>,
        import: &hunterkai_ir::Import,
    ) -> Option<PathId> {
        let root = self.paths.intern(&import.module);
        let p = match import.kind {
            ImportKind::Member => {
                let member = import.member.as_deref().unwrap_or(&import.local);
                self.paths.append(root, member)
            }
            ImportKind::Star => None,
            _ => Some(root),
        }?;
        Some(self.paths.canonical(env.specs, LangFamily::Js, p))
    }

    fn js_import_from(
        &mut self,
        env: &Env<'_, '_>,
        md: u32,
        kind: ImportKind,
        import: &hunterkai_ir::Import,
        depth: u32,
    ) -> Res {
        let cap = env.cap();
        let star_value = self.has_value_export(env, md, "*");
        match kind {
            ImportKind::Star => Res::default(),
            ImportKind::Namespace => Res::ent(Ent::Module(md)),
            ImportKind::Require | ImportKind::Module => {
                if star_value {
                    let s = self.global_slot(md, "*");
                    let mut r = Res::default();
                    r.nodes.push(self.slot_node(s));
                    r
                } else {
                    Res::ent(Ent::Module(md))
                }
            }
            ImportKind::Default => {
                let r = self.resolve_export(env, md, "default", depth + 1);
                if !r.is_empty() {
                    return r;
                }
                if star_value {
                    let s = self.global_slot(md, "*");
                    let mut r = Res::default();
                    r.nodes.push(self.slot_node(s));
                    r
                } else {
                    Res::ent(Ent::Module(md))
                }
            }
            ImportKind::Member => {
                let member = import.member.as_deref().unwrap_or(&import.local);
                let mut r = self.resolve_export(env, md, member, depth + 1);
                if r.is_empty() && star_value {
                    let r2 = self.cjs_member(env, md, member);
                    r.absorb(r2, cap);
                }
                r
            }
        }
    }

    /// `module.exports = { a, b }` then `const { a } = require(...)`: the member of the
    /// exported object.
    fn cjs_member(&mut self, env: &Env<'_, '_>, md: u32, member: &str) -> Res {
        let prog = env.prog;
        let mut r = Res::default();
        let Some(body) = prog.gfn(md, 0) else {
            return r;
        };
        let name = self.names.intern(member);
        let module = prog.module(md);
        for e in &module.exports {
            if e.name != "*" {
                continue;
            }
            let ExportTarget::Value { value } = e.target else {
                continue;
            };
            let Some(n) = prog.node(body, value) else {
                continue;
            };
            let mut is_shown = false;
            if let Some(v) = prog.value(n)
                && let ValueKind::Container { entries, .. } = &v.kind
            {
                for en in entries {
                    if let Some(hunterkai_ir::EntryKey::Name { name: k }) = &en.key
                        && k == member
                        && let Some(vn) = prog.node(body, en.value)
                    {
                        is_shown = true;
                        if !r.nodes.contains(&vn) {
                            r.nodes.push(vn);
                        }
                    }
                }
            }
            r.partial |= !is_shown;
            let s = self.slots.get_or_create(SlotKey::Obj { node: n, name });
            let sn = self.slot_node(s);
            if !r.nodes.contains(&sn) {
                r.nodes.push(sn);
            }
        }
        r
    }

    fn has_value_export(&self, env: &Env<'_, '_>, md: u32, name: &str) -> bool {
        env.prog.exports_by_name[md as usize]
            .get(name)
            .is_some_and(|ix| {
                ix.iter().any(|&i| {
                    matches!(
                        env.prog.module(md).exports[i as usize].target,
                        ExportTarget::Value { .. }
                    )
                })
            })
    }

    /// A module-level binding of `m` by name (functions, classes, values, imports).
    pub fn resolve_binding(&mut self, env: &Env<'_, '_>, m: u32, name: &str, depth: u32) -> Res {
        let prog = env.prog;
        let cap = env.cap();
        let mut res = Res::default();
        let Some(idx) = prog.bindings_by_name[m as usize].get(name).cloned() else {
            return res;
        };
        for i in idx {
            let b = &prog.module(m).bindings[i as usize];
            match b.target {
                BindingTarget::Function { func } => {
                    if let Some(g) = prog.gfn(m, func) {
                        res.facts.add_ent(Ent::Func(g), cap);
                    }
                }
                BindingTarget::Class { class } => {
                    if let Some(c) = prog.gclass(m, class) {
                        res.facts.add_ent(Ent::Class(c), cap);
                    }
                }
                BindingTarget::Value { .. } => {
                    let s = self.global_slot(m, name);
                    let sn = self.slot_node(s);
                    if !res.nodes.contains(&sn) {
                        res.nodes.push(sn);
                    }
                }
                BindingTarget::Import { import } => {
                    let r = self.resolve_import(env, m, import, depth + 1);
                    res.absorb(r, cap);
                }
            }
        }
        res
    }

    /// Python `from x import *` fallbacks for a name.
    fn resolve_star(&mut self, env: &Env<'_, '_>, m: u32, name: &str, depth: u32) -> Res {
        let prog = env.prog;
        let cap = env.cap();
        let mut res = Res::default();
        let stars: Vec<Text> = prog
            .module(m)
            .imports
            .iter()
            .filter(|i| i.kind == ImportKind::Star && i.func == 0)
            .map(|i| i.module.clone())
            .collect();
        for spec in stars {
            let mods = self.py_package(env, &spec, m);
            if mods.is_empty() {
                let p = self.paths.intern(&format!("{spec}.{name}"));
                res.facts.add_path(p, cap);
            } else {
                for md in mods {
                    if md == m {
                        continue;
                    }
                    let r = self.resolve_member(env, md, name, depth + 1);
                    res.absorb(r, cap);
                }
            }
        }
        res
    }

    /// The cached answer of [`Tables::resolve_member`] for module `m` and the name interned as
    /// `name_id`, if a complete one was computed: what `resolve_member` would return, without
    /// its work.
    pub fn member_cached(&self, m: u32, name_id: u32) -> Option<&Res> {
        self.member_cache.get(&(m, name_id))
    }

    /// Attribute `name` of module object `m` (Python module attribute, JS namespace member).
    ///
    /// Star imports and re-exports may form cycles: a lookup already on the stack is cut, and
    /// an answer computed under a cut is not cached, so a later lookup starting elsewhere still
    /// sees every path.
    pub fn resolve_member(&mut self, env: &Env<'_, '_>, m: u32, name: &str, depth: u32) -> Res {
        if depth > env.max_depth() {
            env.hits.note(Bound::ResolutionDepth, m);
            self.guard.cut = true;
            return Res::cut(true);
        }
        let name_id = self.names.intern(name);
        if let Some(r) = self.member_cache.get(&(m, name_id)) {
            return r.clone();
        }
        let frame = (MEMBER, m, name_id);
        if !self.guard.enter(frame) {
            let out_of_steps = self.guard.out_of_steps();
            if out_of_steps {
                env.hits.note(Bound::ResolveSteps, m);
            }
            return Res::cut(out_of_steps);
        }
        let outer_cut = std::mem::take(&mut self.guard.cut);
        let res = self.member_uncached(env, m, name, depth);
        self.guard.leave(frame);
        let partial = self.guard.cut;
        self.guard.cut |= outer_cut;
        if !partial {
            self.member_cache.insert((m, name_id), res.clone());
        }
        res
    }

    fn member_uncached(&mut self, env: &Env<'_, '_>, m: u32, name: &str, depth: u32) -> Res {
        let prog = env.prog;
        match prog.fam[m as usize] {
            Some(LangFamily::Python) => {
                let mut r = self.resolve_binding(env, m, name, depth);
                if r.is_empty() {
                    r = self.resolve_star(env, m, name, depth);
                }
                if r.is_empty() {
                    let full = format!("{}.{}", prog.module(m).module_name, name);
                    if let Some(subs) = self.py_module_exact(&full) {
                        for s in subs {
                            r.facts.add_ent(Ent::Module(s), env.cap());
                        }
                    }
                }
                r
            }
            Some(LangFamily::Js) => self.resolve_export(env, m, name, depth),
            None => Res::default(),
        }
    }

    /// An exported name of JS module `m`, following re-exports (cycles cut, work bounded).
    pub fn resolve_export(&mut self, env: &Env<'_, '_>, m: u32, name: &str, depth: u32) -> Res {
        if depth > env.max_depth() {
            env.hits.note(Bound::ResolutionDepth, m);
            self.guard.cut = true;
            return Res::cut(true);
        }
        let frame = (EXPORT, m, self.names.intern(name));
        if !self.guard.enter(frame) {
            let out_of_steps = self.guard.out_of_steps();
            if out_of_steps {
                env.hits.note(Bound::ResolveSteps, m);
            }
            return Res::cut(out_of_steps);
        }
        let res = self.export_unguarded(env, m, name, depth);
        self.guard.leave(frame);
        res
    }

    fn export_unguarded(&mut self, env: &Env<'_, '_>, m: u32, name: &str, depth: u32) -> Res {
        let prog = env.prog;
        let cap = env.cap();
        let mut res = Res::default();
        let module = prog.module(m);
        let direct: Vec<u32> = prog.exports_by_name[m as usize]
            .get(name)
            .cloned()
            .unwrap_or_default();
        let is_type = |i: u32| module.type_only_exports.binary_search(&i).is_ok();
        for i in direct {
            let e = &module.exports[i as usize];
            res.as_type |= is_type(i);
            match &e.target {
                ExportTarget::Local { name: local } => {
                    let r = self.resolve_binding(env, m, local, depth + 1);
                    res.absorb(r, cap);
                }
                ExportTarget::Value { .. } => {
                    let s = self.global_slot(m, name);
                    let sn = self.slot_node(s);
                    if !res.nodes.contains(&sn) {
                        res.nodes.push(sn);
                    }
                }
                ExportTarget::ReExport {
                    module: spec,
                    member,
                } => match self.js_modules(env, spec, m) {
                    None => {
                        let root = self.paths.intern(spec);
                        let p = match member {
                            Some(mb) => self.paths.append(root, mb),
                            None => Some(root),
                        };
                        if let Some(p) = p {
                            res.facts.add_path(p, cap);
                        }
                    }
                    Some(mods) => {
                        for md in mods {
                            let r = match member {
                                Some(mb) => self.resolve_export(env, md, mb, depth + 1),
                                None => Res::ent(Ent::Module(md)),
                            };
                            res.absorb(r, cap);
                        }
                    }
                },
            }
        }
        if res.is_empty() && name != "default" && name != "*" {
            let stars: Vec<(u32, Text)> = (0u32..)
                .zip(&module.exports)
                .filter_map(|(i, e)| match &e.target {
                    ExportTarget::ReExport {
                        module,
                        member: None,
                    } if e.name == "*" => Some((i, module.clone())),
                    _ => None,
                })
                .collect();
            for (i, spec) in stars {
                if let Some(mods) = self.js_modules(env, &spec, m) {
                    for md in mods {
                        if md != m {
                            let mut r = self.resolve_export(env, md, name, depth + 1);
                            r.as_type |= !r.is_empty() && is_type(i);
                            res.absorb(r, cap);
                        }
                    }
                }
            }
        }
        res
    }

    /// A name read in a function of `m` that no enclosing function binds.
    pub fn resolve_global(&mut self, env: &Env<'_, '_>, m: u32, name: &str) -> Res {
        if let Some(res) = self.recall(self.global_answers.get(&m).and_then(|a| a.get(name))) {
            return res;
        }
        let (res, remembered) = self.resolve_from_top(|t| t.global_uncached(env, m, name));
        if let Some(r) = remembered {
            self.global_answers
                .entry(m)
                .or_default()
                .insert(name.to_string(), r);
        }
        res
    }

    fn global_uncached(&mut self, env: &Env<'_, '_>, m: u32, name: &str) -> Res {
        let cap = env.cap();
        let mut r = self.resolve_binding(env, m, name, 0);
        // A module-level name assigned only from functions (`global x; x = v`).
        if let Some(nid) = self.names.lookup(name)
            && let Some(s) = self.slots.get(&SlotKey::Global {
                module: m,
                name: nid,
            })
        {
            let sn = self.slot_node(s);
            if !r.nodes.contains(&sn) {
                r.nodes.push(sn);
            }
        }
        if r.is_empty() && env.prog.fam[m as usize] == Some(LangFamily::Python) {
            r = self.resolve_star(env, m, name, 0);
        }
        if r.is_empty() {
            // A builtin or an implicit global: its own name is its API path.
            let p = self.paths.intern(name);
            r.facts.add_path(p, cap);
            if env.prog.fam[m as usize] == Some(LangFamily::Python) {
                let b = self.paths.intern(&format!("builtins.{name}"));
                r.facts.add_path(b, cap);
            }
        }
        r
    }

    /// Resolution of a `Global`, `Import` or `Capture` value; `None` for other kinds.
    pub fn resolve_value(&mut self, env: &Env<'_, '_>, node: u32) -> Option<Res> {
        let prog = env.prog;
        let v = prog.value(node)?;
        let g = prog.value_fn[node as usize];
        let m = prog.fn_module(g);
        match &v.kind {
            ValueKind::Global { name } => Some(self.resolve_global(env, m, name)),
            ValueKind::Import { import } => Some(self.resolve_import(env, m, *import, 0)),
            ValueKind::Capture { capture } => {
                let f = prog.func(g);
                let cap = f.captures.get(*capture as usize)?;
                let mut r = Res::default();
                match cap.outer {
                    Some((of, ov)) => {
                        if let Some(og) = prog.gfn(m, of)
                            && let Some(on) = prog.node(og, ov)
                        {
                            r.nodes.push(on);
                        }
                        if let Some(s) = self.capture_slot(env, g, *capture) {
                            r.nodes.push(self.slot_node(s));
                        }
                    }
                    None => {
                        r = self.resolve_global(env, m, &cap.name);
                    }
                }
                Some(r)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_paths() {
        assert_eq!(normalize("src/a/../b/./c").as_deref(), Some("src/b/c"));
        assert_eq!(normalize("../x"), None);
        assert_eq!(normalize("a//b").as_deref(), Some("a/b"));
    }

    #[test]
    fn resolution_table_reads_like_a_map() {
        let mut t = ResTable::with_values(6);
        let r = |p: PathId| Res::path(p);
        t.insert(1, r(10));
        t.insert(4, r(40));
        t.insert(9, r(90)); // outside the table: ignored
        t.insert(4, r(41)); // a second resolution replaces the first
        assert_eq!(t.get(&1).map(|x| x.facts.paths.to_vec()), Some(vec![10]));
        assert_eq!(t.get(&4).map(|x| x.facts.paths.to_vec()), Some(vec![41]));
        assert!(t.get(&0).is_none());
        assert!(t.get(&9).is_none());
        assert!(t.get(&u32::MAX).is_none());
        let nodes: Vec<u32> = t.iter().map(|(n, _)| n).collect();
        assert_eq!(nodes, vec![1, 4]);
    }

    #[test]
    fn names_that_resolve_to_the_same_share_the_resolution() {
        let mut t = ResTable::with_values(6);
        let to = |p: PathId, node: u32| Res {
            nodes: SmallVec::from_slice(&[node]),
            ..Res::path(p)
        };
        // Recorded in any order, read in node order.
        for (node, res) in [(5, to(1, 7)), (0, to(1, 7)), (3, to(1, 8)), (2, to(2, 7))] {
            t.insert(node, res);
        }
        assert_eq!(t.distinct.len(), 3);
        t.settle();
        let all: Vec<(u32, Res)> = t.iter().map(|(n, r)| (n, r.clone())).collect();
        let want = [(0, to(1, 7)), (2, to(2, 7)), (3, to(1, 8)), (5, to(1, 7))];
        assert_eq!(all, want);
    }

    #[test]
    fn remembered_answers_give_way_to_a_new_module_level_slot() {
        use crate::testkit::{ModuleBuilder, specs};
        let mut m = ModuleBuilder::python("app/views.py");
        let f = m.func("view", &[]);
        let mut b = m.f(f);
        b.global("payload");
        let modules = vec![m.build()];
        let prog = Program::new(&modules);
        let specs = specs(&[]);
        let opts = FlowOptions::default();
        let env = Env {
            prog: &prog,
            specs: &specs,
            opts: &opts,
            hits: &HitLog::default(),
        };
        let mut t = Tables::new(&env);
        let first = t.resolve_global(&env, 0, "payload");
        assert!(first.nodes.is_empty());
        let paths: Vec<&str> = first.facts.paths.iter().map(|&p| t.paths.get(p)).collect();
        assert_eq!(paths, vec!["payload", "builtins.payload"]);
        let again = t.resolve_global(&env, 0, "payload");
        assert_eq!(again.facts, first.facts);
        // Another module assigns `app.views.payload`: the name now reads that slot too.
        let name = t.names.intern("payload");
        let slot = t.slots.get_or_create(SlotKey::Global { module: 0, name });
        let after = t.resolve_global(&env, 0, "payload");
        assert_eq!(after.nodes.as_slice(), &[t.slot_node(slot)]);
        t.binding_done();
        assert_eq!(t.resolve_global(&env, 0, "payload").nodes, after.nodes);
    }

    #[test]
    fn common_prefix() {
        assert_eq!(common_prefix_segments("src.app.views", "src.app.models"), 2);
        assert_eq!(
            common_prefix_segments("tests.app.models", "src.app.views"),
            0
        );
    }
}
