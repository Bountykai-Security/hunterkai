//! What the names of a Python module are bound to, where the program shows all of it.
//!
//! `ITEM_URL = "https://api.example.com/items/{}"` names a text, and the scan follows every
//! statement that gives the name another value, in the module or through it
//! (`links.ITEM_URL = url`). Code may change a name without such a statement, so a reader that
//! rules a finding out by the text a name holds asks [`values_of`]. It knows no value of a name
//!
//! * of a module with a star import, which binds whatever the other module has, over what the
//!   module had before, and of a module that could not be read as a whole;
//! * of a module that gets at its names without writing them: `globals()`, `exec`, `eval`, and
//!   `locals()` or `vars()` in its body;
//! * of a module that is used for anything but a name of it that is written: it is given to a
//!   call (`setattr(links, name, url)`, `configure(links)`), held in a list, or read through
//!   `__dict__`;
//! * that an object the scan does not know is given, which may be any module
//!   (`sys.modules[path].ITEM_URL = url`, `setattr(import_module(path), "ITEM_URL", url)`);
//! * at all, when a module that is loaded or looked up by a text may be given names that are not
//!   written (`setattr(sys.modules[path], name, url)`) or another object takes its place
//!   (`sys.modules[path] = links`), when the names of a module are reached through a function or
//!   a frame of it (`read.__globals__`), and when a name is written in letters that stand for
//!   others.
//!
//! Test code never runs in the application (`test_code`), so what it does to a module does not
//! count.

use hunterkai_core::LangFamily;
use hunterkai_ir::uses::Use;
use hunterkai_ir::{
    BindingTarget, Call, Const, Function, Import, ImportKind, StoreTarget, Text, ValueId, ValueKind,
};
use rustc_hash::FxHashSet;

use crate::calls::CallInfo;
use crate::facts::{Ent, Facts, NodeFacts, SlotKey};
use crate::graph::{Edge, EdgeKind};
use crate::program::Program;
use crate::resolve::{Env, Res, Tables};
use crate::sinks::{LandingWalk, Taint};
use crate::test_code::TestCode;

/// Python builtins that reach the names of the module around a call without writing them.
const REACH_MODULE: [&str; 3] = ["eval", "exec", "globals"];

/// Python builtins that do so in the body of the module only.
const REACH_BODY: [&str; 2] = ["locals", "vars"];

/// Attributes of a module object that give all of its names, or set one of them.
const ALL_NAMES: [&str; 2] = ["__dict__", "__setattr__"];

/// Attributes of a function or a frame that give all names of the module it is from.
const NAMES_AROUND: [&str; 2] = ["__globals__", "f_globals"];

/// The table of the modules that are loaded.
const LOADED: &str = "sys.modules";

/// Methods that put modules into it.
const PUT_IN: [&str; 3] = ["__setitem__", "setdefault", "update"];

/// The names of the Python modules of a program that something may change without a statement
/// that shows it.
#[derive(Default)]
pub(crate) struct ChangedNames {
    /// The modules that may be given any name.
    modules: FxHashSet<u32>,
    /// The names that an object is given that may be any module.
    names: FxHashSet<Text>,
    /// A module that is not known may be given any name.
    any: bool,
}

impl ChangedNames {
    pub fn gather(
        env: &Env<'_, '_>,
        t: &Tables,
        facts: &NodeFacts,
        calls: &[CallInfo<'_>],
    ) -> ChangedNames {
        let prog = env.prog;
        let tests = TestCode::new(prog, env.opts);
        let mut out = ChangedNames::default();
        for (m, module) in (0u32..).zip(&prog.mods) {
            let family = prog.fam.get(m as usize).copied().flatten();
            if family != Some(LangFamily::Python) || tests.module(m) {
                continue;
            }
            let is_open = !module.partial_ranges.is_empty()
                || module.imports.iter().any(|i| i.kind == ImportKind::Star);
            if is_open {
                out.modules.insert(m);
            }
            out.any |= module.respelled_names;
            for g in (0..module.functions.len() as u32).filter_map(|f| prog.gfn(m, f)) {
                let within = Within {
                    env,
                    t,
                    facts,
                    calls,
                    g,
                    f: prog.func(g),
                };
                within.read(m, &mut out);
            }
        }
        out
    }

    /// Whether the statements of the program show every value of `name` in module `m`.
    fn shows(&self, m: u32, name: &str) -> bool {
        !self.any && !self.modules.contains(&m) && !self.names.contains(name)
    }
}

/// One function of the program, for what it does to modules.
struct Within<'w, 'e, 's> {
    env: &'w Env<'e, 's>,
    t: &'w Tables,
    facts: &'w NodeFacts,
    calls: &'w [CallInfo<'w>],
    /// Its global id.
    g: u32,
    f: &'w Function,
}

impl Within<'_, '_, '_> {
    fn facts(&self, v: ValueId) -> Option<&Facts> {
        let node = self.env.prog.node(self.g, v)?;
        self.facts.get(node as usize)
    }

    /// Add to `out` what the function, one of module `m`, does.
    fn read(&self, m: u32, out: &mut ChangedNames) {
        let f = self.f;
        for v in &f.values {
            let name = match &v.kind {
                ValueKind::Field { name, .. } => {
                    out.any |= NAMES_AROUND.contains(&name.as_str());
                    continue;
                }
                ValueKind::Global { name } => name,
                ValueKind::Capture { capture } => match f.captures.get(*capture as usize) {
                    Some(c) if c.outer.is_none() => &c.name,
                    _ => continue,
                },
                _ => continue,
            };
            let name = name.as_str();
            if REACH_MODULE.contains(&name) || (f.parent.is_none() && REACH_BODY.contains(&name)) {
                out.modules.insert(m);
            }
        }
        for s in &f.stores {
            match &s.target {
                StoreTarget::Field { base, name } => {
                    out.any |= self.is_table(*base);
                    if self.facts(*base).is_none_or(|x| x.ents.is_empty()) {
                        out.names.insert(name.clone());
                    }
                }
                StoreTarget::Index { base, .. } => out.any |= self.is_table(*base),
                StoreTarget::Global { .. } | StoreTarget::Capture { .. } => {}
            }
        }
        for c in &f.calls {
            let method = c.method.as_ref().map_or("", |m| m.as_str());
            out.any |= PUT_IN.contains(&method) && c.receiver.is_some_and(|r| self.is_table(r));
            // `setattr(module, "ITEM_URL", url)`, `module.__setattr__("ITEM_URL", url)`
            for pair in c.args.windows(2) {
                if let [name, value] = pair
                    && name.keyword.is_none()
                    && value.keyword.is_none()
                    && let Some(name) = self.text(name.value)
                {
                    out.names.insert(name.clone());
                }
            }
        }
        f.each_use(|v, how| {
            if !self.writes_name(how)
                && let Some(x) = self.facts(v)
            {
                out.modules.extend(x.ents.iter().filter_map(|e| match *e {
                    Ent::Module(m) => Some(m),
                    _ => None,
                }));
            }
            out.any |= !out.any && self.gives_names(how) && self.is_by_text(v);
        });
    }

    /// Whether a use of a module object reads, stores or calls a name of it that is written.
    fn writes_name(&self, how: Use) -> bool {
        let f = self.f;
        match how {
            Use::Part { of } => matches!(
                f.value(of).map(|v| &v.kind),
                Some(ValueKind::Field { name, .. }) if !ALL_NAMES.contains(&name.as_str())
            ),
            Use::StoredInto { store } => matches!(
                f.stores.get(store as usize).map(|s| &s.target),
                Some(StoreTarget::Field { .. })
            ),
            Use::Receiver { .. } => true,
            _ => false,
        }
    }

    /// Whether a use of a module that is loaded or looked up by a text may give it names that are
    /// not written: through `__dict__`, by `setattr`, or in a call that is no function of the
    /// scan. In one that is, the uses of its parameter say so.
    fn gives_names(&self, how: Use) -> bool {
        match how {
            Use::Part { of } => matches!(
                self.f.value(of).map(|v| &v.kind),
                Some(ValueKind::Field { name, .. }) if ALL_NAMES.contains(&name.as_str())
            ),
            Use::Argument { call, .. } => {
                let info = self.env.prog.gcall(self.g, call);
                let info = info.and_then(|gc| self.calls.get(gc as usize));
                let name = |c: &Call| c.args.get(1).and_then(|a| self.text(a.value));
                self.f.call(call).is_some_and(|c| match c.text.as_str() {
                    "getattr" | "hasattr" => false,
                    "setattr" => name(c).is_none(),
                    _ => info.is_none_or(|i| i.targets.is_empty()),
                })
            }
            _ => false,
        }
    }

    /// Whether value `v` may be the table of the modules that are loaded.
    fn is_table(&self, v: ValueId) -> bool {
        self.has_path(v, |path| path == LOADED)
    }

    /// Whether value `v` may be a module that is loaded or looked up by a text: something of the
    /// table of the loaded ones, or what a module loader of the spec packs gives.
    fn is_by_text(&self, v: ValueId) -> bool {
        self.has_path(v, |path| {
            let loader = |callee| {
                let specs = self.env.specs;
                specs.module_loader(LangFamily::Python, callee).is_some()
            };
            let from_table = path.strip_prefix(LOADED);
            from_table.is_some_and(|rest| rest.starts_with('.'))
                || path.strip_suffix("()").is_some_and(loader)
        })
    }

    fn has_path(&self, v: ValueId, is_one: impl Fn(&str) -> bool) -> bool {
        let paths = self.facts(v).map(|x| &x.paths);
        paths.is_some_and(|paths| paths.iter().any(|&p| is_one(self.t.paths.get(p))))
    }

    fn text(&self, v: ValueId) -> Option<&Text> {
        match self.f.value(v).map(|v| &v.kind) {
            Some(ValueKind::Const {
                value: Const::Str(s),
            }) => Some(s),
            _ => None,
        }
    }
}

/// The values that `n`, a name in a function or an attribute of a module (`links.ITEM_URL`),
/// may stand for: every value the program binds to it. `None` when it may stand for anything
/// else as well, for a name that comes to its module by more than one import, and for a variable
/// of an enclosing function, which that function may give another value once the inner one is
/// made.
pub(crate) fn values_of(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    n: u32,
    walk: &mut LandingWalk<'_>,
) -> Option<Vec<u32>> {
    let prog = env.prog;
    let g = *prog.value_fn.get(n as usize)?;
    let m = prog.fn_module(g);
    let changed = tn.landings.changed_names(env, walk.t, tn);
    match &prog.value(n)?.kind {
        ValueKind::Field { base, name } => {
            let of = prog.node(g, *base)?;
            let base = tn.st.res.get(&of)?;
            let is_module = match &prog.value(of)?.kind {
                ValueKind::Global { name } => {
                    changed.shows(m, name) && stored_under(tn, walk, m, name).is_empty()
                }
                ValueKind::Import { .. } => true,
                _ => false,
            };
            let is_other = base.partial || !base.nodes.is_empty() || !base.facts.paths.is_empty();
            if !is_module || is_other {
                return None;
            }
            let mut out = Vec::new();
            for e in &base.facts.ents {
                let Ent::Module(of) = *e else { return None };
                out.extend(own_values(prog, tn, changed, walk, of, name)?);
            }
            (!out.is_empty()).then_some(out)
        }
        ValueKind::Capture { capture } => {
            let c = prog.func(g).captures.get(*capture as usize)?;
            let is_global = c.outer.is_none();
            let r = tn.st.res.get(&n).filter(|_| is_global)?;
            global_values(prog, tn, changed, walk, m, &c.name, r)
        }
        ValueKind::Global { name } => {
            let r = tn.st.res.get(&n)?;
            global_values(prog, tn, changed, walk, m, name, r)
        }
        ValueKind::Import { import } => {
            let r = tn.st.res.get(&n)?;
            imported_values(prog, tn, changed, walk, prog.module(m).import(*import)?, r)
        }
        _ => None,
    }
}

/// Whether a name was resolved to values of the program and nothing else.
fn is_bound(r: &Res) -> bool {
    !r.partial && r.facts.ents.is_empty() && r.facts.paths.is_empty() && !r.nodes.is_empty()
}

/// The values of `name` in module `m`, where it was resolved to `r`.
fn global_values(
    prog: &Program<'_>,
    tn: &Taint<'_>,
    changed: &ChangedNames,
    walk: &mut LandingWalk<'_>,
    m: u32,
    name: &str,
    r: &Res,
) -> Option<Vec<u32>> {
    let module = prog.module(m);
    let bindings = prog.bindings_by_name.get(m as usize)?.get(name);
    let bindings = bindings.map_or(&[][..], Vec::as_slice);
    walk.spend(bindings.len());
    let mut imports = bindings.iter().filter_map(|&b| {
        let target = module.bindings.get(b as usize)?.target;
        match target {
            BindingTarget::Import { import } => module.import(import),
            _ => None,
        }
    });
    match imports.next() {
        None => own_values(prog, tn, changed, walk, m, name).filter(|_| is_bound(r)),
        // Nothing else gives the name of this module a value.
        Some(import)
            if bindings.len() == 1
                && changed.shows(m, name)
                && stored_under(tn, walk, m, name).is_empty() =>
        {
            imported_values(prog, tn, changed, walk, import, r)
        }
        Some(_) => None,
    }
}

/// The values of the name that `import` binds, which was resolved to `r`: those of the one
/// module it names, which binds the name itself.
fn imported_values(
    prog: &Program<'_>,
    tn: &Taint<'_>,
    changed: &ChangedNames,
    walk: &mut LandingWalk<'_>,
    import: &Import,
    r: &Res,
) -> Option<Vec<u32>> {
    let &[slot] = r.nodes.as_slice() else {
        return None;
    };
    let keys = &walk.t.slots.keys;
    let &SlotKey::Global { module: of, .. } = keys.get(walk.t.node_slot(slot)? as usize)? else {
        return None;
    };
    let named = prog.module(of).module_name.as_str();
    let parents = named.strip_suffix(import.module.as_str());
    let is_named = parents.is_some_and(|p| p.is_empty() || p.ends_with('.'));
    let member = import.member.as_ref().filter(|_| is_named && is_bound(r))?;
    own_values(prog, tn, changed, walk, of, member)
}

/// The values that module `m` itself binds to `name`, with those that the program stores under
/// the name of the module object.
fn own_values(
    prog: &Program<'_>,
    tn: &Taint<'_>,
    changed: &ChangedNames,
    walk: &mut LandingWalk<'_>,
    m: u32,
    name: &str,
) -> Option<Vec<u32>> {
    let module = prog.module(m);
    let bindings = prog.bindings_by_name.get(m as usize)?.get(name)?;
    walk.spend(bindings.len());
    let mut targets = bindings
        .iter()
        .map(|&b| module.bindings.get(b as usize).map(|b| b.target));
    let is_shown =
        changed.shows(m, name) && targets.all(|b| matches!(b, Some(BindingTarget::Value { .. })));
    let stored = stored_under(tn, walk, m, name);
    let values = stored
        .iter()
        .map(|e| (is_shown && e.kind == EdgeKind::Store).then_some(e.src));
    values.collect()
}

/// The edges into the slot of `name` in module `m`: one for each value it is given.
fn stored_under(tn: &Taint<'_>, walk: &mut LandingWalk<'_>, m: u32, name: &str) -> Vec<Edge> {
    let t = walk.t;
    let slot = t.names.lookup(name).and_then(|name| {
        let key = SlotKey::Global { module: m, name };
        t.slots.get(&key)
    });
    let slot = slot.map(|s| t.slot_node(s));
    walk.spend(slot.map_or(0, |s| tn.graph.in_degree(s)));
    let edges = slot.into_iter().flat_map(|s| tn.graph.in_edges(s));
    edges.map(|(_, e)| e).collect()
}
