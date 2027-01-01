//! Class hierarchies within the scan: base classes (resolved by name, before binding), method
//! resolution order, subclasses, the external API paths a class inherits from, the fields a
//! class declares, and the components that share field slots.

use hunterkai_core::LangFamily;
use hunterkai_ir::{FunctionKind, ValueKind};
use rustc_hash::FxHashMap;

use crate::bounds::Bound;
use crate::facts::{Ent, Facts, SlotKey};
use crate::paths::UNKNOWN;
use crate::program::Program;
use crate::resolve::{Env, Tables};

/// Static view of every class.
pub(crate) struct Hierarchy {
    /// Internal direct bases.
    pub bases: Vec<Vec<u32>>,
    /// The class first, then its ancestors in lookup order.
    pub mro: Vec<Vec<u32>>,
    /// Subclasses (all depths), sorted.
    pub desc: Vec<Vec<u32>>,
    /// External API paths of the class and its internal ancestors' external bases.
    pub ext: Vec<Facts>,
    /// Component of the inheritance graph (smallest class id in it).
    pub comp: Vec<u32>,
    /// Own methods by name id.
    pub methods: Vec<FxHashMap<u32, Vec<u32>>>,
    /// Own constructor (`__init__` or a `Constructor` function).
    pub ctor: Vec<Option<u32>>,
    /// Name id -> the own methods of that name of every class, sorted and unique: the
    /// candidates of a call matched by method name, without a walk over every class.
    pub by_name: FxHashMap<u32, Vec<u32>>,
}

/// Most classes one method resolution order lists; the bases past it are left out.
pub(crate) const MAX_MRO: usize = 64;
/// Most subclasses a class lists for dispatch on its instances; the subclasses past it are
/// left out.
const MAX_DESC: usize = 256;

fn find(parent: &mut [u32], mut x: u32) -> u32 {
    while parent[x as usize] != x {
        let p = parent[x as usize];
        parent[x as usize] = parent[p as usize];
        x = p;
    }
    x
}

impl Hierarchy {
    pub fn build(env: &Env<'_, '_>, t: &mut Tables) -> Hierarchy {
        let prog = env.prog;
        let n = prog.classes.len();
        let cap = env.cap();
        let mut bases = vec![Vec::new(); n];
        let mut direct_ext = vec![Facts::default(); n];
        let mut methods: Vec<FxHashMap<u32, Vec<u32>>> = vec![FxHashMap::default(); n];
        let mut ctor = vec![None; n];
        for (ci, info) in prog.classes.iter().enumerate() {
            let m = info.module;
            let cls = info.class;
            if let Some(g) = prog.gfn(m, cls.def_func) {
                for &b in &cls.bases {
                    let Some(bn) = prog.node(g, b) else { continue };
                    let f = static_facts(env, t, bn);
                    for e in &f.ents {
                        if let Ent::Class(bc) = e
                            && *bc as usize != ci
                            && !bases[ci].contains(bc)
                        {
                            bases[ci].push(*bc);
                        }
                    }
                    for &p in &f.paths {
                        if p != UNKNOWN && !t.paths.is_unknown_rooted(p) {
                            direct_ext[ci].add_path(p, cap);
                        }
                    }
                }
            }
            for &mf in &cls.methods {
                let Some(g) = prog.gfn(m, mf) else { continue };
                let f = prog.func(g);
                let name = t.names.intern(&f.name);
                let entry = methods[ci].entry(name).or_default();
                if !entry.contains(&g) {
                    entry.push(g);
                }
                let is_ctor = f.kind == FunctionKind::Constructor
                    || (prog.fam[m as usize] == Some(LangFamily::Python) && f.name == "__init__");
                if is_ctor && ctor[ci].is_none() {
                    ctor[ci] = Some(g);
                }
            }
        }
        // Method resolution order: depth-first, left to right, first occurrence wins.
        let mut mro = vec![Vec::new(); n];
        for (ci, out) in mro.iter_mut().enumerate() {
            let mut stack = vec![ci as u32];
            while let Some(c) = stack.pop() {
                if out.contains(&c) {
                    continue;
                }
                if out.len() >= MAX_MRO {
                    env.hits.note(Bound::MethodOrder, ci as u32);
                    continue;
                }
                out.push(c);
                for &b in bases[c as usize].iter().rev() {
                    stack.push(b);
                }
            }
        }
        let mut ext = vec![Facts::default(); n];
        for (e, order) in ext.iter_mut().zip(&mro) {
            for &a in order {
                e.merge(&direct_ext[a as usize], cap);
            }
        }
        let mut desc: Vec<Vec<u32>> = vec![Vec::new(); n];
        for (ci, order) in mro.iter().enumerate() {
            for &a in order.iter().skip(1) {
                let d = &mut desc[a as usize];
                if d.len() < MAX_DESC && !d.contains(&(ci as u32)) {
                    d.push(ci as u32);
                } else if d.len() >= MAX_DESC && !d.contains(&(ci as u32)) {
                    env.hits.note(Bound::ClassDescendants, a);
                }
            }
        }
        for d in &mut desc {
            d.sort_unstable();
        }
        let mut parent: Vec<u32> = (0..n as u32).collect();
        for (ci, bs) in bases.iter().enumerate() {
            for &b in bs {
                let (ra, rb) = (find(&mut parent, ci as u32), find(&mut parent, b));
                if ra != rb {
                    let (lo, hi) = if ra < rb { (ra, rb) } else { (rb, ra) };
                    parent[hi as usize] = lo;
                }
            }
        }
        let comp = (0..n as u32).map(|c| find(&mut parent, c)).collect();
        let by_name = methods_by_name(&methods);
        Hierarchy {
            bases,
            mro,
            desc,
            ext,
            comp,
            methods,
            ctor,
            by_name,
        }
    }

    /// The method `name` found first along the MRO of `class`.
    pub fn lookup(&self, class: u32, name: u32) -> Option<u32> {
        for &c in self.mro.get(class as usize)? {
            if let Some(fs) = self.methods[c as usize].get(&name)
                && let Some(&f) = fs.first()
            {
                return Some(f);
            }
        }
        None
    }

    /// True when `class` itself defines one method `name`, and no more.
    pub fn defines_once(&self, class: u32, name: u32) -> bool {
        let of_class = self.methods.get(class as usize);
        of_class.and_then(|m| m.get(&name)).map(Vec::len) == Some(1)
    }

    /// Possible targets of `inst.name(...)`: the inherited method, plus overrides in subclasses
    /// when the instance may belong to a subclass. Sorted, unique.
    pub fn dispatch(&self, class: u32, exact: bool, name: u32) -> Vec<u32> {
        let mut out: Vec<u32> = Vec::new();
        if let Some(f) = self.lookup(class, name) {
            out.push(f);
        }
        if !exact {
            for &d in self
                .desc
                .get(class as usize)
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                if let Some(fs) = self.methods[d as usize].get(&name) {
                    out.extend(fs.iter().copied());
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The lookup order of `class`, then those of its subclasses: the classes an object
    /// declared as `class` may be of. `None` when one of these lists was cut.
    pub fn lookup_orders(&self, class: u32) -> Option<impl Iterator<Item = &[u32]>> {
        let below = self.desc.get(class as usize)?;
        let orders = std::iter::once(class)
            .chain(below.iter().copied())
            .map(|c| self.mro[c as usize].as_slice());
        let whole = below.len() < MAX_DESC && orders.clone().all(|order| order.len() < MAX_MRO);
        whole.then_some(orders)
    }

    /// The constructor run by `C(...)`: the first one along the MRO.
    pub fn constructor(&self, class: u32) -> Option<u32> {
        self.mro
            .get(class as usize)?
            .iter()
            .find_map(|&c| self.ctor[c as usize])
    }

    /// The classes whose members an object may have when `class`'s constructor runs on it: the
    /// class and its ancestors, and, unless the object is known to be of exactly this class,
    /// its subclasses with their ancestors. Sorted, unique; `None` when a list of the hierarchy
    /// was cut.
    pub fn instance_classes(&self, class: u32, exact: bool) -> Option<Vec<u32>> {
        let mut out: Vec<u32> = self.whole_mro(class)?.to_vec();
        if !exact {
            let desc = self.desc.get(class as usize)?;
            if desc.len() >= MAX_DESC {
                return None;
            }
            for &d in desc {
                out.extend(self.whole_mro(d)?);
            }
        }
        out.sort_unstable();
        out.dedup();
        Some(out)
    }

    /// The lookup order of `class`, unless it was cut.
    fn whole_mro(&self, class: u32) -> Option<&[u32]> {
        self.mro
            .get(class as usize)
            .filter(|m| m.len() < MAX_MRO)
            .map(Vec::as_slice)
    }

    /// True when `class` is a subclass (at any depth) of `ancestor`.
    pub fn extends(&self, class: u32, ancestor: u32) -> bool {
        self.desc
            .get(ancestor as usize)
            .is_some_and(|d| d.binary_search(&class).is_ok())
    }

    /// The names of the fields `class` and its ancestors of the scan declare, bases first, each
    /// once. A class attribute of a Python class body counts (a library constructor may fill it
    /// by keyword); a JavaScript static field does not.
    pub fn declared_fields<'p>(&self, prog: &'p Program<'_>, class: u32) -> Vec<&'p str> {
        let mut out: Vec<&'p str> = Vec::new();
        for &c in self
            .mro
            .get(class as usize)
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .rev()
        {
            let Some(info) = prog.classes.get(c as usize) else {
                continue;
            };
            let js = prog.fam.get(info.module as usize).copied().flatten() == Some(LangFamily::Js);
            for f in &info.class.fields {
                if js && f.is_static {
                    continue;
                }
                if !out.contains(&f.name.as_str()) {
                    out.push(f.name.as_str());
                }
            }
        }
        out
    }

    /// Facts of an instance of `class`: the instance itself plus inherited external paths.
    pub fn instance_facts(&self, class: u32, exact: bool, cap: usize) -> Facts {
        let mut f = Facts::ent(Ent::Instance { class, exact });
        if let Some(e) = self.ext.get(class as usize) {
            f.merge(e, cap);
        }
        f
    }

    /// The own methods of this name of every internal class, sorted and unique.
    pub fn classes_with_method(&self, name: u32) -> &[u32] {
        self.by_name.get(&name).map_or(&[], Vec::as_slice)
    }
}

/// Name id -> every class's own methods of that name, each list sorted and unique.
fn methods_by_name(methods: &[FxHashMap<u32, Vec<u32>>]) -> FxHashMap<u32, Vec<u32>> {
    let mut out: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
    for own in methods {
        for (&name, fs) in own {
            out.entry(name).or_default().extend(fs.iter().copied());
        }
    }
    for fs in out.values_mut() {
        fs.sort_unstable();
        fs.dedup();
    }
    out
}

/// Facts of a value computed by name resolution alone (no fixpoint): enough for class bases,
/// annotations and decorators written as dotted names. Cycles are cut and the work is bounded.
pub(crate) fn static_facts(env: &Env<'_, '_>, t: &mut Tables, node: u32) -> Facts {
    StaticEval::default().eval(env, t, node, 0)
}

/// What a value stands for by name resolution alone, for a caller that must not miss a class.
pub(crate) struct Names {
    /// Its paths, classes, modules and objects of classes, and at most one of anything else.
    pub facts: Facts,
    /// The values (nodes) it may be that `facts` does not show: what a call returns, an item, a
    /// parameter, a literal, a name that may stand for more than its resolution finds
    /// ([`Res::partial`](crate::resolve::Res)). Constants are left out.
    pub rest: Vec<u32>,
    /// A bound may have left out a class or a module.
    pub cut: bool,
    /// A bound may have left out an object of a class.
    pub objects_cut: bool,
    /// The values looked at.
    pub steps: u32,
}

/// [`static_facts`] for a caller that must not miss a class. With `exports_are_modules`, all
/// that a CommonJS module exports (`module.exports = {...}`) also stands for the module, so that
/// a name read from it is one of the module's names.
pub(crate) fn static_names(
    env: &Env<'_, '_>,
    t: &mut Tables,
    node: u32,
    exports_are_modules: bool,
) -> Names {
    let mut ev = StaticEval {
        for_classes: true,
        exports_are_modules,
        ..StaticEval::default()
    };
    let facts = ev.eval(env, t, node, 0);
    Names {
        facts,
        rest: ev.rest,
        cut: ev.cut,
        objects_cut: ev.objects_cut,
        steps: ev.steps,
    }
}

/// Most values one static evaluation visits; past it the evaluation keeps what it found.
const MAX_STATIC_STEPS: u32 = 512;

#[derive(Default)]
struct StaticEval {
    on_path: Vec<u32>,
    steps: u32,
    /// See [`static_names`].
    for_classes: bool,
    exports_are_modules: bool,
    /// See [`Names`].
    rest: Vec<u32>,
    cut: bool,
    objects_cut: bool,
}

/// True for a name whose meaning depends on where it is written, so that no path says what it
/// stands for: the class around a Python method, and what a JavaScript module exports.
pub(crate) fn is_local_name(fam: Option<LangFamily>, name: &str) -> bool {
    match fam {
        Some(LangFamily::Python) => name == "__class__",
        Some(LangFamily::Js) => matches!(name, "exports" | "module" | "new.target"),
        None => false,
    }
}

impl StaticEval {
    fn eval(&mut self, env: &Env<'_, '_>, t: &mut Tables, node: u32, depth: u32) -> Facts {
        let mut out = Facts::default();
        self.steps += 1;
        if depth > env.max_depth() {
            self.cut = true;
            if !self.for_classes {
                env.hits.note(Bound::StaticResolutionDepth, node);
            }
            return out;
        }
        if self.steps > MAX_STATIC_STEPS {
            self.cut = true;
            if !self.for_classes {
                env.hits.note(Bound::StaticSteps, node);
            }
            return out;
        }
        if self.on_path.contains(&node) {
            return out;
        }
        self.on_path.push(node);
        self.eval_inner(env, t, node, depth, &mut out);
        self.on_path.pop();
        out
    }

    /// Add what another value, or a name, stands for.
    fn add(&mut self, out: &mut Facts, more: &Facts, cap: usize) {
        if !self.for_classes {
            out.merge(more, cap);
            return;
        }
        for &p in &more.paths {
            out.add_path(p, cap);
        }
        for &e in &more.ents {
            self.add_ent(out, e, cap);
        }
    }

    fn add_ent(&mut self, out: &mut Facts, e: Ent, cap: usize) {
        let is_other = |e: &Ent| matches!(e, Ent::Func(_) | Ent::Obj(_));
        if self.for_classes && is_other(&e) && out.ents.iter().any(is_other) {
            return;
        }
        let (_, dropped) = out.add_ent(e, cap);
        match e {
            Ent::Instance { .. } => self.objects_cut |= dropped,
            _ => self.cut |= dropped,
        }
    }

    /// Add what a table holds for a name, which may be cut at `cap` itself.
    fn add_capped(&mut self, out: &mut Facts, more: &Facts, cap: usize) {
        self.cut |= more.ents.len() >= cap;
        self.add(out, more, cap);
    }

    fn eval_path(
        env: &Env<'_, '_>,
        t: &mut Tables,
        fam: Option<LangFamily>,
        p: Option<u32>,
        out: &mut Facts,
    ) {
        if let Some(np) = p {
            let np = match fam {
                Some(f) => t.paths.canonical(env.specs, f, np),
                None => np,
            };
            out.add_path(np, env.cap());
        }
    }

    fn eval_inner(
        &mut self,
        env: &Env<'_, '_>,
        t: &mut Tables,
        node: u32,
        depth: u32,
        out: &mut Facts,
    ) {
        let prog = env.prog;
        let cap = env.cap();
        if let Some(slot) = t.node_slot(node) {
            let srcs = t.slots.static_sources[slot as usize].clone();
            let sf = t.slots.static_facts(slot).cloned().unwrap_or_default();
            self.add_capped(out, &sf, cap);
            if self.exports_are_modules
                && let Some(&SlotKey::Global { module, name }) = t.slots.keys.get(slot as usize)
                && t.names.lookup("*") == Some(name)
            {
                self.add_ent(out, Ent::Module(module), cap);
            }
            for s in srcs {
                let f = self.eval(env, t, s, depth + 1);
                self.add(out, &f, cap);
            }
            return;
        }
        let Some(v) = prog.value(node) else {
            return;
        };
        let g = prog.value_fn[node as usize];
        let m = prog.fn_module(g);
        let fam = prog.fam[m as usize];
        match &v.kind {
            ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
                let r = t.resolve_value(env, node).unwrap_or_default();
                let is_local =
                    matches!(&v.kind, ValueKind::Global { name } if is_local_name(fam, name));
                if is_local || r.is_empty() || r.partial {
                    self.rest.push(node);
                }
                self.add_capped(out, &r.facts, cap);
                for n in r.nodes {
                    let f = self.eval(env, t, n, depth + 1);
                    self.add(out, &f, cap);
                }
            }
            ValueKind::Field { base, name } => {
                let Some(bn) = prog.node(g, *base) else {
                    return;
                };
                let known = self.rest.len();
                let b = self.eval(env, t, bn, depth + 1);
                // Only a module and a library have attributes that are followed.
                let mut is_shown = self.rest.len() == known && !b.is_empty();
                self.rest.truncate(known);
                for &p in &b.paths {
                    let np = t.paths.append(p, name);
                    is_shown &= np.is_some();
                    Self::eval_path(env, t, fam, np, out);
                }
                for e in &b.ents {
                    let Ent::Module(mm) = e else {
                        is_shown = false;
                        continue;
                    };
                    let r = t.resolve_member(env, *mm, name, depth + 1);
                    is_shown &= !(r.is_empty() || r.partial);
                    self.add_capped(out, &r.facts, cap);
                    for n in r.nodes {
                        let f = self.eval(env, t, n, depth + 1);
                        self.add(out, &f, cap);
                    }
                }
                if !is_shown {
                    self.rest.push(node);
                }
            }
            ValueKind::Call { call } => {
                let Some(c) = prog.func(g).call(*call) else {
                    return;
                };
                let Some(cn) = prog.node(g, c.callee) else {
                    return;
                };
                let cut = std::mem::take(&mut self.cut);
                let known = self.rest.len();
                let cf = self.eval(env, t, cn, depth + 1);
                // A call gives an object, whatever is missing.
                self.objects_cut |= self.cut;
                self.cut = cut;
                // What any other callee than a class returns may be anything.
                let mut is_shown = self.rest.len() == known && !cf.ents.is_empty();
                self.rest.truncate(known);
                for &p in &cf.paths {
                    is_shown = false;
                    let np = t.paths.call(p);
                    Self::eval_path(env, t, fam, np, out);
                }
                for e in &cf.ents {
                    let Ent::Class(c) = e else {
                        is_shown = false;
                        continue;
                    };
                    let inst = Ent::Instance {
                        class: *c,
                        exact: true,
                    };
                    self.add_ent(out, inst, cap);
                }
                if !is_shown {
                    self.rest.push(node);
                }
            }
            ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                for &i in inputs {
                    if let Some(n) = prog.node(g, i) {
                        let f = self.eval(env, t, n, depth + 1);
                        self.add(out, &f, cap);
                    }
                }
            }
            ValueKind::Class { class } => {
                if let Some(c) = prog.gclass(m, *class) {
                    self.add_ent(out, Ent::Class(c), cap);
                }
            }
            ValueKind::Func { func } => {
                if let Some(f) = prog.gfn(m, *func) {
                    self.add_ent(out, Ent::Func(f), cap);
                }
            }
            ValueKind::Const { .. } => {}
            _ => self.rest.push(node),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every class's own methods of `name`, by a walk over every class.
    fn walked(methods: &[FxHashMap<u32, Vec<u32>>], name: u32) -> Vec<u32> {
        let mut out: Vec<u32> = methods
            .iter()
            .filter_map(|own| own.get(&name))
            .flatten()
            .copied()
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    #[test]
    fn the_method_index_lists_what_a_walk_over_every_class_finds() {
        // Classes with overlapping method names, functions listed out of order and twice.
        let mut methods: Vec<FxHashMap<u32, Vec<u32>>> = vec![FxHashMap::default(); 5];
        methods[0].insert(7, vec![30, 10]);
        methods[0].insert(8, vec![11]);
        methods[2].insert(7, vec![20, 30]);
        methods[3].insert(9, vec![40]);
        methods[4].insert(7, vec![5]);
        let index = methods_by_name(&methods);
        for name in 0..12 {
            let listed = index.get(&name).cloned().unwrap_or_default();
            assert_eq!(listed, walked(&methods, name), "name {name}");
        }
        assert_eq!(index.get(&7).map(Vec::as_slice), Some(&[5, 10, 20, 30][..]));
        assert!(!index.contains_key(&1));
        assert!(methods_by_name(&[]).is_empty());
    }
}
