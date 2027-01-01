//! What the code writes into an object without naming the field, or under another name of it.
//!
//! An object has many names. Request data copied into `ctx.dto`, into what a helper gave back, into
//! an element of a list or into `this` of a method lands in the object a handler took as `dto`, and
//! a read of `dto.pages` shows nothing of it. So the walk goes back from every value that request
//! data is written into, over the ways an object gets there, and tells of each value on the way
//! whether it may be the written object ([`Tie::Is`]) or may hold it ([`Tie::Holds`]). What copies
//! an object (`{ ...dto }`, a call whose model says that its result keeps the names of an argument,
//! as `Object.assign(new Job(), dto)`) or reads a field of it ends the way: the copy and the field
//! are other values.
//!
//! A store under a constant name (`x.pages = value`) counts where a read of the field would not see
//! it: `x` is not known to be an object of the class. A call the engine neither follows nor has a
//! model of may write into everything it is given, may keep it, and may give any of it back: what
//! `jobs.get(id)` gives may be what `jobs.push(dto)` or `jobs.set(id, dto)` put there. So may a
//! copy the engine has no model of be the object itself.
//!
//! A list, a map or another object that the program makes itself (`jobs = new Map()`) is followed
//! under all its names: one function may put an object into it that another takes out. A read out of
//! a literal goes back to what the literal is written with; what a call or a store under a computed
//! name puts into it later may be what is read as well, and so may what a copied object holds. An
//! object the program is given (the repository of a constructor's parameter) is followed under one
//! name alone: what it keeps between two calls is not expected to be the very object it took. Nor
//! is it expected that a method of a library's object writes request data into something the object
//! took in an earlier call.
//!
//! What test code writes does not count, and no way goes through it: no handler of the application
//! runs it. A text (what a method of texts alone gives, a parameter declared as one) or a number is
//! neither an object of a class nor a holder of one; the annotation is believed, as everywhere.
//!
//! Each value is visited a fixed number of times, so the work grows with the graph.

use hunterkai_core::record::StepKind;
use hunterkai_ir::{
    CallKind, Entry, EntryKey, FunctionKind, ParamKind, StoreTarget, TypeAnn, ValueId, ValueKind,
};
use hunterkai_specs::PropagatorAtom;
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::converted::Look;
use crate::facts::Ent;
use crate::graph::{Edge, EdgeKind, Graph};
use crate::marks::Marks;
use crate::paths::PathId;
use crate::rules::args_for_ref;
use crate::test_code::TestCode;
use crate::texts::names_path;

/// How a value is tied to a written object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tie {
    Is,
    Holds,
}

/// Which objects a write may change unseen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum For {
    /// Those of every class but the ones of this hierarchy: a read of an object of it sees the
    /// store.
    AllBut(u32),
    All,
}

impl For {
    fn and(self, other: For) -> For {
        if self == other { self } else { For::All }
    }
}

/// What the values are, by how each is tied to written objects.
type Ties = [Option<For>; 2];

/// What the code writes request data into.
pub(crate) struct Filled {
    ties: FxHashMap<u32, Ties>,
    /// The classes of which some object is written into without a name of the field.
    pub classes: FxHashSet<u32>,
}

/// Something the code puts into an object.
#[derive(Clone, Copy)]
struct Put {
    value: u32,
    /// Under a constant name.
    named: bool,
    /// What the value holds is put there, not the value itself.
    copied: bool,
}

/// What the walk goes over beside the edges of the graph.
struct Walk<'w, 'g, 'e, 's, 'a> {
    look: &'w Look<'e, 's, 'a>,
    graph: &'w Graph<'g>,
    reached: &'w Marks,
    tests: &'w TestCode<'w>,
    /// Whether a value may be a checked object.
    held: &'w dyn Fn(u32) -> bool,
    /// Whether a value may have a list in the checked field of this name, or in any.
    has_list: &'w dyn Fn(u32, Option<&str>) -> bool,
    ties: FxHashMap<u32, Ties>,
    /// The values that are found to be no name of an object and no holder of one.
    apart: FxHashSet<u32>,
    open: Vec<u32>,
    /// The objects copied into a literal (`{ ...dto }`), each with the literal.
    spread: FxHashSet<(u32, u32)>,
    /// Those of them that the same literal does not hold as well.
    copied: FxHashSet<(u32, u32)>,
    /// By the value a closure's result goes to, the values it comes from.
    given_back: FxHashMap<u32, SmallVec<[u32; 2]>>,
    /// The calls nobody knows, with what each is given, and by each of these values.
    unknown: Vec<(SmallVec<[u32; 4]>, Option<For>)>,
    unknown_with: FxHashMap<u32, SmallVec<[u32; 2]>>,
    /// The request data put into a value, by that value.
    puts: FxHashMap<u32, SmallVec<[Put; 2]>>,
    /// The values that are another name of an object the program makes and that holds a written
    /// one.
    named: FxHashMap<u32, For>,
    /// The same for a literal out of which a written object is read by a name or a place: it is
    /// none of what the literal is written with under another name.
    read_from: FxHashMap<u32, For>,
    /// By the name of a getter of the program, what each of that name gives back, and how a read
    /// of the name is tied.
    getters: FxHashMap<&'a str, (Vec<u32>, Ties)>,
    /// By the name of a setter of the program, the classes that have one.
    setters: FxHashMap<&'a str, Vec<u32>>,
}

impl Filled {
    /// Walk back from everything the code writes request data into. `held` says whether a value may
    /// be a checked object, `names` are those of the fields whose checks count, and `has_list`
    /// says whether a value may have a list in the field of a name, or in any field.
    pub fn of(
        look: &Look<'_, '_, '_>,
        graph: &Graph<'_>,
        reached: &Marks,
        tests: &TestCode<'_>,
        held: &dyn Fn(u32) -> bool,
        names: &FxHashSet<&str>,
        has_list: &dyn Fn(u32, Option<&str>) -> bool,
    ) -> Filled {
        let mut classes: FxHashSet<u32> = FxHashSet::default();
        let (spread, copied) = copied(look);
        let mut walk = Walk {
            look,
            graph,
            reached,
            tests,
            held,
            has_list,
            ties: FxHashMap::default(),
            apart: FxHashSet::default(),
            open: Vec::new(),
            spread,
            copied,
            given_back: FxHashMap::default(),
            unknown: Vec::new(),
            unknown_with: FxHashMap::default(),
            puts: FxHashMap::default(),
            named: FxHashMap::default(),
            read_from: FxHashMap::default(),
            getters: FxHashMap::default(),
            setters: FxHashMap::default(),
        };
        for fl in &graph.closures.flows {
            walk.given_back.entry(fl.dst).or_default().push(fl.src);
        }
        walk.accessors();
        walk.stores(names, &mut classes);
        walk.models(names, &mut classes);
        walk.unknown_calls(names);
        walk.run();
        Filled {
            ties: walk.ties,
            classes,
        }
    }

    /// Whether request data may be written into the checked object `n` of `class`, or of any class,
    /// where no read of its fields sees it.
    pub fn is_written(&self, look: &Look<'_, '_, '_>, n: u32, class: Option<u32>) -> bool {
        let ties = self.ties.get(&n).copied().unwrap_or_default();
        let own = class.and_then(|c| look.st.h.comp.get(c as usize));
        match ties[Tie::Is as usize] {
            None => false,
            Some(For::All) => true,
            Some(For::AllBut(comp)) => own != Some(&comp),
        }
    }
}

impl<'w, 'g, 'e, 's, 'a> Walk<'w, 'g, 'e, 's, 'a> {
    fn tie(&mut self, n: u32, tie: Tie, what: For) {
        let known = self.ties.get(&n).copied();
        if known.is_none() {
            let prog = self.look.env.prog;
            let g = prog.value_fn.get(n as usize);
            if self.apart.contains(&n) {
                return;
            }
            if is_plain(self.look, n) || g.is_some_and(|&g| self.tests.in_scope(prog.fn_module(g)))
            {
                self.apart.insert(n);
                return;
            }
        }
        let mut ties = known.unwrap_or_default();
        let next = ties[tie as usize].map_or(what, |before| before.and(what));
        if ties[tie as usize] != Some(next) {
            ties[tie as usize] = Some(next);
            self.ties.insert(n, ties);
            self.open.push(n);
        }
    }

    /// The hierarchies of the classes a value may be an object of.
    fn hierarchies(&self, n: u32) -> SmallVec<[u32; 2]> {
        let mut out: SmallVec<[u32; 2]> = SmallVec::new();
        for class in instances(self.look, n) {
            let comp = self.look.st.h.comp.get(class as usize).copied();
            out.extend(comp.filter(|c| !out.contains(c)));
        }
        out
    }

    /// The functions that run where a field is read or stored.
    fn accessors(&mut self) {
        let prog = self.look.env.prog;
        for f in 0..prog.fns.len() as u32 {
            let func = prog.func(f);
            if func.kind == FunctionKind::Setter
                && let Some(class) = func.class.and_then(|c| prog.gclass(prog.fn_module(f), c))
            {
                self.setters
                    .entry(func.name.as_str())
                    .or_default()
                    .push(class);
            }
            if func.kind == FunctionKind::Getter {
                let given = prog.returned(f).iter().filter_map(|&v| prog.node(f, v));
                let (all, _) = self.getters.entry(func.name.as_str()).or_default();
                all.extend(given);
            }
        }
    }

    /// Request data is stored into `n` under the name of a setter of `classes`: it, or a method it
    /// calls, may write that into anything a field of the object holds.
    fn set(&mut self, n: u32, classes: &[u32]) {
        let prog = self.look.env.prog;
        self.tie(n, Tie::Is, For::All);
        self.tie(n, Tie::Holds, For::All);
        for info in classes.iter().filter_map(|&c| prog.classes.get(c as usize)) {
            for g in info
                .class
                .methods
                .iter()
                .filter_map(|&f| prog.gfn(info.module, f))
            {
                let func = prog.func(g);
                for (v, value) in func.values.iter().enumerate() {
                    let is_own = matches!(&value.kind, ValueKind::Field { base, .. }
                        if matches!(func.value(*base).map(|b| &b.kind), Some(ValueKind::This)));
                    if let Some(field) = prog.node(g, v as ValueId).filter(|_| is_own) {
                        self.tie(field, Tie::Is, For::All);
                        self.tie(field, Tie::Holds, For::All);
                    }
                }
            }
        }
    }

    /// The stores of the program, but those a read of the field sees.
    fn stores(&mut self, names: &FxHashSet<&str>, classes: &mut FxHashSet<u32>) {
        let prog = self.look.env.prog;
        for g in 0..prog.fns.len() as u32 {
            if self.tests.in_scope(prog.fn_module(g)) {
                continue;
            }
            for s in &prog.func(g).stores {
                let value = prog.node(g, s.value).filter(|&v| self.reached.contains(v));
                let written = value.is_some();
                if let StoreTarget::Field { base, .. } | StoreTarget::Index { base, .. } = &s.target
                    && let Some((b, v)) = prog.node(g, *base).zip(value)
                {
                    self.puts.entry(b).or_default().push(Put {
                        value: v,
                        named: matches!(&s.target, StoreTarget::Field { .. }),
                        copied: false,
                    });
                }
                match &s.target {
                    StoreTarget::Field { base, name } => {
                        let Some(b) = prog.node(g, *base) else {
                            continue;
                        };
                        if written && names.contains(name.as_str()) {
                            let what = match self.hierarchies(b).as_slice() {
                                [comp] => For::AllBut(*comp),
                                _ => For::All,
                            };
                            self.tie(b, Tie::Is, what);
                        }
                        // A place in a list (`tags[0] = tag`).
                        if written && name.bytes().all(|b| b.is_ascii_digit()) {
                            self.tie(b, Tie::Is, For::All);
                        }
                        if written && let Some(classes) = self.setters.get_mut(name.as_str()) {
                            // The methods of a class are gone through once.
                            let classes = std::mem::take(classes);
                            self.set(b, &classes);
                        }
                        self.within(b, written, names);
                    }
                    StoreTarget::Index { base, .. } => {
                        let Some(b) = prog.node(g, *base) else {
                            continue;
                        };
                        // The name may be one the client sends, whatever is stored under it.
                        if written || (self.held)(b) {
                            self.tie(b, Tie::Is, For::All);
                        }
                        self.within(b, written, names);
                        classes.extend(instances(self.look, b));
                    }
                    StoreTarget::Global { .. } | StoreTarget::Capture { .. } => {}
                }
            }
        }
    }

    /// What is written into a field of an object (`dto.tags.push(tag)`) no read of the field sees.
    fn within(&mut self, n: u32, written: bool, names: &FxHashSet<&str>) {
        let prog = self.look.env.prog;
        let Some(ValueKind::Field { base, name }) = prog.value(n).map(|v| &v.kind) else {
            return;
        };
        let g = prog.value_fn.get(n as usize);
        let base = g.and_then(|&g| prog.node(g, *base));
        if let Some(base) = base.filter(|_| written && names.contains(name.as_str())) {
            self.tie(base, Tie::Is, For::All);
        }
    }

    /// The calls with a model that says which argument they write into.
    fn models(&mut self, names: &FxHashSet<&str>, classes: &mut FxHashSet<u32>) {
        let prog = self.look.env.prog;
        for e in self.graph.edges.iter() {
            let EdgeKind::Propagator { call, atom } = e.kind else {
                continue;
            };
            let atom = self.graph.prop_atoms.get(atom as usize);
            let to = atom.and_then(|a| a.to.as_ref());
            let Some(to) = to.filter(|to| !to.is_result()) else {
                continue;
            };
            let g = prog.call_fn.get(call as usize);
            if g.is_none_or(|&g| self.tests.in_scope(prog.fn_module(g))) {
                continue;
            }
            // Not into a position of a list: what stands there is the value itself.
            if prog.value(e.dst).is_none() || !self.reached.contains(e.src) || e.src == e.dst {
                continue;
            }
            let copied = copies(self.look, call, e.src);
            self.puts.entry(e.dst).or_default().push(Put {
                value: e.src,
                named: false,
                copied,
            });
            self.tie(e.dst, Tie::Is, For::All);
            // Copied field by field, it changes the object and nothing in it.
            if !to.is_receiver() && !copied {
                self.tie(e.dst, Tie::Holds, For::All);
            }
            self.within(e.dst, true, names);
            if !is_new(self.look, e.dst) {
                classes.extend(instances(self.look, e.dst));
            }
        }
    }

    /// The calls the engine neither follows nor has a model of.
    fn unknown_calls(&mut self, names: &FxHashSet<&str>) {
        let prog = self.look.env.prog;
        for gc in 0..prog.n_calls() {
            let Some(info) = self.look.calls.get(gc as usize) else {
                continue;
            };
            if !info.propagators.is_empty() || !info.sanitizers.is_empty() {
                continue;
            }
            let g = prog.call_fn[gc as usize];
            if self.tests.in_scope(prog.fn_module(g)) {
                continue;
            }
            let call = prog.call(gc);
            let receiver = call.receiver.and_then(|r| prog.node(g, r));
            // What is called may hold what it was made of (`fill.bind(null, dto)`).
            let callee = call.receiver.unwrap_or(call.callee);
            let called = prog.node(g, callee);
            let values = std::iter::once(callee);
            // A function of the scan gets what a list holds (`fill.apply(null, [dto, query])`).
            let is_run = called.is_some_and(|n| {
                let facts = self.look.facts.get(n as usize);
                let mut ents = facts.into_iter().flat_map(|f| &f.ents);
                call.receiver.is_some() && ents.any(|e| matches!(e, Ent::Func(_)))
            });
            let listed = call.args.iter().filter(|_| is_run).flat_map(|a| {
                match prog.func(g).value(a.value).map(|v| &v.kind) {
                    Some(ValueKind::Container { entries, .. }) => entries.as_slice(),
                    _ => &[],
                }
            });
            let mut given: SmallVec<[u32; 4]> = values
                .chain(call.args.iter().map(|a| a.value))
                .chain(listed.map(|e| e.value))
                .filter_map(|v| prog.node(g, v))
                .collect();
            given.sort_unstable();
            given.dedup();
            if !given.iter().any(|&n| self.reached.contains(n)) {
                continue;
            }
            // What goes into a function of the scan is followed there.
            let ports = info.targets.iter().flat_map(|t| &t.ports);
            let followed: SmallVec<[u32; 4]> = ports.map(|&(n, _)| n).collect();
            let at = self.unknown.len() as u32;
            for &n in given.iter().filter(|n| !followed.contains(n)) {
                if given.iter().any(|&m| m != n && self.reached.contains(m)) {
                    self.tie(n, Tie::Is, For::All);
                    // Request data goes into a list with an object in it, not into the object.
                    if called != Some(n) || self.reached.contains(n) {
                        self.tie(n, Tie::Holds, For::All);
                    }
                    self.within(n, receiver == Some(n), names);
                }
            }
            // Functions found by the name of a method alone may not be the ones that run.
            if !info.name_based {
                given.retain(|n| !followed.contains(n));
            }
            for &n in &given {
                self.unknown_with.entry(n).or_default().push(at);
            }
            self.unknown.push((given, None));
        }
    }

    fn run(&mut self) {
        while let Some(n) = self.open.pop() {
            let ties = self.ties.get(&n).copied().unwrap_or_default();
            let graph = self.graph;
            let literal = literal_read(self.look, n);
            for (_, e) in graph.in_edges(n) {
                // What is read out of a copy may be what the copied object holds.
                if literal.is_some_and(|l| self.spread.contains(&(e.src, l))) {
                    for what in ties.into_iter().flatten() {
                        self.tie(e.src, Tie::Holds, what);
                    }
                }
                let is_copied = self.copied.contains(&(e.src, e.dst));
                for tie in [Tie::Is, Tie::Holds] {
                    let steps = if is_copied {
                        of_holder(tie)
                    } else {
                        steps(self.look, &e, tie)
                    };
                    for &to in steps {
                        if let Some(what) = ties[to as usize] {
                            self.tie(e.src, tie, what);
                        }
                    }
                }
            }
            if let Some(literal) = literal {
                for what in ties.into_iter().flatten() {
                    self.name(literal, what, true);
                }
            }
            if ties[Tie::Is as usize].is_some() {
                self.list_of(n);
            }
            // What a closure gives back is what it gets, or a part of it.
            let given_back = self.given_back.get(&n).cloned().unwrap_or_default();
            for what in ties.into_iter().flatten() {
                for &src in &given_back {
                    self.tie(src, Tie::Is, what);
                    self.tie(src, Tie::Holds, what);
                }
            }
            // What a getter of the name gives back is what the read gives.
            if let Some(ValueKind::Field { name, .. }) =
                self.look.env.prog.value(n).map(|v| &v.kind)
            {
                self.read_by_getter(name.as_str(), ties);
            }
            if let Some(what) = ties[Tie::Holds as usize] {
                self.put_into(n, what);
                if is_made(self.look, n) {
                    self.name(n, what, false);
                }
            }
        }
    }

    /// Value `n` may be written into: when it is the list in a checked field, under whatever name
    /// (`add(dto.tags, tag)`), so is the object, for no read of the field sees that.
    fn list_of(&mut self, n: u32) {
        let prog = self.look.env.prog;
        let Some(ValueKind::Field { base, .. } | ValueKind::Index { base, .. }) =
            prog.value(n).map(|v| &v.kind)
        else {
            return;
        };
        let g = prog.value_fn.get(n as usize);
        let Some(base) = g.and_then(|&g| prog.node(g, *base)) else {
            return;
        };
        let name = match prog.value(n).map(|v| &v.kind) {
            Some(ValueKind::Field { name, .. }) => Some(name.as_str()),
            // Under a computed name it may be any field.
            _ => None,
        };
        if (self.has_list)(base, name) {
            self.tie(base, Tie::Is, For::All);
        }
    }

    /// The getters of a name give back what a read of the name gives.
    fn read_by_getter(&mut self, name: &str, ties: Ties) {
        let Some((given, before)) = self.getters.get_mut(name) else {
            return;
        };
        let mut next = *before;
        for (at, what) in next.iter_mut().zip(ties) {
            *at = match (*at, what) {
                (Some(a), Some(b)) => Some(a.and(b)),
                (a, b) => a.or(b),
            };
        }
        if next == *before {
            return;
        }
        *before = next;
        for n in given.clone() {
            for tie in [Tie::Is, Tie::Holds] {
                if let Some(what) = next[tie as usize] {
                    self.tie(n, tie, what);
                }
            }
        }
    }

    /// Value `n` holds a written object, which may be any the code put into it: by a store, or by a
    /// call nobody knows, which may put one thing it is given into another.
    fn put_into(&mut self, n: u32, what: For) {
        for at in self.unknown_with.get(&n).cloned().unwrap_or_default() {
            let Some((given, known)) = self.unknown.get_mut(at as usize) else {
                continue;
            };
            let next = known.map_or(what, |before| before.and(what));
            if *known == Some(next) {
                continue;
            }
            *known = Some(next);
            for m in given.clone() {
                self.tie(m, Tie::Is, next);
                self.tie(m, Tie::Holds, next);
            }
        }
    }

    /// Value `n` is an object the program makes and holds a written one: so does every other name
    /// of it, and what is put into any of them may be the written object. With `read`, `n` is a
    /// literal, and what it is written with and what is stored into it here by a name is known
    /// already: the graph leads from there to the read.
    fn name(&mut self, n: u32, what: For, read: bool) {
        let literal = read.then_some(n);
        let mut open = vec![n];
        while let Some(n) = open.pop() {
            let names = match read {
                true => &mut self.read_from,
                false => &mut self.named,
            };
            let before = names.get(&n).copied();
            let next = before.map_or(what, |before| before.and(what));
            if before == Some(next) {
                continue;
            }
            names.insert(n, next);
            self.put_into(n, next);
            for put in self.puts.get(&n).cloned().unwrap_or_default() {
                if put.named && literal == Some(n) {
                    continue;
                }
                if !put.copied {
                    self.tie(put.value, Tie::Is, next);
                }
                self.tie(put.value, Tie::Holds, next);
            }
            let graph = self.graph;
            let edges = graph.out_edges(n);
            let same = edges.filter(|e| steps(self.look, e, Tie::Is) == [Tie::Is]);
            open.extend(same.map(|e| e.dst));
        }
    }
}

/// The literal a value is read out of by a name or a place, where the function that writes the
/// literal reads it: the graph then has no edge from the literal to the read.
fn literal_read(look: &Look<'_, '_, '_>, n: u32) -> Option<u32> {
    let prog = look.env.prog;
    let (ValueKind::Field { base, .. } | ValueKind::Unpack { base, .. }) = &prog.value(n)?.kind
    else {
        return None;
    };
    let base = prog.node(*prog.value_fn.get(n as usize)?, *base)?;
    matches!(prog.value(base)?.kind, ValueKind::Container { .. }).then_some(base)
}

/// Objects, each with the literal it is copied into.
type Pairs = FxHashSet<(u32, u32)>;

/// The objects that literals copy (`{ ...dto }`, `[...jobs]`), and of these the ones that the same
/// literal does not hold as well.
fn copied(look: &Look<'_, '_, '_>) -> (Pairs, Pairs) {
    let prog = look.env.prog;
    let mut out: Pairs = FxHashSet::default();
    let mut held: Pairs = FxHashSet::default();
    for g in 0..prog.fns.len() as u32 {
        for (v, value) in prog.func(g).values.iter().enumerate() {
            let ValueKind::Container { entries, .. } = &value.kind else {
                continue;
            };
            let is_spread = |e: &Entry| e.key == Some(EntryKey::Spread);
            if !entries.iter().any(is_spread) {
                continue;
            }
            let Some(to) = prog.node(g, v as ValueId) else {
                continue;
            };
            for e in entries {
                if let Some(from) = prog.node(g, e.value) {
                    let pairs = if is_spread(e) { &mut out } else { &mut held };
                    pairs.insert((from, to));
                }
            }
        }
    }
    let copied = out.difference(&held).copied().collect();
    (out, copied)
}

/// Whether a call only copies what value `n` holds: its model says that the result keeps the names
/// of what it is made of, and `n` is not what the call writes into and gives back.
fn copies(look: &Look<'_, '_, '_>, gc: u32, n: u32) -> bool {
    let prog = look.env.prog;
    let (Some(info), Some(&g)) = (look.calls.get(gc as usize), prog.call_fn.get(gc as usize))
    else {
        return false;
    };
    let is_target = |a: &&PropagatorAtom| {
        let to = a.to.iter().filter(|to| !to.is_result());
        let mut values = to.flat_map(|to| args_for_ref(prog.call(gc), to));
        values.any(|v| prog.node(g, v) == Some(n))
    };
    let atoms = &info.propagators;
    atoms.iter().any(|a| a.keeps_names) && !atoms.iter().any(is_target)
}

const BOTH: &[Tie] = &[Tie::Is, Tie::Holds];

/// How something taken out of an object, or a copy of it, is tied to what the object is or holds.
fn of_holder(tie: Tie) -> &'static [Tie] {
    match tie {
        Tie::Is => &[],
        Tie::Holds => BOTH,
    }
}

/// How the end of an edge is tied to an object that the start of it is or holds.
fn steps(look: &Look<'_, '_, '_>, e: &Edge, tie: Tie) -> &'static [Tie] {
    let same: &'static [Tie] = match tie {
        Tie::Is => &[Tie::Is],
        Tie::Holds => &[Tie::Holds],
    };
    let prog = look.env.prog;
    let kind = prog.value(e.dst).map(|v| &v.kind);
    // A read of the start itself gives what that holds.
    let of_part = || {
        let base = match kind {
            Some(
                ValueKind::Field { base, .. }
                | ValueKind::Index { base, .. }
                | ValueKind::Unpack { base, .. }
                | ValueKind::Iter { iterable: base },
            ) => *base,
            _ => return false,
        };
        let g = prog.value_fn.get(e.dst as usize);
        g.and_then(|&g| prog.node(g, base)) == Some(e.src)
    };
    match e.kind {
        EdgeKind::KeyedRead => of_holder(tie),
        EdgeKind::Local(StepKind::Field) if of_part() => of_holder(tie),
        EdgeKind::Local(StepKind::Assign | StepKind::Field) => match kind {
            Some(ValueKind::Container { .. }) => &[Tie::Holds],
            Some(ValueKind::Spread { .. }) => of_holder(tie),
            _ => same,
        },
        EdgeKind::Local(_) => &[],
        // What a generator gives back holds what it yields.
        EdgeKind::Ret { .. } => {
            let g = prog.value_fn.get(e.src as usize);
            match g.is_some_and(|&g| prog.func(g).is_generator) {
                true => &[Tie::Holds],
                false => same,
            }
        }
        EdgeKind::Store | EdgeKind::Load | EdgeKind::Capture => same,
        EdgeKind::Arg { .. } => {
            let Some(ValueKind::Param { param }) = kind else {
                return same;
            };
            let f = prog.value_fn.get(e.dst as usize).map(|&g| prog.func(g));
            let kind = f
                .and_then(|f| f.params.get(*param as usize))
                .map(|p| p.kind);
            match kind {
                Some(ParamKind::VarArgs | ParamKind::KwArgs) => &[Tie::Holds],
                _ => same,
            }
        }
        EdgeKind::StoreToBase | EdgeKind::CtorDefault { .. } => &[Tie::Holds],
        EdgeKind::Propagator { call, .. } if copies(look, call, e.src) => of_holder(tie),
        EdgeKind::Propagator { call, .. } | EdgeKind::Unknown { call } => {
            let g = prog.call_fn.get(call as usize);
            let result = g.and_then(|&g| prog.node(g, prog.call(call).result));
            if result == Some(e.dst) {
                BOTH
            } else {
                &[Tie::Holds]
            }
        }
        EdgeKind::Sanitized { .. }
        | EdgeKind::CallbackArg { .. }
        | EdgeKind::CallbackRet { .. } => BOTH,
        // What a function does with its arguments is followed inside it.
        EdgeKind::Summary { .. } => &[],
    }
}

/// The types of the language that nothing can be written into.
const PLAIN: [&str; 7] = [
    "bigint",
    "boolean",
    "null",
    "number",
    "string",
    "undefined",
    "void",
];

/// Whether a field declared as this type may hold a list: every type but a number, a text and the
/// like.
pub(crate) fn may_be_list(declared: Option<&TypeAnn>) -> bool {
    declared.is_none_or(|a| !a.text.split('|').all(|t| PLAIN.contains(&t.trim())))
}

/// Whether a value is no object of a class and holds none: a text, a number, what a call gives
/// whose model says it is a text, or a parameter that is declared as nothing but these (`size:
/// string | undefined`). A list of them is something to write into.
fn is_plain(look: &Look<'_, '_, '_>, n: u32) -> bool {
    let prog = look.env.prog;
    match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Const { .. } | ValueKind::Concat { .. } | ValueKind::Op { .. }) => true,
        Some(ValueKind::Call { call }) => {
            let g = prog.value_fn.get(n as usize).copied();
            let info = g.and_then(|g| look.calls.get(prog.gcall(g, *call)? as usize));
            let of_texts = info.into_iter().flat_map(|i| &i.propagators);
            let of_texts: SmallVec<[&PropagatorAtom; 1]> =
                of_texts.filter(|a| !a.texts.is_empty()).copied().collect();
            if of_texts.is_empty() {
                return false;
            }
            let callee = g.and_then(|g| prog.node(g, prog.func(g).call(*call)?.callee));
            let facts = callee.and_then(|n| look.facts.get(n as usize));
            facts.is_some_and(|f| {
                let gives_text = |&p: &PathId| {
                    let path = look.t.paths.get(p);
                    of_texts.iter().any(|a| names_path(&a.texts, path))
                };
                !f.paths.is_empty() && f.paths.iter().all(gives_text)
            })
        }
        Some(ValueKind::Param { param }) => {
            let f = prog.value_fn.get(n as usize).map(|&g| prog.func(g));
            let param = f.and_then(|f| f.params.get(*param as usize));
            let declared = param.and_then(|p| p.annotation.as_ref());
            declared.is_some_and(|a| {
                let mut types = a.text.split('|');
                types.all(|t| PLAIN.contains(&t.trim()))
            })
        }
        _ => false,
    }
}

/// The classes a value may be an object of.
fn instances<'l>(look: &'l Look<'_, '_, '_>, n: u32) -> impl Iterator<Item = u32> + 'l {
    let facts = look.facts.get(n as usize);
    let ents = facts.into_iter().flat_map(|f| &f.ents);
    ents.filter_map(|e| match e {
        Ent::Instance { class, .. } => Some(*class),
        _ => None,
    })
}

/// Whether a value is an object the program makes where it stands: a literal, or what `new` gives.
fn is_made(look: &Look<'_, '_, '_>, n: u32) -> bool {
    let prog = look.env.prog;
    match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Container { .. }) => true,
        Some(ValueKind::Call { call }) => {
            let g = prog.value_fn.get(n as usize);
            let call = g.and_then(|&g| prog.func(g).call(*call));
            call.is_some_and(|c| c.kind == CallKind::New)
        }
        _ => false,
    }
}

/// Whether a value is an object nothing else names yet: what `new` gives, and `this` in a
/// constructor.
fn is_new(look: &Look<'_, '_, '_>, n: u32) -> bool {
    let prog = look.env.prog;
    match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::This) => {
            let g = prog.value_fn.get(n as usize);
            g.is_some_and(|&g| prog.func(g).kind == FunctionKind::Constructor)
        }
        Some(ValueKind::Call { .. }) => is_made(look, n),
        _ => false,
    }
}
