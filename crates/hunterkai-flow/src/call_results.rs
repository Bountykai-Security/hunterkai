//! Whether a call can give only what the functions it runs return.
//!
//! A call is resolved to every function of the scan its callee may be, so that data is followed
//! wherever it may go. The callee may be something else as well (`options.path || itemPath`),
//! and a decorator may change what its function returns. No flow is lost by that, but it matters
//! to a reader that takes the text a function returns for the text its call gives and rules a
//! finding out by it: [`only_returns`] is what such a reader asks first.
//!
//! The answer is found by going back from the callee over everything that may give it its value.
//! What the scan does not show is not known: a function of a library, the result of a library
//! call, a value of an object that another object may replace (`{ path, ...custom }`,
//! `Object.assign(urls, custom)`, `setattr(client, "path", f)`), a name that no class of the scan
//! has and a base outside it may have. The answer rests on the call graph's own limits too: a
//! library call that replaces a function is seen when it is given the function next to the object
//! ([`Rewritten::pass`]), and not when it is given the object alone (`install(client)`).
//!
//! A reader that rules nothing out, but says what a finding still depends on, asks
//! [`run_as_written`]: there a decorator of a library counts as unknown too, unless the spec data
//! says that it hands on the function it is given (`functools.lru_cache`).

use hunterkai_core::atoms::SinkPosition;
use hunterkai_core::{LangFamily, VulnClass};
use hunterkai_ir::{CallKind, Const, ContainerKind, Decorator, EntryKey, ParamKind, ValueKind};
use hunterkai_specs::value_checks::Says;
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::bind::Static;
use crate::facts::{Ent, NodeFacts, SlotKey, entries_read_by};
use crate::graph::EdgeKind;
use crate::program::Program;
use crate::resolve::{Env, Res, Tables};
use crate::sinks::{LandingWalk, Taint, direct_targets};
use crate::url_parts::returned_values;

/// Something of the scan that holds functions under names.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Holder {
    /// The object a literal makes, by its value.
    Object(u32),
    /// The classes of one hierarchy and their objects, by its component.
    Classes(u32),
    Module(u32),
}

/// Objects, classes and modules of the scan that are given fields after they are made in ways
/// that a read of a field does not show, so that what it calls may be something else. A field
/// stored by its name (`urls.path = f`) is not one of them: a read of the field sees what is
/// stored.
#[derive(Default)]
pub(crate) struct Rewritten {
    /// Those that may be given any field: a library call copies fields into them
    /// (`Object.assign(urls, extra)`), a field is stored under a key that is not written, or
    /// methods are stored through the object that holds them (`Client.prototype.path = f`).
    whole: FxHashSet<Holder>,
    /// Those that a library call may give a field of this name (`setattr(client, "path", f)`).
    named: FxHashSet<(Holder, u32)>,
    /// Those that are given a value under a name that is not written (`setattr(settings, name,
    /// value)`). Only a function that is given that way counts for what they call.
    set: FxHashSet<Holder>,
}

impl Rewritten {
    /// Whether what `holder` holds under a name may be something else than a read of the name
    /// shows.
    fn may_replace(&self, holder: Holder, name: Option<u32>) -> bool {
        self.whole.contains(&holder) || name.is_some_and(|n| self.named.contains(&(holder, n)))
    }

    /// Whether one of the objects, classes and modules of the scan that value `n` may be is given a
    /// field of this name, or of any when there is none, in a way that a read of it does not show.
    pub fn may_fill(
        &self,
        prog: &Program<'_>,
        st: &Static,
        facts: &NodeFacts,
        n: u32,
        name: Option<u32>,
    ) -> bool {
        let mut holders = holders(prog, st, facts, n).into_iter();
        holders.any(|holder| self.set.contains(&holder) || self.may_replace(holder, name))
    }

    /// Whether another function may be stored under the name of function `f` in a way that a call
    /// of it does not show: in the classes it is a method of, or in its Python module.
    pub fn may_replace_function(
        &self,
        prog: &Program<'_>,
        st: &Static,
        t: &Tables,
        f: u32,
    ) -> bool {
        let (func, m) = (prog.func(f), prog.fn_module(f));
        let holder = match func.class {
            Some(c) => prog
                .gclass(m, c)
                .and_then(|c| st.h.comp.get(c as usize))
                .map(|&comp| Holder::Classes(comp)),
            None => (prog.family_of_fn(f) == Some(LangFamily::Python)).then_some(Holder::Module(m)),
        };
        holder.is_some_and(|h| self.may_replace(h, t.names.lookup(&func.name)))
    }

    /// Value `n` is given fields whose names are not written, as by a library call that copies
    /// them.
    pub fn fill(&mut self, prog: &Program<'_>, st: &Static, facts: &NodeFacts, n: u32) {
        self.whole.extend(holders(prog, st, facts, n));
    }

    /// An element is stored into value `n`. Its key may be any name of a JavaScript object
    /// (`this[key] = options[key]`).
    pub fn store_element(&mut self, prog: &Program<'_>, st: &Static, facts: &NodeFacts, n: u32) {
        let g = prog.value_fn.get(n as usize);
        if g.is_some_and(|&g| prog.family_of_fn(g) == Some(LangFamily::Js)) {
            self.fill(prog, st, facts, n);
        } else {
            self.store(prog, st, facts, n);
        }
    }

    /// A field is stored into value `n`.
    pub fn store(&mut self, prog: &Program<'_>, st: &Static, facts: &NodeFacts, n: u32) {
        self.whole.extend(behind(prog, st, facts, n));
    }

    /// Call `gc`, which runs no function of the scan that is known, may store a function it is
    /// given into an object, a class or a module that another argument gives it:
    /// - under the name that comes with the function: the text right before it
    ///   (`setattr(client, "path", f)`, `Object.defineProperty(urls, "path", { value: f })`), the
    ///   name an object literal has it under (`mixin(urls, { path: f })`) or its keyword;
    /// - under any name when there is none and the object comes first
    ///   (`setattr(client, name, f)`). What comes after a function is taken for what the function
    ///   is given (`submit(run, client)`).
    ///
    /// Right after an object and a text, anything but a constant may be a function
    /// (`setattr(client, "path", plugin.path)`).
    pub fn pass<'p>(
        &mut self,
        env: &Env<'p, '_>,
        t: &Tables,
        st: &Static,
        facts: &NodeFacts,
        held: &mut HeldFunctions<'p>,
        gc: u32,
    ) {
        let prog = env.prog;
        let call = prog.call(gc);
        let args = call.args.as_slice();
        let Some(&g) = prog.call_fn.get(gc as usize).filter(|_| args.len() > 1) else {
            return;
        };
        if let [object, name, ..] = args
            && prog
                .node(g, call.callee)
                .is_some_and(|c| sets_fields(t, facts, c))
            && let Some(object) = prog.node(g, object.value)
        {
            let name = prog.node(g, name.value).and_then(|n| prog.value(n));
            let is_text = |c: &Const| matches!(c, Const::Str(_));
            let written =
                matches!(name.map(|v| &v.kind), Some(ValueKind::Const { value }) if is_text(value));
            if !written {
                self.set.extend(holders(prog, st, facts, object));
            }
        }
        // The argument each comes from, with what a function may be stored into and with the
        // names functions come with, `None` for any name.
        let mut into: Vec<(usize, Holder)> = Vec::new();
        let mut names: Vec<(usize, Option<u32>)> = Vec::new();
        // The first so many of `into` may be given any name already.
        let mut filled = 0;
        // The argument before: whether it is a holder, whether it is a text right after one, and
        // the text.
        let (mut after_holder, mut after_name) = (false, false);
        let mut text: Option<&str> = None;
        for (i, a) in args.iter().enumerate() {
            let Some(n) = prog.node(g, a.value) else {
                continue;
            };
            let kind = prog.value(n).map(|v| &v.kind);
            let (functions, many) = held.of(env, facts, n);
            let is_const = matches!(kind, Some(ValueKind::Const { .. }));
            if many {
                names.push((i, None));
            } else if !functions.is_empty() || (after_name && !is_const) {
                let named = text.is_some() || a.keyword.is_some();
                if !named && functions.contains(&None) {
                    self.whole.extend(into.iter().skip(filled).map(|&(_, h)| h));
                    filled = into.len();
                }
                let with = text.into_iter().chain(a.keyword.as_deref());
                let with = with.chain(functions.into_iter().flatten());
                names.extend(with.filter_map(|k| Some((i, Some(t.names.lookup(k)?)))));
            }
            text = match kind {
                Some(ValueKind::Const {
                    value: Const::Str(s),
                }) => Some(s),
                _ => None,
            };
            after_name = after_holder && text.is_some();
            let holders = holders(prog, st, facts, n);
            after_holder = !holders.is_empty();
            into.extend(holders.into_iter().map(|h| (i, h)));
        }
        // An object with functions of its own is not given them by being passed.
        let mut stored = 0;
        for &(i, h) in &into {
            for &(_, name) in names.iter().filter(|&&(j, _)| i != j) {
                stored += 1;
                if let Some(name) = name.filter(|_| stored <= MAX_STORED_FUNCTION_NAMES) {
                    self.named.insert((h, name));
                } else {
                    env.hits.note(crate::bounds::Bound::StoredFunctionNames, gc);
                    self.whole.insert(h);
                    break;
                }
            }
        }
    }
}

/// Whether value `callee` is the function of its language that sets a field by its name.
fn sets_fields(t: &Tables, facts: &NodeFacts, callee: u32) -> bool {
    let paths = facts
        .get(callee as usize)
        .into_iter()
        .flat_map(|f| &f.paths);
    let mut paths = paths.map(|&p| t.paths.get(p));
    paths.any(|p| matches!(p, "setattr" | "builtins.setattr" | "Reflect.set"))
}

/// Most names one call is taken to store functions under, and most names of functions one literal
/// is read for. Past it the call may store one under any name.
const MAX_STORED_FUNCTION_NAMES: usize = 256;

/// What a field stored into value `n` may be stored into: the objects, classes and modules it
/// is, and the class whose methods it holds. What a module stores into itself is what it has
/// (`Object.assign(module.exports, { path })`).
fn holders(prog: &Program<'_>, st: &Static, facts: &NodeFacts, n: u32) -> SmallVec<[Holder; 2]> {
    let mut out = behind(prog, st, facts, n);
    let own = prog.value_fn.get(n as usize).map(|&g| prog.fn_module(g));
    let ents = facts.get(n as usize).into_iter().flat_map(|f| &f.ents);
    out.extend(ents.filter_map(|e| match *e {
        Ent::Obj(o) => Some(Holder::Object(o)),
        Ent::Module(m) => (own != Some(m)).then_some(Holder::Module(m)),
        Ent::Instance { .. } | Ent::Class(_) => classes(st, e),
        Ent::Func(_) => None,
    }));
    out
}

/// The classes whose methods value `n` holds (`Client.prototype`, `client.__dict__`).
fn behind(prog: &Program<'_>, st: &Static, facts: &NodeFacts, n: u32) -> SmallVec<[Holder; 2]> {
    let (Some(&g), Some(ValueKind::Field { base, name })) = (
        prog.value_fn.get(n as usize),
        prog.value(n).map(|v| &v.kind),
    ) else {
        return SmallVec::new();
    };
    if !matches!(name.as_str(), "prototype" | "__dict__") {
        return SmallVec::new();
    }
    let owner = prog.node(g, *base).and_then(|b| facts.get(b as usize));
    let ents = owner.iter().flat_map(|f| &f.ents);
    ents.filter_map(|e| classes(st, e)).collect()
}

/// The hierarchy of a class, or of the class of an object.
fn classes(st: &Static, e: &Ent) -> Option<Holder> {
    let (Ent::Instance { class, .. } | Ent::Class(class)) = *e else {
        return None;
    };
    st.h.comp
        .get(class as usize)
        .map(|&comp| Holder::Classes(comp))
}

/// The names under which literals hold functions of the scan, each literal read once.
#[derive(Default)]
pub(crate) struct HeldFunctions<'p> {
    literals: FxHashMap<u32, Held<'p>>,
}

/// The names under which one literal holds functions of the scan. `None` is a name that is not
/// written.
#[derive(Default)]
struct Held<'p> {
    /// The names of the functions in it and in the literals in it (`value` in
    /// `{ path: { value: f } }`).
    functions: Vec<Option<&'p str>>,
    /// Its names of the literals that hold them (`path`).
    literals: Vec<Option<&'p str>>,
    /// There are more than [`MAX_STORED_FUNCTION_NAMES`], and none is listed.
    many: bool,
}

impl<'p> HeldFunctions<'p> {
    /// The names under which value `n` holds functions of the scan, no name for a function
    /// itself, and whether it holds more of them than are listed.
    fn of(
        &mut self,
        env: &Env<'p, '_>,
        facts: &NodeFacts,
        n: u32,
    ) -> (SmallVec<[Option<&'p str>; 2]>, bool) {
        let mut names = SmallVec::new();
        let mut many = false;
        for e in facts.get(n as usize).iter().flat_map(|f| &f.ents) {
            match *e {
                Ent::Func(_) => names.push(None),
                Ent::Obj(o) => {
                    self.read(env, facts, o);
                    if let Some(held) = self.literals.get(&o) {
                        names.extend(held.functions.iter().chain(&held.literals).copied());
                        many |= held.many;
                    }
                }
                _ => {}
            }
        }
        (names, many)
    }

    /// Read literal `lit`, after the literals in it.
    fn read(&mut self, env: &Env<'p, '_>, facts: &NodeFacts, lit: u32) {
        let prog = env.prog;
        let mut open = vec![lit];
        let mut entered: FxHashSet<u32> = FxHashSet::default();
        while let Some(&n) = open.last() {
            let (false, Some(ValueKind::Container { entries, .. }), Some(&g)) = (
                self.literals.contains_key(&n),
                prog.value(n).map(|v| &v.kind),
                prog.value_fn.get(n as usize),
            ) else {
                open.pop();
                continue;
            };
            let values = entries.iter().map(|e| prog.node(g, e.value));
            if entered.insert(n) {
                open.extend(values.flatten().filter(|v| !entered.contains(v)));
                continue;
            }
            open.pop();
            let mut functions: FxHashSet<Option<&'p str>> = FxHashSet::default();
            let mut literals: FxHashSet<Option<&'p str>> = FxHashSet::default();
            let mut many = false;
            for (e, v) in entries.iter().zip(values) {
                let Some(v) = v else { continue };
                let name = match &e.key {
                    Some(EntryKey::Name { name }) => Some(name.as_str()),
                    _ => None,
                };
                let mut ents = facts.get(v as usize).into_iter().flat_map(|f| &f.ents);
                if ents.any(|e| matches!(e, Ent::Func(_))) {
                    functions.insert(name);
                } else if let Some(held) = self.literals.get(&v)
                    && (held.many || !held.functions.is_empty())
                {
                    functions.extend(held.functions.iter().copied());
                    literals.insert(name);
                    many |= held.many;
                }
                many |= functions.len().max(literals.len()) > MAX_STORED_FUNCTION_NAMES;
                if many {
                    break;
                }
            }
            let sorted = |names: FxHashSet<Option<&'p str>>| {
                let mut names: Vec<_> = names.into_iter().filter(|_| !many).collect();
                names.sort_unstable();
                names
            };
            let held = Held {
                functions: sorted(functions),
                literals: sorted(literals),
                many,
            };
            self.literals.insert(n, held);
        }
    }
}

/// A value call `call` gets its callee from: the callee itself, or a value `names` are read
/// from one after the other to get at it.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Origin<'p> {
    call: u32,
    node: u32,
    names: Vec<&'p str>,
}

impl<'p> Origin<'p> {
    /// The callee of call `gc`.
    fn callee(env: &Env<'_, '_>, gc: u32) -> Option<Origin<'p>> {
        let g = *env.prog.call_fn.get(gc as usize)?;
        Some(Origin {
            call: gc,
            node: env.prog.node(g, env.prog.call(gc).callee)?,
            names: Vec::new(),
        })
    }

    /// The same callee, found the same way from value `node`.
    fn from(&self, node: u32) -> Origin<'p> {
        Origin {
            node,
            ..self.clone()
        }
    }

    /// The same callee, found from value `node` by reading `name` first.
    fn through(&self, node: u32, name: &'p str) -> Origin<'p> {
        let mut names = vec![name];
        names.extend(&self.names);
        Origin {
            call: self.call,
            node,
            names,
        }
    }
}

/// Whether call `gc` gives nothing but what the functions of the scan it is resolved to
/// ([`direct_targets`]) return: its callee is known to be one of them, and no decorator of the
/// scan is around any.
pub(crate) fn only_returns(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    gc: u32,
    walk: &mut LandingWalk<'_>,
) -> bool {
    let mut open: Vec<Origin<'_>> = Vec::new();
    let mut seen: FxHashSet<Origin<'_>> = FxHashSet::default();
    if call_origins(env, tn, gc, walk, &mut open).is_none() {
        return false;
    }
    while let Some(o) = open.pop() {
        if seen.contains(&o) {
            continue;
        }
        // Each name is one more value the callee is held in.
        let depth = o.names.len() as u32;
        if !walk.step(env, depth, tn.graph.in_degree(o.node)) {
            return false;
        }
        if origins(env, tn, &o, walk, &mut open).is_none() {
            return false;
        }
        seen.insert(o);
    }
    true
}

/// Whether each of `calls` gives only what the functions of the scan it is resolved to return
/// ([`only_returns`]), and those functions run as they are written ([`is_as_written`]). Asked
/// for query text `n`, with the steps of one landing.
pub(crate) fn run_as_written(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    n: u32,
    calls: &[u32],
) -> bool {
    if calls.is_empty() {
        return true;
    }
    let (class, position) = (VulnClass::SqlInjection, SinkPosition::QueryText);
    let mut walk = LandingWalk::new(t, tn, n, class, position);
    walk.decorated_methods = true;
    let given = walk.steps_left();
    let as_written = |f: u32, walk: &mut LandingWalk<'_>| is_as_written(env, tn, f, walk);
    let run = calls.iter().all(|&gc| {
        direct_targets(tn, gc)
            .is_some_and(|targets| targets.iter().all(|tg| as_written(tg.func, &mut walk)))
            && only_returns(env, tn, gc, &mut walk)
    });
    tn.landings.take(given.saturating_sub(walk.steps_left()));
    run
}

/// Whether what is called by the name of function `f` is what the code of `f` says: each
/// decorator around it is one that the spec data says hands on the function it is given, no
/// other function may be stored under its name in its module or in the classes that have it, its
/// class defines the name once, and nothing the scan does not show is around those classes.
fn is_as_written(env: &Env<'_, '_>, tn: &Taint<'_>, f: u32, walk: &mut LandingWalk<'_>) -> bool {
    let prog = env.prog;
    let t = walk.t;
    let (func, m) = (prog.func(f), prog.fn_module(f));
    let Some(family) = prog.family_of_fn(f) else {
        return false;
    };
    if !walk.step(env, 0, func.decorators.len()) {
        return false;
    }
    let parent = func.parent.and_then(|p| prog.gfn(m, p));
    let hands_on = |p: u32| {
        // A builtin has the path of its module as well (`builtins.staticmethod`).
        let path = t.paths.get(p);
        let path = path.strip_prefix("builtins.").unwrap_or(path);
        let row = env.specs.value_check(family, path);
        row.is_some_and(|r| r.says == Says::SameFunction)
    };
    let same_function = |d: &Decorator| {
        let n = parent.and_then(|p| prog.node(p, d.value));
        let facts = n.and_then(|n| tn.facts.get(n as usize));
        facts.is_some_and(|x| {
            x.ents.is_empty() && !x.paths.is_empty() && x.paths.iter().all(|&p| hands_on(p))
        })
    };
    if !func.decorators.iter().all(same_function)
        || tn.graph.rewritten.may_replace_function(prog, tn.st, t, f)
    {
        return false;
    }
    let Some(class) = func.class else {
        return true;
    };
    let Some(class) = prog.gclass(m, class) else {
        return false;
    };
    let comp = tn.st.h.comp.get(class as usize).copied();
    let name = t.names.lookup(&func.name);
    let slot = comp.zip(name).and_then(|(comp, name)| {
        let slot = t.slots.get(&SlotKey::Class { comp, name })?;
        Some(t.slot_node(slot))
    });
    // The last definition of a name counts, and a condition may leave that one out.
    name.is_some_and(|name| tn.st.h.defines_once(class, name))
        && slot.is_none_or(|s| only_decorated(env, tn, s))
        && class_shows(env, tn, class, &func.name, walk)
}

/// Whether nothing is stored in slot `s` of a Python class but what decorators make of the
/// functions they are written above (`@staticmethod`).
fn only_decorated(env: &Env<'_, '_>, tn: &Taint<'_>, s: u32) -> bool {
    let prog = env.prog;
    tn.graph.in_edges(s).all(|(_, e)| {
        let Some(ValueKind::Call { call }) = prog.value(e.src).map(|v| &v.kind) else {
            return false;
        };
        let g = prog.value_fn.get(e.src as usize);
        let gc = g.and_then(|&g| prog.gcall(g, *call));
        e.kind == EdgeKind::Store && gc.is_some_and(|gc| prog.call(gc).kind == CallKind::Decorator)
    })
}

/// Add to `out` what must be known for call `gc` to give only what its functions return: its
/// callee. `None` when it runs anything else, or a function under a decorator of the scan.
fn call_origins(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    gc: u32,
    walk: &mut LandingWalk<'_>,
    out: &mut Vec<Origin<'_>>,
) -> Option<()> {
    for tg in direct_targets(tn, gc)? {
        if is_wrapped(env, tn, tg.func, walk) || is_replaced(env, tn, tg.func, walk) {
            return None;
        }
    }
    out.push(Origin::callee(env, gc)?);
    Some(())
}

/// Whether a decorator of the scan is around function `f` ([`changes`]): a call gives what that
/// makes of the function's result.
fn is_wrapped(env: &Env<'_, '_>, tn: &Taint<'_>, f: u32, walk: &mut LandingWalk<'_>) -> bool {
    let prog = env.prog;
    let func = prog.func(f);
    let parent = func.parent.and_then(|p| prog.gfn(prog.fn_module(f), p));
    changes(env, tn, &func.decorators, parent, walk)
}

/// Whether a call may store another function under the name of function `f` in its module
/// ([`Rewritten::pass`]). That changes what the name is in all of a Python module; in JavaScript
/// it is the exported name only, which is asked where it is read.
fn is_replaced(env: &Env<'_, '_>, tn: &Taint<'_>, f: u32, walk: &LandingWalk<'_>) -> bool {
    let prog = env.prog;
    let name = walk.t.names.lookup(&prog.func(f).name);
    prog.family_of_fn(f) == Some(LangFamily::Python)
        && tn
            .graph
            .rewritten
            .may_replace(Holder::Module(prog.fn_module(f)), name)
}

/// Whether one of `decorators`, written in function `parent`, is of the scan or one the analysis
/// cannot name: what it is around may become anything. A decorator of a library (a cache, a
/// route) is taken to hand on what it is given.
fn changes(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    decorators: &[Decorator],
    parent: Option<u32>,
    walk: &mut LandingWalk<'_>,
) -> bool {
    let prog = env.prog;
    walk.spend(decorators.len());
    decorators.iter().any(|d| {
        let facts = parent.and_then(|p| {
            // The decorator `@wrap("/")` applies is what the call of `wrap` gives.
            let made_by = d.call.and_then(|c| prog.func(p).call(c));
            let named = prog.node(p, made_by.map_or(d.value, |c| c.callee))?;
            tn.facts.get(named as usize)
        });
        facts.is_none_or(|x| {
            let unknown = |&p| walk.t.paths.is_unknown_rooted(p);
            !x.ents.is_empty() || x.paths.iter().all(unknown)
        })
    })
}

/// Whether the scan shows what `name` is read as from an object of class `class`, or from the
/// class: a method it has or inherits, a field the scan stores (what it stores is asked where it
/// is read), or nothing at all, when every ancestor is a class of the scan and none declares the
/// name. A base outside the scan may have the name otherwise, and so may a class that the scan
/// decorates or stores methods into.
fn class_shows(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    class: u32,
    name: &str,
    walk: &mut LandingWalk<'_>,
) -> bool {
    let prog = env.prog;
    let t = walk.t;
    let h = &tn.st.h;
    let (Some(&comp), Some(order)) = (h.comp.get(class as usize), h.mro.get(class as usize)) else {
        return false;
    };
    let id = t.names.lookup(name);
    if tn.graph.rewritten.may_replace(Holder::Classes(comp), id) {
        return false;
    }
    let mut closed = true;
    for &c in order {
        let Some(info) = prog.classes.get(c as usize) else {
            return false;
        };
        let parent = prog.gfn(info.module, info.class.def_func);
        if changes(env, tn, &info.class.decorators, parent, walk) {
            return false;
        }
        walk.spend(info.class.fields.len());
        let in_scan = h.bases.get(c as usize).map_or(0, Vec::len);
        closed &=
            in_scan >= info.class.bases.len() && info.class.fields.iter().all(|f| f.name != name);
    }
    let Some(id) = id else {
        return closed;
    };
    let slot = t.slots.get(&SlotKey::Class { comp, name: id });
    let stored = slot.is_some_and(|s| tn.graph.in_degree(t.slot_node(s)) > 0);
    closed || stored || h.lookup(class, id).is_some()
}

/// Add to `out` where value `o.node` comes from: the values that must be known for what is
/// called to be one of the functions the call is resolved to and nothing else. Nothing for a
/// value that is known by itself, and `None` for one that could be anything.
fn origins<'p>(
    env: &Env<'p, '_>,
    tn: &Taint<'_>,
    o: &Origin<'p>,
    walk: &mut LandingWalk<'_>,
    out: &mut Vec<Origin<'p>>,
) -> Option<()> {
    let prog = env.prog;
    let t = walk.t;
    let n = o.node;
    // The value is what is called, and not what it is read from.
    let called = o.names.is_empty();
    let is_target = |f: u32| {
        let info = tn.calls.get(o.call as usize);
        info.is_some_and(|c| c.targets.iter().any(|tg| tg.func == f))
    };
    if let Some(slot) = t.node_slot(n) {
        // A name of a module, a variable closures assign or a field: every value it is given.
        for (_, e) in tn.graph.in_edges(n) {
            match e.kind {
                EdgeKind::Store => out.push(o.from(e.src)),
                _ => return None,
            }
        }
        // A field of an object literal has what the literal gives it as well.
        if let Some(&SlotKey::Obj { node, name }) = t.slots.keys.get(slot as usize)
            && let Some(ValueKind::Container { entries, .. }) = prog.value(node).map(|v| &v.kind)
        {
            walk.spend(entries.len());
            let own = entries.iter().find_map(|e| match &e.key {
                Some(EntryKey::Name { name: k }) => {
                    (t.names.lookup(k) == Some(name)).then_some(k.as_str())
                }
                _ => None,
            });
            match own {
                Some(k) => out.push(o.through(node, k)),
                None if entries.iter().all(is_named) => {}
                None => return None,
            }
        }
        return Some(());
    }
    let key = |x: u32| t.node_slot(x).and_then(|s| t.slots.keys.get(s as usize));
    // A variable of this function that closures assign: what they give it.
    for (_, e) in tn.graph.in_edges(n) {
        if e.kind == EdgeKind::Load && matches!(key(e.src), Some(SlotKey::Capture { .. })) {
            out.push(o.from(e.src));
        }
    }
    let g = *prog.value_fn.get(n as usize)?;
    let js = prog.family_of_fn(g) == Some(LangFamily::Js);
    let facts = tn.facts.get(n as usize)?;
    let kind = &prog.value(n)?.kind;
    // What a name of a module is bound to. The path a JavaScript name has beside what it
    // resolves to is that of a path alias; a Python name with one is bound by another import.
    // A name with a path and nothing else is a library's.
    let bound = |r: &Res| {
        let of_scan = !r.facts.ents.is_empty() || !r.nodes.is_empty();
        let known_path = |&p: &u32| js && !t.paths.is_unknown_rooted(p);
        let fits = |e: &Ent| match e {
            Ent::Func(f) => called && is_target(*f),
            _ => !called,
        };
        of_scan && r.facts.paths.iter().all(known_path) && r.facts.ents.iter().all(fits)
    };
    match kind {
        // No constant can be called, and nothing read from `None`. A text has methods.
        ValueKind::Const { value } if called || matches!(value, Const::Null | Const::Undefined) => {
        }
        ValueKind::Func { func } => {
            let f = prog.gfn(prog.fn_module(g), *func)?;
            if !called || !is_target(f) {
                return None;
            }
        }
        // What a class has is asked where the name is read from it.
        ValueKind::Class { .. } if !called => {}
        ValueKind::Super if !called => {
            // Another base may be outside the scan.
            let name = t.names.lookup(o.names.first()?)?;
            let has = |e: &Ent| matches!(*e, Ent::Class(c) if tn.st.h.lookup(c, name).is_some());
            if !facts.ents.iter().any(has) {
                return None;
            }
        }
        ValueKind::This if !called && !facts.ents.is_empty() => {
            for e in &facts.ents {
                if let Ent::Obj(x) = e {
                    out.push(o.from(*x));
                }
            }
        }
        ValueKind::Param { param } => {
            let p = prog.func(g).params.get(*param as usize)?;
            if p.kind == ParamKind::Receiver {
                return (!called && !facts.ents.is_empty()).then_some(());
            }
            if tn.st.ann.contains_key(&n) {
                let mut ents = facts.ents.iter();
                let objects = !facts.ents.is_empty()
                    && facts.paths.is_empty()
                    && ents.all(|e| matches!(e, Ent::Instance { .. }));
                return (!called && objects).then_some(());
            }
            // What the calls of the function pass it, and its default.
            let from = out.len();
            for (_, e) in tn.graph.in_edges(n) {
                match e.kind {
                    EdgeKind::Arg { .. } | EdgeKind::Local(_) => out.push(o.from(e.src)),
                    EdgeKind::Load => {}
                    // What is stored into its fields is asked where they are read.
                    EdgeKind::StoreToBase if !called => {}
                    _ => return None,
                }
            }
            if out.len() == from {
                return None;
            }
        }
        ValueKind::Container {
            container: ContainerKind::Object | ContainerKind::Dict,
            entries,
        } => {
            let (first, rest) = o.names.split_first()?;
            let name = t.names.lookup(first);
            if tn.graph.element_stores.contains(&n)
                || tn.graph.rewritten.may_replace(Holder::Object(n), name)
            {
                return None;
            }
            for i in entries_read_by(ContainerKind::Object, entries, first) {
                let entry = entries.get(i).filter(|e| is_named(e))?;
                out.push(Origin {
                    call: o.call,
                    node: prog.node(g, entry.value)?,
                    names: rest.to_vec(),
                });
            }
        }
        ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
            for &i in inputs {
                out.push(o.from(prog.node(g, i)?));
            }
        }
        ValueKind::Checked { value, .. } | ValueKind::Await { value } => {
            out.push(o.from(prog.node(g, *value)?));
        }
        ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
            let r = tn.st.res.get(&n)?;
            if !bound(r) {
                return None;
            }
            out.extend(r.nodes.iter().map(|&x| o.from(x)));
            // The name may be assigned through the module object as well.
            if let ValueKind::Global { name } = kind
                && let Some(name) = t.names.lookup(name)
                && let module = prog.fn_module(g)
                && let Some(slot) = t.slots.get(&SlotKey::Global { module, name })
            {
                out.push(o.from(t.slot_node(slot)));
            }
        }
        ValueKind::Field { base, name } => {
            let base = prog.node(g, *base)?;
            out.push(o.through(base, name));
            for e in &tn.facts.get(base as usize)?.ents {
                match *e {
                    Ent::Module(m) => {
                        let id = t.names.lookup(name)?;
                        let replaced = tn.graph.rewritten.may_replace(Holder::Module(m), Some(id));
                        if replaced || !bound(t.member_cached(m, id)?) {
                            return None;
                        }
                    }
                    Ent::Instance { class, .. } | Ent::Class(class) => {
                        if !class_shows(env, tn, class, name, walk) {
                            return None;
                        }
                    }
                    Ent::Func(_) | Ent::Obj(_) => {}
                }
            }
            for (_, e) in tn.graph.in_edges(n) {
                match e.kind {
                    EdgeKind::Load => {
                        // A function stored under a name of a Python class is given the object
                        // it is called on, which the call graph does not model.
                        let of_class = matches!(key(e.src), Some(SlotKey::Class { .. }));
                        if called
                            && of_class
                            && !js
                            && tn.graph.in_degree(e.src) > 0
                            && !(walk.decorated_methods && only_decorated(env, tn, e.src))
                        {
                            return None;
                        }
                        out.push(o.from(e.src));
                    }
                    // What the object the name is read from holds, found through the object.
                    EdgeKind::Local(_)
                    | EdgeKind::KeyedRead
                    | EdgeKind::Ret { .. }
                    | EdgeKind::Summary { .. } => {}
                    _ => return None,
                }
            }
        }
        ValueKind::Call { call } => {
            let gc = prog.gcall(g, *call)?;
            let call = prog.call(gc);
            let method = prog.node(g, call.callee)?;
            if call.kind == CallKind::Decorator {
                // A function under a decorator, which `is_wrapped` looks at.
                out.push(o.from(prog.node(g, call.args.first()?.value)?));
            } else if let Some(targets) = direct_targets(tn, gc) {
                // What the functions of the scan it runs return.
                call_origins(env, tn, gc, walk, out)?;
                for tg in targets {
                    let returned = returned_values(env, tg.func, walk);
                    out.extend(returned.into_iter().map(|r| o.from(r)));
                }
            } else if let Some(ValueKind::Field { base, name }) =
                prog.value(method).map(|v| &v.kind)
                && js
                && name == "bind"
                && let [this] = call.args.as_slice()
                && this.spread.is_none()
            {
                // `path.bind(this)`: the same function, with its `this` chosen.
                if !called {
                    return None;
                }
                out.push(o.from(prog.node(g, *base)?));
            } else {
                // `new Client()`: a call of a class.
                let mut ents = facts.ents.iter();
                let object = !facts.ents.is_empty()
                    && ents.all(|e| matches!(e, Ent::Instance { exact: true, .. }));
                if called || !object {
                    return None;
                }
                out.push(o.from(method));
            }
        }
        _ => return None,
    }
    Some(())
}

/// Whether an entry of an object literal is written with its name.
fn is_named(e: &hunterkai_ir::Entry) -> bool {
    matches!(e.key, Some(EntryKey::Name { .. }))
}
