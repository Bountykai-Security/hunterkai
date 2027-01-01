//! What an options object holds under a name by the time a call gets it.
//!
//! Some spec rows hold only under conditions on the options of a call: PyJWT checks the signature
//! of a token unless `options["verify_signature"]` is off, and multer writes an upload itself
//! unless `options.storage` is other code. A program may write such an object down where it passes
//! it, but it may also fill it first (`options["verify_signature"] = False`,
//! `options.update(...)`, `Object.assign(options, extra)`), make it of another one
//! (`{**LOOSE, "verify_exp": False}`, `LOOSE.copy()`), have a call make it
//! (`dict(verify_signature=False)`) or pass it as the arguments of the call (`**arguments`).
//!
//! [`OptionValues::of`] gives the values the object may hold under the name, in whatever order the
//! program puts them there, and says whether those are all of them. They are not where the object,
//! or one it is made of, comes from somewhere the scan does not show, where a name is computed,
//! and where a method gets the name with something else (`options.setdefault(name, value)`). A
//! condition that asks for such an object is not decided.
//!
//! What a call without a model does with an object it is handed is not known either; it is taken to
//! read it, as a library does with the options it is given, unless it gets the name as well
//! (`Reflect.set(options, name, value)`). A function of the scan that such a call runs may write
//! into the object, though, and nothing says which objects it gets. So where the program writes the
//! name into a parameter, only a literal that is written in the call itself holds what it shows.

use hunterkai_ir::uses::Use;
use hunterkai_ir::{
    Arg, BindingTarget, Call, Const, ContainerKind, EntryKey, ExportTarget, FunctionKind,
    ParamKind, SpreadKind, StoreTarget, ValueId, ValueKind,
};
use hunterkai_specs::{ArgRef, PropagatorAtom};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::bounds::Bound;
use crate::checked_types::at_cap;
use crate::facts::{Ent, NodeFacts};
use crate::paths::UNKNOWN;
use crate::resolve::Env;
use crate::rules::{args_for_ref, const_str_of};

/// Most values visited (through spreads and merges) for one object.
const MAX_OPTION_VISITS: usize = 64;

/// Something put into an object after it was made.
#[derive(Clone, Copy, Debug)]
enum Written<'a> {
    /// The value under this name.
    Entry(&'a str, u32),
    /// Every entry of this value.
    Entries(u32),
    /// A value under a name the program computes.
    Anywhere,
    /// Whatever a method makes of this name and what else it gets.
    Named(u32),
}

/// What the program puts into the objects of a scan after it made them.
#[derive(Debug, Default)]
pub(crate) struct OptionValues<'a> {
    /// By object literal, and by the result or merge that was written into.
    written: FxHashMap<u32, Vec<Written<'a>>>,
    /// What the result of a call holds that copies an object or makes one of its arguments
    /// (`dict(name=value)`), by result. Where else in the program such an object is, nothing says,
    /// so only what is written into the result itself is in `written`.
    copies: FxHashMap<u32, Vec<Written<'a>>>,
    /// The results and merges handed to code that may write into them: a function of the scan, or
    /// one that no spec row speaks of.
    handed: FxHashSet<u32>,
    /// The names written into values the scan knows no literal of, but for parameters.
    elsewhere: FxHashSet<&'a str>,
    /// The names written into a parameter, `this`, a part of another value or a value the scan
    /// knows no literal of. The scan does not show every way there (`list.forEach(fill)`, `fill.call(null, options)`), so
    /// the value may be any literal that something else in the program can be as well.
    loose: FxHashSet<&'a str>,
    /// The names written into a value whose facts are cut, so that it may be more literals than
    /// the ones they name.
    cut: FxHashSet<&'a str>,
    /// Something is written into such a value under a name nobody knows.
    cut_anywhere: bool,
    /// The literals no value of the program but one argument of a library call can be
    /// ([`unshared_literals`]).
    unshared: FxHashSet<u32>,
    /// The literals a function of the scan gets as one of its `**` or `*` arguments, or whose
    /// entries it gets as arguments. A parameter that stands for one is not that object: it holds
    /// it, or is an entry of it.
    regrouped: FxHashSet<u32>,
}

/// The values an object may hold under a name.
#[derive(Debug, Default)]
pub(crate) struct Held {
    pub values: Vec<u32>,
    /// It holds no others, as far as the scan shows.
    pub all: bool,
}

/// Add what was put into an object to what it holds under `name`: the values, or more objects to
/// look into.
fn written_as(
    env: &Env<'_, '_>,
    what: Written<'_>,
    name: &str,
    work: &mut Vec<u32>,
    out: &mut Held,
) {
    match what {
        Written::Entry(key, value) if key == name => out.values.push(value),
        Written::Entry(..) => {}
        Written::Entries(value) => work.push(value),
        Written::Anywhere => out.all = false,
        Written::Named(key) => {
            out.all &= const_str_of(env, key).is_none_or(|key| key != name);
        }
    }
}

/// The object literals a value may be.
fn literals(facts: &NodeFacts, n: u32) -> impl Iterator<Item = u32> + '_ {
    let ents = facts.get(n as usize).map_or(&[][..], |f| &f.ents);
    ents.iter().filter_map(|e| match e {
        Ent::Obj(o) => Some(*o),
        _ => None,
    })
}

/// True when a value is what a call gives or a merge of values: such a value may be an object that
/// no literal stands for.
fn is_result(env: &Env<'_, '_>, n: u32) -> bool {
    matches!(
        env.prog.value(n).map(|v| &v.kind),
        Some(ValueKind::Call { .. } | ValueKind::Phi { .. } | ValueKind::Select { .. })
    )
}

/// The dict and object literals written in the arguments of a call and used nowhere else: no name
/// holds them, and the call (none of `runs_scanned`) runs no code of the scan. So whatever else the
/// program writes into, it is none of these.
fn unshared_literals(env: &Env<'_, '_>, runs_scanned: &FxHashSet<u32>) -> FxHashSet<u32> {
    let prog = env.prog;
    let mut out: FxHashSet<u32> = FxHashSet::default();
    let mut named: FxHashSet<u32> = FxHashSet::default();
    for g in 0..prog.fns.len() as u32 {
        let f = prog.func(g);
        // Per literal used: whether its one use so far is as such an argument.
        let mut uses: FxHashMap<ValueId, bool> = FxHashMap::default();
        f.each_use(|v, how| {
            let Some(value) = f.values.get(v as usize) else {
                return;
            };
            let ValueKind::Container {
                container: ContainerKind::Dict | ContainerKind::Object,
                ..
            } = value.kind
            else {
                return;
            };
            let is_written_there = match how {
                Use::Argument { call, .. } => {
                    f.call(call).is_some_and(|c| c.span.contains(&value.span()))
                        && prog
                            .gcall(g, call)
                            .is_some_and(|gc| !runs_scanned.contains(&gc))
                }
                _ => false,
            };
            uses.entry(v)
                .and_modify(|only| *only = false)
                .or_insert(is_written_there);
        });
        let once = uses.into_iter().filter(|&(_, only)| only);
        out.extend(once.filter_map(|(v, _)| prog.node(g, v)));
        // `library(options = {})` names the literal it is given.
        let m = prog.fn_module(g);
        let outer = f.captures.iter().filter_map(|c| c.outer);
        named.extend(outer.filter_map(|(o, v)| prog.node(prog.gfn(m, o)?, v)));
        if f.kind == FunctionKind::Module {
            let module = prog.module(m);
            let bound = module.bindings.iter().filter_map(|b| match b.target {
                BindingTarget::Value { value } => Some(value),
                _ => None,
            });
            let exported = module.exports.iter().filter_map(|e| match e.target {
                ExportTarget::Value { value } => Some(value),
                _ => None,
            });
            named.extend(bound.chain(exported).filter_map(|v| prog.node(g, v)));
        }
    }
    out.retain(|n| !named.contains(n));
    out
}

/// What an argument adds to the object its call fills or makes: one entry when it has a name, and
/// its own entries otherwise.
fn written_by<'a>(env: &Env<'_, 'a>, g: u32, a: &'a Arg) -> Written<'a> {
    match (&a.keyword, env.prog.node(g, a.value)) {
        (Some(name), Some(value)) => Written::Entry(name.as_str(), value),
        (None, Some(value)) => Written::Entries(value),
        (_, None) => Written::Anywhere,
    }
}

/// What the arguments that `from` names add.
fn given_as<'a>(env: &Env<'_, 'a>, g: u32, call: &'a Call, from: &ArgRef) -> Vec<Written<'a>> {
    let every = matches!(from, ArgRef::Name(name) if name == "*");
    let values = if every {
        Vec::new()
    } else {
        args_for_ref(call, from)
    };
    let given = call
        .args
        .iter()
        .filter(|a| every || values.contains(&a.value));
    given.map(|a| written_by(env, g, a)).collect()
}

impl<'a> OptionValues<'a> {
    /// Read the stores and the calls of the program. `rows` gives the propagator rows of a call.
    pub fn find<'s: 'r, 'r>(
        env: &Env<'s, 'a>,
        facts: &NodeFacts,
        rows: impl Fn(u32) -> Vec<&'r PropagatorAtom>,
    ) -> OptionValues<'a> {
        let prog = env.prog;
        let mut out = OptionValues::default();
        for g in 0..prog.fns.len() as u32 {
            for s in &prog.func(g).stores {
                let (base, name) = match &s.target {
                    StoreTarget::Field { base, name } => (*base, Some(name.as_str())),
                    StoreTarget::Index { base, .. } => (*base, None),
                    _ => continue,
                };
                let Some(bn) = prog.node(g, base) else {
                    continue;
                };
                let what = match (name, prog.node(g, s.value)) {
                    (Some(name), Some(value)) => Written::Entry(name, value),
                    _ => Written::Anywhere,
                };
                out.add(env, facts, bn, what);
            }
            for p in &prog.func(g).params {
                if matches!(p.kind, ParamKind::VarArgs | ParamKind::KwArgs)
                    && let Some(pn) = prog.node(g, p.value)
                {
                    out.regrouped.extend(literals(facts, pn));
                }
            }
        }
        let mut runs_scanned: FxHashSet<u32> = FxHashSet::default();
        for gc in 0..prog.n_calls() {
            let call = prog.call(gc);
            let g = prog.call_fn[gc as usize];
            let callee = prog.node(g, call.callee);
            let runs_scanned_code = callee.and_then(|c| facts.get(c as usize)).is_some_and(|f| {
                let mut ents = f.ents.iter();
                ents.any(|e| matches!(e, Ent::Func(_) | Ent::Class(_) | Ent::Instance { .. }))
            });
            if runs_scanned_code {
                runs_scanned.insert(gc);
                let spread = call.args.iter().filter(|a| a.spread.is_some());
                for n in spread.filter_map(|a| prog.node(g, a.value)) {
                    out.regrouped.extend(literals(facts, n));
                }
            }
            let receiver = call.receiver.and_then(|r| prog.node(g, r));
            let is_object = |n: u32| literals(facts, n).next().is_some() || is_result(env, n);
            let positional: Vec<u32> = call
                .args
                .iter()
                .filter(|a| a.keyword.is_none())
                .filter_map(|a| prog.node(g, a.value))
                .collect();
            if let (Some(r), [name, _, ..]) = (receiver.filter(|&r| is_object(r)), &positional[..])
            {
                out.add(env, facts, r, Written::Named(*name));
            }
            // `Reflect.set(options, name, value)`, `operator.setitem(options, name, value)`
            if let [object, name, _, ..] = positional[..]
                && !runs_scanned_code
                && is_object(object)
            {
                out.add(env, facts, object, Written::Named(name));
            }
            let mut all = receiver.into_iter().chain(positional.iter().copied());
            if !all.any(is_object) && call.args.iter().all(|a| a.keyword.is_none()) {
                continue;
            }
            let rows = rows(gc);
            if runs_scanned_code || rows.is_empty() {
                let values = call.args.iter().filter_map(|a| prog.node(g, a.value));
                out.handed.extend(values.filter(|&n| is_result(env, n)));
            }
            for row in rows {
                let Some(to) = row.to.as_ref().filter(|to| !to.is_result()) else {
                    if row.keeps_names
                        && !runs_scanned_code
                        && let Some(result) = prog.node(g, call.result)
                    {
                        let mut holds = Vec::new();
                        for from in &row.from {
                            let given = if from.is_receiver() {
                                receiver.into_iter().map(Written::Entries).collect()
                            } else {
                                given_as(env, g, call, from)
                            };
                            holds.extend(given);
                        }
                        out.copies.insert(result, holds);
                    }
                    continue;
                };
                for target in args_for_ref(call, to) {
                    let Some(tn) = prog.node(g, target) else {
                        continue;
                    };
                    for a in call.args.iter().filter(|a| a.value != target) {
                        out.add(env, facts, tn, written_by(env, g, a));
                    }
                }
            }
        }
        if out.cut_anywhere || !out.cut.is_empty() || !out.loose.is_empty() {
            out.unshared = unshared_literals(env, &runs_scanned);
        }
        out
    }

    fn add(&mut self, env: &Env<'_, '_>, facts: &NodeFacts, n: u32, what: Written<'a>) {
        let is_parameter = matches!(
            env.prog.value(n).map(|v| &v.kind),
            Some(ValueKind::Param { .. } | ValueKind::This)
        );
        let mut is_known = false;
        for o in literals(facts, n) {
            self.written.entry(o).or_default().push(what);
            is_known = true;
        }
        if is_result(env, n) {
            self.written.entry(n).or_default().push(what);
        } else if let (false, Written::Entry(name, _)) = (is_known, what)
            && !is_parameter
        {
            self.elsewhere.insert(name);
        }
        let is_part = matches!(
            env.prog.value(n).map(|v| &v.kind),
            Some(
                ValueKind::Field { .. }
                    | ValueKind::Index { .. }
                    | ValueKind::Iter { .. }
                    | ValueKind::Unpack { .. }
            )
        );
        if let Written::Entry(name, _) = what
            && (is_parameter || is_part || !is_known)
        {
            self.loose.insert(name);
        }
        if is_known && facts.get(n as usize).is_some_and(|f| at_cap(env, f)) {
            match what {
                Written::Entry(name, _) => {
                    self.cut.insert(name);
                }
                _ => self.cut_anywhere = true,
            }
        }
    }

    /// What value `n` may hold under `name`.
    pub fn of(&self, env: &Env<'_, '_>, facts: &NodeFacts, n: u32, name: &str) -> Held {
        let prog = env.prog;
        let mut out = Held {
            values: Vec::new(),
            all: true,
        };
        let mut seen: Vec<u32> = Vec::new();
        let mut is_copy = false;
        let mut work = vec![n];
        while let Some(m) = work.pop() {
            if seen.contains(&m) {
                continue;
            }
            if seen.len() >= MAX_OPTION_VISITS {
                env.hits.note(Bound::OptionVisits, n);
                out.all = false;
                break;
            }
            seen.push(m);
            for &what in self.written.get(&m).into_iter().flatten() {
                written_as(env, what, name, &mut work, &mut out);
            }
            if let Some(holds) = self.copies.get(&m) {
                is_copy = true;
                for &what in holds {
                    written_as(env, what, name, &mut work, &mut out);
                }
                continue;
            }
            let Some((kind, &g)) = prog
                .value(m)
                .map(|v| &v.kind)
                .zip(prog.value_fn.get(m as usize))
            else {
                self.others(env, facts, m, &mut work, &mut out);
                continue;
            };
            match kind {
                ValueKind::Container { container, entries } => {
                    // A list may hold the entries as pairs.
                    out.all &= matches!(container, ContainerKind::Dict | ContainerKind::Object);
                    // An entry takes the place of the ones before it.
                    for entry in entries.iter().rev() {
                        let Some(value) = prog.node(g, entry.value) else {
                            out.all = false;
                            continue;
                        };
                        match &entry.key {
                            Some(EntryKey::Name { name: key }) if key == name => {
                                out.values.push(value);
                                break;
                            }
                            Some(EntryKey::Spread) => work.push(value),
                            Some(EntryKey::Computed { .. }) => out.all = false,
                            Some(EntryKey::Name { .. }) | None => {}
                        }
                    }
                }
                // Nothing to spread, and no field to read.
                ValueKind::Const {
                    value: Const::Null | Const::Undefined | Const::Bool(_),
                } => {}
                ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                    for &i in inputs {
                        match prog.node(g, i) {
                            Some(i) => work.push(i),
                            None => out.all = false,
                        }
                    }
                }
                ValueKind::Spread { value } | ValueKind::Checked { value, .. } => {
                    match prog.node(g, *value) {
                        Some(value) => work.push(value),
                        None => out.all = false,
                    }
                }
                _ => self.others(env, facts, m, &mut work, &mut out),
            }
        }
        if is_copy {
            out.all &= !self.elsewhere.contains(name);
            out.all &= seen.iter().all(|m| !self.handed.contains(m));
        }
        if self.cut_anywhere || self.cut.contains(name) || self.loose.contains(name) {
            out.all &= seen.iter().all(|m| self.unshared.contains(m));
        }
        out
    }

    /// The literals a value stands for, when it is nothing else.
    fn others(
        &self,
        env: &Env<'_, '_>,
        facts: &NodeFacts,
        m: u32,
        work: &mut Vec<u32>,
        out: &mut Held,
    ) {
        out.all &= facts.get(m as usize).is_some_and(|f| {
            !f.ents.is_empty()
                && !at_cap(env, f)
                && f.ents.iter().all(|e| matches!(e, Ent::Obj(_)))
                && f.paths.iter().all(|&p| p == UNKNOWN)
                && literals(facts, m).all(|o| !self.regrouped.contains(&o))
        });
        work.extend(literals(facts, m));
    }

    /// What the `**` arguments of a call may give it under `name`.
    pub fn of_keywords(
        &self,
        env: &Env<'_, '_>,
        facts: &NodeFacts,
        call: &Call,
        g: u32,
        name: &str,
    ) -> Held {
        let mut out = Held {
            values: Vec::new(),
            all: true,
        };
        for a in &call.args {
            if a.spread != Some(SpreadKind::Keyword) {
                continue;
            }
            match env.prog.node(g, a.value) {
                Some(n) => {
                    let held = self.of(env, facts, n, name);
                    out.values.extend(held.values);
                    out.all &= held.all;
                }
                None => out.all = false,
            }
        }
        out
    }
}
