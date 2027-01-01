//! Property names: which data chooses the names a mapping holds.
//!
//! A sink at the position `property-name` writes one property per name: `Model(**fields)`,
//! `Object.assign(record, fields)`, `setattr(record, name, value)`. Attacker data that only
//! fills a value under a name the code wrote sets nothing the code did not mean to set, however
//! far the mapping travels before it is written. [`choosers`] walks back from the value at the
//! sink to what chooses its names:
//!
//! * **A dict or object literal** holds the names its constant keys write, which choose
//!   nothing, the names of every mapping spread into it (`{**fields, "owner": user}`), its
//!   computed keys (`{key: value for key, value in fields.items()}`), and the names of the
//!   mappings a library call merges into it (`attrs.update(fields)`), but for the arguments
//!   that call takes by name. A computed key that can only be a name the code wrote is left
//!   out: one built around text of the code, and one the conditions of its comprehension hold
//!   to such names (`if key in EDITABLE`, see below). A list literal holds the names of its
//!   elements.
//! * **A parameter that collects keyword arguments** (`**fields`) holds one name per argument
//!   passed by name, which the caller wrote, and the names of each mapping a caller spreads
//!   into the call.
//! * **What lists the names or the entries of a mapping**, or copies it, holds its names: a
//!   loop over it and the calls a spec row says do (`own_keys` and `keeps_names` of a
//!   propagator), but for the arguments such a call takes by name (`dict(title=title)`).
//! * **A value that only passes another one on** (a branch merge, a parameter, a module-level
//!   name, a captured variable) holds the names of that one.
//! * **The result of functions of the scan** holds the names of what they return; when request
//!   data chooses one of them, the result is taken as a whole.
//! * **What is written into any of these later** adds its names: a field written by its name
//!   none, a mapping a library call merges into it the names of that mapping, and a function of
//!   the scan it is passed to the names that function writes into its parameter. When request
//!   data may choose one of the last, the value is taken as a whole. The same object may be
//!   written into under another name (`const all = fields; Object.assign(all, values)`), and
//!   which of the two comes first is not looked at: where request data may choose the names, the
//!   value counts as it does without this walk. So does one that was written into and that
//!   something holds which may write into it unseen: an object, a list, or a library call that
//!   gets a whole request body with it.
//! * **An object that a function of the scan makes** is another one at each call, so what is
//!   written into the results of its other calls is not in this one. One that is kept (in a
//!   module-level name, a field, a captured variable) and given out again is the same for all of
//!   them. This is told apart where the sink's library stores an object under a name as it is
//!   (`shallow` of the sink atom). Elsewhere such an object may name what else is written, and
//!   the value counts as it does without this walk. So does an object that anything but the
//!   sink gets: it is told apart only where every use of it is a read or a write of a value, a
//!   copy, another name for it in the function, a `return` or the call of the sink. A list, an
//!   object, a field or a function inside may hand it on unseen, and so may any other call. The
//!   variables of a module's own code are open to all its functions, so there none is told apart.
//!   Nor is one where request data may choose names that this walk cannot tell (see below), such
//!   as those written into a copy of it by a computed name.
//!
//! Anything else that brings request data is taken as a whole: a mapping built in a way this
//! walk does not know chooses its names, and so does one that an object holds in a field.
//!
//! **What a condition limits.** A condition holds a key to names the code wrote when it lets an
//! entry through only for a key equal to a constant text or in a collection of them: a literal,
//! a module-level name, a class attribute, an argument every call writes that way, a copy, what
//! a function of the scan returns. How the condition came out decides: `key != "id"`, `key not
//! in (...)`, `not key.startswith("_")` and `if value` let any other name through, and so does
//! an `or` with one side that does. A condition that lets an entry through for something else it
//! finds about the key (`hasattr(Model, key)`, a collection whose names are not known) may
//! limit the names or not.
//!
//! The graph does not show two things: the name a write by a computed name uses (`attrs[name] =
//! value` leaves only its value), and whether a value joined with a literal is its condition
//! (`{...(draft && { status: "draft" })}`) or what it stands in for. Where request data may
//! choose names that way, or passes a condition that may limit them, the mapping counts as it
//! does without this walk: a literal at the sink itself is not reported for them, and it is
//! taken as a whole behind anything else. A list literal at the sink itself names nothing.

use std::cell::{OnceCell, RefCell};

use hunterkai_core::atoms::SinkPosition;
use hunterkai_core::record::StepKind;
use hunterkai_core::{LangFamily, VulnClass};
use hunterkai_ir::uses::Use;
use hunterkai_ir::{
    CallKind, CompareOp, ContainerKind, Entry, EntryKey, Formula, Function, OpKind, ParamKind,
    StoreTarget, StrPart, Unsupported, Value, ValueId, ValueKind,
};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::bounds::Bound;
use crate::calls::port_nodes;
use crate::facts::Ent;
use crate::frame_readers::module_reads_frames;
use crate::graph::{Edge, EdgeKind, SumTo};
use crate::resolve::{Env, Tables};
use crate::sinks::{
    MAX_LANDING_STEPS, MAX_TARGET_DEPTH, MAX_TARGET_VISITS, Taint, const_str, edge_between, fits,
    landing, made_by, pass_through, pass_through_besides, returned_values, returned_values_besides,
    spread_argument,
};

/// A value that chooses names of a mapping at a sink.
pub(crate) struct Chooser {
    pub node: u32,
    /// The values between it and the value at the sink, nearest first, each with the edge into
    /// it.
    pub via: Vec<(u32, Option<u32>)>,
    /// All of its taint counts, whatever its shape: a bound ended the walk here, or a call that
    /// may choose names by any of it gets the value.
    pub cut: bool,
}

/// How something writes into a value after it was made (see [`later_write`]).
enum LaterWrite {
    /// A library call merges what the edge comes from into it, its receiver or an argument.
    Merged { call: u32 },
    /// A function of the scan that gets it at this port writes into it.
    ByFunction { target: u32, port: u16 },
}

/// How edge `e` writes into its value after that was made, if it does. `made` is the call whose
/// result the value is, if it is one: what that call puts into its result makes the value.
fn later_write(e: &Edge, made: Option<u32>) -> Option<LaterWrite> {
    match e.kind {
        EdgeKind::Propagator { call, .. } if made != Some(call) => {
            Some(LaterWrite::Merged { call })
        }
        EdgeKind::Summary {
            call,
            target,
            to: SumTo::Port(port),
            ..
        } if made != Some(call) => Some(LaterWrite::ByFunction { target, port }),
        _ => None,
    }
}

/// The constructs that the front ends note as not modelled and that hide no use of a variable: an
/// error that is caught, what a generator is sent, a module that is loaded.
const HIDES_NO_USE: [&str; 5] = [
    "catch_clause",
    "except_clause",
    "yield",
    "yield_expression",
    "dynamic_import",
];

/// The methods of a Python dict (the library reference, "Mapping Types"). The IR has the same form
/// for `fields.update` and `fields["update"]`.
const OF_A_DICT: [&str; 11] = [
    "clear",
    "copy",
    "fromkeys",
    "get",
    "items",
    "keys",
    "pop",
    "popitem",
    "setdefault",
    "update",
    "values",
];

/// The names a computed key can be, from the least to the most.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Names {
    /// Only names the code wrote.
    Listed,
    /// Which ones is not known: a condition tests the key against something the walk cannot
    /// read.
    Unknown,
    /// Any name, or any but a few.
    Any,
}

/// The names written into values by a computed name (`attrs[name] = value`): the classes of
/// attacker data among them.
pub(crate) struct WrittenNames {
    /// By the value written into, and by each object that value is known to be.
    into: FxHashMap<u32, u64>,
    /// By the value alone, sorted ([`WrittenNames::by_value`]).
    by_value: OnceCell<Vec<(u32, u64)>>,
    /// By module: whether the IR has every use that its code makes of a variable.
    shown: RefCell<FxHashMap<u32, bool>>,
    /// By function: whether the functions inside it only read its variables that may change.
    read_inside: RefCell<FxHashMap<u32, bool>>,
}

impl WrittenNames {
    pub(crate) fn of(tn: &Taint<'_>) -> WrittenNames {
        let classes = |keys: &[u32]| keys.iter().fold(0, |m, &k| m | (tn.mask)(k));
        WrittenNames {
            into: tn
                .graph
                .element_keys
                .iter()
                .map(|(&n, keys)| (n, classes(keys)))
                .filter(|&(_, m)| m != 0)
                .collect(),
            by_value: OnceCell::new(),
            shown: RefCell::default(),
            read_inside: RefCell::default(),
        }
    }

    /// Whether the IR has every use that the code makes of a variable of function `g`: its module
    /// was read completely, nothing in it reaches variables by a name it is given, and the
    /// functions inside `g` only read its variables that may change. A captured variable stands in
    /// the IR with the value it has where the inner function is made, in JavaScript with its last
    /// one too: that it holds the object in between is not shown. The variables of the module's own
    /// code are open to all its functions.
    fn shows_every_use(&self, env: &Env<'_, '_>, g: u32) -> bool {
        env.prog.func(g).parent.is_some()
            && self.module_shows(env, env.prog.fn_module(g))
            && *self
                .read_inside
                .borrow_mut()
                .entry(g)
                .or_insert_with(|| is_only_read_inside(env, g))
    }

    fn module_shows(&self, env: &Env<'_, '_>, m: u32) -> bool {
        *self.shown.borrow_mut().entry(m).or_insert_with(|| {
            let module = env.prog.module(m);
            let is_eval =
                |v: &Value| matches!(&v.kind, ValueKind::Global { name } if name == "eval");
            let by_name = match env.prog.fam.get(m as usize).copied().flatten() {
                Some(LangFamily::Python) => module_reads_frames(module),
                _ => module
                    .functions
                    .iter()
                    .any(|f| f.values.iter().any(is_eval)),
            };
            let hides = |u: &Unsupported| !HIDES_NO_USE.contains(&u.kind.as_str());
            !by_name
                && !module.respelled_names
                && module.partial_ranges.is_empty()
                && !module.unsupported.iter().any(hides)
        })
    }

    /// The writes by the value that stands before the brackets, gathered when one first asks.
    fn by_value(&self, env: &Env<'_, '_>, tn: &Taint<'_>) -> &[(u32, u64)] {
        self.by_value.get_or_init(|| {
            let prog = env.prog;
            let mut out: Vec<(u32, u64)> = Vec::new();
            for g in 0..prog.fns.len() as u32 {
                for s in &prog.func(g).stores {
                    if let StoreTarget::Index { base, key } = &s.target
                        && let (Some(b), Some(k)) = (prog.node(g, *base), prog.node(g, *key))
                    {
                        out.push((b, (tn.mask)(k)));
                    }
                }
            }
            out.retain(|&(_, classes)| classes != 0);
            out.sort_unstable();
            out
        })
    }
}

/// Whether each function inside `g` only reads the variables of `g` that may hold another value
/// than the IR shows.
fn is_only_read_inside(env: &Env<'_, '_>, g: u32) -> bool {
    let m = env.prog.fn_module(g);
    let family = env.prog.family_of_fn(g);
    let functions = &env.prog.module(m).functions;
    let is_inside = |f: &Function| {
        let mut around = f.parent;
        // As many steps as there are functions, should the IR hold a loop.
        for _ in functions {
            match around {
                Some(p) if env.prog.gfn(m, p) == Some(g) => return true,
                Some(p) => around = functions.get(p as usize).and_then(|f| f.parent),
                None => return false,
            }
        }
        true
    };
    functions.iter().all(|f| {
        if f.captures.is_empty() || !is_inside(f) {
            return true;
        }
        let may_change = |capture: u32| {
            f.captures.get(capture as usize).is_none_or(|c| {
                let of_g = c.outer.is_none_or(|(of, _)| env.prog.gfn(m, of) == Some(g));
                of_g && !c.is_set_once
            })
        };
        let mut is_read = true;
        f.each_use(|v, how| {
            if let Some(ValueKind::Capture { capture }) = f.value(v).map(|v| &v.kind) {
                is_read &= only_reads(f, family, v, how) || !may_change(*capture);
            }
        });
        is_read
    })
}

/// Whether use `how` of object `v` in `f` is a read of a value or a copy, which leaves the object
/// as it is and hands it on to nothing.
fn only_reads(f: &Function, family: Option<LangFamily>, v: ValueId, how: Use) -> bool {
    let Use::Part { of } = how else {
        return how == Use::DeletedFrom;
    };
    match f.value(of).map(|v| &v.kind) {
        // A value under a name. In Python a method of the dict reads the same way.
        Some(ValueKind::Field { name, .. }) => {
            family != Some(LangFamily::Python)
                || !(OF_A_DICT.contains(&name.as_str()) || name.starts_with("__"))
        }
        Some(ValueKind::Index { base, .. }) => *base == v,
        Some(ValueKind::Unpack { .. } | ValueKind::Iter { .. } | ValueKind::Concat { .. }) => true,
        Some(ValueKind::Op { .. }) => f.is_answer(of),
        // `{...fields}` copies it.
        Some(ValueKind::Container { entries, .. }) => entries.iter().all(|e| {
            let is_key = matches!(&e.key, Some(EntryKey::Computed { value }) if *value == v);
            !is_key && (e.value != v || e.key == Some(EntryKey::Spread))
        }),
        _ => false,
    }
}

/// What the walk asks a sink that writes one property per name.
#[derive(Clone, Copy)]
pub(crate) struct NameSink<'w> {
    /// The sink's call, if it is one.
    pub call: Option<u32>,
    pub written: &'w WrittenNames,
    /// An object under a name is stored as it is ([`hunterkai_specs::SinkAtom::shallow`]).
    pub shallow: bool,
}

/// True for an edge into a value that may be the same object as the one the edge comes from: it
/// is only handed on by a name, a field, an argument or a result.
fn hands_on(kind: EdgeKind) -> bool {
    matches!(
        kind,
        EdgeKind::Local(StepKind::Assign)
            | EdgeKind::Load
            | EdgeKind::Store
            | EdgeKind::Capture
            | EdgeKind::Arg { .. }
            | EdgeKind::Ret { .. }
            | EdgeKind::CallbackArg { .. }
            | EdgeKind::CallbackRet { .. }
            | EdgeKind::Unknown { .. }
    )
}

/// The values whose taint of `class` chooses names of the mapping (or the name) `n` holds.
/// `None` when `n` is not made of parts whose names are known apart from their values: then all
/// of its taint counts, as for any other value.
pub(crate) fn choosers(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    sink: NameSink<'_>,
    n: u32,
    class: VulnClass,
) -> Option<Vec<Chooser>> {
    let mut w = Walk {
        env,
        t,
        tn,
        sink,
        bit: class.bit(),
        root: n,
        visits: 0,
        steps: MAX_LANDING_STEPS,
        seen: FxHashSet::default(),
        handed_on: FxHashSet::default(),
        runs: Vec::new(),
        run: None,
        elsewhere: Vec::new(),
        asked: FxHashSet::default(),
        path: Vec::new(),
        out: Vec::new(),
        apart: false,
        unlisted: false,
        besides_writes: false,
        held: false,
    };
    w.names_of(n);
    // What holds the mapping may write other names into it than the walk has seen.
    w.unlisted |= w.besides_writes && w.held;
    if !w.apart {
        return None;
    }
    // What other calls give was left out. That is right only for an object that nothing else gets,
    // and where the walk can tell every name: a literal at the sink is not reported for the rest.
    if !w.elsewhere.is_empty() && (w.unlisted || !w.all_uses_are_known()) {
        let sink = NameSink {
            shallow: false,
            ..sink
        };
        return choosers(env, t, tn, sink, n, class);
    }
    let position = SinkPosition::PropertyName;
    let (at_sink, _) = landing(env, t, tn, n, class, position);
    let as_before = if fits(position, at_sink) {
        w.unlisted
    } else {
        at_sink.list
    };
    (!as_before).then_some(w.out)
}

/// One run of a function whose result the walk goes into.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Run {
    function: u32,
    call: u32,
    /// The run that makes the call, by its place in [`Walk::runs`], if the walk came through it.
    by: Option<usize>,
}

struct Walk<'w, 'e, 's, 'c> {
    env: &'w Env<'e, 's>,
    t: &'w Tables,
    tn: &'w Taint<'c>,
    sink: NameSink<'w>,
    bit: u64,
    /// The value at the sink, which the bounds the walk reaches are noted against.
    root: u32,
    visits: u32,
    /// Steps left: the entries, edges, arguments and conditions the walk may still look at. A
    /// literal may hold any number of them.
    steps: usize,
    seen: FxHashSet<u32>,
    /// The values looked at for what is written into an object under another name
    /// ([`Walk::note_writes`]), each with the run that made the object ([`Walk::maker`]).
    handed_on: FxHashSet<(u32, Option<usize>)>,
    /// The runs of functions that the walk went into by what they return.
    runs: Vec<Run>,
    /// The run that gives the current value, by its place in `runs`.
    run: Option<usize>,
    /// What other calls of these functions give.
    elsewhere: Vec<u32>,
    /// The values looked at for what is written into them, and for what holds them.
    asked: FxHashSet<u32>,
    /// The values between the sink and the current value, outermost first, each with the edge
    /// from the next value into it.
    path: Vec<(u32, Option<u32>)>,
    out: Vec<Chooser>,
    /// Some value was taken apart into names and values.
    apart: bool,
    /// Request data may choose names the walk cannot tell: one written into a value on the way
    /// by a computed name, those of a value that may only be a condition, or a key that a
    /// condition tests against something it cannot read.
    unlisted: bool,
    /// A mapping on the way was written into after it was made, and the walk went on besides
    /// these writes. Without them it would take the mapping as a whole.
    besides_writes: bool,
    /// Something holds a mapping on the way that may write into it unseen ([`Walk::holds`]).
    held: bool,
}

impl Walk<'_, '_, '_, '_> {
    fn tainted(&self, n: u32) -> bool {
        (self.tn.mask)(n) & self.bit != 0
    }

    /// True when the walk has to look at `n`: it holds attacker data, and no other way led to
    /// it before. A mapping spread into a literal again and again is looked at once.
    fn open(&self, n: u32) -> bool {
        self.tainted(n) && !self.seen.contains(&n)
    }

    /// Count `steps` more steps.
    fn spend(&mut self, steps: usize) {
        self.steps = self.steps.saturating_sub(steps);
    }

    /// The edge from `src` into `n`, if any; none is looked for past the last step.
    fn edge(&mut self, src: u32, n: u32) -> Option<u32> {
        if self.steps == 0 {
            return None;
        }
        self.spend(self.tn.graph.in_degree(n));
        edge_between(self.tn.graph, src, n)
    }

    /// `n` chooses names, or may.
    fn emit(&mut self, node: u32, cut: bool) {
        self.out.push(Chooser {
            node,
            via: self.path.iter().rev().copied().collect(),
            cut,
        });
    }

    /// A bound ends the walk at `n`, which is taken as a whole.
    fn cut(&mut self, n: u32, bound: Bound) {
        self.env.hits.note(bound, self.root);
        self.apart = true;
        self.emit(n, true);
    }

    /// Go on at `src`, a part of `n`, by `edge` or the edge between them.
    fn step(&mut self, n: u32, edge: Option<u32>, src: u32) {
        if !self.open(src) {
            return;
        }
        let edge = edge.or_else(|| self.edge(src, n));
        // An argument, and what a name or a field keeps, may be the same for every run.
        let graph = self.tn.graph;
        let is_here = edge
            .and_then(|e| graph.edges.get(e as usize))
            .is_some_and(|e| matches!(e.kind, EdgeKind::Local(_) | EdgeKind::Propagator { .. }));
        let run = self.run;
        self.run = run.filter(|_| is_here);
        self.path.push((n, edge));
        self.names_of(src);
        self.path.pop();
        self.run = run;
    }

    /// What chooses the names of `n`, a mapping or one name.
    fn names_of(&mut self, n: u32) {
        if !self.open(n) {
            return;
        }
        let bound = if self.visits >= MAX_TARGET_VISITS {
            Some(Bound::TargetVisits)
        } else if self.path.len() >= MAX_TARGET_DEPTH {
            Some(Bound::TargetDepth)
        } else if self.steps == 0 {
            Some(Bound::LandingSteps)
        } else {
            None
        };
        if let Some(bound) = bound {
            return self.cut(n, bound);
        }
        self.visits += 1;
        self.spend(1 + self.tn.graph.in_degree(n));
        self.seen.insert(n);
        // A value that is itself a source is attacker data as a whole.
        if (self.tn.seeds)(n) & self.bit != 0 {
            return self.emit(n, false);
        }
        let prog = self.env.prog;
        let Some(&g) = prog.value_fn.get(n as usize) else {
            return self.passed_on(n);
        };
        match prog.value(n).map(|v| &v.kind) {
            Some(ValueKind::Container { container, entries }) => {
                self.apart = true;
                match container {
                    ContainerKind::Dict | ContainerKind::Object => self.mapping(n, g, entries),
                    _ => self.sequence(n, g, entries),
                }
            }
            Some(ValueKind::Param { .. }) if self.collects(n, g, ParamKind::KwArgs) => {
                self.keywords(n)
            }
            // A name a mapping lists, or an element of a list.
            Some(ValueKind::Iter { iterable }) => match prog.node(g, *iterable) {
                Some(listed) => self.step(n, None, listed),
                None => self.emit(n, false),
            },
            // The name in an entry a mapping lists: `for name, value in fields.items()`.
            Some(ValueKind::Unpack { base, index: 0 }) if self.is_entry(g, *base) => {
                match prog.node(g, *base) {
                    Some(entry) => self.step(n, None, entry),
                    None => self.emit(n, false),
                }
            }
            Some(ValueKind::Call { .. }) if self.lists_names(n, true) => self.listed(n),
            _ => self.passed_on(n),
        }
    }

    /// The names an object or dict literal holds.
    fn mapping(&mut self, n: u32, g: u32, entries: &[Entry]) {
        let prog = self.env.prog;
        for e in entries {
            if self.steps == 0 {
                return self.cut(n, Bound::LandingSteps);
            }
            self.spend(1);
            match &e.key {
                Some(EntryKey::Computed { value }) => {
                    let Some(key) = prog.node(g, *value).filter(|&k| self.open(k)) else {
                        continue;
                    };
                    match self.key_names(g, *value) {
                        Names::Listed => {}
                        Names::Unknown => self.unlisted = true,
                        Names::Any => self.step(n, None, key),
                    }
                }
                Some(EntryKey::Spread) => self.spread(n, g, e.value),
                _ => {}
            }
        }
        self.literal_written_into(n);
    }

    /// The names a mapping spread into literal `n` brings. `condition && { ... }` brings those
    /// of the literal only, and the graph does not say which operator joined the two, so what
    /// is joined with a literal that has entries may be its condition.
    fn spread(&mut self, n: u32, g: u32, value: ValueId) {
        let prog = self.env.prog;
        let Some(src) = prog.node(g, value) else {
            return;
        };
        let func = prog.func(g);
        let has_entries = |v: &ValueId| match func.value(*v).map(|v| &v.kind) {
            Some(ValueKind::Container { entries, .. }) => !entries.is_empty(),
            _ => false,
        };
        match func.value(value).map(|v| &v.kind) {
            Some(ValueKind::Select { inputs }) if inputs.last().is_some_and(has_entries) => {
                if !self.open(src) {
                    return;
                }
                self.seen.insert(src);
                self.spend(inputs.len());
                let edge = self.edge(src, n);
                self.path.push((n, edge));
                for &input in inputs {
                    let Some(x) = prog.node(g, input) else {
                        continue;
                    };
                    if has_entries(&input) {
                        self.step(src, None, x);
                    } else {
                        self.unlisted |= self.tainted(x);
                    }
                }
                self.path.pop();
            }
            _ => self.step(n, None, src),
        }
    }

    /// The names the elements of a list literal hold. A pair in it, an entry of a mapping,
    /// holds the name it starts with.
    fn sequence(&mut self, n: u32, g: u32, entries: &[Entry]) {
        let prog = self.env.prog;
        for e in entries {
            if self.steps == 0 {
                return self.cut(n, Bound::LandingSteps);
            }
            self.spend(1);
            let Some(element) = prog.node(g, e.value) else {
                continue;
            };
            match prog.value(element).map(|v| &v.kind) {
                Some(ValueKind::Container { container, entries })
                    if !matches!(container, ContainerKind::Dict | ContainerKind::Object) =>
                {
                    if let Some(name) = entries.first().and_then(|e| prog.node(g, e.value))
                        && self.open(name)
                    {
                        let edge = self.edge(element, n);
                        self.path.push((n, edge));
                        self.step(element, None, name);
                        self.path.pop();
                    }
                }
                _ => self.step(n, None, element),
            }
        }
        self.literal_written_into(n);
    }

    /// What is written into literal `n` after it was made. Names that a function of the scan may
    /// put there are not told apart from those of the literal.
    fn literal_written_into(&mut self, n: u32) {
        let other = self.tn.graph.in_edges(n).any(|(_, e)| {
            let known = matches!(e.kind, EdgeKind::Local(_) | EdgeKind::StoreToBase);
            !known && !e.kind.summary_only() && later_write(&e, None).is_none()
        });
        self.unlisted |= other;
        if self.written_into(n) {
            self.unlisted = true;
        }
    }

    /// What is written into `n`, any value, after it was made. True when a function of the scan
    /// it is passed to may put names into it that request data chooses.
    fn written_into(&mut self, n: u32) -> bool {
        self.note_writes(n);
        self.put_into(n)
    }

    /// What calls write into `n` after it was made: the walk goes on at the mappings library
    /// calls merge into it. True when a function of the scan it is passed to may put names into
    /// it that request data chooses.
    fn put_into(&mut self, n: u32) -> bool {
        let made = made_by(self.env, n);
        let is_literal = matches!(
            self.env.prog.value(n).map(|v| &v.kind),
            Some(ValueKind::Container { .. })
        );
        let mut merged: Vec<(u32, u32)> = Vec::new();
        let mut functions: Vec<(u32, u16)> = Vec::new();
        for (ei, e) in self.tn.graph.in_edges(n) {
            let Some(write) = later_write(&e, made) else {
                continue;
            };
            self.apart |= self.brings(&e);
            // What a library call merges into a literal is told apart from it either way.
            let is_merge = matches!(write, LaterWrite::Merged { .. });
            self.besides_writes |= !(is_literal && is_merge);
            match write {
                LaterWrite::Merged { call } => {
                    if !self.named(call, e.src) {
                        merged.push((ei, e.src));
                    }
                }
                LaterWrite::ByFunction { target, port } => functions.push((target, port)),
            }
        }
        for (ei, src) in merged {
            self.step(n, Some(ei), src);
        }
        !functions.is_empty() && self.functions_name(n, functions)
    }

    /// Whether the functions of the scan that get `n` at these ports may put names into it that
    /// request data chooses: they merge a mapping whose names it may choose into the value they
    /// get there, or write into it by a computed name. What else that value is, the calls of the
    /// function say, and `n` is one of them.
    fn functions_name(&mut self, n: u32, mut functions: Vec<(u32, u16)>) -> bool {
        let (env, tn) = (self.env, self.tn);
        self.path.push((n, None));
        let found = self.finds_names(|w| {
            let mut asked: FxHashSet<(u32, u16)> = FxHashSet::default();
            while let Some((f, port)) = functions.pop() {
                if !asked.insert((f, port)) {
                    continue;
                }
                for p in port_nodes(env, tn.st, f, port) {
                    if w.steps == 0 {
                        return w.cut(n, Bound::LandingSteps);
                    }
                    w.spend(1 + tn.graph.in_degree(p));
                    w.note_writes(p);
                    let mut merged: Vec<u32> = Vec::new();
                    for (_, e) in tn.graph.in_edges(p) {
                        match (later_write(&e, None), e.kind) {
                            (Some(LaterWrite::Merged { call }), _) => {
                                if !w.named(call, e.src) {
                                    merged.push(e.src);
                                }
                            }
                            (Some(LaterWrite::ByFunction { target, port }), _) => {
                                functions.push((target, port));
                            }
                            // What the calls of the function pass, its default, and the fields
                            // written by their names.
                            (
                                None,
                                EdgeKind::Arg { .. }
                                | EdgeKind::CallbackArg { .. }
                                | EdgeKind::Local(_)
                                | EdgeKind::StoreToBase,
                            ) => {}
                            (None, k) if k.summary_only() => {}
                            _ => w.unlisted = true,
                        }
                    }
                    w.path.push((p, None));
                    for src in merged {
                        w.names_of(src);
                    }
                    w.path.pop();
                }
            }
        });
        self.path.pop();
        found
    }

    /// Whether what `look` walks finds a value that may choose names. Which of a function's
    /// callers a name comes from is for the call to decide, so a walk inside a function only
    /// answers this.
    fn finds_names(&mut self, look: impl FnOnce(&mut Self)) -> bool {
        let (mark, seen) = (self.out.len(), self.seen.clone());
        let unlisted = std::mem::take(&mut self.unlisted);
        let run = self.run.take();
        look(self);
        self.run = run;
        self.seen = seen;
        let found = std::mem::replace(&mut self.unlisted, unlisted) || self.out.len() > mark;
        self.out.truncate(mark);
        found
    }

    /// True for an edge that brings request data into its value.
    fn brings(&self, e: &Edge) -> bool {
        (self.tn.mask)(e.src) & e.keep & self.bit != 0
    }

    /// Note the names that request data may choose among those written into `n` by a computed
    /// name, or in any way into a value that `n` is handed on to, which may be the same object.
    fn note_writes(&mut self, n: u32) {
        let maker = self.maker(n);
        // What a run on the way made and other values are written into that may be another run's.
        let mut shared: Vec<u32> = Vec::new();
        self.note_computed(n, maker, &mut shared);
        let graph = self.tn.graph;
        let mut todo = vec![(n, maker)];
        while let Some((x, maker)) = todo.pop() {
            if self.unlisted {
                return;
            }
            if self.steps == 0 {
                return self.cut(n, Bound::LandingSteps);
            }
            let ask = self.asked.insert(x) && !self.held;
            if ask {
                self.held = self.is_filled_elsewhere(x);
            }
            self.spend(graph.out_degree(x));
            for e in graph.out_edges(x) {
                if self.unlisted {
                    return;
                }
                if self.steps == 0 {
                    return self.cut(n, Bound::LandingSteps);
                }
                if ask && !self.held {
                    self.held = self.holds(x, &e);
                }
                let Some(maker) = self.maker_after(maker, x, e.kind) else {
                    self.elsewhere.push(e.dst);
                    continue;
                };
                if self.is_same(x, &e) && self.handed_on.insert((e.dst, maker)) {
                    self.note_computed(e.dst, maker, &mut shared);
                    self.note_put(n, e.dst);
                    todo.push((e.dst, maker));
                }
            }
        }
        if !shared.is_empty() && !self.unlisted {
            self.note_shared(n, &shared);
        }
    }

    /// Whether edge `e` out of `x` leads to a value that may be the same object.
    fn is_same(&mut self, x: u32, e: &Edge) -> bool {
        hands_on(e.kind) || self.gives_back(x, e) || self.is_read_as(x, e)
    }

    /// The place of `run` in [`Walk::runs`].
    fn enter(&mut self, run: Run) -> usize {
        let known = self.runs.iter().position(|r| *r == run);
        known.unwrap_or_else(|| {
            self.runs.push(run);
            self.runs.len() - 1
        })
    }

    /// The run on the way here that made object `n`, by its place in [`Walk::runs`]: every run of
    /// the function makes another one. `None` for a value that may be the same for all of them.
    fn maker(&mut self, n: u32) -> Option<usize> {
        let at = self.run?;
        let function = self.runs.get(at)?.function;
        let is_inside = self.env.prog.value_fn.get(n as usize) == Some(&function);
        (is_inside && self.is_new(n, 0, &mut FxHashSet::default())).then_some(at)
    }

    /// The run that made the object of `x` (see [`Walk::maker`]), as far as it is known for the
    /// value that an edge of kind `kind` leads to: inside the function, and where the run's own
    /// call gives the object. `None` for what another call gives, which is another object.
    fn maker_after(&self, maker: Option<usize>, x: u32, kind: EdgeKind) -> Option<Option<usize>> {
        let Some(run) = maker.and_then(|at| self.runs.get(at)) else {
            return Some(None);
        };
        match kind {
            // A default of a function that is defined here.
            _ if self.env.prog.value_fn.get(x as usize) != Some(&run.function) => Some(None),
            EdgeKind::Local(_) => Some(maker),
            EdgeKind::Ret { call } => (call == run.call).then_some(run.by),
            _ => Some(None),
        }
    }

    /// Whether the code makes `n` anew each time it comes by: a literal, or what each function of
    /// the scan that gives it makes. A decorator may keep a result and give it out again.
    fn is_new(&mut self, n: u32, depth: usize, seen: &mut FxHashSet<u32>) -> bool {
        if !seen.insert(n) {
            return true;
        }
        if self.ends_at(depth) {
            return false;
        }
        let (env, tn) = (self.env, self.tn);
        let prog = env.prog;
        let Some(&g) = prog.value_fn.get(n as usize) else {
            return false;
        };
        if !prog.func(g).decorators.is_empty() {
            return false;
        }
        let inputs = |of: &[ValueId]| of.iter().map(|&v| prog.node(g, v)).collect();
        let from: Option<Vec<u32>> = match prog.value(n).map(|v| &v.kind) {
            // A constant is no object.
            Some(ValueKind::Container { .. } | ValueKind::Const { .. }) => return true,
            Some(ValueKind::Phi { inputs: of } | ValueKind::Select { inputs: of }) => inputs(of),
            Some(ValueKind::Await { value } | ValueKind::Checked { value, .. }) => {
                inputs(&[*value])
            }
            Some(ValueKind::Call { .. }) => returned_values(env, tn, n),
            _ => None,
        };
        let Some(from) = from else {
            return false;
        };
        self.spend(1 + from.len());
        from.into_iter().all(|x| self.is_new(x, depth + 1, seen))
    }

    /// Note the computed names written into objects that a run on the way made (`made`) by other
    /// values that are known to be these objects, unless they are what other calls give.
    fn note_shared(&mut self, n: u32, made: &[u32]) {
        let (env, tn) = (self.env, self.tn);
        let by_value = self.sink.written.by_value(env, tn);
        self.spend(by_value.len());
        let is_made = |b: u32| {
            let known = tn.facts.get(b as usize);
            known.is_some_and(|f| {
                let mut ents = f.ents.iter();
                ents.any(|e| matches!(e, Ent::Obj(o) if made.contains(o)))
            })
        };
        let mut writers: FxHashSet<u32> = by_value
            .iter()
            .filter(|&&(b, classes)| classes & self.bit != 0 && is_made(b))
            .map(|&(b, _)| b)
            .collect();
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        let mut todo = self.elsewhere.clone();
        while let Some(x) = todo.pop() {
            if writers.is_empty() {
                return;
            }
            if self.steps == 0 {
                return self.cut(n, Bound::LandingSteps);
            }
            if !seen.insert(x) {
                continue;
            }
            writers.remove(&x);
            self.spend(1 + tn.graph.out_degree(x));
            for e in tn.graph.out_edges(x) {
                if self.is_same(x, &e) {
                    todo.push(e.dst);
                }
            }
        }
        self.unlisted |= !writers.is_empty();
    }

    /// Whether the program shows all that may write a name into the objects on the way: each use of
    /// them is one of the few in [`Walk::is_known_use`]. Whatever else holds one may hand it on
    /// unseen: a list, another object, a field, a name of the module, a function inside, a call.
    fn all_uses_are_known(&mut self) -> bool {
        let mut looked_at: Vec<u32> = self.asked.iter().copied().collect();
        looked_at.sort_unstable();
        looked_at.into_iter().all(|x| self.uses_are_known(x))
    }

    fn uses_are_known(&mut self, x: u32) -> bool {
        let (prog, graph) = (self.env.prog, self.tn.graph);
        // A place that holds it (a field, a name of the module) belongs to no function.
        let Some(&g) = prog.value_fn.get(x as usize) else {
            return false;
        };
        let Some(v) = prog
            .fns
            .get(g as usize)
            .and_then(|f| x.checked_sub(f.vbase))
        else {
            return false;
        };
        let f = prog.func(g);
        self.spend(graph.out_degree(x) + f.values.len() + f.stores.len() + f.calls.len());
        if self.steps == 0 || !self.sink.written.shows_every_use(self.env, g) {
            return false;
        }
        // A function inside that captures it, one that has it as a default, a place that holds it.
        let is_here = |e: Edge| {
            matches!(e.kind, EdgeKind::Ret { .. }) || prog.value_fn.get(e.dst as usize) == Some(&g)
        };
        // A method or an accessor of the literal has the object as `this`.
        let has_method = match f.value(v).map(|v| &v.kind) {
            Some(ValueKind::Container { entries, .. }) => entries.iter().any(|e| {
                let held = f.value(e.value).map(|v| &v.kind);
                matches!(held, Some(ValueKind::Func { .. } | ValueKind::Class { .. }))
            }),
            _ => false,
        };
        if has_method || !graph.out_edges(x).all(is_here) {
            return false;
        }
        let mut known = true;
        f.each_use(|u, how| known &= u != v || self.is_known_use(g, v, how));
        known
    }

    /// Whether use `how` of object `v` by function `g` writes no name into it that the walk does not
    /// look at. The uses that count are named here one by one, as [`hunterkai_ir::uses`] asks for.
    fn is_known_use(&self, g: u32, v: ValueId, how: Use) -> bool {
        let prog = self.env.prog;
        let f = prog.func(g);
        if only_reads(f, prog.family_of_fn(g), v, how) {
            return true;
        }
        match how {
            // Another name for it, which was looked at too.
            Use::Part { of } => {
                let is_name = matches!(
                    f.value(of).map(|v| &v.kind),
                    Some(
                        ValueKind::Phi { .. }
                            | ValueKind::Select { .. }
                            | ValueKind::Await { .. }
                            | ValueKind::Checked { .. }
                    )
                );
                is_name && prog.node(g, of).is_some_and(|n| self.asked.contains(&n))
            }
            // The names written are looked at ([`Walk::note_computed`]).
            Use::StoredInto { .. } => true,
            // The calls that get it go on in the graph. A generator goes on after a `yield`.
            Use::Returned => !f.is_generator,
            Use::Argument { call, .. } => {
                self.sink.call.is_some() && self.sink.call == prog.gcall(g, call)
            }
            Use::StoreKey { .. }
            | Use::Stored { .. }
            | Use::Callee { .. }
            | Use::Receiver { .. }
            | Use::DeletedFrom
            | Use::Elsewhere => false,
        }
    }

    /// Whether edge `e` out of mapping `x` gives it to something that may write into it unseen: an
    /// object or a list that holds it, which a getter, a computed name or a callback reads it
    /// from, and an operator that may change it in place (`fields |= values`).
    fn holds(&mut self, x: u32, e: &Edge) -> bool {
        let (env, graph) = (self.env, self.tn.graph);
        let kind = env.prog.value(e.dst).map(|v| &v.kind);
        match (e.kind, kind) {
            (EdgeKind::StoreToBase | EdgeKind::CtorDefault { .. }, _) => true,
            (EdgeKind::Local(_), Some(ValueKind::Container { entries, .. })) => {
                self.spend(entries.len());
                let g = env.prog.value_fn.get(e.dst as usize);
                let is_entry = |entry: &Entry| {
                    entry.key != Some(EntryKey::Spread)
                        && g.and_then(|&g| env.prog.node(g, entry.value)) == Some(x)
                };
                entries.iter().any(is_entry) && self.is_kept(e.dst)
            }
            (EdgeKind::Local(_), Some(ValueKind::Op { .. })) => {
                self.spend(graph.in_degree(e.dst));
                let mut operands = graph.in_edges(e.dst);
                operands.any(|(_, o)| o.src != x && self.brings(&o))
            }
            (EdgeKind::Arg { .. }, _) => {
                let g = env.prog.value_fn.get(e.dst as usize);
                let collects = |kind| g.is_some_and(|&g| self.collects(e.dst, g, kind));
                (collects(ParamKind::VarArgs) || collects(ParamKind::KwArgs))
                    && !spread_argument(env, e)
            }
            (EdgeKind::Unknown { call } | EdgeKind::Propagator { call, .. }, _)
                if made_by(env, e.dst) == Some(call) =>
            {
                self.is_kept_by(call, x)
            }
            // A merge only copies the names of `x`: the one that brought the walk here, and a call
            // that gives them in its result too (`Object.assign(record, x)`).
            (EdgeKind::Propagator { call, .. }, _) => {
                self.spend(graph.out_degree(x));
                let copies = |o: Edge| match o.kind {
                    EdgeKind::Propagator { call: c, atom } => c == call && self.lists(atom, false),
                    _ => false,
                };
                e.dst != x
                    && !self.path.iter().any(|&(n, _)| n == e.dst)
                    && !graph.out_edges(x).any(copies)
            }
            _ => false,
        }
    }

    /// Whether the program may read from literal `n` again. One that is only made for a library
    /// call whose result nobody uses (`res.json({ ticket })`) holds nothing, unless the call may
    /// write request data into it.
    fn is_kept(&mut self, n: u32) -> bool {
        let graph = self.tn.graph;
        self.spend(graph.out_degree(n));
        let mut out = graph.out_edges(n);
        out.any(|e| match e.kind {
            EdgeKind::Unknown { call } | EdgeKind::Propagator { call, .. }
                if made_by(self.env, e.dst) == Some(call) =>
            {
                graph.out_degree(e.dst) > 0
            }
            _ => true,
        }) || self.is_whole_input(n)
            || self.is_filled_elsewhere(n)
    }

    /// Whether something that library call `call` puts `x` into, or takes it from, holds it: a
    /// list or an object of a library that the program made (`all.push(x)`, `drafts.set(id, x)`),
    /// the mapping it gives back (`dict(ticket=x)`), or a literal it reads (`box.get("ticket")`).
    fn is_kept_by(&mut self, call: u32, x: u32) -> bool {
        let env = self.env;
        let Some(&g) = env.prog.call_fn.get(call as usize) else {
            return false;
        };
        let c = env.prog.call(call);
        self.spend(c.args.len());
        let node = |v: ValueId| env.prog.node(g, v);
        let receiver = c.receiver.and_then(node);
        if receiver == Some(x) {
            return false;
        }
        if !c.args.iter().any(|a| node(a.value) == Some(x)) || self.named(call, x) {
            return true;
        }
        let is_made = |n: u32| match env.prog.value(n).map(|v| &v.kind) {
            Some(ValueKind::Container { .. }) => true,
            _ => made_by(env, n).is_some_and(|c| env.prog.call(c).kind == CallKind::New),
        };
        let by_program = |kind| hands_on(kind) && !matches!(kind, EdgeKind::Unknown { .. });
        receiver.is_some_and(|r| self.is_handed(r, by_program, is_made))
    }

    /// Whether a call whose code the engine does not see gets `x` with request data that it may
    /// write there: a whole part of the request, or any of it given to a method of `x`. What a
    /// spec row says that the call writes into `x` is looked at on its own ([`Walk::put_into`]).
    fn is_filled_elsewhere(&mut self, x: u32) -> bool {
        let (prog, graph) = (self.env.prog, self.tn.graph);
        let Some(&g) = prog.value_fn.get(x as usize) else {
            return false;
        };
        for (i, c) in prog.func(g).calls.iter().enumerate() {
            self.spend(1 + c.args.len());
            if self.steps == 0 {
                return true;
            }
            let is_x = |&v: &ValueId| prog.node(g, v) == Some(x);
            let of_x = c.receiver.as_ref().is_some_and(is_x);
            if !of_x && !c.args.iter().any(|a| is_x(&a.value)) {
                continue;
            }
            let Some(call) = prog.gcall(g, i as u32) else {
                continue;
            };
            self.spend(graph.out_degree(x));
            let mut out = graph.out_edges(x);
            if out.any(|e| matches!(e.kind, EdgeKind::Arg { call: c } if c == call))
                || self.writes_into(call, x)
            {
                continue;
            }
            let given = c.args.iter().map(|a| a.value).chain(c.receiver);
            let mut others = given.filter_map(|v| prog.node(g, v)).filter(|&o| o != x);
            if others.any(|o| of_x && self.tainted(o) || self.is_whole_input(o)) {
                return true;
            }
        }
        false
    }

    /// Whether a spec row says that `call` writes into `x`.
    fn writes_into(&mut self, call: u32, x: u32) -> bool {
        self.spend(self.tn.graph.in_degree(x));
        let mut into = self.tn.graph.in_edges(x);
        into.any(|(_, i)| matches!(i.kind, EdgeKind::Propagator { call: c, .. } if c == call))
    }

    /// Whether edge `e` is a read of `x` itself, from a literal that holds it (`[x][0]`).
    fn is_read_as(&self, x: u32, e: &Edge) -> bool {
        let prog = self.env.prog;
        let base = match prog.value(e.dst).map(|v| &v.kind) {
            Some(ValueKind::Field { base, .. } | ValueKind::Unpack { base, .. }) => *base,
            _ => return false,
        };
        let g = prog.value_fn.get(e.dst as usize);
        matches!(e.kind, EdgeKind::Local(_)) && g.and_then(|&g| prog.node(g, base)) != Some(x)
    }

    /// Whether `n` is a source of request data itself, such as a body, or another name for one.
    fn is_whole_input(&mut self, n: u32) -> bool {
        let (seeds, bit) = (self.tn.seeds, self.bit);
        self.tainted(n) && self.is_handed(n, hands_on, |x| seeds(x) & bit != 0)
    }

    /// Whether `is_it` holds for `n` or for a value that edges of the kinds `by` hand on to it. A
    /// value the steps do not reach may be one.
    fn is_handed(
        &mut self,
        n: u32,
        by: impl Fn(EdgeKind) -> bool,
        is_it: impl Fn(u32) -> bool,
    ) -> bool {
        let graph = self.tn.graph;
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        let mut todo = vec![n];
        while let Some(x) = todo.pop() {
            if !seen.insert(x) {
                continue;
            }
            if self.steps == 0 || is_it(x) {
                return true;
            }
            self.spend(1 + graph.in_degree(x));
            let from = graph.in_edges(x).filter(|(_, e)| by(e.kind));
            todo.extend(from.map(|(_, e)| e.src));
        }
        false
    }

    /// Whether the call of edge `e` writes into `x` and gives it back, as `Object.assign(x, y)`
    /// does.
    fn gives_back(&mut self, x: u32, e: &Edge) -> bool {
        match e.kind {
            EdgeKind::Propagator { call, .. } => {
                made_by(self.env, e.dst) == Some(call) && self.writes_into(call, x)
            }
            _ => false,
        }
    }

    /// Note a write into `n` by a computed name that request data may choose. `n` goes into
    /// `shared` when a run on the way made it (`maker`) and only other values are written into
    /// that are known to be the same literal ([`Walk::note_shared`]).
    fn note_computed(&mut self, n: u32, maker: Option<usize>, shared: &mut Vec<u32>) {
        let written = self.sink.written;
        if written.into.get(&n).copied().unwrap_or(0) & self.bit == 0 {
            return;
        }
        let by_value = match maker {
            Some(_) => written.by_value(self.env, self.tn),
            None => &[],
        };
        let first = by_value.partition_point(|&(b, _)| b < n);
        let mut own = by_value.iter().skip(first).take_while(|&&(b, _)| b == n);
        if maker.is_none() || own.any(|&(_, classes)| classes & self.bit != 0) {
            self.unlisted = true;
        } else {
            shared.push(n);
        }
    }

    /// Note that calls put names into value `other`, which `n` is handed on to, when request data
    /// may choose them.
    fn note_put(&mut self, n: u32, other: u32) {
        let made = made_by(self.env, other);
        self.spend(self.tn.graph.in_degree(other));
        let mut into = self.tn.graph.in_edges(other);
        if !into.any(|(_, e)| later_write(&e, made).is_some() && self.brings(&e)) {
            return;
        }
        let besides_writes = self.besides_writes;
        self.path.push((n, None));
        self.unlisted |= self.finds_names(|w| w.unlisted |= w.put_into(other));
        self.path.pop();
        self.besides_writes = besides_writes;
    }

    /// The names a computed key can be: those the conditions of its comprehension let through,
    /// or some of the code's own when it is built around text of the code.
    fn key_names(&mut self, g: u32, key: ValueId) -> Names {
        let func = self.env.prog.func(g);
        match func.value(key).map(|v| &v.kind) {
            Some(ValueKind::Checked { value, check }) => match func.check(*check) {
                Some(c) => self.let_through(g, &c.formula, *value, true, 0),
                None => Names::Any,
            },
            Some(ValueKind::Concat { parts })
                if parts
                    .iter()
                    .any(|p| matches!(p, StrPart::Lit { text } if !text.is_empty())) =>
            {
                Names::Listed
            }
            _ => Names::Any,
        }
    }

    /// The bound that ends the evaluation of a condition at `depth`, if any, noted.
    fn ends_at(&self, depth: usize) -> bool {
        let bound = if depth >= MAX_TARGET_DEPTH {
            Bound::TargetDepth
        } else if self.steps == 0 {
            Bound::LandingSteps
        } else {
            return false;
        };
        self.env.hits.note(bound, self.root);
        true
    }

    /// The names `key` can be once `formula` came out as `holds`.
    fn let_through(
        &mut self,
        g: u32,
        formula: &Formula,
        key: ValueId,
        holds: bool,
        depth: usize,
    ) -> Names {
        if self.ends_at(depth) {
            return Names::Unknown;
        }
        self.spend(1);
        let func = self.env.prog.func(g);
        match formula {
            Formula::Not { part } => self.let_through(g, part, key, !holds, depth + 1),
            Formula::And { parts } | Formula::Or { parts } => {
                let each = parts
                    .iter()
                    .map(|p| self.let_through(g, p, key, holds, depth + 1));
                // Every part came out like this, or only some of them did.
                let every = matches!(formula, Formula::And { .. }) == holds;
                if every { each.min() } else { each.max() }.unwrap_or(Names::Any)
            }
            Formula::Atom { value } => {
                let on_key = match func.value(*value).map(|v| &v.kind) {
                    Some(ValueKind::Op { operands, .. }) => {
                        self.spend(operands.len());
                        operands.contains(&key)
                    }
                    Some(ValueKind::Call { call }) => func.call(*call).is_some_and(|c| {
                        self.spend(c.args.len());
                        c.receiver == Some(key) || c.args.iter().any(|a| a.value == key)
                    }),
                    _ => false,
                };
                if on_key && holds {
                    Names::Unknown
                } else {
                    Names::Any
                }
            }
            Formula::Compare { op, value } => {
                let Some(ValueKind::Op { operands, .. }) = func.value(*value).map(|v| &v.kind)
                else {
                    return Names::Any;
                };
                let (other, looked_up) = match operands.as_slice() {
                    [left, right] if *left == key => (*right, true),
                    [left, right] if *right == key => (*left, false),
                    _ => return Names::Any,
                };
                let (same, among) = match op {
                    CompareOp::Eq | CompareOp::Is => (holds, false),
                    CompareOp::NotEq | CompareOp::IsNot => (!holds, false),
                    CompareOp::In => (holds, true),
                    CompareOp::NotIn => (!holds, true),
                    _ => (false, false),
                };
                match (same, among, looked_up) {
                    (false, ..) => Names::Any,
                    // `"." in key` says something about the name, not which one it is.
                    (true, true, false) => Names::Unknown,
                    (true, ..) => {
                        let other = self.env.prog.node(g, other);
                        self.listed_in(other, among, depth + 1, &mut FxHashSet::default())
                    }
                }
            }
        }
    }

    /// The names that `n`, what a condition tests a key against, holds: as a collection when
    /// `many`, else as the one name it is. A value seen before (a loop) adds none.
    fn listed_in(
        &mut self,
        n: Option<u32>,
        many: bool,
        depth: usize,
        seen: &mut FxHashSet<(u32, bool)>,
    ) -> Names {
        let Some(n) = n else {
            return Names::Unknown;
        };
        if !seen.insert((n, many)) {
            return Names::Listed;
        }
        if self.ends_at(depth) {
            return Names::Unknown;
        }
        self.spend(1 + self.tn.graph.in_degree(n));
        let (env, tn) = (self.env, self.tn);
        let prog = env.prog;
        let kind = prog.value(n).map(|v| &v.kind);
        let g = prog.value_fn.get(n as usize).copied();
        let node = |v: ValueId| g.and_then(|g| prog.node(g, v));
        // What each of these holds is what the value holds.
        let mut from: Vec<(Option<u32>, bool)> = Vec::new();
        match kind {
            Some(ValueKind::Container { container, entries }) => {
                if !many {
                    return Names::Unknown;
                }
                for e in entries {
                    match &e.key {
                        Some(EntryKey::Name { .. }) => {}
                        Some(EntryKey::Computed { value }) => from.push((node(*value), false)),
                        Some(EntryKey::Spread) => from.push((node(e.value), true)),
                        None => from.push((node(e.value), false)),
                    }
                }
                let added = self.added_names(n, *container, &mut from);
                if !added || (entries.is_empty() && from.is_empty()) {
                    return Names::Unknown;
                }
            }
            // Request data lists what the request wants.
            _ if self.tainted(n) => return Names::Any,
            // A name in a constant text is a part of it, and nothing is in any other constant.
            Some(ValueKind::Const { .. }) => return Names::Listed,
            Some(ValueKind::Concat { .. }) => {
                return match const_str(env, self.t, tn.st, n, 0) {
                    Some(_) => Names::Listed,
                    None => Names::Unknown,
                };
            }
            // `EDITABLE + ("title",)`, `EDITABLE - {"owner"}`
            Some(ValueKind::Op {
                op: OpKind::Arith,
                operands,
            }) => from.extend(operands.iter().map(|&o| (node(o), many))),
            Some(ValueKind::Iter { iterable }) if !many => from.push((node(*iterable), true)),
            Some(ValueKind::Call { .. }) if self.lists_names(n, false) => {
                for (_, e) in tn.graph.in_edges(n) {
                    if let EdgeKind::Propagator { call, .. } = e.kind
                        && !self.named(call, e.src)
                    {
                        from.push((Some(e.src), true));
                    }
                }
            }
            _ => {
                let collects = matches!(kind, Some(ValueKind::Param { .. }))
                    && g.is_some_and(|g| self.collects(n, g, ParamKind::VarArgs));
                let read = matches!(kind, Some(ValueKind::Field { .. }));
                if collects || read {
                    for (_, e) in tn.graph.in_edges(n) {
                        match e.kind {
                            // Each argument is one of the names, or a list spread into them.
                            EdgeKind::Arg { .. } if collects => from.push((Some(e.src), true)),
                            EdgeKind::Load if read => from.push((Some(e.src), many)),
                            EdgeKind::Local(_) if read => {}
                            k if k.summary_only() => {}
                            _ => return Names::Unknown,
                        }
                    }
                } else if let Some(returned) = returned_values(env, tn, n) {
                    from.extend(returned.into_iter().map(|r| (Some(r), many)));
                } else if let Some(inputs) = pass_through(env, self.t, tn, n) {
                    if inputs.iter().any(|(_, _, key)| key.is_some()) {
                        return Names::Unknown;
                    }
                    from.extend(inputs.into_iter().map(|(src, ..)| (Some(src), many)));
                }
                if from.is_empty() {
                    return Names::Unknown;
                }
            }
        }
        let mut names = Names::Listed;
        for (src, many) in from {
            names = names.max(self.listed_in(src, many, depth + 1, seen));
            if names == Names::Any {
                break;
            }
        }
        names
    }

    /// Put what later adds names to literal `n` into `from`; false when something adds names
    /// that are not known.
    fn added_names(
        &mut self,
        n: u32,
        container: ContainerKind,
        from: &mut Vec<(Option<u32>, bool)>,
    ) -> bool {
        let graph = self.tn.graph;
        let mapping = matches!(container, ContainerKind::Dict | ContainerKind::Object);
        for (_, e) in graph.in_edges(n) {
            match e.kind {
                EdgeKind::Propagator { call, .. } => {
                    if !self.named(call, e.src) {
                        from.push((Some(e.src), true));
                    }
                }
                EdgeKind::Local(_) => {}
                // A value stored under a name, which is the constant one or among the keys below.
                EdgeKind::StoreToBase if mapping => {}
                k if k.summary_only() => {}
                _ => return false,
            }
        }
        if mapping && let Some(keys) = graph.element_keys.get(&n) {
            from.extend(keys.iter().map(|&k| (Some(k), false)));
        }
        true
    }

    /// True when call `gc` takes value `src` by a name the code wrote (`update(title=title)`).
    fn named(&mut self, gc: u32, src: u32) -> bool {
        let prog = self.env.prog;
        let Some(&g) = prog.call_fn.get(gc as usize) else {
            return false;
        };
        if self.steps == 0 {
            return false;
        }
        self.spend(prog.call(gc).args.len());
        let takes = |by_name: bool| {
            prog.call(gc)
                .args
                .iter()
                .any(|a| a.keyword.is_some() == by_name && prog.node(g, a.value) == Some(src))
        };
        takes(true) && !takes(false)
    }

    /// True for a parameter of function `g` of kind `kind`, one that collects the arguments (or
    /// the keyword arguments) no other parameter takes.
    fn collects(&self, n: u32, g: u32, kind: ParamKind) -> bool {
        let prog = self.env.prog;
        let Some(ValueKind::Param { param }) = prog.value(n).map(|v| &v.kind) else {
            return false;
        };
        prog.func(g)
            .params
            .get(*param as usize)
            .is_some_and(|p| p.kind == kind)
    }

    /// The names a parameter that collects keyword arguments holds.
    fn keywords(&mut self, n: u32) {
        let mut spreads: Vec<(u32, u32)> = Vec::new();
        for (ei, e) in self.tn.graph.in_edges(n) {
            match e.kind {
                k if k.summary_only() => {}
                EdgeKind::StoreToBase => {}
                EdgeKind::Arg { call } => {
                    if !self.named(call, e.src) {
                        spreads.push((ei, e.src));
                    }
                }
                _ if later_write(&e, None).is_some() => {}
                _ => return self.emit(n, false),
            }
        }
        self.apart = true;
        if self.written_into(n) {
            return self.emit(n, false);
        }
        for (ei, src) in spreads {
            self.step(n, Some(ei), src);
        }
    }

    /// True for a loop variable over what a call lists the entries of a mapping in.
    fn is_entry(&mut self, g: u32, base: ValueId) -> bool {
        let prog = self.env.prog;
        let func = prog.func(g);
        let Some(ValueKind::Iter { iterable }) = func.value(base).map(|v| &v.kind) else {
            return false;
        };
        let Some(n) = prog.node(g, *iterable) else {
            return false;
        };
        self.spend(self.tn.graph.in_degree(n));
        self.tn.graph.in_edges(n).any(|(_, e)| match e.kind {
            EdgeKind::Propagator { atom, .. } => self.lists(atom, true),
            _ => false,
        })
    }

    /// True when propagator `atom` lists the entries of a mapping, or (not `entries_only`) its
    /// names.
    fn lists(&self, atom: u32, entries_only: bool) -> bool {
        self.tn
            .graph
            .prop_atoms
            .get(atom as usize)
            .is_some_and(|a| a.keeps_names || (a.own_keys && !entries_only))
    }

    /// True for the result of a call that only lists or copies the names of mappings. What is
    /// written into the result later makes it another list, unless the caller looks at that
    /// (`besides_writes`).
    fn lists_names(&self, n: u32, besides_writes: bool) -> bool {
        let made = made_by(self.env, n);
        let mut any = false;
        for (_, e) in self.tn.graph.in_edges(n) {
            if besides_writes && later_write(&e, made).is_some() {
                continue;
            }
            match e.kind {
                EdgeKind::Propagator { atom, .. } if self.lists(atom, false) => any = true,
                EdgeKind::StoreToBase => {}
                k if k.summary_only() => {}
                _ => return false,
            }
        }
        any
    }

    /// The names a call lists or copies.
    fn listed(&mut self, n: u32) {
        let made = made_by(self.env, n);
        let mut from: Vec<(u32, u32)> = Vec::new();
        for (ei, e) in self.tn.graph.in_edges(n) {
            if let EdgeKind::Propagator { call, .. } = e.kind
                && made == Some(call)
            {
                if self.named(call, e.src) {
                    self.apart = true;
                } else {
                    from.push((ei, e.src));
                }
            }
        }
        if self.written_into(n) {
            return self.emit(n, false);
        }
        for (ei, src) in from {
            self.step(n, Some(ei), src);
        }
    }

    /// A value that only passes others on holds their names; a call result holds the names of
    /// what the functions return; any other value is taken as a whole. What brings no request
    /// data into it chooses no name.
    fn passed_on(&mut self, n: u32) {
        if self.written_into(n) {
            return self.emit(n, false);
        }
        let (tn, bit) = (self.tn, self.bit);
        let made = made_by(self.env, n);
        let by_name = |e: &Edge| e.kind == EdgeKind::StoreToBase;
        let is_read = matches!(
            self.env.prog.value(n).map(|v| &v.kind),
            Some(
                ValueKind::Field { .. }
                    | ValueKind::Index { .. }
                    | ValueKind::Unpack { .. }
                    | ValueKind::Iter { .. }
            )
        );
        for (_, e) in tn.graph.in_edges(n) {
            let brings = self.brings(&e);
            self.apart |= by_name(&e) && brings;
            let is_left_out = match e.kind {
                EdgeKind::StoreToBase => brings,
                EdgeKind::Summary { .. } => false,
                k => !brings && !hands_on(k) && !k.summary_only(),
            };
            self.besides_writes |= is_left_out;
            // A field of an object, which holds what is read from it.
            self.held |= is_read && e.kind == EdgeKind::Load;
        }
        let aside = |e: &Edge| {
            let brings = (tn.mask)(e.src) & e.keep & bit != 0;
            by_name(e) || !brings || later_write(e, made).is_some()
        };
        if let Some(returned) = returned_values_besides(self.env, tn, n, aside) {
            let call = tn.graph.in_edges(n).find_map(|(_, e)| match e.kind {
                EdgeKind::Ret { call } if self.sink.shallow => Some(call),
                _ => None,
            });
            let by = self.run;
            let found = self.finds_names(|w| {
                for r in returned {
                    let function = w.env.prog.value_fn.get(r as usize).copied();
                    let run = function.zip(call);
                    w.run = run.map(|(function, call)| w.enter(Run { function, call, by }));
                    w.names_of(r);
                }
            });
            if found {
                self.emit(n, false);
            }
            return;
        }
        let inputs = pass_through_besides(self.env, self.t, tn, n, aside)
            .filter(|inputs| inputs.iter().all(|(_, _, key)| key.is_none()));
        match inputs {
            Some(inputs) => {
                for (src, ei, _) in inputs {
                    self.step(n, Some(ei), src);
                }
            }
            None => self.whole(n, aside),
        }
    }

    /// `n` is taken as a whole, but for what the edges `aside` picks bring, which chooses no
    /// name: where some of them bring request data (`fields.title = title`), each other value
    /// that brings any counts on its own, by the way it takes into `n`.
    fn whole(&mut self, n: u32, aside: impl Fn(&Edge) -> bool) {
        let mut known = false;
        let mut others: Vec<(u32, u32)> = Vec::new();
        for (ei, e) in self.tn.graph.in_edges(n) {
            match e.kind {
                k if k.summary_only() => {}
                _ if aside(&e) => known |= self.brings(&e),
                // Which of a function's callers its result comes from is for the call to decide.
                EdgeKind::Ret { .. } | EdgeKind::CallbackRet { .. } | EdgeKind::Summary { .. } => {
                    return self.emit(n, false);
                }
                _ => others.push((ei, e.src)),
            }
        }
        if !known || others.is_empty() {
            return self.emit(n, false);
        }
        for (ei, src) in others {
            self.path.push((n, Some(ei)));
            self.emit(src, true);
            self.path.pop();
        }
    }
}
