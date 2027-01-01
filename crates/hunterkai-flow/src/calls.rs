//! Call resolution after binding: internal targets with an edge tier, name-based method
//! matches, and the spec models (propagators, sanitizers, sinks, sources, callback rules) that
//! apply to each call site.
//!
//! | Resolution | Edge tier |
//! |---|---|
//! | exactly one target | `strict` |
//! | 2 to `k_max` targets | `wide` |
//! | more than `k_max` | `weak` |
//! | name-based method match on an unknown receiver | `wide` (or `weak` above `k_max`) |
//! | a spec model and no target | `strict` (hand-written model) |
//! | a decorator application, or the call that builds the decorator | `strict` (the result keeps the decorated function) |
//! | nothing | `unknown`: receiver and arguments flow into the result by default |
//!
//! **Matches by method name.** A method call on a receiver HunterKai knows nothing about (no
//! entity, only paths of unknown origin) may run a method of that name of any class of the scan
//! whose instances can get there. A class's method is a candidate only when:
//!
//! * it is written in the language of the call (no call crosses from JavaScript into Python);
//! * the receiver is not a literal, text or an operator result (`/re/.exec(s)`, `"a".split()`
//!   call built-in methods) and not `super` (whose classes are known);
//! * it is not a constructor;
//! * the call's arguments fit its parameters: never more positional arguments than it takes
//!   (unless it collects the rest), and in Python every required parameter given and every
//!   keyword named;
//! * its class (or a subclass) is reachable: the class's module, or a module where a value
//!   refers to the class or a subclass, is related to the call's module through imports
//!   (`reach`).
//!
//! A matched method receives the call's arguments, never its receiver: the receiver's own taint
//! says nothing about the fields of an instance of that class, which live in the class's field
//! slots. A call whose name matched only methods that do not fit is unresolved: `unknown`, with
//! the default rule, counted in the ledger's call-site totals and in
//! [`crate::FlowCounters::unresolved_name_matches`]. A match is never a `strict` edge. At most
//! `2 * k_max + 2` matched methods become targets, the first ones by function id; past `k_max`
//! the edges are `weak` however many more there are, so the match stops looking once it has
//! them.
//!
//! **Production code never calls test code.** A call in a module outside test scope
//! ([`crate::FlowOptions::test_scope_files`]) never runs a function, a class or a callable
//! instance's class defined in test code ([`crate::FlowOptions::test_code_files`]), nor a method
//! of it matched by name, nor a callback of it that a callback rule says a library runs. No
//! production module imports test code, so only a value a test put into the callee (a stub a
//! unit test hands to a production object, say) could bring such a function to the call, and
//! that never happens when the application runs. They are left out before the targets are
//! counted, so they change neither the fan-out nor the tier, and a call left with no target
//! falls back to its spec model or the default rule. Nor do the library base classes of a class
//! left out name the call ([`CallInfo::class_paths`]): a unit test's subclass of a library class
//! never makes a production call a sink or a stored-values write. The calls that lost a value
//! or callback this way are counted ([`crate::FlowCounters::test_code_calls_left_out`]), so the
//! coverage ledger says how many: test code is code no production module imports or names
//! (the caller decides it), and a module the application loads by a name it builds at run time
//! cannot be told from it. Calls in test or example code are resolved as before, and without
//! test code nothing changes.
//!
//! **Work.** Each call site is resolved from the bound program alone, so the calls are split
//! into fixed chunks that up to [`crate::FlowOptions::threads`] threads resolve, each chunk into
//! its own places ([`crate::parallel`]): the list is the one a single thread gives. What every
//! call reads is built first, on the calling thread: the calls that build decorators and, when
//! the scan has methods, the import reach of the name matches (the class hierarchy indexes the
//! methods by name), while a helper lays out the call list. Then the spec packs are asked about
//! every callee and result path the calls use, once per family and path, on the threads; the
//! calls only read the answers. Each thread remembers which classes' instances may reach which
//! modules; a remembered answer is the one a fresh check gives. It also keeps what it found said
//! about a call once for all its calls that say the same ([`CallModel`]): most calls have an API
//! path and few have one of their own.

use std::ops::Deref;
use std::sync::{Arc, LazyLock, OnceLock};

use hashbrown::HashTable;
use hunterkai_core::EdgeTier;
use hunterkai_core::LangFamily;
use hunterkai_core::ledger::CallSiteTotals;
use hunterkai_ir::{Call, CallKind, Function, FunctionKind, ParamKind, SpreadKind, ValueKind};
use hunterkai_specs::{PropagatorAtom, SanitizerAtom, SpecSet};
use rustc_hash::FxHashSet;
use smallvec::SmallVec;

use crate::bind::{Static, TargetKind, arg_map, direct_targets};
use crate::bounds::Bound;
use crate::facts::{Ent, Facts, NodeFacts, hash_of};
use crate::imports::program_imports;
use crate::option_values::OptionValues;
use crate::parallel::{self, Split};
use crate::paths::PathId;
use crate::reach::Reach;
use crate::resolve::{Env, Tables};
use crate::rules::{args_for_ref, callback_funcs, positional_arg};
use crate::sinks::{Shape, shape_of};
use crate::test_code::TestCode;

/// Most modules kept as the places a class's instances may come from; a class referred to from
/// more modules may come from anywhere.
const MAX_CLASS_ORIGINS: usize = 64;

/// Calls resolved per chunk of work a thread takes: small enough to spread calls of very
/// different cost (a name that many methods share) over the threads, large enough that handing
/// chunks out costs nothing.
const CALLS_PER_CHUNK: usize = 1024;

/// How a call site was resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// One or more functions of the scan (or a constructor without a body).
    Internal,
    /// A library call with a spec model.
    Modelled,
    /// No target and no model.
    Unknown,
    /// A JSX intrinsic element (`<div>`): not a call into code.
    Intrinsic,
}

/// One internal target of a call with its argument-to-port mapping.
#[derive(Clone, Debug)]
pub(crate) struct CallTarget {
    pub func: u32,
    pub kind: TargetKind,
    /// (caller value node, callee port). Ports are parameter positions in `Function::params`;
    /// port `params.len()` is the callee's `this`.
    pub ports: Vec<(u32, u16)>,
}

/// Everything later stages need about one call site.
///
/// What the spec packs and the library API paths say about the call is in its [`CallModel`], which
/// a call info reads like fields of its own.
#[derive(Debug)]
pub(crate) struct CallInfo<'s> {
    pub targets: Box<[CallTarget]>,
    /// Targets found only by method name on an unknown receiver.
    pub name_based: bool,
    /// The method name matched methods of the scan, but none of them can be the target (see
    /// the module docs): the call is unresolved.
    pub name_unresolved: bool,
    /// A call in production code whose callee held a function, a class or an instance defined in
    /// test code, or that would hand a library a callback of test code: they were left out (see
    /// the module docs). Counted for the coverage ledger.
    pub test_code_left_out: bool,
    /// Tier of the edges into the internal targets (or of the model).
    pub tier: EdgeTier,
    pub resolution: Resolution,
    /// An internal class without constructor and without external base: its arguments flow
    /// into the new object.
    pub ctor_default: bool,
    /// Shared by calls it is equal for; `None` when it says nothing.
    model: Option<Arc<CallModel<'s>>>,
}

/// What the spec packs and the library API paths say about a call. Many calls name the same
/// library function, so equal ones are kept once (see [`ModelMemo`]).
#[derive(Debug, Default)]
pub(crate) struct CallModel<'s> {
    /// Classes of the scan the call builds with a constructor inherited from a library base
    /// class: when no spec models the call, its arguments that name declared fields go into
    /// those fields (see `graph`), and the call stays unmodelled.
    pub library_ctor: Box<[u32]>,
    /// The API paths of those library base classes: the constructor that runs.
    pub library_paths: Box<[PathId]>,
    pub callee_paths: SmallVec<[PathId; 2]>,
    /// The API paths of the library base classes of every class of the scan the call may build,
    /// in the order the callee's facts list the classes: building one builds its bases too
    /// (`Account(**data)` of a model class), so their paths name the call as well, for the sink
    /// atoms and the stored-values rows. A class a call in production code cannot build (one
    /// defined in test code) is not among them.
    pub class_paths: Box<[PathId]>,
    pub propagators: Box<[&'s PropagatorAtom]>,
    pub sanitizers: Box<[&'s SanitizerAtom]>,
    pub callback_rule: bool,
    /// Callbacks a callback rule says the library calls, with the values it passes them.
    pub rule_callbacks: Box<[RuleCallback]>,
}

/// The model of a call nothing is said about.
static NO_MODEL: LazyLock<CallModel<'static>> = LazyLock::new(CallModel::default);

impl<'s> Deref for CallInfo<'s> {
    type Target = CallModel<'s>;

    fn deref(&self) -> &CallModel<'s> {
        self.model.as_deref().unwrap_or(&NO_MODEL)
    }
}

impl CallModel<'_> {
    /// Whether it says nothing.
    fn is_empty(&self) -> bool {
        self.library_ctor.is_empty()
            && self.library_paths.is_empty()
            && self.callee_paths.is_empty()
            && self.class_paths.is_empty()
            && self.propagators.is_empty()
            && self.sanitizers.is_empty()
            && !self.callback_rule
            && self.rule_callbacks.is_empty()
    }

    /// Whether two models say the same. The atoms are those of one spec set, so equal ones are
    /// the same ones.
    fn same(&self, other: &CallModel<'_>) -> bool {
        fn same_atoms<T>(a: &[&T], b: &[&T]) -> bool {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| std::ptr::eq(*a, *b))
        }
        self.library_ctor == other.library_ctor
            && self.library_paths == other.library_paths
            && self.callee_paths == other.callee_paths
            && self.class_paths == other.class_paths
            && same_atoms(&self.propagators, &other.propagators)
            && same_atoms(&self.sanitizers, &other.sanitizers)
            && self.callback_rule == other.callback_rule
            && self.rule_callbacks == other.rule_callbacks
    }

    /// The hash of the paths: what tells most models apart.
    fn hash_of_paths(&self) -> u64 {
        hash_of(&(&self.callee_paths, &self.class_paths, &self.library_ctor))
    }
}

/// The models one thread has made, so that calls that say the same share one. A model with
/// callbacks names values of its own call and is not looked for.
#[derive(Default)]
struct ModelMemo<'s> {
    models: HashTable<Arc<CallModel<'s>>>,
}

impl<'s> ModelMemo<'s> {
    fn share(&mut self, model: CallModel<'s>) -> Option<Arc<CallModel<'s>>> {
        if model.is_empty() {
            return None;
        }
        if !model.rule_callbacks.is_empty() {
            return Some(Arc::new(model));
        }
        let hash = model.hash_of_paths();
        if let Some(m) = self.models.find(hash, |m| m.same(&model)) {
            return Some(m.clone());
        }
        let model = Arc::new(model);
        self.models
            .insert_unique(hash, model.clone(), |m| m.hash_of_paths());
        Some(model)
    }
}

/// A callback passed to a library call that a callback rule models (`arr.reduce(cb, init)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RuleCallback {
    /// The callback function.
    pub func: u32,
    /// (caller value node, callback parameter port) for each value the library passes.
    pub ports: Vec<(u32, u16)>,
    /// The callback's return values become the call's result.
    pub returns_result: bool,
    /// The library passes an object it makes of a text.
    pub parses: bool,
}

impl CallInfo<'_> {
    /// The API paths the coverage ledger names an unmodelled call by: the callee's, then those
    /// of the library base classes whose constructor it runs.
    pub fn ledger_paths(&self) -> impl Iterator<Item = PathId> + '_ {
        self.callee_paths
            .iter()
            .chain(self.library_paths.iter())
            .copied()
    }

    /// The place of a call not resolved yet, which its resolution replaces. It allocates
    /// nothing.
    fn pending() -> Self {
        CallInfo {
            targets: Box::default(),
            name_based: false,
            name_unresolved: false,
            test_code_left_out: false,
            tier: EdgeTier::Unknown,
            resolution: Resolution::Unknown,
            ctor_default: false,
            model: None,
        }
    }
}

/// The port of a callee value node: its parameter position, or the `this` port.
pub(crate) fn port_of(env: &Env<'_, '_>, st: &Static, f: u32, node: u32) -> Option<u16> {
    let prog = env.prog;
    let func = prog.func(f);
    if let Some(i) = func
        .params
        .iter()
        .position(|p| prog.node(f, p.value) == Some(node))
    {
        return Some(i as u16);
    }
    if st.this_nodes[f as usize].contains(&node) {
        return Some(func.params.len() as u16);
    }
    None
}

/// Nodes of a port of function `f`.
pub(crate) fn port_nodes(env: &Env<'_, '_>, st: &Static, f: u32, port: u16) -> SmallVec<[u32; 2]> {
    let prog = env.prog;
    let func = prog.func(f);
    let mut out: SmallVec<[u32; 2]> = SmallVec::new();
    if (port as usize) < func.params.len() {
        out.extend(prog.node(f, func.params[port as usize].value));
    } else {
        out.extend(st.this_nodes[f as usize].iter().copied());
    }
    out
}

/// The receiver port of a function, if any: its receiver parameter or its `this`.
pub(crate) fn receiver_port(env: &Env<'_, '_>, st: &Static, f: u32) -> Option<u16> {
    let func = env.prog.func(f);
    if func
        .params
        .first()
        .is_some_and(|p| p.kind == ParamKind::Receiver)
    {
        return Some(0);
    }
    (!st.this_nodes[f as usize].is_empty()).then_some(func.params.len() as u16)
}

fn tier_for(count: usize, k_max: u32, name_based: bool) -> EdgeTier {
    if count > k_max as usize {
        EdgeTier::Weak
    } else if name_based || count > 1 {
        EdgeTier::Wide
    } else {
        EdgeTier::Strict
    }
}

/// Most methods a call matched by name keeps as its targets.
fn max_name_targets(k_max: u32) -> usize {
    (k_max as usize).saturating_mul(2).saturating_add(2)
}

/// Every call site of the program, in global call id order, resolved on the threads
/// [`crate::FlowOptions::threads`] allows. The result does not depend on the thread count.
pub(crate) fn resolve_calls<'s>(
    env: &Env<'s, '_>,
    t: &mut Tables,
    st: &Static,
    facts: &NodeFacts,
) -> Vec<CallInfo<'s>> {
    crate::stages::part(crate::stages::names::CALL_INPUTS);
    let split = Split::new(env.opts.threads);
    let n = env.prog.n_calls() as usize;
    // What every call reads is built on this thread while a helper lays out the call list: the
    // two share nothing. The import reach resolves imports through the tables' caches, which
    // only remember answers, so building it before a call asks for it changes no path, slot or
    // result.
    let ((matches, factories), mut calls) = parallel::join(
        &split,
        || {
            let matches = (!st.h.by_name.is_empty()).then(|| NameMatches::build(env, t, facts, st));
            (matches, decorator_factories(env))
        },
        || pending_calls(n),
    );
    let none = Facts::default();
    crate::stages::part(crate::stages::names::CALL_LOOKUPS);
    let lookups = SpecLookups::build(env, t, facts, &none, &split);
    let resolver = Resolver {
        env,
        t,
        st,
        facts,
        factories,
        matches,
        lookups,
        max_name_targets: max_name_targets(env.opts.k_max),
        none,
        tests: TestCode::new(env.prog, env.opts),
        options: OnceLock::new(),
    };
    crate::stages::part(crate::stages::names::CALL_SITES);
    // Every place is filled by its chunk, exactly once.
    parallel::fill(
        &mut calls,
        CALLS_PER_CHUNK,
        &split,
        Memo::default,
        |memo, first, chunk| {
            for (i, slot) in chunk.iter_mut().enumerate() {
                *slot = resolver.resolve(memo, (first + i) as u32);
            }
        },
    );
    calls
}

/// `n` places for calls not resolved yet.
fn pending_calls<'s>(n: usize) -> Vec<CallInfo<'s>> {
    std::iter::repeat_with(CallInfo::pending).take(n).collect()
}

/// What resolving any call reads: the bound program and what was built for every call. Shared,
/// read-only, by the threads of the stage.
struct Resolver<'r, 's, 'a> {
    env: &'r Env<'s, 'a>,
    t: &'r Tables,
    st: &'r Static,
    facts: &'r NodeFacts,
    /// Global ids of the calls whose result is a decorator.
    factories: FxHashSet<u32>,
    /// The import reach of calls matched by name; built when some class has methods.
    matches: Option<NameMatches>,
    /// The spec models of every callee path and the source matches of every result path.
    lookups: SpecLookups<'s>,
    /// Most methods a call matched by name keeps as its targets.
    max_name_targets: usize,
    /// The facts of a value binding knows nothing about.
    none: Facts,
    /// Test code and production code: a call in production code never runs test code.
    tests: TestCode<'s>,
    /// What the program puts into its options objects, once a row asks for it.
    options: OnceLock<OptionValues<'a>>,
}

impl<'s> Resolver<'_, 's, '_> {
    fn facts(&self, n: u32) -> &Facts {
        self.facts.get(n as usize).unwrap_or(&self.none)
    }

    /// Everything later stages need about call `gc` (see the module docs).
    fn resolve(&self, memo: &mut Memo<'s>, gc: u32) -> CallInfo<'s> {
        let (env, t, st) = (self.env, self.t, self.st);
        let prog = env.prog;
        let call = prog.call(gc);
        let g = prog.call_fn[gc as usize];
        let fam = prog.family_of_fn(g);
        let callee = prog.node(g, call.callee);
        // A call in production code never runs test code: what only a test can have put into
        // the callee is left out before the targets are counted (see the module docs).
        let production = self.tests.production(prog.fn_module(g));
        let all: &Facts = callee.map_or(&self.none, |c| self.facts(c));
        let kept: Facts;
        let mut test_code_left_out =
            production && all.ents.iter().any(|&e| self.tests.entity(prog, e));
        let cf: &Facts = if test_code_left_out {
            kept = Facts {
                paths: all.paths.clone(),
                ents: all
                    .ents
                    .iter()
                    .copied()
                    .filter(|&e| !self.tests.entity(prog, e))
                    .collect(),
            };
            &kept
        } else {
            all
        };
        let recv = call.receiver.and_then(|r| prog.node(g, r));
        let rf: Option<&Facts> = recv.map(|r| self.facts(r));
        let mut targets: Vec<CallTarget> = Vec::new();
        for (f, kind) in direct_targets(&st.h, &t.names, cf, fam) {
            let map = arg_map(env, st, gc, f, kind, rf);
            targets.push(CallTarget {
                func: f,
                kind,
                ports: to_ports(env, st, f, &map),
            });
        }
        let mut ctor_default = false;
        let mut library_ctor: SmallVec<[u32; 2]> = SmallVec::new();
        let mut library_paths: SmallVec<[PathId; 2]> = SmallVec::new();
        for e in &cf.ents {
            if let Ent::Class(c) = e
                && st.h.constructor(*c).is_none()
            {
                let ext = &st.h.ext[*c as usize].paths;
                if ext.is_empty() {
                    ctor_default = true;
                } else if !library_ctor.contains(c) {
                    library_ctor.push(*c);
                    library_paths.extend(ext.iter().copied());
                }
            }
        }
        library_paths.sort_unstable();
        library_paths.dedup();
        let mut class_paths: SmallVec<[PathId; 2]> = SmallVec::new();
        for e in &cf.ents {
            if let Ent::Class(c) = *e
                && let Some(ext) = st.h.ext.get(c as usize)
            {
                class_paths.extend(ext.paths.iter().copied());
            }
        }
        let mut name_based = false;
        let mut name_unresolved = false;
        let mut name_count = 0usize;
        if targets.is_empty()
            && !ctor_default
            && let (Some(method), Some(rf), Some(rn)) = (&call.method, rf, recv)
            && rf.ents.is_empty()
            && rf.paths.iter().all(|&p| t.paths.is_unknown_rooted(p))
            && let Some(nid) = t.names.lookup(method)
        {
            let all_cands = st.h.classes_with_method(nid);
            if !all_cands.is_empty() {
                // A call in production code never runs a method of test code: a name that only
                // test code's methods have leaves the call unresolved.
                let kept_cands: Vec<u32>;
                let cands: &[u32] =
                    if production && all_cands.iter().any(|&f| self.tests.function(prog, f)) {
                        kept_cands = all_cands
                            .iter()
                            .copied()
                            .filter(|&f| !self.tests.function(prog, f))
                            .collect();
                        &kept_cands
                    } else {
                        all_cands
                    };
                // Candidates exist only when some class has methods, and then the matches are
                // built. Counting stops once the tier is decided and the targets are known.
                let count_to = self.max_name_targets.max(env.opts.k_max as usize + 1);
                let (fitting, cut): (Vec<u32>, bool) = match &self.matches {
                    Some(m) if !builtin_receiver(env, t, st, self.facts, rn) => {
                        m.fitting(env, &mut memo.related, call, g, cands, count_to)
                    }
                    _ => (Vec::new(), false),
                };
                if cut || fitting.len() > self.max_name_targets {
                    env.hits.note(Bound::NameMatchTargets, gc);
                }
                name_unresolved = fitting.is_empty();
                name_based = !fitting.is_empty();
                name_count = fitting.len();
                for &f in fitting.iter().take(self.max_name_targets) {
                    let mut map = arg_map(env, st, gc, f, TargetKind::Direct, Some(rf));
                    // The receiver's own taint is not the instance's: its fields live in the
                    // class's field slots.
                    map.receiver.clear();
                    map.recv_nodes.clear();
                    targets.push(CallTarget {
                        func: f,
                        kind: TargetKind::Direct,
                        ports: to_ports(env, st, f, &map),
                    });
                }
            }
        }
        // The full fan-out decides the tier, even when only some targets are kept (a match
        // counts past `k_max` only as far as it keeps targets: the tier is `weak` either way).
        let fanout = if name_based {
            name_count
        } else {
            targets.len() + usize::from(ctor_default && targets.is_empty())
        };
        let mut propagators: Vec<&'s PropagatorAtom> = Vec::new();
        let mut sanitizers: Vec<&'s SanitizerAtom> = Vec::new();
        let mut callback_rule = false;
        let mut sink_model = false;
        let mut source_model = false;
        let mut decorator_model = false;
        let mut flow_rule = false;
        if let Some(fam) = fam {
            for &p in &cf.paths {
                // Every callee path was looked up; a fresh lookup gives the same answer.
                let fresh;
                let m = match self.lookups.models(fam, p) {
                    Some(m) => m,
                    None => {
                        fresh = PathModels::of(env.specs, fam, t.paths.get(p));
                        &fresh
                    }
                };
                for &a in &m.propagators {
                    if !propagators.iter().any(|x| x.id == a.id) {
                        propagators.push(a);
                    }
                }
                for &a in &m.sanitizers {
                    if !sanitizers.iter().any(|x| x.id == a.id) {
                        sanitizers.push(a);
                    }
                }
                callback_rule |= m.callback_rule;
                flow_rule |= m.flow_rule;
                sink_model |= m.sink_model;
                decorator_model |= m.decorator_model;
            }
            if let Some(rn) = prog.node(g, call.result) {
                source_model = self.facts(rn).paths.iter().any(|&p| {
                    self.lookups
                        .source(fam, p)
                        .unwrap_or_else(|| !env.specs.sources(fam, t.paths.get(p)).is_empty())
                });
            }
        }
        propagators.sort_by(|a, b| a.id.cmp(&b.id));
        self.drop_other_rows(gc, &mut propagators);
        sanitizers.sort_by(|a, b| a.id.cmp(&b.id));
        let intrinsic = call.kind == CallKind::Jsx
            && callee
                .and_then(|c| prog.value(c))
                .is_some_and(|v| matches!(v.kind, ValueKind::Const { .. }));
        // A decorator application keeps the decorated function (see `bind`), and the call that
        // builds a decorator (`app.route("/x")` in `@app.route("/x")`) only feeds one: both
        // follow the engine's decorator model rather than being unknown library calls.
        let decorator_part = call.kind == CallKind::Decorator || self.factories.contains(&gc);
        let mut rule_callbacks = if flow_rule && fam.is_some() {
            rule_callbacks(env, t, self.facts, gc, &cf.paths)
        } else {
            Vec::new()
        };
        callback_rule |= !rule_callbacks.is_empty();
        // The rule still models the call; the library it calls in production code never runs a
        // callback of test code.
        if production {
            let before = rule_callbacks.len();
            rule_callbacks.retain(|c| !self.tests.function(prog, c.func));
            test_code_left_out |= rule_callbacks.len() < before;
        }
        let modelled = !propagators.is_empty()
            || !sanitizers.is_empty()
            || callback_rule
            || sink_model
            || source_model
            || decorator_model
            || decorator_part;
        let (resolution, tier) = if !targets.is_empty() || ctor_default {
            (
                Resolution::Internal,
                tier_for(fanout, env.opts.k_max, name_based),
            )
        } else if intrinsic {
            (Resolution::Intrinsic, EdgeTier::Strict)
        } else if modelled {
            (Resolution::Modelled, EdgeTier::Strict)
        } else {
            (Resolution::Unknown, EdgeTier::Unknown)
        };
        let model = memo.models.share(CallModel {
            library_ctor: library_ctor.into_boxed_slice(),
            library_paths: library_paths.into_boxed_slice(),
            callee_paths: cf.paths.clone(),
            class_paths: class_paths.into_boxed_slice(),
            propagators: propagators.into(),
            sanitizers: sanitizers.into(),
            callback_rule,
            rule_callbacks: rule_callbacks.into(),
        });
        CallInfo {
            targets: targets.into(),
            name_based,
            name_unresolved: name_unresolved && resolution == Resolution::Unknown,
            test_code_left_out,
            tier,
            resolution,
            ctor_default,
            model,
        }
    }
}

impl<'s> Resolver<'_, 's, '_> {
    /// The propagator rows of a call's callee paths, whatever their conditions.
    fn rows_of(&self, gc: u32) -> Vec<&'s PropagatorAtom> {
        let prog = self.env.prog;
        let g = prog.call_fn[gc as usize];
        let (Some(fam), Some(callee)) = (prog.family_of_fn(g), prog.node(g, prog.call(gc).callee))
        else {
            return Vec::new();
        };
        let paths = self.facts(callee).paths.iter();
        paths
            .filter_map(|&p| self.lookups.models(fam, p))
            .flat_map(|m| m.propagators.iter().copied())
            .collect()
    }

    /// Leaves out the propagator rows whose conditions do not hold at call `gc`, and those a row
    /// that applies there stands in for ([`PropagatorAtom::instead_of`]). A row whose conditions
    /// cannot be decided stays behind them: the call may do what the one says or the others.
    fn drop_other_rows(&self, gc: u32, rows: &mut Vec<&'s PropagatorAtom>) {
        if rows
            .iter()
            .all(|a| a.when.is_empty() && a.unless.is_empty() && a.instead_of.is_empty())
        {
            return;
        }
        let prog = self.env.prog;
        let site = (prog.call(gc), prog.call_fn[gc as usize]);
        let options = self
            .options
            .get_or_init(|| OptionValues::find(self.env, self.facts, |gc| self.rows_of(gc)));
        let (mut left_out, mut undecided): (Vec<&str>, Vec<&str>) = Default::default();
        for a in rows.iter() {
            let applies = crate::sinks::conditions_hold(
                self.env, self.t, self.st, self.facts, site, &a.when, &a.unless, options,
            );
            match applies {
                Some(true) => left_out.extend(a.instead_of.iter().map(String::as_str)),
                Some(false) => left_out.push(&a.id),
                None => undecided.push(&a.id),
            }
        }
        rows.retain(|a| !left_out.contains(&a.id.as_str()));
        rows.sort_by_key(|a| undecided.contains(&a.id.as_str()));
    }
}

/// The spec models of a call whose callee has one API path, in one language family.
#[derive(Default)]
struct PathModels<'s> {
    /// Propagator atoms, in the order the packs list them.
    propagators: Vec<&'s PropagatorAtom>,
    /// Sanitizer atoms, in the order the packs list them.
    sanitizers: Vec<&'s SanitizerAtom>,
    /// A callback rule that only types or marks callback parameters matches: it applies to
    /// every call it matches.
    callback_rule: bool,
    /// A callback rule that states data flows matches: it applies only where a callback is
    /// found, so `lodash.map(items, fn)` is not taken for `items.map(fn)`.
    flow_rule: bool,
    /// A call sink matches.
    sink_model: bool,
    /// A decorator rule matches.
    decorator_model: bool,
}

impl<'s> PathModels<'s> {
    fn of(specs: &'s SpecSet, fam: LangFamily, path: &str) -> PathModels<'s> {
        let mut m = PathModels {
            propagators: specs.propagators(fam, path),
            sanitizers: specs.sanitizers(fam, path),
            ..PathModels::default()
        };
        for r in specs.callbacks(fam, path) {
            if r.param_flows.is_empty() && !r.returns_result {
                m.callback_rule = true;
            } else {
                m.flow_rule = true;
            }
        }
        m.sink_model = !specs.call_sinks(fam, path).is_empty();
        m.decorator_model = !specs.decorators(fam, path).is_empty();
        m
    }
}

/// What one thread remembers while it resolves calls. Every entry is a function of its key
/// alone, so the memo saves work and never changes a result, whatever calls the thread saw
/// before.
#[derive(Default)]
struct Memo<'s> {
    /// Whether a class's instances may reach the module of the calls being resolved (see
    /// [`NameMatches`]).
    related: RelatedMemo,
    /// The models of the calls resolved so far.
    models: ModelMemo<'s>,
}

/// Per class, whether its instances may reach one module through imports: the answer for the
/// module a thread asked about last. Calls come module by module, so the calls of one module
/// ask about the same classes, and the next module's answers replace them. One slot per class,
/// whatever the number of modules asking: a thread's memo never holds more than the scan has
/// classes, and a lookup is one read with no hashing.
#[derive(Default)]
struct RelatedMemo {
    /// Per class: 0 when not asked yet, else `(module + 1) * 2 + answer` for the module the
    /// answer is for. Allocated, one slot per class, on the first question.
    slots: Vec<u32>,
    /// Classes past [`MAX_CLASS_ORIGINS`] this memo's thread already noted, so that the
    /// shared hit log is written once per class and thread, not once per question.
    noted: FxHashSet<u32>,
}

impl RelatedMemo {
    /// Whether a class whose instances come from the modules `origins` may reach module `at`,
    /// with `classes` classes in the scan and `class` below it (other classes, and modules too
    /// large to stamp into a slot, are answered without the memo).
    fn related(
        &mut self,
        reach: &Reach,
        origins: &[u32],
        classes: usize,
        at: u32,
        class: u32,
    ) -> bool {
        let answer = || origins.iter().any(|&o| reach.related(at, o));
        let Some(stamp) = at.checked_add(1).and_then(|m| m.checked_mul(2)) else {
            return answer();
        };
        if (class as usize) >= classes {
            return answer();
        }
        if self.slots.len() != classes {
            self.slots = vec![0; classes];
        }
        let Some(slot) = self.slots.get_mut(class as usize) else {
            return answer();
        };
        if *slot & !1 == stamp {
            return *slot & 1 == 1;
        }
        let r = answer();
        *slot = stamp | u32::from(r);
        r
    }

    /// Classes with an answer in the memo.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.slots.iter().filter(|&&s| s != 0).count()
    }
}

/// A lookup wants the spec models of a callee path.
const WANTS_MODELS: u8 = 1;
/// A lookup wants to know whether a source atom matches a result path.
const WANTS_SOURCE: u8 = 2;

/// A path a call looks up: (family index, path id, what it wants).
type Lookup = (u8, PathId, u8);

/// No answers for this path.
const NO_ANSWERS: u32 = u32::MAX;

/// Paths looked up per chunk of work while the answers are built.
const PATHS_PER_CHUNK: usize = 256;

fn family_index(fam: LangFamily) -> u8 {
    match fam {
        LangFamily::Python => 0,
        LangFamily::Js => 1,
    }
}

fn family_of_index(i: u8) -> LangFamily {
    if i == 0 {
        LangFamily::Python
    } else {
        LangFamily::Js
    }
}

/// What the spec packs say about one path of one family, as far as the calls asked.
#[derive(Default)]
struct PathAnswers<'s> {
    /// The models of a call with this callee path.
    models: Option<PathModels<'s>>,
    /// Whether a source atom matches a call result with this path.
    source: Option<bool>,
}

/// The spec lookups of every call, answered once per (family, path) on the stage's threads,
/// instead of once per call or once per thread. An answer depends on its path alone, so the
/// order the paths are numbered in changes nothing.
struct SpecLookups<'s> {
    /// Per family index, per path id: the position of the path's answers, or [`NO_ANSWERS`].
    at: [Vec<u32>; 2],
    answers: Vec<PathAnswers<'s>>,
}

impl<'s> SpecLookups<'s> {
    /// Look up every callee and result path of the program's calls.
    fn build(
        env: &Env<'s, '_>,
        t: &Tables,
        facts: &NodeFacts,
        none: &Facts,
        split: &Split,
    ) -> SpecLookups<'s> {
        let n = env.prog.n_calls() as usize;
        // The lookups of each chunk of calls, without repeats within the chunk.
        let mut found: Vec<Vec<Lookup>> = vec![Vec::new(); n.div_ceil(CALLS_PER_CHUNK)];
        parallel::fill(
            &mut found,
            1,
            split,
            || (),
            |(), chunk, slot| {
                let first = chunk * CALLS_PER_CHUNK;
                let last = (first + CALLS_PER_CHUNK).min(n);
                if let Some(out) = slot.first_mut() {
                    *out = chunk_lookups(env, facts, none, first as u32..last as u32);
                }
            },
        );
        // Number the distinct (family, path) pairs, chunk by chunk.
        let max_path = found
            .iter()
            .flatten()
            .map(|&(_, p, _)| p as usize)
            .max()
            .unwrap_or(0);
        let mut at: [Vec<u32>; 2] = [
            vec![NO_ANSWERS; max_path + 1],
            vec![NO_ANSWERS; max_path + 1],
        ];
        let mut wanted: Vec<Lookup> = Vec::new();
        for &(fam, p, wants) in found.iter().flatten() {
            let Some(slot) = at[usize::from(fam)].get_mut(p as usize) else {
                continue;
            };
            if *slot == NO_ANSWERS {
                *slot = wanted.len() as u32;
                wanted.push((fam, p, wants));
            } else if let Some(w) = wanted.get_mut(*slot as usize) {
                w.2 |= wants;
            }
        }
        drop(found);
        let mut answers: Vec<PathAnswers<'s>> = std::iter::repeat_with(PathAnswers::default)
            .take(wanted.len())
            .collect();
        parallel::fill(
            &mut answers,
            PATHS_PER_CHUNK,
            split,
            || (),
            |(), first, slots| {
                for (i, slot) in slots.iter_mut().enumerate() {
                    if let Some(&(fam, p, wants)) = wanted.get(first + i) {
                        *slot = path_answers(env.specs, t, family_of_index(fam), p, wants);
                    }
                }
            },
        );
        SpecLookups { at, answers }
    }

    fn get(&self, fam: LangFamily, p: PathId) -> Option<&PathAnswers<'s>> {
        let i = *self.at[usize::from(family_index(fam))].get(p as usize)?;
        self.answers.get(i as usize)
    }

    /// The spec models of callee path `p`, when a call asked for them.
    fn models(&self, fam: LangFamily, p: PathId) -> Option<&PathModels<'s>> {
        self.get(fam, p)?.models.as_ref()
    }

    /// Whether a source atom matches result path `p`, when a call asked.
    fn source(&self, fam: LangFamily, p: PathId) -> Option<bool> {
        self.get(fam, p)?.source
    }
}

/// The lookups calls `range` need, sorted and without repeats.
fn chunk_lookups(
    env: &Env<'_, '_>,
    facts: &NodeFacts,
    none: &Facts,
    range: std::ops::Range<u32>,
) -> Vec<Lookup> {
    let prog = env.prog;
    let facts_of = |n: u32| facts.get(n as usize).unwrap_or(none);
    let mut out: Vec<Lookup> = Vec::new();
    for gc in range {
        let call = prog.call(gc);
        let g = prog.call_fn[gc as usize];
        let Some(fam) = prog.family_of_fn(g).map(family_index) else {
            continue;
        };
        if let Some(c) = prog.node(g, call.callee) {
            out.extend(facts_of(c).paths.iter().map(|&p| (fam, p, WANTS_MODELS)));
        }
        if let Some(r) = prog.node(g, call.result) {
            out.extend(facts_of(r).paths.iter().map(|&p| (fam, p, WANTS_SOURCE)));
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// What the spec packs say about path `p` of family `fam`, as far as `wants` asks.
fn path_answers<'s>(
    specs: &'s SpecSet,
    t: &Tables,
    fam: LangFamily,
    p: PathId,
    wants: u8,
) -> PathAnswers<'s> {
    let path = t.paths.get(p);
    PathAnswers {
        models: (wants & WANTS_MODELS != 0).then(|| PathModels::of(specs, fam, path)),
        source: (wants & WANTS_SOURCE != 0).then(|| !specs.sources(fam, path).is_empty()),
    }
}

/// The callbacks of a call that callback rules with `param_flows` or `returns_result` model,
/// sorted by function.
fn rule_callbacks(
    env: &Env<'_, '_>,
    t: &Tables,
    facts: &NodeFacts,
    gc: u32,
    callee_paths: &[PathId],
) -> Vec<RuleCallback> {
    let prog = env.prog;
    let call = prog.call(gc);
    let g = prog.call_fn[gc as usize];
    let Some(fam) = prog.family_of_fn(g) else {
        return Vec::new();
    };
    let mut rules: Vec<&hunterkai_specs::CallbackRule> = Vec::new();
    for &p in callee_paths {
        for r in env.specs.callbacks(fam, t.paths.get(p)) {
            if !rules.iter().any(|x| x.id == r.id) {
                rules.push(r);
            }
        }
    }
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    let recv = call.receiver.and_then(|r| prog.node(g, r));
    let mut out: Vec<RuleCallback> = Vec::new();
    for rule in rules {
        if rule.param_flows.is_empty() && !rule.returns_result {
            continue;
        }
        let mut cb_args: Vec<u32> = Vec::new();
        for r in &rule.callbacks {
            cb_args.extend(args_for_ref(call, r));
        }
        if let Some(from) = rule.callbacks_from {
            let n = call
                .args
                .iter()
                .filter(|a| a.keyword.is_none() && a.spread.is_none())
                .count() as u32;
            cb_args.extend((from..n).filter_map(|i| positional_arg(call, i)));
        }
        for a in cb_args {
            let Some(an) = prog.node(g, a) else { continue };
            for f in callback_funcs(env, facts, an) {
                let params = prog.func(f).params.len();
                let mut ports: Vec<(u32, u16)> = Vec::new();
                for flow in &rule.param_flows {
                    if (flow.to as usize) >= params {
                        continue;
                    }
                    let srcs: Vec<u32> = if flow.from.is_receiver() {
                        recv.into_iter().collect()
                    } else {
                        args_for_ref(call, &flow.from)
                            .into_iter()
                            .filter_map(|v| prog.node(g, v))
                            .collect()
                    };
                    ports.extend(srcs.into_iter().map(|s| (s, flow.to as u16)));
                }
                ports.sort_unstable();
                ports.dedup();
                if let Some(existing) = out.iter_mut().find(|c| c.func == f) {
                    existing.ports.extend(ports);
                    existing.ports.sort_unstable();
                    existing.ports.dedup();
                    existing.returns_result |= rule.returns_result;
                    existing.parses |= rule.parses;
                } else {
                    out.push(RuleCallback {
                        func: f,
                        ports,
                        returns_result: rule.returns_result,
                        parses: rule.parses,
                    });
                }
            }
        }
    }
    out.sort_by_key(|c| c.func);
    out
}

fn to_ports(env: &Env<'_, '_>, st: &Static, f: u32, map: &crate::bind::ArgMap) -> Vec<(u32, u16)> {
    let mut out: Vec<(u32, u16)> = Vec::new();
    for &(a, p) in map.args.iter().chain(map.receiver.iter()) {
        if let Some(port) = port_of(env, st, f, p)
            && !out.contains(&(a, port))
        {
            out.push((a, port));
        }
    }
    out
}

/// Global ids of the calls whose result is a decorator: the `app.route("/x")` of
/// `@app.route("/x")`, as the callee of a decorator application or as the call recorded for a
/// function, parameter or class decorator (`@Get("/x")`, `@Query("q")`).
fn decorator_factories(env: &Env<'_, '_>) -> FxHashSet<u32> {
    let prog = env.prog;
    let mut out = FxHashSet::default();
    for gc in 0..prog.n_calls() {
        let call = prog.call(gc);
        if call.kind != CallKind::Decorator {
            continue;
        }
        let g = prog.call_fn[gc as usize];
        if let Some(ValueKind::Call { call: factory }) =
            prog.func(g).value(call.callee).map(|v| &v.kind)
            && let Some(fc) = prog.gcall(g, *factory)
        {
            out.insert(fc);
        }
    }
    for g in 0..prog.fns.len() as u32 {
        let f = prog.func(g);
        let m = prog.fn_module(g);
        let Some(parent) = f.parent.and_then(|p| prog.gfn(m, p)) else {
            continue;
        };
        let recorded = f
            .decorators
            .iter()
            .chain(f.param_decorators.iter().map(|pd| &pd.decorator));
        out.extend(
            recorded
                .filter_map(|d| d.call)
                .filter_map(|c| prog.gcall(parent, c)),
        );
    }
    for info in &prog.classes {
        let Some(g) = prog.gfn(info.module, info.class.def_func) else {
            continue;
        };
        out.extend(
            info.class
                .decorators
                .iter()
                .filter_map(|d| d.call)
                .filter_map(|c| prog.gcall(g, c)),
        );
    }
    out
}

/// True when a method call's receiver is a built-in value whose methods are the language's
/// own: a literal, text built in place or an operator result (a regular expression's `exec`, a
/// string's `split`), or `super`, whose classes are known (a method none of them has is a
/// library method).
fn builtin_receiver(
    env: &Env<'_, '_>,
    t: &Tables,
    st: &Static,
    facts: &NodeFacts,
    recv: u32,
) -> bool {
    if matches!(
        env.prog.value(recv).map(|v| &v.kind),
        Some(ValueKind::Super)
    ) {
        return true;
    }
    shape_of(env, t, st, facts, recv) == Shape::Primitive
}

/// What decides the candidates of a call matched by method name: how modules are related
/// through imports, and the modules each class's instances may come from.
struct NameMatches {
    reach: Reach,
    /// Per class: its own module and every module where a value refers to it or to one of its
    /// subclasses, sorted; `None` when that is more than [`MAX_CLASS_ORIGINS`] modules.
    origins: Vec<Option<Vec<u32>>>,
}

impl NameMatches {
    fn build(env: &Env<'_, '_>, t: &mut Tables, facts: &NodeFacts, st: &Static) -> NameMatches {
        let prog = env.prog;
        let reach = Reach::build(&program_imports(env, t));
        if reach.by_parts() {
            env.hits.note(Bound::ReachComponents, 0);
        }
        let n = prog.classes.len();
        let mut refs: Vec<Vec<u32>> = vec![Vec::new(); n];
        for node in 0..prog.n_values {
            let Some(f) = facts.get(node as usize) else {
                break;
            };
            for e in &f.ents {
                if let Ent::Class(c) = *e
                    && let Some(r) = refs.get_mut(c as usize)
                {
                    let m = prog.fn_module(prog.value_fn[node as usize]);
                    // Values come module by module: most repeats are adjacent.
                    if r.last() != Some(&m) {
                        r.push(m);
                    }
                }
            }
        }
        let origins = (0..n)
            .map(|c| {
                let mut o: Vec<u32> = vec![prog.classes[c].module];
                o.extend(refs[c].iter().copied());
                for &d in st.h.desc.get(c).map(Vec::as_slice).unwrap_or(&[]) {
                    o.extend(refs.get(d as usize).into_iter().flatten().copied());
                }
                o.sort_unstable();
                o.dedup();
                (o.len() <= MAX_CLASS_ORIGINS).then_some(o)
            })
            .collect();
        NameMatches { reach, origins }
    }

    /// The methods among `cands` (sorted by function id) that call `call` in function `g` may
    /// run when matched by name only (see the module docs), in order and at most `count_to` of
    /// them, and whether one more fits, which is left out. `related` remembers, per
    /// class, whether the class's instances may reach the module of the calls being resolved.
    fn fitting(
        &self,
        env: &Env<'_, '_>,
        related: &mut RelatedMemo,
        call: &Call,
        g: u32,
        cands: &[u32],
        count_to: usize,
    ) -> (Vec<u32>, bool) {
        let args = ArgShape::of(call);
        let mut out: Vec<u32> = Vec::new();
        for &f in cands {
            if !self.fits(env, related, &args, g, f) {
                continue;
            }
            if out.len() >= count_to {
                return (out, true);
            }
            out.push(f);
        }
        (out, false)
    }

    /// Whether method `f` may be what a call with arguments `args` in function `g` runs when
    /// matched by name only (see the module docs).
    fn fits(
        &self,
        env: &Env<'_, '_>,
        related: &mut RelatedMemo,
        args: &ArgShape<'_>,
        g: u32,
        f: u32,
    ) -> bool {
        let prog = env.prog;
        let fam = prog.family_of_fn(g);
        if prog.family_of_fn(f) != fam {
            return false;
        }
        let func = prog.func(f);
        if is_constructor(func, fam) || !arity_fits(fam, args, func) {
            return false;
        }
        let module = prog.fn_module(f);
        let Some(class) = func.class.and_then(|c| prog.gclass(module, c)) else {
            return true;
        };
        let at = prog.fn_module(g);
        match self.origins.get(class as usize) {
            Some(Some(os)) => related.related(&self.reach, os, self.origins.len(), at, class),
            Some(None) => {
                if related.noted.insert(class) {
                    env.hits.note(Bound::ClassOrigins, class);
                }
                true
            }
            None => true,
        }
    }
}

/// A constructor runs when its class is instantiated, never as a method matched by name.
fn is_constructor(func: &Function, fam: Option<LangFamily>) -> bool {
    func.kind == FunctionKind::Constructor
        || (fam == Some(LangFamily::Python) && matches!(func.name.as_str(), "__init__" | "__new__"))
}

/// The arguments of a call as a method matched by name sees them.
struct ArgShape<'c> {
    /// Positional arguments without a spread.
    positional: usize,
    positional_spread: bool,
    keyword_spread: bool,
    /// Names of the keyword arguments.
    keywords: SmallVec<[&'c str; 4]>,
}

impl<'c> ArgShape<'c> {
    fn of(call: &'c Call) -> ArgShape<'c> {
        let mut s = ArgShape {
            positional: 0,
            positional_spread: false,
            keyword_spread: false,
            keywords: SmallVec::new(),
        };
        for a in &call.args {
            match (&a.keyword, a.spread) {
                (Some(k), _) => s.keywords.push(k.as_str()),
                (None, Some(SpreadKind::Positional)) => s.positional_spread = true,
                (None, Some(SpreadKind::Keyword)) => s.keyword_spread = true,
                (None, None) => s.positional += 1,
            }
        }
        s
    }
}

/// Whether a method call's arguments fit a method's parameters (its receiver parameter is the
/// call's receiver). No more positional arguments than it takes, unless it collects the rest
/// or a spread hides the count. JavaScript passes `undefined` for missing arguments; in Python
/// every keyword must name a parameter (or be collected) and, without spreads, every parameter
/// without a default must be given.
fn arity_fits(fam: Option<LangFamily>, args: &ArgShape<'_>, func: &Function) -> bool {
    let params = || func.params.iter().filter(|p| p.kind != ParamKind::Receiver);
    let positional: SmallVec<[&hunterkai_ir::Param; 8]> = params()
        .filter(|p| p.kind == ParamKind::Positional)
        .collect();
    let collects_rest = params().any(|p| p.kind == ParamKind::VarArgs);
    if !args.positional_spread && !collects_rest && args.positional > positional.len() {
        return false;
    }
    if fam != Some(LangFamily::Python) {
        return true;
    }
    let collects_keywords = params().any(|p| p.kind == ParamKind::KwArgs);
    let named = |k: &str| {
        params().any(|p| {
            p.name == k && matches!(p.kind, ParamKind::Positional | ParamKind::KeywordOnly)
        })
    };
    if !collects_keywords && args.keywords.iter().any(|k| !named(k)) {
        return false;
    }
    if args.positional_spread || args.keyword_spread {
        return true;
    }
    let given =
        |p: &hunterkai_ir::Param| p.default.is_some() || args.keywords.contains(&p.name.as_str());
    positional.iter().skip(args.positional).all(|p| given(p))
        && params()
            .filter(|p| p.kind == ParamKind::KeywordOnly)
            .all(given)
}

/// Call-site totals for the coverage ledger. JSX intrinsic elements are not calls into code
/// and are not counted.
pub(crate) fn call_site_totals(calls: &[CallInfo<'_>]) -> CallSiteTotals {
    let mut t = CallSiteTotals::default();
    for c in calls {
        match c.resolution {
            Resolution::Intrinsic => {}
            Resolution::Unknown => t.unknown += 1,
            Resolution::Modelled => t.strict += 1,
            Resolution::Internal => match c.tier {
                EdgeTier::Strict => t.strict += 1,
                EdgeTier::Wide => t.wide += 1,
                EdgeTier::Weak => t.weak += 1,
                EdgeTier::Unknown => t.unknown += 1,
            },
        }
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_share_only_models_that_say_the_same() {
        let named = |path: PathId| CallModel {
            callee_paths: SmallVec::from_slice(&[path]),
            ..CallModel::default()
        };
        let mut memo = ModelMemo::default();
        assert!(memo.share(CallModel::default()).is_none());
        let first = memo.share(named(1)).expect("a model");
        let again = memo.share(named(1)).expect("a model");
        assert!(Arc::ptr_eq(&first, &again));
        // The same path in another role, or with one more thing said, is another model.
        let others = [
            named(2),
            CallModel {
                class_paths: Box::new([1]),
                ..CallModel::default()
            },
            CallModel {
                library_paths: Box::new([1]),
                ..CallModel::default()
            },
            CallModel {
                library_paths: Box::new([1]),
                ..named(1)
            },
            CallModel {
                library_ctor: Box::new([1]),
                ..named(1)
            },
            CallModel {
                callback_rule: true,
                ..named(1)
            },
        ];
        for m in others {
            let want = format!("{m:?}");
            let got = memo.share(m).expect("a model");
            assert_eq!(format!("{got:?}"), want);
            assert!(!Arc::ptr_eq(&first, &got));
        }
        assert_eq!(memo.models.len(), 7);
        // Callbacks name values of one call.
        let called = || CallModel {
            rule_callbacks: Box::new([RuleCallback {
                func: 1,
                ports: vec![(2, 3)],
                returns_result: false,
                parses: false,
            }]),
            ..named(1)
        };
        assert_eq!(
            memo.share(called()).expect("a model").rule_callbacks.len(),
            1
        );
        assert_eq!(memo.models.len(), 7);
    }

    use crate::parallel::with_shuffled_chunks;
    use crate::testkit::{ModuleBuilder, specs};
    use crate::{FlowOptions, analyze_with};
    use hunterkai_ir::Module;

    /// Made-up Python libraries: a request source, a database sink matched by a wildcard, a
    /// sanitizer, a propagator and a callback rule that only types parameters.
    const PY: &str = r#"
pack: t-calls-py
family: python
version: 1
sources:
  - id: t.calls.py.request
    path: "webfw.request.args.get()"
sinks:
  - id: t.calls.py.execute
    path: "**.execute"
    class: sql-injection
    fix_note: sql-parameterize
sanitizers:
  - id: t.calls.py.quote
    path: sqldb.quote
    classes: [sql-injection]
propagators:
  - id: t.calls.py.upper
    path: "**.upper"
    from: [receiver]
callbacks:
  - id: t.calls.py.register
    path: webfw.register
    callbacks: [0]
    params:
      - index: 0
        type: webfw.Request
"#;

    /// Made-up JavaScript libraries: a source, a sink, a propagator and a callback rule that
    /// states data flows.
    const JS: &str = r#"
pack: t-calls-js
family: js
version: 1
sources:
  - id: t.calls.js.location
    path: location.hash
sinks:
  - id: t.calls.js.query
    path: sqldb.query
    class: sql-injection
    fix_note: sql-parameterize
propagators:
  - id: t.calls.js.trim
    path: "**.trim"
    from: [receiver]
callbacks:
  - id: t.calls.js.map
    paths: ["**.map"]
    callbacks: [0]
    params: []
    param_flows:
      - {from: receiver, to: 0}
    returns_result: true
"#;

    /// Module `i` of a program with call sites of every kind resolution tells apart, `repeats`
    /// times over: direct calls, constructors with and without one of their own, methods
    /// through instances, calls matched by name that fit and that do not, built-in receivers,
    /// modelled library calls (sources, sinks, sanitizers, propagators, callback rules) and
    /// unknown calls. Even modules are Python, odd ones JavaScript. Modules come in pairs of one
    /// language where the second imports the first, so a call matched by name has two fitting
    /// methods (a `wide` edge).
    fn busy_module(i: usize, repeats: usize) -> Module {
        let py = i.is_multiple_of(2);
        let mut m = if py {
            ModuleBuilder::python(&format!("pkg/m{i}.py"))
        } else {
            ModuleBuilder::js(&format!("web/m{i}.js"))
        };
        let first = usize::from(py);
        let store = m.class(&format!("Store{i}"), &[]);
        let save = m.method(store, "save", &["x"]);
        {
            let mut b = m.f(save);
            let x = b.param(first);
            let db = b.global("sqldb");
            b.method(db, if py { "execute" } else { "query" }, &[x]);
        }
        // Two required parameters: a call with one argument fits only in JavaScript.
        m.method(store, "load", &["x", "y"]);
        m.class(&format!("Plain{i}"), &[]);
        let built = m.class(&format!("Built{i}"), &[]);
        m.method(built, if py { "__init__" } else { "constructor" }, &["v"]);
        let helper = m.func(&format!("helper{i}"), &["v"]);
        {
            let mut b = m.f(helper);
            let v = b.param(0);
            b.ret(v);
        }
        let paired = i % 4 >= 2;
        if py {
            m.import_from("webfw", "request");
            m.import_module("sqldb");
            m.import_module("webfw");
            if paired {
                m.import_module(&format!("pkg.m{}", i - 2));
            }
        } else if paired {
            m.require("previous", &format!("./m{}", i - 2));
        }
        let h = m.func("handler", &["dep", "other"]);
        let (cb, cb_value) = m.arrow(h, &["row"]);
        {
            let mut b = m.f(cb);
            let row = b.param(0);
            b.ret(row);
        }
        let mut b = m.f(h);
        for _ in 0..repeats {
            let (dep, other) = (b.param(0), b.param(1));
            let q = if py {
                let r = b.global("request");
                let args = b.field(r, "args");
                let k = b.str("q");
                b.method(args, "get", &[k])
            } else {
                let loc = b.global("location");
                b.field(loc, "hash")
            };
            b.method(dep, "save", &[q]);
            b.method(dep, "load", &[q]);
            b.method(other, "missing", &[q]);
            let text = b.str("text");
            b.method(text, "save", &[q]);
            let hf = b.global(&format!("helper{i}"));
            let hv = b.call(hf, &[q]);
            let pc = b.global(&format!("Plain{i}"));
            b.call(pc, &[]);
            let bc = b.global(&format!("Built{i}"));
            b.new_obj(bc, &[hv]);
            let sc = b.global(&format!("Store{i}"));
            let inst = b.new_obj(sc, &[]);
            b.method(inst, "save", &[q]);
            let db = b.global("sqldb");
            if py {
                let up = b.method(q, "upper", &[]);
                let quoted = b.method(db, "quote", &[up]);
                b.method(db, "execute", &[quoted]);
                let fw = b.global("webfw");
                b.method(fw, "register", &[cb_value]);
            } else {
                let trimmed = b.method(q, "trim", &[]);
                b.method(db, "query", &[trimmed]);
                let rows = b.method(db, "rows", &[]);
                b.method(rows, "map", &[cb_value]);
            }
            let lib = b.global("vendorlib");
            b.method(lib, "send", &[q]);
        }
        m.build()
    }

    /// A Python module that imports the Python modules of [`busy_module`] up to `below` and has
    /// `extra` classes of its own with a `save` method: a call matched by name there has more
    /// fitting methods than it keeps as targets (a `weak` edge).
    fn hub_module(below: usize, extra: usize, repeats: usize) -> Module {
        let mut m = ModuleBuilder::python("pkg/hub.py");
        for i in (0..below).step_by(2) {
            m.import_module(&format!("pkg.m{i}"));
        }
        m.import_from("webfw", "request");
        for k in 0..extra {
            let c = m.class(&format!("Extra{k}"), &[]);
            m.method(c, "save", &["x"]);
        }
        let h = m.func("dispatch", &["dep"]);
        let mut b = m.f(h);
        for _ in 0..repeats {
            let dep = b.param(0);
            let r = b.global("request");
            let args = b.field(r, "args");
            let k = b.str("q");
            let q = b.method(args, "get", &[k]);
            b.method(dep, "save", &[q]);
        }
        m.build()
    }

    /// The flow result (as JSON) and the resolved call sites (as text) of `modules`.
    fn analysed(modules: &[Module], threads: usize) -> (String, String) {
        let opts = FlowOptions {
            threads,
            ..FlowOptions::default()
        };
        let (result, calls) = analyze_with(modules, &specs(&[PY, JS]), &opts, |view| {
            format!("{:#?}", view.calls)
        });
        let json = serde_json::to_string(&result).expect("a flow result serializes");
        (json, calls)
    }

    #[test]
    fn call_sites_are_the_same_at_every_thread_count_and_chunk_order() {
        let mut modules: Vec<Module> = (0..8).map(|i| busy_module(i, 40)).collect();
        modules.push(hub_module(8, 10, 40));
        let reference = analysed(&modules, 1);
        let calls = &reference.1;
        // The program spans several chunks and every kind of resolution.
        assert!(
            calls.matches("CallInfo {").count() > 3 * CALLS_PER_CHUNK,
            "too few calls"
        );
        for kind in [
            "name_based: true",
            "name_unresolved: true",
            "ctor_default: true",
            "resolution: Modelled",
            "resolution: Unknown",
            "tier: Wide",
            "tier: Weak",
            "callback_rule: true",
            "returns_result: true",
        ] {
            assert!(calls.contains(kind), "no call with {kind}");
        }
        for threads in [2, 3, 4, 8] {
            assert!(
                analysed(&modules, threads) == reference,
                "{threads} threads"
            );
        }
        for seed in [1, 7, 2024] {
            let shuffled = with_shuffled_chunks(seed, || analysed(&modules, 4));
            assert!(shuffled == reference, "chunk order {seed}");
        }
    }

    /// A comparable summary of a path's models: atom ids and flags.
    fn models_summary(m: &PathModels<'_>) -> (Vec<String>, Vec<String>, [bool; 4]) {
        (
            m.propagators.iter().map(|a| a.id.clone()).collect(),
            m.sanitizers.iter().map(|a| a.id.clone()).collect(),
            [
                m.callback_rule,
                m.flow_rule,
                m.sink_model,
                m.decorator_model,
            ],
        )
    }

    #[test]
    fn spec_lookups_answer_every_call_as_a_fresh_lookup_does() {
        let modules: Vec<Module> = (0..4).map(|i| busy_module(i, 2)).collect();
        let specs = specs(&[PY, JS]);
        let checked = analyze_with(&modules, &specs, &FlowOptions::default(), |view| {
            let (env, t, facts) = (view.env, view.t, view.facts);
            let prog = env.prog;
            let none = Facts::default();
            let mut checked = (0usize, 0usize);
            for threads in [1, 3] {
                let lookups = SpecLookups::build(env, t, facts, &none, &Split::new(threads));
                for gc in 0..prog.n_calls() {
                    let call = prog.call(gc);
                    let g = prog.call_fn[gc as usize];
                    let Some(fam) = prog.family_of_fn(g) else {
                        continue;
                    };
                    let paths_of = |v: u32| {
                        prog.node(g, v)
                            .and_then(|n| facts.get(n as usize))
                            .map(|f| f.paths.to_vec())
                            .unwrap_or_default()
                    };
                    for p in paths_of(call.callee) {
                        let fresh = PathModels::of(env.specs, fam, t.paths.get(p));
                        let answered = lookups.models(fam, p).map(models_summary);
                        assert_eq!(answered, Some(models_summary(&fresh)), "{}", t.paths.get(p));
                        checked.0 += 1;
                    }
                    for p in paths_of(call.result) {
                        let fresh = !env.specs.sources(fam, t.paths.get(p)).is_empty();
                        assert_eq!(lookups.source(fam, p), Some(fresh), "{}", t.paths.get(p));
                        checked.1 += usize::from(fresh);
                    }
                }
                // A path no call looked up has no answer.
                assert!(lookups.models(LangFamily::Python, PathId::MAX).is_none());
            }
            checked
        })
        .1;
        assert!(checked.0 > 0 && checked.1 > 0, "{checked:?}");
    }

    #[test]
    fn a_small_program_resolves_the_same_on_many_threads() {
        let mut modules: Vec<Module> = (0..4).map(|i| busy_module(i, 3)).collect();
        modules.push(hub_module(4, 12, 2));
        let reference = analysed(&modules, 1);
        let many = with_shuffled_chunks(5, || analysed(&modules, 8));
        assert!(many == reference);
    }

    #[test]
    fn the_related_memo_keeps_one_answer_per_class_however_many_modules_ask() {
        // Every module asks about every class, as calls matched by name on untyped receivers do
        // when many unrelated classes share a method name: the memo stays one slot per class.
        let n = 2_000usize;
        let mut imports: Vec<Vec<u32>> = vec![Vec::new(); n];
        // Module 1 imports module 0: the one pair of distinct modules that is related.
        imports[1].push(0);
        let reach = Reach::build(&imports);
        let origins: Vec<Vec<u32>> = (0..n as u32).map(|c| vec![c]).collect();
        let mut memo = RelatedMemo::default();
        let mut most = 0usize;
        for at in 0..n as u32 {
            for _ in 0..2 {
                for (class, os) in origins.iter().enumerate() {
                    let class = class as u32;
                    let expected = at == class || matches!((at, class), (0, 1) | (1, 0));
                    assert_eq!(
                        memo.related(&reach, os, n, at, class),
                        expected,
                        "module {at}, class {class}"
                    );
                }
            }
            most = most.max(memo.len());
        }
        assert!(most <= n, "{most} answers kept for {n} classes");
        // A class outside the scan's classes and a module too large to stamp are answered
        // without the memo.
        assert!(memo.related(&reach, &[5], n, 5, n as u32));
        assert!(memo.related(&reach, &[u32::MAX], n, u32::MAX, 0));
        assert!(!memo.related(&reach, &[0], n, u32::MAX, 0));
        assert!(memo.len() <= n);
    }

    /// Module `i` of a tree where every module defines one class with a `save(v)` method and
    /// calls `o.save(v)` on a parameter, and no module imports another.
    fn unrelated_saver(i: usize) -> Module {
        let mut m = ModuleBuilder::python(&format!("pkg/saver{i}.py"));
        let k = m.class(&format!("Saver{i}"), &[]);
        m.method(k, "save", &["v"]);
        let f = m.func(&format!("use{i}"), &["o", "v"]);
        let mut b = m.f(f);
        let (o, v) = (b.param(0), b.param(1));
        b.method(o, "save", &[v]);
        m.build()
    }

    #[test]
    fn unrelated_classes_sharing_a_method_name_match_only_in_their_own_module() {
        let n = 300usize;
        let modules: Vec<Module> = (0..n).map(unrelated_saver).collect();
        for threads in [1, 4] {
            let opts = FlowOptions {
                threads,
                ..FlowOptions::default()
            };
            let matched = analyze_with(&modules, &specs(&[PY]), &opts, |view| {
                let prog = view.env.prog;
                let mut matched = 0usize;
                for (gc, c) in view.calls.iter().enumerate() {
                    if prog.call(gc as u32).method.as_deref() != Some("save") {
                        continue;
                    }
                    let g = prog.call_fn[gc];
                    assert!(c.name_based, "call {gc}");
                    let own: Vec<u32> = c.targets.iter().map(|t| prog.fn_module(t.func)).collect();
                    assert_eq!(own, vec![prog.fn_module(g)], "call {gc}");
                    assert_eq!(c.tier, EdgeTier::Wide);
                    matched += 1;
                }
                matched
            })
            .1;
            assert_eq!(matched, n, "{threads} threads");
        }
    }

    #[test]
    fn name_matches_keep_their_targets_and_tier_however_far_they_count() {
        // The first `2 * k_max + 2` matched methods become targets, and past `k_max` the tier
        // is weak, whether the match counted every method or stopped at the targets it keeps.
        assert_eq!(max_name_targets(3), 8);
        assert_eq!(max_name_targets(0), 2);
        assert_eq!(max_name_targets(u32::MAX), 2 * u32::MAX as usize + 2);
        for count in [4, 8, 10] {
            assert_eq!(tier_for(count, 3, true), EdgeTier::Weak);
        }
        assert_eq!(tier_for(3, 3, true), EdgeTier::Wide);
        assert_eq!(tier_for(1, 3, true), EdgeTier::Wide);
        assert_eq!(tier_for(1, 3, false), EdgeTier::Strict);
    }

    #[test]
    fn argument_shapes_decide_which_methods_fit() {
        use hunterkai_core::Span;
        use hunterkai_ir::{Arg, Param};
        let arg = |keyword: Option<&str>, spread: Option<SpreadKind>| Arg {
            value: 0,
            keyword: keyword.map(Into::into),
            spread,
        };
        let param = |name: &str, kind: ParamKind, default: bool| Param {
            name: name.into(),
            index: 0,
            kind,
            value: 0,
            default: default.then_some(0),
            annotation: None,
            span: Span::default(),
        };
        let func = |params: Vec<Param>| Function {
            params,
            ..Function::default()
        };
        let call = |args: Vec<Arg>| Call {
            callee: 0,
            receiver: None,
            method: Some("m".into()),
            args,
            result: 0,
            kind: CallKind::Plain,
            text: Default::default(),
            span: Span::default(),
        };
        let py = Some(LangFamily::Python);
        let js = Some(LangFamily::Js);
        let two = func(vec![
            param("self", ParamKind::Receiver, false),
            param("a", ParamKind::Positional, false),
            param("b", ParamKind::Positional, true),
        ]);
        let one_arg = call(vec![arg(None, None)]);
        let three_args = call(vec![arg(None, None), arg(None, None), arg(None, None)]);
        let keyword_b = call(vec![arg(None, None), arg(Some("b"), None)]);
        let keyword_c = call(vec![arg(None, None), arg(Some("c"), None)]);
        let spread = call(vec![arg(None, Some(SpreadKind::Positional))]);
        let fits = |fam, c: &Call, f: &Function| arity_fits(fam, &ArgShape::of(c), f);
        assert!(fits(py, &one_arg, &two));
        assert!(!fits(py, &three_args, &two));
        assert!(fits(py, &keyword_b, &two));
        assert!(!fits(py, &keyword_c, &two));
        assert!(fits(py, &spread, &two));
        // A required parameter left out fits only in JavaScript.
        let required = func(vec![
            param("a", ParamKind::Positional, false),
            param("b", ParamKind::Positional, false),
        ]);
        assert!(!fits(py, &one_arg, &required));
        assert!(fits(js, &one_arg, &required));
        assert!(!fits(js, &three_args, &required));
        let rest = func(vec![param("a", ParamKind::VarArgs, false)]);
        assert!(fits(js, &three_args, &rest));
        let shape = ArgShape::of(&keyword_b);
        assert_eq!(shape.positional, 1);
        assert_eq!(shape.keywords.as_slice(), &["b"][..]);
    }
}
