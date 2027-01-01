//! The value-flow graph taint propagates over.
//!
//! Nodes are the values of every function followed by the slots (fields, module-level names,
//! captured variables). Every edge has a kind, the edge tier of the call it belongs to, and a
//! `keep` mask: the classes allowed through (a sanitizer clears its classes).
//!
//! Context sensitivity uses two states per node (see `propagate`): **up** facts may return to
//! any caller, **down** facts entered a callee through an argument and may not return through a
//! return edge (the call site's summary edge carries them back instead). Heap slots are
//! context-free, so taint stored there is always **up**. A captured variable keeps the state
//! of the call that created its closure (see `closures`): a closure that may run after that
//! call returned or outside it (one its creator does not keep to itself) reads it
//! context-free, as heap, and so does every closure reading a variable that a closure writes.
//!
//! An edge's [`Gate`] narrows what its kind allows: the argument and return edges of a call
//! of a function passed as a parameter carry only context-free taint, which arrives bound to
//! the call (see `closures`).

use std::collections::BTreeMap;

use hunterkai_core::record::StepKind;
use hunterkai_core::{ClassMask, EdgeTier};
use hunterkai_ir::{
    Call, CallKind, ContainerKind, EntryKey, FunctionKind, ParamKind, StoreTarget, ValueId,
    ValueKind,
};
use hunterkai_specs::{ArgRef, PropagatorAtom};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::bind::{Static, TargetKind};
use crate::calls::{CallInfo, Resolution};
use crate::checked_types::{CheckedFields, FieldRead};
use crate::edge_list::EdgeList;
use crate::facts::{ELEMENT, Ent, Facts, NodeFacts, SlotKey, entries_read_by};
use crate::library_fields::LibraryFields;
use crate::resolve::{Env, Tables};
use crate::rules::args_for_ref;

/// Where a summary edge leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SumTo {
    /// The call result.
    Ret,
    /// The caller's value bound to this callee port (a side effect on an argument's contents).
    Port(u16),
}

/// What an edge means.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum EdgeKind {
    /// Within one function: operands, container entries, field reads of a base.
    Local(StepKind),
    /// A value stored into a slot.
    Store,
    /// A value stored into a field of a base object, which then carries it as a whole.
    StoreToBase,
    /// A slot read.
    Load,
    /// A captured variable read by a closure.
    Capture,
    /// An argument (or receiver) into a callee parameter (or `this`).
    Arg { call: u32 },
    /// A callee return value into the call result.
    Ret { call: u32 },
    /// An unresolved call: receiver and arguments into the result (default rule), or, for an
    /// object a library constructor builds, into a constant-name field read of it (see
    /// `returns`).
    Unknown { call: u32 },
    /// A propagator atom (index into [`Graph::prop_atoms`]).
    Propagator { call: u32, atom: u32 },
    /// A sanitizer call: inputs into the result, with the sanitizer's classes cleared.
    Sanitized { call: u32 },
    /// A constructor of a class without a body: an argument into the new object as a whole
    /// (a keyword argument naming a declared field goes into that field instead, as a
    /// [`EdgeKind::Store`]).
    CtorDefault { call: u32 },
    /// A function summary applied at a call site.
    Summary {
        call: u32,
        target: u32,
        from: u16,
        to: SumTo,
    },
    /// A function passed to an unresolved call: receiver and other arguments into its
    /// parameters (default rule), never into the receiver of a bound method.
    CallbackArg { call: u32 },
    /// That function's return value into the unresolved call's result.
    CallbackRet { call: u32 },
    /// A constant-key read of a parameter whose arguments keep their entries (see
    /// `arguments`), of a call result whose functions return literals, or of an object a
    /// library constructor builds (see `returns`): the read gets its taint from the matching
    /// entries of the arguments or returned literals, or from the constructor arguments that
    /// fill that field, instead. This edge keeps the whole-value-to-read step for function
    /// summaries only; the main propagation, witnesses and chops do not follow it.
    KeyedRead,
}

impl EdgeKind {
    /// Edges only function summaries follow.
    pub fn summary_only(self) -> bool {
        matches!(self, EdgeKind::KeyedRead)
    }
}

/// How an edge moves between the up and down states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Trans {
    /// Up to up, down to down.
    Same,
    /// Either state to down (entering a callee).
    ToDown,
    /// Up to up only (returning to a caller).
    UpOnly,
    /// Either state to up (context-free storage).
    ToUp,
    /// Up to down only: context-free taint that arrives bound to one call (the arguments and
    /// returns of a call of a function passed as a parameter, see `closures`).
    UpToDown,
}

/// What an edge's own state rule is, beyond its kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Gate {
    /// The edge kind decides.
    #[default]
    Kind,
    /// Only up taint passes, and it arrives down ([`Trans::UpToDown`]).
    UpToDown,
    /// Either state arrives up ([`Trans::ToUp`]): a captured variable read by a closure that
    /// may run after the call that created it returned.
    ToUp,
}

/// One edge, as it is added and read ([`EdgeList`] holds it packed).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Edge {
    pub src: u32,
    pub dst: u32,
    pub keep: u64,
    pub tier: EdgeTier,
    pub kind: EdgeKind,
    pub gate: Gate,
}

/// Compressed adjacency: `start[n]..start[n+1]` indexes `items`.
#[derive(Default)]
pub(crate) struct Csr {
    pub start: Vec<u32>,
    pub items: Vec<u32>,
}

impl Csr {
    /// The places of the edges by one of their ends: `ends` gives that node of each edge, in the
    /// order of the edges, and every list keeps that order.
    fn build(n: usize, edges: usize, ends: impl Iterator<Item = u32> + Clone) -> Csr {
        // The count of node `k` is kept two places on, so that while the lists are filled
        // `start[k + 1]` is where the next edge of `k` goes, and in the end where `k + 1` starts.
        let mut start = vec![0u32; n + 2];
        for k in ends.clone() {
            if (k as usize) < n {
                start[k as usize + 2] += 1;
            }
        }
        for i in 0..n {
            start[i + 2] += start[i + 1];
        }
        let mut items = vec![0u32; edges];
        for (i, k) in ends.enumerate() {
            if (k as usize) < n {
                let next = &mut start[k as usize + 1];
                items[*next as usize] = i as u32;
                *next += 1;
            }
        }
        start.pop();
        Csr { start, items }
    }

    pub fn of(&self, n: u32) -> &[u32] {
        let n = n as usize;
        match (self.start.get(n), self.start.get(n + 1)) {
            (Some(&a), Some(&b)) => &self.items[a as usize..b as usize],
            _ => &[],
        }
    }
}

pub(crate) struct Graph<'s> {
    pub n_nodes: u32,
    pub edges: EdgeList,
    pub fwd: Csr,
    pub bwd: Csr,
    /// Per node: the function it belongs to (`u32::MAX` for heap slots).
    pub home: Homes<'s>,
    /// Per slot: true for heap slots (context-free). Values never are.
    pub heap: Vec<bool>,
    pub prop_atoms: Vec<&'s PropagatorAtom>,
    /// Objects and classes that are given fields after they are made in ways a read of a field
    /// does not show.
    pub rewritten: crate::call_results::Rewritten,
    /// Closures and the functions passed as parameters: where each runs (see `closures`).
    pub closures: crate::closures::ClosureIndex,
    /// Keyed reads of call results that take their taint from the returned entries (see
    /// `returns`).
    pub returns: crate::returns::ReturnIndex,
    /// Values an element store (`x[k] = v` with a key that is not a constant, or a slice
    /// assignment) writes into, and the literals they may be: a constant-key read of such a
    /// literal may see what the store wrote, which its entries do not show.
    pub element_stores: FxHashSet<u32>,
    /// The keys of those stores, by the value they write into (see `mapping_names`).
    pub element_keys: FxHashMap<u32, SmallVec<[u32; 1]>>,
    /// Field reads that take nothing from the object they are made on: its library checked the
    /// field (see `checked_types`).
    pub checked_reads: FxHashSet<u32>,
    /// Field reads that give a text of the object they are made on: its library checked that the
    /// field holds one (see `checked_types`).
    pub text_reads: FxHashSet<u32>,
    /// The texts that no query gets as an object, as far as the scan shows (see `texts`).
    pub texts: crate::texts::Settled,
    /// The reads of fields that libraries fill in themselves.
    pub library: LibraryFields<'s>,
    /// The calls that read their receiver by a constant key (`d.get("k")`, see
    /// [`key_calls`]), sorted by call.
    pub key_calls: Vec<KeyCall>,
}

/// The function each node of the graph belongs to. The values come first, and the program says
/// that of them already ([`crate::program::Program::value_fn`]); the slots follow.
#[derive(Debug)]
pub(crate) struct Homes<'s> {
    values: &'s [u32],
    pub slots: Vec<u32>,
}

impl Homes<'_> {
    #[inline]
    pub fn get(&self, node: usize) -> Option<&u32> {
        match self.values.get(node) {
            None => self.slots.get(node - self.values.len()),
            home => home,
        }
    }
}

/// A call that reads its receiver by a constant key (`d.get("k")`, see [`key_calls`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyCall {
    /// The call (global id).
    pub call: u32,
    /// The key.
    pub key: String,
    /// The receiver's field slot of that key (`facts::SlotKey::Local`), when the receiver is a
    /// call result or a parameter: the call reads that slot through its propagator too, so a
    /// refinement that reads the literals the receiver holds apart (`returns`, `arguments`)
    /// feeds the matching entries into it, and they reach the result with the propagator's
    /// step and mask.
    pub slot: Option<u32>,
}

/// Every class bit (taint of any class may pass).
pub(crate) const ALL: u64 = u64::MAX;

impl Edge {
    pub fn trans(&self, dst_heap: bool) -> Trans {
        match self.gate {
            Gate::UpToDown => return Trans::UpToDown,
            Gate::ToUp => return Trans::ToUp,
            Gate::Kind => {}
        }
        match self.kind {
            EdgeKind::Arg { .. } | EdgeKind::CallbackArg { .. } => Trans::ToDown,
            EdgeKind::Ret { .. } | EdgeKind::CallbackRet { .. } => Trans::UpOnly,
            // A closure runs in the call that created it (see `closures`).
            EdgeKind::Capture => Trans::Same,
            _ if dst_heap => Trans::ToUp,
            _ => Trans::Same,
        }
    }
}

impl<'s> Graph<'s> {
    pub fn finish(&mut self) {
        let n = self.n_nodes as usize;
        // The indexes before are of no use any more: free them before the next ones are built.
        self.fwd = Csr::default();
        self.bwd = Csr::default();
        // Deterministic order: edges sorted by (src, dst, kind order of insertion).
        self.fwd = Csr::build(n, self.edges.len(), self.edges.sources());
        self.bwd = Csr::build(n, self.edges.len(), self.edges.targets());
    }

    /// Whether something else than a store under its name may write field `name` of the objects of
    /// the scan that value `n` may be: a call that copies fields into them, or a store under a key
    /// that is not constant.
    pub fn may_be_filled(
        &self,
        prog: &crate::program::Program<'_>,
        st: &Static,
        facts: &NodeFacts,
        n: u32,
        name: Option<u32>,
    ) -> bool {
        let of_literal = |e: &Ent| matches!(e, Ent::Obj(o) if self.element_stores.contains(o));
        self.element_stores.contains(&n)
            || facts_of(facts, n).ents.iter().any(of_literal)
            || self.rewritten.may_fill(prog, st, facts, n, name)
    }

    pub fn out_edges(&self, n: u32) -> impl Iterator<Item = Edge> {
        self.fwd
            .of(n)
            .iter()
            .filter_map(move |&i| self.edges.get(i as usize))
    }

    pub fn in_edges(&self, n: u32) -> impl Iterator<Item = (u32, Edge)> {
        self.bwd
            .of(n)
            .iter()
            .filter_map(move |&i| Some((i, self.edges.get(i as usize)?)))
    }

    /// How many edges lead into `n`.
    pub fn in_degree(&self, n: u32) -> usize {
        self.bwd.of(n).len()
    }

    /// How many edges lead out of `n`.
    pub fn out_degree(&self, n: u32) -> usize {
        self.fwd.of(n).len()
    }

    pub fn is_heap(&self, n: u32) -> bool {
        (n as usize)
            .checked_sub(self.home.values.len())
            .and_then(|slot| self.heap.get(slot))
            .copied()
            .unwrap_or(false)
    }

    /// How call `gc` reads its receiver by a constant key, if it does (see [`key_calls`]).
    pub fn key_call(&self, gc: u32) -> Option<&KeyCall> {
        self.key_calls
            .binary_search_by_key(&gc, |k| k.call)
            .ok()
            .and_then(|i| self.key_calls.get(i))
    }
}

/// The calls that read their receiver by a constant key (`d.get("k")`, sorted by call): calls
/// the spec models (not calls of functions of the scan) where every propagator atom that takes
/// the receiver into the result names its key argument (`key`), and that argument is the same
/// string constant for each. The receiver must not also be an argument, and no argument may be
/// a spread, which would hide where the key is. Creates the receiver's field slot of the key
/// for a receiver that is a call result (or an awaited one) or a parameter.
pub(crate) fn key_calls(env: &Env<'_, '_>, t: &mut Tables, calls: &[CallInfo<'_>]) -> Vec<KeyCall> {
    let prog = env.prog;
    let mut out: Vec<KeyCall> = Vec::new();
    for (gc, key) in call_keys(env, calls) {
        let call = prog.call(gc);
        let g = prog.call_fn[gc as usize];
        let Some(r) = call.receiver else {
            continue;
        };
        let f = prog.func(g);
        let refined = match f.value(r).map(|v| &v.kind) {
            Some(ValueKind::Call { .. }) => true,
            Some(ValueKind::Await { value }) => {
                matches!(
                    f.value(*value).map(|v| &v.kind),
                    Some(ValueKind::Call { .. })
                )
            }
            Some(ValueKind::Param { param }) => f
                .params
                .get(*param as usize)
                .is_some_and(|p| matches!(p.kind, ParamKind::Positional | ParamKind::KeywordOnly)),
            _ => false,
        };
        let slot = match (refined, prog.node(g, r)) {
            (true, Some(base)) => {
                let name = t.names.intern(&key);
                let s = t.slots.get_or_create(SlotKey::Local { base, name });
                Some(t.slot_node(s))
            }
            _ => None,
        };
        out.push(KeyCall {
            call: gc,
            key,
            slot,
        });
    }
    out
}

/// The calls that read their receiver by a constant key, with the key (see [`key_calls`]).
fn call_keys(env: &Env<'_, '_>, calls: &[CallInfo<'_>]) -> Vec<(u32, String)> {
    let prog = env.prog;
    let mut out: Vec<(u32, String)> = Vec::new();
    for gc in 0..prog.n_calls() {
        let Some(info) = calls.get(gc as usize) else {
            continue;
        };
        let internal = !info.targets.is_empty() && !info.name_based;
        if internal
            || info.ctor_default
            || info.resolution == Resolution::Intrinsic
            || info.propagators.iter().all(|a| a.key.is_none())
        {
            continue;
        }
        let call = prog.call(gc);
        let g = prog.call_fn[gc as usize];
        let Some(recv) = call.receiver.and_then(|r| prog.node(g, r)) else {
            continue;
        };
        if call
            .args
            .iter()
            .any(|a| a.spread.is_some() || prog.node(g, a.value) == Some(recv))
        {
            continue;
        }
        let mut key: Option<String> = None;
        let mut whole = false;
        for atom in &info.propagators {
            let reads_receiver = atom.from.iter().any(ArgRef::is_receiver)
                && atom.to.as_ref().is_none_or(ArgRef::is_result);
            if !reads_receiver {
                continue;
            }
            let k = atom.key.and_then(|k| {
                crate::rules::positional_arg(call, k.arg)
                    .and_then(|v| prog.node(g, v))
                    .and_then(|n| crate::rules::const_str_of(env, n))
            });
            match (k, &key) {
                (Some(k), Some(prev)) if k != *prev => whole = true,
                (Some(k), _) => key = Some(k),
                (None, _) => whole = true,
            }
        }
        if let (Some(k), false) = (key, whole) {
            out.push((gc, k));
        }
    }
    out
}

/// The values a constant-key read of literal `lit` (a dict or object literal) gets for `key`:
/// the entries that may hold it, and the field slots of that key of the literal.
fn literal_key_sources(
    env: &Env<'_, '_>,
    t: &Tables,
    facts: &NodeFacts,
    lit: u32,
    key: &str,
) -> SmallVec<[u32; 4]> {
    let prog = env.prog;
    let mut out: SmallVec<[u32; 4]> = SmallVec::new();
    let (Some(ValueKind::Container { container, entries }), Some(&g)) = (
        prog.value(lit).map(|v| &v.kind),
        prog.value_fn.get(lit as usize),
    ) else {
        return out;
    };
    for i in entries_read_by(*container, entries, key) {
        out.extend(entries.get(i).and_then(|e| prog.node(g, e.value)));
    }
    out.extend(list_slots(t, facts, lit, key));
    out
}

struct Builder<'b, 's> {
    edges: EdgeList,
    prop_atoms: Vec<&'s PropagatorAtom>,
    rewritten: crate::call_results::Rewritten,
    held: crate::call_results::HeldFunctions<'s>,
    /// The paths of files that hold what an object was sent with, each with the object (see
    /// [`LibraryFields::contents`]).
    stored: FxHashMap<u32, u32>,
    _p: std::marker::PhantomData<&'b ()>,
}

impl<'s> Builder<'_, 's> {
    fn add(&mut self, src: u32, dst: u32, keep: u64, tier: EdgeTier, kind: EdgeKind) {
        if src == dst {
            return;
        }
        self.edges.push(Edge {
            src,
            dst,
            keep,
            tier,
            kind,
            gate: Gate::Kind,
        });
    }

    fn local(&mut self, src: u32, dst: u32, step: StepKind) {
        self.add(src, dst, ALL, EdgeTier::Strict, EdgeKind::Local(step));
    }
}

fn facts_of(facts: &NodeFacts, n: u32) -> &Facts {
    static EMPTY: std::sync::OnceLock<Facts> = std::sync::OnceLock::new();
    facts
        .get(n as usize)
        .unwrap_or_else(|| EMPTY.get_or_init(Facts::default))
}

/// Slots a field read or store of `base.name` touches through the base's entities.
pub(crate) fn ent_slots(
    env: &Env<'_, '_>,
    t: &mut Tables,
    st: &Static,
    facts: &NodeFacts,
    base: u32,
    name: &str,
    store: bool,
) -> SmallVec<[u32; 4]> {
    let mut out: SmallVec<[u32; 4]> = SmallVec::new();
    let Some(nid) = t.names.lookup(name) else {
        return out;
    };
    let ents = facts_of(facts, base).ents.clone();
    for e in ents {
        let key = match e {
            Ent::Instance { class, .. } | Ent::Class(class) => Some(SlotKey::Class {
                comp: st.h.comp[class as usize],
                name: nid,
            }),
            Ent::Obj(o) => Some(SlotKey::Obj { node: o, name: nid }),
            Ent::Module(mm) => {
                if !store {
                    let r = t.resolve_member(env, mm, name, 0);
                    for n in r.nodes {
                        if !out.contains(&n) {
                            out.push(n);
                        }
                    }
                }
                // Stores write the module's name slot; reads see it too.
                Some(SlotKey::Global {
                    module: mm,
                    name: nid,
                })
            }
            Ent::Func(_) => None,
        };
        if let Some(k) = key
            && let Some(s) = t.slots.get(&k)
        {
            let sn = t.slot_node(s);
            if !out.contains(&sn) {
                out.push(sn);
            }
        }
    }
    out
}

/// The element slots of a base: its own (`x[k] = v` through this value) and those of the
/// objects it may be (through any reference).
fn element_slots(t: &Tables, st: &Static, facts: &NodeFacts, base: u32) -> SmallVec<[u32; 4]> {
    let mut out: SmallVec<[u32; 4]> = SmallVec::new();
    let Some(nid) = t.names.lookup(ELEMENT) else {
        return out;
    };
    let mut keys: SmallVec<[SlotKey; 2]> = SmallVec::new();
    keys.push(SlotKey::Local { base, name: nid });
    for e in &facts_of(facts, base).ents {
        match *e {
            Ent::Obj(o) => keys.push(SlotKey::Obj { node: o, name: nid }),
            Ent::Instance { class, .. } | Ent::Class(class) => keys.push(SlotKey::Class {
                comp: st.h.comp[class as usize],
                name: nid,
            }),
            _ => {}
        }
    }
    for k in keys {
        if let Some(s) = t.slots.get(&k) {
            let sn = t.slot_node(s);
            if !out.contains(&sn) {
                out.push(sn);
            }
        }
    }
    out
}

/// The value nodes a propagator reference names at one call.
fn prop_nodes(env: &Env<'_, '_>, gc: u32, r: &ArgRef, result: Option<u32>) -> Vec<u32> {
    let prog = env.prog;
    let call = prog.call(gc);
    let g = prog.call_fn[gc as usize];
    if r.is_result() {
        return result.into_iter().collect();
    }
    args_for_ref(call, r)
        .into_iter()
        .filter_map(|v| prog.node(g, v))
        .collect()
}

/// The spread arguments of a call of which one of its rows finds none of the arguments it takes to
/// the result: a spread holds them (`verify(...args)`).
fn spread_for_rows<'c>(
    call: &'c Call,
    rows: &[&PropagatorAtom],
) -> impl Iterator<Item = ValueId> + 'c {
    let finds = |a: &PropagatorAtom| {
        let mut from = a.from.iter();
        a.from.is_empty() || from.any(|r| !args_for_ref(call, r).is_empty())
    };
    let hidden = rows
        .iter()
        .any(|a| a.to.as_ref().is_none_or(ArgRef::is_result) && !finds(a));
    let spread = call
        .args
        .iter()
        .filter(move |a| hidden && a.spread.is_some());
    spread.map(|a| a.value)
}

/// Build every edge except summary edges.
pub(crate) fn build<'s>(
    env: &Env<'s, '_>,
    t: &mut Tables,
    st: &Static,
    facts: &NodeFacts,
    calls: &[CallInfo<'s>],
) -> Graph<'s> {
    let prog = env.prog;
    let mut b = Builder {
        edges: EdgeList::default(),
        prop_atoms: Vec::new(),
        rewritten: crate::call_results::Rewritten::default(),
        held: crate::call_results::HeldFunctions::default(),
        stored: FxHashMap::default(),
        _p: std::marker::PhantomData,
    };
    // The slots of the positions library calls insert at (`insertions`), and those of the keys
    // calls read their receivers by (`d.get("k")`), before the reads and stores below link to
    // slots.
    insertion_slots(env, t, facts, calls);
    let key_calls = key_calls(env, t, calls);
    let library = LibraryFields::find(env, t, facts, calls);
    b.stored = library.contents(env, calls);
    for (key, _) in library.given() {
        t.slots.get_or_create(*key);
    }
    let mut element_stores: FxHashSet<u32> = FxHashSet::default();
    let mut element_keys: FxHashMap<u32, SmallVec<[u32; 1]>> = FxHashMap::default();
    let mut models = CheckedFields::new(env, t, st, facts);
    let mut checked_reads: FxHashSet<u32> = FxHashSet::default();
    let mut text_reads: FxHashSet<u32> = FxHashSet::default();
    for g in 0..prog.fns.len() as u32 {
        let f = prog.func(g);
        let node = |v: u32| prog.node(g, v);
        for (vi, v) in f.values.iter().enumerate() {
            let Some(n) = node(vi as u32) else { continue };
            match &v.kind {
                ValueKind::Param { param } => {
                    if let Some(dn) = f
                        .params
                        .get(*param as usize)
                        .and_then(|p| prog.param_default_node(g, p))
                    {
                        b.local(dn, n, StepKind::Assign);
                    }
                }
                ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                    for &i in inputs {
                        if let Some(x) = node(i) {
                            b.local(x, n, StepKind::Assign);
                        }
                    }
                }
                ValueKind::Concat { parts } => {
                    for p in parts {
                        if let hunterkai_ir::StrPart::Val { value } = p
                            && let Some(x) = node(*value)
                        {
                            b.local(x, n, StepKind::Concat);
                        }
                    }
                }
                ValueKind::Field { base, name } => {
                    let Some(bn) = node(*base) else { continue };
                    match prog.value(bn).map(|v| &v.kind) {
                        Some(ValueKind::Container { container, entries }) => {
                            for i in entries_read_by(*container, entries, name) {
                                if let Some(x) = entries.get(i).and_then(|e| node(e.value)) {
                                    b.local(x, n, StepKind::Field);
                                }
                            }
                            // A positional read of a list also sees elements stored into it by
                            // index (`xs[i] = v`).
                            let list = matches!(
                                container,
                                ContainerKind::List
                                    | ContainerKind::Tuple
                                    | ContainerKind::Set
                                    | ContainerKind::Array
                            );
                            if list && name.parse::<i64>().is_ok() {
                                for sn in element_slots(t, st, facts, bn) {
                                    b.add(sn, n, ALL, EdgeTier::Strict, EdgeKind::Load);
                                }
                            }
                        }
                        // Nor does one the library fills in itself (`library_fields`).
                        _ if library.is_own(n) => {
                            checked_reads.insert(n);
                        }
                        // A field the object's library checked holds nothing of what the
                        // object was built from (`checked_types`).
                        _ => match models.read(env, t, st, facts, n, bn, name) {
                            FieldRead::Checked => {
                                checked_reads.insert(n);
                            }
                            FieldRead::Text => {
                                text_reads.insert(n);
                                b.local(bn, n, StepKind::Field);
                            }
                            FieldRead::Unchecked => b.local(bn, n, StepKind::Field),
                        },
                    }
                    if let Some(nid) = t.names.lookup(name)
                        && let Some(s) = t.slots.get(&SlotKey::Local {
                            base: bn,
                            name: nid,
                        })
                    {
                        b.add(t.slot_node(s), n, ALL, EdgeTier::Strict, EdgeKind::Load);
                    }
                    for sn in ent_slots(env, t, st, facts, bn, name, false) {
                        b.add(sn, n, ALL, EdgeTier::Strict, EdgeKind::Load);
                    }
                    // The stores another store replaces after this read.
                    for &x in st.overwrites.seen_by(n) {
                        b.local(x, n, StepKind::Field);
                    }
                }
                ValueKind::Index { base, .. } => {
                    let Some(bn) = node(*base) else { continue };
                    b.local(bn, n, StepKind::Field);
                    if let Some(nid) = t.names.lookup(ELEMENT)
                        && let Some(s) = t.slots.get(&SlotKey::Local {
                            base: bn,
                            name: nid,
                        })
                    {
                        b.add(t.slot_node(s), n, ALL, EdgeTier::Strict, EdgeKind::Load);
                    }
                    // Elements stored through other references to the same object.
                    for sn in ent_slots(env, t, st, facts, bn, ELEMENT, false) {
                        b.add(sn, n, ALL, EdgeTier::Strict, EdgeKind::Load);
                    }
                }
                ValueKind::Container { entries, .. } => {
                    for e in entries {
                        if let Some(x) = node(e.value) {
                            b.local(x, n, StepKind::Assign);
                        }
                        // A computed key is data the object holds too: chosen from outside, it
                        // names a property, a column or a query operator.
                        if let Some(EntryKey::Computed { value }) = &e.key
                            && let Some(k) = node(*value)
                        {
                            b.local(k, n, StepKind::Assign);
                        }
                    }
                }
                ValueKind::Op { op, operands } => {
                    let family = prog.family_of_fn(g);
                    let keep = crate::operators::kept_classes(f, vi as u32, *op, family);
                    let step = EdgeKind::Local(StepKind::Propagate);
                    for &o in operands {
                        if let Some(x) = node(o) {
                            b.add(x, n, keep, EdgeTier::Strict, step);
                        }
                    }
                }
                ValueKind::Await { value } | ValueKind::Spread { value } => {
                    if let Some(x) = node(*value) {
                        b.local(x, n, StepKind::Assign);
                    }
                }
                ValueKind::Iter { iterable } => {
                    if let Some(x) = node(*iterable) {
                        b.local(x, n, StepKind::Field);
                    }
                }
                // A checked value holds its input's data, but for the classes its check rules
                // out (`checks`).
                ValueKind::Checked { value, check } => {
                    if let Some(x) = node(*value) {
                        let keep = crate::checks::kept_classes(
                            env, t, st, facts, calls, g, *value, *check,
                        );
                        b.add(
                            x,
                            n,
                            keep,
                            EdgeTier::Strict,
                            EdgeKind::Local(StepKind::Assign),
                        );
                    }
                }
                ValueKind::Unpack { base, index } => {
                    let Some(bn) = node(*base) else { continue };
                    let entry = match prog.value(bn).map(|v| &v.kind) {
                        Some(ValueKind::Container { entries, .. })
                            if entries.iter().all(|e| e.key.is_none()) =>
                        {
                            entries.get(*index as usize).and_then(|e| node(e.value))
                        }
                        _ => None,
                    };
                    match entry {
                        Some(x) => b.local(x, n, StepKind::Assign),
                        None => b.local(bn, n, StepKind::Field),
                    }
                }
                ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
                    if let Some(r) = st.res.get(&n) {
                        let is_capture = matches!(v.kind, ValueKind::Capture { .. });
                        for &src in &r.nodes {
                            let kind = if is_capture {
                                EdgeKind::Capture
                            } else {
                                EdgeKind::Load
                            };
                            b.add(src, n, ALL, EdgeTier::Strict, kind);
                        }
                    }
                }
                _ => {}
            }
        }
        // Stores.
        for (si, s) in f.stores.iter().enumerate() {
            if st
                .overwrites
                .is_replaced(prog.fns[g as usize].sbase + si as u32)
            {
                continue;
            }
            let Some(vn) = node(s.value) else { continue };
            match &s.target {
                StoreTarget::Field { base, name } => {
                    let Some(bn) = node(*base) else { continue };
                    store_into(env, t, st, facts, &mut b, vn, bn, name);
                    b.rewritten.store(prog, st, facts, bn);
                }
                StoreTarget::Index { base, key } => {
                    let Some(bn) = node(*base) else { continue };
                    b.rewritten.store_element(prog, st, facts, bn);
                    element_stores.insert(bn);
                    element_stores.extend(facts_of(facts, bn).ents.iter().filter_map(
                        |e| match e {
                            Ent::Obj(o) => Some(*o),
                            _ => None,
                        },
                    ));
                    if let Some(kn) = node(*key) {
                        element_keys.entry(bn).or_default().push(kn);
                        for e in &facts_of(facts, bn).ents {
                            if let Ent::Obj(o) = e
                                && *o != bn
                            {
                                element_keys.entry(*o).or_default().push(kn);
                            }
                        }
                    }
                    // A slice assignment puts a list literal's elements at their positions
                    // (`insertions`).
                    match crate::insertions::slice_store(env, g, s) {
                        Some(placed) => {
                            for (name, v) in placed {
                                store_into(env, t, st, facts, &mut b, v, bn, &name);
                            }
                        }
                        None => store_into(env, t, st, facts, &mut b, vn, bn, ELEMENT),
                    }
                }
                // Module-level names and captured variables: static slot sources (below).
                StoreTarget::Global { .. } | StoreTarget::Capture { .. } => {}
            }
        }
    }
    // Static slot sources: module-level bindings, exports, class field values, `global` and
    // `nonlocal` stores.
    for s in 0..t.slots.len() as u32 {
        let sn = t.slot_node(s);
        let srcs = t.slots.static_sources[s as usize].clone();
        for src in srcs {
            b.add(src, sn, ALL, EdgeTier::Strict, EdgeKind::Store);
        }
    }
    // What the code of the scan gives a library for its own fields.
    for (key, values) in library.given() {
        let Some(sn) = t.slots.get(key).map(|s| t.slot_node(s)) else {
            continue;
        };
        for &v in values {
            b.add(v, sn, ALL, EdgeTier::Strict, EdgeKind::Store);
        }
    }
    for read in library.own_reads() {
        for key in library.slots_of(read) {
            if let Some(sn) = t.slots.get(&key).map(|s| t.slot_node(s)) {
                b.add(sn, read, ALL, EdgeTier::Strict, EdgeKind::Load);
            }
        }
    }
    // Field and element reads by base node, each list sorted: a propagator that writes into a
    // literal object (`Object.assign(settings, extra)`) reaches what is read from it.
    let mut reads_of: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
    for (base, read) in st.local_reads.iter() {
        reads_of.entry(base).or_default().push(read);
    }
    // A call that reads a dict or object literal of its function by a constant key
    // (`settings.get("archive")`) is such a read too, when the literal holds only its entries
    // and fields: no element store writes into it and it is passed to no function of the scan,
    // whose side effects would land on it as a whole.
    let passed: FxHashSet<u32> = calls
        .iter()
        .flat_map(|info| info.targets.iter())
        .flat_map(|tg| tg.ports.iter().map(|&(a, _)| a))
        .collect();
    let mut literal_keys: FxHashMap<u32, &str> = FxHashMap::default();
    for kc in &key_calls {
        let call = prog.call(kc.call);
        let g = prog.call_fn[kc.call as usize];
        let (Some(recv), Some(result)) = (
            call.receiver.and_then(|r| prog.node(g, r)),
            prog.node(g, call.result),
        ) else {
            continue;
        };
        let literal = matches!(
            prog.value(recv).map(|v| &v.kind),
            Some(ValueKind::Container {
                container: ContainerKind::Dict | ContainerKind::Object,
                ..
            })
        );
        if literal && !element_stores.contains(&recv) && !passed.contains(&recv) {
            reads_of.entry(recv).or_default().push(result);
            literal_keys.insert(kc.call, kc.key.as_str());
        }
    }
    for rs in reads_of.values_mut() {
        rs.sort_unstable();
        rs.dedup();
    }
    let mut key_slots = key_calls
        .iter()
        .filter_map(|kc| kc.slot.map(|s| (kc.call, s)))
        .peekable();
    for gc in 0..prog.n_calls() {
        let keyed = Keyed {
            literal: literal_keys.get(&gc).copied(),
            slot: key_slots.next_if(|&(c, _)| c == gc).map(|(_, s)| s),
        };
        call_edges(env, t, st, facts, calls, &reads_of, keyed, &mut b, gc);
    }
    // A captured variable written by closures (`nonlocal x`, an assignment to an outer `let`)
    // holds what they wrote for the enclosing function's later reads too: the capture's outer
    // value is the value that function goes on reading.
    for (slot, outer) in capture_slot_readers(env, t) {
        b.add(slot, outer, ALL, EdgeTier::Strict, EdgeKind::Load);
    }
    let n_nodes = t.n_nodes();
    let mut home = vec![u32::MAX; t.slots.len()];
    let mut heap = vec![false; t.slots.len()];
    for s in 0..t.slots.len() as u32 {
        let sn = s as usize;
        let key = t.slots.keys[s as usize];
        heap[sn] = key.is_heap();
        match key {
            SlotKey::Local { base, .. } => {
                home[sn] = prog
                    .value_fn
                    .get(base as usize)
                    .copied()
                    .unwrap_or(u32::MAX);
            }
            // A captured variable lives in the function that declares it, unless a closure
            // writes it (`nonlocal x`, an outer `let` assigned in a closure): what a closure
            // wrote reaches the function's later reads and the other closures reading it, in
            // whatever call ran the writer, so the variable is kept context-free, as heap.
            SlotKey::Capture { func, .. } => {
                let written = t
                    .slots
                    .static_sources
                    .get(s as usize)
                    .is_some_and(|v| !v.is_empty());
                if written {
                    heap[sn] = true;
                } else {
                    home[sn] = func;
                }
            }
            _ => {}
        }
    }
    let mut graph = Graph {
        n_nodes,
        edges: b.edges,
        fwd: Csr::default(),
        bwd: Csr::default(),
        home: Homes {
            values: &prog.value_fn,
            slots: home,
        },
        heap,
        prop_atoms: b.prop_atoms,
        rewritten: b.rewritten,
        closures: crate::closures::ClosureIndex::default(),
        returns: crate::returns::ReturnIndex::default(),
        element_stores,
        element_keys,
        checked_reads,
        text_reads,
        texts: crate::texts::Settled::default(),
        library,
        key_calls,
    };
    graph.finish();
    graph.closures = crate::closures::ClosureIndex::build(env, st, facts, calls, &mut graph);
    graph.returns = crate::returns::ReturnIndex::refine(env, &mut graph, calls);
    graph
}

/// The values a propagator with `at` inserts into each list it writes, with where they go
/// (`insertions`): (list value node, slot name, inserted value node).
fn insertions_of(
    env: &Env<'_, '_>,
    gc: u32,
    atom: &PropagatorAtom,
    recv: Option<u32>,
) -> Vec<(u32, String, u32)> {
    let Some(placed) = crate::insertions::propagator_insert(env, gc, atom) else {
        return Vec::new();
    };
    let to = atom.to.clone().unwrap_or(ArgRef::Name("result".into()));
    let lists: Vec<u32> = if to.is_receiver() {
        recv.into_iter().collect()
    } else {
        prop_nodes(env, gc, &to, None)
    };
    let mut out: Vec<(u32, String, u32)> = Vec::new();
    for &l in &lists {
        for (name, v) in &placed {
            out.push((l, name.clone(), *v));
        }
    }
    out
}

/// The slots field `name` of list value `list` is read from: its own and those of the
/// literals it may be.
fn list_slot_keys(
    t: &mut Tables,
    facts: &NodeFacts,
    list: u32,
    name: &str,
) -> SmallVec<[SlotKey; 2]> {
    let nid = t.names.intern(name);
    let mut keys: SmallVec<[SlotKey; 2]> = SmallVec::new();
    keys.push(SlotKey::Local {
        base: list,
        name: nid,
    });
    for e in &facts_of(facts, list).ents {
        if let Ent::Obj(o) = *e {
            keys.push(SlotKey::Obj { node: o, name: nid });
        }
    }
    keys
}

/// The existing slots of [`list_slot_keys`].
fn list_slots(t: &Tables, facts: &NodeFacts, list: u32, name: &str) -> SmallVec<[u32; 2]> {
    let mut out: SmallVec<[u32; 2]> = SmallVec::new();
    let Some(nid) = t.names.lookup(name) else {
        return out;
    };
    let mut keys: SmallVec<[SlotKey; 2]> = SmallVec::new();
    keys.push(SlotKey::Local {
        base: list,
        name: nid,
    });
    for e in &facts_of(facts, list).ents {
        if let Ent::Obj(o) = *e {
            keys.push(SlotKey::Obj { node: o, name: nid });
        }
    }
    for k in keys {
        if let Some(s) = t.slots.get(&k) {
            let sn = t.slot_node(s);
            if !out.contains(&sn) {
                out.push(sn);
            }
        }
    }
    out
}

/// Create the slots of the positions every propagator with `at` inserts at.
fn insertion_slots(env: &Env<'_, '_>, t: &mut Tables, facts: &NodeFacts, calls: &[CallInfo<'_>]) {
    let prog = env.prog;
    for gc in 0..prog.n_calls() {
        let info = &calls[gc as usize];
        if info.propagators.iter().all(|a| a.at.is_none()) {
            continue;
        }
        let g = prog.call_fn[gc as usize];
        let recv = prog.call(gc).receiver.and_then(|r| prog.node(g, r));
        for atom in &info.propagators {
            for (list, name, _) in insertions_of(env, gc, atom, recv) {
                for k in list_slot_keys(t, facts, list, &name) {
                    t.slots.get_or_create(k);
                }
            }
        }
    }
}

/// (slot of a captured variable that closures write, outer value an enclosing function reads
/// it as), sorted and unique.
fn capture_slot_readers(env: &Env<'_, '_>, t: &Tables) -> Vec<(u32, u32)> {
    let prog = env.prog;
    let mut out: Vec<(u32, u32)> = Vec::new();
    for g in 0..prog.fns.len() as u32 {
        let f = prog.func(g);
        let m = prog.fn_module(g);
        for cap in &f.captures {
            let Some((of, ov)) = cap.outer else { continue };
            let (Some(owner), Some(name)) = (prog.gfn(m, of), t.names.lookup(&cap.name)) else {
                continue;
            };
            let (Some(s), Some(on)) = (
                t.slots.get(&SlotKey::Capture { func: owner, name }),
                prog.node(owner, ov),
            ) else {
                continue;
            };
            out.push((t.slot_node(s), on));
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The classes a call builds without running a constructor of the scan: classes of the
/// callee's value that have no constructor and no library base class.
fn default_ctor_classes(st: &Static, facts: &NodeFacts, callee: Option<u32>) -> SmallVec<[u32; 2]> {
    let mut out: SmallVec<[u32; 2]> = SmallVec::new();
    let Some(c) = callee else {
        return out;
    };
    for e in &facts_of(facts, c).ents {
        if let Ent::Class(class) = *e
            && st.h.constructor(class).is_none()
            && st
                .h
                .ext
                .get(class as usize)
                .is_some_and(|x| x.paths.is_empty())
            && !out.contains(&class)
        {
            out.push(class);
        }
    }
    out
}

/// The arguments of a call that builds classes of the scan with a constructor a library base
/// class gives them, by what they fill (see [`library_ctor_flows`]).
#[derive(Debug, Default)]
pub(crate) struct LibraryCtorArgs<'a> {
    /// The fields every class the call may build declares.
    pub declared: Vec<String>,
    /// (field name, value) for each argument naming one of those fields.
    pub fields: Vec<(&'a str, u32)>,
    /// The values that fill the new object as a whole, sorted and unique.
    pub whole: Vec<u32>,
}

impl LibraryCtorArgs<'_> {
    /// The arguments a constant-name read `name` of the object may see: the one naming that
    /// field and those filling the object as a whole when every class declares the field;
    /// every argument otherwise, since a property, a method or the library's own view of the
    /// fields (`obj.__dict__`, `obj.dataValues`) may give any field's value.
    pub fn read_by<'r>(&'r self, name: &'r str) -> impl Iterator<Item = u32> + 'r {
        let declared = self.declared.iter().any(|d| d == name);
        self.fields
            .iter()
            .filter(move |(field, _)| !declared || *field == name)
            .map(|&(_, v)| v)
            .chain(self.whole.iter().copied())
    }
}

/// The arguments of a call that builds classes of the scan with a constructor a library base
/// class gives them (`CallInfo::library_ctor`), when no spec models it: those naming a field
/// every such class declares, and those that fill the object as a whole. The call itself
/// carries every argument into the new object, as the default rule of an unresolved call does;
/// this says which of them a constant-name read of one field of that object may see
/// (`returns`).
///
/// * A keyword argument names a field by its keyword (`Comment(body=text)`).
/// * An object literal passed alone (`new Comment({ body })`) names fields by its constant
///   keys; its other entries (and computed keys) fill the object as a whole. A literal that
///   also gets taint as a whole (`arguments::intact`), or a field stored into it, fills the
///   object as a whole itself.
/// * Any other positional argument fills the object as a whole: the library constructor gives
///   positions its own meaning (an exception's message, a base's own fields), which need not
///   be the order the classes declare their fields in.
/// * A spread, and the receiver, fill the object as a whole.
pub(crate) fn library_ctor_flows<'a>(
    env: &Env<'_, 'a>,
    st: &Static,
    graph: &Graph<'_>,
    info: &CallInfo<'_>,
    gc: u32,
) -> LibraryCtorArgs<'a> {
    let prog = env.prog;
    let call = prog.call(gc);
    let g = prog.call_fn[gc as usize];
    let declared: Vec<Vec<&str>> = info
        .library_ctor
        .iter()
        .map(|&c| st.h.declared_fields(prog, c))
        .collect();
    // A field every class the call may build declares.
    let declared_by_all =
        |name: &str| !declared.is_empty() && declared.iter().all(|d| d.contains(&name));
    let positional = call
        .args
        .iter()
        .filter(|a| a.keyword.is_none() && a.spread.is_none())
        .count();
    let mut out = LibraryCtorArgs::default();
    if let Some(first) = declared.first() {
        out.declared = first
            .iter()
            .filter(|name| declared_by_all(name))
            .map(|name| (*name).to_owned())
            .collect();
    }
    out.whole
        .extend(call.receiver.and_then(|r| prog.node(g, r)));
    for a in &call.args {
        let Some(an) = prog.node(g, a.value) else {
            continue;
        };
        match (a.keyword.as_deref(), a.spread) {
            (Some(k), None) if declared_by_all(k) => out.fields.push((k, an)),
            (None, None) if positional == 1 && lone_literal(env, graph, an, gc) => {
                let Some(ValueKind::Container { entries, .. }) = prog.value(an).map(|v| &v.kind)
                else {
                    continue;
                };
                for e in entries {
                    let Some(en) = prog.node(g, e.value) else {
                        continue;
                    };
                    match &e.key {
                        Some(EntryKey::Name { name }) if declared_by_all(name) => {
                            out.fields.push((name.as_str(), en));
                        }
                        Some(EntryKey::Computed { value }) => {
                            out.whole.push(en);
                            out.whole.extend(prog.node(g, *value));
                        }
                        _ => out.whole.push(en),
                    }
                }
            }
            _ => out.whole.push(an),
        }
    }
    out.whole.sort_unstable();
    out.whole.dedup();
    out
}

/// True when value `n`, the one positional argument of library constructor call `gc`, is an
/// object literal whose entries are all it holds: nothing writes into it as a whole and no
/// field is stored into it (`arguments::intact`).
fn lone_literal(env: &Env<'_, '_>, graph: &Graph<'_>, n: u32, gc: u32) -> bool {
    matches!(
        env.prog.value(n).map(|v| &v.kind),
        Some(ValueKind::Container {
            container: ContainerKind::Object,
            ..
        })
    ) && crate::arguments::intact(env, graph, n, Some(gc))
        && !graph
            .in_edges(n)
            .any(|(_, e)| e.kind == EdgeKind::StoreToBase)
}

/// The field slot named `name` of each class in `classes` (its hierarchy's slot), or `None`
/// when a class has no such field: the value then fills the object as a whole.
fn field_slots(t: &Tables, st: &Static, classes: &[u32], name: &str) -> Option<SmallVec<[u32; 2]>> {
    if classes.is_empty() {
        return None;
    }
    let nid = t.names.lookup(name)?;
    let mut out: SmallVec<[u32; 2]> = SmallVec::new();
    for &c in classes {
        let comp = *st.h.comp.get(c as usize)?;
        let s = t.slots.get(&SlotKey::Class { comp, name: nid })?;
        let sn = t.slot_node(s);
        if !out.contains(&sn) {
            out.push(sn);
        }
    }
    Some(out)
}

#[allow(clippy::too_many_arguments)]
fn store_into(
    env: &Env<'_, '_>,
    t: &mut Tables,
    st: &Static,
    facts: &NodeFacts,
    b: &mut Builder<'_, '_>,
    vn: u32,
    bn: u32,
    name: &str,
) {
    if let Some(nid) = t.names.lookup(name)
        && let Some(s) = t.slots.get(&SlotKey::Local {
            base: bn,
            name: nid,
        })
    {
        b.add(vn, t.slot_node(s), ALL, EdgeTier::Strict, EdgeKind::Store);
    }
    for sn in ent_slots(env, t, st, facts, bn, name, true) {
        b.add(vn, sn, ALL, EdgeTier::Strict, EdgeKind::Store);
    }
    // The object then carries the stored value as a whole (it may be passed to a sink or a
    // library call that reads every field). Instances of classes of the scan and module
    // objects are left out: their fields live in class and module slots that every read of
    // the field sees, and tainting the whole object would taint its other fields too.
    let precise = facts_of(facts, bn)
        .ents
        .iter()
        .any(|e| matches!(e, Ent::Instance { .. } | Ent::Class(_) | Ent::Module(_)));
    if !precise {
        b.add(vn, bn, ALL, EdgeTier::Strict, EdgeKind::StoreToBase);
    }
}

/// The data flows a callback rule states for the callbacks of a call it matches: values into
/// callback parameters, and callback returns into the call's result. Taint that enters a
/// callback comes back to the result through a summary edge (see `summary`).
fn rule_callback_flows(
    env: &Env<'_, '_>,
    info: &CallInfo<'_>,
    b: &mut Builder<'_, '_>,
    gc: u32,
    result: u32,
) {
    let prog = env.prog;
    for cb in &info.rule_callbacks {
        let f = prog.func(cb.func);
        for &(src, port) in &cb.ports {
            if let Some(pn) = f
                .params
                .get(port as usize)
                .and_then(|p| prog.node(cb.func, p.value))
            {
                b.add(
                    src,
                    pn,
                    ALL,
                    EdgeTier::Strict,
                    EdgeKind::CallbackArg { call: gc },
                );
            }
        }
        if cb.returns_result {
            for &r in prog.returned(cb.func) {
                if let Some(rn) = prog.node(cb.func, r) {
                    b.add(
                        rn,
                        result,
                        ALL,
                        EdgeTier::Strict,
                        EdgeKind::CallbackRet { call: gc },
                    );
                }
            }
        }
    }
}

/// True when function `ff`, passed as argument value `arg` of function `g`, already has its
/// receiver parameter bound, so whoever calls it fills only the others: a Python class method,
/// whose `cls` any read binds, or a method read through an instance (`obj.method`: the facts
/// of its base hold an instance and no class object). A method read through its class
/// (`Cls.method`) takes its receiver from the call like any other argument.
fn bound_receiver(
    env: &Env<'_, '_>,
    facts: &NodeFacts,
    g: u32,
    arg: u32,
    ff: &hunterkai_ir::Function,
) -> bool {
    let prog = env.prog;
    if !ff
        .params
        .first()
        .is_some_and(|p| p.kind == ParamKind::Receiver)
    {
        return false;
    }
    if ff.kind == FunctionKind::ClassMethod {
        return true;
    }
    let Some(ValueKind::Field { base, .. }) = prog.func(g).value(arg).map(|v| &v.kind) else {
        return false;
    };
    let Some(bn) = prog.node(g, *base) else {
        return false;
    };
    let ents = &facts_of(facts, bn).ents;
    ents.iter().any(|e| matches!(e, Ent::Instance { .. }))
        && !ents.iter().any(|e| matches!(e, Ent::Class(_)))
}

/// Whether the callee of the call `info`, in function `g`, is what a library call gave back to
/// run a function (`util.promisify(exec)`). The call answers with what that function would hand
/// to its callback. The function's model says nothing of that, so the default rule stays beside
/// it, as it does for the parameters of a callback the function is given.
fn runs_library_function(env: &Env<'_, '_>, t: &Tables, info: &CallInfo<'_>, g: u32) -> bool {
    let Some(fam) = env.prog.family_of_fn(g) else {
        return false;
    };
    info.callee_paths.iter().any(|&p| {
        let made_by = t.paths.get(p).strip_suffix("()");
        let row = made_by.and_then(|wrapper| env.specs.value_check(fam, wrapper));
        row.is_some_and(|r| r.runs_function())
    })
}

/// How a call reads its receiver by a constant key (see [`key_calls`]).
#[derive(Clone, Copy)]
struct Keyed<'k> {
    /// The key, when the receiver is a literal of the call's function that holds only its
    /// entries and fields (see `build`): the result gets that literal's entries for the key,
    /// not the literal as a whole.
    literal: Option<&'k str>,
    /// The receiver's field slot of the key ([`KeyCall::slot`]), which the result reads too.
    slot: Option<u32>,
}

/// The edges of call `gc`.
#[allow(clippy::too_many_arguments)]
fn call_edges<'s>(
    env: &Env<'s, '_>,
    t: &Tables,
    st: &Static,
    facts: &NodeFacts,
    calls: &[CallInfo<'s>],
    reads_of: &FxHashMap<u32, Vec<u32>>,
    keyed: Keyed<'_>,
    b: &mut Builder<'_, 's>,
    gc: u32,
) {
    let prog = env.prog;
    let call = prog.call(gc);
    let g = prog.call_fn[gc as usize];
    let info = &calls[gc as usize];
    let Some(result) = prog.node(g, call.result) else {
        return;
    };
    let recv = call.receiver.and_then(|r| prog.node(g, r));
    let args: Vec<u32> = call
        .args
        .iter()
        .filter_map(|a| prog.node(g, a.value))
        .collect();
    let inputs: Vec<u32> = recv.into_iter().chain(args.iter().copied()).collect();
    // A call without a model that gets the path of a stored file may give what is in it.
    let stored = inputs.iter().filter_map(|i| b.stored.get(i).copied());
    let contents: SmallVec<[u32; 1]> = stored.collect();
    for tg in &info.targets {
        for &(a, port) in &tg.ports {
            for pn in crate::calls::port_nodes(env, st, tg.func, port) {
                b.add(a, pn, ALL, info.tier, EdgeKind::Arg { call: gc });
            }
        }
        match tg.kind {
            TargetKind::Direct => {
                for &r in prog.returned(tg.func) {
                    if let Some(rn) = prog.node(tg.func, r) {
                        b.add(rn, result, ALL, info.tier, EdgeKind::Ret { call: gc });
                    }
                }
            }
            TargetKind::Ctor => {
                if let Some(rp) = crate::calls::receiver_port(env, st, tg.func) {
                    for pn in crate::calls::port_nodes(env, st, tg.func, rp) {
                        b.add(pn, result, ALL, info.tier, EdgeKind::Ret { call: gc });
                    }
                }
            }
        }
    }
    if info.ctor_default && info.targets.is_empty() {
        let classes = default_ctor_classes(st, facts, prog.node(g, call.callee));
        for a in &call.args {
            let Some(an) = prog.node(g, a.value) else {
                continue;
            };
            // A keyword argument names the field it fills (`Settings(path=p)`): it goes to
            // that field of every class the call may build, so reading another field of the
            // new object does not see it. Any other argument fills the object as a whole.
            let fields = a
                .keyword
                .as_deref()
                .and_then(|k| field_slots(t, st, &classes, k));
            match fields {
                Some(slots) => {
                    for sn in slots {
                        b.add(an, sn, ALL, EdgeTier::Strict, EdgeKind::Store);
                    }
                }
                None => b.add(
                    an,
                    result,
                    ALL,
                    EdgeTier::Strict,
                    EdgeKind::CtorDefault { call: gc },
                ),
            }
        }
    }
    let internal = !info.targets.is_empty() && !info.name_based;
    if internal || info.ctor_default || info.resolution == Resolution::Intrinsic {
        return;
    }
    if call.kind != CallKind::Decorator {
        b.rewritten.pass(env, t, st, facts, &mut b.held, gc);
    }
    let cleared: u64 = info
        .sanitizers
        .iter()
        .flat_map(|s| s.classes.iter())
        .fold(0u64, |m, c| m | c.bit());
    let keep = !cleared;
    if !info.propagators.is_empty() {
        for atom in &info.propagators {
            let ai = match b.prop_atoms.iter().position(|a| a.id == atom.id) {
                Some(i) => i as u32,
                None => {
                    b.prop_atoms.push(atom);
                    (b.prop_atoms.len() - 1) as u32
                }
            };
            let to = atom.to.clone().unwrap_or(ArgRef::Name("result".into()));
            let mut dsts: Vec<u32> = if to.is_receiver() {
                recv.into_iter().collect()
            } else {
                prop_nodes(env, gc, &to, Some(result))
            };
            if !to.is_result() {
                for &d in &dsts {
                    b.rewritten.fill(prog, st, facts, d);
                }
            }
            // A read of a literal object sees its entries and stores, not taint the object
            // gets as a whole later; the propagator writes into what is read from it too.
            let literal_reads: Vec<u32> = dsts
                .iter()
                .filter(|&&d| {
                    matches!(
                        prog.value(d).map(|v| &v.kind),
                        Some(ValueKind::Container { .. })
                    )
                })
                .filter_map(|d| reads_of.get(d))
                .flatten()
                .copied()
                .collect();
            dsts.extend(literal_reads);
            let mut srcs: Vec<u32> = Vec::new();
            for fr in &atom.from {
                match (fr.is_receiver(), atom.key, keyed.literal, recv) {
                    // A constant-key read of a literal of this function (`d.get("k")`) gets
                    // the entries that may hold the key and the fields stored under it, as
                    // `d["k"]` does, not the literal as a whole.
                    (true, Some(_), Some(key), Some(r)) => {
                        srcs.extend(literal_key_sources(env, t, facts, r, key));
                    }
                    // Any other receiver as a whole, and its field slot of the key, where the
                    // literals a call result or a parameter holds put the matching entries
                    // when they are read apart (`returns`, `arguments`).
                    (true, Some(_), None, _) => {
                        srcs.extend(recv);
                        srcs.extend(keyed.slot);
                    }
                    (true, ..) => srcs.extend(recv),
                    (false, ..) => srcs.extend(prop_nodes(env, gc, fr, None)),
                }
            }
            if atom.opens {
                let files = srcs.iter().filter_map(|s| b.stored.get(s).copied());
                let contents: SmallVec<[u32; 1]> = files.collect();
                srcs.extend(contents);
            }
            let keep = match atom.only_classes.as_slice() {
                [] => keep,
                only => keep & ClassMask::of(only).0,
            };
            // For the classes the row does not decide, the call is one without a model.
            let undecided = keep & ClassMask::of(&atom.except_classes).0;
            for &s in &srcs {
                for &d in &dsts {
                    b.add(
                        s,
                        d,
                        keep & !undecided,
                        EdgeTier::Strict,
                        EdgeKind::Propagator { call: gc, atom: ai },
                    );
                    if undecided != 0 {
                        b.add(
                            s,
                            d,
                            undecided,
                            EdgeTier::Unknown,
                            EdgeKind::Unknown { call: gc },
                        );
                    }
                }
            }
            // An insertion at a known position also puts each value at its position
            // (`insertions`).
            for (list, name, v) in insertions_of(env, gc, atom, recv) {
                for sn in list_slots(t, facts, list, &name) {
                    b.add(
                        v,
                        sn,
                        keep,
                        EdgeTier::Strict,
                        EdgeKind::Propagator { call: gc, atom: ai },
                    );
                }
            }
        }
    } else if !info.sanitizers.is_empty() {
        for &i in &inputs {
            b.add(
                i,
                result,
                keep,
                EdgeTier::Strict,
                EdgeKind::Sanitized { call: gc },
            );
        }
    }
    // What a row takes out of a spread argument is not known: the call is one without a model then.
    for n in spread_for_rows(call, &info.propagators).filter_map(|v| prog.node(g, v)) {
        b.add(
            n,
            result,
            keep,
            EdgeTier::Unknown,
            EdgeKind::Unknown { call: gc },
        );
    }
    let modelled = !info.propagators.is_empty() || !info.sanitizers.is_empty();
    let unresolved = !modelled && (info.resolution == Resolution::Unknown || info.name_based);
    if unresolved || runs_library_function(env, t, info, g) {
        // A constructor a library base class gives a class of the scan, with no model, is such
        // a call too: every argument fills the new object, and only that object, so it travels
        // with the object through returns, parameters and summaries. The constant-name field
        // reads of the object in the function that built it see only the arguments that fill
        // that field or the object as a whole (`returns`).
        for &i in inputs.iter().chain(&contents) {
            b.add(
                i,
                result,
                ALL,
                EdgeTier::Unknown,
                EdgeKind::Unknown { call: gc },
            );
        }
    }
    if info.callback_rule {
        rule_callback_flows(env, info, b, gc, result);
    }
    // Functions passed to a call HunterKai does not resolve: the receiver and the other
    // arguments reach their parameters, and their return values reach the result. A decorator
    // application only wraps the function; whoever calls it later is resolved on its own.
    if info.callback_rule || info.name_based || call.kind == CallKind::Decorator {
        return;
    }
    // Per function: the places of the arguments that may be it, with their values. A function
    // passed in several places is taken once.
    let mut functions: BTreeMap<u32, SmallVec<[(usize, u32); 1]>> = BTreeMap::new();
    for (ai, a) in call.args.iter().enumerate() {
        let Some(an) = prog.node(g, a.value) else {
            continue;
        };
        for e in &facts_of(facts, an).ents {
            if let Ent::Func(f) = e
                && *f != g
            {
                functions.entry(*f).or_default().push((ai, a.value));
            }
        }
    }
    // What a function passed at `places` may be given, each value once: the receiver and the
    // other arguments. Passed in several places, it is another argument for itself too.
    let given = |places: &[(usize, u32)]| -> SmallVec<[u32; 4]> {
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        let own = match places {
            [] => return SmallVec::new(),
            [(ai, _)] => Some(*ai),
            _ => None,
        };
        recv.into_iter()
            .chain(
                call.args
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| Some(*j) != own)
                    .filter_map(|(_, x)| prog.node(g, x.value)),
            )
            .chain(contents.iter().copied())
            .filter(|&n| seen.insert(n))
            .collect()
    };
    for (f, mut places) in functions {
        places.dedup();
        let ff = prog.func(f);
        let others = given(&places);
        // Python binds a method's receiver when the method is read (`obj.method`, or any read
        // of a class method): whoever calls it fills only the others. The library makes that
        // call, so a value given to it by position may still fill a keyword-only or `**kwargs`
        // parameter (a mapping it passes on as keyword arguments,
        // `pool.apply_async(fn, args, kwds)`).
        places.retain(|&mut (_, v)| !bound_receiver(env, facts, g, v, ff));
        let receivers = given(&places);
        for p in &ff.params {
            let Some(pn) = prog.node(f, p.value) else {
                continue;
            };
            let from = if p.kind == ParamKind::Receiver {
                &receivers
            } else {
                &others
            };
            for &o in from {
                b.add(
                    o,
                    pn,
                    ALL,
                    EdgeTier::Unknown,
                    EdgeKind::CallbackArg { call: gc },
                );
            }
        }
        for &r in prog.returned(f) {
            if let Some(rn) = prog.node(f, r) {
                b.add(
                    rn,
                    result,
                    ALL,
                    EdgeTier::Unknown,
                    EdgeKind::CallbackRet { call: gc },
                );
            }
        }
    }
}
