//! Binding: API paths, entities and call targets of every value, computed to a fixpoint.
//!
//! One binding round is a worklist over value nodes, store sites and slots. A node's facts
//! (paths and entities) only grow and are capped per value, so a round always ends; it also
//! stops at its visit bound. Call targets are discovered on the way: when a callee may be a
//! function of the scan, the call's arguments flow into the target's parameters and its return
//! values flow into the call result.
//!
//! Parameter types come from annotations and from callback, decorator and class-method rules.
//! Rules match API paths, and the types they give change API paths, so binding runs in rounds:
//! each round starts from the parameter types found by the previous one (see `rules`).
//!
//! # Order
//!
//! The worklist is first in, first out, and its order is part of the result: a value keeps the
//! first paths that reach it once it holds the most it may keep, paths and slots get their ids
//! in the order they are first built, and `max_binding_visits` cuts the round in worklist
//! order. Everything below keeps that order exactly; it only avoids repeated work (paths are
//! derived once, facts are merged in place, dependency and union edges are kept once each in one
//! list per node ([`PairLists`]), the IR is decoded once into [`RoundTables`]). Adding an edge
//! costs at most one hash lookup, so visiting a value read from very many nodes costs time linear
//! in them.
//!
//! # Memory
//!
//! Most nodes feed nothing and are fed by nothing that is found while binding, so a round's
//! tables take a few bytes per node and the rest per edge: an edge list is one id per node into
//! the edges of all nodes, and the work a round starts with (every value, store and slot once)
//! is counted off, not queued.
//!
//! # Threads
//!
//! A round runs on the calling thread. What can be shared out is the parts of the static facts
//! that read only the program ([`Static::build`], by ranges of functions, put together in
//! function order). They give the same result on any thread and in any order;
//! `docs/engine-design.md`, section 13, has the details.

use std::collections::VecDeque;
use std::ops::Index;

use hunterkai_core::LangFamily;
use hunterkai_ir::{
    CallKind, Function, FunctionKind, ParamKind, StoreTarget, Text, TypeAnn, ValueKind,
};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::classes::{Hierarchy, static_facts};
use crate::facts::{
    ELEMENT, Ent, Facts, NodeFacts, SlotKey, entries_read_by, grow_to, reserve_next,
};
use crate::paths::{PathId, UNKNOWN};
use crate::program::Program;
use crate::resolve::{Env, Res, ResTable, Tables};

/// Most type aliases followed to resolve one annotation (an alias may name another alias).
const MAX_ALIAS_HOPS: u32 = 8;

/// Most enclosing functions looked through for the import an annotation's name comes from.
const MAX_SCOPE_NESTING: u32 = 32;

/// Type aliases by the value node their name is bound to: (function, the aliased annotation).
pub(crate) type Aliases = FxHashMap<u32, (u32, TypeAnn)>;

/// How a call reaches one of its internal targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum TargetKind {
    /// A function or method value called directly.
    Direct,
    /// The constructor run by instantiating a class of the scan.
    Ctor,
}

/// Argument-to-parameter mapping of one call to one target.
#[derive(Clone, Debug, Default)]
pub(crate) struct ArgMap {
    /// (argument value node, parameter value node).
    pub args: Vec<(u32, u32)>,
    /// (receiver value node, receiver parameter node or `this` node of the target).
    pub receiver: Vec<(u32, u32)>,
    /// The receiver value nodes the target runs on, when the call binds its receiver.
    pub recv_nodes: SmallVec<[u32; 2]>,
}

/// Facts computed once, before the binding rounds.
pub(crate) struct Static {
    pub h: Hierarchy,
    /// Resolution of every `Global`, `Import` and `Capture` value node.
    pub res: ResTable,
    /// (resolution node, value node resolving to it), sorted: the dependencies every binding
    /// round starts with. Like the other fields read only by the rounds, empty once binding is
    /// over ([`Static::binding_done`]).
    res_deps: Vec<(u32, u32)>,
    /// Value node -> value nodes whose facts read it (operands).
    deps: NodeLists,
    /// (value node, store site whose targets depend on it: the store base), sorted. Few values
    /// are stored into.
    store_deps: Vec<(u32, u32)>,
    /// The field reads by base node and name (for local slots).
    pub local_reads: FieldReads,
    /// Per value node: [`VAR_ANNOTATED`], [`HAS_DEPENDENTS`] and [`HAS_STORE_DEPENDENTS`].
    value_bits: Vec<u8>,
    /// Param node -> facts from its annotation.
    pub ann: FxHashMap<u32, Facts>,
    /// Param node -> API paths of the `Annotated` metadata of its annotation
    /// (`fastapi.Depends()`), sorted.
    pub ann_meta: FxHashMap<u32, Vec<PathId>>,
    /// Param nodes with a decorator whose declared type TypeScript code hands on as a type
    /// alone: the metadata a framework reads does not hold it.
    pub ann_as_type: FxHashSet<u32>,
    /// Value node -> facts from the variable annotations in force where it is assigned
    /// (`db: Session = connect()`). They add to the value's own facts, so a source keeps its
    /// API path.
    pub var_ann: FxHashMap<u32, Facts>,
    /// Function -> facts from its return annotation.
    pub ret_ann: FxHashMap<u32, Facts>,
    /// Per function: the class whose instances `this`/`self` hold.
    pub this_class: Vec<Option<u32>>,
    /// Per function: `This` value nodes.
    pub this_nodes: NodeLists,
    /// Per function: `This` value nodes of the arrow functions inside it (directly or through
    /// other arrows), whose `this` is the function's own.
    pub arrow_this: NodeLists,
    /// The field stores later stores replace.
    pub overwrites: crate::overwrites::Overwrites,
    /// The IR decoded for the binding rounds, until binding ends.
    round: RoundTables,
}

/// The field and element reads of the program by base node and name id. Most are the only read of
/// their base and name, so they are one sorted list instead of a list each.
#[derive(Default)]
pub(crate) struct FieldReads {
    /// (base node, name id, read), sorted.
    reads: Vec<(u32, u32, u32)>,
}

impl FieldReads {
    /// The table of (base node, name id, read) in any order.
    fn new(mut reads: Vec<(u32, u32, u32)>) -> FieldReads {
        reads.sort_unstable();
        reads.shrink_to_fit();
        FieldReads { reads }
    }

    /// The reads of field `name` of node `base`, in node order.
    pub fn of(&self, base: u32, name: u32) -> impl ExactSizeIterator<Item = u32> + '_ {
        let from = self
            .reads
            .partition_point(|&(b, n, _)| (b, n) < (base, name));
        let reads = &self.reads[from..];
        let len = reads
            .iter()
            .take_while(|&&(b, n, _)| (b, n) == (base, name))
            .count();
        reads[..len].iter().map(|&(_, _, r)| r)
    }

    /// Every read with its base node, by base node.
    pub fn iter(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.reads.iter().map(|&(base, _, r)| (base, r))
    }
}

/// Lists of node ids by node, or by function, in one array: the list of node `k` is
/// `items[start[k]..start[k + 1]]`.
#[derive(Default)]
pub(crate) struct NodeLists {
    start: Vec<u32>,
    items: Vec<u32>,
}

impl NodeLists {
    /// The lists of nodes `0..keys` from (node, item) pairs: each list holds its items in the
    /// order of the pairs. Pairs of a node outside the range are left out.
    pub fn from_pairs(keys: usize, pairs: &[(u32, u32)]) -> NodeLists {
        // The count of node `k` is kept two places on, so that while the lists are filled
        // `start[k + 1]` is where the next item of `k` goes, and in the end where `k + 1` starts.
        let mut start = vec![0u32; keys + 2];
        for &(k, _) in pairs {
            if (k as usize) < keys {
                start[k as usize + 2] += 1;
            }
        }
        for k in 0..keys {
            start[k + 2] += start[k + 1];
        }
        let mut items = vec![0u32; start[keys + 1] as usize];
        for &(k, item) in pairs {
            if (k as usize) < keys {
                let next = &mut start[k as usize + 1];
                items[*next as usize] = item;
                *next += 1;
            }
        }
        start.pop();
        NodeLists { start, items }
    }

    /// The list of node `k` (empty for a node outside the range).
    #[inline]
    pub fn get(&self, k: u32) -> &[u32] {
        match (self.start.get(k as usize), self.start.get(k as usize + 1)) {
            (Some(&a), Some(&b)) => &self.items[a as usize..b as usize],
            _ => &[],
        }
    }
}

impl Index<usize> for NodeLists {
    type Output = [u32];

    fn index(&self, k: usize) -> &[u32] {
        &self.items[self.start[k] as usize..self.start[k + 1] as usize]
    }
}

/// An absent node, function, class or call in [`RoundTables`].
const NONE: u32 = u32::MAX;

/// How a binding round computes a value's own facts, decoded from the IR once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Code {
    /// Read from the IR at each visit (parameters, `this`, `super`, iteration, unpacking).
    #[default]
    Ir,
    /// A literal, string building or an operator result: `?`.
    Unknown,
    /// A name read: its resolution ([`Static::res`]).
    Resolved,
    /// A function value: `a` is the global function, or [`NONE`].
    Func,
    /// A class value: `a` is the global class, or [`NONE`].
    Class,
    /// A phi or a select: its input nodes are `inputs[a..a + b]`.
    Inputs,
    /// A call result: `a` is the global call, or [`NONE`].
    Call,
    /// A field read: `a` is the base node, or [`NONE`]; `b` is the id of its name, when there is
    /// a base.
    Field,
    /// An element read with a computed key: `a` is the base node, or [`NONE`].
    Index,
    /// A container literal.
    Object,
    /// An awaited or spread value: `a` is the node of that value, or [`NONE`].
    Same,
}

/// What a binding round reads of one value.
#[derive(Clone, Copy, Debug, Default)]
struct Op {
    code: Code,
    /// The language family of the value's module.
    fam: Option<LangFamily>,
    a: u32,
    b: u32,
}

/// What a binding round reads of one call site: its callee, receiver and first argument nodes
/// ([`NONE`] when absent) and its kind.
#[derive(Clone, Copy, Debug)]
struct CallOp {
    callee: u32,
    receiver: u32,
    first_arg: u32,
    jsx: bool,
    decorator: bool,
    fam: Option<LangFamily>,
}

/// The IR decoded for the binding rounds: an [`Op`] per value node, the inputs of phis and
/// selects, and a [`CallOp`] per call site, so a visit reads a few bytes instead of the IR.
/// Built with the static facts and dropped when binding ends
/// ([`Static::binding_done`]); without them a round reads the IR.
#[derive(Default)]
pub(crate) struct RoundTables {
    ops: Vec<Op>,
    inputs: Vec<u32>,
    calls: Vec<CallOp>,
}

impl RoundTables {
    /// Add the tables of the next range of functions (`more`, whose input offsets start at
    /// its own first input).
    fn append(&mut self, mut more: RoundTables) {
        let shift = self.inputs.len();
        for op in &mut more.ops {
            if op.code == Code::Inputs {
                match u32::try_from(op.a as usize + shift) {
                    Ok(a) => op.a = a,
                    // Past the offsets a table can hold: read from the IR instead.
                    Err(_) => op.code = Code::Ir,
                }
            }
        }
        self.ops.extend(more.ops);
        self.inputs.extend(more.inputs);
        self.calls.extend(more.calls);
    }

    /// The inputs of an [`Code::Inputs`] op.
    fn inputs_of(&self, op: &Op) -> &[u32] {
        let start = op.a as usize;
        self.inputs
            .get(start..start.saturating_add(op.b as usize))
            .unwrap_or(&[])
    }
}

/// The [`Op`] of a value, adding the inputs of a phi or select to `inputs`.
fn decode_value(prog: &Program<'_>, g: u32, v: &hunterkai_ir::Value, inputs: &mut Vec<u32>) -> Op {
    let m = prog.fn_module(g);
    let node = |id: u32| prog.node(g, id).unwrap_or(NONE);
    let (code, a, b) = match &v.kind {
        ValueKind::Const { .. }
        | ValueKind::Concat { .. }
        | ValueKind::Op { .. }
        | ValueKind::Unknown { .. } => (Code::Unknown, NONE, NONE),
        ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
            (Code::Resolved, NONE, NONE)
        }
        ValueKind::Func { func } => (Code::Func, prog.gfn(m, *func).unwrap_or(NONE), NONE),
        ValueKind::Class { class } => (Code::Class, prog.gclass(m, *class).unwrap_or(NONE), NONE),
        ValueKind::Phi { inputs: ins } | ValueKind::Select { inputs: ins } => {
            let start = inputs.len();
            inputs.extend(ins.iter().filter_map(|&i| prog.node(g, i)));
            match (u32::try_from(start), u32::try_from(inputs.len() - start)) {
                (Ok(a), Ok(b)) => (Code::Inputs, a, b),
                _ => {
                    inputs.truncate(start);
                    (Code::Ir, NONE, NONE)
                }
            }
        }
        ValueKind::Call { call } => (Code::Call, prog.gcall(g, *call).unwrap_or(NONE), NONE),
        ValueKind::Field { base, .. } => (Code::Field, node(*base), NONE),
        ValueKind::Index { base, .. } => (Code::Index, node(*base), NONE),
        ValueKind::Container { .. } => (Code::Object, NONE, NONE),
        ValueKind::Await { value } | ValueKind::Spread { value } => {
            (Code::Same, node(*value), NONE)
        }
        // A checked value is its input (`hunterkai_ir::ValueKind::Checked`).
        ValueKind::Checked { value, .. } => (Code::Same, node(*value), NONE),
        _ => (Code::Ir, NONE, NONE),
    };
    Op {
        code,
        fam: prog.fam[m as usize],
        a,
        b,
    }
}

/// The name of field read `n` (empty for another value).
fn field_name<'a>(prog: &Program<'a>, n: u32) -> &'a str {
    match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Field { name, .. }) => name.as_str(),
        _ => "",
    }
}

/// The [`CallOp`] of a call of function `g`.
fn decode_call(prog: &Program<'_>, g: u32, c: &hunterkai_ir::Call) -> CallOp {
    let node = |id: u32| prog.node(g, id).unwrap_or(NONE);
    CallOp {
        callee: node(c.callee),
        receiver: c.receiver.map_or(NONE, node),
        first_arg: c.args.first().map_or(NONE, |a| node(a.value)),
        jsx: c.kind == CallKind::Jsx,
        decorator: c.kind == CallKind::Decorator,
        fam: prog.family_of_fn(g),
    }
}

/// What the static facts read from the program alone, for a range of functions: the
/// dependency pairs of their values and stores, their `this` facts and their decoded IR.
#[derive(Default)]
struct Shape {
    /// (operand node, value node whose facts read it), in function, value and operand order.
    deps: Vec<(u32, u32)>,
    /// (store base node, global store id), in function and store order.
    store_deps: Vec<(u32, u32)>,
    /// Per function of the range: the class of `this`.
    this_class: Vec<Option<u32>>,
    /// (function, a `This` value node of it), in function and node order.
    this_nodes: Vec<(u32, u32)>,
    /// The decoded values, calls and phi inputs of the range (input offsets from the range's
    /// first input).
    tables: RoundTables,
}

impl Shape {
    fn of(env: &Env<'_, '_>, fns: &std::ops::Range<u32>) -> Shape {
        let prog = env.prog;
        let mut s = Shape::default();
        for g in fns.clone() {
            let f = prog.func(g);
            s.this_class.push(Static::class_of_this(env, g));
            for c in &f.calls {
                s.tables.calls.push(decode_call(prog, g, c));
            }
            for (vi, v) in f.values.iter().enumerate() {
                let op = decode_value(prog, g, v, &mut s.tables.inputs);
                s.tables.ops.push(op);
                let Some(n) = prog.node(g, vi as u32) else {
                    continue;
                };
                for op in fact_operands(&v.kind, f) {
                    if let Some(on) = prog.node(g, op) {
                        s.deps.push((on, n));
                    }
                }
                // A parameter's default may live in the parent function (`param_default_node`).
                if let ValueKind::Param { param } = &v.kind
                    && let Some(dn) = f
                        .params
                        .get(*param as usize)
                        .and_then(|p| prog.param_default_node(g, p))
                {
                    s.deps.push((dn, n));
                }
                if matches!(v.kind, ValueKind::This) {
                    s.this_nodes.push((g, n));
                }
            }
            for (si, st) in f.stores.iter().enumerate() {
                let gs = prog.fns[g as usize].sbase + si as u32;
                let base = match &st.target {
                    StoreTarget::Field { base, .. } | StoreTarget::Index { base, .. } => {
                        Some(*base)
                    }
                    _ => None,
                };
                if let Some(bn) = base.and_then(|b| prog.node(g, b)) {
                    s.store_deps.push((bn, gs));
                }
            }
        }
        s
    }
}

/// What the static facts resolve by name, in program order: the class hierarchy, the
/// resolutions of name values and the field reads by base and name. Resolving interns paths
/// and names and creates slots, so it runs on one thread in function and value order.
struct Named {
    h: Hierarchy,
    res: ResTable,
    local_reads: FieldReads,
    /// (field read, id of its name), in function and value order.
    field_names: Vec<(u32, u32)>,
}

impl Named {
    fn build(env: &Env<'_, '_>, t: &mut Tables) -> Named {
        let prog = env.prog;
        let nv = prog.n_values as usize;
        let h = Hierarchy::build(env, t);
        let mut res = ResTable::with_values(nv);
        let mut local_reads: Vec<(u32, u32, u32)> = Vec::new();
        let mut field_names: Vec<(u32, u32)> = Vec::new();
        for g in 0..prog.fns.len() as u32 {
            let f = prog.func(g);
            for (vi, v) in f.values.iter().enumerate() {
                let Some(n) = prog.node(g, vi as u32) else {
                    continue;
                };
                match &v.kind {
                    ValueKind::Global { .. }
                    | ValueKind::Import { .. }
                    | ValueKind::Capture { .. } => {
                        if let Some(r) = t.resolve_value(env, n) {
                            res.insert(n, r);
                        }
                    }
                    ValueKind::Field { base, name } => {
                        if let Some(bn) = prog.node(g, *base) {
                            let nid = t.names.intern(name);
                            local_reads.push((bn, nid, n));
                            field_names.push((n, nid));
                        }
                    }
                    ValueKind::Index { base, .. } => {
                        if let Some(bn) = prog.node(g, *base) {
                            let nid = t.names.intern(ELEMENT);
                            local_reads.push((bn, nid, n));
                        }
                    }
                    _ => {}
                }
            }
        }
        res.settle();
        Named {
            h,
            res,
            local_reads: FieldReads::new(local_reads),
            field_names,
        }
    }
}

/// Ranges of functions with about the same number of values, `pieces` of them or fewer, for
/// sharing [`Shape::of`] out.
fn function_ranges(env: &Env<'_, '_>, pieces: usize) -> Vec<std::ops::Range<u32>> {
    // Small ranges in this crate's tests, so they share out even small programs.
    const MIN_VALUES: u64 = if cfg!(test) { 64 } else { 1 << 14 };
    let prog = env.prog;
    let per = (u64::from(prog.n_values) / pieces.max(1) as u64).max(MIN_VALUES);
    let mut out = Vec::new();
    let mut start = 0u32;
    let mut held = 0u64;
    for (g, info) in prog.fns.iter().enumerate() {
        held += info.func.values.len() as u64;
        if held >= per {
            out.push(start..g as u32 + 1);
            start = g as u32 + 1;
            held = 0;
        }
    }
    if (start as usize) < prog.fns.len() {
        out.push(start..prog.fns.len() as u32);
    }
    out
}

/// Most arrow functions walked out of to find the function, or the class, an arrow's `this`
/// belongs to.
const MAX_ARROW_NESTING: u32 = 32;

/// [`Static::value_bits`]: the value has a variable annotation in force (`var_ann`).
pub(crate) const VAR_ANNOTATED: u8 = 1;
/// [`Static::value_bits`]: some value reads the value's facts ([`Static::deps`]).
pub(crate) const HAS_DEPENDENTS: u8 = 1 << 1;
/// [`Static::value_bits`]: some store writes into the value ([`Static::store_deps`]).
pub(crate) const HAS_STORE_DEPENDENTS: u8 = 1 << 2;

/// The function whose `this` an arrow function uses: the nearest enclosing function that is
/// not an arrow (and not the module body).
fn lexical_this_owner(env: &Env<'_, '_>, g: u32) -> Option<u32> {
    let prog = env.prog;
    let m = prog.fn_module(g);
    let mut cur = g;
    for _ in 0..MAX_ARROW_NESTING {
        let f = prog.func(cur);
        if f.kind != FunctionKind::Arrow {
            return (cur != g && f.kind != FunctionKind::Module).then_some(cur);
        }
        cur = prog.gfn(m, f.parent?)?;
    }
    env.hits.note(crate::bounds::Bound::ArrowNesting, g);
    None
}

fn is_method_kind(k: FunctionKind) -> bool {
    matches!(
        k,
        FunctionKind::Method
            | FunctionKind::ClassMethod
            | FunctionKind::Constructor
            | FunctionKind::Getter
            | FunctionKind::Setter
    )
}

/// Operands whose facts a value's facts are computed from.
fn fact_operands(kind: &ValueKind, f: &Function) -> SmallVec<[u32; 4]> {
    let mut out: SmallVec<[u32; 4]> = SmallVec::new();
    match kind {
        // A parameter's default may live in the parent function: see `Shape::of`.
        ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
            out.extend(inputs.iter().copied())
        }
        ValueKind::Call { call } => {
            if let Some(c) = f.call(*call) {
                out.push(c.callee);
                if let Some(r) = c.receiver {
                    out.push(r);
                }
            }
        }
        ValueKind::Field { base, .. } | ValueKind::Index { base, .. } => out.push(*base),
        ValueKind::Await { value } | ValueKind::Spread { value } => out.push(*value),
        ValueKind::Iter { iterable } => out.push(*iterable),
        ValueKind::Unpack { base, .. } => out.push(*base),
        ValueKind::Checked { value, .. } => out.push(*value),
        _ => {}
    }
    out
}

impl Static {
    /// The static facts. The class hierarchy and the name resolutions run in program order on
    /// the calling thread (they intern paths and names and create slots); meanwhile the parts
    /// that read only the program run by ranges of functions on up to
    /// [`crate::FlowOptions::thread_count`] threads and are put together in function order.
    pub fn build(env: &Env<'_, '_>, t: &mut Tables) -> Static {
        let prog = env.prog;
        let nv = prog.n_values as usize;
        let nf = prog.fns.len();
        let threads = env.opts.thread_count();
        let ranges = function_ranges(env, threads.saturating_mul(4));
        let shape_of = |r: &std::ops::Range<u32>| Shape::of(env, r);
        let (named, shapes) = std::thread::scope(|s| {
            let helper = (threads > 1 && !crate::threads::shuffling())
                .then(|| {
                    std::thread::Builder::new()
                        .name("flow-static".into())
                        .spawn_scoped(s, || {
                            crate::threads::map_in_order(threads - 1, &ranges, shape_of)
                        })
                        .ok()
                })
                .flatten();
            let named = Named::build(env, t);
            let shapes = match helper {
                Some(h) => h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)),
                None => crate::threads::map_in_order(1, &ranges, shape_of),
            };
            (named, shapes)
        });
        let mut deps: Vec<(u32, u32)> = Vec::new();
        let mut store_deps: Vec<(u32, u32)> = Vec::new();
        let mut this_class: Vec<Option<u32>> = Vec::with_capacity(nf);
        let mut this_nodes: Vec<(u32, u32)> = Vec::new();
        let mut round = RoundTables {
            ops: Vec::with_capacity(nv),
            inputs: Vec::new(),
            calls: Vec::with_capacity(prog.n_calls() as usize),
        };
        for s in shapes {
            deps.extend(s.deps);
            store_deps.extend(s.store_deps);
            this_class.extend(s.this_class);
            this_nodes.extend(s.this_nodes);
            round.append(s.tables);
        }
        let Named {
            h,
            res,
            local_reads,
            field_names,
        } = named;
        for (n, name) in field_names {
            if let Some(op) = round.ops.get_mut(n as usize)
                && op.code == Code::Field
            {
                op.b = name;
            }
        }
        // Resolution nodes feed the values that resolve to them.
        let mut res_deps: Vec<(u32, u32)> = res
            .iter()
            .flat_map(|(node, r)| r.nodes.iter().map(move |&src| (src, node)))
            .collect();
        res_deps.sort_unstable();
        let deps = NodeLists::from_pairs(nv, &deps);
        store_deps.sort_unstable();
        store_deps.shrink_to_fit();
        let this_nodes = NodeLists::from_pairs(nf, &this_nodes);
        let mut value_bits: Vec<u8> = (0..nv as u32)
            .map(|n| match deps.get(n) {
                [] => 0,
                _ => HAS_DEPENDENTS,
            })
            .collect();
        for &(n, _) in &store_deps {
            if let Some(b) = value_bits.get_mut(n as usize) {
                *b |= HAS_STORE_DEPENDENTS;
            }
        }
        let mut st = Static {
            h,
            res,
            res_deps,
            deps,
            store_deps,
            local_reads,
            value_bits,
            ann: FxHashMap::default(),
            ann_meta: FxHashMap::default(),
            ann_as_type: FxHashSet::default(),
            var_ann: FxHashMap::default(),
            ret_ann: FxHashMap::default(),
            this_class,
            arrow_this: Self::arrow_this(env, &this_nodes),
            this_nodes,
            overwrites: crate::overwrites::Overwrites::default(),
            round,
        };
        st.annotations(env, t);
        st.class_field_slots(env, t);
        st.overwrites = crate::overwrites::Overwrites::find(env, t, &st.h);
        for &n in st.var_ann.keys() {
            if let Some(b) = st.value_bits.get_mut(n as usize) {
                *b |= VAR_ANNOTATED;
            }
        }
        st
    }

    /// Binding is over: free what only its rounds read (the decoded IR, the dependency lists,
    /// the resolution dependencies and the value bits) and what the tables kept
    /// for them ([`Tables::binding_done`]), so the stages after it reuse that memory.
    pub fn binding_done(&mut self, t: &mut Tables) {
        self.round = RoundTables::default();
        self.res_deps = Vec::new();
        self.deps = NodeLists::default();
        self.store_deps = Vec::new();
        self.value_bits = Vec::new();
        t.binding_done();
    }

    /// Per function, the `This` nodes of the arrow functions whose `this` is its own.
    fn arrow_this(env: &Env<'_, '_>, this_nodes: &NodeLists) -> NodeLists {
        let prog = env.prog;
        let mut out: Vec<(u32, u32)> = Vec::new();
        for g in 0..prog.fns.len() as u32 {
            if prog.func(g).kind != FunctionKind::Arrow || this_nodes[g as usize].is_empty() {
                continue;
            }
            if let Some(owner) = lexical_this_owner(env, g) {
                out.extend(this_nodes[g as usize].iter().map(|&n| (owner, n)));
            }
        }
        NodeLists::from_pairs(prog.fns.len(), &out)
    }

    /// The class of `this` in a function: its own class for methods, the enclosing method's
    /// class for arrow functions (lexical `this`).
    fn class_of_this(env: &Env<'_, '_>, g: u32) -> Option<u32> {
        let prog = env.prog;
        let m = prog.fn_module(g);
        let mut cur = g;
        for _ in 0..MAX_ARROW_NESTING {
            let f = prog.func(cur);
            if let Some(c) = f.class
                && f.kind != FunctionKind::StaticMethod
                && (is_method_kind(f.kind) || f.kind == FunctionKind::Function)
            {
                return prog.gclass(m, c);
            }
            if f.kind != FunctionKind::Arrow {
                return None;
            }
            cur = prog.gfn(m, f.parent?)?;
        }
        env.hits.note(crate::bounds::Bound::ArrowNesting, g);
        None
    }

    /// Resolve an annotation's dotted name in the scope of function `g`.
    pub fn annotation_facts(env: &Env<'_, '_>, t: &mut Tables, g: u32, name: &str) -> Facts {
        let (cur, ..) = Self::resolve_dotted(env, t, g, name);
        Self::type_facts(env, t, g, &cur)
    }

    /// The facts of a written annotation and the API paths of its metadata
    /// (`fastapi.Depends()` for `Annotated[Session, Depends(get_db)]`), following type aliases:
    /// `db: SessionDep` with `SessionDep = Annotated[Session, Depends(get_db)]` means the
    /// alias's annotation, resolved where the alias is defined.
    pub(crate) fn annotation_resolved(
        env: &Env<'_, '_>,
        t: &mut Tables,
        aliases: &Aliases,
        g: u32,
        ann: &TypeAnn,
    ) -> (Facts, Vec<PathId>) {
        let mut meta: Vec<PathId> = Vec::new();
        let start = g;
        let mut g = g;
        let mut ann = ann;
        let mut hops_left = true;
        for _ in 0..MAX_ALIAS_HOPS {
            meta.extend(Self::metadata_paths(env, t, g, &ann.metadata));
            let Some(name) = ann.name.as_deref() else {
                hops_left = false;
                break;
            };
            let (cur, nodes, _) = Self::resolve_dotted(env, t, g, name);
            if let Some((ag, alias)) = nodes.iter().find_map(|&n| Self::alias_of(t, aliases, n)) {
                g = *ag;
                ann = alias;
                continue;
            }
            meta.sort_unstable();
            meta.dedup();
            return (Self::type_facts(env, t, g, &cur), meta);
        }
        if hops_left {
            env.hits.note(crate::bounds::Bound::AliasHops, start);
        }
        meta.sort_unstable();
        meta.dedup();
        (Facts::default(), meta)
    }

    /// The type alias a resolved node stands for: the node itself, or a module-level name's
    /// slot whose values are known before binding.
    fn alias_of<'x>(t: &Tables, aliases: &'x Aliases, n: u32) -> Option<&'x (u32, TypeAnn)> {
        if let Some(a) = aliases.get(&n) {
            return Some(a);
        }
        let slot = t.node_slot(n)?;
        t.slots
            .static_sources
            .get(slot as usize)?
            .iter()
            .find_map(|src| aliases.get(src))
    }

    /// API paths of `Annotated` metadata items: a name's own path, with `()` appended for an
    /// item written as a call.
    fn metadata_paths(env: &Env<'_, '_>, t: &mut Tables, g: u32, metadata: &[Text]) -> Vec<PathId> {
        let mut out = Vec::new();
        for item in metadata {
            let (name, is_call) = match item.strip_suffix("()") {
                Some(n) => (n, true),
                None => (item.as_str(), false),
            };
            let (cur, ..) = Self::resolve_dotted(env, t, g, name);
            for &p in &cur.paths {
                let p = if is_call { t.paths.call(p) } else { Some(p) };
                out.extend(p);
            }
        }
        out
    }

    /// Resolve a dotted name in the scope of function `g`: its facts, and the value nodes the
    /// last segment names when it names module-level values, and whether some segment is handed
    /// on as a type alone ([`Res::as_type`]).
    fn resolve_dotted(
        env: &Env<'_, '_>,
        t: &mut Tables,
        g: u32,
        name: &str,
    ) -> (Facts, SmallVec<[u32; 2]>, bool) {
        let prog = env.prog;
        let cap = env.cap();
        let m = prog.fn_module(g);
        let mut segs = name.split('.').filter(|s| !s.is_empty());
        let Some(first) = segs.next() else {
            return (Facts::default(), SmallVec::new(), false);
        };
        // Imports inside the function (or its parents) first, then module-level names.
        let module = prog.module(m);
        let base_g = prog.mod_fn_base[m as usize];
        let mut res: Option<Res> = None;
        let mut cur = Some(g);
        for nesting in 0..=MAX_SCOPE_NESTING {
            let Some(gi) = cur else { break };
            let fi = gi - base_g;
            if fi == 0 {
                break;
            }
            if nesting == MAX_SCOPE_NESTING {
                env.hits.note(crate::bounds::Bound::ScopeNesting, g);
                break;
            }
            if let Some(ii) = module
                .imports
                .iter()
                .position(|i| i.func == fi && i.local == first)
            {
                res = Some(t.resolve_import(env, m, ii as u32, 0));
                break;
            }
            cur = prog.func(gi).parent.and_then(|p| prog.gfn(m, p));
        }
        let res = res.unwrap_or_else(|| t.resolve_global(env, m, first));
        let mut cur = res.facts.clone();
        let mut as_type = res.as_type;
        let mut last: SmallVec<[u32; 2]> = res.nodes.iter().copied().collect();
        for &n in &res.nodes {
            let f = static_facts(env, t, n);
            cur.merge(&f, cap);
        }
        for seg in segs {
            let mut next = Facts::default();
            let mut next_nodes: SmallVec<[u32; 2]> = SmallVec::new();
            for &p in &cur.paths {
                if let Some(np) = t.paths.append(p, seg) {
                    next.add_path(np, cap);
                }
            }
            for e in &cur.ents {
                if let Ent::Module(mm) = e {
                    let r = t.resolve_member(env, *mm, seg, 0);
                    next.merge(&r.facts, cap);
                    as_type |= r.as_type;
                    for n in r.nodes {
                        next_nodes.push(n);
                        let f = static_facts(env, t, n);
                        next.merge(&f, cap);
                    }
                }
            }
            cur = next;
            last = next_nodes;
        }
        (cur, last, as_type)
    }

    /// Whether the name of an annotation in function `g` stands for nothing when the program
    /// runs, though the compiler knows a class by it.
    fn is_type_alone(&self, env: &Env<'_, '_>, t: &mut Tables, g: u32, name: &str) -> bool {
        let (_, nodes, as_type) = Self::resolve_dotted(env, t, g, name);
        // `export default Report` of a name that is imported as a type.
        let slots = nodes.iter().filter_map(|&n| t.node_slot(n));
        let mut given = slots.filter_map(|s| t.slots.static_sources.get(s as usize));
        let is_type = |n: &u32| self.res.get(n).is_some_and(|r| r.as_type);
        as_type || given.any(|sources| sources.iter().any(is_type))
    }

    /// The facts of a value annotated with the type `cur` names: classes become instances,
    /// paths are canonicalised by the type rules of `g`'s language.
    fn type_facts(env: &Env<'_, '_>, t: &mut Tables, g: u32, cur: &Facts) -> Facts {
        let prog = env.prog;
        let cap = env.cap();
        let fam = prog.fam[prog.fn_module(g) as usize];
        let mut out = Facts::default();
        for e in &cur.ents {
            match e {
                Ent::Class(c) => {
                    out.add_ent(
                        Ent::Instance {
                            class: *c,
                            exact: false,
                        },
                        cap,
                    );
                }
                other => {
                    out.add_ent(*other, cap);
                }
            }
        }
        for &p in &cur.paths {
            let p = match fam {
                Some(f) => t.paths.canonical(env.specs, f, p),
                None => p,
            };
            out.add_path(p, cap);
        }
        out
    }

    /// Every type alias of the program, by the value node its name is bound to.
    pub(crate) fn aliases(env: &Env<'_, '_>) -> Aliases {
        let prog = env.prog;
        let mut out = Aliases::default();
        for g in 0..prog.fns.len() as u32 {
            for a in &prog.func(g).type_aliases {
                if let Some(n) = prog.node(g, a.value) {
                    out.insert(n, (g, a.annotation.clone()));
                }
            }
        }
        out
    }

    fn annotations(&mut self, env: &Env<'_, '_>, t: &mut Tables) {
        let prog = env.prog;
        let aliases = Self::aliases(env);
        for g in 0..prog.fns.len() as u32 {
            let f = prog.func(g);
            for p in &f.params {
                let Some(a) = p.annotation.as_ref() else {
                    continue;
                };
                let Some(n) = prog.node(g, p.value) else {
                    continue;
                };
                let (facts, meta) = Self::annotation_resolved(env, t, &aliases, g, a);
                if !facts.is_empty() {
                    self.ann.insert(n, facts);
                    if !f.param_decorators.is_empty()
                        && let Some(name) = a.name.as_deref()
                        && self.is_type_alone(env, t, g, name)
                    {
                        self.ann_as_type.insert(n);
                    }
                }
                if !meta.is_empty() {
                    self.ann_meta.insert(n, meta);
                }
            }
            if let Some(a) = f.return_annotation.as_ref() {
                let (facts, _) = Self::annotation_resolved(env, t, &aliases, g, a);
                if !facts.is_empty() {
                    self.ret_ann.insert(g, facts);
                }
            }
            for va in &f.var_annotations {
                let Some(n) = prog.node(g, va.value) else {
                    continue;
                };
                let (facts, _) = Self::annotation_resolved(env, t, &aliases, g, &va.annotation);
                if !facts.is_empty() {
                    self.var_ann.entry(n).or_default().merge(&facts, env.cap());
                }
            }
        }
    }

    /// Class attributes and fields are stored into their class slot before any method runs.
    fn class_field_slots(&mut self, env: &Env<'_, '_>, t: &mut Tables) {
        let prog = env.prog;
        for (ci, info) in prog.classes.iter().enumerate() {
            let comp = self.h.comp[ci];
            let m = info.module;
            for fld in &info.class.fields {
                let name = t.names.intern(&fld.name);
                let slot = t.slots.get_or_create(SlotKey::Class { comp, name });
                if let Some((fid, vid)) = fld.value
                    && let Some(g) = prog.gfn(m, fid)
                    && let Some(n) = prog.node(g, vid)
                {
                    t.slots.add_static_source(slot, n);
                }
                if let Some(an) = fld.annotation.as_ref().and_then(|a| a.name.as_deref())
                    && let Some(g) = prog.gfn(m, info.class.def_func)
                {
                    let facts = Self::annotation_facts(env, t, g, an);
                    let cap = env.cap();
                    t.slots.add_static_facts(slot, &facts, cap);
                }
            }
        }
    }
}

/// Work items of a binding round.
#[derive(Clone, Copy, Debug)]
enum Work {
    /// Recompute a node's own facts from its operands.
    Node(u32),
    /// Re-apply a store to the slots its base may name.
    Store(u32),
    /// A node's facts grew: merge them into the nodes it feeds by union edges.
    Spread(u32),
}

/// Result of one binding round.
pub(crate) struct Bound {
    /// Per graph node (values, then slots).
    pub facts: NodeFacts,
    pub visits: u64,
    pub capped: bool,
    pub capped_values: u64,
}

/// Per-node flags of a binding round.
type Flags = u16;
/// A [`Work::Node`] item is queued.
const QUEUED: Flags = 1;
/// A [`Work::Spread`] item is queued.
const QUEUED_SPREAD: Flags = 1 << 1;
/// Fed by at least one union edge.
const HAS_UNION: Flags = 1 << 2;
/// A parameter typed by a rule or an annotation: union edges leave it alone.
const TYPED: Flags = 1 << 3;
/// Its facts reached the cap (counted once).
const CAPPED: Flags = 1 << 4;
/// `Static::var_ann` has facts for it.
const VAR_ANN: Flags = 1 << 5;
/// It feeds at least one union edge (it has a list in `Round::unions`).
const FEEDS_UNION: Flags = 1 << 6;
/// Some node is recomputed when it changes (it has a list in `Round::dyn_deps`).
const HAS_DYN_DEPS: Flags = 1 << 7;
/// [`HAS_DEPENDENTS`] of the static facts.
const HAS_DEPS: Flags = 1 << 8;
/// [`HAS_STORE_DEPENDENTS`] of the static facts.
const HAS_STORE_DEPS: Flags = 1 << 9;
/// Some name resolves to it ([`Static::res_deps`]).
const HAS_RES_DEPS: Flags = 1 << 10;

/// The round flags a value starts with, from its static bits.
fn initial_flags(bits: u8) -> Flags {
    let mut f = 0;
    if bits & VAR_ANNOTATED != 0 {
        f |= VAR_ANN;
    }
    if bits & HAS_DEPENDENTS != 0 {
        f |= HAS_DEPS;
    }
    if bits & HAS_STORE_DEPENDENTS != 0 {
        f |= HAS_STORE_DEPS;
    }
    f
}

/// One binding round.
///
/// A node's facts are its own facts (computed from operands, recomputed when one changes)
/// united with the facts of the nodes that feed it by **union edges**: arguments into
/// parameters, return values into call results, stored values into slots. Union edges are
/// applied incrementally (a node whose facts grow merges them into the nodes it feeds), so a
/// function called from many places costs one merge per call site and change, not a merge of
/// every call site at each change.
pub(crate) struct Round<'r, 'p, 'a> {
    env: &'r Env<'p, 'a>,
    t: &'r mut Tables,
    st: &'r Static,
    typed: &'r FxHashMap<u32, Facts>,
    facts: NodeFacts,
    /// Per node: the flags above.
    flags: Vec<Flags>,
    /// Union edges by source node, each added once.
    unions: PairLists,
    /// By node: the nodes whose own facts are recomputed when it changes (found while binding),
    /// each added once.
    dyn_deps: PairLists,
    /// The (call site, target) pairs linked so far.
    linked: FxHashSet<(u32, u32)>,
    /// Typed parameters at or past the initial node count (none for a well-formed program):
    /// flagged when the arrays grow to them.
    late_typed: Vec<u32>,
    queue: VecDeque<Work>,
    queued_store: Vec<bool>,
    capped_values: u64,
    visits: u64,
    /// The name id of [`ELEMENT`], once interned.
    element_name: Option<u32>,
    /// Reused by every value computation.
    out: Computed,
    empty: Facts,
}

/// What computing one value's own facts found. `Round::process_node` applies it in this
/// order: the dependency edges, then the links of the call, then the facts.
#[derive(Default)]
struct Computed {
    /// The value's own facts.
    facts: Facts,
    /// Nodes whose changes recompute the value, in the order they were read.
    deps: SmallVec<[u32; 8]>,
    /// Internal targets the call links to, in order.
    links: SmallVec<[(u32, TargetKind); 4]>,
    /// For a call: its global id and whether its receiver may be a class object.
    call: Option<(u32, bool)>,
}

impl Computed {
    fn clear(&mut self) {
        self.facts.clear();
        self.deps.clear();
        self.links.clear();
        self.call = None;
    }
}

/// Whether facts include a class object.
fn has_class(f: &Facts) -> bool {
    f.ents.iter().any(|e| matches!(e, Ent::Class(_)))
}

/// The work state of a binding round other than its own bookkeeping: kept from one round to
/// the next ([`Rounds`]) so a round neither allocates nor frees it. Cleared, every list is
/// empty and every flag is off; the lengths may exceed what a round needs (a longer array
/// holds nodes the round has not reached, as empty and unflagged as a fresh one would).
#[derive(Default)]
struct Buffers {
    /// The facts of the next round, all empty.
    facts: NodeFacts,
    flags: Vec<Flags>,
    unions: PairLists,
    dyn_deps: PairLists,
    linked: FxHashSet<(u32, u32)>,
    queue: VecDeque<Work>,
    queued_store: Vec<bool>,
}

/// One pair of [`PairLists`], in the list of its key.
#[derive(Clone, Copy, Debug)]
struct Pair {
    item: u32,
    /// The next pair of the key; the last one leads back to the first.
    next: u32,
}

/// Distinct (key, item) pairs of ids, listed by key in the order they were added: one id per
/// key and one [`Pair`] per pair, so a key without pairs costs four bytes. Adding a pair costs a
/// look at the few items its key has, or one hash lookup when it has many.
#[derive(Default)]
struct PairLists {
    /// Per key: its last pair ([`NONE`] when it has none).
    last: Vec<u32>,
    pairs: Vec<Pair>,
    /// The keys with more than [`FEW_ITEMS`] items.
    long: FxHashSet<u32>,
    /// Every (key, item) of those keys.
    seen: FxHashSet<(u32, u32)>,
}

/// How many items of a key [`PairLists::add`] looks through; the pairs of a key with more are
/// looked up by their hash.
const FEW_ITEMS: usize = 4;

impl PairLists {
    /// Make room for the keys `0..keys`, taking memory for `room` of them when it needs more.
    fn grow(&mut self, keys: usize, room: usize) {
        grow_to(&mut self.last, keys, room, NONE);
    }

    /// Add `item` to the list of `key` (a key there is room for) unless it is there already.
    /// True when it was added.
    fn add(&mut self, key: u32, item: u32) -> bool {
        if self.long.contains(&key) {
            if !self.seen.insert((key, item)) {
                return false;
            }
        } else {
            let mut count = 0;
            let mut next = self.first(key);
            while let Some(at) = next {
                let (there, after) = self.step(key, at);
                if there == item {
                    return false;
                }
                count += 1;
                next = after;
            }
            if count >= FEW_ITEMS {
                self.look_up_by_hash(key);
                self.seen.insert((key, item));
            }
        }
        let PairLists { last, pairs, .. } = self;
        // Pair ids are 32-bit, like the ids they hold: four billion pairs would take 80 GB.
        let id = pairs.len() as u32;
        let next = match pairs.get_mut(last[key as usize] as usize) {
            Some(before) => std::mem::replace(&mut before.next, id),
            None => id,
        };
        reserve_next(pairs, 1);
        pairs.push(Pair { item, next });
        last[key as usize] = id;
        true
    }

    /// From here on the pairs of `key` are found by their hash.
    #[cold]
    fn look_up_by_hash(&mut self, key: u32) {
        self.long.insert(key);
        let mut next = self.first(key);
        while let Some(at) = next {
            let (item, after) = self.step(key, at);
            self.seen.insert((key, item));
            next = after;
        }
    }

    /// The first pair of `key`, to walk its items with [`PairLists::step`] while the lists of
    /// other keys grow.
    fn first(&self, key: u32) -> Option<u32> {
        let last = self.pairs.get(*self.last.get(key as usize)? as usize)?;
        Some(last.next)
    }

    /// The item of pair `at`, one of `key`, and the pair after it in the list of its key.
    fn step(&self, key: u32, at: u32) -> (u32, Option<u32>) {
        let p = self.pairs[at as usize];
        (p.item, (self.last[key as usize] != at).then_some(p.next))
    }

    /// Remove every pair, keeping the memory.
    fn clear(&mut self) {
        self.last.fill(NONE);
        self.pairs.clear();
        self.long.clear();
        self.seen.clear();
    }
}

/// How many nodes the tables of a round that needs `nodes` get room for: an eighth more, for
/// the slots made while binding.
fn room_for(nodes: usize) -> usize {
    nodes.saturating_add(nodes / 8)
}

impl Buffers {
    /// Grow to `nodes` nodes and `stores` stores, with empty facts for exactly `nodes`.
    fn size_for(&mut self, nodes: usize, stores: usize) {
        let room = room_for(nodes);
        self.facts = std::mem::take(&mut self.facts).cleared(nodes, room);
        grow_to(&mut self.flags, nodes, room, 0);
        self.unions.grow(nodes, room);
        self.dyn_deps.grow(nodes, room);
        grow_to(&mut self.queued_store, stores, stores, false);
    }

    /// Clear everything but the facts, keeping the allocations.
    fn clear(&mut self) {
        self.flags.fill(0);
        self.unions.clear();
        self.dyn_deps.clear();
        self.linked.clear();
        self.queue.clear();
        self.queued_store.fill(false);
    }
}

/// Runs the binding rounds of one analysis on [`Buffers`] kept from one round to the next.
#[derive(Default)]
pub(crate) struct Rounds {
    /// The buffers of the round before, still holding its state.
    spare: Buffers,
}

impl Rounds {
    /// Run one binding round.
    pub fn run(
        &mut self,
        env: &Env<'_, '_>,
        t: &mut Tables,
        st: &Static,
        typed: &FxHashMap<u32, Facts>,
    ) -> Bound {
        let nodes = t.n_nodes() as usize;
        let mut b = std::mem::take(&mut self.spare);
        b.clear();
        b.size_for(nodes, env.prog.n_stores() as usize);
        let (bound, b) = Round::run_with(env, t, st, typed, b);
        self.spare = b;
        bound
    }

    /// A round that is not the last is over: its facts become the next round's.
    pub fn retire(&mut self, bound: Bound) {
        self.spare.facts = bound.facts;
    }
}

impl<'r, 'p, 'a> Round<'r, 'p, 'a> {
    /// One round over the given buffers (sized for the program, cleared): the round's result and
    /// the buffers to clear for the next one.
    fn run_with(
        env: &'r Env<'p, 'a>,
        t: &'r mut Tables,
        st: &'r Static,
        typed: &'r FxHashMap<u32, Facts>,
        buffers: Buffers,
    ) -> (Bound, Buffers) {
        let prog = env.prog;
        let Buffers {
            facts,
            mut flags,
            unions,
            dyn_deps,
            linked,
            queue,
            queued_store,
        } = buffers;
        for (f, &b) in flags.iter_mut().zip(&st.value_bits) {
            *f |= initial_flags(b);
        }
        let mut late_typed: Vec<u32> = Vec::new();
        for &k in typed.keys() {
            match flags.get_mut(k as usize) {
                Some(f) => *f |= TYPED,
                None => late_typed.push(k),
            }
        }
        let mut r = Round {
            env,
            t,
            st,
            typed,
            facts,
            flags,
            unions,
            dyn_deps,
            linked,
            late_typed,
            queue,
            queued_store,
            capped_values: 0,
            visits: 0,
            element_name: None,
            out: Computed::default(),
            empty: Facts::default(),
        };
        // Resolution nodes feed the values that resolve to them.
        for &(src, node) in &st.res_deps {
            r.ensure(src.max(node));
            r.flags[src as usize] |= HAS_RES_DEPS;
        }
        // Values known to be stored into slots before binding.
        let slots = r.t.slots.len() as u32;
        for s in 0..slots {
            let sn = r.t.slot_node(s);
            for i in 0..r.t.slots.static_sources[s as usize].len() {
                let src = r.t.slots.static_sources[s as usize][i];
                r.add_union(sn, src);
            }
        }
        // The round starts with every value, store and slot queued once, in this order. No node
        // has facts yet, so the edges above queued nothing; what is queued from here on comes
        // after all of them. They are counted off instead of queued.
        debug_assert!(r.queue.is_empty());
        let nodes = r.t.slot_node(slots);
        r.ensure(nodes.saturating_sub(1));
        for f in r.flags.iter_mut().take(nodes as usize) {
            *f |= QUEUED;
        }
        r.queued_store.fill(true);
        let mut all = (0..prog.n_values)
            .map(Work::Node)
            .chain((0..prog.n_stores()).map(Work::Store))
            .chain((prog.n_values..nodes).map(Work::Node));
        let bound = env.opts.bounds.max_binding_visits;
        let mut capped = false;
        while let Some(w) = all.next().or_else(|| r.queue.pop_front()) {
            if r.visits >= bound {
                capped = true;
                break;
            }
            r.visits += 1;
            match w {
                Work::Node(n) => {
                    r.flags[n as usize] &= !QUEUED;
                    r.process_node(n);
                }
                Work::Store(s) => {
                    r.queued_store[s as usize] = false;
                    r.process_store(s);
                }
                Work::Spread(n) => {
                    r.flags[n as usize] &= !QUEUED_SPREAD;
                    r.spread(n);
                }
            }
        }
        let bound = Bound {
            facts: r.facts,
            visits: r.visits,
            capped,
            capped_values: r.capped_values,
        };
        let buffers = Buffers {
            facts: NodeFacts::default(),
            flags: r.flags,
            unions: r.unions,
            dyn_deps: r.dyn_deps,
            linked: r.linked,
            queue: r.queue,
            queued_store: r.queued_store,
        };
        (bound, buffers)
    }

    /// Grow the per-node arrays to hold node `n` (slots are created while binding). The facts
    /// grow to exactly `n + 1`: their length is part of the round's result. The other arrays
    /// may be longer already.
    fn ensure(&mut self, n: u32) {
        let need = n as usize + 1;
        if self.facts.len() >= need {
            return;
        }
        let room = room_for(need);
        self.facts.grow(need, room);
        let old = self.flags.len();
        if old < need {
            grow_to(&mut self.flags, need, room, 0);
            for &k in &self.late_typed {
                if (old..need).contains(&(k as usize)) {
                    self.flags[k as usize] |= TYPED;
                }
            }
        }
        self.unions.grow(need, room);
        self.dyn_deps.grow(need, room);
    }

    fn push(&mut self, w: Work) {
        match w {
            Work::Node(n) => {
                self.ensure(n);
                let f = &mut self.flags[n as usize];
                if *f & QUEUED == 0 {
                    *f |= QUEUED;
                    self.queue.push_back(w);
                }
            }
            Work::Spread(n) => {
                self.ensure(n);
                let f = &mut self.flags[n as usize];
                if *f & QUEUED_SPREAD == 0 {
                    *f |= QUEUED_SPREAD;
                    self.queue.push_back(w);
                }
            }
            Work::Store(s) => {
                if let Some(q) = self.queued_store.get_mut(s as usize)
                    && !*q
                {
                    *q = true;
                    self.queue.push_back(w);
                }
            }
        }
    }

    /// Recompute `dst` whenever `src` changes. Costs one hash lookup, however many sources
    /// `dst` has.
    fn add_dep(&mut self, src: u32, dst: u32) {
        self.ensure(src.max(dst));
        if self.dyn_deps.add(src, dst) {
            self.flags[src as usize] |= HAS_DYN_DEPS;
        }
    }

    /// Add a union edge `src -> dst` and apply it now. False when it existed.
    fn add_union(&mut self, dst: u32, src: u32) -> bool {
        self.ensure(dst.max(src));
        if !self.unions.add(src, dst) {
            return false;
        }
        self.flags[src as usize] |= FEEDS_UNION;
        self.flags[dst as usize] |= HAS_UNION;
        self.union_into(dst, src);
        true
    }

    fn is_typed(&self, n: u32) -> bool {
        match self.flags.get(n as usize) {
            Some(f) => f & TYPED != 0,
            None => self.typed.contains_key(&n),
        }
    }

    /// Merge the facts of `src` into `dst` (a parameter typed by a rule or annotation keeps
    /// its type).
    fn union_into(&mut self, dst: u32, src: u32) {
        if self.is_typed(dst) {
            return;
        }
        self.ensure(dst.max(src));
        if self.facts[src as usize].is_empty() {
            return;
        }
        let (changed, capped) = self.facts.merge_node(dst, src, self.env.cap());
        self.settle(dst, changed, capped);
    }

    /// After a merge into `n`: count it once if it reached the cap, and spread it if it grew.
    fn settle(&mut self, n: u32, changed: bool, capped: bool) {
        if capped {
            let f = &mut self.flags[n as usize];
            if *f & CAPPED == 0 {
                *f |= CAPPED;
                self.capped_values += 1;
            }
        }
        if changed {
            self.notify(n);
        }
    }

    /// `n`'s facts grew: recompute what depends on them and spread them along union edges.
    ///
    /// The flags say which of the lists below are not empty, so a node with none of them costs
    /// no look at the lists.
    fn notify(&mut self, n: u32) {
        let st = self.st;
        let f = self.flags[n as usize];
        if f & HAS_DEPS != 0 {
            for &d in st.deps.get(n) {
                self.push(Work::Node(d));
            }
        }
        if f & HAS_STORE_DEPS != 0 {
            let from = st.store_deps.partition_point(|&(base, _)| base < n);
            for &(_, s) in st.store_deps[from..].iter().take_while(|&&(b, _)| b == n) {
                self.push(Work::Store(s));
            }
        }
        if f & HAS_RES_DEPS != 0 {
            let from = st.res_deps.partition_point(|&(src, _)| src < n);
            for &(_, d) in st.res_deps[from..].iter().take_while(|&&(s, _)| s == n) {
                self.push(Work::Node(d));
            }
        }
        if f & HAS_DYN_DEPS != 0 {
            let mut next = self.dyn_deps.first(n);
            while let Some(at) = next {
                let (d, after) = self.dyn_deps.step(n, at);
                self.push(Work::Node(d));
                next = after;
            }
        }
        if f & FEEDS_UNION != 0 {
            self.push(Work::Spread(n));
        }
    }

    /// Merge `n`'s facts into every node it feeds by a union edge.
    fn spread(&mut self, n: u32) {
        // Merging queues work and adds no edge.
        let mut next = self.unions.first(n);
        while let Some(at) = next {
            let (d, after) = self.unions.step(n, at);
            self.union_into(d, n);
            next = after;
        }
    }

    /// Facts are computed with one more than the per-value cap, so the final merge into a
    /// value's facts sees (and counts) a value whose facts overflow.
    fn work_cap(&self) -> usize {
        self.env.cap().saturating_add(1)
    }

    fn process_node(&mut self, n: u32) {
        let cap = self.env.cap();
        if let Some(slot) = self.t.node_slot(n) {
            let (changed, capped) = match self.t.slots.static_facts(slot) {
                Some(known) => self.facts.merge(n, known, cap),
                None => (false, false),
            };
            self.settle(n, changed, capped);
            return;
        }
        self.out.clear();
        Cx {
            env: self.env,
            st: self.st,
            typed: self.typed,
            facts: &self.facts,
            flags: &self.flags,
            empty: &self.empty,
            t: &mut *self.t,
            element_name: &mut self.element_name,
        }
        .value(n, &mut self.out);
        for i in 0..self.out.deps.len() {
            let src = self.out.deps[i];
            self.add_dep(src, n);
        }
        if let Some((gc, recv_class)) = self.out.call {
            for i in 0..self.out.links.len() {
                let (t, kind) = self.out.links[i];
                self.link(gc, t, kind, n, recv_class);
            }
        }
        let st = self.st;
        if self.flags[n as usize] & VAR_ANN != 0
            && let Some(va) = st.var_ann.get(&n)
        {
            let work_cap = self.work_cap();
            self.out.facts.merge(va, work_cap);
        }
        // A value with no facts of its own and nothing feeding it is of unknown origin.
        if self.out.facts.is_empty()
            && self.flags[n as usize] & HAS_UNION == 0
            && self.facts[n as usize].is_empty()
        {
            self.out.facts.add_path(UNKNOWN, cap);
        }
        let (changed, capped) = self.facts.merge(n, &self.out.facts, cap);
        self.settle(n, changed, capped);
    }

    fn link(&mut self, gc: u32, t: u32, kind: TargetKind, result: u32, recv_class: bool) {
        if !self.linked.insert((gc, t)) {
            return;
        }
        let st = self.st;
        let map = arg_map_for(self.env, st, gc, t, kind, recv_class);
        for &(a, p) in &map.args {
            if self.add_union(p, a) {
                self.push(Work::Node(p));
            }
        }
        // `this` of a function without a class (an object-literal method, or a function stored
        // on an object) is whatever it is called on. A class method's `this` is an instance of
        // its class already.
        if st.this_class[t as usize].is_none() {
            let arrows = &st.arrow_this[t as usize];
            let lexical = map
                .recv_nodes
                .iter()
                .flat_map(|&r| arrows.iter().map(move |&a| (r, a)));
            for (r, p) in map.receiver.iter().copied().chain(lexical) {
                if self.add_union(p, r) {
                    self.push(Work::Node(p));
                }
            }
        }
        if kind != TargetKind::Ctor {
            let prog = self.env.prog;
            for &r in prog.returned(t) {
                if let Some(rn) = prog.node(t, r) {
                    self.add_union(result, rn);
                }
            }
        }
    }

    fn process_store(&mut self, s: u32) {
        // Only the reads before the store that replaces it see it (`Cx::field`).
        if self.st.overwrites.is_replaced(s) {
            return;
        }
        let env = self.env;
        let prog = env.prog;
        let st = prog.store(s);
        let g = prog.store_fn[s as usize];
        let Some(vn) = prog.node(g, st.value) else {
            return;
        };
        let bn = match &st.target {
            StoreTarget::Field { base, .. } | StoreTarget::Index { base, .. } => {
                prog.node(g, *base)
            }
            _ => return,
        };
        let Some(bn) = bn else { return };
        // A slice assignment puts the elements of a list literal at their positions
        // (`insertions`); any other store one value under one name.
        let placed: crate::insertions::Placed = match &st.target {
            StoreTarget::Field { name, .. } => smallvec::smallvec![(name.to_string(), vn)],
            _ => crate::insertions::slice_store(env, g, st)
                .unwrap_or_else(|| smallvec::smallvec![(ELEMENT.to_string(), vn)]),
        };
        for (name, vn) in placed {
            self.store_under(bn, &name, vn);
        }
    }

    /// Store value `vn` into field `name` of base `bn`: the base's own slot and the slots of
    /// the objects it may be.
    fn store_under(&mut self, bn: u32, name: &str, vn: u32) {
        let name_id = self.t.names.intern(name);
        let st = self.st;
        let mut keys: SmallVec<[SlotKey; 4]> = SmallVec::new();
        keys.push(SlotKey::Local {
            base: bn,
            name: name_id,
        });
        for e in &self.facts.get(bn as usize).unwrap_or(&self.empty).ents {
            match *e {
                Ent::Instance { class, .. } | Ent::Class(class) => {
                    let comp = st.h.comp[class as usize];
                    keys.push(SlotKey::Class {
                        comp,
                        name: name_id,
                    });
                }
                Ent::Obj(o) => keys.push(SlotKey::Obj {
                    node: o,
                    name: name_id,
                }),
                Ent::Module(mm) => keys.push(SlotKey::Global {
                    module: mm,
                    name: name_id,
                }),
                Ent::Func(_) => {}
            }
        }
        for k in keys {
            let (slot, existed) = match self.t.slots.get(&k) {
                Some(slot) => (slot, true),
                None => (self.t.slots.get_or_create(k), false),
            };
            let sn = self.t.slot_node(slot);
            self.ensure(sn);
            if !existed && let SlotKey::Local { base, name } = k {
                for r in st.local_reads.of(base, name) {
                    self.add_dep(sn, r);
                    self.push(Work::Node(r));
                }
            }
            if self.add_union(sn, vn) {
                self.push(Work::Node(sn));
            }
        }
    }
}

/// What one value's computation reads (facts and flags of the round, the static facts) and
/// the tables it extends. It changes nothing else: what it finds goes into a [`Computed`].
struct Cx<'c, 'p, 'a> {
    env: &'c Env<'p, 'a>,
    st: &'c Static,
    typed: &'c FxHashMap<u32, Facts>,
    facts: &'c NodeFacts,
    flags: &'c [Flags],
    empty: &'c Facts,
    t: &'c mut Tables,
    element_name: &'c mut Option<u32>,
}

impl<'c> Cx<'c, '_, '_> {
    /// The facts of a node (empty for a node the round has not reached).
    #[inline]
    fn fx(&self, n: u32) -> &'c Facts {
        self.facts.get(n as usize).unwrap_or(self.empty)
    }

    fn has_union(&self, n: u32) -> bool {
        self.flags
            .get(n as usize)
            .is_some_and(|f| f & HAS_UNION != 0)
    }

    fn canon(&mut self, fam: Option<LangFamily>, p: PathId) -> PathId {
        match fam {
            Some(f) => self.t.paths.canonical(self.env.specs, f, p),
            None => p,
        }
    }

    fn element_name(&mut self) -> u32 {
        match *self.element_name {
            Some(id) => id,
            None => {
                let id = self.t.names.intern(ELEMENT);
                *self.element_name = Some(id);
                id
            }
        }
    }

    /// The own facts of value node `n` (computed with one more than the per-value cap), from
    /// its decoded [`Op`] when there is one.
    fn value(&mut self, n: u32, out: &mut Computed) {
        let st = self.st;
        let Some(&op) = st.round.ops.get(n as usize) else {
            return self.value_from_ir(n, out);
        };
        let cap = self.env.cap().saturating_add(1);
        match op.code {
            Code::Ir => self.value_from_ir(n, out),
            Code::Unknown => {
                out.facts.add_path(UNKNOWN, cap);
            }
            Code::Resolved => {
                if let Some(r) = st.res.get(&n) {
                    out.facts.merge(&r.facts, cap);
                    for &rn in &r.nodes {
                        out.facts.merge(self.fx(rn), cap);
                    }
                }
            }
            Code::Func => {
                if op.a != NONE {
                    out.facts.add_ent(Ent::Func(op.a), cap);
                }
            }
            Code::Class => {
                if op.a != NONE {
                    out.facts.add_ent(Ent::Class(op.a), cap);
                    out.facts.merge(&st.h.ext[op.a as usize], cap);
                }
            }
            Code::Inputs => {
                for &i in st.round.inputs_of(&op) {
                    out.facts.merge(self.fx(i), cap);
                }
            }
            Code::Call => {
                if op.a != NONE {
                    self.call(op.a, out);
                }
            }
            Code::Field => {
                if op.a != NONE {
                    let name = Some(op.b).filter(|&name| name != NONE);
                    self.field(n, op.a, name, op.fam, out);
                }
            }
            Code::Index => {
                if op.a != NONE {
                    self.element(op.a, op.fam, true, out);
                }
            }
            Code::Object => {
                out.facts.add_ent(Ent::Obj(n), cap);
                out.facts.add_path(UNKNOWN, cap);
            }
            Code::Same => {
                if op.a != NONE {
                    out.facts.merge(self.fx(op.a), cap);
                }
            }
        }
    }

    /// [`Cx::value`] read from the IR.
    fn value_from_ir(&mut self, n: u32, out: &mut Computed) {
        let env = self.env;
        let prog = env.prog;
        let st = self.st;
        let cap = env.cap().saturating_add(1);
        let Some(v) = prog.value(n) else {
            return;
        };
        let g = prog.value_fn[n as usize];
        let func = prog.func(g);
        let m = prog.fn_module(g);
        let fam = prog.fam[m as usize];
        let node = |id: u32| prog.node(g, id);
        match &v.kind {
            ValueKind::Param { param } => {
                if self.flags.get(n as usize).is_some_and(|f| f & TYPED != 0)
                    && let Some(t) = self.typed.get(&n)
                {
                    out.facts.merge(t, cap);
                    return;
                }
                if let Some(p) = func.params.get(*param as usize) {
                    if p.kind == ParamKind::Receiver
                        && let Some(c) = func.class.and_then(|c| prog.gclass(m, c))
                    {
                        if func.kind == FunctionKind::ClassMethod {
                            out.facts.add_ent(Ent::Class(c), cap);
                        } else {
                            out.facts.merge(&st.h.instance_facts(c, false, cap), cap);
                        }
                        return;
                    }
                    if let Some(d) = prog.param_default_node(g, p) {
                        out.facts.merge(self.fx(d), cap);
                    }
                }
                if !self.has_union(n) && out.facts.is_empty() {
                    out.facts.add_path(UNKNOWN, cap);
                }
            }
            ValueKind::This => {
                if let Some(c) = st.this_class[g as usize] {
                    out.facts.merge(&st.h.instance_facts(c, false, cap), cap);
                }
            }
            ValueKind::Super => {
                let c = func
                    .class
                    .and_then(|c| prog.gclass(m, c))
                    .or_else(|| st.this_class[g as usize]);
                if let Some(c) = c {
                    for &b in &st.h.bases[c as usize] {
                        out.facts.add_ent(Ent::Class(b), cap);
                    }
                    for &p in &st.h.ext[c as usize].paths {
                        out.facts.add_path(p, cap);
                    }
                }
            }
            ValueKind::Const { .. }
            | ValueKind::Concat { .. }
            | ValueKind::Op { .. }
            | ValueKind::Unknown { .. } => {
                out.facts.add_path(UNKNOWN, cap);
            }
            ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
                if let Some(r) = st.res.get(&n) {
                    out.facts.merge(&r.facts, cap);
                    for &rn in &r.nodes {
                        out.facts.merge(self.fx(rn), cap);
                    }
                }
            }
            ValueKind::Func { func: fid } => {
                if let Some(t) = prog.gfn(m, *fid) {
                    out.facts.add_ent(Ent::Func(t), cap);
                }
            }
            ValueKind::Class { class } => {
                if let Some(c) = prog.gclass(m, *class) {
                    out.facts.add_ent(Ent::Class(c), cap);
                    // Attributes a class inherits from an external base keep that base's
                    // paths (`Model.objects` of a subclass is `<base>.objects`).
                    out.facts.merge(&st.h.ext[c as usize], cap);
                }
            }
            ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                for &i in inputs {
                    if let Some(inn) = node(i) {
                        out.facts.merge(self.fx(inn), cap);
                    }
                }
            }
            ValueKind::Call { call } => {
                if let Some(gc) = prog.gcall(g, *call) {
                    self.call(gc, out);
                }
            }
            ValueKind::Field { base, .. } => {
                if let Some(bn) = node(*base) {
                    let name = self.t.names.lookup(field_name(prog, n));
                    self.field(n, bn, name, fam, out);
                }
            }
            ValueKind::Index { base, .. } => {
                if let Some(bn) = node(*base) {
                    self.element(bn, fam, true, out);
                }
            }
            ValueKind::Container { .. } => {
                // A literal has no library origin: its methods are `?.name`, which pattern
                // rows such as `**.append` match.
                out.facts.add_ent(Ent::Obj(n), cap);
                out.facts.add_path(UNKNOWN, cap);
            }
            ValueKind::Await { value }
            | ValueKind::Spread { value }
            | ValueKind::Checked { value, .. } => {
                if let Some(x) = node(*value) {
                    out.facts.merge(self.fx(x), cap);
                }
            }
            ValueKind::Iter { iterable } => {
                if let Some(x) = node(*iterable) {
                    self.element(x, fam, false, out);
                    if let Some(ValueKind::Container { entries, .. }) =
                        prog.value(x).map(|v| &v.kind)
                    {
                        for e in entries {
                            if e.key.is_none()
                                && let Some(en) = node(e.value)
                            {
                                out.facts.merge(self.fx(en), cap);
                            }
                        }
                    }
                }
            }
            ValueKind::Unpack { base, index } => {
                if let Some(x) = node(*base) {
                    let entry = match prog.value(x).map(|v| &v.kind) {
                        Some(ValueKind::Container { entries, .. }) => entries
                            .iter()
                            .filter(|e| e.key.is_none())
                            .nth(*index as usize)
                            .and_then(|e| node(e.value)),
                        _ => None,
                    };
                    match entry {
                        Some(en) => {
                            out.deps.push(en);
                            out.facts.merge(self.fx(en), cap);
                        }
                        None => self.element(x, fam, false, out),
                    }
                }
            }
        }
    }

    /// An element of `base`. With `any_entry` (`base[key]` with a key of unknown value), every
    /// entry of a container literal the base may be, and every element stored into it, may
    /// be read: a dispatch table `HANDLERS[name](req)` resolves to its functions.
    fn element(&mut self, base: u32, fam: Option<LangFamily>, any_entry: bool, out: &mut Computed) {
        let prog = self.env.prog;
        let cap = self.env.cap().saturating_add(1);
        let bf = self.fx(base);
        for &p in &bf.paths {
            if let Some(np) = self.t.paths.element(p) {
                let np = self.canon(fam, np);
                out.facts.add_path(np, cap);
            }
        }
        let name = self.element_name();
        let mut from: SmallVec<[u32; 8]> = SmallVec::new();
        if let Some(s) = self.t.slots.get(&SlotKey::Local { base, name }) {
            from.push(self.t.slot_node(s));
        }
        if any_entry {
            for e in bf.ents.iter().copied() {
                let Ent::Obj(o) = e else { continue };
                if let Some(ValueKind::Container { entries, .. }) = prog.value(o).map(|v| &v.kind)
                    && let Some(&og) = prog.value_fn.get(o as usize)
                {
                    from.extend(entries.iter().filter_map(|en| prog.node(og, en.value)));
                }
                let s = self.t.slots.get_or_create(SlotKey::Obj { node: o, name });
                from.push(self.t.slot_node(s));
            }
        }
        for src in from {
            out.deps.push(src);
            out.facts.merge(self.fx(src), cap);
        }
    }

    /// The facts of field read `n` of `base`; `known` is the id of its name. Field names are
    /// interned with the static facts, and the name itself is read from the IR only when a path
    /// is derived for the first time or an entity needs it.
    fn field(
        &mut self,
        n: u32,
        base: u32,
        known: Option<u32>,
        fam: Option<LangFamily>,
        out: &mut Computed,
    ) {
        let env = self.env;
        let prog = env.prog;
        let st = self.st;
        let cap = env.cap().saturating_add(1);
        let bf = self.fx(base);
        let name = || field_name(prog, n);
        for &p in &bf.paths {
            let np = match known {
                Some(id) => self.t.paths.member_canonical(env.specs, fam, p, id, name),
                None => self.t.paths.append(p, name()).map(|np| self.canon(fam, np)),
            };
            if let Some(np) = np {
                out.facts.add_path(np, cap);
                // `import a` then `a.b`: a submodule of the scan (by dotted suffix, like
                // imports), even when `a` itself is not a module of the scan.
                if fam == Some(LangFamily::Python)
                    && !self.t.paths.is_unknown_rooted(np)
                    && self.t.is_py_suffix(env, np)
                {
                    let spec = self.t.paths.get(np).to_string();
                    let m = prog.fn_module(prog.value_fn[n as usize]);
                    for md in self.t.py_modules(env, &spec, m) {
                        out.facts.add_ent(Ent::Module(md), cap);
                    }
                }
            }
        }
        let name_id = match known {
            Some(id) => id,
            None => self.t.names.intern(name()),
        };
        let mut from: SmallVec<[u32; 8]> = SmallVec::new();
        for e in bf.ents.iter().copied() {
            match e {
                Ent::Module(mm) => {
                    match self.t.member_cached(mm, name_id) {
                        Some(r) => {
                            out.facts.merge(&r.facts, cap);
                            from.extend(r.nodes.iter().copied());
                        }
                        None => {
                            let r = self.t.resolve_member(env, mm, name(), 0);
                            out.facts.merge(&r.facts, cap);
                            from.extend(r.nodes);
                        }
                    }
                    // Names other modules assign on this module object (`mod.x = v`).
                    let s = self.t.slots.get_or_create(SlotKey::Global {
                        module: mm,
                        name: name_id,
                    });
                    from.push(self.t.slot_node(s));
                }
                Ent::Class(c) => {
                    if let Some(t) = st.h.lookup(c, name_id) {
                        out.facts.add_ent(Ent::Func(t), cap);
                    }
                    // A class attribute inherited from a library base class
                    // (`Article.objects` of a `models.Model` subclass) has that base's path.
                    for &p in &st.h.ext[c as usize].paths {
                        let np = self
                            .t
                            .paths
                            .member_canonical(env.specs, fam, p, name_id, name);
                        if let Some(np) = np {
                            out.facts.add_path(np, cap);
                        }
                    }
                    let comp = st.h.comp[c as usize];
                    let s = self.t.slots.get_or_create(SlotKey::Class {
                        comp,
                        name: name_id,
                    });
                    from.push(self.t.slot_node(s));
                }
                Ent::Instance { class, exact } => {
                    for t in st.h.dispatch(class, exact, name_id) {
                        out.facts.add_ent(Ent::Func(t), cap);
                    }
                    let comp = st.h.comp[class as usize];
                    let s = self.t.slots.get_or_create(SlotKey::Class {
                        comp,
                        name: name_id,
                    });
                    from.push(self.t.slot_node(s));
                }
                Ent::Obj(o) => {
                    if let Some(ValueKind::Container { container, entries }) =
                        prog.value(o).map(|v| &v.kind)
                    {
                        let og = prog.value_fn[o as usize];
                        for i in entries_read_by(*container, entries, name()) {
                            if let Some(en) = entries.get(i).and_then(|e| prog.node(og, e.value)) {
                                from.push(en);
                            }
                        }
                    }
                    let s = self.t.slots.get_or_create(SlotKey::Obj {
                        node: o,
                        name: name_id,
                    });
                    from.push(self.t.slot_node(s));
                }
                Ent::Func(_) => {}
            }
        }
        if let Some(s) = self.t.slots.get(&SlotKey::Local {
            base,
            name: name_id,
        }) {
            from.push(self.t.slot_node(s));
        }
        from.extend_from_slice(st.overwrites.seen_by(n));
        for src in from {
            out.deps.push(src);
            out.facts.merge(self.fx(src), cap);
        }
    }

    /// The facts of the result of call `gc`, from its decoded [`CallOp`] (or the IR).
    fn call(&mut self, gc: u32, out: &mut Computed) {
        let env = self.env;
        let st = self.st;
        let cap = env.cap().saturating_add(1);
        let c = match st.round.calls.get(gc as usize) {
            Some(&c) => c,
            None => {
                let prog = env.prog;
                decode_call(prog, prog.call_fn[gc as usize], prog.call(gc))
            }
        };
        let fam = c.fam;
        if c.callee == NONE {
            return;
        }
        let cf = self.fx(c.callee);
        if !c.jsx {
            for &p in &cf.paths {
                if let Some(np) = self.t.paths.call(p) {
                    let np = self.canon(fam, np);
                    out.facts.add_path(np, cap);
                }
            }
        }
        let recv_class = c.receiver != NONE && has_class(self.fx(c.receiver));
        let mut targets: SmallVec<[(u32, TargetKind); 4]> = SmallVec::new();
        direct_targets_into(&st.h, &self.t.names, cf, fam, &mut targets);
        let mut internal = false;
        for &(t, kind) in &targets {
            internal = true;
            if kind == TargetKind::Ctor {
                continue;
            }
            if let Some(ra) = st.ret_ann.get(&t) {
                out.facts.merge(ra, cap);
            }
            out.links.push((t, kind));
        }
        for e in cf.ents.iter().copied() {
            if let Ent::Class(c) = e {
                internal = true;
                out.facts.merge(&st.h.instance_facts(c, true, cap), cap);
                if let Some(ctor) = st.h.constructor(c) {
                    out.links.push((ctor, TargetKind::Ctor));
                }
            }
        }
        // A decorator application whose decorator is not code of the scan: the decorated name
        // keeps referring to the decorated function or class (the usual contract of a
        // decorator), so calls through it still resolve.
        if c.decorator && !internal && c.first_arg != NONE {
            out.deps.push(c.first_arg);
            out.facts.merge(self.fx(c.first_arg), cap);
        }
        if !c.decorator && !c.jsx && !internal && c.first_arg != NONE {
            self.function_run_by_result(fam, cf, c.first_arg, out);
        }
        out.call = Some((gc, recv_class));
    }

    /// The API paths of a library function that the result of a call runs
    /// (`const run = util.promisify(child_process.exec)`): a call of `run` is a call of that
    /// function, with the same arguments. `callee` is what is known of the function called, and
    /// `function` the node of its argument.
    ///
    /// A function of the scan is not taken over: it answers through its callback, which a call
    /// of the result does not show, and not with what it returns. Neither is a function that
    /// the callers of the code here choose ([`given_by_callers`]). A parameter holds what all of
    /// them pass, so a helper that wraps `exec` for one caller and a harmless function for
    /// another would run both for each.
    fn function_run_by_result(
        &mut self,
        fam: Option<LangFamily>,
        callee: &Facts,
        function: u32,
        out: &mut Computed,
    ) {
        let Some(fam) = fam else {
            return;
        };
        let (specs, prog, st) = (self.env.specs, self.env.prog, self.st);
        let cap = self.env.cap().saturating_add(1);
        for &wrapper in &callee.paths {
            let t = &mut *self.t;
            let rows = t.run_functions.get(&t.paths, fam, wrapper, |path| {
                let row = specs.value_check(fam, path);
                row.filter(|r| r.runs_function()).map(|_| ())
            });
            if rows.is_empty() {
                continue;
            }
            let given = t
                .given_by_callers
                .get_or_insert_with(|| given_by_callers(prog, st));
            if given.get(function as usize).copied().unwrap_or(false) {
                return;
            }
            out.deps.push(function);
            for &p in &self.fx(function).paths {
                let paths = &self.t.paths;
                if p != UNKNOWN && specs.runs_function(fam, paths.get(wrapper), paths.get(p)) {
                    out.facts.add_path(p, cap);
                }
            }
        }
    }
}

/// Per value node: whether the callers of a function choose what the value holds. They choose its
/// parameters and its `this`, so also what is read from these and a value that may be one of
/// them, in the function itself and in the functions inside it. The code alone decides this: the
/// answer is the same however far binding has come.
fn given_by_callers(prog: &Program<'_>, st: &Static) -> Vec<bool> {
    // What a call gives back is up to the function it runs.
    let is_call = |n: u32| {
        prog.value(n)
            .is_some_and(|v| matches!(v.kind, ValueKind::Call { .. }))
    };
    let mut given = vec![false; prog.n_values as usize];
    let mut found: Vec<u32> = Vec::new();
    for g in 0..prog.fns.len() as u32 {
        let params = prog.func(g).params.iter();
        found.extend(params.filter_map(|p| prog.node(g, p.value)));
        found.extend(st.this_nodes[g as usize].iter().copied());
    }
    while let Some(n) = found.pop() {
        match given.get_mut(n as usize) {
            Some(known) if !*known => *known = true,
            _ => continue,
        }
        found.extend(st.deps.get(n).iter().copied().filter(|&d| !is_call(d)));
        // The functions inside this one read its variables by name.
        let first = st.res_deps.partition_point(|&(src, _)| src < n);
        let readers = st.res_deps[first..]
            .iter()
            .take_while(|&&(src, _)| src == n);
        found.extend(readers.map(|&(_, reader)| reader));
    }
    given
}

/// Internal targets of a call given its callee's facts: functions, and constructors of
/// classes. Sorted and unique.
pub(crate) fn direct_targets(
    h: &Hierarchy,
    names: &crate::facts::NameTable,
    callee: &Facts,
    fam: Option<LangFamily>,
) -> Vec<(u32, TargetKind)> {
    let mut out: SmallVec<[(u32, TargetKind); 4]> = SmallVec::new();
    direct_targets_into(h, names, callee, fam, &mut out);
    out.into_vec()
}

/// [`direct_targets`] into a reused buffer.
fn direct_targets_into(
    h: &Hierarchy,
    names: &crate::facts::NameTable,
    callee: &Facts,
    fam: Option<LangFamily>,
    out: &mut SmallVec<[(u32, TargetKind); 4]>,
) {
    out.clear();
    for e in &callee.ents {
        match *e {
            Ent::Func(t) => out.push((t, TargetKind::Direct)),
            Ent::Class(c) => {
                if let Some(ctor) = h.constructor(c) {
                    out.push((ctor, TargetKind::Ctor));
                }
            }
            Ent::Instance { class, .. } => {
                if fam == Some(LangFamily::Python)
                    && let Some(name) = names.lookup("__call__")
                    && let Some(t) = h.lookup(class, name)
                {
                    out.push((t, TargetKind::Direct));
                }
            }
            _ => {}
        }
    }
    out.sort_unstable();
    out.dedup();
}

/// Map a call's arguments to a target's parameters.
///
/// * The receiver of a method call binds the target's receiver parameter (Python `self`/`cls`)
///   or its `this` values, unless the call goes through the class object (`C.m(obj, x)`).
/// * A constructor call skips the receiver parameter: the new object is the receiver.
/// * Positional arguments fill positional parameters in order; the rest go to `*args`.
/// * Keyword arguments match by name; unmatched ones go to `**kwargs`.
/// * A positional spread may fill every remaining positional parameter; a keyword spread every
///   named one.
pub(crate) fn arg_map(
    env: &Env<'_, '_>,
    st: &Static,
    gc: u32,
    t: u32,
    kind: TargetKind,
    recv_facts: Option<&Facts>,
) -> ArgMap {
    arg_map_for(env, st, gc, t, kind, recv_facts.is_some_and(has_class))
}

/// [`arg_map`] knowing only what it reads of the receiver's facts: whether the receiver may be
/// a class object (`recv_class`).
fn arg_map_for(
    env: &Env<'_, '_>,
    st: &Static,
    gc: u32,
    t: u32,
    kind: TargetKind,
    recv_class: bool,
) -> ArgMap {
    let prog = env.prog;
    let call = prog.call(gc);
    let g = prog.call_fn[gc as usize];
    let f = prog.func(t);
    let mut out = ArgMap::default();
    let has_recv_param = f
        .params
        .first()
        .is_some_and(|p| p.kind == ParamKind::Receiver);
    // `super().m(x)` and `super.m(x)` are bound calls on the current object, even though
    // `super` resolves to the base class.
    let recv_is_super = call
        .receiver
        .and_then(|r| prog.node(g, r))
        .and_then(|n| prog.value(n))
        .is_some_and(|v| matches!(v.kind, ValueKind::Super));
    let via_class = !recv_is_super && recv_class && f.kind == FunctionKind::Method;
    // A JavaScript function expression called as a method (`obj.f = function () {...}`) runs
    // on its receiver too; only functions that use `this` care.
    let function_with_this = f.kind == FunctionKind::Function
        && !(st.this_nodes[t as usize].is_empty() && st.arrow_this[t as usize].is_empty());
    let bind_recv = kind == TargetKind::Direct
        && call.receiver.is_some()
        && f.kind != FunctionKind::StaticMethod
        && !via_class
        && (is_method_kind(f.kind) || has_recv_param || function_with_this);
    let skip_recv_param = has_recv_param && (bind_recv || kind == TargetKind::Ctor);
    if bind_recv {
        // The object the target runs on: the receiver, or for `super` the caller's own one.
        let mut recv_nodes: SmallVec<[u32; 2]> = SmallVec::new();
        if recv_is_super {
            let caller = prog.func(g);
            match caller.params.first() {
                Some(p) if p.kind == ParamKind::Receiver => {
                    recv_nodes.extend(prog.node(g, p.value));
                }
                _ => recv_nodes.extend(st.this_nodes[g as usize].iter().copied()),
            }
        } else {
            recv_nodes.extend(call.receiver.and_then(|r| prog.node(g, r)));
        }
        for &rn in &recv_nodes {
            if has_recv_param {
                if let Some(pn) = prog.node(t, f.params[0].value) {
                    out.receiver.push((rn, pn));
                }
            } else {
                for &tn in &st.this_nodes[t as usize] {
                    out.receiver.push((rn, tn));
                }
            }
        }
        out.recv_nodes = recv_nodes;
    }
    let positional: SmallVec<[usize; 8]> = f
        .params
        .iter()
        .enumerate()
        .filter(|(i, p)| {
            (p.kind == ParamKind::Positional || (p.kind == ParamKind::Receiver && !skip_recv_param))
                && !(*i == 0 && skip_recv_param)
        })
        .map(|(i, _)| i)
        .collect();
    let varargs = f.params.iter().position(|p| p.kind == ParamKind::VarArgs);
    let kwargs = f.params.iter().position(|p| p.kind == ParamKind::KwArgs);
    let pnode = |i: usize| f.params.get(i).and_then(|p| prog.node(t, p.value));
    let mut pos = 0usize;
    for a in &call.args {
        let Some(an) = prog.node(g, a.value) else {
            continue;
        };
        let mut targets: SmallVec<[usize; 4]> = SmallVec::new();
        match (&a.keyword, a.spread) {
            (Some(k), _) => {
                match f.params.iter().position(|p| {
                    &p.name == k && matches!(p.kind, ParamKind::Positional | ParamKind::KeywordOnly)
                }) {
                    Some(i) => targets.push(i),
                    None => targets.extend(kwargs),
                }
            }
            (None, Some(hunterkai_ir::SpreadKind::Positional)) => {
                targets.extend(positional.iter().skip(pos).copied());
                targets.extend(varargs);
                pos = positional.len();
            }
            (None, Some(hunterkai_ir::SpreadKind::Keyword)) => {
                targets.extend(positional.iter().skip(pos).copied());
                for (i, p) in f.params.iter().enumerate() {
                    if p.kind == ParamKind::KeywordOnly {
                        targets.push(i);
                    }
                }
                targets.extend(kwargs);
            }
            (None, None) => {
                match positional.get(pos) {
                    Some(&i) => targets.push(i),
                    None => targets.extend(varargs),
                }
                pos += 1;
            }
        }
        for i in targets {
            if let Some(pn) = pnode(i) {
                out.args.push((an, pn));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_reads_are_found_by_base_and_name() {
        let t = FieldReads::new(vec![(4, 1, 9), (2, 7, 5), (4, 0, 8), (4, 1, 6), (9, 1, 3)]);
        let of = |base, name| t.of(base, name).collect::<Vec<u32>>();
        assert_eq!(of(4, 1), [6, 9]);
        assert_eq!(of(4, 0), [8]);
        assert_eq!(of(9, 1), [3]);
        assert_eq!(t.of(4, 1).len(), 2);
        for (base, name) in [(4, 2), (3, 1), (0, 0), (u32::MAX, u32::MAX)] {
            assert!(of(base, name).is_empty());
        }
        let all: Vec<(u32, u32)> = t.iter().collect();
        assert_eq!(all, [(2, 5), (4, 8), (4, 6), (4, 9), (9, 3)]);
        assert_eq!(FieldReads::default().of(0, 0).len(), 0);
    }
    use crate::testkit::{ModuleBuilder, lit, specs, val};
    use crate::{FlowOptions, FlowResult};
    use hunterkai_ir::Module;

    /// A route pack over made-up library names: a callback rule types handler parameters, so
    /// binding runs a second round.
    const PACK: &str = r#"
pack: t-bind
family: js
version: 1
types:
  - id: t.bind.app
    path: webfw()
    type: webfw.Application
callbacks:
  - id: t.bind.route
    path: "webfw.Application.get"
    callbacks_from: 1
    params:
      - index: 0
        type: webfw.Request
    route_arg: 0
sources:
  - id: t.bind.query
    path: "webfw.Request.query"
sinks:
  - id: t.bind.run
    path: sqldb.run
    class: sql-injection
    fix_note: sql-parameterize
"#;

    /// `n` JavaScript modules, each with a class keeping a client in a field, a helper that
    /// builds SQL and calls the previous module's helper, a dispatch table of helpers and a
    /// route handler that sends request data through all of them.
    fn program(n: usize) -> Vec<Module> {
        let mut out = Vec::new();
        for i in 0..n {
            let mut m = ModuleBuilder::js(&format!("src/m{i}.js"));
            let wf = m.import_default("webfw", "webfw");
            let db = m.import_default("sqldb", "sqldb");
            let prev = (i > 0).then(|| m.import_named("prev", &format!("./m{}", i - 1), "helper"));
            let store = m.class("Store", &[]);
            let ctor = m.method(store, "constructor", &["c"]);
            {
                let mut b = m.f(ctor);
                let this = b.this();
                let c = b.param(0);
                b.store_field(this, "conn", c);
            }
            let save = m.method(store, "save", &["x"]);
            {
                let mut b = m.f(save);
                let this = b.this();
                let conn = b.field(this, "conn");
                let x = b.param(0);
                b.method(conn, "run", &[x]);
            }
            let helper = m.func("helper", &["x"]);
            {
                let mut b = m.f(helper);
                let x = b.param(0);
                let s = b.concat(&[lit("id = "), val(x)]);
                let r = match prev {
                    Some(imp) => {
                        let p = b.import(imp);
                        b.call(p, &[s])
                    }
                    None => s,
                };
                b.ret(r);
            }
            m.export_local("helper", "helper");
            let handler = m.func("handler", &["req", "res"]);
            {
                let mut b = m.f(handler);
                let req = b.param(0);
                let q = b.field(req, "query");
                let table = b.global("TABLE");
                let key = b.field(req, "path");
                let pick = b.index(table, key);
                let picked = b.call(pick, &[q]);
                let st = b.global("Store");
                let client = b.import(db);
                let s = b.new_obj(st, &[client]);
                b.method(s, "save", &[picked]);
            }
            {
                let mut b = m.body();
                let h = b.global("helper");
                let table = b.obj(&[("sql", h)]);
                let w = b.import(wf);
                let app = b.call(w, &[]);
                let path = b.str(&format!("/p{i}"));
                let hd = b.global("handler");
                b.method(app, "get", &[path, hd]);
                m.bind_value("TABLE", table);
            }
            out.push(m.build());
        }
        out
    }

    fn json(r: &FlowResult) -> String {
        serde_json::to_string(r).unwrap_or_default()
    }

    fn analyze(modules: &[Module], threads: usize) -> String {
        let opts = FlowOptions {
            threads,
            ..FlowOptions::default()
        };
        json(&crate::analyze(modules, &specs(&[PACK]), &opts))
    }

    #[test]
    fn binding_gives_the_same_result_at_every_thread_count_and_work_order() {
        let modules = program(24);
        let specs = specs(&[PACK]);
        let one = crate::analyze(
            &modules,
            &specs,
            &FlowOptions {
                threads: 1,
                ..FlowOptions::default()
            },
        );
        assert_eq!(
            one.counters.binding_rounds, 2,
            "the rules typed the handlers"
        );
        assert!(!one.candidates.is_empty(), "request data reaches the sink");
        // The program is shared out in several ranges of functions.
        let prog = crate::program::Program::new(&modules);
        let opts = FlowOptions::default();
        let env = Env {
            prog: &prog,
            specs: &specs,
            opts: &opts,
            hits: &crate::bounds::HitLog::default(),
        };
        assert!(function_ranges(&env, 16).len() > 4);
        let want = json(&one);
        for threads in [2, 3, 8, 0] {
            assert_eq!(analyze(&modules, threads), want, "{threads} threads");
        }
        for seed in 0..6 {
            let got = crate::threads::shuffled(seed, || analyze(&modules, 4));
            assert_eq!(got, want, "work order {seed}");
        }
    }

    #[test]
    fn node_lists_keep_the_order_of_their_pairs() {
        let pairs = [(2, 20), (0, 1), (2, 21), (7, 9), (0, 2), (2, 19)];
        let lists = NodeLists::from_pairs(4, &pairs);
        assert_eq!(lists.get(0), &[1, 2]);
        assert!(lists.get(1).is_empty());
        assert_eq!(lists.get(2), &[20, 21, 19]);
        assert!(lists.get(3).is_empty());
        // Node 7 is outside the four nodes: its pair is left out.
        assert!(lists.get(7).is_empty());
        assert!(lists.get(u32::MAX).is_empty());
        assert!(NodeLists::from_pairs(0, &pairs).get(0).is_empty());
    }

    #[test]
    fn round_tables_shift_the_inputs_of_appended_ranges() {
        let op = |code, a, b| Op {
            code,
            fam: None,
            a,
            b,
        };
        let mut t = RoundTables {
            ops: vec![op(Code::Inputs, 0, 2)],
            inputs: vec![5, 6],
            calls: Vec::new(),
        };
        t.append(RoundTables {
            ops: vec![
                op(Code::Field, 3, NONE),
                op(Code::Inputs, 0, 1),
                op(Code::Inputs, 1, 2),
            ],
            inputs: vec![7, 8, 9],
            calls: Vec::new(),
        });
        let got: Vec<&[u32]> = t
            .ops
            .iter()
            .filter(|o| o.code == Code::Inputs)
            .map(|o| t.inputs_of(o))
            .collect();
        assert_eq!(got, vec![&[5, 6][..], &[7][..], &[8, 9][..]]);
        // A field read keeps its base.
        assert_eq!(t.ops[1].a, 3);
        // Inputs past the table read as none.
        assert!(t.inputs_of(&op(Code::Inputs, 4, 9)).is_empty());
    }

    fn items(lists: &PairLists, key: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut next = lists.first(key);
        while let Some(at) = next {
            let (item, after) = lists.step(key, at);
            out.push(item);
            next = after;
        }
        out
    }

    #[test]
    fn pair_lists_keep_each_item_of_a_key_once_in_order() {
        let mut lists = PairLists::default();
        lists.grow(4, 4);
        assert!(items(&lists, 2).is_empty());
        for item in [7, 3, 9, 1] {
            assert!(lists.add(2, item));
            assert!(!lists.add(2, item));
            // The same item of another key is another pair.
            assert!(lists.add(0, item + 1));
        }
        assert!(lists.add(3, 7));
        assert_eq!(items(&lists, 2), [7, 3, 9, 1]);
        assert_eq!(items(&lists, 0), [8, 4, 10, 2]);
        assert_eq!(items(&lists, 3), [7]);
        assert!(items(&lists, 1).is_empty());
        // A key there is no room for has no items.
        assert!(items(&lists, 4).is_empty());
        // Growing keeps the lists; many pairs are still found.
        lists.grow(3000, 3500);
        for key in 0..3000 {
            assert_eq!(lists.add(key, 7), !matches!(key, 2 | 3), "key {key}");
        }
        assert_eq!(items(&lists, 0), [8, 4, 10, 2, 7]);
        assert_eq!(items(&lists, 2999), [7]);
        // A list keeps its order and has each item once, however long it gets.
        for item in 0..50 {
            assert_eq!(lists.add(5, item), item != 7, "item {item}");
            assert!(lists.add(2999, 99 - item));
            assert!((0..=item).all(|i| !lists.add(5, i)));
        }
        let want: Vec<u32> = [7].into_iter().chain((0..50).filter(|&i| i != 7)).collect();
        assert_eq!(items(&lists, 5), want);
        assert_eq!(items(&lists, 2999).len(), 51);
        assert_eq!(items(&lists, 6), [7]);
        assert_eq!(lists.long.len(), 3);
        lists.clear();
        assert!((0..3000).all(|k| items(&lists, k).is_empty()));
        assert!(lists.add(2, 7));
        assert_eq!(items(&lists, 2), [7]);
    }

    /// One Python module binding a list literal of `entries` numbers to `TABLE`, and a function
    /// reading `TABLE[key]` with a key of unknown value, so the read depends on every entry.
    fn wide_table(entries: usize) -> Vec<Module> {
        let mut m = ModuleBuilder::python("app/table.py");
        let pick = m.func("pick", &["key"]);
        {
            let mut b = m.f(pick);
            let key = b.param(0);
            let table = b.global("TABLE");
            let item = b.index(table, key);
            b.ret(item);
        }
        {
            let mut b = m.body();
            let items: Vec<_> = (0..entries).map(|_| b.num(7)).collect();
            let table = b.list(&items);
            m.bind_value("TABLE", table);
        }
        vec![m.build()]
    }

    /// The first binding round of [`wide_table`], and the buffers it leaves.
    fn bind_wide_table(entries: usize) -> (Bound, Buffers) {
        let modules = wide_table(entries);
        let prog = crate::program::Program::new(&modules);
        let specs = specs(&[]);
        let opts = FlowOptions {
            threads: 1,
            ..FlowOptions::default()
        };
        let env = Env {
            prog: &prog,
            specs: &specs,
            opts: &opts,
            hits: &crate::bounds::HitLog::default(),
        };
        let mut t = Tables::new(&env);
        let mut rounds = Rounds::default();
        let st = Static::build(&env, &mut t);
        let typed = st.ann.clone();
        let bound = rounds.run(&env, &mut t, &st, &typed);
        (bound, rounds.spare)
    }

    /// A value read from very many nodes (every entry of a wide literal read with a key of
    /// unknown value) gets each dependency edge once, and adding one is one hash lookup: a
    /// linear search of all its sources made binding such a read quadratic in the entries.
    #[test]
    fn a_wide_literal_read_by_any_key_depends_on_each_entry_once() {
        for entries in [2_000, 100_000] {
            let (bound, b) = bind_wide_table(entries);
            assert!(!bound.capped, "{entries} entries");
            let mut seen: FxHashSet<(u32, u32)> = FxHashSet::default();
            let mut targets: FxHashMap<u32, usize> = FxHashMap::default();
            for node in 0..bound.facts.len() as u32 {
                for d in items(&b.dyn_deps, node) {
                    assert!(seen.insert((node, d)), "{entries} entries: a repeated edge");
                    *targets.entry(d).or_default() += 1;
                }
            }
            assert_eq!(seen.len(), b.dyn_deps.pairs.len(), "{entries} entries");
            assert_eq!(seen.len(), b.dyn_deps.pairs.len(), "{entries} entries");
            // The read depends on every entry.
            let widest = targets.values().copied().max().unwrap_or_default();
            assert!(widest >= entries, "{entries} entries: widest {widest}");
        }
    }

    #[test]
    fn cleared_buffers_are_empty_and_keep_their_length() {
        let mut b = Buffers::default();
        b.size_for(5, 2);
        assert_eq!(
            (b.facts.len(), b.flags.len(), b.queued_store.len()),
            (5, 5, 2)
        );
        b.flags[4] = QUEUED | CAPPED;
        for item in [1, 2, 3] {
            b.unions.add(1, item);
        }
        b.dyn_deps.add(2, 4);
        b.linked.insert((2, 7));
        b.queue.push_back(Work::Node(1));
        b.queued_store[1] = true;
        b.clear();
        assert!(b.flags.iter().all(|&f| f == 0));
        for node in 0..5 {
            assert_eq!(b.unions.first(node), None);
            assert_eq!(b.dyn_deps.first(node), None);
        }
        assert!(b.linked.is_empty() && b.queue.is_empty());
        assert!(b.queued_store.iter().all(|q| !q));
        assert_eq!(b.flags.len(), 5);
        // Facts are sized to exactly the nodes of the next round.
        b.size_for(3, 2);
        assert_eq!((b.facts.len(), b.flags.len()), (3, 5));
        b.facts.merge(1, &Facts::path(4), 8);
        b.size_for(4, 2);
        assert_eq!(b.facts.len(), 4);
        assert!(b.facts.range(0..4).all(Facts::is_empty));
    }

    #[test]
    fn initial_flags_follow_the_static_bits() {
        assert_eq!(initial_flags(0), 0);
        assert_eq!(initial_flags(VAR_ANNOTATED), VAR_ANN);
        assert_eq!(
            initial_flags(HAS_DEPENDENTS | HAS_STORE_DEPENDENTS),
            HAS_DEPS | HAS_STORE_DEPS
        );
    }
}
