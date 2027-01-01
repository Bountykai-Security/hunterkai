//! Field-sensitive returns: a literal a function returns keeps its entries for the
//! constant-key reads of the call's result.
//!
//! The mirror of `arguments`. A function returning a container literal returns the taint of every
//! entry as a whole: read back by key at the call site (`opts = build(q); opts["limit"]`,
//! `const { title, onClose } = makeProps(q)`, `host, port = split(addr)`, or a call that reads its
//! receiver by a constant key, `opts.get("limit")`, whose receiver edge is then retired like a
//! field read's while the matching entries go into the result's field slot of that key, which the
//! call reads through its propagator), a read would see the taint of every entry, so a request
//! value in one field would taint every other field. So when **every** value **every** function of
//! a call returns is such a literal (or a branch merge of literals, an awaited literal or a
//! constant), each constant-key read of the call's result (or of an awaited result) takes its taint
//! from the matching entries of those literals instead (`facts::entries_read_by`: the entry with
//! that key or at that position, and the spreads and computed entries that may hold it):
//!
//! * the entries' own taint (a source read in the function, data it got from elsewhere) over
//!   return edges of the call's tier, which carry only context-free taint back, as every return
//!   edge does;
//! * what the call's arguments put into those entries, over summary edges from each argument
//!   with the classes the function's summary gives for that entry (`summary`: per port, per
//!   returned entry; the same one level of fields as parameters keep).
//!
//! Fields stored into a returned literal after it was built still reach the read through the
//! literal's field slots. The result itself keeps every edge, so a use of it as a whole still
//! sees every entry, and the result-to-read edges stay for function summaries only
//! ([`EdgeKind::KeyedRead`]), so a caller's summary still says what its call does as a whole.
//!
//! A call is left as it is when it runs a constructor, a function returning anything else, or
//! functions passed in (`closures`), when a returned literal also gets taint as a whole
//! (`arguments::intact`: a propagator such as `update`, `Object.assign` or an append writes
//! into it, an element store with a key that is not a constant writes into it, or it is passed
//! to a function of the scan, whose side effects land on it as a whole), when something other
//! than its functions' return values reaches its result, or when the field-wise edges would
//! exceed [`MAX_EDGES_PER_CALL`]: its reads are then the coarser, whole-object ones, never
//! less.
//!
//! **Objects library constructors build.** A class of the scan whose constructor comes from a
//! library base class no spec models (a declarative ORM model, a framework's data class) is
//! built by an unresolved call: every argument fills the new object, and only that object, so
//! the arguments travel with it through returns, parameters and summaries. The library
//! constructor puts a keyword argument into the field it names, though, so in the function
//! that built the object, each constant-name field read of it (`job.command`, a destructured
//! field, also of the awaited object) takes its taint over edges of the unresolved call from
//! the arguments that may fill that field (`graph::library_ctor_flows`): the keyword naming it
//! when every class the call may build declares that field (or the entry with that key of an
//! object literal passed alone), and everything that fills the object as a whole (positional
//! arguments, keywords naming no declared field, spreads, computed keys, the receiver). So a
//! request value in one field does not taint another field read back from the same object, and
//! never a field of any other object of the class. A read of a name not every such class
//! declares as a field (a property, a method, `obj.__dict__`, a library's own view of the
//! fields such as `obj.dataValues`) may give any field's value, so it takes every argument. A
//! read by position (`a, b = obj`) takes the whole object, since the library decides what
//! positions hold. Fields stored into the object later (`job.command = v`) reach the reads
//! through the class's field slots, as for every instance. This runs once every edge into the
//! object is known (after the summary edges): an object that gets taint any other way (a
//! propagator writing into it, a side effect of a function of the scan it is passed to, a
//! callback the constructor runs), or whose field-wise edges would exceed
//! [`MAX_EDGES_PER_CALL`], keeps whole-object reads.

use hunterkai_core::EdgeTier;
use hunterkai_ir::ValueKind;
use rustc_hash::FxHashMap;
use smallvec::SmallVec;

use crate::arguments::{Shapes, literals_of};
use crate::bind::{Static, TargetKind};
use crate::bounds::Bound;
use crate::calls::{CallInfo, Resolution};
use crate::facts::entries_read_with;
use crate::function_lists::FunctionLists;
use crate::graph::{ALL, Edge, EdgeKind, Gate, Graph, library_ctor_flows};
use crate::resolve::Env;
use crate::sinks::min_len;

/// Most field-wise edges added for the reads of one call's result; beyond it the reads keep
/// whole-object taint.
pub(crate) const MAX_EDGES_PER_CALL: usize = 4096;

/// A constant-key read of a call result that takes its taint from the returned entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EntryRead {
    /// The call (global id).
    pub call: u32,
    /// Where the matching entries go: the read's node, or for a call that reads its receiver
    /// by a constant key, the receiver's field slot of the key that call reads
    /// (`graph::KeyCall::slot`).
    pub read: u32,
    /// (function, returned entry node) the read may give, sorted.
    pub entries: Vec<(u32, u32)>,
}

/// A constant-key read of a call result, before it is rewired.
#[derive(Clone, Debug)]
struct ResultRead {
    /// The read: a field or element read, or the result of a call that reads its receiver by
    /// a constant key (`settings.get("archive")`).
    read: u32,
    key: String,
    /// The node read from: the call result, or an awaited result.
    base: u32,
    /// Where the matching entries go: the read itself, or the receiver's field slot of the key
    /// for a call reading its receiver by a constant key, so they reach the call's result
    /// through its propagator.
    into: u32,
}

/// The reads of call results that keep the returned entries apart.
#[derive(Default)]
pub(crate) struct ReturnIndex {
    /// Per function: the returned entry nodes summaries keep per port, sorted.
    entries: FunctionLists<u32>,
    /// The rewired reads, by call.
    pub reads: Vec<EntryRead>,
}

impl ReturnIndex {
    /// The returned entry nodes of `f` whose classes its summary keeps per port.
    pub fn entries(&self, f: u32) -> &[u32] {
        self.entries
            .get(f as usize)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Rewire the constant-key reads of call results whose functions return literals (see the
    /// module docs).
    pub fn refine(env: &Env<'_, '_>, graph: &mut Graph<'_>, calls: &[CallInfo<'_>]) -> ReturnIndex {
        let prog = env.prog;
        let nf = prog.fns.len();
        let mut ix = ReturnIndex {
            entries: FunctionLists::new(nf),
            reads: Vec::new(),
        };
        let mut by_call = reads_of_results(env, graph, true, true, |gc| {
            calls
                .get(gc as usize)
                .is_some_and(|i| i.resolution == Resolution::Internal)
        });
        let mut calls_read: Vec<u32> = by_call.keys().copied().collect();
        calls_read.sort_unstable();
        // Per function: the literals it returns, when it returns nothing else.
        let mut returned: FxHashMap<u32, Option<SmallVec<[u32; 2]>>> = FxHashMap::default();
        let mut added: Vec<Edge> = Vec::new();
        let mut retire: Vec<u32> = Vec::new();
        for gc in calls_read {
            let reads = by_call.remove(&gc).unwrap_or_default();
            if let Some((edges, retired, rewired)) =
                rewire_call(env, graph, calls, gc, &reads, &mut returned)
            {
                added.extend(edges);
                retire.extend(retired);
                for r in rewired {
                    for &(t, e) in &r.entries {
                        if let Some(es) = ix.entries.get_mut(t as usize) {
                            es.push(e);
                        }
                    }
                    ix.reads.push(r);
                }
            }
        }
        for es in ix.entries.filled_mut() {
            es.sort_unstable();
            es.dedup();
        }
        if added.is_empty() && retire.is_empty() {
            return ix;
        }
        for ei in retire {
            graph.edges.set_kind(ei as usize, EdgeKind::KeyedRead);
        }
        graph.edges.extend(added);
        graph.finish();
        ix
    }
}

/// The constant-key reads of call results (or of awaited results), by call (global id), for
/// the calls `keep` accepts. Field reads always count; reads by position (`a, b = f()`) count
/// when `unpack` is set, and calls that read their receiver by a constant key
/// (`settings.get("archive")`, `graph::key_calls`) when `keyed` is.
fn reads_of_results(
    env: &Env<'_, '_>,
    graph: &Graph<'_>,
    unpack: bool,
    keyed: bool,
    keep: impl Fn(u32) -> bool,
) -> FxHashMap<u32, Vec<ResultRead>> {
    let prog = env.prog;
    let mut by_call: FxHashMap<u32, Vec<ResultRead>> = FxHashMap::default();
    for g in 0..prog.fns.len() as u32 {
        let f = prog.func(g);
        for (vi, v) in f.values.iter().enumerate() {
            let Some(read) = prog.node(g, vi as u32) else {
                continue;
            };
            let (base, key, into) = match &v.kind {
                ValueKind::Field { base, name } => (*base, name.to_string(), read),
                ValueKind::Unpack { base, index } if unpack => (*base, index.to_string(), read),
                ValueKind::Call { call } if keyed => {
                    let Some(gc) = prog.gcall(g, *call) else {
                        continue;
                    };
                    match (prog.call(gc).receiver, graph.key_call(gc)) {
                        (
                            Some(r),
                            Some(crate::graph::KeyCall {
                                key,
                                slot: Some(slot),
                                ..
                            }),
                        ) => (r, key.clone(), *slot),
                        _ => continue,
                    }
                }
                _ => continue,
            };
            let Some(bn) = prog.node(g, base) else {
                continue;
            };
            let call = match f.value(base).map(|b| &b.kind) {
                Some(ValueKind::Call { call }) => Some(*call),
                Some(ValueKind::Await { value }) => match f.value(*value).map(|x| &x.kind) {
                    Some(ValueKind::Call { call }) => Some(*call),
                    _ => None,
                },
                _ => None,
            };
            if let Some(gc) = call.and_then(|c| prog.gcall(g, c))
                && keep(gc)
            {
                by_call.entry(gc).or_default().push(ResultRead {
                    read,
                    key,
                    base: bn,
                    into,
                });
            }
        }
    }
    by_call
}

/// A call that builds classes of the scan with a constructor a library base class gives them,
/// with no spec model: the call is unresolved, and its arguments fill the new object.
fn library_built(info: &CallInfo<'_>) -> bool {
    info.resolution == Resolution::Unknown && !info.name_based && !info.library_ctor.is_empty()
}

/// Rewire the constant-name field reads of the objects library constructors build, in the
/// functions that build them (see the module docs). Runs once every edge into those objects is
/// known; returns how many field-wise edges were added.
pub(crate) fn refine_library_objects(
    env: &Env<'_, '_>,
    st: &Static,
    graph: &mut Graph<'_>,
    calls: &[CallInfo<'_>],
) -> u64 {
    let mut by_call = reads_of_results(env, graph, false, false, |gc| {
        calls.get(gc as usize).is_some_and(library_built)
    });
    let mut calls_read: Vec<u32> = by_call.keys().copied().collect();
    calls_read.sort_unstable();
    let mut added: Vec<Edge> = Vec::new();
    let mut retire: Vec<u32> = Vec::new();
    for gc in calls_read {
        let reads = by_call.remove(&gc).unwrap_or_default();
        if let Some((edges, retired)) = rewire_library(env, st, graph, calls, gc, &reads) {
            added.extend(edges);
            retire.extend(retired);
        }
    }
    let n = added.len() as u64;
    if added.is_empty() && retire.is_empty() {
        return 0;
    }
    for ei in retire {
        graph.edges.set_kind(ei as usize, EdgeKind::KeyedRead);
    }
    graph.edges.extend(added);
    graph.finish();
    n
}

/// The field-wise edges of the constant-name reads of the object library constructor call
/// `gc` builds, and the object-to-read edges they replace, or `None` when the reads keep
/// whole-object taint.
fn rewire_library(
    env: &Env<'_, '_>,
    st: &Static,
    graph: &Graph<'_>,
    calls: &[CallInfo<'_>],
    gc: u32,
    reads: &[ResultRead],
) -> Option<(Vec<Edge>, Vec<u32>)> {
    let prog = env.prog;
    let info = calls.get(gc as usize)?;
    if !library_built(info) {
        return None;
    }
    let g = prog.call_fn[gc as usize];
    let result = prog.node(g, prog.call(gc).result)?;
    // Only the call's own arguments (and fields stored into the object) reach the object.
    let own = graph.in_edges(result).all(|(_, e)| {
        matches!(e.kind, EdgeKind::StoreToBase | EdgeKind::KeyedRead)
            || matches!(e.kind, EdgeKind::Unknown { call } if call == gc)
    });
    if !own || graph.closures.flows_into(result) {
        return None;
    }
    let args = library_ctor_flows(env, st, graph, info, gc);
    let mut edges: Vec<Edge> = Vec::new();
    let mut retire: Vec<u32> = Vec::new();
    for r in reads {
        // A field the library checked holds no constructor argument as it was given.
        if graph.checked_reads.contains(&r.read) {
            continue;
        }
        // The base is the object, or an await of it that nothing else reaches.
        if r.base != result
            && !graph.in_edges(r.base).all(|(_, e)| {
                e.src == result || matches!(e.kind, EdgeKind::StoreToBase | EdgeKind::KeyedRead)
            })
        {
            continue;
        }
        let mut srcs: SmallVec<[u32; 4]> = args
            .read_by(r.key.as_str())
            .filter(|&v| v != r.read)
            .collect();
        srcs.sort_unstable();
        srcs.dedup();
        for (ei, e) in graph.in_edges(r.read) {
            if e.src == r.base && matches!(e.kind, EdgeKind::Local(_)) {
                retire.push(ei);
            }
        }
        for src in srcs {
            edges.push(Edge {
                src,
                dst: r.read,
                keep: ALL,
                tier: EdgeTier::Unknown,
                kind: EdgeKind::Unknown { call: gc },
                gate: Gate::Kind,
            });
        }
        if edges.len() > MAX_EDGES_PER_CALL {
            env.hits.note(Bound::EdgesPerCall, gc);
            return None;
        }
    }
    (!retire.is_empty()).then_some((edges, retire))
}

/// Rewired reads of one call: the edges to add, the edges to retire, and the reads.
type Rewired = (Vec<Edge>, Vec<u32>, Vec<EntryRead>);

/// The field-wise edges of the keyed reads of call `gc`'s result, or `None` when the reads
/// keep whole-object taint.
fn rewire_call(
    env: &Env<'_, '_>,
    graph: &Graph<'_>,
    calls: &[CallInfo<'_>],
    gc: u32,
    reads: &[ResultRead],
    returned: &mut FxHashMap<u32, Option<SmallVec<[u32; 2]>>>,
) -> Option<Rewired> {
    let prog = env.prog;
    let info = calls.get(gc as usize)?;
    if info.targets.is_empty()
        || info.name_based
        || info.ctor_default
        || info.resolution != Resolution::Internal
        || info.targets.iter().any(|t| t.kind != TargetKind::Direct)
        || graph.closures.passes_functions(gc)
    {
        return None;
    }
    let g = prog.call_fn[gc as usize];
    let result = prog.node(g, prog.call(gc).result)?;
    // Only the functions' return values (and fields stored into the result) reach the result.
    let only_returns = graph.in_edges(result).all(|(_, e)| {
        matches!(e.kind, EdgeKind::StoreToBase | EdgeKind::KeyedRead)
            || matches!(e.kind, EdgeKind::Ret { call } if call == gc)
    });
    if !only_returns || graph.closures.flows_into(result) {
        return None;
    }
    let mut literals: Vec<(u32, u32)> = Vec::new();
    for tg in &info.targets {
        let ls = returned
            .entry(tg.func)
            .or_insert_with(|| returned_literals(env, graph, tg.func))
            .clone()?;
        literals.extend(ls.into_iter().map(|l| (tg.func, l)));
    }
    if literals.is_empty() {
        return None;
    }
    let mut edges: Vec<Edge> = Vec::new();
    let mut retire: Vec<u32> = Vec::new();
    let mut out: Vec<EntryRead> = Vec::new();
    for r in reads {
        // The base is the result, or an await of it that nothing else reaches.
        if r.base != result
            && !graph.in_edges(r.base).all(|(_, e)| {
                e.src == result || matches!(e.kind, EdgeKind::StoreToBase | EdgeKind::KeyedRead)
            })
        {
            continue;
        }
        let mut entries: Vec<(u32, u32)> = Vec::new();
        for &(t, l) in &literals {
            let (
                Some(&lg),
                Some(ValueKind::Container {
                    container,
                    entries: es,
                }),
            ) = (
                prog.value_fn.get(l as usize),
                prog.value(l).map(|v| &v.kind),
            )
            else {
                continue;
            };
            let spread_min = |i: usize| {
                es.get(i)
                    .and_then(|en| prog.node(lg, en.value))
                    .map_or(0, |x| min_len(env, graph, x))
            };
            for j in entries_read_with(*container, es, &r.key, spread_min) {
                if let Some(en) = es.get(j).and_then(|en| prog.node(lg, en.value))
                    && en != r.read
                    && en != r.into
                {
                    entries.push((t, en));
                }
            }
        }
        entries.sort_unstable();
        entries.dedup();
        // The read's whole-value edge from its base: that of a field or element read, or the
        // receiver edge of a call reading its receiver by a constant key.
        for (ei, e) in graph.in_edges(r.read) {
            if e.src == r.base && matches!(e.kind, EdgeKind::Local(_) | EdgeKind::Propagator { .. })
            {
                retire.push(ei);
            }
        }
        for &(_, en) in &entries {
            edges.push(Edge {
                src: en,
                dst: r.into,
                keep: ALL,
                tier: info.tier,
                kind: EdgeKind::Ret { call: gc },
                gate: Gate::Kind,
            });
        }
        if edges.len() > MAX_EDGES_PER_CALL {
            env.hits.note(Bound::EdgesPerCall, gc);
            return None;
        }
        out.push(EntryRead {
            call: gc,
            read: r.into,
            entries,
        });
    }
    (!retire.is_empty()).then_some((edges, retire, out))
}

/// The literals function `f` returns, when every value it returns is a literal (or a merge of
/// literals, an awaited literal or a constant) that gets taint only through its entries and
/// constant-name field stores (`arguments::intact`), and it returns at least one; `None`
/// otherwise.
fn returned_literals(env: &Env<'_, '_>, graph: &Graph<'_>, f: u32) -> Option<SmallVec<[u32; 2]>> {
    let prog = env.prog;
    let mut out: SmallVec<[u32; 2]> = SmallVec::new();
    for &r in &prog.func(f).returns {
        let rn = prog.node(f, r)?;
        match literals_of(env, graph, rn, None) {
            Shapes::Literals(ls) => out.extend(ls),
            Shapes::Other => return None,
        }
    }
    out.sort_unstable();
    out.dedup();
    (!out.is_empty()).then_some(out)
}
