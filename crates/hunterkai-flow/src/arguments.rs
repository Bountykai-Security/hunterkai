//! Field-sensitive arguments: a literal passed to a parameter keeps its entries for the
//! constant-key reads of that parameter.
//!
//! A container literal carries the taint of every entry as a whole. Passed to a parameter and read
//! back by key (`props.title`, `{ title, onClose }` destructured from a component's props,
//! `argv[0]`, or a call that reads its receiver by a constant key, `settings.get("archive")`, whose
//! receiver edge is then retired like a field read's while the matching entries go into the
//! parameter's field slot of that key, which the call reads through its propagator), a read would
//! otherwise see the taint of every entry: a tainted `title` prop would taint `onClose`, and a
//! request value at the end of an argument vector would taint its program. So when **every**
//! argument a parameter receives is such a literal (or a branch merge of literals, or a constant),
//! each constant-key read of the parameter takes its taint from the matching entries of those
//! literals instead (`facts::entries_read_by`: the entry with that key or at that position, and the
//! spreads and computed entries that may hold it), over argument edges of the call's own tier.
//! Fields stored into a literal after it was built still reach the read through the literal's field
//! slots.
//!
//! The parameter itself keeps every argument edge, so a use of it as a whole (passing it on,
//! iterating it, a method call on it) still sees every entry. The parameter-to-read edges stay in
//! the graph for function summaries only ([`EdgeKind::KeyedRead`]), so a summary still says
//! what the function does with its parameter as a whole.
//!
//! **Positions of iterated elements.** Iterating such a parameter and unpacking each element
//! (`for query, params in statements`) reads one position of every element. When each literal
//! the parameter receives is a list or tuple literal, that position of each element that is a
//! list or tuple literal holding only its entries ([`element_sources`]) is what the read gets,
//! and any other element as a whole; so a bind parameter never taints the query text it travels
//! with. The same holds for a literal iterated in its own function ([`local_iterations`]). An
//! iteration value that gets taint any other way ([`iterates_only`]: an element store, a field
//! stored into it, a function of the scan it is passed to) keeps the whole-element reads, and
//! so does iterating a dict, which gives its keys, or a literal with more entries than a read
//! walks ([`MAX_ELEMENT_VISITS`]). Each literal's positions are walked once
//! ([`ElementPositions`]), and the reads of the literals a function iterates add at most
//! [`MAX_POSITION_EDGES_PER_FUNCTION`] edges in all, so many loops over one large literal cost
//! the loops plus the literal, not their product: the reads past that bound keep the
//! whole-element reads.
//!
//! A parameter is left as it is when it is a source itself, when an argument is anything else
//! (a variable of unknown shape, a spread, a call result), when something other than its
//! arguments and default writes into it as a whole, when a literal it receives gets taint as a
//! whole too ([`intact`]: a propagator such as `update` or an append writes into it, an element
//! store with a key that is not a constant writes into it, or it is passed to another function
//! of the scan, whose side effects land on it as a whole), when an element store writes into
//! the parameter or the parameter is passed on to a function of the scan, when it is a
//! parameter of a function passed as an argument and called through a parameter (its callers'
//! arguments arrive later, through the higher-order summaries of `closures`), or when the
//! field-wise edges would exceed [`MAX_EDGES_PER_PARAM`]: the result is then the coarser,
//! whole-object one, never less.

use hunterkai_core::EdgeTier;
use hunterkai_core::record::StepKind;
use hunterkai_ir::{ContainerKind, EntryKey, ParamKind, ValueKind};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::bounds::Bound;
use crate::facts::entries_read_with;
use crate::graph::{ALL, Edge, EdgeKind, Gate, Graph};
use crate::resolve::Env;
use crate::sinks::{min_len, spread_argument};

/// Most field-wise edges added for one parameter; beyond it the parameter keeps whole-object
/// reads.
pub(crate) const MAX_EDGES_PER_PARAM: usize = 4096;

/// Most values followed through branch merges to the literals one argument may be.
const MAX_LITERAL_VISITS: usize = 32;

/// Most entries a read of one position of each element walks in one iterated literal: its
/// elements and the entries of those that are literals. Past it the read keeps the whole
/// elements, the coarser answer.
const MAX_ELEMENT_VISITS: usize = 4096;

/// Most position edges the reads of the literals one function iterates add in all
/// ([`local_iterations`]); the reads past it keep the whole elements, the coarser answer.
const MAX_POSITION_EDGES_PER_FUNCTION: usize = 4096;

/// What one argument of a parameter (or one returned value, see `returns`) may be.
pub(crate) enum Shapes {
    /// Literals with entries (value nodes), and nothing else that could carry taint.
    Literals(SmallVec<[u32; 2]>),
    /// Something else: the parameter keeps whole-object reads.
    Other,
}

/// The container literals a value may be: itself, the inputs of branch merges and awaited
/// values, when each of them, and each merge and await on the way, gets taint only from what it
/// is built of ([`intact`]). Constants carry no taint and add nothing. `passed` is the call the
/// value is an argument of, if any.
pub(crate) fn literals_of(
    env: &Env<'_, '_>,
    graph: &Graph<'_>,
    n: u32,
    passed: Option<u32>,
) -> Shapes {
    let prog = env.prog;
    let mut out: SmallVec<[u32; 2]> = SmallVec::new();
    let mut stack = vec![n];
    let mut seen: SmallVec<[u32; 8]> = SmallVec::new();
    while let Some(m) = stack.pop() {
        if seen.contains(&m) {
            continue;
        }
        if seen.len() >= MAX_LITERAL_VISITS {
            env.hits.note(Bound::ArgumentLiteralVisits, n);
            return Shapes::Other;
        }
        if !intact(env, graph, m, passed) {
            return Shapes::Other;
        }
        seen.push(m);
        let Some(&g) = prog.value_fn.get(m as usize) else {
            return Shapes::Other;
        };
        match prog.value(m).map(|v| &v.kind) {
            Some(ValueKind::Container { .. }) => out.push(m),
            Some(ValueKind::Const { .. }) => {}
            Some(ValueKind::Phi { inputs }) | Some(ValueKind::Select { inputs }) => {
                for &i in inputs {
                    match prog.node(g, i) {
                        Some(x) => stack.push(x),
                        None => return Shapes::Other,
                    }
                }
            }
            Some(ValueKind::Await { value }) | Some(ValueKind::Checked { value, .. }) => {
                match prog.node(g, *value) {
                    Some(x) => stack.push(x),
                    None => return Shapes::Other,
                }
            }
            _ => return Shapes::Other,
        }
    }
    Shapes::Literals(out)
}

/// True when value `n` (a literal, a branch merge, an awaited value or a constant) gets taint
/// only from what it is built of (a literal's entries and computed keys, a merge's inputs, the
/// awaited value) and from constant-name field stores, which constant-key reads see through
/// its field slots: nothing writes into it as a whole (a propagator such as `update` or
/// `Object.assign`, an append), no element store writes into it (`n[k] = v` with a key that is
/// not a constant, a slice assignment), and it is passed to no function of the scan other
/// than through `passed` (a call whose side effects on its arguments would land on it as a
/// whole).
pub(crate) fn intact(env: &Env<'_, '_>, graph: &Graph<'_>, n: u32, passed: Option<u32>) -> bool {
    let prog = env.prog;
    if graph.element_stores.contains(&n) {
        return false;
    }
    let Some(&g) = prog.value_fn.get(n as usize) else {
        return false;
    };
    let mut own: Vec<u32> = Vec::new();
    match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Container { entries, .. }) => {
            for e in entries {
                own.extend(prog.node(g, e.value));
                if let Some(EntryKey::Computed { value }) = &e.key {
                    own.extend(prog.node(g, *value));
                }
            }
        }
        Some(ValueKind::Phi { inputs }) | Some(ValueKind::Select { inputs }) => {
            own.extend(inputs.iter().filter_map(|&i| prog.node(g, i)));
        }
        Some(ValueKind::Await { value }) | Some(ValueKind::Checked { value, .. }) => {
            own.extend(prog.node(g, *value))
        }
        Some(ValueKind::Const { .. }) => return true,
        _ => return false,
    }
    own.sort_unstable();
    let whole_in = graph.in_edges(n).any(|(_, e)| match e.kind {
        EdgeKind::Local(_) => own.binary_search(&e.src).is_err(),
        EdgeKind::StoreToBase => false,
        _ => true,
    });
    let passed_on = graph.out_edges(n).any(|e| match e.kind {
        EdgeKind::Arg { call } => Some(call) != passed,
        _ => false,
    });
    !whole_in && !passed_on
}

/// A constant-key read of a parameter.
struct KeyedRead {
    /// The read: a field or element read, or the result of a call that reads its receiver by a
    /// constant key (`settings.get("archive")`).
    node: u32,
    key: String,
    /// Where the matching entries go: the read itself, or the parameter's field slot of the
    /// key for a call reading its receiver by a constant key (`graph::KeyCall::slot`), so they
    /// reach the call's result through its propagator.
    into: u32,
    /// For a position of each element of the parameter (`q` in `for q, p in batch`): the
    /// iteration value the read unpacks, whose whole-element edge into the read it replaces.
    element: Option<u32>,
}

/// The constant-key reads of every parameter of function `g`, by parameter index: field and
/// element reads, destructuring (also of each element the parameter holds, `for q, p in
/// batch`), and calls that read their receiver by a constant key (`settings.get("archive")`,
/// `graph::key_calls`).
fn keyed_reads(env: &Env<'_, '_>, graph: &Graph<'_>, g: u32) -> FxHashMap<usize, Vec<KeyedRead>> {
    let prog = env.prog;
    let f = prog.func(g);
    let mut by_value: FxHashMap<u32, usize> = FxHashMap::default();
    for (i, p) in f.params.iter().enumerate() {
        if matches!(p.kind, ParamKind::Positional | ParamKind::KeywordOnly) {
            by_value.insert(p.value, i);
        }
    }
    let mut out: FxHashMap<usize, Vec<KeyedRead>> = FxHashMap::default();
    if by_value.is_empty() {
        return out;
    }
    for (vi, v) in f.values.iter().enumerate() {
        let Some(node) = prog.node(g, vi as u32) else {
            continue;
        };
        let (base, key, into, element) = match &v.kind {
            ValueKind::Field { base, name } => (*base, name.to_string(), node, None),
            ValueKind::Unpack { base, index } => match f.value(*base).map(|b| &b.kind) {
                // A position of each element of what is iterated (`q` in `for q, p in batch`).
                Some(ValueKind::Iter { iterable }) => {
                    let Some(it) = prog.node(g, *base) else {
                        continue;
                    };
                    (*iterable, index.to_string(), node, Some(it))
                }
                _ => (*base, index.to_string(), node, None),
            },
            ValueKind::Call { call } => {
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
                    ) => (r, key.clone(), *slot, None),
                    _ => continue,
                }
            }
            _ => continue,
        };
        let Some(&pi) = by_value.get(&base) else {
            continue;
        };
        out.entry(pi).or_default().push(KeyedRead {
            node,
            key,
            into,
            element,
        });
    }
    out
}

/// True when iteration value `it` (an `Iter` of `from`) holds nothing but the elements of
/// `from`: the iteration's own edge is its only way in (no field is stored into it and nothing
/// writes into it as a whole), no element store writes into it, and it is passed to no function
/// of the scan, whose side effects would land on it as a whole.
fn iterates_only(graph: &Graph<'_>, it: u32, from: u32) -> bool {
    !graph.element_stores.contains(&it)
        && graph
            .in_edges(it)
            .all(|(_, e)| e.src == from && matches!(e.kind, EdgeKind::Local(_)))
        && !graph
            .out_edges(it)
            .any(|e| matches!(e.kind, EdgeKind::Arg { .. }))
}

/// The values a position (`key`) of each element of literal `l` may be, for a read that
/// unpacks the elements an iteration of it gives (`for q, p in [...]`): that position of each
/// element that is a list or tuple literal holding only its entries ([`literals_of`]), and any
/// other element as a whole (a spread's elements, a value of unknown shape, a literal a field is
/// stored into), which may hold anything there; the literal `l` itself too when a field is
/// stored into it. `None` when iterating `l` gives no elements a read can tell apart (a dict
/// or an object literal gives its keys), or when telling them apart would walk more than
/// [`MAX_ELEMENT_VISITS`] entries.
fn element_sources(
    env: &Env<'_, '_>,
    graph: &Graph<'_>,
    l: u32,
    key: &str,
) -> Option<SmallVec<[u32; 4]>> {
    let prog = env.prog;
    let (&lg, Some(ValueKind::Container { container, entries })) = (
        prog.value_fn.get(l as usize)?,
        prog.value(l).map(|v| &v.kind),
    ) else {
        return None;
    };
    if !matches!(
        container,
        ContainerKind::List | ContainerKind::Tuple | ContainerKind::Set | ContainerKind::Array
    ) {
        return None;
    }
    let mut visits = entries.len();
    if visits > MAX_ELEMENT_VISITS {
        env.hits.note(Bound::ElementVisits, l);
        return None;
    }
    let mut out: SmallVec<[u32; 4]> = SmallVec::new();
    if graph
        .in_edges(l)
        .any(|(_, e)| e.kind == EdgeKind::StoreToBase)
    {
        out.push(l);
    }
    for en in entries {
        let Some(x) = prog.node(lg, en.value) else {
            continue;
        };
        // A spread gives elements of its own, which may be anything.
        if en.key.is_some() {
            out.push(x);
            continue;
        }
        let tuples = match literals_of(env, graph, x, None) {
            Shapes::Literals(ts) => ts,
            Shapes::Other => {
                out.push(x);
                continue;
            }
        };
        for t in tuples {
            let (Some(&tg), Some(ValueKind::Container { container, entries })) = (
                prog.value_fn.get(t as usize),
                prog.value(t).map(|v| &v.kind),
            ) else {
                continue;
            };
            visits = visits.saturating_add(entries.len());
            if visits > MAX_ELEMENT_VISITS {
                env.hits.note(Bound::ElementVisits, l);
                return None;
            }
            let listed = matches!(
                container,
                ContainerKind::List | ContainerKind::Tuple | ContainerKind::Array
            );
            let stored = graph
                .in_edges(t)
                .any(|(_, e)| e.kind == EdgeKind::StoreToBase);
            if !listed || stored {
                out.push(t);
                continue;
            }
            let spread_min = |i: usize| {
                entries
                    .get(i)
                    .and_then(|en| prog.node(tg, en.value))
                    .map_or(0, |x| min_len(env, graph, x))
            };
            for j in entries_read_with(*container, entries, key, spread_min) {
                out.extend(entries.get(j).and_then(|en| prog.node(tg, en.value)));
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    Some(out)
}

/// The values a position of each element of a literal may be ([`element_sources`]), walked
/// once per literal and position for all the reads of them: the graph does not change while
/// the reads are rewired.
#[derive(Default)]
struct ElementPositions(FxHashMap<(u32, String), Option<SmallVec<[u32; 4]>>>);

impl ElementPositions {
    /// [`element_sources`] of literal `l` at position `key`.
    fn of(
        &mut self,
        env: &Env<'_, '_>,
        graph: &Graph<'_>,
        l: u32,
        key: &str,
    ) -> Option<&SmallVec<[u32; 4]>> {
        self.0
            .entry((l, key.to_owned()))
            .or_insert_with(|| element_sources(env, graph, l, key))
            .as_ref()
    }
}

/// Rewire the constant-key reads of parameters whose every argument is a literal, and the reads
/// of a position of each element of a literal its own function iterates; returns how many
/// field-wise edges were added. Parameters in `sources` (sources themselves) are left alone.
pub(crate) fn refine(env: &Env<'_, '_>, graph: &mut Graph<'_>, sources: &FxHashSet<u32>) -> u64 {
    let prog = env.prog;
    let mut added: Vec<Edge> = Vec::new();
    let mut retire: Vec<u32> = Vec::new();
    let mut positions = ElementPositions::default();
    for g in 0..prog.fns.len() as u32 {
        let reads = keyed_reads(env, graph, g);
        if reads.is_empty() {
            continue;
        }
        let f = prog.func(g);
        let mut params: Vec<(&usize, &Vec<KeyedRead>)> = reads.iter().collect();
        params.sort_by_key(|(pi, _)| **pi);
        for (&pi, reads) in params {
            let Some(param) = f.params.get(pi) else {
                continue;
            };
            let Some(p) = prog.node(g, param.value) else {
                continue;
            };
            if sources.contains(&p) {
                continue;
            }
            let default = prog.param_default_node(g, param);
            if let Some((edges, field_edges)) =
                rewire(env, graph, p, default, reads, &mut positions)
            {
                added.extend(edges);
                retire.extend(field_edges);
            }
        }
    }
    let (edges, element_edges) = local_iterations(env, graph, &mut positions);
    added.extend(edges);
    retire.extend(element_edges);
    let n = added.len() as u64;
    if retire.is_empty() && added.is_empty() {
        return 0;
    }
    for ei in retire {
        graph.edges.set_kind(ei as usize, EdgeKind::KeyedRead);
    }
    graph.edges.extend(added);
    graph.finish();
    n
}

/// The reads of a position of each element of a literal its own function iterates (`q` in
/// `for q, p in [(query, params), ...]`): the edges from that position of each element
/// ([`element_sources`]), as from an entry of a literal unpacked in place, and the
/// whole-element edges they replace. A literal that also gets taint as a whole
/// ([`literals_of`]), an iteration value that gets anything but its elements
/// ([`iterates_only`]), and the reads that would take their function past
/// [`MAX_POSITION_EDGES_PER_FUNCTION`] edges keep the whole-element reads.
fn local_iterations(
    env: &Env<'_, '_>,
    graph: &Graph<'_>,
    positions: &mut ElementPositions,
) -> (Vec<Edge>, Vec<u32>) {
    let prog = env.prog;
    let mut edges: Vec<Edge> = Vec::new();
    let mut retire: Vec<u32> = Vec::new();
    // The values a position of each element of some literals may be, sorted and unique, once
    // for all the reads of them: `None` when they give no elements a read tells apart.
    type Merged = FxHashMap<(SmallVec<[u32; 2]>, String), Option<SmallVec<[u32; 4]>>>;
    let mut merged: Merged = FxHashMap::default();
    // The literals each iterated value may be ([`literals_of`]), once for all its loops.
    let mut shapes: FxHashMap<u32, Option<SmallVec<[u32; 2]>>> = FxHashMap::default();
    for g in 0..prog.fns.len() as u32 {
        let f = prog.func(g);
        // The position edges this function's reads may still add.
        let mut budget = MAX_POSITION_EDGES_PER_FUNCTION;
        for (vi, v) in f.values.iter().enumerate() {
            let ValueKind::Unpack { base, index } = &v.kind else {
                continue;
            };
            let Some(ValueKind::Iter { iterable }) = f.value(*base).map(|b| &b.kind) else {
                continue;
            };
            let (Some(read), Some(it), Some(x)) = (
                prog.node(g, vi as u32),
                prog.node(g, *base),
                prog.node(g, *iterable),
            ) else {
                continue;
            };
            if !iterates_only(graph, it, x) {
                continue;
            }
            if budget == 0 {
                env.hits.note(Bound::PositionEdgesPerFunction, g);
                break;
            }
            let ls = shapes
                .entry(x)
                .or_insert_with(|| match literals_of(env, graph, x, None) {
                    Shapes::Literals(ls) if !ls.is_empty() => Some(ls),
                    _ => None,
                });
            let Some(ls) = ls else {
                continue;
            };
            let srcs = merged
                .entry((ls.clone(), index.to_string()))
                .or_insert_with_key(|(ls, key)| {
                    let mut srcs: SmallVec<[u32; 4]> = SmallVec::new();
                    for &l in ls {
                        srcs.extend(positions.of(env, graph, l, key)?.iter().copied());
                    }
                    srcs.sort_unstable();
                    srcs.dedup();
                    Some(srcs)
                });
            let Some(srcs) = srcs else {
                continue;
            };
            // A read past the budget is told apart from the length alone (the read itself, if
            // it were one of its sources, gets no edge).
            if srcs.len() > budget.saturating_add(1) {
                env.hits.note(Bound::PositionEdgesPerFunction, g);
                continue;
            }
            let n = srcs.iter().filter(|&&s| s != read).count();
            if n > budget {
                env.hits.note(Bound::PositionEdgesPerFunction, g);
                continue;
            }
            budget -= n;
            for (ei, e) in graph.in_edges(read) {
                if e.src == it && matches!(e.kind, EdgeKind::Local(_)) {
                    retire.push(ei);
                }
            }
            for &src in srcs.iter().filter(|&&s| s != read) {
                edges.push(Edge {
                    src,
                    dst: read,
                    keep: ALL,
                    tier: EdgeTier::Strict,
                    kind: EdgeKind::Local(StepKind::Assign),
                    gate: Gate::Kind,
                });
            }
        }
    }
    (edges, retire)
}

/// The field-wise edges of one parameter and the parameter-to-read edges they replace, or
/// `None` when the parameter keeps whole-object reads.
fn rewire(
    env: &Env<'_, '_>,
    graph: &Graph<'_>,
    p: u32,
    default: Option<u32>,
    reads: &[KeyedRead],
    positions: &mut ElementPositions,
) -> Option<(Vec<Edge>, Vec<u32>)> {
    let prog = env.prog;
    // An element store into the parameter writes where its constant-key reads do not look, and
    // a function of the scan it is passed to may write into it as a whole (a summary edge into
    // it, added later).
    if graph.element_stores.contains(&p)
        || graph
            .out_edges(p)
            .any(|e| matches!(e.kind, EdgeKind::Arg { .. }))
    {
        return None;
    }
    // Every way taint enters the parameter as a whole, with the literals it brings.
    let mut ins: Vec<(Edge, SmallVec<[u32; 2]>)> = Vec::new();
    let mut any_literal = false;
    for (_, e) in graph.in_edges(p) {
        match e.kind {
            // A callback's parameters get the elements of what the library call holds (`xs`
            // in `xs.forEach(cb)`), not that value: their reads keep the whole-object view.
            EdgeKind::CallbackArg { .. } => return None,
            // A spread fills parameters with its elements, not with itself.
            EdgeKind::Arg { .. } if spread_argument(env, &e) => return None,
            // A call through a parameter: what other callers pass arrives later, as a whole.
            EdgeKind::Arg { .. } if e.gate != Gate::Kind => return None,
            EdgeKind::Arg { .. } => {}
            EdgeKind::Local(_) if Some(e.src) == default => {}
            // Fields stored into the parameter: reads see them through its field slots.
            EdgeKind::StoreToBase => continue,
            _ => return None,
        }
        // A literal that also gets taint as a whole keeps the whole-object reads.
        let passed = match e.kind {
            EdgeKind::Arg { call } => Some(call),
            _ => None,
        };
        match literals_of(env, graph, e.src, passed) {
            Shapes::Literals(ls) => {
                any_literal |= !ls.is_empty();
                ins.push((e, ls));
            }
            Shapes::Other => return None,
        }
    }
    if !any_literal {
        return None;
    }
    let mut edges: Vec<Edge> = Vec::new();
    let mut retire: Vec<u32> = Vec::new();
    for r in reads {
        if let Some(it) = r.element {
            // A position of each element: the iteration value must hold nothing but the
            // parameter's elements, and each literal must give elements a read tells apart.
            if !iterates_only(graph, it, p) {
                continue;
            }
            let mut sources: Vec<(Edge, SmallVec<[u32; 4]>)> = Vec::new();
            let mut apart = true;
            'ins: for (e, literals) in &ins {
                for &l in literals {
                    match positions.of(env, graph, l, &r.key) {
                        Some(s) => sources.push((*e, s.clone())),
                        None => {
                            apart = false;
                            break 'ins;
                        }
                    }
                }
            }
            if !apart || sources.is_empty() {
                continue;
            }
            for (ei, e) in graph.in_edges(r.node) {
                if e.src == it && matches!(e.kind, EdgeKind::Local(_)) {
                    retire.push(ei);
                }
            }
            for (e, srcs) in sources {
                for src in srcs.into_iter().filter(|&s| s != r.node) {
                    edges.push(Edge {
                        src,
                        dst: r.into,
                        ..e
                    });
                }
                if edges.len() > MAX_EDGES_PER_PARAM {
                    env.hits.note(Bound::EdgesPerParam, p);
                    return None;
                }
            }
            continue;
        }
        // The read's whole-value edge from the parameter: that of a field or element read, or
        // the receiver edge of a call reading its receiver by a constant key.
        for (ei, e) in graph.in_edges(r.node) {
            if e.src == p && matches!(e.kind, EdgeKind::Local(_) | EdgeKind::Propagator { .. }) {
                retire.push(ei);
            }
        }
        for (e, literals) in &ins {
            for &l in literals {
                let (Some(&lg), Some(ValueKind::Container { container, entries })) = (
                    prog.value_fn.get(l as usize),
                    prog.value(l).map(|v| &v.kind),
                ) else {
                    continue;
                };
                let spread_min = |i: usize| {
                    entries
                        .get(i)
                        .and_then(|en| prog.node(lg, en.value))
                        .map_or(0, |x| min_len(env, graph, x))
                };
                for j in entries_read_with(*container, entries, &r.key, spread_min) {
                    let Some(src) = entries.get(j).and_then(|en| prog.node(lg, en.value)) else {
                        continue;
                    };
                    if src == r.node || src == r.into {
                        continue;
                    }
                    edges.push(Edge {
                        src,
                        dst: r.into,
                        keep: e.keep,
                        tier: e.tier,
                        kind: e.kind,
                        gate: e.gate,
                    });
                    if edges.len() > MAX_EDGES_PER_PARAM {
                        env.hits.note(Bound::EdgesPerParam, p);
                        return None;
                    }
                }
            }
        }
    }
    (!retire.is_empty()).then_some((edges, retire))
}
