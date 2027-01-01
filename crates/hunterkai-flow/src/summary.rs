//! Function summaries, computed bottom-up over the strongly connected components of the call
//! graph to a fixpoint.
//!
//! A summary says, per port (parameter position, or `this`), which classes survive from that
//! port to a return value, to another port's contents (a side effect such as `opts.url = value`
//! on an argument object, or `target.update(source)` through a propagator), and to a sink inside
//! the function. It is computed by seeding one port with every class and propagating along the
//! function's own edges only: local edges, local field slots, spec models, the summaries of the
//! functions it calls, and the flows of the closures it runs (`closures`). Heap slots (fields of
//! class instances, module names) are left to the context-free main propagation.
//!
//! Closures and higher-order functions add three parts (see `closures`):
//!
//! * **Capture ports.** Per value a closure captures from an enclosing call (or receives from a
//!   closure it runs that does): the classes that reach its return value from there.
//! * **Called parameters.** Per parameter the function calls (directly, through a library that
//!   runs it, or by passing it on to another function's called parameter): the classes the
//!   results of those calls add to its return value, and per port the classes reaching each
//!   value that feeds the parameters of the functions run.
//! * **Factories.** Per port: the classes reaching each captured value of a closure the function
//!   returns.
//!
//! And for keyed reads of call results (`returns`), per port: the classes reaching each entry
//! of the literals the function returns.
//!
//! Inside a recursive component a worklist recomputes a function whenever the summary of a
//! callee in the component changed, until none changes. A component that does not settle within
//! its bound gets a conservative summary (every port reaches the return value, every capture
//! port too, and every called parameter's results and feeds take every class) and is marked
//! capped, so witnesses through it are flagged.

use hunterkai_core::EdgeTier;
use rustc_hash::FxHashMap;
use smallvec::SmallVec;

use crate::bind::{Static, TargetKind, arg_map};
use crate::bounds::Bound;
use crate::calls::{CallInfo, port_nodes, receiver_port};
use crate::closures::{ClosureIndex, Feed, FlowMask, MAX_FLOWS};
use crate::graph::{ALL, Edge, EdgeKind, Gate, Graph, SumTo};
use crate::resolve::Env;
use crate::sinks::SinkSite;

/// Summary of one function.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Summary {
    /// Per port: classes reaching a return value.
    pub ret: Vec<u64>,
    /// (from port, to port, classes), sorted.
    pub side: Vec<(u16, u16, u64)>,
    /// (port, sink site index, classes).
    pub sinks: Vec<(u16, u32, u64)>,
    /// Per capture port (in [`ClosureIndex::ports`] order): classes reaching a return value.
    pub cap_ret: Vec<u64>,
    /// (called parameter, classes the results of the functions it runs add to a return
    /// value), sorted by parameter.
    pub ho_ret: Vec<(u16, u64)>,
    /// (port, value feeding the parameters of a function run through a parameter, classes),
    /// sorted.
    pub ho_src: Vec<(u16, u32, u64)>,
    /// (port, captured value of a closure the function returns, classes), sorted.
    pub esc: Vec<(u16, u32, u64)>,
    /// (port, entry of a literal the function returns, classes), sorted: for the keyed reads
    /// of call results (`returns`).
    pub ret_entries: Vec<(u16, u32, u64)>,
}

impl Summary {
    /// Classes from capture port `port` (a node) of `f` to a return value.
    fn cap_ret_of(&self, ix: &ClosureIndex, f: u32, port: u32) -> u64 {
        ix.ports(f)
            .binary_search(&port)
            .ok()
            .and_then(|i| self.cap_ret.get(i))
            .copied()
            .unwrap_or(0)
    }

    /// The side effects from port `from`: (`from`, port it reaches, classes), sorted.
    fn side_from(&self, from: u16) -> &[(u16, u16, u64)] {
        let start = self.side.partition_point(|&(f, _, _)| f < from);
        let rest = self.side.get(start..).unwrap_or(&[]);
        let n = rest.partition_point(|&(f, _, _)| f == from);
        rest.get(..n).unwrap_or(&[])
    }

    /// Classes from port `from` to the contents of port `to`.
    fn side_of(&self, from: u16, to: u16) -> u64 {
        port_mask(self.side_from(from), to)
    }

    /// What the other arguments of a call, given with the ports they fill (`ports`), get from
    /// argument `a` at port `from` through the side effects of the called function: (port,
    /// argument, classes), by port.
    fn side_effects(
        &self,
        a: u32,
        from: u16,
        ports: &[(u32, u16)],
    ) -> SmallVec<[(u16, u32, u64); 4]> {
        let side = self.side_from(from);
        let mut out: SmallVec<[(u16, u32, u64); 4]> = SmallVec::new();
        if side.is_empty() {
            return out;
        }
        for &(b, to) in ports.iter().filter(|&&(b, _)| b != a) {
            let k = port_mask(side, to);
            if k != 0 {
                out.push((to, b, k));
            }
        }
        out.sort_by_key(|&(to, _, _)| to);
        out
    }

    /// Classes the results of the functions run through parameter `param` add to a return
    /// value.
    pub fn ho_ret_of(&self, param: u16) -> u64 {
        self.ho_ret
            .binary_search_by_key(&param, |(p, _)| *p)
            .map_or(0, |i| self.ho_ret[i].1)
    }

    /// Classes from port `port` to value `node` that feeds a function run through a parameter.
    pub fn ho_src_of(&self, port: u16, node: u32) -> u64 {
        mask_at(&self.ho_src, port, node)
    }

    /// Classes from port `port` to captured value `node` of a closure the function returns.
    fn esc_of(&self, port: u16, node: u32) -> u64 {
        mask_at(&self.esc, port, node)
    }

    /// Classes from port `port` to entry `node` of a literal the function returns.
    pub fn ret_entry_of(&self, port: u16, node: u32) -> u64 {
        mask_at(&self.ret_entries, port, node)
    }
}

/// The classes of port `to` in the side effects of one port ([`Summary::side_from`]).
fn port_mask(side: &[(u16, u16, u64)], to: u16) -> u64 {
    side.binary_search_by_key(&to, |&(_, t, _)| t)
        .ok()
        .and_then(|i| side.get(i))
        .map_or(0, |&(_, _, k)| k)
}

/// The classes of (port, node) in sorted (port, node, classes) entries.
fn mask_at(v: &[(u16, u32, u64)], port: u16, node: u32) -> u64 {
    let i = v.partition_point(|&(p, n, _)| (p, n) < (port, node));
    match v.get(i) {
        Some(&(p, n, m)) if p == port && n == node => m,
        _ => 0,
    }
}

/// The classes of a closure flow, from the summaries computed so far.
pub(crate) fn flow_mask(per_fn: &[Summary], ix: &ClosureIndex, m: FlowMask) -> u64 {
    let sum = |f: u32| per_fn.get(f as usize);
    let cap = |closure: u32, port: u32| sum(closure).map_or(0, |s| s.cap_ret_of(ix, closure, port));
    let ho = |target: u32, param: u16| sum(target).map_or(0, |s| s.ho_ret_of(param));
    let esc = |factory: u32, arg: u16, port: u32| sum(factory).map_or(0, |s| s.esc_of(arg, port));
    match m {
        FlowMask::Capture { closure, port } => cap(closure, port),
        FlowMask::Through {
            closure,
            port,
            target,
            param,
        } => cap(closure, port) & ho(target, param),
        FlowMask::Factory {
            factory,
            arg,
            closure,
            port,
        } => esc(factory, arg, port) & cap(closure, port),
        FlowMask::FactoryThrough {
            factory,
            arg,
            closure,
            port,
            target,
            param,
        } => esc(factory, arg, port) & cap(closure, port) & ho(target, param),
    }
}

pub(crate) struct Summaries {
    pub per_fn: Vec<Summary>,
    /// Functions whose summary is conservative because a bound was hit.
    pub capped_fn: Vec<bool>,
    pub visits: u64,
    pub iterations_capped: u64,
    pub visits_capped: bool,
    pub param_sink_facts: u64,
}

fn n_ports(env: &Env<'_, '_>, st: &Static, f: u32) -> usize {
    env.prog.func(f).params.len() + usize::from(!st.this_nodes[f as usize].is_empty())
}

/// Edges a summary follows inside function `f`.
fn is_local(graph: &Graph<'_>, e: &Edge, f: u32) -> bool {
    match e.kind {
        EdgeKind::Arg { .. }
        | EdgeKind::Ret { .. }
        | EdgeKind::CallbackArg { .. }
        | EdgeKind::CallbackRet { .. }
        | EdgeKind::Capture
        | EdgeKind::Summary { .. } => false,
        _ => {
            graph.home.get(e.src as usize) == Some(&f)
                && graph.home.get(e.dst as usize) == Some(&f)
                && !graph.is_heap(e.dst)
                && !graph.is_heap(e.src)
        }
    }
}

/// Iterative Tarjan: strongly connected components in reverse topological order (callees
/// before callers).
pub(crate) fn sccs(n: usize, succ: &[Vec<u32>]) -> Vec<Vec<u32>> {
    let mut index = vec![u32::MAX; n];
    let mut low = vec![0u32; n];
    let mut on_stack = vec![false; n];
    let mut stack: Vec<u32> = Vec::new();
    let mut out: Vec<Vec<u32>> = Vec::new();
    let mut next = 0u32;
    for root in 0..n as u32 {
        if index[root as usize] != u32::MAX {
            continue;
        }
        let mut call: Vec<(u32, usize)> = vec![(root, 0)];
        index[root as usize] = next;
        low[root as usize] = next;
        next += 1;
        stack.push(root);
        on_stack[root as usize] = true;
        while let Some(&mut (v, ref mut i)) = call.last_mut() {
            if let Some(&w) = succ[v as usize].get(*i) {
                *i += 1;
                if index[w as usize] == u32::MAX {
                    index[w as usize] = next;
                    low[w as usize] = next;
                    next += 1;
                    stack.push(w);
                    on_stack[w as usize] = true;
                    call.push((w, 0));
                } else if on_stack[w as usize] {
                    low[v as usize] = low[v as usize].min(index[w as usize]);
                }
            } else {
                call.pop();
                if let Some(&(p, _)) = call.last() {
                    low[p as usize] = low[p as usize].min(low[v as usize]);
                }
                if low[v as usize] == index[v as usize] {
                    let mut comp = Vec::new();
                    while let Some(w) = stack.pop() {
                        on_stack[w as usize] = false;
                        comp.push(w);
                        if w == v {
                            break;
                        }
                    }
                    comp.sort_unstable();
                    out.push(comp);
                }
            }
        }
    }
    out
}

/// Node -> (call, target index, callee port) for each call where the node is an argument.
type ArgUses = FxHashMap<u32, SmallVec<[(u32, u16, u16); 1]>>;

struct Ctx<'c, 'g, 's> {
    env: &'c Env<'s, 'c>,
    st: &'c Static,
    graph: &'c Graph<'g>,
    calls: &'c [CallInfo<'s>],
    /// Node -> (call, target index, port) where the node is an argument.
    arg_uses: ArgUses,
    /// Function -> return value nodes.
    returns: Vec<SmallVec<[u32; 2]>>,
    /// Node -> sink sites where it is dangerous.
    sink_nodes: FxHashMap<u32, SmallVec<[u32; 1]>>,
    scratch: Vec<u64>,
    touched: Vec<u32>,
    visits: u64,
    bound: u64,
}

impl Ctx<'_, '_, '_> {
    fn add(&mut self, n: u32, m: u64, work: &mut Vec<u32>) {
        let Some(slot) = self.scratch.get_mut(n as usize) else {
            return;
        };
        let new = m & !*slot;
        if new != 0 {
            if *slot == 0 {
                self.touched.push(n);
            }
            *slot |= new;
            work.push(n);
        }
    }

    fn reset(&mut self) {
        for &n in &self.touched {
            self.scratch[n as usize] = 0;
        }
        self.touched.clear();
    }

    /// Propagate from `seeds` over the edges of `f`, the summaries of its callees and the flows
    /// of the closures it runs; the classes stay in the scratch until [`Ctx::reset`]. Returns
    /// false when the visit bound was hit.
    fn walk(&mut self, f: u32, seeds: &[(u32, u64)], per_fn: &[Summary]) -> bool {
        let mut work: Vec<u32> = Vec::new();
        for &(n, m) in seeds {
            if m != 0 {
                self.add(n, m, &mut work);
            }
        }
        let mut ok = true;
        while let Some(x) = work.pop() {
            self.visits += 1;
            if self.visits > self.bound {
                ok = false;
                break;
            }
            let mx = self.scratch[x as usize];
            let edges: SmallVec<[(u32, u64); 8]> = self
                .graph
                .out_edges(x)
                .filter(|e| is_local(self.graph, e, f))
                .map(|e| (e.dst, mx & e.keep))
                .collect();
            for (d, m) in edges {
                if m != 0 {
                    self.add(d, m, &mut work);
                }
            }
            let uses = self.arg_uses.get(&x).cloned().unwrap_or_default();
            for (gc, ti, q) in uses {
                let info = &self.calls[gc as usize];
                let Some(tg) = info.targets.get(ti as usize) else {
                    continue;
                };
                let Some(sum) = per_fn.get(tg.func as usize) else {
                    continue;
                };
                let prog = self.env.prog;
                let call = prog.call(gc);
                let result = prog.node(prog.call_fn[gc as usize], call.result);
                if tg.kind == TargetKind::Direct
                    && let Some(&r) = sum.ret.get(q as usize)
                    && r & mx != 0
                    && let Some(rn) = result
                {
                    self.add(rn, r & mx, &mut work);
                }
                for (_, b, k) in sum.side_effects(x, q, &tg.ports) {
                    self.add(b, k & mx, &mut work);
                }
                if tg.kind == TargetKind::Ctor
                    && let Some(recv_port) = receiver_port(self.env, self.st, tg.func)
                    && let Some(rn) = result
                {
                    self.add(rn, sum.side_of(q, recv_port) & mx, &mut work);
                }
            }
            // The closures that run here from a value this walk reached (`closures`).
            let graph: &Graph<'_> = self.graph;
            let ix = &graph.closures;
            for fl in ix.flows_from(x) {
                let m = flow_mask(per_fn, ix, fl.mask) & mx;
                if m != 0 {
                    let dst = fl.dst;
                    self.add(dst, m, &mut work);
                }
            }
        }
        ok
    }

    /// Classes in the scratch at the return values of `f`.
    fn at_returns(&self, f: u32) -> u64 {
        self.returns[f as usize]
            .iter()
            .fold(0u64, |m, &rn| m | self.scratch[rn as usize])
    }

    /// Run one port of `f`; returns false when the visit bound was hit.
    fn run_port(&mut self, f: u32, port: u16, per_fn: &[Summary], out: &mut Summary) -> bool {
        let seeds: SmallVec<[(u32, u64); 2]> = port_nodes(self.env, self.st, f, port)
            .into_iter()
            .map(|n| (n, ALL))
            .collect();
        let ok = self.walk(f, &seeds, per_fn);
        let p = port as usize;
        if out.ret.len() <= p {
            out.ret.resize(p + 1, 0);
        }
        out.ret[p] = self.at_returns(f);
        let ports = n_ports(self.env, self.st, f);
        for q in 0..ports as u16 {
            if q == port {
                continue;
            }
            let mut m = 0u64;
            for n in port_nodes(self.env, self.st, f, q) {
                m |= self.scratch[n as usize];
            }
            if m != 0 {
                out.side.push((port, q, m));
            }
        }
        let mut hits: Vec<(u16, u32, u64)> = Vec::new();
        for &n in &self.touched {
            if let Some(sites) = self.sink_nodes.get(&n) {
                for &s in sites {
                    hits.push((port, s, self.scratch[n as usize]));
                }
            }
        }
        hits.sort_unstable();
        out.sinks.extend(hits);
        self.record_called(f, port, per_fn, out);
        let ix = &self.graph.closures;
        for &s in ix.escapes.get(f as usize).map(Vec::as_slice).unwrap_or(&[]) {
            let m = self.scratch.get(s as usize).copied().unwrap_or(0);
            if m != 0 {
                out.esc.push((port, s, m));
            }
        }
        for &e in self.graph.returns.entries(f) {
            let m = self.scratch.get(e as usize).copied().unwrap_or(0);
            if m != 0 {
                out.ret_entries.push((port, e, m));
            }
        }
        self.reset();
        ok
    }

    /// Record, for port `port`, the classes reaching each value that feeds the functions `f`
    /// runs through a parameter: its own calls' values, and through the calls that pass a
    /// parameter on, the callee's values.
    fn record_called(&self, f: u32, port: u16, per_fn: &[Summary], out: &mut Summary) {
        let ix = &self.graph.closures;
        for inv in ix.invoked(f) {
            for t in &inv.feeds {
                let m = self.scratch.get(t.node as usize).copied().unwrap_or(0);
                if m != 0 {
                    out.ho_src.push((port, t.node, m));
                }
            }
            for &(gc, target, k) in &inv.forwards {
                let Some(sum) = per_fn.get(target as usize) else {
                    continue;
                };
                let feeds = ix.feeds_of(self.env.hits, target, k);
                let Some(tg) = self.calls[gc as usize]
                    .targets
                    .iter()
                    .find(|t| t.func == target && t.kind == TargetKind::Direct)
                else {
                    continue;
                };
                for &(b, jf) in &tg.ports {
                    let mb = self.scratch.get(b as usize).copied().unwrap_or(0);
                    if mb == 0 {
                        continue;
                    }
                    for t in &feeds {
                        let m = mb & sum.ho_src_of(jf, t.node);
                        if m != 0 {
                            out.ho_src.push((port, t.node, m));
                        }
                    }
                }
            }
        }
    }

    /// Run the capture ports of `f`: from where each captured value enters `f` to its return
    /// values. Returns false when the visit bound was hit.
    fn run_captures(&mut self, f: u32, per_fn: &[Summary], out: &mut Summary) -> bool {
        let ports: Vec<u32> = self.graph.closures.ports(f).to_vec();
        out.cap_ret = vec![0; ports.len()];
        for (i, &p) in ports.iter().enumerate() {
            let ix = &self.graph.closures;
            let (reads, flows) = ix.seeds(f, p);
            let mut seeds: Vec<(u32, u64)> = reads.into_iter().map(|n| (n, ALL)).collect();
            for fi in flows {
                if let Some(fl) = ix.flows.get(fi as usize) {
                    seeds.push((fl.dst, flow_mask(per_fn, ix, fl.mask)));
                }
            }
            let ok = self.walk(f, &seeds, per_fn);
            out.cap_ret[i] = self.at_returns(f);
            self.reset();
            if !ok {
                return false;
            }
        }
        true
    }

    /// Run the called parameters of `f`: from the results of the calls that run what each
    /// holds (and of the calls that pass it on, with the callee's part) to its return values.
    /// Returns false when the visit bound was hit.
    fn run_called(&mut self, f: u32, per_fn: &[Summary], out: &mut Summary) -> bool {
        let invoked = self.graph.closures.invoked(f).to_vec();
        for inv in invoked {
            let mut seeds: Vec<(u32, u64)> = inv.results.iter().map(|&n| (n, ALL)).collect();
            for &(gc, target, k) in &inv.forwards {
                let prog = self.env.prog;
                let call = prog.call(gc);
                let m = per_fn.get(target as usize).map_or(0, |s| s.ho_ret_of(k));
                if let Some(rn) = prog.node(prog.call_fn[gc as usize], call.result) {
                    seeds.push((rn, m));
                }
            }
            let ok = self.walk(f, &seeds, per_fn);
            out.ho_ret.push((inv.param, self.at_returns(f)));
            self.reset();
            if !ok {
                return false;
            }
        }
        true
    }

    fn compute(&mut self, f: u32, per_fn: &[Summary]) -> (Summary, bool) {
        let mut s = Summary {
            ret: vec![0; n_ports(self.env, self.st, f)],
            ..Summary::default()
        };
        for port in 0..s.ret.len() as u16 {
            if !self.run_port(f, port, per_fn, &mut s) {
                return (s, false);
            }
        }
        if !self.run_captures(f, per_fn, &mut s) || !self.run_called(f, per_fn, &mut s) {
            return (s, false);
        }
        s.side.sort_unstable();
        s.sinks.sort_unstable();
        s.ho_ret.sort_unstable();
        s.ho_ret.dedup_by_key(|(p, _)| *p);
        merge_masks(&mut s.ho_src);
        merge_masks(&mut s.esc);
        merge_masks(&mut s.ret_entries);
        (s, true)
    }
}

/// Sort (port, node, classes) entries and merge those of one (port, node).
fn merge_masks(v: &mut Vec<(u16, u32, u64)>) {
    v.sort_unstable();
    let mut out: Vec<(u16, u32, u64)> = Vec::with_capacity(v.len());
    for &(p, n, m) in v.iter() {
        match out.last_mut() {
            Some(last) if last.0 == p && last.1 == n => last.2 |= m,
            _ => out.push((p, n, m)),
        }
    }
    *v = out;
}

/// The summary of a function whose component did not settle: everything reaches everything.
fn conservative(env: &Env<'_, '_>, st: &Static, graph: &Graph<'_>, f: u32) -> Summary {
    let ix = &graph.closures;
    let ports = n_ports(env, st, f);
    let mut s = Summary {
        ret: vec![ALL; ports],
        cap_ret: vec![ALL; ix.ports(f).len()],
        ..Summary::default()
    };
    for &e in graph.returns.entries(f) {
        for port in 0..ports as u16 {
            s.ret_entries.push((port, e, ALL));
        }
    }
    merge_masks(&mut s.ret_entries);
    for inv in ix.invoked(f) {
        s.ho_ret.push((inv.param, ALL));
        for t in ix.feeds_of(env.hits, f, inv.param) {
            for port in 0..ports as u16 {
                s.ho_src.push((port, t.node, ALL));
            }
        }
    }
    for &e in ix.escapes.get(f as usize).map(Vec::as_slice).unwrap_or(&[]) {
        for port in 0..ports as u16 {
            s.esc.push((port, e, ALL));
        }
    }
    s.ho_ret.sort_unstable();
    s.ho_ret.dedup_by_key(|(p, _)| *p);
    merge_masks(&mut s.ho_src);
    merge_masks(&mut s.esc);
    s
}

pub(crate) fn compute<'s>(
    env: &Env<'s, '_>,
    st: &Static,
    graph: &Graph<'_>,
    calls: &[CallInfo<'s>],
    sites: &[SinkSite<'_>],
) -> Summaries {
    crate::stages::part(crate::stages::names::SUMMARY_INPUTS);
    let prog = env.prog;
    let nf = prog.fns.len();
    let mut succ: Vec<Vec<u32>> = vec![Vec::new(); nf];
    let mut arg_uses: ArgUses = FxHashMap::default();
    for gc in 0..prog.n_calls() {
        let g = prog.call_fn[gc as usize];
        for (ti, tg) in calls[gc as usize].targets.iter().enumerate() {
            succ[g as usize].push(tg.func);
            for &(a, q) in &tg.ports {
                arg_uses.entry(a).or_default().push((gc, ti as u16, q));
            }
        }
    }
    // A summary also reads the summaries of the closures it runs and of the factories whose
    // closures it runs (`closures`): they come first.
    let ix = &graph.closures;
    for (g, s) in succ.iter_mut().enumerate() {
        s.extend(ix.uses.get(g).map(Vec::as_slice).unwrap_or(&[]));
    }
    for s in &mut succ {
        s.sort_unstable();
        s.dedup();
    }
    let mut returns: Vec<SmallVec<[u32; 2]>> = vec![SmallVec::new(); nf];
    for (f, r) in returns.iter_mut().enumerate() {
        for &v in prog.returned(f as u32) {
            if let Some(n) = prog.node(f as u32, v) {
                r.push(n);
            }
        }
    }
    let mut sink_nodes: FxHashMap<u32, SmallVec<[u32; 1]>> = FxHashMap::default();
    for (si, s) in sites.iter().enumerate() {
        for &d in &s.dangerous {
            sink_nodes.entry(d).or_default().push(si as u32);
        }
    }
    let mut ctx = Ctx {
        env,
        st,
        graph,
        calls,
        arg_uses,
        returns,
        sink_nodes,
        scratch: vec![0; graph.n_nodes as usize],
        touched: Vec::new(),
        visits: 0,
        bound: env.opts.bounds.max_summary_visits,
    };
    let mut per_fn: Vec<Summary> = (0..nf as u32)
        .map(|f| Summary {
            ret: vec![0; n_ports(env, st, f)],
            ..Summary::default()
        })
        .collect();
    let mut capped_fn = vec![false; nf];
    let mut iterations_capped = 0u64;
    let mut visits_capped = false;
    // Callers of each function, for recomputing only what a changed summary affects.
    let mut preds: Vec<Vec<u32>> = vec![Vec::new(); nf];
    for (f, ss) in succ.iter().enumerate() {
        for &s in ss {
            preds[s as usize].push(f as u32);
        }
    }
    crate::stages::part(crate::stages::names::SUMMARY_COMPONENTS);
    let mut in_comp = vec![false; nf];
    let mut queued = vec![false; nf];
    for comp in sccs(nf, &succ) {
        if visits_capped {
            for &f in &comp {
                per_fn[f as usize] = conservative(env, st, graph, f);
                capped_fn[f as usize] = true;
            }
            continue;
        }
        let recursive = comp.len() > 1 || succ[comp[0] as usize].contains(&comp[0]);
        // A worklist over the component: a function is recomputed when a summary it uses
        // changed. Summaries only grow, so this reaches the least fixpoint; the budget is
        // `max_summary_iterations` computations per function of the component.
        let budget = if recursive {
            env.opts.bounds.max_summary_iterations.max(1) * comp.len() as u64
        } else {
            1
        };
        for &f in &comp {
            in_comp[f as usize] = true;
        }
        // Callees first: Tarjan lists a component's members after their callees, and ids
        // grow roughly in definition order, so start from the highest id.
        let mut work: std::collections::VecDeque<u32> = comp.iter().rev().copied().collect();
        for &f in &comp {
            queued[f as usize] = true;
        }
        let mut spent = 0u64;
        let mut settled = true;
        while let Some(f) = work.pop_front() {
            queued[f as usize] = false;
            if spent >= budget {
                settled = false;
                break;
            }
            spent += 1;
            let (s, ok) = ctx.compute(f, &per_fn);
            if !ok {
                visits_capped = true;
                break;
            }
            if s != per_fn[f as usize] {
                per_fn[f as usize] = s;
                for &p in &preds[f as usize] {
                    if in_comp[p as usize] && !queued[p as usize] {
                        queued[p as usize] = true;
                        work.push_back(p);
                    }
                }
            }
        }
        for &f in &comp {
            in_comp[f as usize] = false;
            queued[f as usize] = false;
        }
        if visits_capped || !settled {
            if !settled && !visits_capped {
                iterations_capped += 1;
            }
            for &f in &comp {
                per_fn[f as usize] = conservative(env, st, graph, f);
                capped_fn[f as usize] = true;
            }
        }
    }
    let param_sink_facts = per_fn.iter().map(|s| s.sinks.len() as u64).sum();
    Summaries {
        per_fn,
        capped_fn,
        visits: ctx.visits,
        iterations_capped,
        visits_capped,
        param_sink_facts,
    }
}

/// Add summary edges at every call site with internal targets, then rewire the constant-name
/// field reads of the objects library constructors build (`returns`), which needs every edge
/// into those objects.
pub(crate) fn add_summary_edges(
    env: &Env<'_, '_>,
    st: &Static,
    graph: &mut Graph<'_>,
    calls: &[CallInfo<'_>],
    sums: &Summaries,
) {
    let prog = env.prog;
    let mut extra: Vec<Edge> = Vec::new();
    for gc in 0..prog.n_calls() {
        let info = &calls[gc as usize];
        let call = prog.call(gc);
        let Some(result) = prog.node(prog.call_fn[gc as usize], call.result) else {
            continue;
        };
        for tg in &info.targets {
            let Some(sum) = sums.per_fn.get(tg.func as usize) else {
                continue;
            };
            let recv_port = receiver_port(env, st, tg.func);
            for &(a, p) in &tg.ports {
                if tg.kind == TargetKind::Direct
                    && let Some(&k) = sum.ret.get(p as usize)
                    && k != 0
                {
                    extra.push(Edge {
                        src: a,
                        dst: result,
                        keep: k,
                        tier: info.tier,
                        kind: EdgeKind::Summary {
                            call: gc,
                            target: tg.func,
                            from: p,
                            to: SumTo::Ret,
                        },
                        gate: Gate::Kind,
                    });
                }
                let side = |dst: u32, to: u16, keep: u64| Edge {
                    src: a,
                    dst,
                    keep,
                    tier: info.tier,
                    kind: EdgeKind::Summary {
                        call: gc,
                        target: tg.func,
                        from: p,
                        to: SumTo::Port(to),
                    },
                    gate: Gate::Kind,
                };
                extra.extend(
                    sum.side_effects(a, p, &tg.ports)
                        .into_iter()
                        .map(|(to, b, k)| side(b, to, k)),
                );
                if tg.kind == TargetKind::Ctor
                    && let Some(to) = recv_port
                {
                    let k = sum.side_of(p, to);
                    if k != 0 {
                        extra.push(side(result, to, k));
                    }
                }
            }
        }
        // Callbacks a callback rule models: what goes into such a callback comes back as the
        // call's result when the rule says the callback's returns are the result.
        for cb in &info.rule_callbacks {
            if !cb.returns_result {
                continue;
            }
            let Some(sum) = sums.per_fn.get(cb.func as usize) else {
                continue;
            };
            for &(a, p) in &cb.ports {
                if let Some(&k) = sum.ret.get(p as usize)
                    && k != 0
                {
                    extra.push(Edge {
                        src: a,
                        dst: result,
                        keep: k,
                        tier: EdgeTier::Strict,
                        kind: EdgeKind::Summary {
                            call: gc,
                            target: cb.func,
                            from: p,
                            to: SumTo::Ret,
                        },
                        gate: Gate::Kind,
                    });
                }
            }
        }
    }
    closure_edges(env, graph, &sums.per_fn, &mut extra);
    match called_edges(env, st, graph, calls, &sums.per_fn) {
        Some((edges, through)) => {
            let base = graph.edges.len() + extra.len();
            for (i, node, ret) in through {
                if let Ok(ei) = u32::try_from(base + i) {
                    graph.closures.set_through(ei, node, ret);
                }
            }
            extra.extend(edges);
        }
        None => {
            // Past the bound: the calls through parameters keep their context-free edges.
            for ei in 0..graph.edges.len() {
                if graph
                    .edges
                    .get(ei)
                    .is_some_and(|e| e.gate == Gate::UpToDown)
                {
                    graph.edges.set_gate(ei, Gate::Kind);
                }
            }
        }
    }
    entry_edges(graph, calls, &sums.per_fn, &mut extra);
    graph.edges.extend(extra);
    graph.finish();
    // Every edge into the objects library constructors build is known now, side effects of
    // the functions they are passed to included: their constant-name field reads take only
    // the arguments that may fill that field (`returns`).
    crate::returns::refine_library_objects(env, st, graph, calls);
}

/// The summary edges of the keyed reads of call results that keep the returned entries apart
/// (`returns`): from each argument to the read, with the classes the function's summary gives
/// for the entries the read may give.
fn entry_edges(
    graph: &Graph<'_>,
    calls: &[CallInfo<'_>],
    per_fn: &[Summary],
    extra: &mut Vec<Edge>,
) {
    for r in &graph.returns.reads {
        let Some(info) = calls.get(r.call as usize) else {
            continue;
        };
        for tg in &info.targets {
            let Some(sum) = per_fn.get(tg.func as usize) else {
                continue;
            };
            for &(a, p) in &tg.ports {
                let keep = r
                    .entries
                    .iter()
                    .filter(|(t, _)| *t == tg.func)
                    .fold(0u64, |m, &(_, e)| m | sum.ret_entry_of(p, e));
                if keep != 0 {
                    extra.push(Edge {
                        src: a,
                        dst: r.read,
                        keep,
                        tier: info.tier,
                        kind: EdgeKind::Summary {
                            call: r.call,
                            target: tg.func,
                            from: p,
                            to: SumTo::Ret,
                        },
                        gate: Gate::Kind,
                    });
                }
            }
        }
    }
}

/// Edges a call site gets for the functions it passes to called parameters, with (position,
/// value of the called function each runs through, a return) for the witnesses.
type CalledEdges = (Vec<Edge>, Vec<(usize, u32, bool)>);

/// The edge tier of a call that runs one of `n` functions a caller passed: one is proved, up
/// to `k_max` is a small set, more is a large fan-out (as `calls` decides for call targets).
fn passed_tier(n: usize, k_max: u32) -> EdgeTier {
    if n > k_max as usize {
        EdgeTier::Weak
    } else if n > 1 {
        EdgeTier::Wide
    } else {
        EdgeTier::Strict
    }
}

/// The summary edges of the closure flows (`closures`): from a captured value (or a factory
/// call's argument) to the result of the call that runs the closure in its creating call.
fn closure_edges(env: &Env<'_, '_>, graph: &Graph<'_>, per_fn: &[Summary], extra: &mut Vec<Edge>) {
    let prog = env.prog;
    let ix = &graph.closures;
    for fl in &ix.flows {
        let keep = flow_mask(per_fn, ix, fl.mask);
        if keep == 0 {
            continue;
        }
        let closure = fl.mask.closure();
        let from = ix
            .port_index(prog, closure, fl.mask.port())
            .unwrap_or(u16::MAX);
        extra.push(Edge {
            src: fl.src,
            dst: fl.dst,
            keep,
            tier: fl.tier,
            kind: EdgeKind::Summary {
                call: fl.call,
                target: closure,
                from,
                to: SumTo::Ret,
            },
            gate: if fl.context_free {
                Gate::ToUp
            } else {
                Gate::Kind
            },
        });
    }
}

/// The edges of the functions each call passes to a called parameter (`closures`): from the
/// call's arguments to the parameters of the functions run, and from their return values to
/// the call's result, with the classes the called function's summary gives. `None` when they
/// would pass [`MAX_FLOWS`].
fn called_edges(
    env: &Env<'_, '_>,
    st: &Static,
    graph: &Graph<'_>,
    calls: &[CallInfo<'_>],
    per_fn: &[Summary],
) -> Option<CalledEdges> {
    let prog = env.prog;
    let ix = &graph.closures;
    let mut out: Vec<Edge> = Vec::new();
    let mut through: Vec<(usize, u32, bool)> = Vec::new();
    for pass in &ix.passes {
        let info = &calls[pass.call as usize];
        let Some(tg) = info
            .targets
            .iter()
            .find(|t| t.func == pass.target && t.kind == TargetKind::Direct)
        else {
            continue;
        };
        let Some(sum) = per_fn.get(pass.target as usize) else {
            continue;
        };
        let call = prog.call(pass.call);
        let Some(result) = prog.node(prog.call_fn[pass.call as usize], call.result) else {
            continue;
        };
        let ret = sum.ho_ret_of(pass.param);
        let feeds = ix.feeds_of(env.hits, pass.target, pass.param);
        let returned_at = ix.returned_at(pass.target, pass.param);
        // In this call's context the call through the parameter runs the functions passed
        // here: one is a strict edge, a few are wide.
        let passed = passed_tier(pass.funcs.len(), env.opts.k_max).max(info.tier);
        // What they return comes back over the calls that run them; when one is a call
        // HunterKai could not resolve, that hop is never relabelled as proved.
        let returned = if ix.unresolved_run(env.hits, pass.target, pass.param) {
            EdgeTier::Unknown
        } else {
            passed
        };
        for &t in &pass.funcs {
            let tf = prog.func(t);
            if ret != 0 {
                for &r in prog.returned(t) {
                    if let Some(rn) = prog.node(t, r) {
                        if let Some(y) = returned_at {
                            through.push((out.len(), y, true));
                        }
                        out.push(Edge {
                            src: rn,
                            dst: result,
                            keep: ret,
                            tier: returned,
                            kind: EdgeKind::Ret { call: pass.call },
                            gate: Gate::Kind,
                        });
                    }
                }
            }
            for feed in &feeds {
                let (params, kind, tier): (SmallVec<[u32; 4]>, EdgeKind, EdgeTier) = match feed.feed
                {
                    Feed::Arg => {
                        let map = arg_map(env, st, feed.call, t, TargetKind::Direct, None);
                        (
                            map.args
                                .iter()
                                .filter(|(a, _)| *a == feed.node)
                                .map(|(_, p)| *p)
                                .collect(),
                            EdgeKind::Arg { call: feed.call },
                            passed,
                        )
                    }
                    Feed::Param { param } => (
                        tf.params
                            .get(param as usize)
                            .and_then(|p| prog.node(t, p.value))
                            .into_iter()
                            .collect(),
                        EdgeKind::CallbackArg { call: feed.call },
                        passed,
                    ),
                    Feed::Every => (
                        tf.params
                            .iter()
                            .filter_map(|p| prog.node(t, p.value))
                            .collect(),
                        EdgeKind::CallbackArg { call: feed.call },
                        EdgeTier::Unknown,
                    ),
                };
                if params.is_empty() {
                    continue;
                }
                for &(b, j) in &tg.ports {
                    let keep = sum.ho_src_of(j, feed.node);
                    if keep == 0 {
                        continue;
                    }
                    for &p in &params {
                        through.push((out.len(), feed.node, false));
                        out.push(Edge {
                            src: b,
                            dst: p,
                            keep,
                            tier,
                            kind,
                            gate: Gate::Kind,
                        });
                    }
                }
            }
            if out.len() > MAX_FLOWS {
                env.hits.note(Bound::ClosureFlows, 0);
                return None;
            }
        }
    }
    Some((out, through))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tarjan_orders_callees_first() {
        // 0 -> 1 -> 2 -> 1 (cycle), 3 isolated.
        let succ = vec![vec![1], vec![2], vec![1], vec![]];
        let comps = sccs(4, &succ);
        let pos = |f: u32| comps.iter().position(|c| c.contains(&f)).unwrap();
        assert!(pos(1) < pos(0));
        assert_eq!(comps[pos(1)], vec![1, 2]);
        assert_eq!(comps.len(), 3);
    }
}
