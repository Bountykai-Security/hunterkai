//! The call graph between the scan's own functions, kept with a run for graph queries.
//!
//! Call resolution (`calls`) already decided, for every call site, which functions of the scan it
//! may run and with which edge tier. [`build`] exports those calls with the functions they
//! connect, and adds every function a query may start from: the functions that enclose a witness
//! step or a check site of a candidate, and the handlers route rules registered. Library code is
//! never part of the graph; a library call appears only when a callback rule says the library
//! calls a function the scan passed it.
//!
//! The export is bounded: beyond [`crate::FlowOptions::max_call_graph_edges`] calls
//! ([`MAX_CALL_EDGES`] by default) the rest are counted, never listed, and the analysis records a
//! `call-graph` capped marker. The order is deterministic: calls in program order (modules by
//! path, then call sites, then targets), functions by path, definition start and name.

use hunterkai_core::EdgeTier;
use hunterkai_core::record::Location;
use rustc_hash::FxHashMap;

use crate::bind::TargetKind;
use crate::calls::CallInfo;
use crate::program::Program;
use crate::result::{
    CallEdge, CallGraph, CallVia, ChopChecks, FlowCandidate, FunctionSite, RouteFact,
};

/// Most calls the exported graph lists.
pub const MAX_CALL_EDGES: usize = 500_000;

/// Global function ids in the order they were first named.
#[derive(Default)]
struct Named {
    index: FxHashMap<u32, u32>,
    order: Vec<u32>,
}

impl Named {
    fn name(&mut self, g: u32) -> u32 {
        if let Some(&i) = self.index.get(&g) {
            return i;
        }
        let i = u32::try_from(self.order.len()).unwrap_or(u32::MAX);
        self.index.insert(g, i);
        self.order.push(g);
        i
    }
}

/// How functions are ordered: path, definition start, qualified name and global id (for ties).
type FunctionKey<'p> = (&'p str, u32, String, u32);

/// One call before function indices are final. `caller` and `callee` are global function ids,
/// `call` the global call id of the site.
struct Pending {
    caller: u32,
    callee: u32,
    call: u32,
    edge: EdgeTier,
    via: CallVia,
    name_based: bool,
}

/// Export the call graph of a program. `limit` is the most calls listed (normally
/// [`MAX_CALL_EDGES`]); the calls beyond it are counted in [`CallGraph::calls_omitted`].
pub(crate) fn build(
    prog: &Program<'_>,
    calls: &[CallInfo<'_>],
    candidates: &[(FlowCandidate, ChopChecks)],
    routes: &[RouteFact],
    limit: usize,
) -> CallGraph {
    let mut named = Named::default();
    let mut pending: Vec<Pending> = Vec::new();
    let mut omitted = 0u64;
    let mut add = |named: &mut Named, p: Pending| {
        if pending.len() < limit {
            named.name(p.caller);
            named.name(p.callee);
            pending.push(p);
        } else {
            omitted = omitted.saturating_add(1);
        }
    };
    for (gc, info) in calls.iter().enumerate() {
        let Ok(gc) = u32::try_from(gc) else { break };
        let Some(&caller) = prog.call_fn.get(gc as usize) else {
            continue;
        };
        for t in &info.targets {
            let via = match t.kind {
                TargetKind::Direct => CallVia::Direct,
                TargetKind::Ctor => CallVia::Constructor,
            };
            add(
                &mut named,
                Pending {
                    caller,
                    callee: t.func,
                    call: gc,
                    edge: info.tier,
                    via,
                    name_based: info.name_based,
                },
            );
        }
        for cb in &info.rule_callbacks {
            add(
                &mut named,
                Pending {
                    caller,
                    callee: cb.func,
                    call: gc,
                    edge: EdgeTier::Strict,
                    via: CallVia::Callback,
                    name_based: false,
                },
            );
        }
    }

    // Functions queries start from: those of witness steps, check sites and route handlers.
    let wanted = candidates.iter().any(|(c, _)| !c.witness.is_empty()) || !routes.is_empty();
    if wanted {
        let mut by_place: FxHashMap<(&str, String), u32> = FxHashMap::default();
        let mut by_name: FxHashMap<String, Vec<u32>> = FxHashMap::default();
        for g in 0..prog.fns.len() {
            let Ok(g) = u32::try_from(g) else { break };
            let path = prog.module(prog.fn_module(g)).path.as_str();
            let name = prog.qualname(g);
            by_place.entry((path, name.clone())).or_insert(g);
            by_name.entry(name).or_default().push(g);
        }
        let place = |named: &mut Named, loc: &Location| {
            let Some(symbol) = loc.symbol.as_ref() else {
                return;
            };
            if let Some(&g) = by_place.get(&(loc.path.as_str(), symbol.clone())) {
                named.name(g);
            }
        };
        for (c, checks) in candidates {
            for s in &c.witness {
                place(&mut named, &s.location);
            }
            for s in &checks.sites {
                place(&mut named, &s.location);
            }
        }
        for r in routes {
            if let Some(gs) = by_name.get(&r.handler) {
                for &g in gs {
                    named.name(g);
                }
            }
        }
    }

    // Final function order and indices: by path, definition start, name (and id, for ties).
    let mut order: Vec<(FunctionKey<'_>, usize)> = named
        .order
        .iter()
        .enumerate()
        .map(|(i, &g)| {
            let key = (
                prog.module(prog.fn_module(g)).path.as_str(),
                prog.func(g).span.start_byte,
                prog.qualname(g),
                g,
            );
            (key, i)
        })
        .collect();
    order.sort();
    let mut remap: Vec<u32> = vec![0; order.len()];
    let mut functions: Vec<FunctionSite> = Vec::with_capacity(order.len());
    for (index, ((path, _, qualname, g), named_at)) in order.into_iter().enumerate() {
        if let Some(slot) = remap.get_mut(named_at) {
            *slot = u32::try_from(index).unwrap_or(u32::MAX);
        }
        functions.push(FunctionSite {
            path: path.to_string(),
            qualname,
            span: prog.func(g).span,
        });
    }
    let index_of = |g: u32| -> u32 {
        named
            .index
            .get(&g)
            .and_then(|&i| remap.get(i as usize).copied())
            .unwrap_or(0)
    };
    let calls_out: Vec<CallEdge> = pending
        .iter()
        .map(|p| CallEdge {
            caller: index_of(p.caller),
            callee: index_of(p.callee),
            span: prog.call(p.call).span,
            edge: p.edge,
            via: p.via,
            name_based: p.name_based,
        })
        .collect();
    CallGraph {
        functions,
        calls: calls_out,
        calls_omitted: omitted,
    }
}
