//! Closures and functions passed as arguments: the call each one runs in.
//!
//! Binding knows which functions a call may run, but not which call created a closure or which
//! caller passed a function along. Without that, data one caller gives a helper comes back to
//! every other caller through a closure the helper creates or receives: a unit test calling a
//! helper with constants would get what production code passed it, and a function a test
//! passes would receive production data. This module keeps those flows in the call they belong
//! to, with the two propagation states (up: context-free; down: bound to the call that
//! entered the function, see `propagate`) and summaries (`summary`).
//!
//! **Captured variables.** A closure reads the variables of an enclosing function as they are
//! in the call that created it. A capture edge keeps the state of the value it reads: an up
//! value stays up, and a down value (data that entered the enclosing function through an
//! argument of one call) stays down inside the closure, so it reaches the closure's sinks but
//! never returns to the closure's callers. What a closure returns from a captured variable
//! comes back only where the closure runs in the call that created it, through a summary edge
//! from the captured value to that place, with the closure's capture summary (the classes that
//! reach its return value from that variable):
//!
//! * a call of the closure in the enclosing function, or in a function nested in it;
//! * a library call there that runs the closure as a callback (a callback rule whose
//!   callbacks' returns are the call's result, or the default rule of a call HunterKai could
//!   not resolve);
//! * a call there of a function of the scan that runs the closure through a parameter (its
//!   higher-order summary says what those runs add to its return value);
//! * for a closure the enclosing function returns (a factory), the same places in the function
//!   that called the factory, on the value that call returned, from the call's arguments
//!   through the factory's summary to the captured variable ("by enclosing call").
//!
//! A function nested in the enclosing one that runs such a closure takes on its captured
//! variable as a capture of its own (a capture port fed by those calls), so callbacks nested in
//! callbacks keep their flows. A closure that may run after the call that created it returned
//! in any other way (stored into a field, a module-level name or another heap slot, or returned
//! by a function outside the enclosing one) reads its captures context-free, as heap data: up,
//! so what it returns may reach every caller.
//!
//! So does a closure that a call runs anywhere else, since what it returns there would never
//! come back: every call whose result gets the closure's return value must be one of the places
//! above, or a call through a parameter of a function of the scan (or one passing that
//! parameter on) whose result reaches nothing there but that function's return values, which
//! its higher-order summary carries back. A closure run through a field or an element
//! (`opts.task()`, `handlers[k]()`), by a constructor, by a call matched by name, or through a
//! parameter whose result also feeds a sink, a heap slot or another call there, reads its
//! captures context-free. A call through a captured parameter (`action(credential)` in a
//! closure nested in `def with_credential(credential, action)`) counts as a run of that
//! parameter in the function declaring it ([`NestedRun`]) when the closure making the call
//! runs in that function's call and both relay what the call returns to their return values:
//! the closures it runs then come back through that function's higher-order summary too.
//!
//! **Functions passed as parameters.** A call through a parameter (`fn(x)` in
//! `def apply(fn, xs)`, or `xs.map(fn)` there) runs whatever function the caller of `apply`
//! passed, while binding gives it every function any caller passes. When every value of the
//! parameter comes from call sites of the scan, the edges of those calls into the functions
//! (arguments) and back (returns) carry only context-free taint, which arrives bound to the
//! call ([`Gate::UpToDown`]): the functions' own sources reach `apply`, and `apply`'s own data
//! reaches every function passed, but nothing a caller passed reaches the function another
//! caller passed. Each call site of `apply` then gets the flows of the functions it passes
//! itself, from the higher-order summary of `apply` (`summary`): from each argument to the
//! values feeding the parameters of the functions run, and from those functions' return values
//! to the call's result. A parameter passed on to another function's called parameter
//! (`apply` calling `each(fn, xs)`) composes the callee's summary into its own, so the callers
//! of `apply` get them. What the functions run return comes back at the `unknown` tier when a
//! run goes through a library call HunterKai could not resolve. A parameter that a library
//! fills, that a constructor call or a call matched by name passes values to, or that is called
//! otherwise, keeps the context-free flows.
//!
//! **Bounds.** At most [`MAX_CAPTURE_PORTS`] captured values per function, [`MAX_PASSED`]
//! functions per argument passed to a called parameter, [`MAX_DERIVED`] values followed from a
//! factory's result, [`MAX_RELAYED`] values followed from the result of a call through a
//! parameter, [`MAX_FACTORY_WORK`] calls looked at for the closures factories return, and
//! [`MAX_FLOWS`] summary flows and instantiated edges in all, counted as they are built. Past a
//! bound the affected flows fall back to the context-free ones, which keep every flow: coarser,
//! never fewer. Only a parameter passed on to more functions than are followed
//! ([`Bound::ForwardedParameters`]) loses what those past the bound pass to the function run,
//! and its row says so.

use hashbrown::HashTable;
use hunterkai_core::EdgeTier;
use hunterkai_core::record::StepKind;
use hunterkai_ir::{CallKind, ParamKind, ValueKind};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::bind::{Static, TargetKind};
use crate::bounds::{Bound, HitLog};
use crate::calls::{CallInfo, Resolution};
use crate::facts::{Ent, NodeFacts, hash_of, reserve_next};
use crate::function_lists::FunctionLists;
use crate::graph::{EdgeKind, Gate, Graph};
use crate::program::Program;
use crate::resolve::Env;

/// Most capture ports (captured values, own or of closures it runs) of one function; past it,
/// its closures read their captures context-free.
pub(crate) const MAX_CAPTURE_PORTS: usize = 64;

/// Most functions one argument passes to a called parameter; past it, that parameter keeps the
/// context-free flows.
pub(crate) const MAX_PASSED: usize = 16;

/// Most values followed from a factory's result to the calls that run what it returned.
const MAX_DERIVED: usize = 64;

/// Most summary flows, and most edges instantiated at the call sites of functions that call a
/// parameter, of one scan; past it, the context-free flows stay.
pub(crate) const MAX_FLOWS: usize = 1 << 20;

/// Deepest lexical nesting of functions followed.
const MAX_NESTING: usize = 64;

/// Most values followed from the result of a call through a parameter to the return values of
/// its function; past it, the result counts as reaching something else.
const MAX_RELAYED: usize = 64;

/// Most calls looked at, over every factory call, for the calls of the factory's caller that
/// run what the factory returned; past it, the closures of the factory calls left over read
/// their captures context-free.
const MAX_FACTORY_WORK: usize = 1 << 22;

/// How the classes of a [`Flow`] follow from the function summaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum FlowMask {
    /// What `closure` returns from its capture port `port` (the captured value's node).
    Capture { closure: u32, port: u32 },
    /// The same, through a call of `target`, which runs the closure through its parameter
    /// `param` and returns what those runs give back.
    Through {
        closure: u32,
        port: u32,
        target: u32,
        param: u16,
    },
    /// What `factory` carries from its parameter `arg` to its value `port` that `closure` (a
    /// closure it returns) captures, then what the closure returns from it.
    Factory {
        factory: u32,
        arg: u16,
        closure: u32,
        port: u32,
    },
    /// [`FlowMask::Factory`] through a call of `target` that runs the closure through its
    /// parameter `param`.
    FactoryThrough {
        factory: u32,
        arg: u16,
        closure: u32,
        port: u32,
        target: u32,
        param: u16,
    },
}

impl FlowMask {
    /// The closure the flow runs.
    pub fn closure(self) -> u32 {
        match self {
            FlowMask::Capture { closure, .. }
            | FlowMask::Through { closure, .. }
            | FlowMask::Factory { closure, .. }
            | FlowMask::FactoryThrough { closure, .. } => closure,
        }
    }

    /// The closure's capture port the flow leaves from.
    pub fn port(self) -> u32 {
        match self {
            FlowMask::Capture { port, .. }
            | FlowMask::Through { port, .. }
            | FlowMask::Factory { port, .. }
            | FlowMask::FactoryThrough { port, .. } => port,
        }
    }

    /// Other functions whose summaries decide the flow (a factory, a higher-order target).
    pub fn deciders(self) -> SmallVec<[u32; 2]> {
        let mut out: SmallVec<[u32; 2]> = SmallVec::new();
        match self {
            FlowMask::Capture { .. } => {}
            FlowMask::Through { target, .. } => out.push(target),
            FlowMask::Factory { factory, .. } => out.push(factory),
            FlowMask::FactoryThrough {
                factory, target, ..
            } => {
                out.push(factory);
                out.push(target);
            }
        }
        out
    }
}

/// A flow a function summary decides: from `src` (a captured value, or a factory call's
/// argument) to `dst` (the result of the call `call` that runs a closure).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Flow {
    pub src: u32,
    pub dst: u32,
    /// The call whose result `dst` is (global id).
    pub call: u32,
    pub tier: EdgeTier,
    pub mask: FlowMask,
    /// The flow enters a function that may run after the call that created it returned: what
    /// it carries arrives context-free.
    pub context_free: bool,
}

/// How a value reaches the parameters of the functions a call through a parameter runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Feed {
    /// An argument of that call: the parameter it binds in each function.
    Arg,
    /// Parameter `param` of each function (a callback rule's flow).
    Param { param: u16 },
    /// Every parameter of each function (the default rule of an unresolved call).
    Every,
}

/// A value of a function that reaches the functions it runs through one of its parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Template {
    /// The value node.
    pub node: u32,
    /// The call that runs the functions (global id).
    pub call: u32,
    pub feed: Feed,
}

/// A parameter a function calls: directly, by passing it to a library call that runs it, by
/// calling it from a closure it runs (a captured parameter, see [`NestedRun`]), or by passing
/// it on to another function's called parameter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Invoked {
    /// The parameter (index into the function's parameters).
    pub param: u16,
    /// Result nodes of the calls in this function that run what the parameter holds, or that
    /// get back what a closure running it returns.
    pub results: Vec<u32>,
    /// Calls passing the parameter on: (call, target function, the target's parameter).
    pub forwards: Vec<(u32, u32, u16)>,
    /// Values of this function feeding the parameters of the functions run.
    pub feeds: Vec<Template>,
    /// Some run of the parameter here goes through a call HunterKai could not resolve (a
    /// library call that runs it by the default rule): what the runs return comes back over
    /// that call, which is never a proved edge.
    pub unresolved: bool,
}

/// A call through a captured parameter of the function that declares it (`action(credential)`
/// in a closure nested in `def with_credential(credential, action)`), which counts as a run of
/// that parameter there (see [`find_called`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NestedRun {
    /// The call (global id), in a closure nested in `func`.
    pub call: u32,
    /// The function whose parameter the closure captured.
    pub func: u32,
    /// That parameter.
    pub param: u16,
    /// The called parameters of other functions the closure runs through (`run_now(attempt)`
    /// in `func`, with `def run_now(fn): return fn()`): the run counts only while they stay
    /// kept.
    pub through: SmallVec<[(u32, u16); 1]>,
}

/// A call passing functions to a called parameter of a function of the scan: each gets the
/// call's own flows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pass {
    /// The call (global id).
    pub call: u32,
    /// The called function.
    pub target: u32,
    /// Its called parameter.
    pub param: u16,
    /// The functions passed there, sorted.
    pub funcs: SmallVec<[u32; 2]>,
}

/// Where closures and functions passed as parameters run, for the summaries and the graph.
#[derive(Default)]
pub(crate) struct ClosureIndex {
    /// Per function: its capture ports, sorted (captured values: nodes of enclosing functions
    /// or their captured-variable slots).
    ports: FunctionLists<u32>,
    /// Per function: (capture port, capture read node) of its own captures, sorted.
    reads: FunctionLists<(u32, u32)>,
    /// Summary flows, sorted: those of one source node lie side by side.
    pub flows: Vec<Flow>,
    /// The first flow of each source node.
    by_src: HashTable<u32>,
    /// (function of a flow's destination, flow), sorted.
    by_dst_fn: Vec<(u32, u32)>,
    /// The destinations of the flows, sorted, until the summary edges are added.
    dsts: Vec<u32>,
    /// Per function: the parameters it calls, sorted by parameter.
    pub invoked: FunctionLists<Invoked>,
    /// Calls passing functions to called parameters, sorted.
    pub passes: Vec<Pass>,
    /// Per function: capture ports it owns that closures it returns read, sorted.
    pub escapes: FunctionLists<u32>,
    /// Per function: functions whose summaries its own summary reads besides its callees
    /// (closures it runs, factories), sorted.
    pub uses: FunctionLists<u32>,
    /// Edge index -> (the value of the called function it runs through, a return): the edges
    /// a call site gets for the functions it passes to a called parameter.
    through: FxHashMap<u32, (u32, bool)>,
    /// Result nodes of the calls that pass a called parameter on.
    call_results: FxHashMap<u32, u32>,
    /// Calls through a captured parameter that count as runs of it, sorted by call.
    nested: Vec<NestedRun>,
}

/// One place a call runs a closure.
#[derive(Clone, Copy, Debug)]
struct Run {
    /// The call (global id) and the function it is in.
    call: u32,
    func: u32,
    closure: u32,
    how: How,
}

#[derive(Clone, Copy, Debug)]
enum How {
    /// The call runs the closure itself, or a library runs it as a callback.
    Direct { tier: EdgeTier },
    /// A function of the scan the call runs may run it through its parameter `param`.
    Through {
        tier: EdgeTier,
        target: u32,
        param: u16,
    },
}

fn facts_of(facts: &NodeFacts, n: u32) -> &[Ent] {
    facts
        .get(n as usize)
        .map(|f| f.ents.as_slice())
        .unwrap_or(&[])
}

/// The functions of the scan a value may be (not classes).
fn funcs_of(facts: &NodeFacts, n: u32) -> SmallVec<[u32; 2]> {
    let mut out: SmallVec<[u32; 2]> = facts_of(facts, n)
        .iter()
        .filter_map(|e| match e {
            Ent::Func(f) => Some(*f),
            _ => None,
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Each function's lexically enclosing function.
fn parents(prog: &Program<'_>) -> Vec<Option<u32>> {
    (0..prog.fns.len() as u32)
        .map(|g| {
            prog.func(g)
                .parent
                .and_then(|p| prog.gfn(prog.fn_module(g), p))
        })
        .collect()
}

/// True when `h` is `o` or lexically nested in it; false past [`MAX_NESTING`] levels, which is
/// noted against `h`.
fn within(hits: &HitLog, parents: &[Option<u32>], h: u32, o: u32) -> bool {
    let mut cur = Some(h);
    for _ in 0..MAX_NESTING {
        match cur {
            Some(c) if c == o => return true,
            Some(c) => cur = parents.get(c as usize).copied().flatten(),
            None => return false,
        }
    }
    if cur.is_some() {
        hits.note(Bound::ClosureNesting, h);
    }
    false
}

/// What the default callback rule of `call_edges` (`graph`) applies to: a call that is not a
/// call of functions of the scan, not modelled by a callback rule, not a decorator application
/// and not matched by name.
fn default_callbacks(info: &CallInfo<'_>, kind: CallKind) -> bool {
    let internal = !info.targets.is_empty() && !info.name_based;
    !(internal
        || info.ctor_default
        || info.resolution == Resolution::Intrinsic
        || info.callback_rule
        || info.name_based
        || kind == CallKind::Decorator)
}

/// Add the closures a call runs to `out`: its own targets, the callbacks a library runs, and the
/// functions it passes to functions of the scan.
fn runs_of(
    env: &Env<'_, '_>,
    facts: &NodeFacts,
    calls: &[CallInfo<'_>],
    gc: u32,
    out: &mut Vec<Run>,
) {
    let prog = env.prog;
    let call = prog.call(gc);
    let g = prog.call_fn[gc as usize];
    let info = &calls[gc as usize];
    if !info.name_based {
        for tg in &info.targets {
            if tg.kind == TargetKind::Direct {
                out.push(Run {
                    call: gc,
                    func: g,
                    closure: tg.func,
                    how: How::Direct { tier: info.tier },
                });
            }
            for &(a, k) in &tg.ports {
                for f in funcs_of(facts, a) {
                    out.push(Run {
                        call: gc,
                        func: g,
                        closure: f,
                        how: How::Through {
                            tier: info.tier,
                            target: tg.func,
                            param: k,
                        },
                    });
                }
            }
        }
    }
    for cb in &info.rule_callbacks {
        if cb.returns_result {
            out.push(Run {
                call: gc,
                func: g,
                closure: cb.func,
                how: How::Direct {
                    tier: EdgeTier::Strict,
                },
            });
        }
    }
    if default_callbacks(info, call.kind) {
        for a in &call.args {
            let Some(an) = prog.node(g, a.value) else {
                continue;
            };
            for f in funcs_of(facts, an) {
                if f != g {
                    out.push(Run {
                        call: gc,
                        func: g,
                        closure: f,
                        how: How::Direct {
                            tier: EdgeTier::Unknown,
                        },
                    });
                }
            }
        }
    }
}

impl ClosureIndex {
    /// The capture ports of function `f`, sorted.
    pub fn ports(&self, f: u32) -> &[u32] {
        self.ports.get(f as usize).map(Vec::as_slice).unwrap_or(&[])
    }

    /// The summary port number of capture port `port` of `f`: past its parameters and its
    /// `this` port.
    pub fn port_index(&self, prog: &Program<'_>, f: u32, port: u32) -> Option<u16> {
        let i = self.ports(f).binary_search(&port).ok()?;
        u16::try_from(prog.func(f).params.len() + 1 + i).ok()
    }

    /// The capture port behind summary port number `port` of `f`, if it is one.
    fn port_at(&self, prog: &Program<'_>, f: u32, port: u16) -> Option<u32> {
        let i = (port as usize).checked_sub(prog.func(f).params.len() + 1)?;
        self.ports(f).get(i).copied()
    }

    /// Whether summary port number `port` of `f` is the capture port of value `n`.
    pub fn captures(&self, prog: &Program<'_>, f: u32, port: u16, n: u32) -> bool {
        self.port_at(prog, f, port) == Some(n)
    }

    /// The flows whose source is `n`.
    pub fn flows_from(&self, n: u32) -> &[Flow] {
        let first = self
            .by_src
            .find(hash_of(&n), |&i| self.flows[i as usize].src == n);
        let Some(&first) = first else {
            return &[];
        };
        let from = &self.flows[first as usize..];
        let count = from.iter().take_while(|fl| fl.src == n).count();
        &from[..count]
    }

    /// Whether a flow reaches node `n` (the result of a call that runs a closure).
    pub fn flows_into(&self, n: u32) -> bool {
        self.dsts.binary_search(&n).is_ok()
    }

    /// Whether call `gc` passes functions to a called parameter (its result also gets what
    /// they return).
    pub fn passes_functions(&self, gc: u32) -> bool {
        self.passes.binary_search_by_key(&gc, |p| p.call).is_ok()
    }

    /// Where capture port `port` (a node) enters `f`: its own capture reads (every class) and
    /// the results of the calls in `f` that run a closure capturing it (the flow, for its mask).
    pub fn seeds(&self, f: u32, port: u32) -> (Vec<u32>, Vec<u32>) {
        let reads: Vec<u32> = self
            .reads
            .get(f as usize)
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .filter(|(p, _)| *p == port)
            .map(|(_, r)| *r)
            .collect();
        let first = self.by_dst_fn.partition_point(|&(g, _)| g < f);
        let flows: Vec<u32> = self.by_dst_fn[first..]
            .iter()
            .take_while(|&&(g, _)| g == f)
            .map(|&(_, i)| i)
            .filter(|&i| self.flows.get(i as usize).is_some_and(|fl| fl.src == port))
            .collect();
        (reads, flows)
    }

    /// The nodes of summary port `port` of `f` when it is a capture port (for witnesses that
    /// expand a summary edge into the closure): where the captured value enters `f`.
    pub fn port_nodes(&self, prog: &Program<'_>, f: u32, port: u16) -> Vec<u32> {
        let Some(p) = self.port_at(prog, f, port) else {
            return Vec::new();
        };
        let (mut nodes, flows) = self.seeds(f, p);
        nodes.extend(
            flows
                .into_iter()
                .filter_map(|i| self.flows.get(i as usize).map(|fl| fl.dst)),
        );
        nodes.sort_unstable();
        nodes.dedup();
        nodes
    }

    /// Record that edge `ei` runs through value `node` of the called function: the value that
    /// feeds the function it runs, or (`ret`) the result of the call that runs it.
    pub fn set_through(&mut self, ei: u32, node: u32, ret: bool) {
        self.through.insert(ei, (node, ret));
    }

    /// For an edge a call site got for a function it passes to a called parameter: the value
    /// of the called function it runs through, with the witness step that names it.
    pub fn through(&self, ei: u32) -> Option<(u32, StepKind, &'static str)> {
        let &(node, ret) = self.through.get(&ei)?;
        Some(if ret {
            (
                node,
                StepKind::Call,
                "returned by the function passed to the called function",
            )
        } else {
            (
                node,
                StepKind::Argument,
                "passed by the called function to the function it was given",
            )
        })
    }

    /// The parameters `f` calls.
    pub fn invoked(&self, f: u32) -> &[Invoked] {
        self.invoked
            .get(f as usize)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Whether `f` calls its parameter `param`.
    pub fn invokes(&self, f: u32, param: u16) -> bool {
        self.invoked(f)
            .binary_search_by_key(&param, |i| i.param)
            .is_ok()
    }

    /// Whether call `gc`, a call through a captured parameter, counts as a run of that
    /// parameter of the function that declares it ([`NestedRun`]), whose higher-order summary
    /// then carries what the call returns back to the callers that passed the functions run.
    pub fn nested_run(&self, gc: u32) -> bool {
        match self.nested.binary_search_by_key(&gc, |n| n.call) {
            Ok(i) => {
                let n = &self.nested[i];
                self.invokes(n.func, n.param) && n.through.iter().all(|&(t, p)| self.invokes(t, p))
            }
            Err(_) => false,
        }
    }

    /// Whether some run of parameter `param` of `f`, there or in the functions it passes the
    /// parameter on to, goes through a call HunterKai could not resolve (cycles cut; past the
    /// bound, it may, and the bound is noted against `f`).
    pub fn unresolved_run(&self, hits: &HitLog, f: u32, param: u16) -> bool {
        let mut seen: FxHashSet<(u32, u16)> = FxHashSet::default();
        let mut stack = vec![(f, param)];
        while let Some((g, k)) = stack.pop() {
            if seen.len() >= MAX_PASSED * MAX_NESTING {
                hits.note(Bound::ForwardedParameters, f);
                return true;
            }
            if !seen.insert((g, k)) {
                continue;
            }
            let Ok(i) = self.invoked(g).binary_search_by_key(&k, |i| i.param) else {
                continue;
            };
            let inv = &self.invoked(g)[i];
            if inv.unresolved {
                return true;
            }
            for &(_, target, tk) in &inv.forwards {
                stack.push((target, tk));
            }
        }
        false
    }

    /// A value of `f` holding what the functions run through its parameter `param` return: the
    /// first call that runs them, or else the first call passing the parameter on.
    pub fn returned_at(&self, f: u32, param: u16) -> Option<u32> {
        let i = self
            .invoked(f)
            .binary_search_by_key(&param, |i| i.param)
            .ok()?;
        let inv = &self.invoked(f)[i];
        inv.results.first().copied().or_else(|| {
            inv.forwards
                .first()
                .and_then(|&(gc, _, _)| self.call_results.get(&gc).copied())
        })
    }

    /// Every value that feeds the functions `f` runs through its parameter `param`, also through
    /// the functions it passes the parameter on to, sorted (cycles cut, bounded; the bound is
    /// noted against `f`).
    pub fn feeds_of(&self, hits: &HitLog, f: u32, param: u16) -> Vec<Template> {
        let mut out: Vec<Template> = Vec::new();
        let mut seen: FxHashSet<(u32, u16)> = FxHashSet::default();
        let mut stack = vec![(f, param)];
        while let Some((g, k)) = stack.pop() {
            if !seen.insert((g, k)) {
                continue;
            }
            if seen.len() > MAX_PASSED * MAX_NESTING {
                hits.note(Bound::ForwardedParameters, f);
                continue;
            }
            let Ok(i) = self.invoked(g).binary_search_by_key(&k, |i| i.param) else {
                continue;
            };
            let inv = &self.invoked(g)[i];
            out.extend(inv.feeds.iter().copied());
            for &(_, target, tk) in &inv.forwards {
                stack.push((target, tk));
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Find the closures, the calls through parameters and the flows of a bound program, and
    /// set the gates of the capture edges and of the edges of calls through parameters in
    /// `graph` (whose edges are built).
    pub fn build(
        env: &Env<'_, '_>,
        st: &Static,
        facts: &NodeFacts,
        calls: &[CallInfo<'_>],
        graph: &mut Graph<'_>,
    ) -> ClosureIndex {
        let prog = env.prog;
        let nf = prog.fns.len();
        let mut ix = ClosureIndex {
            ports: FunctionLists::new(nf),
            reads: FunctionLists::new(nf),
            invoked: FunctionLists::new(nf),
            escapes: FunctionLists::new(nf),
            uses: FunctionLists::new(nf),
            ..ClosureIndex::default()
        };
        let parents = parents(prog);
        let owner = |n: u32| graph.home.get(n as usize).copied().unwrap_or(u32::MAX);
        // Capture reads and the values they read.
        for g in 0..nf as u32 {
            let f = prog.func(g);
            if f.captures.is_empty() {
                continue;
            }
            for (vi, v) in f.values.iter().enumerate() {
                let ValueKind::Capture { capture } = v.kind else {
                    continue;
                };
                let nested = f
                    .captures
                    .get(capture as usize)
                    .is_some_and(|c| c.outer.is_some());
                let (Some(read), true) = (prog.node(g, vi as u32), nested) else {
                    continue;
                };
                if let Some(r) = st.res.get(&read) {
                    for &s in &r.nodes {
                        if owner(s) != u32::MAX && owner(s) != g {
                            ix.reads[g as usize].push((s, read));
                        }
                    }
                }
            }
            ix.reads[g as usize].sort_unstable();
            ix.reads[g as usize].dedup();
        }
        // Every place a call runs a closure, by call (`runs[first[c]..first[c + 1]]`).
        let mut runs: Vec<Run> = Vec::new();
        let mut first: Vec<u32> = Vec::with_capacity(prog.n_calls() as usize + 1);
        for gc in 0..prog.n_calls() {
            first.push(runs.len() as u32);
            runs_of(env, facts, calls, gc, &mut runs);
        }
        first.push(runs.len() as u32);
        let mut runs_by_closure: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
        for (i, r) in runs.iter().enumerate() {
            runs_by_closure.entry(r.closure).or_default().push(i as u32);
        }
        // Calls through parameters: the parameters each function calls, and the edges that
        // carry only context-free taint.
        let gated = find_called(env, facts, calls, graph, &parents, &mut ix);
        let gated_set: FxHashSet<u32> = gated.iter().copied().collect();
        // Which closures may run after, or outside, the call that created them.
        let mut escape = Escapes::find(env, facts, graph, &parents);
        let made_runs = factory_runs(env, calls, graph, &escape, &runs, &first);
        escape.outside = run_outside(
            env,
            graph,
            &parents,
            &Running {
                runs: &runs,
                by_closure: &runs_by_closure,
                made: &made_runs,
                gated: &gated_set,
            },
            &ix,
        );
        // Capture ports: each closure's own captures that stay in their call, then, to a
        // fixpoint, the captures of the closures each function runs from an enclosing call.
        let mut overflow = vec![false; nf];
        // Per function: its ports not handed on yet to the functions that run it. A port is
        // handed on once: whether a function takes it depends on the two alone, but for that
        // function's own bound, and one past the bound takes nothing more.
        let mut fresh: FunctionLists<u32> = FunctionLists::new(nf);
        for (g, (reads, over)) in ix.reads.iter().zip(overflow.iter_mut()).enumerate() {
            let mut own: Vec<u32> = reads
                .iter()
                .map(|(s, _)| *s)
                .filter(|&s| !escape.escaped(env.hits, g as u32, owner(s), &parents))
                .collect();
            own.dedup();
            if own.len() > MAX_CAPTURE_PORTS {
                env.hits.note(Bound::CapturePorts, g as u32);
                *over = true;
                own.clear();
            }
            if !own.is_empty() {
                fresh[g].extend(&own);
                ix.ports[g] = own;
            }
        }
        let mut work: Vec<u32> = (0..nf as u32)
            .filter(|&g| !ix.ports[g as usize].is_empty())
            .collect();
        let mut budget = nf.saturating_mul(MAX_CAPTURE_PORTS).max(1);
        while let Some(n) = work.pop() {
            let mut handed_on = std::mem::take(&mut fresh[n as usize]);
            if handed_on.is_empty() {
                continue;
            }
            handed_on.sort_unstable();
            let Some(rs) = runs_by_closure.get(&n) else {
                continue;
            };
            let mut last = None;
            for &ri in rs {
                let r = runs[ri as usize];
                // The runs are in call order, so those of one function follow each other.
                if last.replace(r.func) == Some(r.func) {
                    continue;
                }
                let h = r.func as usize;
                let mut place = Place::default();
                for &s in &handed_on {
                    let o = owner(s);
                    if o == r.func
                        || !place.within(o, || within(env.hits, &parents, r.func, o))
                        || overflow[h]
                        || place.escaped(|| escape.escaped(env.hits, r.func, o, &parents))
                    {
                        continue;
                    }
                    if let Err(pos) = ix.ports[h].binary_search(&s) {
                        if ix.ports[h].len() >= MAX_CAPTURE_PORTS || budget == 0 {
                            env.hits.note(Bound::CapturePorts, r.func);
                            overflow[h] = true;
                            continue;
                        }
                        budget -= 1;
                        ix.ports[h].insert(pos, s);
                        fresh[h].push(s);
                        work.push(r.func);
                    }
                }
            }
        }
        // Summary flows at the places closures run in their creating call, counted against
        // the bound as they are built.
        let mut list = FlowList::default();
        'runs: for r in &runs {
            let mut place = Place::default();
            let mut through = None;
            for &s in ix.ports(r.closure) {
                let o = owner(s);
                if !place.within(o, || within(env.hits, &parents, r.func, o)) {
                    continue;
                }
                let Some(dst) = result_node(prog, r.call) else {
                    continue;
                };
                let context_free = o != r.func
                    && (overflow[r.func as usize]
                        || place.escaped(|| escape.escaped(env.hits, r.func, o, &parents)));
                let (tier, mask) = match r.how {
                    How::Direct { tier } => (
                        tier,
                        FlowMask::Capture {
                            closure: r.closure,
                            port: s,
                        },
                    ),
                    How::Through {
                        tier,
                        target,
                        param,
                    } => (
                        *through.get_or_insert_with(|| {
                            through_tier(env.hits, &ix, tier, target, param)
                        }),
                        FlowMask::Through {
                            closure: r.closure,
                            port: s,
                            target,
                            param,
                        },
                    ),
                };
                if !list.push(Flow {
                    src: s,
                    dst,
                    call: r.call,
                    tier,
                    mask,
                    context_free,
                }) {
                    break 'runs;
                }
            }
        }
        // Factories: closures a function returns, run where its caller uses what it returned.
        let mut returned: FunctionLists<u32> = FunctionLists::new(nf);
        for (g, held) in escape.returned_by.iter() {
            for &o in held {
                let ports: Vec<u32> = ix
                    .ports(*g)
                    .iter()
                    .copied()
                    .filter(|&s| owner(s) == o)
                    .collect();
                if ports.is_empty() || escape.escaped(env.hits, *g, o, &parents) {
                    continue;
                }
                ix.escapes[o as usize].extend(ports);
                returned[o as usize].push(*g);
            }
        }
        for list in ix.escapes.filled_mut().chain(returned.filled_mut()) {
            list.sort_unstable();
            list.dedup();
        }
        if !list.full {
            made_flows(env, calls, &ix, &returned, &made_runs, &mut list);
        }
        let FlowList { mut flows, full } = list;
        flows.sort_unstable();
        flows.dedup();
        if full {
            // Past the bound: every closure reads its captures context-free, as heap.
            env.hits.note(Bound::ClosureFlows, 0);
            flows.clear();
            ix.ports.clear();
            ix.escapes.clear();
            overflow.iter_mut().for_each(|o| *o = true);
        }
        // Capture edges of closures that may outlive their call read context-free.
        for ei in 0..graph.edges.len() {
            let Some(e) = graph.edges.get(ei) else { break };
            if e.kind != EdgeKind::Capture {
                continue;
            }
            let g = owner(e.dst);
            let o = owner(e.src);
            if g == u32::MAX || o == u32::MAX {
                continue;
            }
            if overflow[g as usize] || escape.escaped(env.hits, g, o, &parents) {
                graph.edges.set_gate(ei, Gate::ToUp);
            }
        }
        for ei in gated {
            graph.edges.set_gate(ei as usize, Gate::UpToDown);
        }
        for (i, fl) in flows.iter().enumerate() {
            if i == 0 || flows[i - 1].src != fl.src {
                let source = |&i: &u32| hash_of(&flows[i as usize].src);
                ix.by_src.insert_unique(hash_of(&fl.src), i as u32, source);
            }
            ix.dsts.push(fl.dst);
            let df = owner(fl.dst);
            ix.by_dst_fn.push((df, i as u32));
            if let Some(u) = ix.uses.get_mut(df as usize) {
                u.push(fl.mask.closure());
                u.extend(fl.mask.deciders());
            }
            // The function a capture port flows from summarises the flow too.
            let sf = owner(fl.src);
            if sf != df
                && let Some(u) = ix.uses.get_mut(sf as usize)
            {
                u.push(fl.mask.closure());
                u.extend(fl.mask.deciders());
            }
        }
        for u in ix.uses.filled_mut() {
            u.sort_unstable();
            u.dedup();
        }
        ix.dsts.sort_unstable();
        ix.dsts.dedup();
        ix.by_dst_fn.sort_unstable();
        flows.shrink_to_fit();
        ix.flows = flows;
        ix
    }

    /// The summaries are computed and their edges added: free what only they read. The stages
    /// after them still ask where the captured values of a function enter it
    /// ([`ClosureIndex::port_nodes`]), what an edge into a called parameter runs through
    /// ([`ClosureIndex::through`]) and which calls pass functions to one
    /// ([`ClosureIndex::passes_functions`]).
    pub fn summaries_done(&mut self) {
        *self = ClosureIndex {
            ports: std::mem::take(&mut self.ports),
            reads: std::mem::take(&mut self.reads),
            flows: std::mem::take(&mut self.flows),
            by_dst_fn: std::mem::take(&mut self.by_dst_fn),
            through: std::mem::take(&mut self.through),
            passes: std::mem::take(&mut self.passes),
            ..ClosureIndex::default()
        };
    }
}

/// The result node of a call.
fn result_node(prog: &Program<'_>, gc: u32) -> Option<u32> {
    let g = *prog.call_fn.get(gc as usize)?;
    prog.node(g, prog.call(gc).result)
}

/// The tier of what comes back through a call of `target` that runs a closure through its
/// parameter `param`: the call's own tier, or `unknown` when a run of that parameter goes
/// through a call HunterKai could not resolve, which is never relabelled as proved.
fn through_tier(
    hits: &HitLog,
    ix: &ClosureIndex,
    tier: EdgeTier,
    target: u32,
    param: u16,
) -> EdgeTier {
    if ix.unresolved_run(hits, target, param) {
        EdgeTier::Unknown
    } else {
        tier
    }
}

/// What was found out about a function and the owner of a captured value: the ports of a closure
/// are sorted, so those of one owner follow each other and the answers hold for all of them.
#[derive(Default)]
struct Place {
    /// The owner the answers are for, and whether the function lies within it.
    within: Option<(u32, bool)>,
    escaped: Option<bool>,
}

impl Place {
    fn within(&mut self, owner: u32, ask: impl FnOnce() -> bool) -> bool {
        match self.within {
            Some((o, known)) if o == owner => known,
            _ => {
                let found = ask();
                *self = Place {
                    within: Some((owner, found)),
                    escaped: None,
                };
                found
            }
        }
    }

    /// Whether the function may outlive the call of the owner last asked about.
    fn escaped(&mut self, ask: impl FnOnce() -> bool) -> bool {
        *self.escaped.get_or_insert_with(ask)
    }
}

/// Which functions may run after the call that created them returned.
struct Escapes {
    /// Functions a heap slot may hold.
    heap: FxHashSet<u32>,
    /// Function -> functions whose return values may hold it, sorted.
    returned_by: Vec<(u32, Vec<u32>)>,
    /// (closure, enclosing function) pairs where a call runs the closure outside the places
    /// its flows from that function's captured values come back through (see
    /// [`run_outside`]).
    outside: FxHashSet<(u32, u32)>,
}

impl Escapes {
    fn find(
        env: &Env<'_, '_>,
        facts: &NodeFacts,
        graph: &Graph<'_>,
        parents: &[Option<u32>],
    ) -> Escapes {
        let prog = env.prog;
        let mut heap: FxHashSet<u32> = FxHashSet::default();
        for n in prog.n_values..graph.n_nodes {
            if graph.is_heap(n) {
                heap.extend(funcs_of(facts, n));
            }
        }
        let mut by: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
        for h in 0..prog.fns.len() as u32 {
            for &r in &prog.func(h).returns {
                let Some(rn) = prog.node(h, r) else { continue };
                for f in held(prog, facts, rn) {
                    // Only nested functions can capture anything.
                    if parents.get(f as usize).copied().flatten().is_some() {
                        by.entry(f).or_default().push(h);
                    }
                }
            }
        }
        let mut returned_by: Vec<(u32, Vec<u32>)> = by
            .into_iter()
            .map(|(f, mut hs)| {
                hs.sort_unstable();
                hs.dedup();
                (f, hs)
            })
            .collect();
        returned_by.sort_unstable();
        Escapes {
            heap,
            returned_by,
            outside: FxHashSet::default(),
        }
    }

    /// True when closure `g` may run after the call of `o` that created it returned, other than
    /// by being returned by `o` itself (a factory) or by a function nested in `o`: a heap slot
    /// holds it, or a function outside `o` returns it. So is a closure that a call runs where
    /// what it returns from `o`'s captured values would not come back ([`run_outside`]). A
    /// closure nested deeper in `o` than [`MAX_NESTING`] levels counts as escaped too: its
    /// creating call is not followed.
    fn escaped(&self, hits: &HitLog, g: u32, o: u32, parents: &[Option<u32>]) -> bool {
        if self.heap.contains(&g) || self.outside.contains(&(g, o)) || !within(hits, parents, g, o)
        {
            return true;
        }
        match self.returned_by.binary_search_by_key(&g, |(f, _)| *f) {
            Ok(i) => self.returned_by[i]
                .1
                .iter()
                .any(|&h| !within(hits, parents, h, o)),
            Err(_) => false,
        }
    }
}

/// The functions a returned value may hold: itself, the entries of a literal it is, and the
/// entries of the literals it may refer to.
fn held(prog: &Program<'_>, facts: &NodeFacts, n: u32) -> SmallVec<[u32; 2]> {
    let mut out = funcs_of(facts, n);
    let mut literals: SmallVec<[u32; 2]> = SmallVec::new();
    if matches!(
        prog.value(n).map(|v| &v.kind),
        Some(ValueKind::Container { .. })
    ) {
        literals.push(n);
    }
    for e in facts_of(facts, n) {
        if let Ent::Obj(o) = e {
            literals.push(*o);
        }
    }
    for l in literals {
        let (Some(ValueKind::Container { entries, .. }), Some(&lg)) = (
            prog.value(l).map(|v| &v.kind),
            prog.value_fn.get(l as usize),
        ) else {
            continue;
        };
        for en in entries {
            if let Some(x) = prog.node(lg, en.value) {
                out.extend(funcs_of(facts, x));
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The values of the function of `start` that hold what `start` holds: itself and the merges,
/// awaits and assignments it flows into there, at most [`MAX_DERIVED`] (a cut is noted against
/// `start`).
fn derived(hits: &HitLog, prog: &Program<'_>, graph: &Graph<'_>, start: u32) -> Vec<u32> {
    let g = prog.value_fn.get(start as usize).copied();
    let mut out: Vec<u32> = vec![start];
    let mut i = 0;
    while i < out.len() {
        if out.len() >= MAX_DERIVED {
            hits.note(Bound::DerivedValues, start);
            break;
        }
        let x = out[i];
        i += 1;
        for e in graph.out_edges(x) {
            if e.kind == EdgeKind::Local(StepKind::Assign)
                && prog.value_fn.get(e.dst as usize).copied() == g
                && !out.contains(&e.dst)
            {
                out.push(e.dst);
            }
        }
    }
    out.sort_unstable();
    out
}

/// Summary flows under construction, at most [`MAX_FLOWS`]: past it, `full` is set and no
/// more are kept, so a hostile file never builds more than the bound.
#[derive(Default)]
struct FlowList {
    flows: Vec<Flow>,
    full: bool,
}

impl FlowList {
    /// Keep `flow`; false (and `full` set) when the bound is reached.
    fn push(&mut self, flow: Flow) -> bool {
        if self.flows.len() >= MAX_FLOWS {
            self.full = true;
            return false;
        }
        reserve_next(&mut self.flows, 1);
        self.flows.push(flow);
        true
    }
}

/// The places call `gc` runs a closure.
fn runs_at<'r>(runs: &'r [Run], first: &[u32], gc: u32) -> &'r [Run] {
    let (Some(&a), Some(&b)) = (first.get(gc as usize), first.get(gc as usize + 1)) else {
        return &[];
    };
    runs.get(a as usize..b as usize).unwrap_or(&[])
}

/// A closure a factory returned, run in the function that called the factory, on what that
/// call returned.
#[derive(Clone, Copy, Debug)]
struct MadeRun {
    /// The factory call (global id).
    call: u32,
    /// The factory: a function of the scan that returns the closure.
    factory: u32,
    /// Where the caller runs it.
    run: Run,
}

/// Every place the caller of a factory call runs a closure the factory returns, from the
/// call's result: as the callee, or as an argument (a library callback, a higher-order
/// function). At most [`MAX_FACTORY_WORK`] calls are looked at; past it, the factory calls left
/// over get none (their closures then read their captures context-free).
fn factory_runs(
    env: &Env<'_, '_>,
    calls: &[CallInfo<'_>],
    graph: &Graph<'_>,
    escape: &Escapes,
    runs: &[Run],
    first: &[u32],
) -> Vec<MadeRun> {
    let prog = env.prog;
    // Per function: the closures it returns.
    let mut returns_of: Vec<Vec<u32>> = vec![Vec::new(); prog.fns.len()];
    for (c, hs) in &escape.returned_by {
        for &h in hs {
            if let Some(v) = returns_of.get_mut(h as usize) {
                v.push(*c);
            }
        }
    }
    for v in &mut returns_of {
        v.sort_unstable();
        v.dedup();
    }
    let mut out: Vec<MadeRun> = Vec::new();
    let mut work = 0usize;
    for gc in 0..prog.n_calls() {
        let info = &calls[gc as usize];
        if info.name_based {
            continue;
        }
        let g = prog.call_fn[gc as usize];
        let Some(result) = result_node(prog, gc) else {
            continue;
        };
        let mut held: Option<Vec<u32>> = None;
        for tg in &info.targets {
            let made = returns_of
                .get(tg.func as usize)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if tg.kind != TargetKind::Direct || made.is_empty() {
                continue;
            }
            let held = held.get_or_insert_with(|| derived(env.hits, prog, graph, result));
            // Every call of the caller that runs a closure from what the factory returned.
            let cbase = prog.fns[g as usize].cbase;
            let n_calls = prog.func(g).calls.len() as u32;
            work = work.saturating_add(n_calls as usize);
            if work > MAX_FACTORY_WORK {
                env.hits.note(Bound::FactoryWork, 0);
                return out;
            }
            for ic in cbase..cbase + n_calls {
                let icall = prog.call(ic);
                let callee = prog.node(g, icall.callee);
                let from_args = || {
                    icall.args.iter().any(|a| {
                        prog.node(g, a.value)
                            .is_some_and(|an| held.binary_search(&an).is_ok())
                    })
                };
                for &r in runs_at(runs, first, ic) {
                    if made.binary_search(&r.closure).is_err() {
                        continue;
                    }
                    let from_result = match r.how {
                        How::Direct { .. } => {
                            callee.is_some_and(|c| held.binary_search(&c).is_ok()) || from_args()
                        }
                        How::Through { .. } => from_args(),
                    };
                    if from_result {
                        out.push(MadeRun {
                            call: gc,
                            factory: tg.func,
                            run: r,
                        });
                        if out.len() >= MAX_FLOWS {
                            env.hits.note(Bound::ClosureFlows, 0);
                            return out;
                        }
                    }
                }
            }
        }
    }
    out
}

/// The flows of the closures factories return, where their callers run them: from each
/// argument of the factory call to the result of the call that runs the closure. `returned`
/// is, per factory, the closures it returns whose captures stay in its call.
fn made_flows(
    env: &Env<'_, '_>,
    calls: &[CallInfo<'_>],
    ix: &ClosureIndex,
    returned: &FunctionLists<u32>,
    made: &[MadeRun],
    list: &mut FlowList,
) {
    let prog = env.prog;
    for m in made {
        let o = m.factory;
        let r = m.run;
        let kept = returned
            .get(o as usize)
            .is_some_and(|v| v.binary_search(&r.closure).is_ok());
        let Some(esc) = ix.escapes.get(o as usize) else {
            continue;
        };
        let info = &calls[m.call as usize];
        let (true, Some(dst)) = (kept, result_node(prog, r.call)) else {
            continue;
        };
        for tg in info
            .targets
            .iter()
            .filter(|t| t.func == o && t.kind == TargetKind::Direct)
        {
            for &s in ix.ports(r.closure) {
                if esc.binary_search(&s).is_err() {
                    continue;
                }
                for &(b, j) in &tg.ports {
                    let (tier, mask) = match r.how {
                        How::Direct { tier } => (
                            tier.max(info.tier),
                            FlowMask::Factory {
                                factory: o,
                                arg: j,
                                closure: r.closure,
                                port: s,
                            },
                        ),
                        How::Through {
                            tier,
                            target,
                            param,
                        } => (
                            through_tier(env.hits, ix, tier, target, param).max(info.tier),
                            FlowMask::FactoryThrough {
                                factory: o,
                                arg: j,
                                closure: r.closure,
                                port: s,
                                target,
                                param,
                            },
                        ),
                    };
                    if !list.push(Flow {
                        src: b,
                        dst,
                        call: r.call,
                        tier,
                        mask,
                        context_free: false,
                    }) {
                        return;
                    }
                }
            }
        }
    }
}

/// What [`run_outside`] reads about where closures run.
struct Running<'r> {
    /// Every place a call runs a closure.
    runs: &'r [Run],
    /// Indices into `runs` by closure.
    by_closure: &'r FxHashMap<u32, Vec<u32>>,
    /// The places factory callers run what factories return.
    made: &'r [MadeRun],
    /// Edges of calls through kept parameters (they carry only context-free taint).
    gated: &'r FxHashSet<u32>,
}

/// The (closure, enclosing function) pairs where a call runs the closure at a place what it
/// returns from that function's captured values would not come back from.
///
/// A closure's captured values stay bound to the call that created it, so what it returns
/// from them may only come back at a place a summary flow lands: a call running it in the
/// enclosing function or a function nested there, or a call of the factory's caller on what the
/// factory returned (for the factory's own captured values). Every other call whose result
/// gets the closure's return value must relay it: run it through a kept parameter of its
/// function (or pass that parameter on), with a result that reaches nothing there but the
/// function's return values. The higher-order summary then carries it to the callers, which
/// are places the closure runs too. Any other call (through a field or an element, by a
/// constructor, matched by name, or one whose result feeds a sink, a heap slot or another call)
/// makes the closure read those captures context-free.
fn run_outside(
    env: &Env<'_, '_>,
    graph: &Graph<'_>,
    parents: &[Option<u32>],
    running: &Running<'_>,
    ix: &ClosureIndex,
) -> FxHashSet<(u32, u32)> {
    let prog = env.prog;
    let run_set: FxHashSet<(u32, u32)> = running.runs.iter().map(|r| (r.call, r.closure)).collect();
    let landing: FxHashSet<(u32, u32, u32)> = running
        .made
        .iter()
        .map(|m| (m.run.call, m.run.closure, m.factory))
        .collect();
    let mut relayed: FxHashMap<u32, bool> = FxHashMap::default();
    let mut operands: FxHashMap<u32, FxHashSet<u32>> = FxHashMap::default();
    let mut out: FxHashSet<(u32, u32)> = FxHashSet::default();
    for c in 0..prog.fns.len() as u32 {
        if parents.get(c as usize).copied().flatten().is_none() {
            continue;
        }
        // The calls whose results get what `c` returns: (call, whether the call may relay it).
        let mut at: Vec<(u32, bool)> = Vec::new();
        for &r in prog.returned(c) {
            let Some(rn) = prog.node(c, r) else { continue };
            for &ei in graph.fwd.of(rn) {
                let Some(e) = graph.edges.get(ei as usize) else {
                    continue;
                };
                if let EdgeKind::Ret { call } | EdgeKind::CallbackRet { call } = e.kind {
                    // A call through a kept parameter, or through a captured one that counts
                    // as a run of it, may relay what the closure returns.
                    let kept = running.gated.contains(&ei) || ix.nested_run(call);
                    at.push((call, kept));
                }
            }
        }
        for &ri in running.by_closure.get(&c).map(Vec::as_slice).unwrap_or(&[]) {
            let Some(r) = running.runs.get(ri as usize) else {
                continue;
            };
            if let How::Through { target, param, .. } = r.how
                && ix.invokes(target, param)
            {
                let passed_on = ix
                    .invoked(r.func)
                    .iter()
                    .any(|inv| inv.forwards.contains(&(r.call, target, param)));
                at.push((r.call, passed_on));
            }
        }
        at.sort_unstable();
        at.dedup();
        for (gc, may_relay) in at {
            let h = prog.call_fn[gc as usize];
            if may_relay {
                let ops: &FxHashSet<u32> =
                    operands.entry(h).or_insert_with(|| operands_of(prog, h));
                if *relayed
                    .entry(gc)
                    .or_insert_with(|| relays(env.hits, prog, graph, gc, ops))
                {
                    continue;
                }
            }
            let mut o = parents.get(c as usize).copied().flatten();
            for _ in 0..MAX_NESTING {
                let Some(oo) = o else { break };
                let lands = (run_set.contains(&(gc, c)) && within(env.hits, parents, h, oo))
                    || landing.contains(&(gc, c, oo));
                if !lands {
                    out.insert((c, oo));
                }
                o = parents.get(oo as usize).copied().flatten();
            }
            if o.is_some() {
                env.hits.note(Bound::ClosureNesting, c);
            }
        }
    }
    out
}

/// The values of function `h` other functions see: the callees, receivers and arguments of
/// its calls and the values it stores.
fn operands_of(prog: &Program<'_>, h: u32) -> FxHashSet<u32> {
    let f = prog.func(h);
    let mut out: FxHashSet<u32> = FxHashSet::default();
    let cbase = prog.fns[h as usize].cbase;
    for gc in cbase..cbase + f.calls.len() as u32 {
        let call = prog.call(gc);
        let vals = call
            .receiver
            .into_iter()
            .chain(std::iter::once(call.callee))
            .chain(call.args.iter().map(|a| a.value));
        out.extend(vals.filter_map(|v| prog.node(h, v)));
    }
    out.extend(f.stores.iter().filter_map(|s| prog.node(h, s.value)));
    out
}

/// True when the result of call `gc` reaches nothing in its function but that function's
/// return values, through its own values: no call, store, slot or sink there sees it. At most
/// [`MAX_RELAYED`] values are followed (a cut is noted against `gc`).
fn relays(
    hits: &HitLog,
    prog: &Program<'_>,
    graph: &Graph<'_>,
    gc: u32,
    operands: &FxHashSet<u32>,
) -> bool {
    let Some(start) = result_node(prog, gc) else {
        return false;
    };
    let h = prog.call_fn[gc as usize];
    let mut seen: Vec<u32> = vec![start];
    let mut i = 0;
    while let Some(&x) = seen.get(i) {
        i += 1;
        if operands.contains(&x) {
            return false;
        }
        for e in graph.out_edges(x) {
            match e.kind {
                // Returned to the function's callers.
                EdgeKind::Ret { .. } | EdgeKind::CallbackRet { .. } => {}
                EdgeKind::Local(_)
                    if graph.home.get(e.dst as usize) == Some(&h) && !graph.is_heap(e.dst) =>
                {
                    if !seen.contains(&e.dst) {
                        if seen.len() >= MAX_RELAYED {
                            hits.note(Bound::RelayedValues, gc);
                            return false;
                        }
                        seen.push(e.dst);
                    }
                }
                _ => return false,
            }
        }
    }
    true
}

/// Calls through parameters: fill `ix.invoked` (which parameters each function calls) and
/// `ix.passes` (where callers pass functions to them), and return the edges that carry only
/// context-free taint, sorted.
fn find_called(
    env: &Env<'_, '_>,
    facts: &NodeFacts,
    calls: &[CallInfo<'_>],
    graph: &Graph<'_>,
    parents: &[Option<u32>],
    ix: &mut ClosureIndex,
) -> Vec<u32> {
    let prog = env.prog;
    // Calls through parameters: (call, function, parameter), by how they run what it holds.
    let mut direct: Vec<(u32, u32, u16)> = Vec::new();
    let mut library: Vec<(u32, u32, u16)> = Vec::new();
    for gc in 0..prog.n_calls() {
        let g = prog.call_fn[gc as usize];
        let call = prog.call(gc);
        let info = &calls[gc as usize];
        if let Some(k) = param_of(prog, g, call.callee)
            && !info.name_based
            && info.targets.iter().any(|t| t.kind == TargetKind::Direct)
        {
            direct.push((gc, g, k));
        }
        let lib = default_callbacks(info, call.kind) || !info.rule_callbacks.is_empty();
        if lib {
            for a in &call.args {
                if let Some(k) = param_of(prog, g, a.value) {
                    library.push((gc, g, k));
                }
            }
        }
    }
    direct.sort_unstable();
    direct.dedup();
    library.sort_unstable();
    library.dedup();
    let mut by_fn: FxHashMap<(u32, u16), Invoked> = FxHashMap::default();
    // Call -> (called parameter, the functions it runs there whose edges carry only
    // context-free taint once the parameter is kept).
    type Runs = SmallVec<[(u16, SmallVec<[u32; 2]>); 1]>;
    let mut gate_calls: FxHashMap<u32, Runs> = FxHashMap::default();
    // Call -> the (function, parameter) runs it makes, for the closures run through them.
    let mut runs_at: FxHashMap<u32, SmallVec<[(u32, u16); 1]>> = FxHashMap::default();
    for &(gc, g, k) in &direct {
        if !instantiable(env, calls, graph, g, k) {
            continue;
        }
        runs_at.entry(gc).or_default().push((g, k));
        let call = prog.call(gc);
        let info = &calls[gc as usize];
        let defaults = default_funcs(env, facts, g, k);
        let run: SmallVec<[u32; 2]> = info
            .targets
            .iter()
            .filter(|t| t.kind == TargetKind::Direct && !defaults.contains(&t.func))
            .map(|t| t.func)
            .collect();
        let inv = by_fn.entry((g, k)).or_insert_with(|| Invoked {
            param: k,
            ..Invoked::default()
        });
        inv.results.extend(prog.node(g, call.result));
        for a in &call.args {
            if let Some(an) = prog.node(g, a.value) {
                inv.feeds.push(Template {
                    node: an,
                    call: gc,
                    feed: Feed::Arg,
                });
            }
        }
        gate_calls.entry(gc).or_default().push((k, run));
    }
    for &(gc, g, k) in &library {
        if !instantiable(env, calls, graph, g, k) {
            continue;
        }
        runs_at.entry(gc).or_default().push((g, k));
        let call = prog.call(gc);
        let info = &calls[gc as usize];
        let Some(pn) = param_node(prog, g, k) else {
            continue;
        };
        let defaults = default_funcs(env, facts, g, k);
        let run: SmallVec<[u32; 2]> = funcs_of(facts, pn)
            .into_iter()
            .filter(|f| !defaults.contains(f))
            .collect();
        let inv = by_fn.entry((g, k)).or_insert_with(|| Invoked {
            param: k,
            ..Invoked::default()
        });
        // The default rule of a call HunterKai could not resolve runs what it is given: what
        // those runs return comes back over an unresolved call.
        inv.unresolved |= default_callbacks(info, call.kind);
        if let Some(rn) = prog.node(g, call.result)
            && (default_callbacks(info, call.kind)
                || info.rule_callbacks.iter().any(|c| c.returns_result))
        {
            inv.results.push(rn);
        }
        if default_callbacks(info, call.kind) {
            let others = call
                .receiver
                .into_iter()
                .chain(call.args.iter().map(|a| a.value))
                .filter_map(|v| prog.node(g, v))
                .filter(|&n| n != pn);
            for x in others {
                inv.feeds.push(Template {
                    node: x,
                    call: gc,
                    feed: Feed::Every,
                });
            }
        }
        for cb in &info.rule_callbacks {
            if run.contains(&cb.func) {
                for &(x, port) in &cb.ports {
                    inv.feeds.push(Template {
                        node: x,
                        call: gc,
                        feed: Feed::Param { param: port },
                    });
                }
            }
        }
        gate_calls.entry(gc).or_default().push((k, run));
    }
    // Calls through a captured parameter, from closures that run in their creator's call:
    // runs of that parameter there, whose results come back as the closures' results.
    let mut nested: Vec<NestedRun> = Vec::new();
    for (run, results, unresolved) in nested_runs(env, facts, calls, graph, parents, &runs_at) {
        let inv = by_fn
            .entry((run.func, run.param))
            .or_insert_with(|| Invoked {
                param: run.param,
                ..Invoked::default()
            });
        inv.results.extend(results);
        inv.unresolved |= unresolved;
        nested.push(run);
    }
    nested.sort_by_key(|n| n.call);
    ix.nested = nested;
    // Parameters passed on to called parameters, to a fixpoint: (call, caller, the caller's
    // parameter, target, the target's parameter) for every call that passes a parameter
    // of its function to a function of the scan.
    let mut candidates: Vec<(u32, u32, u16, u32, u16)> = Vec::new();
    for gc in 0..prog.n_calls() {
        let info = &calls[gc as usize];
        if info.name_based {
            continue;
        }
        let g = prog.call_fn[gc as usize];
        for tg in &info.targets {
            if tg.kind != TargetKind::Direct {
                continue;
            }
            for &(a, k) in &tg.ports {
                if let Some(own) = param_of_node(prog, g, a)
                    && instantiable(env, calls, graph, g, own)
                {
                    candidates.push((gc, g, own, tg.func, k));
                }
            }
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    let mut changed = true;
    let mut rounds = 0usize;
    while changed {
        if rounds >= MAX_NESTING {
            env.hits.note(Bound::ForwardingRounds, 0);
            break;
        }
        changed = false;
        rounds += 1;
        for &(gc, g, own, target, k) in &candidates {
            if !by_fn.contains_key(&(target, k)) {
                continue;
            }
            let inv = by_fn.entry((g, own)).or_insert_with(|| Invoked {
                param: own,
                ..Invoked::default()
            });
            let fw = (gc, target, k);
            if !inv.forwards.contains(&fw) {
                inv.forwards.push(fw);
                changed = true;
            }
        }
    }
    // Call sites passing values to called parameters: (call, caller, target, the target's
    // parameter, the value passed).
    let mut sites: Vec<(u32, u32, u32, u16, u32)> = Vec::new();
    for gc in 0..prog.n_calls() {
        let info = &calls[gc as usize];
        if info.name_based {
            continue;
        }
        let g = prog.call_fn[gc as usize];
        for tg in &info.targets {
            if tg.kind != TargetKind::Direct {
                continue;
            }
            for &(a, k) in &tg.ports {
                if by_fn.contains_key(&(tg.func, k)) {
                    sites.push((gc, g, tg.func, k, a));
                }
            }
        }
    }
    sites.sort_unstable();
    sites.dedup();
    // Each call site passing functions gets their flows, unless it passes its own called
    // parameter on (its callers get them). A parameter given more functions than the bound
    // keeps the context-free flows, and so does every parameter only passed on to it; a
    // parameter that keeps them passes its functions on as ordinary arguments.
    let mut dropped: FxHashSet<(u32, u16)> = FxHashSet::default();
    let mut passes: Vec<Pass>;
    loop {
        let before = dropped.len();
        passes = Vec::new();
        for &(gc, g, target, k, a) in &sites {
            if dropped.contains(&(target, k)) {
                continue;
            }
            if let Some(own) = param_of_node(prog, g, a)
                && !dropped.contains(&(g, own))
                && by_fn
                    .get(&(g, own))
                    .is_some_and(|i| i.forwards.contains(&(gc, target, k)))
            {
                continue;
            }
            let funcs = funcs_of(facts, a);
            if funcs.is_empty() {
                continue;
            }
            if funcs.len() > MAX_PASSED {
                env.hits.note(Bound::PassedFunctions, target);
                dropped.insert((target, k));
                continue;
            }
            passes.push(Pass {
                call: gc,
                target,
                param: k,
                funcs,
            });
        }
        for (key, inv) in by_fn.iter() {
            let live = inv
                .forwards
                .iter()
                .any(|&(_, target, k)| !dropped.contains(&(target, k)));
            if !live && inv.results.is_empty() && inv.feeds.is_empty() {
                dropped.insert(*key);
            }
        }
        if dropped.len() == before {
            break;
        }
    }
    for inv in by_fn.values_mut() {
        inv.forwards
            .retain(|&(_, target, k)| !dropped.contains(&(target, k)));
    }
    let estimate: usize = passes
        .iter()
        .map(|p| p.funcs.len() * 8)
        .fold(0usize, usize::saturating_add);
    if estimate > MAX_FLOWS {
        env.hits.note(Bound::ClosureFlows, 0);
        return Vec::new();
    }
    passes.sort_by_key(|p| (p.call, p.target, p.param));
    let mut keys: Vec<(u32, u16)> = by_fn
        .keys()
        .copied()
        .filter(|k| !dropped.contains(k))
        .collect();
    keys.sort_unstable();
    for (g, k) in keys {
        if let Some(mut inv) = by_fn.remove(&(g, k)) {
            inv.results.sort_unstable();
            inv.results.dedup();
            inv.forwards.sort_unstable();
            inv.feeds.sort_unstable();
            inv.feeds.dedup();
            for &(gc, _, _) in &inv.forwards {
                if let Some(rn) = result_node(prog, gc) {
                    ix.call_results.insert(gc, rn);
                }
            }
            ix.invoked[g as usize].push(inv);
        }
    }
    for v in ix.invoked.filled_mut() {
        v.sort_by_key(|i| i.param);
    }
    ix.passes = passes;
    // The edges of the calls that run what a kept parameter holds, into and out of the
    // functions it holds.
    let mut out: Vec<u32> = Vec::new();
    for (ei, e) in graph.edges.iter().enumerate() {
        let (call, into) = match e.kind {
            EdgeKind::Arg { call } | EdgeKind::CallbackArg { call } => (call, true),
            EdgeKind::Ret { call } | EdgeKind::CallbackRet { call } => (call, false),
            _ => continue,
        };
        let Some(runs) = gate_calls.get(&call) else {
            continue;
        };
        let g = prog.call_fn[call as usize];
        let f = graph
            .home
            .get(if into { e.dst } else { e.src } as usize)
            .copied()
            .unwrap_or(u32::MAX);
        if runs
            .iter()
            .any(|(k, run)| run.contains(&f) && ix.invokes(g, *k))
        {
            out.push(ei as u32);
        }
    }
    out
}

/// What a call through a captured parameter adds to the runs of that parameter: the values of
/// the function declaring it that get what the call returns, and whether that comes back over
/// a call HunterKai could not resolve.
type NestedFound = (NestedRun, SmallVec<[u32; 2]>, bool);

/// The calls through a captured parameter that count as runs of it in the function that
/// declares it (`action(credential)` in `attempt`, nested in `def with_credential(credential,
/// action)`). Such a call runs what that function's caller passed, in that function's call,
/// when:
///
/// * it resolves to functions of the scan (not by name), the parameter is one every value of
///   which comes from the calls of the function (`instantiable`), and the closure making the
///   call is nested directly in the function;
/// * its result reaches nothing in the closure but the closure's return values (`relays`);
/// * every call the closure's return values come back to runs it in the function's call,
///   with a result reaching nothing there but the function's return values: a call of it in
///   the function, a library call there that runs it as a callback, or a call there of a
///   function of the scan that runs it through a kept parameter (`runs_at`), whose own call
///   relays its result in the same way.
///
/// What the call returns then reaches the function's return values only, which its
/// higher-order summary carries back to each caller with the functions that caller passed.
fn nested_runs(
    env: &Env<'_, '_>,
    facts: &NodeFacts,
    calls: &[CallInfo<'_>],
    graph: &Graph<'_>,
    parents: &[Option<u32>],
    runs_at: &FxHashMap<u32, SmallVec<[(u32, u16); 1]>>,
) -> Vec<NestedFound> {
    let prog = env.prog;
    let mut out: Vec<NestedFound> = Vec::new();
    let mut operands: FxHashMap<u32, FxHashSet<u32>> = FxHashMap::default();
    for gc in 0..prog.n_calls() {
        let n = prog.call_fn[gc as usize];
        let call = prog.call(gc);
        let info = &calls[gc as usize];
        if info.name_based || !info.targets.iter().any(|t| t.kind == TargetKind::Direct) {
            continue;
        }
        let f = prog.func(n);
        let Some(ValueKind::Capture { capture }) = f.value(call.callee).map(|v| &v.kind) else {
            continue;
        };
        let Some((of, ov)) = f.captures.get(*capture as usize).and_then(|c| c.outer) else {
            continue;
        };
        let Some(e) = prog.gfn(prog.fn_module(n), of) else {
            continue;
        };
        let Some(k) = param_of(prog, e, ov) else {
            continue;
        };
        if parents.get(n as usize).copied().flatten() != Some(e)
            || !instantiable(env, calls, graph, e, k)
        {
            continue;
        }
        let relayed = |operands: &mut FxHashMap<u32, FxHashSet<u32>>, c: u32| {
            let h = prog.call_fn[c as usize];
            let ops = operands.entry(h).or_insert_with(|| operands_of(prog, h));
            relays(env.hits, prog, graph, c, ops)
        };
        if !relayed(&mut operands, gc) {
            continue;
        }
        let Some((results, through, unresolved)) =
            closure_landings(env, facts, calls, graph, runs_at, n, e, &mut |c| {
                relayed(&mut operands, c)
            })
        else {
            continue;
        };
        out.push((
            NestedRun {
                call: gc,
                func: e,
                param: k,
                through,
            },
            results,
            unresolved,
        ));
    }
    out
}

/// Where what a closure returns comes back to (see [`closure_landings`]): the values that get
/// it, the called parameters of other functions it runs through, and whether a run goes
/// through a call HunterKai could not resolve.
type Landings = (SmallVec<[u32; 2]>, SmallVec<[(u32, u16); 1]>, bool);

/// Where what closure `n` (nested in `e`) returns comes back to, when each call it comes back
/// to runs it in `e`'s call and `relayed` holds for that call's result in `e` (see
/// [`nested_runs`]): the values of `e` that get it, the called parameters of other functions
/// it runs through, and whether a run goes through a call HunterKai could not resolve. `None`
/// when it comes back to nothing, or to any other place.
#[allow(clippy::too_many_arguments)]
fn closure_landings(
    env: &Env<'_, '_>,
    facts: &NodeFacts,
    calls: &[CallInfo<'_>],
    graph: &Graph<'_>,
    runs_at: &FxHashMap<u32, SmallVec<[(u32, u16); 1]>>,
    n: u32,
    e: u32,
    relayed: &mut dyn FnMut(u32) -> bool,
) -> Option<Landings> {
    let prog = env.prog;
    // The calls what `n` returns comes back to, and whether through a callback.
    let mut back: Vec<(u32, bool)> = Vec::new();
    for &r in prog.returned(n) {
        let rn = prog.node(n, r)?;
        for x in graph.out_edges(rn) {
            match x.kind {
                EdgeKind::Ret { call } => back.push((call, false)),
                EdgeKind::CallbackRet { call } => back.push((call, true)),
                _ => {}
            }
        }
    }
    back.sort_unstable();
    back.dedup();
    if back.is_empty() {
        return None;
    }
    let mut results: SmallVec<[u32; 2]> = SmallVec::new();
    let mut through: SmallVec<[(u32, u16); 1]> = SmallVec::new();
    let mut unresolved = false;
    for (lc, callback) in back {
        let h = *prog.call_fn.get(lc as usize)?;
        let info = calls.get(lc as usize)?;
        let by_default = callback && default_callbacks(info, prog.call(lc).kind);
        if h == e {
            // A call of the closure in `e`, or a library call there that runs it.
            if !relayed(lc) {
                return None;
            }
            results.extend(result_node(prog, lc));
            unresolved |= by_default;
            continue;
        }
        // A function of the scan that runs it through its parameter, called from `e` with
        // the closure.
        let (t, p) = runs_at.get(&lc)?.iter().copied().find(|&(t, p)| {
            t == h && param_node(prog, t, p).is_some_and(|pn| funcs_of(facts, pn).contains(&n))
        })?;
        if !relayed(lc) {
            return None;
        }
        let ebase = prog.fns[e as usize].cbase;
        let mut passing = false;
        for ic in ebase..ebase + prog.func(e).calls.len() as u32 {
            let passes = calls.get(ic as usize).is_some_and(|ci| {
                !ci.name_based
                    && ci.targets.iter().any(|tg| {
                        tg.func == t
                            && tg.kind == TargetKind::Direct
                            && tg
                                .ports
                                .iter()
                                .any(|&(a, port)| port == p && funcs_of(facts, a).contains(&n))
                    })
            });
            if passes {
                if !relayed(ic) {
                    return None;
                }
                results.extend(result_node(prog, ic));
                passing = true;
            }
        }
        if !passing {
            return None;
        }
        if !through.contains(&(t, p)) {
            through.push((t, p));
        }
        unresolved |= by_default;
    }
    results.sort_unstable();
    results.dedup();
    Some((results, through, unresolved))
}

/// The value id of a node of its own function (for comparing with a call's operands).
fn a_value(prog: &Program<'_>, n: u32) -> u32 {
    prog.value_fn
        .get(n as usize)
        .map(|&g| n - prog.fns[g as usize].vbase)
        .unwrap_or(u32::MAX)
}

/// The parameter index of value `v` of function `g` when it is a plain parameter of `g`.
fn param_of(prog: &Program<'_>, g: u32, v: u32) -> Option<u16> {
    let f = prog.func(g);
    let ValueKind::Param { param } = f.value(v)?.kind else {
        return None;
    };
    let p = f.params.get(param as usize)?;
    matches!(p.kind, ParamKind::Positional | ParamKind::KeywordOnly)
        .then(|| u16::try_from(param).ok())
        .flatten()
}

/// [`param_of`] for a node.
fn param_of_node(prog: &Program<'_>, g: u32, n: u32) -> Option<u16> {
    if prog.value_fn.get(n as usize) != Some(&g) {
        return None;
    }
    param_of(prog, g, a_value(prog, n))
}

/// The node of parameter `k` of `g`.
fn param_node(prog: &Program<'_>, g: u32, k: u16) -> Option<u32> {
    let p = prog.func(g).params.get(k as usize)?;
    prog.node(g, p.value)
}

/// The functions parameter `k` of `g` may hold from its default: they do not depend on the
/// caller.
fn default_funcs(env: &Env<'_, '_>, facts: &NodeFacts, g: u32, k: u16) -> SmallVec<[u32; 2]> {
    let prog = env.prog;
    prog.func(g)
        .params
        .get(k as usize)
        .and_then(|p| prog.param_default_node(g, p))
        .map(|d| funcs_of(facts, d))
        .unwrap_or_default()
}

/// True when every value of parameter `k` of `g` comes from an argument of a call of the scan
/// that runs `g` itself (or from its default; a closure capturing the parameter without
/// assigning it adds none): each caller's functions can then be given that caller's flows. A
/// constructor call (its result is the new object, not what `g` returns) and a call matched by
/// name get no such flows, so a value either passes keeps the context-free flows.
fn instantiable(
    env: &Env<'_, '_>,
    calls: &[CallInfo<'_>],
    graph: &Graph<'_>,
    g: u32,
    k: u16,
) -> bool {
    let prog = env.prog;
    let Some(pn) = param_node(prog, g, k) else {
        return false;
    };
    let default = prog
        .func(g)
        .params
        .get(k as usize)
        .and_then(|p| prog.param_default_node(g, p));
    let runs_g = |call: u32| {
        calls.get(call as usize).is_some_and(|info| {
            !info.name_based
                && info
                    .targets
                    .iter()
                    .filter(|t| t.func == g)
                    .all(|t| t.kind == TargetKind::Direct)
        })
    };
    graph.in_edges(pn).all(|(_, e)| match e.kind {
        EdgeKind::Arg { call } => runs_g(call),
        EdgeKind::StoreToBase => true,
        EdgeKind::Local(_) => Some(e.src) == default,
        // The slot of the parameter as a captured variable, which no closure assigns: it holds
        // nothing (`graph::capture_slot_readers`).
        EdgeKind::Load => graph.in_edges(e.src).next().is_none(),
        _ => false,
    })
}
