//! Values that may hold text of a request on a way the taint graph does not follow.
//!
//! The graph has an edge for every way of a text it knows: `parts.append(name)` fills `parts`,
//! because a spec row says so. A call that nothing describes (`parts.push(name)`,
//! `dirs.set("main", name)`) gives its arguments to its result alone, and a store under a key
//! that is not constant (`parts[i] = name`) in a nested function fills the object under the
//! name that function has for it. What is read from the object elsewhere has no taint then,
//! and a sink that reads nothing else reports nothing: a gap of the taint analysis, which this
//! module does not close. But a missing taint is no proof. [`values`] gives the values about
//! which nothing may be concluded from it, for `path_names`, which takes a text without taint
//! for one the program fixes. They are what may come out of:
//!
//! * an object the program builds (a list, dict or object literal, or what a call returns) that
//!   is the receiver of a call with text of a request among its arguments, when nothing
//!   describes the call or its row gives both to the result (`dirs.setdefault("main", name)`);
//! * a literal or an object of a class of the scan that is another argument of a call no row
//!   says the ways of (`setattr(place, "folder", name)`);
//! * an object that a store under a key that is not constant fills with such text, or any store
//!   when the analysis does not know the object (`place.__dict__["folder"] = name`);
//! * a method that is called on its type (`str.replace(name, "_", "/")`): its row describes the
//!   text as the receiver, which is the first argument here.

use hunterkai_core::record::StepKind;
use hunterkai_ir::ValueKind;
use rustc_hash::FxHashSet;

use crate::calls::Resolution;
use crate::facts::Ent;
use crate::graph::EdgeKind;
use crate::replacements::callee_path;
use crate::resolve::{Env, Tables};
use crate::sinks::Taint;

/// The values that may hold text of a request with a class of `bits` though they carry no
/// taint of it (see the module docs).
pub(crate) fn values(env: &Env<'_, '_>, t: &Tables, tn: &Taint<'_>, bits: u64) -> FxHashSet<u32> {
    let prog = env.prog;
    let carries = |n: u32| (tn.mask)(n) & bits != 0;
    let mut receivers: Vec<u32> = Vec::new();
    let mut others: Vec<u32> = Vec::new();
    let mut from: Vec<u32> = Vec::new();
    for (gc, info) in (0u32..).zip(tn.calls) {
        let Some(&g) = prog.call_fn.get(gc as usize) else {
            break;
        };
        let call = prog.call(gc);
        let args = || call.args.iter().filter_map(|a| prog.node(g, a.value));
        if !args().any(carries) {
            continue;
        }
        let receiver = call.receiver.and_then(|r| prog.node(g, r));
        let unknown = info.resolution == Resolution::Unknown || info.name_based;
        let no_row = info.propagators.is_empty() && info.sanitizers.is_empty();
        if unknown || info.resolution == Resolution::Modelled && no_row {
            receivers.extend(receiver.filter(|_| unknown));
            others.extend(args().filter(|&a| !carries(a)));
        } else if let (Some(r), Some(result)) = (receiver, prog.node(g, call.result)) {
            let gives = |x: u32| {
                tn.graph.in_edges(result).any(|(_, e)| {
                    e.src == x && matches!(e.kind, EdgeKind::Propagator { call, .. } if call == gc)
                })
            };
            if !gives(r) {
                continue;
            }
            if args().any(|a| carries(a) && gives(a)) {
                receivers.push(r);
            }
            if is_library_name(env, tn, r) {
                from.push(result);
            }
        }
    }
    for e in tn.graph.edges.iter() {
        let unknown = |n: u32| {
            let ents = tn.facts.get(n as usize).map(|f| f.ents.is_empty());
            tn.graph.element_stores.contains(&n) || ents.unwrap_or(true)
        };
        if e.kind == EdgeKind::StoreToBase && carries(e.src) && unknown(e.dst) {
            receivers.push(e.dst);
        }
    }
    let of_a_class = |n: u32| {
        let facts = tn.facts.get(n as usize);
        facts.is_some_and(|f| f.ents.iter().any(|e| matches!(e, Ent::Instance { .. })))
    };
    built_objects(env, tn, others, of_a_class, &mut from);
    let changes = |n: u32| !builds_path(env, t, tn, n);
    built_objects(env, tn, receivers, changes, &mut from);
    let mut out = FxHashSet::default();
    while let Some(n) = from.pop() {
        if carries(n) || !out.insert(n) {
            continue;
        }
        let edges = tn.graph.out_edges(n);
        let passes = edges.filter(|e| !e.kind.summary_only() && e.keep & bits != 0);
        from.extend(passes.map(|e| e.dst));
    }
    out
}

/// Add the objects the program builds that `values` may be to `out`: literals, and the results
/// of calls that `counts` holds for.
fn built_objects(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    mut values: Vec<u32>,
    counts: impl Fn(u32) -> bool,
    out: &mut Vec<u32>,
) {
    let prog = env.prog;
    let mut seen = FxHashSet::default();
    while let Some(n) = values.pop() {
        if !seen.insert(n) {
            continue;
        }
        let mut base = None;
        match prog.value(n).map(|v| &v.kind) {
            Some(ValueKind::Container { .. }) => {
                out.push(n);
                continue;
            }
            Some(ValueKind::Call { .. }) if counts(n) => out.push(n),
            // The object a named field is read from is not the one in the field, but for the
            // table of its own fields.
            Some(ValueKind::Field { base: b, name }) if name != "__dict__" => {
                let g = prog.value_fn.get(n as usize);
                base = g.and_then(|&g| prog.node(g, *b));
            }
            _ => {}
        }
        for (_, e) in tn.graph.in_edges(n) {
            let same = matches!(
                e.kind,
                EdgeKind::Store
                    | EdgeKind::Load
                    | EdgeKind::Capture
                    | EdgeKind::Arg { .. }
                    | EdgeKind::Ret { .. }
                    | EdgeKind::Local(StepKind::Assign | StepKind::Field)
            );
            if same && Some(e.src) != base {
                values.push(e.src);
            }
        }
    }
}

/// True when value `n` is the result of a call that builds a path, a text that stays as it is.
fn builds_path(env: &Env<'_, '_>, t: &Tables, tn: &Taint<'_>, n: u32) -> bool {
    let prog = env.prog;
    let Some(ValueKind::Call { call }) = prog.value(n).map(|v| &v.kind) else {
        return false;
    };
    let Some(&g) = prog.value_fn.get(n as usize) else {
        return false;
    };
    let (Some(gc), Some(fam)) = (prog.gcall(g, *call), prog.family_of_fn(g)) else {
        return false;
    };
    let paths = tn.calls.get(gc as usize).map(|i| i.callee_paths.as_slice());
    paths.unwrap_or_default().iter().any(|&p| {
        let path = callee_path(t, prog.call(gc), p);
        env.specs.path_builder(fam, &path).is_some()
    })
}

/// True for the name of something of the language or a library (`str`, `builtins.str`).
fn is_library_name(env: &Env<'_, '_>, tn: &Taint<'_>, mut n: u32) -> bool {
    let prog = env.prog;
    loop {
        let base = match prog.value(n).map(|v| &v.kind) {
            Some(ValueKind::Import { .. }) => return true,
            Some(ValueKind::Global { .. }) => {
                return tn.st.res.get(&n).is_none_or(|r| r.nodes.is_empty());
            }
            Some(ValueKind::Field { base, .. }) => prog
                .value_fn
                .get(n as usize)
                .and_then(|&g| prog.node(g, *base)),
            _ => None,
        };
        // A value is made after the one it is read from, so this ends.
        match base.filter(|&b| b < n) {
            Some(b) => n = b,
            None => return false,
        }
    }
}
