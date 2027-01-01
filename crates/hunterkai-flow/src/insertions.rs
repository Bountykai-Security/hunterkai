//! Values inserted into a list at a known position: slice assignments (`xs[i:j] = [a, b]`)
//! and propagators that insert at the start or at an index (a spec atom's `at`: `insert(i, x)`,
//! `unshift(x)`, `splice(i, n, x)`).
//!
//! A list a library call adds to in place is otherwise taken to grow at its end (`sinks`): the
//! positions its own leading elements fill keep them. An insertion at a literal index puts its
//! values at that position and the following ones instead, into the field slots those positions
//! name, which a constant-position read (`argv[0]`, a field path `0`) sees besides the list's own
//! element there. An index that is not a non-negative integer literal, a value that is not a
//! literal of known length, a spread, or more than [`MAX_PLACED`] values may land anywhere: they
//! go into the element slot every position reads (widened, never dropped).
//!
//! The list's own elements keep the positions they had: an insertion before them shifts them in
//! the running program, which is not tracked, so a read past the insertion point may see more
//! than is there, never less.

use hunterkai_ir::{Const, ContainerKind, Store, StoreTarget, ValueKind};
use hunterkai_specs::{ArgRef, InsertAt, InsertPlace, PropagatorAtom};
use smallvec::SmallVec;

use crate::bounds::{Bound, HitLog};
use crate::facts::ELEMENT;
use crate::program::Program;
use crate::resolve::Env;
use crate::rules::args_for_ref;

/// Most values placed at known positions by one insertion; more go anywhere.
pub(crate) const MAX_PLACED: usize = 64;

/// The highest position an insertion is placed at; past it, anywhere.
const MAX_POSITION: i64 = 1 << 16;

/// Where an insertion's values go: (slot name, value node) pairs, a position or the element
/// slot ([`ELEMENT`]).
pub(crate) type Placed = SmallVec<[(String, u32); 2]>;

/// The integer an integer literal value is.
pub(crate) fn int_literal(prog: &Program<'_>, n: u32) -> Option<i64> {
    match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Const {
            value: Const::Num(s),
        }) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Values placed from position `start` on, or anywhere when `start` is unknown or the values
/// are too many. A known start past [`MAX_POSITION`], or more than [`MAX_PLACED`] values, is
/// noted against `unit`, the value node of the insertion.
fn place(hits: &HitLog, unit: u32, start: Option<i64>, values: &[u32]) -> Placed {
    match start {
        Some(s) if (0..=MAX_POSITION).contains(&s) && values.len() <= MAX_PLACED => values
            .iter()
            .enumerate()
            .map(|(j, &v)| ((s + j as i64).to_string(), v))
            .collect(),
        _ => {
            if let Some(s) = start {
                if s > MAX_POSITION {
                    hits.note(Bound::PlacePosition, unit);
                } else if s >= 0 {
                    hits.note(Bound::PlacedValues, unit);
                }
            }
            values.iter().map(|&v| (ELEMENT.to_string(), v)).collect()
        }
    }
}

/// Where the store `store` of function `g` puts what it writes, when it is a slice assignment
/// (`base[start:stop] = value`, whose key is the tuple of its bounds): the elements of a list
/// literal from `start` on, or the value anywhere. `None` for any other store.
pub(crate) fn slice_store(env: &Env<'_, '_>, g: u32, store: &Store) -> Option<Placed> {
    let prog = env.prog;
    let StoreTarget::Index { key, .. } = &store.target else {
        return None;
    };
    let ValueKind::Container {
        container: ContainerKind::Tuple,
        entries: bounds,
    } = &prog.func(g).value(*key)?.kind
    else {
        return None;
    };
    let value = prog.node(g, store.value)?;
    let bound = |i: usize| bounds.get(i).and_then(|e| prog.node(g, e.value));
    let is_none = |n: Option<u32>| {
        n.and_then(|n| prog.value(n))
            .is_some_and(|v| matches!(v.kind, ValueKind::Const { value: Const::Null }))
    };
    // `xs[a:b]`, `xs[a:b:None]`: a step makes it an extended slice of unknown positions.
    let start = if bounds.len() > 3 || (bounds.len() == 3 && !is_none(bound(2))) {
        None
    } else if is_none(bound(0)) {
        Some(0)
    } else {
        bound(0).and_then(|b| int_literal(prog, b))
    };
    let elements: Option<SmallVec<[u32; 4]>> = match prog.value(value).map(|v| &v.kind) {
        Some(ValueKind::Container {
            container: ContainerKind::List | ContainerKind::Tuple,
            entries,
        }) if entries.iter().all(|e| e.key.is_none()) => {
            entries.iter().map(|e| prog.node(g, e.value)).collect()
        }
        _ => None,
    };
    Some(match elements {
        Some(es) => place(env.hits, value, start, &es),
        None => place(env.hits, value, None, &[value]),
    })
}

/// Where a propagator with `at` puts the values call `gc` adds to a list: from the start, from
/// the index argument's literal value, or anywhere. `None` for a propagator without `at` (or
/// `at: end`): the values are taken to go at the end.
pub(crate) fn propagator_insert(
    env: &Env<'_, '_>,
    gc: u32,
    atom: &PropagatorAtom,
) -> Option<Placed> {
    let prog = env.prog;
    let start = match atom.at.as_ref()? {
        InsertAt::Place(InsertPlace::End) => return None,
        InsertAt::Place(InsertPlace::Start) => Some(0),
        InsertAt::Index(ix) => {
            let call = prog.call(gc);
            let g = prog.call_fn[gc as usize];
            args_for_ref(call, &ArgRef::Pos(ix.arg))
                .first()
                .and_then(|&v| prog.node(g, v))
                .and_then(|n| int_literal(prog, n))
        }
    };
    let call = prog.call(gc);
    let g = prog.call_fn[gc as usize];
    let mut values: SmallVec<[u32; 4]> = SmallVec::new();
    for r in &atom.from {
        values.extend(
            args_for_ref(call, r)
                .into_iter()
                .filter_map(|v| prog.node(g, v)),
        );
    }
    // A spread hides how many values come before each of the others.
    let spread = call.args.iter().any(|a| a.spread.is_some());
    // The call's result node stands for the insertion; a call without one is noted at 0.
    let unit = prog.node(g, call.result).unwrap_or(0);
    Some(place(
        env.hits,
        unit,
        if spread { None } else { start },
        &values,
    ))
}
