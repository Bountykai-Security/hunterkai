//! The SSA environment of one function: variable slots, nested block scopes and an undo trail.
//!
//! Every variable a function declares (or assigns from an enclosing scope) has a slot that holds
//! its current value. Assignments are logged on a trail, so control-flow lowering can take a
//! checkpoint, lower one path, record what the path changed (a [`Snapshot`]), roll back and
//! lower the next path. Merging the snapshots of all paths gives the phi values. A merge costs
//! time in proportion to the assignments on the merged paths, not to the variables in scope.

use hunterkai_ir::{CaptureId, FuncId, ValueId};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::to_id;

/// Index of a slot in [`Env`].
pub(crate) type SlotId = u32;

/// What a slot names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SlotKind {
    /// A variable declared in this function (or an implicit module-level variable).
    Local,
    /// A module-level or global name this function assigned: later reads see the stored value.
    Global,
    /// A variable of an enclosing function this function assigned.
    Capture(CaptureId),
    /// The own name of a named function expression: reading it captures the function value
    /// (the function and value in the parent).
    SelfRef(FuncId, ValueId),
}

/// One variable.
#[derive(Clone, Debug)]
pub(crate) struct Slot {
    pub name: String,
    pub value: Option<ValueId>,
    pub kind: SlotKind,
    /// False once the declaring scope has ended.
    pub live: bool,
    /// The slot was given a value.
    is_set: bool,
    /// The slot was given a second value. A path that is rolled back does not take this away: its
    /// code runs all the same.
    pub changes: bool,
}

#[derive(Default)]
struct Scope {
    names: FxHashMap<String, SlotId>,
    slots: Vec<SlotId>,
}

/// The values of the slots one path changed, sorted by slot.
pub(crate) type Snapshot = Vec<(SlotId, Option<ValueId>)>;

/// Length up to which [`UniqueList`] searches linearly.
const LINEAR_LIMIT: usize = 16;

/// A list without duplicates, in first-seen order. Short lists are searched linearly; past
/// [`LINEAR_LIMIT`] entries a hash set takes over, so merging thousands of paths (a large
/// `switch`, a long `try` block) stays linear.
pub(crate) struct UniqueList<T> {
    items: Vec<T>,
    set: Option<FxHashSet<T>>,
}

impl<T: Copy + Eq + std::hash::Hash> UniqueList<T> {
    pub fn new() -> UniqueList<T> {
        UniqueList {
            items: Vec::new(),
            set: None,
        }
    }

    /// A list holding `items`, which must not contain duplicates.
    pub fn from_unique(items: Vec<T>) -> UniqueList<T> {
        let set = (items.len() > LINEAR_LIMIT).then(|| items.iter().copied().collect());
        UniqueList { items, set }
    }

    /// Append `v` unless the list holds it already; true when appended.
    pub fn push(&mut self, v: T) -> bool {
        match &mut self.set {
            Some(set) => {
                if !set.insert(v) {
                    return false;
                }
            }
            None => {
                if self.items.contains(&v) {
                    return false;
                }
                if self.items.len() >= LINEAR_LIMIT {
                    let mut set: FxHashSet<T> = self.items.iter().copied().collect();
                    set.insert(v);
                    self.set = Some(set);
                }
            }
        }
        self.items.push(v);
        true
    }

    pub fn contains(&self, v: &T) -> bool {
        match &self.set {
            Some(set) => set.contains(v),
            None => self.items.contains(v),
        }
    }

    pub fn into_vec(self) -> Vec<T> {
        self.items
    }
}

/// Look a slot up in a snapshot: `None` when the path left it unchanged.
pub(crate) fn snapshot_get(s: &Snapshot, slot: SlotId) -> Option<Option<ValueId>> {
    s.binary_search_by_key(&slot, |(sl, _)| *sl)
        .ok()
        .and_then(|i| s.get(i))
        .map(|(_, v)| *v)
}

/// Slots, scopes and the undo trail of one function.
pub(crate) struct Env {
    slots: Vec<Slot>,
    scopes: Vec<Scope>,
    trail: Vec<(SlotId, Option<ValueId>)>,
    stamp: Vec<u32>,
    generation: u32,
}

impl Env {
    /// An environment with just the function scope.
    pub fn new() -> Env {
        Env {
            slots: Vec::new(),
            scopes: vec![Scope::default()],
            trail: Vec::new(),
            stamp: Vec::new(),
            generation: 0,
        }
    }

    pub fn slot(&self, id: SlotId) -> Option<&Slot> {
        self.slots.get(id as usize)
    }

    /// The current value of a slot.
    pub fn value(&self, id: SlotId) -> Option<ValueId> {
        self.slots.get(id as usize).and_then(|s| s.value)
    }

    /// Number of open scopes (at least 1).
    #[cfg(test)]
    pub fn depth(&self) -> usize {
        self.scopes.len()
    }

    pub fn push_scope(&mut self) {
        self.scopes.push(Scope::default());
    }

    /// End the innermost block scope (never the function scope). Its slots stay readable for
    /// pending closure fix-ups but no longer take part in merges. Returns them.
    pub fn pop_scope(&mut self) -> Vec<SlotId> {
        if self.scopes.len() <= 1 {
            return Vec::new();
        }
        let Some(scope) = self.scopes.pop() else {
            return Vec::new();
        };
        self.kill(&scope.slots);
        scope.slots
    }

    /// End every scope, including the function scope. Returns all their slots.
    pub fn close(&mut self) -> Vec<SlotId> {
        let mut all = Vec::new();
        while let Some(scope) = self.scopes.pop() {
            self.kill(&scope.slots);
            all.extend(scope.slots);
        }
        all
    }

    fn kill(&mut self, ids: &[SlotId]) {
        for &s in ids {
            if let Some(slot) = self.slots.get_mut(s as usize) {
                slot.live = false;
            }
        }
    }

    /// Declare `name` in scope `scope` (clamped to the open scopes). A name already declared in
    /// that scope keeps its slot.
    pub fn declare(&mut self, name: &str, kind: SlotKind, scope: usize) -> SlotId {
        let index = scope.min(self.scopes.len().saturating_sub(1));
        if let Some(&id) = self.scopes.get(index).and_then(|s| s.names.get(name)) {
            return id;
        }
        let id = to_id(self.slots.len());
        self.slots.push(Slot {
            name: name.to_string(),
            value: None,
            kind,
            live: true,
            is_set: false,
            changes: false,
        });
        self.stamp.push(0);
        if let Some(s) = self.scopes.get_mut(index) {
            s.names.insert(name.to_string(), id);
            s.slots.push(id);
        }
        id
    }

    /// Declare `name` in the innermost scope.
    pub fn declare_innermost(&mut self, name: &str, kind: SlotKind) -> SlotId {
        let index = self.scopes.len().saturating_sub(1);
        self.declare(name, kind, index)
    }

    /// The slot `name` resolves to, innermost scope first.
    pub fn lookup(&self, name: &str) -> Option<SlotId> {
        self.lookup_scope(name).map(|(s, _)| s)
    }

    /// The slot `name` resolves to and the index of its scope.
    pub fn lookup_scope(&self, name: &str) -> Option<(SlotId, usize)> {
        self.scopes
            .iter()
            .enumerate()
            .rev()
            .find_map(|(i, s)| s.names.get(name).map(|&id| (id, i)))
    }

    /// The slot `name` has in the innermost scope only.
    pub fn lookup_innermost(&self, name: &str) -> Option<SlotId> {
        self.scopes.last().and_then(|s| s.names.get(name).copied())
    }

    /// Slots declared in scope `index`, in declaration order.
    pub fn scope_slots(&self, index: usize) -> &[SlotId] {
        self.scopes.get(index).map_or(&[], |s| &s.slots)
    }

    /// Give a slot a new value, logging the old one.
    pub fn set(&mut self, id: SlotId, value: ValueId) {
        if let Some(s) = self.slots.get_mut(id as usize) {
            self.trail.push((id, s.value));
            s.value = Some(value);
            s.changes |= std::mem::replace(&mut s.is_set, true);
        }
    }

    /// A position on the trail to roll back to.
    pub fn checkpoint(&self) -> usize {
        self.trail.len()
    }

    /// Undo every assignment since the checkpoint.
    pub fn rollback(&mut self, cp: usize) {
        while self.trail.len() > cp {
            let Some((id, old)) = self.trail.pop() else {
                break;
            };
            if let Some(s) = self.slots.get_mut(id as usize) {
                s.value = old;
            }
        }
    }

    fn next_generation(&mut self) -> u32 {
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.stamp.iter_mut().for_each(|s| *s = 0);
            self.generation = 1;
        }
        self.generation
    }

    /// The current values of the slots assigned since the checkpoint.
    pub fn changes_since(&mut self, cp: usize) -> Snapshot {
        let g = self.next_generation();
        let Env {
            slots,
            trail,
            stamp,
            ..
        } = self;
        let mut out = Vec::new();
        for &(id, _) in trail.get(cp..).unwrap_or(&[]) {
            if let Some(st) = stamp.get_mut(id as usize)
                && *st != g
            {
                *st = g;
                out.push((id, slots.get(id as usize).and_then(|s| s.value)));
            }
        }
        out.sort_unstable_by_key(|(s, _)| *s);
        out
    }

    /// For each slot assigned since the checkpoint, every value it held from the checkpoint
    /// on (its value at the checkpoint first). Sorted by slot.
    pub fn held_since(&mut self, cp: usize) -> Vec<(SlotId, Vec<Option<ValueId>>)> {
        let mut index: FxHashMap<SlotId, usize> = FxHashMap::default();
        let mut held: Vec<(SlotId, UniqueList<Option<ValueId>>)> = Vec::new();
        for &(id, old) in self.trail.get(cp..).unwrap_or(&[]) {
            let i = *index.entry(id).or_insert_with(|| {
                held.push((id, UniqueList::new()));
                held.len() - 1
            });
            if let Some((_, vals)) = held.get_mut(i) {
                vals.push(old);
            }
        }
        let mut out: Vec<(SlotId, Vec<Option<ValueId>>)> = held
            .into_iter()
            .map(|(id, mut vals)| {
                vals.push(self.value(id));
                (id, vals.into_vec())
            })
            .collect();
        out.sort_unstable_by_key(|(s, _)| *s);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_shadow_and_pop() {
        let mut env = Env::new();
        let outer = env.declare_innermost("x", SlotKind::Local);
        env.push_scope();
        let inner = env.declare_innermost("x", SlotKind::Local);
        assert_ne!(outer, inner);
        assert_eq!(env.lookup("x"), Some(inner));
        assert_eq!(env.pop_scope(), vec![inner]);
        assert_eq!(env.lookup("x"), Some(outer));
        assert!(!env.slot(inner).unwrap().live);
        // The function scope is never popped by pop_scope.
        assert!(env.pop_scope().is_empty());
        assert_eq!(env.depth(), 1);
    }

    #[test]
    fn trail_snapshots_and_rollback() {
        let mut env = Env::new();
        let a = env.declare_innermost("a", SlotKind::Local);
        let b = env.declare_innermost("b", SlotKind::Local);
        env.set(a, 1);
        let cp = env.checkpoint();
        env.set(b, 2);
        env.set(a, 3);
        env.set(a, 4);
        assert_eq!(env.changes_since(cp), vec![(a, Some(4)), (b, Some(2))]);
        assert_eq!(
            env.held_since(cp),
            vec![
                (a, vec![Some(1), Some(3), Some(4)]),
                (b, vec![None, Some(2)])
            ]
        );
        env.rollback(cp);
        assert_eq!(env.value(a), Some(1));
        assert_eq!(env.value(b), None);
        assert!(env.changes_since(cp).is_empty());
        assert_eq!(snapshot_get(&vec![(a, Some(9))], a), Some(Some(9)));
        assert_eq!(snapshot_get(&vec![(a, Some(9))], b), None);
        // The path that was rolled back gave one of them a second value.
        let changes = |env: &Env, id| env.slot(id).map(|s| s.changes);
        assert_eq!(changes(&env, a), Some(true));
        assert_eq!(changes(&env, b), Some(false));
    }
}
