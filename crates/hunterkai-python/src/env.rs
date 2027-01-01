//! The SSA environment: which value each local name holds at the current program point.
//!
//! Writes go through an undo log, so a branch can be lowered, snapshotted and rolled back in time
//! proportional to the writes it made rather than to the size of the environment. Merges then
//! only look at the names the branches wrote.

use hunterkai_ir::ValueId;
use rustc_hash::{FxHashMap, FxHashSet};

/// An interned name.
pub(crate) type Sym = u32;

/// Index of a loop in its function's loop table.
pub(crate) type LoopId = u32;

/// Interns names so environments and scopes work on small copyable keys.
#[derive(Default)]
pub(crate) struct Interner {
    map: FxHashMap<Box<str>, Sym>,
    names: Vec<Box<str>>,
}

impl Interner {
    pub(crate) fn intern(&mut self, name: &str) -> Sym {
        if let Some(&s) = self.map.get(name) {
            return s;
        }
        let s = self.names.len() as Sym;
        self.names.push(name.into());
        self.map.insert(name.into(), s);
        s
    }

    /// The symbol of a name that was interned before.
    pub(crate) fn get(&self, name: &str) -> Option<Sym> {
        self.map.get(name).copied()
    }

    pub(crate) fn name(&self, s: Sym) -> &str {
        self.names.get(s as usize).map(|n| &**n).unwrap_or("")
    }
}

/// What a name holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Slot {
    Val(ValueId),
    /// The value at the header of an enclosing loop that writes the name: a phi of the
    /// pre-loop value and the values at the back edges, created only when first needed.
    Pending(LoopId),
}

/// Name to slot, with an undo log. A missing name is unbound.
#[derive(Default)]
pub(crate) struct Env {
    map: FxHashMap<Sym, Slot>,
    /// `(name, previous slot)` for every write, in order.
    log: Vec<(Sym, Option<Slot>)>,
}

impl Env {
    pub(crate) fn get(&self, n: Sym) -> Option<Slot> {
        self.map.get(&n).copied()
    }

    /// Bind (`Some`) or unbind (`None`) a name.
    pub(crate) fn set(&mut self, n: Sym, slot: Option<Slot>) {
        let old = match slot {
            Some(s) => self.map.insert(n, s),
            None => self.map.remove(&n),
        };
        self.log.push((n, old));
    }

    /// The current position in the undo log.
    pub(crate) fn mark(&self) -> usize {
        self.log.len()
    }

    /// Roll back every write made after `mark`.
    pub(crate) fn undo_to(&mut self, mark: usize) {
        while self.log.len() > mark {
            let Some((n, old)) = self.log.pop() else {
                break;
            };
            match old {
                Some(s) => {
                    self.map.insert(n, s);
                }
                None => {
                    self.map.remove(&n);
                }
            }
        }
    }

    /// The current slots of every name written since `mark`, in first-write order.
    pub(crate) fn snapshot(&self, mark: usize) -> Snapshot {
        let mut snap = Snapshot::default();
        for &(n, _) in self.log.get(mark..).unwrap_or(&[]) {
            if !snap.map.contains_key(&n) {
                snap.order.push(n);
                snap.map.insert(n, self.get(n));
            }
        }
        snap
    }

    /// True when anything was written since `mark`.
    pub(crate) fn written_since(&self, mark: usize) -> bool {
        self.log.len() > mark
    }
}

/// The names written on one control-flow path since a mark, with their slots at the end of it.
#[derive(Clone, Default, Debug)]
pub(crate) struct Snapshot {
    pub(crate) order: Vec<Sym>,
    pub(crate) map: FxHashMap<Sym, Option<Slot>>,
}

impl Snapshot {
    /// `None` when the path did not write the name; `Some(None)` when it unbound it.
    pub(crate) fn get(&self, n: Sym) -> Option<Option<Slot>> {
        self.map.get(&n).copied()
    }

    /// Keep only the names for which `keep` holds.
    pub(crate) fn retain(&mut self, keep: impl Fn(Sym) -> bool) {
        self.order.retain(|&n| keep(n));
        let kept: FxHashSet<Sym> = self.order.iter().copied().collect();
        self.map.retain(|n, _| kept.contains(n));
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn undo_restores_previous_slots() {
        let mut env = Env::default();
        env.set(1, Some(Slot::Val(10)));
        let m = env.mark();
        env.set(1, Some(Slot::Val(11)));
        env.set(2, Some(Slot::Val(20)));
        env.set(1, None);
        let snap = env.snapshot(m);
        assert_eq!(snap.order, vec![1, 2]);
        assert_eq!(snap.get(1), Some(None));
        assert_eq!(snap.get(2), Some(Some(Slot::Val(20))));
        assert_eq!(snap.get(3), None);
        env.undo_to(m);
        assert_eq!(env.get(1), Some(Slot::Val(10)));
        assert_eq!(env.get(2), None);
        assert!(!env.written_since(m));
    }

    #[test]
    fn interner_round_trips() {
        let mut i = Interner::default();
        let a = i.intern("a");
        let b = i.intern("b");
        assert_ne!(a, b);
        assert_eq!(i.intern("a"), a);
        assert_eq!(i.name(b), "b");
        assert_eq!(i.name(99), "");
    }

    #[test]
    fn snapshot_retain() {
        let mut env = Env::default();
        env.set(1, Some(Slot::Val(1)));
        env.set(2, Some(Slot::Val(2)));
        let mut s = env.snapshot(0);
        s.retain(|n| n == 2);
        assert_eq!(s.order, vec![2]);
        assert_eq!(s.get(1), None);
        assert!(!s.is_empty());
    }
}
