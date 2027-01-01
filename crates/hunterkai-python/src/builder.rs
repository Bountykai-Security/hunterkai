//! One function under construction: its value arena, calls, stores and SSA environment, with
//! the merge logic for branches, loops and `try` handlers.

use hunterkai_core::Span;
use hunterkai_ir::{
    Arg, Call, CallId, CallKind, CaptureId, ClassId, FuncId, Function, ImportId, Store,
    StoreTarget, Text, TypeAnn, Value, ValueId, ValueKind,
};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::env::{Env, LoopId, Slot, Snapshot, Sym};
use crate::scope::Scope;

/// What a binding site in a module or class body binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SiteTarget {
    Function(FuncId),
    Class(ClassId),
    Import(ImportId),
    /// `from x import *`: binds no known name, always listed.
    StarImport(ImportId),
    Value,
    /// `name: T` without a value (class bodies only).
    AnnotationOnly,
}

/// A binding site in a module or class body, in program order.
#[derive(Clone, Debug)]
pub(crate) struct Site {
    pub(crate) name: Sym,
    pub(crate) value: Option<ValueId>,
    pub(crate) target: SiteTarget,
    pub(crate) span: Span,
    pub(crate) annotation: Option<TypeAnn>,
}

/// A loop being lowered.
pub(crate) struct LoopState {
    pub(crate) span: Span,
    /// Undo-log position before the loop's pending slots were written.
    pub(crate) mark: usize,
    /// Names the loop writes (from the pre-scan), with their pre-loop slots.
    pub(crate) pre: FxHashMap<Sym, Option<Slot>>,
    /// Header phis created on first use while the body was lowered.
    pub(crate) phis: FxHashMap<Sym, ValueId>,
    /// Header values after sealing (`None`: unbound on every path).
    pub(crate) resolved: FxHashMap<Sym, Option<ValueId>>,
    pub(crate) resolved_order: Vec<Sym>,
    pub(crate) sealed: bool,
    pub(crate) names: Vec<Sym>,
    pub(crate) breaks: Vec<Snapshot>,
    pub(crate) continues: Vec<Snapshot>,
}

/// Everything a call needs besides its result value.
pub(crate) struct CallSpec {
    pub(crate) callee: ValueId,
    pub(crate) receiver: Option<ValueId>,
    pub(crate) method: Option<String>,
    pub(crate) args: Vec<Arg>,
    pub(crate) kind: CallKind,
    pub(crate) text: String,
    pub(crate) span: Span,
}

/// A function, lambda, class body or module body being lowered.
pub(crate) struct FnBuilder {
    pub(crate) fid: FuncId,
    /// The IR function being filled in.
    pub(crate) func: Function,
    pub(crate) scope: Scope,
    pub(crate) env: Env,
    /// False after `return`, `raise`, `break` or `continue` until control flow merges again.
    pub(crate) reachable: bool,
    pub(crate) loops: Vec<LoopState>,
    /// The `continue`s and `break`s lowered so far of the loops around the current statement.
    pub(crate) jumps: u32,
    pub(crate) loop_stack: Vec<LoopId>,
    /// One write log per enclosing `try` body, for the handlers' entry state.
    pub(crate) try_writes: Vec<Vec<(Sym, Option<Slot>)>>,
    /// The name each phi merges, for binding-site reachability.
    pub(crate) phi_names: FxHashMap<ValueId, Sym>,
    /// Binding sites (module and class bodies only).
    pub(crate) sites: Vec<Site>,
    pub(crate) capture_ids: FxHashMap<Sym, CaptureId>,
    /// Captures of nested functions that refer to a name of this function not yet bound when
    /// the closure was created: `(function, capture, name)`, resolved when this function ends.
    pub(crate) deferred: Vec<(FuncId, CaptureId, Sym)>,
    /// Methods defined directly in this class body.
    pub(crate) methods: Vec<FuncId>,
    /// Variables of the comprehensions being lowered in this body, innermost last.
    /// Comprehensions are lowered inline, so their variables live in this environment while
    /// the comprehension is lowered.
    pub(crate) comp_vars: Vec<Sym>,
    /// True inside a comprehension of a class body, past its first iterable: there only the
    /// comprehension's variables are local, other names skip the class body.
    pub(crate) class_comp: bool,
    /// Variables annotated in this body (`x: T` or `x: T = v`): every value later assigned to
    /// the name gets the annotation (see [`hunterkai_ir::VarAnnotation`]).
    pub(crate) annotated: FxHashMap<Sym, TypeAnn>,
}

impl FnBuilder {
    pub(crate) fn new(fid: FuncId, func: Function, scope: Scope) -> Self {
        FnBuilder {
            fid,
            func,
            scope,
            env: Env::default(),
            reachable: true,
            loops: Vec::new(),
            jumps: 0,
            loop_stack: Vec::new(),
            try_writes: Vec::new(),
            phi_names: FxHashMap::default(),
            sites: Vec::new(),
            capture_ids: FxHashMap::default(),
            deferred: Vec::new(),
            methods: Vec::new(),
            comp_vars: Vec::new(),
            class_comp: false,
            annotated: FxHashMap::default(),
        }
    }

    pub(crate) fn value(&mut self, kind: ValueKind, span: Span) -> ValueId {
        let id = self.func.values.len() as ValueId;
        self.func.values.push(Value::new(kind, span));
        id
    }

    /// The values made from here on belong to code that a condition may leave out, until
    /// [`FnBuilder::end_conditional`] is given what this returns.
    pub(crate) fn begin_conditional(&mut self) -> usize {
        let first = self.func.values.len() as ValueId;
        self.func.conditional.push((first, first));
        self.func.conditional.len() - 1
    }

    /// The code ends here (see [`hunterkai_ir::Function::conditional`]).
    pub(crate) fn end_conditional(&mut self, begun: usize) {
        let here = self.func.values.len() as ValueId;
        match self.func.conditional.get_mut(begun) {
            Some((first, end)) if *first < here => *end = here,
            // It makes no value, so nothing inside it does.
            _ => self.func.conditional.truncate(begun),
        }
    }

    pub(crate) fn kind_of(&self, v: ValueId) -> Option<&ValueKind> {
        self.func.values.get(v as usize).map(|v| &v.kind)
    }

    pub(crate) fn call(&mut self, spec: CallSpec) -> ValueId {
        let id = self.func.calls.len() as CallId;
        let result = self.value(ValueKind::Call { call: id }, spec.span);
        self.func.calls.push(Call {
            callee: spec.callee,
            receiver: spec.receiver,
            method: spec.method.map(Text::from),
            args: spec.args,
            result,
            kind: spec.kind,
            text: spec.text.into(),
            span: spec.span,
        });
        result
    }

    pub(crate) fn store(
        &mut self,
        target: StoreTarget,
        value: ValueId,
        augmented: bool,
        span: Span,
    ) {
        self.func.stores.push(Store {
            target,
            value,
            augmented,
            span,
        });
    }

    /// Write a local name, recording the write for enclosing `try` handlers.
    pub(crate) fn write(&mut self, n: Sym, slot: Option<Slot>) {
        self.env.set(n, slot);
        for log in &mut self.try_writes {
            log.push((n, slot));
        }
    }

    pub(crate) fn phi(&mut self, inputs: Vec<ValueId>, span: Span, n: Sym) -> ValueId {
        let v = self.value(ValueKind::Phi { inputs }, span);
        self.phi_names.insert(v, n);
        v
    }

    /// The value a slot stands for, creating a loop-header phi on first use.
    pub(crate) fn slot_value(&mut self, n: Sym, slot: Slot) -> Option<ValueId> {
        match slot {
            Slot::Val(v) => Some(v),
            Slot::Pending(l) => self.pending_value(l, n),
        }
    }

    fn pending_value(&mut self, l: LoopId, n: Sym) -> Option<ValueId> {
        let lp = self.loops.get(l as usize)?;
        if lp.sealed {
            return lp.resolved.get(&n).copied().flatten();
        }
        if let Some(&p) = lp.phis.get(&n) {
            return Some(p);
        }
        let pre = lp.pre.get(&n).copied().flatten();
        let span = lp.span;
        // A pre-loop slot can only name an outer (earlier) loop, so this recursion is bounded
        // by the loop nesting depth.
        let pre_value = match pre {
            Some(s) => self.slot_value(n, s),
            None => None,
        };
        let p = self.phi(pre_value.into_iter().collect(), span, n);
        if let Some(lp) = self.loops.get_mut(l as usize) {
            lp.phis.insert(n, p);
        }
        Some(p)
    }

    /// Replace a pending slot of a sealed loop by its header value.
    fn normalize(&self, n: Sym, slot: Option<Slot>) -> Option<Slot> {
        match slot {
            Some(Slot::Pending(l)) => match self.loops.get(l as usize) {
                Some(lp) if lp.sealed => lp.resolved.get(&n).copied().flatten().map(Slot::Val),
                _ => slot,
            },
            other => other,
        }
    }

    /// Merge the end states of several paths that start from the current environment (the
    /// caller has rolled the environment back to the common mark). A name with different values
    /// on different paths gets a phi; paths on which a name is unbound do not contribute. No
    /// path at all means the merge point is unreachable.
    pub(crate) fn merge(&mut self, states: &[Snapshot], span: Span) {
        if states.is_empty() {
            self.reachable = false;
            return;
        }
        self.reachable = true;
        let mut names = Vec::new();
        let mut seen = FxHashSet::default();
        for st in states {
            for &n in &st.order {
                if seen.insert(n) {
                    names.push(n);
                }
            }
        }
        for n in names {
            let base = self.env.get(n);
            let mut distinct: Vec<Slot> = Vec::new();
            let mut distinct_set: FxHashSet<Slot> = FxHashSet::default();
            for st in states {
                let raw = st.get(n).unwrap_or(base);
                if let Some(s) = self.normalize(n, raw)
                    && distinct_set.insert(s)
                {
                    distinct.push(s);
                }
            }
            let new = self.join(n, distinct, span);
            if new != base {
                self.write(n, new);
            }
        }
    }

    /// One slot for a set of distinct slots: the slot itself, or a phi of their values.
    fn join(&mut self, n: Sym, distinct: Vec<Slot>, span: Span) -> Option<Slot> {
        match distinct.as_slice() {
            [] => None,
            [one] => Some(*one),
            _ => {
                let mut vals = Vec::new();
                let mut seen = FxHashSet::default();
                for s in distinct {
                    if let Some(v) = self.slot_value(n, s)
                        && seen.insert(v)
                    {
                        vals.push(v);
                    }
                }
                match vals.as_slice() {
                    [] => None,
                    [one] => Some(Slot::Val(*one)),
                    _ => Some(Slot::Val(self.phi(vals, span, n))),
                }
            }
        }
    }

    /// Re-apply the writes of a snapshot.
    pub(crate) fn apply(&mut self, snap: &Snapshot) {
        for &n in &snap.order {
            if let Some(slot) = snap.get(n) {
                self.write(n, slot);
            }
        }
    }

    /// Start a loop that writes `names`: each gets a pending header slot.
    pub(crate) fn begin_loop(&mut self, names: Vec<Sym>, span: Span) -> LoopId {
        let l = self.loops.len() as LoopId;
        let mark = self.env.mark();
        let mut pre = FxHashMap::default();
        for &n in &names {
            pre.insert(n, self.env.get(n));
        }
        self.loops.push(LoopState {
            span,
            mark,
            pre,
            phis: FxHashMap::default(),
            resolved: FxHashMap::default(),
            resolved_order: Vec::new(),
            sealed: false,
            names: names.clone(),
            breaks: Vec::new(),
            continues: Vec::new(),
        });
        for n in names {
            self.write(n, Some(Slot::Pending(l)));
        }
        self.loop_stack.push(l);
        l
    }

    /// The loop's state at a `break` or `continue`.
    pub(crate) fn loop_snapshot(&self, l: LoopId) -> Option<Snapshot> {
        let lp = self.loops.get(l as usize)?;
        Some(self.env.snapshot(lp.mark))
    }

    /// Fix the header value of every name the loop writes, from the pre-loop value and the
    /// values at the back edges (`back`: the end of the body and each `continue`). The
    /// environment must be at the loop header.
    pub(crate) fn seal_loop(&mut self, l: LoopId, back: &[Snapshot]) {
        let Some(lp) = self.loops.get(l as usize) else {
            return;
        };
        let span = lp.span;
        let mut names = lp.names.clone();
        let mut seen: FxHashSet<Sym> = names.iter().copied().collect();
        for s in back {
            for &n in &s.order {
                if seen.insert(n) {
                    names.push(n);
                }
            }
        }
        for n in names {
            let (pre_slot, phi) = match self.loops.get(l as usize) {
                Some(lp) => match lp.pre.get(&n) {
                    Some(&pre) => (pre, lp.phis.get(&n).copied()),
                    // A name the pre-scan did not see: the environment holds its pre-loop slot.
                    None => (self.env.get(n), None),
                },
                None => return,
            };
            let mut inputs = Vec::new();
            let mut seen_vals = FxHashSet::default();
            if let Some(s) = pre_slot
                && let Some(v) = self.slot_value(n, s)
                && seen_vals.insert(v)
            {
                inputs.push(v);
            }
            for s in back {
                // Not written on this path (still the header value) or unbound on it.
                let Some(Some(slot)) = s.get(n) else {
                    continue;
                };
                if slot == Slot::Pending(l) {
                    continue;
                }
                if let Some(v) = self.slot_value(n, slot)
                    && Some(v) != phi
                    && seen_vals.insert(v)
                {
                    inputs.push(v);
                }
            }
            let resolved = match phi {
                Some(p) => {
                    if let Some(Value {
                        kind: ValueKind::Phi { inputs: slot },
                        ..
                    }) = self.func.values.get_mut(p as usize)
                    {
                        *slot = inputs;
                    }
                    Some(p)
                }
                None => match inputs.as_slice() {
                    [] => None,
                    [one] => Some(*one),
                    _ => Some(self.phi(inputs, span, n)),
                },
            };
            if let Some(lp) = self.loops.get_mut(l as usize) {
                lp.resolved.insert(n, resolved);
                lp.resolved_order.push(n);
            }
        }
        if let Some(lp) = self.loops.get_mut(l as usize) {
            lp.sealed = true;
        }
    }

    /// Write the header values of a sealed loop into the environment (the loop's exit state).
    /// Names the loop condition rebinds (a `while` walrus) keep their condition value.
    pub(crate) fn exit_loop(&mut self, l: LoopId) {
        let Some(lp) = self.loops.get(l as usize) else {
            return;
        };
        let updates: Vec<(Sym, Option<ValueId>, bool)> = lp
            .resolved_order
            .iter()
            .map(|&n| {
                (
                    n,
                    lp.resolved.get(&n).copied().flatten(),
                    lp.pre.contains_key(&n),
                )
            })
            .collect();
        for (n, value, prescanned) in updates {
            let cur = self.env.get(n);
            if cur == Some(Slot::Pending(l)) || !prescanned {
                let new = value.map(Slot::Val);
                if new != cur {
                    self.write(n, new);
                }
            }
        }
    }

    pub(crate) fn end_loop(&mut self) {
        self.loop_stack.pop();
    }

    /// The entry state of `except` handlers: every name written in the `try` body may hold its
    /// pre-`try` value or any value written to it in the body, since an exception can occur at
    /// any point. The environment must be at the pre-`try` state.
    pub(crate) fn handler_entry(&mut self, observed: &[(Sym, Option<Slot>)], span: Span) {
        let mut order = Vec::new();
        let mut by_name: FxHashMap<Sym, Vec<Option<Slot>>> = FxHashMap::default();
        for &(n, s) in observed {
            by_name
                .entry(n)
                .or_insert_with(|| {
                    order.push(n);
                    Vec::new()
                })
                .push(s);
        }
        for n in order {
            let base = self.env.get(n);
            let written = by_name.remove(&n).unwrap_or_default();
            let mut distinct: Vec<Slot> = Vec::new();
            let mut distinct_set: FxHashSet<Slot> = FxHashSet::default();
            for s in std::iter::once(base).chain(written) {
                if let Some(s) = self.normalize(n, s)
                    && distinct_set.insert(s)
                {
                    distinct.push(s);
                }
            }
            let new = self.join(n, distinct, span);
            if new != base {
                self.write(n, new);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn builder() -> FnBuilder {
        FnBuilder::new(0, Function::default(), Scope::default())
    }

    fn konst(b: &mut FnBuilder, n: &str) -> ValueId {
        b.value(
            ValueKind::Const {
                value: hunterkai_ir::Const::Num(n.into()),
            },
            Span::default(),
        )
    }

    #[test]
    fn merge_creates_phi_only_for_differing_names() {
        let mut b = builder();
        let v0 = konst(&mut b, "0");
        b.write(1, Some(Slot::Val(v0)));
        b.write(2, Some(Slot::Val(v0)));
        let m = b.env.mark();
        let v1 = konst(&mut b, "1");
        b.write(1, Some(Slot::Val(v1)));
        let s1 = b.env.snapshot(m);
        b.env.undo_to(m);
        let s2 = b.env.snapshot(m);
        b.merge(&[s1, s2], Span::default());
        let Some(Slot::Val(p)) = b.env.get(1) else {
            panic!("no value")
        };
        assert_eq!(
            b.kind_of(p),
            Some(&ValueKind::Phi {
                inputs: vec![v1, v0]
            })
        );
        assert_eq!(b.env.get(2), Some(Slot::Val(v0)));
        assert!(b.reachable);
        b.merge(&[], Span::default());
        assert!(!b.reachable);
    }

    #[test]
    fn unbound_paths_do_not_contribute() {
        let mut b = builder();
        let m = b.env.mark();
        let v = konst(&mut b, "1");
        b.write(7, Some(Slot::Val(v)));
        let s1 = b.env.snapshot(m);
        b.env.undo_to(m);
        b.merge(&[s1, Snapshot::default()], Span::default());
        assert_eq!(b.env.get(7), Some(Slot::Val(v)));
    }

    #[test]
    fn loop_phi_is_materialized_on_read_and_sealed() {
        let mut b = builder();
        let pre = konst(&mut b, "0");
        b.write(1, Some(Slot::Val(pre)));
        let l = b.begin_loop(vec![1], Span::default());
        let header = b.env.mark();
        let Some(slot) = b.env.get(1) else {
            panic!("pending slot expected")
        };
        let p = b.slot_value(1, slot).expect("phi");
        let next = konst(&mut b, "1");
        b.write(1, Some(Slot::Val(next)));
        let back = b.loop_snapshot(l).expect("loop");
        b.env.undo_to(header);
        b.seal_loop(l, &[back]);
        b.exit_loop(l);
        b.end_loop();
        assert_eq!(
            b.kind_of(p),
            Some(&ValueKind::Phi {
                inputs: vec![pre, next]
            })
        );
        assert_eq!(b.env.get(1), Some(Slot::Val(p)));
    }

    #[test]
    fn unread_loop_name_needs_no_phi_for_a_single_value() {
        let mut b = builder();
        let l = b.begin_loop(vec![3], Span::default());
        let header = b.env.mark();
        let v = konst(&mut b, "1");
        b.write(3, Some(Slot::Val(v)));
        let back = b.loop_snapshot(l).expect("loop");
        b.env.undo_to(header);
        b.seal_loop(l, &[back]);
        b.exit_loop(l);
        b.end_loop();
        assert_eq!(b.env.get(3), Some(Slot::Val(v)));
        assert_eq!(b.func.values.len(), 1);
    }
}
