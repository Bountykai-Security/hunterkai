//! The state of one function while it is being lowered.

use hunterkai_core::Span;
use hunterkai_ir::{CaptureId, FuncId, Function, TypeAnn, ValueId};
use rustc_hash::FxHashMap;

use crate::env::{Env, SlotId, Snapshot};

/// What a `break` or `continue` can jump to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TargetKind {
    Loop,
    Switch,
    /// A labelled statement that is not a loop.
    Block,
}

/// An open loop, `switch` or labelled block, collecting the paths that leave it early.
pub(crate) struct JumpTarget {
    pub kind: TargetKind,
    pub labels: Vec<String>,
    /// Trail checkpoint the snapshots are relative to.
    pub base: usize,
    pub breaks: Vec<Snapshot>,
    pub continues: Vec<Snapshot>,
}

/// A closure captured a variable of this function; when the variable's scope ends, the capture
/// is given the variable's final value too (closures usually run after the code that follows
/// them).
pub(crate) struct PendingCapture {
    pub slot: SlotId,
    pub func: FuncId,
    pub capture: CaptureId,
    pub at_creation: Option<ValueId>,
    pub span: Span,
}

/// One function under construction.
pub(crate) struct FnBuilder {
    pub id: FuncId,
    pub func: Function,
    pub env: Env,
    /// Qualified-name path without the module prefix (empty for the module body).
    pub path: String,
    pub is_arrow: bool,
    /// False after `return`, `throw`, `break` or `continue` until control flow merges again.
    pub reachable: bool,
    pub targets: Vec<JumpTarget>,
    /// How many `return`s, and jumps to a label, were lowered so far.
    pub returns: u32,
    /// How many jumps without a label were lowered that leave the innermost loop or `switch`
    /// still open.
    pub jumps: u32,
    /// Values thrown inside the `try` blocks being lowered (innermost last).
    pub throws: Vec<Vec<ValueId>>,
    pub capture_ids: FxHashMap<String, CaptureId>,
    pub pending: Vec<PendingCapture>,
    /// Annotations of annotated variables, applied to every value assigned to them.
    pub annotated: FxHashMap<SlotId, TypeAnn>,
    /// The `Unknown` returned for everything after the work bound was hit.
    pub budget_unknown: Option<ValueId>,
}

impl FnBuilder {
    pub fn new(id: FuncId, func: Function, path: String, is_arrow: bool) -> FnBuilder {
        FnBuilder {
            id,
            func,
            env: Env::new(),
            path,
            is_arrow,
            reachable: true,
            targets: Vec::new(),
            returns: 0,
            jumps: 0,
            throws: Vec::new(),
            capture_ids: FxHashMap::default(),
            pending: Vec::new(),
            annotated: FxHashMap::default(),
            budget_unknown: None,
        }
    }

    /// The values made from here on belong to code that may not run, until
    /// [`FnBuilder::end_conditional`] is given what this returns.
    pub fn begin_conditional(&mut self) -> Begun {
        let first = self.func.values.len() as ValueId;
        self.func.conditional.push((first, first));
        Begun {
            range: self.func.conditional.len() - 1,
            calls: self.func.calls.len(),
        }
    }

    /// The code ends here (see [`Function::conditional`]). It is recorded when it calls anything.
    pub fn end_conditional(&mut self, begun: Begun) {
        let here = self.func.values.len() as ValueId;
        match self.func.conditional.get_mut(begun.range) {
            Some((_, end)) if begun.calls < self.func.calls.len() => *end = here,
            // Nothing inside it calls anything either.
            _ => self.func.conditional.truncate(begun.range),
        }
    }
}

/// Code that may not run and whose end is not reached yet.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Begun {
    range: usize,
    /// How many calls the function had before it.
    calls: usize,
}
