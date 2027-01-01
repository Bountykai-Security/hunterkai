//! The lowering driver: module state, the stack of functions being lowered, value creation,
//! name resolution, scopes and control-flow merges.

use hunterkai_core::{ByteRange, FileKind, Lang, Span};
use hunterkai_ir::{
    Arg, Binding, BindingTarget, Call, CallKind, Capture, CaptureId, Const, FuncId, Function,
    FunctionKind, LoweringBound, Module, Store, StoreTarget, StrParts, Text, TypeAnn, Unsupported,
    Value, ValueId, ValueKind, VarAnnotation,
};
use hunterkai_parse::Node;
use hunterkai_parse::Parsed;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::builder::{FnBuilder, JumpTarget, TargetKind};
use crate::env::{SlotId, SlotKind, Snapshot, UniqueList};
use crate::text::{MAX_LITERAL_BYTES, cap, decode_escapes, push_lit};
use crate::types::TypeCuts;
use crate::{MAX_NESTING, MAX_VALUES, module_name_for, to_id};

/// Extra levels of nesting a function body or class body counts for (on top of the statement
/// or expression that contains it). Lowering one takes several times the stack of an
/// expression level, so deeply nested functions and classes reach [`MAX_NESTING`] sooner.
/// Counting levels, rather than measuring the stack, keeps the cut-off points the same in
/// every build.
const BODY_WEIGHT: u32 = 2;

/// Most text copied into one string out of the values it is built from, in bytes. The text of a
/// constant held by a name is copied into every string built from it, so without a bound many
/// short lines that use one long constant could take far more memory than the file.
const MAX_FOLDED_BYTES: usize = 64 * 1024;
/// Most bytes one module copies out of values already lowered, for each byte of its source up to
/// the place that copies: in proportion, so that many small files cannot multiply it, and so that
/// no code uses up what the code after it needs.
const MAX_COPIED_PER_SOURCE_BYTE: usize = 512;
/// The same for each byte past the first [`FULL_RATE_BYTES`] of the source.
const MAX_COPIED_PER_LATER_BYTE: usize = 32;
/// The start of a module's source that counts in full.
const FULL_RATE_BYTES: usize = 64 * 1024;
/// What a part copied from another string counts for beside its text: about the memory it takes.
const PART_BYTES: usize = 32;

/// What a module may copy out of the values it already lowered: [`MAX_COPIED_PER_SOURCE_BYTE`]
/// and [`MAX_COPIED_PER_LATER_BYTE`]. The lowering reads the source from its start to its end.
#[derive(Default)]
pub(crate) struct CopyBudget {
    copied: usize,
    /// The source read so far, in bytes.
    read: usize,
}

impl CopyBudget {
    /// Whether `bytes` more bytes may be copied for an expression that ends at byte `end` of
    /// the source. They count when they may.
    pub fn take(&mut self, bytes: usize, end: usize) -> bool {
        self.read = self.read.max(end);
        let later = self.read.saturating_sub(FULL_RATE_BYTES);
        let most = (self.read - later) * MAX_COPIED_PER_SOURCE_BYTE
            + later.saturating_mul(MAX_COPIED_PER_LATER_BYTE);
        let copied = self.copied.saturating_add(bytes);
        let fits = copied <= most;
        if fits {
            self.copied = copied;
        }
        fits
    }
}

/// Where a name that is not bound in the current function lives.
pub(crate) enum Free {
    /// A module-level binding, an import read inside a function, a builtin or an undeclared name.
    Global,
    /// A variable of an enclosing function.
    Capture(CaptureId),
}

/// Naming context for a function or class expression: `const f = () => ...` names the arrow
/// `f`; a callback passed to `router.get(...)` is qualified as `router.get`.
#[derive(Clone, Debug, Default)]
pub(crate) struct FnHint {
    /// The function's `name` when it has no declared name.
    pub name: Option<String>,
    /// The last segment of its qualified name.
    pub qual: Option<String>,
}

impl FnHint {
    pub fn named(name: &str) -> FnHint {
        FnHint {
            name: Some(name.to_string()),
            qual: Some(name.to_string()),
        }
    }

    pub fn qual_only(qual: Option<String>) -> FnHint {
        FnHint { name: None, qual }
    }
}

/// How a pattern binds its names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bind {
    /// `var` declaration: the function-scope slot.
    Var,
    /// `let`, `const`, `using`, `catch` parameters, class names: the innermost scope.
    Lexical,
    /// Function parameters: the function scope.
    Param,
    /// Assignment to existing variables (or member targets).
    Assign,
}

/// Lowering state for one module.
pub(crate) struct Lowerer<'s> {
    pub src: &'s [u8],
    pub module: Module,
    /// The function being lowered.
    pub cur: FnBuilder,
    /// Enclosing functions, outermost (the module body) first.
    pub outer: Vec<FnBuilder>,
    /// Subtrees the parser cut off at its depth limit (sorted, disjoint).
    cutoffs: Vec<ByteRange>,
    /// Ranges this lowerer could not fully lower (nesting limit, work bound, invalid UTF-8).
    pub partial: Vec<ByteRange>,
    depth: u32,
    values_made: usize,
    /// What the module copied out of values already lowered.
    pub copies: CopyBudget,
    /// The work bound was hit: the rest of the file is reported partial and not lowered.
    pub exhausted: bool,
    used_paths: FxHashSet<String>,
    path_counts: FxHashMap<String, u32>,
    /// Function declarations whose `Func` value was created when their scope was entered.
    pub hoisted_funcs: FxHashMap<usize, FuncId>,
    /// Import statements already lowered when the module was entered.
    pub hoisted_imports: FxHashSet<usize>,
    /// Naming context for the next function or class expression.
    pub hint: Option<FnHint>,
    /// Names exported inside the TypeScript namespaces being lowered.
    pub namespaces: Vec<Vec<String>>,
    /// Names the module body assigns without declaring them (implicit globals, as `exports`
    /// in `exports = module.exports = f`).
    implicit: FxHashSet<String>,
    /// Module-level `const` names initialised with an array literal (see [`crate::narrowing`]).
    pub const_arrays: FxHashSet<String>,
    /// The file writes `?.` somewhere.
    pub has_optional_chains: bool,
    /// Syntax nodes the search for replaced field stores may still visit (see
    /// [`crate::field_stores`]).
    pub field_walk_left: u32,
}

/// Lower all units of one file into one module.
pub(crate) fn lower_module(parsed: &[Parsed], source: &[u8], path: &str) -> Module {
    let mut units: Vec<&Parsed> = parsed.iter().collect();
    units.sort_by_key(|p| p.unit);
    let mut lw = Lowerer::new(source, path, &units);
    let mut stmts: Vec<Node<'_>> = Vec::new();
    for unit in &units {
        stmts.extend(crate::syntax::named_children(unit.root()));
    }
    lw.const_arrays = crate::narrowing::module_const_arrays(&stmts, source);
    lw.hoist_vars(&stmts);
    lw.hoist_imports(&stmts);
    lw.hoist_block(&stmts);
    lw.stmts(stmts);
    lw.lower_markup(FileKind::from_path(path), &units);
    lw.finish(&units)
}

impl<'s> Lowerer<'s> {
    fn new(src: &'s [u8], path: &str, units: &[&Parsed]) -> Lowerer<'s> {
        let module_name = module_name_for(path);
        let lang: Option<Lang> = units
            .first()
            .map(|p| p.lang)
            .or_else(|| FileKind::from_path(path).lang());
        let mut cutoffs: Vec<ByteRange> = units
            .iter()
            .flat_map(|p| p.depth_cutoffs.iter().copied())
            .collect();
        cutoffs.sort();
        let body = Function {
            name: "<module>".into(),
            qualname: module_name.as_str().into(),
            kind: FunctionKind::Module,
            span: whole_file_span(src),
            ..Default::default()
        };
        let module = Module {
            path: path.to_string(),
            lang,
            module_name,
            functions: vec![Function::default()],
            respelled_names: crate::syntax::may_cut_html_comment(src),
            ..Default::default()
        };
        Lowerer {
            src,
            module,
            cur: FnBuilder::new(0, body, String::new(), false),
            outer: Vec::new(),
            cutoffs: merge_ranges(cutoffs),
            partial: Vec::new(),
            depth: 0,
            values_made: 0,
            copies: CopyBudget::default(),
            exhausted: false,
            used_paths: FxHashSet::default(),
            path_counts: FxHashMap::default(),
            hoisted_funcs: FxHashMap::default(),
            hoisted_imports: FxHashSet::default(),
            hint: None,
            namespaces: Vec::new(),
            implicit: FxHashSet::default(),
            const_arrays: FxHashSet::default(),
            has_optional_chains: memchr::memmem::find(src, b"?.").is_some(),
            field_walk_left: hunterkai_ir::field_stores::MAX_WALK_NODES,
        }
    }

    fn finish(mut self, units: &[&Parsed]) -> Module {
        self.collect_bindings();
        let ended = self.cur.env.close();
        if !ended.is_empty() {
            self.settle_captures();
        }
        let body = std::mem::take(&mut self.cur.func);
        if let Some(slot) = self.module.functions.first_mut() {
            *slot = body;
        }
        let mut ranges: Vec<ByteRange> = units
            .iter()
            .flat_map(|p| p.error_ranges.iter().chain(p.depth_cutoffs.iter()).copied())
            .collect();
        ranges.append(&mut self.partial);
        ranges.sort();
        self.module.partial_ranges = merge_ranges(ranges);
        self.module
    }

    /// Module-level bindings: every name of the module scope with its final value. A value
    /// that merges several definitions (`if (c) f = a; else f = b;`) gives one binding per
    /// definition.
    fn collect_bindings(&mut self) {
        let slots: Vec<SlotId> = self.cur.env.scope_slots(0).to_vec();
        for id in slots {
            let Some(slot) = self.cur.env.slot(id) else {
                continue;
            };
            let (name, Some(value)) = (slot.name.clone(), slot.value) else {
                continue;
            };
            for leaf in self.phi_leaves(value) {
                let Some(v) = self.cur.func.values.get(leaf as usize) else {
                    continue;
                };
                let target = match v.kind {
                    ValueKind::Func { func } => BindingTarget::Function { func },
                    ValueKind::Class { class } => BindingTarget::Class { class },
                    ValueKind::Import { import } => BindingTarget::Import { import },
                    _ => BindingTarget::Value { value: leaf },
                };
                self.module.bindings.push(Binding {
                    name: name.as_str().into(),
                    target,
                    span: v.span(),
                });
            }
        }
    }

    /// The non-phi values a value merges, in first-seen order.
    fn phi_leaves(&self, root: ValueId) -> Vec<ValueId> {
        let mut out = Vec::new();
        let mut seen = FxHashSet::default();
        let mut stack = vec![root];
        while let Some(v) = stack.pop() {
            if !seen.insert(v) || seen.len() > 4096 {
                continue;
            }
            match self.cur.func.values.get(v as usize).map(|x| &x.kind) {
                Some(ValueKind::Phi { inputs }) => stack.extend(inputs.iter().rev()),
                Some(_) => out.push(v),
                None => {}
            }
        }
        out
    }

    // ----- nodes -------------------------------------------------------------------------

    /// True when the parser cut this subtree off at its depth limit.
    pub fn is_cut(&self, node: Node<'_>) -> bool {
        if self.cutoffs.is_empty() {
            return false;
        }
        let (s, e) = (node.start_byte() as u32, node.end_byte() as u32);
        let i = self.cutoffs.partition_point(|r| r.start <= s);
        i > 0
            && self
                .cutoffs
                .get(i - 1)
                .is_some_and(|r| r.start <= s && e <= r.end)
    }

    /// Enter one level of nesting. Past the nesting limit this returns false and records the
    /// cut-off subtree as a partial range and an unsupported `nesting_limit` entry (a work
    /// bound, not unmodelled syntax).
    pub fn enter(&mut self, node: Node<'_>) -> bool {
        if self.depth >= MAX_NESTING {
            self.partial.push(range(node));
            self.module.unsupported.push(Unsupported {
                kind: "nesting_limit".into(),
                span: hunterkai_parse::span(&node),
            });
            return false;
        }
        self.depth += 1;
        true
    }

    pub fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// Count a class body as [`BODY_WEIGHT`] extra levels of nesting while it is lowered.
    pub fn enter_class_body(&mut self) {
        self.depth = self.depth.saturating_add(BODY_WEIGHT);
    }

    /// Undo [`Lowerer::enter_class_body`].
    pub fn leave_class_body(&mut self) {
        self.depth = self.depth.saturating_sub(BODY_WEIGHT);
    }

    /// Whether the string `node` builds, which already holds `folded` bytes copied out of
    /// values, may take over `text` more, in `parts` parts: within the bounds of one string
    /// ([`MAX_FOLDED_BYTES`]) and of the module ([`CopyBudget`]). They count when it may. When it
    /// may not, the module counts the place ([`LoweringBound::StringParts`]), and the caller keeps
    /// the value as one part of the string: no text is lost.
    pub fn may_copy(&mut self, folded: usize, text: usize, parts: usize, node: Node<'_>) -> bool {
        let bytes = text.saturating_add(parts.saturating_mul(PART_BYTES));
        let fits = folded.saturating_add(text) <= MAX_FOLDED_BYTES
            && self.copies.take(bytes, node.end_byte());
        if !fits {
            self.module.note_bound(LoweringBound::StringParts);
        }
        fits
    }

    /// The text of a node, with the escapes of a name decoded, as the language does. Invalid UTF-8
    /// is replaced and its range reported partial.
    pub fn text(&mut self, node: Node<'_>) -> String {
        let len = self.src.len();
        let start = node.start_byte().min(len);
        let end = node.end_byte().min(len).max(start);
        let bytes = self.src.get(start..end).unwrap_or(&[]);
        if bytes.contains(&b'\\') && node.kind().contains("identifier") {
            self.module.respelled_names = true;
            return crate::syntax::text(&node, self.src).into_owned();
        }
        match std::str::from_utf8(bytes) {
            Ok(s) => s.to_string(),
            Err(_) => {
                self.partial.push(ByteRange {
                    start: start as u32,
                    end: end as u32,
                });
                String::from_utf8_lossy(bytes).into_owned()
            }
        }
    }

    /// The annotation a type node writes, with the bounds it reached noted.
    pub fn type_ann(&mut self, node: Node<'_>) -> TypeAnn {
        let mut cuts = TypeCuts::default();
        let mut ann = crate::types::type_ann(self.src, node, &mut cuts);
        if let Some(name) = ann.name.as_mut().filter(|name| name.contains('\\')) {
            *name = decode_escapes(name).into();
            self.module.respelled_names = true;
        }
        if cuts.depth {
            self.module.note_bound(LoweringBound::TypeAnnotation);
        }
        if cuts.text {
            self.module.note_bound(LoweringBound::ScanNodes);
        }
        ann
    }

    /// The text of a literal as the IR keeps it, with a cut noted.
    pub fn literal_text(&mut self, text: String) -> String {
        if text.len() > MAX_LITERAL_BYTES {
            self.module.note_bound(LoweringBound::LiteralBytes);
        }
        cap(text, MAX_LITERAL_BYTES)
    }

    /// Append literal text to string-building parts, with a cut noted (see
    /// [`crate::text::push_lit`]).
    pub fn push_literal(&mut self, parts: &mut StrParts, text: &str) {
        if push_lit(parts, text) {
            self.module.note_bound(LoweringBound::LiteralBytes);
        }
    }

    // ----- values ------------------------------------------------------------------------

    pub fn val(&mut self, kind: ValueKind, node: Node<'_>) -> ValueId {
        self.val_span(kind, hunterkai_parse::span(&node))
    }

    pub fn val_span(&mut self, kind: ValueKind, span: Span) -> ValueId {
        self.values_made += 1;
        if self.values_made > MAX_VALUES && !self.exhausted {
            self.exhausted = true;
            self.partial.push(ByteRange {
                start: span.start_byte,
                end: self.src.len() as u32,
            });
        }
        let id = to_id(self.cur.func.values.len());
        self.cur.func.values.push(Value::new(kind, span));
        id
    }

    pub fn konst(&mut self, value: Const, node: Node<'_>) -> ValueId {
        self.val(ValueKind::Const { value }, node)
    }

    pub fn undefined(&mut self, node: Node<'_>) -> ValueId {
        self.konst(Const::Undefined, node)
    }

    /// An unmodelled construct: an `Unknown` value plus an `unsupported` entry.
    pub fn unknown(&mut self, what: &str, kind: &str, span: Span) -> ValueId {
        self.module.unsupported.push(Unsupported {
            kind: kind.into(),
            span,
        });
        self.val_span(ValueKind::Unknown { what: what.into() }, span)
    }

    pub fn unknown_node(&mut self, what: &str, node: Node<'_>) -> ValueId {
        let kind = if node.is_missing() {
            "MISSING"
        } else {
            node.kind()
        };
        self.unknown(what, kind, hunterkai_parse::span(&node))
    }

    /// The value standing for everything after the work bound was hit (one per function).
    pub fn exhausted_value(&mut self, node: Node<'_>) -> ValueId {
        if let Some(v) = self.cur.budget_unknown {
            return v;
        }
        let v = self.unknown(
            "work bound reached",
            "work_bound",
            hunterkai_parse::span(&node),
        );
        self.cur.budget_unknown = Some(v);
        v
    }

    /// Kind of a value of the current function.
    pub fn kind_of(&self, v: ValueId) -> Option<&ValueKind> {
        self.cur.func.values.get(v as usize).map(|x| &x.kind)
    }

    /// Record a call and return its result value.
    #[allow(clippy::too_many_arguments)]
    pub fn new_call(
        &mut self,
        callee: ValueId,
        receiver: Option<ValueId>,
        method: Option<String>,
        args: Vec<Arg>,
        kind: CallKind,
        text: String,
        span: Span,
    ) -> ValueId {
        let call = to_id(self.cur.func.calls.len());
        let result = self.val_span(ValueKind::Call { call }, span);
        self.cur.func.calls.push(Call {
            callee,
            receiver,
            method: method.map(Text::from),
            args,
            result,
            kind,
            text: text.into(),
            span,
        });
        result
    }

    pub fn store(&mut self, target: StoreTarget, value: ValueId, augmented: bool, span: Span) {
        self.cur.func.stores.push(Store {
            target,
            value,
            augmented,
            span,
        });
    }

    // ----- names -------------------------------------------------------------------------

    /// Read a name: its current value in this function, or a capture, global or import read.
    pub fn read_name(&mut self, name: &str, node: Node<'_>) -> ValueId {
        if let Some(id) = self.cur.env.lookup(name) {
            let (value, kind) = match self.cur.env.slot(id) {
                Some(s) => (s.value, s.kind),
                None => (None, SlotKind::Local),
            };
            if let Some(v) = value {
                return v;
            }
            return self.materialize(name, kind, hunterkai_parse::span(&node));
        }
        match self.resolve_free(name, hunterkai_parse::span(&node)) {
            Free::Global => self.val(ValueKind::Global { name: name.into() }, node),
            Free::Capture(c) => self.val(ValueKind::Capture { capture: c }, node),
        }
    }

    /// A read of a slot that holds no value on this path: `undefined` for a local declared
    /// but not yet assigned, a fresh outer read for a global or captured name.
    fn materialize(&mut self, name: &str, kind: SlotKind, span: Span) -> ValueId {
        match kind {
            SlotKind::Local => self.val_span(
                ValueKind::Const {
                    value: Const::Undefined,
                },
                span,
            ),
            SlotKind::Global => self.val_span(ValueKind::Global { name: name.into() }, span),
            SlotKind::Capture(c) => self.val_span(ValueKind::Capture { capture: c }, span),
            SlotKind::SelfRef(func, value) => {
                let c = self.capture_of(name, Some((func, value)));
                self.val_span(ValueKind::Capture { capture: c }, span)
            }
        }
    }

    /// The capture of `name` in the current function, added on first use.
    fn capture_of(&mut self, name: &str, outer: Option<(FuncId, ValueId)>) -> CaptureId {
        if let Some(&c) = self.cur.capture_ids.get(name) {
            return c;
        }
        let c = to_id(self.cur.func.captures.len());
        self.cur.func.captures.push(Capture {
            name: name.into(),
            outer,
            is_set_once: false,
        });
        self.cur.capture_ids.insert(name.to_string(), c);
        c
    }

    /// True when the current function does not declare `name`: it is unbound, or the module
    /// body only assigns it without a declaration (`exports = module.exports = f` keeps
    /// `exports` the CommonJS name).
    pub fn is_undeclared(&self, name: &str) -> bool {
        match self.cur.env.lookup_scope(name) {
            None => true,
            Some((_, scope)) => scope == 0 && self.outer.is_empty() && self.implicit.contains(name),
        }
    }

    /// Resolve a name that is not bound in the current function.
    pub fn resolve_free(&mut self, name: &str, span: Span) -> Free {
        if let Some(&c) = self.cur.capture_ids.get(name) {
            return Free::Capture(c);
        }
        for i in (0..self.outer.len()).rev() {
            let Some(b) = self.outer.get(i) else {
                continue;
            };
            let Some((slot, scope)) = b.env.lookup_scope(name) else {
                continue;
            };
            let Some(s) = b.env.slot(slot) else {
                continue;
            };
            match s.kind {
                SlotKind::Local => {}
                SlotKind::SelfRef(func, value) => {
                    return Free::Capture(self.capture_of(name, Some((func, value))));
                }
                // An outer function's own record of a global or captured name.
                SlotKind::Global | SlotKind::Capture(_) => continue,
            }
            if b.id == 0 && scope == 0 {
                return Free::Global;
            }
            let outer_func = b.id;
            let at_creation = s.value;
            let c = self.capture_of(name, at_creation.map(|v| (outer_func, v)));
            let func = self.cur.id;
            if let Some(b) = self.outer.get_mut(i) {
                b.pending.push(crate::builder::PendingCapture {
                    slot,
                    func,
                    capture: c,
                    at_creation,
                    span,
                });
            }
            return Free::Capture(c);
        }
        Free::Global
    }

    /// Assign a value to a name (SSA rebinding, or a store to a global or captured variable).
    pub fn assign_name(&mut self, name: &str, value: ValueId, span: Span) {
        if let Some(id) = self.cur.env.lookup(name) {
            let kind = self.cur.env.slot(id).map_or(SlotKind::Local, |s| s.kind);
            match kind {
                SlotKind::Local | SlotKind::SelfRef(..) => {}
                SlotKind::Global => self.store(
                    StoreTarget::Global { name: name.into() },
                    value,
                    false,
                    span,
                ),
                SlotKind::Capture(c) => {
                    self.store(StoreTarget::Capture { capture: c }, value, false, span)
                }
            }
            self.set_slot(id, value, span);
            return;
        }
        if self.outer.is_empty() {
            // An undeclared name assigned in the module body: an implicit module variable.
            self.implicit.insert(name.to_string());
            let id = self.cur.env.declare(name, SlotKind::Local, 0);
            self.set_slot(id, value, span);
            return;
        }
        let (target, kind) = match self.resolve_free(name, span) {
            Free::Global => (StoreTarget::Global { name: name.into() }, SlotKind::Global),
            Free::Capture(c) => (StoreTarget::Capture { capture: c }, SlotKind::Capture(c)),
        };
        self.store(target, value, false, span);
        let id = self.cur.env.declare(name, kind, 0);
        self.cur.env.set(id, value);
    }

    /// The slot of a name a loop assigns, and the name's value on entry to the loop.
    ///
    /// A variable without a value yet (`var x;`, a `let` before its declaration) enters as
    /// `undefined`. A name this function has not bound gets a slot the way an assignment would
    /// give it one: a variable of an enclosing function or a global name enters as a read of
    /// it, an undeclared name in the module body as `undefined`.
    pub fn loop_entry(&mut self, name: &str, span: Span) -> (SlotId, ValueId) {
        let slot = match self.cur.env.lookup(name) {
            Some(slot) => slot,
            None => {
                let kind = if self.outer.is_empty() {
                    self.implicit.insert(name.to_string());
                    SlotKind::Local
                } else {
                    match self.resolve_free(name, span) {
                        Free::Global => SlotKind::Global,
                        Free::Capture(c) => SlotKind::Capture(c),
                    }
                };
                self.cur.env.declare(name, kind, 0)
            }
        };
        let (value, kind) = self
            .cur
            .env
            .slot(slot)
            .map_or((None, SlotKind::Local), |s| (s.value, s.kind));
        let entry = match value {
            Some(v) => v,
            None => self.materialize(name, kind, span),
        };
        (slot, entry)
    }

    /// Set a slot, recording the variable's type annotation for the new value.
    pub fn set_slot(&mut self, id: SlotId, value: ValueId, span: Span) {
        self.cur.env.set(id, value);
        if let Some(ann) = self.cur.annotated.get(&id).cloned() {
            let name = self
                .cur
                .env
                .slot(id)
                .map(|s| s.name.clone())
                .unwrap_or_default();
            self.cur.func.var_annotations.push(VarAnnotation {
                name: name.into(),
                value,
                annotation: ann,
                span,
            });
        }
    }

    /// Bind a declared name: `var` and parameters in the function scope, everything else in
    /// the innermost scope (where block hoisting already declared it).
    pub fn bind_name(&mut self, name: &str, value: ValueId, how: Bind, span: Span) {
        let id = match how {
            Bind::Assign => {
                self.assign_name(name, value, span);
                return;
            }
            Bind::Var | Bind::Param => self.cur.env.declare(name, SlotKind::Local, 0),
            Bind::Lexical => match self.cur.env.lookup_innermost(name) {
                Some(id) => id,
                None => self.cur.env.declare_innermost(name, SlotKind::Local),
            },
        };
        self.set_slot(id, value, span);
    }

    // ----- scopes and functions ----------------------------------------------------------

    pub fn push_scope(&mut self) {
        self.cur.env.push_scope();
    }

    pub fn pop_scope(&mut self) {
        let ended = self.cur.env.pop_scope();
        if !ended.is_empty() {
            self.settle_captures();
        }
    }

    /// Give closures that captured a variable whose scope just ended its final value too, and say
    /// whether it had another one in between.
    fn settle_captures(&mut self) {
        if self.cur.pending.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.cur.pending);
        let mut keep = Vec::new();
        for p in pending {
            let (live, final_v, changes) = match self.cur.env.slot(p.slot) {
                Some(s) => (s.live, s.value, s.changes),
                None => (false, None, true),
            };
            if live {
                keep.push(p);
                continue;
            }
            let outer = match (p.at_creation, final_v) {
                (Some(c), Some(f)) if c != f => {
                    if self.phi_has_input(f, c) {
                        Some(f)
                    } else {
                        Some(self.val_span(ValueKind::Phi { inputs: vec![c, f] }, p.span))
                    }
                }
                (None, f) => f,
                _ => None,
            };
            let fid = self.cur.id;
            if let Some(cap) = self
                .module
                .functions
                .get_mut(p.func as usize)
                .and_then(|f| f.captures.get_mut(p.capture as usize))
            {
                cap.is_set_once = !changes;
                if let Some(outer) = outer {
                    cap.outer = Some((fid, outer));
                }
            }
        }
        self.cur.pending = keep;
    }

    /// The qualified-name path for a new function or class, unique within the module: a
    /// repeated path gets a `#n` suffix.
    pub fn unique_path(&mut self, local: &str) -> String {
        let base = if self.cur.path.is_empty() {
            local.to_string()
        } else {
            format!("{}.{local}", self.cur.path)
        };
        let mut n = self.path_counts.get(&base).copied().unwrap_or(0);
        loop {
            let candidate = if n == 0 {
                base.clone()
            } else {
                format!("{base}#{n}")
            };
            n += 1;
            if self.used_paths.insert(candidate.clone()) {
                self.path_counts.insert(base, n);
                return candidate;
            }
        }
    }

    pub fn qualname(&self, path: &str) -> String {
        format!("{}:{path}", self.module.module_name)
    }

    /// Make `fid` (a placeholder in `module.functions`) the current function.
    pub fn enter_function(&mut self, fid: FuncId) {
        let func = self
            .module
            .functions
            .get_mut(fid as usize)
            .map(std::mem::take)
            .unwrap_or_default();
        let prefix = self.module.module_name.len() + 1;
        let path = func.qualname.get(prefix..).unwrap_or("").to_string();
        let is_arrow = func.kind == FunctionKind::Arrow;
        let parent = std::mem::replace(&mut self.cur, FnBuilder::new(fid, func, path, is_arrow));
        self.outer.push(parent);
        self.depth = self.depth.saturating_add(BODY_WEIGHT);
    }

    /// Finish the current function and return to its parent.
    pub fn exit_function(&mut self) {
        self.depth = self.depth.saturating_sub(BODY_WEIGHT);
        let ended = self.cur.env.close();
        if !ended.is_empty() {
            self.settle_captures();
        }
        let Some(parent) = self.outer.pop() else {
            return;
        };
        let done = std::mem::replace(&mut self.cur, parent);
        if let Some(slot) = self.module.functions.get_mut(done.id as usize) {
            *slot = done.func;
        }
    }

    // ----- control flow ------------------------------------------------------------------

    pub fn checkpoint(&self) -> usize {
        self.cur.env.checkpoint()
    }

    pub fn changes_since(&mut self, base: usize) -> Snapshot {
        self.cur.env.changes_since(base)
    }

    fn phi_has_input(&self, phi: ValueId, x: ValueId) -> bool {
        matches!(self.kind_of(phi), Some(ValueKind::Phi { inputs }) if inputs.contains(&x))
    }

    /// Roll back to `base` and merge the paths `snaps` (each relative to `base`): a variable
    /// with different values on different paths gets a phi. For loop-carried variables
    /// (`header`, slot and header phi), values already merged by the header phi count as the
    /// phi itself.
    pub fn merge_from(
        &mut self,
        base: usize,
        snaps: &[Snapshot],
        span: Span,
        header: &[(SlotId, ValueId)],
    ) {
        self.cur.env.rollback(base);
        // Every (slot, path, value) the paths changed, grouped by slot in path order: the work
        // is linear in the changes, however many paths and variables there are.
        let mut entries: Vec<(SlotId, usize, Option<ValueId>)> = Vec::new();
        for (path, snap) in snaps.iter().enumerate() {
            entries.extend(snap.iter().map(|&(slot, v)| (slot, path, v)));
        }
        entries.sort_unstable_by_key(|&(slot, path, _)| (slot, path));
        let mut header = header.to_vec();
        header.sort_unstable();
        let mut start = 0;
        while let Some(rest) = entries.get(start..)
            && let Some(&(id, _, _)) = rest.first()
        {
            let len = rest.iter().take_while(|e| e.0 == id).count();
            let group = rest.get(..len).unwrap_or(&[]);
            start += len.max(1);
            let Some(s) = self.cur.env.slot(id) else {
                continue;
            };
            if !s.live {
                continue;
            }
            let (base_v, kind, name) = (s.value, s.kind, s.name.clone());
            let h = header
                .binary_search_by_key(&id, |&(sl, _)| sl)
                .ok()
                .and_then(|i| header.get(i))
                .map(|&(_, phi)| phi);
            let mut header_inputs: UniqueList<ValueId> = UniqueList::new();
            if let Some(ValueKind::Phi { inputs }) = h.and_then(|phi| self.kind_of(phi)) {
                for &x in inputs {
                    header_inputs.push(x);
                }
            }
            // Values the header phi already merges stand for the phi.
            let normalize = |v: Option<ValueId>| match (h, v) {
                (Some(phi), Some(x)) if x == phi || header_inputs.contains(&x) => Some(phi),
                _ => v,
            };
            // The values in path order; a path without an entry kept the value at `base`.
            let mut vals: UniqueList<Option<ValueId>> = UniqueList::new();
            let mut next_path = 0;
            let mut base_seen = false;
            for &(_, path, v) in group {
                if path > next_path && !base_seen {
                    vals.push(normalize(base_v));
                    base_seen = true;
                }
                vals.push(normalize(v));
                next_path = path + 1;
            }
            if next_path < snaps.len() && !base_seen {
                vals.push(normalize(base_v));
            }
            let merged = self.phi_of(vals.into_vec(), &name, kind, span);
            if merged != base_v
                && let Some(m) = merged
            {
                self.cur.env.set(id, m);
            }
        }
    }

    /// Roll back to `base` and give each variable assigned since then a phi of every value it
    /// held: the state on entry to a `catch` or `finally` block, which can start anywhere in the
    /// `try` block.
    pub fn apply_held(&mut self, base: usize, span: Span) {
        let held = self.cur.env.held_since(base);
        self.cur.env.rollback(base);
        for (id, vals) in held {
            let Some(s) = self.cur.env.slot(id) else {
                continue;
            };
            if !s.live || vals.len() <= 1 {
                continue;
            }
            let (kind, name) = (s.kind, s.name.clone());
            if let Some(merged) = self.phi_of(vals, &name, kind, span) {
                self.cur.env.set(id, merged);
            }
        }
    }

    /// The merge of the distinct values a variable has on different paths: the value itself
    /// when there is one, a phi otherwise. `None` stands for the variable without a value on
    /// that path (`undefined`, or a fresh read of an outer or global name).
    fn phi_of(
        &mut self,
        vals: Vec<Option<ValueId>>,
        name: &str,
        kind: SlotKind,
        span: Span,
    ) -> Option<ValueId> {
        if vals.len() <= 1 {
            return vals.first().copied().flatten();
        }
        // The values are distinct and a materialised value is new, so the inputs are distinct.
        let mut inputs = Vec::with_capacity(vals.len());
        for v in vals {
            inputs.push(match v {
                Some(x) => x,
                None => self.materialize(name, kind, span),
            });
        }
        Some(self.val_span(ValueKind::Phi { inputs }, span))
    }

    pub fn push_target(&mut self, kind: TargetKind, labels: Vec<String>, base: usize) {
        self.cur.targets.push(JumpTarget {
            kind,
            labels,
            base,
            breaks: Vec::new(),
            continues: Vec::new(),
        });
    }

    /// Close the innermost jump target; returns its `break` and `continue` paths.
    pub fn pop_target(&mut self) -> (Vec<Snapshot>, Vec<Snapshot>) {
        match self.cur.targets.pop() {
            Some(t) => (t.breaks, t.continues),
            None => (Vec::new(), Vec::new()),
        }
    }

    /// Lower a `break` (`is_continue` false) or `continue` to an optional label.
    pub fn jump(&mut self, label: Option<&str>, is_continue: bool) {
        let found = self.cur.targets.iter().rposition(|t| {
            let kind_ok = if is_continue {
                t.kind == TargetKind::Loop
            } else {
                label.is_some() || t.kind != TargetKind::Block
            };
            kind_ok && label.is_none_or(|l| t.labels.iter().any(|x| x == l))
        });
        if let Some(i) = found {
            let base = self.cur.targets.get(i).map_or(0, |t| t.base);
            let snap = self.changes_since(base);
            if let Some(t) = self.cur.targets.get_mut(i) {
                if is_continue {
                    t.continues.push(snap);
                } else {
                    t.breaks.push(snap);
                }
            }
        }
        let count = match label {
            Some(_) => &mut self.cur.returns,
            None => &mut self.cur.jumps,
        };
        *count = count.saturating_add(1);
        self.cur.reachable = false;
    }
}

/// The byte range of a node.
pub(crate) fn range(node: Node<'_>) -> ByteRange {
    ByteRange {
        start: node.start_byte() as u32,
        end: node.end_byte() as u32,
    }
}

/// Sort-merged, overlapping or touching ranges joined.
fn merge_ranges(mut v: Vec<ByteRange>) -> Vec<ByteRange> {
    v.sort();
    let mut out: Vec<ByteRange> = Vec::with_capacity(v.len());
    for r in v {
        match out.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => out.push(r),
        }
    }
    out
}

/// The span of a whole file.
fn whole_file_span(src: &[u8]) -> Span {
    let lines = memchr::memchr_iter(b'\n', src).count();
    let last_line_start = memchr::memrchr(b'\n', src).map_or(0, |i| i + 1);
    let last_line_len = src.len().saturating_sub(last_line_start);
    Span {
        start_byte: 0,
        end_byte: crate::to_id(src.len()),
        start_line: 1,
        start_col: 1,
        end_line: crate::to_id(lines).saturating_add(1),
        end_col: crate::to_id(last_line_len).saturating_add(1),
    }
}
