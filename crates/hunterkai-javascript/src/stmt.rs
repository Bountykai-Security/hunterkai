//! Statements and control flow.
//!
//! Every branching construct follows one recipe: take a trail checkpoint, lower each path,
//! record what the path changed (when its end is reachable), roll back, and merge the recorded
//! paths into phis. Paths that end in `return`, `throw`, `break` or `continue` do not reach the
//! merge; `break` and `continue` paths are collected by their loop, `switch` or label.
//!
//! Loops get a header phi, before the body is lowered, for each variable the loop assigns, so
//! reads inside the body see both the value before the loop and the values of later
//! iterations. The value after the loop merges the loop's exits.

use hunterkai_ir::{FunctionKind, ValueKind};
use hunterkai_parse::Node;

use crate::builder::TargetKind;
use crate::env::{SlotId, Snapshot, UniqueList};
use crate::lowerer::{Bind, FnHint, Lowerer};
use crate::syntax::{
    field_children, first_named, is_expression, is_statement, named_children, ts_using_declaration,
};

/// What a declaration statement declares with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeclKind {
    Var,
    Let,
    Const,
}

/// Expressions whose evaluation does nothing observable on its own.
fn is_inert(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "undefined"
            | "this"
            | "super"
            | "number"
            | "string"
            | "true"
            | "false"
            | "null"
            | "regex"
    )
}

/// Statements that a condition, a loop or an exception may leave out a part of.
fn may_leave_out_code(kind: &str) -> bool {
    takes_jumps(kind) || matches!(kind, "if_statement" | "try_statement" | "labeled_statement")
}

/// Statements a `break` or `continue` without a label inside them does not leave.
fn takes_jumps(kind: &str) -> bool {
    matches!(
        kind,
        "for_statement"
            | "for_in_statement"
            | "while_statement"
            | "do_statement"
            | "switch_statement"
    )
}

impl DeclKind {
    pub fn bind(self) -> Bind {
        match self {
            DeclKind::Var => Bind::Var,
            DeclKind::Let | DeclKind::Const => Bind::Lexical,
        }
    }
}

impl Lowerer<'_> {
    /// Lower one statement.
    pub(crate) fn stmt(&mut self, node: Node<'_>) {
        if self.exhausted || self.is_cut(node) {
            return;
        }
        let kind = node.kind();
        if !self.cur.reachable
            && !matches!(
                kind,
                "function_declaration" | "generator_function_declaration"
            )
        {
            // Dead code after return/throw/break/continue. Hoisted function declarations can
            // still be called, so they are lowered.
            return;
        }
        if !self.enter(node) {
            return;
        }
        let jumps = self.cur.jumps;
        let begun = may_leave_out_code(kind).then(|| self.cur.begin_conditional());
        self.stmt_inner(node, Vec::new());
        if let Some(begun) = begun {
            self.cur.end_conditional(begun);
        }
        if takes_jumps(kind) {
            self.cur.jumps = jumps;
        }
        self.leave();
    }

    /// Lower the statements of a body in order. What follows one that may leave the body
    /// (`if (done) return;`) is code that may not run.
    pub(crate) fn stmts(&mut self, stmts: Vec<Node<'_>>) {
        let before = (self.cur.returns, self.cur.jumps);
        let mut begun = None;
        for s in stmts {
            self.stmt(s);
            let leaves = (self.cur.returns, self.cur.jumps) != before;
            if leaves && begun.is_none() && self.cur.reachable {
                begun = Some(self.cur.begin_conditional());
            }
        }
        if let Some(begun) = begun {
            self.cur.end_conditional(begun);
        }
    }

    fn stmt_inner(&mut self, node: Node<'_>, labels: Vec<String>) {
        match node.kind() {
            "expression_statement" => {
                if let Some(e) = first_named(node) {
                    let cut = self.is_cut(e);
                    match ts_using_declaration(e) {
                        Some(using) if !cut => self.lower_ts_using(using),
                        _ if e.kind() == "yield_expression" && !cut => {
                            // The value sent back into the generator is unused here.
                            self.lower_yield(e);
                        }
                        _ => {
                            self.expr(e);
                        }
                    }
                }
            }
            "lexical_declaration" | "variable_declaration" | "using_declaration" => {
                self.lower_declaration(node)
            }
            "function_declaration" | "generator_function_declaration" => {
                self.lower_function_declaration(node);
            }
            "class_declaration" | "abstract_class_declaration" => {
                self.lower_class_declaration(node, &[]);
            }
            "if_statement" => self.lower_if(node),
            "for_statement" => self.lower_for(node, labels),
            "for_in_statement" => self.lower_for_in(node, labels),
            "while_statement" => self.lower_while(node, labels),
            "do_statement" => self.lower_do(node, labels),
            "switch_statement" => self.lower_switch(node, labels),
            "try_statement" => self.lower_try(node),
            "return_statement" => {
                match first_named(node) {
                    Some(e) => {
                        let v = self.expr(e);
                        self.cur.func.returns.push(v);
                    }
                    None => self.cur.func.ends_without_value(),
                }
                self.cur.returns = self.cur.returns.saturating_add(1);
                self.cur.reachable = false;
            }
            "throw_statement" => {
                if let Some(e) = first_named(node) {
                    let v = self.expr(e);
                    if let Some(t) = self.cur.throws.last_mut() {
                        t.push(v);
                    }
                }
                self.cur.reachable = false;
            }
            "break_statement" | "continue_statement" => {
                let label = node.child_by_field_name("label").map(|l| self.text(l));
                self.jump(label.as_deref(), node.kind() == "continue_statement");
            }
            "labeled_statement" => self.lower_labeled(node),
            "statement_block" => self.lower_block(node),
            "with_statement" => {
                // Names inside the body may resolve to properties of the object: not modelled.
                self.module.unsupported.push(hunterkai_ir::Unsupported {
                    kind: "with_statement".into(),
                    span: hunterkai_parse::span(&node),
                });
                if let Some(o) = node.child_by_field_name("object") {
                    self.expr(o);
                }
                if let Some(b) = node.child_by_field_name("body") {
                    self.stmt(b);
                }
            }
            "import_statement" => {
                if !self.hoisted_imports.contains(&node.id()) {
                    self.lower_import(node);
                }
            }
            "export_statement" => self.lower_export(node),
            "enum_declaration" => self.lower_enum(node),
            "module" | "internal_module" => {
                self.lower_namespace(node);
            }
            "import_alias" => self.lower_import_alias(node),
            "empty_statement"
            | "debugger_statement"
            | "comment"
            | "html_comment"
            | "hash_bang_line"
            | "ambient_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "function_signature" => {}
            "ERROR" => self.lower_error_statement(node),
            k if is_expression(k) => {
                self.expr(node);
            }
            _ => self.module.unsupported.push(hunterkai_ir::Unsupported {
                kind: node.kind().into(),
                span: hunterkai_parse::span(&node),
            }),
        }
    }

    /// A syntax error: lower the statements and expressions the parser recovered inside it.
    /// Bare names and literals are skipped: reading them has no effect.
    fn lower_error_statement(&mut self, node: Node<'_>) {
        for child in named_children(node) {
            if self.exhausted || self.is_cut(child) {
                continue;
            }
            let k = child.kind();
            if k == "ERROR" {
                if self.enter(child) {
                    self.lower_error_statement(child);
                    self.leave();
                }
            } else if is_statement(k) {
                self.stmt(child);
            } else if is_expression(k) && !is_inert(k) {
                self.expr(child);
            }
        }
    }

    /// A `{ ... }` block with its own scope.
    pub(crate) fn lower_block(&mut self, node: Node<'_>) {
        self.push_scope();
        let stmts = named_children(node);
        self.hoist_block(&stmts);
        self.stmts(stmts);
        self.pop_scope();
    }

    fn lower_declaration(&mut self, node: Node<'_>) {
        let kind = match node.kind() {
            "variable_declaration" => DeclKind::Var,
            "lexical_declaration" => {
                let is_const = node
                    .child_by_field_name("kind")
                    .is_some_and(|k| k.kind() == "const");
                if is_const {
                    DeclKind::Const
                } else {
                    DeclKind::Let
                }
            }
            _ => DeclKind::Const,
        };
        for d in named_children(node) {
            if d.kind() == "variable_declarator" && !self.is_cut(d) {
                self.lower_declarator(d, kind);
            }
        }
    }

    fn lower_declarator(&mut self, d: Node<'_>, kind: DeclKind) {
        let Some(name) = d.child_by_field_name("name") else {
            return;
        };
        let ann = d.child_by_field_name("type").map(|t| self.type_ann(t));
        let span = hunterkai_parse::span(&d);
        match d.child_by_field_name("value") {
            Some(init) => {
                let v = match self.require_declarator(name, init, kind) {
                    Some(v) => v,
                    None => {
                        let hint = if name.kind() == "identifier" {
                            FnHint::named(&self.text(name))
                        } else {
                            FnHint::default()
                        };
                        let v = self.expr_hinted(init, hint);
                        self.bind_pattern(name, v, kind.bind());
                        v
                    }
                };
                if let Some(ann) = ann {
                    self.annotate_declaration(name, Some(v), ann, span);
                }
            }
            None => {
                if name.kind() == "identifier" {
                    // `let x;` sets `undefined`. `var x;` does nothing: a `var` holds
                    // `undefined` from the start of its function (see `hoist_vars`).
                    if kind != DeclKind::Var {
                        let u = self.undefined(d);
                        let text = self.text(name);
                        self.bind_name(&text, u, kind.bind(), span);
                    }
                    if let Some(ann) = ann {
                        self.annotate_declaration(name, None, ann, span);
                    }
                }
            }
        }
    }

    /// TypeScript `using x = v` / `await using x = v` (parsed as an assignment): a block-scoped
    /// constant.
    fn lower_ts_using(&mut self, assignment: Node<'_>) {
        let Some(left) = assignment.child_by_field_name("left") else {
            return;
        };
        let hint = if left.kind() == "identifier" {
            FnHint::named(&self.text(left))
        } else {
            FnHint::default()
        };
        let v = match assignment.child_by_field_name("right") {
            Some(r) => self.expr_hinted(r, hint),
            None => self.undefined(assignment),
        };
        self.bind_pattern(left, v, Bind::Lexical);
    }

    /// Record a variable annotation for the declared value and, for a plain name, for every
    /// later assignment.
    fn annotate_declaration(
        &mut self,
        pattern: Node<'_>,
        value: Option<hunterkai_ir::ValueId>,
        ann: hunterkai_ir::TypeAnn,
        span: hunterkai_core::Span,
    ) {
        let text = self.text(pattern);
        let name = crate::text::normalize_ws(&text, crate::text::PATTERN_NAME_CAP);
        if pattern.kind() == "identifier"
            && let Some(slot) = self.cur.env.lookup(&name)
        {
            self.cur.annotated.insert(slot, ann.clone());
        }
        if let Some(value) = value {
            self.cur
                .func
                .var_annotations
                .push(hunterkai_ir::VarAnnotation {
                    name: name.into(),
                    value,
                    annotation: ann,
                    span,
                });
        }
    }

    fn lower_function_declaration(&mut self, node: Node<'_>) {
        if let Some(fid) = self.hoisted_funcs.remove(&node.id()) {
            self.build_function(fid, node, crate::func::FnExtra::default());
            return;
        }
        // Not hoisted (for example `if (x) function f() {}`): bind it where it stands.
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let name = self.text(name_node);
        let (fid, value) =
            self.reserve_function(node, &name, &name, FunctionKind::Function, None, true);
        if let Some(v) = value {
            self.bind_name(&name, v, Bind::Lexical, hunterkai_parse::span(&node));
        }
        self.build_function(fid, node, crate::func::FnExtra::default());
    }

    // ----- branches ----------------------------------------------------------------------

    /// `if`/`else if`/`else`, iterating along the `else if` chain. A condition that tests a
    /// local variable against constants narrows it on the paths where the test holds (see
    /// [`crate::narrowing`]).
    fn lower_if(&mut self, node: Node<'_>) {
        let span = hunterkai_parse::span(&node);
        let base = self.checkpoint();
        let mut exits: Vec<Snapshot> = Vec::new();
        let mut cur = node;
        loop {
            let narrowing = match cur.child_by_field_name("condition") {
                Some(c) => {
                    let v = self.expr(c);
                    self.branch_narrowing(c, v)
                }
                None => None,
            };
            let after_cond = self.checkpoint();
            self.cur.reachable = true;
            if let Some(n) = narrowing.filter(|n| !n.negated) {
                self.apply_narrowing(n);
            }
            if let Some(then) = cur.child_by_field_name("consequence") {
                self.stmt(then);
            }
            if self.cur.reachable {
                exits.push(self.changes_since(base));
            }
            self.cur.env.rollback(after_cond);
            self.cur.reachable = true;
            if let Some(n) = narrowing.filter(|n| n.negated) {
                self.apply_narrowing(n);
            }
            let alt = cur.child_by_field_name("alternative").and_then(first_named);
            match alt {
                Some(a) if a.kind() == "if_statement" && !self.is_cut(a) => {
                    cur = a;
                }
                Some(a) => {
                    self.stmt(a);
                    if self.cur.reachable {
                        exits.push(self.changes_since(base));
                    }
                    break;
                }
                None => {
                    exits.push(self.changes_since(base));
                    break;
                }
            }
        }
        self.merge_from(base, &exits, span, &[]);
        self.cur.reachable = !exits.is_empty();
    }

    fn lower_switch(&mut self, node: Node<'_>, labels: Vec<String>) {
        let span = hunterkai_parse::span(&node);
        if let Some(v) = node.child_by_field_name("value") {
            self.expr(v);
        }
        let Some(body) = node.child_by_field_name("body") else {
            return;
        };
        let cases: Vec<Node<'_>> = named_children(body)
            .into_iter()
            .filter(|c| matches!(c.kind(), "switch_case" | "switch_default"))
            .collect();
        self.push_scope();
        let all: Vec<Node<'_>> = cases
            .iter()
            .flat_map(|c| field_children(*c, "body"))
            .collect();
        self.hoist_block(&all);
        let base = self.checkpoint();
        self.push_target(TargetKind::Switch, labels, base);
        let mut fallthrough: Option<Snapshot> = None;
        let mut has_default = false;
        for case in cases {
            if self.is_cut(case) {
                continue;
            }
            self.cur.env.rollback(base);
            self.cur.reachable = true;
            if case.kind() == "switch_default" {
                has_default = true;
            } else if let Some(t) = case.child_by_field_name("value") {
                self.expr(t);
            }
            if let Some(prev) = fallthrough.take() {
                let now = self.changes_since(base);
                self.merge_from(base, &[now, prev], hunterkai_parse::span(&case), &[]);
            }
            self.cur.reachable = true;
            for s in field_children(case, "body") {
                self.stmt(s);
            }
            if self.cur.reachable {
                fallthrough = Some(self.changes_since(base));
            }
        }
        let (breaks, _) = self.pop_target();
        let mut exits = breaks;
        if let Some(f) = fallthrough {
            exits.push(f);
        }
        if !has_default {
            exits.push(Vec::new());
        }
        self.pop_scope();
        self.merge_from(base, &exits, span, &[]);
        self.cur.reachable = !exits.is_empty();
    }

    fn lower_try(&mut self, node: Node<'_>) {
        let span = hunterkai_parse::span(&node);
        let handler = node.child_by_field_name("handler");
        let finalizer = node.child_by_field_name("finalizer");
        let base = self.checkpoint();
        if handler.is_some() {
            self.cur.throws.push(Vec::new());
        }
        if let Some(b) = node.child_by_field_name("body") {
            self.stmt(b);
        }
        let mut exits: Vec<Snapshot> = Vec::new();
        if self.cur.reachable {
            exits.push(self.changes_since(base));
        }
        let thrown = if handler.is_some() {
            self.cur.throws.pop().unwrap_or_default()
        } else {
            Vec::new()
        };
        if let Some(h) = handler {
            // The catch block can start after any assignment of the try block.
            self.apply_held(base, hunterkai_parse::span(&h));
            self.cur.reachable = true;
            self.push_scope();
            if let Some(p) = h.child_by_field_name("parameter") {
                let caught = self.caught_value(&thrown, p);
                self.bind_pattern(p, caught, Bind::Lexical);
            }
            if let Some(b) = h.child_by_field_name("body") {
                self.stmt(b);
            }
            self.pop_scope();
            if self.cur.reachable {
                exits.push(self.changes_since(base));
            }
        }
        match finalizer.and_then(|f| f.child_by_field_name("body")) {
            Some(fb) if exits.is_empty() => {
                // Only abrupt paths reach the finally block; nothing continues after it.
                self.apply_held(base, hunterkai_parse::span(&fb));
                self.cur.reachable = true;
                self.stmt(fb);
                self.cur.reachable = false;
            }
            Some(fb) => {
                self.merge_from(base, &exits, span, &[]);
                self.cur.reachable = true;
                self.stmt(fb);
            }
            None => {
                self.merge_from(base, &exits, span, &[]);
                self.cur.reachable = !exits.is_empty();
            }
        }
    }

    /// The value a `catch` parameter receives: what the try block throws itself, and an
    /// unknown value for exceptions raised by callees (not modelled).
    fn caught_value(
        &mut self,
        thrown: &[hunterkai_ir::ValueId],
        param: Node<'_>,
    ) -> hunterkai_ir::ValueId {
        let span = hunterkai_parse::span(&param);
        let unknown = self.unknown("caught exception", "catch_clause", span);
        if thrown.is_empty() {
            return unknown;
        }
        let mut inputs = thrown.to_vec();
        inputs.push(unknown);
        self.val_span(ValueKind::Phi { inputs }, span)
    }

    /// A labelled statement: labels apply to the loop they name, or make a block that
    /// `break label` leaves.
    fn lower_labeled(&mut self, node: Node<'_>) {
        let mut labels = Vec::new();
        let mut cur = node;
        let body = loop {
            if let Some(l) = cur.child_by_field_name("label") {
                labels.push(self.text(l));
            }
            match cur.child_by_field_name("body") {
                Some(b)
                    if b.kind() == "labeled_statement" && !self.is_cut(b) && labels.len() < 64 =>
                {
                    cur = b;
                }
                other => break other,
            }
        };
        let Some(body) = body else {
            return;
        };
        if self.is_cut(body) {
            return;
        }
        match body.kind() {
            "for_statement" | "for_in_statement" | "while_statement" | "do_statement" => {
                if self.enter(body) {
                    self.stmt_inner(body, labels);
                    self.leave();
                }
            }
            _ => {
                let base = self.checkpoint();
                self.push_target(TargetKind::Block, labels, base);
                self.stmt(body);
                let end = self.cur.reachable.then(|| self.changes_since(base));
                let (mut exits, _) = self.pop_target();
                exits.extend(end);
                self.merge_from(base, &exits, hunterkai_parse::span(&node), &[]);
                self.cur.reachable = !exits.is_empty();
            }
        }
    }

    // ----- loops -------------------------------------------------------------------------

    /// True for `true` and non-zero number literals (`while (true)`, `while (1)`).
    fn is_always_true(&self, cond: Node<'_>) -> bool {
        let inner = crate::syntax::unwrap_transparent(cond);
        match inner.kind() {
            "true" => true,
            "number" => {
                let t = hunterkai_parse::text(&inner, self.src);
                !t.chars()
                    .all(|c| matches!(c, '0' | '.' | '_' | 'x' | 'X' | 'n'))
            }
            _ => false,
        }
    }

    /// Header phis for the variables a loop assigns. `declared` holds the patterns a
    /// `for-in`/`for-of` head declares: fresh in every iteration, they need no phi.
    fn loop_header(
        &mut self,
        parts: &[Option<Node<'_>>],
        declared: &[Node<'_>],
        node: Node<'_>,
    ) -> Vec<(SlotId, hunterkai_ir::ValueId)> {
        let roots: Vec<Node<'_>> = parts.iter().flatten().copied().collect();
        let names = self.assigned_names(&roots, declared);
        let span = hunterkai_parse::span(&node);
        let mut header: Vec<(SlotId, hunterkai_ir::ValueId)> = Vec::new();
        let mut slots: UniqueList<SlotId> = UniqueList::new();
        for name in names {
            let (slot, pre) = self.loop_entry(&name, span);
            if !slots.push(slot) {
                continue;
            }
            let phi = self.val_span(ValueKind::Phi { inputs: vec![pre] }, span);
            self.cur.env.set(slot, phi);
            header.push((slot, phi));
        }
        header
    }

    /// Complete a loop: add the back-edge values to the header phis, then merge the exits.
    /// `entry_exit`: the loop can exit at its header (a condition that can be false);
    /// `back_exit`: it can exit after an iteration.
    #[allow(clippy::too_many_arguments)]
    fn finish_loop(
        &mut self,
        base: usize,
        header: &[(SlotId, hunterkai_ir::ValueId)],
        back: Vec<Snapshot>,
        breaks: Vec<Snapshot>,
        entry_exit: bool,
        back_exit: bool,
        span: hunterkai_core::Span,
    ) {
        for &(slot, phi) in header {
            let Some(hunterkai_ir::Value {
                kind: ValueKind::Phi { inputs },
                ..
            }) = self.cur.func.values.get_mut(phi as usize)
            else {
                continue;
            };
            let mut merged = UniqueList::from_unique(std::mem::take(inputs));
            for s in &back {
                if let Some(Some(v)) = crate::env::snapshot_get(s, slot)
                    && v != phi
                {
                    merged.push(v);
                }
            }
            *inputs = merged.into_vec();
        }
        let mut exits: Vec<Snapshot> = Vec::new();
        if entry_exit {
            exits.push(Vec::new());
        }
        if back_exit {
            exits.extend(back);
        }
        exits.extend(breaks);
        // Values the header phi already merges stand for the phi only when the loop can exit
        // at its header (the phi is then a possible exit value anyway). A `do-while` or a loop
        // left only through `break` exits with the values themselves.
        let normalize: &[(SlotId, hunterkai_ir::ValueId)] = if entry_exit { header } else { &[] };
        self.merge_from(base, &exits, span, normalize);
        self.cur.reachable = !exits.is_empty();
    }

    /// The condition of a `for` statement, if written.
    fn for_condition<'t>(&self, node: Node<'t>) -> Option<Node<'t>> {
        field_children(node, "condition")
            .into_iter()
            .find(|c| c.is_named() && c.kind() != "empty_statement")
    }

    fn lower_while(&mut self, node: Node<'_>, labels: Vec<String>) {
        let span = hunterkai_parse::span(&node);
        let cond = node.child_by_field_name("condition");
        let body = node.child_by_field_name("body");
        let header = self.loop_header(&[cond, body], &[], node);
        let base = self.checkpoint();
        self.push_target(TargetKind::Loop, labels, base);
        let mut can_exit = true;
        if let Some(c) = cond {
            can_exit = !self.is_always_true(c);
            self.expr(c);
        }
        self.cur.reachable = true;
        if let Some(b) = body {
            self.stmt(b);
        }
        let end = self.cur.reachable.then(|| self.changes_since(base));
        let (breaks, continues) = self.pop_target();
        let mut back: Vec<Snapshot> = end.into_iter().collect();
        back.extend(continues);
        self.finish_loop(base, &header, back, breaks, can_exit, can_exit, span);
    }

    fn lower_do(&mut self, node: Node<'_>, labels: Vec<String>) {
        let span = hunterkai_parse::span(&node);
        let cond = node.child_by_field_name("condition");
        let body = node.child_by_field_name("body");
        let header = self.loop_header(&[body, cond], &[], node);
        let base = self.checkpoint();
        self.push_target(TargetKind::Loop, labels, base);
        self.cur.reachable = true;
        if let Some(b) = body {
            self.stmt(b);
        }
        let end = self.cur.reachable.then(|| self.changes_since(base));
        let (breaks, continues) = self.pop_target();
        let mut ends: Vec<Snapshot> = end.into_iter().collect();
        ends.extend(continues);
        let mut back = Vec::new();
        let mut can_exit = true;
        if !ends.is_empty() {
            self.merge_from(base, &ends, span, &[]);
            self.cur.reachable = true;
            if let Some(c) = cond {
                can_exit = !self.is_always_true(c);
                self.expr(c);
            }
            back.push(self.changes_since(base));
        }
        self.finish_loop(base, &header, back, breaks, false, can_exit, span);
    }

    fn lower_for(&mut self, node: Node<'_>, labels: Vec<String>) {
        let span = hunterkai_parse::span(&node);
        self.push_scope();
        if let Some(init) = node.child_by_field_name("initializer") {
            match init.kind() {
                "lexical_declaration" | "variable_declaration" => self.lower_declaration(init),
                "empty_statement" => {}
                _ if init.is_named() => {
                    self.expr(init);
                }
                _ => {}
            }
        }
        let cond = self.for_condition(node);
        let incr = node.child_by_field_name("increment");
        let body = node.child_by_field_name("body");
        let header = self.loop_header(&[cond, incr, body], &[], node);
        let base = self.checkpoint();
        self.push_target(TargetKind::Loop, labels, base);
        let can_exit = match cond {
            Some(c) => {
                let t = !self.is_always_true(c);
                self.expr(c);
                t
            }
            None => false,
        };
        self.cur.reachable = true;
        if let Some(b) = body {
            self.stmt(b);
        }
        let end = self.cur.reachable.then(|| self.changes_since(base));
        let (breaks, continues) = self.pop_target();
        let mut ends: Vec<Snapshot> = end.into_iter().collect();
        ends.extend(continues);
        let mut back = Vec::new();
        if !ends.is_empty() {
            self.merge_from(base, &ends, span, &[]);
            self.cur.reachable = true;
            if let Some(i) = incr {
                self.expr(i);
            }
            back.push(self.changes_since(base));
        }
        self.finish_loop(base, &header, back, breaks, can_exit, can_exit, span);
        self.pop_scope();
    }

    /// `for (x in o)`, `for (x of xs)`, `for await (x of xs)`: the loop variable is an `Iter`
    /// of the iterated value.
    fn lower_for_in(&mut self, node: Node<'_>, labels: Vec<String>) {
        let span = hunterkai_parse::span(&node);
        let left = node.child_by_field_name("left");
        let body = node.child_by_field_name("body");
        let kinds = field_children(node, "kind");
        let decl = kinds.iter().find_map(|k| match k.kind() {
            "var" => Some(DeclKind::Var),
            "let" => Some(DeclKind::Let),
            "const" | "using" => Some(DeclKind::Const),
            _ => None,
        });
        let iterable = match node.child_by_field_name("right") {
            Some(r) => self.expr(r),
            None => self.undefined(node),
        };
        let elem = match left {
            Some(l) => self.val(ValueKind::Iter { iterable }, l),
            None => self.val(ValueKind::Iter { iterable }, node),
        };
        let header = if decl.is_some() {
            self.loop_header(&[body], left.as_slice(), node)
        } else {
            self.loop_header(&[left, body], &[], node)
        };
        let base = self.checkpoint();
        self.push_target(TargetKind::Loop, labels, base);
        self.push_scope();
        if let Some(l) = left {
            let how = decl.map_or(Bind::Assign, DeclKind::bind);
            self.bind_pattern(l, elem, how);
        }
        self.cur.reachable = true;
        if let Some(b) = body {
            self.stmt(b);
        }
        let end = self.cur.reachable.then(|| self.changes_since(base));
        self.pop_scope();
        let (breaks, continues) = self.pop_target();
        let mut back: Vec<Snapshot> = end.into_iter().collect();
        back.extend(continues);
        self.finish_loop(base, &header, back, breaks, true, true, span);
    }
}
