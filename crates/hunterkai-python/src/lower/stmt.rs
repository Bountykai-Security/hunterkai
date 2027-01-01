//! Statements and control flow.

use hunterkai_ir::{Arg, CallKind, ImportKind, ValueId, ValueKind};
use hunterkai_parse::Node;

use super::{BindMode, Lowerer, MAX_NESTING};
use crate::builder::{CallSpec, SiteTarget};
use crate::env::{LoopId, Snapshot};
use crate::names::resolve_relative;
use crate::scope::{Ctx, children_by_field, field, named_children, target_through_type};

/// Expression statements that only hold a constant: docstrings, `...`, bare numbers.
fn is_constant_statement(node: Node<'_>) -> bool {
    match node.kind() {
        "integer" | "float" | "true" | "false" | "none" | "ellipsis" => true,
        "string" => !has_interpolation(node),
        "concatenated_string" => named_children(node)
            .into_iter()
            .all(|s| !has_interpolation(s)),
        _ => false,
    }
}

fn has_interpolation(string: Node<'_>) -> bool {
    named_children(string)
        .into_iter()
        .any(|c| c.kind() == "interpolation")
}

/// The parts of an `except` clause.
struct ExceptParts<'t> {
    /// The exception type expressions.
    types: Vec<Node<'t>>,
    /// Where the caught exception is reported, and the target it is bound to.
    target: Option<(Node<'t>, Node<'t>)>,
    body: Option<Node<'t>>,
}

fn except_parts(node: Node<'_>) -> ExceptParts<'_> {
    let mut parts = ExceptParts {
        types: Vec::new(),
        target: None,
        body: named_children(node)
            .into_iter()
            .find(|c| c.kind() == "block"),
    };
    let values = children_by_field(node, "value");
    match values.as_slice() {
        [v] if v.kind() == "as_pattern" => {
            parts.types.extend(named_children(*v).first().copied());
            parts.target = field(*v, "alias")
                .and_then(|a| named_children(a).first().copied())
                .map(|t| (*v, t));
        }
        // Python 2 `except E, e:` binds `e`.
        [ty, target] => {
            parts.types.push(*ty);
            parts.target = Some((*target, *target));
        }
        _ => parts.types = values,
    }
    parts
}

/// The one item of `with (a as b):` or `with (a as b,):`, whose parentheses the grammar takes
/// for a part of the item.
fn without_parentheses(value: Node<'_>) -> Node<'_> {
    if !matches!(value.kind(), "parenthesized_expression" | "tuple") {
        return value;
    }
    match named_children(value).as_slice() {
        [one] if one.kind() == "as_pattern" => *one,
        _ => value,
    }
}

/// A loop's exit state, kept while its `else` clause is lowered.
struct LoopExit {
    /// Undo-log position before the loop.
    mark: usize,
    /// The states at its `break`s.
    breaks: Vec<Snapshot>,
}

/// The clauses of a `try` statement.
struct TryParts<'t> {
    body: Option<Node<'t>>,
    handlers: Vec<Node<'t>>,
    /// The `else` clause's block.
    orelse: Option<Node<'t>>,
    /// The `finally` clause's block.
    finally: Option<Node<'t>>,
}

/// A `try` statement being lowered.
struct TryState<'t> {
    parts: TryParts<'t>,
    span: hunterkai_core::Span,
    /// Undo-log position before the statement.
    base: usize,
    /// Every write of the `try` body, for the handlers' entry state.
    observed: Vec<(crate::env::Sym, Option<crate::env::Slot>)>,
    /// The state at the end of the `try` body, when it completes normally.
    try_end: Option<Snapshot>,
    /// The states at the end of the handlers that complete normally.
    handler_states: Vec<Snapshot>,
}

/// The lowering of one kind of statement node.
type StmtFn<'s> = fn(&mut Lowerer<'s>, Node<'_>);

impl<'s> Lowerer<'s> {
    /// Lower statements in order. Statements after a `return`, `raise`, `break` or `continue`
    /// of the same block never run and are not lowered; those after a statement that may end the
    /// round of the loop belong to code that a condition may leave out.
    pub(crate) fn stmts(&mut self, nodes: &[Node<'_>]) {
        let mut begun = None;
        for &n in nodes {
            if !self.cur.reachable {
                break;
            }
            let jumps = self.cur.jumps;
            self.stmt(n);
            if self.cur.jumps > jumps && begun.is_none() {
                begun = Some(self.cur.begin_conditional());
            }
        }
        if let Some(begun) = begun {
            self.cur.end_conditional(begun);
        }
    }

    /// The body of a loop. A `continue` or `break` in it belongs to this loop.
    fn loop_body(&mut self, node: Node<'_>) {
        let jumps = self.cur.jumps;
        self.block(node);
        self.cur.jumps = jumps;
    }

    pub(crate) fn block(&mut self, node: Node<'_>) {
        if self.is_skipped(node) {
            return;
        }
        let children = named_children(node);
        self.stmts(&children);
    }

    /// A block that a condition may leave out.
    pub(crate) fn conditional_block(&mut self, node: Node<'_>) {
        let begun = self.cur.begin_conditional();
        self.block(node);
        self.cur.end_conditional(begun);
    }

    fn stmt(&mut self, node: Node<'_>) {
        if self.is_skipped(node) {
            // ERROR and MISSING ranges are already partial ranges.
            return;
        }
        if self.depth >= MAX_NESTING {
            self.partial(node);
            return;
        }
        let lower = Self::stmt_fn(node.kind());
        self.depth += 1;
        lower(self, node);
        self.depth -= 1;
    }

    /// The lowering of a statement kind (a function, for the same stack reason as
    /// expressions).
    fn stmt_fn(kind: &str) -> StmtFn<'s> {
        match kind {
            "expression_statement" => Self::expression_statement,
            "return_statement" => Self::return_statement,
            "pass_statement" | "global_statement" | "nonlocal_statement" => Self::no_effect,
            "break_statement" => Self::break_statement,
            "continue_statement" => Self::continue_statement,
            "if_statement" => Self::if_statement,
            "for_statement" => Self::for_statement,
            "while_statement" => Self::while_statement,
            "try_statement" => Self::try_statement,
            "with_statement" => Self::with_statement,
            "function_definition" => Self::undecorated_function,
            "class_definition" => Self::undecorated_class,
            "decorated_definition" => Self::decorated_definition,
            "import_statement" => Self::import_statement,
            "import_from_statement" => Self::import_from,
            "future_import_statement" => Self::future_import,
            "delete_statement" => Self::delete,
            "assert_statement" => Self::assert_statement,
            "raise_statement" => Self::raise_statement,
            "match_statement" => Self::match_statement,
            "print_statement" => Self::print_statement,
            "exec_statement" => Self::exec_statement,
            "type_alias_statement" => Self::type_alias,
            "block" => Self::block,
            _ => Self::unsupported,
        }
    }

    /// `pass`, and `global`/`nonlocal` (handled by the scope pre-pass).
    fn no_effect(&mut self, _node: Node<'_>) {}

    fn return_statement(&mut self, node: Node<'_>) {
        match named_children(node).first() {
            Some(&value) => {
                let v = self.expr(value);
                self.cur.func.returns.push(v);
            }
            None => self.cur.func.ends_without_value(),
        }
        self.cur.reachable = false;
    }

    fn break_statement(&mut self, _node: Node<'_>) {
        self.jump(true);
    }

    fn continue_statement(&mut self, _node: Node<'_>) {
        self.jump(false);
    }

    fn undecorated_function(&mut self, node: Node<'_>) {
        self.function_definition(node, Vec::new());
    }

    fn undecorated_class(&mut self, node: Node<'_>) {
        self.class_definition(node, Vec::new());
    }

    /// `assert test, message`: both are evaluated.
    fn assert_statement(&mut self, node: Node<'_>) {
        for c in named_children(node) {
            self.expr(c);
        }
    }

    /// `raise exc from cause`: the expressions are evaluated and the path ends.
    fn raise_statement(&mut self, node: Node<'_>) {
        for c in named_children(node) {
            self.expr(c);
        }
        self.cur.reachable = false;
    }

    fn expression_statement(&mut self, node: Node<'_>) {
        for c in named_children(node) {
            if self.is_skipped(c) {
                continue;
            }
            match c.kind() {
                "assignment" => self.assignment(c),
                "augmented_assignment" => self.augmented_assignment(c),
                "yield" => self.yield_expr(c),
                _ if is_constant_statement(c) => {}
                _ => {
                    self.expr(c);
                }
            }
        }
    }

    /// `break` (`true`) or `continue` (`false`): record the state for the innermost loop.
    fn jump(&mut self, is_break: bool) {
        if let Some(&l) = self.cur.loop_stack.last()
            && let Some(snap) = self.cur.loop_snapshot(l)
            && let Some(lp) = self.cur.loops.get_mut(l as usize)
        {
            if is_break {
                lp.breaks.push(snap);
            } else {
                lp.continues.push(snap);
            }
        }
        self.cur.jumps = self.cur.jumps.saturating_add(1);
        self.cur.reachable = false;
    }

    /// `if`/`elif`/`else`: each branch starts from the state after the conditions that led to
    /// it (a walrus in a condition is visible in later branches), and the branches merge.
    /// `if`/`elif`/`else`. A condition that tests a local name against constants narrows the
    /// name on the paths where the test holds (see [`super::narrowing`]).
    fn if_statement(&mut self, node: Node<'_>) {
        let span = hunterkai_parse::span(&node);
        let narrowing = self.condition_narrowing(field(node, "condition"), node);
        let base = self.cur.env.mark();
        let mut states = Vec::new();
        if let Some(n) = narrowing.filter(|n| !n.negated) {
            self.apply_narrowing(n);
        }
        if let Some(body) = field(node, "consequence") {
            self.conditional_block(body);
        }
        self.branch_end(base, base, &mut states);
        if let Some(n) = narrowing.filter(|n| n.negated) {
            self.apply_narrowing(n);
        }
        let mut has_else = false;
        for alt in children_by_field(node, "alternative") {
            if self.is_skipped(alt) {
                continue;
            }
            match alt.kind() {
                "elif_clause" => {
                    let narrowing = self.condition_narrowing(field(alt, "condition"), alt);
                    let after_cond = self.cur.env.mark();
                    if let Some(n) = narrowing.filter(|n| !n.negated) {
                        self.apply_narrowing(n);
                    }
                    if let Some(body) = field(alt, "consequence") {
                        self.conditional_block(body);
                    }
                    self.branch_end(base, after_cond, &mut states);
                    if let Some(n) = narrowing.filter(|n| n.negated) {
                        self.apply_narrowing(n);
                    }
                }
                "else_clause" => {
                    if let Some(body) = field(alt, "body") {
                        self.conditional_block(body);
                    }
                    has_else = true;
                    self.branch_end(base, base, &mut states);
                }
                _ => {}
            }
        }
        if !has_else {
            // Every condition was false.
            states.push(self.cur.env.snapshot(base));
        }
        self.cur.env.undo_to(base);
        self.cur.merge(&states, span);
    }

    /// Lower an `if` or `elif` condition and return the narrowing it gives a local name.
    fn condition_narrowing(
        &mut self,
        cond: Option<Node<'_>>,
        parent: Node<'_>,
    ) -> Option<super::narrowing::Narrowing> {
        let value = self.expr_or_unknown(cond, parent);
        self.branch_narrowing(cond?, value)
    }

    /// Close a branch: keep its state (relative to `base`) if it can fall through, then roll
    /// back to `resume`.
    fn branch_end(&mut self, base: usize, resume: usize, states: &mut Vec<Snapshot>) {
        if self.cur.reachable {
            states.push(self.cur.env.snapshot(base));
        }
        self.cur.env.undo_to(resume);
        self.cur.reachable = true;
    }

    /// `for target in iterable: body else: orelse`.
    fn for_statement(&mut self, node: Node<'_>) {
        let iterable = self.expr_or_unknown(field(node, "right"), node);
        let (l, header, item) = self.begin_for(node, iterable);
        if let Some(t) = field(node, "left") {
            self.assign(t, item, BindMode::Normal, None);
        }
        if let Some(b) = field(node, "body") {
            self.loop_body(b);
        }
        self.close_loop(l, header, node);
    }

    /// The loop variable's value (an element of the iterable) and the loop's header slots.
    fn begin_for(&mut self, node: Node<'_>, iterable: ValueId) -> (LoopId, usize, ValueId) {
        let left = field(node, "left");
        let item_span = hunterkai_parse::span(&left.unwrap_or(node));
        let item = self.cur.value(ValueKind::Iter { iterable }, item_span);
        let mut roots = Vec::new();
        if let Some(l) = left {
            roots.push((l, Ctx::Target));
        }
        if let Some(b) = field(node, "body") {
            roots.push((b, Ctx::Code));
        }
        let names = self.loop_names(&roots);
        let l = self.cur.begin_loop(names, hunterkai_parse::span(&node));
        (l, self.cur.env.mark(), item)
    }

    /// `while condition: body else: orelse`. The condition runs at the loop header.
    fn while_statement(&mut self, node: Node<'_>) {
        let l = self.begin_while(node);
        self.expr_or_unknown(field(node, "condition"), node);
        let header = self.cur.env.mark();
        if let Some(b) = field(node, "body") {
            self.loop_body(b);
        }
        self.close_loop(l, header, node);
    }

    fn begin_while(&mut self, node: Node<'_>) -> LoopId {
        let mut roots = Vec::new();
        if let Some(c) = field(node, "condition") {
            roots.push((c, Ctx::Code));
        }
        if let Some(b) = field(node, "body") {
            roots.push((b, Ctx::Code));
        }
        let names = self.loop_names(&roots);
        self.cur.begin_loop(names, hunterkai_parse::span(&node))
    }

    /// Seal a loop whose body was just lowered, lower its `else` clause on the normal exit, and
    /// merge the normal exit with the `break`s.
    fn close_loop(&mut self, l: LoopId, header: usize, node: Node<'_>) {
        let Some(exit) = self.seal_loop_body(l, header) else {
            return;
        };
        if let Some(e) = field(node, "alternative")
            && let Some(body) = field(e, "body")
        {
            self.block(body);
        }
        self.merge_loop_exits(exit, node);
    }

    /// Fix the loop's header values from its back edges and enter the normal exit state.
    fn seal_loop_body(&mut self, l: LoopId, header: usize) -> Option<LoopExit> {
        let mut back = Vec::new();
        if self.cur.reachable
            && let Some(s) = self.cur.loop_snapshot(l)
        {
            back.push(s);
        }
        let lp = self.cur.loops.get_mut(l as usize)?;
        let exit = LoopExit {
            mark: lp.mark,
            breaks: std::mem::take(&mut lp.breaks),
        };
        back.append(&mut lp.continues);
        self.cur.env.undo_to(header);
        self.cur.seal_loop(l, &back);
        self.cur.end_loop();
        self.cur.reachable = true;
        self.cur.exit_loop(l);
        Some(exit)
    }

    /// Merge the normal exit (after the `else` clause) with the `break`s.
    fn merge_loop_exits(&mut self, exit: LoopExit, node: Node<'_>) {
        let mut exits = Vec::with_capacity(exit.breaks.len() + 1);
        if self.cur.reachable {
            exits.push(self.cur.env.snapshot(exit.mark));
        }
        exits.extend(exit.breaks);
        self.cur.env.undo_to(exit.mark);
        self.cur.merge(&exits, hunterkai_parse::span(&node));
    }

    /// `try`/`except`/`else`/`finally`. Handlers start from a state where every name written in
    /// the `try` body may hold any value it had there; `else` continues the `try` body's end
    /// state; `finally` runs on the merged state of the paths that complete normally.
    fn try_statement(&mut self, node: Node<'_>) {
        // The statement's state lives on the heap: the clauses recurse into nested
        // statements, and this frame stays on the stack meanwhile.
        let mut st = Box::new(TryState {
            parts: self.try_parts(node),
            span: hunterkai_parse::span(&node),
            base: self.cur.env.mark(),
            observed: Vec::new(),
            try_end: None,
            handler_states: Vec::new(),
        });
        self.try_body(&mut st);
        self.try_handlers(&mut st);
        // Handlers and `else` are lowered in source order; the merged state lists the normal
        // path first.
        let mut states = self.try_else(&mut st);
        states.append(&mut st.handler_states);
        self.cur.merge(&states, st.span);
        self.try_finally(&st);
    }

    /// The clauses of a `try` statement (syntax errors left out).
    fn try_parts<'t>(&self, node: Node<'t>) -> TryParts<'t> {
        let mut parts = TryParts {
            body: field(node, "body"),
            handlers: Vec::new(),
            orelse: None,
            finally: None,
        };
        for c in named_children(node) {
            if self.is_skipped(c) {
                continue;
            }
            match c.kind() {
                "except_clause" => parts.handlers.push(c),
                "else_clause" => parts.orelse = field(c, "body"),
                "finally_clause" => {
                    parts.finally = named_children(c).into_iter().find(|b| b.kind() == "block");
                }
                _ => {}
            }
        }
        parts
    }

    /// The `try` body: records its writes for the handlers and its end state.
    fn try_body(&mut self, st: &mut TryState<'_>) {
        self.cur.try_writes.push(Vec::new());
        if let Some(body) = st.parts.body {
            self.block(body);
        }
        st.observed = self.cur.try_writes.pop().unwrap_or_default();
        st.try_end = self.cur.reachable.then(|| self.cur.env.snapshot(st.base));
        self.cur.env.undo_to(st.base);
    }

    /// Each handler starts from a state where every name written in the `try` body may hold
    /// any value it had there.
    fn try_handlers(&mut self, st: &mut TryState<'_>) {
        if st.parts.handlers.is_empty() {
            return;
        }
        self.cur.handler_entry(&st.observed, st.span);
        let entry = self.cur.env.mark();
        for i in 0..st.parts.handlers.len() {
            let Some(&h) = st.parts.handlers.get(i) else {
                break;
            };
            self.cur.reachable = true;
            self.except_clause(h);
            if self.cur.reachable {
                st.handler_states.push(self.cur.env.snapshot(st.base));
            }
            self.cur.env.undo_to(entry);
        }
        self.cur.env.undo_to(st.base);
    }

    /// The normal path: the end of the `try` body, continued by the `else` clause.
    fn try_else(&mut self, st: &mut TryState<'_>) -> Vec<Snapshot> {
        let Some(end) = st.try_end.take() else {
            return Vec::new();
        };
        let Some(orelse) = st.parts.orelse else {
            return vec![end];
        };
        self.cur.apply(&end);
        self.cur.reachable = true;
        self.block(orelse);
        let state = self.cur.reachable.then(|| self.cur.env.snapshot(st.base));
        self.cur.env.undo_to(st.base);
        state.into_iter().collect()
    }

    /// `finally` runs on the merged state of the paths that complete normally; when none does,
    /// it still runs on the way out, from the handlers' entry state.
    fn try_finally(&mut self, st: &TryState<'_>) {
        let Some(body) = st.parts.finally else {
            return;
        };
        let completes = self.cur.reachable;
        if !completes {
            self.cur.reachable = true;
            self.cur.handler_entry(&st.observed, st.span);
        }
        self.block(body);
        if !completes {
            self.cur.reachable = false;
        }
    }

    /// `except E as e:` (and `except* E as e:`). The type is evaluated; the caught exception
    /// object comes from wherever it was raised and is not modelled.
    fn except_clause(&mut self, node: Node<'_>) {
        let parts = except_parts(node);
        for ty in parts.types {
            self.expr(ty);
        }
        if let Some((at, target)) = parts.target {
            let caught = self.unknown(at, "caught exception", "except_clause");
            self.assign(target, caught, BindMode::Normal, None);
        }
        if let Some(body) = parts.body {
            self.conditional_block(body);
        }
    }

    /// `with a as x, b:` — `x` is what the context manager's `__enter__()` returns
    /// (`await a.__aenter__()` in `async with`), as Python binds it.
    fn with_statement(&mut self, node: Node<'_>) {
        let is_async = node.child(0).is_some_and(|c| c.kind() == "async");
        for c in named_children(node) {
            if c.kind() != "with_clause" || self.is_skipped(c) {
                continue;
            }
            for item in named_children(c) {
                if item.kind() != "with_item" || self.is_skipped(item) {
                    continue;
                }
                let Some(value) = field(item, "value").map(without_parentheses) else {
                    continue;
                };
                if value.kind() == "as_pattern" && !self.is_skipped(value) {
                    let manager = named_children(value).first().copied();
                    let m = self.expr_or_unknown(manager, value);
                    let entered = self.enter_context(m, manager.unwrap_or(value), is_async);
                    if let Some(alias) = field(value, "alias")
                        && let Some(&target) = named_children(alias).first()
                    {
                        self.assign(target, entered, BindMode::Normal, None);
                    }
                } else {
                    self.expr(value);
                }
            }
        }
        if let Some(body) = field(node, "body") {
            self.block(body);
        }
    }

    /// `manager.__enter__()`, or `await manager.__aenter__()`: the value a `with` target gets.
    fn enter_context(&mut self, manager: ValueId, at: Node<'_>, is_async: bool) -> ValueId {
        let span = hunterkai_parse::span(&at);
        let method = if is_async { "__aenter__" } else { "__enter__" };
        let callee = self.cur.value(
            ValueKind::Field {
                base: manager,
                name: method.into(),
            },
            span,
        );
        let text = crate::text::cap(
            &format!("{}.{method}", self.expr_text(at)),
            crate::text::TEXT_CAP,
        );
        let result = self.cur.call(CallSpec {
            callee,
            receiver: Some(manager),
            method: Some(method.to_string()),
            args: Vec::new(),
            kind: CallKind::Plain,
            text,
            span,
        });
        if is_async {
            self.cur.value(ValueKind::Await { value: result }, span)
        } else {
            result
        }
    }

    // ----- imports -----

    fn add_import(
        &mut self,
        local: &str,
        module: String,
        member: Option<String>,
        kind: ImportKind,
        node: Node<'_>,
    ) {
        let id = self.imports.len() as u32;
        let span = hunterkai_parse::span(&node);
        self.imports.push(hunterkai_ir::Import {
            local: local.into(),
            module: module.into(),
            member: member.map(Into::into),
            kind,
            func: self.cur.fid,
            span,
        });
        if kind == ImportKind::Star {
            if matches!(
                self.cur.func.kind,
                hunterkai_ir::FunctionKind::Module | hunterkai_ir::FunctionKind::ClassBody
            ) {
                let sym = self.intern("*");
                self.cur.sites.push(crate::builder::Site {
                    name: sym,
                    value: None,
                    target: SiteTarget::StarImport(id),
                    span,
                    annotation: None,
                });
            }
            return;
        }
        let v = self.cur.value(ValueKind::Import { import: id }, span);
        let sym = self.intern(local);
        self.bind_name(sym, v, span, SiteTarget::Import(id), None);
    }

    /// `import a.b.c` binds `a` to module `a`; `import a.b as c` binds `c` to module `a.b`.
    fn import_statement(&mut self, node: Node<'_>) {
        for name in children_by_field(node, "name") {
            if self.is_skipped(name) {
                continue;
            }
            match name.kind() {
                "dotted_name" => {
                    let Some(&first) = named_children(name).first() else {
                        continue;
                    };
                    let top = self.text(first);
                    self.add_import(&top, top.clone(), None, ImportKind::Module, name);
                }
                "aliased_import" => {
                    let module = field(name, "name").map(|n| self.dotted(n));
                    let alias = field(name, "alias").map(|a| self.text(a));
                    if let (Some(module), Some(alias)) = (module, alias) {
                        self.add_import(&alias, module, None, ImportKind::Module, name);
                    }
                }
                _ => {}
            }
        }
    }

    /// `from m import a as b`, relative forms resolved against this module.
    fn import_from(&mut self, node: Node<'_>) {
        let module = match field(node, "module_name") {
            Some(m) if m.kind() == "relative_import" => {
                let parts = named_children(m);
                let dots = parts
                    .iter()
                    .find(|p| p.kind() == "import_prefix")
                    .map(|p| self.text(*p).chars().filter(|&c| c == '.').count())
                    .unwrap_or(1);
                let rest = parts
                    .iter()
                    .find(|p| p.kind() == "dotted_name")
                    .map(|p| self.dotted(*p));
                resolve_relative(&self.module_name, self.is_package, dots, rest.as_deref())
            }
            Some(m) => self.dotted(m),
            None => return,
        };
        if named_children(node)
            .iter()
            .any(|c| c.kind() == "wildcard_import")
        {
            self.add_import("*", module.clone(), None, ImportKind::Star, node);
        }
        self.import_members(node, &module);
    }

    fn import_members(&mut self, node: Node<'_>, module: &str) {
        for name in children_by_field(node, "name") {
            if self.is_skipped(name) {
                continue;
            }
            match name.kind() {
                "dotted_name" => {
                    let member = self.dotted(name);
                    let local = named_children(name)
                        .last()
                        .map(|l| self.text(*l))
                        .unwrap_or_else(|| member.clone());
                    self.add_import(
                        &local,
                        module.to_owned(),
                        Some(member),
                        ImportKind::Member,
                        name,
                    );
                }
                "aliased_import" => {
                    let member = field(name, "name").map(|n| self.dotted(n));
                    let alias = field(name, "alias").map(|a| self.text(a));
                    if let (Some(member), Some(alias)) = (member, alias) {
                        self.add_import(
                            &alias,
                            module.to_owned(),
                            Some(member),
                            ImportKind::Member,
                            name,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    /// `from __future__ import x` is also an ordinary import of `__future__.x`.
    fn future_import(&mut self, node: Node<'_>) {
        self.import_members(node, "__future__");
    }

    // ----- Python 2 statements -----

    /// `print x, y` and `print >>f, x`: a call of the builtin `print`.
    fn print_statement(&mut self, node: Node<'_>) {
        let span = hunterkai_parse::span(&node);
        let callee = self.global("print", span);
        let mut args = Vec::new();
        for c in named_children(node) {
            if c.kind() == "chevron" {
                let file = named_children(c).first().copied();
                let value = self.expr_or_unknown(file, c);
                args.push(Arg {
                    value,
                    keyword: Some("file".into()),
                    spread: None,
                });
            } else {
                let value = self.expr(c);
                args.push(Arg {
                    value,
                    keyword: None,
                    spread: None,
                });
            }
        }
        self.cur.call(CallSpec {
            callee,
            receiver: None,
            method: None,
            args,
            kind: CallKind::Plain,
            text: "print".into(),
            span,
        });
    }

    /// `exec code in globals, locals`: a call of the builtin `exec`.
    fn exec_statement(&mut self, node: Node<'_>) {
        let span = hunterkai_parse::span(&node);
        let callee = self.global("exec", span);
        let mut args = Vec::new();
        for c in named_children(node) {
            let value = self.expr(c);
            args.push(Arg {
                value,
                keyword: None,
                spread: None,
            });
        }
        self.cur.call(CallSpec {
            callee,
            receiver: None,
            method: None,
            args,
            kind: CallKind::Plain,
            text: "exec".into(),
            span,
        });
    }

    /// `type X = ...` binds `X` to a lazily evaluated alias. Its value is not modelled, but the
    /// type it stands for is recorded as a [`hunterkai_ir::TypeAlias`].
    fn type_alias(&mut self, node: Node<'_>) {
        if let Some(target) = target_through_type(node) {
            let value = self.expr_or_unknown(field(node, "right"), node);
            self.assign_through_type(node, target, value);
            return;
        }
        let v = self.unknown(node, "type alias", node.kind());
        if let Some(left) = field(node, "left")
            && let Some(&id) = named_children(left).first()
            && id.kind() == "identifier"
        {
            let name = self.text(id);
            let sym = self.intern(&name);
            let span = hunterkai_parse::span(&id);
            if let Some(right) = field(node, "right") {
                self.record_type_alias(&name, v, right, span);
            }
            self.bind_name(sym, v, span, SiteTarget::Value, None);
        }
    }

    /// Record that `name`, bound to `value`, stands for the type written at `ty`.
    pub(crate) fn record_type_alias(
        &mut self,
        name: &str,
        value: hunterkai_ir::ValueId,
        ty: Node<'_>,
        span: hunterkai_core::Span,
    ) {
        let annotation = self.type_ann(ty);
        self.cur.func.type_aliases.push(hunterkai_ir::TypeAlias {
            name: name.into(),
            value,
            annotation,
            span,
        });
    }
}
