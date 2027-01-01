//! Assignment targets, augmented assignment, `del`, and `match` patterns.

use hunterkai_core::Span;
use hunterkai_ir::{
    Const, ContainerKind, Entry, EntryKey, FunctionKind, StoreTarget, TypeAnn, ValueId, ValueKind,
    VarAnnotation,
};
use hunterkai_parse::Node;
use rustc_hash::FxHashMap;

use super::expr::Key;
use super::{BindMode, Lowerer, MAX_NESTING};
use crate::builder::{Site, SiteTarget};
use crate::env::{Slot, Snapshot};
use crate::scope::{children_by_field, field, is_misread_match, named_children};

/// Sequence targets (`a, b = ...`, `[a, b] = ...`, `(a, b) = ...`).
fn is_sequence_target(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "pattern_list" | "tuple_pattern" | "list_pattern" | "tuple" | "list" | "expression_list"
    )
}

fn is_starred(node: Node<'_>) -> bool {
    matches!(node.kind(), "list_splat_pattern" | "list_splat")
}

/// True when a node has a direct ERROR child: its structure is unreliable.
fn has_direct_error(node: Node<'_>) -> bool {
    let mut c = node.walk();
    node.children(&mut c).any(|ch| ch.is_error())
}

/// A (chained) assignment, before anything is lowered.
struct AssignPlan<'t> {
    /// The targets, leftmost first (`a = b = v` assigns `a` first).
    targets: Vec<Node<'t>>,
    /// The value expression (`None` for a bare annotation `x: T`).
    rhs: Option<Node<'t>>,
    ann: Option<TypeAnn>,
}

/// The target of an augmented assignment, without parentheses.
fn augmented_target(node: Node<'_>) -> Option<Node<'_>> {
    let mut left = field(node, "left");
    while let Some(l) = left
        && l.kind() == "parenthesized_expression"
    {
        left = named_children(l).first().copied();
    }
    left
}

/// The operator token of an augmented assignment (`+=`).
fn operator_of<'t>(node: Node<'t>) -> &'t str {
    field(node, "operator").map(|o| o.kind()).unwrap_or("")
}

/// One step from a `match` subject to the value a pattern binds.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Step {
    Unpack(u32),
    /// Some element of a sequence: one after a star, whose position counts from the end.
    Element,
    Field(String),
    /// The remaining elements of a sequence (`*rest`).
    Rest,
}

/// Pattern values are created on demand and shared between the alternatives of a case.
struct PatternCtx {
    subject: ValueId,
    cache: FxHashMap<Vec<Step>, ValueId>,
}

/// The binding of one kind of pattern.
type PatternFn<'s> = fn(&mut Lowerer<'s>, Node<'_>, &[Step], &mut PatternCtx);

impl<'s> Lowerer<'s> {
    /// `a = b = value`, `x: T = value`, `x: T`.
    pub(crate) fn assignment(&mut self, node: Node<'_>) {
        if has_direct_error(node) || is_misread_match(node) {
            // The parser glued broken code into this statement, or took another one for it;
            // lower none of it.
            self.partial(node);
            return;
        }
        // Python does not run the annotations of a function's own variables.
        if matches!(
            self.cur.func.kind,
            FunctionKind::Module | FunctionKind::ClassBody
        ) && let Some(annotation) = field(node, "type")
        {
            self.note_annotation(annotation);
        }
        let plan = self.assignment_plan(node);
        let Some(rhs) = plan.rhs else {
            // An annotation without a value binds nothing (class bodies declare a field).
            if let ([target], Some(ann)) = (plan.targets.as_slice(), &plan.ann) {
                self.declare_annotation(*target, ann);
            }
            return;
        };
        if rhs.kind() == "augmented_assignment" {
            // `a = b += 1` is invalid Python; lower the inner statement only.
            self.augmented_assignment(rhs);
            return;
        }
        if let [target] = plan.targets.as_slice()
            && self.assign_pairwise(*target, rhs)
        {
            return;
        }
        let value = self.expr(rhs);
        // `SessionDep = Annotated[Session, Depends(get_session)]`: a type written as a value,
        // which annotations then use by name.
        if let [target] = plan.targets.as_slice()
            && target.kind() == "identifier"
            && rhs.kind() == "subscript"
            && self.is_annotated_type(rhs)
        {
            let name = self.text(*target);
            self.record_type_alias(&name, value, rhs, hunterkai_parse::span(target));
        }
        for target in plan.targets {
            self.assign(target, value, BindMode::Normal, plan.ann.as_ref());
        }
    }

    /// The targets of a (chained) assignment, its value expression and its annotation.
    fn assignment_plan<'t>(&mut self, node: Node<'t>) -> AssignPlan<'t> {
        let mut targets = Vec::new();
        let mut annotation = None;
        let mut cur = node;
        let rhs = loop {
            if let Some(left) = field(cur, "left") {
                targets.push(left);
            }
            if let Some(t) = field(cur, "type") {
                annotation = Some(t);
            }
            match field(cur, "right") {
                Some(r)
                    if r.kind() == "assignment" && !self.is_skipped(r) && !has_direct_error(r) =>
                {
                    cur = r;
                }
                other => break other,
            }
        };
        AssignPlan {
            targets,
            rhs,
            ann: annotation.map(|t| self.type_ann(t)),
        }
    }

    /// `a, b = x, y` with displays of the same length: each target takes its value directly.
    fn assign_pairwise(&mut self, target: Node<'_>, rhs: Node<'_>) -> bool {
        if !is_sequence_target(target)
            || !matches!(rhs.kind(), "expression_list" | "tuple" | "list")
            || self.is_skipped(target)
            || self.is_skipped(rhs)
        {
            return false;
        }
        let targets = named_children(target);
        let values = named_children(rhs);
        if targets.len() != values.len()
            || targets.iter().any(|t| is_starred(*t))
            || values
                .iter()
                .any(|v| is_starred(*v) || super::expr::is_paren_splat(*v))
        {
            return false;
        }
        // The right side is evaluated completely before any target is bound.
        let values = self.lower_each(values);
        for (t, v) in targets.into_iter().zip(values) {
            self.assign(t, v, BindMode::Normal, None);
        }
        true
    }

    /// `x: T` without a value: in a class body, a field declaration; elsewhere, the type of the
    /// values the name is given later.
    fn declare_annotation(&mut self, target: Node<'_>, ann: &TypeAnn) {
        if target.kind() != "identifier" {
            return;
        }
        let name = self.text(target);
        let sym = self.intern(&name);
        if self.cur.func.kind != hunterkai_ir::FunctionKind::ClassBody {
            self.cur.annotated.insert(sym, ann.clone());
            return;
        }
        self.cur.sites.push(Site {
            name: sym,
            value: None,
            target: SiteTarget::AnnotationOnly,
            span: hunterkai_parse::span(&target),
            annotation: Some(ann.clone()),
        });
    }

    /// Bind an assignment target to a value.
    pub(crate) fn assign(
        &mut self,
        target: Node<'_>,
        value: ValueId,
        mode: BindMode,
        ann: Option<&TypeAnn>,
    ) {
        if self.is_skipped(target) {
            return;
        }
        if self.depth >= MAX_NESTING {
            self.partial(target);
            return;
        }
        self.depth += 1;
        self.assign_inner(target, value, mode, ann);
        self.depth -= 1;
    }

    fn assign_inner(
        &mut self,
        target: Node<'_>,
        value: ValueId,
        mode: BindMode,
        ann: Option<&TypeAnn>,
    ) {
        match target.kind() {
            "identifier" => self.assign_name(target, value, mode, ann),
            "attribute" => self.store_attribute(target, value, false),
            "subscript" => self.store_subscript(target, value, false),
            // A parenthesised target, a `with ... as` target, or a starred target outside a
            // sequence (invalid Python, bound like its operand).
            "parenthesized_expression"
            | "as_pattern_target"
            | "list_splat_pattern"
            | "list_splat" => {
                if let Some(&inner) = named_children(target).first() {
                    self.assign(inner, value, mode, ann);
                }
            }
            _ if is_sequence_target(target) => self.unpack(target, value, mode),
            _ => self.unsupported(target),
        }
    }

    fn assign_name(
        &mut self,
        target: Node<'_>,
        value: ValueId,
        mode: BindMode,
        ann: Option<&TypeAnn>,
    ) {
        let name = self.text(target);
        let sym = self.intern(&name);
        match mode {
            BindMode::Normal => {
                let span = hunterkai_parse::span(&target);
                if let Some(a) = ann {
                    self.cur.annotated.insert(sym, a.clone());
                }
                // The annotation in force types this value and every later value of the name.
                if let Some(a) = self.cur.annotated.get(&sym).cloned() {
                    self.cur.func.var_annotations.push(VarAnnotation {
                        name: name.as_str().into(),
                        value,
                        annotation: a,
                        span,
                    });
                }
                self.bind_name(sym, value, span, SiteTarget::Value, ann);
            }
            BindMode::Comprehension => {
                self.cur.comp_vars.push(sym);
                // Comprehension variables never reach `except` handlers or sites.
                self.cur.env.set(sym, Some(Slot::Val(value)));
            }
        }
    }

    /// `base.name = value` (`augmented`: `base.name op= value`).
    fn store_attribute(&mut self, target: Node<'_>, value: ValueId, augmented: bool) {
        let base = self.expr_or_unknown(field(target, "object"), target);
        let name = field(target, "attribute")
            .map(|n| self.text(n))
            .unwrap_or_default();
        self.cur.store(
            StoreTarget::Field {
                base,
                name: name.into(),
            },
            value,
            augmented,
            hunterkai_parse::span(&target),
        );
    }

    /// `type(x).name = value` or `type(x)[key] = value`, where the grammar's `target` leaves the
    /// `type` of statement `stmt` out (see [`crate::scope::target_through_type`]).
    pub(crate) fn assign_through_type(&mut self, stmt: Node<'_>, target: Node<'_>, value: ValueId) {
        let is_attribute = target.kind() == "attribute";
        let object = field(target, if is_attribute { "object" } else { "value" });
        let Some(object) = object else {
            return;
        };
        let base = self.postfix_of_type(stmt, object);
        let key = if is_attribute {
            let name = field(target, "attribute").map(|n| self.text(n));
            Key::Name(name.unwrap_or_default())
        } else {
            self.subscript_key(target)
        };
        let end = hunterkai_parse::span(&target);
        let span = Span {
            end_byte: end.end_byte,
            end_line: end.end_line,
            end_col: end.end_col,
            ..hunterkai_parse::span(&stmt)
        };
        self.keyed_store(base, key, value, false, span);
    }

    /// `base[key] = value` (`augmented`: `base[key] op= value`).
    fn store_subscript(&mut self, target: Node<'_>, value: ValueId, augmented: bool) {
        let base = self.expr_or_unknown(field(target, "value"), target);
        let key = self.subscript_key(target);
        self.keyed_store(base, key, value, augmented, hunterkai_parse::span(&target));
    }

    fn keyed_store(
        &mut self,
        base: ValueId,
        key: Key,
        value: ValueId,
        augmented: bool,
        span: Span,
    ) {
        let store = match key {
            Key::Name(name) => StoreTarget::Field {
                base,
                name: name.into(),
            },
            Key::Value(key) => StoreTarget::Index { base, key },
        };
        self.cur.store(store, value, augmented, span);
    }

    /// `a, *rest, b = value`: an element before a star is `Unpack(value, i)`, and a starred
    /// target is a list of the remaining elements (see [`Self::starred_rest`]). An element after
    /// a star sits at a position counted from the end: it is exact when the value is a display
    /// of known length, and otherwise an `Iter` of the value (some element of it).
    fn unpack(&mut self, target: Node<'_>, value: ValueId, mode: BindMode) {
        let elements = named_children(target);
        let count = elements.len();
        let known_len = self.display_len(value);
        let mut after_star = false;
        for (i, el) in elements.into_iter().enumerate() {
            if is_starred(el) {
                after_star = true;
            }
            if self.is_skipped(el) {
                continue;
            }
            let span = hunterkai_parse::span(&el);
            if is_starred(el) {
                let rest = self.starred_rest(value, i, count - i - 1, span);
                if let Some(&inner) = named_children(el).first() {
                    self.assign(inner, rest, mode, None);
                }
                continue;
            }
            let from_end = count - i;
            let index = if after_star {
                known_len.and_then(|len| len.checked_sub(from_end))
            } else {
                Some(i)
            };
            let kind = match index.and_then(|i| u32::try_from(i).ok()) {
                Some(index) => ValueKind::Unpack { base: value, index },
                None => ValueKind::Iter { iterable: value },
            };
            let part = self.cur.value(kind, span);
            self.assign(el, part, mode, None);
        }
    }

    /// The list a starred target gets: the elements of `value` left after `before` targets
    /// before the star and `after` targets after it, with their positions kept.
    ///
    /// * From a display of known elements, the list of those elements (`first, *mid, last = a,
    ///   b, c, d` gives `mid` the list `[b, c]`).
    /// * With no target beside the star, a list spreading the whole value (`*xs, = v`).
    /// * Otherwise the slice it is, lowered like `value[before:-after]` (a subscript whose key
    ///   is a tuple of the bounds): a part of the value whose positions are not those of the
    ///   value, so `rest[0]` of `head, *rest = items` is never read as `items[0]`.
    fn starred_rest(&mut self, value: ValueId, before: usize, after: usize, span: Span) -> ValueId {
        let known = match self.cur.kind_of(value) {
            Some(ValueKind::Container {
                container: ContainerKind::Tuple | ContainerKind::List,
                entries,
            }) if entries.iter().all(|e| e.key.is_none()) && before + after <= entries.len() => {
                Some(entries[before..entries.len() - after].to_vec())
            }
            _ => None,
        };
        if let Some(entries) = known {
            return self.cur.value(
                ValueKind::Container {
                    container: ContainerKind::List,
                    entries,
                },
                span,
            );
        }
        if before == 0 && after == 0 {
            return self.cur.value(
                ValueKind::Container {
                    container: ContainerKind::List,
                    entries: vec![Entry {
                        key: Some(EntryKey::Spread),
                        value,
                    }],
                },
                span,
            );
        }
        let start = self.starred_bound(Some(before.to_string()), span);
        let stop = self.starred_bound((after > 0).then(|| format!("-{after}")), span);
        let step = self.starred_bound(None, span);
        let key = self.cur.value(
            ValueKind::Container {
                container: ContainerKind::Tuple,
                entries: [start, stop, step]
                    .into_iter()
                    .map(|value| Entry { key: None, value })
                    .collect(),
            },
            span,
        );
        self.cur.value(ValueKind::Index { base: value, key }, span)
    }

    /// One bound of the slice a starred target is: a number, or `None` for an omitted bound.
    fn starred_bound(&mut self, number: Option<String>, span: Span) -> ValueId {
        let value = match number {
            Some(n) => Const::Num(n.into()),
            None => Const::Null,
        };
        self.cur.value(ValueKind::Const { value }, span)
    }

    /// The number of elements of a tuple or list display without spreads.
    fn display_len(&self, v: ValueId) -> Option<usize> {
        match self.cur.kind_of(v)? {
            ValueKind::Container {
                container: ContainerKind::Tuple | ContainerKind::List,
                entries,
            } if entries.iter().all(|e| e.key.is_none()) => Some(entries.len()),
            _ => None,
        }
    }

    /// `target op= value`.
    pub(crate) fn augmented_assignment(&mut self, node: Node<'_>) {
        if has_direct_error(node) {
            self.partial(node);
            return;
        }
        let left = augmented_target(node).filter(|l| !self.is_skipped(*l));
        match left.map(|l| (l, l.kind())) {
            Some((l, "identifier")) => self.augmented_name(l, node),
            Some((l, "attribute")) => self.augmented_attribute(l, node),
            Some((l, "subscript")) => self.augmented_subscript(l, node),
            Some((l, _)) => {
                self.unsupported(l);
                self.expr_or_unknown(field(node, "right"), node);
            }
            None => {
                self.expr_or_unknown(field(node, "right"), node);
            }
        }
    }

    /// `x op= v`: the old value is read before the right side is evaluated, and the name is
    /// bound to a new value.
    fn augmented_name(&mut self, left: Node<'_>, node: Node<'_>) {
        let span = hunterkai_parse::span(&left);
        let name = self.text(left);
        let old = self.read_name(&name, span);
        let new = self.augmented_value(operator_of(node), old, field(node, "right"), node);
        let sym = self.intern(&name);
        self.bind_name(sym, new, span, SiteTarget::Value, None);
    }

    /// `obj.a op= v`: an augmented store of the right side.
    fn augmented_attribute(&mut self, left: Node<'_>, node: Node<'_>) {
        let base = self.expr_or_unknown(field(left, "object"), left);
        let v = self.expr_or_unknown(field(node, "right"), node);
        let name = field(left, "attribute")
            .map(|n| self.text(n))
            .unwrap_or_default();
        self.cur.store(
            StoreTarget::Field {
                base,
                name: name.into(),
            },
            v,
            true,
            hunterkai_parse::span(&left),
        );
    }

    /// `d[k] op= v`: an augmented store of the right side.
    fn augmented_subscript(&mut self, left: Node<'_>, node: Node<'_>) {
        let base = self.expr_or_unknown(field(left, "value"), left);
        let key = self.subscript_key(left);
        let v = self.expr_or_unknown(field(node, "right"), node);
        self.keyed_store(base, key, v, true, hunterkai_parse::span(&left));
    }

    /// `del a, b.c, d[k]`: names become unbound; attribute and subscript targets are evaluated.
    pub(crate) fn delete(&mut self, node: Node<'_>) {
        let mut stack: Vec<Node<'_>> = named_children(node).into_iter().rev().collect();
        while let Some(t) = stack.pop() {
            if self.is_skipped(t) {
                continue;
            }
            match t.kind() {
                "identifier" => {
                    let name = self.text(t);
                    let sym = self.intern(&name);
                    if !self.cur.scope.globals.contains(&sym)
                        && !self.cur.scope.nonlocals.contains(&sym)
                    {
                        self.cur.write(sym, None);
                    }
                }
                "attribute" => {
                    let object = self.expr_or_unknown(field(t, "object"), t);
                    self.cur.func.deleted_from.push(object);
                }
                "subscript" => {
                    let object = self.expr_or_unknown(field(t, "value"), t);
                    if let Key::Value(key) = self.subscript_key(t) {
                        self.cur.func.also_used.push(key);
                    }
                    self.cur.func.deleted_from.push(object);
                }
                "expression_list"
                | "tuple"
                | "list"
                | "parenthesized_expression"
                | "pattern_list"
                | "tuple_pattern"
                | "list_pattern" => {
                    stack.extend(named_children(t).into_iter().rev());
                }
                _ => {
                    self.expr(t);
                }
            }
        }
    }

    // ----- match -----

    /// `match subject: case ...` — each case binds its captures from the subject (`Unpack` for
    /// sequence positions, `Field` for mapping keys and keyword attributes) and runs as a
    /// branch; the state after the statement merges every case and the no-match path, which a
    /// case that matches everything (`case _:`) rules out.
    pub(crate) fn match_statement(&mut self, node: Node<'_>) {
        let subject = self.match_subject(node);
        let clauses = case_clauses(node);
        let m = self.cur.env.mark();
        let mut states = Vec::with_capacity(clauses.len() + 1);
        let exhaustive = clauses.iter().any(|&clause| matches_everything(clause));
        for clause in clauses {
            if let Some(state) = self.match_case(clause, subject, m) {
                states.push(state);
            }
        }
        // No case matched.
        if !exhaustive {
            states.push(Snapshot::default());
        }
        self.cur.merge(&states, hunterkai_parse::span(&node));
    }

    /// The subject (a tuple when several are written: `match a, b:`).
    fn match_subject(&mut self, node: Node<'_>) -> ValueId {
        let subjects = children_by_field(node, "subject");
        if let [one] = subjects.as_slice() {
            return self.expr(*one);
        }
        if subjects.is_empty() {
            return self.unknown(node, "missing subject", node.kind());
        }
        let values = self.lower_each(subjects);
        let entries = values
            .into_iter()
            .map(|value| Entry { key: None, value })
            .collect();
        self.cur.value(
            ValueKind::Container {
                container: ContainerKind::Tuple,
                entries,
            },
            hunterkai_parse::span(&node),
        )
    }

    /// One `case`: bind the pattern's captures, evaluate the guard, run the body. Returns the
    /// state at its end when it can fall through; the environment is rolled back to `m`.
    fn match_case(&mut self, clause: Node<'_>, subject: ValueId, m: usize) -> Option<Snapshot> {
        if self.is_skipped(clause) {
            return None;
        }
        self.cur.reachable = true;
        self.case_patterns(clause, subject);
        if let Some(guard) = field(clause, "guard")
            && let Some(&cond) = named_children(guard).first()
        {
            self.expr(cond);
        }
        if let Some(body) = field(clause, "consequence") {
            self.conditional_block(body);
        }
        let state = self.cur.reachable.then(|| self.cur.env.snapshot(m));
        self.cur.env.undo_to(m);
        state
    }

    fn case_patterns(&mut self, clause: Node<'_>, subject: ValueId) {
        let mut ctx = PatternCtx {
            subject,
            cache: FxHashMap::default(),
        };
        let patterns: Vec<Node<'_>> = named_children(clause)
            .into_iter()
            .filter(|c| c.kind() == "case_pattern")
            .collect();
        if let [one] = patterns.as_slice() {
            self.bind_pattern(*one, &[], &mut ctx);
            return;
        }
        // `case a, b:` is a sequence pattern.
        self.sequence_pattern(patterns, &[], &mut ctx);
    }

    /// `a, *rest, b` in a pattern: an element before the star is at its written position, the
    /// starred one is the list of the remaining elements, and an element after it is some
    /// element of the sequence, since its position counts from the end.
    fn sequence_pattern(&mut self, elements: Vec<Node<'_>>, path: &[Step], ctx: &mut PatternCtx) {
        let mut after_star = false;
        for (i, el) in elements.into_iter().enumerate() {
            let inner = unwrap_case_pattern(el);
            let starred = inner.kind() == "splat_pattern";
            let step = match u32::try_from(i) {
                _ if starred => Step::Rest,
                Ok(index) if !after_star => Step::Unpack(index),
                _ => Step::Element,
            };
            after_star |= starred;
            self.bind_pattern(
                if starred { inner } else { el },
                &with_step(path, step),
                ctx,
            );
        }
    }

    fn pattern_value(&mut self, path: &[Step], span: Span, ctx: &mut PatternCtx) -> ValueId {
        let mut v = ctx.subject;
        for k in 1..=path.len() {
            let prefix = &path[..k];
            if let Some(&cached) = ctx.cache.get(prefix) {
                v = cached;
                continue;
            }
            let kind = match &prefix[k - 1] {
                Step::Unpack(i) => ValueKind::Unpack { base: v, index: *i },
                Step::Element => ValueKind::Iter { iterable: v },
                Step::Field(name) => ValueKind::Field {
                    base: v,
                    name: name.as_str().into(),
                },
                Step::Rest => ValueKind::Container {
                    container: ContainerKind::List,
                    entries: vec![Entry {
                        key: Some(EntryKey::Spread),
                        value: v,
                    }],
                },
            };
            v = self.cur.value(kind, span);
            ctx.cache.insert(prefix.to_vec(), v);
        }
        v
    }

    fn capture_pattern(&mut self, id: Node<'_>, path: &[Step], ctx: &mut PatternCtx) {
        let span = hunterkai_parse::span(&id);
        let v = self.pattern_value(path, span, ctx);
        let name = self.text(id);
        let sym = self.intern(&name);
        self.bind_name(sym, v, span, SiteTarget::Value, None);
    }

    /// Bind the names of a pattern. `path` leads from the subject to what the pattern matches.
    fn bind_pattern(&mut self, node: Node<'_>, path: &[Step], ctx: &mut PatternCtx) {
        if self.is_skipped(node) {
            return;
        }
        if self.depth >= MAX_NESTING {
            self.partial(node);
            return;
        }
        let bind = Self::pattern_fn(node.kind());
        self.depth += 1;
        bind(self, node, path, ctx);
        self.depth -= 1;
    }

    /// The binding of a pattern kind (a function, for the same stack reason as expressions).
    fn pattern_fn(kind: &str) -> PatternFn<'s> {
        match kind {
            "case_pattern" => Self::inner_patterns,
            "dotted_name" => Self::name_pattern,
            "as_pattern" => Self::as_pattern,
            "splat_pattern" => Self::splat_pattern,
            "union_pattern" => Self::union_pattern,
            "list_pattern" | "tuple_pattern" => Self::list_pattern,
            "dict_pattern" => Self::mapping_pattern,
            "class_pattern" => Self::class_pattern,
            "keyword_pattern" => Self::keyword_pattern,
            // Literal and value patterns bind nothing.
            "string"
            | "concatenated_string"
            | "integer"
            | "float"
            | "true"
            | "false"
            | "none"
            | "complex_pattern" => Self::constant_pattern,
            _ => Self::unsupported_pattern,
        }
    }

    fn inner_patterns(&mut self, node: Node<'_>, path: &[Step], ctx: &mut PatternCtx) {
        for c in named_children(node) {
            self.bind_pattern(c, path, ctx);
        }
    }

    /// `name` binds what it matches; `a.b` is a value.
    fn name_pattern(&mut self, node: Node<'_>, path: &[Step], ctx: &mut PatternCtx) {
        if let [id] = named_children(node).as_slice() {
            self.capture_pattern(*id, path, ctx);
        }
    }

    /// `pattern as name`.
    fn as_pattern(&mut self, node: Node<'_>, path: &[Step], ctx: &mut PatternCtx) {
        for c in named_children(node) {
            if c.kind() == "identifier" {
                self.capture_pattern(c, path, ctx);
            } else {
                self.bind_pattern(c, path, ctx);
            }
        }
    }

    /// `*rest` or `**rest`.
    fn splat_pattern(&mut self, node: Node<'_>, path: &[Step], ctx: &mut PatternCtx) {
        if let Some(&id) = named_children(node).first() {
            self.capture_pattern(id, path, ctx);
        }
    }

    /// `a | b`: one of the alternatives binds its names.
    fn union_pattern(&mut self, node: Node<'_>, path: &[Step], ctx: &mut PatternCtx) {
        let m = self.cur.env.mark();
        let mut states = Vec::new();
        for alt in named_children(node) {
            self.bind_pattern(alt, path, ctx);
            states.push(self.cur.env.snapshot(m));
            self.cur.env.undo_to(m);
        }
        if states.iter().any(|s| !s.is_empty()) {
            self.cur.merge(&states, hunterkai_parse::span(&node));
        }
    }

    /// `[a, *rest]` or `(a, b)`.
    fn list_pattern(&mut self, node: Node<'_>, path: &[Step], ctx: &mut PatternCtx) {
        self.sequence_pattern(named_children(node), path, ctx);
    }

    /// `{key: pattern, **rest}`.
    fn mapping_pattern(&mut self, node: Node<'_>, path: &[Step], ctx: &mut PatternCtx) {
        let keys = children_by_field(node, "key");
        let values = children_by_field(node, "value");
        for (k, v) in keys.into_iter().zip(values) {
            let name = self.literal_key(k).unwrap_or_else(|| self.text(k));
            self.bind_pattern(v, &with_step(path, Step::Field(name)), ctx);
        }
        for c in named_children(node) {
            if c.kind() == "splat_pattern" {
                // `**rest` holds the remaining keys: approximated by the mapping.
                self.bind_pattern(c, path, ctx);
            }
        }
    }

    /// `Class(pattern, name=pattern)`.
    fn class_pattern(&mut self, node: Node<'_>, path: &[Step], ctx: &mut PatternCtx) {
        let mut positional = 0u32;
        let children = named_children(node);
        let class = children.first().map(|&c| self.text(c));
        let whole = class.is_some_and(|c| matches_whole_subject(&c));
        for c in children {
            if c.kind() != "case_pattern" {
                continue;
            }
            let inner = unwrap_case_pattern(c);
            if inner.kind() == "keyword_pattern" {
                self.keyword_pattern(inner, path, ctx);
            } else if whole {
                self.bind_pattern(c, path, ctx);
            } else {
                // Positional sub-patterns match the class's `__match_args__`,
                // approximated by position.
                self.bind_pattern(c, &with_step(path, Step::Unpack(positional)), ctx);
                positional += 1;
            }
        }
    }

    /// `name=pattern` of a class pattern.
    fn keyword_pattern(&mut self, node: Node<'_>, path: &[Step], ctx: &mut PatternCtx) {
        let parts = named_children(node);
        if let (Some(&attr), Some(&pat)) = (parts.first(), parts.get(1)) {
            let name = self.text(attr);
            self.bind_pattern(pat, &with_step(path, Step::Field(name)), ctx);
        }
    }

    fn constant_pattern(&mut self, _node: Node<'_>, _path: &[Step], _ctx: &mut PatternCtx) {}

    fn unsupported_pattern(&mut self, node: Node<'_>, _path: &[Step], _ctx: &mut PatternCtx) {
        self.unsupported(node);
    }
}

/// `path` with one more step.
fn with_step(path: &[Step], step: Step) -> Vec<Step> {
    let mut longer = path.to_vec();
    longer.push(step);
    longer
}

/// The `case` clauses of a `match` statement.
fn case_clauses(node: Node<'_>) -> Vec<Node<'_>> {
    field(node, "body")
        .map(|b| {
            named_children(b)
                .into_iter()
                .filter(|c| c.kind() == "case_clause")
                .collect()
        })
        .unwrap_or_default()
}

/// Whether a `case` matches every subject: `case _:` or a name to bind it to, without a guard.
fn matches_everything(clause: Node<'_>) -> bool {
    let parts = named_children(clause);
    let mut patterns = parts.iter().filter(|c| c.kind() == "case_pattern");
    let (Some(pattern), None, None) = (patterns.next(), patterns.next(), field(clause, "guard"))
    else {
        return false;
    };
    match named_children(*pattern).as_slice() {
        [] => pattern.child(0).is_some_and(|c| c.kind() == "_"),
        [name] => name.kind() == "dotted_name" && named_children(*name).len() == 1,
        _ => false,
    }
}

/// Whether the positional sub-pattern of builtin class `name` matches the subject itself, not
/// one of its attributes (`case str(text):`): the classes Python's language reference lists.
fn matches_whole_subject(name: &str) -> bool {
    matches!(
        name,
        "bool"
            | "bytearray"
            | "bytes"
            | "dict"
            | "float"
            | "frozenset"
            | "int"
            | "list"
            | "set"
            | "str"
            | "tuple"
    )
}

/// The pattern inside a `case_pattern` wrapper.
fn unwrap_case_pattern(node: Node<'_>) -> Node<'_> {
    if node.kind() == "case_pattern"
        && let [inner] = named_children(node).as_slice()
    {
        return *inner;
    }
    node
}
