//! Expressions.

use hunterkai_core::Span;
use hunterkai_ir::{
    Arg, CallKind, Const, ContainerKind, Entry, EntryKey, FunctionKind, LoweringBound, OpKind,
    ParamKind, SpreadKind, ValueId, ValueKind,
};
use hunterkai_parse::Node;

use super::checks::Filter;
use super::string_building::StringMethod;
use super::{BindMode, Lowerer, MAX_NESTING};
use crate::builder::{CallSpec, SiteTarget};
use crate::env::Snapshot;
use crate::scope::{children_by_field, field, named_children};

/// The builtin whose name starts an alias statement, too.
const TYPE: &str = "type";

/// A subscript key: a constant (`d["k"]`, `xs[0]`) or a value.
pub(crate) enum Key {
    Name(String),
    Value(ValueId),
}

/// One argument of a call, before it is lowered.
struct ArgPlan<'t> {
    /// The argument node.
    node: Node<'t>,
    /// The expression giving its value (`None` when the syntax is incomplete).
    value: Option<Node<'t>>,
    keyword: Option<String>,
    spread: Option<SpreadKind>,
}

impl<'t> ArgPlan<'t> {
    fn plain(node: Node<'t>) -> Self {
        ArgPlan {
            node,
            value: Some(node),
            keyword: None,
            spread: None,
        }
    }
}

/// The comprehension state of the enclosing body, restored when a comprehension ends.
struct CompOuter {
    /// Undo-log position before the comprehension.
    mark: usize,
    /// Number of active comprehension variables before it.
    vars: usize,
    class_comp: bool,
}

/// The lowering of one kind of expression node.
type ExprFn<'s> = fn(&mut Lowerer<'s>, Node<'_>) -> ValueId;

impl<'s> Lowerer<'s> {
    /// Lower an expression and return its value.
    pub(crate) fn expr(&mut self, node: Node<'_>) -> ValueId {
        if self.is_skipped(node) || self.depth >= MAX_NESTING {
            return self.unlowered(node);
        }
        let lower = Self::expr_fn(node.kind());
        self.depth += 1;
        let v = lower(self, node);
        self.depth -= 1;
        v
    }

    /// The lowering of an expression kind. Nested expressions recurse through [`Self::expr`],
    /// so the dispatch returns a function instead of calling it: no frame on the recursive path
    /// holds the temporaries of every kind (see "Stack use" in the `lower` module docs).
    fn expr_fn(kind: &str) -> ExprFn<'s> {
        match kind {
            "identifier" => Self::name_value,
            "integer" | "float" => Self::number,
            "true" => Self::true_value,
            "false" => Self::false_value,
            "none" => Self::none_value,
            "ellipsis" => Self::ellipsis_value,
            "string" | "concatenated_string" => Self::string_value,
            "attribute" | "call" | "subscript" => Self::postfix,
            "binary_operator" => Self::binary,
            "unary_operator" => Self::unary,
            "not_operator" => Self::not,
            "boolean_operator" => Self::boolean,
            "comparison_operator" => Self::comparison,
            "conditional_expression" => Self::conditional,
            "named_expression" => Self::walrus,
            "lambda" => Self::lambda,
            "await" => Self::await_value,
            "list" | "list_pattern" => Self::list_display,
            "tuple" | "expression_list" | "pattern_list" | "tuple_pattern" => Self::tuple_display,
            "set" => Self::set_display,
            "dictionary" => Self::dict,
            "list_comprehension" | "generator_expression" => Self::list_comprehension,
            "set_comprehension" => Self::set_comprehension,
            "dictionary_comprehension" => Self::dict_comprehension,
            "parenthesized_expression" => Self::parenthesized,
            "yield" => Self::yield_value,
            "list_splat"
            | "list_splat_pattern"
            | "dictionary_splat"
            | "dictionary_splat_pattern" => Self::spread,
            "as_pattern" | "as_pattern_target" | "case_pattern" | "type" => Self::first_child,
            "slice" => Self::slice,
            _ => Self::unsupported_expr,
        }
    }

    /// Lower expressions in order.
    pub(crate) fn lower_each(&mut self, nodes: Vec<Node<'_>>) -> Vec<ValueId> {
        let mut values = Vec::with_capacity(nodes.len());
        for n in nodes {
            let v = self.expr(n);
            values.push(v);
        }
        values
    }

    /// Lower an optional child; a missing child is an unknown value at `parent`.
    pub(crate) fn expr_or_unknown(&mut self, child: Option<Node<'_>>, parent: Node<'_>) -> ValueId {
        match child {
            Some(c) => self.expr(c),
            None => self.unknown(parent, "missing operand", parent.kind()),
        }
    }

    pub(super) fn konst(&mut self, value: Const, node: Node<'_>) -> ValueId {
        self.cur
            .value(ValueKind::Const { value }, hunterkai_parse::span(&node))
    }

    fn true_value(&mut self, node: Node<'_>) -> ValueId {
        self.konst(Const::Bool(true), node)
    }

    fn false_value(&mut self, node: Node<'_>) -> ValueId {
        self.konst(Const::Bool(false), node)
    }

    fn none_value(&mut self, node: Node<'_>) -> ValueId {
        self.konst(Const::Null, node)
    }

    /// `...` is the builtin constant `Ellipsis`.
    fn ellipsis_value(&mut self, node: Node<'_>) -> ValueId {
        self.global("Ellipsis", hunterkai_parse::span(&node))
    }

    fn list_display(&mut self, node: Node<'_>) -> ValueId {
        self.container(node, ContainerKind::List)
    }

    fn tuple_display(&mut self, node: Node<'_>) -> ValueId {
        self.container(node, ContainerKind::Tuple)
    }

    fn set_display(&mut self, node: Node<'_>) -> ValueId {
        self.container(node, ContainerKind::Set)
    }

    /// List comprehensions and generator expressions (a generator is modelled as the list of
    /// the values it produces).
    fn list_comprehension(&mut self, node: Node<'_>) -> ValueId {
        self.comprehension(node, ContainerKind::List)
    }

    fn set_comprehension(&mut self, node: Node<'_>) -> ValueId {
        self.comprehension(node, ContainerKind::Set)
    }

    fn dict_comprehension(&mut self, node: Node<'_>) -> ValueId {
        self.comprehension(node, ContainerKind::Dict)
    }

    fn name_value(&mut self, node: Node<'_>) -> ValueId {
        let name = self.text(node);
        self.read_name(&name, hunterkai_parse::span(&node))
    }

    fn number(&mut self, node: Node<'_>) -> ValueId {
        let text = self.text(node);
        self.konst(Const::Num(text.into()), node)
    }

    fn unsupported_expr(&mut self, node: Node<'_>) -> ValueId {
        self.unknown(node, "unsupported expression", node.kind())
    }

    fn op(&mut self, op: OpKind, operands: Vec<ValueId>, node: Node<'_>) -> ValueId {
        self.cur
            .value(ValueKind::Op { op, operands }, hunterkai_parse::span(&node))
    }

    fn not(&mut self, node: Node<'_>) -> ValueId {
        let a = self.expr_or_unknown(field(node, "argument"), node);
        let made = self.op(OpKind::Unary, vec![a], node);
        self.cur.func.answers.push(made);
        made
    }

    fn comparison(&mut self, node: Node<'_>) -> ValueId {
        let mut operands = Vec::new();
        for c in named_children(node) {
            operands.push(self.expr(c));
        }
        let made = self.op(OpKind::Compare, operands, node);
        if gives_a_truth_value(node) {
            self.cur.func.answers.push(made);
        }
        made
    }

    fn await_value(&mut self, node: Node<'_>) -> ValueId {
        let inner = named_children(node).first().copied();
        let value = self.expr_or_unknown(inner, node);
        self.cur
            .value(ValueKind::Await { value }, hunterkai_parse::span(&node))
    }

    fn parenthesized(&mut self, node: Node<'_>) -> ValueId {
        match named_children(node).first().copied() {
            Some(inner) if inner.kind() == "yield" => self.yield_value(inner),
            Some(inner) => self.expr(inner),
            None => self.unknown(node, "empty parentheses", node.kind()),
        }
    }

    fn spread(&mut self, node: Node<'_>) -> ValueId {
        let inner = named_children(node).first().copied();
        let value = self.expr_or_unknown(inner, node);
        self.cur
            .value(ValueKind::Spread { value }, hunterkai_parse::span(&node))
    }

    fn first_child(&mut self, node: Node<'_>) -> ValueId {
        let inner = named_children(node).first().copied();
        self.expr_or_unknown(inner, node)
    }

    fn unary(&mut self, node: Node<'_>) -> ValueId {
        let op = field(node, "operator").map(|o| o.kind()).unwrap_or("");
        let arg = field(node, "argument");
        if op == "-"
            && let Some(a) = arg
            && matches!(a.kind(), "integer" | "float")
            && !self.is_skipped(a)
        {
            // A negative literal is a constant (`xs[-1]`, `-1`).
            let text = format!("-{}", self.text(a));
            return self.konst(Const::Num(text.into()), node);
        }
        let a = self.expr_or_unknown(arg, node);
        self.cur.value(
            ValueKind::Op {
                op: OpKind::Unary,
                operands: vec![a],
            },
            hunterkai_parse::span(&node),
        )
    }

    /// `a or b and c`: the result is one of the operands. Operands after the first are
    /// evaluated conditionally, so a walrus in them merges with the state before it.
    fn boolean(&mut self, node: Node<'_>) -> ValueId {
        let mut operands = Vec::new();
        let mut stack = vec![node];
        while let Some(n) = stack.pop() {
            if n.kind() == "boolean_operator" && !self.is_skipped(n) {
                if let Some(r) = field(n, "right") {
                    stack.push(r);
                }
                if let Some(l) = field(n, "left") {
                    stack.push(l);
                }
            } else {
                operands.push(n);
            }
        }
        let mut inputs = Vec::with_capacity(operands.len());
        for (i, op) in operands.into_iter().enumerate() {
            let v = if i == 0 {
                self.expr(op)
            } else {
                self.conditional_operand(op, node)
            };
            inputs.push(v);
        }
        self.cur
            .value(ValueKind::Select { inputs }, hunterkai_parse::span(&node))
    }

    /// An operand that may or may not be evaluated: names it binds merge with the state before
    /// it.
    fn conditional_operand(&mut self, op: Node<'_>, node: Node<'_>) -> ValueId {
        let m = self.cur.env.mark();
        let v = self.expr(op);
        if self.cur.env.written_since(m) {
            let snap = self.cur.env.snapshot(m);
            self.cur.env.undo_to(m);
            self.cur
                .merge(&[Snapshot::default(), snap], hunterkai_parse::span(&node));
        }
        v
    }

    /// `a if c else b`: the condition runs first and is not an input of the result. A
    /// membership test of the taken operand against constants narrows it to those constants
    /// (see [`super::narrowing`]).
    fn conditional(&mut self, node: Node<'_>) -> ValueId {
        let parts = named_children(node);
        let span = hunterkai_parse::span(&node);
        let (Some(&a), Some(&c), Some(&b)) = (parts.first(), parts.get(1), parts.get(2)) else {
            return self.unknown(node, "malformed conditional", node.kind());
        };
        let vc = self.expr(c);
        let m = self.cur.env.mark();
        let va = self.expr(a);
        let s1 = self.cur.env.snapshot(m);
        self.cur.env.undo_to(m);
        let vb = self.expr(b);
        let s2 = self.cur.env.snapshot(m);
        self.cur.env.undo_to(m);
        if !s1.is_empty() || !s2.is_empty() {
            self.cur.merge(&[s1, s2], span);
        }
        let inputs = self.conditional_inputs((c, vc), (a, va), (b, vb));
        self.cur.value(ValueKind::Select { inputs }, span)
    }

    /// `name := value` binds in the enclosing function (also from inside a comprehension).
    fn walrus(&mut self, node: Node<'_>) -> ValueId {
        let v = self.expr_or_unknown(field(node, "value"), node);
        if let Some(name) = field(node, "name")
            && !self.is_skipped(name)
        {
            let text = self.text(name);
            let sym = self.intern(&text);
            self.bind_name(
                sym,
                v,
                hunterkai_parse::span(&name),
                SiteTarget::Value,
                None,
            );
        }
        v
    }

    fn container(&mut self, node: Node<'_>, kind: ContainerKind) -> ValueId {
        let mut entries = Vec::new();
        for c in named_children(node) {
            let entry = self.element_entry(c);
            entries.push(entry);
        }
        self.container_value(kind, entries, node)
    }

    /// One element of a list, tuple or set display.
    fn element_entry(&mut self, c: Node<'_>) -> Entry {
        match c.kind() {
            "list_splat" | "list_splat_pattern" | "dictionary_splat" => self.spread_entry(c),
            "parenthesized_expression" if is_paren_splat(c) => {
                let inner = named_children(c)
                    .first()
                    .and_then(|s| named_children(*s).first().copied());
                Entry {
                    key: Some(EntryKey::Spread),
                    value: self.expr_or_unknown(inner, c),
                }
            }
            _ => Entry {
                key: None,
                value: self.expr(c),
            },
        }
    }

    /// `*xs` or `**kw` inside a display.
    fn spread_entry(&mut self, c: Node<'_>) -> Entry {
        let inner = named_children(c).first().copied();
        Entry {
            key: Some(EntryKey::Spread),
            value: self.expr_or_unknown(inner, c),
        }
    }

    fn container_value(
        &mut self,
        kind: ContainerKind,
        entries: Vec<Entry>,
        node: Node<'_>,
    ) -> ValueId {
        self.cur.value(
            ValueKind::Container {
                container: kind,
                entries,
            },
            hunterkai_parse::span(&node),
        )
    }

    fn dict(&mut self, node: Node<'_>) -> ValueId {
        let mut entries = Vec::new();
        for c in named_children(node) {
            let entry = self.dict_entry(c);
            entries.push(entry);
        }
        self.container_value(ContainerKind::Dict, entries, node)
    }

    fn dict_entry(&mut self, c: Node<'_>) -> Entry {
        match c.kind() {
            "pair" => self.pair_entry(c),
            "dictionary_splat" => self.spread_entry(c),
            // A syntax error inside the display.
            _ => Entry {
                key: None,
                value: self.expr(c),
            },
        }
    }

    fn entry_key(&mut self, k: Node<'_>) -> EntryKey {
        match self.key(k) {
            Key::Name(name) => EntryKey::Name { name: name.into() },
            Key::Value(value) => EntryKey::Computed { value },
        }
    }

    /// A constant key written as a literal, without lowering it to a value.
    pub(crate) fn literal_key(&self, node: Node<'_>) -> Option<String> {
        // Parentheses are unwrapped in a loop: their nesting is bounded only by the parser.
        let mut node = node;
        while node.kind() == "parenthesized_expression" && !self.is_skipped(node) {
            node = named_children(node).first().copied()?;
        }
        if self.is_skipped(node) {
            return None;
        }
        match node.kind() {
            "string" | "concatenated_string" => self.literal_str(node),
            "integer" | "float" => Some(self.text(node)),
            "unary_operator" => {
                let op = field(node, "operator")?;
                let arg = field(node, "argument")?;
                (op.kind() == "-" && matches!(arg.kind(), "integer" | "float"))
                    .then(|| format!("-{}", self.text(arg)))
            }
            _ => None,
        }
    }

    /// A subscript or dict key: constant strings and numbers are names, anything else a value.
    pub(crate) fn key(&mut self, node: Node<'_>) -> Key {
        if let Some(name) = self.literal_key(node) {
            return Key::Name(name);
        }
        let v = self.expr(node);
        let name = match self.cur.kind_of(v) {
            Some(ValueKind::Const {
                value: Const::Str(s) | Const::Num(s),
            }) => s.clone(),
            _ => return Key::Value(v),
        };
        if self.may_copy(name.len(), node, LoweringBound::StringParts) {
            Key::Name(name.to_string())
        } else {
            Key::Value(v)
        }
    }

    /// The key of a subscript (`x[k]`, `x[a:b]`, `x[i, j]`).
    pub(crate) fn subscript_key(&mut self, sub: Node<'_>) -> Key {
        let keys = children_by_field(sub, "subscript");
        match keys.as_slice() {
            [one] => self.subscript_part_key(*one),
            [] => Key::Value(self.unknown(sub, "missing subscript", sub.kind())),
            _ => {
                // `x[i, j]`: the key is the tuple of the parts.
                let mut entries = Vec::with_capacity(keys.len());
                for k in keys {
                    let value = self.subscript_part(k);
                    entries.push(Entry { key: None, value });
                }
                Key::Value(self.container_value(ContainerKind::Tuple, entries, sub))
            }
        }
    }

    fn subscript_part_key(&mut self, part: Node<'_>) -> Key {
        if part.kind() == "slice" {
            Key::Value(self.slice(part))
        } else {
            self.key(part)
        }
    }

    fn subscript_part(&mut self, part: Node<'_>) -> ValueId {
        if part.kind() == "slice" {
            self.slice(part)
        } else {
            self.expr(part)
        }
    }

    /// A slice `a:b:c` is the triple `(start, stop, step)`, with `None` for missing bounds.
    fn slice(&mut self, node: Node<'_>) -> ValueId {
        let bounds = slice_bounds(node);
        let mut entries = Vec::with_capacity(bounds.len());
        for bound in bounds {
            let value = self.slice_bound(bound, node);
            entries.push(Entry { key: None, value });
        }
        self.container_value(ContainerKind::Tuple, entries, node)
    }

    fn slice_bound(&mut self, bound: Option<Node<'_>>, slice: Node<'_>) -> ValueId {
        match bound {
            Some(e) => self.expr(e),
            None => self.konst(Const::Null, slice),
        }
    }

    /// Attribute, call and subscript chains, walked iteratively from the innermost base.
    ///
    /// Arguments and keys recurse into [`Self::expr`], so each step is its own small function
    /// and this loop keeps only the chain and the current value on the stack.
    fn postfix(&mut self, node: Node<'_>) -> ValueId {
        let (ops, base) = self.postfix_chain(node);
        let (v, i) = self.postfix_head(&ops, base);
        self.apply_postfix(v, &ops, i)
    }

    /// The chain `object` of a target that starts with a call of `type`, which the grammar
    /// takes for the keyword of statement `stmt` (see [`crate::scope::target_through_type`]):
    /// the innermost expression of the chain holds the arguments of the call.
    pub(crate) fn postfix_of_type(&mut self, stmt: Node<'_>, object: Node<'_>) -> ValueId {
        let (ops, args) = self.postfix_chain(object);
        let at = hunterkai_parse::span(&stmt);
        let last = hunterkai_parse::span(&args);
        let name = Span {
            end_byte: at.start_byte + TYPE.len() as u32,
            end_line: at.start_line,
            end_col: at.start_col + TYPE.len() as u32,
            ..at
        };
        let callee = self.read_name(TYPE, name);
        let args = self.args(Some(args));
        let v = self.cur.call(CallSpec {
            callee,
            receiver: None,
            method: None,
            args,
            kind: CallKind::Plain,
            text: TYPE.to_string(),
            span: Span {
                end_byte: last.end_byte,
                end_line: last.end_line,
                end_col: last.end_col,
                ..at
            },
        });
        self.apply_postfix(v, &ops, ops.len())
    }

    /// Apply the innermost `i` operations of a postfix chain to `v`.
    fn apply_postfix(&mut self, mut v: ValueId, ops: &[Node<'_>], mut i: usize) -> ValueId {
        while i > 0 {
            i -= 1;
            let Some(&op) = ops.get(i) else {
                break;
            };
            v = match op.kind() {
                "attribute" => match method_call_of(ops, i, op) {
                    Some(call) => {
                        i -= 1;
                        self.method_call(v, op, call)
                    }
                    None => self.field_access(v, op),
                },
                "call" => self.plain_call(v, op),
                _ => self.subscript_access(v, op),
            };
        }
        v
    }

    /// The operations of a postfix chain, outermost first, and the expression they apply to.
    fn postfix_chain<'t>(&self, node: Node<'t>) -> (Vec<Node<'t>>, Node<'t>) {
        let mut ops = Vec::new();
        let mut base = node;
        while !self.is_skipped(base) {
            let inner = match base.kind() {
                "attribute" => field(base, "object"),
                "call" => field(base, "function"),
                "subscript" => field(base, "value"),
                _ => break,
            };
            let Some(inner) = inner else {
                break;
            };
            ops.push(base);
            base = inner;
        }
        (ops, base)
    }

    /// The value the chain starts from, and how many operations remain to be applied:
    /// `"...".format(...)` and `"sep".join(...)` on a literal build a string directly, and
    /// `super()` is the `Super` value.
    fn postfix_head(&mut self, ops: &[Node<'_>], base: Node<'_>) -> (ValueId, usize) {
        let n = ops.len();
        if n >= 2
            && let (Some(&attr), Some(&call)) = (ops.get(n - 1), ops.get(n - 2))
            && let Some(plan) = self.literal_method_plan(base, attr, call)
        {
            return (self.lower_string_method(plan, call), n - 2);
        }
        if n >= 1
            && let Some(&call) = ops.get(n - 1)
            && let Some(sup) = self.super_call(base, call)
        {
            return (sup, n - 1);
        }
        (self.expr(base), n)
    }

    /// `"...".format(...)` or `"sep".join(...)` where the receiver is a string literal.
    fn literal_method_plan<'t>(
        &self,
        base: Node<'_>,
        attr: Node<'_>,
        call: Node<'t>,
    ) -> Option<StringMethod<'t>> {
        if attr.kind() != "attribute" || call.kind() != "call" {
            return None;
        }
        let lit = self.literal_str_or_bytes(base)?;
        let name = field(attr, "attribute").map(|n| self.text(n))?;
        self.string_method_plan(&lit, None, &name, call)
    }

    /// `super(...)` when `super` is the builtin: the `Super` value (its arguments are
    /// evaluated).
    fn super_call(&mut self, base: Node<'_>, call: Node<'_>) -> Option<ValueId> {
        if call.kind() != "call"
            || base.kind() != "identifier"
            || self.text(base) != "super"
            || !self.is_builtin("super")
        {
            return None;
        }
        let args = self.args(field(call, "arguments"));
        let func = &mut self.cur.func;
        let receiver = func.params.first();
        let receiver = receiver.filter(|p| p.kind == ParamKind::Receiver);
        // `super(Class, object)`; without arguments the object is the receiver.
        let is_receiver = |a: &Arg| receiver.is_some_and(|p| p.value == a.value);
        func.field_stores.super_of_another |=
            !args.is_empty() && !args.get(1).is_some_and(is_receiver);
        Some(
            self.cur
                .value(ValueKind::Super, hunterkai_parse::span(&call)),
        )
    }

    /// `base.name`.
    fn field_access(&mut self, base: ValueId, attr: Node<'_>) -> ValueId {
        let name = field(attr, "attribute")
            .map(|n| self.text(n))
            .unwrap_or_default();
        self.cur.value(
            ValueKind::Field {
                base,
                name: name.into(),
            },
            hunterkai_parse::span(&attr),
        )
    }

    /// `base[key]`: a `Field` for a constant key, an `Index` otherwise.
    fn subscript_access(&mut self, base: ValueId, sub: Node<'_>) -> ValueId {
        let key = self.subscript_key(sub);
        self.keyed_value(base, key, sub)
    }

    fn keyed_value(&mut self, base: ValueId, key: Key, sub: Node<'_>) -> ValueId {
        let kind = match key {
            Key::Name(name) => ValueKind::Field {
                base,
                name: name.into(),
            },
            Key::Value(key) => ValueKind::Index { base, key },
        };
        self.cur.value(kind, hunterkai_parse::span(&sub))
    }

    /// `f(...)` where `f` is not an attribute.
    fn plain_call(&mut self, callee: ValueId, call: Node<'_>) -> ValueId {
        let args = self.args(field(call, "arguments"));
        let callee_node = field(call, "function").unwrap_or(call);
        self.finish_call(callee, None, callee_node, call, args)
    }

    /// `recv.name(...)`: the callee is the `Field` value, the receiver is kept.
    fn method_call(&mut self, recv: ValueId, attr: Node<'_>, call: Node<'_>) -> ValueId {
        if let Some(plan) = self.const_method_plan(recv, attr, call) {
            return self.lower_string_method(plan, call);
        }
        let callee = self.field_access(recv, attr);
        let args = self.args(field(call, "arguments"));
        self.finish_call(callee, Some(recv), attr, call, args)
    }

    /// `s.format(...)` or `s.join(...)` where `s` holds a constant string.
    fn const_method_plan<'t>(
        &self,
        recv: ValueId,
        attr: Node<'_>,
        call: Node<'t>,
    ) -> Option<StringMethod<'t>> {
        let s = self.const_str(recv)?;
        let name = field(attr, "attribute").map(|n| self.text(n))?;
        self.string_method_plan(&s, Some(recv), &name, call)
    }

    /// Record a plain call (a method call when `receiver` is set) whose arguments are lowered.
    fn finish_call(
        &mut self,
        callee: ValueId,
        receiver: Option<ValueId>,
        callee_node: Node<'_>,
        call: Node<'_>,
        args: Vec<Arg>,
    ) -> ValueId {
        let method = receiver.map(|_| {
            field(callee_node, "attribute")
                .map(|n| self.text(n))
                .unwrap_or_default()
        });
        let text = self.expr_text(callee_node);
        self.cur.call(CallSpec {
            callee,
            receiver,
            method,
            args,
            kind: CallKind::Plain,
            text,
            span: hunterkai_parse::span(&call),
        })
    }

    /// The arguments of a call, in order.
    pub(crate) fn args(&mut self, node: Option<Node<'_>>) -> Vec<Arg> {
        let plan = self.arg_plan(node);
        let mut args = Vec::with_capacity(plan.len());
        for p in plan {
            let value = self.expr_or_unknown(p.value, p.node);
            args.push(Arg {
                value,
                keyword: p.keyword.map(Into::into),
                spread: p.spread,
            });
        }
        args
    }

    /// What each argument of a call is, before any of them is lowered.
    fn arg_plan<'t>(&self, node: Option<Node<'t>>) -> Vec<ArgPlan<'t>> {
        let Some(node) = node else {
            return Vec::new();
        };
        if node.kind() == "generator_expression" {
            // `f(x for x in xs)`: the generator is the only argument.
            return vec![ArgPlan::plain(node)];
        }
        named_children(node)
            .into_iter()
            .map(|a| match a.kind() {
                "keyword_argument" => ArgPlan {
                    node: a,
                    value: field(a, "value"),
                    keyword: field(a, "name").map(|n| self.text(n)),
                    spread: None,
                },
                "list_splat" | "dictionary_splat" => ArgPlan {
                    node: a,
                    value: named_children(a).first().copied(),
                    keyword: None,
                    spread: Some(if a.kind() == "list_splat" {
                        SpreadKind::Positional
                    } else {
                        SpreadKind::Keyword
                    }),
                },
                "parenthesized_expression" if is_paren_splat(a) => ArgPlan {
                    node: a,
                    value: named_children(a)
                        .first()
                        .and_then(|s| named_children(*s).first().copied()),
                    keyword: None,
                    spread: Some(SpreadKind::Positional),
                },
                _ => ArgPlan::plain(a),
            })
            .collect()
    }

    /// Comprehensions and generator expressions run inline: each `for` clause binds its
    /// target to an `Iter` of the iterable, and the result is a container holding the element.
    /// Comprehension variables do not leak; walrus targets do (merged with the state before,
    /// for the case of zero iterations). An element that is a loop variable is tied to the
    /// `if` clauses' conditions (see [`super::checks`]).
    ///
    /// A comprehension is its own scope: in a class body, only its first iterable is
    /// evaluated in the class scope, and the rest does not see the class's names.
    fn comprehension(&mut self, node: Node<'_>, kind: ContainerKind) -> ValueId {
        let outer = CompOuter {
            mark: self.cur.env.mark(),
            vars: self.cur.comp_vars.len(),
            class_comp: self.cur.class_comp,
        };
        let mut first = true;
        let mut filters: Vec<Filter<'_>> = Vec::new();
        for clause in named_children(node) {
            if let Some(filter) = self.comprehension_clause(clause, &mut first) {
                filters.push(filter);
            }
        }
        let begun = (!filters.is_empty()).then(|| self.cur.begin_conditional());
        let mut entry = self.comprehension_entry(node, kind);
        self.check_entry(node, kind, &mut entry, &filters, outer.vars);
        if let Some(begun) = begun {
            self.cur.end_conditional(begun);
        }
        self.end_comprehension(node, kind, entry, outer)
    }

    /// Lower one clause; an `if` clause gives its condition and the condition's value.
    fn comprehension_clause<'t>(
        &mut self,
        clause: Node<'t>,
        first: &mut bool,
    ) -> Option<Filter<'t>> {
        if self.is_skipped(clause) {
            return None;
        }
        match clause.kind() {
            "for_in_clause" => {
                let iterable = self.comprehension_iterable(clause);
                if std::mem::take(first) && self.cur.func.kind == FunctionKind::ClassBody {
                    self.cur.class_comp = true;
                }
                let left = field(clause, "left");
                let span = hunterkai_parse::span(&left.unwrap_or(clause));
                let item = self.cur.value(ValueKind::Iter { iterable }, span);
                if let Some(left) = left {
                    self.assign(left, item, BindMode::Comprehension, None);
                }
                None
            }
            "if_clause" => {
                let cond = named_children(clause).first().copied()?;
                Some((cond, self.expr(cond)))
            }
            _ => None,
        }
    }

    /// The iterable of a `for` clause (a tuple when several are written).
    fn comprehension_iterable(&mut self, clause: Node<'_>) -> ValueId {
        let rights = children_by_field(clause, "right");
        if let [one] = rights.as_slice() {
            return self.expr(*one);
        }
        if rights.is_empty() {
            return self.unknown(clause, "missing iterable", clause.kind());
        }
        let mut entries = Vec::with_capacity(rights.len());
        for r in rights {
            let value = self.expr(r);
            entries.push(Entry { key: None, value });
        }
        self.cur.value(
            ValueKind::Container {
                container: ContainerKind::Tuple,
                entries,
            },
            hunterkai_parse::span(&clause),
        )
    }

    /// The element a comprehension produces (a key and a value for dict comprehensions).
    fn comprehension_entry(&mut self, node: Node<'_>, kind: ContainerKind) -> Entry {
        let body = field(node, "body");
        if kind == ContainerKind::Dict
            && let Some(pair) = body.filter(|b| b.kind() == "pair")
        {
            return self.pair_entry(pair);
        }
        Entry {
            key: None,
            value: self.expr_or_unknown(body, node),
        }
    }

    /// `key: value` in a dict display or comprehension.
    fn pair_entry(&mut self, pair: Node<'_>) -> Entry {
        let key = match field(pair, "key") {
            Some(k) => self.entry_key(k),
            None => EntryKey::Computed {
                value: self.unknown(pair, "missing key", pair.kind()),
            },
        };
        let value = self.expr_or_unknown(field(pair, "value"), pair);
        Entry {
            key: Some(key),
            value,
        }
    }

    /// Drop the comprehension's variables, keep its walrus targets, and build the result.
    fn end_comprehension(
        &mut self,
        node: Node<'_>,
        kind: ContainerKind,
        entry: Entry,
        outer: CompOuter,
    ) -> ValueId {
        let span = hunterkai_parse::span(&node);
        let vars = self
            .cur
            .comp_vars
            .split_off(outer.vars.min(self.cur.comp_vars.len()));
        self.cur.class_comp = outer.class_comp;
        let mut leaked = self.cur.env.snapshot(outer.mark);
        leaked.retain(|n| !vars.contains(&n));
        self.cur.env.undo_to(outer.mark);
        if !leaked.is_empty() {
            self.cur.merge(&[Snapshot::default(), leaked], span);
        }
        self.cur.value(
            ValueKind::Container {
                container: kind,
                entries: vec![entry],
            },
            span,
        )
    }

    /// A `yield` whose value is used: the value sent into the generator is not modelled.
    fn yield_value(&mut self, node: Node<'_>) -> ValueId {
        self.yield_expr(node);
        self.unknown(node, "value sent to a generator", "yield")
    }

    /// Record a `yield` (or `yield from`) as a returned value of the generator.
    pub(crate) fn yield_expr(&mut self, node: Node<'_>) {
        self.cur.func.is_generator = true;
        let mut c = node.walk();
        let is_from = node.children(&mut c).any(|ch| ch.kind() == "from");
        let Some(&inner) = named_children(node).first() else {
            return;
        };
        let v = self.expr(inner);
        let v = if is_from {
            self.cur.value(
                ValueKind::Iter { iterable: v },
                hunterkai_parse::span(&inner),
            )
        } else {
            v
        };
        self.cur.func.returns.push(v);
    }
}

/// The call that applies the attribute `ops[i]` directly (`obj.m(...)`), if any: `ops` lists a
/// postfix chain outermost first, so the call is `ops[i - 1]`.
fn method_call_of<'t>(ops: &[Node<'t>], i: usize, attr: Node<'t>) -> Option<Node<'t>> {
    let call = *ops.get(i.checked_sub(1)?)?;
    (call.kind() == "call" && field(call, "function") == Some(attr)).then_some(call)
}

/// Whether a comparison gives `True` or `False` whatever its operands are. The language makes a
/// truth value of what a class says to `in`, and asks no class for `is`; what a class says to
/// `==` or `<` is the result as it is.
fn gives_a_truth_value(node: Node<'_>) -> bool {
    let operators = children_by_field(node, "operators");
    let fixed = |o: &Node<'_>| matches!(o.kind(), "is" | "is not" | "in" | "not in");
    !operators.is_empty() && operators.iter().all(fixed)
}

/// The start, stop and step expressions of a slice, `None` where omitted.
fn slice_bounds(node: Node<'_>) -> Vec<Option<Node<'_>>> {
    let mut bounds = vec![None; 3];
    let mut pos = 0usize;
    let mut c = node.walk();
    for child in node.children(&mut c) {
        if child.is_extra() {
            continue;
        }
        if child.kind() == ":" {
            pos += 1;
        } else if child.is_named()
            && let Some(slot) = bounds.get_mut(pos)
        {
            *slot = Some(child);
        }
    }
    bounds
}

/// `(*xs)` in a call or display (the grammar's parenthesised list splat).
pub(crate) fn is_paren_splat(node: Node<'_>) -> bool {
    named_children(node)
        .first()
        .is_some_and(|c| c.kind() == "list_splat")
        && named_children(node).len() == 1
}
