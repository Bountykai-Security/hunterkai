//! Expressions.
//!
//! * Names read their current SSA value; free names become `Capture` or `Global` reads.
//! * `a.b` and `a["b"]` are `Field` values, `a[k]` with a non-constant key is `Index`.
//! * `+` builds a `Concat` when an operand is a string literal, a template or a string built
//!   the same way, and an arithmetic `Op` otherwise. A whole left-nested `+` chain becomes
//!   one `Concat` whose literal parts keep their text.
//! * `&&`, `||`, `??` and `c ? a : b` are `Select` values; assignments inside their
//!   conditional operands merge like branches.
//! * Calls record the callee value, the receiver and method name of method calls, and the
//!   arguments; inline callbacks are `Func` values among the arguments.

use hunterkai_ir::{
    Arg, CallKind, Const, ContainerKind, DynamicImport, Entry, EntryKey, IMPORT_BY_COMPUTED_PATH,
    IMPORT_BY_TEXT, ImportKind, LoweringBound, OpKind, Regex, SpreadKind, StoreTarget, StrPart,
    StrParts, ValueId, ValueKind,
};
use hunterkai_parse::Node;

use crate::lowerer::{Bind, FnHint, Lowerer};
use crate::syntax::{
    first_named, has_operator_behind_line_end, has_token, in_optional_chain, is_expression,
    is_html_comment_start, named_children, text_without_comments, transparent_inner,
};
use crate::text::{TEXT_CAP, cap, decode_escapes, is_simple_path, normalize_ws};

/// The key of a member access or store.
pub(crate) enum MemberKey {
    Name(String),
    Dynamic(ValueId),
}

/// Longest literal text copied when flattening a nested string-building operand; larger
/// operands stay one value part, which bounds copying on deeply nested concatenations.
const MAX_FLATTEN_LIT: usize = 4096;
/// Most parts of a nested string-building operand taken over one by one.
const MAX_FLATTEN_PARTS: usize = 64;

/// The literal text of a string's parts, in bytes.
fn literal_bytes(parts: &[StrPart]) -> usize {
    parts
        .iter()
        .map(|p| match p {
            StrPart::Lit { text } => text.len(),
            StrPart::Val { .. } => 0,
        })
        .sum()
}

/// Whether a unary operator says something about its operand (`!x`, `typeof x`, `delete x.y`) or
/// throws it away (`void x`). `-x`, `+x` and `~x` are numbers made of it.
fn holds_nothing_of_its_operand(node: Node<'_>) -> bool {
    let operator = node.child_by_field_name("operator").map(|o| o.kind());
    matches!(operator, Some("!" | "typeof" | "void" | "delete"))
}

impl Lowerer<'_> {
    /// Lower an expression to the value it produces.
    pub(crate) fn expr(&mut self, node: Node<'_>) -> ValueId {
        if self.exhausted {
            self.hint = None;
            return self.exhausted_value(node);
        }
        if self.is_cut(node) {
            // The parser's depth limit cut this subtree off (already a partial range).
            self.hint = None;
            return self.unknown("depth limit", "depth_limit", hunterkai_parse::span(&node));
        }
        if node.is_missing() {
            self.hint = None;
            return self.unknown_node("missing syntax", node);
        }
        if !self.enter(node) {
            // `enter` recorded the cut-off.
            self.hint = None;
            let what = "nesting limit".to_string();
            return self.val(ValueKind::Unknown { what: what.into() }, node);
        }
        let v = self.expr_inner(node);
        self.leave();
        v
    }

    /// Lower an expression that names a function or class it creates (`const f = () => ...`).
    pub(crate) fn expr_hinted(&mut self, node: Node<'_>, hint: FnHint) -> ValueId {
        self.hint = Some(hint);
        let v = self.expr(node);
        self.hint = None;
        v
    }

    /// Dispatch on the node kind. This function sits on every level of expression recursion,
    /// so it keeps no locals: each case is a separate function (unoptimised builds give every
    /// local of a function its own stack slot).
    fn expr_inner(&mut self, node: Node<'_>) -> ValueId {
        match node.kind() {
            "object"
            | "function_expression"
            | "function"
            | "generator_function"
            | "arrow_function"
            | "class"
            | "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
            | "type_assertion" => self.lower_hinted(node),
            _ => {
                // The naming hint applies only to the expression it was given for.
                self.hint = None;
                match node.kind() {
                    "template_string" => self.lower_template(node, false),
                    "array" => self.lower_array(node),
                    "call_expression" => self.lower_call(node),
                    "new_expression" => self.lower_new(node),
                    "member_expression" => self.lower_member(node),
                    "subscript_expression" => self.lower_subscript(node),
                    "binary_expression" => self.lower_binary(node),
                    "update_expression" => self.lower_update(node),
                    "assignment_expression" => self.lower_assignment(node),
                    "augmented_assignment_expression" => self.lower_augmented(node),
                    "ternary_expression" => self.lower_ternary(node),
                    "sequence_expression" => self.lower_sequence(node),
                    "jsx_element" | "jsx_self_closing_element" => self.lower_jsx(node),
                    "internal_module" => self.lower_namespace(node),
                    "unary_expression"
                    | "await_expression"
                    | "spread_element"
                    | "yield_expression"
                    | "instantiation_expression" => self.lower_wrapper(node),
                    "ERROR" => self.lower_error_expr(node),
                    _ => self.lower_leaf(node),
                }
            }
        }
    }

    /// Expressions that use or pass on the naming hint.
    fn lower_hinted(&mut self, node: Node<'_>) -> ValueId {
        let hint = self.hint.take();
        match node.kind() {
            "object" => self.lower_object(node, hint.and_then(|h| h.qual)),
            "class" => self.lower_class(node, hint.and_then(|h| h.name), &[]),
            "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
            | "type_assertion" => match transparent_inner(node) {
                Some(inner) => {
                    self.hint = hint;
                    self.expr(inner)
                }
                None => self.lower_sequence(node),
            },
            _ => self.lower_function_expr(node, hint.unwrap_or_default()),
        }
    }

    /// Operators with one operand.
    fn lower_wrapper(&mut self, node: Node<'_>) -> ValueId {
        match node.kind() {
            "yield_expression" => {
                self.lower_yield(node);
                return self.unknown(
                    "value sent into a generator",
                    "yield_expression",
                    hunterkai_parse::span(&node),
                );
            }
            "instantiation_expression" => {
                let inner = node
                    .child_by_field_name("function")
                    .or_else(|| first_named(node));
                return match inner {
                    Some(i) if i.kind() != "type_arguments" => self.expr(i),
                    _ => self.undefined(node),
                };
            }
            _ => {}
        }
        let operand = match node.kind() {
            "unary_expression" => node.child_by_field_name("argument"),
            _ => first_named(node),
        };
        let v = match operand {
            Some(e) => {
                if node.kind() == "await_expression" && !self.cur.func.is_async {
                    self.note_division(e);
                }
                self.expr(e)
            }
            None => self.undefined(node),
        };
        let kind = match node.kind() {
            "await_expression" => ValueKind::Await { value: v },
            "spread_element" => ValueKind::Spread { value: v },
            _ => ValueKind::Op {
                op: OpKind::Unary,
                operands: vec![v],
            },
        };
        let made = self.val(kind, node);
        if holds_nothing_of_its_operand(node) {
            self.cur.func.answers.push(made);
        }
        made
    }

    /// Names, literals and other expressions without subexpressions.
    fn lower_leaf(&mut self, node: Node<'_>) -> ValueId {
        let value = match node.kind() {
            "identifier" => {
                let name = self.text(node);
                return self.read_name(&name, node);
            }
            "this" => return self.val(ValueKind::This, node),
            "super" => return self.val(ValueKind::Super, node),
            "meta_property" => {
                // `import.meta`, `new.target`: language-provided objects, resolved by name.
                let name: String = self
                    .text(node)
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                return self.val(ValueKind::Global { name: name.into() }, node);
            }
            "undefined" => Const::Undefined,
            "number" => Const::Num(cap(self.text(node), 256).into()),
            "string" => Const::Str(self.string_value(node).into()),
            "regex" => {
                let pattern = node
                    .child_by_field_name("pattern")
                    .map(|p| self.text(p))
                    .map(|p| self.literal_text(p))
                    .unwrap_or_default();
                let flags = node
                    .child_by_field_name("flags")
                    .map(|f| cap(self.text(f), 32))
                    .unwrap_or_default();
                Const::Regex(Box::new(Regex {
                    pattern: pattern.into(),
                    flags: flags.into(),
                }))
            }
            "true" => Const::Bool(true),
            "false" => Const::Bool(false),
            "null" => Const::Null,
            // `#x in obj`
            "private_property_identifier" => Const::Str(self.text(node).into()),
            _ => return self.unknown_node("unsupported expression", node),
        };
        self.konst(value, node)
    }

    /// A syntax error in an expression: lower the expressions recovered inside it.
    fn lower_error_expr(&mut self, node: Node<'_>) -> ValueId {
        for c in named_children(node) {
            if is_expression(c.kind()) {
                self.expr(c);
            }
        }
        self.unknown_node("syntax error", node)
    }

    fn lower_sequence(&mut self, node: Node<'_>) -> ValueId {
        let mut last = None;
        for c in named_children(node) {
            if c.kind() == "type_annotation" {
                continue;
            }
            last = Some(self.expr(c));
        }
        match last {
            Some(v) => v,
            None => self.undefined(node),
        }
    }

    /// Record the values a `yield` produces (generator returns).
    pub(crate) fn lower_yield(&mut self, node: Node<'_>) {
        let Some(e) = first_named(node) else {
            return;
        };
        if !self.cur.func.is_generator {
            self.note_division(e);
        }
        let v = self.expr(e);
        let r = if has_token(node, "*") {
            self.val(ValueKind::Iter { iterable: v }, node)
        } else {
            v
        };
        self.cur.func.returns.push(r);
    }

    /// Mark the module when `operand`, behind an `await` or `yield` that may be a plain name here,
    /// starts with a regular expression: behind a name its text is a division, and code.
    fn note_division(&mut self, operand: Node<'_>) {
        if self.src.get(operand.start_byte()) == Some(&b'/') {
            self.module.respelled_names = true;
        }
    }

    // ----- literals ----------------------------------------------------------------------

    /// The decoded value of a string literal (capped).
    pub(crate) fn string_value(&mut self, node: Node<'_>) -> String {
        let raw = self.text(node);
        let mut chars = raw.chars();
        let body = match chars.next() {
            Some(q @ ('"' | '\'')) => {
                let rest = chars.as_str();
                rest.strip_suffix(q).unwrap_or(rest)
            }
            _ => raw.as_str(),
        };
        let text = decode_escapes(body);
        self.literal_text(text)
    }

    /// A constant key: a string, number or substitution-free template literal.
    pub(crate) fn const_key(&mut self, node: Node<'_>) -> Option<String> {
        let node = crate::syntax::unwrap_transparent(node);
        match node.kind() {
            "string" => Some(self.string_value(node)),
            "number" => Some(cap(self.text(node), 256)),
            "template_string" => {
                let has_subst = named_children(node)
                    .iter()
                    .any(|c| c.kind() == "template_substitution");
                if has_subst {
                    None
                } else {
                    let raw = self.text(node);
                    let body = raw
                        .strip_prefix('`')
                        .map(|r| r.strip_suffix('`').unwrap_or(r))
                        .unwrap_or(&raw);
                    let text = decode_escapes(body);
                    Some(self.literal_text(text))
                }
            }
            _ => None,
        }
    }

    /// A template literal: a `Concat` of its literal segments and substitutions (a plain
    /// string when it has no substitution, unless it is the argument of a tag).
    pub(crate) fn lower_template(&mut self, node: Node<'_>, tagged: bool) -> ValueId {
        let len = self.src.len();
        let start = (node.start_byte() + 1).min(len);
        let end = node.end_byte().saturating_sub(1).max(start).min(len);
        let mut parts = StrParts::default();
        let mut pos = start;
        let subs: Vec<Node<'_>> = named_children(node)
            .into_iter()
            .filter(|c| c.kind() == "template_substitution")
            .collect();
        for s in subs {
            let seg = self.segment(pos, s.start_byte().min(end));
            self.push_literal(&mut parts, &seg);
            let v = match first_named(s) {
                Some(e) => self.expr(e),
                None => self.undefined(s),
            };
            parts.val(v);
            pos = s.end_byte().min(end).max(pos);
        }
        let seg = self.segment(pos, end);
        self.push_literal(&mut parts, &seg);
        if let Some(text) = parts.text()
            && !tagged
        {
            return self.konst(Const::Str(text.into()), node);
        }
        let parts = parts.into_parts();
        self.val(ValueKind::Concat { parts }, node)
    }

    /// Decoded text of a template segment between two byte offsets.
    fn segment(&mut self, start: usize, end: usize) -> String {
        let bytes = self.src.get(start..end.max(start)).unwrap_or(&[]);
        let raw = match std::str::from_utf8(bytes) {
            Ok(s) => s.to_string(),
            Err(_) => {
                self.partial.push(hunterkai_core::ByteRange {
                    start: start as u32,
                    end: end as u32,
                });
                String::from_utf8_lossy(bytes).into_owned()
            }
        };
        decode_escapes(&raw)
    }

    fn lower_array(&mut self, node: Node<'_>) -> ValueId {
        let mut entries = Vec::new();
        for c in named_children(node) {
            if c.kind() == "spread_element" {
                let v = match first_named(c) {
                    Some(e) => self.expr(e),
                    None => self.undefined(c),
                };
                entries.push(Entry {
                    key: Some(EntryKey::Spread),
                    value: v,
                });
            } else {
                let v = self.expr(c);
                entries.push(Entry {
                    key: None,
                    value: v,
                });
            }
        }
        self.val(
            ValueKind::Container {
                container: ContainerKind::Array,
                entries,
            },
            node,
        )
    }

    /// An object literal. `prefix` qualifies the names of its methods and function-valued
    /// properties (`const api = { get() {} }` gives `api.get`).
    pub(crate) fn lower_object(&mut self, node: Node<'_>, prefix: Option<String>) -> ValueId {
        let mut entries = Vec::new();
        let qualify = |key: &str| match &prefix {
            Some(p) => format!("{p}.{key}"),
            None => key.to_string(),
        };
        for c in named_children(node) {
            if self.is_cut(c) {
                continue;
            }
            match c.kind() {
                "pair" => {
                    let key = match c.child_by_field_name("key") {
                        Some(k) => self.property_key(k),
                        None => EntryKey::Name { name: "".into() },
                    };
                    let hint = match &key {
                        EntryKey::Name { name } => FnHint {
                            name: Some(name.to_string()),
                            qual: Some(qualify(name)),
                        },
                        _ => FnHint::default(),
                    };
                    let v = match c.child_by_field_name("value") {
                        Some(v) => self.expr_hinted(v, hint),
                        None => self.undefined(c),
                    };
                    entries.push(Entry {
                        key: Some(key),
                        value: v,
                    });
                }
                "shorthand_property_identifier" => {
                    let name = self.text(c);
                    let v = self.read_name(&name, c);
                    entries.push(Entry {
                        key: Some(EntryKey::Name { name: name.into() }),
                        value: v,
                    });
                }
                "spread_element" => {
                    let v = match first_named(c) {
                        Some(e) => self.expr(e),
                        None => self.undefined(c),
                    };
                    entries.push(Entry {
                        key: Some(EntryKey::Spread),
                        value: v,
                    });
                }
                "method_definition" => {
                    let (key, v) = self.lower_object_method(c, &prefix);
                    entries.push(Entry {
                        key: Some(key),
                        value: v,
                    });
                }
                _ => {}
            }
        }
        self.val(
            ValueKind::Container {
                container: ContainerKind::Object,
                entries,
            },
            node,
        )
    }

    /// The key of a property, method or field.
    pub(crate) fn property_key(&mut self, key: Node<'_>) -> EntryKey {
        match key.kind() {
            "property_identifier" | "private_property_identifier" | "identifier" => {
                EntryKey::Name {
                    name: self.text(key).into(),
                }
            }
            "string" => EntryKey::Name {
                name: self.string_value(key).into(),
            },
            "number" => EntryKey::Name {
                name: cap(self.text(key), 256).into(),
            },
            "computed_property_name" => match first_named(key) {
                Some(inner) => match self.const_key(inner) {
                    Some(name) => EntryKey::Name { name: name.into() },
                    None => EntryKey::Computed {
                        value: self.expr(inner),
                    },
                },
                None => EntryKey::Name { name: "".into() },
            },
            _ => EntryKey::Name {
                name: self.text(key).into(),
            },
        }
    }

    // ----- members -----------------------------------------------------------------------

    fn lower_member(&mut self, node: Node<'_>) -> ValueId {
        let Some(obj) = node.child_by_field_name("object") else {
            return self.unknown_node("member access without object", node);
        };
        let name = match node.child_by_field_name("property") {
            Some(p) => self.text(p),
            None => String::new(),
        };
        if let Some(module) = self.require_spec(obj) {
            return self.import_value(node, "", Some(name), ImportKind::Member, module);
        }
        let base = self.expr(obj);
        self.read_member(base, MemberKey::Name(name), node)
    }

    fn lower_subscript(&mut self, node: Node<'_>) -> ValueId {
        let (base, key) = self.member_parts(node);
        self.read_member(base, key, node)
    }

    /// The base value and key of a member expression or subscript.
    pub(crate) fn member_parts(&mut self, node: Node<'_>) -> (ValueId, MemberKey) {
        let base = match node.child_by_field_name("object") {
            Some(o) => self.expr(o),
            None => self.undefined(node),
        };
        let key = match node.kind() {
            "subscript_expression" => match node.child_by_field_name("index") {
                Some(i) => match self.const_key(i) {
                    Some(k) => MemberKey::Name(k),
                    None => MemberKey::Dynamic(self.expr(i)),
                },
                None => MemberKey::Name(String::new()),
            },
            _ => MemberKey::Name(
                node.child_by_field_name("property")
                    .map(|p| self.text(p))
                    .unwrap_or_default(),
            ),
        };
        (base, key)
    }

    pub(crate) fn read_member(&mut self, base: ValueId, key: MemberKey, node: Node<'_>) -> ValueId {
        let v = match key {
            MemberKey::Name(name) => self.val(
                ValueKind::Field {
                    base,
                    name: name.into(),
                },
                node,
            ),
            MemberKey::Dynamic(key) => self.val(ValueKind::Index { base, key }, node),
        };
        self.link(v, node)
    }

    /// Value `v`, the member access or call at `node`, noted when it is in an optional chain
    /// ([`hunterkai_ir::Function::optional`]).
    fn link(&mut self, v: ValueId, node: Node<'_>) -> ValueId {
        if self.has_optional_chains && in_optional_chain(node) {
            self.cur.func.optional.push(v);
        }
        v
    }

    pub(crate) fn store_member(
        &mut self,
        base: ValueId,
        key: MemberKey,
        value: ValueId,
        augmented: bool,
        span: hunterkai_core::Span,
    ) {
        let target = match key {
            MemberKey::Name(name) => StoreTarget::Field {
                base,
                name: name.into(),
            },
            MemberKey::Dynamic(key) => StoreTarget::Index { base, key },
        };
        self.store(target, value, augmented, span);
    }

    // ----- calls -------------------------------------------------------------------------

    /// Callee text as the IR records it: comments removed, whitespace-normalised and capped.
    pub(crate) fn callee_text(&mut self, node: Node<'_>) -> String {
        let mut cut = false;
        let raw = text_without_comments(self.src, node, TEXT_CAP * 8, &mut cut);
        if cut {
            self.module.note_bound(LoweringBound::ScanNodes);
        }
        normalize_ws(&raw, TEXT_CAP)
    }

    fn lower_call(&mut self, node: Node<'_>) -> ValueId {
        let Some(func) = node.child_by_field_name("function") else {
            return self.unknown_node("call without callee", node);
        };
        let args_node = node.child_by_field_name("arguments");
        if let Some(module) = self.require_spec(node) {
            return self.import_value(node, "", None, ImportKind::Require, module);
        }
        if func.kind() == "import" {
            let mut specifier: Option<ValueId> = None;
            if let Some(a) = args_node {
                for c in named_children(a) {
                    let v = self.expr(c);
                    specifier.get_or_insert(v);
                }
            }
            let span = hunterkai_parse::span(&node);
            // The value stays unknown; the specifier is kept so the modules the expression can
            // load are known (`hunterkai_flow::module_links`).
            if let Some(specifier) = specifier {
                self.module.dynamic_imports.push(DynamicImport {
                    func: self.cur.id,
                    specifier,
                    span,
                });
            }
            let what = match specifier.and_then(|v| self.kind_of(v)) {
                Some(ValueKind::Const {
                    value: Const::Str(_),
                }) => IMPORT_BY_TEXT,
                _ => IMPORT_BY_COMPUTED_PATH,
            };
            return self.unknown(what, "dynamic_import", span);
        }
        let tagged = args_node.is_some_and(|a| a.kind() == "template_string");
        let text = self.callee_text(func);
        let (callee, receiver, method) = self.callee_parts(func);
        let hint = if is_simple_path(&text) {
            Some(text.clone())
        } else {
            method.clone()
        };
        let args = match args_node {
            Some(t) if tagged => {
                let v = self.lower_template(t, true);
                vec![Arg {
                    value: v,
                    keyword: None,
                    spread: None,
                }]
            }
            other => self.lower_args(other, hint),
        };
        let kind = if tagged {
            CallKind::TaggedTemplate
        } else {
            CallKind::Plain
        };
        let result = self.new_call(
            callee,
            receiver,
            method,
            args,
            kind,
            text,
            hunterkai_parse::span(&node),
        );
        self.link(result, node);
        if self.outer.is_empty() {
            self.object_assign_exports(node, result);
        }
        result
    }

    /// The callee value of a call, with the receiver and method name of a method call.
    fn callee_parts(&mut self, func: Node<'_>) -> (ValueId, Option<ValueId>, Option<String>) {
        let f = crate::syntax::unwrap_transparent(func);
        if self.is_cut(f) || self.exhausted {
            return (self.expr(func), None, None);
        }
        match f.kind() {
            "member_expression" => {
                let Some(obj) = f.child_by_field_name("object") else {
                    return (self.expr(func), None, None);
                };
                let name = f
                    .child_by_field_name("property")
                    .map(|p| self.text(p))
                    .unwrap_or_default();
                if let Some(module) = self.require_spec(obj) {
                    let v = self.import_value(f, "", Some(name), ImportKind::Member, module);
                    return (v, None, None);
                }
                let recv = self.expr(obj);
                let callee = self.read_member(recv, MemberKey::Name(name.clone()), f);
                (callee, Some(recv), Some(name))
            }
            "subscript_expression" => {
                let (recv, key) = self.member_parts(f);
                let method = match &key {
                    MemberKey::Name(n) => Some(n.clone()),
                    MemberKey::Dynamic(_) => None,
                };
                let callee = self.read_member(recv, key, f);
                (callee, Some(recv), method)
            }
            _ => (self.expr(func), None, None),
        }
    }

    /// Call arguments. Function arguments are named after the callee (`router.get`).
    pub(crate) fn lower_args(&mut self, args: Option<Node<'_>>, hint: Option<String>) -> Vec<Arg> {
        let Some(args) = args else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for c in named_children(args) {
            if c.kind() == "spread_element" {
                let v = match first_named(c) {
                    Some(e) => self.expr(e),
                    None => self.undefined(c),
                };
                let s = self.val(ValueKind::Spread { value: v }, c);
                out.push(Arg {
                    value: s,
                    keyword: None,
                    spread: Some(SpreadKind::Positional),
                });
            } else {
                let v = self.expr_hinted(c, FnHint::qual_only(hint.clone()));
                out.push(Arg {
                    value: v,
                    keyword: None,
                    spread: None,
                });
            }
        }
        out
    }

    fn lower_new(&mut self, node: Node<'_>) -> ValueId {
        let ctor = node.child_by_field_name("constructor");
        let text = ctor.map(|c| self.callee_text(c)).unwrap_or_default();
        let callee = match ctor {
            Some(c) => self.expr(c),
            None => self.undefined(node),
        };
        let hint = is_simple_path(&text).then(|| text.clone());
        let args = self.lower_args(node.child_by_field_name("arguments"), hint);
        self.new_call(
            callee,
            None,
            None,
            args,
            CallKind::New,
            text,
            hunterkai_parse::span(&node),
        )
    }

    // ----- operators ---------------------------------------------------------------------

    /// True for values that are strings by construction (literals and string building).
    fn is_stringish(&self, v: ValueId) -> bool {
        matches!(
            self.kind_of(v),
            Some(ValueKind::Const {
                value: Const::Str(_)
            }) | Some(ValueKind::Concat { .. })
        )
    }

    /// True when the node itself builds a string (so its parts can be flattened into an
    /// enclosing concatenation).
    fn builds_string(&self, node: Node<'_>) -> bool {
        let n = crate::syntax::unwrap_transparent(node);
        match n.kind() {
            "template_string" => true,
            "binary_expression" => n
                .child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "+"),
            _ => false,
        }
    }

    /// `a + b + ...`: one `Concat` when any operand is string-ish, else one arithmetic `Op`,
    /// which joins its operands in order when they are strings after all
    /// ([`hunterkai_ir::Function::sums`]).
    fn plus(&mut self, operands: Vec<(ValueId, bool)>, node: Node<'_>) -> ValueId {
        if !operands.iter().any(|(v, _)| self.is_stringish(*v)) {
            let operands = operands.into_iter().map(|(v, _)| v).collect();
            let v = self.val(
                ValueKind::Op {
                    op: OpKind::Arith,
                    operands,
                },
                node,
            );
            self.cur.func.sums.push(v);
            return v;
        }
        // A string built inside this one is taken over part by part when it is small enough.
        let fits = |inner: &[StrPart]| {
            inner.len() <= MAX_FLATTEN_PARTS && literal_bytes(inner) <= MAX_FLATTEN_LIT
        };
        let mut parts = StrParts::default();
        // Text copied from the operands so far.
        let mut folded = 0usize;
        for (v, flatten) in operands {
            match self.kind_of(v) {
                Some(ValueKind::Const {
                    value: Const::Str(s),
                }) => {
                    let s = s.clone();
                    if self.may_copy(folded, s.len(), 0, node) {
                        folded += s.len();
                        self.push_literal(&mut parts, &s);
                    } else {
                        parts.val(v);
                    }
                }
                Some(ValueKind::Concat { parts: inner }) if flatten && fits(inner) => {
                    let inner = inner.clone();
                    let text = literal_bytes(&inner);
                    if !self.may_copy(folded, text, inner.len(), node) {
                        parts.val(v);
                        continue;
                    }
                    folded += text;
                    for p in inner {
                        match p {
                            StrPart::Lit { text } => self.push_literal(&mut parts, &text),
                            StrPart::Val { value } => parts.val(value),
                        }
                    }
                }
                kind => {
                    let kept_apart = flatten && matches!(kind, Some(ValueKind::Concat { .. }));
                    if kept_apart {
                        self.module.note_bound(LoweringBound::StringParts);
                    }
                    parts.val(v);
                }
            }
        }
        let parts = parts.into_parts();
        self.val(ValueKind::Concat { parts }, node)
    }

    /// Binary operators, iterating along the left-nested chain (`a + b + c` nests to the
    /// left, so long chains do not deepen the recursion).
    fn lower_binary(&mut self, node: Node<'_>) -> ValueId {
        let mut spine = vec![node];
        let mut leftmost = node.child_by_field_name("left");
        while let Some(l) = leftmost {
            if l.kind() == "binary_expression" && !self.is_cut(l) {
                spine.push(l);
                leftmost = l.child_by_field_name("left");
            } else {
                break;
            }
        }
        let (mut acc, mut acc_flat) = match leftmost {
            Some(l) => (self.expr(l), self.builds_string(l)),
            None => (self.undefined(node), false),
        };
        let op_of = |n: Node<'_>| {
            n.child_by_field_name("operator")
                .map(|o| o.kind().to_string())
                .unwrap_or_default()
        };
        // `spine[i - 1]` is the next operator up the chain.
        let mut i = spine.len();
        while let Some(&n) = i.checked_sub(1).and_then(|k| spine.get(k)) {
            let op = op_of(n);
            match op.as_str() {
                "+" => {
                    // A run of `+` up the chain builds one value.
                    let mut operands = vec![(acc, acc_flat)];
                    let mut top = n;
                    while let Some(&m) = i.checked_sub(1).and_then(|k| spine.get(k))
                        && op_of(m) == "+"
                    {
                        let r = m.child_by_field_name("right");
                        let v = match r {
                            Some(r) => self.expr(r),
                            None => self.undefined(m),
                        };
                        operands.push((v, r.is_some_and(|r| self.builds_string(r))));
                        top = m;
                        i -= 1;
                    }
                    acc = self.plus(operands, top);
                }
                "&&" | "||" | "??" => {
                    let rhs = match n.child_by_field_name("right") {
                        Some(r) => self.conditional_operand(r, n),
                        None => self.undefined(n),
                    };
                    acc = self.select(vec![acc, rhs], n);
                    i -= 1;
                }
                _ => {
                    let rhs = match n.child_by_field_name("right") {
                        Some(r) => self.expr(r),
                        None => self.undefined(n),
                    };
                    if op == "<" && is_html_comment_start(n, self.src) {
                        self.module.respelled_names = true;
                    }
                    let kind = if matches!(
                        op.as_str(),
                        "==" | "!=" | "===" | "!==" | "<" | ">" | "<=" | ">=" | "in" | "instanceof"
                    ) {
                        OpKind::Compare
                    } else {
                        OpKind::Arith
                    };
                    acc = self.val(
                        ValueKind::Op {
                            op: kind,
                            operands: vec![acc, rhs],
                        },
                        n,
                    );
                    if kind == OpKind::Compare {
                        self.cur.func.answers.push(acc);
                    }
                    i -= 1;
                }
            }
            acc_flat = false;
        }
        acc
    }

    /// A `Select` of the distinct inputs (just the value when there is one).
    fn select(&mut self, inputs: Vec<ValueId>, node: Node<'_>) -> ValueId {
        let mut uniq: Vec<ValueId> = Vec::with_capacity(inputs.len());
        for v in inputs {
            if !uniq.contains(&v) {
                uniq.push(v);
            }
        }
        match uniq.as_slice() {
            [one] => *one,
            _ => self.val(ValueKind::Select { inputs: uniq }, node),
        }
    }

    /// An operand that may not run (`b` in `a && b`): assignments inside it merge with the
    /// path that skips it.
    fn conditional_operand(&mut self, operand: Node<'_>, merge_at: Node<'_>) -> ValueId {
        let base = self.checkpoint();
        let begun = self.cur.begin_conditional();
        let v = self.expr(operand);
        self.cur.end_conditional(begun);
        let changes = self.changes_since(base);
        if !changes.is_empty() {
            self.merge_from(
                base,
                &[Vec::new(), changes],
                hunterkai_parse::span(&merge_at),
                &[],
            );
        }
        v
    }

    /// `c ? a : b`. A membership test of the taken operand against constants narrows it to
    /// those constants (see [`crate::narrowing`]).
    fn lower_ternary(&mut self, node: Node<'_>) -> ValueId {
        let cond = node
            .child_by_field_name("condition")
            .map(|c| (c, self.expr(c)));
        let base = self.checkpoint();
        let begun = self.cur.begin_conditional();
        let a_node = node.child_by_field_name("consequence");
        let a = match a_node {
            Some(e) => self.expr(e),
            None => self.undefined(node),
        };
        let sa = self.changes_since(base);
        self.cur.env.rollback(base);
        let b_node = node.child_by_field_name("alternative");
        let b = match b_node {
            Some(e) => self.expr(e),
            None => self.undefined(node),
        };
        self.cur.end_conditional(begun);
        let sb = self.changes_since(base);
        if !sa.is_empty() || !sb.is_empty() {
            self.merge_from(base, &[sa, sb], hunterkai_parse::span(&node), &[]);
        }
        let inputs = self.ternary_inputs(cond, (a_node, a), (b_node, b));
        self.select(inputs, node)
    }

    fn lower_update(&mut self, node: Node<'_>) -> ValueId {
        let Some(arg) = node.child_by_field_name("argument") else {
            return self.undefined(node);
        };
        if has_operator_behind_line_end(node, arg, self.src) {
            self.module.respelled_names = true;
        }
        let target = crate::syntax::unwrap_transparent(arg);
        match target.kind() {
            "identifier" => {
                let name = self.text(target);
                let old = self.read_name(&name, target);
                let new = self.val(
                    ValueKind::Op {
                        op: OpKind::Arith,
                        operands: vec![old],
                    },
                    node,
                );
                self.assign_name(&name, new, hunterkai_parse::span(&node));
                new
            }
            "member_expression" | "subscript_expression" if !self.is_cut(target) => {
                let (base, key) = self.member_parts(target);
                let read = match &key {
                    MemberKey::Name(n) => self.val(
                        ValueKind::Field {
                            base,
                            name: n.as_str().into(),
                        },
                        target,
                    ),
                    MemberKey::Dynamic(k) => self.val(ValueKind::Index { base, key: *k }, target),
                };
                let new = self.val(
                    ValueKind::Op {
                        op: OpKind::Arith,
                        operands: vec![read],
                    },
                    node,
                );
                self.store_member(base, key, new, false, hunterkai_parse::span(&node));
                new
            }
            _ => self.expr(arg),
        }
    }

    // ----- assignments -------------------------------------------------------------------

    fn lower_assignment(&mut self, node: Node<'_>) -> ValueId {
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return self.unknown_node("incomplete assignment", node);
        };
        let span = hunterkai_parse::span(&node);
        let target = crate::syntax::unwrap_transparent(left);
        if self.is_cut(target) {
            return self.expr(right);
        }
        match target.kind() {
            "identifier" => {
                let name = self.text(target);
                let v = match self.require_binding(right, &name) {
                    Some(v) => v,
                    None => self.expr_hinted(right, FnHint::named(&name)),
                };
                self.assign_name(&name, v, span);
                v
            }
            "member_expression" | "subscript_expression" => {
                let export = if self.outer.is_empty() {
                    self.cjs_export_target(target)
                } else {
                    None
                };
                let qual = self.callee_text(target);
                let (base, key) = self.member_parts(target);
                let hint = FnHint {
                    name: match &key {
                        MemberKey::Name(n) => Some(n.clone()),
                        MemberKey::Dynamic(_) => None,
                    },
                    qual: is_simple_path(&qual).then_some(qual),
                };
                let v = self.expr_hinted(right, hint);
                self.store_member(base, key, v, false, span);
                if let Some(e) = export {
                    self.record_cjs_export(e, v, right, node);
                }
                v
            }
            "object_pattern" | "array_pattern" => {
                let v = self.expr(right);
                self.bind_pattern(target, v, Bind::Assign);
                v
            }
            _ => self.expr(right),
        }
    }

    fn lower_augmented(&mut self, node: Node<'_>) -> ValueId {
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return self.unknown_node("incomplete assignment", node);
        };
        let op = node
            .child_by_field_name("operator")
            .map(|o| o.kind().to_string())
            .unwrap_or_default();
        let logical = matches!(op.as_str(), "&&=" | "||=" | "??=");
        let span = hunterkai_parse::span(&node);
        let target = crate::syntax::unwrap_transparent(left);
        if self.is_cut(target) {
            return self.expr(right);
        }
        match target.kind() {
            "identifier" => {
                let name = self.text(target);
                let old = self.read_name(&name, target);
                let new = if logical {
                    let rhs = self.conditional_operand(right, node);
                    self.select(vec![old, rhs], node)
                } else {
                    let rhs = self.expr(right);
                    if op == "+=" {
                        let flat = self.builds_string(right);
                        self.plus(vec![(old, false), (rhs, flat)], node)
                    } else {
                        self.val(
                            ValueKind::Op {
                                op: OpKind::Arith,
                                operands: vec![old, rhs],
                            },
                            node,
                        )
                    }
                };
                self.assign_name(&name, new, span);
                new
            }
            "member_expression" | "subscript_expression" => {
                let (base, key) = self.member_parts(target);
                let rhs = if logical {
                    self.conditional_operand(right, node)
                } else {
                    self.expr(right)
                };
                self.store_member(base, key, rhs, true, span);
                rhs
            }
            _ => self.expr(right),
        }
    }
}
