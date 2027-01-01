//! Classes, methods, object-literal methods and decorators.
//!
//! * A class is a [`hunterkai_ir::Class`] plus a `Class` value in the function that defines it; its
//!   base-class expressions and decorators are values of that function.
//! * Methods, getters, setters, static methods and the constructor are functions of the
//!   class. Instance field initialisers run in the constructor (one is made when the class
//!   has none) and store to `this`; static field initialisers are values of the defining
//!   function. TypeScript parameter properties (`constructor(private db: Db)`) store
//!   `this.db` and become fields.
//! * Decorators on classes, methods and parameters are [`hunterkai_ir::Decorator`] entries
//!   evaluated in the defining function. Field decorators are lowered for their calls only: the IR
//!   has no place for them yet.

use hunterkai_ir::{
    Class, ClassField, ClassId, Decorator, EntryKey, FuncId, FunctionKind, ValueId, ValueKind,
};
use hunterkai_parse::Node;

use crate::func::FnExtra;
use crate::lowerer::{Bind, FnHint, Lowerer};
use crate::syntax::{field_children, first_named, has_token, named_children, unwrap_transparent};
use crate::text::{TEXT_CAP, normalize_ws};

/// The name of a member whose key is evaluated when the class or the object is built.
const COMPUTED: &str = "<computed>";

impl Lowerer<'_> {
    /// `class A {}` as a statement: lower it and bind `A`.
    pub(crate) fn lower_class_declaration(
        &mut self,
        node: Node<'_>,
        outer_decorators: &[Node<'_>],
    ) -> ValueId {
        // `lower_class` binds the declared name before the class body runs (static blocks and
        // static initialisers can use it).
        let name = self.declared_name(node);
        self.lower_class(node, name, outer_decorators)
    }

    /// A class declaration or expression; returns its `Class` value.
    pub(crate) fn lower_class(
        &mut self,
        node: Node<'_>,
        hint_name: Option<String>,
        outer_decorators: &[Node<'_>],
    ) -> ValueId {
        let own = node.child_by_field_name("name").map(|n| self.text(n));
        let name = own
            .clone()
            .or(hint_name)
            .unwrap_or_else(|| "<class>".to_string());
        let path = self.unique_path(&name);
        let qualname = self.qualname(&path);
        let cid = crate::to_id(self.module.classes.len());
        self.module.classes.push(Class {
            name: name.into(),
            qualname: qualname.into(),
            def_func: self.cur.id,
            span: hunterkai_parse::span(&node),
            ..Default::default()
        });
        let mut decorators = Vec::new();
        for d in outer_decorators
            .iter()
            .copied()
            .chain(field_children(node, "decorator"))
        {
            decorators.push(self.lower_decorator(d));
        }
        let mut bases = Vec::new();
        for h in named_children(node) {
            if h.kind() != "class_heritage" {
                continue;
            }
            for c in named_children(h) {
                match c.kind() {
                    "extends_clause" => {
                        for v in field_children(c, "value") {
                            bases.push(self.expr(v));
                        }
                    }
                    "implements_clause" => {}
                    _ => bases.push(self.expr(c)),
                }
            }
        }
        let value = self.val(ValueKind::Class { class: cid }, node);
        if let Some(c) = self.module.classes.get_mut(cid as usize) {
            c.decorators = decorators;
            c.bases = bases;
        }
        // The class name is bound before the body runs: a declaration's in its block, a named
        // class expression's only inside its own body.
        let is_expression = node.kind() == "class";
        if let Some(own) = &own
            && !is_expression
        {
            self.bind_name(own, value, Bind::Lexical, hunterkai_parse::span(&node));
        }
        self.push_scope();
        if let Some(own) = &own
            && is_expression
        {
            self.bind_name(own, value, Bind::Lexical, hunterkai_parse::span(&node));
        }
        self.enter_class_body();
        self.lower_class_body(node, cid, &path);
        self.leave_class_body();
        self.pop_scope();
        value
    }

    fn lower_class_body(&mut self, class_node: Node<'_>, cid: ClassId, class_path: &str) {
        let Some(body) = class_node.child_by_field_name("body") else {
            return;
        };
        // TypeScript writes member decorators as siblings before the member.
        let mut members: Vec<(Node<'_>, Vec<Node<'_>>)> = Vec::new();
        let mut pending: Vec<Node<'_>> = Vec::new();
        for child in named_children(body) {
            if child.kind() == "decorator" {
                pending.push(child);
                continue;
            }
            let mut decorators = std::mem::take(&mut pending);
            decorators.extend(field_children(child, "decorator"));
            members.push((child, decorators));
        }
        // Fields first, in source order; instance initialisers go to the constructor.
        let mut field_inits: Vec<(Node<'_>, usize, String)> = Vec::new();
        let mut field_index: Vec<Option<usize>> = Vec::with_capacity(members.len());
        for (m, decorators) in &members {
            if !matches!(m.kind(), "field_definition" | "public_field_definition")
                || self.is_cut(*m)
            {
                field_index.push(None);
                continue;
            }
            if !decorators.is_empty()
                && let Some(c) = self.module.classes.get_mut(cid as usize)
            {
                c.changes_attributes = true;
            }
            let is_static = has_token(*m, "static");
            let name = match m
                .child_by_field_name("property")
                .or_else(|| m.child_by_field_name("name"))
            {
                Some(n) => self.static_member_name(n),
                None => COMPUTED.to_string(),
            };
            let annotation = m.child_by_field_name("type").map(|t| self.type_ann(t));
            let idx = match self.module.classes.get_mut(cid as usize) {
                Some(c) => {
                    c.fields.push(ClassField {
                        name: name.as_str().into(),
                        value: None,
                        is_static,
                        annotation,
                        span: hunterkai_parse::span(m),
                    });
                    c.fields.len() - 1
                }
                None => 0,
            };
            field_index.push(Some(idx));
            if !is_static && let Some(v) = m.child_by_field_name("value") {
                field_inits.push((v, idx, name));
            }
        }
        let mut field_inits = Some(field_inits);
        for ((m, decorators), field) in members.into_iter().zip(field_index) {
            if self.exhausted || self.is_cut(m) {
                continue;
            }
            match m.kind() {
                "method_definition" => {
                    let is_ctor = !has_token(m, "static")
                        && m.child_by_field_name("name")
                            .is_some_and(|n| crate::syntax::text(&n, self.src) == "constructor");
                    let extra = if is_ctor {
                        FnExtra {
                            class: Some(cid),
                            field_inits: field_inits.take().unwrap_or_default(),
                            class_path: class_path.to_string(),
                            ..FnExtra::default()
                        }
                    } else {
                        FnExtra::default()
                    };
                    self.lower_method(m, cid, class_path, &decorators, extra);
                }
                "field_definition" | "public_field_definition" => {
                    for d in decorators {
                        // The call of a decorator is a value of its own; a decorator that is only
                        // named shows nowhere else.
                        let d = self.lower_decorator(d);
                        if d.call.is_none() {
                            self.cur.func.also_used.push(d.value);
                        }
                    }
                    if let Some(k) = m
                        .child_by_field_name("property")
                        .or_else(|| m.child_by_field_name("name"))
                        && k.kind() == "computed_property_name"
                    {
                        self.property_key(k);
                    }
                    if has_token(m, "static")
                        && let Some(v) = m.child_by_field_name("value")
                    {
                        let name = field
                            .and_then(|i| self.module.classes.get(cid as usize)?.fields.get(i))
                            .map(|f| f.name.clone())
                            .unwrap_or_default();
                        let saved = std::mem::replace(&mut self.cur.path, class_path.to_string());
                        let value = self.expr_hinted(v, FnHint::named(&name));
                        self.cur.path = saved;
                        let fid = self.cur.id;
                        if let Some(f) = field.and_then(|i| {
                            self.module
                                .classes
                                .get_mut(cid as usize)
                                .and_then(|c| c.fields.get_mut(i))
                        }) {
                            f.value = Some((fid, value));
                        }
                    }
                }
                "class_static_block" => {
                    if let Some(b) = m.child_by_field_name("body") {
                        self.stmt(b);
                    }
                }
                _ => {}
            }
        }
        // Field initialisers without a written constructor run in an implicit one.
        if let Some(inits) = field_inits
            && !inits.is_empty()
        {
            let saved = std::mem::replace(&mut self.cur.path, class_path.to_string());
            let (fid, _) = self.reserve_function(
                body,
                "constructor",
                "constructor",
                FunctionKind::Constructor,
                Some(cid),
                false,
            );
            self.cur.path = saved;
            if let Some(c) = self.module.classes.get_mut(cid as usize) {
                c.methods.push(fid);
            }
            let extra = FnExtra {
                class: Some(cid),
                field_inits: inits,
                class_path: class_path.to_string(),
                ..FnExtra::default()
            };
            self.build_function(fid, body, extra);
        }
    }

    /// A member name that needs no evaluation, or `<computed>`.
    fn static_member_name(&mut self, key: Node<'_>) -> String {
        match key.kind() {
            "computed_property_name" => first_named(key)
                .and_then(|inner| self.const_key(inner))
                .unwrap_or_else(|| COMPUTED.to_string()),
            "string" => self.string_value(key),
            _ => self.text(key),
        }
    }

    /// The name of a method; a computed key is evaluated in the current function.
    fn method_name(&mut self, m: Node<'_>) -> String {
        match m.child_by_field_name("name") {
            Some(k) => match self.property_key(k) {
                EntryKey::Name { name } => name.to_string(),
                _ => COMPUTED.to_string(),
            },
            None => "<anonymous>".to_string(),
        }
    }

    fn method_kind(&self, m: Node<'_>, name: &str, in_class: bool) -> FunctionKind {
        let is_static = has_token(m, "static");
        if has_token(m, "get") {
            FunctionKind::Getter
        } else if has_token(m, "set") {
            FunctionKind::Setter
        } else if in_class && !is_static && name == "constructor" {
            FunctionKind::Constructor
        } else if is_static {
            FunctionKind::StaticMethod
        } else {
            FunctionKind::Method
        }
    }

    fn lower_method(
        &mut self,
        m: Node<'_>,
        cid: ClassId,
        class_path: &str,
        decorators: &[Node<'_>],
        extra: FnExtra<'_>,
    ) -> FuncId {
        let decorators: Vec<Decorator> = decorators
            .iter()
            .map(|d| self.lower_decorator(*d))
            .collect();
        let name = self.method_name(m);
        let kind = self.method_kind(m, &name, true);
        // An accessor may stand for any field when its name is not known.
        if matches!(kind, FunctionKind::Getter | FunctionKind::Setter)
            && name == COMPUTED
            && let Some(c) = self.module.classes.get_mut(cid as usize)
        {
            c.changes_attributes = true;
        }
        let param_decorators = self.lower_param_decorators(m);
        let saved = std::mem::replace(&mut self.cur.path, class_path.to_string());
        let (fid, _) = self.reserve_function(m, &name, &name, kind, Some(cid), false);
        self.cur.path = saved;
        if let Some(f) = self.module.functions.get_mut(fid as usize) {
            f.decorators = decorators.into();
        }
        if let Some(c) = self.module.classes.get_mut(cid as usize) {
            c.methods.push(fid);
        }
        let extra = FnExtra {
            param_decorators,
            ..extra
        };
        self.build_function(fid, m, extra);
        fid
    }

    /// A method of an object literal: a function value under its key.
    pub(crate) fn lower_object_method(
        &mut self,
        m: Node<'_>,
        prefix: &Option<String>,
    ) -> (EntryKey, ValueId) {
        let key = match m.child_by_field_name("name") {
            Some(k) => self.property_key(k),
            None => EntryKey::Name {
                name: "<anonymous>".into(),
            },
        };
        let name = match &key {
            EntryKey::Name { name } => name.clone(),
            _ => COMPUTED.into(),
        };
        let qual = match prefix {
            Some(p) => format!("{p}.{name}"),
            None => name.to_string(),
        };
        let kind = self.method_kind(m, &name, false);
        let (fid, value) = self.reserve_function(m, &name, &qual, kind, None, true);
        let value = match value {
            Some(v) => v,
            None => self.val(ValueKind::Func { func: fid }, m),
        };
        self.build_function(fid, m, FnExtra::default());
        (key, value)
    }

    /// A decorator: the value of its expression in the current function, and the call when
    /// the expression is a call (`@Get(":id")` -> text `Get`).
    pub(crate) fn lower_decorator(&mut self, d: Node<'_>) -> Decorator {
        let span = hunterkai_parse::span(&d);
        let Some(e) = first_named(d) else {
            let value = self.unknown_node("empty decorator", d);
            return Decorator {
                value,
                call: None,
                text: "".into(),
                span,
            };
        };
        let inner = unwrap_transparent(e);
        let is_call = inner.kind() == "call_expression";
        let text_node = if is_call {
            inner.child_by_field_name("function").unwrap_or(inner)
        } else {
            inner
        };
        let text = normalize_ws(&self.callee_text(text_node), TEXT_CAP);
        let value = self.expr(e);
        let call = match self.kind_of(value) {
            Some(ValueKind::Call { call }) if is_call => Some(*call),
            _ => None,
        };
        Decorator {
            value,
            call,
            text: text.into(),
            span,
        }
    }
}
