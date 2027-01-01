//! Function, lambda and class definitions, parameters and decorators.

use hunterkai_ir::{
    Arg, CallKind, Class, Decorator, Function, FunctionKind, Param, ParamKind, ValueId, ValueKind,
};
use hunterkai_parse::Node;

use super::field_stores::{FRAME_READERS, FRAME_VARIABLES, reads_frame};
use super::{BindMode, Lowerer, child_qual};
use crate::builder::{CallSpec, FnBuilder, SiteTarget};
use crate::env::Slot;
use crate::scope::{field, named_children};

/// A lowered decorator and the text of its whole expression (for the application call).
pub(crate) struct DecoratorInfo {
    dec: Decorator,
    full_text: String,
}

/// True for a name and for attributes of one (`app.jobs.Job`).
fn is_dotted_name(node: Node<'_>) -> bool {
    let mut cur = node;
    while cur.kind() == "attribute" {
        match field(cur, "object") {
            Some(object) => cur = object,
            None => return false,
        }
    }
    cur.kind() == "identifier"
}

/// A parameter node that declares a parameter (not `*` or `/`, not a syntax error).
fn is_param(p: Node<'_>) -> bool {
    matches!(
        p.kind(),
        "identifier"
            | "typed_parameter"
            | "default_parameter"
            | "typed_default_parameter"
            | "list_splat_pattern"
            | "dictionary_splat_pattern"
            | "tuple_pattern"
    )
}

/// The kind of a function defined directly in a class body, from its decorators and name.
fn method_kind(name: &str, decorators: &[DecoratorInfo]) -> FunctionKind {
    for d in decorators {
        match d.dec.text.as_str() {
            "staticmethod" => return FunctionKind::StaticMethod,
            "classmethod" => return FunctionKind::ClassMethod,
            "property" => return FunctionKind::Getter,
            t if t.ends_with(".setter") => return FunctionKind::Setter,
            t if t.ends_with(".getter") => return FunctionKind::Getter,
            _ => {}
        }
    }
    match name {
        "__init__" => FunctionKind::Constructor,
        // Implicit class methods.
        "__init_subclass__" | "__class_getitem__" => FunctionKind::ClassMethod,
        _ => FunctionKind::Method,
    }
}

impl Lowerer<'_> {
    /// `@d1 @d2(...) def/class ...`: decorators are evaluated top to bottom before the
    /// definition and applied bottom to top after it.
    pub(crate) fn decorated_definition(&mut self, node: Node<'_>) {
        let mut decorators = Vec::new();
        for c in named_children(node) {
            if c.kind() == "decorator" && !self.is_skipped(c) {
                decorators.push(self.decorator(c));
            }
        }
        match field(node, "definition") {
            Some(d) if d.kind() == "function_definition" && !self.is_skipped(d) => {
                self.function_definition(d, decorators);
            }
            Some(d) if d.kind() == "class_definition" && !self.is_skipped(d) => {
                self.class_definition(d, decorators);
            }
            _ => {}
        }
    }

    fn decorator(&mut self, node: Node<'_>) -> DecoratorInfo {
        let span = hunterkai_parse::span(&node);
        let Some(&e) = named_children(node).first() else {
            let value = self.unknown(node, "empty decorator", node.kind());
            return DecoratorInfo {
                dec: Decorator {
                    value,
                    call: None,
                    text: "".into(),
                    span,
                },
                full_text: String::new(),
            };
        };
        let value = self.expr(e);
        let call = match self.cur.kind_of(value) {
            Some(ValueKind::Call { call }) if e.kind() == "call" => Some(*call),
            _ => None,
        };
        let text_node = if e.kind() == "call" {
            field(e, "function").unwrap_or(e)
        } else {
            e
        };
        DecoratorInfo {
            dec: Decorator {
                value,
                call,
                text: self.expr_text(text_node).into(),
                span,
            },
            full_text: self.expr_text(e),
        }
    }

    /// Apply decorators bottom to top: each is a call of kind `Decorator` on the function or
    /// class object (or on the previous decorator's result).
    fn apply_decorators(&mut self, decorators: &[DecoratorInfo], object: ValueId) -> ValueId {
        let mut v = object;
        for d in decorators.iter().rev() {
            v = self.cur.call(CallSpec {
                callee: d.dec.value,
                receiver: None,
                method: None,
                args: vec![Arg {
                    value: v,
                    keyword: None,
                    spread: None,
                }],
                kind: CallKind::Decorator,
                text: d.full_text.clone(),
                span: d.dec.span,
            });
        }
        v
    }

    /// Use the names that the calls of an annotation get, a constructor that they run, and what
    /// reads the variables of a function. The function around the annotated definition runs the
    /// annotation, and the rest of the IR has its text alone.
    pub(super) fn note_annotation(&mut self, annotation: Node<'_>) {
        // Each with whether a call gets it.
        let mut stack = vec![(annotation, false)];
        while let Some((n, is_given)) = stack.pop() {
            let mut is_used = is_given && is_dotted_name(n) || self.gives_variables(n);
            match n.kind() {
                "call" => {
                    stack.extend(field(n, "arguments").map(|a| (a, true)));
                    let constructs =
                        |f| field(f, "attribute").is_some_and(|a| self.text(a) == "__init__");
                    stack.extend(field(n, "function").map(|f| (f, constructs(f))));
                }
                _ if is_used => {}
                "attribute" => stack.extend(field(n, "object").map(|o| (o, is_given))),
                "keyword_argument" => stack.extend(field(n, "value").map(|v| (v, is_given))),
                _ => {
                    let children = named_children(n).into_iter().rev();
                    stack.extend(children.map(|c| (c, is_given)));
                }
            }
            is_used &= !self.is_skipped(n);
            if is_used {
                let used = self.expr(n);
                self.cur.func.also_used.push(used);
            }
        }
    }

    /// True for what leads to the variables of a function: `eval`, `builtins.eval`,
    /// `frame.f_locals`, or the text in `getattr(frame, "f_locals")`.
    fn gives_variables(&self, node: Node<'_>) -> bool {
        let of_frame = |name: &str| FRAME_VARIABLES.contains(&name);
        match node.kind() {
            "string" => of_frame(self.text(node).trim_matches(['"', '\''])),
            "identifier" => FRAME_READERS.contains(&self.text(node).as_str()),
            _ => field(node, "attribute").is_some_and(|a| {
                let name = self.text(a);
                of_frame(&name) || FRAME_READERS.contains(&name.as_str())
            }),
        }
    }

    /// Default values, evaluated in the enclosing function where the definition runs, and what
    /// the annotations use there.
    fn param_defaults(&mut self, params: Option<Node<'_>>) -> Vec<Option<ValueId>> {
        let Some(params) = params else {
            return Vec::new();
        };
        let nodes: Vec<Node<'_>> = named_children(params)
            .into_iter()
            .filter(|p| is_param(*p) && !self.is_skipped(*p))
            .collect();
        let mut defaults = Vec::with_capacity(nodes.len());
        for p in nodes {
            let default = match p.kind() {
                "default_parameter" | "typed_default_parameter" => {
                    Some(self.expr_or_unknown(field(p, "value"), p))
                }
                _ => None,
            };
            if let Some(annotation) = field(p, "type") {
                self.note_annotation(annotation);
            }
            defaults.push(default);
        }
        defaults
    }

    /// Declare the parameters of the function being lowered and bind them.
    fn params(&mut self, params: Option<Node<'_>>, defaults: &[Option<ValueId>]) {
        let Some(params) = params else {
            return;
        };
        let method_like = matches!(
            self.cur.func.kind,
            FunctionKind::Method
                | FunctionKind::ClassMethod
                | FunctionKind::Constructor
                | FunctionKind::Getter
                | FunctionKind::Setter
        );
        let mut index = 0u32;
        let mut keyword_only = false;
        for p in named_children(params) {
            if p.kind() == "keyword_separator" {
                keyword_only = true;
                continue;
            }
            if !is_param(p) || self.is_skipped(p) {
                continue;
            }
            let plain = if keyword_only {
                ParamKind::KeywordOnly
            } else {
                ParamKind::Positional
            };
            let (target, kind, annotation) = match p.kind() {
                "typed_parameter" => {
                    let inner = named_children(p).first().copied();
                    let kind = match inner.map(|i| i.kind()) {
                        Some("list_splat_pattern") => ParamKind::VarArgs,
                        Some("dictionary_splat_pattern") => ParamKind::KwArgs,
                        _ => plain,
                    };
                    let target = match inner {
                        Some(i) if i.kind() == "identifier" => Some(i),
                        Some(i) => named_children(i).first().copied(),
                        None => None,
                    };
                    (target, kind, field(p, "type"))
                }
                "default_parameter" => (field(p, "name"), plain, None),
                "typed_default_parameter" => (field(p, "name"), plain, field(p, "type")),
                "list_splat_pattern" => {
                    (named_children(p).first().copied(), ParamKind::VarArgs, None)
                }
                "dictionary_splat_pattern" => {
                    (named_children(p).first().copied(), ParamKind::KwArgs, None)
                }
                _ => (Some(p), plain, None),
            };
            let kind = if method_like && index == 0 && kind == ParamKind::Positional {
                ParamKind::Receiver
            } else {
                kind
            };
            if kind == ParamKind::VarArgs {
                keyword_only = true;
            }
            let span = hunterkai_parse::span(&p);
            let param_index = self.cur.func.params.len() as u32;
            let value = self
                .cur
                .value(ValueKind::Param { param: param_index }, span);
            let name = match target {
                Some(t) if t.kind() == "identifier" => self.text(t),
                Some(t) => self.expr_text(t),
                None => String::new(),
            };
            let annotation = annotation.map(|a| self.type_ann(a));
            self.cur.func.params.push(Param {
                name: name.as_str().into(),
                index,
                kind,
                value,
                default: defaults.get(index as usize).copied().flatten(),
                annotation: annotation.map(Box::new),
                span,
            });
            match target {
                Some(t) if t.kind() == "identifier" => {
                    let sym = self.intern(&name);
                    self.cur.write(sym, Some(Slot::Val(value)));
                }
                // A Python 2 tuple parameter: its names unpack the argument.
                Some(t) if t.kind() == "tuple_pattern" => {
                    self.assign(t, value, BindMode::Normal, None);
                }
                _ => {}
            }
            index += 1;
        }
    }

    /// The statements of a definition's body.
    fn body_nodes<'t>(&self, node: Node<'t>) -> Vec<Node<'t>> {
        field(node, "body")
            .filter(|b| !self.is_skipped(*b))
            .map(named_children)
            .unwrap_or_default()
    }

    // Definitions recurse through the lowering of their bodies. Their setup and teardown live
    // in separate non-inlined functions so the frames on the recursive path stay small.

    /// `def name(params) -> ret: body`.
    pub(crate) fn function_definition(&mut self, node: Node<'_>, decorators: Vec<DecoratorInfo>) {
        let params = self.params_node(node);
        let defaults = self.param_defaults(params);
        if let Some(returned) = field(node, "return_type") {
            self.note_annotation(returned);
        }
        self.enter_function(node, params, &decorators);
        self.params(params, &defaults);
        let body = self.body_nodes(node);
        self.stmts(&body);
        if self.cur.reachable {
            self.cur.func.ends_without_value();
        }
        self.find_replaced_stores(node);
        self.leave_function(node, decorators);
    }

    /// The parameter list of a definition or lambda (none when it is a syntax error).
    fn params_node<'t>(&self, node: Node<'t>) -> Option<Node<'t>> {
        field(node, "parameters").filter(|p| !self.is_skipped(*p))
    }

    /// Create the function object in the enclosing function and start lowering the new
    /// function. Its parameter defaults were lowered before, in the enclosing function.
    #[inline(never)]
    fn enter_function(
        &mut self,
        node: Node<'_>,
        params: Option<Node<'_>>,
        decorators: &[DecoratorInfo],
    ) {
        let span = hunterkai_parse::span(&node);
        let name = field(node, "name")
            .map(|n| self.text(n))
            .unwrap_or_else(|| "<anonymous>".into());
        let is_async = node.child(0).is_some_and(|c| c.kind() == "async");
        let return_annotation = field(node, "return_type").map(|t| self.type_ann(t));
        let in_class = self.cur.func.kind == FunctionKind::ClassBody;
        let kind = if in_class {
            method_kind(&name, decorators)
        } else {
            FunctionKind::Function
        };
        let fid = self.alloc_function();
        let qualname = self
            .func_quals
            .unique(child_qual(&self.cur.func.qualname, &name));
        let func_value = self.cur.value(ValueKind::Func { func: fid }, span);
        if in_class {
            self.cur.methods.push(fid);
        }
        let func = Function {
            name: name.into(),
            qualname: qualname.into(),
            kind,
            class: if in_class { self.cur.func.class } else { None },
            parent: Some(self.cur.fid),
            def_value: Some(func_value),
            decorators: decorators.iter().map(|d| d.dec.clone()).collect(),
            return_annotation: return_annotation.map(Box::new),
            is_async,
            span,
            ..Default::default()
        };
        let body = self.body_nodes(node);
        let scope = self.scope_of(params, &body);
        let func = Function {
            is_generator: scope.has_yield,
            ..func
        };
        self.push_builder(Box::new(FnBuilder::new(fid, func, scope)));
    }

    /// Finish the function, apply its decorators and bind its name.
    #[inline(never)]
    fn leave_function(&mut self, node: Node<'_>, decorators: Vec<DecoratorInfo>) {
        let Some(b) = self.pop_builder() else {
            return;
        };
        let fid = b.fid;
        let func_value = b.func.def_value;
        self.store_function(b);
        let Some(func_value) = func_value else {
            return;
        };
        let object = self.apply_decorators(&decorators, func_value);
        if let Some(n) = field(node, "name") {
            let name = self.text(n);
            let sym = self.intern(&name);
            self.bind_name(
                sym,
                object,
                hunterkai_parse::span(&n),
                SiteTarget::Function(fid),
                None,
            );
        }
    }

    /// `lambda params: body`.
    pub(crate) fn lambda(&mut self, node: Node<'_>) -> ValueId {
        let params = self.params_node(node);
        let defaults = self.param_defaults(params);
        let func_value = self.enter_lambda(node, params);
        self.params(params, &defaults);
        let v = self.expr_or_unknown(field(node, "body"), node);
        self.cur.func.returns.push(v);
        if let Some(b) = self.pop_builder() {
            self.store_function(b);
        }
        func_value
    }

    /// Create the lambda's function object and start lowering it.
    #[inline(never)]
    fn enter_lambda(&mut self, node: Node<'_>, params: Option<Node<'_>>) -> ValueId {
        let span = hunterkai_parse::span(&node);
        let fid = self.alloc_function();
        let qualname = self
            .func_quals
            .unique(child_qual(&self.cur.func.qualname, "<lambda>"));
        let func_value = self.cur.value(ValueKind::Func { func: fid }, span);
        let func = Function {
            name: "<lambda>".into(),
            qualname: qualname.into(),
            kind: FunctionKind::Lambda,
            parent: Some(self.cur.fid),
            def_value: Some(func_value),
            span,
            ..Default::default()
        };
        let body: Vec<Node<'_>> = field(node, "body").into_iter().collect();
        let scope = self.scope_of(params, &body);
        let func = Function {
            is_generator: scope.has_yield,
            ..func
        };
        self.push_builder(Box::new(FnBuilder::new(fid, func, scope)));
        func_value
    }

    /// `class Name(bases): body`. The body is its own function of kind `ClassBody`.
    pub(crate) fn class_definition(&mut self, node: Node<'_>, decorators: Vec<DecoratorInfo>) {
        let bases = self.class_bases(node);
        let cid = self.enter_class(node);
        let body = self.body_nodes(node);
        self.stmts(&body);
        self.leave_class(node, cid, bases, decorators);
    }

    /// Base-class expressions; keywords such as `metaclass=M` are used but are not bases.
    #[inline(never)]
    fn class_bases(&mut self, node: Node<'_>) -> Vec<ValueId> {
        let mut bases = Vec::new();
        let Some(sc) = field(node, "superclasses").filter(|s| !self.is_skipped(*s)) else {
            return bases;
        };
        for a in named_children(sc) {
            match a.kind() {
                "keyword_argument" => {
                    let value = self.expr_or_unknown(field(a, "value"), a);
                    self.cur.func.also_used.push(value);
                }
                "dictionary_splat" => {
                    let inner = named_children(a).first().copied();
                    let values = self.expr_or_unknown(inner, a);
                    self.cur.func.also_used.push(values);
                }
                "list_splat" => {
                    let inner = named_children(a).first().copied();
                    bases.push(self.expr_or_unknown(inner, a));
                }
                _ => bases.push(self.expr(a)),
            }
        }
        bases
    }

    /// `class C(Base, metaclass=Meta)`, or keywords unpacked from a dict, which may name one.
    fn has_metaclass(&self, node: Node<'_>) -> bool {
        field(node, "superclasses")
            .map(named_children)
            .unwrap_or_default()
            .into_iter()
            .any(|a| match a.kind() {
                "keyword_argument" => field(a, "name").is_some_and(|n| self.text(n) == "metaclass"),
                k => k == "dictionary_splat",
            })
    }

    #[inline(never)]
    fn enter_class(&mut self, node: Node<'_>) -> u32 {
        let span = hunterkai_parse::span(&node);
        let name = field(node, "name")
            .map(|n| self.text(n))
            .unwrap_or_else(|| "<anonymous>".into());
        let cid = self.classes.len() as u32;
        let qualname = self
            .class_quals
            .unique(child_qual(&self.cur.func.qualname, &name));
        self.classes.push(Class {
            name: name.as_str().into(),
            qualname: qualname.as_str().into(),
            def_func: self.cur.fid,
            span,
            ..Default::default()
        });
        let fid = self.alloc_function();
        let body_func = Function {
            name: name.into(),
            qualname: self.func_quals.unique(qualname).into(),
            kind: FunctionKind::ClassBody,
            class: Some(cid),
            parent: Some(self.cur.fid),
            span,
            ..Default::default()
        };
        let body = self.body_nodes(node);
        let scope = self.scope_of(None, &body);
        self.push_builder(Box::new(FnBuilder::new(fid, body_func, scope)));
        cid
    }

    /// Finish the class body, create the class object, apply decorators and bind the name.
    #[inline(never)]
    fn leave_class(
        &mut self,
        node: Node<'_>,
        cid: u32,
        bases: Vec<ValueId>,
        decorators: Vec<DecoratorInfo>,
    ) {
        let mut changes_attributes = self.has_metaclass(node);
        let (fields, methods) = match self.pop_builder() {
            Some(b) => {
                let fields = super::finish::class_fields(&b, &self.names);
                let methods = b.methods.clone();
                changes_attributes |= reads_frame(&b.func);
                self.store_function(b);
                (fields, methods)
            }
            None => (Vec::new(), Vec::new()),
        };
        let span = hunterkai_parse::span(&node);
        let class_value = self.cur.value(ValueKind::Class { class: cid }, span);
        let object = self.apply_decorators(&decorators, class_value);
        if let Some(class) = self.classes.get_mut(cid as usize) {
            class.bases = bases;
            class.methods = methods;
            class.decorators = decorators.into_iter().map(|d| d.dec).collect();
            class.fields = fields;
            class.changes_attributes = changes_attributes;
        }
        if let Some(n) = field(node, "name") {
            let name = self.text(n);
            let sym = self.intern(&name);
            self.bind_name(
                sym,
                object,
                hunterkai_parse::span(&n),
                SiteTarget::Class(cid),
                None,
            );
        }
    }
}
