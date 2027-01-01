//! Functions: reservation, parameters, bodies and naming.
//!
//! A function gets its `FuncId` (and, for expressions and declarations, its `Func` value in the
//! parent) when it is reserved. Its body is lowered later in the same pass: right away for
//! expressions, at the declaration for hoisted declarations.

use hunterkai_ir::{
    ClassField, ClassId, ContainerKind, Entry, EntryKey, FuncId, Function, FunctionKind, Param,
    ParamDecorator, ParamKind, StoreTarget, ValueId, ValueKind,
};
use hunterkai_parse::Node;

use crate::lowerer::{Bind, FnHint, Lowerer};
use crate::syntax::{has_token, named_children};
use crate::text::{PATTERN_NAME_CAP, normalize_ws};

/// Extra work when building a function.
#[derive(Default)]
pub(crate) struct FnExtra<'t> {
    /// Constructors: the class whose fields parameter properties and initialisers define.
    pub class: Option<ClassId>,
    /// Constructors: instance fields with initialisers, as (value node, field index).
    pub field_inits: Vec<(Node<'t>, usize, String)>,
    /// Constructors: the class's qualified-name path (field initialiser functions are named
    /// after the class, not the constructor).
    pub class_path: String,
    /// Decorators of parameters, already lowered in the parent.
    pub param_decorators: Vec<ParamDecorator>,
    /// A named function expression sees its own name, bound to its `Func` value.
    pub self_name: Option<(String, ValueId)>,
}

impl Lowerer<'_> {
    /// Reserve a function: its `FuncId`, a unique qualified name and, when `make_value`, its
    /// `Func` value in the current function.
    pub(crate) fn reserve_function(
        &mut self,
        node: Node<'_>,
        name: &str,
        qual_local: &str,
        kind: FunctionKind,
        class: Option<ClassId>,
        make_value: bool,
    ) -> (FuncId, Option<ValueId>) {
        let fid = crate::to_id(self.module.functions.len());
        let path = self.unique_path(qual_local);
        let qualname = self.qualname(&path);
        let def_value = make_value.then(|| self.val(ValueKind::Func { func: fid }, node));
        let is_generator = matches!(
            node.kind(),
            "generator_function" | "generator_function_declaration"
        ) || (node.kind() == "method_definition" && has_token(node, "*"));
        self.module.functions.push(Function {
            name: name.into(),
            qualname: qualname.into(),
            kind,
            class,
            parent: Some(self.cur.id),
            def_value,
            is_async: has_token(node, "async"),
            is_generator,
            span: hunterkai_parse::span(&node),
            ..Default::default()
        });
        (fid, def_value)
    }

    /// A function or arrow expression: reserve, build, return its `Func` value.
    pub(crate) fn lower_function_expr(&mut self, node: Node<'_>, hint: FnHint) -> ValueId {
        let own = node.child_by_field_name("name").map(|n| self.text(n));
        let arrow = node.kind() == "arrow_function";
        let anon = if arrow { "<arrow>" } else { "<anonymous>" };
        let name = own
            .clone()
            .or_else(|| hint.name.clone())
            .unwrap_or_else(|| anon.to_string());
        let qual = own
            .clone()
            .or(hint.qual)
            .or(hint.name)
            .unwrap_or_else(|| anon.to_string());
        let kind = if arrow {
            FunctionKind::Arrow
        } else {
            FunctionKind::Function
        };
        let (fid, value) = self.reserve_function(node, &name, &qual, kind, None, true);
        let value = match value {
            Some(v) => v,
            None => self.val(ValueKind::Func { func: fid }, node),
        };
        let extra = FnExtra {
            self_name: own.map(|n| (n, value)),
            ..FnExtra::default()
        };
        self.enter_function(fid);
        self.build_body(node, extra);
        self.exit_function();
        value
    }

    /// Lower the parameters and body of a reserved function.
    pub(crate) fn build_function(&mut self, fid: FuncId, node: Node<'_>, extra: FnExtra<'_>) {
        self.enter_function(fid);
        self.build_body(node, extra);
        self.exit_function();
    }

    fn build_body(&mut self, node: Node<'_>, extra: FnExtra<'_>) {
        self.cur.func.param_decorators = extra.param_decorators.into();
        self.lower_params(node, extra.class);
        if let Some((own, value)) = extra.self_name
            && self.cur.env.lookup(&own).is_none()
        {
            // A named function expression sees its own name (unless a parameter shadows it);
            // a read captures its `Func` value in the parent.
            let parent = self.outer.last().map_or(0, |b| b.id);
            self.cur
                .env
                .declare(&own, crate::env::SlotKind::SelfRef(parent, value), 0);
        }
        if let Some(rt) = node.child_by_field_name("return_type") {
            self.cur.func.return_annotation = Some(self.type_ann(rt).into());
        }
        if !self.cur.is_arrow && self.mentions_arguments(node) {
            self.bind_arguments(node);
        }
        let body = node.child_by_field_name("body");
        let inits: Vec<Node<'_>> = extra.field_inits.iter().map(|(n, ..)| *n).collect();
        // Instance field initialisers run at the start of the constructor.
        if let Some(class) = extra.class {
            for (value_node, field, name) in extra.field_inits {
                let saved = std::mem::replace(&mut self.cur.path, extra.class_path.clone());
                let v = self.expr_hinted(value_node, FnHint::named(&name));
                self.cur.path = saved;
                let this = self.val(ValueKind::This, value_node);
                self.store(
                    StoreTarget::Field {
                        base: this,
                        name: name.into(),
                    },
                    v,
                    false,
                    hunterkai_parse::span(&value_node),
                );
                let fid = self.cur.id;
                if let Some(f) = self
                    .module
                    .classes
                    .get_mut(class as usize)
                    .and_then(|c| c.fields.get_mut(field))
                {
                    f.value = Some((fid, v));
                }
            }
        }
        match body {
            Some(b) if b.kind() == "statement_block" => {
                if self.is_cut(b) {
                    return;
                }
                let stmts = named_children(b);
                self.hoist_vars(&stmts);
                self.hoist_block(&stmts);
                self.stmts(stmts);
                if self.cur.reachable {
                    self.cur.func.ends_without_value();
                }
            }
            Some(e) => {
                let v = self.expr(e);
                self.cur.func.returns.push(v);
            }
            None => {}
        }
        self.find_replaced_stores(node, &inits);
    }

    /// The parameter nodes of a function, as (parameter node, binding pattern), skipping the
    /// TypeScript `this` parameter (not an argument).
    pub(crate) fn param_nodes<'t>(&self, node: Node<'t>) -> Vec<(Node<'t>, Node<'t>)> {
        let mut out = Vec::new();
        if let Some(p) = node.child_by_field_name("parameter") {
            out.push((p, p));
        }
        let Some(params) = node.child_by_field_name("parameters") else {
            return out;
        };
        for p in named_children(params) {
            if self.is_cut(p) {
                continue;
            }
            let pattern = match p.kind() {
                "required_parameter" | "optional_parameter" => p
                    .child_by_field_name("pattern")
                    .or_else(|| p.child_by_field_name("name")),
                "assignment_pattern" => p.child_by_field_name("left"),
                "ERROR" => None,
                _ => Some(p),
            };
            let Some(pattern) = pattern else {
                continue;
            };
            if pattern.kind() == "this" {
                continue;
            }
            out.push((p, pattern));
        }
        out
    }

    /// Lower the decorators of each parameter in the current (parent) function.
    pub(crate) fn lower_param_decorators(&mut self, node: Node<'_>) -> Vec<ParamDecorator> {
        let mut out = Vec::new();
        for (i, (p, _)) in self.param_nodes(node).into_iter().enumerate() {
            for d in crate::syntax::field_children(p, "decorator") {
                let decorator = self.lower_decorator(d);
                out.push(ParamDecorator {
                    param: crate::to_id(i),
                    decorator,
                });
            }
        }
        out
    }

    fn lower_params(&mut self, node: Node<'_>, class: Option<ClassId>) {
        for (index, (p, pattern)) in self.param_nodes(node).into_iter().enumerate() {
            let (default, ty) = match p.kind() {
                "required_parameter" | "optional_parameter" => (
                    p.child_by_field_name("value"),
                    p.child_by_field_name("type"),
                ),
                "assignment_pattern" => (p.child_by_field_name("right"), None),
                _ => (None, None),
            };
            let (kind, inner) = if pattern.kind() == "rest_pattern" {
                (ParamKind::VarArgs, crate::syntax::first_named(pattern))
            } else {
                (ParamKind::Positional, Some(pattern))
            };
            let Some(inner) = inner else {
                continue;
            };
            let raw = self.text(inner);
            let name = if inner.kind() == "identifier" {
                raw
            } else {
                normalize_ws(&raw, PATTERN_NAME_CAP)
            };
            let pv = self.val(
                ValueKind::Param {
                    param: crate::to_id(self.cur.func.params.len()),
                },
                p,
            );
            let dv = default.map(|d| self.expr_hinted(d, FnHint::named(&name)));
            let local = match dv {
                Some(d) => self.val(
                    ValueKind::Select {
                        inputs: vec![pv, d],
                    },
                    p,
                ),
                None => pv,
            };
            self.bind_pattern(inner, local, Bind::Param);
            let annotation = ty.map(|t| self.type_ann(t));
            if let Some(class) = class
                && is_parameter_property(p)
                && inner.kind() == "identifier"
            {
                // TypeScript parameter property: `constructor(private db: Db)` stores `this.db`.
                let this = self.val(ValueKind::This, p);
                self.store(
                    StoreTarget::Field {
                        base: this,
                        name: name.as_str().into(),
                    },
                    local,
                    false,
                    hunterkai_parse::span(&p),
                );
                let fid = self.cur.id;
                if let Some(c) = self.module.classes.get_mut(class as usize) {
                    c.fields.push(ClassField {
                        name: name.as_str().into(),
                        value: Some((fid, local)),
                        is_static: false,
                        annotation: annotation.clone(),
                        span: hunterkai_parse::span(&p),
                    });
                }
            }
            self.cur.func.params.push(Param {
                name: name.into(),
                index: crate::to_id(index),
                kind,
                value: pv,
                default: dv,
                annotation: annotation.map(Box::new),
                span: hunterkai_parse::span(&p),
            });
        }
    }

    /// True when the function's text mentions `arguments` (cheap over-approximation).
    fn mentions_arguments(&self, node: Node<'_>) -> bool {
        let Some(body) = node.child_by_field_name("body") else {
            return false;
        };
        let bytes = self
            .src
            .get(body.start_byte()..body.end_byte())
            .unwrap_or(&[]);
        memchr::memmem::find(bytes, b"arguments").is_some()
    }

    /// Bind `arguments` to an array of the parameters (unless a parameter has that name).
    fn bind_arguments(&mut self, node: Node<'_>) {
        if self.cur.env.lookup("arguments").is_some() {
            return;
        }
        let entries: Vec<Entry> = self
            .cur
            .func
            .params
            .iter()
            .map(|p| Entry {
                key: (p.kind == ParamKind::VarArgs).then_some(EntryKey::Spread),
                value: p.value,
            })
            .collect();
        let span_node = node.child_by_field_name("body").unwrap_or(node);
        let v = self.val(
            ValueKind::Container {
                container: ContainerKind::Array,
                entries,
            },
            span_node,
        );
        let slot = self
            .cur
            .env
            .declare("arguments", crate::env::SlotKind::Local, 0);
        self.cur.env.set(slot, v);
    }
}

/// A TypeScript constructor parameter with an accessibility modifier or `readonly`.
fn is_parameter_property(p: Node<'_>) -> bool {
    if !matches!(p.kind(), "required_parameter" | "optional_parameter") {
        return false;
    }
    let mut c = p.walk();
    p.children(&mut c).any(|n| {
        matches!(n.kind(), "accessibility_modifier" | "override_modifier")
            || (!n.is_named() && n.kind() == "readonly")
    })
}
