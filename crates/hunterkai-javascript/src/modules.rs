//! Imports, exports, `require`, enums and namespaces.
//!
//! * ES imports bind their local names to `Import` values in the module body (hoisted).
//!   Type-only imports are kept: annotation names resolve through them.
//! * `require("m")` with a constant specifier is an import wherever it appears:
//!   `const x = require("m")` is a `Require` import of `x`; `const { a, b: c } = require("m")`
//!   and `const a = require("m").a` are `Member` imports; a `require` used inline is an import
//!   with an empty local name. Its value is an `Import` value of the function it appears in.
//! * Exports: ES export forms, `module.exports = ...`, `module.exports.x = ...`,
//!   `exports.x = ...` and `Object.assign(module.exports, {...})` in the module body. An object
//!   literal exported whole also exports each of its constant keys.
//! * A `node:` prefix is removed from module specifiers.

use hunterkai_ir::{
    ContainerKind, Entry, EntryKey, Export, ExportTarget, Import, ImportKind, Text, ValueId,
    ValueKind,
};
use hunterkai_parse::Node;

use crate::lowerer::{Bind, FnHint, Lowerer};
use crate::stmt::DeclKind;
use crate::syntax::{field_children, first_named, has_token, named_children, unwrap_transparent};
use crate::text::module_specifier;

/// What a CommonJS assignment target exports.
pub(crate) enum CjsExport {
    /// `module.exports = ...`
    Whole,
    /// `module.exports.x = ...`, `exports.x = ...`
    Named(String),
}

impl Lowerer<'_> {
    // ----- require -----------------------------------------------------------------------

    /// The module of `require("m")` (constant specifier, one argument), if `node` is one.
    pub(crate) fn require_spec(&mut self, node: Node<'_>) -> Option<String> {
        let node = unwrap_transparent(node);
        if node.kind() != "call_expression" || self.is_cut(node) {
            return None;
        }
        let f = node.child_by_field_name("function")?;
        if f.kind() != "identifier" || self.text(f) != "require" {
            return None;
        }
        let args = node.child_by_field_name("arguments")?;
        if args.kind() != "arguments" {
            return None;
        }
        match named_children(args).as_slice() {
            [only] if matches!(only.kind(), "string" | "template_string") => {
                self.const_key(*only).map(|m| module_specifier(&m))
            }
            _ => None,
        }
    }

    /// `require("m").name` (or `require("m")["name"]`): the module and the member.
    fn require_member_spec(&mut self, node: Node<'_>) -> Option<(String, String)> {
        let node = unwrap_transparent(node);
        let member = match node.kind() {
            "member_expression" => {
                let p = node.child_by_field_name("property")?;
                self.text(p)
            }
            "subscript_expression" => {
                let i = node.child_by_field_name("index")?;
                self.const_key(i)?
            }
            _ => return None,
        };
        let module = self.require_spec(node.child_by_field_name("object")?)?;
        Some((module, member))
    }

    /// Record an import and return its `Import` value in the current function.
    pub(crate) fn import_value(
        &mut self,
        node: Node<'_>,
        local: &str,
        member: Option<String>,
        kind: ImportKind,
        module: String,
    ) -> ValueId {
        let id = crate::to_id(self.module.imports.len());
        self.module.imports.push(Import {
            local: local.into(),
            module: module.into(),
            member: member.map(Text::from),
            kind,
            func: self.cur.id,
            span: hunterkai_parse::span(&node),
        });
        self.val(ValueKind::Import { import: id }, node)
    }

    /// `x = require("m")` or `x = require("m").y` assigned to a plain name: the import value.
    pub(crate) fn require_binding(&mut self, init: Node<'_>, local: &str) -> Option<ValueId> {
        let init = unwrap_transparent(init);
        if let Some(module) = self.require_spec(init) {
            return Some(self.import_value(init, local, None, ImportKind::Require, module));
        }
        let (module, member) = self.require_member_spec(init)?;
        Some(self.import_value(init, local, Some(member), ImportKind::Member, module))
    }

    /// Declarators initialised by `require`: binds the pattern itself and returns the value.
    pub(crate) fn require_declarator(
        &mut self,
        pattern: Node<'_>,
        init: Node<'_>,
        kind: DeclKind,
    ) -> Option<ValueId> {
        let how = kind.bind();
        let span = hunterkai_parse::span(&pattern);
        match pattern.kind() {
            "identifier" => {
                let name = self.text(pattern);
                let v = self.require_binding(init, &name)?;
                self.bind_name(&name, v, how, span);
                Some(v)
            }
            "object_pattern" => {
                let init_u = unwrap_transparent(init);
                if let Some(module) = self.require_spec(init_u) {
                    return Some(self.require_destructure(pattern, init_u, module, how));
                }
                let (module, member) = self.require_member_spec(init_u)?;
                let v = self.import_value(init_u, "", Some(member), ImportKind::Member, module);
                self.bind_pattern(pattern, v, how);
                Some(v)
            }
            _ => None,
        }
    }

    /// `const { a, b: c, d = 1, ...rest } = require("m")`: one member import per property.
    /// Returns the value standing for the whole module.
    fn require_destructure(
        &mut self,
        pattern: Node<'_>,
        call: Node<'_>,
        module: String,
        how: Bind,
    ) -> ValueId {
        let mut first = None;
        for child in named_children(pattern) {
            if self.is_cut(child) {
                continue;
            }
            let span = hunterkai_parse::span(&child);
            match child.kind() {
                "shorthand_property_identifier_pattern" => {
                    let name = self.text(child);
                    let v = self.import_value(
                        child,
                        &name,
                        Some(name.clone()),
                        ImportKind::Member,
                        module.clone(),
                    );
                    first.get_or_insert(v);
                    self.bind_name(&name, v, how, span);
                }
                "object_assignment_pattern" => {
                    let Some(left) = child.child_by_field_name("left") else {
                        continue;
                    };
                    if left.kind() != "shorthand_property_identifier_pattern" {
                        continue;
                    }
                    let name = self.text(left);
                    let v = self.import_value(
                        child,
                        &name,
                        Some(name.clone()),
                        ImportKind::Member,
                        module.clone(),
                    );
                    first.get_or_insert(v);
                    let local = match child.child_by_field_name("right") {
                        Some(r) => {
                            let d = self.expr_hinted(r, FnHint::named(&name));
                            self.val(ValueKind::Select { inputs: vec![v, d] }, child)
                        }
                        None => v,
                    };
                    self.bind_name(&name, local, how, span);
                }
                "pair_pattern" => {
                    let key = child.child_by_field_name("key");
                    let value = child.child_by_field_name("value");
                    let (Some(key), Some(value)) = (key, value) else {
                        continue;
                    };
                    let member = match self.property_key(key) {
                        EntryKey::Name { name } => name,
                        _ => {
                            // A computed key: the whole module, then an index read.
                            let m = self.import_value(
                                child,
                                "",
                                None,
                                ImportKind::Require,
                                module.clone(),
                            );
                            first.get_or_insert(m);
                            self.bind_pattern(value, m, how);
                            continue;
                        }
                    };
                    let local = if value.kind() == "identifier" {
                        self.text(value)
                    } else {
                        String::new()
                    };
                    let v = self.import_value(
                        child,
                        &local,
                        Some(member.to_string()),
                        ImportKind::Member,
                        module.clone(),
                    );
                    first.get_or_insert(v);
                    self.bind_pattern(value, v, how);
                }
                "rest_pattern" => {
                    let m = self.import_value(child, "", None, ImportKind::Require, module.clone());
                    first.get_or_insert(m);
                    let rest = self.val(
                        ValueKind::Container {
                            container: ContainerKind::Object,
                            entries: vec![Entry {
                                key: Some(EntryKey::Spread),
                                value: m,
                            }],
                        },
                        child,
                    );
                    if let Some(inner) = first_named(child) {
                        self.bind_pattern(inner, rest, how);
                    }
                }
                _ => {}
            }
        }
        match first {
            Some(v) => v,
            None => self.import_value(call, "", None, ImportKind::Require, module),
        }
    }

    // ----- ES imports --------------------------------------------------------------------

    /// `import ... from "m"`, `import "m"`, and TypeScript `import x = require("m")`.
    pub(crate) fn lower_import(&mut self, node: Node<'_>) {
        let source = node.child_by_field_name("source");
        let module = match source {
            Some(s) => {
                let m = self.string_value(s);
                module_specifier(&m)
            }
            None => String::new(),
        };
        let first = self.module.imports.len();
        let types_only = has_token(node, "type");
        let mut bound = false;
        for c in named_children(node) {
            match c.kind() {
                "import_clause" => {
                    for part in named_children(c) {
                        match part.kind() {
                            "identifier" => {
                                let local = self.text(part);
                                self.bind_import(part, &local, None, ImportKind::Default, &module);
                                bound = true;
                            }
                            "namespace_import" => {
                                if let Some(id) = first_named(part) {
                                    let local = self.text(id);
                                    self.bind_import(
                                        part,
                                        &local,
                                        None,
                                        ImportKind::Namespace,
                                        &module,
                                    );
                                    bound = true;
                                }
                            }
                            "named_imports" => {
                                for spec in named_children(part) {
                                    if spec.kind() != "import_specifier" {
                                        continue;
                                    }
                                    let Some(name) = spec.child_by_field_name("name") else {
                                        continue;
                                    };
                                    let imported = if name.kind() == "string" {
                                        self.string_value(name)
                                    } else {
                                        self.text(name)
                                    };
                                    let local = match spec.child_by_field_name("alias") {
                                        Some(a) => self.text(a),
                                        None => imported.clone(),
                                    };
                                    if imported == "default" {
                                        self.bind_import(
                                            spec,
                                            &local,
                                            None,
                                            ImportKind::Default,
                                            &module,
                                        );
                                    } else {
                                        self.bind_import(
                                            spec,
                                            &local,
                                            Some(imported),
                                            ImportKind::Member,
                                            &module,
                                        );
                                    }
                                    bound = true;
                                    if !types_only && has_token(spec, "type") {
                                        let id = self.module.imports.len().saturating_sub(1);
                                        self.module.type_only_imports.push(crate::to_id(id));
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                "import_require_clause" => {
                    let local = first_named(c).map(|i| self.text(i)).unwrap_or_default();
                    let m = c
                        .child_by_field_name("source")
                        .map(|s| self.string_value(s))
                        .map(|m| module_specifier(&m))
                        .unwrap_or_default();
                    self.bind_import(c, &local, None, ImportKind::Require, &m);
                    bound = true;
                }
                _ => {}
            }
        }
        if !bound && source.is_some() {
            // `import "m"`: a side-effect import binds nothing.
            self.import_value(node, "", None, ImportKind::Module, module);
        }
        if types_only {
            let ids = (first..self.module.imports.len()).map(crate::to_id);
            self.module.type_only_imports.extend(ids);
        }
    }

    fn bind_import(
        &mut self,
        node: Node<'_>,
        local: &str,
        member: Option<String>,
        kind: ImportKind,
        module: &str,
    ) {
        let v = self.import_value(node, local, member, kind, module.to_string());
        if !local.is_empty() {
            self.bind_name(local, v, Bind::Lexical, hunterkai_parse::span(&node));
        }
    }

    /// TypeScript `import X = A.B.C;`: `X` names the value of `A.B.C`.
    pub(crate) fn lower_import_alias(&mut self, node: Node<'_>) {
        let kids = named_children(node);
        let (Some(name), Some(target)) = (kids.first(), kids.get(1)) else {
            return;
        };
        let local = self.text(*name);
        let v = self.qualified_value(*target);
        self.bind_name(&local, v, Bind::Lexical, hunterkai_parse::span(&node));
    }

    /// The value of a dotted name written as `nested_identifier` (`A.B.C`).
    fn qualified_value(&mut self, node: Node<'_>) -> ValueId {
        let mut segments = Vec::new();
        let mut cur = node;
        while cur.kind() == "nested_identifier" && segments.len() < 64 {
            if let Some(p) = cur.child_by_field_name("property") {
                segments.push(self.text(p));
            }
            match cur.child_by_field_name("object") {
                Some(o) => cur = o,
                None => break,
            }
        }
        let mut v = match cur.kind() {
            "identifier" => {
                let name = self.text(cur);
                self.read_name(&name, cur)
            }
            _ => self.expr(cur),
        };
        for name in segments.into_iter().rev() {
            v = self.val(
                ValueKind::Field {
                    base: v,
                    name: name.into(),
                },
                node,
            );
        }
        v
    }

    // ----- exports -----------------------------------------------------------------------

    fn push_export(&mut self, name: String, target: ExportTarget, node: Node<'_>) {
        if let Some(ns) = self.namespaces.last_mut() {
            // Inside a TypeScript namespace: a member of the namespace object.
            if let ExportTarget::Local { name: local } = &target {
                ns.push(local.to_string());
            }
            return;
        }
        if !self.outer.is_empty() {
            return;
        }
        self.module.exports.push(Export {
            name: name.into(),
            target,
            span: hunterkai_parse::span(&node),
        });
    }

    /// Export what another module exports, for the compiler alone when `types` says so.
    fn re_export(&mut self, name: String, module: &str, types: bool, node: Node<'_>) {
        let at = self.module.exports.len();
        let target = ExportTarget::ReExport {
            module: module.into(),
            member: None,
        };
        self.push_export(name, target, node);
        if types && self.module.exports.len() > at {
            self.module.type_only_exports.push(crate::to_id(at));
        }
    }

    /// ES `export` statements (and TypeScript `export =`).
    pub(crate) fn lower_export(&mut self, node: Node<'_>) {
        let decorators = field_children(node, "decorator");
        let is_default = has_token(node, "default");
        let type_only = has_token(node, "type") || self.is_type_star(node);
        if let Some(decl) = node.child_by_field_name("declaration") {
            let names = self.lower_exported_declaration(decl, &decorators);
            for name in names {
                let exported = if is_default {
                    "default".to_string()
                } else {
                    name.clone()
                };
                self.push_export(exported, ExportTarget::Local { name: name.into() }, node);
            }
            return;
        }
        if let Some(value) = node.child_by_field_name("value") {
            let v = self.expr_hinted(value, FnHint::named("default"));
            self.push_export(
                "default".to_string(),
                ExportTarget::Value { value: v },
                node,
            );
            return;
        }
        let source = node
            .child_by_field_name("source")
            .map(|s| self.string_value(s))
            .map(|m| module_specifier(&m));
        let mut handled = false;
        for c in named_children(node) {
            match c.kind() {
                "export_clause" => {
                    handled = true;
                    if type_only {
                        continue;
                    }
                    for spec in named_children(c) {
                        if spec.kind() != "export_specifier" || has_token(spec, "type") {
                            continue;
                        }
                        let Some(name_node) = spec.child_by_field_name("name") else {
                            continue;
                        };
                        let name = self.export_name(name_node);
                        let exported = match spec.child_by_field_name("alias") {
                            Some(a) => self.export_name(a),
                            None => name.clone(),
                        };
                        let target = match &source {
                            Some(m) => ExportTarget::ReExport {
                                module: m.as_str().into(),
                                member: Some(name.into()),
                            },
                            None => ExportTarget::Local { name: name.into() },
                        };
                        self.push_export(exported, target, node);
                    }
                }
                "namespace_export" => {
                    handled = true;
                    let name = first_named(c)
                        .map(|n| self.export_name(n))
                        .unwrap_or_else(|| "*".to_string());
                    if let Some(m) = &source {
                        self.re_export(name, m, type_only, node);
                    }
                }
                _ => {}
            }
        }
        if handled {
            return;
        }
        if let Some(m) = source {
            // `export * from "m"`.
            self.re_export("*".to_string(), &m, type_only, node);
            return;
        }
        if has_token(node, "=") {
            // TypeScript `export = expr;`, compiled to `module.exports = expr`.
            if let Some(e) = named_children(node)
                .into_iter()
                .find(|c| crate::syntax::is_expression(c.kind()))
            {
                let v = self.expr(e);
                self.record_cjs_export(CjsExport::Whole, v, e, node);
            }
        }
    }

    /// `export type * from "m"`: the grammar does not know the form and reads its `type` as an
    /// error in `export * from "m"`.
    fn is_type_star(&self, node: Node<'_>) -> bool {
        let mut cursor = node.walk();
        node.children(&mut cursor)
            .any(|c| c.kind() == "ERROR" && hunterkai_parse::text(&c, self.src) == "type")
    }

    fn export_name(&mut self, node: Node<'_>) -> String {
        if node.kind() == "string" {
            self.string_value(node)
        } else {
            self.text(node)
        }
    }

    /// Lower an exported declaration; returns the names it binds.
    fn lower_exported_declaration(
        &mut self,
        decl: Node<'_>,
        decorators: &[Node<'_>],
    ) -> Vec<String> {
        match decl.kind() {
            "lexical_declaration" | "variable_declaration" | "using_declaration" => {
                let mut names = Vec::new();
                for d in named_children(decl) {
                    if let Some(p) = d.child_by_field_name("name") {
                        self.pattern_names(p, &mut names);
                    }
                }
                self.stmt(decl);
                names
            }
            "class_declaration" | "abstract_class_declaration" => {
                let name = self.declared_name(decl);
                if self.cur.reachable && !self.is_cut(decl) {
                    self.lower_class_declaration(decl, decorators);
                }
                name.into_iter().collect()
            }
            "function_declaration"
            | "generator_function_declaration"
            | "enum_declaration"
            | "module"
            | "internal_module"
            | "import_alias" => {
                let name = match decl.kind() {
                    "function_declaration" | "generator_function_declaration" => {
                        decl.child_by_field_name("name").map(|n| self.text(n))
                    }
                    _ => self.declared_name(decl),
                };
                self.stmt(decl);
                name.into_iter().collect()
            }
            // `export interface`, `export type`, `export declare ...`: no runtime value.
            _ => Vec::new(),
        }
    }

    /// The CommonJS export a member assignment target writes, if any. `module` and `exports`
    /// must be the CommonJS names (not declared in the module).
    pub(crate) fn cjs_export_target(&mut self, target: Node<'_>) -> Option<CjsExport> {
        let free = |lw: &mut Lowerer<'_>, n: Node<'_>, name: &str| {
            n.kind() == "identifier" && lw.text(n) == name && lw.is_undeclared(name)
        };
        let is_module_exports = |lw: &mut Lowerer<'_>, n: Node<'_>| {
            let n = unwrap_transparent(n);
            n.kind() == "member_expression"
                && n.child_by_field_name("object")
                    .is_some_and(|o| free(lw, o, "module"))
                && n.child_by_field_name("property")
                    .is_some_and(|p| lw.text(p) == "exports")
        };
        if is_module_exports(self, target) {
            return Some(CjsExport::Whole);
        }
        let obj = target.child_by_field_name("object")?;
        if !(is_module_exports(self, obj) || free(self, unwrap_transparent(obj), "exports")) {
            return None;
        }
        let name = match target.kind() {
            "member_expression" => self.text(target.child_by_field_name("property")?),
            "subscript_expression" => self.const_key(target.child_by_field_name("index")?)?,
            _ => return None,
        };
        Some(CjsExport::Named(name))
    }

    pub(crate) fn record_cjs_export(
        &mut self,
        export: CjsExport,
        value: ValueId,
        rhs: Node<'_>,
        node: Node<'_>,
    ) {
        match export {
            CjsExport::Whole => {
                self.push_export("*".to_string(), ExportTarget::Value { value }, node);
                if unwrap_transparent(rhs).kind() == "object" {
                    self.export_object_keys(value, node);
                }
            }
            CjsExport::Named(name) => {
                self.push_export(name, ExportTarget::Value { value }, node);
            }
        }
    }

    /// Export each constant key of an object literal value (best effort for CommonJS).
    fn export_object_keys(&mut self, object: ValueId, node: Node<'_>) {
        let entries: Vec<(Text, ValueId)> = match self.kind_of(object) {
            Some(ValueKind::Container {
                container: ContainerKind::Object,
                entries,
            }) => entries
                .iter()
                .filter_map(|e| match &e.key {
                    Some(EntryKey::Name { name }) => Some((name.clone(), e.value)),
                    _ => None,
                })
                .collect(),
            _ => return,
        };
        for (name, value) in entries {
            self.push_export(name.to_string(), ExportTarget::Value { value }, node);
        }
    }

    /// `Object.assign(module.exports, {...})` or `Object.assign(exports, {...})` in the module
    /// body exports the constant keys of the object literal arguments.
    pub(crate) fn object_assign_exports(&mut self, call: Node<'_>, result: ValueId) {
        let Some(func) = call.child_by_field_name("function") else {
            return;
        };
        let func = unwrap_transparent(func);
        if func.kind() != "member_expression" {
            return;
        }
        let is_object = func.child_by_field_name("object").is_some_and(|o| {
            o.kind() == "identifier"
                && crate::syntax::text(&o, self.src) == "Object"
                && self.is_undeclared("Object")
        });
        let is_assign = func
            .child_by_field_name("property")
            .is_some_and(|p| crate::syntax::text(&p, self.src) == "assign");
        if !is_object || !is_assign {
            return;
        }
        let Some(args) = call.child_by_field_name("arguments") else {
            return;
        };
        let arg_nodes = named_children(args);
        let Some(first) = arg_nodes.first() else {
            return;
        };
        let target = unwrap_transparent(*first);
        let exports_target = match target.kind() {
            "identifier" => {
                crate::syntax::text(&target, self.src) == "exports" && self.is_undeclared("exports")
            }
            "member_expression" => matches!(self.cjs_export_target(target), Some(CjsExport::Whole)),
            _ => false,
        };
        if !exports_target {
            return;
        }
        let arg_values: Vec<ValueId> = match self.kind_of(result) {
            Some(ValueKind::Call { call }) => self
                .cur
                .func
                .calls
                .get(*call as usize)
                .map(|c| c.args.iter().map(|a| a.value).collect())
                .unwrap_or_default(),
            _ => return,
        };
        for (node, value) in arg_nodes.iter().zip(arg_values).skip(1) {
            if unwrap_transparent(*node).kind() == "object" {
                self.export_object_keys(value, call);
            }
        }
    }

    // ----- enums and namespaces ----------------------------------------------------------

    /// `enum E { A, B = "b" }`: an object of constants bound to `E`.
    pub(crate) fn lower_enum(&mut self, node: Node<'_>) {
        let Some(name) = self.declared_name(node) else {
            return;
        };
        let mut entries = Vec::new();
        let mut next: Option<i64> = Some(0);
        // Initialisers can name earlier members (`B = A | 2`).
        self.push_scope();
        if let Some(body) = node.child_by_field_name("body") {
            for m in named_children(body) {
                let (key_node, init) = match m.kind() {
                    "enum_assignment" => (
                        m.child_by_field_name("name"),
                        m.child_by_field_name("value"),
                    ),
                    _ => (Some(m), None),
                };
                let Some(key_node) = key_node else {
                    continue;
                };
                let key = self.property_key(key_node);
                let value = match init {
                    Some(i) => {
                        let parsed = (i.kind() == "number")
                            .then(|| crate::syntax::text(&i, self.src).parse::<i64>().ok())
                            .flatten();
                        next = parsed.and_then(|n| n.checked_add(1));
                        self.expr(i)
                    }
                    None => match next {
                        Some(n) => {
                            next = n.checked_add(1);
                            self.konst(hunterkai_ir::Const::Num(n.to_string().into()), m)
                        }
                        None => self.undefined(m),
                    },
                };
                if let EntryKey::Name { name } = &key {
                    self.bind_name(name, value, Bind::Lexical, hunterkai_parse::span(&m));
                }
                entries.push(Entry {
                    key: Some(key),
                    value,
                });
            }
        }
        self.pop_scope();
        let v = self.val(
            ValueKind::Container {
                container: ContainerKind::Object,
                entries,
            },
            node,
        );
        self.bind_name(&name, v, Bind::Lexical, hunterkai_parse::span(&node));
    }

    /// TypeScript `namespace N { ... }` (best effort): the body runs in its own scope and `N`
    /// is bound to an object of the names it exports. Dotted and quoted namespace names are
    /// lowered for their code but bind nothing.
    pub(crate) fn lower_namespace(&mut self, node: Node<'_>) -> ValueId {
        let name = self.declared_name(node);
        self.namespaces.push(Vec::new());
        self.push_scope();
        let mut members = Vec::new();
        // Functions and classes inside are qualified by the namespace.
        let saved_path = name.as_ref().map(|n| {
            let path = if self.cur.path.is_empty() {
                n.clone()
            } else {
                format!("{}.{n}", self.cur.path)
            };
            std::mem::replace(&mut self.cur.path, path)
        });
        if let Some(body) = node.child_by_field_name("body") {
            let stmts = named_children(body);
            self.hoist_block(&stmts);
            self.stmts(stmts);
        }
        if let Some(path) = saved_path {
            self.cur.path = path;
        }
        let exported = self.namespaces.pop().unwrap_or_default();
        for n in exported {
            if let Some(slot) = self.cur.env.lookup(&n)
                && let Some(v) = self.cur.env.value(slot)
            {
                members.push(Entry {
                    key: Some(EntryKey::Name { name: n.into() }),
                    value: v,
                });
            }
        }
        self.pop_scope();
        let v = self.val(
            ValueKind::Container {
                container: ContainerKind::Object,
                entries: members,
            },
            node,
        );
        match name {
            Some(n) => self.bind_name(&n, v, Bind::Lexical, hunterkai_parse::span(&node)),
            None => {
                self.module.unsupported.push(hunterkai_ir::Unsupported {
                    kind: node.kind().into(),
                    span: hunterkai_parse::span(&node),
                });
            }
        }
        v
    }
}
