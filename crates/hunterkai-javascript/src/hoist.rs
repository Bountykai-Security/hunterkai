//! Hoisting and pre-scans. All walks here are iterative and bounded.
//!
//! * `var` names are declared in the function scope, holding `undefined`, before the body is
//!   lowered.
//! * Function declarations get their `Func` value when their block is entered (they can be
//!   called before they appear); their bodies are lowered where they are written.
//! * `let`, `const`, `class`, `enum` and namespace names are declared when their block is
//!   entered (reads before the declaration see `undefined`, never an outer variable).
//! * ES imports are bound before anything else in the module.
//! * Before a loop, the names it assigns are collected so that reads inside the loop see a
//!   phi of the value before the loop and the values from earlier iterations.

use hunterkai_ir::{FunctionKind, LoweringBound};
use hunterkai_parse::Node;
use rustc_hash::FxHashSet;

use crate::env::SlotKind;
use crate::lowerer::Lowerer;
use crate::syntax::{field_children, is_function_like, named_children, ts_using_declaration};

/// Nodes a pre-scan visits at most.
const MAX_SCAN_NODES: usize = 1 << 20;

impl Lowerer<'_> {
    /// Declare the `var` names of a function body (not of nested functions). A `var` holds
    /// `undefined` from the start of its function until it is assigned; a parameter of the
    /// same name keeps its value.
    pub(crate) fn hoist_vars(&mut self, roots: &[Node<'_>]) {
        let mut names: Vec<Node<'_>> = Vec::new();
        let mut stack: Vec<Node<'_>> = roots.iter().rev().copied().collect();
        let mut visited = 0usize;
        while let Some(n) = stack.pop() {
            visited += 1;
            if visited > MAX_SCAN_NODES {
                self.module.note_bound(LoweringBound::ScanNodes);
                break;
            }
            if self.is_cut(n) {
                continue;
            }
            match n.kind() {
                "variable_declaration" => {
                    for d in named_children(n) {
                        if let Some(p) = d.child_by_field_name("name") {
                            self.pattern_identifiers(p, &mut names);
                        }
                    }
                }
                "for_in_statement" => {
                    let is_var = field_children(n, "kind").iter().any(|k| k.kind() == "var");
                    if is_var && let Some(left) = n.child_by_field_name("left") {
                        self.pattern_identifiers(left, &mut names);
                    }
                    if let Some(b) = n.child_by_field_name("body") {
                        stack.push(b);
                    }
                }
                "statement_block" | "if_statement" | "else_clause" | "for_statement"
                | "while_statement" | "do_statement" | "try_statement" | "catch_clause"
                | "finally_clause" | "switch_statement" | "switch_body" | "switch_case"
                | "switch_default" | "labeled_statement" | "with_statement"
                | "export_statement" | "ERROR" => {
                    let kids = named_children(n);
                    stack.extend(kids.into_iter().rev());
                }
                _ => {}
            }
        }
        for id in names {
            let name = self.text(id);
            let slot = self.cur.env.declare(&name, SlotKind::Local, 0);
            if self.cur.env.value(slot).is_none() {
                let undefined = self.undefined(id);
                self.cur.env.set(slot, undefined);
            }
        }
    }

    /// Bind the module's ES imports before its body is lowered.
    pub(crate) fn hoist_imports(&mut self, stmts: &[Node<'_>]) {
        for &s in stmts {
            if s.kind() == "import_statement" && !self.is_cut(s) {
                self.hoisted_imports.insert(s.id());
                self.lower_import(s);
            }
        }
    }

    /// Declare a block's lexical names and give its function declarations their values.
    pub(crate) fn hoist_block(&mut self, stmts: &[Node<'_>]) {
        for &s in stmts {
            if self.is_cut(s) {
                continue;
            }
            let decl = if s.kind() == "export_statement" {
                s.child_by_field_name("declaration")
            } else {
                Some(s)
            };
            let Some(decl) = decl else {
                continue;
            };
            match decl.kind() {
                "lexical_declaration" | "using_declaration" => {
                    let mut names = Vec::new();
                    for d in named_children(decl) {
                        if let Some(p) = d.child_by_field_name("name") {
                            self.pattern_names(p, &mut names);
                        }
                    }
                    for name in names {
                        self.cur.env.declare_innermost(&name, SlotKind::Local);
                    }
                }
                "class_declaration"
                | "abstract_class_declaration"
                | "enum_declaration"
                | "module"
                | "internal_module"
                | "import_alias" => {
                    if let Some(name) = self.declared_name(decl) {
                        self.cur.env.declare_innermost(&name, SlotKind::Local);
                    }
                }
                "expression_statement" => {
                    let Some(m) = crate::syntax::first_named(decl) else {
                        continue;
                    };
                    let mut names = Vec::new();
                    if m.kind() == "internal_module" {
                        names.extend(self.declared_name(m));
                    } else if let Some(using) = ts_using_declaration(m)
                        && let Some(left) = using.child_by_field_name("left")
                    {
                        self.pattern_names(left, &mut names);
                    }
                    for name in names {
                        self.cur.env.declare_innermost(&name, SlotKind::Local);
                    }
                }
                "function_declaration" | "generator_function_declaration" => {
                    self.hoist_function(decl);
                }
                _ => {}
            }
        }
    }

    /// The simple name a declaration binds (`class A`, `enum E`, `namespace N`, `import X =`).
    pub(crate) fn declared_name(&mut self, decl: Node<'_>) -> Option<String> {
        let name = match decl.kind() {
            "import_alias" => crate::syntax::first_named(decl),
            _ => decl.child_by_field_name("name"),
        }?;
        matches!(name.kind(), "identifier" | "type_identifier").then(|| self.text(name))
    }

    fn hoist_function(&mut self, decl: Node<'_>) {
        let Some(name_node) = decl.child_by_field_name("name") else {
            return;
        };
        let name = self.text(name_node);
        let (fid, value) =
            self.reserve_function(decl, &name, &name, FunctionKind::Function, None, true);
        let slot = self.cur.env.declare_innermost(&name, SlotKind::Local);
        if let Some(v) = value {
            self.cur.env.set(slot, v);
        }
        self.hoisted_funcs.insert(decl.id(), fid);
    }

    /// The names a binding pattern declares, in order.
    pub(crate) fn pattern_names(&mut self, pattern: Node<'_>, out: &mut Vec<String>) {
        let mut ids = Vec::new();
        self.pattern_identifiers(pattern, &mut ids);
        for id in ids {
            let name = self.text(id);
            out.push(name);
        }
    }

    /// The identifier nodes a binding pattern declares, in order.
    fn pattern_identifiers<'t>(&mut self, pattern: Node<'t>, out: &mut Vec<Node<'t>>) {
        let mut stack = vec![pattern];
        let mut visited = 0usize;
        while let Some(p) = stack.pop() {
            visited += 1;
            if visited > MAX_SCAN_NODES {
                self.module.note_bound(LoweringBound::ScanNodes);
                break;
            }
            if self.is_cut(p) {
                continue;
            }
            match p.kind() {
                "identifier" | "shorthand_property_identifier_pattern" => out.push(p),
                "object_pattern" | "array_pattern" | "rest_pattern" | "non_null_expression" => {
                    stack.extend(named_children(p).into_iter().rev());
                }
                "pair_pattern" => {
                    if let Some(v) = p.child_by_field_name("value") {
                        stack.push(v);
                    }
                }
                "assignment_pattern" | "object_assignment_pattern" => {
                    if let Some(l) = p.child_by_field_name("left") {
                        stack.push(l);
                    }
                }
                _ => {}
            }
        }
    }

    /// Names a loop assigns (not inside nested functions), minus the block-scoped names the
    /// loop declares: `let`, `const`, `using`, functions, classes, enums, namespaces, `catch`
    /// parameters and the patterns in `declared` (a `for-in`/`for-of` head). Those are fresh in
    /// every iteration, so they carry no value from one iteration to the next.
    pub(crate) fn assigned_names(
        &mut self,
        roots: &[Node<'_>],
        declared: &[Node<'_>],
    ) -> Vec<String> {
        let mut assigned: Vec<String> = Vec::new();
        let mut lexical: Vec<String> = Vec::new();
        for &p in declared {
            self.pattern_names(p, &mut lexical);
        }
        let mut stack: Vec<Node<'_>> = roots.iter().rev().copied().collect();
        let mut visited = 0usize;
        while let Some(n) = stack.pop() {
            visited += 1;
            if visited > MAX_SCAN_NODES {
                self.module.note_bound(LoweringBound::ScanNodes);
                break;
            }
            if self.is_cut(n) {
                continue;
            }
            if matches!(
                n.kind(),
                "function_declaration"
                    | "generator_function_declaration"
                    | "class_declaration"
                    | "abstract_class_declaration"
                    | "enum_declaration"
                    | "internal_module"
                    | "module"
            ) {
                lexical.extend(self.declared_name(n));
            }
            if is_function_like(n.kind()) {
                continue;
            }
            match n.kind() {
                "catch_clause" => {
                    if let Some(p) = n.child_by_field_name("parameter") {
                        self.pattern_names(p, &mut lexical);
                    }
                }
                "assignment_expression" | "augmented_assignment_expression" => {
                    if let Some(r) = n.child_by_field_name("right") {
                        stack.push(r);
                    }
                    if let Some(l) = n.child_by_field_name("left") {
                        if ts_using_declaration(n).is_some() {
                            self.pattern_names(l, &mut lexical);
                        } else {
                            self.target_names(l, &mut assigned);
                        }
                        // Member targets and pattern defaults can assign too (`a[i++] = x`).
                        stack.push(l);
                    }
                    continue;
                }
                "update_expression" => {
                    if let Some(a) = n.child_by_field_name("argument") {
                        self.target_names(a, &mut assigned);
                        stack.push(a);
                    }
                    continue;
                }
                "variable_declaration" => {
                    for d in named_children(n) {
                        if let Some(p) = d.child_by_field_name("name") {
                            self.pattern_names(p, &mut assigned);
                        }
                        if let Some(v) = d.child_by_field_name("value") {
                            stack.push(v);
                        }
                    }
                    continue;
                }
                "lexical_declaration" | "using_declaration" => {
                    for d in named_children(n) {
                        if let Some(p) = d.child_by_field_name("name") {
                            self.pattern_names(p, &mut lexical);
                        }
                        if let Some(v) = d.child_by_field_name("value") {
                            stack.push(v);
                        }
                    }
                    continue;
                }
                "for_in_statement" => {
                    let declared = !field_children(n, "kind").is_empty();
                    if let Some(left) = n.child_by_field_name("left") {
                        if declared {
                            let is_var =
                                field_children(n, "kind").iter().any(|k| k.kind() == "var");
                            let into = if is_var { &mut assigned } else { &mut lexical };
                            self.pattern_names(left, into);
                        } else {
                            self.target_names(left, &mut assigned);
                        }
                    }
                }
                _ => {}
            }
            let kids = named_children(n);
            stack.extend(kids.into_iter().rev());
        }
        let lexical: FxHashSet<String> = lexical.into_iter().collect();
        let mut seen: FxHashSet<String> = FxHashSet::default();
        assigned.retain(|n| !lexical.contains(n) && seen.insert(n.clone()));
        assigned
    }

    /// Names an assignment target writes (identifiers inside patterns; member targets write
    /// no variable).
    fn target_names(&mut self, target: Node<'_>, out: &mut Vec<String>) {
        let t = crate::syntax::unwrap_transparent(target);
        match t.kind() {
            "identifier" => {
                let name = self.text(t);
                out.push(name);
            }
            "object_pattern" | "array_pattern" => self.pattern_names(t, out),
            _ => {}
        }
    }
}
