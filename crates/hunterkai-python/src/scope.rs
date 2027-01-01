//! Scope pre-pass: which names a function binds, and which it declares `global` or `nonlocal`.
//!
//! Python decides at compile time that a name assigned anywhere in a function is local to the
//! whole function. The lowerer needs that answer before it walks the body (a read before the
//! first assignment is still a local read), and loops need the names their body writes before
//! the body is lowered. Both come from this iterative walk, which does not descend into nested
//! function, lambda or class bodies (their own scopes) and does not count comprehension
//! variables (they live in the comprehension). Walrus targets inside comprehensions bind in the
//! enclosing function, as in Python.

use hunterkai_parse::Node;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::env::{Interner, Sym};
use crate::text::normal_name;

/// The names of one scope.
#[derive(Clone, Debug, Default)]
pub(crate) struct Scope {
    pub(crate) locals: FxHashSet<Sym>,
    pub(crate) globals: FxHashSet<Sym>,
    pub(crate) nonlocals: FxHashSet<Sym>,
    /// The body contains `yield` (anywhere, also in code that never runs): the function is
    /// a generator.
    pub(crate) has_yield: bool,
}

/// How a subtree is visited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ctx {
    /// Statements and expressions: look for binding constructs.
    Code,
    /// An assignment target: identifiers are bound.
    Target,
    /// A `case` pattern: capture names are bound.
    Pattern,
}

enum Event {
    Bind(Sym),
    Global(Sym),
    Nonlocal(Sym),
    Yield,
}

/// Walks syntax trees for binding events.
pub(crate) struct Walker<'a> {
    pub(crate) src: &'a [u8],
    pub(crate) names: &'a mut Interner,
    /// Nodes the lowerer will not lower (syntax errors, depth cut-offs).
    pub(crate) skip: &'a dyn Fn(&Node<'_>) -> bool,
}

impl Walker<'_> {
    /// The scope of a function: its parameters and every name its body binds.
    pub(crate) fn scope(&mut self, params: Option<Node<'_>>, body: &[Node<'_>]) -> Scope {
        let mut scope = Scope::default();
        let mut roots = Vec::new();
        if let Some(params) = params {
            for p in named_children(params) {
                if let Some(target) = param_target(p) {
                    roots.push((target, Ctx::Target));
                }
            }
        }
        roots.extend(body.iter().map(|&n| (n, Ctx::Code)));
        self.walk(roots, &mut |e| match e {
            Event::Bind(s) => {
                scope.locals.insert(s);
            }
            Event::Global(s) => {
                scope.globals.insert(s);
            }
            Event::Nonlocal(s) => {
                scope.nonlocals.insert(s);
            }
            Event::Yield => scope.has_yield = true,
        });
        for g in scope.globals.iter().chain(scope.nonlocals.iter()) {
            scope.locals.remove(g);
        }
        scope
    }

    /// The names bound in the given subtrees, deduplicated, in source order.
    pub(crate) fn bound_names(&mut self, roots: &[(Node<'_>, Ctx)]) -> Vec<Sym> {
        let mut out = Vec::new();
        let mut seen = FxHashSet::default();
        self.walk(roots.to_vec(), &mut |e| {
            if let Event::Bind(s) = e
                && seen.insert(s)
            {
                out.push(s);
            }
        });
        out
    }

    /// How many binding constructs bind each name in the given subtrees (a name assigned
    /// twice counts 2; `del` is not a binding and does not count).
    pub(crate) fn bound_counts(&mut self, roots: &[(Node<'_>, Ctx)]) -> FxHashMap<Sym, u32> {
        let mut counts = FxHashMap::default();
        self.walk(roots.to_vec(), &mut |e| {
            if let Event::Bind(s) = e {
                *counts.entry(s).or_insert(0) += 1;
            }
        });
        counts
    }

    fn bind(&mut self, node: Node<'_>, on: &mut dyn FnMut(Event)) {
        let text = node_text(self.src, node);
        if !text.is_empty() {
            on(Event::Bind(self.names.intern(&text)));
        }
    }

    fn walk<'t>(&mut self, roots: Vec<(Node<'t>, Ctx)>, on: &mut dyn FnMut(Event)) {
        let mut stack: Vec<(Node<'t>, Ctx)> = roots.into_iter().rev().collect();
        while let Some((node, ctx)) = stack.pop() {
            if node.is_extra() || (self.skip)(&node) {
                continue;
            }
            let mut push: Vec<(Node<'t>, Ctx)> = Vec::new();
            match ctx {
                Ctx::Target => match node.kind() {
                    "identifier" => self.bind(node, on),
                    "attribute" => push.extend(field(node, "object").map(|n| (n, Ctx::Code))),
                    "subscript" => {
                        push.extend(named_children(node).into_iter().map(|n| (n, Ctx::Code)))
                    }
                    "pattern_list"
                    | "tuple_pattern"
                    | "list_pattern"
                    | "tuple"
                    | "list"
                    | "expression_list"
                    | "parenthesized_expression"
                    | "list_splat_pattern"
                    | "list_splat"
                    | "as_pattern_target" => {
                        push.extend(named_children(node).into_iter().map(|n| (n, Ctx::Target)));
                    }
                    _ => push.push((node, Ctx::Code)),
                },
                Ctx::Pattern => match node.kind() {
                    "case_pattern" | "union_pattern" | "list_pattern" | "tuple_pattern"
                    | "class_pattern" | "dict_pattern" => {
                        for c in named_children(node) {
                            match c.kind() {
                                "case_pattern" | "splat_pattern" | "union_pattern"
                                | "list_pattern" | "tuple_pattern" | "dict_pattern"
                                | "class_pattern" | "as_pattern" | "keyword_pattern" => {
                                    push.push((c, Ctx::Pattern));
                                }
                                // A bare name in a sequence or union is a capture; dotted
                                // names are value patterns. Dict keys and class names are
                                // never captures.
                                "dotted_name"
                                    if node.kind() != "class_pattern"
                                        && node.kind() != "dict_pattern" =>
                                {
                                    push.push((c, Ctx::Pattern));
                                }
                                _ => {}
                            }
                        }
                    }
                    "dotted_name" => {
                        let mut ids = named_children(node).into_iter();
                        if let (Some(id), None) = (ids.next(), ids.next()) {
                            self.bind(id, on);
                        }
                    }
                    "as_pattern" | "splat_pattern" => {
                        for c in named_children(node) {
                            if c.kind() == "identifier" {
                                self.bind(c, on);
                            } else {
                                push.push((c, Ctx::Pattern));
                            }
                        }
                    }
                    "keyword_pattern" => {
                        push.extend(
                            named_children(node)
                                .into_iter()
                                .skip(1)
                                .map(|n| (n, Ctx::Pattern)),
                        );
                    }
                    _ => {}
                },
                Ctx::Code => self.code(node, &mut push, on),
            }
            stack.extend(push.into_iter().rev());
        }
    }

    fn code<'t>(
        &mut self,
        node: Node<'t>,
        push: &mut Vec<(Node<'t>, Ctx)>,
        on: &mut dyn FnMut(Event),
    ) {
        match node.kind() {
            "function_definition" => {
                if let Some(name) = field(node, "name") {
                    self.bind(name, on);
                }
                if let Some(params) = field(node, "parameters") {
                    push.extend(param_defaults(params).map(|n| (n, Ctx::Code)));
                }
            }
            "class_definition" => {
                if let Some(name) = field(node, "name") {
                    self.bind(name, on);
                }
                if let Some(bases) = field(node, "superclasses") {
                    push.push((bases, Ctx::Code));
                }
            }
            "lambda" => {
                if let Some(params) = field(node, "parameters") {
                    push.extend(param_defaults(params).map(|n| (n, Ctx::Code)));
                }
            }
            "assignment" | "augmented_assignment" => {
                if let Some(left) = field(node, "left") {
                    push.push((left, Ctx::Target));
                }
                if let Some(right) = field(node, "right") {
                    push.push((right, Ctx::Code));
                }
            }
            "named_expression" => {
                if let Some(name) = field(node, "name") {
                    self.bind(name, on);
                }
                if let Some(value) = field(node, "value") {
                    push.push((value, Ctx::Code));
                }
            }
            "for_statement" => {
                if let Some(left) = field(node, "left") {
                    push.push((left, Ctx::Target));
                }
                for f in ["right", "body", "alternative"] {
                    push.extend(field(node, f).map(|n| (n, Ctx::Code)));
                }
            }
            "for_in_clause" => {
                let mut c = node.walk();
                push.extend(
                    node.children_by_field_name("right", &mut c)
                        .map(|n| (n, Ctx::Code)),
                );
            }
            "as_pattern" => {
                if let Some(&first) = named_children(node).first() {
                    push.push((first, Ctx::Code));
                }
                if let Some(alias) = field(node, "alias") {
                    push.push((alias, Ctx::Target));
                }
            }
            "import_statement" => {
                for name in children_by_field(node, "name") {
                    match name.kind() {
                        "dotted_name" => {
                            if let Some(&first) = named_children(name).first() {
                                self.bind(first, on);
                            }
                        }
                        "aliased_import" => {
                            if let Some(alias) = field(name, "alias") {
                                self.bind(alias, on);
                            }
                        }
                        _ => {}
                    }
                }
            }
            "import_from_statement" | "future_import_statement" => {
                for name in children_by_field(node, "name") {
                    match name.kind() {
                        "dotted_name" => {
                            if let Some(&last) = named_children(name).last() {
                                self.bind(last, on);
                            }
                        }
                        "aliased_import" => {
                            if let Some(alias) = field(name, "alias") {
                                self.bind(alias, on);
                            }
                        }
                        _ => {}
                    }
                }
            }
            "global_statement" | "nonlocal_statement" => {
                let global = node.kind() == "global_statement";
                for id in named_children(node) {
                    if id.kind() == "identifier" {
                        let text = node_text(self.src, id);
                        let s = self.names.intern(&text);
                        on(if global {
                            Event::Global(s)
                        } else {
                            Event::Nonlocal(s)
                        });
                    }
                }
            }
            "delete_statement" => {
                push.extend(named_children(node).into_iter().map(|n| (n, Ctx::Target)));
            }
            "case_clause" => {
                for c in named_children(node) {
                    let ctx = if c.kind() == "case_pattern" {
                        Ctx::Pattern
                    } else {
                        Ctx::Code
                    };
                    push.push((c, ctx));
                }
            }
            "type_alias_statement" => {
                if target_through_type(node).is_some() {
                    push.extend(named_children(node).into_iter().map(|n| (n, Ctx::Code)));
                } else if let Some(left) = field(node, "left")
                    && let Some(&id) = named_children(left).first()
                    && id.kind() == "identifier"
                {
                    self.bind(id, on);
                }
            }
            "keyword_argument" => push.extend(field(node, "value").map(|n| (n, Ctx::Code))),
            "yield" => {
                on(Event::Yield);
                push.extend(named_children(node).into_iter().map(|n| (n, Ctx::Code)));
            }
            "except_clause" => {
                // Python 2 `except E, e:` binds `e`.
                let values = children_by_field(node, "value");
                let py2_target = match values.as_slice() {
                    [_, target] => Some(*target),
                    _ => None,
                };
                for c in named_children(node) {
                    let ctx = if Some(c) == py2_target {
                        Ctx::Target
                    } else {
                        Ctx::Code
                    };
                    push.push((c, ctx));
                }
            }
            // Annotations bind nothing.
            "type" => {}
            _ => push.extend(named_children(node).into_iter().map(|n| (n, Ctx::Code))),
        }
    }
}

/// The node a parameter binds (an identifier, or a Python 2 tuple pattern).
pub(crate) fn param_target(p: Node<'_>) -> Option<Node<'_>> {
    match p.kind() {
        "identifier" | "tuple_pattern" => Some(p),
        "default_parameter" | "typed_default_parameter" => field(p, "name"),
        "typed_parameter" => named_children(p).first().copied().and_then(param_target),
        "list_splat_pattern" | "dictionary_splat_pattern" => named_children(p).first().copied(),
        _ => None,
    }
}

/// The default-value expressions of a parameter list, in order.
fn param_defaults<'t>(params: Node<'t>) -> impl Iterator<Item = Node<'t>> {
    named_children(params)
        .into_iter()
        .filter_map(|p| match p.kind() {
            "default_parameter" | "typed_default_parameter" => field(p, "value"),
            _ => None,
        })
}

/// A node's named children, without comments and line continuations.
pub(crate) fn named_children<'t>(node: Node<'t>) -> Vec<Node<'t>> {
    let mut c = node.walk();
    node.named_children(&mut c)
        .filter(|n| !n.is_extra())
        .collect()
}

/// The target of `type(x).name = value` or `type(x)[key] = value`. The grammar takes the `type`
/// of such a statement for the keyword of an alias (`type X = value`) and leaves it out of the
/// target, whose innermost object is then the arguments of the call. An alias has a plain name,
/// so the target tells the two statements apart.
pub(crate) fn target_through_type(stmt: Node<'_>) -> Option<Node<'_>> {
    fn first(n: Node<'_>) -> Option<Node<'_>> {
        named_children(n).first().copied()
    }
    let mut target = first(field(stmt, "left")?)?;
    // With an annotation: `type(x).name: int = value`.
    if target.kind() == "constrained_type" {
        target = first(first(target)?)?;
    }
    if !matches!(target.kind(), "attribute" | "subscript") {
        return None;
    }
    let mut object = target;
    loop {
        object = match object.kind() {
            "attribute" => field(object, "object")?,
            "subscript" => field(object, "value")?,
            "call" => field(object, "function")?,
            _ => break,
        };
    }
    matches!(
        object.kind(),
        "parenthesized_expression" | "tuple" | "generator_expression"
    )
    .then_some(target)
}

/// True for a `match` statement that the grammar takes for an annotated target: it reads
/// `match [x]:` with one case of one expression as the item `match[x]` of the type
/// `case[y]: run(y)`. A type with a bound is no annotation, which tells the two apart.
pub(crate) fn is_misread_match(assignment: Node<'_>) -> bool {
    field(assignment, "type")
        .and_then(|t| named_children(t).first().copied())
        .is_some_and(|t| t.kind() == "constrained_type")
}

/// All children with the given field name.
pub(crate) fn children_by_field<'t>(node: Node<'t>, name: &str) -> Vec<Node<'t>> {
    let mut c = node.walk();
    node.children_by_field_name(name, &mut c).collect()
}

pub(crate) fn field<'t>(node: Node<'t>, name: &str) -> Option<Node<'t>> {
    node.child_by_field_name(name)
}

/// The source text of a node, lossily decoded. A name is the one Python takes it for
/// ([`normal_name`]).
pub(crate) fn node_text(src: &[u8], node: Node<'_>) -> String {
    let text = hunterkai_parse::text(&node, src).into_owned();
    let name = (node.kind() == "identifier").then(|| normal_name(&text));
    name.flatten().unwrap_or(text)
}
