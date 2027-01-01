//! Field stores a later store of the same function replaces, found on the syntax tree of a
//! function whose IR is complete (see [`hunterkai_ir::field_stores`] for what counts).
//!
//! A [`Walk`] follows one object by the one name it has: `this` of a constructor, or a local
//! variable a declaration `const name = new Class(...)` or `const name = { ... }` binds, when
//! the function names that variable nowhere but in the statements after the declaration. `this`
//! of another method of a class is walked only to see whether the method keeps it to itself.
//! Straight-line statements, blocks and `if` are walked in order; any other statement is only
//! searched for uses of the object. Each use of the name must be a property access the IR
//! recorded at the same place; every other use, and every use inside a nested function or
//! class, lets the object go.

use hunterkai_core::Span;
use hunterkai_ir::field_stores::{
    FieldStores, MAX_BRANCHES, MAX_OBJECTS, ObjectTrace, TracedObject, repeated_stores,
};
use hunterkai_ir::{CallKind, ContainerKind, Function, FunctionKind, ValueId, ValueKind};
use hunterkai_parse::Node;

use crate::lowerer::Lowerer;
use crate::syntax::{first_named, named_children, unwrap_transparent};

/// The one name an object has in the walked statements.
#[derive(Clone, Copy)]
enum Name<'n> {
    This,
    Local(&'n str),
}

/// A local variable bound to an object the function builds.
struct Local<'t> {
    name: String,
    object: ValueId,
    /// The statements after the declaration, to the end of its block.
    after: Vec<Node<'t>>,
    /// Where the declaration starts and the block ends.
    from: usize,
    to: usize,
}

impl Lowerer<'_> {
    /// Find the replaced field stores of the function being lowered, whose definition is
    /// `node`, and whether a method, or a constructor, which first runs the instance field
    /// initialisers `inits`, keeps its receiver to itself.
    pub(crate) fn find_replaced_stores(&mut self, node: Node<'_>, inits: &[Node<'_>]) {
        let func = &self.cur.func;
        // Whatever a decorator puts around the function gets the object first, and the body of
        // an async function or of a generator runs later.
        let is_followed = match func.kind {
            FunctionKind::Constructor => true,
            FunctionKind::Method => func.class.is_some() && !(func.is_async || func.is_generator),
            _ => false,
        } && func.decorators.is_empty();
        let repeated = repeated_stores(func);
        if !is_followed && repeated.is_empty() {
            return;
        }
        // What the parser could not read or the lowerer left out is missing from the IR.
        if self.exhausted || node.has_error() {
            return;
        }
        let mut left = self.field_walk_left;
        let found = replaced_stores(
            self.src,
            func,
            node,
            is_followed.then_some(inits),
            &repeated,
            &mut left,
        );
        self.field_walk_left = left;
        self.cur.func.field_stores = found;
    }
}

fn replaced_stores(
    src: &[u8],
    func: &Function,
    node: Node<'_>,
    of_receiver: Option<&[Node<'_>]>,
    repeated: &[ValueId],
    left: &mut u32,
) -> FieldStores {
    let mut out = FieldStores::default();
    let body = node
        .child_by_field_name("body")
        .filter(|b| b.kind() == "statement_block")
        .map(named_children)
        .unwrap_or_default();
    let is_this = |v: ValueId| matches!(func.value(v).map(|v| &v.kind), Some(ValueKind::This));
    if let Some(inits) = of_receiver {
        let object = repeated.iter().copied().find(|&v| is_this(v));
        let is_constructor = func.kind == FunctionKind::Constructor;
        let mut walk = Walk {
            src,
            name: Name::This,
            is_constructor,
            trace: if is_constructor {
                ObjectTrace::new(func, TracedObject::This, true)
            } else {
                ObjectTrace::of_method(func, TracedObject::This)
            },
            left: &mut *left,
            depth: 0,
        };
        for &i in inits {
            walk.uses(i);
        }
        if let Some(p) = node.child_by_field_name("parameters") {
            walk.uses(p);
        }
        walk.stmts(&body);
        // Without a repeated store there is no store to report either.
        let t = walk.trace.finish(object.unwrap_or_default());
        out.keeps_receiver = t.keeps_object;
        out.cut |= t.cut;
        out.objects.extend(t.replaced);
    }
    let mut built: Vec<(Place, ValueId)> = repeated
        .iter()
        .filter_map(|&v| {
            let value = func.value(v)?;
            let fresh = match &value.kind {
                ValueKind::Call { call } => func.call(*call)?.kind == CallKind::New,
                ValueKind::Container { container, .. } => *container == ContainerKind::Object,
                _ => false,
            };
            fresh.then(|| (place(&value.span()), v))
        })
        .collect();
    if built.is_empty() {
        return out;
    }
    out.cut |= built.len() > MAX_OBJECTS;
    built.truncate(MAX_OBJECTS);
    let Some(locals) = locals(src, node, &body, &built, left) else {
        out.cut = true;
        return out;
    };
    for l in locals {
        let mut walk = Walk {
            src,
            name: Name::Local(&l.name),
            is_constructor: false,
            trace: ObjectTrace::new(func, TracedObject::Value(l.object), false),
            left: &mut *left,
            depth: 0,
        };
        walk.stmts(&l.after);
        let t = walk.trace.finish(l.object);
        out.cut |= t.cut;
        out.objects.extend(t.replaced);
    }
    out
}

/// Where a node is written.
type Place = (u32, u32);

fn place(span: &Span) -> Place {
    (span.start_byte, span.end_byte)
}

fn is_text(src: &[u8], node: Node<'_>, text: &str) -> bool {
    src.get(node.start_byte()..node.end_byte()) == Some(text.as_bytes())
}

/// Definitions with a scope of their own: a use of an outer name in one runs when it is
/// called, not where it is written.
fn is_scope(kind: &str) -> bool {
    matches!(
        kind,
        "function"
            | "function_expression"
            | "function_declaration"
            | "generator_function"
            | "generator_function_declaration"
            | "arrow_function"
            | "method_definition"
            | "class"
            | "class_declaration"
            | "abstract_class_declaration"
    )
}

/// A node that reads or binds a variable by its name.
fn is_variable(kind: &str) -> bool {
    matches!(
        kind,
        "identifier" | "shorthand_property_identifier" | "shorthand_property_identifier_pattern"
    )
}

/// The variables a declaration of their own binds to one of the objects `built`, which the
/// function names only from that declaration to the end of its block, in source order. `None`
/// when the walk ran out of nodes.
fn locals<'t>(
    src: &[u8],
    node: Node<'t>,
    body: &[Node<'t>],
    built: &[(Place, ValueId)],
    left: &mut u32,
) -> Option<Vec<Local<'t>>> {
    let mut out: Vec<Local<'t>> = Vec::new();
    let mut blocks: Vec<Vec<Node<'t>>> = vec![body.to_vec()];
    while let Some(block) = blocks.pop() {
        for (i, &stmt) in block.iter().enumerate() {
            *left = left.checked_sub(1)?;
            if let Some((name, value)) = declaration(stmt)
                && let Some(&(_, object)) = built
                    .iter()
                    .find(|(at, _)| *at == place(&hunterkai_parse::span(&value)))
            {
                out.push(Local {
                    name: hunterkai_parse::text(&name, src).into_owned(),
                    object,
                    after: block.get(i + 1..).unwrap_or_default().to_vec(),
                    from: stmt.start_byte(),
                    to: block.last().map_or(0, |n| n.end_byte()),
                });
            }
            // The blocks nested in it, through statements that hold statements.
            let mut stack = vec![stmt];
            while let Some(n) = stack.pop() {
                *left = left.checked_sub(1)?;
                if n.kind() == "statement_block" {
                    blocks.push(named_children(n));
                    continue;
                }
                stack.extend(named_children(n).into_iter().filter(|c| {
                    let k = c.kind();
                    k.ends_with("_statement")
                        || k.ends_with("_clause")
                        || matches!(k, "statement_block" | "switch_body")
                        || k.starts_with("switch_")
                }));
            }
        }
    }
    if out.is_empty() {
        return Some(out);
    }
    // Every use of the names, over the whole definition.
    let mut stack: Vec<(Node<'t>, bool)> = vec![(node, false)];
    while let Some((n, nested)) = stack.pop() {
        *left = left.checked_sub(1)?;
        if is_variable(n.kind()) {
            let (start, end) = (n.start_byte(), n.end_byte());
            out.retain(|l| {
                !is_text(src, n, &l.name) || (!nested && start >= l.from && end <= l.to)
            });
            if out.is_empty() {
                break;
            }
            continue;
        }
        let nested = nested || (n.id() != node.id() && is_scope(n.kind()));
        stack.extend(named_children(n).into_iter().map(|c| (c, nested)));
    }
    out.sort_by_key(|l| l.from);
    Some(out)
}

/// `const name = value;`, `let` or `var`, with one declarator.
fn declaration(stmt: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if !matches!(stmt.kind(), "lexical_declaration" | "variable_declaration") {
        return None;
    }
    let [one] = named_children(stmt)[..] else {
        return None;
    };
    let name = one.child_by_field_name("name")?;
    let value = unwrap_transparent(one.child_by_field_name("value")?);
    (name.kind() == "identifier").then_some((name, value))
}

/// One object followed through a list of statements.
struct Walk<'w, 'f> {
    src: &'w [u8],
    name: Name<'w>,
    /// The object is the receiver of a constructor.
    is_constructor: bool,
    trace: ObjectTrace<'f>,
    /// Syntax nodes the lowerer may still visit in this file.
    left: &'w mut u32,
    /// Blocks and branches the walk is inside of.
    depth: u32,
}

impl Walk<'_, '_> {
    /// Count a visited node; past the bound the trace ends.
    fn visit(&mut self) -> bool {
        match self.left.checked_sub(1) {
            Some(n) => {
                *self.left = n;
                true
            }
            None => {
                self.trace.cut();
                false
            }
        }
    }

    fn is_object(&self, node: Node<'_>) -> bool {
        match self.name {
            Name::This => node.kind() == "this",
            Name::Local(name) => is_variable(node.kind()) && is_text(self.src, node, name),
        }
    }

    fn is_receiver(&self) -> bool {
        matches!(self.name, Name::This)
    }

    /// The property access or subscript of the object, looking through parentheses and type
    /// assertions, that a node writes.
    fn access<'t>(&self, node: Node<'t>) -> Option<Node<'t>> {
        let n = unwrap_transparent(node);
        let of_object = matches!(n.kind(), "member_expression" | "subscript_expression")
            && n.child_by_field_name("object")
                .is_some_and(|o| self.is_object(unwrap_transparent(o)));
        of_object.then_some(n)
    }

    fn stmts(&mut self, nodes: &[Node<'_>]) {
        for &n in nodes {
            if !self.trace.goes_on() || !self.visit() {
                return;
            }
            self.stmt(n);
        }
    }

    fn stmt(&mut self, node: Node<'_>) {
        match node.kind() {
            "expression_statement" => {
                if let Some(e) = first_named(node) {
                    match e.kind() {
                        "assignment_expression" | "augmented_assignment_expression" => {
                            self.assignment(e);
                        }
                        _ => self.uses(e),
                    }
                }
            }
            "if_statement" if self.depth < MAX_BRANCHES => {
                self.depth += 1;
                self.if_statement(node);
                self.depth -= 1;
            }
            "statement_block" if self.depth < MAX_BRANCHES => {
                self.depth += 1;
                self.stmts(&named_children(node));
                self.depth -= 1;
            }
            "return_statement" => {
                self.uses(node);
                if self.is_receiver() {
                    self.trace.hand_over();
                } else {
                    self.trace.lose();
                }
            }
            "throw_statement" => {
                self.uses(node);
                self.trace.lose();
            }
            // The function names a local object nowhere past its own block, and a constructor's
            // statements are not in a loop.
            "break_statement" | "continue_statement" => self.trace.lose(),
            "lexical_declaration" | "variable_declaration" | "empty_statement" => self.uses(node),
            kind => {
                if matches!(kind, "if_statement" | "statement_block") {
                    self.trace.note_cut();
                }
                // It may run its parts any number of times, in part or not at all.
                self.trace.show();
                self.uses(node);
            }
        }
    }

    /// `if`/`else if`/`else`, iterating along the `else if` chain.
    fn if_statement(&mut self, node: Node<'_>) {
        if let Some(c) = node.child_by_field_name("condition") {
            self.uses(c);
        }
        self.trace.branch();
        let mut cur = node;
        loop {
            if let Some(then) = cur.child_by_field_name("consequence") {
                self.stmts(&[then]);
            }
            self.trace.next_alternative();
            match cur.child_by_field_name("alternative").and_then(first_named) {
                Some(next) if next.kind() == "if_statement" => {
                    if let Some(c) = next.child_by_field_name("condition") {
                        self.uses(c);
                    }
                    self.trace.next_condition();
                    cur = next;
                }
                Some(other) => {
                    self.stmts(&[other]);
                    break;
                }
                None => break,
            }
        }
        self.trace.meet();
    }

    /// `target = ... = value` as a statement: what the targets evaluate first, outermost
    /// first, then the value, then the stores, innermost first.
    fn assignment(&mut self, node: Node<'_>) {
        let mut stores: Vec<(Node<'_>, Node<'_>)> = Vec::new();
        let mut cur = node;
        loop {
            if !self.visit() {
                return;
            }
            let (Some(left), Some(right)) = (
                cur.child_by_field_name("left"),
                cur.child_by_field_name("right"),
            ) else {
                self.trace.escape();
                return;
            };
            self.target_parts(left);
            stores.push((left, cur));
            if matches!(
                right.kind(),
                "assignment_expression" | "augmented_assignment_expression"
            ) {
                cur = right;
            } else {
                self.uses(right);
                break;
            }
        }
        for (target, whole) in stores.into_iter().rev() {
            let Some(a) = self.access(target) else {
                continue;
            };
            if self.is_named(a) {
                self.trace.store(&hunterkai_parse::span(&whole));
            } else {
                self.trace.touch_any();
            }
        }
    }

    /// True for a property access whose key names its field. The IR names a number as it is
    /// written, which is not always the property it names, and another key may name any field.
    fn is_named(&self, access: Node<'_>) -> bool {
        access.kind() == "member_expression"
            || access
                .child_by_field_name("index")
                .is_some_and(|k| self.is_text_key(k))
    }

    /// What an assignment evaluates of a target before its value: the key of a field of the
    /// object, or the whole target when it is none.
    fn target_parts(&mut self, target: Node<'_>) {
        match self.access(target) {
            Some(a) if a.kind() == "member_expression" => {}
            Some(a) => match a.child_by_field_name("index") {
                Some(k) => self.uses(k),
                None => self.trace.escape(),
            },
            None => self.uses(target),
        }
    }

    /// A string literal that does not spell a private name (`"#key"` is no private name, but
    /// the IR names both alike).
    fn is_text_key(&self, key: Node<'_>) -> bool {
        key.kind() == "string"
            && self
                .src
                .get(key.start_byte()..key.end_byte())
                .is_some_and(|t| !t.contains(&b'#') && !t.contains(&b'\\'))
    }

    /// True when a node names the object anywhere (for `this`, also through `super`), or `eval`,
    /// which runs code that sees the variables around it.
    fn names_object(&mut self, node: Node<'_>) -> bool {
        let mut stack = vec![node];
        while let Some(n) = stack.pop() {
            if !self.visit()
                || self.is_object(n)
                || self.is_eval(n)
                || (self.is_receiver() && n.kind() == "super")
            {
                return true;
            }
            stack.extend(named_children(n));
        }
        false
    }

    fn is_eval(&self, node: Node<'_>) -> bool {
        node.kind() == "identifier" && is_text(self.src, node, "eval")
    }

    /// Report every use of the object in a node, a statement or an expression whose parts may
    /// all run.
    fn uses(&mut self, node: Node<'_>) {
        let mut stack = vec![node];
        while let Some(n) = stack.pop() {
            if self.trace.escaped() || !self.visit() {
                return;
            }
            if self.is_object(n) {
                self.trace.escape();
                return;
            }
            match n.kind() {
                "super" if self.is_receiver() => self.trace.escape(),
                "member_expression" | "subscript_expression" => {
                    stack.extend(n.child_by_field_name("index"));
                    match self.access(n) {
                        Some(a) => self.trace.read(&hunterkai_parse::span(&a)),
                        None => stack.extend(n.child_by_field_name("object")),
                    }
                }
                // A store inside an expression may not run.
                "assignment_expression"
                | "augmented_assignment_expression"
                | "update_expression" => {
                    stack.extend(n.child_by_field_name("right"));
                    let target = n
                        .child_by_field_name("left")
                        .or_else(|| n.child_by_field_name("argument"));
                    match target.and_then(|t| self.access(t)) {
                        Some(a) => {
                            stack.extend(a.child_by_field_name("index"));
                            if self.is_named(a) {
                                self.trace.may_store(&hunterkai_parse::span(&n));
                            } else {
                                self.trace.touch_any();
                            }
                        }
                        None => stack.extend(target),
                    }
                }
                "call_expression" => {
                    let callee = n.child_by_field_name("function");
                    stack.extend(n.child_by_field_name("arguments"));
                    match callee {
                        Some(f) if f.kind() == "super" && self.is_receiver() => self.trace.show(),
                        // It runs code that sees the variables here.
                        Some(f) if self.is_eval(f) => self.trace.escape(),
                        Some(f) => stack.push(f),
                        None => {}
                    }
                }
                // A constructor may return another object than the one it was run on.
                "return_statement" => {
                    if self.is_constructor && first_named(n).is_some() {
                        self.trace.gives_another();
                    }
                    stack.extend(first_named(n));
                }
                "await_expression" | "yield_expression" => {
                    self.trace.show();
                    stack.extend(named_children(n).into_iter().rev());
                }
                k if is_scope(k) => {
                    if self.names_object(n) {
                        self.trace.escape();
                    }
                }
                _ => stack.extend(named_children(n).into_iter().rev()),
            }
        }
    }
}
