//! Field stores a later store of the same function replaces, found on the syntax tree of a
//! function whose IR is complete (see [`hunterkai_ir::field_stores`] for what counts).
//!
//! A [`Walk`] follows one object by the one name it has: the receiver of `__init__`, or a local
//! variable a statement `name = Class(...)` or `name = {...}` binds, when the function names
//! that variable nowhere but in the statements after that one. The receiver of another method
//! is walked only to see whether the method keeps it to itself. Straight-line statements and
//! `if` are walked in order; any other statement is only searched for uses of the object. Each
//! use of the name must be a field access the IR recorded at the same place; every other use,
//! and every use inside a nested function, a lambda, a class or a generator, lets the object
//! go. An instance has attributes and a dictionary has keys: the other kind of access runs a
//! method.

use hunterkai_core::Span;
use hunterkai_ir::field_stores::{
    FieldStores, MAX_BRANCHES, MAX_OBJECTS, ObjectTrace, TracedObject, repeated_stores,
};
use hunterkai_ir::{ContainerKind, Function, FunctionKind, ParamKind, ValueId, ValueKind};
use hunterkai_parse::Node;

use super::Lowerer;
use crate::scope::{children_by_field, field, is_misread_match, named_children};

/// Builtins that read the local variables of the function calling them, or run code there.
pub(super) const FRAME_READERS: [&str; 4] = ["locals", "vars", "eval", "exec"];

/// What gives the variables of a frame.
pub(super) const FRAME_VARIABLES: [&str; 2] = ["f_locals", "getargvalues"];

/// True when the body of a function names one of the [`FRAME_READERS`]. In a class body, whose
/// local variables become the attributes of the class, they may define any attribute.
pub(super) fn reads_frame(func: &Function) -> bool {
    func.values.iter().any(
        |v| matches!(&v.kind, ValueKind::Global { name } if FRAME_READERS.contains(&name.as_str())),
    )
}

/// How the fields of an object are written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    /// `object.name`
    Attribute,
    /// `object["name"]`
    Key,
}

/// A local variable bound to an object the function builds.
struct Local<'t> {
    name: String,
    object: ValueId,
    access: Access,
    /// The statements after the one that builds it, to the end of its block.
    after: Vec<Node<'t>>,
    /// Where the building statement starts and the block ends.
    from: usize,
    to: usize,
}

impl Lowerer<'_> {
    /// Find the replaced field stores of the function being lowered, whose definition is
    /// `node`, and whether a constructor or a method keeps its receiver to itself.
    #[inline(never)]
    pub(super) fn find_replaced_stores(&mut self, node: Node<'_>) {
        let func = &self.cur.func;
        // Whatever a decorator puts around the function gets the object first, and the body of
        // an async function or of a generator runs later.
        let is_followed = matches!(func.kind, FunctionKind::Constructor | FunctionKind::Method)
            && func.decorators.is_empty()
            && !(func.is_async || func.is_generator);
        let receiver = func.params.first();
        let receiver = receiver
            .filter(|p| is_followed && p.kind == ParamKind::Receiver)
            .map(|p| (p.value, p.name.as_str()));
        let repeated = repeated_stores(func);
        if receiver.is_none() && repeated.is_empty() {
            return;
        }
        // Statements the parser could not read are missing from the IR.
        if node.has_error() {
            return;
        }
        let mut left = self.field_walk_left;
        let found = replaced_stores(self.src, func, node, receiver, &repeated, &mut left);
        self.field_walk_left = left;
        // What lowering the body found out stays.
        self.cur.func.field_stores = FieldStores {
            super_of_another: self.cur.func.field_stores.super_of_another,
            ..found
        };
    }
}

fn replaced_stores(
    src: &[u8],
    func: &Function,
    node: Node<'_>,
    receiver: Option<(ValueId, &str)>,
    repeated: &[ValueId],
    left: &mut u32,
) -> FieldStores {
    let mut out = FieldStores::default();
    let body = field(node, "body").map(named_children).unwrap_or_default();
    if let Some((object, name)) = receiver {
        let is_constructor = func.kind == FunctionKind::Constructor;
        let traced = TracedObject::Value(object);
        let mut walk = Walk {
            src,
            name,
            access: Access::Attribute,
            is_receiver: true,
            is_constructor,
            trace: if is_constructor {
                ObjectTrace::new(func, traced, true)
            } else {
                ObjectTrace::of_method(func, traced)
            },
            left: &mut *left,
            depth: 0,
            apart: true,
        };
        walk.stmts(&body);
        let t = walk.trace.finish(object);
        out.keeps_receiver = t.keeps_object;
        out.base_calls = t.base_calls;
        out.before_base = t.before_base;
        out.cut |= t.cut;
        out.objects.extend(t.replaced);
    }
    let mut built: Vec<(Place, ValueId, Access)> = repeated
        .iter()
        .filter_map(|&v| {
            let value = func.value(v)?;
            let access = match &value.kind {
                ValueKind::Call { .. } => Access::Attribute,
                ValueKind::Container {
                    container: ContainerKind::Dict,
                    ..
                } => Access::Key,
                _ => return None,
            };
            Some((place(&value.span()), v, access))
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
            name: &l.name,
            access: l.access,
            is_receiver: false,
            is_constructor: false,
            trace: ObjectTrace::new(func, TracedObject::Value(l.object), false),
            left: &mut *left,
            depth: 0,
            apart: true,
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
    matches!(kind, "function_definition" | "lambda" | "class_definition")
}

/// The variables bound to one of the objects `built` by a statement of their own, which the
/// function names only from that statement to the end of its block, in source order. `None`
/// when the walk ran out of nodes.
fn locals<'t>(
    src: &[u8],
    node: Node<'t>,
    body: &[Node<'t>],
    built: &[(Place, ValueId, Access)],
    left: &mut u32,
) -> Option<Vec<Local<'t>>> {
    let mut out: Vec<Local<'t>> = Vec::new();
    let mut blocks: Vec<Vec<Node<'t>>> = vec![body.to_vec()];
    while let Some(block) = blocks.pop() {
        for (i, &stmt) in block.iter().enumerate() {
            *left = left.checked_sub(1)?;
            if let Some((name, value)) = binding(stmt)
                && let Some(&(_, object, access)) = built
                    .iter()
                    .find(|(at, ..)| *at == place(&hunterkai_parse::span(&value)))
            {
                out.push(Local {
                    name: hunterkai_parse::text(&name, src).into_owned(),
                    object,
                    access,
                    after: block.get(i + 1..).unwrap_or_default().to_vec(),
                    from: stmt.start_byte(),
                    to: block.last().map_or(0, |n| n.end_byte()),
                });
            }
            // The blocks nested in it, at any depth of its clauses.
            let mut stack = vec![stmt];
            while let Some(n) = stack.pop() {
                *left = left.checked_sub(1)?;
                if is_scope(n.kind()) {
                    continue;
                }
                for c in named_children(n) {
                    match c.kind() {
                        "block" => blocks.push(named_children(c)),
                        k if k.ends_with("_clause") => stack.push(c),
                        _ => {}
                    }
                }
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
        if n.kind() == "identifier" {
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
        match n.kind() {
            "attribute" => stack.extend(field(n, "object").map(|o| (o, nested))),
            "keyword_argument" => stack.extend(field(n, "value").map(|v| (v, nested))),
            _ => stack.extend(named_children(n).into_iter().map(|c| (c, nested))),
        }
    }
    out.sort_by_key(|l| l.from);
    Some(out)
}

/// `name = value` as a statement of its own.
fn binding(stmt: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if stmt.kind() != "expression_statement" {
        return None;
    }
    let [one] = named_children(stmt)[..] else {
        return None;
    };
    if one.kind() != "assignment" {
        return None;
    }
    let (name, value) = (field(one, "left")?, field(one, "right")?);
    (name.kind() == "identifier").then_some((name, value))
}

/// One object followed through a list of statements.
struct Walk<'w, 'f> {
    src: &'w [u8],
    name: &'w str,
    access: Access,
    /// The object is the receiver of the constructor or the method being walked.
    is_receiver: bool,
    /// The function may call the constructor of a base class on the object.
    is_constructor: bool,
    trace: ObjectTrace<'f>,
    /// Syntax nodes the lowerer may still visit in this file.
    left: &'w mut u32,
    /// Branches the walk is inside of.
    depth: u32,
    /// False inside a statement that is only searched for uses, and inside a comprehension:
    /// they may run their parts again, or go on after an exception of one.
    apart: bool,
}

/// What is left to report of a node once its parts are visited.
enum Then<'t> {
    /// The call `call` of a base class's constructor runs. `by_name`: of a class named there,
    /// with the object as its first argument.
    Constructs { call: Node<'t>, by_name: bool },
    /// The parts of a comprehension end; [`Walk::apart`] is what it was before.
    Apart(bool),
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
        node.kind() == "identifier" && is_text(self.src, node, self.name)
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
                for c in named_children(node) {
                    match c.kind() {
                        "assignment" => self.assignment(c),
                        "augmented_assignment" => self.augmented(c),
                        _ => self.uses(c),
                    }
                }
            }
            "if_statement" if self.depth < MAX_BRANCHES => {
                self.depth += 1;
                self.if_statement(node);
                self.depth -= 1;
            }
            "return_statement" => {
                self.uses(node);
                if self.is_receiver {
                    self.trace.hand_over();
                } else {
                    self.trace.lose();
                }
            }
            "raise_statement" => {
                self.uses(node);
                self.trace.lose();
            }
            // The function names a local object nowhere past its own block, and a constructor's
            // statements are not in a loop.
            "break_statement" | "continue_statement" => self.trace.lose(),
            "pass_statement"
            | "assert_statement"
            | "import_statement"
            | "import_from_statement"
            | "future_import_statement"
            | "global_statement"
            | "nonlocal_statement"
            | "print_statement" => self.uses(node),
            kind => {
                if kind == "if_statement" {
                    self.trace.note_cut();
                }
                // It may run its parts any number of times, in part or not at all.
                self.trace.show();
                self.apart = false;
                self.uses(node);
                self.apart = true;
            }
        }
    }

    fn if_statement(&mut self, node: Node<'_>) {
        if let Some(c) = field(node, "condition") {
            self.uses(c);
        }
        self.trace.branch();
        if let Some(b) = field(node, "consequence") {
            self.stmts(&named_children(b));
        }
        self.trace.next_alternative();
        for alt in children_by_field(node, "alternative") {
            if alt.kind() == "elif_clause" {
                if let Some(c) = field(alt, "condition") {
                    self.uses(c);
                }
                self.trace.next_condition();
                if let Some(b) = field(alt, "consequence") {
                    self.stmts(&named_children(b));
                }
                self.trace.next_alternative();
            } else if let Some(b) = field(alt, "body") {
                self.stmts(&named_children(b));
            }
        }
        self.trace.meet();
    }

    /// `target = ... = value`: the value first, then the targets.
    fn assignment(&mut self, node: Node<'_>) {
        if is_misread_match(node) {
            // The IR shows no part of it.
            self.trace.show();
            self.uses(node);
            return;
        }
        let mut targets = Vec::new();
        let mut cur = node;
        loop {
            if !self.visit() {
                return;
            }
            targets.extend(field(cur, "left"));
            match field(cur, "right") {
                Some(r) if r.kind() == "assignment" => cur = r,
                Some(r) => {
                    self.uses(r);
                    break;
                }
                None => {
                    // `self.size: int` stores nothing, but other targets are evaluated.
                    for t in targets {
                        let object = field(t, "object").filter(|_| t.kind() == "attribute");
                        if !object.is_some_and(|o| self.is_object(o)) {
                            self.uses(t);
                        }
                    }
                    return;
                }
            }
        }
        targets.reverse();
        while let Some(t) = targets.pop() {
            if !self.visit() {
                return;
            }
            match t.kind() {
                "pattern_list" | "tuple_pattern" | "list_pattern" | "parenthesized_expression" => {
                    targets.extend(named_children(t).into_iter().rev());
                }
                _ => self.target(t),
            }
        }
    }

    /// `target op= value`.
    fn augmented(&mut self, node: Node<'_>) {
        if let Some(r) = field(node, "right") {
            self.uses(r);
        }
        if let Some(l) = field(node, "left") {
            self.target(l);
        }
    }

    /// A target a statement always stores into.
    fn target(&mut self, target: Node<'_>) {
        let span = hunterkai_parse::span(&target);
        match target.kind() {
            "attribute" if field(target, "object").is_some_and(|o| self.is_object(o)) => {
                if self.access == Access::Attribute {
                    self.trace.store(&span);
                } else {
                    self.trace.escape();
                }
            }
            "subscript" if field(target, "value").is_some_and(|o| self.is_object(o)) => {
                let keys = children_by_field(target, "subscript");
                for &k in &keys {
                    self.uses(k);
                }
                match keys.as_slice() {
                    _ if self.access == Access::Attribute => self.trace.escape(),
                    [k] if self.is_text_key(*k) => self.trace.store(&span),
                    // A number and the text of its digits are two keys the IR does not tell
                    // apart.
                    _ => self.trace.touch_any(),
                }
            }
            _ => self.uses(target),
        }
    }

    /// A string literal (not of bytes).
    fn is_text_key(&self, key: Node<'_>) -> bool {
        let bytes = self
            .src
            .get(key.start_byte()..key.end_byte())
            .unwrap_or_default();
        key.kind() == "string"
            && !bytes
                .iter()
                .take_while(|b| !matches!(b, b'"' | b'\''))
                .any(|b| matches!(b, b'b' | b'B'))
    }

    /// True when a node names the object anywhere, or a builtin that finds it by itself: what a
    /// nested definition evaluates around it (a default, a decorator, an annotation) runs here.
    fn names_object(&mut self, node: Node<'_>) -> bool {
        let mut stack = vec![node];
        while let Some(n) = stack.pop() {
            if !self.visit()
                || self.is_object(n)
                || self.is_frame_reader(n)
                || self.is_backquoted(n)
            {
                return true;
            }
            stack.extend(named_children(n));
        }
        false
    }

    /// True for `` `self` ``, which is `repr(self)` in Python 2 and a string to the grammar.
    fn is_backquoted(&self, node: Node<'_>) -> bool {
        node.kind() == "string" && self.src.get(node.start_byte()) == Some(&b'`')
    }

    /// True for the name of one of the [`FRAME_READERS`].
    fn is_frame_reader(&self, node: Node<'_>) -> bool {
        node.kind() == "identifier" && FRAME_READERS.iter().any(|r| is_text(self.src, node, r))
    }

    /// Report every use of the object in a node, a statement or an expression whose parts may
    /// all run.
    fn uses(&mut self, node: Node<'_>) {
        let mut stack = vec![node];
        // Each with how many nodes are left to visit once the parts are done.
        let mut then: Vec<(usize, Then<'_>)> = Vec::new();
        loop {
            while let Some((_, last)) = then.pop_if(|t| t.0 == stack.len()) {
                match last {
                    Then::Constructs { call, by_name } => {
                        let span = hunterkai_parse::span(&call);
                        self.trace.base_constructor(&span, self.apart);
                        if by_name {
                            self.trace.escape();
                        }
                    }
                    Then::Apart(apart) => self.apart = apart,
                }
            }
            let Some(n) = stack.pop() else {
                return;
            };
            if self.trace.escaped() || !self.visit() {
                return;
            }
            match n.kind() {
                "identifier" => {
                    if self.is_object(n) || (self.is_receiver && is_text(self.src, n, "super")) {
                        self.trace.escape();
                    }
                }
                "attribute" => match field(n, "object") {
                    Some(o) if self.is_object(o) => self.field_use(n, Access::Attribute),
                    Some(o) => stack.push(o),
                    None => {}
                },
                "subscript" => {
                    stack.extend(children_by_field(n, "subscript").into_iter().rev());
                    match field(n, "value") {
                        Some(o) if self.is_object(o) => self.field_use(n, Access::Key),
                        Some(o) => stack.push(o),
                        None => {}
                    }
                }
                "keyword_argument" => stack.extend(field(n, "value")),
                "call" => {
                    let callee = field(n, "function");
                    let arguments = field(n, "arguments");
                    // A constructor runs after its arguments.
                    let constructs = |by_name| Then::Constructs { call: n, by_name };
                    match callee {
                        Some(f) if self.is_constructor && self.is_base_constructor(f) => {
                            then.push((stack.len(), constructs(false)));
                            stack.extend(arguments);
                            continue;
                        }
                        // `Base.__init__(self, ...)`
                        Some(f) if self.is_constructor && self.constructs(n, f) => {
                            then.push((stack.len(), constructs(true)));
                            let rest = arguments.map(named_children).unwrap_or_default();
                            stack.extend(rest.into_iter().skip(1).rev());
                            stack.push(f);
                            continue;
                        }
                        _ => stack.extend(arguments),
                    }
                    match callee {
                        Some(f) if self.is_frame_reader(f) => self.trace.escape(),
                        Some(f) => stack.push(f),
                        None => {}
                    }
                }
                "list_comprehension" | "set_comprehension" | "dictionary_comprehension" => {
                    then.push((stack.len(), Then::Apart(self.apart)));
                    self.apart = false;
                    stack.extend(named_children(n).into_iter().rev());
                }
                "exec_statement" => self.trace.escape(),
                "string" if self.is_backquoted(n) => self.trace.escape(),
                "await" | "yield" => {
                    self.trace.show();
                    stack.extend(named_children(n).into_iter().rev());
                }
                // Its first iterable is evaluated where it stands, the rest when its elements
                // are asked for.
                "generator_expression" => {
                    let mut first = true;
                    for c in named_children(n) {
                        if first && c.kind() == "for_in_clause" {
                            first = false;
                            if field(c, "left").is_some_and(|l| self.names_object(l)) {
                                self.trace.escape();
                            }
                            stack.extend(field(c, "right"));
                        } else if self.names_object(c) {
                            self.trace.escape();
                        }
                    }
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

    /// True for `Class.__init__(object, ...)`.
    fn constructs(&self, call: Node<'_>, callee: Node<'_>) -> bool {
        callee.kind() == "attribute"
            && field(callee, "attribute").is_some_and(|a| is_text(self.src, a, "__init__"))
            && field(callee, "object").is_some_and(|o| !self.is_object(o))
            && field(call, "arguments")
                .and_then(|a| named_children(a).first().copied())
                .is_some_and(|a| self.is_object(a))
    }

    /// True for `super().__init__` and `super(Class, object).__init__`, whatever class is
    /// named: the constructor that runs is one of the object's own class.
    fn is_base_constructor(&self, callee: Node<'_>) -> bool {
        let of_super = |o: Node<'_>| {
            let arguments = field(o, "arguments")
                .map(named_children)
                .unwrap_or_default();
            o.kind() == "call"
                && field(o, "function")
                    .is_some_and(|f| f.kind() == "identifier" && is_text(self.src, f, "super"))
                && match arguments[..] {
                    [] => true,
                    [class, of] => self.is_object(of) && self.names_class(class),
                    _ => false,
                }
        };
        callee.kind() == "attribute"
            && field(callee, "attribute").is_some_and(|a| is_text(self.src, a, "__init__"))
            && field(callee, "object").is_some_and(of_super)
    }

    /// True for an expression that names a class and runs no other code: a dotted name, or the
    /// class of the object.
    fn names_class(&self, node: Node<'_>) -> bool {
        match node.kind() {
            "identifier" => !self.is_object(node),
            "attribute" => {
                let is_class =
                    field(node, "attribute").is_some_and(|a| is_text(self.src, a, "__class__"));
                field(node, "object")
                    .is_some_and(|o| o.kind() == "identifier" && self.is_object(o) == is_class)
            }
            "call" => {
                let arguments = field(node, "arguments").map(named_children);
                field(node, "function").is_some_and(|f| is_text(self.src, f, "type"))
                    && matches!(arguments.unwrap_or_default()[..], [of] if self.is_object(of))
            }
            _ => false,
        }
    }

    fn field_use(&mut self, node: Node<'_>, access: Access) {
        if access == self.access {
            self.trace.read(&hunterkai_parse::span(&node));
        } else {
            self.trace.escape();
        }
    }
}
