//! The functions of a unit that a call may run, and where they return.
//!
//! A helper whose body is in sight is read, not believed by its name. The settings analysis asks
//! this module what decides a condition (`if (isLocal())`), the token analysis what a function
//! does that is said to fetch, sign or keep a token.

use hunterkai_parse::Node;

use crate::bindings::{Bound, bindings_of, class_around, is_class, is_require};
use crate::names::normalize_name;
use crate::syntax::{Via, name_of, named_children, text, unwrap_expr};
use crate::value_uses::{Walk, is_function};

/// Most nodes of a function read for its `return` statements.
const MAX_BODY_NODES: usize = 4096;

/// The functions a call may run.
pub(crate) enum Called<'t> {
    /// Any of these.
    Functions(Vec<Node<'t>>),
    /// Something this unit shows, but not as a function that can be read.
    Unread,
}

/// Is this the object a method belongs to?
pub(crate) fn is_own_object<'t>(w: &Walk<'_, 't>, node: Node<'t>) -> bool {
    matches!(text(node, w.src()).as_ref(), "this" | "self" | "cls")
}

/// The class whose body holds a function: as a method, or as the value of a field.
pub(crate) fn own_class<'t>(w: &Walk<'_, 't>, function: Node<'t>) -> Option<Node<'t>> {
    let mut cur = function;
    // The body of the class, with a decorated definition or a field between.
    for _ in 0..3 {
        cur = w.parent(cur)?;
        if is_class(cur.kind()) {
            return Some(cur);
        }
    }
    None
}

/// The functions of this unit that `callee` may stand for. None when the unit does not show what
/// it is: something imported, a parameter, a member of an object made elsewhere.
pub(crate) fn functions_called<'t>(w: &mut Walk<'_, 't>, callee: Node<'t>) -> Option<Called<'t>> {
    if callee.kind() != "identifier" {
        return methods_called(w, callee);
    }
    let Some(bindings) = bindings_of(w, callee) else {
        return Some(Called::Unread);
    };
    let root = w.unit().parsed.root();
    let mut functions = Vec::new();
    let mut elsewhere = false;
    for site in &bindings.sites {
        match &site.bound {
            Bound::Nothing => {}
            Bound::Import | Bound::Parameter(_) | Bound::Field { .. } => elsewhere = true,
            Bound::Value(v) => {
                let v = unwrap_expr(*v);
                let member = matches!(
                    v.kind(),
                    "identifier" | "member_expression" | "attribute" | "subscript_expression"
                );
                if is_function(v.kind()) {
                    functions.push(v);
                } else if member || is_require(v, w.src()) {
                    // Another name of something: `const isLocal = environment.isLocal`.
                    elsewhere = true;
                } else {
                    return Some(Called::Unread);
                }
            }
            // The name of a function declaration.
            Bound::Opaque => {
                let own = root.named_descendant_for_byte_range(site.at, site.at + 1);
                match own.and_then(|n| w.parent(n)) {
                    Some(f) if is_function(f.kind()) => functions.push(f),
                    _ => return Some(Called::Unread),
                }
            }
        }
    }
    match (functions.is_empty(), elsewhere) {
        (true, _) => None,
        (false, true) => Some(Called::Unread),
        (false, false) => Some(Called::Functions(functions)),
    }
}

/// The methods and functions of the unit under the name of the member a call runs: those of the
/// class for `this` and `self`, and otherwise any, since the object may be one of theirs.
fn methods_called<'t>(w: &mut Walk<'_, 't>, callee: Node<'t>) -> Option<Called<'t>> {
    let name = name_of(callee, w.src(), w.lang())?;
    let resolved = w.unit().resolve(callee);
    if resolved.is_some_and(|r| r.via != Via::Global) {
        // A member of something imported.
        return None;
    }
    let mut functions = functions_named(w, &name)?;
    let object = callee.child_by_field_name("object");
    if object.is_some_and(|o| is_own_object(w, o))
        && let Some(class) = class_around(w, callee)
    {
        let own = |f: &Node<'t>| class_around(w, *f).map(|c| c.id()) == Some(class.id());
        let methods: Vec<Node<'t>> = functions.iter().copied().filter(own).collect();
        if !methods.is_empty() {
            functions = methods;
        }
    }
    (!functions.is_empty()).then_some(Called::Functions(functions))
}

/// The functions and methods of the unit with exactly this name. None when too many share it to
/// be read.
pub(crate) fn functions_named<'t>(w: &mut Walk<'_, 't>, name: &str) -> Option<Vec<Node<'t>>> {
    let functions = w.unit().functions_named(&normalize_name(name));
    if !w.spend(functions.len()) {
        return None;
    }
    let same = functions.iter().filter(|(written, _)| written == name);
    Some(same.map(|(_, f)| *f).collect())
}

/// What a function gives back: the value of each `return`, or the expression that an arrow
/// function is. A `return` without a value, and the end of the body, give nothing. None as in
/// [`returns_of`], and for a function without a body.
pub(crate) fn values_returned<'t>(
    w: &mut Walk<'_, 't>,
    function: Node<'t>,
) -> Option<Vec<Node<'t>>> {
    let body = function.child_by_field_name("body")?;
    if !matches!(body.kind(), "block" | "statement_block") {
        return Some(vec![body]);
    }
    let returns = returns_of(w, body)?.into_iter();
    let values = returns.filter_map(|r| named_children(r).first().copied());
    Some(values.collect())
}

/// The `return` statements in the body of a function, in source order, without those of the
/// functions and classes in it. None for a generator, whose result is no value it returns, and
/// (the question bounded) for a body too long to read.
pub(crate) fn returns_of<'t>(w: &mut Walk<'_, 't>, body: Node<'t>) -> Option<Vec<Node<'t>>> {
    let mut found = Vec::new();
    let mut stack = vec![body];
    let mut seen = 0usize;
    while let Some(n) = stack.pop() {
        seen += 1;
        if seen > MAX_BODY_NODES || !w.spend(1) {
            w.hit_bound();
            return None;
        }
        match n.kind() {
            "return_statement" => found.push(n),
            "yield" | "yield_expression" => return None,
            k if is_function(k) || is_class(k) => continue,
            _ => {}
        }
        let mut children = named_children(n);
        children.reverse();
        stack.extend(children);
    }
    Some(found)
}
