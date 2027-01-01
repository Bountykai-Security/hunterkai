//! Whether a value serves for more than to be recognised again (`other_use`).
//!
//! Code that waits for an answer marks its request with a random number, keeps the mark in an
//! object that a library makes to keep one value in, and asks when the answer comes whether it
//! still holds the mark (`if (latest.current === mark)` after `const latest = useRef(null)`).
//! Both sides of that comparison are the code's own: nobody can hand in a guess, so the number
//! need not be hard to guess.
//!
//! The value must be bound to a local of a function that gets no other value, and the holder to
//! another. Every occurrence of the local stores it in a field of the holder or compares it with
//! one, and every occurrence of the holder does the same or writes a literal to a field. Nothing
//! else can read the value then.
//!
//! A field of `this` or `self` is no such place, whoever names it: the object may be sent, stored
//! or shown as a whole. Any other use of the value counts, and so does a work bound.

use std::collections::HashSet;

use hunterkai_core::decisions::Comparison;
use hunterkai_parse::Node;

use crate::bindings::{Bound, bindings_of, reads_of};
use crate::decisions::compared;
use crate::lazy_regex::Regex;
use crate::names::normalize_name;
use crate::predicates::Paths;
use crate::syntax::{literal, name_of, unwrap_expr};
use crate::value_uses::{Walk, is_wrapper};

/// Most steps climbed from the value to the local that takes it.
const MAX_CLIMB: usize = 64;

/// What may be done with the value on its way, and where it may be kept.
#[derive(Debug)]
pub(crate) struct Mark {
    /// Functions that turn a number into text or the other way round.
    pub conversions: Regex,
    /// Functions of libraries that make an object to keep one value in.
    pub holders: Paths,
}

/// Does the code only compare the value at `node` with itself? False when the value has another
/// use, and when a work bound was hit.
pub(crate) fn only_recognised<'t>(w: &mut Walk<'_, 't>, node: Node<'t>, mark: &Mark) -> bool {
    kept_in_holder(w, node, mark).unwrap_or(false) && !w.bounded()
}

fn kept_in_holder<'t>(w: &mut Walk<'_, 't>, node: Node<'t>, mark: &Mark) -> Option<bool> {
    let local = bound_to(w, node, mark)?;
    if bindings_of(w, local)?.sites.len() != 1 {
        return None;
    }
    let mut fields = Vec::new();
    let (mut holder, mut asked) = (None, false);
    for place in reads_of(w, local)?.places {
        let field = match use_of(w, place.node)? {
            Use::Stored(field) => {
                holder = Some(field.child_by_field_name("object")?);
                field
            }
            Use::Compared(field) => {
                asked = true;
                field
            }
        };
        fields.push(field);
    }
    let reads = held_in(w, holder?, mark)?;
    let places: HashSet<usize> = reads.iter().map(Node::id).collect();
    let mut known = HashSet::new();
    for field in fields {
        let object = field.child_by_field_name("object")?;
        // A variable of the same name elsewhere is another one.
        if !is_field(field) || !places.contains(&object.id()) {
            return None;
        }
        known.insert(field.id());
    }
    for place in reads {
        let field = w.parent(place)?;
        let read = is_field(field) && is_in(field, "object", place);
        if !read || !(known.contains(&field.id()) || is_reset(w, field)?) {
            return None;
        }
    }
    Some(asked)
}

/// What one occurrence of the local does with the value.
enum Use<'t> {
    /// Stores it in this field, as a statement of its own.
    Stored(Node<'t>),
    /// Compares it with this expression.
    Compared(Node<'t>),
}

fn use_of<'t>(w: &mut Walk<'_, 't>, read: Node<'t>) -> Option<Use<'t>> {
    let (node, parent) = outside(w, read)?;
    if parent.kind() == "assignment_expression" {
        let field = parent.child_by_field_name("left")?;
        let alone = outside(w, parent)?.1.kind() == "expression_statement";
        let stores = alone && is_in(parent, "right", node) && is_field(field);
        return stores.then_some(Use::Stored(field));
    }
    let (comparison, left, right) = compared(parent)?;
    let equality = matches!(comparison, Comparison::Equal | Comparison::NotEqual);
    let other = if left.id() == node.id() { right } else { left };
    equality.then(|| Use::Compared(unwrap_expr(other)))
}

/// Does the code write a literal to this field here (`latest.current = null`)?
fn is_reset<'t>(w: &mut Walk<'_, 't>, field: Node<'t>) -> Option<bool> {
    let parent = w.parent(field)?;
    let assigns = parent.kind() == "assignment_expression" && is_in(parent, "left", field);
    let value = parent.child_by_field_name("right").filter(|_| assigns);
    Some(value.is_some_and(|v| literal(v, w.src(), w.lang()).is_some()))
}

/// `node` with what only wraps it, and what stands around that. None at the top of the unit, and
/// (the question bounded) when a work bound is hit.
pub(crate) fn outside<'t>(w: &mut Walk<'_, 't>, node: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    let mut node = node;
    for _ in 0..MAX_CLIMB {
        if !w.spend(1) {
            return None;
        }
        let parent = w.parent(node)?;
        if !is_wrapper(parent.kind()) {
            return Some((node, parent));
        }
        node = parent;
    }
    w.hit_bound();
    None
}

/// The local that is declared with the value, or with a text made of it.
fn bound_to<'t>(w: &mut Walk<'_, 't>, node: Node<'t>, mark: &Mark) -> Option<Node<'t>> {
    let mut cur = node;
    for _ in 0..MAX_CLIMB {
        if !w.spend(1) {
            return None;
        }
        let parent = w.parent(cur)?;
        let holds = |field: &str| is_in(parent, field, cur);
        match parent.kind() {
            "variable_declarator" => {
                let target = parent.child_by_field_name("name")?;
                return (target.kind() == "identifier").then_some(target);
            }
            "arguments" => {
                let call = w.parent(parent)?;
                let name = name_of(call.child_by_field_name("function")?, w.src(), w.lang())?;
                if !mark.conversions.is_match(&normalize_name(&name)) {
                    return None;
                }
                cur = call;
                continue;
            }
            "member_expression" if holds("object") => {}
            "call_expression" if holds("function") => {}
            "binary_expression" | "template_substitution" | "template_string" => {}
            kind if is_wrapper(kind) => {}
            _ => return None,
        }
        cur = parent;
    }
    w.hit_bound();
    None
}

/// Every place that reads the holder `object` names: a local bound once, to what one of the
/// `holders` makes.
fn held_in<'t>(w: &mut Walk<'_, 't>, object: Node<'t>, mark: &Mark) -> Option<Vec<Node<'t>>> {
    let sites = bindings_of(w, object)?.sites;
    let [site] = sites.as_slice() else {
        return None;
    };
    let Bound::Value(made) = &site.bound else {
        return None;
    };
    let function = unwrap_expr(*made).child_by_field_name("function")?;
    let makes = w.unit().resolve(function)?;
    if !mark.holders.matches(&makes.path) {
        return None;
    }
    let mut places = vec![object];
    places.extend(reads_of(w, object)?.places.iter().map(|p| p.node));
    Some(places)
}

/// Does `node` read or write a field by its name (`x.name`)?
fn is_field(node: Node<'_>) -> bool {
    node.kind() == "member_expression"
}

/// Is `node` this field of `parent`?
pub(crate) fn is_in(parent: Node<'_>, field: &str, node: Node<'_>) -> bool {
    parent
        .child_by_field_name(field)
        .is_some_and(|c| c.id() == node.id())
}
