//! How a JavaScript or TypeScript module hands a function or a class to the other files.
//!
//! `module.exports = memberOf` and `export default memberOf` make the function the module itself:
//! whoever imports it chooses the name. `module.exports = { read: memberOf }` and `export {
//! memberOf as read }` give it a name of their own. So a call in another file may use a name that
//! the function's own file never writes next to the function.
//!
//! In Python every name of a module can be imported, so nothing is asked here.

use hunterkai_parse::Node;

use crate::functions::own_class;
use crate::syntax::{name_of, named_children, string_literal, text};
use crate::value_uses::{Walk, is_function, occurrences_of};

/// Most steps climbed from a value to the statement that exports it.
const MAX_CLIMB: usize = 16;
/// Most places of a name read for one that exports it.
const MAX_PLACES: usize = 128;

/// What a module exports a value as.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Exported {
    /// The module is the value (`module.exports = memberOf`).
    pub whole: bool,
    /// The names it has in what the module exports.
    pub names: Vec<String>,
}

impl Exported {
    /// The module exports it in some way.
    pub(crate) fn any(&self) -> bool {
        self.whole || !self.names.is_empty()
    }

    /// Is this the name it has there? None asks for the module itself.
    pub(crate) fn is(&self, name: Option<&str>) -> bool {
        match name {
            None => self.whole,
            Some(name) => self.names.iter().any(|n| n == name),
        }
    }

    fn add(&mut self, other: Exported) {
        self.whole |= other.whole;
        self.names.extend(other.names);
    }
}

/// What the module exports a function or a class as, where it is written and by the name it is
/// declared under. A work bound leaves the question bounded.
pub(crate) fn exported<'t>(w: &mut Walk<'_, 't>, definition: Node<'t>) -> Exported {
    let mut out = Exported::default();
    if w.py() {
        return out;
    }
    let place = exported_at(w, definition);
    out.add(place);
    let declared = matches!(
        definition.kind(),
        "function_declaration"
            | "generator_function_declaration"
            | "class_declaration"
            | "abstract_class_declaration"
    );
    let around = w.parent(definition);
    let name = match around {
        _ if declared => definition.child_by_field_name("name"),
        Some(p) if p.kind() == "variable_declarator" => p.child_by_field_name("name"),
        Some(p) if p.kind() == "assignment_expression" => p.child_by_field_name("left"),
        _ => None,
    };
    let Some(name) = name.filter(|n| matches!(n.kind(), "identifier" | "type_identifier")) else {
        return out;
    };
    let written = text(name, w.src()).into_owned();
    let Some(places) = occurrences_of(w, written.as_bytes(), MAX_PLACES) else {
        return out;
    };
    for place in places.into_iter().filter(|p| p.node.id() != name.id()) {
        let place = exported_at(w, place.node);
        out.add(place);
    }
    out.names.sort();
    out.names.dedup();
    out
}

/// What the module exports the value at `value` as, by the code around it.
pub(crate) fn exported_at<'t>(w: &mut Walk<'_, 't>, value: Node<'t>) -> Exported {
    let whole = || Exported {
        whole: true,
        names: Vec::new(),
    };
    let named = |name: Option<String>| Exported {
        whole: false,
        names: name.into_iter().collect(),
    };
    let (src, lang) = (w.src(), w.lang());
    let mut cur = value;
    // The key of the exported object that holds it.
    let mut key: Option<String> = None;
    for _ in 0..MAX_CLIMB {
        let Some(parent) = w.parent(cur) else {
            return Exported::default();
        };
        let holds = |field: &str| {
            parent
                .child_by_field_name(field)
                .is_some_and(|c| c.id() == cur.id())
        };
        let as_module = |key: Option<String>| match key {
            Some(key) => named(Some(key)),
            None => whole(),
        };
        match parent.kind() {
            "parenthesized_expression" | "as_expression" | "satisfies_expression" => {}
            "pair" if holds("value") => key = key.or_else(|| name_of(parent, src, lang)),
            "object" => {
                let own = match cur.kind() {
                    "shorthand_property_identifier" => Some(text(cur, src).into_owned()),
                    // `{ memberOf(token) { ... } }`
                    _ => cur
                        .child_by_field_name("name")
                        .and_then(|n| name_of(n, src, lang)),
                };
                key = key.or(own);
                if key.is_none() {
                    return Exported::default();
                }
            }
            "export_specifier" if holds("name") => {
                let from = w
                    .parent(parent)
                    .and_then(|clause| w.parent(clause))
                    .and_then(|statement| statement.child_by_field_name("source"));
                if from.is_some() {
                    // Something of the other module.
                    return Exported::default();
                }
                let own = parent
                    .child_by_field_name("alias")
                    .and_then(|a| match a.kind() {
                        "string" => string_literal(a, src, lang).map(|s| s.value),
                        _ => Some(text(a, src).into_owned()),
                    })
                    .unwrap_or_else(|| text(cur, src).into_owned());
                return match own.as_str() {
                    "default" => whole(),
                    _ => named(Some(own)),
                };
            }
            "export_statement" => {
                let mut cursor = parent.walk();
                // `export default f`, and `export = f` of TypeScript.
                let mut parts = parent.children(&mut cursor);
                if parts.any(|c| matches!(c.kind(), "default" | "=")) {
                    return as_module(key);
                }
                let own = cur
                    .child_by_field_name("name")
                    .and_then(|n| name_of(n, src, lang));
                return named(key.or(own));
            }
            // `export const memberOf = (token) => ...`
            "variable_declarator" if holds("value") => {
                let Some(name) = parent.child_by_field_name("name") else {
                    return Exported::default();
                };
                key = key.or_else(|| name_of(name, src, lang));
            }
            "lexical_declaration" | "variable_declaration" => {}
            "assignment_expression" if holds("right") => {
                let Some(target) = parent.child_by_field_name("left") else {
                    return Exported::default();
                };
                let target = text(target, src);
                let member = target
                    .strip_prefix("module.exports")
                    .or_else(|| target.strip_prefix("exports"));
                match member {
                    // `exports = module.exports = f`, and the other way round.
                    Some("") if target == "exports" => {}
                    Some("" | ".default") => return as_module(key),
                    Some(member) if member.starts_with(['.', '[']) => {
                        let left = parent.child_by_field_name("left");
                        return named(key.or(left.and_then(|l| name_of(l, src, lang))));
                    }
                    _ => return Exported::default(),
                }
            }
            _ => return Exported::default(),
        }
        cur = parent;
    }
    w.hit_bound();
    Exported::default()
}

/// Can another file of the scan reach the function: is it one of a class, a member of some
/// object, or one that the module hands out? A function inside another one, or one that a
/// JavaScript module keeps to itself, is called by its own file only. A script without imports
/// and exports shares its functions with every other script of the page.
pub(crate) fn is_open<'t>(w: &mut Walk<'_, 't>, function: Node<'t>) -> bool {
    if own_class(w, function).is_some() {
        return true;
    }
    let member = w.parent(function).is_some_and(|p| {
        let target = p.child_by_field_name("left");
        matches!(p.kind(), "assignment" | "assignment_expression")
            && target.is_some_and(|t| t.kind() != "identifier")
    });
    if member || exported(w, function).any() || w.bounded() {
        return true;
    }
    !is_inside_function(w, function) && (w.py() || is_script(w))
}

/// Does the unit neither import nor export anything?
fn is_script(w: &Walk<'_, '_>) -> bool {
    let exports = |src: &[u8]| src.windows(6).any(|s| s == b"export");
    w.unit().index().modules.is_empty() && !exports(w.src())
}

fn is_inside_function<'t>(w: &mut Walk<'_, 't>, node: Node<'t>) -> bool {
    !matches!(crate::bindings::function_around(w, node), Some(None))
}

/// May a client of the application call the function: it stands below a directive that says so
/// (`"use server"`), in its own body or, when it is exported, at the top of the file?
pub(crate) fn is_remote<'t>(
    w: &mut Walk<'_, 't>,
    directives: &[String],
    function: Node<'t>,
) -> bool {
    if w.py() || directives.is_empty() || !is_function(function.kind()) {
        return false;
    }
    let body = function.child_by_field_name("body");
    if body.is_some_and(|b| b.kind() == "statement_block" && starts_with(w, b, directives)) {
        return true;
    }
    let root = w.unit().parsed.root();
    starts_with(w, root, directives) && (exported(w, function).any() || w.bounded())
}

/// Is one of the strings a block starts with such a directive?
fn starts_with<'t>(w: &Walk<'_, 't>, block: Node<'t>, directives: &[String]) -> bool {
    named_children(block)
        .into_iter()
        .filter(|n| n.kind() != "comment")
        .map_while(|n| {
            let only = (n.kind() == "expression_statement").then(|| n.named_child(0))??;
            string_literal(only, w.src(), w.lang())
        })
        .any(|s| directives.contains(&s.value))
}
