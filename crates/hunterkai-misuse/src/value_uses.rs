//! Where a value goes inside its own function: through method calls on it, through conversions
//! that take it as an argument, and through the locals it is bound to. Rules use this to tell a
//! digest that only ever serves as a short identifier, or a hash of constant or non-secret input,
//! from one that protects something, and a decoded token read only for its time claims from one
//! that decides who gets in.
//!
//! Every answer errs towards "no": a use the walk does not understand, a value that leaves the
//! function, a module-level binding (other modules can import it) and a walk over its work
//! bounds all mean the property does not hold, so a rule's `unless` never drops a match on a
//! guess. A question that hits a work bound says so ([`Walk::bounded`]), and the rule writes a
//! capped ledger row. Which methods truncate, which calls convert and which methods add hashed
//! input or take the digest is rule data; this module only knows grammar node kinds.
//!
//! The cost of a question is linear in what it reads: the occurrences of every name in a unit
//! are indexed once ([`NameIndex`]), so following a local reads only that local's occurrences,
//! and all the questions about one unit share one work budget.

use std::collections::HashMap;
use std::ops::Range;

use hunterkai_parse::Node;

use hunterkai_core::Lang;

use crate::context::UnitContext;
use crate::index::Def;
use crate::lazy_regex::Regex;
use crate::names::normalize_name;
use crate::nodes::{KindSet, NodeList, Place, around, of_kinds};
use crate::syntax::{
    self, Lit, is_py, literal, name_of, named_children, string_literal, text, unwrap_expr,
};

/// Most steps followed up one value chain (`Array.from(new Uint8Array(x)).map(f).join("")`).
const MAX_VALUE_CHAIN: usize = 16;
/// Most steps walked up from a value to the statement that uses it.
const MAX_STATEMENT_WALK: usize = 64;
/// Most locals followed in a row (`const d = ...; const hex = d...; hex.slice(0, 8)`).
const MAX_LOCAL_HOPS: usize = 4;
/// Most other occurrences of one local examined.
const MAX_OCCURRENCES: usize = 64;
/// Most work one question may spend: steps up a chain plus occurrences read.
const MAX_QUESTION_WORK: usize = 100_000;
/// Most work all the questions about one unit may spend together.
pub(crate) const MAX_UNIT_WORK: usize = 2_000_000;
/// Most names (identifiers and object shorthands) indexed in one unit.
const MAX_INDEXED_NAMES: usize = 1 << 19;
/// Deepest expression read as a constant or as one name.
const MAX_EXPR_DEPTH: usize = 16;
/// Most hashed inputs read from one hashing expression.
const MAX_HASHED_INPUTS: usize = 64;
/// Most wrapper nodes passed when looking for the statement around an expression.
const MAX_WRAPPERS: usize = 16;
/// Most occurrences of one name read to decide that it names a module constant.
const MAX_CONSTANT_OCCURRENCES: usize = 1024;
/// Most elements of a list literal a module constant may hold.
const MAX_CONSTANT_ELEMENTS: usize = 256;
/// Most occurrences of a function's name read when looking for its calls.
const MAX_CALL_SITE_OCCURRENCES: usize = 64;
/// Most names of one function looked up for its calls.
const MAX_FUNCTION_NAMES: usize = 4;
/// Most bindings of one local inside its function followed back to their values.
const MAX_LOCAL_BINDINGS: usize = 64;

/// Wrapper nodes a value passes through unchanged.
pub(crate) fn is_wrapper(kind: &str) -> bool {
    matches!(
        kind,
        "parenthesized_expression"
            | "await"
            | "await_expression"
            | "non_null_expression"
            | "as_expression"
            | "satisfies_expression"
    )
}

/// Function definitions: the scope a local lives in.
pub(crate) fn is_function(kind: &str) -> bool {
    matches!(
        kind,
        "function_definition"
            | "lambda"
            | "function_declaration"
            | "function_expression"
            | "function"
            | "arrow_function"
            | "method_definition"
            | "generator_function_declaration"
            | "generator_function"
    )
}

/// Scopes whose bindings are not locals of the function around them: a name bound in a class
/// body is an attribute other code reads through the class.
fn is_class_scope(kind: &str) -> bool {
    matches!(
        kind,
        "class_definition" | "class_declaration" | "class" | "class_static_block"
    )
}

/// Statements and other nodes above expressions: walking up from a value stops at one.
fn is_statement_level(kind: &str) -> bool {
    kind.ends_with("_statement")
        || kind.ends_with("_declaration")
        || kind.ends_with("_definition")
        || kind.ends_with("_clause")
        || matches!(
            kind,
            "program"
                | "module"
                | "statement_block"
                | "block"
                | "class_body"
                | "switch_body"
                | "switch_case"
                | "switch_default"
        )
}

// ---------------------------------------------------------------------------------------------
// The name index

/// One occurrence of a name in a unit.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Occurrence<'t> {
    pub node: Node<'t>,
    /// The innermost enclosing function or class, as an index into [`NameIndex::scopes`].
    scope: Option<u32>,
    /// An object shorthand (`{ d }` or `const { d } = v`) rather than an identifier.
    pub shorthand: bool,
}

/// One place a name is given a value: a declaration, an assignment (also augmented and
/// destructuring ones), a walrus or a loop variable.
#[derive(Clone, Copy, Debug)]
struct Binding<'t> {
    /// Where the bound name starts.
    at: usize,
    /// The value given (the iterated value for a loop variable). None when the name sits in a
    /// destructuring target nested deeper than [`MAX_WRAPPERS`], whose value is not read.
    value: Option<Node<'t>>,
}

/// One place a JavaScript variable is declared: the plain name of a `const`, `let` or `var`, of a
/// parameter or of a `for ... of` loop.
#[derive(Clone, Copy, Debug)]
struct Declared<'t> {
    node: Node<'t>,
    /// The code that sees it: the block of a `const` or `let`, the function of a `var` or a
    /// parameter, the loop of a loop variable.
    from: usize,
    to: usize,
    /// The innermost enclosing function or class, as in [`Occurrence::scope`].
    scope: Option<u32>,
}

/// Where every name of one unit occurs: identifiers that read or bind a variable (not member
/// or keyword names) and object shorthands. Built once per unit, by one walk, on the first
/// question that needs it.
pub(crate) struct NameIndex<'t> {
    /// Occurrences of each name, sorted by position.
    names: HashMap<&'t [u8], Vec<Occurrence<'t>>>,
    /// The occurrences of each name that give it a value, sorted by position. A question about
    /// a local's values reads these, not every occurrence: a parameter read hundreds of times
    /// (`self`, `req`) has none.
    bindings: HashMap<&'t [u8], Vec<Binding<'t>>>,
    /// The occurrences of each name in a position that may bind it, by any form both languages
    /// have (also parameters, imports, definitions and patterns), sorted by position.
    sites: HashMap<&'t [u8], Vec<Node<'t>>>,
    /// The declarations of each name ([`Declared`]), sorted by position.
    declared: HashMap<&'t [u8], Vec<Declared<'t>>>,
    /// Functions and classes, in the order the walk met them.
    scopes: Vec<Node<'t>>,
    /// False when the unit had too many names to index: every question then answers no.
    complete: bool,
}

impl<'t> NameIndex<'t> {
    /// False when the unit has more names than the index holds.
    pub(crate) fn is_complete(&self) -> bool {
        self.complete
    }

    /// Every occurrence of a name, in source order.
    pub(crate) fn occurrences(&self, name: &[u8]) -> impl Iterator<Item = Node<'t>> {
        let list = self.names.get(name).into_iter().flatten();
        list.map(|o| o.node)
    }
}

/// Is an identifier whose parent has kind `parent` and which sits in its parent's field
/// `field` a member or keyword name rather than a variable (`x.digest` in Python,
/// `f(digest=1)`)?
pub(crate) fn names_member(parent: Option<&str>, field: Option<&str>) -> bool {
    matches!(
        (parent, field),
        (Some("attribute"), Some("attribute")) | (Some("keyword_argument"), Some("name"))
    )
}

/// May an identifier in the field `field` of a `parent` node bind its name? Says yes for every
/// form that does, and for some reads next to one.
pub(crate) fn may_bind(parent: &str, field: Option<&str>) -> bool {
    match parent {
        "pattern_list"
        | "tuple_pattern"
        | "list_pattern"
        | "array_pattern"
        | "object_pattern"
        | "pair_pattern"
        | "object_assignment_pattern"
        | "assignment_pattern"
        | "rest_pattern"
        | "list_splat_pattern"
        | "dictionary_splat_pattern"
        | "as_pattern_target"
        | "formal_parameters"
        | "parameters"
        | "lambda_parameters"
        | "typed_parameter"
        | "import_specifier"
        | "import_clause"
        | "namespace_import"
        | "aliased_import"
        | "dotted_name"
        | "global_statement"
        | "nonlocal_statement" => true,
        _ => matches!(field, Some("left" | "name" | "pattern" | "parameter")),
    }
}

/// The value a name is given when it is the target of a declaration, an assignment (also an
/// augmented or destructuring one), a walrus or a loop. `ancestors` are the name's ancestors from
/// the parent on, each with the field it sits in, and `field` is the name's own field. None when
/// the name is not given a value there; Some(None) when it sits in a destructuring target nested
/// deeper than [`MAX_WRAPPERS`].
pub(crate) fn bound_value<'t, 'f>(
    ancestors: impl Iterator<Item = (Node<'t>, Option<&'f str>)>,
    field: Option<&'f str>,
) -> Option<Option<Node<'t>>> {
    let mut field = field;
    let mut patterns = 0usize;
    for (parent, parent_field) in ancestors {
        // A name inside a destructuring target takes part of the value on the right.
        if matches!(
            parent.kind(),
            "pattern_list"
                | "tuple_pattern"
                | "list_pattern"
                | "array_pattern"
                | "object_pattern"
                | "pair_pattern"
        ) {
            patterns += 1;
            if patterns > MAX_WRAPPERS {
                return Some(None);
            }
            field = parent_field;
            continue;
        }
        let value_field = match (parent.kind(), field) {
            ("variable_declarator", Some("name")) | ("named_expression", Some("name")) => "value",
            (
                "assignment"
                | "augmented_assignment"
                | "assignment_expression"
                | "augmented_assignment_expression"
                | "for_statement"
                | "for_in_statement",
                Some("left"),
            ) => "right",
            _ => return None,
        };
        return parent.child_by_field_name(value_field).map(Some);
    }
    None
}

/// The code that sees the JavaScript variable an identifier declares, when it is the plain name
/// of a declaration ([`Declared`]). `ancestors` are the identifier's ancestors from the parent
/// on, each with the field it sits in, `field` is its own field and `function` the innermost
/// function or class of the unit at `root`.
fn declaration_extent<'t, 'f>(
    root: Node<'t>,
    ancestors: impl Iterator<Item = (Node<'t>, Option<&'f str>)>,
    field: Option<&str>,
    function: Option<Node<'t>>,
) -> Option<std::ops::Range<usize>> {
    let mut up = ancestors.map(|(n, _)| n);
    let parent = up.next()?;
    let function = || function.map(|f| f.byte_range());
    match (parent.kind(), field) {
        ("variable_declarator", Some("name")) => {
            let declaration = up.next()?;
            if declaration.kind() == "variable_declaration" {
                // `var`: the whole function, or the program.
                return function().or_else(|| Some(root.byte_range()));
            }
            up.next().map(|block| block.byte_range())
        }
        ("formal_parameters", _)
        | ("required_parameter" | "optional_parameter", Some("pattern"))
        | ("arrow_function", Some("parameter")) => function(),
        ("for_in_statement", Some("left")) => parent
            .child_by_field_name("kind")
            .map(|_| parent.byte_range()),
        _ => None,
    }
}

impl<'t> NameIndex<'t> {
    /// All of the index, the names sorted.
    #[cfg(test)]
    pub(crate) fn shown(&self) -> String {
        fn sorted<'m, V>(map: &'m HashMap<&[u8], V>) -> std::collections::BTreeMap<String, &'m V> {
            let names = map.iter();
            names
                .map(|(n, v)| (String::from_utf8_lossy(n).into_owned(), v))
                .collect()
        }
        format!(
            "{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{}",
            sorted(&self.names),
            sorted(&self.bindings),
            sorted(&self.sites),
            sorted(&self.declared),
            self.scopes,
            self.complete
        )
    }

    /// Does the name occur in the unit?
    pub(crate) fn has(&self, name: &[u8]) -> bool {
        self.names.contains_key(name)
    }

    /// Index every name of the unit at `root`: from its list of nodes, or by a walk when there is
    /// none.
    pub(crate) fn build(
        root: Node<'t>,
        nodes: Option<&'t NodeList>,
        src: &'t [u8],
    ) -> NameIndex<'t> {
        let mut index = NameIndex {
            names: HashMap::new(),
            bindings: HashMap::new(),
            sites: HashMap::new(),
            declared: HashMap::new(),
            scopes: Vec::new(),
            complete: true,
        };
        if let Some(nodes) = nodes {
            // The scopes the current node is inside, each with the place after it.
            let mut scopes: Vec<(Place, u32)> = Vec::new();
            let mut count = 0usize;
            for at in of_kinds(nodes, &NAMES_AND_SCOPES) {
                while scopes.last().is_some_and(|(end, _)| *end <= at) {
                    scopes.pop();
                }
                let Some(node) = nodes.node(at) else { continue };
                let scope = scopes.last().map(|(_, scope)| *scope);
                let (field, around) = (nodes.field_name(at), around(nodes, at));
                if !index.read_name(root, node, field, around, scope, src, &mut count) {
                    index.complete = false;
                    return index;
                }
                // As in the walk below, a scope begins with its first child.
                if nodes.end(at) > at + 1 && is_scope(node.kind()) {
                    let Ok(i) = u32::try_from(index.scopes.len()) else {
                        index.complete = false;
                        return index;
                    };
                    index.scopes.push(node);
                    scopes.push((nodes.end(at), i));
                }
            }
            return index;
        }
        let mut cursor = root.walk();
        // The current node's ancestors, each with the field it sits in, and the scopes the
        // current node is inside.
        let mut ancestors: Vec<(Node<'t>, Option<&str>)> = Vec::new();
        let mut scopes: Vec<u32> = Vec::new();
        let mut count = 0usize;
        loop {
            let node = cursor.node();
            let field = cursor.field_name();
            let around = ancestors.iter().rev().copied();
            let scope = scopes.last().copied();
            if !index.read_name(root, node, field, around, scope, src, &mut count) {
                index.complete = false;
                return index;
            }
            if cursor.goto_first_child() {
                ancestors.push((node, field));
                if is_scope(node.kind()) {
                    let Ok(i) = u32::try_from(index.scopes.len()) else {
                        index.complete = false;
                        return index;
                    };
                    index.scopes.push(node);
                    scopes.push(i);
                }
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return index;
                }
                ancestors.pop();
                if is_scope(cursor.node().kind()) {
                    scopes.pop();
                }
            }
        }
    }

    /// Index `node` if it is a name: it stands in the field `field`, inside the nodes `around` it
    /// from the parent on, and inside the scope `scope`. False when there are too many names,
    /// which `count` counts.
    #[allow(clippy::too_many_arguments)]
    fn read_name<'f>(
        &mut self,
        root: Node<'t>,
        node: Node<'t>,
        field: Option<&'f str>,
        around: impl Iterator<Item = (Node<'t>, Option<&'f str>)> + Clone,
        scope: Option<u32>,
        src: &'t [u8],
        count: &mut usize,
    ) -> bool {
        let shorthand = matches!(
            node.kind(),
            "shorthand_property_identifier" | "shorthand_property_identifier_pattern"
        );
        if !shorthand && node.kind() != "identifier" {
            return true;
        }
        let parent = around.clone().next().map(|(a, _)| a.kind());
        if !shorthand && names_member(parent, field) {
            return true;
        }
        *count += 1;
        if *count > MAX_INDEXED_NAMES {
            return false;
        }
        let Some(key) = src.get(node.start_byte()..node.end_byte()) else {
            return true;
        };
        self.names.entry(key).or_default().push(Occurrence {
            node,
            scope,
            shorthand,
        });
        if parent.is_some_and(|a| may_bind(a, field)) {
            self.sites.entry(key).or_default().push(node);
        }
        if let Some(value) = bound_value(around.clone(), field) {
            self.bindings.entry(key).or_default().push(Binding {
                at: node.start_byte(),
                value,
            });
        }
        let function = scope.and_then(|s| self.scopes.get(s as usize)).copied();
        if let Some(seen_in) = declaration_extent(root, around, field, function) {
            self.declared.entry(key).or_default().push(Declared {
                node,
                from: seen_in.start,
                to: seen_in.end,
                scope,
            });
        }
        true
    }
}

/// Does a node of this kind have names of its own?
fn is_scope(kind: &str) -> bool {
    is_function(kind) || is_class_scope(kind)
}

/// The nodes that [`NameIndex::build`] reads.
static NAMES_AND_SCOPES: KindSet = KindSet::new(|kind| {
    let is_name = matches!(
        kind,
        "identifier" | "shorthand_property_identifier" | "shorthand_property_identifier_pattern"
    );
    is_name || is_scope(kind)
});

// ---------------------------------------------------------------------------------------------
// One question

/// The state of one question about one unit: the work it may still spend, whether a work bound
/// forced an answer, and the locals it already follows.
pub(crate) struct Walk<'q, 't> {
    unit: &'q UnitContext<'t>,
    left: usize,
    bounded: bool,
    /// Locals being followed, by enclosing function and name.
    followed: Vec<(usize, &'t [u8])>,
}

impl<'q, 't> Walk<'q, 't> {
    /// A new question about `unit`, charged to the unit's shared work budget.
    pub(crate) fn new(unit: &'q UnitContext<'t>) -> Walk<'q, 't> {
        Walk {
            unit,
            left: MAX_QUESTION_WORK,
            bounded: false,
            followed: Vec::new(),
        }
    }

    /// Did a work bound force a "no" during this question?
    pub(crate) fn bounded(&self) -> bool {
        self.bounded
    }

    /// The unit being asked about.
    pub(crate) fn unit(&self) -> &'q UnitContext<'t> {
        self.unit
    }

    pub(crate) fn src(&self) -> &'t [u8] {
        self.unit.src
    }

    pub(crate) fn lang(&self) -> Lang {
        self.unit.lang()
    }

    pub(crate) fn py(&self) -> bool {
        is_py(self.unit.lang())
    }

    pub(crate) fn parent(&self, node: Node<'t>) -> Option<Node<'t>> {
        self.unit.parent(node)
    }

    /// Spend `n` units of work; false (and the question marked bounded) when the question or
    /// the unit has not that much left.
    pub(crate) fn spend(&mut self, n: usize) -> bool {
        let unit_left = self.unit.value_work.get();
        if n > self.left || n > unit_left {
            self.left = 0;
            self.bounded = true;
            return false;
        }
        self.left -= n;
        self.unit.value_work.set(unit_left - n);
        true
    }

    /// Record that a work bound was hit; always false, the answer a bound forces.
    pub(crate) fn hit_bound(&mut self) -> bool {
        self.bounded = true;
        false
    }
}

/// What following a local finds.
pub(crate) enum Local<'t> {
    /// The local's other occurrences in its function.
    Uses(Vec<Occurrence<'t>>),
    /// This question already follows the local; its occurrences are tested there.
    Seen,
    /// The local cannot be followed: a module-level or class binding, or a work bound.
    Unknown,
}

/// The innermost function or class around the occurrence `ident`, one of the sorted occurrences
/// `list` of its name, as an index into [`NameIndex::scopes`].
fn own_scope(list: &[Occurrence<'_>], ident: Node<'_>) -> Option<u32> {
    let start = ident.start_byte();
    let at = list.partition_point(|o| o.node.start_byte() < start);
    list.get(at..)
        .unwrap_or_default()
        .iter()
        .take_while(|o| o.node.start_byte() == start)
        .find(|o| o.node.id() == ident.id())
        .and_then(|o| o.scope)
}

/// The other occurrences of the local that `binding` (an identifier or shorthand pattern)
/// binds, inside the function around it, `hops` locals into the question.
pub(crate) fn local_uses<'t>(w: &mut Walk<'_, 't>, binding: Node<'t>, hops: usize) -> Local<'t> {
    if hops >= MAX_LOCAL_HOPS {
        w.hit_bound();
        return Local::Unknown;
    }
    let unit = w.unit;
    let index = unit.names();
    if !index.complete {
        w.hit_bound();
        return Local::Unknown;
    }
    let Some(key) = unit.src.get(binding.start_byte()..binding.end_byte()) else {
        return Local::Unknown;
    };
    let Some(list) = index.names.get(key) else {
        return Local::Unknown;
    };
    let Some(scope) = own_scope(list, binding)
        .and_then(|s| index.scopes.get(s as usize))
        .copied()
    else {
        return Local::Unknown;
    };
    if !is_function(scope.kind()) {
        return Local::Unknown;
    }
    if w.followed.contains(&(scope.id(), key)) {
        return Local::Seen;
    }
    let lo = list.partition_point(|o| o.node.start_byte() < scope.start_byte());
    let hi = list.partition_point(|o| o.node.start_byte() < scope.end_byte());
    let all = list.get(lo..hi).unwrap_or_default();
    if all.len() > MAX_OCCURRENCES + 1 {
        w.hit_bound();
        return Local::Unknown;
    }
    if !w.spend(all.len()) {
        return Local::Unknown;
    }
    w.followed.push((scope.id(), key));
    Local::Uses(
        all.iter()
            .filter(|o| o.node.id() != binding.id())
            .copied()
            .collect(),
    )
}

/// The values the local named by `ident` is given inside its function: declarations,
/// assignments (also augmented and destructuring ones), walrus bindings and loop variables
/// (the iterated value). A parameter that is never rebound has none, however often it is read.
/// None when `ident` is not a local of a function, or (and the question bounded) when the local
/// is bound more than [`MAX_LOCAL_BINDINGS`] times, sits in a destructuring target too deep to
/// read, or the unit has too many names to index.
pub(crate) fn local_bindings<'t>(w: &mut Walk<'_, 't>, ident: Node<'t>) -> Option<Vec<Node<'t>>> {
    let unit = w.unit;
    let index = unit.names();
    if !index.complete {
        w.hit_bound();
        return None;
    }
    let key = unit.src.get(ident.start_byte()..ident.end_byte())?;
    let list = index.names.get(key)?;
    let scope = own_scope(list, ident)
        .and_then(|s| index.scopes.get(s as usize))
        .copied()?;
    if !is_function(scope.kind()) {
        return None;
    }
    bindings_in(w, key, scope)
}

/// The values the name `key` is given anywhere inside the function `scope`, functions in it
/// included, as [`local_bindings`] reads them. None (and the question bounded) past a work bound.
pub(crate) fn bindings_in<'t>(
    w: &mut Walk<'_, 't>,
    key: &[u8],
    scope: Node<'t>,
) -> Option<Vec<Node<'t>>> {
    let index = w.unit.names();
    if !index.complete {
        w.hit_bound();
        return None;
    }
    let Some(bindings) = index.bindings.get(key) else {
        return Some(Vec::new());
    };
    let lo = bindings.partition_point(|b| b.at < scope.start_byte());
    let hi = bindings.partition_point(|b| b.at < scope.end_byte());
    let found = bindings.get(lo..hi).unwrap_or_default();
    if found.len() > MAX_LOCAL_BINDINGS {
        w.hit_bound();
        return None;
    }
    if !w.spend(found.len()) {
        return None;
    }
    let mut out = Vec::with_capacity(found.len());
    for b in found {
        match b.value {
            Some(v) => out.push(v),
            None => {
                w.hit_bound();
                return None;
            }
        }
    }
    Some(out)
}

/// Every occurrence of the name `ident` spells in a position that may bind it, at most `max` of
/// them, in source order. None (and the question bounded) when there are more, or the unit has
/// too many names to index.
pub(crate) fn binding_positions<'t>(
    w: &mut Walk<'_, 't>,
    ident: Node<'t>,
    max: usize,
) -> Option<Vec<Node<'t>>> {
    let key = w.unit.src.get(ident.start_byte()..ident.end_byte())?;
    let index = w.unit.names();
    if !index.complete {
        w.hit_bound();
        return None;
    }
    let list = index.sites.get(key).map(Vec::as_slice).unwrap_or_default();
    if list.len() > max {
        w.hit_bound();
        return None;
    }
    w.spend(list.len() + 1).then(|| list.to_vec())
}

/// Every occurrence in the unit of the name `ident` spells, at most `max` of them besides
/// `ident` itself. None (and the question bounded) when there are more, or the unit has too
/// many names to index.
pub(crate) fn unit_occurrences<'t>(
    w: &mut Walk<'_, 't>,
    ident: Node<'t>,
    max: usize,
) -> Option<Vec<Occurrence<'t>>> {
    let key = w.unit.src.get(ident.start_byte()..ident.end_byte())?;
    occurrences_of(w, key, max)
}

/// Every occurrence in `range` of the name `ident` spells, `ident` itself left out. None (and
/// the question bounded) when there are more than [`MAX_OCCURRENCES`], or the unit has too many
/// names to index.
pub(crate) fn occurrences_within<'t>(
    w: &mut Walk<'_, 't>,
    ident: Node<'t>,
    range: Range<usize>,
) -> Option<Vec<Occurrence<'t>>> {
    let key = w.unit.src.get(ident.start_byte()..ident.end_byte())?;
    let index = w.unit.names();
    if !index.complete {
        w.hit_bound();
        return None;
    }
    let list = index.names.get(key).map(Vec::as_slice).unwrap_or_default();
    let from = list.partition_point(|o| o.node.start_byte() < range.start);
    let to = list.partition_point(|o| o.node.start_byte() < range.end);
    let found = list.get(from..to).unwrap_or_default();
    if found.len() > MAX_OCCURRENCES + 1 {
        w.hit_bound();
        return None;
    }
    w.spend(found.len() + 1).then(|| {
        found
            .iter()
            .filter(|o| o.node.id() != ident.id())
            .copied()
            .collect()
    })
}

/// Every occurrence in the unit of the name `key`, as [`unit_occurrences`].
pub(crate) fn occurrences_of<'t>(
    w: &mut Walk<'_, 't>,
    key: &[u8],
    max: usize,
) -> Option<Vec<Occurrence<'t>>> {
    let index = w.unit.names();
    if !index.complete {
        w.hit_bound();
        return None;
    }
    let list = index.names.get(key).map(Vec::as_slice).unwrap_or_default();
    if list.len() > max + 1 {
        w.hit_bound();
        return None;
    }
    if !w.spend(list.len()) {
        return None;
    }
    Some(list.to_vec())
}

// ---------------------------------------------------------------------------------------------
// Call sites

/// The names the result of `def` is bound to at each of its plain calls in the unit
/// (`const password = makeCode()` gives `password`): one list per call, read as
/// [`UnitIndex::context_names`](crate::index::UnitIndex::context_names) reads a value. Only
/// calls through the function's own names as plain identifiers count; a method called through
/// an object is not followed.
///
/// None (and the question bounded) when a name occurs too often or the unit's work budget is
/// spent.
pub(crate) fn call_site_names(w: &mut Walk<'_, '_>, def: &Def) -> Option<Vec<Vec<String>>> {
    if def.names.len() > MAX_FUNCTION_NAMES {
        w.hit_bound();
        return None;
    }
    let mut out = Vec::new();
    for name in &def.names {
        for o in occurrences_of(w, name.as_bytes(), MAX_CALL_SITE_OCCURRENCES)? {
            if o.shorthand {
                continue;
            }
            let call = w.parent(o.node).filter(|p| {
                matches!(p.kind(), "call" | "call_expression")
                    && p.child_by_field_name("function")
                        .is_some_and(|f| f.id() == o.node.id())
            });
            if let Some(call) = call {
                let names = w
                    .unit
                    .index()
                    .context_names(call.start_byte(), call.end_byte());
                if !names.is_empty() {
                    out.push(names);
                }
            }
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// Module constants

/// The literal a module constant stands for. `node` must be a name read where it stands (an
/// argument, an operand, an option value), bound exactly once in the unit, by a module-level
/// statement, to a literal or a list of literals: a JavaScript `const` declared at the top of
/// the module (or exported there), or a Python name assigned by a module-level statement. Every
/// other occurrence of the name in the unit must be a read this check knows, so a parameter, a
/// local, a loop variable, an augmented assignment, a `global` or `del` statement, an import or
/// any binding form this check does not know gives None: the name is then not resolved. A list
/// can also change in place, so a name bound to a list is not resolved when any occurrence is
/// the object of a member access or a subscript (`NAME.remove(x)`, `NAME.push(x)`, `NAME[1] =
/// x`, and also plain reads such as `NAME[0]`). A call that takes the list may still change it;
/// that is not seen.
///
/// None (and the question bounded) when the name occurs too often or the unit's work budget is
/// spent.
pub(crate) fn module_constant<'t>(w: &mut Walk<'_, 't>, node: Node<'t>) -> Option<Node<'t>> {
    let ident = unwrap_expr(node);
    if ident.kind() != "identifier" {
        return None;
    }
    let unit = w.unit;
    let index = unit.names();
    if !index.complete {
        w.hit_bound();
        return None;
    }
    let key = unit.src.get(ident.start_byte()..ident.end_byte())?;
    let list = index.names.get(key)?;
    if list.len() > MAX_CONSTANT_OCCURRENCES {
        w.hit_bound();
        return None;
    }
    if !w.spend(list.len()) {
        return None;
    }
    let mut value = None;
    let mut is_use = false;
    for o in list {
        if let Some(v) = constant_binding(w, o.node) {
            if value.replace(v).is_some() {
                return None;
            }
            continue;
        }
        if !is_read(w, o) {
            return None;
        }
        is_use |= o.node.id() == ident.id();
    }
    let value = value.filter(|_| is_use)?;
    if literal(value, w.src(), w.lang()).is_none()
        && list.iter().any(|o| container_access(w, o.node))
    {
        return None;
    }
    Some(value)
}

/// Is the name `ident` (through wrappers such as parentheses) the object of a member access or
/// a subscript, where a list can be changed in place (`NAME.pop()`, `NAME[1] = x`)?
fn container_access<'t>(w: &mut Walk<'_, 't>, ident: Node<'t>) -> bool {
    let mut cur = ident;
    for _ in 0..MAX_WRAPPERS {
        let Some(parent) = w.parent(cur) else {
            return false;
        };
        let field = match parent.kind() {
            k if is_wrapper(k) => {
                cur = parent;
                continue;
            }
            "attribute" | "member_expression" | "subscript_expression" => "object",
            "subscript" => "value",
            _ => return false,
        };
        return parent
            .child_by_field_name(field)
            .is_some_and(|c| c.id() == cur.id());
    }
    // Wrapped more deeply than is read: the name may be changed in place.
    w.hit_bound();
    true
}

/// The literal `ident` is bound to when it is the name of a module-level constant binding.
fn constant_binding<'t>(w: &mut Walk<'_, 't>, ident: Node<'t>) -> Option<Node<'t>> {
    let holds = |parent: Node<'t>, field: &str, child: Node<'t>| {
        parent
            .child_by_field_name(field)
            .is_some_and(|c| c.id() == child.id())
    };
    let value = if w.py() {
        // `NAME = value` (or `NAME: T = value`) standing as a statement of the module.
        let assign = w.parent(ident)?;
        let statement = w.parent(assign)?;
        let module = w.parent(statement)?;
        if assign.kind() != "assignment"
            || !holds(assign, "left", ident)
            || statement.kind() != "expression_statement"
            || module.kind() != "module"
        {
            return None;
        }
        assign.child_by_field_name("right")?
    } else {
        // `const NAME = value;` at the top of the module, or `export const NAME = value;`.
        let declarator = w.parent(ident)?;
        let declaration = w.parent(declarator)?;
        let mut top = w.parent(declaration)?;
        if top.kind() == "export_statement" {
            top = w.parent(top)?;
        }
        let constant = declaration
            .child(0)
            .is_some_and(|keyword| keyword.kind() == "const");
        if declarator.kind() != "variable_declarator"
            || !holds(declarator, "name", ident)
            || declaration.kind() != "lexical_declaration"
            || !constant
            || top.kind() != "program"
        {
            return None;
        }
        declarator.child_by_field_name("value")?
    };
    let value = unwrap_expr(value);
    let (src, lang) = (w.src(), w.lang());
    let is_literal = |n: Node<'_>| literal(n, src, lang).is_some();
    let constant = is_literal(value)
        || match syntax::list_elements(value) {
            Some(items) if items.len() > MAX_CONSTANT_ELEMENTS => w.hit_bound(),
            Some(items) => items.iter().all(|e| is_literal(*e)),
            None => false,
        };
    constant.then_some(value)
}

/// Does this occurrence of a name only read the name's value? Only positions known to read
/// count; anything else may bind the name.
fn is_read<'t>(w: &Walk<'_, 't>, o: &Occurrence<'t>) -> bool {
    if o.shorthand {
        // `{ NAME }` in an object literal reads it; `const { NAME } = v` binds it.
        return o.node.kind() == "shorthand_property_identifier";
    }
    let Some(parent) = w.parent(o.node) else {
        return false;
    };
    let in_field = |field: &str| {
        parent
            .child_by_field_name(field)
            .is_some_and(|c| c.id() == o.node.id())
    };
    if w.py() {
        match parent.kind() {
            "argument_list"
            | "list"
            | "set"
            | "interpolation"
            | "binary_operator"
            | "boolean_operator"
            | "comparison_operator"
            | "not_operator"
            | "unary_operator"
            | "conditional_expression"
            | "return_statement"
            | "list_splat"
            | "dictionary_splat"
            | "await"
            | "expression_statement"
            | "assert_statement"
            | "slice" => true,
            // A name in `del a, b` or `del (a, b)` is deleted, not read.
            "tuple" | "expression_list" | "parenthesized_expression" => w
                .parent(parent)
                .is_some_and(|gp| gp.kind() != "delete_statement"),
            "keyword_argument" | "default_parameter" | "typed_default_parameter" => {
                in_field("value")
            }
            "pair" => in_field("key") || in_field("value"),
            "if_statement" | "elif_clause" | "while_statement" => in_field("condition"),
            "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => {
                in_field("right")
            }
            "attribute" => in_field("object"),
            "subscript" => in_field("value") || in_field("subscript"),
            "call" => in_field("function"),
            "lambda" => in_field("body"),
            _ => false,
        }
    } else {
        match parent.kind() {
            "arguments"
            | "array"
            | "template_substitution"
            | "spread_element"
            | "parenthesized_expression"
            | "binary_expression"
            | "ternary_expression"
            | "return_statement"
            | "expression_statement"
            | "await_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
            | "sequence_expression"
            | "jsx_expression"
            | "export_specifier" => true,
            "unary_expression" => parent
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() != "delete"),
            "variable_declarator" | "pair" => in_field("value"),
            "assignment_expression"
            | "augmented_assignment_expression"
            | "assignment_pattern"
            | "for_in_statement" => in_field("right"),
            "member_expression" => in_field("object"),
            "subscript_expression" => in_field("object") || in_field("index"),
            "call_expression" => in_field("function"),
            "new_expression" => in_field("constructor"),
            "arrow_function" => in_field("body"),
            "export_statement" => in_field("value"),
            _ => false,
        }
    }
}

/// The local a value is bound to, when `parent` binds `cur` to one plain name of the function:
/// a JavaScript declaration (`const d = ...`) or a Python assignment standing as a statement of
/// its own (`d = ...`, `d: str = ...`).
///
/// A JavaScript assignment (`d = ...`) is never followed: the name may be declared outside the
/// function, where other code reads it. A Python assignment inside another (`a = b = ...`)
/// binds several names, so it is not followed either.
pub(crate) fn bound_local<'t>(
    w: &Walk<'_, 't>,
    parent: Node<'t>,
    cur: Node<'t>,
) -> Option<Node<'t>> {
    let name = if w.py() {
        if parent.kind() != "assignment" || parent.child_by_field_name("right")?.id() != cur.id() {
            return None;
        }
        if w.parent(parent)?.kind() != "expression_statement" {
            return None;
        }
        parent.child_by_field_name("left")?
    } else {
        if parent.kind() != "variable_declarator"
            || parent.child_by_field_name("value")?.id() != cur.id()
        {
            return None;
        }
        parent.child_by_field_name("name")?
    };
    (name.kind() == "identifier").then_some(name)
}

/// The local that `parent`, an assignment outside a declaration, gives the value `cur` to
/// (`sum = digest`, `hex += part`): a plain name every use of which lies in the function that
/// owns it. In JavaScript that is the name in the innermost declaration the assignment sees, when
/// a function holds it: that function may be an outer one, whose closures all lie inside it. In
/// Python a name an augmented assignment binds is the function's own, unless a `global` or
/// `nonlocal` statement names it, which is a use no walk knows.
///
/// None for any other target: a name of the module, a global or an undeclared name may be read by
/// code no walk sees.
pub(crate) fn assigned_local<'t>(
    w: &mut Walk<'_, 't>,
    parent: Node<'t>,
    cur: Node<'t>,
) -> Option<Node<'t>> {
    let assigns = if w.py() {
        parent.kind() == "augmented_assignment"
    } else {
        matches!(
            parent.kind(),
            "assignment_expression" | "augmented_assignment_expression"
        )
    };
    if !assigns || parent.child_by_field_name("right")?.id() != cur.id() {
        return None;
    }
    let name = parent.child_by_field_name("left")?;
    if name.kind() != "identifier" {
        return None;
    }
    if w.py() {
        return Some(name);
    }
    let unit = w.unit;
    let index = unit.names();
    if !index.complete {
        w.hit_bound();
        return None;
    }
    let key = unit.src.get(name.start_byte()..name.end_byte())?;
    let declared = index.declared.get(key)?;
    if !w.spend(declared.len()) {
        return None;
    }
    let at = name.start_byte();
    let innermost = declared
        .iter()
        .filter(|d| d.from <= at && at < d.to)
        .max_by_key(|d| (d.from, std::cmp::Reverse(d.to)))?;
    let owner = index.scopes.get(innermost.scope? as usize)?;
    is_function(owner.kind()).then_some(innermost.node)
}

/// The local that takes each element of the value `cur` in turn: the plain variable of a
/// `for ... of` loop that declares it, of a Python `for` statement or of a comprehension.
pub(crate) fn iterated_local<'t>(parent: Node<'t>, cur: Node<'t>) -> Option<Node<'t>> {
    let declares = match parent.kind() {
        "for_in_statement" => parent.child_by_field_name("kind").is_some(),
        "for_statement" | "for_in_clause" => true,
        _ => false,
    };
    if !declares || parent.child_by_field_name("right")?.id() != cur.id() {
        return None;
    }
    parent
        .child_by_field_name("left")
        .filter(|n| n.kind() == "identifier")
}

/// The function around the local `binding`, by node id, as [`local_uses`] finds it.
pub(crate) fn local_owner(w: &Walk<'_, '_>, binding: Node<'_>) -> Option<usize> {
    let index = w.unit.names();
    let key = w.unit.src.get(binding.start_byte()..binding.end_byte())?;
    let scope = own_scope(index.names.get(key)?, binding)?;
    index.scopes.get(scope as usize).map(|n| n.id())
}

// ---------------------------------------------------------------------------------------------
// Truncation

/// What [`is_truncated`] accepts as cutting a value short or passing it on.
pub(crate) struct Truncation<'a> {
    /// Method names that cut a string or sequence short (`slice`, `substring`).
    pub methods: &'a [String],
    /// Is this call or `new` expression a conversion that passes its argument's value on
    /// (`Array.from(x)`, `new Uint8Array(x)`, `binascii.hexlify(x)`)?
    pub conversion: &'a dyn Fn(Node<'_>) -> bool,
}

/// Is the value of `node` cut short on every path that uses it: by a Python slice
/// (`v.hexdigest()[:8]`) or by a call of one of the truncating methods (`v.slice(0, 8)`)?
///
/// The walk follows method calls and attribute reads on the value, conversions that take it as
/// an argument, and locals of the same function it is bound to; a bound local must be cut
/// short at every occurrence. Anything else (a return, an argument of another call, a
/// comparison) ends the walk with "no".
pub(crate) fn is_truncated<'t>(w: &mut Walk<'_, 't>, node: Node<'t>, t: &Truncation<'_>) -> bool {
    value_truncated(w, node, t, 0)
}

fn value_truncated<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    t: &Truncation<'_>,
    hops: usize,
) -> bool {
    let py = w.py();
    let src = w.src();
    let mut cur = node;
    for _ in 0..MAX_VALUE_CHAIN {
        if !w.spend(1) {
            return false;
        }
        let Some(parent) = w.parent(cur) else {
            return false;
        };
        let holds = |field: &str| {
            parent
                .child_by_field_name(field)
                .is_some_and(|c| c.id() == cur.id())
        };
        match parent.kind() {
            k if is_wrapper(k) => {}
            "subscript" if py => {
                return holds("value")
                    && named_children(parent).iter().any(|c| c.kind() == "slice");
            }
            "attribute" if py && holds("object") => {}
            "call" if py && holds("function") => {}
            "member_expression" if !py && holds("object") => {
                let method = parent
                    .child_by_field_name("property")
                    .is_some_and(|p| t.methods.iter().any(|m| text(p, src) == m.as_str()));
                let called = w.parent(parent).is_some_and(|gp| {
                    gp.kind() == "call_expression"
                        && gp
                            .child_by_field_name("function")
                            .is_some_and(|f| f.id() == parent.id())
                });
                if method && called {
                    return true;
                }
            }
            "call_expression" if !py && holds("function") => {}
            "argument_list" | "arguments" => {
                let Some(call) = w.parent(parent) else {
                    return false;
                };
                if !matches!(call.kind(), "call" | "call_expression" | "new_expression")
                    || !(t.conversion)(call)
                {
                    return false;
                }
                cur = call;
                continue;
            }
            _ => {
                let Some(local) = bound_local(w, parent, cur) else {
                    return false;
                };
                return match local_uses(w, local, hops) {
                    Local::Seen => true,
                    Local::Unknown => false,
                    Local::Uses(uses) => {
                        !uses.is_empty()
                            && uses
                                .iter()
                                .all(|u| !u.shorthand && value_truncated(w, u.node, t, hops + 1))
                    }
                };
            }
        }
        cur = parent;
    }
    w.hit_bound()
}

// ---------------------------------------------------------------------------------------------
// Hashed input

/// What every input of a hashing expression must be, for [`hashed_inputs_are`].
pub(crate) enum HashedInputs<'r> {
    /// Constants: literals, and expressions built only from literals (`"label".encode()`).
    Constant,
    /// Constants, or one name read as is or through method calls with constant arguments
    /// (`nonce.encode("ascii")`) whose normalised name matches; at least one input is such a name.
    Named(&'r Regex),
}

/// The methods of a hash object, and which constants are harmless to hash.
pub(crate) struct Hashing<'a> {
    /// Methods that add input to the hash object or return it for more input (`update`,
    /// `copy`).
    pub updates: &'a [String],
    /// Methods that take the digest (`digest`, `hexdigest`). A call of any other method on the
    /// hash object (`write`, `end` of a stream interface) may feed it, so the hash object
    /// counts as escaping then.
    pub digests: &'a [String],
    /// Is this constant string harmless to hash: not a value someone could have chosen as a
    /// secret (a passphrase hashed into a key)?
    pub harmless: &'a dyn Fn(&str) -> bool,
}

/// The inputs a call passes: positional and keyword argument values. False when an argument
/// list is unpacked (`*args`, `**kwargs`, `...rest`) or too long.
fn push_inputs<'t>(w: &mut Walk<'_, 't>, call: Node<'t>, out: &mut Vec<Node<'t>>) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return true;
    };
    if !matches!(args.kind(), "argument_list" | "arguments") {
        return false;
    }
    for a in named_children(args) {
        match a.kind() {
            "keyword_argument" => match a.child_by_field_name("value") {
                Some(v) => out.push(v),
                None => return false,
            },
            "list_splat" | "dictionary_splat" | "spread_element" => return false,
            _ => out.push(a),
        }
        if out.len() > MAX_HASHED_INPUTS {
            return w.hit_bound();
        }
    }
    true
}

/// How a hash object's own chain ends, for [`hashed_inputs_are`].
enum HashEnd<'t> {
    /// A call of one of the `digests` methods takes the digest (`.digest()`).
    Digested,
    /// The result is dropped as a statement of its own (`h.update(x)`).
    Dropped,
    /// The hash object is bound to this local.
    Bound(Node<'t>),
    /// The hash object goes anywhere else (returned, passed on, another method, a walk bound).
    Escapes,
}

/// Follow the hash object `node` up its own chain, adding the arguments of `updates` calls to
/// `inputs`.
fn hash_chain<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    h: &Hashing<'_>,
    inputs: &mut Vec<Node<'t>>,
) -> HashEnd<'t> {
    let py = w.py();
    let src = w.src();
    let mut cur = node;
    for _ in 0..MAX_VALUE_CHAIN {
        if !w.spend(1) {
            return HashEnd::Escapes;
        }
        let Some(parent) = w.parent(cur) else {
            return HashEnd::Escapes;
        };
        if is_wrapper(parent.kind()) {
            cur = parent;
            continue;
        }
        if parent.kind() == "expression_statement" {
            return HashEnd::Dropped;
        }
        if let Some(local) = bound_local(w, parent, cur) {
            return HashEnd::Bound(local);
        }
        let member = if py { "attribute" } else { "member_expression" };
        let on_value = parent.kind() == member
            && parent
                .child_by_field_name("object")
                .is_some_and(|o| o.id() == cur.id());
        let Some(method_call) = w.parent(parent).filter(|gp| {
            on_value
                && matches!(gp.kind(), "call" | "call_expression")
                && gp
                    .child_by_field_name("function")
                    .is_some_and(|f| f.id() == parent.id())
        }) else {
            return HashEnd::Escapes;
        };
        let Some(method) = parent
            .child_by_field_name(if py { "attribute" } else { "property" })
            .map(|m| text(m, src))
        else {
            return HashEnd::Escapes;
        };
        if h.digests.iter().any(|d| *d == method) {
            return HashEnd::Digested;
        }
        if !h.updates.iter().any(|u| *u == method) {
            return HashEnd::Escapes;
        }
        if !push_inputs(w, method_call, inputs) {
            return HashEnd::Escapes;
        }
        cur = method_call;
    }
    w.hit_bound();
    HashEnd::Escapes
}

/// Is every input of the hashing call `call` of the kind `want`, and every constant string
/// among them harmless?
///
/// The inputs are the call's own arguments and those of the `updates` calls made on the hash
/// object (`createHash("md5").update(a).update(b)`). The digest must be taken by a call of one
/// of the `digests` methods, in the same expression or on a local of the same function the hash
/// object is bound to. Every occurrence of such a local must add input or take the digest: a
/// hash object returned, passed on, kept at module level or used through any other method
/// could be fed more input elsewhere, so the predicate never holds then.
pub(crate) fn hashed_inputs_are<'t>(
    w: &mut Walk<'_, 't>,
    call: Node<'t>,
    h: &Hashing<'_>,
    want: &HashedInputs<'_>,
) -> bool {
    let call = unwrap_expr(call);
    if !matches!(call.kind(), "call" | "call_expression" | "new_expression") {
        return false;
    }
    let mut inputs = Vec::new();
    if !push_inputs(w, call, &mut inputs) {
        return false;
    }
    let digested = match hash_chain(w, call, h, &mut inputs) {
        HashEnd::Digested => true,
        HashEnd::Bound(local) => match local_uses(w, local, 0) {
            Local::Uses(uses) => {
                let mut digested = false;
                for u in uses {
                    if u.shorthand {
                        return false;
                    }
                    match hash_chain(w, u.node, h, &mut inputs) {
                        HashEnd::Digested => digested = true,
                        HashEnd::Dropped => {}
                        HashEnd::Bound(_) | HashEnd::Escapes => return false,
                    }
                }
                digested
            }
            Local::Seen | Local::Unknown => false,
        },
        HashEnd::Dropped | HashEnd::Escapes => false,
    };
    if !digested {
        return false;
    }
    if inputs.len() > MAX_HASHED_INPUTS {
        return w.hit_bound();
    }
    match want {
        HashedInputs::Constant => inputs.iter().all(|n| is_constant(w, *n, 0, h.harmless)),
        HashedInputs::Named(re) => {
            let mut named = false;
            for n in &inputs {
                if is_constant(w, *n, 0, h.harmless) {
                    continue;
                }
                match one_name(w, *n, 0) {
                    Some(name) if re.is_match(&normalize_name(&name)) => named = true,
                    _ => return false,
                }
            }
            named
        }
    }
}

/// Any constant string passes.
fn any_string(_: &str) -> bool {
    true
}

/// Is `node` a constant: a literal, an operator over constants, or a method of a constant
/// called with constant arguments (`b"label"`, `"a" + "b"`, `"label".encode("utf-8")`)? Every
/// string of the value itself (not the arguments of a method, such as an encoding name) must
/// be `harmless`.
fn is_constant<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    depth: usize,
    harmless: &dyn Fn(&str) -> bool,
) -> bool {
    if depth > MAX_EXPR_DEPTH {
        return w.hit_bound();
    }
    let node = unwrap_expr(node);
    match literal(node, w.src(), w.lang()) {
        Some(Lit::Str(s)) => return harmless(&s),
        Some(_) => return true,
        None => {}
    }
    match node.kind() {
        "float" | "number" | "integer" => true,
        "binary_operator" | "binary_expression" => ["left", "right"].iter().all(|f| {
            node.child_by_field_name(f)
                .is_some_and(|c| is_constant(w, c, depth + 1, harmless))
        }),
        "call" | "call_expression" => {
            let Some(receiver) = method_receiver(node) else {
                return false;
            };
            is_constant(w, receiver, depth + 1, harmless) && args_constant(w, node, depth)
        }
        _ => false,
    }
}

/// The object a method call is made on (`x` of `x.encode()`), if `call` is a method call.
fn method_receiver(call: Node<'_>) -> Option<Node<'_>> {
    let f = unwrap_expr(call.child_by_field_name("function")?);
    match f.kind() {
        "attribute" | "member_expression" => f.child_by_field_name("object"),
        _ => None,
    }
}

/// Are all arguments of `call` constants (an unpacked argument is not)?
fn args_constant<'t>(w: &mut Walk<'_, 't>, call: Node<'t>, depth: usize) -> bool {
    let mut inputs = Vec::new();
    push_inputs(w, call, &mut inputs)
        && inputs
            .iter()
            .all(|a| is_constant(w, *a, depth + 1, &any_string))
}

/// The name of an input that is one name: a variable, an attribute or member of a plain name
/// chain (`self.iv`), a string-keyed or sliced subscript of one (`config["salt"]`, `iv[:16]`),
/// or such a name with method calls taking constant arguments (`nonce.encode("ascii")`). For an
/// attribute, member or key it is the last name (`iv` of `self.iv`).
fn one_name<'t>(w: &mut Walk<'_, 't>, node: Node<'t>, depth: usize) -> Option<String> {
    if depth > MAX_EXPR_DEPTH {
        w.hit_bound();
        return None;
    }
    let src = w.src();
    let lang = w.lang();
    let node = unwrap_expr(node);
    match node.kind() {
        "identifier" | "this" => Some(text(node, src).into_owned()),
        "attribute" | "member_expression" => {
            let object = node.child_by_field_name("object")?;
            one_name(w, object, depth + 1)?;
            name_of(node, src, lang)
        }
        "subscript" | "subscript_expression" => {
            let (object_field, index_field) = if is_py(lang) {
                ("value", "subscript")
            } else {
                ("object", "index")
            };
            let object = node.child_by_field_name(object_field)?;
            let inner = one_name(w, object, depth + 1)?;
            let index = node.child_by_field_name(index_field)?;
            if let Some(key) = string_literal(index, src, lang) {
                return Some(key.value);
            }
            let constant_index = if index.kind() == "slice" {
                named_children(index)
                    .iter()
                    .all(|c| is_constant(w, *c, depth + 1, &any_string))
            } else {
                is_constant(w, index, depth + 1, &any_string)
            };
            constant_index.then_some(inner)
        }
        "call" | "call_expression" => {
            let receiver = method_receiver(node)?;
            if !args_constant(w, node, depth) {
                return None;
            }
            one_name(w, receiver, depth + 1)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Reads of some fields

/// Is the value of `node` used only to read some of `fields`, or tested for presence to choose
/// between values, and never to decide which statements run?
///
/// A use is one of:
/// * a read of a listed field: `v.iat`, `v?.exp`, `v["nbf"]`, or a destructuring that takes
///   only listed fields (`const { iat } = v`);
/// * a presence test (the value itself, `!v`, or a comparison with `null`, `undefined` or
///   `None`) that selects a value: the condition of a conditional expression or the left
///   operand of `&&` / `and` (`v ? v.iat : null`).
///
/// The value a use gives must itself stay a value ([`used_as_value`]): a field read or a test
/// inside the condition of an `if`, a loop, a `switch` or an `assert`, or steering a
/// conditional expression that stands as a statement of its own, is a decision on unverified
/// data (`if (v && v.exp > now) next()`), so it does not count. The same holds through the
/// locals the field values are bound to.
///
/// The value may first be bound to a local of its function, every occurrence of which must be
/// such a use. A value with no use does not count.
pub(crate) fn only_reads<'t>(w: &mut Walk<'_, 't>, node: Node<'t>, fields: &[String]) -> bool {
    value_only_reads(w, node, fields, 0)
}

fn value_only_reads<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    fields: &[String],
    hops: usize,
) -> bool {
    let py = w.py();
    let src = w.src();
    let lang = w.lang();
    let listed = |name: &str| fields.iter().any(|f| f == name);
    let mut cur = node;
    // The value has become a presence test (`!v`, `v == null`).
    let mut tested = false;
    for _ in 0..MAX_VALUE_CHAIN {
        if !w.spend(1) {
            return false;
        }
        let Some(parent) = w.parent(cur) else {
            return false;
        };
        let holds = |field: &str| {
            parent
                .child_by_field_name(field)
                .is_some_and(|c| c.id() == cur.id())
        };
        match parent.kind() {
            k if is_wrapper(k) => {}
            "member_expression" | "attribute" if !tested && holds("object") => {
                let field = parent.child_by_field_name(if py { "attribute" } else { "property" });
                return field.is_some_and(|f| listed(&text(f, src)))
                    && !is_write_target(w, parent)
                    && used_as_value(w, parent, hops);
            }
            "subscript" | "subscript_expression" if !tested => {
                let (object, index) = if py {
                    ("value", "subscript")
                } else {
                    ("object", "index")
                };
                return holds(object)
                    && parent
                        .child_by_field_name(index)
                        .and_then(|i| string_literal(i, src, lang))
                        .is_some_and(|k| listed(&k.value))
                    && !is_write_target(w, parent)
                    && used_as_value(w, parent, hops);
            }
            "unary_expression" if !py => {
                if parent
                    .child_by_field_name("operator")
                    .is_none_or(|o| text(o, src) != "!")
                {
                    return false;
                }
                tested = true;
            }
            "not_operator" if py => tested = true,
            "binary_expression" if !py => {
                let op = parent
                    .child_by_field_name("operator")
                    .map(|o| text(o, src).into_owned())
                    .unwrap_or_default();
                if op == "&&" && holds("left") {
                    return used_as_value(w, cur, hops);
                }
                let other = if holds("left") { "right" } else { "left" };
                let against_null = parent
                    .child_by_field_name(other)
                    .is_some_and(|o| literal(o, src, lang) == Some(Lit::Null));
                if !(matches!(op.as_str(), "==" | "!=" | "===" | "!==") && against_null) {
                    return false;
                }
                tested = true;
            }
            "boolean_operator" if py => {
                let op = parent.child_by_field_name("operator").map(|o| o.kind());
                return op == Some("and") && holds("left") && used_as_value(w, cur, hops);
            }
            "comparison_operator" if py => {
                let others_none = named_children(parent)
                    .iter()
                    .filter(|c| c.id() != cur.id())
                    .all(|c| literal(*c, src, lang) == Some(Lit::Null));
                if !others_none {
                    return false;
                }
                tested = true;
            }
            "ternary_expression" if !py => {
                return holds("condition") && used_as_value(w, cur, hops);
            }
            "conditional_expression" if py => {
                return is_py_condition(parent, cur) && used_as_value(w, cur, hops);
            }
            _ => {
                if tested {
                    return false;
                }
                if let Some(pattern) = destructuring(parent, cur) {
                    return takes_only(pattern, src, lang, &listed)
                        && destructured_values(w, pattern, hops);
                }
                let Some(local) = bound_local(w, parent, cur) else {
                    return false;
                };
                return match local_uses(w, local, hops) {
                    Local::Seen => true,
                    Local::Unknown => false,
                    Local::Uses(uses) => {
                        !uses.is_empty()
                            && uses.iter().all(|u| {
                                !u.shorthand && value_only_reads(w, u.node, fields, hops + 1)
                            })
                    }
                };
            }
        }
        cur = parent;
    }
    w.hit_bound()
}

/// Is `cur` the condition of the Python conditional expression `parent` (`a if cur else b`)?
fn is_py_condition(parent: Node<'_>, cur: Node<'_>) -> bool {
    named_children(parent)
        .get(1)
        .is_some_and(|c| c.id() == cur.id())
}

/// Is `node` (a member or subscript) the target of an assignment (`v.iat = 0`)?
fn is_write_target<'t>(w: &Walk<'_, 't>, node: Node<'t>) -> bool {
    w.parent(node).is_some_and(|p| {
        matches!(
            p.kind(),
            "assignment" | "assignment_expression" | "augmented_assignment_expression"
        ) && p
            .child_by_field_name("left")
            .is_some_and(|l| l.id() == node.id())
    })
}

/// The object pattern `parent` destructures `cur` into (`const { iat } = cur`), if any.
fn destructuring<'t>(parent: Node<'t>, cur: Node<'t>) -> Option<Node<'t>> {
    if parent.kind() != "variable_declarator"
        || parent.child_by_field_name("value")?.id() != cur.id()
    {
        return None;
    }
    let pattern = parent.child_by_field_name("name")?;
    (pattern.kind() == "object_pattern").then_some(pattern)
}

/// Does the object pattern take only listed fields (and at least one), with no rest element?
fn takes_only(pattern: Node<'_>, src: &[u8], lang: Lang, listed: &dyn Fn(&str) -> bool) -> bool {
    let entries = named_children(pattern);
    !entries.is_empty()
        && entries.iter().all(|e| {
            let key = match e.kind() {
                "shorthand_property_identifier_pattern" => Some(*e),
                "pair_pattern" => e.child_by_field_name("key"),
                "object_assignment_pattern" => e.child_by_field_name("left"),
                _ => None,
            };
            key.and_then(|k| name_of(k, src, lang))
                .is_some_and(|k| listed(&k))
        })
}

/// Is every local the object pattern binds (`iat` of `const { iat } = v`, `e` of
/// `{ exp: e }`) used only as a value? An entry that binds anything but one plain name does
/// not count.
fn destructured_values<'t>(w: &mut Walk<'_, 't>, pattern: Node<'t>, hops: usize) -> bool {
    named_children(pattern).into_iter().all(|e| {
        let binding = match e.kind() {
            "shorthand_property_identifier_pattern" => Some(e),
            "pair_pattern" => e
                .child_by_field_name("value")
                .filter(|v| v.kind() == "identifier"),
            "object_assignment_pattern" => e.child_by_field_name("left").filter(|l| {
                matches!(
                    l.kind(),
                    "shorthand_property_identifier_pattern" | "identifier"
                )
            }),
            _ => None,
        };
        binding.is_some_and(|b| uses_are_values(w, b, hops))
    })
}

/// Is every other occurrence of the local `binding` binds used only as a value? An object
/// shorthand puts the value into an object (`{ exp }`) or binds a new value
/// (`const { exp } = other`), so it is a value use.
fn uses_are_values<'t>(w: &mut Walk<'_, 't>, binding: Node<'t>, hops: usize) -> bool {
    match local_uses(w, binding, hops) {
        Local::Seen => true,
        Local::Unknown => false,
        Local::Uses(uses) => uses
            .iter()
            .all(|u| u.shorthand || used_as_value(w, u.node, hops + 1)),
    }
}

/// Is `cur` the condition a statement `parent` branches, loops or asserts on?
fn is_decision<'t>(w: &Walk<'_, 't>, parent: Node<'t>, cur: Node<'t>) -> bool {
    let holds = |field: &str| {
        parent
            .child_by_field_name(field)
            .is_some_and(|c| c.id() == cur.id())
    };
    match parent.kind() {
        "if_statement" | "elif_clause" | "while_statement" | "do_statement" | "for_statement" => {
            holds("condition")
        }
        "switch_statement" => holds("value"),
        "match_statement" => holds("subject"),
        "assert_statement" => true,
        // A guard of a `case` (a comprehension's `if` only filters values).
        "if_clause" => w.parent(parent).is_some_and(|p| p.kind() == "case_clause"),
        _ => false,
    }
}

/// Does the expression `node` stand as a statement of its own (`c && f();`, `x = v;`)? None
/// (and the question bounded) when it is wrapped more deeply than is read.
fn stands_alone<'t>(w: &mut Walk<'_, 't>, node: Node<'t>) -> Option<bool> {
    let mut cur = node;
    for _ in 0..MAX_WRAPPERS {
        let Some(p) = w.parent(cur) else {
            return Some(false);
        };
        if is_wrapper(p.kind()) {
            cur = p;
            continue;
        }
        return Some(p.kind() == "expression_statement");
    }
    w.hit_bound();
    None
}

/// Is the value of `node` used only as a value: returned, stored, passed on or computed with,
/// and never (part of) the condition of an `if`, a loop, a `switch`, a `match` or an `assert`,
/// or the test of a conditional expression or logical operator that stands as a statement of
/// its own (`v.exp > now && next();`)? When the value is bound to a local of the function
/// (`const fresh = v.exp > now`), the same must hold for every use of that local.
fn used_as_value<'t>(w: &mut Walk<'_, 't>, node: Node<'t>, hops: usize) -> bool {
    let mut cur = node;
    for _ in 0..MAX_STATEMENT_WALK {
        if !w.spend(1) {
            return false;
        }
        let Some(parent) = w.parent(cur) else {
            return true;
        };
        if is_decision(w, parent, cur) {
            return false;
        }
        let holds = |field: &str| {
            parent
                .child_by_field_name(field)
                .is_some_and(|c| c.id() == cur.id())
        };
        let chooses = match parent.kind() {
            "ternary_expression" => holds("condition"),
            "conditional_expression" => is_py_condition(parent, cur),
            "boolean_operator" => holds("left"),
            "binary_expression" => {
                holds("left")
                    && parent
                        .child_by_field_name("operator")
                        .is_some_and(|o| matches!(o.kind(), "&&" | "||" | "??"))
            }
            _ => false,
        };
        if chooses && stands_alone(w, parent) != Some(false) {
            return false;
        }
        match parent.kind() {
            "variable_declarator" if holds("value") => {
                return parent
                    .child_by_field_name("name")
                    .is_some_and(|n| n.kind() == "identifier" && uses_are_values(w, n, hops));
            }
            "assignment" | "assignment_expression" if holds("right") => {
                if stands_alone(w, parent) != Some(true) {
                    return false;
                }
                let Some(left) = parent.child_by_field_name("left") else {
                    return false;
                };
                return match left.kind() {
                    "identifier" => uses_are_values(w, left, hops),
                    // Stored on an object: it leaves the function, like a returned value.
                    "attribute" | "member_expression" | "subscript" | "subscript_expression" => {
                        true
                    }
                    _ => false,
                };
            }
            "expression_statement" => {
                // The condition of a `for (;;)` loop is written as an expression statement.
                let loop_condition = w.parent(parent).is_some_and(|g| {
                    g.kind() == "for_statement"
                        && g.child_by_field_name("condition")
                            .is_some_and(|c| c.id() == parent.id())
                });
                return !loop_condition;
            }
            k if is_statement_level(k) => return true,
            _ => {}
        }
        cur = parent;
    }
    w.hit_bound()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(lang: Lang, src: &str) -> hunterkai_parse::Parsed {
        hunterkai_parse::parse(lang, src.as_bytes(), 512).unwrap()
    }

    /// Every call in the file whose callee text ends with `callee`, in source order.
    fn calls_named<'t>(p: &'t hunterkai_parse::Parsed, src: &str, callee: &str) -> Vec<Node<'t>> {
        let mut out = Vec::new();
        let mut stack = vec![p.root()];
        while let Some(n) = stack.pop() {
            if matches!(n.kind(), "call" | "call_expression")
                && n.child_by_field_name("function")
                    .is_some_and(|f| text(f, src.as_bytes()).ends_with(callee))
            {
                out.push(n);
            }
            let mut c = n.walk();
            let kids: Vec<_> = n.children(&mut c).collect();
            stack.extend(kids.into_iter().rev());
        }
        out
    }

    /// The first call in the file whose callee text ends with `callee`.
    fn call_named<'t>(p: &'t hunterkai_parse::Parsed, src: &str, callee: &str) -> Node<'t> {
        match calls_named(p, src, callee).first() {
            Some(n) => *n,
            None => panic!("no call {callee}"),
        }
    }

    fn methods() -> Vec<String> {
        ["slice", "substring", "substr"]
            .iter()
            .map(|m| m.to_string())
            .collect()
    }

    /// Is the value of the first call named `callee` cut short? Also whether a bound was hit.
    fn truncated_bounded(lang: Lang, src: &str, callee: &str, convs: &[&str]) -> (bool, bool) {
        let p = parse(lang, src);
        let unit = UnitContext::new(&p, src.as_bytes());
        let call = call_named(&p, src, callee);
        let methods = methods();
        let conversion = |c: Node<'_>| {
            c.child_by_field_name("function")
                .or_else(|| c.child_by_field_name("constructor"))
                .is_some_and(|f| convs.iter().any(|n| text(f, src.as_bytes()) == *n))
        };
        let t = Truncation {
            methods: &methods,
            conversion: &conversion,
        };
        let mut w = Walk::new(&unit);
        let answer = is_truncated(&mut w, call, &t);
        (answer, w.bounded())
    }

    fn truncated(lang: Lang, src: &str, callee: &str, convs: &[&str]) -> bool {
        truncated_bounded(lang, src, callee, convs).0
    }

    #[test]
    fn digests_cut_short_through_locals_and_conversions() {
        let js_convs = ["Array.from", "Uint8Array", "Buffer.from"];
        let web = "async function shortId(text) {\n  const buf = await crypto.subtle.digest(\"SHA-1\", text);\n  const hex = Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, \"0\")).join(\"\");\n  return hex.slice(0, 9);\n}\n";
        assert!(truncated(Lang::JavaScript, web, "digest", &js_convs));
        // Without the conversions listed, the value is handed to an unknown call.
        assert!(!truncated(Lang::JavaScript, web, "digest", &[]));
        let full = web.replace("hex.slice(0, 9)", "hex");
        assert!(!truncated(Lang::JavaScript, &full, "digest", &js_convs));
        let both = web.replace(
            "return hex.slice(0, 9);",
            "audit(hex);\n  return hex.slice(0, 9);",
        );
        assert!(!truncated(Lang::JavaScript, &both, "digest", &js_convs));
        let shorthand = web.replace("return hex.slice(0, 9);", "return { hex };");
        assert!(!truncated(
            Lang::JavaScript,
            &shorthand,
            "digest",
            &js_convs
        ));
        // A module-level binding can be imported elsewhere.
        let module = "const hex = createHash(\"sha1\").update(x).digest(\"hex\");\nexport const id = hex.slice(0, 8);\n";
        assert!(!truncated(Lang::JavaScript, module, "createHash", &[]));
        let direct = "const id = createHash(\"sha1\").update(x).digest(\"hex\").slice(0, 8);\n";
        assert!(truncated(Lang::JavaScript, direct, "createHash", &[]));

        let py = "def short_id(data):\n    digest = hashlib.sha1(data).hexdigest()\n    return digest[:12]\n";
        assert!(truncated(Lang::Python, py, "sha1", &[]));
        let py_full = "def short_id(data):\n    digest = hashlib.sha1(data).hexdigest()\n    log(digest.upper())\n    return digest[:12]\n";
        assert!(!truncated(Lang::Python, py_full, "sha1", &[]));
        let py_hex = "def short_id(data):\n    raw = hashlib.sha1(data).digest()\n    return binascii.hexlify(raw)[:12]\n";
        assert!(truncated(
            Lang::Python,
            py_hex,
            "sha1",
            &["binascii.hexlify"]
        ));
        assert!(!truncated(Lang::Python, py_hex, "sha1", &[]));
        let reassigned = "def f(data):\n    digest = hashlib.sha1(data).hexdigest()\n    digest = digest + salt\n    return digest[:12]\n";
        assert!(!truncated(Lang::Python, reassigned, "sha1", &[]));
        // A class attribute is read through the class elsewhere.
        let class_attr = "def f(pw):\n    class Box:\n        digest = hashlib.md5(pw).hexdigest()\n        short = digest[:8]\n    return Box\n";
        assert!(!truncated(Lang::Python, class_attr, "md5", &[]));
        // A `global` declaration makes the name a module variable.
        let global = "def f(pw):\n    global digest\n    digest = hashlib.md5(pw).hexdigest()\n    return digest[:8]\n";
        assert!(!truncated(Lang::Python, global, "md5", &[]));
    }

    #[test]
    fn chained_assignments_bind_more_than_one_name() {
        // `full` keeps the whole digest although `short` is cut.
        let py = "def remember(password):\n    full = short = hashlib.md5(password.encode()).hexdigest()\n    print(short[:8])\n    return full\n";
        assert!(!truncated(Lang::Python, py, "md5", &[]));
        let js = "let short;\nfunction remember(password) {\n  const full = short = createHash(\"md5\").update(password).digest(\"hex\");\n  log(short.slice(0, 8));\n  return full;\n}\n";
        assert!(!truncated(Lang::JavaScript, js, "createHash", &[]));
        // The plain statement form is still followed.
        let py = "def remember(password):\n    short = hashlib.md5(password.encode()).hexdigest()\n    return short[:8]\n";
        assert!(truncated(Lang::Python, py, "md5", &[]));
    }

    #[test]
    fn assignments_to_outer_variables_are_not_locals() {
        // The full digest is kept in a module variable and compared elsewhere.
        let js = "let lastDigest;\nfunction fingerprint(pw) {\n  lastDigest = crypto.createHash(\"md5\").update(pw).digest(\"hex\");\n  return lastDigest.slice(0, 8);\n}\nfunction matches(stored) {\n  return lastDigest === stored;\n}\n";
        assert!(!truncated(Lang::JavaScript, js, "createHash", &[]));
        let declared = "function fingerprint(pw) {\n  const digest = crypto.createHash(\"md5\").update(pw).digest(\"hex\");\n  return digest.slice(0, 8);\n}\n";
        assert!(truncated(Lang::JavaScript, declared, "createHash", &[]));
    }

    fn hashed(lang: Lang, src: &str, callee: &str, want: &HashedInputs<'_>) -> bool {
        hashed_with(lang, src, callee, want, &|v| v.chars().count() < 6)
    }

    fn hashed_with(
        lang: Lang,
        src: &str,
        callee: &str,
        want: &HashedInputs<'_>,
        harmless: &dyn Fn(&str) -> bool,
    ) -> bool {
        let updates = ["update".to_string(), "copy".to_string()];
        let digests = [
            "digest".to_string(),
            "hexdigest".to_string(),
            "toString".to_string(),
        ];
        let h = Hashing {
            updates: &updates,
            digests: &digests,
            harmless,
        };
        let p = parse(lang, src);
        let unit = UnitContext::new(&p, src.as_bytes());
        let call = call_named(&p, src, callee);
        hashed_inputs_are(&mut Walk::new(&unit), call, &h, want)
    }

    #[test]
    fn hash_objects_followed_through_locals() {
        let re = Regex::new("^(iv|nonce|salt)$").unwrap();
        let named = HashedInputs::Named(&re);
        let c = HashedInputs::Constant;
        let py = Lang::Python;
        let src = "def f(salt):\n    h = hashlib.md5()\n    h.update(salt.encode())\n    return h.digest()\n";
        assert!(hashed(py, src, "md5", &named));
        let src = "def f():\n    h = hashlib.md5(b\"tag\")\n    h.update(b\"v2\")\n    return h.hexdigest()\n";
        assert!(hashed(py, src, "md5", &c));
        // More input added later through the local.
        let src = "def f(nonce, pw):\n    h = hashlib.md5(nonce.encode())\n    h.update(pw)\n    return h.digest()\n";
        assert!(!hashed(py, src, "md5", &named));
        // The hash object leaves the function, or is never digested here.
        let src = "def f():\n    h = hashlib.md5(b\"x\")\n    return h\n";
        assert!(!hashed(py, src, "md5", &c));
        let src = "def f():\n    h = hashlib.md5(b\"x\")\n    h.update(b\"y\")\n";
        assert!(!hashed(py, src, "md5", &c));
        // A copy is the same hash object: input added to the copy counts.
        let src = "def f(pw):\n    h = hashlib.md5(b\"x\")\n    h2 = h.copy()\n    h2.update(pw)\n    return h2.digest()\n";
        assert!(!hashed(py, src, "md5", &c));
        let src = "def f(pw):\n    return hashlib.md5(b\"x\").copy().update(pw)\n";
        assert!(!hashed(py, src, "md5", &c));
        let js = Lang::JavaScript;
        let src = "function f(nonce) {\n  const h = crypto.createHash(\"md5\");\n  h.update(nonce);\n  return h.digest(\"hex\");\n}\n";
        assert!(hashed(js, src, "createHash", &named));
        let src = "function f(nonce, key) {\n  const h = crypto.createHash(\"md5\").update(nonce);\n  return h.update(key).digest();\n}\n";
        assert!(!hashed(js, src, "createHash", &named));
    }

    #[test]
    fn chained_hash_objects_bind_more_than_one_name() {
        // Only `g` is digested, but input reaches the object through `h`.
        let src = "def sign(password):\n    h = g = hashlib.md5(b\"v1\")\n    h.update(password.encode())\n    return g.hexdigest()\n";
        assert!(!hashed(Lang::Python, src, "md5", &HashedInputs::Constant));
    }

    #[test]
    fn stream_methods_feed_the_hash_object() {
        let js = Lang::JavaScript;
        let c = HashedInputs::Constant;
        // Node hash objects are streams: `write` and `end` add input, `read` takes the digest.
        let src = "function f(password) {\n  const h = crypto.createHash(\"md5\");\n  h.write(password);\n  h.end();\n  return h.read().toString(\"hex\");\n}\n";
        assert!(!hashed(js, src, "createHash", &c));
        let src = "function f(password) {\n  const h = crypto.createHash(\"md5\");\n  h.end(password);\n  return h.read();\n}\n";
        assert!(!hashed(js, src, "createHash", &c));
        let src = "function f(password) {\n  return crypto.createHash(\"md5\").setEncoding(\"hex\").end(password);\n}\n";
        assert!(!hashed(js, src, "createHash", &c));
        // Listed digest methods still end the chain.
        let src = "const t = crypto.createHash(\"md5\").update(\"tag\").digest(\"hex\");\n";
        assert!(hashed(js, src, "createHash", &c));
        let src = "const t = CryptoJS.MD5(\"tag\").toString();\n";
        assert!(hashed(js, src, "MD5", &c));
    }

    #[test]
    fn hashed_constants_must_be_harmless() {
        let c = HashedInputs::Constant;
        let label = Regex::new("^[a-z]+([-_.:/]([a-z]+|v?[0-9]+))+$").unwrap();
        // A stand-in for the shared secret filter: long values count as chosen secrets.
        let harmless = |v: &str| v.chars().count() < 6 || label.is_match(v);
        let py = Lang::Python;
        let src = "key = hashlib.md5(b\"Gr4nite&Gulls-7lamps\").digest()\n";
        assert!(!hashed_with(py, src, "md5", &c, &harmless));
        let src = "TAG = hashlib.md5(b\"archive-format-2\").hexdigest()\n";
        assert!(hashed_with(py, src, "md5", &c, &harmless));
        let src = "TAG = hashlib.md5(b\"\\x00\" * 16).hexdigest()\n";
        assert!(hashed_with(py, src, "md5", &c, &harmless));
        // An encoding name is an argument of the method, not hashed data.
        let src = "TAG = hashlib.md5(\"tag\".encode(\"latin1\")).hexdigest()\n";
        assert!(hashed_with(py, src, "md5", &c, &harmless));
        let js = Lang::JavaScript;
        let src =
            "const key = crypto.createHash(\"md5\").update(\"Gr4nite&Gulls-7lamps\").digest();\n";
        assert!(!hashed_with(js, src, "createHash", &c, &harmless));
        // A secret-like constant next to an IV is not harmless either.
        let re = Regex::new("^(iv|nonce|salt)$").unwrap();
        let src = "const key = crypto.createHash(\"md5\").update(iv).update(\"Gr4nite&Gulls-7lamps\").digest();\n";
        assert!(!hashed_with(
            js,
            src,
            "createHash",
            &HashedInputs::Named(&re),
            &harmless
        ));
    }

    #[test]
    fn hashed_inputs_constant_or_named() {
        let re = Regex::new("^(iv|nonce|salt)(_(hex|bytes))?$").unwrap();
        let named = HashedInputs::Named(&re);
        let c = HashedInputs::Constant;
        let py = Lang::Python;
        assert!(hashed(
            py,
            "k = hashlib.md5(b\"tag-2\").digest()\n",
            "md5",
            &c
        ));
        assert!(hashed(
            py,
            "k = hashlib.md5(\"a\" \"b\").hexdigest()\n",
            "md5",
            &c
        ));
        assert!(hashed(
            py,
            "k = hashlib.md5(\"tag\".encode(\"utf-8\")).digest()\n",
            "md5",
            &c
        ));
        assert!(!hashed(
            py,
            "k = hashlib.md5(f\"{user}\".encode()).digest()\n",
            "md5",
            &c
        ));
        assert!(!hashed(
            py,
            "k = hashlib.md5(password.encode()).digest()\n",
            "md5",
            &c
        ));
        // The hash object leaves the expression: more input may follow.
        assert!(!hashed(
            py,
            "h = hashlib.md5(b\"x\")\nh.update(password)\n",
            "md5",
            &c
        ));
        assert!(hashed(
            py,
            "v = hashlib.md5(nonce.hex()).digest()\n",
            "md5",
            &named
        ));
        assert!(hashed(
            py,
            "v = hashlib.md5(lantern.iv.encode(\"ascii\")).digest()\n",
            "md5",
            &named
        ));
        assert!(hashed(
            py,
            "v = hashlib.md5(config[\"salt\"]).digest()\n",
            "md5",
            &named
        ));
        assert!(!hashed(
            py,
            "v = hashlib.md5((salt + password).encode()).digest()\n",
            "md5",
            &named
        ));
        assert!(!hashed(
            py,
            "v = hashlib.md5(salt.join(parts)).digest()\n",
            "md5",
            &named
        ));
        for name in [
            "iv_and_key",
            "salt_and_password",
            "password_with_salt",
            "key_and_iv",
            "user_salt",
        ] {
            let src = format!("v = hashlib.md5({name}.encode()).digest()\n");
            assert!(!hashed(py, &src, "md5", &named), "{name}");
        }
        assert!(!hashed(
            py,
            "v = hashlib.md5(b\"x\").digest()\n",
            "md5",
            &named
        ));
        assert!(!hashed(py, "v = hashlib.md5(*parts).digest()\n", "md5", &c));
        assert!(!hashed(
            py,
            "v = hashlib.md5(bytes.fromhex(iv)).digest()\n",
            "md5",
            &named
        ));
        assert!(hashed(
            py,
            "v = hashlib.md5(iv_hex.encode()).digest()\n",
            "md5",
            &named
        ));

        let js = Lang::JavaScript;
        let src = "const t = crypto.createHash(\"md5\").update(\"label\").digest(\"hex\");\n";
        assert!(hashed(js, src, "createHash", &c));
        let src =
            "const t = crypto.createHash(\"md5\").update(nonce).update(\"x\").digest(\"hex\");\n";
        assert!(hashed(js, src, "createHash", &named));
        let src = "const t = crypto.createHash(\"md5\").update(nonce).update(password).digest();\n";
        assert!(!hashed(js, src, "createHash", &named));
        let src = "const h = crypto.createHash(\"md5\").update(\"label\");\nh.update(password);\n";
        assert!(!hashed(js, src, "createHash", &c));
        let src = "const t = crypto.createHash(\"md5\").update(salt.concat(password)).digest();\n";
        assert!(!hashed(js, src, "createHash", &named));
        let src = "const t = crypto.createHash(\"md5\").update(passwordWithSalt).digest();\n";
        assert!(!hashed(js, src, "createHash", &named));
    }

    #[test]
    fn hostile_nesting_is_bounded() {
        let deep = format!(
            "def f(x):
    d = hashlib.md5({}b\"x\"{}).hexdigest()
    return d[:8]
",
            "(".repeat(300),
            ")".repeat(300)
        );
        let _ = hashed_with(
            Lang::Python,
            &deep,
            "md5",
            &HashedInputs::Constant,
            &any_string,
        );
        let chain = format!(
            "def f(x):
    d = hashlib.md5(x){}
    return d[:8]
",
            ".hexdigest()".repeat(5000)
        );
        // Longer than the chain bound: the walk stops, answers no and says a bound was hit.
        assert_eq!(
            truncated_bounded(Lang::Python, &chain, "md5", &[]),
            (false, true)
        );
        // An ordinary question hits no bound.
        let plain = "def f(x):
    d = hashlib.md5(x).hexdigest()
    return d[:8]
";
        assert_eq!(
            truncated_bounded(Lang::Python, plain, "md5", &[]),
            (true, false)
        );
    }

    #[test]
    fn locals_used_too_often_hit_a_bound() {
        let uses = "    log(d[:8])
"
        .repeat(MAX_OCCURRENCES + 1);
        let src = format!(
            "def f(x):
    d = hashlib.md5(x).hexdigest()
{uses}"
        );
        assert_eq!(
            truncated_bounded(Lang::Python, &src, "md5", &[]),
            (false, true)
        );
        let src = format!(
            "def f(x):
    d = hashlib.md5(x).hexdigest()
{}",
            "    log(d[:8])
"
            .repeat(MAX_OCCURRENCES)
        );
        assert_eq!(
            truncated_bounded(Lang::Python, &src, "md5", &[]),
            (true, false)
        );
    }

    /// The last identifier in the file spelled `name`.
    fn last_ident<'t>(p: &'t hunterkai_parse::Parsed, src: &str, name: &str) -> Node<'t> {
        let mut last = None;
        let mut stack = vec![p.root()];
        while let Some(n) = stack.pop() {
            if n.kind() == "identifier"
                && text(n, src.as_bytes()) == name
                && last.is_none_or(|l: Node<'_>| l.start_byte() < n.start_byte())
            {
                last = Some(n);
            }
            let mut c = n.walk();
            stack.extend(n.children(&mut c));
        }
        match last {
            Some(n) => n,
            None => panic!("no identifier {name}"),
        }
    }

    /// The values `local_bindings` gives for the last identifier spelled `name`, as source
    /// text, and whether a bound was hit.
    fn bindings_of(lang: Lang, src: &str, name: &str) -> (Option<Vec<String>>, bool) {
        let p = parse(lang, src);
        let unit = UnitContext::new(&p, src.as_bytes());
        let mut w = Walk::new(&unit);
        let values = local_bindings(&mut w, last_ident(&p, src, name)).map(|vs| {
            vs.iter()
                .map(|v| text(*v, src.as_bytes()).into_owned())
                .collect()
        });
        (values, w.bounded())
    }

    #[test]
    fn local_bindings_read_binding_positions_only() {
        // A parameter read far more often than one local's uses are followed: its bindings are
        // read from the index, so the reads cost nothing and hit no bound.
        let reads = "    log(x, y)\n".repeat(MAX_OCCURRENCES * 4);
        let src = format!(
            "def f(x, y):\n{reads}    x = y.strip()\n    a, (b, c) = pair()\n    use(x, y, c)\n"
        );
        let strings = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            bindings_of(Lang::Python, &src, "x"),
            (Some(strings(&["y.strip()"])), false)
        );
        assert_eq!(bindings_of(Lang::Python, &src, "y"), (Some(vec![]), false));
        assert_eq!(
            bindings_of(Lang::Python, &src, "c"),
            (Some(strings(&["pair()"])), false)
        );
        // A module-level name is not a local.
        assert_eq!(
            bindings_of(Lang::Python, "TOKEN = load()\nuse(TOKEN)\n", "TOKEN"),
            (None, false)
        );
        // A local bound more often than its bindings are followed.
        let rebound = |n: usize| {
            format!(
                "function f() {{\n  let v;\n{}  use(v);\n}}\n",
                "  v = next();\n".repeat(n)
            )
        };
        let (values, bounded) = bindings_of(Lang::JavaScript, &rebound(MAX_LOCAL_BINDINGS), "v");
        assert_eq!(
            (values.map(|v| v.len()), bounded),
            (Some(MAX_LOCAL_BINDINGS), false)
        );
        assert_eq!(
            bindings_of(Lang::JavaScript, &rebound(MAX_LOCAL_BINDINGS + 1), "v"),
            (None, true)
        );
        // A destructuring target nested deeper than its value is read.
        let nested = |depth: usize| {
            format!(
                "function f(v) {{\n  const {}w{} = v;\n  use(w);\n}}\n",
                "[".repeat(depth),
                "]".repeat(depth)
            )
        };
        assert_eq!(
            bindings_of(Lang::JavaScript, &nested(MAX_WRAPPERS), "w"),
            (Some(strings(&["v"])), false)
        );
        assert_eq!(
            bindings_of(Lang::JavaScript, &nested(MAX_WRAPPERS + 1), "w"),
            (None, true)
        );
    }

    /// Many digests in one large function: one shared budget answers every question, because a
    /// question reads only its own local's occurrences.
    #[test]
    fn large_functions_cost_linear_work() {
        let n = 6000;
        let mut src = String::from("function digests(inputs) {\n");
        for i in 0..n {
            src.push_str(&format!(
                "  const d{i} = crypto.createHash(\"md5\").update(inputs[{i}]).digest(\"hex\");\n  use(d{i}.slice(0, 8));\n"
            ));
        }
        src.push_str("}\n");
        let p = parse(Lang::JavaScript, &src);
        let unit = UnitContext::new(&p, src.as_bytes());
        let calls = calls_named(&p, &src, "createHash");
        assert_eq!(calls.len(), n);
        let methods = methods();
        let t = Truncation {
            methods: &methods,
            conversion: &|_: Node<'_>| false,
        };
        for call in calls {
            let mut w = Walk::new(&unit);
            // `use(d.slice(0, 8))`: the cut value is passed on, the digest itself is cut.
            assert!(is_truncated(&mut w, call, &t));
            assert!(!w.bounded());
        }
        let spent = MAX_UNIT_WORK - unit.value_work.get();
        assert!(spent < 40 * n, "spent {spent}");
    }

    #[test]
    fn the_unit_budget_is_shared_and_reported() {
        let src = "def f(x):\n    d = hashlib.md5(x).hexdigest()\n    return d[:8]\n";
        let p = parse(Lang::Python, src);
        let unit = UnitContext::new(&p, src.as_bytes());
        let call = call_named(&p, src, "md5");
        let methods = methods();
        let t = Truncation {
            methods: &methods,
            conversion: &|_: Node<'_>| false,
        };
        let mut w = Walk::new(&unit);
        assert!(is_truncated(&mut w, call, &t));
        unit.value_work.set(1);
        let mut w = Walk::new(&unit);
        assert!(!is_truncated(&mut w, call, &t));
        assert!(w.bounded());
    }

    fn reads(lang: Lang, src: &str) -> bool {
        let fields: Vec<String> = ["iat", "exp", "nbf"]
            .iter()
            .map(|f| f.to_string())
            .collect();
        let p = parse(lang, src);
        let unit = UnitContext::new(&p, src.as_bytes());
        let call = call_named(&p, src, "decode");
        only_reads(&mut Walk::new(&unit), call, &fields)
    }

    #[test]
    fn only_time_claims_or_value_selecting_tests() {
        let js = Lang::JavaScript;
        let wrap = |body: &str| format!("function f(token) {{\n{body}\n}}\n");
        for body in [
            "  const claims = jwt.decode(token);\n  return claims ? new Date(claims.iat * 1000) : null;",
            "  const claims = jwt.decode(token);\n  return claims && claims.exp * 1000 < Date.now();",
            "  const claims = jwt.decode(token);\n  return claims == null ? 0 : claims[\"nbf\"];",
            "  const claims = jwt.decode(token);\n  return !claims ? 0 : claims?.iat;",
            "  const { exp } = jwt.decode(token);\n  return exp * 1000 < Date.now();",
            "  return jwt.decode(token).iat;",
            "  const claims = jwt.decode(token) as { iat: number };\n  return claims.iat;",
            "  let days = 0;\n  const stub = jwt.decode(token);\n  days = Math.floor((today - (stub?.iat ?? today)) / 86400);\n  return { days };",
            "  const claims = jwt.decode(token);\n  const since = claims ? claims.iat : 0;\n  return { since };",
        ] {
            let src = wrap(body);
            let lang = if body.contains(" as {") || body.contains("let days") {
                Lang::TypeScript
            } else {
                js
            };
            assert!(reads(lang, &src), "{src}");
        }
        for body in [
            "  const claims = jwt.decode(token);\n  return claims.sub;",
            "  const claims = jwt.decode(token);\n  if (!claims) { return deny(); }\n  return next();",
            "  if (jwt.decode(token)) { next(); }",
            "  const claims = jwt.decode(token);\n  log(claims.iat);\n  return claims;",
            "  const { exp, ...rest } = jwt.decode(token);\n  return rest;",
            "  const claims = jwt.decode(token);\n  return { claims };",
            "  const claims = jwt.decode(token);\n  claims.iat = 0;\n  return claims.iat;",
            "  jwt.decode(token);",
            "  const claims = jwt.decode(token);\n  return x && claims;",
        ] {
            let src = wrap(body);
            assert!(!reads(js, &src), "{src}");
        }
        // Module level: other modules can import the binding.
        assert!(!reads(
            js,
            "const claims = jwt.decode(token);\nexport const at = claims.iat;\n"
        ));

        let py = Lang::Python;
        assert!(reads(
            py,
            "def f(t):\n    claims = jwt.decode(t)\n    return claims[\"iat\"] if claims is not None else 0\n"
        ));
        assert!(reads(
            py,
            "def f(t):\n    claims = jwt.decode(t)\n    return claims and claims[\"exp\"]\n"
        ));
        assert!(!reads(
            py,
            "def f(t):\n    claims = jwt.decode(t)\n    if not claims:\n        raise Denied()\n    return claims[\"iat\"]\n"
        ));
        assert!(!reads(
            py,
            "def f(t):\n    claims = jwt.decode(t)\n    return claims[\"sub\"]\n"
        ));
    }

    #[test]
    fn time_claims_that_decide_what_runs_are_decisions() {
        let js = Lang::JavaScript;
        let wrap = |body: &str| format!("function gate(req, res, next) {{\n{body}\n}}\n");
        for body in [
            // A forged token with a future `exp` passes these gates.
            "  const claims = jwt.decode(req.headers.authorization);\n  if (claims && claims.exp * 1000 > Date.now()) return next();\n  return res.sendStatus(401);",
            "  if (jwt.decode(req.token).exp > Date.now() / 1000) return next();\n  res.sendStatus(401);",
            "  const { exp } = jwt.decode(req.token);\n  if (exp > Date.now() / 1000) { next(); }",
            "  const claims = jwt.decode(req.token);\n  const fresh = claims.exp > Date.now() / 1000;\n  if (fresh) next();",
            "  const claims = jwt.decode(req.token);\n  while (claims.exp > Date.now() / 1000) { serve(); }",
            "  const claims = jwt.decode(req.token);\n  claims.exp > Date.now() / 1000 && next();",
            "  const claims = jwt.decode(req.token);\n  claims ? next() : res.sendStatus(401);",
            "  const claims = jwt.decode(req.token);\n  if (isFresh(claims.exp)) next();",
            "  const claims = jwt.decode(req.token);\n  switch (claims.nbf > 0) { case true: next(); }",
            "  const claims = jwt.decode(req.token);\n  for (; claims.exp > Date.now() / 1000; ) { serve(); }",
        ] {
            let src = wrap(body);
            assert!(!reads(js, &src), "{src}");
        }
        let py = Lang::Python;
        for src in [
            "def gate(t):\n    claims = jwt.decode(t)\n    if claims and claims[\"exp\"] > time.time():\n        return grant()\n",
            "def gate(t):\n    claims = jwt.decode(t)\n    assert claims[\"exp\"] > time.time()\n",
            "def gate(t):\n    claims = jwt.decode(t)\n    fresh = claims[\"exp\"] > time.time()\n    if fresh:\n        grant()\n",
            "def gate(t):\n    claims = jwt.decode(t)\n    claims and grant()\n",
        ] {
            assert!(!reads(py, src), "{src}");
        }
    }

    #[test]
    fn a_decision_wrapped_too_deeply_to_read_is_not_a_value_use() {
        let fields = ["exp".to_string()];
        let answer = |parens: usize| {
            let src = format!(
                "function gate(req, next) {{\n  const claims = jwt.decode(req.token);\n  {}claims.exp > now() && next(){};\n}}\n",
                "(".repeat(parens),
                ")".repeat(parens)
            );
            let p = parse(Lang::JavaScript, &src);
            let unit = UnitContext::new(&p, src.as_bytes());
            let mut w = Walk::new(&unit);
            let reads = only_reads(&mut w, call_named(&p, &src, "decode"), &fields);
            (reads, w.bounded())
        };
        assert_eq!(answer(MAX_WRAPPERS - 1), (false, false));
        assert_eq!(answer(MAX_WRAPPERS + 1), (false, true));
    }

    /// The literal text the first argument of the first call named `callee` resolves to as a
    /// module constant.
    fn constant_of(lang: Lang, src: &str, callee: &str) -> Option<String> {
        let p = parse(lang, src);
        let unit = UnitContext::new(&p, src.as_bytes());
        let call = call_named(&p, src, callee);
        let arg = call
            .child_by_field_name("arguments")
            .and_then(|a| named_children(a).first().copied())?;
        let mut w = Walk::new(&unit);
        module_constant(&mut w, arg).map(|n| text(n, src.as_bytes()).into_owned())
    }

    #[test]
    fn module_constants_resolve_only_single_module_bindings() {
        let js = Lang::JavaScript;
        let py = Lang::Python;
        assert_eq!(
            constant_of(js, "const K = \"v1\";\nfunction f() { use(K); }\n", "use").as_deref(),
            Some("\"v1\"")
        );
        assert_eq!(
            constant_of(js, "export const K = [\"a\", \"b\"];\nuse(K);\n", "use").as_deref(),
            Some("[\"a\", \"b\"]")
        );
        assert_eq!(
            constant_of(
                py,
                "K = \"v1\"\ndef f():\n    if K:\n        use(K)\n",
                "use"
            )
            .as_deref(),
            Some("\"v1\"")
        );
        // A string constant read through a member access is still that string.
        assert_eq!(
            constant_of(js, "const K = \"v1\";\nlog(K.length);\nuse(K);\n", "use").as_deref(),
            Some("\"v1\"")
        );
        // A list nothing changes in place is resolved; one that may be changed is not.
        assert_eq!(
            constant_of(py, "K = [\"a\", \"b\"]\nuse(K)\nlog(list(K))\n", "use").as_deref(),
            Some("[\"a\", \"b\"]")
        );
        for src in [
            "const K = [\"a\", \"none\"];\nK.pop();\nuse(K);\n",
            "const K = [\"a\", \"none\"];\nK[1] = \"b\";\nuse(K);\n",
            "const K = [\"a\", \"none\"];\n(K).length = 1;\nuse(K);\n",
        ] {
            assert_eq!(constant_of(js, src, "use"), None, "{src}");
        }
        for src in [
            "K = [\"a\", \"none\"]\nK.remove(\"none\")\nuse(K)\n",
            "K = [\"a\", \"none\"]\nK[1] = \"b\"\nuse(K)\n",
            "K = [\"a\", \"none\"]\ndel K[1]\nuse(K)\n",
        ] {
            assert_eq!(constant_of(py, src, "use"), None, "{src}");
        }
        for src in [
            // A `let`, a nested `const`, a non-literal value, a shadowing parameter or local.
            "let K = \"v1\";\nuse(K);\n",
            "function g() { const K = \"v1\"; use(K); }\n",
            "const K = make();\nuse(K);\n",
            "const K = \"v1\";\nfunction f(K) { use(K); }\n",
            "const K = \"v1\";\nfunction f() { let K = other; use(K); }\n",
            "const K = \"v1\";\nfor (const K of list) { use(K); }\n",
        ] {
            assert_eq!(constant_of(js, src, "use"), None, "{src}");
        }
        for src in [
            // Rebound, augmented, deleted, declared global, imported, or bound in a block.
            "K = \"v1\"\nK = \"v2\"\nuse(K)\n",
            "K = \"v1\"\nK += \"x\"\nuse(K)\n",
            "K = \"v1\"\ndel K\nuse(K)\n",
            "K = \"v1\"\ndef g():\n    global K\n    K = 2\nuse(K)\n",
            "from settings import K\nuse(K)\n",
            "if flag:\n    K = \"v1\"\nuse(K)\n",
            "K = \"v1\"\nfor K in items:\n    use(K)\n",
            "K = \"v1\"\ndef f(K):\n    use(K)\n",
        ] {
            assert_eq!(constant_of(py, src, "use"), None, "{src}");
        }
    }

    /// The names the result of the function returning the first call named `callee` is bound
    /// to at its calls, one sorted list per call.
    fn call_sites_of(lang: Lang, src: &str, callee: &str) -> Option<Vec<Vec<String>>> {
        let p = parse(lang, src);
        let unit = UnitContext::new(&p, src.as_bytes());
        let call = call_named(&p, src, callee);
        let (_, def) = unit.index().context(call.start_byte(), call.end_byte());
        let mut w = Walk::new(&unit);
        let mut sites = call_site_names(&mut w, def?)?;
        sites.iter_mut().for_each(|names| names.sort());
        sites.sort();
        Some(sites)
    }

    #[test]
    fn call_sites_give_the_names_results_are_bound_to() {
        let js = Lang::JavaScript;
        let py = Lang::Python;
        let src = "function make(n) {\n  return rnd(n);\n}\nconst password = make(8);\nconst user = { pin: make(4) };\nlog(make(2));\nobj.make(3);\n";
        assert_eq!(
            call_sites_of(js, src, "rnd"),
            Some(vec![vec!["password".to_string()], vec!["pin".to_string()]])
        );
        let src = "const make = () => rnd();\nconst token = make();\n";
        assert_eq!(
            call_sites_of(js, src, "rnd"),
            Some(vec![vec!["token".to_string()]])
        );
        let src = "def make(n):\n    return rnd(n)\n\ndef enrol():\n    return {'locker_number': make(9)}\n";
        assert_eq!(
            call_sites_of(py, src, "rnd"),
            Some(vec![vec!["locker_number".to_string()]])
        );
        // Not returned: no function to follow.
        assert_eq!(
            call_sites_of(py, "def make():\n    x = rnd()\n", "rnd"),
            None
        );
        // A name called more often than the bound answers None.
        let mut src = String::from("function make() { return rnd(); }\n");
        for i in 0..80 {
            src.push_str(&format!("const v{i} = make();\n"));
        }
        assert_eq!(call_sites_of(js, &src, "rnd"), None);
    }
}
