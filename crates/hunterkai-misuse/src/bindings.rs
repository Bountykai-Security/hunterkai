//! Where a name gets its value: the declarations, assignments, parameters and imports that bind
//! it, with the scope each belongs to.

use hunterkai_parse::Node;

use crate::syntax::{is_py, name_of, named_children, require_specifier, text, unwrap_expr};
use crate::value_uses::{Occurrence, Walk, binding_positions, is_function, occurrences_within};

/// Most places that may bind a name read when looking for what binds it.
pub(crate) const MAX_BINDING_POSITIONS: usize = 1024;
/// Most steps climbed from a bound name to the statement or parameter list that binds it.
const MAX_BINDING_CLIMB: usize = 16;
/// Most steps climbed from a node to the function around it.
const MAX_SCOPE_CLIMB: usize = 1024;

/// How a name is bound.
#[derive(Clone, Debug)]
pub(crate) enum Bound<'t> {
    /// To this value.
    Value(Node<'t>),
    /// Declared without a value (`let agent;`).
    Nothing,
    /// To a field of an object, by destructuring, with its default.
    Field {
        object: Node<'t>,
        key: String,
        default: Option<Node<'t>>,
    },
    /// As a parameter, or as a field of a destructured one.
    Parameter(Parameter<'t>),
    /// By an import: another module gives it its value.
    Import,
    /// Some way this module does not read (a loop variable, `x += 1`, a function's name).
    Opaque,
}

/// A parameter of a function.
#[derive(Clone, Debug)]
pub(crate) struct Parameter<'t> {
    pub function: Node<'t>,
    /// The parameter node in the function's parameter list.
    pub node: Node<'t>,
    /// The default of the name itself.
    pub default: Option<Node<'t>>,
    /// The name is a field of the parameter (`({ insecure = false }) => ...`).
    pub field: bool,
}

/// One place that binds a name.
#[derive(Clone, Debug)]
pub(crate) struct Site<'t> {
    /// Where the bound name stands.
    pub at: usize,
    pub bound: Bound<'t>,
    /// The function whose scope the name belongs to, by node id; None at module level.
    pub function: Option<usize>,
    /// The site introduces the name in that scope. False for a JavaScript assignment and for a
    /// Python one under a `global` or `nonlocal` statement, which reach an outer scope.
    declares: bool,
}

/// Every place that binds the name an identifier reads, in source order, and the function that
/// declares it (None at module level).
pub(crate) struct Bindings<'t> {
    pub sites: Vec<Site<'t>>,
    pub home: Option<usize>,
}

/// The innermost function around `node`, not counting `node` itself. The outer None (and the
/// question bounded) means the walk was cut.
pub(crate) fn function_around<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
) -> Option<Option<Node<'t>>> {
    let mut cur = node;
    for _ in 0..MAX_SCOPE_CLIMB {
        match w.parent(cur) {
            None => return Some(None),
            Some(p) if is_function(p.kind()) => return Some(Some(p)),
            Some(p) => cur = p,
        }
    }
    w.hit_bound();
    None
}

/// The class around `node`, if it stands in one: its body, or a method of it.
pub(crate) fn class_around<'t>(w: &mut Walk<'_, 't>, node: Node<'t>) -> Option<Node<'t>> {
    let mut cur = node;
    for _ in 0..MAX_SCOPE_CLIMB {
        cur = w.parent(cur)?;
        if is_class(cur.kind()) {
            return Some(cur);
        }
    }
    w.hit_bound();
    None
}

pub(crate) fn is_class(kind: &str) -> bool {
    matches!(
        kind,
        "class_definition" | "class_declaration" | "class" | "abstract_class_declaration"
    )
}

/// What binds the name `ident` reads, as the scopes around it see it: the innermost function
/// that declares the name, or the module. None (and the question bounded) when too many places
/// may bind it.
pub(crate) fn bindings_of<'t>(w: &mut Walk<'_, 't>, ident: Node<'t>) -> Option<Bindings<'t>> {
    let positions = binding_positions(w, ident, MAX_BINDING_POSITIONS)?;
    let py = w.py();
    let mut sites = Vec::new();
    // Functions with a `global` or `nonlocal` statement for the name.
    let mut outer = Vec::new();
    for node in positions {
        let statement = w.parent(node).map(|p| p.kind());
        if matches!(statement, Some("global_statement" | "nonlocal_statement")) {
            outer.extend(function_around(w, node)?.map(|f| f.id()));
            continue;
        }
        if let Some(site) = site_of(w, node)? {
            sites.push(site);
        }
    }
    for s in &mut sites {
        if s.function.is_some_and(|f| outer.contains(&f)) {
            s.declares = false;
        }
    }
    let mut scope = function_around(w, ident)?;
    while let Some(function) = scope {
        let id = function.id();
        if sites.iter().any(|s| s.declares && s.function == Some(id)) {
            let range = function.byte_range();
            sites.retain(|s| {
                range.contains(&s.at) && (s.function == Some(id) || !s.declares || !py)
            });
            return Some(Bindings {
                sites,
                home: Some(id),
            });
        }
        scope = function_around(w, function)?;
    }
    sites.retain(|s| s.function.is_none() || !s.declares);
    Some(Bindings { sites, home: None })
}

/// The places that read a variable of a function.
pub(crate) struct Reads<'t> {
    /// The function that declares it, by node id.
    pub home: usize,
    pub places: Vec<Occurrence<'t>>,
}

/// Every place that reads the variable `target` binds, in the function that declares it. None
/// for a name of the module, which other code can read, and (the question bounded) when it
/// occurs too often.
pub(crate) fn reads_of<'t>(w: &mut Walk<'_, 't>, target: Node<'t>) -> Option<Reads<'t>> {
    let home = bindings_of(w, target)?.home?;
    let mut function = function_around(w, target)??;
    while function.id() != home {
        function = function_around(w, function)??;
    }
    let mut places = occurrences_within(w, target, function.byte_range())?;
    places.retain(|p| !is_target(w, p));
    Some(Reads { home, places })
}

/// Every place in the file that reads the variable of the module that `target` binds, also
/// inside a function. None when `target` is no such variable, and (the question bounded) when it
/// occurs too often.
pub(crate) fn module_reads_of<'t>(
    w: &mut Walk<'_, 't>,
    target: Node<'t>,
) -> Option<Vec<Occurrence<'t>>> {
    if bindings_of(w, target)?.home.is_some() {
        return None;
    }
    let range = w.unit().parsed.root().byte_range();
    let mut places = Vec::new();
    for place in occurrences_within(w, target, range)? {
        // A parameter or local of the same name is another variable.
        let own =
            function_around(w, place.node)?.is_some() && bindings_of(w, place.node)?.home.is_some();
        if !own && !is_target(w, &place) {
            places.push(place);
        }
    }
    Some(places)
}

/// Does this occurrence give the name a value rather than read it?
fn is_target<'t>(w: &Walk<'_, 't>, place: &Occurrence<'t>) -> bool {
    let node = place.node;
    if node.kind() == "shorthand_property_identifier_pattern" {
        return true;
    }
    w.parent(node).is_some_and(|p| {
        let holds = |field: &str| {
            p.child_by_field_name(field)
                .is_some_and(|c| c.id() == node.id())
        };
        match p.kind() {
            "assignment" | "assignment_expression" | "for_statement" | "for_in_statement" => {
                holds("left")
            }
            "variable_declarator" | "named_expression" => holds("name"),
            "pair_pattern" => holds("value"),
            "pattern_list" | "tuple_pattern" | "array_pattern" | "formal_parameters"
            | "parameters" | "global_statement" | "nonlocal_statement" => true,
            _ => false,
        }
    })
}

/// The binding site `node`, an occurrence of a name, stands for, or None when it only reads the
/// name. The outer None (and the question bounded) means the walk was cut.
fn site_of<'t>(w: &mut Walk<'_, 't>, node: Node<'t>) -> Option<Option<Site<'t>>> {
    let (src, lang) = (w.src(), w.lang());
    let mut cur = node;
    // Set while the name sits in a destructuring pattern.
    let mut key: Option<String> = None;
    let mut default = None;
    let mut depth = 0usize;
    let mut opaque = false;
    let site = |bound, function: Option<Node<'t>>, declares| {
        Some(Some(Site {
            at: node.start_byte(),
            bound,
            function: function.map(|f| f.id()),
            declares,
        }))
    };
    for _ in 0..MAX_BINDING_CLIMB {
        let Some(parent) = w.parent(cur) else {
            return Some(None);
        };
        let holds = |field: &str| {
            parent
                .child_by_field_name(field)
                .is_some_and(|c| c.id() == cur.id())
        };
        // The name takes `value`, or part of it when it sits in a pattern.
        let taken = |value: Option<Node<'t>>| match (value, &key) {
            _ if opaque || depth > 1 => Bound::Opaque,
            (Some(object), Some(key)) => Bound::Field {
                object,
                key: key.clone(),
                default,
            },
            (Some(value), None) => Bound::Value(value),
            (None, _) => Bound::Nothing,
        };
        match parent.kind() {
            // ----- patterns
            "object_assignment_pattern" if holds("left") => {
                key = Some(text(cur, src).into_owned());
                default = parent.child_by_field_name("right");
            }
            "assignment_pattern" if holds("left") => {
                // The value after a destructuring pattern is the whole object's default.
                if depth == 0 {
                    default = parent.child_by_field_name("right");
                }
            }
            "pair_pattern" if holds("value") => {
                key = parent
                    .child_by_field_name("key")
                    .and_then(|k| name_of(k, src, lang));
                opaque |= key.is_none();
            }
            "object_pattern" => {
                if cur.kind() == "shorthand_property_identifier_pattern" {
                    key = Some(text(cur, src).into_owned());
                }
                depth += 1;
            }
            "array_pattern"
            | "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
            | "rest_pattern"
            | "list_splat_pattern"
            | "dictionary_splat_pattern" => opaque = true,
            // ----- statements and expressions
            "variable_declarator" if holds("name") => {
                let bound = taken(parent.child_by_field_name("value"));
                let function = function_around(w, parent)?;
                return site(module_member(bound, src), function, true);
            }
            "assignment" | "assignment_expression" if holds("left") => {
                // `retries: int` alone annotates the name and gives it no value.
                let Some(value) = parent.child_by_field_name("right") else {
                    return Some(None);
                };
                let bound = taken(Some(value));
                let function = function_around(w, parent)?;
                // A name in a class body is an attribute, not a variable other code reads.
                if is_py(lang) && in_class_body(w, parent) {
                    return Some(None);
                }
                return site(bound, function, is_py(lang));
            }
            "augmented_assignment" | "augmented_assignment_expression" if holds("left") => {
                let function = function_around(w, parent)?;
                return site(Bound::Opaque, function, is_py(lang));
            }
            "named_expression" if holds("name") => {
                let bound = taken(parent.child_by_field_name("value"));
                let function = function_around(w, parent)?;
                return site(bound, function, true);
            }
            "for_statement" | "for_in_statement" | "for_in_clause" if holds("left") => {
                let function = function_around(w, parent)?;
                return site(Bound::Opaque, function, true);
            }
            "as_pattern_target" => {
                let function = function_around(w, parent)?;
                return site(Bound::Opaque, function, true);
            }
            "catch_clause" if holds("parameter") => {
                let function = function_around(w, parent)?;
                return site(Bound::Opaque, function, true);
            }
            // ----- definitions and imports: the name belongs to the scope around them
            kind if (is_function(kind) || is_class(kind)) && holds("name") => {
                let function = function_around(w, parent)?;
                return site(Bound::Opaque, function, true);
            }
            "import_specifier" | "import_clause" | "namespace_import" | "aliased_import" => {
                // `import { a as b }` binds `b`.
                let alias = parent.child_by_field_name("alias");
                if alias.is_some_and(|a| a.id() != cur.id()) {
                    return Some(None);
                }
                let function = function_around(w, parent)?;
                return site(Bound::Import, function, true);
            }
            "dotted_name" => {
                let import = w.parent(parent);
                let from_module = import.is_some_and(|i| {
                    i.child_by_field_name("module_name")
                        .is_some_and(|m| m.id() == parent.id())
                });
                return match import.map(|i| i.kind()) {
                    Some("import_from_statement" | "import_statement") if !from_module => {
                        let function = function_around(w, parent)?;
                        site(Bound::Import, function, true)
                    }
                    _ => Some(None),
                };
            }
            // ----- parameters
            "default_parameter" | "typed_default_parameter" if holds("name") => {
                default = parent.child_by_field_name("value");
            }
            "typed_parameter" if parent.child(0).is_some_and(|c| c.id() == cur.id()) => {}
            "required_parameter" | "optional_parameter" if holds("pattern") => {
                if depth == 0 {
                    default = parent.child_by_field_name("value");
                }
            }
            "formal_parameters" | "parameters" | "lambda_parameters" => {
                let Some(function) = w.parent(parent).filter(|f| is_function(f.kind())) else {
                    return Some(None);
                };
                let bound = parameter(function, cur, default, &key, opaque || depth > 1);
                return site(bound, Some(function), true);
            }
            "arrow_function" if holds("parameter") => {
                let bound = parameter(parent, cur, None, &None, false);
                return site(bound, Some(parent), true);
            }
            _ => return Some(None),
        }
        cur = parent;
    }
    w.hit_bound();
    None
}

fn parameter<'t>(
    function: Node<'t>,
    node: Node<'t>,
    default: Option<Node<'t>>,
    key: &Option<String>,
    opaque: bool,
) -> Bound<'t> {
    if opaque {
        return Bound::Opaque;
    }
    Bound::Parameter(Parameter {
        function,
        node,
        default,
        field: key.is_some(),
    })
}

/// A member taken from a module by `const { insecure } = require("./config")` is imported.
fn module_member<'t>(bound: Bound<'t>, src: &[u8]) -> Bound<'t> {
    match &bound {
        Bound::Field { object, .. } if is_require(*object, src) => Bound::Import,
        _ => bound,
    }
}

/// Is this expression `require("module")`?
pub(crate) fn is_require(node: Node<'_>, src: &[u8]) -> bool {
    let node = unwrap_expr(node);
    node.kind() == "call_expression"
        && node
            .child_by_field_name("function")
            .is_some_and(|f| f.kind() == "identifier" && text(f, src) == "require")
        && require_specifier(node, src).is_some()
}

/// Is the assignment `node` a statement of a class body?
fn in_class_body<'t>(w: &Walk<'_, 't>, node: Node<'t>) -> bool {
    w.parent(node)
        .and_then(|statement| w.parent(statement))
        .and_then(|block| w.parent(block))
        .is_some_and(|c| is_class(c.kind()))
}

/// Does a constructor parameter declare a field of the class (`private insecure = false`)?
pub(crate) fn declares_field(parameter: Node<'_>) -> bool {
    let mut cursor = parameter.walk();
    parameter
        .children(&mut cursor)
        .any(|c| matches!(c.kind(), "accessibility_modifier" | "readonly"))
}

/// The position of a parameter among the arguments a caller passes in order: `self` and `cls`
/// of a Python method take no argument. None for a keyword-only parameter.
pub(crate) fn argument_index<'t>(w: &Walk<'_, 't>, p: &Parameter<'t>) -> Option<usize> {
    if p.field {
        return None;
    }
    let list = w.parent(p.node)?;
    let mut index = 0usize;
    for (i, n) in named_children(list).into_iter().enumerate() {
        if n.id() == p.node.id() {
            return Some(index);
        }
        match n.kind() {
            "list_splat_pattern" | "keyword_separator" => return None,
            "positional_separator" => {}
            "identifier" if i == 0 && matches!(text(n, w.src()).as_ref(), "self" | "cls") => {}
            _ => index += 1,
        }
    }
    None
}
