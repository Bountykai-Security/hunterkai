//! A constant that the code knows only to refuse it.
//!
//! ```python
//! SAMPLE_PASSWORD = "..."
//!
//! def clean_password(self):
//!     if self.cleaned_data["password"] == SAMPLE_PASSWORD:
//!         raise ValidationError("This one stands in the manual.")
//! ```
//!
//! Others know the value, so the code turns it away, and nobody gets in with it here. That holds
//! only when every use of the constant in its module is such a check: a comparison after which the
//! code raises an error or ends the program, and does nothing else for this value.
//! `if given != ADMIN_PASSWORD: raise Forbidden()` is the opposite, a login. A constant that a
//! setting takes as its default, that is returned or handed to a function has another use.
//!
//! After a warning the program goes on, and the value opens it. So it does behind a check that
//! somebody has to ask for (`if strict and given == SAMPLE_PASSWORD`). Only a condition that
//! says where the code runs and holds in production (`not settings.debug`), or that asks about the
//! value itself, may stand before the comparison or around it, in every part. An earlier branch
//! that leaves the function (`if not strict: return`) is such a condition as well, unless the
//! program ends there too. A check that no code calls, and a condition where it is called, are not
//! seen.
//!
//! What a warning or an error is made of can do something as well, so only texts, names and
//! members stand there, no calls (`log.warning("%s", session.open("admin"))`). A text that a name
//! is given in such a branch can be the answer (`role = "admin"`), unless nothing but the warning
//! reads it. An error that the module catches ([`super::caught`]), or that carries the status of an
//! answer that is no refusal, turns nobody away.
//!
//! The constant can also be the setting itself: `if SECRET_KEY == "changeme": raise ...` asks
//! whether somebody filled it in, and a framework reads such a module without naming the constant
//! in any file. So its name has to say that the value is a published one, and the other side of the
//! comparison has to be something that the program was given, not a text and not a constant of
//! another module.
//!
//! A module can collect such values (`REFUSED = (SAMPLE_PASSWORD, EARLIER_PASSWORD)`, or
//! `SEEN_ON = {"the poster": SAMPLE_PASSWORD}`). Then the collection has to be used in the same
//! way, and another file that reads it counts like one that reads the constant. So has the variable
//! of a loop over it. A function of the module that does nothing but refuse (`fail("...")`) counts
//! as the refusal it is.
//!
//! Another file may refuse the value too. Each file says which names it imports only for that
//! ([`refused_imports`]), and the files of a scan are put together in [`crate::development`].

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::LazyLock;

use hunterkai_core::Lang;
use hunterkai_parse::Node;
use serde::{Deserialize, Serialize};

use crate::bindings::{Bound, MAX_BINDING_POSITIONS, bindings_of, class_around, function_around};
use crate::catalog::catalog;
use crate::functions::returns_of;
use crate::lazy_regex::Regex;
use crate::names::normalize_name;
use crate::settings::Configuration;
use crate::settings::caught::is_caught;
use crate::settings::conditions::{
    Condition, conditions_around, else_body, last_statement, may_leave_before,
};
use crate::settings::eval::{Counting, Eval, World};
use crate::syntax::{name_of, named_children, text, unwrap_expr};
use crate::value_uses::{Occurrence, Walk, binding_positions, occurrences_of, occurrences_within};

/// Most places a constant, or a collection that holds it, is used at.
const MAX_USES: usize = 64;
/// Most collections and loops followed.
const MAX_COLLECTIONS: usize = 8;
/// Most functions that call each other to refuse a value.
const MAX_HELPERS: usize = 4;
/// Most nodes between a use and the statement it stands in.
const MAX_CLIMB: usize = 64;
/// Most expressions inside each other, and names behind each other, on the other side.
const MAX_DEPTH: usize = 16;

/// Names of constants that hold a value which is known to others.
static IS_KNOWN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::later(
        "(^|_)(published|known|default|bad|weak|insecure|unsafe|placeholder|example|sample|leaked|\
         compromised|exposed|refused|rejected|forbidden|disallowed|denied|blocked|banned)(_|$)",
    )
});
/// The names of functions that write a warning: `log.warning`, `log_error`.
static WARNS: LazyLock<Regex> =
    LazyLock::new(|| Regex::later("^(log_)?(warn|warning|error|critical|fatal)$"));
/// What gives a logger (`logging.getLogger(__name__)`), and what translates a text (`_("...")`).
static GIVES_LOGGER: LazyLock<Regex> = LazyLock::new(|| Regex::later("^get_?logger$"));
static TRANSLATES: LazyLock<Regex> = LazyLock::new(|| Regex::later("gettext(_|$)"));
/// The last names of errors.
static IS_ERROR: LazyLock<Regex> =
    LazyLock::new(|| Regex::later("(^|_)(error|exception|configured|exit)$"));
/// Names of errors that send the browser to another page: such an answer can be the way in.
static LEADS_ON: LazyLock<Regex> = LazyLock::new(|| {
    Regex::later("redirect|see_other|moved|^found$|multiple_choices|3[0-9]{2}(_|$)")
});
/// Names of errors whose first argument is the status of the answer, and of a status.
static IS_ANSWER: LazyLock<Regex> =
    LazyLock::new(|| Regex::later("(^|_)(http|response|status)(_|$)"));
static IS_STATUS: LazyLock<Regex> = LazyLock::new(|| Regex::later("(^|_)(status|code)$"));
/// Names of a status that says no, those of `http.HTTPStatus`, also as `HTTP_400_BAD_REQUEST`.
static SAYS_NO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::later(
        "(^|_)[45][0-9]{2}(_|$)|bad_request|unauthori[sz]ed|forbidden|not_(found|allowed|acceptable)|\
         conflict|unprocessable|too_many_requests|internal_server_error|unavailable",
    )
});
/// Names of what reads the settings of the program or what somebody sent it, also in another
/// module: `os.environ`, `settings.PASSWORD`, `request.form`.
static READS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::later(
        "(^|_)(settings?|config|configuration|conf|env|environ|environment|getenv|options?|args|\
         argv|params?|request|session|form|query|input|getpass|prompt|vault|read|load|fetch)(_|$)",
    )
});
/// Names of a value that stands for a missing one.
static IS_FILLER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::later(
        "(^|_)(placeholders?|empty|unset|blank|missing|dummy|defaults?|examples?|samples?)(_|$)",
    )
});

/// How a name holds a value that the code only refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Holding {
    /// The name is that of the value.
    Alone,
    /// Among the values of a list, a tuple or a set, or the keys of a dictionary.
    Among,
    /// Among the values of a dictionary.
    UnderKey,
}

/// A name for a value that the code of a file only refuses.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RefusedName {
    /// Repository text.
    pub name: String,
    pub held: Holding,
}

/// A name that holds the constant.
#[derive(Clone)]
struct Holder<'t> {
    name: Node<'t>,
    held: Holding,
    /// Where the variable of a loop is read; None for a name of the module.
    within: Option<Range<usize>>,
}

/// What a use of the constant shows.
enum Use<'t> {
    /// The code turns the value away.
    Refused,
    /// A collection of the module, or the variable of a loop, holds the constant as well.
    Kept(Holder<'t>),
    /// It asks for something else than the value: for a key of the dictionary that holds it.
    Nothing,
    Other,
}

/// The name of the module's constant that `value` is given to, when every use of it in the module
/// refuses the value and there is one, and behind it the names of the collections that hold it. No,
/// and the question bounded, when a work bound is hit.
pub(crate) fn only_refused<'t>(
    w: &mut Walk<'_, 't>,
    value: Node<'t>,
    exits: &[String],
) -> Option<Vec<RefusedName>> {
    if !w.py() {
        return None;
    }
    let constant = bound_in_module(w, value)?;
    if !IS_KNOWN.is_match(&normalize_name(&text(constant, w.src()))) {
        return None;
    }
    let first = Holder {
        name: constant,
        held: Holding::Alone,
        within: None,
    };
    let holders = follow(w, first, exits)?;
    let of_module = holders.iter().filter(|h| h.within.is_none());
    let names = of_module.map(|h| RefusedName {
        name: text(h.name, w.src()).into_owned(),
        held: h.held,
    });
    Some(names.collect())
}

/// The names that the module imports and only refuses, each with every way in which it may hold the
/// value: the module that defines it says which one it is. Fewer, and the question bounded, when a
/// work bound is hit.
pub(crate) fn refused_imports(w: &mut Walk<'_, '_>, exits: &[String]) -> Vec<RefusedName> {
    let imports = w.unit().index().imports.iter();
    let names: BTreeSet<&str> = imports
        .filter(|(name, path)| path.rsplit_once('.').is_some_and(|(_, last)| last == *name))
        .map(|(name, _)| name.as_str())
        .filter(|name| IS_KNOWN.is_match(&normalize_name(name)))
        .collect();
    let mut out = Vec::new();
    if names.is_empty() || !w.py() {
        return out;
    }
    for (name, places) in read_as_names(w, names) {
        let mut nodes = places.iter().map(|place| place.node);
        let Some(import) = nodes.find(|node| is_imported(w, *node)) else {
            continue;
        };
        for held in [Holding::Alone, Holding::Among, Holding::UnderKey] {
            let first = Holder {
                name: import,
                held,
                within: None,
            };
            // A collection of this module may be read by further files.
            let only_here = |holders: Vec<Holder<'_>>| {
                let mut others = holders.iter().skip(1);
                others.all(|holder| holder.within.is_some())
            };
            if follow(w, first, exits).is_some_and(only_here) {
                let name = name.to_string();
                out.push(RefusedName { name, held });
            }
        }
    }
    out
}

/// Those of `names` that the module writes only as names, each with its places. What else holds
/// one can read the value as well: `leaflet.SAMPLE_PASSWORD`, `getattr(leaflet, "...")`. What only
/// tells the reader something does not count.
fn read_as_names<'q, 't>(
    w: &mut Walk<'q, 't>,
    names: BTreeSet<&'q str>,
) -> BTreeMap<&'q str, Vec<Occurrence<'t>>> {
    let mut read = BTreeMap::new();
    for name in names {
        if let Some(places) = occurrences_of(w, name.as_bytes(), MAX_USES) {
            read.insert(name, places);
        }
    }
    let is_part = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_' || !byte.is_ascii();
    let mut start = 0;
    for word in w.src().split(|byte| !is_part(byte)) {
        let at = start..start + word.len();
        start = at.end + 1;
        let Ok(word) = std::str::from_utf8(word) else {
            continue;
        };
        let is_other = read
            .get(word)
            .is_some_and(|places| places.iter().all(|p| p.node.start_byte() != at.start));
        if is_other && !is_told(w, at) {
            read.remove(word);
        }
    }
    read
}

/// Is the word at `at` one of a comment, or of a text that is a statement of its own? No, and the
/// question bounded, when a work bound is hit.
fn is_told(w: &mut Walk<'_, '_>, at: Range<usize>) -> bool {
    let root = w.unit().parsed.root();
    if !w.spend(1 + root.named_child_count()) {
        return false;
    }
    let mut node = root.named_descendant_for_byte_range(at.start, at.end);
    while let Some(text) = node.filter(|n| matches!(n.kind(), "string" | "string_content")) {
        node = w.parent(text);
    }
    node.is_some_and(|n| matches!(n.kind(), "comment" | "expression_statement"))
}

/// Is `name` one that a `from ... import` statement brings in?
fn is_imported<'t>(w: &Walk<'_, 't>, name: Node<'t>) -> bool {
    let path = w.parent(name).filter(|p| p.kind() == "dotted_name");
    let statement = path.and_then(|path| w.parent(path));
    statement.is_some_and(|s| s.kind() == "import_from_statement")
}

/// The names that hold the value of `first`, this one at the start, when every use of each only
/// refuses the value and there is one that does. No, and the question bounded, when a work bound is
/// hit.
fn follow<'t>(
    w: &mut Walk<'_, 't>,
    first: Holder<'t>,
    exits: &[String],
) -> Option<Vec<Holder<'t>>> {
    let mut holders = vec![first];
    let mut next = 0;
    let mut refused = false;
    while let Some(holder) = holders.get(next).cloned() {
        next += 1;
        let mut is_used = false;
        for used in uses_of(w, &holder)? {
            if used.node.id() == holder.name.id() {
                continue;
            }
            is_used = true;
            match use_of(w, used.node, holder.held, exits)? {
                Use::Refused => refused = true,
                Use::Kept(kept) if holders.iter().any(|h| h.name.id() == kept.name.id()) => {}
                Use::Kept(kept) if holders.len() <= MAX_COLLECTIONS => holders.push(kept),
                Use::Kept(_) => {
                    w.hit_bound();
                    return None;
                }
                Use::Nothing => {}
                Use::Other => return None,
            }
        }
        // Nothing here says what a collection without a use is for.
        if !is_used {
            return None;
        }
    }
    refused.then_some(holders)
}

/// Where the name occurs: the whole module for one of its own, and what the loop's function holds
/// for the variable of a loop.
fn uses_of<'t>(w: &mut Walk<'_, 't>, holder: &Holder<'t>) -> Option<Vec<Occurrence<'t>>> {
    match &holder.within {
        Some(range) => occurrences_within(w, holder.name, range.clone()),
        None => {
            let key = w.src().get(holder.name.byte_range())?;
            occurrences_of(w, key, MAX_USES)
        }
    }
}

/// The name that a statement of the module binds to `value`.
fn bound_in_module<'t>(w: &Walk<'_, 't>, value: Node<'t>) -> Option<Node<'t>> {
    let assignment = w.parent(value).filter(|p| p.kind() == "assignment")?;
    let right = assignment.child_by_field_name("right")?;
    let statement = w.parent(assignment)?;
    let is_of_module = statement.kind() == "expression_statement"
        && w.parent(statement).is_some_and(|m| m.kind() == "module");
    assignment
        .child_by_field_name("left")
        .filter(|left| right.id() == value.id() && is_of_module && left.kind() == "identifier")
}

/// What happens to the constant, or to a collection that holds it, at `node`. None when a work
/// bound is hit.
fn use_of<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    mut held: Holding,
    exits: &[String],
) -> Option<Use<'t>> {
    let mut cur = node;
    for _ in 0..MAX_CLIMB {
        if !w.spend(1) {
            return None;
        }
        let Some(parent) = w.parent(cur) else {
            return Some(Use::Other);
        };
        let is = |field: &str| {
            let child = parent.child_by_field_name(field);
            child.is_some_and(|child| child.id() == cur.id())
        };
        match (parent.kind(), held) {
            ("parenthesized_expression", _) => {}
            ("set" | "tuple" | "list", Holding::Alone | Holding::Among) => {
                if held == Holding::Alone
                    && let Some((looped, variable)) = loop_over_rows(w, cur, parent)
                {
                    return Some(Use::Kept(loop_variable(w, looped, variable)?));
                }
                held = Holding::Among;
            }
            ("list_splat", Holding::Among) | ("dictionary", Holding::Among | Holding::UnderKey) => {
            }
            ("pair", Holding::Alone) if is("key") => held = Holding::Among,
            ("pair", Holding::Alone) => held = Holding::UnderKey,
            ("binary_operator", Holding::Among | Holding::UnderKey)
                if joins_collections(parent) => {}
            ("argument_list", Holding::Among) => {}
            ("call", Holding::Among) if makes_collection(w, parent) => {}
            // `SEEN_ON["the poster"]`, and what the methods of a dictionary give.
            ("subscript", Holding::UnderKey) if is("value") => held = Holding::Alone,
            ("attribute", Holding::UnderKey) if is("object") => {
                let call = w.parent(parent).filter(|call| {
                    let function = call.child_by_field_name("function");
                    call.kind() == "call" && function.is_some_and(|f| f.id() == parent.id())
                });
                let method = name_of(parent, w.src(), w.lang()).unwrap_or_default();
                match (call, method.as_str()) {
                    (Some(call), "values") => {
                        held = Holding::Among;
                        cur = call;
                        continue;
                    }
                    (Some(call), "get") => {
                        held = Holding::Alone;
                        cur = call;
                        continue;
                    }
                    (Some(call), "items") => return loop_over_items(w, call),
                    _ => return Some(Use::Other),
                }
            }
            ("for_statement" | "for_in_clause", Holding::Among | Holding::UnderKey)
                if is("right") =>
            {
                if held == Holding::UnderKey {
                    return Some(Use::Nothing);
                }
                let variable = parent.child_by_field_name("left");
                let variable = variable.filter(|v| v.kind() == "identifier");
                return Some(match variable {
                    Some(variable) => Use::Kept(loop_variable(w, parent, variable)?),
                    None => Use::Other,
                });
            }
            ("assignment", Holding::Among | Holding::UnderKey) => {
                return Some(match bound_in_module(w, cur) {
                    Some(name) => Use::Kept(Holder {
                        name,
                        held,
                        within: None,
                    }),
                    None => Use::Other,
                });
            }
            ("comparison_operator", _) => {
                let Some((equal, other)) = equality(parent, cur, held) else {
                    let asks_for_key = held == Holding::UnderKey && asks_membership(parent, cur);
                    return Some(if asks_for_key {
                        Use::Nothing
                    } else {
                        Use::Other
                    });
                };
                if !is_given(w, other, &mut Vec::new(), 0)? {
                    return Some(Use::Other);
                }
                return decision(w, parent, other, equal, exits);
            }
            _ => return Some(Use::Other),
        }
        cur = parent;
    }
    w.hit_bound();
    None
}

/// The variable that a loop gives the constant, and where it can be read: in the function around
/// a `for` statement, and in a comprehension. None when a work bound is hit.
fn loop_variable<'t>(
    w: &mut Walk<'_, 't>,
    looped: Node<'t>,
    variable: Node<'t>,
) -> Option<Holder<'t>> {
    let around = match looped.kind() {
        "for_in_clause" => w.parent(looped),
        _ => function_around(w, looped)?,
    };
    Some(Holder {
        name: variable,
        held: Holding::Alone,
        within: around.map(|a| a.byte_range()),
    })
}

/// The loop over rows that are written down, one of which holds the constant (`for printed, typed
/// in [(SAMPLE_PASSWORD, door), ...]`), and the variable that gets it.
fn loop_over_rows<'t>(
    w: &Walk<'_, 't>,
    constant: Node<'t>,
    row: Node<'t>,
) -> Option<(Node<'t>, Node<'t>)> {
    let table = w
        .parent(row)
        .filter(|t| matches!(t.kind(), "tuple" | "list" | "set"))?;
    let looped = w.parent(table).filter(|p| {
        let right = p.child_by_field_name("right");
        matches!(p.kind(), "for_statement" | "for_in_clause")
            && right.is_some_and(|r| r.id() == table.id())
    })?;
    let names = named_children(looped.child_by_field_name("left")?);
    let parts = named_children(row);
    let place = parts.iter().position(|part| part.id() == constant.id())?;
    let variable = names.get(place).filter(|_| names.len() == parts.len())?;
    (variable.kind() == "identifier").then_some((looped, *variable))
}

/// `for paper, printed in SEEN_ON.items()`: the second name holds the constant.
fn loop_over_items<'t>(w: &mut Walk<'_, 't>, call: Node<'t>) -> Option<Use<'t>> {
    let looped = w.parent(call).filter(|p| {
        let right = p.child_by_field_name("right");
        matches!(p.kind(), "for_statement" | "for_in_clause")
            && right.is_some_and(|r| r.id() == call.id())
    });
    let names = looped
        .and_then(|looped| looped.child_by_field_name("left"))
        .map(named_children)
        .unwrap_or_default();
    match (looped, names.as_slice()) {
        (Some(looped), [_, value]) if value.kind() == "identifier" => {
            Some(Use::Kept(loop_variable(w, looped, *value)?))
        }
        _ => Some(Use::Other),
    }
}

/// Is `side` the dictionary in `paper in SEEN_ON`?
fn asks_membership(comparison: Node<'_>, side: Node<'_>) -> bool {
    let mut cursor = comparison.walk();
    let mut operators = comparison.children_by_field_name("operators", &mut cursor);
    comparison.named_child_count() == 2
        && operators.all(|o| matches!(o.kind(), "in" | "not in"))
        && comparison
            .named_child(1)
            .is_some_and(|right| right.id() == side.id())
}

fn makes_collection(w: &Walk<'_, '_>, call: Node<'_>) -> bool {
    call.child_by_field_name("function").is_some_and(|f| {
        matches!(
            text(f, w.src()).as_ref(),
            "frozenset" | "set" | "tuple" | "list"
        )
    })
}

/// `REFUSED | {EARLIER_PASSWORD}` and `[A] + [B]`. With `%` the collection goes into a text.
fn joins_collections(operator: Node<'_>) -> bool {
    operator
        .child_by_field_name("operator")
        .is_some_and(|o| matches!(o.kind(), "|" | "+"))
}

/// The other side, and whether the comparison holds when that is the value (`true`) or when it is
/// not. None for a comparison that asks something else.
fn equality<'t>(comparison: Node<'t>, side: Node<'t>, held: Holding) -> Option<(bool, Node<'t>)> {
    if comparison.named_child_count() != 2 {
        return None;
    }
    let mut cursor = comparison.walk();
    let operators: Vec<&str> = comparison
        .children_by_field_name("operators", &mut cursor)
        .map(|o| o.kind())
        .collect();
    let sides = named_children(comparison);
    let [left, right] = sides.as_slice() else {
        return None;
    };
    let is_left = left.id() == side.id();
    let other = if is_left { *right } else { *left };
    let equal = match (operators.as_slice(), held) {
        (["=="], Holding::Alone) => Some(true),
        (["!="], Holding::Alone) => Some(false),
        // The value among those that were given, and one that was given among the refused ones.
        (["in"], Holding::Alone) if is_left => Some(true),
        (["not in"], Holding::Alone) if is_left => Some(false),
        (["in"], Holding::Among) if !is_left => Some(true),
        (["not in"], Holding::Among) if !is_left => Some(false),
        _ => None,
    }?;
    Some((equal, other))
}

/// Can `node` be a value that the program was given: a parameter, a member or an entry of one,
/// what a call makes of it, a setting that is read, or a name that holds nothing but such values? A
/// text is none, nor is a constant of another module. `names` are those followed on the way. None
/// when a work bound is hit.
fn is_given<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    names: &mut Vec<&'t [u8]>,
    depth: usize,
) -> Option<bool> {
    let node = unwrap_expr(node);
    if !w.spend(1) {
        return None;
    }
    if depth > MAX_DEPTH {
        w.hit_bound();
        return None;
    }
    let parts = match node.kind() {
        "identifier" => return holds_given(w, node, names, depth),
        "call" if makes_collection(w, node) => node.child_by_field_name("arguments")?,
        "call" | "attribute" | "subscript" => return is_read(w, node, names, depth),
        "list" | "tuple" | "set" | "list_splat" | "boolean_operator" | "dictionary" => node,
        _ => return Some(false),
    };
    any_given(w, parts, names, depth)
}

/// Is one of the parts of `node` a value that the program was given? See [`is_given`].
fn any_given<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    names: &mut Vec<&'t [u8]>,
    depth: usize,
) -> Option<bool> {
    if !w.spend(node.named_child_count()) {
        return None;
    }
    for part in named_children(node) {
        let part = match part.kind() {
            "keyword_argument" | "pair" => part.child_by_field_name("value").unwrap_or(part),
            _ => part,
        };
        if is_given(w, part, names, depth + 1)? {
            return Some(true);
        }
    }
    Some(false)
}

/// Does `node`, a member, an entry or a call, read a value that the program was given? What it
/// begins with decides (`form` in `form.get("password").strip()`), or an argument on the way. A
/// function, and what another module holds, count when a name on the way says that it reads the
/// settings or what somebody sent; a function that is asked for nothing counts as well.
fn is_read<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    names: &mut Vec<&'t [u8]>,
    depth: usize,
) -> Option<bool> {
    let (src, lang) = (w.src(), w.lang());
    let mut first = node;
    let mut words = Vec::new();
    let mut calls = Vec::new();
    let mut is_called = false;
    for _ in 0..=MAX_CLIMB {
        if !w.spend(1) {
            return None;
        }
        let field = match first.kind() {
            "attribute" => "object",
            "subscript" => "value",
            "call" => "function",
            _ => break,
        };
        is_called = first.kind() == "call";
        if is_called {
            calls.push(first.child_by_field_name("arguments")?);
        } else {
            words.extend(name_of(first, src, lang));
        }
        first = unwrap_expr(first.child_by_field_name(field)?);
    }
    if first.kind() == "identifier" {
        let sites = bindings_of(w, first)?.sites;
        let is_elsewhere =
            is_called || sites.iter().all(|site| matches!(site.bound, Bound::Import));
        if is_elsewhere {
            words.extend(name_of(first, src, lang));
            let says = |r: &Regex| words.iter().any(|word| r.is_match(&normalize_name(word)));
            if says(&IS_FILLER) {
                return Some(false);
            }
            let asks_nothing =
                is_called && calls.last().is_some_and(|a| a.named_child_count() == 0);
            if asks_nothing || says(&READS) {
                return Some(true);
            }
        } else if holds_given(w, first, names, depth + 1)? {
            return Some(true);
        }
    } else if matches!(first.kind(), "attribute" | "subscript" | "call") {
        w.hit_bound();
        return None;
    } else {
        // A text has no other parts than itself, whatever is done with it.
        return is_given(w, first, names, depth + 1);
    }
    for arguments in calls {
        if any_given(w, arguments, names, depth)? {
            return Some(true);
        }
    }
    Some(false)
}

/// Is every value of the name `ident` one that the program was given? See [`is_given`].
fn holds_given<'t>(
    w: &mut Walk<'_, 't>,
    ident: Node<'t>,
    names: &mut Vec<&'t [u8]>,
    depth: usize,
) -> Option<bool> {
    let name = w.src().get(ident.byte_range())?;
    // `passwords = [*passwords, other]` says nothing about where the first ones come from.
    if names.contains(&name) {
        return Some(false);
    }
    names.push(name);
    let mut given = false;
    for site in bindings_of(w, ident)?.sites {
        let value = match site.bound {
            Bound::Parameter(_) => {
                given = true;
                continue;
            }
            Bound::Value(value) => value,
            Bound::Opaque => {
                let positions = binding_positions(w, ident, MAX_BINDING_POSITIONS)?;
                let target = positions.iter().find(|p| p.start_byte() == site.at);
                let Some(statement) = target.and_then(|t| w.parent(*t)) else {
                    return Some(false);
                };
                match statement.kind() {
                    // What is added does not take the first value away.
                    "augmented_assignment" => continue,
                    "for_statement" | "for_in_clause" => statement.child_by_field_name("right")?,
                    "pattern_list" | "tuple_pattern" => {
                        let values = target.and_then(|t| looped_values(w, *t, statement));
                        let mut some = false;
                        for value in values.unwrap_or_default() {
                            some |= is_given(w, value, names, depth + 1)?;
                        }
                        if !some {
                            return Some(false);
                        }
                        given = true;
                        continue;
                    }
                    _ => return Some(false),
                }
            }
            _ => return Some(false),
        };
        if !is_given(w, value, names, depth + 1)? {
            return Some(false);
        }
        given = true;
    }
    names.pop();
    Some(given)
}

/// What a loop over several names gives the one at `target`, which stands in `pattern`: the values
/// at its place where the loop goes over pairs that are written down (`for word, typed in [("a",
/// x), ("b", y)]`), and else everything that the loop goes over.
fn looped_values<'t>(
    w: &Walk<'_, 't>,
    target: Node<'t>,
    pattern: Node<'t>,
) -> Option<Vec<Node<'t>>> {
    let looped = w
        .parent(pattern)
        .filter(|p| matches!(p.kind(), "for_statement" | "for_in_clause"))?;
    let names = named_children(pattern);
    let place = names.iter().position(|name| name.id() == target.id())?;
    let right = unwrap_expr(looped.child_by_field_name("right")?);
    let is_written = |kind: &str| matches!(kind, "tuple" | "list" | "set");
    if !is_written(right.kind()) {
        return Some(vec![right]);
    }
    let values = named_children(right).into_iter().map(|row| {
        let parts = named_children(row);
        let is_row = is_written(row.kind()) && parts.len() == names.len();
        parts.get(place).copied().filter(|_| is_row).unwrap_or(row)
    });
    Some(values.collect())
}

/// What the code does when the value was given, by the statement that the comparison decides.
/// `equal`: the comparison holds then. `given` is its other side.
fn decision<'t>(
    w: &mut Walk<'_, 't>,
    comparison: Node<'t>,
    given: Node<'t>,
    mut equal: bool,
    exits: &[String],
) -> Option<Use<'t>> {
    let given = written_as(w, given)?;
    let mut cur = comparison;
    for _ in 0..MAX_CLIMB {
        if !w.spend(1) {
            return None;
        }
        let Some(parent) = w.parent(cur) else {
            return Some(Use::Other);
        };
        match parent.kind() {
            "parenthesized_expression" => {}
            "boolean_operator" => {
                // `strict and given == VALUE` asks for more than the value, `short or ...` does not.
                let operator = parent.child_by_field_name("operator");
                let asks_more = operator.is_some_and(|o| (o.kind() == "and") == equal);
                if asks_more {
                    for part in named_children(parent) {
                        if part.id() != cur.id() && !lets_nobody_in(w, part, equal, &given)? {
                            return Some(Use::Other);
                        }
                    }
                }
            }
            "not_operator" => equal = !equal,
            "if_statement" | "elif_clause" => {
                let is_test = parent
                    .child_by_field_name("condition")
                    .is_some_and(|c| c.id() == cur.id());
                let refusal = match is_test {
                    true if equal => refusal_in_branch(w, parent, exits),
                    true => refusal_afterwards(w, parent, exits),
                    false => None,
                };
                // After a warning the program goes on with the value.
                let refused = refusal == Some(Refusal::Ends) && is_always_asked(w, parent, &given)?;
                return Some(if refused { Use::Refused } else { Use::Other });
            }
            _ => return Some(Use::Other),
        }
        cur = parent;
    }
    w.hit_bound();
    None
}

/// How the code writes the value that was `given`: as it stands there, and as the member it was taken
/// from (`given = form.password.get_secret_value()`). None when a work bound is hit.
fn written_as<'t>(w: &mut Walk<'_, 't>, given: Node<'t>) -> Option<Vec<&'t [u8]>> {
    let mut out = Vec::new();
    let mut cur = unwrap_expr(given);
    for _ in 0..MAX_DEPTH {
        if !w.spend(1) {
            return None;
        }
        out.extend(w.src().get(cur.byte_range()));
        let from = match cur.kind() {
            "identifier" => match bindings_of(w, cur)?.sites.as_slice() {
                [only] => match only.bound {
                    Bound::Value(value) => Some(value),
                    _ => None,
                },
                _ => None,
            },
            "call" => {
                let asks_nothing = cur
                    .child_by_field_name("arguments")
                    .is_some_and(|a| a.named_child_count() == 0);
                cur.child_by_field_name("function")
                    .and_then(|f| f.child_by_field_name("object"))
                    .filter(|o| asks_nothing && matches!(o.kind(), "attribute" | "subscript"))
            }
            _ => None,
        };
        let Some(from) = from else {
            break;
        };
        cur = unwrap_expr(from);
    }
    Some(out)
}

/// Does the code come to `statement` whatever is set, going by the conditions in its function that
/// lead there or away from it? None when a work bound is hit.
fn is_always_asked<'t>(w: &mut Walk<'_, 't>, statement: Node<'t>, given: &[&[u8]]) -> Option<bool> {
    let function = function_around(w, statement)?;
    for condition in conditions_around(w, statement, function)? {
        if !ends_otherwise(&condition)
            && !lets_nobody_in(w, condition.test, condition.wanted, given)?
        {
            return Some(false);
        }
    }
    let mut cur = statement;
    for _ in 0..MAX_CLIMB {
        if !w.spend(1) {
            return None;
        }
        let Some(parent) = w.parent(cur).filter(|p| function != Some(*p)) else {
            return Some(true);
        };
        let is_passed_by = match parent.kind() {
            // One case of several, what follows an error, and a loop that need not begin.
            "case_clause" | "except_clause" | "except_group_clause" | "while_statement" => true,
            "block" => may_leave_before(w, parent, cur)?,
            _ => false,
        };
        if is_passed_by {
            return Some(false);
        }
        cur = parent;
    }
    w.hit_bound();
    None
}

/// Does the program end when the condition comes out the other way, as it does for the value?
fn ends_otherwise(condition: &Condition<'_>) -> bool {
    let ends = |other: &Node<'_>| {
        let body = match other.kind() {
            "else_clause" => else_body(*other),
            _ => Some(*other),
        };
        let last = body.and_then(last_statement);
        last.is_some_and(|s| s.kind() == "raise_statement")
    };
    !condition.others.is_empty() && condition.others.iter().all(ends)
}

/// Is a further condition, which has to come to `wanted`, no way in for the value? One that says
/// where the code runs (`not settings.debug`) is none when it holds in production, nor is a question
/// about what was `given` (`given and given == VALUE`). Any other one is a switch that somebody has
/// to know, and one such part is enough. None when a work bound is hit.
fn lets_nobody_in<'t>(
    w: &mut Walk<'_, 't>,
    condition: Node<'t>,
    wanted: bool,
    given: &[&[u8]],
) -> Option<bool> {
    let Some(c) = catalog().configuration.as_ref() else {
        return Some(false);
    };
    let mut left = vec![(condition, wanted)];
    while let Some((node, wanted)) = left.pop() {
        if !w.spend(1) {
            return None;
        }
        let holds_there = says_where(w, c, node)?
            && (holds_in_production(w, c, node, wanted)
                || names_production(w, c, node) == Some(wanted));
        if holds_there {
            continue;
        }
        let parts = |wanted: bool| named_children(node).into_iter().map(move |n| (n, wanted));
        match node.kind() {
            "parenthesized_expression" | "boolean_operator" => left.extend(parts(wanted)),
            "not_operator" => left.extend(parts(!wanted)),
            _ if asks_about(w, node, given)? => {}
            _ => return Some(false),
        }
    }
    Some(true)
}

/// Does something in the condition say where the code runs, by its name or as a word for
/// production? None when a work bound is hit.
fn says_where<'t>(w: &mut Walk<'_, 't>, c: &Configuration, condition: Node<'t>) -> Option<bool> {
    let mut left = vec![condition];
    while let Some(node) = left.pop() {
        if !w.spend(1) {
            return None;
        }
        if matches!(node.kind(), "identifier" | "string_content") {
            let word = text(node, w.src());
            let name = normalize_name(&word);
            if c.names_the_run(&name)
                || c.development_flags.is_match(&name)
                || c.production_flags.is_match(&name)
                || c.production_values.is_match(&word)
            {
                return Some(true);
            }
        }
        left.extend(named_children(node));
    }
    Some(false)
}

/// Does the condition come to `wanted` in production when nobody sets anything else?
fn holds_in_production<'t>(
    w: &mut Walk<'_, 't>,
    c: &Configuration,
    test: Node<'t>,
    wanted: bool,
) -> bool {
    let condition = Condition {
        test: unwrap_expr(test),
        wanted,
        others: Vec::new(),
        holder: test,
        branch: 0..0,
    };
    Eval::new(w, None, c, Counting::Any, 0..0).leads_by_default(&condition, World::Production)
}

/// What a comparison with a member that is named for an environment comes to in production
/// (`settings.environment == Environment.PRODUCTION`); another module says what the member holds.
fn names_production(w: &Walk<'_, '_>, c: &Configuration, test: Node<'_>) -> Option<bool> {
    let test = Some(unwrap_expr(test)).filter(|t| t.kind() == "comparison_operator")?;
    let mut cursor = test.walk();
    let operators: Vec<&str> = test
        .children_by_field_name("operators", &mut cursor)
        .map(|o| o.kind())
        .collect();
    let equal = match operators.as_slice() {
        ["==" | "is"] => true,
        ["!=" | "is not"] => false,
        _ => return None,
    };
    let sides = named_children(test);
    let [left, right] = sides.as_slice() else {
        return None;
    };
    let name = |n: &Node<'_>| name_of(*n, w.src(), w.lang()).map(|n| normalize_name(&n));
    let word = [(left, right), (right, left)]
        .into_iter()
        .filter(|(run, word)| {
            word.kind() == "attribute" && name(run).is_some_and(|n| c.names_the_run(&n))
        })
        .find_map(|(_, word)| name(word))?;
    if c.production_values.is_match(&word) {
        return Some(equal);
    }
    c.development_values.is_match(&word).then_some(!equal)
}

/// Does the expression ask about what was `given` and about nothing else (`given is None`,
/// `len(given) < 8`)? A name that nothing in the module binds is one of the language. None when a
/// work bound is hit.
fn asks_about<'t>(w: &mut Walk<'_, 't>, node: Node<'t>, given: &[&[u8]]) -> Option<bool> {
    let mut is_about = false;
    let mut left = vec![node];
    while let Some(node) = left.pop() {
        if !w.spend(1) {
            return None;
        }
        if w.src()
            .get(node.byte_range())
            .is_some_and(|text| given.contains(&text))
        {
            is_about = true;
            continue;
        }
        match node.kind() {
            "string_start" | "string_content" | "string_end" | "integer" | "float" | "true"
            | "false" | "none" => {}
            "identifier" if bindings_of(w, node)?.sites.is_empty() => {}
            "comparison_operator" | "argument_list" | "string" | "tuple" | "list" | "set" => {
                left.extend(named_children(node));
            }
            "call" => {
                left.extend(node.child_by_field_name("arguments"));
                left.extend(node.child_by_field_name("function").map(|f| {
                    let object = f.child_by_field_name("object");
                    object.unwrap_or(f)
                }));
            }
            _ => return Some(false),
        }
    }
    Some(is_about)
}

/// The statements of a block, comments left out. None when there are more than the question may
/// read.
fn statements_of<'t>(w: &mut Walk<'_, 't>, block: Node<'t>) -> Option<Vec<Node<'t>>> {
    if !w.spend(block.named_child_count()) {
        return None;
    }
    let mut statements = named_children(block);
    statements.retain(|s| s.kind() != "comment");
    Some(statements)
}

/// The code comes to the branch of `arm` with the value: how it refuses it there. A warning alone
/// is a refusal only when nothing else happens to other values: `else: raise` makes the branch the
/// way in.
fn refusal_in_branch<'t>(w: &mut Walk<'_, 't>, arm: Node<'t>, exits: &[String]) -> Option<Refusal> {
    let body = arm.child_by_field_name("consequence")?;
    let statements = statements_of(w, body)?;
    refusal(w, &statements, exits, 0).filter(|refusal| match refusal {
        Refusal::Ends => true,
        Refusal::Warns => {
            arm.kind() == "if_statement" && arm.child_by_field_name("alternative").is_none()
        }
    })
}

/// The code leaves the function without a result for every other value (`if VALUE not in given:
/// return`), or goes on to the next one: how it refuses this one in the rest of the block. A
/// warning alone is a refusal only when nothing but this value comes after it: the block is the
/// whole body of the function, or of the loop.
fn refusal_afterwards<'t>(
    w: &mut Walk<'_, 't>,
    statement: Node<'t>,
    exits: &[String],
) -> Option<Refusal> {
    if statement.kind() != "if_statement" || statement.child_by_field_name("alternative").is_some()
    {
        return None;
    }
    let body = statement.child_by_field_name("consequence")?;
    let inside = statements_of(w, body)?;
    let [only] = inside.as_slice() else {
        return None;
    };
    let body_of: &[&str] = match only.kind() {
        "continue_statement" => &["for_statement", "while_statement"],
        "return_statement" if named_children(*only).iter().all(|v| v.kind() == "none") => {
            &["function_definition"]
        }
        _ => return None,
    };
    let block = w.parent(statement)?;
    let mut rest = statements_of(w, block)?;
    rest.retain(|s| s.start_byte() >= statement.end_byte());
    refusal(w, &rest, exits, 0).filter(|refusal| match refusal {
        Refusal::Ends => true,
        Refusal::Warns => w
            .parent(block)
            .is_some_and(|around| body_of.contains(&around.kind())),
    })
}

/// How a block turns a value away.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// It raises an error or ends the program.
    Ends,
    /// It writes a warning.
    Warns,
}

/// How the statements refuse a value, when they do nothing else: before that they may only write
/// or give a name a text that nothing else reads. An error is named by its class, because a name in
/// small letters can hold any answer. `depth` counts the functions that were called on the way.
fn refusal<'t>(
    w: &mut Walk<'_, 't>,
    statements: &[Node<'t>],
    exits: &[String],
    depth: usize,
) -> Option<Refusal> {
    let mut warns = false;
    let mut texts = Vec::new();
    for statement in statements {
        match statement.kind() {
            "raise_statement" => {
                // The error, and after `from` the one it comes from.
                let parts = named_children(*statement);
                let shown = |(at, part): (usize, &Node<'t>)| only_shows(w, *part, at == 0, 0);
                let refuses = parts.iter().enumerate().all(shown)
                    && raises_refusal(w, *statement, unwrap_expr(*parts.first()?), exits)
                    && are_locals(w, &texts)?;
                return refuses.then_some(Refusal::Ends);
            }
            "expression_statement" => {
                let inner = statement.named_child(0)?;
                match inner.kind() {
                    "call" => {
                        let function = inner.child_by_field_name("function")?;
                        let arguments = inner.child_by_field_name("arguments")?;
                        if !only_shows(w, arguments, false, 0) {
                            return None;
                        }
                        let written = text(function, w.src());
                        if exits.iter().any(|exit| *exit == written) {
                            let refuses = reports_failure(inner, w.src())
                                && !is_caught(w, *statement, "SystemExit", exits)
                                && are_locals(w, &texts)?;
                            return refuses.then_some(Refusal::Ends);
                        }
                        if helper_refuses(w, function, exits, depth)? {
                            return are_locals(w, &texts)?.then_some(Refusal::Ends);
                        }
                        if writes_warning(w, function) {
                            warns = true;
                        } else if written != "print" {
                            return None;
                        }
                    }
                    "assignment" => {
                        let target = inner.child_by_field_name("left")?;
                        let given = inner.child_by_field_name("right").map(unwrap_expr)?;
                        let is_text = matches!(given.kind(), "string" | "concatenated_string");
                        if target.kind() != "identifier"
                            || !is_text
                            || !only_shows(w, given, false, 0)
                        {
                            return None;
                        }
                        texts.push(target);
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
    }
    let (first, last) = (statements.first()?, statements.last()?);
    let branch = first.start_byte()..last.end_byte();
    (warns && are_read_only_in(w, &texts, &branch)?).then_some(Refusal::Warns)
}

/// Does the function that is called refuse whatever it is given (`fail("...")`,
/// `self.fail("...")`)? It has to be one of the module, or a method of the same class, and every
/// one with its name has to do nothing else. None when a work bound is hit.
fn helper_refuses<'t>(
    w: &mut Walk<'_, 't>,
    function: Node<'t>,
    exits: &[String],
    depth: usize,
) -> Option<bool> {
    let helpers = match function.kind() {
        "identifier" => functions_bound_to(w, function)?,
        "attribute" => methods_called(w, function)?,
        _ => Vec::new(),
    };
    if helpers.is_empty() {
        return Some(false);
    }
    if depth >= MAX_HELPERS || helpers.len() > MAX_USES {
        w.hit_bound();
        return None;
    }
    for helper in helpers {
        let runs = is_plain_function(w, helper);
        let Some(body) = helper.child_by_field_name("body").filter(|_| runs) else {
            return Some(false);
        };
        // A call of a generator only makes one, wherever its `yield` stands.
        if returns_of(w, body).is_none() {
            return Some(false);
        }
        let statements = statements_of(w, body)?;
        let refuses = refusal(w, without_docstring(&statements), exits, depth + 1);
        if refuses != Some(Refusal::Ends) {
            return Some(false);
        }
    }
    Some(true)
}

/// The functions of the module with the name `ident`. None of them when something else has that
/// name as well, a parameter or a variable.
fn functions_bound_to<'t>(w: &mut Walk<'_, 't>, ident: Node<'t>) -> Option<Vec<Node<'t>>> {
    let positions = binding_positions(w, ident, MAX_BINDING_POSITIONS)?;
    let named = |name: Node<'t>| {
        let function = w.parent(name)?;
        let is_its_name = function.child_by_field_name("name")?.id() == name.id();
        (function.kind() == "function_definition" && is_its_name).then_some(function)
    };
    let functions: Option<Vec<Node<'t>>> = positions.into_iter().map(named).collect();
    Some(functions.unwrap_or_default())
}

/// The methods that `self.fail` can mean, when the class around it has one: all of the module with
/// that name, because another class can be made of this one.
fn methods_called<'t>(w: &mut Walk<'_, 't>, member: Node<'t>) -> Option<Vec<Node<'t>>> {
    let object = member.child_by_field_name("object")?;
    let name = text(member.child_by_field_name("attribute")?, w.src());
    let class = class_around(w, member).filter(|_| {
        let object = text(object, w.src());
        object == "self" || object == "cls"
    });
    let Some(class) = class else {
        return Some(Vec::new());
    };
    let unit = w.unit();
    let named = unit.functions_named(&normalize_name(&name)).iter();
    let methods: Vec<Node<'t>> = named
        .filter(|(written, _)| *written == name)
        .map(|(_, method)| *method)
        .collect();
    for method in &methods {
        let is_nested = function_around(w, *method)?.is_some();
        if !is_nested && class_around(w, *method).is_some_and(|c| c.id() == class.id()) {
            return Some(methods);
        }
    }
    Some(Vec::new())
}

/// Does a call of the function run its body, and nothing around it? One of an `async` function
/// only makes a coroutine, and a decorator can do anything.
fn is_plain_function<'t>(w: &Walk<'_, 't>, function: Node<'t>) -> bool {
    let is_async = function.child(0).is_some_and(|c| c.kind() == "async");
    let decorators = w
        .parent(function)
        .filter(|holder| holder.kind() == "decorated_definition")
        .map(named_children)
        .unwrap_or_default();
    let is_known = |d: &Node<'_>| {
        d.kind() != "decorator"
            || matches!(text(*d, w.src()).as_ref(), "@staticmethod" | "@classmethod")
    };
    function.kind() == "function_definition" && !is_async && decorators.iter().all(is_known)
}

/// The statements of a function without the text that describes it.
fn without_docstring<'s, 't>(statements: &'s [Node<'t>]) -> &'s [Node<'t>] {
    let describes = |statement: &Node<'_>| {
        statement.kind() == "expression_statement"
            && statement
                .named_child(0)
                .is_some_and(|text| text.kind() == "string")
    };
    match statements {
        [first, rest @ ..] if describes(first) => rest,
        _ => statements,
    }
}

/// Are the names variables of the function around them, which ends with it? In the module itself
/// they end with the program.
fn are_locals<'t>(w: &mut Walk<'_, 't>, names: &[Node<'t>]) -> Option<bool> {
    for name in names {
        if function_around(w, *name)?.is_some() && bindings_of(w, *name)?.home.is_none() {
            return Some(false);
        }
    }
    Some(true)
}

/// Are the names variables of a function that nothing outside `branch` reads or sets?
fn are_read_only_in<'t>(
    w: &mut Walk<'_, 't>,
    names: &[Node<'t>],
    branch: &Range<usize>,
) -> Option<bool> {
    for name in names {
        // Another file can read a name of the module.
        if function_around(w, *name)?.is_none() {
            return Some(false);
        }
        let key = w.src().get(name.byte_range())?;
        let mut places = occurrences_of(w, key, MAX_USES)?.into_iter();
        if !places.all(|place| branch.contains(&place.node.start_byte())) {
            return Some(false);
        }
    }
    Some(true)
}

/// Does `node` only show something: texts, numbers, names and members, alone or in a text or a
/// collection? A call can do anything, apart from one that translates a text or fills one in, and
/// from making the error itself (`makes_error`).
fn only_shows<'t>(w: &mut Walk<'_, 't>, node: Node<'t>, makes_error: bool, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return w.hit_bound();
    }
    if !w.spend(1 + node.named_child_count()) {
        return false;
    }
    let mut parts = named_children(node);
    match node.kind() {
        "identifier" | "integer" | "float" | "true" | "false" | "none" | "string_start"
        | "string_content" | "string_end" | "type_conversion" => return true,
        "keyword_argument" => parts.retain(|p| Some(*p) == node.child_by_field_name("value")),
        "call" if makes_error || only_fills_in(w, node) => {}
        "attribute"
        | "subscript"
        | "string"
        | "concatenated_string"
        | "interpolation"
        | "format_specifier"
        | "parenthesized_expression"
        | "argument_list"
        | "binary_operator"
        | "unary_operator"
        | "list"
        | "tuple"
        | "set"
        | "dictionary"
        | "pair" => {}
        _ => return false,
    }
    parts
        .into_iter()
        .all(|part| only_shows(w, part, false, depth + 1))
}

/// Does the call translate a text (`_("...")`) or fill one in (`"...".format(name)`)?
fn only_fills_in(w: &Walk<'_, '_>, call: Node<'_>) -> bool {
    let Some(function) = call.child_by_field_name("function") else {
        return false;
    };
    let name = name_of(function, w.src(), w.lang()).unwrap_or_default();
    match function.child_by_field_name("object") {
        Some(object) if object.kind() == "string" => name == "format",
        _ => name == "_" || TRANSLATES.is_match(&normalize_name(&name)),
    }
}

/// Does the function write a warning, by its name, and is it a plain name or a member of one, or
/// of a logger that is asked for there?
fn writes_warning<'t>(w: &mut Walk<'_, 't>, function: Node<'t>) -> bool {
    let (src, lang) = (w.src(), w.lang());
    let named = |node: Node<'_>, r: &Regex| {
        name_of(node, src, lang).is_some_and(|name| r.is_match(&normalize_name(&name)))
    };
    if !named(function, &WARNS) {
        return false;
    }
    let Some(object) = function.child_by_field_name("object") else {
        return function.kind() == "identifier";
    };
    let gives_logger = object.kind() == "call"
        && object
            .child_by_field_name("function")
            .is_some_and(|f| named(f, &GIVES_LOGGER));
    only_shows(w, object, gives_logger, 0)
}

/// Does `raised`, the error of the statement, turn somebody away, and does nothing catch it?
fn raises_refusal<'t>(
    w: &mut Walk<'_, 't>,
    statement: Node<'t>,
    raised: Node<'t>,
    exits: &[String],
) -> bool {
    let class = refusing_class(raised, w.src(), w.lang()).map(|class| text(class, w.src()));
    class.is_some_and(|class| !is_caught(w, statement, &class, exits))
}

/// The name of the class of `raised` when this error turns somebody away: it is called an error,
/// and makes no answer that lets somebody in.
pub(super) fn refusing_class<'t>(raised: Node<'t>, src: &[u8], lang: Lang) -> Option<Node<'t>> {
    let error = match raised.kind() {
        "call" => raised.child_by_field_name("function")?,
        _ => raised,
    };
    let class = name_of(error, src, lang)?;
    let name = normalize_name(&class);
    let is_error = class.starts_with(|c: char| c.is_ascii_uppercase())
        && IS_ERROR.is_match(&name)
        && !LEADS_ON.is_match(&name);
    let is_failure = match name.ends_with("exit") {
        true => reports_failure(raised, src),
        false => !leads_on(&name, raised, src, lang),
    };
    let last = error.child_by_field_name("attribute").unwrap_or(error);
    (is_error && is_failure).then_some(last)
}

/// Can the error `call` makes, of the class `class`, carry an answer that is no refusal? Its status
/// has to be a number from 400 to 599 or a name that says so. Headers can hold the address of
/// another page, and a whole response anything.
fn leads_on(class: &str, call: Node<'_>, src: &[u8], lang: Lang) -> bool {
    let arguments = call
        .child_by_field_name("arguments")
        .filter(|_| call.kind() == "call")
        .map(named_children);
    let is_status = |name: &str| IS_STATUS.is_match(&normalize_name(name));
    arguments
        .unwrap_or_default()
        .into_iter()
        .enumerate()
        .any(|(place, argument)| {
            let (value, asks_status) = match argument.kind() {
                "keyword_argument" => {
                    let name = name_of(argument, src, lang).unwrap_or_default();
                    if matches!(name.as_str(), "headers" | "location" | "response") {
                        return true;
                    }
                    let value = argument.child_by_field_name("value").unwrap_or(argument);
                    (value, is_status(&name))
                }
                // `**answer` can hold anything.
                "dictionary_splat" | "list_splat" => return true,
                _ => (argument, place == 0 && IS_ANSWER.is_match(class)),
            };
            let value = unwrap_expr(value);
            let written = text(value, src);
            match value.kind() {
                "integer" => {
                    let says_no = written.len() == 3 && written.starts_with(['4', '5']);
                    !says_no && (asks_status || written.len() == 3)
                }
                "identifier" | "attribute" => {
                    let name = name_of(value, src, lang).unwrap_or_default();
                    // `HTTPStatus.SEE_OTHER`
                    let of = value.child_by_field_name("object");
                    let of = of.and_then(|o| name_of(o, src, lang)).unwrap_or_default();
                    let says_no = SAYS_NO.is_match(&normalize_name(&name));
                    !says_no && (asks_status || is_status(&name) || is_status(&of))
                }
                // The reason in words, or a code in letters.
                "string" | "concatenated_string" => {
                    asks_status && written.contains(['1', '2', '3'])
                }
                _ => asks_status,
            }
        })
}

/// Does the call end the program with a failure? A message does, and a status other than zero. A
/// script that checks a password answers "right" with the status zero, which is also that of
/// `sys.exit()`.
pub(super) fn reports_failure(call: Node<'_>, src: &[u8]) -> bool {
    let arguments = call
        .child_by_field_name("arguments")
        .filter(|_| call.kind() == "call");
    let status = arguments
        .and_then(|a| a.named_child(0))
        .map(unwrap_expr)
        .map(|s| match s.kind() {
            "unary_operator" => s.child_by_field_name("argument").unwrap_or(s),
            _ => s,
        });
    status.is_some_and(|s| match s.kind() {
        "string" | "concatenated_string" => true,
        "integer" => text(s, src).bytes().any(|b| matches!(b, b'1'..=b'9')),
        _ => false,
    })
}
