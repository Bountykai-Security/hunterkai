//! Errors that Python code raises and catches again.
//!
//! `raise SamplePasswordError` turns a value away only when nobody goes on after it. A function
//! of the same module can call the one that raises in a `try` statement and open the door in the
//! `except` clause. So an error counts as caught when the module names its class where errors are
//! caught, or calls the function that raises it where any error can be, directly or through other
//! functions of the module. Code of other files is not read.
//!
//! Python's own errors tell less: any code raises a `ValueError`, and `except ValueError` behind
//! `int(text)` says nothing about the check of a password. The name of such a class counts only
//! when the module may run the check there without naming it: a decorator or a handler for the
//! whole application takes the error, a `yield` stands in front of the clause, the function that
//! raises is handed on as a value (`checks = [check_password]`) or runs later than it is called
//! (a generator, a coroutine), or a function is asked for by a text (`getattr(self, name)()`).
//!
//! A `try` statement whose clauses only report the error and then end the program or raise again
//! ([`super::reported`]) catches nothing in this sense.

use std::sync::LazyLock;

use rustc_hash::{FxHashMap, FxHashSet};

use hunterkai_parse::Node;

use crate::bindings::{class_around, function_around};
use crate::context::UnitContext;
use crate::lazy_regex::Regex;
use crate::names::normalize_name;
use crate::settings::reported::raised_after_report;
use crate::syntax::{name_of, named_children};
use crate::value_uses::Walk;

/// Most nodes between an error and what can catch it, and functions around it.
const MAX_CLIMB: usize = 64;

/// The last names of errors.
static IS_ERROR: LazyLock<Regex> =
    LazyLock::new(|| Regex::later("(^|_)(error|exception|exit|interrupt|warning)$"));
/// Names of functions and arguments that take what is called for an error
/// (`app.add_exception_handler(...)`).
static HANDLES: LazyLock<Regex> = LazyLock::new(|| Regex::later("(^|_|error)handlers?(_|$)"));
/// The errors that Python itself defines (its documentation, "Built-in Exceptions").
static OF_PYTHON: LazyLock<Regex> = LazyLock::new(|| {
    Regex::later(
        "^(BaseException|BaseExceptionGroup|Exception|ExceptionGroup|GeneratorExit|\
         KeyboardInterrupt|StopIteration|StopAsyncIteration|SystemExit|\
         (Arithmetic|Assertion|Attribute|BlockingIO|BrokenPipe|Buffer|ChildProcess|\
         ConnectionAborted|Connection|ConnectionRefused|ConnectionReset|EOF|Environment|FileExists|\
         FileNotFound|FloatingPoint|IO|Import|Indentation|Index|Interrupted|IsADirectory|Key|\
         Lookup|Memory|ModuleNotFound|Name|NotADirectory|NotImplemented|OS|Overflow|Permission|\
         ProcessLookup|Recursion|Reference|Runtime|Syntax|System|Tab|Timeout|Type|UnboundLocal|\
         Unicode|UnicodeDecode|UnicodeEncode|UnicodeTranslate|Value|ZeroDivision)Error)$",
    )
});
/// The methods that run when a class is called by its name.
const CONSTRUCTORS: &[&str] = &["__init__", "__new__", "__post_init__"];
/// Functions of Python that run, or give, a function that nothing names there: any one by a text,
/// and what the class of an object inherits.
const BY_TEXT: &[&str] = &[
    "eval", "exec", "getattr", "globals", "locals", "super", "vars",
];

type Names<'a> = FxHashSet<&'a [u8]>;

/// The names of a unit that stand where errors are caught.
#[derive(Default)]
pub(crate) struct CaughtErrors<'a> {
    /// Those in the head of an `except` clause, and in `with suppress(...)`.
    errors: Names<'a>,
    /// Those of errors that are caught wherever they come from: in a decorator
    /// (`@app.errorhandler(...)`), among the arguments of what takes a handler, and in the clauses
    /// behind a `yield`, where the code of somebody else runs.
    everywhere: Names<'a>,
    /// Those in the body of a `try` statement or of `with suppress(...)`, and in the functions
    /// and classes that are named there.
    guarded: Names<'a>,
    /// Those that are handed on as values, the functions that run later than they are called, and
    /// those in the functions and classes among them. They may run where nothing here names them.
    handed: Names<'a>,
    /// The functions and classes of the module.
    defined: Names<'a>,
    /// The `try` statements that only report what they catch, by node id.
    reporting: FxHashSet<usize>,
}

/// Where the names of an error stand.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Head {
    /// In front of the code that goes on after it.
    Clause,
    /// In front of code that only reports it.
    Report,
    Everywhere,
}

/// What a name, or a member, is there for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Called,
    Value,
    /// It gives a name to something, or something is taken from it.
    Other,
    /// It is the type of a parameter or a result, which runs nothing.
    Type,
}

/// Where a node stands.
#[derive(Clone, Copy)]
struct Place<'a> {
    /// In a body whose errors are caught, or not raised at all.
    guarded: bool,
    /// The same, and an `except` clause of that `try` statement goes on.
    catching: bool,
    /// In the body of a `try` statement that only reports.
    reported: bool,
    /// In such a statement.
    of_report: bool,
    head: Option<Head>,
    role: Role,
    /// In a type, outside of the calls in it.
    in_type: bool,
    /// In a `lambda`: somebody calls it, and what is named there, somewhere else.
    later: bool,
    /// The function or the class around it, by its name.
    owner: Option<&'a [u8]>,
}

impl<'a> CaughtErrors<'a> {
    /// Read every node of the unit once, and an `except` clause once more. `exits` are the
    /// functions, as written, that end a program.
    pub(crate) fn of(unit: &UnitContext<'a>, exits: &[String]) -> CaughtErrors<'a> {
        let mut out = CaughtErrors::default();
        // The names in each function and class, by its name. A class has those of its bases and
        // of its methods.
        let mut named_in: FxHashMap<&'a [u8], Names<'a>> = FxHashMap::default();
        // What stands in `try` statements that only report, and in the heads of their clauses.
        let (mut in_reports, mut of_reports) = (Names::default(), Names::default());
        // The errors that these raise, each with the function around.
        let mut raised_again: Vec<(&'a [u8], Option<&'a [u8]>)> = Vec::new();
        // Each decorated definition: the names of its decorators, and its own.
        let mut decorated: Vec<(Vec<Node<'a>>, &'a [u8])> = Vec::new();
        // Does a `yield` stand in a body whose errors are caught, and in one of a report?
        let (mut yields, mut yields_in_report) = (false, false);
        let name_at = |node: Node<'a>| unit.src.get(node.byte_range()).unwrap_or_default();
        let mut stack = vec![(
            unit.parsed.root(),
            Place {
                guarded: false,
                catching: false,
                reported: false,
                of_report: false,
                head: None,
                role: Role::Value,
                in_type: false,
                later: false,
                owner: None,
            },
        )];
        while let Some((node, place)) = stack.pop() {
            let kind = node.kind();
            if kind == "identifier" && place.role == Role::Type {
                continue;
            }
            if kind == "identifier" {
                let name = name_at(node);
                if let Some(owner) = place.owner {
                    named_in.entry(owner).or_default().insert(name);
                }
                if place.guarded {
                    out.guarded.insert(name);
                }
                if place.reported {
                    in_reports.insert(name);
                }
                match place.head {
                    Some(Head::Clause) => out.errors.insert(name),
                    Some(Head::Report) => of_reports.insert(name),
                    Some(Head::Everywhere) => out.everywhere.insert(name),
                    None => false,
                };
                if place.later || place.role == Role::Value {
                    out.handed.insert(name);
                }
                continue;
            }
            let id_of = |field: &str| node.child_by_field_name(field).map(|n| n.id());
            let mut around = Place {
                role: match place.in_type {
                    true => place.role,
                    false => Role::Value,
                },
                ..place
            };
            // The children that are no value: what is called, and what only names something.
            let (mut called, mut other) = (None, None);
            match kind {
                "function_definition" | "class_definition" => {
                    if let Some(name) = node.child_by_field_name("name") {
                        let own = name_at(name);
                        out.defined.insert(own);
                        if let Some(owner) = place.owner {
                            named_in.entry(owner).or_default().insert(own);
                        }
                        around.owner = Some(own);
                        let is_async = node.child(0).is_some_and(|c| c.kind() == "async");
                        if is_async {
                            out.handed.insert(own);
                        }
                    }
                    other = id_of("name");
                }
                "decorated_definition" => {
                    let definition = node.child_by_field_name("definition");
                    let name = definition.and_then(|d| d.child_by_field_name("name"));
                    let mut decorators = named_children(node);
                    decorators.retain(|d| d.kind() == "decorator");
                    decorated.extend(name.map(|n| (decorators, name_at(n))));
                }
                "call" => {
                    called = id_of("function");
                    if takes_handler(unit, node, "function") {
                        around.head = Some(Head::Everywhere);
                    }
                }
                "keyword_argument" => {
                    other = id_of("name");
                    if takes_handler(unit, node, "name") {
                        around.head = Some(Head::Everywhere);
                    }
                }
                "attribute" => {
                    around.role = place.role;
                    other = id_of("object");
                }
                "default_parameter" | "typed_default_parameter" => other = id_of("name"),
                "lambda" => around.later = true,
                "yield" => {
                    yields |= place.catching;
                    yields_in_report |= place.reported;
                    out.handed.extend(place.owner);
                }
                "try_statement" => {
                    let raised = raised_after_report(unit, node, exits);
                    around.of_report = raised.is_some();
                    if let Some(raised) = raised {
                        out.reporting.insert(node.id());
                        raised_again.extend(raised.into_iter().map(|class| (class, place.owner)));
                    }
                }
                _ => {}
            }
            let suppresses = kind == "with_statement" && suppresses(unit, node);
            let catches = kind == "try_statement"
                && !around.of_report
                && named_children(node).iter().any(|c| is_clause(c.kind()));
            for child in named_children(node) {
                let mut at = around;
                if Some(child.id()) == called {
                    at.role = Role::Called;
                } else if Some(child.id()) == other {
                    at.role = Role::Other;
                }
                match (kind, child.kind()) {
                    ("try_statement", "block") if around.of_report => at.reported = true,
                    ("try_statement", "block") => {
                        at.guarded = true;
                        at.catching = catches;
                    }
                    (clause, "block") if is_clause(clause) => at.head = None,
                    (clause, _) if is_clause(clause) => {
                        at.head = Some(match place.of_report {
                            true => Head::Report,
                            false => Head::Clause,
                        });
                    }
                    ("with_statement", "block") => {
                        at.guarded |= suppresses;
                        at.catching |= suppresses;
                    }
                    ("with_statement", _) if suppresses => at.head = Some(Head::Clause),
                    ("decorator", _) => {
                        at.head = Some(Head::Everywhere);
                        at.role = Role::Called;
                    }
                    // The bases of a class, the names of parameters and of what is imported.
                    ("class_definition", "argument_list")
                    | ("parameters" | "typed_parameter" | "dotted_name", "identifier") => {
                        at.role = Role::Other;
                    }
                    ("argument_list", _) if place.role == Role::Other => {
                        at.role = Role::Other;
                    }
                    // An object of a class makes those of its fields: `database: Database`.
                    ("assignment", "type") => {
                        at.role = Role::Other;
                        at.in_type = true;
                    }
                    (_, "type") if !place.in_type => {
                        at.role = Role::Type;
                        at.in_type = true;
                    }
                    // `Annotated[str, AfterValidator(check)]`
                    ("call", "argument_list") => {
                        at.role = Role::Value;
                        at.in_type = false;
                    }
                    _ => {}
                }
                stack.push((child, at));
            }
        }
        // A decorator of the module wraps the function in code of its own.
        for (decorators, name) in decorated {
            if decorators
                .iter()
                .any(|d| names_one_of(*d, &out.defined, unit))
            {
                out.handed.insert(name);
            }
        }
        close(&mut out.handed, &named_in);
        // An error that a report raises can be caught in turn.
        let is_caught_again = |(class, function): &(&[u8], Option<&[u8]>)| {
            let runs_unnamed = function.is_some_and(|function| out.handed.contains(function));
            out.everywhere.contains(class)
                || out.errors.contains(class)
                    && (yields || runs_unnamed || !out.tells_little(class))
        };
        if raised_again.iter().any(is_caught_again) {
            yields |= yields_in_report;
            out.guarded.extend(in_reports);
            out.errors.extend(of_reports);
            out.reporting.clear();
        }
        if yields {
            out.everywhere.extend(out.errors.iter().copied());
        }
        close(&mut out.guarded, &named_in);
        out
    }

    /// Is this a class of Python itself, which any code may raise?
    fn tells_little(&self, class: &[u8]) -> bool {
        !self.defined.contains(class)
            && std::str::from_utf8(class).is_ok_and(|class| OF_PYTHON.is_match(class))
    }
}

fn is_clause(kind: &str) -> bool {
    matches!(kind, "except_clause" | "except_group_clause")
}

/// Does the call, or the argument, take what is called for an error, going by its name?
fn takes_handler(unit: &UnitContext<'_>, node: Node<'_>, field: &str) -> bool {
    node.child_by_field_name(field)
        .and_then(|n| name_of(n, unit.src, unit.lang()))
        .is_some_and(|n| HANDLES.is_match(&normalize_name(&n)))
}

/// Does a name below `node` stand among `names`?
fn names_one_of(node: Node<'_>, names: &Names<'_>, unit: &UnitContext<'_>) -> bool {
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        let name = unit.src.get(node.byte_range()).unwrap_or_default();
        if node.kind() == "identifier" && names.contains(name) {
            return true;
        }
        stack.extend(named_children(node));
    }
    false
}

/// Add what stands in the functions and classes that are named there, and in those named in them.
fn close<'a>(names: &mut Names<'a>, named_in: &FxHashMap<&'a [u8], Names<'a>>) {
    let mut next: Vec<&'a [u8]> = names.iter().copied().collect();
    while let Some(function) = next.pop() {
        for name in named_in.get(function).into_iter().flatten() {
            if names.insert(name) {
                next.push(name);
            }
        }
    }
}

/// Can the module catch the error of the class `error` (its last name) that is raised at `node`,
/// and go on? `exits` are the functions, as written, that end a program. Yes as well when a work
/// bound is hit.
pub(super) fn is_caught<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    error: &str,
    exits: &[String],
) -> bool {
    let unit = w.unit();
    let caught = unit.caught_errors(exits);
    if around_catches(w, node, caught) {
        return true;
    }
    let class_of_error = error.as_bytes();
    let tells_little = caught.tells_little(class_of_error);
    let mut cur = node;
    for _ in 0..MAX_CLIMB {
        let function = match function_around(w, cur) {
            Some(Some(function)) => function,
            // The module itself: nothing of it comes after the error.
            Some(None) => return false,
            None => return true,
        };
        // A class is called to make an object, which runs its methods.
        let class = class_around(w, function);
        let name_of_definition =
            |n: Node<'t>| unit.src.get(n.child_by_field_name("name")?.byte_range());
        let own = name_of_definition(function);
        let names = || own.into_iter().chain(class.and_then(name_of_definition));
        // `str(settings)` and `settings == other` name no method that they run.
        let is_special = own
            .and_then(|own| std::str::from_utf8(own).ok())
            .is_some_and(|own| {
                own.starts_with("__") && own.ends_with("__") && !CONSTRUCTORS.contains(&own)
            });
        let runs_unnamed = is_special
            || names().any(|name| caught.handed.contains(name))
            || BY_TEXT
                .iter()
                .any(|name| caught.guarded.contains(name.as_bytes()));
        let is_named = caught.everywhere.contains(class_of_error)
            || caught.errors.contains(class_of_error) && (!tells_little || runs_unnamed);
        if is_named || names().any(|name| caught.guarded.contains(name)) {
            return true;
        }
        cur = function;
    }
    w.hit_bound();
    true
}

/// Does a `try` statement that does more than report, or `with suppress(ValueError):`, stand around
/// `node` in its own function, or in the module?
fn around_catches<'t>(w: &mut Walk<'_, 't>, node: Node<'t>, caught: &CaughtErrors<'t>) -> bool {
    let mut cur = node;
    for _ in 0..MAX_CLIMB {
        if !w.spend(1) {
            return true;
        }
        let Some(parent) = w.parent(cur) else {
            return false;
        };
        match parent.kind() {
            "function_definition" => return false,
            "try_statement" if !caught.reporting.contains(&parent.id()) => return true,
            "with_statement" if suppresses(w.unit(), parent) => return true,
            _ => cur = parent,
        }
    }
    w.hit_bound();
    true
}

/// Does the `with` statement open something that is called after suppressing errors, or that is
/// given the class of one? `suppress` can be imported under another name.
pub(super) fn suppresses(unit: &UnitContext<'_>, statement: Node<'_>) -> bool {
    let (src, lang) = (unit.src, unit.lang());
    let is_class = |node: Node<'_>| {
        name_of(node, src, lang).is_some_and(|name| {
            name.starts_with(|c: char| c.is_ascii_uppercase())
                && IS_ERROR.is_match(&normalize_name(&name))
        })
    };
    let clauses = named_children(statement).into_iter();
    let items = clauses
        .filter(|c| c.kind() == "with_clause")
        .flat_map(named_children);
    items.into_iter().any(|item| {
        let opened = item.child_by_field_name("value").map(|v| match v.kind() {
            "as_pattern" => v.named_child(0).unwrap_or(v),
            _ => v,
        });
        let Some(call) = opened.filter(|o| o.kind() == "call") else {
            return false;
        };
        let function = call.child_by_field_name("function");
        let says_so = function
            .and_then(|f| name_of(f, src, lang))
            .is_some_and(|name| normalize_name(&name).contains("suppress"));
        let arguments = call.child_by_field_name("arguments").map(named_children);
        says_so
            || arguments
                .unwrap_or_default()
                .into_iter()
                .any(|a| a.kind() == "list_splat" || is_class(a))
    })
}
