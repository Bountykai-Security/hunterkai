//! `try` statements that only report an error.
//!
//! ```python
//! try:
//!     settings = Settings()
//! except ValidationError as error:
//!     for problem in error.errors():
//!         print(problem["loc"], problem["msg"])
//!     sys.exit(1)
//! ```
//!
//! Nobody goes on after such an error: the clause shows it, and ends the program or raises again.
//! That holds when nothing else happens on the way. So a clause calls only what Python has to
//! compute and to write with, what writes a message, and the methods of values that it made of the
//! error itself. It gives values to its own names alone, no `return`, `break` or `continue` leads
//! out of it, and there is no `finally` clause, which could swallow the error.

use std::sync::LazyLock;

use rustc_hash::FxHashSet;

use hunterkai_parse::Node;

use crate::context::UnitContext;
use crate::lazy_regex::Regex;
use crate::names::normalize_name;
use crate::settings::conditions::{arms, else_body, last_statement};
use crate::settings::only_refused::{refusing_class, reports_failure};
use crate::syntax::{name_of, named_children, text, unwrap_expr};

/// Most nodes read of one clause; a longer one does more than report.
const MAX_NODES: usize = 2048;
/// Most rounds in which names turn out to hold something from outside the clause.
const MAX_ROUNDS: usize = 8;

/// Functions of Python that work something out from what they are given, or write it.
static COMPUTES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::later(
        "^(all|any|ascii|bool|dict|enumerate|float|format|frozenset|int|isinstance|len|list|max|\
         min|print|range|repr|reversed|round|set|sorted|str|sum|tuple|type|zip)$",
    )
});
/// Names of functions that write a message (`log.error`, `click.echo`), and of what gives a logger.
static WRITES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::later(
        "^(log_)?(debug|info|warn|warning|error|critical|fatal|exception)$|^(print|echo|secho)$|\
         ^get_?logger$",
    )
});
/// What the standard library has to write an error with, and to read the environment, as written.
static SHOWS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::later(
        r"^(sys\.(stderr|stdout)\.(write|flush)|sys\.exc_info|traceback\.[a-z_]+|\
         os\.getenv|os\.environ\.get)$",
    )
});
/// Does each clause of the `try` statement only report what it catches, and then raise an error or
/// end the program with one of the functions `exits`? The names of the classes that they raise, those
/// in the head of a clause that raises the same error again among them; None for every other
/// statement.
pub(super) fn raised_after_report<'a>(
    unit: &UnitContext<'a>,
    statement: Node<'a>,
    exits: &[String],
) -> Option<Vec<&'a [u8]>> {
    let mut raised = Vec::new();
    let mut catches = false;
    for part in named_children(statement) {
        match part.kind() {
            "finally_clause" => return None,
            "except_clause" | "except_group_clause" => {
                catches = true;
                raised.extend(Clause::read(unit, part, exits)?.raises()?);
            }
            _ => {}
        }
    }
    catches.then_some(raised)
}

/// An `except` clause.
struct Clause<'q, 'a> {
    unit: &'q UnitContext<'a>,
    exits: &'q [String],
    /// The names in front of its body, without the one that the error gets.
    head: Vec<&'a [u8]>,
    body: Node<'a>,
    /// Every node of its body.
    nodes: Vec<Node<'a>>,
    /// The names that hold the error, or what the clause made of it, and nothing else.
    own: FxHashSet<&'a [u8]>,
}

impl<'q, 'a> Clause<'q, 'a> {
    /// None when it is too long, or a statement does more than report.
    fn read(unit: &'q UnitContext<'a>, clause: Node<'a>, exits: &'q [String]) -> Option<Self> {
        let mut parts = named_children(clause);
        let body = parts.pop().filter(|b| b.kind() == "block")?;
        let error = error_name(clause, &parts);
        let mut out = Clause {
            unit,
            exits,
            head: Vec::new(),
            body,
            nodes: Vec::new(),
            own: FxHashSet::default(),
        };
        while let Some(part) = parts.pop() {
            if part.kind() == "identifier" && Some(part) != error {
                out.head.push(out.name(part));
            }
            parts.extend(named_children(part));
        }
        // The names that get a value, each with that value; none for the error itself.
        let mut given: Vec<(&'a [u8], Option<Node<'a>>)> = Vec::new();
        given.extend(error.map(|name| (out.name(name), None)));
        let mut stack = vec![(body, false)];
        while let Some((node, in_loop)) = stack.pop() {
            if out.nodes.len() >= MAX_NODES || leaves_or_does_more(node.kind(), in_loop) {
                return None;
            }
            out.nodes.push(node);
            let field = |name: &str| node.child_by_field_name(name);
            let (target, value) = match node.kind() {
                "assignment" | "augmented_assignment" => (field("left"), field("right")),
                "for_statement" | "for_in_clause" => (field("left"), field("right")),
                "named_expression" => (field("name"), field("value")),
                _ => (None, None),
            };
            if let Some(target) = target.filter(|t| !is_member(*t)) {
                let names = names_of_target(target)?;
                given.extend(names.into_iter().map(|n| (out.name(n), value.or(Some(n)))));
            }
            // `continue` in the `else` clause of a loop belongs to the loop outside.
            let looped = field("body").filter(|_| node.kind() == "for_statement");
            let children = named_children(node).into_iter();
            stack.extend(children.map(|child| (child, in_loop || Some(child) == looped)));
        }
        out.own = given.iter().map(|(name, _)| *name).collect();
        for _ in 0..MAX_ROUNDS {
            let before = out.own.len();
            for (name, value) in &given {
                if value.is_some_and(|value| !out.is_own(value)) {
                    out.own.remove(name);
                }
            }
            if out.own.len() == before {
                return Some(out);
            }
        }
        None
    }

    fn name(&self, node: Node<'a>) -> &'a [u8] {
        self.unit.src.get(node.byte_range()).unwrap_or_default()
    }

    /// Is a value made of the clause's own names alone, with functions of Python?
    fn is_own(&self, value: Node<'a>) -> bool {
        let mut stack = vec![value];
        while let Some(node) = stack.pop() {
            let field = |name: &str| node.child_by_field_name(name).map(|n| n.id());
            // The name of a member or an argument, and that of a function of Python, reads nothing.
            let left_out = match node.kind() {
                "attribute" => field("attribute"),
                "keyword_argument" => field("name"),
                "call" => node
                    .child_by_field_name("function")
                    .filter(|f| self.computes(*f))
                    .map(|f| f.id()),
                "identifier" if !self.own.contains(self.name(node)) => return false,
                _ => None,
            };
            let children = named_children(node).into_iter();
            stack.extend(children.filter(|c| Some(c.id()) != left_out));
        }
        true
    }

    fn computes(&self, function: Node<'a>) -> bool {
        function.kind() == "identifier" && COMPUTES.is_match(&text(function, self.unit.src))
    }

    /// The classes of the errors that the clause raises; None when it does more than report.
    fn raises(&self) -> Option<Vec<&'a [u8]>> {
        let mut raised = Vec::new();
        for &node in &self.nodes {
            let only_reports = match node.kind() {
                "call" => self.only_reports(node),
                "assignment" | "augmented_assignment" => {
                    let target = node.child_by_field_name("left")?;
                    !is_member(target) || self.is_own(base_of(target))
                }
                "raise_statement" => {
                    let error = node.named_child(0).map(unwrap_expr);
                    let error = error.filter(|e| !self.own.contains(self.name(base_of(*e))));
                    match error {
                        Some(error) => {
                            let class = refusing_class(error, self.unit.src, self.unit.lang())?;
                            raised.push(self.name(class));
                        }
                        // The same error again.
                        None => raised.extend(&self.head),
                    }
                    true
                }
                _ => true,
            };
            if !only_reports {
                return None;
            }
        }
        self.ends().then_some(raised)
    }

    /// Does the call only work something out, write a message or end the program with a failure?
    fn only_reports(&self, call: Node<'a>) -> bool {
        let src = self.unit.src;
        let Some(function) = call.child_by_field_name("function").map(unwrap_expr) else {
            return false;
        };
        let written = text(function, src);
        if self.exits.iter().any(|exit| *exit == written) {
            return reports_failure(call, src);
        }
        let name = name_of(function, src, self.unit.lang()).unwrap_or_default();
        if WRITES.is_match(&normalize_name(&name)) {
            return true;
        }
        match function.kind() {
            // The error that is raised: `raises` looks at its class.
            "identifier" => self.computes(function) || self.is_raised(call),
            "attribute" => {
                let base = base_of(function);
                let holds_text = matches!(base.kind(), "string" | "concatenated_string");
                holds_text
                    || SHOWS.is_match(&written)
                    || self.computes(base)
                    || self.own.contains(self.name(base))
                    || self.is_raised(call)
            }
            _ => false,
        }
    }

    fn is_raised(&self, call: Node<'a>) -> bool {
        let statement = self
            .unit
            .parent(call)
            .filter(|p| p.kind() == "raise_statement");
        statement.is_some_and(|s| s.named_child(0).is_some_and(|c| c.id() == call.id()))
    }

    /// Does every way through the clause end with an error or with the program?
    fn ends(&self) -> bool {
        let mut open = vec![self.body];
        while let Some(block) = open.pop() {
            let Some(last) = last_statement(block) else {
                return false;
            };
            match last.kind() {
                "raise_statement" => {}
                "expression_statement" => {
                    let function = last
                        .named_child(0)
                        .filter(|call| call.kind() == "call")
                        .and_then(|call| call.child_by_field_name("function"))
                        .map(|f| text(f, self.unit.src));
                    if !function.is_some_and(|f| self.exits.iter().any(|exit| *exit == f)) {
                        return false;
                    }
                }
                "if_statement" => {
                    let (branches, otherwise, is_whole) = arms(last);
                    let Some(rest) = otherwise.and_then(else_body).filter(|_| is_whole) else {
                        return false;
                    };
                    open.extend(branches.iter().map(|branch| branch.body));
                    open.push(rest);
                }
                _ => return false,
            }
        }
        true
    }
}

/// Does a statement lead out of the clause, or can it do more than report?
fn leaves_or_does_more(kind: &str, in_loop: bool) -> bool {
    match kind {
        "break_statement" | "continue_statement" => !in_loop,
        "expression_statement"
        | "if_statement"
        | "for_statement"
        | "raise_statement"
        | "pass_statement"
        | "import_statement"
        | "import_from_statement" => false,
        "await"
        | "yield"
        | "function_definition"
        | "class_definition"
        | "decorated_definition"
        | "ERROR" => true,
        _ => kind.ends_with("_statement"),
    }
}

fn is_member(target: Node<'_>) -> bool {
    matches!(target.kind(), "attribute" | "subscript")
}

/// The name that the clause gives the error. `parts` are its children without the body.
fn error_name<'a>(clause: Node<'a>, parts: &[Node<'a>]) -> Option<Node<'a>> {
    let alias = clause.child_by_field_name("alias").or_else(|| {
        let pattern = parts.iter().find(|p| p.kind() == "as_pattern")?;
        pattern.child_by_field_name("alias")
    })?;
    match alias.kind() {
        "identifier" => Some(alias),
        _ => alias.named_child(0).filter(|n| n.kind() == "identifier"),
    }
}

/// The names in the target of an assignment or a loop; None when something else stands there.
fn names_of_target(target: Node<'_>) -> Option<Vec<Node<'_>>> {
    let mut names = Vec::new();
    let mut stack = vec![target];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "identifier" => names.push(node),
            "pattern_list" | "tuple_pattern" | "list_pattern" | "list_splat_pattern" => {
                stack.extend(named_children(node));
            }
            _ => return None,
        }
    }
    Some(names)
}

/// What a member, an entry or the result of a call is taken from in the end.
fn base_of(node: Node<'_>) -> Node<'_> {
    let mut cur = unwrap_expr(node);
    loop {
        let from = match cur.kind() {
            "attribute" => cur.child_by_field_name("object"),
            "subscript" => cur.child_by_field_name("value"),
            "call" => cur.child_by_field_name("function"),
            _ => None,
        };
        match from {
            Some(from) => cur = unwrap_expr(from),
            None => return cur,
        }
    }
}
