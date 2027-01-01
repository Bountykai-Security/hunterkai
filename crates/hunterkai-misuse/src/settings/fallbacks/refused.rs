//! Does the file refuse to run with the text that takes the place of a setting?
//!
//! ```js
//! const jwtSecret = process.env.JWT_SECRET || "changeme";
//! const problems = [];
//! if (jwtSecret === "changeme" || jwtSecret.length < 32) problems.push("JWT_SECRET");
//! if (problems.length > 0) throw new Error(problems.join(", "));
//! ```
//!
//! The question is asked from the end: every statement that ends the program, or gives the
//! variable another value, is read with the conditions around it. The program comes to it when
//! nobody sets anything and this is production, and one of the conditions has to be about the
//! setting. What such a condition says is known, because the text is: [`Seen`] is what a test
//! finds in the variable, or in the environment itself, where the setting is missing. The text
//! is followed into the parameter of a function of the file that is given it, and a problem that
//! was found into the variable that keeps it until the program ends. Whether that code runs at
//! all, and nobody catches the error, is asked by [`super::reached`].
//!
//! A schema that the environment is checked against refuses the text in functions of its own
//! (`.refine((value) => value !== "changeme")`), which are read in the same way.
//!
//! All other conditions are read as the settings analysis reads them. What neither of the two
//! can tell keeps the finding in the list.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::ops::Range;
use std::rc::Rc;

use hunterkai_parse::Node;
use rustc_hash::{FxHashMap, FxHashSet};

use super::reached::Runs;
use super::{Fallbacks, MAX_CLIMB, MAX_TEST_NODES, MAX_USES, NAMES, Question};
use crate::bindings::{MAX_BINDING_POSITIONS, function_around};
use crate::context::UnitContext;
use crate::functions::{Called, functions_called, values_returned};
use crate::names::normalize_name;
use crate::nodes::{KindSet, of_kinds};
use crate::settings::conditions::{Condition, conditions_around, last_statement};
use crate::settings::eval::{Counting, Eval, World};
use crate::syntax::{
    ArgFound, Lit, arg_at, first_named, list_elements, literal, name_of, named_children,
    string_literal, text, unwrap_expr,
};
use crate::value_uses::{binding_positions, is_function, is_wrapper, occurrences_of};

/// Most statements that end the program, or replace a value, read in one file.
const MAX_ENDS: usize = 512;
/// Deepest test read.
const MAX_TEST_DEPTH: usize = 24;
/// Deepest expression, with the variables in it, that is read as what a test asks about.
const MAX_READ_DEPTH: usize = 8;
/// Longest name of a function that ends the program (`process.exit`).
const LONGEST_EXIT: usize = 32;
/// The methods of a list that call the function they are given for its elements.
pub(super) const FOR_EACH: [&str; 8] = [
    "forEach", "map", "flatMap", "filter", "find", "every", "some", "reduce",
];

/// What refuses the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Refusal {
    /// Nothing that the file shows.
    No,
    /// A function that nothing in the file calls, and another file can.
    ByOthers,
    /// A check that is not readable may.
    Unread,
    /// The program ends, or takes another value.
    Ends,
}

/// What stands at a place that may refuse the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum End {
    /// `throw`, `raise`
    Error,
    /// `assert`, which throws an error unless a test holds.
    Asserted,
    /// The same for a call that is given two values: they have to be equal, or different.
    AssertedEqual,
    AssertedDifferent,
    /// The program ends without an error that JavaScript code can catch.
    Exit,
    /// The variable is given another value.
    Replaced,
    /// The check of a schema reports a problem.
    Reported,
}

/// The places of a unit that may refuse a text. They are looked for once: every text of the unit
/// asks for them.
#[derive(Default)]
pub(crate) struct Checks<'a> {
    ends: Vec<(Node<'a>, End)>,
    /// The assignments that take the value of a call, by the name they give it to.
    replaced: FxHashMap<String, Vec<Node<'a>>>,
    /// The functions below a decorator that is given a text, by that text.
    decorated: FxHashMap<String, Vec<Node<'a>>>,
    /// Where the statements stand that leave a function, or make it one that does not run to its
    /// end when it is called.
    leaves: Vec<usize>,
    /// The calls of functions of the file that always end the program: `fail("...")`. They are
    /// among `ends` too.
    helpers: FxHashSet<usize>,
}

impl<'a> Checks<'a> {
    fn of(unit: &UnitContext<'a>, ask: &Fallbacks) -> Checks<'a> {
        let mut out = Checks::default();
        let Some(nodes) = unit.nodes() else {
            return out;
        };
        for node in of_kinds(nodes, &ENDS).filter_map(|at| nodes.node(at)) {
            match node.kind() {
                "throw_statement" | "raise_statement" => out.ends.push((node, End::Error)),
                "assert_statement" => out.ends.push((node, End::Asserted)),
                "decorator" => out.decorator(unit, node),
                "return_statement" | "yield" | "yield_expression" => {
                    out.leaves.push(node.start_byte());
                }
                "call" | "call_expression" => {
                    let end = ends_program(unit, ask, node)
                        .then_some(End::Exit)
                        .or_else(|| asserts(unit, ask, node));
                    out.ends.extend(end.map(|end| (node, end)));
                }
                _ => {
                    let sides = node
                        .child_by_field_name("left")
                        .zip(node.child_by_field_name("right"));
                    let given = sides
                        .filter(|(_, right)| {
                            matches!(unwrap_expr(*right).kind(), "call" | "call_expression")
                        })
                        .and_then(|(left, _)| name_of(unwrap_expr(left), unit.src, unit.lang()));
                    if let Some(name) = given {
                        out.replaced.entry(name).or_default().push(node);
                    }
                }
            }
        }
        out.leaves.sort_unstable();
        out
    }

    /// `@field_validator("jwt_secret")`
    fn decorator(&mut self, unit: &UnitContext<'a>, decorator: Node<'a>) {
        let function = unit
            .parent(decorator)
            .and_then(|holder| holder.child_by_field_name("definition"))
            .filter(|f| f.kind() == "function_definition");
        let arguments = first_named(decorator)
            .filter(|c| c.kind() == "call")
            .and_then(|c| c.child_by_field_name("arguments"));
        let Some((function, arguments)) = function.zip(arguments) else {
            return;
        };
        for argument in named_children(arguments) {
            if let Some(name) = string_literal(argument, unit.src, unit.lang()) {
                self.decorated.entry(name.value).or_default().push(function);
            }
        }
    }
}

/// Is this a call of a function that ends the program?
fn ends_program(unit: &UnitContext<'_>, ask: &Fallbacks, call: Node<'_>) -> bool {
    let callee = call.child_by_field_name("function");
    callee.is_some_and(|f| {
        f.byte_range().len() <= LONGEST_EXIT && ask.exits.iter().any(|e| *e == text(f, unit.src))
    })
}

/// What a call asserts, when it calls a function that throws an error otherwise.
fn asserts(unit: &UnitContext<'_>, ask: &Fallbacks, call: Node<'_>) -> Option<End> {
    let a = &ask.assertions;
    if a.holds.is_none() && a.equal.is_none() && a.different.is_none() {
        return None;
    }
    let resolved = unit.resolve(super::callee(call)?)?;
    let is = |paths: &Option<crate::predicates::Paths>| {
        paths.as_ref().is_some_and(|p| p.matches(&resolved.path))
    };
    if is(&a.holds) {
        return Some(End::Asserted);
    }
    if is(&a.equal) {
        return Some(End::AssertedEqual);
    }
    is(&a.different).then_some(End::AssertedDifferent)
}

/// What a test finds where the setting is read.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Seen {
    /// Nothing: the setting is not set.
    Missing,
    Text(String),
}

/// What is known of the value while the tests of a file are read.
pub(super) struct Known<'a> {
    /// The name of the setting.
    pub setting: &'a str,
    /// The text that takes its place.
    pub text: &'a str,
    /// The names of the setting and of what it is given to.
    pub names: &'a [String],
    /// Where the setting is read and the text stands.
    pub whole: Range<usize>,
    /// The parameters that are given the value, each with its function.
    pub parameters: Vec<(String, Range<usize>)>,
    /// The parameters that are given an object with the value in it.
    holders: Vec<(String, Range<usize>)>,
    /// Somebody has set the setting to the text: it is one whose value in production is known.
    is_set: bool,
    /// Only tests of the value itself count, and none that reads the environment again.
    itself: Cell<bool>,
}

impl<'a> Known<'a> {
    pub(super) fn new(
        setting: &'a str,
        text: &'a str,
        names: &'a [String],
        whole: Range<usize>,
    ) -> Known<'a> {
        Known {
            setting,
            text,
            names,
            whole,
            parameters: Vec::new(),
            holders: Vec::new(),
            is_set: false,
            itself: Cell::new(false),
        }
    }

    /// What a test finds that reads the setting from the environment. None when such a test does
    /// not count.
    fn in_environment(&self) -> Option<Seen> {
        if self.is_set {
            return Some(Seen::Text(self.text.to_string()));
        }
        (!self.itself.get()).then_some(Seen::Missing)
    }
}

/// Does the program come to a place in production when nobody sets anything?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reached {
    /// Yes, because of a test that is about the setting.
    Yes,
    /// No, or whatever the setting is.
    No,
    /// A test is not readable.
    Unknown,
}

/// What a test comes to: its truth value when that is known, and whether the value had a part in
/// it.
#[derive(Clone, Copy, Debug)]
struct Outcome {
    truth: Option<bool>,
    about: bool,
}

impl Outcome {
    const UNKNOWN: Outcome = Outcome {
        truth: None,
        about: false,
    };

    fn not(self) -> Outcome {
        Outcome {
            truth: self.truth.map(|t| !t),
            ..self
        }
    }

    /// Two tests of which one decides when it comes to `deciding` (`false` of `&&`).
    fn joined(self, other: Outcome, deciding: bool) -> Outcome {
        let decides = |o: &Outcome| o.truth == Some(deciding);
        match (decides(&self), decides(&other)) {
            (true, true) => Outcome {
                about: self.about || other.about,
                ..self
            },
            (true, false) => self,
            (false, true) => other,
            (false, false) => Outcome {
                truth: self.truth.and(other.truth),
                about: self.about || other.about,
            },
        }
    }
}

/// How two sides are compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Comparison {
    Equal,
    Less,
    LessOrEqual,
    More,
    MoreOrEqual,
    /// `a in b`
    Within,
}

impl Comparison {
    /// The comparison, and whether the operator denies it.
    fn of(operator: &str) -> Option<(Comparison, bool)> {
        Some(match operator {
            "===" | "==" | "is" => (Comparison::Equal, false),
            "!==" | "!=" | "is not" => (Comparison::Equal, true),
            "<" => (Comparison::Less, false),
            "<=" => (Comparison::LessOrEqual, false),
            ">" => (Comparison::More, false),
            ">=" => (Comparison::MoreOrEqual, false),
            "in" => (Comparison::Within, false),
            "not in" => (Comparison::Within, true),
            _ => return None,
        })
    }

    /// The same comparison with the sides exchanged.
    fn turned(self) -> Comparison {
        match self {
            Comparison::Less => Comparison::More,
            Comparison::LessOrEqual => Comparison::MoreOrEqual,
            Comparison::More => Comparison::Less,
            Comparison::MoreOrEqual => Comparison::LessOrEqual,
            same => same,
        }
    }

    fn holds(self, left: i64, right: i64) -> Option<bool> {
        Some(match self {
            Comparison::Equal => left == right,
            Comparison::Less => left < right,
            Comparison::LessOrEqual => left <= right,
            Comparison::More => left > right,
            Comparison::MoreOrEqual => left >= right,
            Comparison::Within => return None,
        })
    }
}

/// Everything that may end the program, give a variable another value or leave a function, and the
/// decorators.
static ENDS: KindSet = KindSet::new(|kind| {
    matches!(
        kind,
        "throw_statement"
            | "raise_statement"
            | "assert_statement"
            | "call"
            | "call_expression"
            | "assignment"
            | "assignment_expression"
            | "decorator"
            | "return_statement"
            | "yield"
            | "yield_expression"
    )
});

/// Does the condition only say that an earlier check has not ended the program? Where it has, the
/// text is not used either.
pub(super) fn has_ended_before(condition: &Condition<'_>, end: Node<'_>) -> bool {
    let ends = |branch: &Node<'_>| {
        last_statement(*branch)
            .is_some_and(|last| matches!(last.kind(), "throw_statement" | "raise_statement"))
    };
    condition.holder.end_byte() <= end.start_byte()
        && !condition.others.is_empty()
        && condition.others.iter().all(ends)
}

impl<'t> Question<'_, '_, 't> {
    /// Does the file end the program, or give the variable another value, when the setting is
    /// missing or holds the text? `whole` is the expression, pattern or field with the text.
    pub(super) fn refusal(&mut self, known: &mut Known<'_>, whole: Node<'t>) -> Refusal {
        let checks = self.checks();
        let names = known.names;
        let replaced = names
            .iter()
            .filter_map(|name| checks.replaced.get(name))
            .flatten()
            .map(|at| (*at, End::Replaced));
        let ends = checks.ends.iter().copied().chain(replaced);
        let mut found = Refusal::No;
        for (n, (node, end)) in ends.enumerate() {
            if n == 0 {
                known.parameters = self.parameters_given(known, &checks);
            }
            if n >= MAX_ENDS || !self.w.spend(1) {
                self.w.hit_bound();
                return Refusal::No;
            }
            if end == End::Replaced && !self.is_replaced(node, known) {
                continue;
            }
            if self.reached(node, end, known, true) != Reached::Yes {
                continue;
            }
            match self.runs(node, end, known) {
                Runs::Always => return Refusal::Ends,
                // A function that asks the environment again may be another way to read the
                // setting, and says nothing about this text.
                Runs::IfCalled => {
                    known.itself.set(true);
                    if self.reached(node, end, known, true) == Reached::Yes {
                        found = found.max(Refusal::ByOthers);
                    }
                    known.itself.set(false);
                }
                Runs::Never => {}
            }
        }
        if !self.w.py() && whole.kind() == "pair" {
            found = found.max(self.refused_by_schema(whole, known));
        }
        found
    }

    /// Does the assignment give the variable with the value another one? One that is made of the
    /// value itself is as well known as that: `key = key.padEnd(32, "0")`.
    fn is_replaced(&mut self, assignment: Node<'t>, known: &Known<'_>) -> bool {
        let side = |name: &str| assignment.child_by_field_name(name).map(unwrap_expr);
        let Some((left, right)) = side("left").zip(side("right")) else {
            return false;
        };
        self.is_value(left, known, 0) && self.holds_name(right, known.names, &NAMES) == Some(false)
    }

    /// Does this call end the program, itself or through a function that always does?
    pub(super) fn is_exit(&mut self, call: Node<'t>) -> bool {
        matches!(call.kind(), "call" | "call_expression")
            && (ends_program(self.w.unit(), self.ask, call)
                || self.checks().helpers.contains(&call.id()))
    }

    // -----------------------------------------------------------------------------------------
    // The places that may refuse a text

    /// The places of the unit that may refuse a text.
    fn checks(&mut self) -> Rc<Checks<'t>> {
        let (unit, ask) = (self.w.unit(), self.ask);
        unit.refusing_checks(std::ptr::from_ref(ask) as usize, || {
            let mut checks = Checks::of(unit, ask);
            self.add_helpers(&mut checks);
            checks
        })
    }

    /// Add the calls of the functions that always end the program:
    /// `function fail(text) { console.error(text); process.exit(1); }`.
    fn add_helpers(&mut self, checks: &mut Checks<'t>) {
        let mut helpers: FxHashMap<usize, End> = FxHashMap::default();
        let mut names = BTreeSet::new();
        for (node, end) in &checks.ends {
            if !matches!(end, End::Error | End::Exit) {
                continue;
            }
            if let Some(function) = self.always_ended_by(*node, &checks.leaves) {
                helpers.insert(function.id(), *end);
                names.extend(
                    Eval::new(self.w, None, self.c, Counting::Any, 0..0).function_names(function),
                );
            }
        }
        for name in names {
            for call in self.w.unit().calls_to(&name) {
                if !self.w.spend(1) {
                    return;
                }
                let called = super::callee(*call).and_then(|c| functions_called(self.w, c));
                let Some(Called::Functions(functions)) = called else {
                    continue;
                };
                if let [function] = functions.as_slice()
                    && let Some(end) = helpers.get(&function.id())
                    && checks.helpers.insert(call.id())
                {
                    checks.ends.push((*call, *end));
                }
            }
        }
    }

    /// The function that the end at `node` is the last statement of, when every call of it comes
    /// to that end: nothing leaves the function before, and it runs when it is called.
    fn always_ended_by(&mut self, node: Node<'t>, leaves: &[usize]) -> Option<Node<'t>> {
        let mut last = node;
        let mut holder = self.w.parent(last)?;
        while is_wrapper(holder.kind())
            || matches!(holder.kind(), "expression_statement" | "return_statement")
        {
            last = holder;
            holder = self.w.parent(last)?;
        }
        let ends_at = last.start_byte();
        if matches!(holder.kind(), "block" | "statement_block") {
            last_statement(holder).filter(|l| l.id() == last.id())?;
            last = holder;
            holder = self.w.parent(last)?;
        }
        if !is_function(holder.kind()) || !super::is_in(holder, "body", last) {
            return None;
        }
        let first = leaves.partition_point(|at| *at < holder.start_byte());
        let leaves_before = leaves.get(first).is_some_and(|at| *at < ends_at);
        let mut cursor = holder.walk();
        let waits = holder.kind().starts_with("generator")
            || holder.children(&mut cursor).any(|c| c.kind() == "async");
        let is_plain = !leaves_before && !waits && self.decorators(holder).is_empty();
        is_plain.then_some(holder)
    }

    /// Does the code come to `node` in production when nobody sets anything, because of a test
    /// that is about the setting? With `kept`, that test may also be one of a variable that keeps
    /// what an earlier test about the setting found.
    fn reached(&mut self, node: Node<'t>, end: End, known: &Known<'_>, kept: bool) -> Reached {
        let Some(mut conditions) = conditions_around(self.w, node, None) else {
            return Reached::Unknown;
        };
        let mut about = false;
        match end {
            End::Asserted => {
                let test = match node.kind() {
                    "assert_statement" => first_named(node),
                    _ => match arg_at(node, 0) {
                        ArgFound::Found(test) => Some(test),
                        _ => None,
                    },
                };
                let Some(test) = test else {
                    return Reached::Unknown;
                };
                conditions.push(Condition {
                    test,
                    wanted: false,
                    others: Vec::new(),
                    holder: node,
                    branch: node.byte_range(),
                });
            }
            End::AssertedEqual | End::AssertedDifferent => {
                let (ArgFound::Found(one), ArgFound::Found(other)) =
                    (arg_at(node, 0), arg_at(node, 1))
                else {
                    return Reached::Unknown;
                };
                match self.compared(one, "===", other, known) {
                    Some(equal) if equal == (end == End::AssertedDifferent) => about = true,
                    Some(_) => return Reached::No,
                    None => return Reached::Unknown,
                }
            }
            End::Error | End::Exit | End::Replaced | End::Reported => {}
        }
        let mut unknown = false;
        for condition in &conditions {
            if has_ended_before(condition, node) {
                continue;
            }
            let outcome = self.outcome(condition.test, known, condition, 0);
            if outcome.truth == Some(condition.wanted) {
                about |= outcome.about;
            } else if kept && self.keeps_problem(condition, known) {
                about = true;
            } else if outcome.truth.is_some() {
                return Reached::No;
            } else {
                unknown = true;
            }
        }
        match (unknown, about) {
            (true, _) => Reached::Unknown,
            (false, true) => Reached::Yes,
            (false, false) => Reached::No,
        }
    }

    /// Does the code come to `call` in production when nobody sets anything?
    pub(super) fn leads_to(&mut self, call: Node<'t>, known: &Known<'_>) -> bool {
        let Some(conditions) = conditions_around(self.w, call, None) else {
            return false;
        };
        conditions.iter().all(|condition| {
            has_ended_before(condition, call)
                || self.is_entry_test(condition.test)
                || self.outcome(condition.test, known, condition, 0).truth == Some(condition.wanted)
        })
    }

    /// Does the test ask whether the file is the program itself (`if __name__ == "__main__"`)?
    fn is_entry_test(&mut self, test: Node<'t>) -> bool {
        self.is_written_with(test, &["__name__", "require.main", "import.meta"])
    }

    // -----------------------------------------------------------------------------------------
    // Checks of a schema

    /// Do the functions that the schema of `field` is given refuse the text?
    fn refused_by_schema(&mut self, field: Node<'t>, known: &mut Known<'_>) -> Refusal {
        let mut found = Refusal::No;
        // Those of the field itself, up to the call that gives the default: what comes before
        // it need not see the text.
        let mut cur = field.child_by_field_name("value").map(unwrap_expr);
        for _ in 0..MAX_CLIMB {
            let Some(call) = cur.filter(|c| c.kind() == "call_expression") else {
                break;
            };
            let Some(callee) = super::callee(call).filter(|c| c.kind() == "member_expression")
            else {
                break;
            };
            if !self.w.spend(1) || self.name(callee).as_deref() == Some("default") {
                break;
            }
            found = found.max(self.refused_by_check(call, true, known));
            cur = callee.child_by_field_name("object").map(unwrap_expr);
        }
        // Those of the object that the field is one of.
        let mut cur = self
            .w
            .parent(field)
            .and_then(|object| self.w.parent(object))
            .filter(|arguments| arguments.kind() == "arguments")
            .and_then(|arguments| self.w.parent(arguments));
        for _ in 0..MAX_CLIMB {
            let Some(call) = cur else {
                return found;
            };
            let next = self
                .w
                .parent(call)
                .filter(|m| m.kind() == "member_expression" && super::is_in(*m, "object", call))
                .and_then(|m| self.w.parent(m).filter(|c| super::is_in(*c, "function", m)));
            let Some(next) = next.filter(|_| self.w.spend(1)) else {
                return found;
            };
            found = found.max(self.refused_by_check(next, false, known));
            cur = Some(next);
        }
        self.w.hit_bound();
        found
    }

    /// Does the function that a check of a schema is given refuse the text? It takes the value of
    /// the field, or the whole object.
    fn refused_by_check(
        &mut self,
        call: Node<'t>,
        of_field: bool,
        known: &mut Known<'_>,
    ) -> Refusal {
        let checks = &self.ask.schema_checks;
        let Some(method) = super::callee(call).and_then(|c| self.name(c)) else {
            return Refusal::No;
        };
        let reports = checks.reports.contains(&method);
        if !reports && !checks.answers.contains(&method) {
            return Refusal::No;
        }
        let ArgFound::Found(given) = arg_at(call, 0) else {
            return Refusal::No;
        };
        let Some(function) = self.function_of(given) else {
            return if of_field {
                Refusal::Unread
            } else {
                Refusal::No
            };
        };
        // Of a check of the whole object only what names the setting matters.
        let undecided = |q: &mut Self, asked: Node<'t>, known: &Known<'_>| {
            if of_field || q.mentions(asked, known.names) {
                Refusal::Unread
            } else {
                Refusal::No
            }
        };
        let parameter = function.child_by_field_name("parameter").or_else(|| {
            let list = function.child_by_field_name("parameters")?;
            first_named(list)
        });
        let Some(name) = parameter.and_then(|p| self.parameter_name(p)) else {
            return undecided(self, function, known);
        };
        if of_field {
            known.parameters.push((name, function.byte_range()));
        } else {
            known.holders.push((name, function.byte_range()));
        }
        if !reports {
            let answers = values_returned(self.w, function).unwrap_or_default();
            let [answer] = answers[..] else {
                return undecided(self, function, known);
            };
            let alone = Condition {
                test: answer,
                wanted: false,
                others: Vec::new(),
                holder: answer,
                branch: answer.byte_range(),
            };
            let outcome = self.outcome(answer, known, &alone, 0);
            return match outcome.truth {
                Some(false) if outcome.about => Refusal::Ends,
                Some(_) => Refusal::No,
                None => undecided(self, answer, known),
            };
        }
        let mut found = Refusal::No;
        let within = function.byte_range();
        for issue in &self.ask.schema_checks.issues {
            let calls = self.w.unit().calls_to(issue);
            if !self.w.spend(calls.len()) {
                return undecided(self, function, known);
            }
            for problem in calls.iter().filter(|c| within.contains(&c.start_byte())) {
                match self.reached(*problem, End::Reported, known, true) {
                    Reached::Yes => return Refusal::Ends,
                    Reached::No => {}
                    Reached::Unknown => found = found.max(undecided(self, function, known)),
                }
            }
        }
        found
    }

    /// The function an argument is, or the one of this file that it names.
    pub(super) fn function_of(&mut self, given: Node<'t>) -> Option<Node<'t>> {
        let given = unwrap_expr(given);
        if is_function(given.kind()) {
            return Some(given);
        }
        if given.kind() != "identifier" {
            return None;
        }
        match functions_called(self.w, given)? {
            Called::Functions(functions) => match functions.as_slice() {
                [function] => Some(*function),
                _ => None,
            },
            Called::Unread => None,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Tests

    /// What a test, or a part of the one of `condition`, comes to.
    fn outcome(
        &mut self,
        test: Node<'t>,
        known: &Known<'_>,
        condition: &Condition<'t>,
        depth: usize,
    ) -> Outcome {
        if depth > MAX_TEST_DEPTH {
            self.w.hit_bound();
            return Outcome::UNKNOWN;
        }
        if !self.w.spend(1) {
            return Outcome::UNKNOWN;
        }
        let test = unwrap_expr(test);
        let field = |name: &str| test.child_by_field_name(name);
        match test.kind() {
            "not_operator" => {
                if let Some(argument) = field("argument") {
                    return self.outcome(argument, known, condition, depth + 1).not();
                }
            }
            "unary_expression" if self.is_operator(test, &["!"]) => {
                if let Some(argument) = field("argument") {
                    return self.outcome(argument, known, condition, depth + 1).not();
                }
            }
            "binary_expression" | "boolean_operator"
                if self.is_operator(test, &["&&", "||", "and", "or"]) =>
            {
                let Some((left, right)) = field("left").zip(field("right")) else {
                    return Outcome::UNKNOWN;
                };
                let deciding = self.is_operator(test, &["||", "or"]);
                let left = self.outcome(left, known, condition, depth + 1);
                let right = self.outcome(right, known, condition, depth + 1);
                return left.joined(right, deciding);
            }
            _ => {}
        }
        if let Some(truth) = self.truth(test, known, condition, depth) {
            return Outcome {
                truth: Some(truth),
                about: true,
            };
        }
        if let Some(truth) = self.in_production(test, condition, depth) {
            return Outcome {
                truth: Some(truth),
                about: false,
            };
        }
        // `const isPublished = jwtSecret === "changeme"`
        if let Some(flag) = self.flag(test) {
            let outcome = self.outcome(flag, known, condition, depth + 1);
            if outcome.truth.is_some() && outcome.about {
                return outcome;
            }
        }
        let mut comes_to = |wanted: bool| {
            let part = Condition {
                test,
                wanted,
                others: Vec::new(),
                holder: condition.holder,
                branch: condition.branch.clone(),
            };
            let branch = condition.branch.clone();
            Eval::new(self.w, None, self.c, Counting::Any, branch)
                .leads_by_default(&part, World::Production)
        };
        let truth = if comes_to(true) {
            Some(true)
        } else if comes_to(false) {
            Some(false)
        } else {
            None
        };
        Outcome {
            truth,
            about: truth.is_some() && self.mentions(test, known.names),
        }
    }

    /// What a test comes to in production, as far as it asks for settings whose value there is
    /// known exactly.
    pub(super) fn in_production(
        &mut self,
        test: Node<'t>,
        condition: &Condition<'t>,
        depth: usize,
    ) -> Option<bool> {
        let ask = self.ask;
        ask.in_production.iter().find_map(|(name, value)| {
            let names = std::slice::from_ref(name);
            let mut known = Known::new(name, value, names, 0..0);
            known.is_set = true;
            self.known_truth(test, &known, condition, depth)
        })
    }

    /// What a test comes to by what is known of one setting alone.
    fn known_truth(
        &mut self,
        test: Node<'t>,
        known: &Known<'_>,
        condition: &Condition<'t>,
        depth: usize,
    ) -> Option<bool> {
        if depth > MAX_TEST_DEPTH {
            self.w.hit_bound();
            return None;
        }
        if !self.w.spend(1) {
            return None;
        }
        let test = unwrap_expr(test);
        let field = |name: &str| test.child_by_field_name(name);
        let is_denied = test.kind() == "not_operator"
            || (test.kind() == "unary_expression" && self.is_operator(test, &["!"]));
        if is_denied {
            let argument = field("argument")?;
            return self
                .known_truth(argument, known, condition, depth + 1)
                .map(|t| !t);
        }
        if matches!(test.kind(), "binary_expression" | "boolean_operator")
            && self.is_operator(test, &["&&", "||", "and", "or"])
        {
            let deciding = self.is_operator(test, &["||", "or"]);
            let left = self.known_truth(field("left")?, known, condition, depth + 1);
            let right = self.known_truth(field("right")?, known, condition, depth + 1);
            return match (left, right) {
                (Some(t), _) | (_, Some(t)) if t == deciding => Some(t),
                (Some(_), Some(_)) => Some(!deciding),
                _ => None,
            };
        }
        if let Some(truth) = self.truth(test, known, condition, depth) {
            return Some(truth);
        }
        let flag = self.flag(test)?;
        self.known_truth(flag, known, condition, depth + 1)
    }

    /// The test that a variable holds the outcome of.
    fn flag(&mut self, variable: Node<'t>) -> Option<Node<'t>> {
        if variable.kind() != "identifier" {
            return None;
        }
        let value = self.value_of(variable);
        let is_test = matches!(
            value.kind(),
            "binary_expression"
                | "boolean_operator"
                | "comparison_operator"
                | "unary_expression"
                | "not_operator"
                | "call"
                | "call_expression"
        );
        (value.id() != variable.id() && is_test).then_some(value)
    }

    /// What a test that asks for the value comes to. None when it asks for something else, or in a
    /// way that is not read.
    fn truth(
        &mut self,
        test: Node<'t>,
        known: &Known<'_>,
        condition: &Condition<'t>,
        depth: usize,
    ) -> Option<bool> {
        if let Some(seen) = self.seen(test, known, 0) {
            return Some(matches!(seen, Seen::Text(t) if !t.is_empty()));
        }
        match test.kind() {
            "binary_expression" => {
                let operator = test.child_by_field_name("operator")?;
                let operator = text(operator, self.w.src()).into_owned();
                let left = test.child_by_field_name("left")?;
                let right = test.child_by_field_name("right")?;
                self.compared(left, &operator, right, known)
            }
            "comparison_operator" => {
                let operator = test.child_by_field_name("operators")?;
                let operator = text(operator, self.w.src()).into_owned();
                match self.children(test)?.as_slice() {
                    [left, right] => self.compared(*left, &operator, *right, known),
                    _ => None,
                }
            }
            "call" | "call_expression" => self
                .asked_of_text(test, known)
                .or_else(|| self.asked_of_each(test, known, condition, depth)),
            _ => None,
        }
    }

    fn compared(
        &mut self,
        left: Node<'t>,
        operator: &str,
        right: Node<'t>,
        known: &Known<'_>,
    ) -> Option<bool> {
        let (comparison, denied) = Comparison::of(operator)?;
        let truth = self
            .compares(left, comparison, right, known)
            .or_else(|| match comparison {
                Comparison::Within => None,
                _ => self.compares(right, comparison.turned(), left, known),
            })?;
        Some(truth != denied)
    }

    /// The comparison with the value, or its length, on the left; for `in` on either side.
    fn compares(
        &mut self,
        left: Node<'t>,
        comparison: Comparison,
        right: Node<'t>,
        known: &Known<'_>,
    ) -> Option<bool> {
        if comparison == Comparison::Within {
            if self.is_environment(right) {
                // `"JWT_SECRET" in os.environ`, or `name in process.env` for the names of a list.
                let is_setting = match self.text_of(left) {
                    Some(name) => name == known.setting,
                    None => self.is_one_of_names(left, known),
                };
                let found = is_setting.then(|| known.in_environment())??;
                return Some(found != Seen::Missing);
            }
            return match self.seen(left, known, 0) {
                Some(Seen::Text(value)) => Some(self.texts_of(right)?.contains(&value)),
                Some(Seen::Missing) => None,
                None => {
                    let part = self.text_of(left)?;
                    match self.seen(right, known, 0)? {
                        Seen::Text(value) => Some(value.contains(&part)),
                        Seen::Missing => None,
                    }
                }
            };
        }
        if let Some(length) = self.length(left, known) {
            let Some(Lit::Int(other)) = self.literal_of(right) else {
                return None;
            };
            return comparison.holds(length, other);
        }
        if comparison != Comparison::Equal {
            return None;
        }
        let seen = self.seen(left, known, 0)?;
        match (seen, self.literal_of(right)?) {
            (Seen::Missing, Lit::Null) => Some(true),
            (Seen::Missing, _) | (Seen::Text(_), Lit::Null) => Some(false),
            (Seen::Text(value), Lit::Str(other)) => Some(value == other),
            _ => None,
        }
    }

    /// The length of the value: `value.length`, `len(value)`.
    fn length(&mut self, node: Node<'t>, known: &Known<'_>) -> Option<i64> {
        let node = unwrap_expr(node);
        let holder = match node.kind() {
            "member_expression" if self.name(node)? == "length" => {
                node.child_by_field_name("object")?
            }
            "call" if self.name(super::callee(node)?)? == "len" => match arg_at(node, 0) {
                ArgFound::Found(a) => a,
                _ => return None,
            },
            _ => return None,
        };
        match self.seen(holder, known, 0)? {
            Seen::Text(value) => i64::try_from(value.chars().count()).ok(),
            Seen::Missing => None,
        }
    }

    /// `value.startsWith("...")`, `WEAK.includes(value)`, `WEAK.has(value)`.
    fn asked_of_text(&mut self, call: Node<'t>, known: &Known<'_>) -> Option<bool> {
        let callee = super::callee(call)?;
        let object = callee.child_by_field_name("object")?;
        let method = self.name(callee)?;
        let ArgFound::Found(argument) = arg_at(call, 0) else {
            return None;
        };
        if let Some(seen) = self.seen(object, known, 0) {
            let Seen::Text(value) = seen else {
                return None;
            };
            let parts = match self.text_of(argument) {
                Some(part) => vec![part],
                None => self.texts_of(argument)?,
            };
            let holds: fn(&str, &str) -> bool = match method.as_str() {
                "startsWith" | "startswith" => |value, part| value.starts_with(part),
                "endsWith" | "endswith" => |value, part| value.ends_with(part),
                "includes" => |value, part| value.contains(part),
                _ => return None,
            };
            return Some(parts.iter().any(|part| holds(&value, part)));
        }
        if !matches!(method.as_str(), "includes" | "has") {
            return None;
        }
        match self.seen(argument, known, 0)? {
            Seen::Text(value) => Some(self.texts_of(object)?.contains(&value)),
            Seen::Missing => None,
        }
    }

    /// `NAMES.every((name) => process.env[name])`, `any(not os.getenv(name) for name in NAMES)`:
    /// one element of the list is the setting.
    fn asked_of_each(
        &mut self,
        call: Node<'t>,
        known: &Known<'_>,
        condition: &Condition<'t>,
        depth: usize,
    ) -> Option<bool> {
        if known.is_set {
            return None;
        }
        let callee = super::callee(call)?;
        // The outcome for one element that decides for all of them.
        let deciding = match self.name(callee)?.as_str() {
            "every" | "all" => false,
            "some" | "any" => true,
            _ => return None,
        };
        let holder = call.child_by_field_name("arguments")?;
        let element = match holder.kind() {
            "generator_expression" => holder,
            _ => first_named(holder)?,
        };
        let body = unwrap_expr(element.child_by_field_name("body")?);
        let truth = self.outcome(body, known, condition, depth + 1);
        (truth.about && truth.truth == Some(deciding)).then_some(deciding)
    }

    // -----------------------------------------------------------------------------------------
    // Values

    /// What the expression finds where the setting is read. None when it reads something else.
    fn seen(&mut self, node: Node<'t>, known: &Known<'_>, depth: usize) -> Option<Seen> {
        if depth > MAX_READ_DEPTH {
            self.w.hit_bound();
            return None;
        }
        if !self.w.spend(1) {
            return None;
        }
        let node = unwrap_expr(node);
        let value = || Seen::Text(known.text.to_string());
        if known.is_set {
            let is_read = self
                .read(node, depth)
                .is_some_and(|r| r.name == known.setting);
            let is_member = matches!(node.kind(), "member_expression" | "attribute");
            return (is_read || (is_member && self.is_value(node, known, depth))).then(value);
        }
        match node.kind() {
            "member_expression" | "subscript_expression" | "attribute" | "subscript" => {
                let object = node
                    .child_by_field_name("object")
                    .or_else(|| node.child_by_field_name("value"))?;
                if !self.is_environment(object) {
                    return self.is_value(node, known, depth).then(value);
                }
                let is_setting = match self.name(node) {
                    Some(name) => name == known.setting,
                    // `process.env[name]`, for the names of a list.
                    None => {
                        let key = node
                            .child_by_field_name("index")
                            .or_else(|| node.child_by_field_name("subscript"))?;
                        self.is_one_of_names(key, known)
                    }
                };
                is_setting.then(|| known.in_environment())?
            }
            "call_expression" | "call" => {
                if self.is_reader(node) {
                    return self.seen_by_reader(node, known);
                }
                let callee = super::callee(node)?;
                let method = self.name(callee)?;
                let object = callee.child_by_field_name("object");
                let changed: fn(&str) -> String = match method.as_str() {
                    "trim" | "strip" => |t| t.trim().to_string(),
                    "toLowerCase" | "lower" | "casefold" => str::to_lowercase,
                    "toUpperCase" | "upper" => str::to_uppercase,
                    _ if self.converts(callee) => str::to_string,
                    _ => return None,
                };
                let seen = match object.and_then(|o| self.seen(o, known, depth + 1)) {
                    Some(seen) => seen,
                    None => match arg_at(node, 0) {
                        ArgFound::Found(a) => self.seen(a, known, depth + 1)?,
                        _ => return None,
                    },
                };
                Some(match seen {
                    Seen::Text(t) => Seen::Text(changed(&t)),
                    Seen::Missing => Seen::Missing,
                })
            }
            "binary_expression" | "boolean_operator"
                if self.is_operator(node, &["||", "??", "or"]) =>
            {
                match self.seen(node.child_by_field_name("left")?, known, depth + 1)? {
                    Seen::Text(t) if !t.is_empty() => Some(Seen::Text(t)),
                    _ => {
                        let other = self.text_of(node.child_by_field_name("right")?)?;
                        Some(Seen::Text(other))
                    }
                }
            }
            "identifier" => {
                let name = self.name(node)?;
                let at = node.start_byte();
                let is_given = |(p, f): &(String, Range<usize>)| *p == name && f.contains(&at);
                if known.parameters.iter().any(is_given) {
                    return Some(value());
                }
                if self.is_plain_read(node, known, depth) {
                    return Some(Seen::Missing);
                }
                self.is_value(node, known, depth).then(value)
            }
            _ => None,
        }
    }

    /// Does the name or member stand for the value itself, and not for something else of that
    /// name? What a request sends is called `password` too.
    fn is_value(&mut self, node: Node<'t>, known: &Known<'_>, depth: usize) -> bool {
        let Some(name) = self.name(node).filter(|n| known.names.contains(n)) else {
            return false;
        };
        if node.kind() == "identifier" {
            return self.is_bound_to_value(node, known, depth);
        }
        // A name of several words that the setting has too says enough: `settings.jwt_secret`.
        let (name, setting) = (normalize_name(&name), normalize_name(known.setting));
        if name.contains('_') && setting.ends_with(&name) {
            return true;
        }
        let object = node
            .child_by_field_name("object")
            .or_else(|| node.child_by_field_name("value"))
            .map(unwrap_expr);
        object.is_some_and(|object| match object.kind() {
            "this" => true,
            "identifier" => {
                let at = object.start_byte();
                let object_name = text(object, self.w.src());
                matches!(object_name.as_ref(), "self" | "cls")
                    || known
                        .holders
                        .iter()
                        .any(|(p, f)| *p == object_name && f.contains(&at))
                    || self
                        .bound_around(object)
                        .is_some_and(|sites| sites.is_empty())
            }
            _ => false,
        })
    }

    /// Does the variable get its value where the setting is read? One that a function around it
    /// binds to something else, as a parameter or from a request, does not.
    fn is_bound_to_value(&mut self, variable: Node<'t>, known: &Known<'_>, depth: usize) -> bool {
        let Some(sites) = self.bound_around(variable) else {
            return false;
        };
        if sites.is_empty() {
            return true;
        }
        for site in sites {
            let Some(parent) = self.w.parent(site) else {
                continue;
            };
            let value = match parent.kind() {
                "variable_declarator" => parent.child_by_field_name("value"),
                "assignment" | "assignment_expression" => parent.child_by_field_name("right"),
                // `const { JWT_SECRET = "..." } = process.env`
                "object_assignment_pattern" | "assignment_pattern" => Some(parent),
                _ => None,
            };
            let Some(value) = value.filter(|v| v.id() != variable.id()) else {
                continue;
            };
            let within = |inner: &Range<usize>, outer: &Range<usize>| {
                outer.start <= inner.start && inner.end <= outer.end
            };
            let range = value.byte_range();
            if within(&known.whole, &range)
                || within(&range, &known.whole)
                || matches!(self.seen(value, known, depth + 1), Some(Seen::Text(_)))
            {
                return true;
            }
        }
        false
    }

    /// The places that bind the name of `variable` in the innermost function around it that
    /// declares the name; none when it is a name of the module. None when a bound was hit.
    fn bound_around(&mut self, variable: Node<'t>) -> Option<Vec<Node<'t>>> {
        let sites = self.binding_sites(variable)?;
        let at = variable.byte_range();
        let mut innermost: Option<Range<usize>> = None;
        let mut around = Vec::new();
        for site in sites {
            // Parameters lie in the node of their function too.
            let mut cur = site;
            let function = loop {
                if !self.w.spend(1) {
                    return None;
                }
                match self.w.parent(cur) {
                    Some(parent) if is_function(parent.kind()) => break Some(parent.byte_range()),
                    Some(parent) => cur = parent,
                    None => break None,
                }
            };
            let Some(function) = function.filter(|f| f.start <= at.start && at.end <= f.end) else {
                continue;
            };
            // In JavaScript an assignment declares nothing.
            let declares = self
                .w
                .parent(site)
                .is_none_or(|p| p.kind() != "assignment_expression");
            if declares && innermost.as_ref().is_none_or(|i| function.len() < i.len()) {
                innermost = Some(function.clone());
            }
            around.push((function, site));
        }
        let Some(innermost) = innermost else {
            return Some(Vec::new());
        };
        around.retain(|(function, _)| function.len() <= innermost.len());
        Some(around.into_iter().map(|(_, site)| site).collect())
    }

    /// What a function that reads settings finds: nothing, or the default it is given.
    fn seen_by_reader(&mut self, call: Node<'t>, known: &Known<'_>) -> Option<Seen> {
        let is_setting = match self.asked_name(call) {
            Some(read) => read.name == known.setting,
            None => match arg_at(call, 0) {
                ArgFound::Found(name) => self.is_one_of_names(name, known),
                _ => false,
            },
        };
        if !is_setting {
            return None;
        }
        match arg_at(call, 1) {
            ArgFound::Found(other) if !known.itself.get() => Some(Seen::Text(self.text_of(other)?)),
            _ => known.in_environment(),
        }
    }

    /// Does the variable hold what the environment says, without the text? Where it gets the text
    /// later on, it does so up to that place.
    fn is_plain_read(&mut self, variable: Node<'t>, known: &Known<'_>, depth: usize) -> bool {
        let Some(sites) = self.binding_sites(variable) else {
            return false;
        };
        let mut plain = false;
        for site in sites {
            if site.start_byte() >= variable.start_byte() {
                break;
            }
            let Some(parent) = self.w.parent(site) else {
                return false;
            };
            let value = match parent.kind() {
                "variable_declarator" => parent.child_by_field_name("value"),
                "assignment" | "assignment_expression" => parent.child_by_field_name("right"),
                "object_pattern" if self.takes_from_environment(parent) => {
                    plain = self.name(site).is_some_and(|n| n == known.setting);
                    continue;
                }
                _ => return false,
            };
            plain = value.is_some_and(|v| {
                v.id() != variable.id()
                    && unwrap_expr(v).kind() != "identifier"
                    && self.seen(v, known, depth + 1) == Some(Seen::Missing)
            });
        }
        plain
    }

    /// Is `name` one of the names in a list of which the setting is one: the variable of a loop
    /// over `["JWT_SECRET", "PORT"]`, or the parameter of a function that a method of the list
    /// calls for each of them?
    fn is_one_of_names(&mut self, name: Node<'t>, known: &Known<'_>) -> bool {
        let Some(list) = self.list_behind(unwrap_expr(name)) else {
            return false;
        };
        if let Some(names) = self.texts_of(list) {
            return names.iter().any(|n| n == known.setting);
        }
        // The list is a parameter: `requireAll(["JWT_SECRET", "PORT"])`.
        let given = self.arguments_for(list);
        given.into_iter().any(|list| {
            self.texts_of(list)
                .is_some_and(|names| names.iter().any(|n| n == known.setting))
        })
    }

    /// What the innermost loop, comprehension or function around `name` that binds it runs over.
    fn list_behind(&mut self, name: Node<'t>) -> Option<Node<'t>> {
        if name.kind() != "identifier" {
            return None;
        }
        let at = name.start_byte();
        let mut nearest: Option<(usize, Option<Node<'t>>)> = None;
        for site in binding_positions(self.w, name, MAX_BINDING_POSITIONS)? {
            let Some((holder, list)) = self.runs_over(site) else {
                continue;
            };
            let range = holder.byte_range();
            if range.contains(&at) && nearest.is_none_or(|(size, _)| range.len() < size) {
                nearest = Some((range.len(), list));
            }
        }
        nearest?.1
    }

    /// The loop, comprehension or function that binds the variable at `site`, and what it runs
    /// over when that is shown.
    fn runs_over(&mut self, site: Node<'t>) -> Option<(Node<'t>, Option<Node<'t>>)> {
        let parent = self.w.parent(site)?;
        match parent.kind() {
            "for_in_statement" | "for_statement" if super::is_in(parent, "left", site) => {
                Some((parent, parent.child_by_field_name("right")))
            }
            "for_in_clause" if super::is_in(parent, "left", site) => {
                Some((self.w.parent(parent)?, parent.child_by_field_name("right")))
            }
            _ => {
                let (function, at) = self.parameter_at(site)?;
                let call = self
                    .w
                    .parent(function)
                    .filter(|list| at == 0 && list.kind() == "arguments")
                    .and_then(|list| self.w.parent(list))
                    .filter(|call| super::is_argument(*call, 0, function));
                let method = call.and_then(super::callee).filter(|callee| {
                    self.name(*callee)
                        .is_some_and(|n| FOR_EACH.contains(&n.as_str()))
                });
                Some((
                    function,
                    method.and_then(|m| m.child_by_field_name("object")),
                ))
            }
        }
    }

    /// The function whose parameter stands at `site`, and the position of that parameter among
    /// those that a call gives.
    fn parameter_at(&mut self, site: Node<'t>) -> Option<(Node<'t>, usize)> {
        let mut cur = site;
        // The parameter, with its type or default between.
        for _ in 0..2 {
            let parent = self.w.parent(cur)?;
            if is_function(parent.kind()) {
                return super::is_in(parent, "parameter", cur).then_some((parent, 0));
            }
            if matches!(parent.kind(), "formal_parameters" | "parameters") {
                let at = self.taken(parent).iter().position(|p| p.id() == cur.id())?;
                return Some((self.w.parent(parent)?, at));
            }
            cur = parent;
        }
        None
    }

    /// The parameters of a list that a call gives a value: not the object of a method.
    fn taken(&mut self, parameters: Node<'t>) -> Vec<Node<'t>> {
        let mut taken = self.children(parameters).unwrap_or_default();
        taken.retain(|p| !matches!(text(*p, self.w.src()).as_ref(), "self" | "cls"));
        taken
    }

    /// What the calls of its function give the parameter that `variable` names.
    fn arguments_for(&mut self, variable: Node<'t>) -> Vec<Node<'t>> {
        let variable = unwrap_expr(variable);
        if variable.kind() != "identifier" {
            return Vec::new();
        }
        let sites = self.bound_around(variable).unwrap_or_default();
        let [site] = sites.as_slice() else {
            return Vec::new();
        };
        let Some((function, at)) = self.parameter_at(*site) else {
            return Vec::new();
        };
        let calls = self.calls_of(function).unwrap_or_default().into_iter();
        calls
            .filter_map(|call| match arg_at(call, at) {
                ArgFound::Found(argument) => Some(argument),
                _ => None,
            })
            .collect()
    }

    /// The value a name is given at the one place that gives it one.
    fn value_of(&mut self, node: Node<'t>) -> Node<'t> {
        let node = unwrap_expr(node);
        if node.kind() != "identifier" {
            return node;
        }
        let Some(sites) = self.binding_sites(node) else {
            return node;
        };
        let [site] = sites.as_slice() else {
            return node;
        };
        let value = self.w.parent(*site).and_then(|p| match p.kind() {
            "variable_declarator" => p.child_by_field_name("value"),
            "assignment" => p.child_by_field_name("right"),
            _ => None,
        });
        value.map_or(node, unwrap_expr)
    }

    fn literal_of(&mut self, node: Node<'t>) -> Option<Lit> {
        let value = self.value_of(node);
        literal(value, self.w.src(), self.w.lang())
    }

    fn text_of(&mut self, node: Node<'t>) -> Option<String> {
        match self.literal_of(node)? {
            Lit::Str(text) => Some(text),
            _ => None,
        }
    }

    /// The texts in a list, tuple or set, also behind a name and in the call that makes a set of
    /// them.
    fn texts_of(&mut self, node: Node<'t>) -> Option<Vec<String>> {
        let mut value = self.value_of(node);
        if matches!(value.kind(), "call" | "new_expression")
            && matches!(
                self.name(super::callee(value)?)?.as_str(),
                "Set" | "set" | "frozenset"
            )
        {
            let ArgFound::Found(argument) = arg_at(value, 0) else {
                return None;
            };
            value = self.value_of(argument);
        }
        if !self.w.spend(value.named_child_count()) {
            return None;
        }
        let elements = list_elements(value)?;
        let (src, lang) = (self.w.src(), self.w.lang());
        let texts = elements
            .into_iter()
            .filter_map(|e| string_literal(e, src, lang));
        Some(texts.map(|t| t.value).collect())
    }

    // -----------------------------------------------------------------------------------------
    // Where the value and what was found about it go

    /// The parameters of functions of the file that are given the value: by a call, or by a
    /// decorator that names the setting (`@field_validator("jwt_secret")`).
    fn parameters_given(
        &mut self,
        known: &Known<'_>,
        checks: &Checks<'t>,
    ) -> Vec<(String, Range<usize>)> {
        let mut out = Vec::new();
        for name in known.names {
            for function in checks.decorated.get(name).into_iter().flatten() {
                if !self.w.spend(1) {
                    return out;
                }
                let list = function.child_by_field_name("parameters");
                let named = list.map(named_children).unwrap_or_default();
                // The first one is the class or the object.
                for parameter in named.into_iter().skip(1) {
                    if let Some(name) = self.parameter_name(parameter) {
                        out.push((name, function.byte_range()));
                    }
                }
            }
            let Some(places) = occurrences_of(self.w, name.as_bytes(), MAX_USES) else {
                continue;
            };
            for place in places {
                out.extend(self.parameter_given(place.node));
            }
        }
        out
    }

    /// The parameter that a call gives the value at `node` to.
    fn parameter_given(&mut self, node: Node<'t>) -> Option<(String, Range<usize>)> {
        let mut cur = node;
        for _ in 0..MAX_CLIMB {
            if !self.w.spend(1) {
                return None;
            }
            let parent = self.w.parent(cur)?;
            let is_member = |field| super::is_in(parent, field, cur);
            match parent.kind() {
                kind if is_wrapper(kind) => cur = parent,
                "member_expression" if is_member("property") => cur = parent,
                "attribute" if is_member("attribute") => cur = parent,
                "arguments" | "argument_list" => {
                    let callee = super::callee(self.w.parent(parent)?)?;
                    let Some(Called::Functions(functions)) = functions_called(self.w, callee)
                    else {
                        return None;
                    };
                    let [function] = functions.as_slice() else {
                        return None;
                    };
                    let given = self.children(parent)?;
                    let at = given.iter().position(|a| a.id() == cur.id())?;
                    let parameter = match function.child_by_field_name("parameters") {
                        Some(list) => self.taken(list).into_iter().nth(at)?,
                        None => function
                            .child_by_field_name("parameter")
                            .filter(|_| at == 0)?,
                    };
                    return Some((self.parameter_name(parameter)?, function.byte_range()));
                }
                _ => return None,
            }
        }
        self.w.hit_bound();
        None
    }

    /// The name of a parameter that is one: not that of a pattern.
    fn parameter_name(&self, parameter: Node<'t>) -> Option<String> {
        let name = match parameter.kind() {
            "required_parameter" | "optional_parameter" => {
                parameter.child_by_field_name("pattern")?
            }
            "assignment_pattern" => parameter.child_by_field_name("left")?,
            "default_parameter" | "typed_default_parameter" => {
                parameter.child_by_field_name("name")?
            }
            "typed_parameter" => first_named(parameter)?,
            _ => parameter,
        };
        (name.kind() == "identifier").then(|| self.name(name))?
    }

    /// Does the condition ask for a variable that keeps what a test about the setting found:
    /// a list of problems that is not empty, a flag that was turned over, the names of a list that
    /// are not set?
    fn keeps_problem(&mut self, condition: &Condition<'t>, known: &Known<'_>) -> bool {
        let Some(variable) = self.asked_variable(condition.test, condition.wanted) else {
            return false;
        };
        let found = self.value_of(variable);
        if found.id() != variable.id() && self.holds_missing(found, known) {
            return true;
        }
        let Some(here) = function_around(self.w, variable) else {
            return false;
        };
        let here = here.map(|f| f.id());
        let key = text(variable, self.w.src()).into_owned();
        let Some(places) = occurrences_of(self.w, key.as_bytes(), MAX_USES) else {
            return false;
        };
        places.into_iter().any(|place| {
            self.kept_at(place.node).is_some_and(|site| {
                function_around(self.w, site).map(|f| f.map(|f| f.id())) == Some(here)
                    && self.reached(site, End::Replaced, known, false) == Reached::Yes
            })
        })
    }

    /// The variable that a test asks to hold something: `problems`, `problems.length`,
    /// `problems.length > 0`, `len(problems)`; or, when it is not wanted, a flag (`!ok`).
    fn asked_variable(&mut self, test: Node<'t>, wanted: bool) -> Option<Node<'t>> {
        let mut test = unwrap_expr(test);
        let mut wanted = wanted;
        for _ in 0..MAX_READ_DEPTH {
            let inner = match test.kind() {
                "not_operator" => test.child_by_field_name("argument")?,
                "unary_expression" if self.is_operator(test, &["!"]) => {
                    test.child_by_field_name("argument")?
                }
                "binary_expression" => {
                    let zero = test.child_by_field_name("right")?;
                    let zero = literal(zero, self.w.src(), self.w.lang())?;
                    let turned = self.is_operator(test, &["===", "=="]);
                    let is_read = turned || self.is_operator(test, &[">", "!==", "!="]);
                    if !is_read || !matches!(zero, Lit::Int(0) | Lit::Bool(false)) {
                        return None;
                    }
                    wanted ^= turned;
                    test = unwrap_expr(test.child_by_field_name("left")?);
                    continue;
                }
                "comparison_operator" => {
                    let operator = test.child_by_field_name("operators")?;
                    let sides = self.children(test)?;
                    let [length, zero] = sides.as_slice() else {
                        return None;
                    };
                    match text(operator, self.w.src()).as_ref() {
                        ">" | "!=" => {}
                        "==" => wanted = !wanted,
                        _ => return None,
                    }
                    if literal(*zero, self.w.src(), self.w.lang()) != Some(Lit::Int(0)) {
                        return None;
                    }
                    test = unwrap_expr(*length);
                    continue;
                }
                "member_expression" => {
                    if !wanted || !matches!(self.name(test)?.as_str(), "length" | "size") {
                        return None;
                    }
                    test = unwrap_expr(test.child_by_field_name("object")?);
                    continue;
                }
                "call" if wanted && self.name(super::callee(test)?)? == "len" => {
                    match arg_at(test, 0) {
                        ArgFound::Found(a) => {
                            test = unwrap_expr(a);
                            continue;
                        }
                        _ => return None,
                    }
                }
                "identifier" => return Some(test),
                _ => return None,
            };
            wanted = !wanted;
            test = unwrap_expr(inner);
        }
        None
    }

    /// The call or assignment that puts something into the variable at `name`:
    /// `problems.push(...)`, `ok = false`.
    fn kept_at(&self, name: Node<'t>) -> Option<Node<'t>> {
        let parent = self.w.parent(name)?;
        match parent.kind() {
            "member_expression" | "attribute" if super::is_in(parent, "object", name) => {
                let puts = matches!(
                    self.name(parent)?.as_str(),
                    "push" | "unshift" | "append" | "add" | "extend"
                );
                let call = self.w.parent(parent)?;
                (puts && super::is_in(call, "function", parent)).then_some(call)
            }
            "assignment"
            | "assignment_expression"
            | "augmented_assignment"
            | "augmented_assignment_expression"
                if super::is_in(parent, "left", name) =>
            {
                Some(parent)
            }
            _ => None,
        }
    }

    /// Does the value of a variable hold the names of settings that are missing, this one among
    /// them: `NAMES.filter((name) => !process.env[name])`, `[n for n in NAMES if n not in
    /// os.environ]`?
    fn holds_missing(&mut self, value: Node<'t>, known: &Known<'_>) -> bool {
        if !matches!(
            value.kind(),
            "call_expression" | "list_comprehension" | "set_comprehension"
        ) {
            return false;
        }
        let mut stack = vec![value];
        for _ in 0..MAX_TEST_NODES {
            let Some(node) = stack.pop() else {
                return false;
            };
            let Some(children) = self.children(node) else {
                return false;
            };
            // `name not in os.environ`
            if node.kind() == "comparison_operator"
                && let [name, environment] = children.as_slice()
                && self.is_environment(*environment)
            {
                return !known.itself.get() && self.is_one_of_names(*name, known);
            }
            if matches!(
                node.kind(),
                "subscript_expression" | "subscript" | "call" | "call_expression"
            ) && node.id() != value.id()
                && self.seen(node, known, 0) == Some(Seen::Missing)
            {
                return true;
            }
            stack.extend(children);
        }
        self.w.hit_bound();
        false
    }
}
