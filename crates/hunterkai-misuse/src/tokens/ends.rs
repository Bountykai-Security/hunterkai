//! What a function does for a caller whose token is verified, and what for anybody else.
//!
//! A test of the token before its verification (`if (claims.iss !== ISSUER) return deny()`) is
//! harmless as long as the function goes on for nobody whose token is not verified. So the
//! places where it may go on, its *ends*, are read: the values it returns, the calls that hand
//! control on (`next()`), and what it does before it ends without a value.
//!
//! A caller who brings no token, or one whose token fails, may go on as nobody
//! (`if (!claims) return next();`), as long as the code tells them apart from the others: it
//! leaves something behind for a verified caller (`req.member = ...`) or ends in another way.

use hunterkai_parse::Node;

use crate::bindings::{Bound, Parameter, argument_index, bindings_of};
use crate::names::normalize_name;
use crate::settings::leaves;
use crate::syntax::{Lit, literal, name_of, named_children, text, unwrap_expr};
use crate::tokens::order::{
    Check, MAX_CLIMB, Reading, inside, operator, short_circuits, statements,
};
use crate::tokens::{callee_name, is_call};
use crate::value_uses::is_function;

/// What a value says about the caller it is given for. One that may be either counts as the
/// later of the two.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Outcome {
    /// Nothing, `false` or an error.
    Refused,
    /// It depends on the verification of the token.
    Verified,
    /// Anything else.
    Open,
}

/// The variables already read for one value, by scope and name.
type Read = Vec<(Option<usize>, String)>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EndKind {
    /// It gives a value back, or hands control or a value to a function it was given.
    Gives,
    /// It leaves a value on an object that outlives it.
    Leaves,
    /// It calls a function for what that does.
    Acts,
    /// It returns without a value.
    Stops,
}

#[derive(Clone, Copy, Debug)]
struct End<'t> {
    kind: EndKind,
    /// The value, the call or the assignment; the statement when there is no value.
    node: Node<'t>,
    /// The value given, or left behind.
    value: Node<'t>,
    outcome: Outcome,
}

/// The function whose ends are read.
#[derive(Clone, Copy)]
struct Scope<'t> {
    function: Node<'t>,
    /// It verifies the token itself; otherwise another method does, or nobody that is seen.
    verifies: bool,
    /// It makes the object that it is a method of.
    constructs: bool,
}

impl<'t> Reading<'_, '_, 't> {
    /// Does the function go on anywhere after the first of these tests, all of them in the
    /// function `around`, for a token that is not verified?
    pub(super) fn goes_on_unverified(
        &mut self,
        around: Option<Node<'t>>,
        tests: &[Node<'t>],
    ) -> bool {
        let Some(from) = tests.iter().map(|t| t.start_byte()).min() else {
            return false;
        };
        // Code of the module is run by nobody's token.
        let Some(function) = around else {
            return false;
        };
        let name = function.child_by_field_name("name");
        let name = name.map(|n| text(n, self.w.src()).into_owned());
        let scope = Scope {
            function,
            verifies: self.holds_check(function),
            constructs: matches!(name.as_deref(), Some("__init__" | "constructor")),
        };
        let body = function.child_by_field_name("body").unwrap_or(function);
        if !matches!(body.kind(), "block" | "statement_block") {
            // The value of an arrow function or a `lambda` is what it returns.
            return self.outcome(body, &mut Read::new(), 0) == Outcome::Open
                && (scope.verifies || !self.is_key_lookup(body));
        }
        let ends = self.ends(body);
        // Where nothing is verified, the function has to give the key: a decision alone is no
        // way to find one.
        if self.same.is_empty() && !ends.iter().any(|e| self.is_key_lookup(e.value)) {
            return true;
        }
        let (mut verified, mut others) = (Vec::new(), Vec::new());
        for end in ends {
            if end.outcome == Outcome::Verified || self.is_verified_at(end.node) {
                verified.push(end);
            } else if end.outcome == Outcome::Open && end.node.end_byte() > from {
                others.push(end);
            }
        }
        let answers: Vec<End<'t>> = verified.into_iter().filter(|e| self.is_answer(e)).collect();
        if others
            .into_iter()
            .any(|e| !self.is_harmless(&e, &scope, &answers))
        {
            return true;
        }
        // A function that only fails or ends says that the caller is verified by ending.
        scope.verifies
            && answers.is_empty()
            && !statements(body).last().is_some_and(|s| leaves(*s))
            && !self.verifies(body, 0)
    }

    // -----------------------------------------------------------------------------------------
    // The ends of a function

    fn ends(&mut self, body: Node<'t>) -> Vec<End<'t>> {
        let mut out = Vec::new();
        // Each node, with whether it stands in a function inside this one that verifies nothing.
        let mut stack = vec![(body, false)];
        while let Some((n, inner)) = stack.pop() {
            if !self.w.spend(1) {
                return out;
            }
            let end = match n.kind() {
                // What such a function returns goes to whoever calls it.
                "return_statement" | "yield" | "yield_expression" if !inner => {
                    Some(self.end_of_return(n))
                }
                "assignment" | "assignment_expression" => self.end_of_assignment(n),
                k if is_call(k) => self.end_of_call(n),
                _ => None,
            };
            out.extend(end);
            let mut inner = inner;
            if is_function(n.kind()) {
                inner = !self.holds_check(n);
                let value = n
                    .child_by_field_name("body")
                    .filter(|b| !inner && !matches!(b.kind(), "block" | "statement_block"));
                if let Some(value) = value {
                    out.push(self.end_with(EndKind::Gives, value, value));
                }
            }
            stack.extend(named_children(n).into_iter().map(|c| (c, inner)));
        }
        out
    }

    fn end_with(&mut self, kind: EndKind, node: Node<'t>, value: Node<'t>) -> End<'t> {
        End {
            kind,
            node,
            value,
            outcome: self.outcome(value, &mut Read::new(), 0),
        }
    }

    fn end_of_return(&mut self, statement: Node<'t>) -> End<'t> {
        let value = named_children(statement).first().copied();
        match value.filter(|v| !self.is_null(*v)) {
            Some(v) => self.end_with(EndKind::Gives, v, v),
            None => End {
                kind: EndKind::Stops,
                node: statement,
                value: statement,
                outcome: Outcome::Open,
            },
        }
    }

    /// `req.member = ...`
    fn end_of_assignment(&mut self, assignment: Node<'t>) -> Option<End<'t>> {
        let left = assignment.child_by_field_name("left")?;
        let right = assignment.child_by_field_name("right")?;
        let member = matches!(
            left.kind(),
            "attribute" | "member_expression" | "subscript" | "subscript_expression"
        );
        member.then(|| self.end_with(EndKind::Leaves, assignment, right))
    }

    fn end_of_call(&mut self, call: Node<'t>) -> Option<End<'t>> {
        if self.holds_check(call) {
            // The calls inside it are read by themselves. A callback that is not written out here
            // takes the outcome of the check (`jwt.verify(token, key, done)`).
            let check = self.checks_in(call).find(|c| c.call.id() == call.id())?;
            let callback = named_children(call.child_by_field_name("arguments")?)
                .last()
                .copied()?;
            let handed = match unwrap_expr(callback).kind() {
                "identifier" => !check.throws,
                "member_expression" | "call_expression" => check.reported,
                _ => false,
            };
            return handed.then_some(End {
                kind: EndKind::Gives,
                node: call,
                value: call,
                outcome: Outcome::Verified,
            });
        }
        if let Some(outcome) = self.hands_on(call, &mut Read::new(), 0) {
            return Some(End {
                kind: EndKind::Gives,
                node: call,
                value: call,
                outcome,
            });
        }
        if !self.stands_alone(call) {
            return None;
        }
        let name = callee_name(self.w, call).map(|n| normalize_name(&n));
        if name.is_some_and(|n| self.tokens.reports.is_match(&n)) {
            return None;
        }
        Some(self.end_with(EndKind::Acts, call, call))
    }

    // -----------------------------------------------------------------------------------------
    // What an end says

    /// Does an end behind the verification show that something is done for a verified caller?
    fn is_answer(&mut self, end: &End<'t>) -> bool {
        match end.kind {
            EndKind::Gives | EndKind::Leaves => true,
            EndKind::Stops => false,
            // `counter.inc("verified")` does nothing for the caller.
            EndKind::Acts => self.works_on_something(end.node),
        }
    }

    /// Is a call made on something the function was given, or with an argument that is not a
    /// literal?
    fn works_on_something(&mut self, call: Node<'t>) -> bool {
        let (src, lang) = (self.w.src(), self.w.lang());
        let args = call.child_by_field_name("arguments");
        let args = args.map(named_children).unwrap_or_default();
        if args.iter().any(|a| literal(*a, src, lang).is_none()) {
            return true;
        }
        let mut root = call;
        for _ in 0..MAX_CLIMB {
            let next = ["function", "object", "value"]
                .iter()
                .find_map(|f| root.child_by_field_name(f));
            match next {
                Some(n) => root = n,
                None => {
                    return root.kind() == "this"
                        || (root.kind() == "identifier"
                            && bindings_of(self.w, root).is_some_and(|b| b.home.is_some()));
                }
            }
        }
        self.w.hit_bound()
    }

    /// Is an end that no verification settles harmless all the same?
    fn is_harmless(&mut self, end: &End<'t>, scope: &Scope<'t>, answers: &[End<'t>]) -> bool {
        match end.kind {
            // Ending without a value is a refusal where a verified caller gets an answer.
            EndKind::Stops if !scope.verifies || !answers.is_empty() => return true,
            EndKind::Stops if self.follows_refusal(end.node) => return true,
            EndKind::Gives if !scope.verifies && self.is_key_lookup(end.node) => return true,
            EndKind::Leaves => {
                let own = end
                    .node
                    .child_by_field_name("left")
                    .is_some_and(|l| self.own_field(l).is_some());
                let decided = self.branches.iter().any(|b| inside(end.node, *b));
                if own && !decided || !self.ends_quietly(end.node, scope.function) {
                    return true;
                }
            }
            EndKind::Acts => {
                let lookup = !scope.verifies && self.is_key_lookup(end.node);
                if scope.constructs || lookup || !self.ends_quietly(end.node, scope.function) {
                    return true;
                }
            }
            _ => {}
        }
        let told_apart = !scope.verifies
            || answers
                .iter()
                .any(|a| a.kind == EndKind::Leaves || !self.is_spelled(a.node, end.node));
        told_apart
            && (self.is_left_out(end.node, scope.function) || self.is_after_failure(end.node))
    }

    /// Does the function end after `place` with no value and no verification? A value it returns
    /// is an end of its own. A function inside it that verifies nothing is read as part of the
    /// statement it stands in.
    fn ends_quietly(&mut self, place: Node<'t>, function: Node<'t>) -> bool {
        let mut part = place;
        for _ in 0..MAX_CLIMB {
            let Some(around) = self.w.parent(part) else {
                return true;
            };
            if around.id() == function.id()
                || is_function(around.kind()) && self.holds_check(around)
            {
                return true;
            }
            let in_order = matches!(
                around.kind(),
                "block" | "statement_block" | "switch_case" | "switch_default"
            );
            let after = named_children(around)
                .into_iter()
                .filter(|s| in_order && s.start_byte() >= part.end_byte());
            for s in after {
                if !self.w.spend(1) {
                    return true;
                }
                if self.verifies(s, 0) || self.awaits_verification(s) {
                    return false;
                }
                match s.kind() {
                    "throw_statement" | "raise_statement" => return false,
                    "return_statement" => {
                        let value = named_children(s).first().copied();
                        return value.is_none_or(|v| self.is_nothing(v));
                    }
                    _ => {}
                }
            }
            part = around;
        }
        self.w.hit_bound()
    }

    /// Does a refusal stand before the statement in its block (`res.sendStatus(401); return;`)?
    fn follows_refusal(&mut self, statement: Node<'t>) -> bool {
        let block = self.w.parent(statement);
        block.is_some_and(|b| {
            named_children(b)
                .into_iter()
                .take_while(|s| s.id() != statement.id())
                .any(|s| self.is_refusal(s))
        })
    }

    // -----------------------------------------------------------------------------------------
    // What a value says

    fn is_null(&self, value: Node<'t>) -> bool {
        literal(value, self.w.src(), self.w.lang()) == Some(Lit::Null)
    }

    /// What a value says about the caller. `read` holds the variables already looked at.
    fn outcome(&mut self, value: Node<'t>, read: &mut Read, depth: usize) -> Outcome {
        if depth > MAX_CLIMB {
            self.w.hit_bound();
            return Outcome::Open;
        }
        if !self.w.spend(1) {
            return Outcome::Open;
        }
        let value = unwrap_expr(value);
        if self.is_nothing(value) {
            return Outcome::Refused;
        }
        if self.verifies(value, 0) {
            return Outcome::Verified;
        }
        let depth = depth + 1;
        let field = |name: &str| value.child_by_field_name(name);
        let parts: Vec<Node<'t>> = match value.kind() {
            "ternary_expression" => ["consequence", "alternative"]
                .into_iter()
                .filter_map(field)
                .collect(),
            "conditional_expression" => match named_children(value).as_slice() {
                [then, _, other] => vec![*then, *other],
                _ => return Outcome::Open,
            },
            "binary_expression" | "boolean_operator" if short_circuits(value) => {
                // `a && b` gives nothing when `a` does.
                let and = matches!(operator(value), Some("&&" | "and"));
                let sides: &[&str] = if and { &["right"] } else { &["left", "right"] };
                sides.iter().filter_map(|s| field(s)).collect()
            }
            "identifier" => return self.outcome_of_variable(value, read, depth),
            // Something read from the verified claims.
            "member_expression" | "attribute" | "subscript_expression" | "subscript" => {
                field("object").or(field("value")).into_iter().collect()
            }
            k if is_call(k) => return self.outcome_of_call(value, read, depth),
            _ if self.is_refusal(value) => return Outcome::Refused,
            _ => return Outcome::Open,
        };
        parts
            .into_iter()
            .map(|v| self.outcome(v, read, depth))
            .max()
            .unwrap_or(Outcome::Open)
    }

    fn outcome_of_variable(
        &mut self,
        variable: Node<'t>,
        read: &mut Read,
        depth: usize,
    ) -> Outcome {
        let Some(bindings) = bindings_of(self.w, variable) else {
            return Outcome::Open;
        };
        let key = (bindings.home, text(variable, self.w.src()).into_owned());
        if read.contains(&key) {
            // Its other values decide.
            return Outcome::Refused;
        }
        read.push(key);
        if bindings.home.is_none() {
            return Outcome::Open;
        }
        bindings
            .sites
            .iter()
            .map(|s| match &s.bound {
                Bound::Nothing => Outcome::Refused,
                Bound::Value(v) | Bound::Field { object: v, .. } => self.outcome(*v, read, depth),
                _ => Outcome::Open,
            })
            .max()
            .unwrap_or(Outcome::Open)
    }

    fn outcome_of_call(&mut self, call: Node<'t>, read: &mut Read, depth: usize) -> Outcome {
        if self.is_refusal(call) || self.passes_error_on(call) {
            Outcome::Refused
        } else if self.awaits_verification(call) {
            Outcome::Verified
        } else {
            self.hands_on(call, read, depth).unwrap_or(Outcome::Open)
        }
    }

    /// Does the value hold the outcome of a verification that runs in a callback, or that a
    /// promise stands for?
    fn awaits_verification(&mut self, value: Node<'t>) -> bool {
        let checks: Vec<Check<'t>> = self.checks_in(value).copied().collect();
        checks
            .into_iter()
            .any(|c| !c.throws || self.is_in_function_of(c.call, value))
    }

    // -----------------------------------------------------------------------------------------
    // Functions that this one was given

    /// What a call hands to a function this one was given, when it hands on control (`next()`)
    /// or a value for the caller (`done(null, member)`, `resolve(member)`).
    fn hands_on(&mut self, call: Node<'t>, read: &mut Read, depth: usize) -> Option<Outcome> {
        let (taker, args) = self.handed_to_parameter(call)?;
        if self.is_refusal(call) {
            return Some(Outcome::Refused);
        }
        let settles = self.settled_by(&taker);
        if settles.is_some_and(|promise| self.is_own_value(promise)) {
            return None;
        }
        match args.as_slice() {
            [] => Some(Outcome::Open),
            [value] if settles.is_some() => Some(self.outcome(*value, read, depth)),
            // No error, and nothing else: `done(null)`.
            [error] => self.is_null(*error).then_some(Outcome::Open),
            [error, value, ..] => self
                .is_null(*error)
                .then(|| self.outcome(*value, read, depth)),
        }
    }

    /// Does the call only hand an error on (`done(failure)`, `next(err)`): the first parameter of
    /// a callback, or what a handler caught?
    fn passes_error_on(&mut self, call: Node<'t>) -> bool {
        let Some((_, args)) = self.handed_to_parameter(call) else {
            return false;
        };
        let [error] = args.as_slice() else {
            return false;
        };
        let error = unwrap_expr(*error);
        if error.kind() != "identifier" {
            return false;
        }
        let Some(bindings) = bindings_of(self.w, error) else {
            return false;
        };
        let root = self.w.unit().parsed.root();
        bindings.sites.iter().any(|s| match &s.bound {
            Bound::Parameter(p) => argument_index(self.w, p) == Some(0),
            Bound::Opaque => root
                .named_descendant_for_byte_range(s.at, s.at)
                .and_then(|n| self.w.parent(n))
                .is_some_and(|p| p.kind() == "catch_clause"),
            _ => false,
        })
    }

    /// The parameter that a call calls, such as the `next` a function was given, and the
    /// arguments of the call.
    fn handed_to_parameter(&mut self, call: Node<'t>) -> Option<(Parameter<'t>, Vec<Node<'t>>)> {
        let function = call.child_by_field_name("function")?;
        if function.kind() != "identifier" {
            return None;
        }
        let args = named_children(call.child_by_field_name("arguments")?);
        let taker = bindings_of(self.w, function)?
            .sites
            .into_iter()
            .find_map(|s| match s.bound {
                Bound::Parameter(p) => Some(p),
                _ => None,
            })?;
        Some((taker, args))
    }

    /// The promise that a parameter fulfils (`new Promise((resolve, reject) => ...)`).
    fn settled_by(&self, parameter: &Parameter<'t>) -> Option<Node<'t>> {
        let built = self.w.parent(self.w.parent(parameter.function)?)?;
        let promise = built.kind() == "new_expression"
            && callee_name(self.w, built).as_deref() == Some("Promise");
        (promise && argument_index(self.w, parameter) == Some(0)).then_some(built)
    }

    /// Is a promise awaited where it is made, or chained, without a verification in it? What it
    /// is fulfilled with stays in the function then (`const key = await new Promise(...)`).
    fn is_own_value(&self, promise: Node<'t>) -> bool {
        let taken = self.w.parent(promise).is_some_and(|p| {
            p.kind() == "await_expression"
                || (p.kind() == "member_expression"
                    && name_of(p, self.w.src(), self.w.lang()).as_deref() == Some("then"))
        });
        taken && !self.holds_check(promise)
    }
}
