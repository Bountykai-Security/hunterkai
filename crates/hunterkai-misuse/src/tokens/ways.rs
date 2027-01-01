//! Which ways through the code pass a verification of the token.
//!
//! A verification that throws is passed by valid tokens only, so the code behind it is safe. It
//! must stand on every way there: not in a loop or in one branch only, and not in a `try` whose
//! handler goes on. A verification that reports to a callback guards the part of the callback
//! that an error does not reach, and one that returns a promise what runs when it is fulfilled.

use hunterkai_parse::Node;

use crate::bindings::{function_around, is_class};
use crate::settings::{conditions_around, leaves};
use crate::syntax::{self, ArgFound, Lit, literal, name_of, named_children, text, unwrap_expr};
use crate::tokens::callee_name;
use crate::tokens::order::{
    Check, MAX_CLIMB, Reading, holds, inside, operator, short_circuits, statements,
};
use crate::value_uses::is_function;

/// A value that a test asks about.
#[derive(Clone, Copy)]
enum Tested<'x> {
    /// The variable of this name.
    Variable(&'x str),
    /// The token, or the whole of what it decodes to.
    Token,
}

impl<'t> Reading<'_, '_, 't> {
    // -----------------------------------------------------------------------------------------
    // Behind a verification

    /// Does the code at `place` run only when the token has been verified?
    pub(super) fn is_verified_at(&mut self, place: Node<'t>) -> bool {
        (0..self.same.len()).any(|i| {
            let check = self.same.get(i).copied();
            check.is_some_and(|c| self.guards(&c, place))
        })
    }

    fn guards(&mut self, check: &Check<'t>, place: Node<'t>) -> bool {
        if !self.w.spend(1) {
            return false;
        }
        if inside(place, check.call) {
            self.is_after_error_test(place, check.call)
        } else if check.throws {
            self.runs_before(check.call, place)
        } else {
            self.is_fulfilled(place, check.call)
        }
    }

    /// Has a verification run on every way to `place`, `check` or one beside it? The part of the
    /// code that holds the check, and not the place, comes before the part with the place, and
    /// lets nobody pass without one.
    fn runs_before(&mut self, check: Node<'t>, place: Node<'t>) -> bool {
        let mut part = check;
        for _ in 0..MAX_CLIMB {
            if !self.w.spend(1) {
                return false;
            }
            let Some(around) = self.w.parent(part) else {
                return false;
            };
            if !inside(place, around) {
                part = around;
                continue;
            }
            let in_order = match around.kind() {
                "module" | "program" | "block" | "statement_block" | "switch_case"
                | "switch_default" => true,
                // The test of a branch runs before the branches.
                "if_statement" | "elif_clause" | "ternary_expression" => {
                    holds(around, "condition", part)
                }
                // The `else` of a `try` runs when its body has not failed.
                "try_statement" => {
                    holds(around, "body", part)
                        && named_children(around)
                            .iter()
                            .any(|c| c.kind() == "else_clause" && inside(place, *c))
                }
                "binary_expression" | "boolean_operator" => short_circuits(around),
                _ => false,
            };
            return in_order && part.end_byte() <= place.start_byte() && self.verifies(part, 0);
        }
        self.w.hit_bound()
    }

    /// Has the token been verified on every way through `node` that reaches its end?
    pub(super) fn verifies(&mut self, node: Node<'t>, depth: usize) -> bool {
        if !self.checks_in(node).any(|c| c.throws) {
            return false;
        }
        if self.checks_in(node).any(|c| c.call.id() == node.id()) {
            return true;
        }
        if depth > MAX_CLIMB {
            return self.w.hit_bound();
        }
        let parts = named_children(node);
        if !self.w.spend(parts.len()) {
            return false;
        }
        let field = |name: &str| node.child_by_field_name(name);
        let depth = depth + 1;
        match node.kind() {
            "if_statement" => {
                if field("condition").is_some_and(|c| self.verifies(c, depth)) {
                    return true;
                }
                let mut cursor = node.walk();
                let mut branches: Vec<Node<'t>> = node
                    .children_by_field_name("alternative", &mut cursor)
                    .collect();
                // Without an `else`, one way goes past the branches.
                let complete = branches.last().is_some_and(|b| b.kind() == "else_clause");
                branches.extend(field("consequence"));
                complete
                    && branches.into_iter().all(|b| {
                        let body = match b.kind() {
                            "elif_clause" => b.child_by_field_name("consequence").unwrap_or(b),
                            _ => b,
                        };
                        statements(body).last().is_some_and(|s| leaves(*s))
                            || self.verifies(body, depth)
                    })
            }
            "ternary_expression" => {
                field("condition").is_some_and(|c| self.verifies(c, depth))
                    || ["consequence", "alternative"]
                        .iter()
                        .all(|side| field(side).is_some_and(|v| self.verifies(v, depth)))
            }
            // `then if test else other`: the grammar names no fields.
            "conditional_expression" => match parts.as_slice() {
                [then, test, other] => {
                    self.verifies(*test, depth)
                        || (self.verifies(*then, depth) && self.verifies(*other, depth))
                }
                _ => false,
            },
            "binary_expression" | "boolean_operator" if short_circuits(node) => {
                field("left").is_some_and(|l| self.verifies(l, depth))
            }
            "try_statement" => {
                let part = |kind: &str| parts.iter().find(|p| p.kind() == kind).copied();
                let tried = [field("body"), part("else_clause")];
                part("finally_clause").is_some_and(|l| self.verifies(l, depth))
                    || (tried.into_iter().flatten().any(|b| self.verifies(b, depth))
                        && handlers(node)
                            .into_iter()
                            .all(|h| leaves(h) || self.verifies(h, depth)))
            }
            // They may not run, or may keep an exception from getting out.
            "for_statement" | "for_in_statement" | "while_statement" | "do_statement"
            | "with_statement" | "switch_statement" | "match_statement" => false,
            // Nor may the body of a comprehension; that of a generator waits for its reader.
            "list_comprehension"
            | "set_comprehension"
            | "dictionary_comprehension"
            | "generator_expression" => false,
            k if is_function(k) || is_class(k) => false,
            _ => parts.into_iter().any(|p| self.verifies(p, depth)),
        }
    }

    /// Does `place` stand in the function that `then` runs once the promise of the verification
    /// is fulfilled (`jwtVerify(...).then(() => ...)`)?
    fn is_fulfilled(&self, place: Node<'t>, call: Node<'t>) -> bool {
        let member = self.w.parent(call).filter(|m| holds(*m, "object", call));
        let Some(chained) = member.and_then(|m| self.called(m)) else {
            return false;
        };
        callee_name(self.w, chained).as_deref() == Some("then")
            && matches!(syntax::arg_at(chained, 0), ArgFound::Found(f) if inside(place, f))
    }

    /// Is `place`, in a callback of the verification, reached only without an error: is the
    /// callback's first parameter turned away on every way there?
    fn is_after_error_test(&mut self, place: Node<'t>, call: Node<'t>) -> bool {
        self.error_parameter(place, call)
            .is_some_and(|(callback, error)| {
                self.is_reached_without(Tested::Variable(&error), place, Some(callback))
            })
    }

    /// The callback of the verification `call` that `place` stands in, and the name of its first
    /// parameter, which holds the error.
    fn error_parameter(&mut self, place: Node<'t>, call: Node<'t>) -> Option<(Node<'t>, String)> {
        // The outermost function between the place and the call.
        let mut callback = None;
        let mut cur = place;
        while let Some(Some(f)) = function_around(self.w, cur)
            && inside(f, call)
        {
            callback = Some(f);
            cur = f;
        }
        let callback = callback?;
        let error = callback.child_by_field_name("parameter").or_else(|| {
            let list = callback.child_by_field_name("parameters")?;
            let first = named_children(list).first().copied()?;
            Some(first.child_by_field_name("pattern").unwrap_or(first))
        })?;
        (error.kind() == "identifier").then(|| (callback, text(error, self.w.src()).into_owned()))
    }

    /// Does `node` stand in a function inside `outer`?
    pub(super) fn is_in_function_of(&mut self, node: Node<'t>, outer: Node<'t>) -> bool {
        matches!(function_around(self.w, node), Some(Some(f)) if inside(f, outer))
    }

    // -----------------------------------------------------------------------------------------
    // Without a token

    /// Is `place` on a way where there is no token to verify: on another branch than the call
    /// that decodes it, in the handler for a token that cannot be decoded, or in the branch for
    /// one without content?
    pub(super) fn is_left_out(&mut self, place: Node<'t>, function: Node<'t>) -> bool {
        let conditions = conditions_around(self.w, place, Some(function)).unwrap_or_default();
        let decoding = self.decoding;
        conditions
            .iter()
            .any(|c| c.others.iter().any(|o| inside(decoding, *o)))
            || self.handles_failed_decoding(place, function)
            || self.is_reached_without(Tested::Token, place, Some(function))
    }

    /// Does `place` stand in a handler of a `try` whose body decodes the token, and neither
    /// tests nor verifies it?
    fn handles_failed_decoding(&mut self, place: Node<'t>, function: Node<'t>) -> bool {
        let Some(tried) = self.tried_before(place, Some(function)) else {
            return false;
        };
        let checks = self.same.iter().map(|c| c.call);
        let mut later = self.tests.iter().copied().chain(checks);
        inside(self.decoding, tried) && !later.any(|n| inside(n, tried))
    }

    /// Is `place` reached because the verification has failed: in the handler (or the `finally`)
    /// of a `try` around it, or where its callback has an error?
    pub(super) fn is_after_failure(&mut self, place: Node<'t>) -> bool {
        let tried = self.tried_before(place, None);
        if tried.is_some_and(|t| self.checks_in(t).any(|c| c.throws)) {
            return true;
        }
        let around: Vec<Node<'t>> = self.checks_around(place).collect();
        for check in around {
            if let Some((callback, error)) = self.error_parameter(place, check) {
                let conditions = conditions_around(self.w, place, Some(callback));
                let conditions = conditions.unwrap_or_default();
                if conditions
                    .iter()
                    .any(|c| self.means_nothing(Tested::Variable(&error), c.test, !c.wanted, 0))
                {
                    return true;
                }
            }
        }
        false
    }

    /// The body of the innermost `try` that has `place` in a handler or its `finally`, up to the
    /// node `within`.
    fn tried_before(&mut self, place: Node<'t>, within: Option<Node<'t>>) -> Option<Node<'t>> {
        let mut part = place;
        for _ in 0..MAX_CLIMB {
            if within.is_some_and(|w| w.id() == part.id()) || !self.w.spend(1) {
                return None;
            }
            let around = self.w.parent(part)?;
            let handles = matches!(
                part.kind(),
                "except_clause" | "except_group_clause" | "catch_clause" | "finally_clause"
            );
            if handles && around.kind() == "try_statement" {
                return around.child_by_field_name("body");
            }
            part = around;
        }
        self.w.hit_bound();
        None
    }

    // -----------------------------------------------------------------------------------------
    // Tests for nothing

    /// Do the conditions around `place` say that the value holds nothing there?
    fn is_reached_without(
        &mut self,
        what: Tested<'_>,
        place: Node<'t>,
        within: Option<Node<'t>>,
    ) -> bool {
        let conditions = conditions_around(self.w, place, within).unwrap_or_default();
        conditions
            .iter()
            .any(|c| self.means_nothing(what, c.test, c.wanted, 0))
    }

    /// Does `test` coming out as `wanted` mean that the value holds nothing?
    fn means_nothing(
        &mut self,
        what: Tested<'_>,
        test: Node<'t>,
        wanted: bool,
        depth: usize,
    ) -> bool {
        if depth > MAX_CLIMB {
            return self.w.hit_bound();
        }
        if !self.w.spend(1) {
            return false;
        }
        let test = unwrap_expr(test);
        let field = |name: &str| test.child_by_field_name(name);
        let depth = depth + 1;
        match test.kind() {
            "unary_expression" | "not_operator" => {
                (test.kind() == "not_operator" || operator(test) == Some("!"))
                    && field("argument")
                        .is_some_and(|a| self.means_nothing(what, a, !wanted, depth))
            }
            "binary_expression" | "boolean_operator" if short_circuits(test) => {
                // `a || b` came out false, or `a && b` true: both sides did.
                let both = matches!(operator(test), Some("&&" | "and")) == wanted;
                let mut sides = ["left", "right"].into_iter().filter_map(field);
                if both {
                    sides.any(|s| self.means_nothing(what, s, wanted, depth))
                } else {
                    sides.all(|s| self.means_nothing(what, s, wanted, depth))
                }
            }
            "binary_expression" | "comparison_operator" => {
                let (src, lang) = (self.w.src(), self.w.lang());
                let (nothing, values): (Vec<Node<'t>>, Vec<Node<'t>>) = named_children(test)
                    .into_iter()
                    .partition(|n| literal(*n, src, lang) == Some(Lit::Null));
                equality(test) == Some(wanted)
                    && nothing.len() == 1
                    && values.into_iter().all(|v| self.is_value(what, v))
            }
            _ => !wanted && self.is_value(what, test),
        }
    }

    /// Is the expression the value asked about?
    fn is_value(&mut self, what: Tested<'_>, node: Node<'t>) -> bool {
        let src = self.w.src();
        let mut cur = unwrap_expr(node);
        if let Tested::Variable(name) = what {
            return cur.kind() == "identifier" && text(cur, src) == name;
        }
        if self.token.is_some_and(|t| self.is_spelled(cur, t)) {
            return true;
        }
        // `parts.payload` holds the claims.
        while let Some(object) = cur.child_by_field_name("object") {
            let name = name_of(cur, src, self.w.lang());
            if !self.w.spend(1) || !name.is_some_and(|n| self.library.claims.contains(&n)) {
                return false;
            }
            cur = unwrap_expr(object);
        }
        cur.id() == self.decoding.id()
            || (cur.kind() == "identifier" && {
                let name = text(cur, src);
                self.whole.iter().any(|n| *n == name)
            })
    }

    /// Is the expression the decoded token, or something read from it?
    pub(super) fn reads_token(&mut self, node: Node<'t>) -> bool {
        let node = unwrap_expr(node);
        if inside(self.decoding, node) || self.token.is_some_and(|t| self.is_spelled(node, t)) {
            return true;
        }
        // Down to the variable that `claims.get("kid")` or `parts?.header` starts from.
        let mut cur = node;
        while let Some(next) = ["object", "value", "function"]
            .iter()
            .find_map(|f| cur.child_by_field_name(f))
        {
            if !self.w.spend(1) {
                return false;
            }
            cur = next;
        }
        matches!(cur.kind(), "identifier" | "shorthand_property_identifier") && {
            let name = text(cur, self.w.src());
            self.names.iter().any(|n| *n == name)
        }
    }
}

/// Is a comparison with one operator a test for the same value or one of a list (true), or for
/// any other (false)?
pub(super) fn equality(node: Node<'_>) -> Option<bool> {
    let mut cursor = node.walk();
    let mut operators: Vec<&str> = node
        .children_by_field_name("operators", &mut cursor)
        .map(|o| o.kind())
        .collect();
    operators.extend(operator(node));
    match operators.as_slice() {
        ["==" | "===" | "is" | "in"] => Some(true),
        ["!=" | "!==" | "is not" | "not in"] | ["is", "not"] | ["not", "in"] => Some(false),
        _ => None,
    }
}

/// The blocks of a `try` statement that run after an exception.
pub(super) fn handlers(statement: Node<'_>) -> Vec<Node<'_>> {
    named_children(statement)
        .into_iter()
        .filter(|c| {
            matches!(
                c.kind(),
                "except_clause" | "except_group_clause" | "catch_clause"
            )
        })
        .filter_map(|c| {
            c.child_by_field_name("body")
                .or_else(|| named_children(c).last().copied())
        })
        .collect()
}
