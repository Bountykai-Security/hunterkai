//! Does the code that refuses a text run, and does nobody go on after it?
//!
//! ```js
//! try {
//!   if (jwtSecret === "changeme") throw new Error("JWT_SECRET is not set");
//! } catch (error) {
//!   console.warn(error.message);
//! }
//! ```
//!
//! This check changes nothing, and neither does one in a function that nobody calls, or in the
//! handler of another request. So an end counts only when nothing around it catches the error and
//! goes on, and when it runs before the text is used: at the top of the file, in the function that
//! reads the setting, in the constructor or a validator of the class that does, or in a function
//! that is called from there.
//!
//! A function that nothing in the file calls may be called by another file. That is an answer of
//! its own ([`Runs::IfCalled`]).

use hunterkai_parse::Node;

use super::refused::{End, FOR_EACH, Known};
use super::{MAX_USES, Question, callee, is_in};
use crate::bindings::function_around;
use crate::exports::is_open;
use crate::functions::{Called, functions_called, own_class};
use crate::settings::caught::suppresses;
use crate::settings::conditions::last_statement;
use crate::settings::eval::{Counting, Eval};
use crate::syntax::{ArgFound, arg_at, first_named, text, unwrap_expr};
use crate::value_uses::is_function;

/// Most nodes between an error and what can catch it in its function.
const MAX_CLIMB: usize = 256;
/// Most functions between the check and the place that calls the first of them.
const MAX_STEPS: usize = 3;

/// Does the code run before the text is used?
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Runs {
    /// Not that the file shows it, or somebody goes on after it.
    Never,
    /// It does when another file calls the function around it.
    IfCalled,
    Always,
}

impl<'t> Question<'_, '_, 't> {
    /// Does the end at `node` run before the text is used, without anybody going on after it?
    pub(super) fn runs(&mut self, node: Node<'t>, end: End, known: &Known<'_>) -> Runs {
        self.runs_at(node, end, known, 0)
    }

    /// The same for the end itself, or for a call of a function that leads to it.
    fn runs_at(&mut self, node: Node<'t>, end: End, known: &Known<'_>, steps: usize) -> Runs {
        if self.is_caught(node, end) {
            return Runs::Never;
        }
        let function = match function_around(self.w, node) {
            Some(Some(function)) => function,
            Some(None) => return Runs::Always,
            None => return Runs::Never,
        };
        if holds(function, known) || self.checks_own_class(function, known) {
            return Runs::Always;
        }
        if steps >= MAX_STEPS {
            self.w.hit_bound();
            return Runs::Never;
        }
        if let Some(call) = self.called_in_place(function) {
            return self.runs_at(call, end, known, steps + 1);
        }
        let Some(calls) = self.calls_of(function) else {
            return Runs::Never;
        };
        if calls.is_empty() {
            return match self.may_be_called(function) {
                true => Runs::IfCalled,
                false => Runs::Never,
            };
        }
        let mut found = Runs::Never;
        for call in calls {
            if !self.gives_value(call, function, known) || !self.leads_to(call, known) {
                continue;
            }
            found = found.max(self.runs_at(call, end, known, steps + 1));
            if found == Runs::Always {
                break;
            }
        }
        found
    }

    // -----------------------------------------------------------------------------------------
    // Functions

    /// Does the function check the fields of the class that holds the text, whenever an object of
    /// it is made: is it the constructor, or a method below a decorator that says so?
    fn checks_own_class(&mut self, function: Node<'t>, known: &Known<'_>) -> bool {
        own_class(self.w, function).is_some_and(|class| holds(class, known))
            && (self.is_constructor(function) || self.is_validator(function))
    }

    fn is_constructor(&self, function: Node<'t>) -> bool {
        let name = function.child_by_field_name("name");
        name.is_some_and(|n| {
            matches!(
                text(n, self.w.src()).as_ref(),
                "constructor" | "__init__" | "__post_init__"
            )
        })
    }

    fn is_validator(&mut self, function: Node<'t>) -> bool {
        let Some(validators) = &self.ask.validators else {
            return false;
        };
        self.decorators(function).into_iter().any(|decorator| {
            let named = match decorator.kind() {
                "call" => callee(decorator),
                _ => Some(decorator),
            };
            named
                .and_then(|n| self.w.unit().resolve(n))
                .is_some_and(|r| validators.matches(&r.path))
        })
    }

    /// What stands behind the `@` of each decorator of a Python function.
    pub(super) fn decorators(&mut self, function: Node<'t>) -> Vec<Node<'t>> {
        let holder = self
            .w
            .parent(function)
            .filter(|p| p.kind() == "decorated_definition");
        let children = holder.and_then(|h| self.children(h)).unwrap_or_default();
        children
            .into_iter()
            .filter(|c| c.kind() == "decorator")
            .filter_map(first_named)
            .collect()
    }

    /// The call that runs a function where it is written: the function is called itself, or given
    /// to a method that calls it for the elements of a list or for what a promise brings.
    fn called_in_place(&self, function: Node<'t>) -> Option<Node<'t>> {
        let mut parent = self.w.parent(function)?;
        if parent.kind() == "parenthesized_expression" {
            let call = self.w.parent(parent)?;
            return is_in(call, "function", parent).then_some(call);
        }
        if parent.kind() != "arguments" {
            return None;
        }
        parent = self.w.parent(parent)?;
        let method = self.name(callee(parent).filter(|c| c.kind() == "member_expression")?)?;
        (method == "then" || FOR_EACH.contains(&method.as_str())).then_some(parent)
    }

    /// The calls of this file that run the function. None when there are too many to read.
    pub(super) fn calls_of(&mut self, function: Node<'t>) -> Option<Vec<Node<'t>>> {
        let is_constructor = self.is_constructor(function);
        let names = Eval::new(self.w, None, self.c, Counting::Any, 0..0).function_names(function);
        let mut out = Vec::new();
        for name in names {
            let calls = self.w.unit().calls_to(&name);
            if calls.len() > MAX_USES {
                self.w.hit_bound();
                return None;
            }
            for call in calls {
                if !self.w.spend(1) {
                    return None;
                }
                let Some(callee) = callee(*call) else {
                    continue;
                };
                let runs = is_constructor
                    || match functions_called(self.w, callee) {
                        Some(Called::Functions(found)) => {
                            found.iter().any(|f| f.id() == function.id())
                        }
                        _ => false,
                    };
                if runs {
                    out.push(*call);
                }
            }
        }
        Some(out)
    }

    /// Can another file call the function, as one that has a name of its own? One below a
    /// decorator is called for what that decorator says (`@app.post("/enter")`).
    fn may_be_called(&mut self, function: Node<'t>) -> bool {
        let names = Eval::new(self.w, None, self.c, Counting::Any, 0..0).function_names(function);
        !names.is_empty() && self.decorators(function).is_empty() && is_open(self.w, function)
    }

    /// Does the call give the function the value, when that is what the function asks about?
    fn gives_value(&mut self, call: Node<'t>, function: Node<'t>, known: &Known<'_>) -> bool {
        let range = function.byte_range();
        if known.parameters.iter().all(|(_, f)| *f != range) {
            return true;
        }
        let arguments = call.child_by_field_name("arguments");
        arguments.is_some_and(|a| holds(a, known) || self.mentions(a, known.names))
    }

    // -----------------------------------------------------------------------------------------
    // Errors that are caught

    /// Does something around `node`, in its own function, catch the error and go on? Yes as well
    /// when a work bound is hit: the finding is then the one of a text that is used.
    fn is_caught(&mut self, node: Node<'t>, end: End) -> bool {
        let is_exit = end == End::Exit;
        if matches!(end, End::Replaced | End::Reported) || (is_exit && !self.w.py()) {
            return false;
        }
        let mut cur = node;
        for _ in 0..MAX_CLIMB {
            if !self.w.spend(1) {
                return true;
            }
            let Some(parent) = self.w.parent(cur) else {
                return false;
            };
            match parent.kind() {
                kind if is_function(kind) => return false,
                "try_statement"
                    if is_in(parent, "body", cur) && self.goes_on_after(parent, is_exit) =>
                {
                    return true;
                }
                "with_statement" if !is_exit && suppresses(self.w.unit(), parent) => return true,
                "member_expression"
                    if is_in(parent, "object", cur) && self.goes_on_after_promise(parent) =>
                {
                    return true;
                }
                _ => {}
            }
            cur = parent;
        }
        self.w.hit_bound();
        true
    }

    /// Does a handler of the `try` statement take the error and leave the program running? Which
    /// errors a clause takes is not compared; Python's `sys.exit` passes those that name others.
    fn goes_on_after(&mut self, statement: Node<'t>, is_exit: bool) -> bool {
        if let Some(handler) = statement.child_by_field_name("handler") {
            let body = handler.child_by_field_name("body");
            return !body.is_some_and(|b| self.ends_with_end(b));
        }
        let Some(clauses) = self.children(statement) else {
            return true;
        };
        let mut clauses = clauses
            .into_iter()
            .filter(|c| matches!(c.kind(), "except_clause" | "except_group_clause"));
        clauses.any(|clause| {
            let mut inner = self.children(clause).unwrap_or_default();
            let body = inner.pop();
            let takes = !is_exit
                || inner.is_empty()
                || inner.iter().any(|class| {
                    let class = text(*class, self.w.src());
                    class.contains("SystemExit") || class.contains("BaseException")
                });
            takes && !body.is_some_and(|b| self.ends_with_end(b))
        })
    }

    /// `start().catch((error) => console.error(error))`, `start().then(listen, report)`: the
    /// member `method` of the promise that a call gives back.
    fn goes_on_after_promise(&mut self, method: Node<'t>) -> bool {
        let at = match self.name(method).as_deref() {
            Some("catch") => 0,
            Some("then") => 1,
            _ => return false,
        };
        let call = self
            .w
            .parent(method)
            .filter(|c| is_in(*c, "function", method));
        let Some(ArgFound::Found(handler)) = call.map(|c| arg_at(c, at)) else {
            return false;
        };
        let body = self
            .function_of(handler)
            .and_then(|f| f.child_by_field_name("body"));
        !body.is_some_and(|b| self.ends_with_end(b))
    }

    /// Is the last thing that the block, or the expression, does to end the program or to throw
    /// an error?
    fn ends_with_end(&mut self, body: Node<'t>) -> bool {
        let Some(last) = last_statement(body) else {
            return false;
        };
        let last = match last.kind() {
            "throw_statement" | "raise_statement" => return true,
            "expression_statement" | "return_statement" => match first_named(last) {
                Some(expression) => expression,
                None => return false,
            },
            _ => last,
        };
        self.is_exit(unwrap_expr(last))
    }
}

/// Does the text stand in the node?
fn holds(node: Node<'_>, known: &Known<'_>) -> bool {
    let range = node.byte_range();
    range.start <= known.whole.start && known.whole.end <= range.end
}
