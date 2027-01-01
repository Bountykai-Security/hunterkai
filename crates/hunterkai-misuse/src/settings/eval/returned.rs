//! What a function, a property or a getter of the unit gives back.
//!
//! A helper whose body is in sight is read, not believed by its name: `def is_local(): return
//! True` says yes on every machine. Each `return` counts with the conditions around it, and so
//! does the end of the body when no `return` is sure to run. A body that does something this
//! module does not read gives something unknown, and nothing unknown holds a finding back.

use std::rc::Rc;

use hunterkai_parse::Node;

use crate::bindings::{Bound, Parameter, argument_index, bindings_of, class_around};
use crate::functions::{Called, functions_called, functions_named, returns_of};
use crate::names::normalize_name;
use crate::settings::eval::{Eval, Passed};
use crate::settings::values::{Truth, Val, Vals, unless_undefined};
use crate::syntax::{self, ArgFound, name_of, named_children, text};

/// Deepest nesting of statements read to tell whether a function can reach its end; one that
/// nests deeper may.
const MAX_END_DEPTH: usize = 32;

impl<'t> Eval<'_, '_, 't> {
    /// The value a call gives, when the function it runs is one of this unit.
    pub(super) fn returned(
        &mut self,
        call: Node<'t>,
        callee: Node<'t>,
        speaks: bool,
        depth: usize,
    ) -> Option<Vals> {
        let name = name_of(callee, self.w.src(), self.w.lang())?;
        let speaks = speaks || self.speaks(&normalize_name(&name));
        match functions_called(self.w, callee)? {
            Called::Unread => Some(Vals::unknown()),
            Called::Functions(functions) => {
                let mut out = Vals::default();
                for f in functions {
                    out.extend(self.result_of(f, Some(call), speaks, depth));
                }
                Some(out)
            }
        }
    }

    /// What a function of the unit gives back when nobody sets anything. None for one that only
    /// does something.
    pub(in crate::settings) fn result_by_default(&mut self, function: Node<'t>) -> Option<Vals> {
        let body = function.child_by_field_name("body")?;
        if matches!(body.kind(), "block" | "statement_block")
            && let Some(returns) = self.returns_in(function, body)
            && returns.iter().all(|r| r.named_child(0).is_none())
        {
            return None;
        }
        Some(self.untouched(|e| e.result_of(function, None, true, 0)))
    }

    /// Does the function run when a member of its name is read?
    pub(in crate::settings) fn is_property(&self, function: Node<'t>, name: &str) -> bool {
        matches!(self.reading(function, name), Reading::Runs)
    }

    /// Does the function take arguments, apart from the object a method belongs to?
    pub(in crate::settings) fn takes_arguments(&self, function: Node<'t>) -> bool {
        let parameters = function
            .child_by_field_name("parameters")
            .or_else(|| function.child_by_field_name("parameter"));
        parameters.is_some_and(|p| {
            !p.kind().ends_with("parameters")
                || !named_children(p).iter().all(|n| self.is_own_object(*n))
        })
    }

    /// Is all the function does to return one expression, made from nothing it is passed?
    pub(in crate::settings) fn is_one_expression(&self, function: Node<'t>) -> bool {
        let Some(body) = function.child_by_field_name("body") else {
            return false;
        };
        let one = match body.kind() {
            "block" | "statement_block" => match named_children(body).as_slice() {
                [only] => only.kind() == "return_statement" && only.named_child(0).is_some(),
                _ => false,
            },
            _ => true,
        };
        one && !self.takes_arguments(function)
    }

    /// What the properties and getters called `key` (normalised) give when nobody sets
    /// anything, in any class of the unit.
    pub(super) fn given_by_properties(&mut self, key: &str) -> Vec<Passed> {
        let functions = self.w.unit().functions_named(key);
        if !self.w.spend(functions.len()) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (name, f) in functions {
            if !self.is_property(*f, name) {
                continue;
            }
            let at = f.child_by_field_name("name").unwrap_or(*f).byte_range();
            let Some(values) = self.result_by_default(*f) else {
                continue;
            };
            let shown = values
                .iter()
                .filter(|v| !v.is_chosen() && **v != Val::Unknown);
            out.extend(shown.map(|v| Passed {
                value: v.clone(),
                at: at.clone(),
            }));
        }
        out
    }

    /// What a function gives back when nobody sets anything. `call` is the call that runs it;
    /// without one, its parameters are what any caller may pass.
    fn result_of(
        &mut self,
        function: Node<'t>,
        call: Option<Node<'t>>,
        speaks: bool,
        depth: usize,
    ) -> Vals {
        let Some(body) = function.child_by_field_name("body") else {
            return Vals::unknown();
        };
        if self.running.iter().any(|(f, _)| *f == function.id()) {
            // It calls itself.
            return Vals::unknown();
        }
        self.running.push((function.id(), call));
        let out = match body.kind() {
            "block" | "statement_block" => self.result_of_body(function, body, speaks, depth),
            // `() => expression`, `lambda: expression`.
            _ => self.bound_value(body, speaks, depth),
        };
        self.running.pop();
        out
    }

    fn result_of_body(
        &mut self,
        function: Node<'t>,
        body: Node<'t>,
        speaks: bool,
        depth: usize,
    ) -> Vals {
        let Some(returns) = self.returns_in(function, body) else {
            return Vals::unknown();
        };
        let nothing = Vals::one(if self.w.py() {
            Val::Null
        } else {
            Val::Undefined
        });
        let mut out = Vals::default();
        for statement in returns.iter() {
            let runs = self.assignment_runs(*statement, depth);
            if runs == Truth::No {
                continue;
            }
            let given = match named_children(*statement).first() {
                Some(value) => self.bound_value(*value, speaks, depth),
                None => nothing.clone(),
            };
            out.extend(match runs {
                Truth::Chosen => given.when_chosen(),
                _ => given,
            });
            if runs == Truth::Yes && self.is_plain_statement(*statement, body) {
                return out;
            }
        }
        if self.reaches_end(body, 0) {
            out.extend(nothing);
        }
        out
    }

    /// The `return` statements of a function, in source order, without those of the functions
    /// and classes in it. None for a generator, whose result is no value it returns, and (the
    /// question bounded) for a body too long to read.
    fn returns_in(&mut self, function: Node<'t>, body: Node<'t>) -> Option<Rc<Vec<Node<'t>>>> {
        if let Some(known) = self.returns.get(&function.id()) {
            return known.clone();
        }
        let found = returns_of(self.w, body).map(Rc::new);
        self.returns.insert(function.id(), found.clone());
        found
    }

    /// Can control reach the end of a statement, by its form?
    fn reaches_end(&mut self, node: Node<'t>, depth: usize) -> bool {
        if depth > MAX_END_DEPTH {
            self.w.hit_bound();
            return true;
        }
        let depth = depth + 1;
        match node.kind() {
            "return_statement" | "raise_statement" | "throw_statement" => false,
            "block" | "statement_block" => named_children(node)
                .last()
                .is_none_or(|n| self.reaches_end(*n, depth)),
            "elif_clause" => node
                .child_by_field_name("consequence")
                .is_none_or(|n| self.reaches_end(n, depth)),
            "else_clause" => node
                .child_by_field_name("body")
                .or_else(|| node.named_child(0))
                .is_none_or(|n| self.reaches_end(n, depth)),
            "if_statement" => {
                let mut cursor = node.walk();
                let mut branches: Vec<Node<'t>> = node
                    .children_by_field_name("alternative", &mut cursor)
                    .collect();
                if branches.last().is_none_or(|n| n.kind() != "else_clause") {
                    return true;
                }
                branches.extend(node.child_by_field_name("consequence"));
                branches.into_iter().any(|n| self.reaches_end(n, depth))
            }
            _ => true,
        }
    }

    /// Does the statement stand in the body itself or in the branches of an `if` only, so that
    /// it runs whenever the conditions around it hold? A loop may not run, and a `try` may be
    /// left before it.
    fn is_plain_statement(&self, statement: Node<'t>, body: Node<'t>) -> bool {
        let mut cur = statement;
        while let Some(parent) = self.w.parent(cur) {
            if parent.id() == body.id() {
                return true;
            }
            let plain = matches!(
                parent.kind(),
                "block" | "statement_block" | "if_statement" | "else_clause" | "elif_clause"
            );
            if !plain {
                return false;
            }
            cur = parent;
        }
        false
    }

    /// The value of a member of the own object that is a property, a getter or a method of its
    /// class. None when the class has none of that name.
    pub(super) fn own_property(&mut self, site: Node<'t>, key: &str, depth: usize) -> Option<Vals> {
        let class = class_around(self.w, site)?;
        let Some(functions) = functions_named(self.w, key) else {
            return Some(Vals::unknown());
        };
        let mut out: Option<Vals> = None;
        for f in functions {
            if class_around(self.w, f).map(|c| c.id()) != Some(class.id()) {
                continue;
            }
            let value = match self.reading(f, key) {
                Reading::Runs => self.result_of(f, None, true, depth),
                // The function itself, which is true, unless something else is stored there.
                Reading::Gives => self
                    .own_field(site, key, true, depth)
                    .unwrap_or_else(|| Vals::one(Val::Like(true))),
                Reading::Unread => Vals::unknown(),
                Reading::Sets => continue,
            };
            out.get_or_insert_default().extend(value);
        }
        out
    }

    /// What reading the member `key` does with a function of that name.
    fn reading(&self, function: Node<'t>, key: &str) -> Reading {
        let (src, lang) = (self.w.src(), self.w.lang());
        if !self.w.py() {
            let mut cursor = function.walk();
            let accessor = function
                .children(&mut cursor)
                .find(|c| matches!(c.kind(), "get" | "set"));
            return match accessor.map(|c| c.kind()) {
                Some("get") => Reading::Runs,
                Some(_) => Reading::Sets,
                None => Reading::Gives,
            };
        }
        let decorators = self.decorators(function);
        if decorators.is_empty() {
            return Reading::Gives;
        }
        for d in decorators {
            let name = name_of(d, src, lang).unwrap_or_default();
            // `@verify.setter`
            let of = d.child_by_field_name("object").map(|o| text(o, src));
            if of.is_some_and(|o| o == key) {
                return Reading::Sets;
            }
            if self.c.properties.is_match(&normalize_name(&name)) {
                return Reading::Runs;
            }
        }
        Reading::Unread
    }

    /// The argument that a call being followed passes for a parameter of the function it runs, or
    /// for the object that holds it.
    pub(super) fn argument_of(&mut self, p: &Parameter<'t>) -> Option<Node<'t>> {
        match self.passed_now(p)? {
            ArgFound::Found(a) => Some(a),
            _ => None,
        }
    }

    /// The same, told apart from a parameter that the call leaves out. None when no call of the
    /// function is being followed.
    fn passed_now(&self, p: &Parameter<'t>) -> Option<ArgFound<'t>> {
        let running = self.running.iter().rev();
        let (_, call) = running.into_iter().find(|(f, _)| *f == p.function.id())?;
        let call = (*call)?;
        let whole = Parameter {
            field: false,
            ..p.clone()
        };
        let (src, lang) = (self.w.src(), self.w.lang());
        if self.w.py() {
            let name = p.node.child_by_field_name("name").unwrap_or(p.node);
            if let Some(name) = name_of(name, src, lang)
                && let found @ (ArgFound::Found(_) | ArgFound::Unknown) =
                    syntax::arg_named(call, &[name], src, lang)
            {
                return Some(found);
            }
        }
        let position = argument_index(self.w, &whole);
        Some(position.map_or(ArgFound::Unknown, |i| syntax::arg_at(call, i)))
    }

    /// The value of a parameter of a function whose call is being followed: what the call
    /// passes, or the default. None when no such call is.
    pub(super) fn followed_parameter(
        &mut self,
        p: &Parameter<'t>,
        speaks: bool,
        depth: usize,
    ) -> Option<Vals> {
        let passed = self.passed_now(p)?;
        if p.field {
            // An entry of the argument.
            return Some(Vals::unknown());
        }
        Some(match (passed, p.default) {
            (ArgFound::Found(a), None) => self.value(a, speaks, depth),
            (ArgFound::Found(a), Some(d)) => {
                let given = self.value(a, speaks, depth);
                if self.w.py() || !given.iter().any(|v| *v == Val::Undefined) {
                    given
                } else {
                    let default = self.value(d, speaks, depth);
                    given.either(&default, unless_undefined)
                }
            }
            (ArgFound::Absent, Some(d)) => self.value(d, speaks, depth),
            (ArgFound::Absent, None) if !self.w.py() => Vals::one(Val::Undefined),
            _ => Vals::unknown(),
        })
    }

    /// What the parameter an identifier reads is passed by the call being followed.
    pub(super) fn argument_behind(&mut self, ident: Node<'t>) -> Option<Node<'t>> {
        if ident.kind() != "identifier" || self.running.is_empty() {
            return None;
        }
        let bindings = bindings_of(self.w, ident)?;
        match bindings.sites.as_slice() {
            [only] => match &only.bound {
                Bound::Parameter(p) if !p.field => self.argument_of(p),
                _ => None,
            },
            _ => None,
        }
    }
}

/// What reading a member does with the function of its name.
enum Reading {
    /// It runs: a property or a getter.
    Runs,
    /// It gives the function: a method.
    Gives,
    /// Nothing: a setter runs when the member is given a value.
    Sets,
    /// A decorator this module does not know makes something of it.
    Unread,
}
