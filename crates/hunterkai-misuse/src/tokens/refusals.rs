//! What the code does with a caller whose token it has looked at: turn it away, let it in, or
//! neither that can be seen.
//!
//! A refusal throws, returns nothing or `false`, or answers with an error: a call that speaks of
//! one (`reject`, `UnauthorizedError`) or an HTTP status of the caller's fault, in the place
//! where a status stands. A number between 400 and 499 anywhere else is just a number.

use hunterkai_parse::Node;

use crate::names::normalize_name;
use crate::syntax::{Lit, literal, name_of, named_children, unwrap_expr};
use crate::tokens::order::{Kind, MAX_CLIMB, Reading, holds, statements};
use crate::tokens::{callee_name, is_call};
use crate::value_uses::is_function;

impl<'t> Reading<'_, '_, 't> {
    /// What an `if` whose condition reads a claim decides.
    pub(super) fn decided(&mut self, statement: Node<'t>) -> Kind {
        let then = statement.child_by_field_name("consequence");
        let mut cursor = statement.walk();
        let others: Vec<Node<'t>> = statement
            .children_by_field_name("alternative", &mut cursor)
            .collect();
        if then
            .into_iter()
            .chain(others.iter().copied())
            .any(|b| self.lets_in(b))
        {
            return Kind::Acts;
        }
        match then {
            Some(b) if others.is_empty() && self.refuses(b) => Kind::Refuses,
            _ => Kind::Unclear,
        }
    }

    /// Does this branch let the caller go on: does it call a function without arguments (`next()`)
    /// or return true?
    pub(super) fn lets_in(&mut self, branch: Node<'t>) -> bool {
        let (src, lang) = (self.w.src(), self.w.lang());
        let list = statements(branch);
        if !self.w.spend(list.len()) {
            return false;
        }
        list.into_iter().any(|s| {
            let value = match s.kind() {
                "return_statement" | "expression_statement" => named_children(s).first().copied(),
                _ => Some(s),
            };
            let Some(value) = value.map(unwrap_expr) else {
                return false;
            };
            if s.kind() == "return_statement" && literal(value, src, lang) == Some(Lit::Bool(true))
            {
                return true;
            }
            is_call(value.kind())
                && !self.is_refusal(value)
                && value
                    .child_by_field_name("function")
                    .is_some_and(|f| f.kind() == "identifier")
                && value
                    .child_by_field_name("arguments")
                    .is_some_and(|a| named_children(a).is_empty())
        })
    }

    /// Does this branch only refuse the token: does it throw, answer with an error or an HTTP
    /// error status or, after nothing but a message, return no value or `false`? After an answer
    /// it need not leave (`abort(401)`): whoever goes on still meets the verification.
    pub(super) fn refuses(&mut self, branch: Node<'t>) -> bool {
        let list = statements(branch);
        let Some((last, before)) = list.split_last() else {
            return false;
        };
        let answered = match last.kind() {
            "throw_statement" | "raise_statement" => return true,
            "return_statement" => match named_children(*last).first() {
                Some(value) if self.is_refusal(*value) => return true,
                value => value.is_none_or(|v| self.is_nothing(*v)),
            },
            _ => self.is_refusal(*last),
        };
        answered
            && before
                .iter()
                .all(|s| self.is_refusal(*s) || self.only_reports(*s))
    }

    /// Is the value `null`, `undefined`, `None` or `false`?
    pub(super) fn is_nothing(&self, value: Node<'t>) -> bool {
        matches!(
            literal(value, self.w.src(), self.w.lang()),
            Some(Lit::Null | Lit::Bool(false))
        )
    }

    /// Does the expression or statement answer with an error: is it, or is an argument of it, a
    /// chain of calls that speaks of one, or does it give an HTTP error status of its own?
    pub(super) fn is_refusal(&mut self, node: Node<'t>) -> bool {
        let node = match node.kind() {
            "expression_statement" => match named_children(node).first() {
                Some(e) => unwrap_expr(*e),
                None => return false,
            },
            _ => unwrap_expr(node),
        };
        match node.kind() {
            // `return {"error": ...}, 401`
            "expression_list" | "tuple" => named_children(node)
                .into_iter()
                .any(|n| self.is_error_status(n) || (is_call(n.kind()) && self.speaks_of_error(n))),
            // `res.statusCode = 401`
            "assignment" | "assignment_expression" => {
                self.gives_error_status(node, "left", "right")
            }
            k if is_call(k) => {
                self.speaks_of_error(node)
                    || node.child_by_field_name("arguments").is_some_and(|args| {
                        named_children(args)
                            .into_iter()
                            .map(unwrap_expr)
                            .any(|a| is_call(a.kind()) && self.speaks_of_error(a))
                    })
            }
            _ => false,
        }
    }

    /// Does a call of the chain (`res.status(401).json(...)`) have the name of an error, or take
    /// an HTTP error status?
    fn speaks_of_error(&mut self, call: Node<'t>) -> bool {
        let mut cur = call;
        for _ in 0..MAX_CLIMB {
            if !self.w.spend(1) {
                return false;
            }
            let next = if is_call(cur.kind()) {
                let name = callee_name(self.w, cur).map(|n| normalize_name(&n));
                let name = name.unwrap_or_default();
                if self.tokens.refusals.is_match(&name) || self.takes_error_status(cur, &name) {
                    return true;
                }
                cur.child_by_field_name("function")
            } else if matches!(cur.kind(), "member_expression" | "attribute") {
                cur.child_by_field_name("object").map(unwrap_expr)
            } else {
                None
            };
            match next {
                Some(n) => cur = n,
                None => return false,
            }
        }
        self.w.hit_bound()
    }

    /// Does the call, a function of this name, take an HTTP error status: as an argument of its
    /// own when the name speaks of one (`status(401)`), or under such a name
    /// (`{ status: 401 }`, `status_code=401`)?
    fn takes_error_status(&mut self, call: Node<'t>, name: &str) -> bool {
        let Some(args) = call.child_by_field_name("arguments") else {
            return false;
        };
        let args = named_children(args);
        if !self.w.spend(args.len()) {
            return false;
        }
        let by_name = self.tokens.statuses.is_match(name);
        args.into_iter().any(|a| match a.kind() {
            "keyword_argument" => self.gives_error_status(a, "name", "value"),
            "object" | "dictionary" => {
                let entries = named_children(a);
                self.w.spend(entries.len())
                    && entries
                        .into_iter()
                        .any(|e| self.gives_error_status(e, "key", "value"))
            }
            _ => by_name && self.is_error_status(a),
        })
    }

    /// Is the entry, argument or assignment named as a status, with an HTTP error status for its
    /// value?
    fn gives_error_status(&self, node: Node<'t>, name: &str, value: &str) -> bool {
        node.child_by_field_name(name)
            .and_then(|n| name_of(n, self.w.src(), self.w.lang()))
            .is_some_and(|n| self.tokens.statuses.is_match(&normalize_name(&n)))
            && node
                .child_by_field_name(value)
                .is_some_and(|v| self.is_error_status(v))
    }

    /// Is the value an HTTP status of the caller's fault?
    fn is_error_status(&self, value: Node<'t>) -> bool {
        matches!(
            literal(value, self.w.src(), self.w.lang()),
            Some(Lit::Int(400..=499))
        )
    }

    /// Is the statement a call that only writes a message?
    fn only_reports(&self, statement: Node<'t>) -> bool {
        statement.kind() == "expression_statement"
            && named_children(statement)
                .first()
                .map(|e| unwrap_expr(*e))
                .filter(|e| is_call(e.kind()))
                .and_then(|call| callee_name(self.w, call))
                .is_some_and(|name| self.tokens.reports.is_match(&normalize_name(&name)))
    }

    /// Does `node` stand in a branch, or in a returned value, that only refuses the token?
    pub(super) fn is_in_refusal(&mut self, node: Node<'t>) -> bool {
        let mut cur = node;
        for _ in 0..MAX_CLIMB {
            let Some(parent) = self.w.parent(cur) else {
                return false;
            };
            let refuses = match parent.kind() {
                "return_statement" => self.is_refusal(cur),
                "if_statement" | "elif_clause" if !holds(parent, "condition", cur) => {
                    self.refuses(cur)
                }
                k if is_function(k) => return false,
                _ => false,
            };
            if refuses {
                return true;
            }
            cur = parent;
        }
        self.w.hit_bound()
    }
}
