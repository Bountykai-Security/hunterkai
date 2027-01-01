//! What the code that runs instead of a match does with the option the match turns off.
//!
//! A setting whose name says nothing about the option holds a finding back only when the branch
//! taken otherwise visibly keeps the option on: it writes the option with a secure value, uses a
//! secure API, or calls the same function without turning the option off. Such a call may carry
//! the option in an object written elsewhere (`get(url, **OPTIONS)`, `get(url, { ...shared })`),
//! so the objects it is handed have to show what they hold. One that does not, an imported object
//! or a parameter, keeps nothing on visibly.

use hunterkai_parse::Node;

use crate::bindings::{Bound, bindings_of, function_around};
use crate::functions::is_own_object;
use crate::names::normalize_name;
use crate::settings::conditions::Condition;
use crate::settings::eval::{Counting, Eval, Setting};
use crate::settings::values::Val;
use crate::settings::{Configuration, Switches, call_around};
use crate::syntax::{Lit, list_elements, literal, name_of, named_children, text, unwrap_expr};
use crate::value_uses::{Walk, is_function};

/// Most nodes of a branch read when looking for the secure form of an option.
const MAX_BRANCH_NODES: usize = 4096;
/// Longest chain of objects, each made from the next, read for an option.
const MAX_SHARED_OBJECTS: usize = 8;

/// What a piece of code does with the options a match turns off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Shown {
    /// It keeps them on, or leaves them alone.
    Kept,
    /// It hands over something that does not show.
    Hidden,
    /// It turns one of them off too.
    Off,
}

/// The place of an argument in a call.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Slot {
    Position(usize),
    Keyword(String),
    /// What a splat or a spread adds.
    Spread,
}

/// The code that runs instead of one match.
pub(super) struct Otherwise<'w, 'q, 't, 's> {
    w: &'w mut Walk<'q, 't>,
    s: &'s Switches,
    c: &'s Configuration,
    site: Node<'t>,
    /// The options the match turns off, by name, with the values it gives them.
    off: Vec<(String, Lit)>,
    /// The callee of the call the match belongs to, without white space, when the option is on
    /// unless a call says otherwise.
    callee: Option<String>,
    /// The arguments of that call that hold the options.
    holders: Vec<Slot>,
}

impl<'w, 'q, 't, 's> Otherwise<'w, 'q, 't, 's> {
    pub(super) fn new(
        w: &'w mut Walk<'q, 't>,
        site: Node<'t>,
        s: &'s Switches,
        c: &'s Configuration,
    ) -> Self {
        let mut off: Vec<(String, Lit)> = Vec::new();
        if let Some(options) = &s.options {
            any_node(w, site, &mut |w, n| {
                if let Some(option) = written_option(w, n)
                    && options.is_match(&option.0)
                    && !s.secure.contains(&option.1)
                    && !off.contains(&option)
                {
                    off.push(option);
                }
                false
            });
        }
        let call = s.on_by_default.then(|| call_around(w, site)).flatten();
        let mut holders = Vec::new();
        for (slot, argument) in call.map(|c| arguments(w, c)).unwrap_or_default() {
            let holds = any_node(w, argument, &mut |w, n| {
                written_option(w, n).is_some_and(|option| off.contains(&option))
            });
            if holds {
                holders.push(slot);
            }
        }
        Otherwise {
            callee: call.and_then(|c| callee_text(w, c)),
            w,
            s,
            c,
            site,
            off,
            holders,
        }
    }

    /// Does that code visibly keep the option on: the same option with a secure literal, a call
    /// or value of a secure API path, or (for an option that is on by default) the same call
    /// with nothing that may turn the option off? For an assignment, a secure assignment of the
    /// same target beside the condition counts too (`SECURE = True`, then
    /// `if DEBUG: SECURE = False`), and so does an object that such an API path made before it,
    /// when the condition asks these `settings` for a mode of the connection that is not the
    /// default.
    pub(super) fn keeps_on(&mut self, condition: &Condition<'t>, settings: &[Setting<'t>]) -> bool {
        for other in &condition.others {
            if self.is_secure_in(*other) {
                return true;
            }
            for call in self.same_calls(*other) {
                if !self.writes_off(call) && self.call_shows(call) == Shown::Kept {
                    return true;
                }
            }
        }
        let beside = beside(self.w, self.site, condition);
        let mut beside = beside.into_iter();
        beside.any(|n| turns_on(self.w, n, self.s, &self.off))
            || (self.asks_for_a_mode(condition, settings)
                && self.made_secure(condition)
                && self
                    .evaluation()
                    .is_by_default(condition.test, &[Val::Bool(false)]))
    }

    /// Does the branch run only for a mode that gives the check up, asked of settings that say how
    /// a connection is protected (`self.tls_mode == "encrypt"`)? Any other condition may hold for
    /// every installation: that a setting is there (`DATABASE_URL`), is on (`use_tls`), or is not
    /// something (`tls_mode != "full"`, `not ca_file`). Then every connection that is made goes
    /// unchecked, and the strict object that the branch relaxes protects nobody.
    ///
    /// Only environment variables count, and fields of a class that takes them from there: the
    /// member of any other object may be what a request or a stored row says.
    fn asks_for_a_mode(&self, condition: &Condition<'t>, settings: &[Setting<'t>]) -> bool {
        let test = condition.test;
        if !condition.wanted || test.kind() != "comparison_operator" {
            return false;
        }
        let (src, lang) = (self.w.src(), self.w.lang());
        let is_mode = |n: Node<'t>| {
            matches!(literal(n, src, lang), Some(Lit::Str(word))
                if self.gives_up(&normalize_name(&word)))
        };
        let mut cursor = test.walk();
        let operators = test.children_by_field_name("operators", &mut cursor);
        let operators: Vec<&str> = operators.map(|o| o.kind()).collect();
        let is_asked = match (named_children(test).as_slice(), operators.as_slice()) {
            ([left, right], ["=="]) => is_mode(*left) || is_mode(*right),
            ([_, list], ["in"]) => list_elements(*list)
                .is_some_and(|words| !words.is_empty() && words.into_iter().all(is_mode)),
            _ => false,
        };
        let of_the_environment =
            |s: &Setting<'t>| s.text || s.object.is_some_and(|o| is_own_object(self.w, o));
        let protects = |s: &Setting<'t>| {
            of_the_environment(s) && self.c.protections.is_match(&normalize_name(&s.name))
        };
        is_asked && !settings.is_empty() && settings.iter().all(protects)
    }

    /// Does the (normalised) word give the check up: by itself (`no-verify`), or as a mode that
    /// only encrypts?
    fn gives_up(&self, word: &str) -> bool {
        let first = self.s.names.matches_first.as_ref();
        first.is_some_and(|r| r.is_match(word)) || self.c.unchecked_modes.is_match(word)
    }

    /// For a match that changes an option of an object: did a call of a secure API path make the
    /// object before the condition, in the same function (`context = ssl.create_default_context()`,
    /// then `if relaxed: context.verify_mode = ssl.CERT_NONE`)? Left alone, it keeps the option on.
    fn made_secure(&mut self, condition: &Condition<'t>) -> bool {
        let (Some(paths), Some(options)) = (&self.s.secure_paths, &self.s.options) else {
            return false;
        };
        let changed = match self.site.kind() {
            "assignment" | "assignment_expression" => Some(self.site),
            // The value alone is the match: `context.verify_mode = ssl.CERT_NONE`.
            _ => self.w.parent(self.site),
        };
        let target = changed
            .filter(|c| matches!(c.kind(), "assignment" | "assignment_expression"))
            .and_then(|c| c.child_by_field_name("left"));
        let (src, lang) = (self.w.src(), self.w.lang());
        let named = target.and_then(|t| name_of(t, src, lang));
        if !named.is_some_and(|n| options.is_match(&normalize_name(&n))) {
            return false;
        }
        let object = target.and_then(|t| t.child_by_field_name("object"));
        let Some(object) = object.filter(|o| o.kind() == "identifier") else {
            return false;
        };
        let Some(bindings) = bindings_of(self.w, object) else {
            return false;
        };
        let [only] = bindings.sites.as_slice() else {
            return false;
        };
        let Bound::Value(made) = &only.bound else {
            return false;
        };
        let made = unwrap_expr(*made);
        let callee = made.child_by_field_name("function");
        let secure = callee.and_then(|c| self.w.unit().resolve(c));
        secure.is_some_and(|r| paths.matches(&r.path))
            && made.end_byte() <= condition.holder.start_byte()
            && function_around(self.w, made).is_some_and(|f| {
                let here = function_around(self.w, object);
                here.is_some_and(|h| h.map(|n| n.id()) == f.map(|n| n.id()))
            })
    }

    /// Does a call of the same function in that code turn the option off too, in an object
    /// written elsewhere? A call that writes the option itself is a finding of its own.
    pub(super) fn turns_off(&mut self, condition: &Condition<'t>) -> bool {
        for other in &condition.others {
            for call in self.same_calls(*other) {
                if !self.writes_off(call) && self.call_shows(call) == Shown::Off {
                    return true;
                }
            }
        }
        false
    }

    fn is_secure_in(&mut self, other: Node<'t>) -> bool {
        let (s, off) = (self.s, &self.off);
        any_node(self.w, other, &mut |w, n| {
            turns_on(w, n, s, off)
                || (matches!(n.kind(), "attribute" | "member_expression" | "identifier")
                    && s.secure_paths.as_ref().is_some_and(|paths| {
                        let resolved = w.unit().resolve(n);
                        resolved.is_some_and(|r| paths.matches(&r.path))
                    }))
        })
    }

    /// The calls in `other` of the function the match belongs to.
    fn same_calls(&mut self, other: Node<'t>) -> Vec<Node<'t>> {
        let mut calls = Vec::new();
        if self.callee.is_none() || self.off.is_empty() {
            return calls;
        }
        let callee = &self.callee;
        any_node(self.w, other, &mut |w, n| {
            if matches!(n.kind(), "call" | "call_expression" | "new_expression")
                && callee_text(w, n) == *callee
            {
                calls.push(n);
            }
            false
        });
        calls
    }

    /// Does a call itself hold one of the options with a value that is not secure?
    fn writes_off(&mut self, call: Node<'t>) -> bool {
        let (s, off) = (self.s, &self.off);
        any_node(self.w, call, &mut |w, n| {
            written_option(w, n).is_some_and(|(name, value)| {
                !s.secure.contains(&value) && off.iter().any(|(o, _)| *o == name)
            })
        })
    }

    /// What a call of the same function that does not turn the options off itself does with
    /// them.
    fn call_shows(&mut self, call: Node<'t>) -> Shown {
        let mut out = Shown::Kept;
        for (slot, argument) in arguments(self.w, call) {
            let shown = match &slot {
                Slot::Keyword(name) if self.is_option(name) => self.value_shows(name, argument),
                Slot::Spread if argument.kind() == "dictionary_splat" => argument
                    .named_child(0)
                    .map_or(Shown::Hidden, |inner| self.object_shows(inner, 0)),
                // `get(...parts)` may pass the options too, where they are an argument by place.
                Slot::Spread => {
                    let by_place = |h: &Slot| matches!(h, Slot::Position(_));
                    if self.holders.iter().any(by_place) {
                        Shown::Hidden
                    } else {
                        Shown::Kept
                    }
                }
                slot => match self.object_shows(argument, 0) {
                    // An address or a body: only the argument that holds the options has to
                    // show what it is.
                    Shown::Hidden if !self.holders.contains(slot) => Shown::Kept,
                    shown => shown,
                },
            };
            out = out.max(shown);
        }
        out
    }

    fn is_option(&self, name: &str) -> bool {
        self.off.iter().any(|(option, _)| option == name)
    }

    /// The names of the options, each once.
    fn options(&self) -> Vec<String> {
        let mut names: Vec<String> = self.off.iter().map(|(name, _)| name.clone()).collect();
        names.sort();
        names.dedup();
        names
    }

    /// What the value given to the option `name` does with it when nobody sets anything.
    fn value_shows(&mut self, name: &str, value: Node<'t>) -> Shown {
        let on: Vec<Val> = self.s.secure.iter().cloned().map(Val::from).collect();
        let off = self.off.iter().filter(|(option, _)| option == name);
        let off: Vec<Val> = off.map(|(_, v)| Val::from(v.clone())).collect();
        let mut e = self.evaluation();
        if e.is_by_default(value, &on) {
            Shown::Kept
        } else if e.is_by_default(value, &off) {
            Shown::Off
        } else {
            Shown::Hidden
        }
    }

    fn evaluation(&mut self) -> Eval<'_, 'q, 't> {
        Eval::new(
            self.w,
            Some(&self.s.names),
            self.c,
            Counting::Any,
            Default::default(),
        )
    }

    /// What an object does with the options: the last entry that names one decides.
    fn object_shows(&mut self, object: Node<'t>, depth: usize) -> Shown {
        if depth > MAX_SHARED_OBJECTS || !self.w.spend(1) {
            self.w.hit_bound();
            return Shown::Hidden;
        }
        let (src, lang) = (self.w.src(), self.w.lang());
        let object = unwrap_expr(object);
        let child = |name: &str| object.child_by_field_name(name);
        let entries = match object.kind() {
            "object" | "dictionary" => named_children(object),
            "call" | "call_expression" if self.merges(object) => {
                child("arguments").map(named_children).unwrap_or_default()
            }
            "identifier" => return self.variable_shows(object, depth),
            // `options || {}`, `stream ? SHARED : OTHER`.
            "binary_expression" | "boolean_operator" | "ternary_expression" => {
                let sides = ["left", "right", "consequence", "alternative"];
                let sides = sides.into_iter().filter_map(child).collect::<Vec<_>>();
                return self.any_shows(&sides, depth);
            }
            "conditional_expression" => {
                return match named_children(object).as_slice() {
                    [a, _, b] => self.any_shows(&[*a, *b], depth),
                    _ => Shown::Hidden,
                };
            }
            "string"
            | "concatenated_string"
            | "template_string"
            | "array"
            | "list"
            | "tuple"
            | "number"
            | "integer"
            | "float" => return Shown::Kept,
            kind if is_function(kind) || literal(object, src, lang).is_some() => {
                return Shown::Kept;
            }
            _ => return Shown::Hidden,
        };
        let mut open = self.options();
        let mut out = Shown::Kept;
        for e in entries.into_iter().rev() {
            if open.is_empty() {
                break;
            }
            if !self.w.spend(1) {
                return Shown::Hidden;
            }
            let named = |field: &str| {
                let name = e.child_by_field_name(field).unwrap_or(e);
                name_of(name, src, lang).map(|n| normalize_name(&n))
            };
            let (name, value) = match e.kind() {
                "comment" | "method_definition" => continue,
                "pair" => (named("key"), e.child_by_field_name("value")),
                "keyword_argument" => (named("name"), e.child_by_field_name("value")),
                "shorthand_property_identifier" => (named("name"), Some(e)),
                kind => {
                    let inner = match kind {
                        "spread_element" | "dictionary_splat" => e.named_child(0),
                        // An argument of a call that makes one object of several.
                        _ => Some(e),
                    };
                    out = out.max(inner.map_or(Shown::Hidden, |i| self.object_shows(i, depth + 1)));
                    continue;
                }
            };
            let (Some(name), Some(value)) = (name, value) else {
                // A computed key may be any name.
                out = out.max(Shown::Hidden);
                continue;
            };
            if let Some(i) = open.iter().position(|o| *o == name) {
                open.swap_remove(i);
                out = out.max(self.value_shows(&name, value));
            }
        }
        out
    }

    fn any_shows(&mut self, objects: &[Node<'t>], depth: usize) -> Shown {
        let shown = objects.iter().map(|o| self.object_shows(*o, depth + 1));
        shown.max().unwrap_or(Shown::Hidden)
    }

    /// The same for a variable: the one value it is bound to, and what is stored in it.
    fn variable_shows(&mut self, variable: Node<'t>, depth: usize) -> Shown {
        let Some(bindings) = bindings_of(self.w, variable) else {
            return Shown::Hidden;
        };
        let made = match bindings.sites.as_slice() {
            [only] => match &only.bound {
                Bound::Value(v) => *v,
                _ => return Shown::Hidden,
            },
            _ => return Shown::Hidden,
        };
        let mut out = self.object_shows(made, depth + 1);
        for name in self.options() {
            for value in self.evaluation().stored_under(variable, &name) {
                out = out.max(self.value_shows(&name, value));
            }
        }
        out
    }

    /// Does the call make one object of those it is given (`Object.assign({}, shared)`)?
    fn merges(&self, call: Node<'t>) -> bool {
        callee_text(self.w, call).is_some_and(|f| self.c.conversions.merge.contains(&f))
    }
}

/// Does the node write one of the options with a value that keeps it on?
fn turns_on<'t>(w: &Walk<'_, 't>, node: Node<'t>, s: &Switches, off: &[(String, Lit)]) -> bool {
    written_option(w, node).is_some_and(|(name, value)| {
        s.secure.contains(&value) && off.iter().any(|(option, _)| *option == name)
    })
}

/// The arguments of a call with their places; of a keyword argument, its value.
fn arguments<'t>(w: &Walk<'_, 't>, call: Node<'t>) -> Vec<(Slot, Node<'t>)> {
    let mut position = 0usize;
    let list = call.child_by_field_name("arguments").map(named_children);
    let place = |a: Node<'t>| match a.kind() {
        "keyword_argument" => {
            let name = a.child_by_field_name("name");
            let name = name.and_then(|n| name_of(n, w.src(), w.lang()));
            let slot = Slot::Keyword(name.map(|n| normalize_name(&n)).unwrap_or_default());
            (slot, a.child_by_field_name("value").unwrap_or(a))
        }
        "spread_element" | "list_splat" | "dictionary_splat" => (Slot::Spread, a),
        _ => {
            position += 1;
            (Slot::Position(position - 1), a)
        }
    };
    list.unwrap_or_default().into_iter().map(place).collect()
}

/// An option written with a literal: a pair, a keyword argument or an assignment.
fn written_option<'t>(w: &Walk<'_, 't>, node: Node<'t>) -> Option<(String, Lit)> {
    let (name, value) = match node.kind() {
        "pair" => ("key", "value"),
        "keyword_argument" => ("name", "value"),
        "assignment" | "assignment_expression" => ("left", "right"),
        _ => return None,
    };
    let (src, lang) = (w.src(), w.lang());
    let name = name_of(node.child_by_field_name(name)?, src, lang)?;
    let value = literal(node.child_by_field_name(value)?, src, lang)?;
    Some((normalize_name(&name), value))
}

/// Visit the nodes under `root`, `root` included, until `visit` returns true. False (and the
/// question bounded) when there are too many.
fn any_node<'t>(
    w: &mut Walk<'_, 't>,
    root: Node<'t>,
    visit: &mut dyn FnMut(&Walk<'_, 't>, Node<'t>) -> bool,
) -> bool {
    let mut stack = vec![root];
    let mut seen = 0usize;
    while let Some(n) = stack.pop() {
        seen += 1;
        if seen > MAX_BRANCH_NODES {
            return w.hit_bound();
        }
        if !w.spend(1) {
            return false;
        }
        if visit(w, n) {
            return true;
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    false
}

/// The callee text of a call or `new` expression, without white space.
fn callee_text<'t>(w: &Walk<'_, 't>, call: Node<'t>) -> Option<String> {
    let callee = call
        .child_by_field_name("function")
        .or_else(|| call.child_by_field_name("constructor"))?;
    Some(text(callee, w.src()).split_whitespace().collect())
}

/// For a match that is an assignment: the assignments to the same target that stand beside the
/// statement the condition belongs to.
fn beside<'t>(w: &mut Walk<'_, 't>, site: Node<'t>, condition: &Condition<'t>) -> Vec<Node<'t>> {
    let target = |w: &Walk<'_, 't>, n: Node<'t>| {
        n.child_by_field_name("left")
            .map(|l| text(l, w.src()).into_owned())
    };
    if !matches!(site.kind(), "assignment" | "assignment_expression") {
        return Vec::new();
    }
    let own = target(w, site);
    let Some(block) = w.parent(condition.holder) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = block.walk();
    for statement in block.named_children(&mut cursor) {
        if !w.spend(1) {
            return Vec::new();
        }
        if statement.kind() != "expression_statement" {
            continue;
        }
        let Some(assignment) = statement.named_child(0) else {
            continue;
        };
        if matches!(assignment.kind(), "assignment" | "assignment_expression")
            && target(w, assignment) == own
        {
            out.push(assignment);
        }
    }
    out
}
