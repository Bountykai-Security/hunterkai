//! Whether a token is read from the application's own session.
//!
//! What code calls a session may as well be what a client sends: the body of a request that a
//! framework hands to its handler (`def enter(session: SessionIn)`), a message, the arguments of
//! a query. So the name alone does not tell. The session has to stand where frameworks keep it
//! (`req.session`, `locals.session`, `from flask import session`), or come from a function that
//! is named after it (`getServerSession(options)`, `sessions.open(request)`); one that this file
//! shows is read. A parameter may be anything, whatever its name. A message may be called a
//! request, so the object that has the session is traced to where the framework gives it.
//! Neither does a session count that the file fills with something else, or with a token
//! straight from a request.

use hunterkai_parse::Node;

use crate::bindings::{
    Bound, Parameter, bindings_of, class_around, declares_field, function_around, is_require,
};
use crate::functions::{Called, functions_called, is_own_object, values_returned};
use crate::names::normalize_name;
use crate::syntax::{
    self, ArgFound, Lit, Via, literal, name_of, named_children, string_literal, text, unwrap_expr,
};
use crate::tokens::exchange::is_spread;
use crate::tokens::order::{inside, is_block, operator, short_circuits};
use crate::tokens::origin::{MAX_STEPS, Origin, Source, Trace};
use crate::tokens::{callee_name, is_call, mentions};

/// The work charged for a step that reads more than one node: finding the class around one, or
/// reading the names in a call.
const WIDE_STEP_WORK: usize = 16;

impl<'t> Trace<'_, '_, 't> {
    /// The origin of a token field of the session.
    pub(super) fn session(&mut self) -> Option<Origin> {
        (self.is_named_token() && !self.is_stored_as_sent()).then_some(Origin::Session)
    }

    /// Does the file store something that a request brings under the token's name, in a function
    /// that verifies no token (`req.session.accessToken = req.body.token`)?
    fn is_stored_as_sent(&mut self) -> bool {
        let Some(name) = self.trail.name.as_deref() else {
            return false;
        };
        let unit = self.w.unit();
        let root = unit.parsed.root();
        let given = unit.slots_named(&normalize_name(name)).iter();
        let given = given.filter_map(|r| root.named_descendant_for_byte_range(r.start, r.end));
        // `{ accessToken }` gives the field the variable of its name.
        let short = unit.names().occurrences(name.as_bytes());
        let short = short.filter(|n| n.kind() == "shorthand_property_identifier");
        let stored: Vec<Node<'t>> = given.chain(short).collect();
        if !self.w.spend(stored.len()) {
            return true;
        }
        stored.into_iter().any(|value| {
            self.is_put_in_session(value)
                && self.is_sent(value)
                && !self.is_beside_a_verification(value)
        })
    }

    /// Does the statement around a value speak of a session?
    fn is_put_in_session(&mut self, value: Node<'t>) -> bool {
        let mut cur = value;
        for _ in 0..MAX_STEPS {
            match self.w.parent(cur) {
                Some(p) if !is_block(p.kind()) => cur = p,
                _ => return mentions(self.w, cur, &self.o.sessions),
            }
        }
        self.w.hit_bound();
        true
    }

    /// Does the function around `node` verify a token?
    fn is_beside_a_verification(&mut self, node: Node<'t>) -> bool {
        let Some(function) = function_around(self.w, node).flatten() else {
            return false;
        };
        // They are in source order.
        let calls = &self.calls.verifying;
        let first = calls.partition_point(|(c, _)| c.start_byte() < function.start_byte());
        calls.get(first).is_some_and(|(c, _)| inside(*c, function))
    }

    /// Is this the application's session, or something read from it?
    pub(super) fn is_session(&mut self, value: Node<'t>) -> bool {
        let (src, lang) = (self.w.src(), self.w.lang());
        let mut cur = value;
        for _ in 0..MAX_STEPS {
            if !self.w.spend(1) {
                return false;
            }
            cur = unwrap_expr(cur);
            let part = |name: &str| cur.child_by_field_name(name);
            match cur.kind() {
                "attribute" | "member_expression" | "subscript" | "subscript_expression" => {
                    let Some(object) = part("object").or_else(|| part("value")) else {
                        return false;
                    };
                    match name_of(cur, src, lang) {
                        Some(name) if self.is_session_name(&name) => {
                            return !self.is_message_field(cur, object)
                                && self.holds_session(object, &name);
                        }
                        Some(_) => {
                            self.trail.by_attribute = cur.kind() == "attribute";
                            cur = object;
                        }
                        // `sessions[id]` reads one as `sessions.get(id)` does.
                        None => {
                            let get = name_of(object, src, lang).map(|n| format!("{n}_get"));
                            let kept = get.is_some_and(|n| {
                                self.o.session_functions.is_match(&normalize_name(&n))
                            });
                            return kept
                                && (self.by_key || !mentions(self.w, cur, &self.o.outside_parts));
                        }
                    }
                }
                "identifier" => return self.is_session_variable(cur),
                // `req.session || {}`
                "binary_expression" | "boolean_operator" if short_circuits(cur) => {
                    let and = matches!(operator(cur), Some("&&" | "and"));
                    let sides = [part("left").filter(|_| !and), part("right")];
                    let sides: Vec<Node<'t>> = sides.into_iter().flatten().collect();
                    return self.are_sessions(sides);
                }
                k if is_call(k) => {
                    let callee = part("function").map(unwrap_expr);
                    let object = callee.and_then(|c| c.child_by_field_name("object"));
                    let name = callee_name(self.w, cur).map(|n| normalize_name(&n));
                    let key = match syntax::arg_at(cur, 0) {
                        ArgFound::Found(a) => string_literal(a, src, lang),
                        _ => None,
                    };
                    match (object, key) {
                        // `request.session.get("member")`, `context.get("session")`
                        (Some(o), Some(k)) if name.as_deref() == Some("get") => {
                            if self.is_session_name(&k.value) {
                                return self.holds_session(o, &k.value);
                            }
                            self.trail.by_attribute = false;
                            cur = o;
                        }
                        _ => return self.gives_session(cur),
                    }
                }
                _ => return false,
            }
        }
        self.w.hit_bound()
    }

    fn is_session_name(&self, name: &str) -> bool {
        self.o.sessions.is_match(&normalize_name(name))
    }

    /// Is this no value, or one without anything in it: `null`, `{}`?
    pub(super) fn is_nothing(&self, value: Node<'t>) -> bool {
        let node = unwrap_expr(value);
        let empty =
            matches!(node.kind(), "object" | "dictionary") && named_children(node).is_empty();
        empty || literal(node, self.w.src(), self.w.lang()) == Some(Lit::Null)
    }

    /// Is one of these the session, and every other one too, or nothing at all?
    fn are_sessions(&mut self, values: Vec<Node<'t>>) -> bool {
        let mut found = false;
        for value in values {
            if self.is_nothing(value) {
                continue;
            }
            if !self.is_session(value) {
                return false;
            }
            found = true;
        }
        found
    }

    /// Is a variable bound to the session, and to nothing else? One that this file gives no
    /// value, or imports, is what its name says.
    fn is_session_variable(&mut self, variable: Node<'t>) -> bool {
        let named = self.is_session_name(&text(variable, self.w.src()));
        let Some(bindings) = bindings_of(self.w, variable) else {
            return false;
        };
        let sites = bindings.sites.into_iter();
        let mut sites = sites.filter(|s| !matches!(s.bound, Bound::Nothing));
        let (only, another) = (sites.next(), sites.next());
        let Some(site) = only else {
            return named;
        };
        if another.is_some() {
            return false;
        }
        match site.bound {
            Bound::Import => named,
            Bound::Value(v) if is_require(v, self.w.src()) => named,
            Bound::Value(v) => self.once(Source::Variable(site.at), None, false, |trace| {
                trace.is_session(v)
            }),
            Bound::Field { object, key, .. } => {
                let kept = self.is_session_name(&key);
                self.once(Source::Variable(site.at), None, false, |trace| {
                    if kept {
                        trace.holds_session(object, &key)
                    } else {
                        trace.is_session(object)
                    }
                })
            }
            _ => false,
        }
    }

    /// Is the field `field`, a session by its name, of this object the application's? The object
    /// has to be the request or what else a framework keeps the session on, the object that a
    /// method belongs to, an imported module, or the answer of a function that is named after
    /// the session (`(await auth.getSession()).data.session`).
    fn holds_session(&mut self, object: Node<'t>, field: &str) -> bool {
        let object = unwrap_expr(object);
        if is_own_object(self.w, object) {
            return !self.is_filled(object, field);
        }
        if mentions(self.w, object, &self.o.outside_parts) || self.is_sent(object) {
            return false;
        }
        if self.is_holder(object) {
            return self.is_from_framework(object) && !self.is_filled(object, field);
        }
        let resolved = self.w.unit().resolve(object);
        let imported = resolved
            .is_some_and(|r| matches!(r.via, Via::Import | Via::Module) && !r.path.contains("()"));
        imported || self.is_session(object)
    }

    /// Is the object called what frameworks keep the session on?
    fn is_holder(&self, object: Node<'t>) -> bool {
        name_of(object, self.w.src(), self.w.lang())
            .is_some_and(|n| self.o.session_holders.is_match(&normalize_name(&n)))
    }

    /// Is a `session` a field of a message that is only called a request? In Python, frameworks
    /// have it as an attribute of the request and read it as a dictionary:
    /// `request.session["id_token"]`, neither `request["session"]` nor
    /// `request.session.id_token`.
    fn is_message_field(&self, member: Node<'t>, object: Node<'t>) -> bool {
        self.w.py()
            && (member.kind() == "subscript" || self.trail.by_attribute)
            && name_of(object, self.w.src(), self.w.lang())
                .is_some_and(|n| self.o.session_mappings.is_match(&normalize_name(&n)))
    }

    /// Does an object come from the framework, as far as the file shows: is it a parameter, a
    /// part of one, something imported, or the answer of a function that is named after it
    /// (`useContext(Account)`)? What the code parses or puts together itself does not.
    fn is_from_framework(&mut self, object: Node<'t>) -> bool {
        let src = self.w.src();
        let mut left = vec![object];
        let mut seen = Vec::new();
        for _ in 0..MAX_STEPS {
            let Some(cur) = left.pop().map(unwrap_expr) else {
                return true;
            };
            if !self.w.spend(1) {
                return false;
            }
            let known = is_own_object(self.w, cur) || is_require(cur, src) || self.is_nothing(cur);
            if known || seen.contains(&cur.id()) {
                continue;
            }
            seen.push(cur.id());
            let part = |name: &str| cur.child_by_field_name(name);
            match cur.kind() {
                "attribute" | "member_expression" | "subscript" | "subscript_expression" => {
                    left.extend(part("object").or_else(|| part("value")));
                }
                "identifier" => {
                    let Some(bindings) = bindings_of(self.w, cur) else {
                        return false;
                    };
                    for site in bindings.sites {
                        match site.bound {
                            Bound::Nothing | Bound::Import => {}
                            Bound::Value(v) | Bound::Field { object: v, .. } => left.push(v),
                            Bound::Parameter(p) if self.is_given_by_framework(&p) => {}
                            _ => return false,
                        }
                    }
                }
                "binary_expression" | "boolean_operator" if short_circuits(cur) => {
                    left.extend(part("left"));
                    left.extend(part("right"));
                }
                k if is_call(k) => {
                    let name = callee_name(self.w, cur).map(|n| normalize_name(&n));
                    if !name.is_some_and(|n| self.o.holder_functions.is_match(&n)) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
        self.w.hit_bound()
    }

    /// Is a parameter what it is called? A decorator of its own may fill it with something else
    /// (`@Body() request`), and in Python the type of a request tells it from the body of one
    /// (`request: EnterRequest`).
    fn is_given_by_framework(&self, p: &Parameter<'t>) -> bool {
        let src = self.w.src();
        if self.w.py()
            && let Some(kind) = p.node.child_by_field_name("type")
            && let Some(name) = named_children(p.node).first()
            && self
                .o
                .session_mappings
                .is_match(&normalize_name(&text(*name, src)))
            && !self.o.request_types.is_match(&text(kind, src))
        {
            return false;
        }
        let mut cursor = p.node.walk();
        let mut decorators = p
            .node
            .children(&mut cursor)
            .filter(|c| c.kind() == "decorator");
        decorators.all(|d| {
            let of = d.named_child(0);
            let of = of.map(|e| e.child_by_field_name("function").unwrap_or(e));
            of.is_some_and(|e| self.is_holder(e))
        })
    }

    /// Does the file itself put something there that is not known to be the session
    /// (`self.session = json.loads(line)`, `req.session = unpack(cookie)`)? For the object that a
    /// method belongs to, its class tells.
    fn is_filled(&mut self, object: Node<'t>, field: &str) -> bool {
        let class = match is_own_object(self.w, object) {
            true => class_around(self.w, object),
            false => None,
        };
        // `this.session = this.session || await load()`: the other values decide.
        let place = Source::Field(class.map(|c| c.id()));
        self.once(place, Some(field), false, |trace| {
            class.is_some_and(|c| trace.is_constructor_field(c, field))
                || trace.is_assigned_otherwise(class, field)
        })
    }

    /// Does the file assign something else than the session to the field, in this class or, for
    /// None, on an object that frameworks keep it on?
    fn is_assigned_otherwise(&mut self, class: Option<Node<'t>>, field: &str) -> bool {
        let Some(given) = self.assigned_to(field) else {
            return true;
        };
        let before = std::mem::replace(&mut self.by_key, true);
        let otherwise = given.into_iter().any(|(object, value)| match class {
            Some(class) => {
                is_own_object(self.w, object)
                    && !self.is_stored_session(value)
                    && self.is_in_class(object, class)
            }
            None => self.is_holder(object) && !self.is_stored_session(value),
        });
        self.by_key = before;
        otherwise
    }

    /// Does `node` stand in this class? A work bound answers yes.
    fn is_in_class(&mut self, node: Node<'t>, class: Node<'t>) -> bool {
        !self.w.spend(WIDE_STEP_WORK)
            || class_around(self.w, node).is_some_and(|c| c.id() == class.id())
    }

    /// Does a parameter of the constructor declare the field (`constructor(private session)`)?
    fn is_constructor_field(&mut self, class: Node<'t>, field: &str) -> bool {
        let constructors = self.w.unit().functions_named("constructor").iter();
        constructors.map(|(_, f)| *f).any(|f| {
            let list = f.child_by_field_name("parameters").map(named_children);
            let declared = list.unwrap_or_default().into_iter().any(|p| {
                let name = p.child_by_field_name("pattern");
                declares_field(p) && name.is_some_and(|n| text(n, self.w.src()) == field)
            });
            (declared && self.is_in_class(f, class)) || !self.w.spend(1)
        })
    }

    /// Is a value that the file keeps as the session one: nothing yet, what the application puts
    /// together (its token is judged by [`Self::is_stored_as_sent`]), the session, or what a
    /// function has verified?
    fn is_stored_session(&mut self, value: Node<'t>) -> bool {
        let node = unwrap_expr(value);
        if self.is_nothing(node) {
            return true;
        }
        if matches!(node.kind(), "object" | "dictionary") {
            return !named_children(node).into_iter().any(is_spread);
        }
        self.is_session(node) || self.is_beside_a_verification(node)
    }

    /// Does a call give the session, by the names in its callee? A function of this file has to
    /// return it.
    fn gives_session(&mut self, call: Node<'t>) -> bool {
        let Some(callee) = call.child_by_field_name("function") else {
            // `new Session(sent)`
            return false;
        };
        if !self.w.spend(WIDE_STEP_WORK) {
            return false;
        }
        let Some(chain) = syntax::chain(callee, self.w.src(), self.w.lang()) else {
            return false;
        };
        let words: Vec<String> = chain.elems.iter().map(|e| normalize_name(e)).collect();
        if !self.o.session_functions.is_match(&words.join("_")) {
            return false;
        }
        if !self.by_key && (mentions(self.w, call, &self.o.outside_parts) || self.is_sent(call)) {
            return false;
        }
        match functions_called(self.w, callee) {
            None => true,
            Some(Called::Unread) => false,
            Some(Called::Functions(functions)) => {
                functions.into_iter().all(|f| self.returns_session(f))
            }
        }
    }

    fn returns_session(&mut self, function: Node<'t>) -> bool {
        let Some(values) = values_returned(self.w, function) else {
            return false;
        };
        self.once(Source::Function(function.id()), None, false, |trace| {
            trace.are_sessions(values)
        })
    }
}
