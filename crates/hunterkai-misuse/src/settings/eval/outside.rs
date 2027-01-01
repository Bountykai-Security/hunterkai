//! Whether a value comes from outside the program: from a request, a query or a message, from
//! the answer of another machine, or from what the other side of a connection showed.
//!
//! None of these is a setting. Whoever sends a message chooses what is in it, and that a
//! certificate is self-signed is what the other side says of itself. The names in an expression
//! tell most of it. A variable is judged by what it is bound to, a few bindings back, and a
//! parameter by who calls its function: a decorated handler, a function that answers queries or
//! that a client may call, and a function handed to a call get what arrives there. A callback of
//! `relays.forEach(...)` gets the elements of `relays`, which are judged on their own.

use hunterkai_parse::Node;

use crate::bindings::{Bound, Parameter, bindings_of};
use crate::exports::is_remote;
use crate::names::normalize_name;
use crate::settings::eval::Eval;
use crate::syntax::{self, ArgFound, name_of, named_children, text, unwrap_expr};
use crate::value_uses::is_function;

/// Most nodes of an expression read for the names in it.
const MAX_ORIGIN_NODES: usize = 64;
/// Most bindings followed back from an object to tell whether it is request data.
pub(super) const MAX_ORIGIN_HOPS: usize = 4;
/// Most steps climbed from a function to the call it is handed to.
const MAX_HOLDER_CLIMB: usize = 8;

/// Who gives a parameter its value, as far as the code around its function shows.
#[derive(Clone, Copy, Debug)]
pub(super) enum Giver<'t> {
    /// Whoever calls the function.
    Callers,
    /// Whoever sends a request, a query or a message.
    Outside,
    /// The call the function is handed to, which passes what arrives there.
    Handed,
    /// This call, which passes the elements of what it is called on or given.
    Elements(Node<'t>),
}

impl<'t> Eval<'_, '_, 't> {
    /// Does the object hold request data, by the names in it? A variable is judged by what it is
    /// bound to, a few bindings back; its own name counts when nothing shows that.
    pub(in crate::settings) fn is_request_data(&mut self, object: Node<'t>, hops: usize) -> bool {
        self.is_from_outside(object, hops, true)
    }

    /// The same; without `callbacks`, what a function handed to a call gets is not known to come
    /// from outside (`defineConfig(({ mode }) => ...)`).
    pub(super) fn is_from_outside(
        &mut self,
        object: Node<'t>,
        hops: usize,
        callbacks: bool,
    ) -> bool {
        let src = self.w.src();
        let mut stack = vec![object];
        let mut seen = 0usize;
        while let Some(n) = stack.pop() {
            seen += 1;
            if seen > MAX_ORIGIN_NODES || !self.w.spend(1) {
                // Too long to read: not known to be a setting.
                self.w.hit_bound();
                return true;
            }
            if matches!(n.kind(), "call" | "call_expression" | "new_expression")
                && self.is_received(n)
            {
                return true;
            }
            let variable = n.kind() == "identifier" && !self.is_member_name(n);
            let name = match n.kind() {
                "identifier" | "property_identifier" | "shorthand_property_identifier" => {
                    normalize_name(&text(n, src))
                }
                _ => String::new(),
            };
            let (whole, part) = (
                self.c.requests.is_match(&name),
                self.c.request_parts.is_match(&name),
            );
            if variable {
                match self.bound_outside(n, hops, callbacks) {
                    Some(true) => return true,
                    None if whole || part => return true,
                    _ => {}
                }
            } else if whole {
                return true;
            } else if part {
                match self.object_outside(n, hops, callbacks) {
                    Some(true) | None => return true,
                    Some(false) => {}
                }
            }
            stack.extend(named_children(n));
        }
        false
    }

    /// Does this call give what another machine sent: the answer of an HTTP client, the body of
    /// one, or a text that the function is handed and parses?
    fn is_received(&mut self, call: Node<'t>) -> bool {
        let (src, lang) = (self.w.src(), self.w.lang());
        let callee = call
            .child_by_field_name("function")
            .or_else(|| call.child_by_field_name("constructor"))
            .map(unwrap_expr);
        let Some(callee) = callee else {
            return false;
        };
        let Some(name) = name_of(callee, src, lang).map(|n| normalize_name(&n)) else {
            return false;
        };
        let receiver = callee.child_by_field_name("object").map(unwrap_expr);
        if receiver.is_some() && self.c.bodies.is_match(&name) {
            return true;
        }
        let path = match receiver.and_then(|r| name_of(r, src, lang)) {
            Some(r) => format!("{}_{name}", normalize_name(&r)),
            None => name,
        };
        if self.c.clients.is_match(&path) {
            return true;
        }
        let whole = self.compact_text(callee).unwrap_or_default();
        self.c.conversions.json.contains(&whole)
            && matches!(syntax::arg_at(call, 0), ArgFound::Found(a) if self.is_handed_text(a))
    }

    /// Is this a text that the function got from its caller (`JSON.parse(text)`,
    /// `json.loads(body.decode())`)? What it says is not known to be the application's own.
    fn is_handed_text(&mut self, node: Node<'t>) -> bool {
        let mut cur = unwrap_expr(node);
        for _ in 0..MAX_ORIGIN_HOPS {
            // `text.toString()`, `body.decode("utf-8")`.
            let receiver = matches!(cur.kind(), "call" | "call_expression")
                .then(|| cur.child_by_field_name("function").map(unwrap_expr))
                .flatten()
                .and_then(|f| f.child_by_field_name("object"));
            match receiver {
                Some(r) => cur = unwrap_expr(r),
                None => break,
            }
        }
        cur.kind() == "identifier"
            && bindings_of(self.w, cur).is_some_and(|b| {
                let mut sites = b.sites.iter();
                sites.any(|s| matches!(&s.bound, Bound::Parameter(p) if p.default.is_none()))
            })
    }

    /// Does the object of the member name `name` come from outside? None when the code does not
    /// show where it comes from: only the result of a call, and a variable with a visible value,
    /// tell.
    fn object_outside(&mut self, name: Node<'t>, hops: usize, callbacks: bool) -> Option<bool> {
        let member = self.w.parent(name)?;
        let object = unwrap_expr(member.child_by_field_name("object")?);
        match object.kind() {
            // The call is read on its own.
            "call" | "call_expression" | "new_expression" => Some(false),
            "identifier" => self.bound_outside(object, hops, callbacks),
            _ => None,
        }
    }

    /// Is this identifier the name of a Python attribute or keyword argument?
    fn is_member_name(&self, ident: Node<'t>) -> bool {
        self.w.parent(ident).is_some_and(|p| {
            let holds = |field: &str| {
                p.child_by_field_name(field)
                    .is_some_and(|c| c.id() == ident.id())
            };
            (p.kind() == "attribute" && holds("attribute"))
                || (p.kind() == "keyword_argument" && holds("name"))
        })
    }

    /// Is the variable bound to data from outside? None when no binding of it shows a value.
    fn bound_outside(&mut self, variable: Node<'t>, hops: usize, callbacks: bool) -> Option<bool> {
        let name = text(variable, self.w.src()).into_owned();
        if self.w.py() && matches!(name.as_str(), "self" | "cls") {
            return Some(false);
        }
        let Some(bindings) = bindings_of(self.w, variable) else {
            return Some(true);
        };
        let mut shown = None;
        for site in bindings.sites {
            let parameter = match &site.bound {
                Bound::Parameter(p) => Some(p.clone()),
                // Python's `**arguments`.
                Bound::Opaque => self.other_keywords(site.at),
                _ => None,
            };
            let from: Vec<Node<'t>> = match (&site.bound, parameter) {
                (Bound::Value(v), _) => vec![*v],
                (Bound::Field { object, .. }, _) => vec![*object],
                (_, Some(p)) => match (self.argument_of(&p), self.giver(&p)) {
                    (Some(a), _) => vec![a],
                    (None, Giver::Outside) => return Some(true),
                    // A callback's own options object is what its name says.
                    (None, Giver::Handed)
                        if callbacks && !self.c.objects.is_match(&normalize_name(&name)) =>
                    {
                        return Some(true);
                    }
                    (None, Giver::Elements(call)) => self.sources_of_elements(call),
                    _ => continue,
                },
                _ => continue,
            };
            for from in from {
                if self.active.contains(&from.id()) {
                    continue;
                }
                if hops >= MAX_ORIGIN_HOPS {
                    self.w.hit_bound();
                    return Some(true);
                }
                self.active.push(from.id());
                let outside = self.is_from_outside(from, hops + 1, callbacks);
                self.active.pop();
                if outside {
                    return Some(true);
                }
                shown = Some(false);
            }
        }
        shown
    }

    /// What `call` takes the elements from that it passes to the function it is handed: the
    /// object it is a method of, and its other arguments.
    pub(super) fn sources_of_elements(&self, call: Node<'t>) -> Vec<Node<'t>> {
        let callee = call.child_by_field_name("function").map(unwrap_expr);
        let receiver = callee.and_then(|c| c.child_by_field_name("object"));
        let arguments = call.child_by_field_name("arguments");
        let others = arguments.map(named_children).unwrap_or_default();
        receiver
            .into_iter()
            .chain(others.into_iter().filter(|a| {
                let value = a.child_by_field_name("value").unwrap_or(*a);
                !is_function(unwrap_expr(value).kind())
            }))
            .collect()
    }

    /// Who gives a parameter its value.
    pub(super) fn giver(&mut self, p: &Parameter<'t>) -> Giver<'t> {
        if let Some(g) = self.givers.get(&p.node.id()) {
            return *g;
        }
        let g = if self.takes_request(p) || is_remote(self.w, &self.c.remote_directives, p.function)
        {
            Giver::Outside
        } else {
            match self.handed_to(p.function) {
                Giver::Callers if self.answers_query(p) => Giver::Outside,
                other => other,
            }
        };
        self.givers.insert(p.node.id(), g);
        g
    }

    /// Does somebody outside the program choose what the parameter `name` is? A command-line
    /// option that the unit declares reaches the function that runs the command the same way,
    /// and that one is a setting.
    pub(super) fn is_given_outside(&mut self, name: &str, p: &Parameter<'t>) -> bool {
        match self.giver(p) {
            Giver::Callers => false,
            Giver::Outside => true,
            Giver::Handed => !self.is_declared(&normalize_name(name)),
            Giver::Elements(call) => {
                let sources = self.sources_of_elements(call);
                sources.into_iter().any(|s| self.is_request_data(s, 0))
            }
        }
    }

    /// Is `object` what a function handed to a call gets, and `key` a command-line option that
    /// the unit declares: `.option("--insecure").action((args) => ...)`?
    pub(super) fn is_declared_option_of(&mut self, object: Node<'t>, key: &str) -> bool {
        if object.kind() != "identifier" || !self.is_declared(key) {
            return false;
        }
        bindings_of(self.w, object).is_some_and(|b| {
            !b.sites.is_empty()
                && b.sites.iter().all(|s| match &s.bound {
                    Bound::Parameter(p) => matches!(self.giver(p), Giver::Handed),
                    _ => false,
                })
        })
    }

    /// Does the function take its parameters from a request: a decorated route handler, or a
    /// parameter with a decorator of its own (`@Query("insecure") insecure`)?
    fn takes_request(&mut self, p: &Parameter<'t>) -> bool {
        let mut cursor = p.node.walk();
        if p.node
            .children(&mut cursor)
            .any(|c| c.kind() == "decorator")
        {
            return true;
        }
        self.decorators(p.function).into_iter().any(|d| {
            name_of(d, self.w.src(), self.w.lang())
                .is_some_and(|n| self.c.handlers.is_match(&normalize_name(&n)))
        })
    }

    /// The decorators of a Python function, without the arguments they are called with.
    pub(super) fn decorators(&self, function: Node<'t>) -> Vec<Node<'t>> {
        let Some(definition) = self
            .w
            .parent(function)
            .filter(|d| d.kind() == "decorated_definition")
        else {
            return Vec::new();
        };
        let mut cursor = definition.walk();
        definition
            .children(&mut cursor)
            .filter(|c| c.kind() == "decorator")
            .filter_map(|d| d.named_child(0))
            .map(|e| e.child_by_field_name("function").unwrap_or(e))
            .collect()
    }

    /// Is this what the client of a query interface asks with: the second parameter of
    /// `(_, args) => ...` or `(parent, { id }) => ...`, or in Python one after `info`?
    fn answers_query(&mut self, p: &Parameter<'t>) -> bool {
        let Some(list) = self.w.parent(p.node) else {
            return false;
        };
        let parameters = named_children(list);
        let Some(at) = parameters.iter().position(|n| n.id() == p.node.id()) else {
            return false;
        };
        let name = |i: usize| {
            let node = parameters.get(i)?;
            let named = ["pattern", "name", "left"]
                .iter()
                .find_map(|field| node.child_by_field_name(field))
                .or_else(|| (node.kind() == "typed_parameter").then(|| node.named_child(0))?)
                .unwrap_or(*node);
            name_of(named, self.w.src(), self.w.lang()).map(|n| normalize_name(&n))
        };
        if self.w.py() {
            at >= 2 && name(1).is_some_and(|n| self.c.query_context.is_match(&n))
        } else {
            at == 1 && name(0).is_some_and(|n| self.c.query_parents.is_match(&n))
        }
    }

    /// The call a function is handed to, and what that call passes it.
    fn handed_to(&mut self, function: Node<'t>) -> Giver<'t> {
        let mut cur = function;
        let mut climbed = 0usize;
        while let Some(parent) = self.w.parent(cur) {
            climbed += 1;
            if climbed > MAX_HOLDER_CLIMB {
                self.w.hit_bound();
                return Giver::Handed;
            }
            match parent.kind() {
                "parenthesized_expression"
                | "as_expression"
                | "satisfies_expression"
                | "keyword_argument" => cur = parent,
                "arguments" | "argument_list" => {
                    let Some(call) = self.w.parent(parent) else {
                        break;
                    };
                    let name = self.callee_name(call).unwrap_or_default();
                    return if self.c.iterations.is_match(&name) {
                        Giver::Elements(call)
                    } else {
                        Giver::Handed
                    };
                }
                _ => break,
            }
        }
        if self.is_listener(function) {
            Giver::Handed
        } else {
            Giver::Callers
        }
    }

    /// Is the function handed by its name to a call that runs it with every message
    /// (`socket.on("probe", onProbe)`, `client.on("data", this.read.bind(this))`)?
    fn is_listener(&mut self, function: Node<'t>) -> bool {
        let names = self.function_names(function);
        if names.is_empty() {
            return false;
        }
        let (src, lang) = (self.w.src(), self.w.lang());
        for listener in &self.c.listeners {
            let calls = self.w.unit().calls_to(listener);
            if !self.w.spend(calls.len()) {
                // Not known who calls it.
                return true;
            }
            for call in calls {
                let arguments = call.child_by_field_name("arguments");
                let handed = arguments.map(named_children).unwrap_or_default();
                let is_named = |a: &Node<'t>| {
                    let mut value = unwrap_expr(a.child_by_field_name("value").unwrap_or(*a));
                    // `this.read.bind(this)`
                    if value.kind() == "call_expression"
                        && let Some(callee) = value.child_by_field_name("function")
                        && let Some(bound) = callee.child_by_field_name("object")
                    {
                        value = unwrap_expr(bound);
                    }
                    matches!(
                        value.kind(),
                        "identifier" | "member_expression" | "attribute"
                    ) && name_of(value, src, lang).is_some_and(|n| names.contains(&n))
                };
                if handed.iter().any(is_named) {
                    return true;
                }
            }
        }
        false
    }

    /// Is this a state that the other side of a connection showed, or that an error or an answer
    /// tells (`cert.selfSigned`, `error.untrusted`)? `config.peer.insecure` is a setting: a
    /// settings object holds it.
    pub(super) fn is_fact(&mut self, object: Node<'t>, key: &str) -> bool {
        if !self.c.states.is_match(key) {
            return false;
        }
        let (src, lang) = (self.w.src(), self.w.lang());
        let mut cur = unwrap_expr(object);
        let mut fact = false;
        let mut bound = false;
        for _ in 0..MAX_ORIGIN_NODES {
            if !self.w.spend(1) {
                return true;
            }
            let is_call = matches!(cur.kind(), "call" | "call_expression" | "new_expression");
            let named = if is_call {
                cur.child_by_field_name("function")
                    .or_else(|| cur.child_by_field_name("constructor"))
                    .map(unwrap_expr)
            } else {
                Some(cur)
            };
            let Some(named) = named else {
                return fact;
            };
            let name = name_of(named, src, lang).map(|n| normalize_name(&n));
            if name.as_deref().is_some_and(|n| self.c.objects.is_match(n)) {
                return false;
            }
            fact |= name.is_some_and(|n| self.c.facts.is_match(&n));
            let inner = named
                .child_by_field_name("object")
                .or_else(|| named.child_by_field_name("value"));
            cur = match inner {
                Some(inner) => unwrap_expr(inner),
                None if named.kind() == "identifier" && !bound => {
                    // What the variable is, by the one value it is given.
                    bound = true;
                    match self.only_value(named) {
                        Some(value) => value,
                        None => return fact || self.is_caught(named),
                    }
                }
                None => return fact,
            };
        }
        self.w.hit_bound();
        true
    }

    /// The value of a variable that is bound once, to one.
    pub(super) fn only_value(&mut self, variable: Node<'t>) -> Option<Node<'t>> {
        let bindings = bindings_of(self.w, variable)?;
        match bindings.sites.as_slice() {
            [only] => match &only.bound {
                Bound::Value(v) => Some(unwrap_expr(*v)),
                Bound::Field { object, .. } => Some(unwrap_expr(*object)),
                _ => None,
            },
            _ => None,
        }
    }

    /// Does an exception handler bind the variable (`catch (problem)`, `except OSError as
    /// problem`)?
    fn is_caught(&mut self, variable: Node<'t>) -> bool {
        let Some(bindings) = bindings_of(self.w, variable) else {
            return true;
        };
        let root = self.w.unit().parsed.root();
        bindings.sites.iter().any(|s| {
            let mut cur = root.named_descendant_for_byte_range(s.at, s.at + 1);
            // `except (OSError, ValueError) as problem` nests no deeper than this.
            while let Some(n) = cur {
                match n.kind() {
                    "catch_clause" | "except_clause" | "except_group_clause" => return true,
                    "identifier" | "as_pattern_target" | "as_pattern" => cur = self.w.parent(n),
                    _ => return false,
                }
            }
            false
        })
    }
}
