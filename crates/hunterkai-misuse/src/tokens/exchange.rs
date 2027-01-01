//! Whether a call gets a token from an identity provider, for a code or a refresh token.
//!
//! Its name says so (`exchangeCodeForTokens`), and names are easily wrong: `fetchToken(req)` may
//! take the token out of a header that anybody can send. So a function that the file shows is
//! read: what it returns has to be the answer to a request that it sends. For one that stands
//! elsewhere, the call has to look like an exchange. It may be given the code that a request
//! brings back from the provider, and nothing else of that request. And a name that leaves open
//! where the token comes from needs more beside it: a code, a client, the address of an endpoint.

use std::collections::HashSet;

use hunterkai_parse::Node;

use crate::bindings::{Bound, Site, bindings_of, is_class};
use crate::functions::{Called, functions_called, is_own_object, values_returned};
use crate::names::normalize_name;
use crate::syntax::{self, ArgFound, name_of, named_children, string_literal, text, unwrap_expr};
use crate::tokens::order::inside;
use crate::tokens::origin::{Address, Origin, Source, Trace};
use crate::tokens::{callee_name, entry, is_call, mentions};
use crate::value_uses::is_function;

/// Most nodes read of what a call is given, or of what a function returns.
const MAX_PARTS: usize = 1024;

/// What values are made of, through the variables that they read.
#[derive(Clone, Copy, Debug, Default)]
struct Parts {
    /// Something that the sender of a request chooses, other than what an exchange is for.
    sent: bool,
    /// What an exchange is given: a code, a refresh token, the address of an endpoint.
    exchange: bool,
    /// The answer to a request over a protected connection.
    answer: bool,
}

/// The reading of such values.
struct Survey<'t> {
    parts: Parts,
    /// The function that returns the values. The functions in them belong to its answer
    /// (`new Promise((resolve) => ...)`), and what those are called with is no part of a request.
    function: Option<Node<'t>>,
    /// The nodes still to read, each with whether a part of it was read that a request may
    /// bring (`url.searchParams`).
    left: Vec<(Node<'t>, bool)>,
}

impl<'t> Trace<'_, '_, 't> {
    /// Does the call trade a code or a refresh token for the token?
    pub(super) fn is_exchange(
        &mut self,
        call: Node<'t>,
        name: &str,
        object: Option<Node<'t>>,
    ) -> bool {
        let client = object.is_some_and(|o| self.is_client(o));
        let says = self.o.exchanges.is_match(name)
            || (client && self.o.client_exchanges.is_match(name) && !self.takes_request(call));
        if !says && !self.o.fetchers.is_match(name) {
            return false;
        }
        let Some(callee) = call.child_by_field_name("function") else {
            return false;
        };
        let mut functions = match functions_called(self.w, callee) {
            Some(Called::Functions(functions)) => functions,
            Some(Called::Unread) => return false,
            None => Vec::new(),
        };
        if object.is_some_and(|o| !is_own_object(self.w, o)) {
            // `exchangeCode(code) { return this.library.exchangeCode(code); }`
            functions.retain(|f| !inside(call, *f));
        }
        if !functions.is_empty() {
            return functions.into_iter().all(|f| self.gives_tokens(f, call));
        }
        if !self.is_named_token() {
            return false;
        }
        let arguments = arguments_of(call);
        if object.is_some() && self.o.request_readers.is_match(name) {
            let credentials = &self.o.credentials;
            return !arguments
                .into_iter()
                .any(|a| mentions(self.w, a, credentials));
        }
        let parts = self.parts_of(arguments, None);
        !parts.sent && (says || client || parts.exchange)
    }

    /// Does a function of the file give back the answer to a request that it sends? On some of
    /// its ways it may give nothing, or what it has kept, and on none what it was given.
    fn gives_tokens(&mut self, function: Node<'t>, call: Node<'t>) -> bool {
        let (src, lang) = (self.w.src(), self.w.lang());
        // It reads the request itself, under the same name.
        let parameters = function.child_by_field_name("parameters");
        let parameters = parameters.map(named_children).unwrap_or_default();
        let reads_request = parameters.into_iter().any(|p| {
            let name = ["pattern", "name"]
                .iter()
                .find_map(|f| p.child_by_field_name(f))
                .or_else(|| (p.kind() == "typed_parameter").then(|| p.named_child(0))?);
            name_of(name.unwrap_or(p), src, lang)
                .is_some_and(|n| self.o.outside.is_match(&normalize_name(&n)))
        });
        let mut arguments = arguments_of(call);
        arguments.retain(|a| !(reads_request && self.is_request(*a)));
        if self.parts_of(arguments, None).sent {
            return false;
        }
        let Some(values) = values_returned(self.w, function) else {
            return false;
        };
        self.once(Source::Function(function.id()), None, false, |trace| {
            let mut found = false;
            for value in values {
                match trace.is_answer(value, function) {
                    Some(true) => found = true,
                    Some(false) => return false,
                    None => {}
                }
            }
            found
        })
    }

    /// Is a value that `function` returns the answer to a request? None when it does not tell, as
    /// for one that was kept (`if (kept) return kept;`).
    fn is_answer(&mut self, value: Node<'t>, function: Node<'t>) -> Option<bool> {
        if self.is_nothing(value) {
            return None;
        }
        let trail = self.trail.clone();
        let origin = self.back(value);
        self.trail = trail.clone();
        if origin == Some(Origin::Endpoint) {
            return Some(true);
        }
        let mut value = unwrap_expr(value);
        while matches!(value.kind(), "object" | "dictionary")
            && let Some(field) = self.trail.fields.pop()
        {
            if let Some(held) = entry(self.w, value, &field) {
                value = unwrap_expr(held);
                continue;
            }
            // `{ ...given, error }` gives what it was given.
            self.trail = trail;
            let spread = named_children(value).into_iter().filter(|e| is_spread(*e));
            let mut spread = spread.filter_map(|e| e.named_child(0));
            return spread.any(|e| self.is_given(e)).then_some(false);
        }
        let given = self.is_given(value);
        let named = self.is_named_token();
        self.trail = trail;
        if given {
            return Some(false);
        }
        let parts = self.parts_of(vec![value], Some(function));
        match parts {
            Parts { sent: true, .. } => Some(false),
            Parts { answer: true, .. } => named.then_some(true),
            _ => None,
        }
    }

    /// What `values` are made of. Past a work bound they may be anything.
    fn parts_of(&mut self, values: Vec<Node<'t>>, function: Option<Node<'t>>) -> Parts {
        let mut survey = Survey {
            parts: Parts::default(),
            function,
            left: values.into_iter().map(|v| (v, false)).collect(),
        };
        let mut seen = HashSet::new();
        for _ in 0..MAX_PARTS {
            if survey.parts.sent {
                return survey.parts;
            }
            let Some((node, part)) = survey.left.pop() else {
                return survey.parts;
            };
            if !self.w.spend(1) {
                break;
            }
            let cur = unwrap_expr(node);
            if seen.insert((cur.id(), part)) {
                self.survey(cur, part, &mut survey);
            }
        }
        self.w.hit_bound();
        survey.parts.sent = true;
        survey.parts
    }

    fn survey(&mut self, node: Node<'t>, part: bool, survey: &mut Survey<'t>) {
        let (src, lang) = (self.w.src(), self.w.lang());
        let field = |name: &str| node.child_by_field_name(name);
        match node.kind() {
            "identifier" | "shorthand_property_identifier" => {
                self.survey_variable(node, part, survey);
            }
            "attribute" | "member_expression" | "subscript" | "subscript_expression" => {
                let Some(object) = field("object").or_else(|| field("value")) else {
                    return;
                };
                match name_of(node, src, lang) {
                    Some(name) => self.survey_field(&name, object, part, survey),
                    None => survey.left.push((object, part)),
                }
            }
            // `{ code: req.query.code }`, `code=request.args["code"]`
            "pair" | "keyword_argument" => {
                let key = field("key").or_else(|| field("name"));
                let key = key.and_then(|k| name_of(k, src, lang));
                if !key.is_some_and(|k| self.is_for_exchange(&k, survey)) {
                    survey.left.extend(field("value").map(|v| (v, false)));
                }
            }
            "string_fragment" | "string_content" => {
                let written = text(node, src);
                survey.parts.exchange |= written.contains("://") && self.o.paths.is_match(&written);
            }
            k if is_call(k) => self.survey_call(node, part, survey),
            k if is_function(k) => {
                if survey.function.is_some() {
                    survey.left.extend(field("body").map(|b| (b, false)));
                }
            }
            k if is_class(k) => {}
            _ => {
                let children = named_children(node).into_iter();
                survey.left.extend(children.map(|c| (c, part)));
            }
        }
    }

    /// Is this the name of something that an exchange is given, which a request may bring? The
    /// address of an endpoint speaks of one too, and a request may not choose it.
    fn is_for_exchange(&self, name: &str, survey: &mut Survey<'t>) -> bool {
        let name = normalize_name(name);
        let parameter = self.o.exchange_parameters.is_match(&name);
        survey.parts.exchange |= parameter || self.o.addresses.is_match(&name);
        parameter || self.o.exchange_checks.is_match(&name)
    }

    fn survey_variable(&mut self, variable: Node<'t>, part: bool, survey: &mut Survey<'t>) {
        let written = text(variable, self.w.src());
        if self.is_for_exchange(&written, survey) {
            return;
        }
        let name = normalize_name(&written);
        let request = self.o.outside.is_match(&name);
        let Some(bindings) = bindings_of(self.w, variable) else {
            survey.parts.sent = true;
            return;
        };
        // What the variable holds is seen in the file.
        let mut shown = false;
        for site in bindings.sites {
            match site.bound {
                // `const request = getRequest()` is what its name says.
                Bound::Value(v) if request && is_call(unwrap_expr(v).kind()) => {}
                Bound::Value(v) => {
                    shown = true;
                    survey.left.push((v, part));
                }
                Bound::Field { object, key, .. } => {
                    shown = true;
                    self.survey_field(&key, object, part, survey);
                }
                Bound::Parameter(p) => {
                    shown |= survey
                        .function
                        .is_some_and(|f| p.function.id() != f.id() && inside(p.function, f));
                }
                Bound::Opaque => {
                    if let Some(v) = self.managed(&site) {
                        shown = true;
                        survey.left.push((v, part));
                    }
                }
                Bound::Nothing | Bound::Import => {}
            }
        }
        survey.parts.sent |= !shown && (request || self.o.outside_parts.is_match(&name));
    }

    /// The value that a `with` statement gives a name: `with client.post(address) as answer`.
    fn managed(&self, site: &Site<'t>) -> Option<Node<'t>> {
        let root = self.w.unit().parsed.root();
        let name = root.named_descendant_for_byte_range(site.at, site.at + 1)?;
        let target = self.w.parent(name)?;
        let pattern = self.w.parent(target)?;
        (pattern.kind() == "as_pattern").then(|| pattern.named_child(0))?
    }

    /// The field `field` is read from `object`.
    fn survey_field(&mut self, field: &str, object: Node<'t>, part: bool, survey: &mut Survey<'t>) {
        if self.is_for_exchange(field, survey) {
            return;
        }
        let name = normalize_name(field);
        if !part && self.is_request(object) && self.o.application_parts.is_match(&name) {
            // `req.session`, `req.url`
            return;
        }
        if self.is_request_part(field, object) {
            survey.parts.sent = true;
            return;
        }
        let part = part || self.o.outside_parts.is_match(&name);
        survey.left.push((object, part));
    }

    fn survey_call(&mut self, call: Node<'t>, part: bool, survey: &mut Survey<'t>) {
        let callee = call
            .child_by_field_name("function")
            .or_else(|| call.child_by_field_name("constructor"));
        let callee = callee.map(unwrap_expr);
        let object = callee.and_then(|c| c.child_by_field_name("object"));
        let name = callee_name(self.w, call).map(|n| normalize_name(&n));
        let name = name.unwrap_or_default();
        let arguments = arguments_of(call);
        if let Some(object) = object {
            // `params.get("code")`
            let key = match syntax::arg_at(call, 0) {
                ArgFound::Found(a) => string_literal(a, self.w.src(), self.w.lang()),
                _ => None,
            };
            if key.is_some_and(|k| self.is_for_exchange(&k.value, survey)) {
                return;
            }
            // `client.callbackParams(req)`, `request.build_absolute_uri()`
            let reader = self.o.request_readers.is_match(&name);
            let own = !part && self.is_request(object) && self.o.application_parts.is_match(&name);
            if reader || own {
                return;
            }
        }
        if !arguments.is_empty() && self.sends_request(&name, object) {
            match self.is_unprotected(call) || self.address(call) == Address::Open {
                true => survey.parts.sent = true,
                false => survey.parts.answer = true,
            }
            // What it sends is no part of the answer, and what the callbacks do with that is.
            let callbacks = arguments.into_iter().filter(|a| is_function(a.kind()));
            survey.left.extend(callbacks.map(|a| (a, false)));
            return;
        }
        match object {
            Some(_) => survey.left.extend(callee.map(|c| (c, part))),
            // `headers()`
            None => {
                let whole = arguments.is_empty() && self.o.outside_parts.is_match(&name);
                survey.parts.sent |= whole;
            }
        }
        // `new URL(req.url)` is the address that it is given.
        let part = part && self.addresses.functions.is_match(&name);
        survey.left.extend(arguments.into_iter().map(|a| (a, part)));
    }

    /// Does a function of this name send a request itself: any `fetch`, and `get` of a client?
    pub(super) fn sends_request(&self, name: &str, object: Option<Node<'t>>) -> bool {
        self.o.senders.is_match(name)
            || (self.o.requests.is_match(name)
                && object.is_some_and(|o| {
                    let of = name_of(o, self.w.src(), self.w.lang());
                    self.is_client(o)
                        || of.is_some_and(|n| self.addresses.clients.is_match(&normalize_name(&n)))
                }))
    }
}

fn arguments_of(call: Node<'_>) -> Vec<Node<'_>> {
    let arguments = call.child_by_field_name("arguments");
    arguments.map(named_children).unwrap_or_default()
}

/// Does this entry of an object bring those of another one?
pub(super) fn is_spread(entry: Node<'_>) -> bool {
    matches!(entry.kind(), "spread_element" | "dictionary_splat")
}
