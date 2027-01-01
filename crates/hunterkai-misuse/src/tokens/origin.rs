//! Where a token comes from ([`comes_from`]): from a call of the file that signs it
//! ([`super::own`]), from the answer of an identity provider to a request of the same function,
//! from the arguments of an OAuth sign-in callback, or from the application's own session.
//!
//! Only the first proves that the token is genuine. The others tell that nobody outside hands
//! it in directly, on assumptions that the finding then states: the connection to the provider
//! was encrypted and its certificate checked, or the application stored the token after such a
//! step. So they keep a finding at Plausible and never drop it.
//!
//! The token is traced back from the decoding call through the fields it is read from, the
//! variables that hold them and the body of a response, to one place: a call, a parameter or
//! the session ([`super::session`]). A name alone never decides: a parameter `idToken`, a header
//! or a body field leaves the finding as it is, and so does anything the trace does not read. Nor
//! does an endpoint whose address the sender of a request names, or a function that is only
//! called after an exchange ([`super::exchange`]).

use hunterkai_parse::Node;

use crate::bindings::{Bound, Parameter, bindings_of};
use crate::context::TokenCalls;
use crate::lazy_regex::Regex;
use crate::names::normalize_name;
use crate::syntax::{self, ArgFound, name_of, named_children, string_literal, text, unwrap_expr};
use crate::tokens::order::short_circuits;
use crate::tokens::{
    Addresses, MAX_NODES, Matches, TokenLibrary, Tokens, callee_name, decoding_call, entry,
    is_call, mentions,
};
use crate::value_uses::{Walk, module_constant};

/// Most steps traced back from a token to where it comes from.
pub(super) const MAX_STEPS: usize = 32;
/// Most variables, fields and functions read one after the other for one token.
pub(super) const MAX_DEPTH: usize = 32;
/// Most bytes of the arguments of a request read for options.
const MAX_ARGUMENT_BYTES: usize = 4096;

/// Where a token comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Origin {
    /// The answer to a request that the function sends to an OAuth or OpenID Connect endpoint.
    Endpoint,
    /// The arguments of an OAuth sign-in callback.
    SignIn,
    /// The session of the application.
    Session,
    /// A call of the file that signs one, whichever way the code took.
    Own,
}

/// The names that tell where a token comes from. Regexes run over normalised names unless said
/// otherwise.
#[derive(Debug)]
pub(crate) struct Origins {
    /// Fields and variables that hold a token (`id_token`).
    pub tokens: Regex,
    /// Functions that send an HTTP request (`fetch`, `post`).
    pub requests: Regex,
    /// Names of the address of an endpoint that issues tokens or answers with claims
    /// (`token_url`), and the paths of one (over the raw string).
    pub addresses: Regex,
    pub paths: Regex,
    /// Names of functions that work on the answer of such an endpoint, and of their parameter.
    pub readers: Regex,
    pub responses: Regex,
    /// Methods that give the body of a response, functions that parse it, and methods and
    /// functions that only trim or convert text.
    pub bodies: Regex,
    pub parsers: Regex,
    pub conversions: Regex,
    /// Functions that send a request, whatever they belong to (`fetch`, `post`).
    pub senders: Regex,
    /// Functions that trade a code or a refresh token for tokens, and those whose names leave
    /// open whether they do (`fetch_token`).
    pub exchanges: Regex,
    pub fetchers: Regex,
    /// Methods that do so when they are called on one of `clients`.
    pub client_exchanges: Regex,
    pub clients: Regex,
    /// What an exchange is given, which a request may bring (`code`), and what that brings along
    /// to be checked (`state`).
    pub exchange_parameters: Regex,
    pub exchange_checks: Regex,
    /// Methods of libraries that are given the request or its parameters, and the names of what
    /// they do not read from it (`authorization`).
    pub request_readers: Regex,
    pub credentials: Regex,
    /// Parameters that a sign-in callback has, all of them, and the names of its last one.
    pub callback: Vec<String>,
    pub callback_ends: Regex,
    /// Names of the session, of the objects that frameworks keep it on (`req`, `locals`), of
    /// those that have it as a dictionary in Python, and of functions that give an object that
    /// has it (`use_context`).
    pub sessions: Regex,
    pub session_holders: Regex,
    pub session_mappings: Regex,
    /// Python annotations of a framework's request (over the source text).
    pub request_types: Regex,
    pub holder_functions: Regex,
    /// Functions that give the session, by all the names in the callee (`get_server_session`,
    /// `sessions_open`).
    pub session_functions: Regex,
    /// Names of a request, of the parts of one that its sender chooses, and names that are such
    /// a part when they are read from a request (`request.json`).
    pub outside: Regex,
    pub outside_parts: Regex,
    pub request_parts: Regex,
    /// What the application or the framework keeps on a request (`req.session`), and the address
    /// it was sent to.
    pub application_parts: Regex,
    /// Words in the names of what a request or a message brings (`auth_header`).
    pub carriers: Regex,
    /// Names of methods that frameworks call, and of decorators that only change how a function
    /// is called, not who calls it.
    pub framework_methods: Regex,
    pub plain_decorators: Regex,
    /// Classes, by API path, that call no method of those that extend them (`abc.ABC`).
    pub plain_bases: Vec<String>,
    /// Decorators that make a field a column of a stored record.
    pub stored_fields: Regex,
    /// Source text of an option that gives the certificate check up.
    pub unchecked: Regex,
}

/// Where the token that the call at `node` decodes comes from, if it is one of the places
/// [`Origin`] names. `calls` are those of the unit that verify or sign a token of the library.
pub(crate) fn comes_from<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    library: &TokenLibrary,
    tokens: &Tokens,
    calls: &TokenCalls<'t>,
    matches: &Matches<'_, 't>,
) -> Option<Origin> {
    let (call, entry) = decoding_call(w, node, library, matches)?;
    let token = entry.token.argument(w, call)?;
    let mut trace = Trace::new(w, tokens, calls);
    let origin = match trace.is_own(token) {
        true => Some(Origin::Own),
        false => trace.back(token),
    };
    if trace.w.bounded() { None } else { origin }
}

/// What is read for its value, one inside the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Source {
    /// A variable, by the place that binds it.
    Variable(usize),
    /// A field of a class, by its node id, or one of what a framework hands on.
    Field(Option<usize>),
    /// A function, by its node id.
    Function(usize),
}

/// Where the request of a call goes, as far as the code shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Address {
    /// To an endpoint that issues tokens or answers with claims.
    Endpoint,
    /// To one that nothing speaks of.
    Other,
    /// Over a connection that is not encrypted, or to where the sender of a request says.
    Open,
}

/// What was read on the way from the token to where the trace stands.
#[derive(Clone, Debug, Default)]
pub(super) struct Trail {
    /// The name closest to the token, as written: the field it is read from, or else the
    /// variable that holds it.
    pub name: Option<String>,
    /// The fields read, the last one last, without those found in an object of the file.
    pub fields: Vec<String>,
    /// The body of a response was read.
    body: bool,
    /// It holds the token and nothing else: no field was read from it.
    whole: bool,
    /// The field read last is a Python attribute, and no entry of a dictionary.
    pub by_attribute: bool,
}

pub(super) struct Trace<'x, 'q, 't> {
    pub w: &'x mut Walk<'q, 't>,
    pub o: &'x Origins,
    pub addresses: &'x Addresses,
    pub calls: &'x TokenCalls<'t>,
    pub trail: Trail,
    /// What is read is stored in the session, so a request may say which one is asked for.
    pub by_key: bool,
    /// The variables and functions being read for what they hold or return, each with the field
    /// asked for.
    reading: Vec<(Source, Option<String>)>,
    /// The parameters met on the way that nothing in the unit decides, and whether each is the
    /// value itself rather than what a part of it is read from.
    pub undecided: Vec<(Parameter<'t>, bool)>,
}

impl<'x, 'q, 't> Trace<'x, 'q, 't> {
    pub(super) fn new(
        w: &'x mut Walk<'q, 't>,
        tokens: &'x Tokens,
        calls: &'x TokenCalls<'t>,
    ) -> Trace<'x, 'q, 't> {
        Trace {
            w,
            o: &tokens.origins,
            addresses: &tokens.addresses,
            calls,
            trail: Trail::default(),
            by_key: false,
            reading: Vec::new(),
            undecided: Vec::new(),
        }
    }

    pub(super) fn back(&mut self, token: Node<'t>) -> Option<Origin> {
        let mut cur = token;
        for _ in 0..MAX_STEPS {
            if !self.w.spend(1) {
                return None;
            }
            cur = unwrap_expr(cur);
            // A field was read on the way.
            let field = !self.trail.fields.is_empty();
            match cur.kind() {
                "attribute" | "member_expression" | "subscript" | "subscript_expression" => {
                    let written = name_of(cur, self.w.src(), self.w.lang())?;
                    let name = normalize_name(&written);
                    let object = cur
                        .child_by_field_name("object")
                        .or_else(|| cur.child_by_field_name("value"))?;
                    if field && self.o.sessions.is_match(&name) && self.is_session(cur) {
                        return self.session();
                    }
                    if self.o.bodies.is_match(&name) {
                        self.read_body();
                    } else {
                        self.read(written);
                        self.trail.by_attribute = cur.kind() == "attribute";
                    }
                    cur = object;
                }
                "identifier" | "shorthand_property_identifier" => {
                    let written = text(cur, self.w.src());
                    let name = normalize_name(&written);
                    if field && self.o.sessions.is_match(&name) && self.is_session(cur) {
                        return self.session();
                    }
                    let mut bound = bindings_of(self.w, cur)?
                        .sites
                        .into_iter()
                        .map(|s| s.bound)
                        .filter(|b| !matches!(b, Bound::Nothing));
                    let only = bound.next();
                    if bound.next().is_some() {
                        return None;
                    }
                    if self.trail.name.is_none() {
                        self.trail.name = Some(written.into_owned());
                    }
                    match only? {
                        Bound::Value(v) => cur = v,
                        Bound::Field { object, key, .. } => {
                            self.read(key);
                            cur = object;
                        }
                        Bound::Parameter(p) => return self.parameter(&p, &name),
                        _ => return None,
                    }
                }
                k if is_call(k) => {
                    let name = normalize_name(&callee_name(self.w, cur)?);
                    let callee = cur
                        .child_by_field_name("function")
                        .or_else(|| cur.child_by_field_name("constructor"))?;
                    let object = callee.child_by_field_name("object");
                    let first = match syntax::arg_at(cur, 0) {
                        ArgFound::Found(a) => Some(a),
                        ArgFound::Absent => None,
                        ArgFound::Unknown => return None,
                    };
                    let key = first.and_then(|a| string_literal(a, self.w.src(), self.w.lang()));
                    match (object, key, first) {
                        // `tokens.get("id_token")`
                        (Some(o), Some(k), _) if name == "get" && !self.is_address(&k.value) => {
                            self.read(k.value);
                            self.trail.by_attribute = false;
                            cur = o;
                        }
                        (Some(o), _, None) if self.o.bodies.is_match(&name) => {
                            self.read_body();
                            cur = o;
                        }
                        (Some(o), _, _) if self.o.conversions.is_match(&name) => cur = o,
                        (_, _, Some(a))
                            if self.o.parsers.is_match(&name)
                                || (object.is_none() && self.o.conversions.is_match(&name)) =>
                        {
                            cur = a;
                        }
                        _ => return self.answer(cur, &name, object),
                    }
                }
                // `{ id_token: body.id_token }`
                "object" | "dictionary" => {
                    let field = self.trail.fields.pop()?;
                    cur = entry(self.w, cur, &field)?;
                }
                _ => return None,
            }
        }
        self.w.hit_bound();
        None
    }

    /// A field is read from the value: the one closest to the token names it.
    fn read(&mut self, name: String) {
        if self.trail.fields.is_empty() {
            self.trail.name = Some(name.clone());
        }
        self.trail.fields.push(name);
    }

    fn read_body(&mut self) {
        self.trail.body = true;
        self.trail.whole = self.trail.fields.is_empty();
    }

    /// The answer of `read` about a variable or function, and `again` when it is being read
    /// already.
    pub(super) fn once<T>(
        &mut self,
        source: Source,
        field: Option<&str>,
        again: T,
        read: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let key = (source, field.map(str::to_string));
        if self.reading.contains(&key) {
            return again;
        }
        if self.reading.len() >= MAX_DEPTH {
            self.w.hit_bound();
            return again;
        }
        self.reading.push(key);
        let found = read(self);
        self.reading.pop();
        found
    }

    /// Is the value a token by its name?
    pub(super) fn is_named_token(&self) -> bool {
        let name = self.trail.name.as_deref();
        name.is_some_and(|n| self.o.tokens.is_match(&normalize_name(n)))
    }

    /// Is a value, or what a text begins with, something that the sender of a request chooses:
    /// `request.json["url"]`, `req.query.next.trim()`, `${req.body.issuer}/token`? A work bound
    /// answers yes.
    pub(super) fn is_sent(&mut self, node: Node<'t>) -> bool {
        self.leads_outside(node, false)
    }

    /// The same, or a parameter: what the function around it was given.
    pub(super) fn is_given(&mut self, node: Node<'t>) -> bool {
        self.leads_outside(node, true)
    }

    fn leads_outside(&mut self, node: Node<'t>, parameters: bool) -> bool {
        let mut left = vec![node];
        // `url = url.trim()` reads itself.
        let mut seen = Vec::new();
        for _ in 0..MAX_STEPS {
            let Some(cur) = left.pop().map(unwrap_expr) else {
                return false;
            };
            if !self.w.spend(1) {
                return true;
            }
            if seen.contains(&cur.id()) {
                continue;
            }
            seen.push(cur.id());
            let field = |name: &str| cur.child_by_field_name(name);
            match cur.kind() {
                "attribute" | "member_expression" | "subscript" | "subscript_expression" => {
                    let object = field("object").or_else(|| field("value"));
                    let name = name_of(cur, self.w.src(), self.w.lang());
                    if let (Some(name), Some(object)) = (name, object)
                        && self.is_request_part(&name, object)
                    {
                        return true;
                    }
                    left.extend(object);
                }
                "identifier" | "shorthand_property_identifier" => {
                    let Some(bindings) = bindings_of(self.w, cur) else {
                        return true;
                    };
                    for site in bindings.sites {
                        match site.bound {
                            Bound::Value(v) => left.push(v),
                            Bound::Field { object, key, .. } => {
                                if self.is_request_part(&key, object) {
                                    return true;
                                }
                                left.push(object);
                            }
                            Bound::Parameter(_) if parameters => return true,
                            _ => {}
                        }
                    }
                }
                "binary_expression" | "binary_operator" | "boolean_operator" => {
                    // Either side of `a || b` may be the value. A sum begins with its first text,
                    // and says where it leads with the one after `https://`.
                    let (first, second) = (field("left"), field("right"));
                    let both = short_circuits(cur) || first.is_some_and(|f| self.is_scheme(f));
                    left.extend(second.filter(|_| both));
                    left.extend(first);
                }
                "ternary_expression" => {
                    left.extend(field("alternative"));
                    left.extend(field("consequence"));
                }
                // `then if test else other`
                "conditional_expression" => {
                    let parts = named_children(cur);
                    left.extend([2, 0].iter().filter_map(|i| parts.get(*i)));
                }
                "template_string" | "string" | "concatenated_string" => {
                    left.extend(self.leading_value(cur));
                }
                k if is_call(k) => {
                    let name = callee_name(self.w, cur).map(|n| normalize_name(&n));
                    let name = name.unwrap_or_default();
                    let callee = field("function").or_else(|| field("constructor"));
                    let converts = self.o.parsers.is_match(&name)
                        || (callee.is_some_and(|c| c.kind() == "identifier")
                            && self.o.conversions.is_match(&name));
                    let object = callee.and_then(|c| c.child_by_field_name("object"));
                    if converts && let ArgFound::Found(a) = syntax::arg_at(cur, 0) {
                        left.push(a);
                    } else if parameters && self.sends_request(&name, object) {
                        // The answer, whoever gave the client.
                    } else if self.addresses.functions.is_match(&name) {
                        // `new URL("/token", issuer)`
                        left.extend(field("arguments").map(named_children).unwrap_or_default());
                    } else {
                        // `request.json()`, `params.get("next")`: what the method belongs to.
                        left.extend(callee.filter(|_| object.is_some()));
                    }
                }
                _ => {}
            }
        }
        self.w.hit_bound();
        true
    }

    /// Is `name`, read from `object`, a part of a request that its sender chooses?
    pub(super) fn is_request_part(&mut self, name: &str, object: Node<'t>) -> bool {
        let name = normalize_name(name);
        if self.o.outside_parts.is_match(&name) {
            return mentions(self.w, object, &self.o.outside);
        }
        self.o.request_parts.is_match(&name) && self.is_request(object)
    }

    /// Is this what the code calls the request?
    pub(super) fn is_request(&self, node: Node<'t>) -> bool {
        name_of(node, self.w.src(), self.w.lang())
            .is_some_and(|n| self.o.outside.is_match(&normalize_name(&n)))
    }

    /// Is a text no more than the scheme of an address?
    fn is_scheme(&self, node: Node<'t>) -> bool {
        let written = text(node, self.w.src()).to_ascii_lowercase();
        let written = written.trim_matches(|c: char| c.is_whitespace() || "\"'`".contains(c));
        matches!(written, "http://" | "https://")
    }

    /// The value that a text begins with, after no more than a scheme.
    fn leading_value(&self, string: Node<'t>) -> Option<Node<'t>> {
        for part in named_children(string) {
            match part.kind() {
                "string_start" => {}
                "string_fragment" | "string_content" if self.is_scheme(part) => {}
                "template_substitution" | "interpolation" => {
                    return named_children(part).first().copied();
                }
                // `"https://" f"{issuer}/token"`
                "string" => return Some(part),
                _ => return None,
            }
        }
        None
    }

    /// The result of a call: the answer to a request, or the tokens of an exchange.
    fn answer(&mut self, call: Node<'t>, name: &str, object: Option<Node<'t>>) -> Option<Origin> {
        if self.is_unprotected(call) {
            return None;
        }
        if self.is_exchange(call, name, object) {
            return Some(Origin::Endpoint);
        }
        let issued = self.is_named_token() || self.trail.whole;
        (self.o.requests.is_match(name) && issued && self.address(call) == Address::Endpoint)
            .then_some(Origin::Endpoint)
    }

    /// Do the arguments of a request give the certificate check up? A call without any sends
    /// none.
    pub(super) fn is_unprotected(&mut self, call: Node<'t>) -> bool {
        let Some(arguments) = call.child_by_field_name("arguments") else {
            return true;
        };
        if arguments.byte_range().len() > MAX_ARGUMENT_BYTES {
            self.w.hit_bound();
            return true;
        }
        let raw = self.w.src().get(arguments.byte_range());
        raw.is_none_or(|r| self.o.unchecked.is_match(&String::from_utf8_lossy(r)))
    }

    pub(super) fn is_client(&self, object: Node<'t>) -> bool {
        name_of(object, self.w.src(), self.w.lang())
            .is_some_and(|n| self.o.clients.is_match(&normalize_name(&n)))
    }

    /// Does the call take a request itself, as a function that reads its token would?
    pub(super) fn takes_request(&self, call: Node<'t>) -> bool {
        call.child_by_field_name("arguments")
            .is_some_and(|args| named_children(args).into_iter().any(|a| self.is_request(a)))
    }

    /// Where the request of a call goes.
    pub(super) fn address(&mut self, call: Node<'t>) -> Address {
        let (src, lang) = (self.w.src(), self.w.lang());
        let named = ["url", "uri"].iter().find_map(|n| {
            match syntax::arg_named(call, &[n.to_string()], src, lang) {
                ArgFound::Found(a) => Some(a),
                _ => None,
            }
        });
        // The method may come first: `request("POST", url)`.
        let positional = (0..2).filter_map(|i| match syntax::arg_at(call, i) {
            ArgFound::Found(a) => Some(a),
            _ => None,
        });
        let candidates: Vec<Node<'t>> = named.into_iter().chain(positional).collect();
        let mut found = Address::Other;
        let mut first = true;
        for address in candidates {
            let address = unwrap_expr(address);
            if matches!(address.kind(), "object" | "dictionary") {
                continue;
            }
            let method = string_literal(address, src, lang)
                .is_some_and(|s| s.value.bytes().all(|b| b.is_ascii_uppercase()));
            let value = module_constant(self.w, address).unwrap_or(address);
            let mut named = false;
            let mut names = Vec::new();
            let mut stack = vec![address];
            if value.id() != address.id() {
                stack.push(value);
            }
            let mut seen = 0usize;
            while let Some(n) = stack.pop() {
                seen += 1;
                if seen > MAX_NODES {
                    self.w.hit_bound();
                    return Address::Open;
                }
                match n.kind() {
                    "identifier" | "property_identifier" => {
                        names.push(normalize_name(&text(n, src)));
                    }
                    "string_fragment" | "string_content" => {
                        let raw = text(n, src);
                        if raw.trim_start().to_ascii_lowercase().starts_with("http://") {
                            return Address::Open;
                        }
                        named |= self.o.paths.is_match(&raw);
                    }
                    _ => stack.extend(named_children(n)),
                }
            }
            names.reverse();
            named |= self.o.addresses.is_match(&names.join("_"));
            if (named || (first && !method)) && self.is_sent(address) {
                return Address::Open;
            }
            first &= method;
            if named {
                found = Address::Endpoint;
            }
        }
        found
    }

    fn is_address(&self, value: &str) -> bool {
        value.contains("://") || value.starts_with('/')
    }

    /// A parameter holds the token: an argument of a sign-in callback, or a response whose body
    /// it is, in a function that reads the answer of an endpoint.
    fn parameter(&mut self, p: &Parameter<'t>, root: &str) -> Option<Origin> {
        let (src, lang) = (self.w.src(), self.w.lang());
        if self.o.outside.is_match(root) {
            return None;
        }
        if self.trail.body && self.o.responses.is_match(root) {
            if !(self.trail.whole || self.is_named_token()) {
                return None;
            }
            let index = self.w.unit().index();
            let names = index.scope_names(p.node.start_byte(), p.node.end_byte(), None);
            return names
                .iter()
                .any(|n| self.o.readers.is_match(&normalize_name(n)))
                .then_some(Origin::Endpoint);
        }
        let list = self.w.parent(p.node)?;
        let names: Vec<String> = named_children(list)
            .into_iter()
            .map(|n| {
                let name = n.child_by_field_name("pattern").unwrap_or(n);
                normalize_name(&name_of(name, src, lang).unwrap_or_default())
            })
            .collect();
        let callback = self.o.callback.iter().all(|c| names.contains(c))
            && names
                .last()
                .is_some_and(|n| self.o.callback_ends.is_match(n));
        (callback && self.is_named_token()).then_some(Origin::SignIn)
    }
}
