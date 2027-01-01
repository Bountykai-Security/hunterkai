//! Whether anything shows that a token which a function takes as a parameter comes from outside.
//!
//! `function memberOf(token) { return decode(token).sub }` is an open door when a handler passes
//! a header to it, and none when the program made the token a moment ago. The function alone does
//! not say. What does ([`Trace::is_filled_from_outside`]):
//!
//! * a call in sight passes what a request, a header, a cookie or a message brings, by the names
//!   in the argument and in what its variables hold;
//! * a framework calls the function: it is handed over as a value (`app.use(requireMember)`,
//!   `Depends(current_member)`), it has a decorator, its parameter carries more than a type, it
//!   takes a request too, it is a method that frameworks call by its name or one of a class that
//!   extends a package's, or a directive lets the clients of the application call it;
//! * the caller is a function whose own parameter is filled in one of these ways.
//!
//! The other files of the scan are asked the same about their calls ([`super::callers`]), also
//! about those of the functions that only pass the token on. With no sign at all the finding is
//! held, and its message says that nobody knows where the token comes from. Anything that is not
//! read, and a work bound, count as a sign. A field of a record that a function takes
//! (`memberOf(record.seal)`) is none, as long as nothing shows that the record comes from outside.

use hunterkai_parse::Node;

use crate::bindings::{
    Bound, Parameter, argument_index, bindings_of, class_around, declares_field, function_around,
    is_class,
};
use crate::catalog::catalog;
use crate::context::TokenCalls;
use crate::exports::{exported, exported_at, is_open, is_remote};
use crate::functions::{Called, functions_called, is_own_object, own_class, values_returned};
use crate::index::DefKind;
use crate::names::normalize_name;
use crate::settings::{
    GivenIn, Home, Module, OtherFiles, SettingQuestion, Switch, TokenParameter, extends,
};
use crate::syntax::{self, ArgFound, Lit, literal, name_of, named_children, text, unwrap_expr};
use crate::tokens::callers::{Bases, bases_of, is_member_handed_over};
use crate::tokens::origin::{MAX_STEPS, Source, Trace};
use crate::tokens::{MAX_NODES, Matches, TokenLibrary, Tokens, decoding_call, is_call};
use crate::value_uses::{Walk, is_function, occurrences_of};

/// What holds back the finding of a token that the function around the call at `node` only takes
/// as a parameter, without a sign that it comes from outside. None when there is a sign, or when
/// the token is something else.
pub(crate) fn only_given<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    library: &TokenLibrary,
    tokens: &Tokens,
    calls: &TokenCalls<'t>,
    matches: &Matches<'_, 't>,
    others: OtherFiles<'_>,
) -> Option<Switch> {
    let (call, entry) = decoding_call(w, node, library, matches)?;
    let token = entry.token.argument(w, call)?;
    let mut trace = Trace::new(w, tokens, calls);
    let parameter = trace.parameter_taken(token)?;
    if trace.is_filled_from_outside(&parameter) || trace.w.bounded() {
        return None;
    }
    let questions = trace.questions(&parameter, others)?;
    (!trace.w.bounded()).then(|| Switch::by_callers(questions, others))
}

/// Does a value that a call passes come from a request, a message or a framework, as far as the
/// unit shows? Also yes when it is what a function takes that other files call: nobody asks them
/// about that one. A work bound answers yes.
pub(super) fn is_from_outside<'t>(w: &mut Walk<'_, 't>, tokens: &Tokens, value: Node<'t>) -> bool {
    let calls = TokenCalls::default();
    let mut trace = Trace::new(w, tokens, &calls);
    if trace.is_brought(value) {
        return true;
    }
    let taken = std::mem::take(&mut trace.undecided);
    let mut whole = taken.into_iter().filter(|(_, whole)| *whole);
    whole.any(|(p, _)| is_open(trace.w, p.function)) || trace.w.bounded()
}

/// The classes of the unit that extend the class of this name, also through one another. Making
/// an object of one calls the constructor of the class, unless it has its own.
pub(super) fn subclasses(w: &mut Walk<'_, '_>, class: &str) -> Vec<String> {
    let unit = w.unit();
    let root = unit.parsed.root();
    let classes: Vec<Node<'_>> = unit
        .index()
        .defs
        .iter()
        .filter(|d| d.kind == DefKind::Class)
        .filter_map(|d| root.descendant_for_byte_range(d.start, d.end))
        .collect();
    let mut out: Vec<String> = Vec::new();
    let mut extended = vec![class.to_string()];
    while let Some(name) = extended.pop() {
        if !w.spend(classes.len() + 1) {
            break;
        }
        for c in &classes {
            let own = c.child_by_field_name("name");
            let Some(own) = own.and_then(|n| name_of(n, w.src(), w.lang())) else {
                continue;
            };
            if own != class && !out.contains(&own) && extends(w.src(), *c, &name) {
                extended.push(own.clone());
                out.push(own);
            }
        }
    }
    out
}

/// What of an expression is read for the token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Read {
    /// All of it.
    Whole,
    /// A part, or a value kept in it.
    Part,
    /// What one of its methods gives.
    Receiver,
}

impl Read {
    /// How an object is read when a member of it is.
    fn part(self) -> Read {
        match self {
            Read::Whole => Read::Part,
            read => read,
        }
    }
}

/// What the body of a class says of a field.
#[derive(Default)]
struct Declared<'t> {
    values: Vec<Node<'t>>,
    /// It is declared, with or without a value.
    named: bool,
    /// It is a column of a stored record.
    column: bool,
}

/// Does the unit hand the function that `name` calls on to something else, which then calls it
/// (`app.use(requireMember)`)? A work bound answers yes.
fn is_handed_over<'t>(w: &mut Walk<'_, 't>, name: &str) -> bool {
    let Some(places) = occurrences_of(w, name.as_bytes(), MAX_NODES) else {
        return true;
    };
    places.into_iter().any(|p| is_reference(w, p.node))
}

/// Is an occurrence of a function's name one that reads the function without calling it, other
/// than to export it?
pub(super) fn is_reference<'t>(w: &mut Walk<'_, 't>, name: Node<'t>) -> bool {
    let Some(parent) = w.parent(name) else {
        return false;
    };
    let is = |field: &str| {
        parent
            .child_by_field_name(field)
            .is_some_and(|c| c.id() == name.id())
    };
    match parent.kind() {
        "arguments" | "argument_list" => !in_class_head(w, parent),
        "spread_element" | "array" | "list" | "return_statement" | "arrow_function" => true,
        "keyword_argument" => is("value"),
        "pair" => is("value") && !exported_at(w, name).any(),
        "object" => !exported_at(w, name).any(),
        "assignment" | "assignment_expression" => is("right") && !exported_at(w, name).any(),
        "variable_declarator" => is("value"),
        _ => false,
    }
}

/// Do these arguments name the classes that a Python class extends?
fn in_class_head<'t>(w: &Walk<'_, 't>, arguments: Node<'t>) -> bool {
    w.parent(arguments).is_some_and(|p| is_class(p.kind()))
}

/// Is a function a direct member of an object that the module exports? One further down
/// (`{ Query: { member: (parent, args) => ... } }`) is written for a framework.
fn is_exported_function<'t>(w: &mut Walk<'_, 't>, function: Node<'t>) -> bool {
    let around = w.parent(function);
    let object = around.and_then(|p| match p.kind() {
        "pair" => w.parent(p),
        _ => Some(p),
    });
    let nested = object
        .and_then(|o| w.parent(o))
        .is_some_and(|p| p.kind() == "pair");
    !nested && exported_at(w, function).any()
}

impl<'t> Trace<'_, '_, 't> {
    /// The parameter that holds the token and nothing else.
    fn parameter_taken(&mut self, token: Node<'t>) -> Option<Parameter<'t>> {
        let mut cur = token;
        for _ in 0..MAX_STEPS {
            if !self.w.spend(1) {
                return None;
            }
            cur = unwrap_expr(cur);
            if is_call(cur.kind()) {
                let callee = cur.child_by_field_name("function")?;
                let name = name_of(callee, self.w.src(), self.w.lang())?;
                if !self.o.conversions.is_match(&normalize_name(&name)) {
                    return None;
                }
                cur = match (callee.child_by_field_name("object"), syntax::arg_at(cur, 0)) {
                    (Some(object), ArgFound::Absent) => object,
                    (None, ArgFound::Found(a)) => a,
                    _ => return None,
                };
                continue;
            }
            if cur.kind() != "identifier" {
                return None;
            }
            let bound = bindings_of(self.w, cur)?.sites.into_iter().map(|s| s.bound);
            let mut bound = bound.filter(|b| !matches!(b, Bound::Nothing));
            let only = bound.next()?;
            if bound.next().is_some() {
                return None;
            }
            match only {
                Bound::Value(v) => cur = v,
                Bound::Parameter(p) if !p.field => return Some(p),
                _ => return None,
            }
        }
        self.w.hit_bound();
        None
    }

    /// Does anything in the unit show that the parameter is filled with what somebody outside
    /// sends? One that is being asked about already gives nothing new.
    fn is_filled_from_outside(&mut self, p: &Parameter<'t>) -> bool {
        let place = Source::Variable(p.node.start_byte());
        self.once(place, None, false, |trace| {
            trace.is_filled_by_framework(p) || trace.is_filled_by_caller(p)
        })
    }

    /// Does a framework call the function, or fill the parameter by what it is declared with?
    fn is_filled_by_framework(&mut self, p: &Parameter<'t>) -> bool {
        let (src, lang) = (self.w.src(), self.w.lang());
        // `token: str = Depends(scheme)`, `token: Annotated[str, Header()]`, `@Query() token`.
        let default = match p.default {
            Some(d) if self.w.py() => literal(d, src, lang) != Some(Lit::Null),
            // A default of JavaScript is only what the parameter holds when nothing is passed.
            Some(d) => self.is_brought(d),
            None => false,
        };
        let declared = p.node.child_by_field_name("type");
        let marked = declared.is_some_and(|t| text(t, src).contains('(')) || is_decorated(p.node);
        if default || marked {
            return true;
        }
        let Some(list) = self.w.parent(p.node) else {
            return true;
        };
        // A function that takes a request, next to the token or as it.
        let parameters = named_children(list);
        if !self.w.spend(parameters.len()) {
            return true;
        }
        let takes_request = parameters.into_iter().any(|n| {
            let named = n.child_by_field_name("pattern").unwrap_or(n);
            let typed = n.child_by_field_name("type");
            // `({ req }) => ...` takes one too.
            let mut names = match named.kind() {
                "object_pattern" => named_children(named),
                _ => vec![named],
            }
            .into_iter()
            .map(|n| n.child_by_field_name("key").unwrap_or(n))
            .map(|n| normalize_name(&text(n, src)));
            names.any(|n| self.o.outside.is_match(&n) || self.o.credentials.is_match(&n))
                || typed.is_some_and(|t| self.o.request_types.is_match(&text(t, src)))
        });
        if takes_request {
            return true;
        }
        let function = p.function;
        let Some(around) = self.w.parent(function) else {
            return true;
        };
        // Anything but a name that is bound to the function is unread.
        let class = own_class(self.w, function);
        let names = self.function_names(function);
        let named = !names.is_empty() || exported_at(self.w, function).any();
        let bound = named
            && match around.kind() {
                "pair" | "object" => is_exported_function(self.w, function),
                "arguments" | "argument_list" => false,
                _ => true,
            };
        if !bound || self.has_calling_decorator(function, around) {
            return true;
        }
        let directives = catalog()
            .configuration
            .as_ref()
            .map(|c| &c.remote_directives);
        if directives.is_some_and(|d| is_remote(self.w, d, function)) {
            return true;
        }
        let constructor = names.iter().any(|n| is_constructor(n));
        if let Some(class) = class.filter(|_| !constructor)
            && matches!(bases_of(self.w, self.o, class), Bases::Unread)
        {
            return true;
        }
        names.iter().any(|name| {
            // A method is reached through its object, any other function also by its name.
            (class.is_some() && self.o.framework_methods.is_match(&normalize_name(name)))
                || (!is_constructor(name)
                    && ((class.is_none() || constructor) && is_handed_over(self.w, name)
                        || is_member_handed_over(self.w, name)))
        })
    }

    /// Does the function have a decorator that may call it or register it?
    fn has_calling_decorator(&self, function: Node<'t>, around: Node<'t>) -> bool {
        let (src, lang) = (self.w.src(), self.w.lang());
        let is_plain = |d: Node<'t>| {
            let named = named_children(d).first().copied().map(|n| match n.kind() {
                "call" | "call_expression" => n.child_by_field_name("function").unwrap_or(n),
                _ => n,
            });
            named
                .and_then(|n| name_of(n, src, lang))
                .is_some_and(|n| self.o.plain_decorators.is_match(&normalize_name(&n)))
        };
        let mut decorators: Vec<Node<'t>> = Vec::new();
        for holder in [function, around] {
            // In a class body the decorators of a method stand before it.
            let mut before = function.prev_named_sibling();
            while let Some(d) = before.filter(|d| d.kind() == "decorator") {
                decorators.push(d);
                before = d.prev_named_sibling();
            }
            if holder.id() == function.id() || around.kind() == "decorated_definition" {
                let own = named_children(holder).into_iter();
                decorators.extend(own.filter(|d| d.kind() == "decorator"));
            }
        }
        !decorators.into_iter().all(is_plain)
    }

    /// Does a call in the unit pass something from outside for the parameter?
    fn is_filled_by_caller(&mut self, p: &Parameter<'t>) -> bool {
        let position = argument_index(
            self.w,
            &Parameter {
                field: false,
                ..p.clone()
            },
        );
        let named = p.node.child_by_field_name("name").unwrap_or(p.node);
        let name = name_of(named, self.w.src(), self.w.lang());
        let class = class_around(self.w, p.function);
        let class = class
            .and_then(|c| c.child_by_field_name("name"))
            .and_then(|n| name_of(n, self.w.src(), self.w.lang()));
        let mut calls: Vec<Node<'t>> = Vec::new();
        for function in self.function_names(p.function) {
            let found = self.w.unit().calls_to(&function).to_vec();
            if !self.w.spend(found.len()) {
                return true;
            }
            if is_constructor(&function) {
                // `super().__init__(token)` in a class that extends this one.
                for call in found {
                    let extending = class_around(self.w, call)
                        .zip(class.as_deref())
                        .is_some_and(|(c, name)| extends(self.w.src(), c, name));
                    if extending {
                        calls.push(call);
                    }
                }
            } else {
                calls.extend(found);
            }
        }
        calls.into_iter().any(|call| {
            let by_position = position.map(|i| syntax::arg_at(call, i));
            let by_name = name.as_ref().map(|n| {
                let name = std::slice::from_ref(n);
                syntax::arg_named(call, name, self.w.src(), self.w.lang())
            });
            let passed = [by_position, by_name.filter(|_| self.w.py())];
            passed.into_iter().flatten().any(|a| match a {
                ArgFound::Found(a) => self.is_brought(a),
                ArgFound::Absent => false,
                // `load(*arguments)`
                ArgFound::Unknown => true,
            })
        })
    }

    /// Does a value come from outside, by the names in it and in what its variables hold? The
    /// parameters it leads to that nothing in the unit decides are noted.
    fn is_brought(&mut self, value: Node<'t>) -> bool {
        let mut left = vec![(value, Read::Whole)];
        let mut seen = Vec::new();
        for _ in 0..MAX_NODES {
            let Some((cur, read)) = left.pop() else {
                return false;
            };
            if !self.w.spend(1) {
                return true;
            }
            if seen.contains(&(cur.id(), read)) {
                continue;
            }
            seen.push((cur.id(), read));
            let kind = cur.kind();
            let named = matches!(
                kind,
                "identifier"
                    | "property_identifier"
                    | "shorthand_property_identifier"
                    | "string_fragment"
                    | "string_content"
            );
            if named {
                let name = normalize_name(&text(cur, self.w.src()));
                if self.o.carriers.is_match(&name) || self.o.outside.is_match(&name) {
                    return true;
                }
            }
            match kind {
                "identifier" | "shorthand_property_identifier" => {
                    if self.is_no_variable(cur) {
                        continue;
                    }
                    let Some(bindings) = bindings_of(self.w, cur) else {
                        return true;
                    };
                    for site in bindings.sites {
                        match site.bound {
                            Bound::Value(v) => left.push((v, read)),
                            Bound::Field { object, key, .. } => {
                                if self.o.carriers.is_match(&normalize_name(&key)) {
                                    return true;
                                }
                                left.push((object, read.part()));
                            }
                            Bound::Parameter(p) => {
                                let whole = read == Read::Whole;
                                let noted = self.undecided.len();
                                if self.is_filled_from_outside(&p) {
                                    return true;
                                }
                                // What is passed whole for a part of the value is a part too.
                                let passed = self.undecided.iter_mut().skip(noted);
                                passed.for_each(|(_, w)| *w &= whole);
                                let known = |(q, w): &(Parameter<'t>, bool)| {
                                    q.node.id() == p.node.id() && (*w || !whole)
                                };
                                if !self.undecided.iter().any(known) {
                                    self.undecided.push((p, whole));
                                }
                            }
                            // A loop variable, a part of a list: not read.
                            Bound::Opaque => return true,
                            Bound::Nothing | Bound::Import => {}
                        }
                    }
                }
                "member_expression" | "attribute" | "subscript_expression" | "subscript" => {
                    if !self.follow_member(cur, read, &mut left) {
                        return true;
                    }
                }
                k if is_function(k) || is_class(k) => {}
                _ => {
                    if is_call(kind)
                        && let Some(callee) = cur.child_by_field_name("function")
                        && callee.kind() == "identifier"
                        && let Some(Called::Functions(functions)) = functions_called(self.w, callee)
                    {
                        for f in functions {
                            let values = values_returned(self.w, f).unwrap_or_default();
                            left.extend(values.into_iter().map(|v| (v, read)));
                        }
                    }
                    for child in named_children(cur) {
                        let method = is_call(kind)
                            && matches!(child.kind(), "member_expression" | "attribute");
                        left.push((child, if method { Read::Receiver } else { read }));
                    }
                }
            }
        }
        self.w.hit_bound();
        true
    }

    /// Read on from a member: the object it belongs to, and the values that the unit stores in
    /// it. False when it is a field of the own object that the class gives nothing: it may hold
    /// anything, unless it is a column of a stored record.
    fn follow_member(
        &mut self,
        member: Node<'t>,
        read: Read,
        left: &mut Vec<(Node<'t>, Read)>,
    ) -> bool {
        let (src, lang) = (self.w.src(), self.w.lang());
        let field = |name: &str| member.child_by_field_name(name);
        let object = field("object").or_else(|| field("value"));
        let parts = named_children(member).into_iter();
        left.extend(parts.map(|part| (part, read.part())));
        let (Some(object), Some(name)) = (object, name_of(member, src, lang)) else {
            return true;
        };
        let Some(assigned) = self.assigned_to(&name) else {
            return false;
        };
        let written = text(object, src);
        let class = class_around(self.w, member).filter(|_| is_own_object(self.w, object));
        let mut given = Vec::new();
        for (holder, value) in assigned {
            let same = text(holder, src) == written
                && class.is_none_or(|c| {
                    class_around(self.w, value).is_some_and(|around| around.id() == c.id())
                });
            if same {
                given.push(value);
            }
        }
        let mut declared = Declared::default();
        if let Some(class) = class {
            declared = self.declared(class, &name);
            given.append(&mut declared.values);
            // A field that starts out empty is filled somewhere else.
            given.retain(|v| !self.is_empty_value(*v));
        }
        // A method belongs to what a framework puts there; the name of its type says enough.
        let known = declared.column || (declared.named && read == Read::Receiver);
        let found = !given.is_empty();
        left.extend(given.into_iter().map(|v| (v, read)));
        class.is_none() || found || known || self.is_called(member)
    }

    /// Is the member the function that a call runs?
    fn is_called(&self, member: Node<'t>) -> bool {
        self.w.parent(member).is_some_and(|p| {
            let callee = p.child_by_field_name("function");
            is_call(p.kind()) && callee.is_some_and(|c| c.id() == member.id())
        })
    }

    fn is_empty_value(&self, value: Node<'t>) -> bool {
        match literal(value, self.w.src(), self.w.lang()) {
            Some(Lit::Null) => true,
            Some(Lit::Str(s)) => s.is_empty(),
            _ => text(value, self.w.src()) == "undefined",
        }
    }

    /// What the body of a class says of a field, a getter and a parameter of the constructor
    /// included.
    fn declared(&mut self, class: Node<'t>, name: &str) -> Declared<'t> {
        let src = self.w.src();
        let mut out = Declared::default();
        let body = class.child_by_field_name("body");
        let entries = body.map(named_children).unwrap_or_default();
        if !self.w.spend(entries.len()) {
            return out;
        }
        for entry in entries {
            // `token = None` in a Python class.
            let entry = match entry.kind() {
                "expression_statement" | "decorated_definition" => entry
                    .child_by_field_name("definition")
                    .or_else(|| entry.named_child(0))
                    .unwrap_or(entry),
                _ => entry,
            };
            let part = |field: &str| entry.child_by_field_name(field);
            let named = part("name")
                .or_else(|| part("property"))
                .or_else(|| part("left"));
            let own = named.is_some_and(|n| text(n, src) == name);
            match entry.kind() {
                "public_field_definition" | "field_definition" | "assignment" if own => {
                    out.named = true;
                    out.values.extend(part("value").or_else(|| part("right")));
                    out.column |= self.is_column(entry);
                }
                "method_definition" | "function_definition" if own => {
                    out.values
                        .extend(values_returned(self.w, entry).unwrap_or_default());
                }
                // `constructor(private token: string)`
                "method_definition" if named.is_some_and(|n| text(n, src) == "constructor") => {
                    let list = part("parameters").map(named_children).unwrap_or_default();
                    let fields = list.into_iter().filter(|p| declares_field(*p));
                    let same = fields.filter_map(|p| p.child_by_field_name("pattern"));
                    out.values
                        .extend(same.filter(|pattern| text(*pattern, src) == name));
                }
                _ => {}
            }
        }
        out
    }

    /// Does a decorator say that a field is a column of a stored record?
    fn is_column(&self, field: Node<'t>) -> bool {
        let (src, lang) = (self.w.src(), self.w.lang());
        let mut decorators: Vec<Node<'t>> = named_children(field);
        let mut before = field.prev_named_sibling();
        while let Some(d) = before.filter(|d| d.kind() == "decorator") {
            decorators.push(d);
            before = d.prev_named_sibling();
        }
        decorators
            .into_iter()
            .filter(|d| d.kind() == "decorator")
            .filter_map(|d| {
                let named = named_children(d).first().copied()?;
                name_of(
                    named.child_by_field_name("function").unwrap_or(named),
                    src,
                    lang,
                )
            })
            .any(|n| self.o.stored_fields.is_match(&normalize_name(&n)))
    }

    /// Is this the name of a member, of a keyword argument or of a function that is called, whose
    /// answer is read instead?
    fn is_no_variable(&self, name: Node<'t>) -> bool {
        let Some(parent) = self.w.parent(name) else {
            return false;
        };
        let is = |field: &str| {
            parent
                .child_by_field_name(field)
                .is_some_and(|c| c.id() == name.id())
        };
        match parent.kind() {
            "attribute" => is("attribute"),
            "keyword_argument" => is("name"),
            k if is_call(k) => is("function"),
            _ => false,
        }
    }

    /// The names a function is called by in its own file, as written: its own, the one it is bound
    /// to, and for a constructor the name of its class and those a subclass uses.
    fn function_names(&mut self, function: Node<'t>) -> Vec<String> {
        let (src, lang) = (self.w.src(), self.w.lang());
        let own = function.child_by_field_name("name");
        let mut out: Vec<String> = own
            .and_then(|n| name_of(n, src, lang))
            .into_iter()
            .collect();
        if out.iter().any(|n| is_constructor(n)) {
            out = vec!["super".to_string(), "__init__".to_string()];
            let class = class_around(self.w, function);
            let named = class.and_then(|c| c.child_by_field_name("name"));
            if let Some(name) = named.and_then(|n| name_of(n, src, lang)) {
                out.extend(subclasses(self.w, &name));
                out.push(name);
            }
        }
        let bound = self.w.parent(function).and_then(|p| match p.kind() {
            "variable_declarator" | "public_field_definition" => p.child_by_field_name("name"),
            "pair" => p.child_by_field_name("key"),
            "assignment" | "assignment_expression" => p.child_by_field_name("left"),
            "field_definition" => p.child_by_field_name("property"),
            _ => None,
        });
        out.extend(bound.and_then(|n| name_of(n, src, lang)));
        out
    }

    /// The questions to the other files: what do their calls pass for the parameter, and for
    /// those of the functions that only pass the token on? None when one of them cannot be asked
    /// about, although other files may call the function.
    fn questions(
        &mut self,
        p: &Parameter<'t>,
        others: OtherFiles<'_>,
    ) -> Option<Vec<SettingQuestion>> {
        let mut asked = vec![(p.clone(), true)];
        asked.append(&mut self.undecided);
        let mut out = Vec::new();
        for (p, whole) in asked {
            // A function inside another one that only a local name stands for is called by its own
            // file, and those calls are read already.
            let local = function_around(self.w, p.function)?.is_some();
            if local && !is_open(self.w, p.function) {
                continue;
            }
            match self.question(&p, others) {
                Some(question) => out.push(question),
                None if whole => return None,
                None => {}
            }
        }
        out.sort();
        out.dedup();
        Some(out)
    }

    fn question(&mut self, p: &Parameter<'t>, others: OtherFiles<'_>) -> Option<SettingQuestion> {
        let (src, lang) = (self.w.src(), self.w.lang());
        let mut functions = self.function_names(p.function);
        let constructor = functions.iter().any(|n| is_constructor(n));
        let own = own_class(self.w, p.function);
        // What the module hands out: the class for a constructor, and otherwise the function.
        let handed_out = match own {
            Some(class) if constructor => exported(self.w, class),
            Some(_) => Default::default(),
            None => exported(self.w, p.function),
        };
        functions.extend(handed_out.names);
        functions.retain(|n| !is_constructor(n) && !matches!(n.as_str(), "exports" | "default"));
        functions.sort();
        functions.dedup();
        if functions.is_empty() && !handed_out.whole {
            return None;
        }
        let bases = match own.filter(|_| !constructor) {
            Some(class) => match bases_of(self.w, self.o, class) {
                Bases::Read(bases) => bases,
                Bases::Unread => return None,
            },
            None => Vec::new(),
        };
        let named = p.node.child_by_field_name("name").unwrap_or(p.node);
        let named = named.child_by_field_name("pattern").unwrap_or(named);
        // Of a destructured parameter the whole argument is judged.
        let taken = Parameter {
            field: false,
            ..p.clone()
        };
        let own_module = Module::of_file(others.path);
        Some(SettingQuestion {
            name: normalize_name(&name_of(named, src, lang).unwrap_or_default()),
            problem: others.problem.to_string(),
            given_in: GivenIn::Token(TokenParameter {
                functions,
                // `this.memberOf = (token) => ...` in a method makes one of the class too.
                method: class_around(self.w, p.function).is_some(),
                constructor,
                position: argument_index(self.w, &taken).and_then(|i| u32::try_from(i).ok()),
                module: handed_out.whole.then(|| own_module.clone()),
                bases: bases
                    .into_iter()
                    .map(|b| b.located(others.path, self.w.py()))
                    .collect(),
            }),
            home: Home {
                modules: vec![own_module],
                ..Home::default()
            },
        })
    }
}

/// Is this a name that a class or its subclass calls the constructor by?
pub(super) fn is_constructor(name: &str) -> bool {
    matches!(name, "constructor" | "__init__" | "super")
}

/// Does a parameter have a decorator (`@Headers("x-token") token`)?
fn is_decorated(parameter: Node<'_>) -> bool {
    named_children(parameter)
        .iter()
        .any(|c| c.kind() == "decorator")
}
