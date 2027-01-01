//! Whether a TLS connection without a certificate check only serves to read the certificate
//! (`certificate_read`).
//!
//! A monitor that warns before a certificate expires, or tells why a site is refused, has to
//! accept a bad certificate to look at it. It opens the connection, asks for the certificate of
//! the other side and hangs up. Nothing is sent and nothing that arrives is used, so nobody gains
//! anything by standing in between.
//!
//! That is what the code must show, in one function. A context has to be made there and kept in
//! one variable, and every occurrence of it sets one of its fields, prepares it or opens a
//! connection. Every occurrence of the connection asks for the certificate, asks something about
//! the connection itself, waits for it or closes it, and a certificate that is asked for has to
//! be looked at. Anything else answers no: sending, receiving, returning the connection or the
//! context, passing one of them on, or a function that receives the connection as `this`. So does
//! a work bound.
//!
//! What becomes of the certificate is not followed, so this context never drops a finding. A
//! function that names a certificate to trust as well (`verify="shown.pem"`, `ca: shown`) may mean
//! this one, and whoever stood in between is trusted from then on: it answers no too.
//!
//! The names are rule data; this module knows grammar node kinds only.

use hunterkai_parse::Node;

use crate::bindings::{Bound, bindings_of, function_around, reads_of};
use crate::functions::{Called, functions_called};
use crate::lazy_regex::Regex;
use crate::names::normalize_name;
use crate::own_mark::{is_in, outside};
use crate::predicates::Paths;
use crate::syntax::{Lit, literal, name_of, named_children, string_literal, unwrap_expr};
use crate::value_uses::Walk;

/// Most steps climbed from the match to the call that takes it, and along a chain of calls.
const MAX_CLIMB: usize = 64;
/// Most nodes of a handler read for `this`.
const MAX_HANDLER_NODES: usize = 4096;

/// The calls and members of a TLS library, by API path or normalised name.
#[derive(Debug)]
pub(crate) struct CertificateUse {
    /// Calls that make a context, in a library that has them.
    pub contexts: Option<Paths>,
    /// Methods of a context that open a connection.
    pub opens: Regex,
    /// Methods of a context that prepare it.
    pub prepares: Regex,
    /// Calls that open a connection with the options they are given.
    pub connects: Paths,
    /// Options that take what arrives over the connection.
    pub receives: Regex,
    /// Methods of a connection that give the certificate of the other side.
    pub reads: Regex,
    /// Members that tell something about the connection itself.
    pub facts: Regex,
    /// Methods that wait for the connection or set it up.
    pub settles: Regex,
    /// Of these, the ones that call the function after their first argument.
    pub calls: Regex,
    /// Methods that close it.
    pub closes: Regex,
    /// Of these, the ones that send what they are given: they must be given nothing.
    pub sends: Regex,
    /// Methods that hand an event of the connection to a function.
    pub listeners: Regex,
    /// Events that bring no data.
    pub events: Regex,
    /// Of these, the ones after which nothing can be sent.
    pub endings: Regex,
    /// Options, arguments and fields that say which certificate to trust.
    pub trusts: Regex,
    /// Functions that take one to trust.
    pub stores: Regex,
}

/// Does the function only read the certificate over the connections that the match at `report`
/// opens without a check? False when the code does not show it, and when a work bound was hit.
pub(crate) fn only_reads_certificate<'t>(
    w: &mut Walk<'_, 't>,
    report: Node<'t>,
    names: &CertificateUse,
) -> bool {
    let mut look = Look {
        w,
        names,
        read: false,
    };
    look.at_match(report).is_some()
        && look.read
        && look.names_what_to_trust(report) == Some(false)
        && !look.w.bounded()
}

/// What the match switches the check off for.
enum Unchecked<'t> {
    /// The variable of a context.
    Context(Node<'t>),
    /// A connection, by the call that opens it.
    Connection(Node<'t>),
}

struct Look<'w, 'q, 't, 'n> {
    w: &'w mut Walk<'q, 't>,
    names: &'n CertificateUse,
    /// A certificate was asked for and looked at.
    read: bool,
}

impl<'t> Look<'_, '_, 't, '_> {
    /// Every method here answers None as soon as the code does something else.
    fn at_match(&mut self, report: Node<'t>) -> Option<()> {
        match self.unchecked(report)? {
            Unchecked::Context(name) => self.context(name),
            Unchecked::Connection(call) => self.connection(call, true),
        }
    }

    fn unchecked(&mut self, report: Node<'t>) -> Option<Unchecked<'t>> {
        // `context.check_hostname = False` is matched as a whole.
        if report.kind() == "assignment" {
            return field_owner(report).map(Unchecked::Context);
        }
        let mut cur = report;
        for _ in 0..MAX_CLIMB {
            let (node, parent) = outside(self.w, cur)?;
            match parent.kind() {
                // `context = ssl._create_unverified_context()`,
                // `context.verify_mode = ssl.CERT_NONE`.
                "assignment" if cur.id() == report.id() && is_in(parent, "right", node) => {
                    let target = parent.child_by_field_name("left")?;
                    return if target.kind() == "identifier" {
                        Some(Unchecked::Context(target))
                    } else {
                        field_owner(parent).map(Unchecked::Context)
                    };
                }
                // `ssl._create_unverified_context().wrap_socket(...)`.
                "attribute" if cur.id() == report.id() && is_in(parent, "object", node) => {
                    let call = self.called(parent)?;
                    let opens = self.names.opens.is_match(&self.name(parent)?);
                    return opens.then_some(Unchecked::Connection(call));
                }
                "object" => {
                    self.takes_no_data(parent)?;
                    cur = parent;
                }
                "pair" | "keyword_argument" => cur = parent,
                "arguments" | "argument_list" => {
                    let call = self.w.parent(parent)?;
                    let callee = call.child_by_field_name("function")?;
                    let opens = self.w.unit().resolve(callee)?;
                    let connects = self.names.connects.matches(&opens.path);
                    // The function that runs once the connection stands comes after the options.
                    let after = named_children(parent)
                        .into_iter()
                        .skip_while(|a| a.start_byte() <= node.start_byte());
                    return (connects && self.handlers_are_quiet(after, false))
                        .then_some(Unchecked::Connection(call));
                }
                _ => return None,
            }
        }
        self.w.hit_bound();
        None
    }

    /// None when an entry of these options takes what arrives, or when one does not show.
    fn takes_no_data(&mut self, options: Node<'t>) -> Option<()> {
        for entry in named_children(options) {
            if !self.w.spend(1) || entry.kind() == "spread_element" {
                return None;
            }
            // A method has a name in place of a key.
            let key = entry
                .child_by_field_name("key")
                .or_else(|| entry.child_by_field_name("name"))
                .unwrap_or(entry);
            if self.names.receives.is_match(&self.name(key)?) {
                return None;
            }
        }
        Some(())
    }

    /// Every use of the context that `name` holds.
    fn context(&mut self, name: Node<'t>) -> Option<()> {
        for site in bindings_of(self.w, name)?.sites {
            let Bound::Value(made) = site.bound else {
                return None;
            };
            let maker = unwrap_expr(made).child_by_field_name("function")?;
            let path = &self.w.unit().resolve(maker)?.path;
            if !self.names.contexts.as_ref()?.matches(path) {
                return None;
            }
            // `self.context = context = ...` keeps it in a second place.
            let (value, binding) = outside(self.w, made)?;
            let binds = binding.kind() == "assignment" && is_in(binding, "right", value);
            if !binds || !self.is_statement(binding)? {
                return None;
            }
        }
        for place in reads_of(self.w, name)?.places {
            let (node, member) = outside(self.w, place.node)?;
            if member.kind() != "attribute" || !is_in(member, "object", node) {
                return None;
            }
            let (field, parent) = outside(self.w, member)?;
            if parent.kind() == "assignment" && is_in(parent, "left", field) {
                continue;
            }
            let call = self.called(member)?;
            let method = self.name(member)?;
            if self.names.opens.is_match(&method) {
                self.connection(call, true)?;
            } else if !self.names.prepares.is_match(&method) || !self.is_statement(call)? {
                return None;
            }
        }
        Some(())
    }

    /// Every use of the connection that `node` stands for. `bind`: it may be given a name here.
    fn connection(&mut self, node: Node<'t>, bind: bool) -> Option<()> {
        let mut cur = node;
        for _ in 0..MAX_CLIMB {
            let (node, parent) = outside(self.w, cur)?;
            let target = match parent.kind() {
                // `with connection:`, and a call whose result nobody takes.
                "expression_statement" | "with_item" => return Some(()),
                // Is there one (`if (socket)`)?
                "if_statement" | "unary_expression" | "not_operator" => return Some(()),
                "as_pattern" if bind => parent
                    .child_by_field_name("alias")
                    .and_then(|alias| alias.named_child(0))?,
                "variable_declarator" if bind => parent.child_by_field_name("name")?,
                "assignment" | "assignment_expression"
                    if bind && is_in(parent, "right", node) && self.is_statement(parent)? =>
                {
                    parent.child_by_field_name("left")?
                }
                "attribute" | "member_expression" if is_in(parent, "object", node) => {
                    match self.member(parent)? {
                        // The method gives the connection back.
                        Some(call) => {
                            cur = call;
                            continue;
                        }
                        None => return Some(()),
                    }
                }
                _ => return None,
            };
            if target.kind() != "identifier" {
                return None;
            }
            for place in reads_of(self.w, target)?.places {
                self.connection(place.node, false)?;
            }
            return Some(());
        }
        self.w.hit_bound();
        None
    }

    /// One member of the connection. Some(call): a method that may give the connection back.
    fn member(&mut self, member: Node<'t>) -> Option<Option<Node<'t>>> {
        let (names, name) = (self.names, self.name(member)?);
        let Some(call) = self.called(member) else {
            // `socket.authorized`; a field that is written, or a method passed on, is none.
            let (field, parent) = outside(self.w, member)?;
            let written = is_in(parent, "left", field) && parent.kind().contains("assignment");
            return (names.facts.is_match(&name) && !written).then_some(None);
        };
        let arguments = named_children(call.child_by_field_name("arguments")?);
        if names.reads.is_match(&name) {
            self.read |= self.is_looked_at(call)?;
            return Some(None);
        }
        if names.facts.is_match(&name) {
            return Some(None);
        }
        if names.listeners.is_match(&name) {
            let event = string_literal(*arguments.first()?, self.w.src(), self.w.lang())?;
            let event = normalize_name(&event.value);
            let handlers = arguments.into_iter().skip(1);
            let quiet = names.events.is_match(&event)
                && self.handlers_are_quiet(handlers, names.endings.is_match(&event));
            return quiet.then_some(Some(call));
        }
        let closes = names.closes.is_match(&name);
        // A function that runs while something can still be sent has to show what it does.
        let ending = !names.calls.is_match(&name);
        let quiet = (closes || names.settles.is_match(&name))
            && (arguments.is_empty() || !names.sends.is_match(&name))
            && self.handlers_are_quiet(arguments.iter().copied().take(1), true)
            && self.handlers_are_quiet(arguments.into_iter().skip(1), ending);
        quiet.then_some((!closes).then_some(call))
    }

    /// Is the certificate that `call` gives used for anything?
    fn is_looked_at(&mut self, call: Node<'t>) -> Option<bool> {
        let (_, parent) = outside(self.w, call)?;
        let target = match parent.kind() {
            "expression_statement" => return Some(false),
            "variable_declarator" => parent.child_by_field_name("name")?,
            "assignment" | "assignment_expression" => parent.child_by_field_name("left")?,
            _ => return Some(true),
        };
        if target.kind() != "identifier" {
            return Some(true);
        }
        Some(!reads_of(self.w, target)?.places.is_empty())
    }

    /// Does the outermost function around the match, or the module, say somewhere which
    /// certificate to trust? A switch (`verify=True`) says none.
    fn names_what_to_trust(&mut self, report: Node<'t>) -> Option<bool> {
        let mut around = None;
        while let Some(function) = function_around(self.w, around.unwrap_or(report))? {
            around = Some(function);
        }
        let mut stack = vec![around.unwrap_or_else(|| self.w.unit().parsed.root())];
        while let Some(n) = stack.pop() {
            if !self.w.spend(1) {
                return None;
            }
            let field = |name: &str| n.child_by_field_name(name);
            let (named, value) = match n.kind() {
                "keyword_argument" => (field("name"), field("value")),
                "pair" => (field("key"), field("value")),
                "shorthand_property_identifier" => (Some(n), Some(n)),
                "assignment" | "assignment_expression" => {
                    // A variable of that name trusts nothing yet.
                    let target = field("left").filter(|t| t.kind() != "identifier");
                    (target, field("right"))
                }
                "call" | "call_expression" => (field("function"), None),
                _ => (None, None),
            };
            if let Some(name) = named.and_then(|named| self.name(named)) {
                let trusts = match value {
                    Some(value) => self.names.trusts.is_match(&name) && !self.is_switch(value),
                    None => self.names.stores.is_match(&name),
                };
                if trusts {
                    return Some(true);
                }
            }
            stack.extend(named_children(n));
        }
        Some(false)
    }

    /// Is it a literal that names no certificate: true, false or nothing?
    fn is_switch(&self, value: Node<'t>) -> bool {
        let value = literal(value, self.w.src(), self.w.lang());
        matches!(value, Some(Lit::Bool(_) | Lit::Null))
    }

    /// Can none of these arguments be a function that gets hold of the connection as `this`? One
    /// that this file does not show is let through when nothing can be sent any more (`ending`).
    fn handlers_are_quiet(
        &mut self,
        arguments: impl Iterator<Item = Node<'t>>,
        ending: bool,
    ) -> bool {
        if self.w.py() {
            return true;
        }
        for argument in arguments {
            let argument = unwrap_expr(argument);
            let functions = match argument.kind() {
                "arrow_function" | "string" | "number" | "true" | "false" | "null"
                | "undefined" => continue,
                "function_expression" | "function" => vec![argument],
                _ => match functions_called(self.w, argument) {
                    Some(Called::Functions(functions)) => functions,
                    _ if ending => continue,
                    _ => return false,
                },
            };
            if !functions.into_iter().all(|f| self.is_without_this(f)) {
                return false;
            }
        }
        true
    }

    fn is_without_this(&mut self, function: Node<'t>) -> bool {
        if function.kind() == "arrow_function" {
            return true;
        }
        let mut stack = vec![function];
        let mut seen = 0usize;
        while let Some(n) = stack.pop() {
            seen += 1;
            if seen > MAX_HANDLER_NODES || !self.w.spend(1) {
                return self.w.hit_bound();
            }
            if n.kind() == "this" {
                return false;
            }
            stack.extend(named_children(n));
        }
        true
    }

    /// The call whose function `member` is.
    fn called(&mut self, member: Node<'t>) -> Option<Node<'t>> {
        let (node, parent) = outside(self.w, member)?;
        let is_call = matches!(parent.kind(), "call" | "call_expression");
        (is_call && is_in(parent, "function", node)).then_some(parent)
    }

    /// Does nothing take the value of this expression?
    fn is_statement(&mut self, node: Node<'t>) -> Option<bool> {
        Some(outside(self.w, node)?.1.kind() == "expression_statement")
    }

    fn name(&self, member: Node<'t>) -> Option<String> {
        name_of(member, self.w.src(), self.w.lang()).map(|n| normalize_name(&n))
    }
}

/// The variable whose field an assignment sets (`context` in `context.verify_mode = ...`).
fn field_owner(assignment: Node<'_>) -> Option<Node<'_>> {
    let field = assignment.child_by_field_name("left")?;
    let owner = field.child_by_field_name("object")?;
    (field.kind() == "attribute" && owner.kind() == "identifier").then_some(owner)
}
