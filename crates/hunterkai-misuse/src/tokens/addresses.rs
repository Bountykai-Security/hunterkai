//! Whether a value of the token names the address that its key is fetched from.
//!
//! A key fetched from `https://${claims.iss}/keys` belongs to whoever wrote the token, unless
//! the issuer is one the application knows (which [`super::order`] asks). A text is such an
//! address when it begins with the value, after no more than a scheme, and goes on with a path.
//! So is anything a request is sent to. A function of this file that is given the value is read
//! for the same; what a function of another file does with it is not seen.

use hunterkai_parse::Node;

use crate::bindings::{Bound, bindings_of, class_around, reads_of};
use crate::lazy_regex::Regex;
use crate::names::normalize_name;
use crate::syntax::{self, ArgFound, name_of, named_children, string_literal, text, unwrap_expr};
use crate::tokens::callee_name;
use crate::tokens::order::{Part, Reading, holds, inside, operator};
use crate::value_uses::{is_function, module_constant};

/// Bytes read before and after a value to see whether an address begins with it. What comes
/// before it is no longer than a scheme then, and the first characters after it tell.
const MAX_AFFIX_BYTES: usize = 256;

/// The words and texts that tell an address (from the `tokens` block of the rule files).
#[derive(Debug)]
pub(crate) struct Addresses {
    /// Functions that build an address from what they are given, or open one (`urljoin`).
    pub functions: Regex,
    /// Objects whose methods send a request to their first argument (`requests.get(...)`), and
    /// the names their address can be passed by.
    pub clients: Regex,
    pub parameters: Regex,
    /// The source text around a value that an address begins with: before it, and after it.
    pub before: Regex,
    pub after: Regex,
    /// Functions that fill values into a text (`format`), and such a text when an address begins
    /// with the first of them, whose name in the text is the first group.
    pub fillers: Regex,
    pub template: Regex,
    /// Functions that join the parts of a text (`join`, `concat`).
    pub joiners: Regex,
}

impl<'t> Reading<'_, '_, 't> {
    /// The value read at `node` stands in `argument` of `call`: the address that the call makes
    /// of it, or opens.
    pub(super) fn addressed(
        &mut self,
        call: Node<'t>,
        argument: Node<'t>,
        node: Node<'t>,
        part: Part,
    ) -> Option<Part> {
        let field = match part {
            Part::Selector(field) | Part::Piece(field) => Some(field),
            Part::Claim => None,
            Part::Token => return self.fetched_by_function(call, argument, node, part),
            _ => return None,
        };
        if self.is_named(call, &self.tokens.addresses.functions)
            || self.sends_request_to(call, argument)
            || self.fills_address(call, argument, field)
            || self.joins_address(call, argument)
        {
            return Some(Part::Address(field));
        }
        self.fetched_by_function(call, argument, node, part)
    }

    /// Does the call send a request to `argument`: `fetch(issuer)` or `requests.get(issuer)`,
    /// but not `ring.fetch(issuer)`?
    fn sends_request_to(&self, call: Node<'t>, argument: Node<'t>) -> bool {
        let (src, lang) = (self.w.src(), self.w.lang());
        let Some(function) = call.child_by_field_name("function") else {
            return false;
        };
        let words = &self.tokens.addresses;
        let named = |n: Option<Node<'t>>, names: &Regex| {
            n.and_then(|n| name_of(n, src, lang))
                .is_some_and(|n| names.is_match(&normalize_name(&n)))
        };
        let sends = if function.kind() == "identifier" {
            self.is_named(call, &self.tokens.origins.requests)
        } else {
            named(function.child_by_field_name("object"), &words.clients)
        };
        sends
            && if argument.kind() == "keyword_argument" {
                named(argument.child_by_field_name("name"), &words.parameters)
            } else {
                is_first(call, argument)
            }
    }

    /// Does the call fill the value into a text that is an address then
    /// (`"{}/keys".format(issuer)`, `sprintf("%s/keys", issuer)`)?
    fn fills_address(&mut self, call: Node<'t>, argument: Node<'t>, field: Option<usize>) -> bool {
        if !self.is_named(call, &self.tokens.addresses.fillers) {
            return false;
        }
        let receiver = call
            .child_by_field_name("function")
            .and_then(|f| f.child_by_field_name("object"));
        let (src, lang) = (self.w.src(), self.w.lang());
        let given = match argument.kind() {
            "keyword_argument" => argument
                .child_by_field_name("name")
                .map(|n| text(n, src).into_owned()),
            _ => None,
        };
        // The text is what the function is called on, or its first argument.
        let written = match syntax::arg_at(call, 0) {
            ArgFound::Found(first) if first.id() != argument.id() && given.is_none() => {
                match string_literal(unwrap_expr(first), src, lang) {
                    Some(_) => Some(first),
                    // Another value stands before this one.
                    None => return false,
                }
            }
            _ => receiver,
        };
        written.is_some_and(|t| self.is_filled_address(t, field, given.as_deref()))
    }

    /// Is a text an address when the value is filled in first, or under this name? One that
    /// cannot be read may well be when the value is the issuer or a claim.
    fn is_filled_address(
        &mut self,
        template: Node<'t>,
        field: Option<usize>,
        name: Option<&str>,
    ) -> bool {
        let (src, lang) = (self.w.src(), self.w.lang());
        let template = unwrap_expr(template);
        let written = string_literal(template, src, lang).or_else(|| {
            module_constant(self.w, template).and_then(|c| string_literal(c, src, lang))
        });
        let Some(written) = written else {
            return field.is_none_or(|f| self.is_party(f));
        };
        let words = self.tokens.addresses.template.captures(&written.value);
        words.is_some_and(|c| {
            let placeholder = c.get(1).map_or("", |m| m.as_str());
            match name {
                Some(name) => placeholder == name,
                None => matches!(placeholder, "" | "0"),
            }
        })
    }

    /// Does the call join the value with the rest of an address (`"/".join([issuer, "keys"])`,
    /// `path.join(issuer, "keys")`)?
    fn joins_address(&self, call: Node<'t>, argument: Node<'t>) -> bool {
        if !self.is_named(call, &self.tokens.addresses.joiners) {
            return false;
        }
        let receiver = call
            .child_by_field_name("function")
            .and_then(|f| f.child_by_field_name("object"))
            .map(unwrap_expr);
        match receiver.filter(|r| r.kind() == "string") {
            Some(separator) => self.goes_on(separator.start_byte(), separator.end_byte()),
            None => is_first(call, argument),
        }
    }

    /// Is a method called on the value, or on a list that holds it, that makes an address of it
    /// (`issuer.concat("/keys")`, `[issuer, "keys"].join("/")`)?
    pub(super) fn extended(&self, call: Node<'t>, part: Part) -> Option<Part> {
        let field = match part {
            Part::Selector(field) | Part::Piece(field) => Some(field),
            Part::Claim => None,
            _ => return None,
        };
        let ArgFound::Found(rest) = syntax::arg_at(call, 0) else {
            return None;
        };
        (self.is_named(call, &self.tokens.addresses.joiners)
            && self.goes_on(rest.start_byte(), rest.end_byte()))
        .then_some(Part::Address(field))
    }

    /// Does the source text between the two places go on as an address does after the host?
    fn goes_on(&self, from: usize, to: usize) -> bool {
        let after = self.written(from, to);
        self.tokens.addresses.after.is_match(after.trim())
    }

    /// The first of the source text between the two places.
    fn written(&self, from: usize, to: usize) -> String {
        let end = to.min(from.saturating_add(MAX_AFFIX_BYTES));
        String::from_utf8_lossy(self.w.src().get(from..end).unwrap_or_default()).into_owned()
    }

    /// What the value becomes in a larger text: an address when the text begins with it and goes
    /// on with a path (`https://${claims.iss}/keys`), something worked out from it when it only
    /// begins with it, and otherwise no more than what a lookup gives for it: the text begins
    /// with something the token does not choose.
    pub(super) fn joined(&mut self, parent: Node<'t>, cur: Node<'t>, part: Part) -> Part {
        let field = match part {
            Part::Selector(field) | Part::Piece(field) => Some(field),
            Part::Claim => None,
            _ => return part.derived(),
        };
        if parent.kind() == "binary_operator" && operator(parent) == Some("%") {
            // `"https://%s/keys" % issuer`
            let template = parent
                .child_by_field_name("left")
                .filter(|l| l.id() != cur.id());
            return match template {
                Some(t) if self.is_filled_address(t, field, None) => Part::Address(field),
                _ => part.worked_out(),
            };
        }
        let whole = match parent.kind() {
            "template_substitution" | "interpolation" => self.w.parent(parent).unwrap_or(parent),
            _ => parent,
        };
        let (start, end) = (cur.start_byte(), cur.end_byte());
        let before = self.written(whole.start_byte(), start);
        // White space can push what decides out of what is read.
        let cut = |from: usize, to: usize| to.saturating_sub(from) > MAX_AFFIX_BYTES;
        if cut(end, whole.end_byte()) && self.written(end, whole.end_byte()).trim().is_empty() {
            self.w.hit_bound();
        }
        let begins = self.tokens.addresses.before.is_match(before.trim());
        if begins && self.goes_on(end, whole.end_byte()) {
            return Part::Address(field);
        }
        match field {
            Some(_) if !begins => part.looked_up(),
            _ => part.worked_out(),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Functions of this file

    /// Does a function of this file that `call` calls with the value fetch something from an
    /// address that begins with it, for issuers the function does not know?
    fn fetched_by_function(
        &mut self,
        call: Node<'t>,
        argument: Node<'t>,
        node: Node<'t>,
        part: Part,
    ) -> Option<Part> {
        let function = self.function_called(call)?;
        let parameter = self.parameter_for(function, call, argument)?;
        let entry = self.entry_with(argument, node);
        if parameter.kind() == "object_pattern" {
            // `({ issuer, kid }) => ...`, called with `{ issuer: claims.iss, kid }`
            let taken = match &entry {
                Some(name) => self.name_taken(parameter, name)?,
                None => return self.address_in(function, &[], Some(parameter), part),
            };
            let reads = reads_of(self.w, taken)?.places;
            let reads: Vec<Node<'t>> = reads.into_iter().map(|p| p.node).collect();
            return self.address_in(function, &reads, None, part);
        }
        let mut reads = Vec::new();
        for place in reads_of(self.w, parameter)?.places {
            match &entry {
                None => reads.push(place.node),
                // `options.issuer`
                Some(name) => {
                    let member = self.w.parent(place.node).filter(|m| {
                        let object =
                            holds(*m, "object", place.node) || holds(*m, "value", place.node);
                        object
                            && name_of(*m, self.w.src(), self.w.lang()).as_deref()
                                == Some(name.as_str())
                    });
                    reads.extend(member);
                }
            }
        }
        self.address_in(function, &reads, None, part)
    }

    /// The function of this file that a call calls, by its name or as a method of the object the
    /// call stands in.
    fn function_called(&mut self, call: Node<'t>) -> Option<Node<'t>> {
        let callee = call.child_by_field_name("function")?;
        if callee.kind() == "identifier" {
            return self.function_named(callee);
        }
        self.own_field(callee)?;
        let name = callee_name(self.w, call)?;
        let body = class_around(self.w, call)?.child_by_field_name("body")?;
        let members = named_children(body);
        if !self.w.spend(members.len()) {
            return None;
        }
        members
            .into_iter()
            .map(|m| m.child_by_field_name("definition").unwrap_or(m))
            .filter(|m| is_function(m.kind()))
            .find(|m| {
                m.child_by_field_name("name")
                    .is_some_and(|n| text(n, self.w.src()) == name.as_str())
            })
    }

    /// The function of this file that a variable names.
    pub(super) fn function_named(&mut self, variable: Node<'t>) -> Option<Node<'t>> {
        if variable.kind() != "identifier" {
            return None;
        }
        let root = self.w.unit().parsed.root();
        bindings_of(self.w, variable)?
            .sites
            .into_iter()
            .find_map(|s| match s.bound {
                Bound::Value(v) => Some(unwrap_expr(v)),
                Bound::Opaque => root
                    .named_descendant_for_byte_range(s.at, s.at)
                    .and_then(|n| self.w.parent(n)),
                _ => None,
            })
            .filter(|f| is_function(f.kind()))
    }

    /// The parameter of `function` that takes `argument`: its name, or the pattern it is taken
    /// apart with.
    fn parameter_for(
        &self,
        function: Node<'t>,
        call: Node<'t>,
        argument: Node<'t>,
    ) -> Option<Node<'t>> {
        if let Some(only) = function.child_by_field_name("parameter") {
            return is_first(call, argument).then_some(only);
        }
        let src = self.w.src();
        let mut parameters: Vec<Node<'t>> =
            named_children(function.child_by_field_name("parameters")?)
                .into_iter()
                .filter_map(|p| match p.kind() {
                    "identifier" | "object_pattern" => Some(p),
                    "default_parameter" | "typed_default_parameter" => {
                        p.child_by_field_name("name")
                    }
                    "assignment_pattern" => p.child_by_field_name("left"),
                    "required_parameter" | "optional_parameter" => p.child_by_field_name("pattern"),
                    "typed_parameter" => named_children(p).first().copied(),
                    _ => None,
                })
                .collect();
        let own = |p: &Node<'t>| matches!(text(*p, src).as_ref(), "self" | "cls");
        if parameters.first().is_some_and(own) {
            parameters.remove(0);
        }
        if argument.kind() == "keyword_argument" {
            let name = text(argument.child_by_field_name("name")?, src);
            return parameters.into_iter().find(|p| text(*p, src) == name);
        }
        let given = named_children(call.child_by_field_name("arguments")?);
        let at = given.iter().position(|a| a.id() == argument.id())?;
        let splat = |a: &Node<'t>| matches!(a.kind(), "list_splat" | "spread_element");
        if given.iter().take(at).any(splat) {
            return None;
        }
        parameters.get(at).copied()
    }

    /// The name under which an object given as `argument` holds what is read at `node`.
    fn entry_with(&self, argument: Node<'t>, node: Node<'t>) -> Option<String> {
        let given = unwrap_expr(argument);
        if given.kind() != "object" {
            return None;
        }
        let entry = named_children(given)
            .into_iter()
            .find(|e| inside(node, *e))?;
        let key = entry.child_by_field_name("key").unwrap_or(entry);
        name_of(key, self.w.src(), self.w.lang())
    }

    /// The variable that an object pattern puts the entry `name` in.
    fn name_taken(&self, pattern: Node<'t>, name: &str) -> Option<Node<'t>> {
        let src = self.w.src();
        named_children(pattern).into_iter().find_map(|e| {
            let (key, target) = match e.kind() {
                "object_assignment_pattern" => {
                    let left = e.child_by_field_name("left")?;
                    (left, left)
                }
                "pair_pattern" => (
                    e.child_by_field_name("key")?,
                    e.child_by_field_name("value")?,
                ),
                _ => (e, e),
            };
            let target = match target.kind() {
                "assignment_pattern" => target.child_by_field_name("left")?,
                _ => target,
            };
            (text(key, src) == name).then_some(target)
        })
    }
}

/// Is `argument` the first one passed by position?
fn is_first(call: Node<'_>, argument: Node<'_>) -> bool {
    matches!(syntax::arg_at(call, 0), ArgFound::Found(a) if a.id() == argument.id())
}
