//! Whether a token is verified before its claims are used ([`token_use`]).
//!
//! The question is about one call that decodes a token without checking its signature. The
//! decoded token is followed through the function around the call: through the locals and
//! private fields it is bound to, the fields read from it, and whatever is worked out from
//! them, also by functions that look something up or test it (`getKey(claims.tenant)`). Each
//! place where that ends is a *use* of the claims.
//!
//! The same token means the same variable or member, spelled the same and not given another
//! value in between. A use is harmless when a verification of that token guards it
//! ([`super::ways`]), when it stands in the arguments of the verification, where it finds the
//! key, and when it only refuses the token (`if (!claims.sub) throw ...`).
//!
//! The header, the issuer and the key id are read to find the key, so those reads are no use.
//! They prove nothing either. A decision that rests on them, or on whether the token can be
//! decoded, is harmless only when the function goes on for nobody whose token is not verified
//! ([`super::ends`]). And a key that the token brings along (`header.jwk`), or that is fetched
//! from an address the token names ([`super::addresses`]), lets the token vouch for itself.
//!
//! Every answer errs towards [`TokenUse::Undecided`]; so does a work bound.

use std::ops::Range;

use hunterkai_parse::Node;

use crate::bindings::{
    Bound, bindings_of, class_around, function_around, module_reads_of, reads_of,
};
use crate::context::TokenCalls;
use crate::lazy_regex::Regex;
use crate::names::normalize_name;
use crate::settings::leaves;
use crate::syntax::{
    self, ArgFound, Lit, last_named, literal, name_of, named_children, string_literal, text,
    unwrap_expr,
};
use crate::tokens::ways::{equality, handlers};
use crate::tokens::{
    Failure, MAX_NODES, Matches, Place, TokenCall, TokenLibrary, Tokens, callee_name,
    decoding_call, is_call, mentions,
};
use crate::value_uses::{Walk, is_function, is_wrapper};

/// Most steps climbed from a place to the statement, function or class around it, and most
/// levels of an expression or statement read below one.
pub(super) const MAX_CLIMB: usize = 256;
/// Most uses of one token followed.
const MAX_USES: usize = 256;
/// Most locals and fields the token is followed through in a row.
const MAX_HOPS: usize = 8;
/// Most functions of the file read one inside the other for what they do with a value.
const MAX_FUNCTION_DEPTH: usize = 4;
/// Most places of a private field read.
const MAX_FIELD_PLACES: usize = 256;
/// Work charged for telling whether one verification checks the decoded token.
const COMPARISON_WORK: usize = 16;

/// What the code around a decoding call shows about the token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TokenUse {
    /// The same token is verified before its claims are used.
    VerifiedFirst,
    /// The function verifies tokens, and it uses these claims before it has verified this one.
    UsedFirst,
    /// Only the header and other fields that select the key are read, and no verification of
    /// this token is seen.
    SelectsKey,
    /// Anything else.
    Undecided,
}

/// What a value is to the decoded token. A field that selects the key goes by its number among
/// the library's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Part {
    /// The decoded token, or the object that holds its claims.
    Token,
    /// A claim, or something worked out from one.
    Claim,
    /// What a table or a function gives for a claim.
    Found,
    /// A field that selects the key.
    Selector(usize),
    /// Something worked out from the text of one (`issuer.slice(8)`).
    Piece(usize),
    /// What a lookup gives for one, and what it says about the field's value when it gives
    /// something.
    Selected(usize, Known),
    /// The outcome of a test of one, and what it says about the field's value.
    Choice(usize, Known),
    /// An address that begins with a value of the token (`${claims.iss}/keys`), or what is found
    /// there; with the field, when it is one that selects the key.
    Address(Option<usize>),
    /// A field that brings the key along (`jwk`), or something made from it.
    Key,
}

/// What a test says about the value of a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Known {
    /// It is one that the application knows when the test comes out so.
    When(bool),
    /// Nothing: the test asks for something else, such as the type or the presence of it.
    Never,
}

impl Known {
    fn negated(self) -> Known {
        match self {
            Known::When(outcome) => Known::When(!outcome),
            Known::Never => Known::Never,
        }
    }

    /// What the whole of `a && b` (`all`), or `a || b`, says when this is what one side says.
    fn joined(self, all: bool) -> Known {
        match self {
            // `a && b` is true only when both are, `a || b` false only when neither is.
            Known::When(outcome) if outcome == all => self,
            _ => Known::Never,
        }
    }
}

impl Part {
    /// The field that the value comes from, when it is read to find the key.
    fn selecting(self) -> Option<usize> {
        match self {
            Part::Selector(f) | Part::Piece(f) | Part::Selected(f, _) | Part::Choice(f, _) => {
                Some(f)
            }
            Part::Address(field) => field,
            Part::Token | Part::Claim | Part::Found | Part::Key => None,
        }
    }

    /// What becomes of the value as an entry of a larger one.
    pub(super) fn derived(self) -> Part {
        match self {
            Part::Token => Part::Claim,
            part => part,
        }
    }

    /// What a method of the value, or a function that converts it, gives.
    pub(super) fn worked_out(self) -> Part {
        match self {
            Part::Token => Part::Claim,
            Part::Selector(f) => Part::Piece(f),
            part => part,
        }
    }

    /// Something that depends on the value and says nothing about it.
    pub(super) fn looked_up(self) -> Part {
        self.found(false)
    }

    /// What a function or a table gives for the value. `known`: it has entries for values that
    /// the application knows, and nothing for others.
    fn found(self, known: bool) -> Part {
        let entry = |outcome| match outcome {
            true => Known::When(true),
            false => Known::Never,
        };
        match self {
            Part::Token | Part::Claim => Part::Found,
            Part::Selector(f) => Part::Selected(f, entry(known)),
            // `keys.find((key) => key.kid === header.kid)`
            Part::Choice(f, said) => Part::Selected(f, entry(known && said == Known::When(true))),
            Part::Piece(f) => Part::Selected(f, Known::Never),
            part => part,
        }
    }

    /// The outcome of `!value`.
    fn negated(self) -> Part {
        match self {
            Part::Choice(f, known) | Part::Selected(f, known) => Part::Choice(f, known.negated()),
            Part::Selector(f) | Part::Piece(f) => Part::Choice(f, Known::Never),
            part => part.derived(),
        }
    }
}

/// What a use does with the claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// They only decide that the token is refused.
    Refuses,
    /// They are returned, stored, handed to a function that acts on them, or let the caller in.
    Acts,
    /// They are the key the token is verified with: the token vouches for itself.
    OwnKey,
    /// This field says where that key is fetched, or which algorithm it is used with. It does no
    /// harm when only known values of it pass.
    OwnChoice(usize),
    /// Anything else.
    Unclear,
}

#[derive(Clone, Copy, Debug)]
struct Use<'t> {
    /// Where the claims are read for it.
    node: Node<'t>,
    kind: Kind,
}

/// Does a verification check the token that was decoded?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Same {
    Yes,
    No,
    Unclear,
}

/// A call that verifies a token.
#[derive(Clone, Copy, Debug)]
pub(super) struct Check<'t> {
    pub call: Node<'t>,
    same: Same,
    /// It fails by throwing where it stands.
    pub throws: bool,
    /// Its outcome goes to nobody, to a callback, or only into a message: the code after it runs
    /// either way.
    detached: bool,
    /// Its outcome goes, or may go, to a function that the call is given.
    pub reported: bool,
}

pub(super) struct Reading<'x, 'q, 't> {
    pub w: &'x mut Walk<'q, 't>,
    pub library: &'x TokenLibrary,
    pub tokens: &'x Tokens,
    /// The calls of the unit that verify a token.
    calls: &'x TokenCalls<'t>,
    pub decoding: Node<'t>,
    /// The token it decodes, when that is a variable or a member of one.
    pub token: Option<Node<'t>>,
    /// The function around the decoding call; None at module level.
    function: Option<Node<'t>>,
    checks: Vec<Check<'t>>,
    /// Those that check the decoded token.
    pub same: Vec<Check<'t>>,
    uses: Vec<Use<'t>>,
    /// A field that selects the key is read.
    selected: bool,
    /// Statements that only values the application knows get past: the number of the field, and
    /// the statement.
    known: Vec<(usize, Node<'t>)>,
    /// Reads of the decoded token, or of a field that selects the key, that a decision rests on.
    pub tests: Vec<Node<'t>>,
    /// The `if` statements that a field that selects the key decides.
    pub branches: Vec<Node<'t>>,
    /// Values that the function gives away and that are such a field, or what a lookup gives for
    /// one, by node id.
    pub selectors: Vec<usize>,
    /// Names bound to the decoded token or to something read from it, and those of them that
    /// hold all of it.
    pub names: Vec<String>,
    pub whole: Vec<String>,
    /// The locals and fields already followed: the function or class, the name and the part.
    followed: Vec<(Option<usize>, String, Part)>,
    /// How many functions of the file are read one inside the other.
    depth: usize,
}

/// What the code shows about the token that the call at `node` (or the call whose options
/// `node` is an entry of) decodes.
pub(crate) fn token_use<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    library: &TokenLibrary,
    tokens: &Tokens,
    calls: &TokenCalls<'t>,
    matches: &Matches<'_, 't>,
) -> TokenUse {
    let Some((decoding, entry)) = decoding_call(w, node, library, matches) else {
        return TokenUse::Undecided;
    };
    let Some(function) = function_around(w, decoding) else {
        return TokenUse::Undecided;
    };
    let mut reading = Reading::new(w, library, tokens, calls, decoding, function);
    let answer = reading.answer(entry);
    if reading.w.bounded() {
        return TokenUse::Undecided;
    }
    answer
}

/// Does `inner` stand inside `outer`?
pub(super) fn inside(inner: Node<'_>, outer: Node<'_>) -> bool {
    outer.start_byte() <= inner.start_byte() && inner.end_byte() <= outer.end_byte()
}

/// Does a node of this kind hold statements that run one after the other?
pub(super) fn is_block(kind: &str) -> bool {
    matches!(kind, "block" | "statement_block" | "module" | "program")
}

pub(super) fn holds(parent: Node<'_>, field: &str, child: Node<'_>) -> bool {
    parent
        .child_by_field_name(field)
        .is_some_and(|c| c.id() == child.id())
}

pub(super) fn operator(node: Node<'_>) -> Option<&str> {
    node.child_by_field_name("operator").map(|o| o.kind())
}

pub(super) fn short_circuits(node: Node<'_>) -> bool {
    matches!(operator(node), Some("&&" | "||" | "??" | "and" | "or"))
}

/// The statements of a branch: those of its block, or the one statement it is.
pub(super) fn statements(branch: Node<'_>) -> Vec<Node<'_>> {
    match branch.kind() {
        "block" | "statement_block" => named_children(branch),
        "else_clause" => named_children(branch)
            .into_iter()
            .flat_map(statements)
            .collect(),
        _ => vec![branch],
    }
}

impl<'x, 'q, 't> Reading<'x, 'q, 't> {
    fn new(
        w: &'x mut Walk<'q, 't>,
        library: &'x TokenLibrary,
        tokens: &'x Tokens,
        calls: &'x TokenCalls<'t>,
        decoding: Node<'t>,
        function: Option<Node<'t>>,
    ) -> Reading<'x, 'q, 't> {
        Reading {
            w,
            library,
            tokens,
            calls,
            decoding,
            token: None,
            function,
            checks: Vec::new(),
            same: Vec::new(),
            uses: Vec::new(),
            selected: false,
            known: Vec::new(),
            tests: Vec::new(),
            branches: Vec::new(),
            selectors: Vec::new(),
            names: Vec::new(),
            whole: Vec::new(),
            followed: Vec::new(),
            depth: 0,
        }
    }

    fn answer(&mut self, entry: &TokenCall) -> TokenUse {
        self.token = entry
            .token
            .argument(self.w, self.decoding)
            .filter(|t| self.is_plain(*t));
        self.find_checks();
        self.follow(self.decoding, Part::Token, 0);
        if self.w.bounded() {
            return TokenUse::Undecided;
        }
        let mut open = Vec::new();
        for u in self.uses.clone() {
            let harmless = match u.kind {
                Kind::OwnKey => self.is_verified_at(u.node),
                Kind::OwnChoice(field) => {
                    self.is_known(field, u.node)
                        || self.is_verified_at(u.node)
                        || self.is_expected(field)
                }
                // A use that only refuses, where the token is verified afterwards.
                Kind::Refuses if !self.same.is_empty() => true,
                _ => self.is_verified_at(u.node) || self.is_in_arguments(u.node),
            };
            if !harmless {
                open.push(u);
            }
        }
        if open.is_empty() {
            if self.lets_others_pass() {
                return TokenUse::Undecided;
            }
            return if !self.same.is_empty() {
                TokenUse::VerifiedFirst
            } else if self.selected {
                TokenUse::SelectsKey
            } else {
                TokenUse::Undecided
            };
        }
        let known = !self.checks.is_empty() && self.checks.iter().all(|c| c.same != Same::Unclear);
        // In another method, the place of a check says nothing about when it runs.
        let ordered = self.same.iter().all(|c| self.is_near(c.call));
        let first = open.iter().any(|u| {
            u.kind == Kind::Acts
                && self.is_here(u.node)
                && self
                    .same
                    .iter()
                    .all(|c| c.detached || u.node.end_byte() <= c.call.start_byte())
        });
        if known && ordered && first {
            TokenUse::UsedFirst
        } else {
            TokenUse::Undecided
        }
    }

    /// Does every verification of the token name the value it expects this field to have, with
    /// something that does not come from the token?
    fn is_expected(&mut self, field: usize) -> bool {
        let name = self.library.selecting.get(field);
        let Some(option) = name.and_then(|n| self.library.parties.get(n)) else {
            return false;
        };
        let (src, lang) = (self.w.src(), self.w.lang());
        let option = std::slice::from_ref(option);
        !self.same.is_empty()
            && self.same.clone().iter().all(|c| {
                match syntax::arg_named(c.call, option, src, lang) {
                    ArgFound::Found(v) => {
                        literal(v, src, lang) != Some(Lit::Null) && !self.reads_token(v)
                    }
                    _ => false,
                }
            })
    }

    /// Does the field name who issued the token, or for whom?
    pub(super) fn is_party(&self, field: usize) -> bool {
        let name = self.library.selecting.get(field);
        name.is_some_and(|n| self.library.parties.contains_key(n))
    }

    /// Is a decision made on the token before it is verified, and does a function go on after
    /// it for somebody whose token is not?
    fn lets_others_pass(&mut self) -> bool {
        let mut decided: Vec<(Option<Node<'t>>, Vec<Node<'t>>)> = Vec::new();
        for test in self.tests.clone() {
            if self.is_verified_at(test) || self.is_in_arguments(test) {
                continue;
            }
            let Some(around) = function_around(self.w, test) else {
                return true;
            };
            let mut functions = vec![around];
            // The function of the decoding call goes on after a callback inside it.
            if self.function.is_some_and(|f| inside(test, f)) {
                functions.push(self.function);
            }
            for f in functions {
                let id = f.map(|f| f.id());
                match decided.iter_mut().find(|(g, _)| g.map(|g| g.id()) == id) {
                    Some((_, tests)) => tests.push(test),
                    None => decided.push((f, vec![test])),
                }
            }
        }
        decided
            .iter()
            .any(|(function, tests)| self.goes_on_unverified(*function, tests))
    }

    /// Does `node` stand in the function of the decoding call itself, not in one inside it?
    fn is_here(&mut self, node: Node<'t>) -> bool {
        let around = function_around(self.w, node);
        around.is_some_and(|f| f.map(|f| f.id()) == self.function.map(|f| f.id()))
    }

    /// Does `node` stand in the function of the decoding call, or in one inside it?
    fn is_near(&self, node: Node<'t>) -> bool {
        self.function.is_none_or(|f| inside(node, f))
    }

    // -----------------------------------------------------------------------------------------
    // The token and its verifications

    /// Is the token a variable or a member of one (`token`, `self.token`, `auth["jwt"]`), which
    /// reads the same each time? An expression with a call in it is not one.
    fn is_plain(&mut self, token: Node<'t>) -> bool {
        let mut stack = vec![token];
        for _ in 0..MAX_NODES {
            let Some(n) = stack.pop() else {
                return matches!(
                    token.kind(),
                    "identifier"
                        | "attribute"
                        | "member_expression"
                        | "subscript"
                        | "subscript_expression"
                );
            };
            match n.kind() {
                "attribute" | "member_expression" | "subscript" | "subscript_expression" => {
                    stack.extend(named_children(n));
                }
                "identifier"
                | "this"
                | "super"
                | "property_identifier"
                | "private_property_identifier"
                | "optional_chain"
                | "string"
                | "integer"
                | "number" => {}
                _ => return false,
            }
        }
        self.w.hit_bound()
    }

    /// How a token is spelled, white space left out.
    fn spelled(&self, node: Node<'t>) -> String {
        text(node, self.w.src()).split_whitespace().collect()
    }

    /// Are the two expressions spelled the same?
    pub(super) fn is_spelled(&self, a: Node<'t>, b: Node<'t>) -> bool {
        self.spelled(a) == self.spelled(b)
    }

    /// The field of `this` or `self` a plain token is (`this.token`).
    pub(super) fn own_field(&self, node: Node<'t>) -> Option<String> {
        let object = node.child_by_field_name("object")?;
        let own = matches!(node.kind(), "attribute" | "member_expression")
            && (object.kind() == "this"
                || (self.w.py() && text(object, self.w.src()).as_ref() == "self"));
        own.then(|| self.spelled(node))
    }

    /// The verifying calls in the function around the decoding call and, when the token is a
    /// field of an object or is stored in one, in the other methods of its class.
    fn find_checks(&mut self) {
        let token = self.token;
        let scope = match self.function {
            Some(f) => f.byte_range(),
            None => 0..self.w.src().len(),
        };
        for (call, entry) in self.verifying_calls(scope.clone()) {
            let same = match (token, entry.token.argument(self.w, call)) {
                (Some(decoded), Some(verified)) => match self.same_token(decoded, verified, call) {
                    Same::Yes if self.is_told_by_token(call, decoded) => Same::Unclear,
                    same => same,
                },
                _ => Same::Unclear,
            };
            let check = self.check(call, entry, same);
            self.checks.push(check);
        }
        self.find_checks_of_class(token, &scope);
        let same = |c: &&Check<'t>| c.same == Same::Yes;
        self.same = self.checks.iter().filter(same).copied().collect();
        self.same.sort_by_key(|c| c.call.start_byte());
    }

    /// The verifying calls in the other methods of the class, when the token is a field of its
    /// objects.
    fn find_checks_of_class(&mut self, token: Option<Node<'t>>, scope: &Range<usize>) {
        let Some(class) = class_around(self.w, self.decoding) else {
            return;
        };
        let Some(field) = token.and_then(|t| self.own_field(t).or_else(|| self.stored_in(t)))
        else {
            return;
        };
        let name = field.rsplit('.').next().unwrap_or_default().to_string();
        let in_class = self.verifying_calls(class.byte_range());
        for (call, entry) in in_class {
            if scope.contains(&call.start_byte()) {
                continue;
            }
            let verified = entry.token.argument(self.w, call);
            if verified.is_some_and(|v| self.spelled(v) == field) && self.is_set_once(&name) {
                let check = self.check(call, entry, Same::Yes);
                self.checks.push(check);
            }
        }
    }

    /// The verifying calls that start in `range`, the decoding call left out.
    fn verifying_calls(&mut self, range: Range<usize>) -> Vec<(Node<'t>, &'x TokenCall)> {
        let all = self.calls.verifying.as_slice();
        let from = all.partition_point(|(c, _)| c.start_byte() < range.start);
        let to = all.partition_point(|(c, _)| c.start_byte() < range.end);
        let found = all.get(from..to).unwrap_or_default();
        if !self.w.spend(found.len() * COMPARISON_WORK) {
            return Vec::new();
        }
        let library = self.library;
        found
            .iter()
            .filter(|(c, _)| c.id() != self.decoding.id())
            .filter_map(|(c, entry)| Some((*c, library.verified_by.get(*entry)?)))
            .collect()
    }

    /// The field of `self` or `this` that the function stores the token in, at its top level
    /// (`self._token = token`).
    fn stored_in(&mut self, token: Node<'t>) -> Option<String> {
        if token.kind() != "identifier" {
            return None;
        }
        let name = self.spelled(token);
        let body = self.function?.child_by_field_name("body")?;
        let statements = named_children(body);
        if !self.w.spend(statements.len()) {
            return None;
        }
        statements
            .into_iter()
            .filter(|s| s.kind() == "expression_statement")
            .filter_map(|s| named_children(s).first().copied())
            .filter(|a| matches!(a.kind(), "assignment" | "assignment_expression"))
            .find_map(|a| {
                let value = unwrap_expr(a.child_by_field_name("right")?);
                let field = self.own_field(a.child_by_field_name("left")?)?;
                (value.kind() == "identifier" && self.spelled(value) == name).then_some(field)
            })
    }

    /// Do the two expressions, the decoded one and the argument of the verifying call `call`,
    /// name the same token?
    fn same_token(&mut self, decoded: Node<'t>, verified: Node<'t>, call: Node<'t>) -> Same {
        if !self.is_plain(verified) {
            return Same::Unclear;
        }
        if self.spelled(decoded) != self.spelled(verified) {
            return if self.is_alias(decoded, verified) || self.is_alias(verified, decoded) {
                Same::Unclear
            } else {
                Same::No
            };
        }
        if self.is_shadowed(verified, call) {
            return Same::Unclear;
        }
        let given = self.given_between(decoded, verified);
        if given.is_empty() {
            Same::Yes
        } else if given
            .iter()
            .any(|v| self.is_other_token(*v, decoded, verified))
        {
            Same::No
        } else {
            Same::Unclear
        }
    }

    /// Is the variable `a` bound to something that mentions `b` (`const raw = token.trim()`)?
    fn is_alias(&mut self, a: Node<'t>, b: Node<'t>) -> bool {
        if a.kind() != "identifier" {
            return false;
        }
        let Some(bindings) = bindings_of(self.w, a) else {
            return true;
        };
        let b = self.spelled(b);
        bindings.sites.iter().any(|s| match &s.bound {
            Bound::Value(v) => self.spelled(*v).contains(b.as_str()),
            Bound::Field { object, .. } => {
                self.spelled(*object).contains(b.as_str()) || b.contains(&self.spelled(*object))
            }
            Bound::Opaque => true,
            _ => false,
        })
    }

    /// The variable or `this` a plain token is read from.
    fn root(token: Node<'t>) -> Node<'t> {
        let mut cur = token;
        while let Some(object) = cur
            .child_by_field_name("object")
            .or_else(|| cur.child_by_field_name("value"))
        {
            cur = object;
        }
        cur
    }

    /// Does the verified token, inside a function of its own, read another variable of the same
    /// name (a parameter of that function), or another `this`?
    fn is_shadowed(&mut self, verified: Node<'t>, call: Node<'t>) -> bool {
        let root = Self::root(verified);
        let mut cur = call;
        for _ in 0..MAX_CLIMB {
            let Some(Some(f)) = function_around(self.w, cur) else {
                return false;
            };
            if self.function.is_some_and(|own| own.id() == f.id()) {
                return false;
            }
            match root.kind() {
                "this" if f.kind() != "arrow_function" => return true,
                "identifier" => {
                    let Some(b) = bindings_of(self.w, root) else {
                        return true;
                    };
                    if b.home == Some(f.id()) {
                        return true;
                    }
                }
                _ => {}
            }
            cur = f;
        }
        self.w.hit_bound();
        true
    }

    /// The values that a variable or member the token is spelled with is given between the two.
    fn given_between(&mut self, a: Node<'t>, b: Node<'t>) -> Vec<Node<'t>> {
        let (from, to) = if a.start_byte() < b.start_byte() {
            (a.start_byte(), b.start_byte())
        } else {
            (b.start_byte(), a.start_byte())
        };
        let token = self.spelled(a);
        let mut names = Vec::new();
        let mut cur = a;
        loop {
            names.extend(name_of(cur, self.w.src(), self.w.lang()));
            let object = cur
                .child_by_field_name("object")
                .or_else(|| cur.child_by_field_name("value"));
            match object {
                Some(o) => cur = o,
                None => break,
            }
        }
        let unit = self.w.unit();
        let root = unit.parsed.root();
        let mut given = Vec::new();
        for name in names {
            let slots = unit.slots_named(&normalize_name(&name));
            let first = slots.partition_point(|r| r.start <= from);
            let last = slots.partition_point(|r| r.start < to);
            let between = slots.get(first..last).unwrap_or_default();
            if !self.w.spend(between.len()) {
                return given;
            }
            let values = between
                .iter()
                .filter_map(|r| root.named_descendant_for_byte_range(r.start, r.end));
            given.extend(values.filter(|v| self.sets(*v, &token)));
        }
        // The variable of a loop, a pattern, `token += "="`: here no value of its own shows.
        let variable = Self::root(a);
        if variable.kind() == "identifier"
            && let Some(bindings) = bindings_of(self.w, variable)
        {
            let sites = bindings.sites.iter().filter(|s| {
                let shown = matches!(s.bound, Bound::Value(_) | Bound::Nothing);
                from < s.at && s.at < to && !shown
            });
            given
                .extend(sites.filter_map(|s| root.named_descendant_for_byte_range(s.at, s.at + 1)));
        }
        given
    }

    /// Does the token's variable take, on every way between `a` and `b`, the value of a variable
    /// or field that has nothing to do with what it held (`token = req.cookies.session;`)?
    fn is_other_token(&mut self, value: Node<'t>, a: Node<'t>, b: Node<'t>) -> bool {
        if a.kind() != "identifier" || !self.is_plain(value) {
            return false;
        }
        let mut statement = value;
        for _ in 0..MAX_CLIMB {
            let Some(around) = self.w.parent(statement) else {
                return false;
            };
            match around.kind() {
                k if is_block(k) => {
                    return inside(a, around) && inside(b, around) && self.is_unrelated(value, a);
                }
                "assignment" | "assignment_expression"
                    if around
                        .child_by_field_name("left")
                        .is_some_and(|t| self.is_spelled(t, a)) => {}
                "expression_statement" => {}
                _ => return false,
            }
            statement = around;
        }
        self.w.hit_bound()
    }

    /// Has a plain value that the variable `token` is given nothing to do with the other values
    /// of the variable: is neither made from the other, as far as their variables show?
    fn is_unrelated(&mut self, value: Node<'t>, token: Node<'t>) -> bool {
        let others: Vec<Node<'t>> = self
            .values_of(token)
            .into_iter()
            .filter_map(|b| match b {
                Bound::Value(v) | Bound::Field { object: v, .. } => Some(v),
                _ => None,
            })
            .filter(|v| v.id() != value.id())
            .collect();
        let (Some(own), Some(others)) = (
            self.made_from(vec![value], token),
            self.made_from(others, token),
        ) else {
            return false;
        };
        let mut pairs = own.iter().flat_map(|a| others.iter().map(move |b| (a, b)));
        pairs.all(|(a, b)| !a.contains(b.as_str()) && !b.contains(a.as_str()))
    }

    /// The values, and those that the variables in them are bound to, as written. None when the
    /// variable `token` is among them, or when that cannot be told.
    fn made_from(&mut self, values: Vec<Node<'t>>, token: Node<'t>) -> Option<Vec<String>> {
        let mut written: Vec<String> = values.iter().map(|v| self.spelled(*v)).collect();
        let mut left = values;
        let mut variables = Vec::new();
        for _ in 0..MAX_NODES {
            let Some(node) = left.pop() else {
                return Some(written);
            };
            if node.kind() != "identifier" {
                left.extend(named_children(node));
                continue;
            }
            let name = self.spelled(node);
            if self.is_spelled(node, token) || !self.w.spend(1) {
                return None;
            }
            if variables.contains(&name) {
                continue;
            }
            variables.push(name);
            for bound in self.values_of(node) {
                match bound {
                    Bound::Value(v) | Bound::Field { object: v, .. } => {
                        written.push(self.spelled(v));
                        left.push(v);
                    }
                    Bound::Opaque => return None,
                    _ => {}
                }
            }
        }
        self.w.hit_bound();
        None
    }

    /// Is the value at `value` assigned to the token, or to a variable or member it is read
    /// from?
    fn sets(&self, value: Node<'t>, token: &str) -> bool {
        let mut cur = value;
        let mut parent = self.w.parent(cur);
        while let Some(p) = parent
            && p.byte_range() == cur.byte_range()
        {
            cur = p;
            parent = self.w.parent(p);
        }
        let Some(p) = parent else { return false };
        let target = match p.kind() {
            "assignment" | "assignment_expression" => p.child_by_field_name("left"),
            "variable_declarator" | "named_expression" => p.child_by_field_name("name"),
            _ => None,
        };
        target.is_some_and(|t| {
            let target = self.spelled(t);
            t.kind().ends_with("pattern")
                || t.kind() == "pattern_list"
                || token
                    .strip_prefix(target.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '[', '?']))
        })
    }

    fn check(&mut self, call: Node<'t>, entry: &TokenCall, same: Same) -> Check<'t> {
        let known = self.calls.failures.borrow().get(&call.id()).copied();
        let failure = known.unwrap_or_else(|| {
            let failure = self.failure(call, entry);
            if !self.w.bounded() {
                let mut failures = self.calls.failures.borrow_mut();
                failures.insert(call.id(), failure);
            }
            failure
        });
        Check {
            call,
            same,
            throws: failure.throws,
            detached: failure.detached,
            reported: failure.reported,
        }
    }

    /// What becomes of the failure of a verification, whatever token is asked about.
    fn failure(&mut self, call: Node<'t>, entry: &TokenCall) -> Failure {
        let args = call.child_by_field_name("arguments");
        let args = args.map(named_children).unwrap_or_default();
        // A function in the second place finds the key.
        let rest = args.get(2..).unwrap_or_default();
        let callback = rest
            .last()
            .is_some_and(|a| self.is_callback(unwrap_expr(*a)));
        // One that another file defines may be a callback as well.
        let unclear =
            !callback && entry.callback && !rest.iter().all(|a| self.is_options(unwrap_expr(*a)));
        let awaited = self
            .w
            .parent(call)
            .is_some_and(|p| matches!(p.kind(), "await" | "await_expression"));
        let throws = !callback && !unclear && (awaited || !entry.awaited);
        let detached = if throws {
            self.is_only_reported(call)
        } else {
            !unclear && self.stands_alone(call)
        };
        Failure {
            throws,
            detached,
            reported: callback || unclear,
        }
    }

    /// Is an argument of a verification its options, or nothing at all, and no function that
    /// takes the outcome: by what this file shows of it, or else by its name?
    fn is_options(&mut self, argument: Node<'t>) -> bool {
        if self.is_plain_value(argument) {
            return true;
        }
        if argument.kind() == "identifier" {
            let mut values = self.values_of(argument).into_iter();
            let shown = values.len() > 0
                && values.all(|b| match b {
                    Bound::Nothing => true,
                    Bound::Value(v) => self.is_plain_value(unwrap_expr(v)),
                    _ => false,
                });
            if shown {
                return true;
            }
        }
        // `config.jwt`, `optionsFor(issuer)`: the name closest to the value that says anything.
        let (src, lang) = (self.w.src(), self.w.lang());
        let mut cur = argument;
        for _ in 0..MAX_CLIMB {
            let name = name_of(cur, src, lang).or_else(|| callee_name(self.w, cur));
            let name = name.map(|n| normalize_name(&n)).unwrap_or_default();
            if self.tokens.callbacks.is_match(&name) {
                return false;
            }
            if self.tokens.options.is_match(&name) {
                return true;
            }
            let read = cur.child_by_field_name("function").unwrap_or(cur);
            match read.child_by_field_name("object") {
                Some(object) => cur = unwrap_expr(object),
                None => return false,
            }
        }
        self.w.hit_bound()
    }

    /// Is an expression a literal, or an object or a list written out (`{ ... }`,
    /// `Object.freeze({ ... })`)?
    fn is_plain_value(&self, node: Node<'t>) -> bool {
        let (src, lang) = (self.w.src(), self.w.lang());
        let of_object = |call: Node<'t>| {
            call.child_by_field_name("function")
                .and_then(|f| f.child_by_field_name("object"))
                .is_some_and(|o| text(o, src) == "Object")
        };
        let node = match syntax::arg_at(node, 0) {
            ArgFound::Found(given) if of_object(node) => unwrap_expr(given),
            _ => node,
        };
        matches!(node.kind(), "object" | "array") || literal(node, src, lang).is_some()
    }

    /// Does the failure of a verification end in a message, or in nothing at all: is it the last
    /// statement of a `try` whose handler only reports (`catch (error) { console.warn(error); }`)?
    /// A statement after it may tell the code behind the `try` that the token is valid.
    fn is_only_reported(&mut self, call: Node<'t>) -> bool {
        if !self.stands_alone(call) {
            return false;
        }
        let mut part = call;
        for _ in 0..MAX_CLIMB {
            let Some(around) = self.w.parent(part) else {
                return false;
            };
            match around.kind() {
                "block" | "statement_block" => {
                    let tried = self.w.parent(around);
                    let tried =
                        tried.filter(|t| t.kind() == "try_statement" && holds(*t, "body", around));
                    let handlers = tried.map(handlers).unwrap_or_default();
                    return !handlers.is_empty()
                        && self.w.spend(around.named_child_count())
                        && last_named(around).is_some_and(|last| last.id() == part.id())
                        && handlers
                            .into_iter()
                            .all(|h| statements(h).into_iter().all(|line| self.is_report(line)));
                }
                k if is_wrapper(k) || k == "expression_statement" => part = around,
                _ => return false,
            }
        }
        self.w.hit_bound()
    }

    /// Does a statement do nothing but write a message? The name of the function is not enough:
    /// `error(...)` and `this.error(...)` may throw, `logger.error(...)` does not.
    fn is_report(&self, statement: Node<'t>) -> bool {
        match statement.kind() {
            "pass_statement" | "empty_statement" | "comment" => true,
            "expression_statement" => named_children(statement).into_iter().all(|e| {
                let call = unwrap_expr(e);
                let Some(callee) = call.child_by_field_name("function") else {
                    return false;
                };
                let writer = callee.child_by_field_name("object").unwrap_or(callee);
                let writer = name_of(writer, self.w.src(), self.w.lang());
                self.is_named(call, &self.tokens.reports)
                    && writer.is_some_and(|w| self.tokens.loggers.is_match(&normalize_name(&w)))
            }),
            _ => false,
        }
    }

    /// Does the token itself say how the verification `call` checks it, as another call that
    /// decodes it tells: which algorithm it accepts
    /// (`algorithms=[jwt.get_unverified_header(token)["alg"]]`), or with which key
    /// (`importJWK(decodeProtectedHeader(token).jwk)`)? What the decoding call asked about gives
    /// is followed on its own.
    fn is_told_by_token(&mut self, call: Node<'t>, token: Node<'t>) -> bool {
        let library = self.library;
        let algorithm = library.fixed.iter().any(|(field, option)| {
            let mut given: Vec<Node<'t>> = option.argument(self.w, call).into_iter().collect();
            if given.is_empty() {
                given = self.options_in_variables(call, option);
            }
            self.reads_field_of(token, given, std::slice::from_ref(field), false)
        });
        let key = Place {
            position: Some(1),
            keywords: vec!["key".to_string()],
        };
        let Some(key) = key.argument(self.w, call).filter(|_| !algorithm) else {
            return algorithm;
        };
        // The library calls a function with the header, for the key.
        let finder = if is_function(key.kind()) {
            Some(key)
        } else {
            self.function_named(key)
        };
        match finder {
            Some(f) => self.reads_field_of_header(f, &library.keys),
            None => self.reads_field_of(token, vec![key], &library.keys, true),
        }
    }

    /// Is one of the values one of these fields of what another call decodes from the token, or
    /// chosen among such? With `made`, also when it is made from one, by a function or in a text;
    /// a table that a variable holds is not read then.
    fn reads_field_of(
        &mut self,
        token: Node<'t>,
        values: Vec<Node<'t>>,
        fields: &[String],
        made: bool,
    ) -> bool {
        let is_table = |n: Node<'t>| {
            let kind = unwrap_expr(n).kind();
            matches!(kind, "object" | "dictionary" | "array" | "list")
        };
        let mut left = values;
        let mut seen = Vec::new();
        while let Some(node) = left.pop().map(unwrap_expr) {
            if seen.contains(&node.id()) {
                continue;
            }
            if seen.len() >= MAX_NODES || !self.w.spend(1) {
                self.w.hit_bound();
                return true;
            }
            seen.push(node.id());
            match node.kind() {
                "identifier" | "shorthand_property_identifier" => {
                    for bound in self.values_of(node) {
                        match bound {
                            Bound::Value(v) if !(made && is_table(v)) => left.push(v),
                            // `const { alg } = decodeProtectedHeader(token);`
                            Bound::Field { object, key, .. } => {
                                if fields.contains(&key) && self.is_decoded(object, token) {
                                    return true;
                                }
                                if made && !is_table(object) {
                                    left.push(object);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                "array"
                | "list"
                | "tuple"
                | "set"
                | "ternary_expression"
                | "conditional_expression"
                | "boolean_operator"
                | "spread_element"
                | "list_splat" => left.extend(named_children(node)),
                "binary_expression" if equality(node).is_none() => {
                    left.extend(named_children(node));
                }
                _ => {
                    let read = self.field_read(node);
                    if let Some((name, object)) = &read
                        && fields.contains(name)
                        && self.is_decoded(*object, token)
                    {
                        return true;
                    }
                    let tests = equality(node).is_some() || is_function(node.kind());
                    match read {
                        _ if tests || !made => {}
                        // An entry of a table is the application's, whatever finds it.
                        Some((_, object)) if !is_call(node.kind()) => left.push(object),
                        _ => left.extend(named_children(node)),
                    }
                }
            }
        }
        false
    }

    /// Does a function that is given a header read one of these fields of it
    /// (`(header) => importJWK(header.jwk)`)?
    fn reads_field_of_header(&mut self, function: Node<'t>, fields: &[String]) -> bool {
        let (src, lang) = (self.w.src(), self.w.lang());
        let named = |n: Node<'t>| name_of(n, src, lang).is_some_and(|name| fields.contains(&name));
        let first = function.child_by_field_name("parameter").or_else(|| {
            let list = function.child_by_field_name("parameters")?;
            let first = named_children(list).first().copied()?;
            Some(first.child_by_field_name("pattern").unwrap_or(first))
        });
        let Some(header) = first else { return false };
        if header.kind() == "object_pattern" {
            return named_children(header)
                .into_iter()
                .any(|e| named(e.child_by_field_name("key").unwrap_or(e)));
        }
        let reads = reads_of(self.w, header).map(|r| r.places);
        reads.unwrap_or_default().into_iter().any(|place| {
            self.w.parent(place.node).is_some_and(|m| {
                (holds(m, "object", place.node) || holds(m, "value", place.node)) && named(m)
            })
        })
    }

    /// The value of an option in the object literals that variables among the arguments hold.
    fn options_in_variables(&mut self, call: Node<'t>, option: &Place) -> Vec<Node<'t>> {
        let (src, lang) = (self.w.src(), self.w.lang());
        let arguments = call.child_by_field_name("arguments");
        let mut out = Vec::new();
        for a in arguments.map(named_children).unwrap_or_default() {
            if a.kind() != "identifier" {
                continue;
            }
            for bound in self.values_of(a) {
                let Bound::Value(v) = bound else { continue };
                out.extend(option.keywords.iter().filter_map(|k| {
                    match syntax::field(v, k, src, lang) {
                        ArgFound::Found(given) => Some(given),
                        _ => None,
                    }
                }));
            }
        }
        out
    }

    /// What a variable is bound to; nothing when too many places bind it.
    fn values_of(&mut self, variable: Node<'t>) -> Vec<Bound<'t>> {
        let bindings = bindings_of(self.w, variable);
        let sites = bindings.map(|b| b.sites).unwrap_or_default();
        sites.into_iter().map(|s| s.bound).collect()
    }

    /// The field an expression reads, and what it is read from: `header.alg`, `header["alg"]`,
    /// `header.get("alg")`.
    fn field_read(&self, node: Node<'t>) -> Option<(String, Node<'t>)> {
        let (src, lang) = (self.w.src(), self.w.lang());
        if is_call(node.kind()) {
            let object = node
                .child_by_field_name("function")?
                .child_by_field_name("object")?;
            let ArgFound::Found(key) = syntax::arg_at(node, 0) else {
                return None;
            };
            let gets = callee_name(self.w, node).as_deref() == Some("get");
            let key = string_literal(key, src, lang).filter(|_| gets)?;
            return Some((key.value, object));
        }
        let object = node
            .child_by_field_name("object")
            .or_else(|| node.child_by_field_name("value"))?;
        Some((name_of(node, src, lang)?, object))
    }

    /// Is the value something that another call than the one asked about makes of the token, or a
    /// field of that?
    fn is_decoded(&mut self, node: Node<'t>, token: Node<'t>) -> bool {
        let mut left = vec![node];
        let mut seen = Vec::new();
        while let Some(node) = left.pop().map(unwrap_expr) {
            if seen.contains(&node.id()) {
                continue;
            }
            if seen.len() >= MAX_NODES || !self.w.spend(1) {
                self.w.hit_bound();
                return true;
            }
            seen.push(node.id());
            if is_call(node.kind()) {
                let arguments = node.child_by_field_name("arguments");
                let mut arguments = arguments
                    .map(named_children)
                    .unwrap_or_default()
                    .into_iter();
                let takes_token = arguments.any(|a| self.is_spelled(unwrap_expr(a), token));
                if takes_token && node.id() != self.decoding.id() {
                    return true;
                }
            } else if node.kind() == "identifier" {
                left.extend(self.values_of(node).into_iter().filter_map(|b| match b {
                    Bound::Value(v) | Bound::Field { object: v, .. } => Some(v),
                    _ => None,
                }));
            } else {
                left.extend(self.field_read(node).map(|(_, object)| object));
            }
        }
        false
    }

    /// Is an argument a function that takes the outcome: a function, a variable that holds one,
    /// or a variable that is called somewhere (`done`)?
    fn is_callback(&mut self, argument: Node<'t>) -> bool {
        if is_function(argument.kind()) {
            return true;
        }
        if argument.kind() != "identifier" {
            return false;
        }
        let name = normalize_name(&text(argument, self.w.src()));
        if self.tokens.origins.callback_ends.is_match(&name) {
            return true;
        }
        let Some(bindings) = bindings_of(self.w, argument) else {
            return true;
        };
        let root = self.w.unit().parsed.root();
        let is_defined = bindings.sites.iter().any(|s| match &s.bound {
            Bound::Value(v) => is_function(unwrap_expr(*v).kind()),
            Bound::Opaque => root
                .named_descendant_for_byte_range(s.at, s.at)
                .and_then(|n| self.w.parent(n))
                .is_some_and(|p| is_function(p.kind())),
            _ => false,
        });
        if is_defined {
            return true;
        }
        let places = match bindings.home {
            Some(_) => reads_of(self.w, argument).map(|r| r.places),
            None => module_reads_of(self.w, argument),
        };
        places.is_none_or(|places| {
            places.iter().any(|o| {
                let call = self.w.parent(o.node);
                call.is_some_and(|c| is_call(c.kind()) && holds(c, "function", o.node))
            })
        })
    }

    // -----------------------------------------------------------------------------------------
    // Following the claims

    fn add(&mut self, node: Node<'t>, part: Part, kind: Kind) {
        match part {
            Part::Address(Some(field)) => self.uses.push(Use {
                node,
                kind: Kind::OwnChoice(field),
            }),
            // Other code may decide something with it.
            Part::Selector(_) | Part::Piece(_) | Part::Selected(..) | Part::Choice(..) => {
                if kind != Kind::Refuses {
                    self.tests.push(node);
                }
            }
            // A function of the file gives the key back that the token brings.
            Part::Key if self.depth > 0 && kind == Kind::Acts => self.uses.push(Use {
                node,
                kind: Kind::OwnKey,
            }),
            _ => {
                let kind = if kind == Kind::Acts && self.is_in_refusal(node) {
                    Kind::Refuses
                } else {
                    kind
                };
                if kind == Kind::Refuses {
                    self.tests.push(node);
                }
                self.uses.push(Use { node, kind });
            }
        }
    }

    /// Does the code at `place` run only for values of the field that the application knows?
    fn is_known(&self, field: usize, place: Node<'t>) -> bool {
        self.known.iter().any(|(f, statement)| {
            *f == field
                && statement.end_byte() <= place.start_byte()
                && self.w.parent(*statement).is_some_and(|block| {
                    matches!(
                        block.kind(),
                        "module" | "program" | "block" | "statement_block"
                    ) && inside(place, block)
                })
        })
    }

    /// What a field read from a part is.
    fn field(&mut self, part: Part, name: Option<&str>) -> Part {
        let named = |list: &[String]| list.iter().position(|f| Some(f.as_str()) == name);
        match part {
            Part::Token => match named(&self.library.selecting) {
                Some(field) => {
                    self.selected = true;
                    Part::Selector(field)
                }
                None if named(&self.library.claims).is_some() => Part::Token,
                None => Part::Claim,
            },
            Part::Selector(_) if named(&self.library.keys).is_some() => Part::Key,
            // `header.kid`
            Part::Selector(outer) => match named(&self.library.selecting) {
                Some(field) => Part::Selector(field),
                None => Part::Piece(outer),
            },
            part => part,
        }
    }

    /// Follow the value read at `node` up the expressions around it and through what it is bound
    /// to, and note what it is used for.
    fn follow(&mut self, node: Node<'t>, part: Part, hops: usize) {
        let (src, lang) = (self.w.src(), self.w.lang());
        let mut node = node;
        let mut cur = node;
        let mut part = part;
        // The value was worked out by a function, and by one that is called to fail for a wrong
        // argument.
        let mut passed = false;
        let mut asserted = false;
        for _ in 0..MAX_CLIMB {
            if self.uses.len() > MAX_USES || !self.w.spend(1) {
                self.w.hit_bound();
                return;
            }
            let Some(parent) = self.w.parent(cur) else {
                return;
            };
            match parent.kind() {
                k if is_wrapper(k) || k == "type_assertion" => {}
                // ----- reads
                "member_expression" | "attribute" if holds(parent, "object", cur) => {
                    let name = name_of(parent, src, lang).unwrap_or_default();
                    match self.called(parent) {
                        Some(call) => {
                            let key = match syntax::arg_at(call, 0) {
                                ArgFound::Found(a) if name == "get" => string_literal(a, src, lang),
                                _ => None,
                            };
                            part = match (key, self.extended(call, part)) {
                                (Some(k), _) => self.field(part, Some(&k.value)),
                                (None, Some(address)) => address,
                                (None, None) => part.worked_out(),
                            };
                            // `session.save()`, on an object made from a claim.
                            if part == Part::Found && self.is_named(call, &self.tokens.effects) {
                                self.add(node, part, Kind::Acts);
                            }
                            passed = true;
                            cur = call;
                            continue;
                        }
                        None => part = self.field(part, Some(&name)),
                    }
                }
                "subscript" if holds(parent, "value", cur) => {
                    let name = name_of(parent, src, lang);
                    part = self.field(part, name.as_deref());
                }
                "subscript_expression" if holds(parent, "object", cur) => {
                    let name = name_of(parent, src, lang);
                    part = self.field(part, name.as_deref());
                }
                // ----- calls that take the value
                "arguments" | "argument_list" => {
                    let Some(call) = self.w.parent(parent) else {
                        return;
                    };
                    match self.passed_to(call, cur, node, part) {
                        Some(p) => part = p,
                        None => return,
                    }
                    passed = true;
                    asserted = self.is_named(call, &self.tokens.asserts);
                    cur = call;
                    continue;
                }
                // ----- tests
                "unary_expression" | "not_operator" => {
                    if parent.kind() == "not_operator" || operator(parent) == Some("!") {
                        if part == Part::Token {
                            self.tests.push(node);
                            return;
                        }
                        part = part.negated();
                    } else if part.selecting().is_some() {
                        // `typeof claims.iss`
                        self.tests.push(node);
                        return;
                    } else {
                        part = part.derived();
                    }
                }
                "binary_expression" | "boolean_operator" | "comparison_operator" => {
                    let left = holds(parent, "left", cur);
                    if part == Part::Token {
                        // Left of `&&` the token is the value only when there is none.
                        let short = matches!(operator(parent), Some("&&" | "and"));
                        if short && left || self.is_compared_with_nothing(parent, cur) {
                            self.tests.push(node);
                            return;
                        }
                        if !short_circuits(parent) {
                            part = Part::Claim;
                        }
                    } else if short_circuits(parent) {
                        if left && self.stands_alone(parent) {
                            // `claims.admin && next();`
                            let then = parent.child_by_field_name("right");
                            let kind = match then {
                                Some(t) if self.lets_in(t) => Kind::Acts,
                                _ => Kind::Unclear,
                            };
                            self.decide(node, part, kind, None);
                            return;
                        }
                        if left && part.selecting().is_some() {
                            self.tests.push(node);
                        }
                        if let Part::Choice(field, known) = part {
                            let all = matches!(operator(parent), Some("&&" | "and"));
                            part = Part::Choice(field, known.joined(all));
                        }
                    } else if operator(parent) == Some("+") {
                        part = self.joined(parent, cur, part);
                    } else if let Some(field) = part.selecting() {
                        part = Part::Choice(field, self.compared(parent, cur, part));
                    }
                }
                "ternary_expression" if holds(parent, "condition", cur) => {
                    if part == Part::Token {
                        self.tests.push(node);
                        return;
                    }
                    if let Some(field) = part.selecting() {
                        // What the test chooses may well be the key.
                        self.tests.push(node);
                        part = Part::Selected(field, Known::Never);
                    }
                }
                "conditional_expression" => {
                    let condition = named_children(parent).get(1).map(|c| c.id());
                    if condition == Some(cur.id()) {
                        if part == Part::Token {
                            self.tests.push(node);
                            return;
                        }
                        if let Some(field) = part.selecting() {
                            self.tests.push(node);
                            part = Part::Selected(field, Known::Never);
                        }
                    }
                }
                "if_statement" | "elif_clause" => {
                    if part == Part::Token {
                        self.tests.push(node);
                    } else {
                        let kind = self.decided(parent);
                        self.decide(node, part, kind, Some(parent));
                    }
                    return;
                }
                // ----- parts of a larger value
                "ternary_expression" => {}
                "template_substitution" | "interpolation" | "binary_operator" => {
                    part = self.joined(parent, cur, part);
                }
                "pair"
                | "object"
                | "dictionary"
                | "array"
                | "list"
                | "tuple"
                | "set"
                | "expression_list"
                | "spread_element"
                | "dictionary_splat"
                | "list_splat"
                | "keyword_argument"
                | "template_string"
                | "string"
                | "concatenated_string"
                | "unary_operator"
                | "slice" => part = part.derived(),
                // `next(key for key in keys if key["kid"] == header["kid"])`
                "if_clause" => part = part.found(true),
                "generator_expression"
                | "list_comprehension"
                | "set_comprehension"
                | "dictionary_comprehension" => part = part.derived(),
                // `keys[claims.club]`
                "subscript" | "subscript_expression" => {
                    part = match part {
                        Part::Address(Some(field)) => Part::Selected(field, Known::Never),
                        part => part.found(true),
                    };
                }
                // ----- bindings
                "variable_declarator" if holds(parent, "value", cur) => {
                    let Some(target) = parent.child_by_field_name("name") else {
                        return;
                    };
                    self.bound(target, node, part, passed, hops);
                    return;
                }
                "named_expression" if holds(parent, "value", cur) => {
                    if let Some(target) = parent.child_by_field_name("name") {
                        self.bound(target, node, part, passed, hops);
                    }
                }
                "assignment" | "assignment_expression" => {
                    if holds(parent, "right", cur)
                        && let Some(target) = parent.child_by_field_name("left")
                    {
                        self.give_away(cur, part);
                        self.bound(target, node, part, passed, hops);
                    }
                    return;
                }
                // ----- ends
                "return_statement" | "yield" | "yield_expression" | "export_statement"
                | "arrow_function" | "lambda" => {
                    // `keys.find((key) => key.kid === header.kid)`
                    if let Some(predicate) = self.predicate(parent, part) {
                        node = predicate;
                        cur = predicate;
                        continue;
                    }
                    self.give_away(cur, part);
                    self.add(node, part, Kind::Acts);
                    return;
                }
                "throw_statement" | "raise_statement" | "assert_statement" => {
                    self.add(node, part, Kind::Refuses);
                    return;
                }
                // A function called for what it does, or a value nobody takes.
                "expression_statement" => {
                    if passed {
                        // `assertTrusted(claims.iss);`
                        if let Part::Choice(field, Known::When(true)) = part
                            && asserted
                        {
                            self.known.push((field, parent));
                        }
                        self.give_away(cur, part);
                        self.add(node, part, Kind::Unclear);
                    }
                    return;
                }
                _ => {
                    self.add(node, part, Kind::Unclear);
                    return;
                }
            }
            cur = parent;
        }
        self.w.hit_bound();
    }

    /// Is the function that `call` calls named so?
    pub(super) fn is_named(&self, call: Node<'t>, names: &Regex) -> bool {
        callee_name(self.w, call).is_some_and(|n| names.is_match(&normalize_name(&n)))
    }

    /// The function gives the value `value` away: note one that only tells the key id or the
    /// issuer, or the key that a lookup gives for them (`return keys[claims.iss]`). What a lookup
    /// gives for the issuer may be anything else as well (`tenants[claims.iss]`).
    fn give_away(&mut self, value: Node<'t>, part: Part) {
        let value = unwrap_expr(value);
        let holds = matches!(
            value.kind(),
            "object"
                | "dictionary"
                | "array"
                | "list"
                | "tuple"
                | "expression_list"
                | "string"
                | "template_string"
        );
        let tells = match part {
            // An address is judged as a use of its own.
            Part::Selector(_) | Part::Piece(_) | Part::Address(Some(_)) => true,
            Part::Selected(field, _) => {
                !self.is_party(field) || mentions(self.w, value, &self.tokens.key_names)
            }
            _ => false,
        };
        if tells && (holds || is_read(value.kind())) {
            self.selectors.push(value.id());
        }
    }

    /// Is a value only a field that selects the key, or a key? It says nothing about the caller.
    pub(super) fn is_key_lookup(&mut self, value: Node<'t>) -> bool {
        let value = unwrap_expr(value);
        if self.selectors.contains(&value.id()) {
            return true;
        }
        // `return SIGNING_KEY`, `return keys.shared`, `return loadKey(...)`
        let read = value.child_by_field_name("function").unwrap_or(value);
        is_read(value.kind()) && mentions(self.w, read, &self.tokens.key_names)
    }

    /// The value `cur`, worked out from the claim read at `node`, is an argument of `call`: what
    /// the call makes of it, or None when it ends there.
    fn passed_to(
        &mut self,
        call: Node<'t>,
        cur: Node<'t>,
        node: Node<'t>,
        part: Part,
    ) -> Option<Part> {
        if self.is_named(call, &self.tokens.reports) {
            return None;
        }
        if self.checks.iter().any(|c| c.call.id() == call.id()) {
            self.verified_with(call, cur, node, part);
            return None;
        }
        // Whatever is made from the key, or fetched from its address, is still the token's own.
        if matches!(part, Part::Key | Part::Address(_)) {
            return Some(part);
        }
        if let Some(address) = self.addressed(call, cur, node, part) {
            return Some(address);
        }
        // `next(key for key in keys if key["kid"] == header["kid"])`
        let built = call.kind() == "new_expression" || cur.kind() == "generator_expression";
        if !built && self.is_named(call, &self.tokens.effects) {
            self.add(node, part, Kind::Acts);
            return None;
        }
        let tests = self.is_named(call, &self.tokens.tests);
        if tests && let Some(field) = part.selecting() {
            let known = matches!(part, Part::Selector(_))
                && self.is_named(call, &self.tokens.known)
                && !self.reads_request(call);
            let known = if known {
                Known::When(true)
            } else {
                Known::Never
            };
            return Some(Part::Choice(field, known));
        }
        let converts = self.is_named(call, &self.tokens.conversions);
        let looks_up = self.is_named(call, &self.tokens.lookups);
        if converts && !looks_up {
            return Some(part.worked_out());
        }
        // The outcome of a test, handed to a function that may act on it.
        if let Part::Choice(field, _) = part
            && !looks_up
            && !built
            && !is_function(cur.kind())
        {
            return Some(Part::Choice(field, Known::Never));
        }
        // What another function does with a claim is not known.
        if !built && part.selecting().is_none() && !tests && !looks_up {
            self.add(node, part, Kind::Unclear);
            return None;
        }
        Some(part.found(looks_up && !converts || cur.kind() == "generator_expression"))
    }

    /// The address that `function` of this file makes of the value and fetches something from,
    /// for values it does not know. The value is read at these places, or taken apart by this
    /// pattern of its parameters.
    pub(super) fn address_in(
        &mut self,
        function: Node<'t>,
        reads: &[Node<'t>],
        pattern: Option<Node<'t>>,
        part: Part,
    ) -> Option<Part> {
        if self.depth >= MAX_FUNCTION_DEPTH {
            self.w.hit_bound();
            return None;
        }
        let mut inner = Reading::new(
            &mut *self.w,
            self.library,
            self.tokens,
            self.calls,
            self.decoding,
            Some(function),
        );
        inner.depth = self.depth + 1;
        for read in reads {
            inner.follow(*read, part, 0);
        }
        if let Some(pattern) = pattern {
            inner.follow_pattern(pattern, pattern, part, 0);
        }
        inner.uses.iter().find_map(|u| match u.kind {
            Kind::OwnKey => Some(Part::Address(None)),
            Kind::OwnChoice(field) if !inner.is_known(field, u.node) => {
                Some(Part::Address(Some(field)))
            }
            _ => None,
        })
    }

    /// Does the function of a call, or an operand of a comparison, read what a request brings?
    fn reads_request(&mut self, node: Node<'t>) -> bool {
        let read = node.child_by_field_name("function").unwrap_or(node);
        mentions(self.w, read, &self.tokens.origins.outside)
    }

    /// The value `cur` is an argument of the verification `call`: note when the token brings its
    /// own key, names the address of it or picks the algorithm.
    fn verified_with(&mut self, call: Node<'t>, cur: Node<'t>, node: Node<'t>, part: Part) {
        let is_key = matches!(syntax::arg_at(call, 1), ArgFound::Found(k) if k.id() == cur.id());
        let picks = |field: usize| {
            let name = self.library.selecting.get(field);
            name.is_some_and(|n| self.library.fixed.contains_key(n))
        };
        let kind = match part {
            Part::Key | Part::Address(None) => Kind::OwnKey,
            Part::Token | Part::Claim if is_key => Kind::OwnKey,
            Part::Address(Some(field)) => Kind::OwnChoice(field),
            Part::Selector(field) | Part::Piece(field) if picks(field) => Kind::OwnChoice(field),
            Part::Token | Part::Claim | Part::Found => Kind::Unclear,
            _ => return,
        };
        self.uses.push(Use { node, kind });
    }

    /// What a comparison of a field, or of what a lookup gave for one, says about its value.
    fn compared(&mut self, parent: Node<'t>, cur: Node<'t>, part: Part) -> Known {
        let Some(equal) = equality(parent) else {
            return Known::Never;
        };
        let (src, lang) = (self.w.src(), self.w.lang());
        let operands = named_children(parent);
        let first = operands.first().is_some_and(|n| n.id() == cur.id());
        let others: Vec<Node<'t>> = operands
            .into_iter()
            .filter(|n| n.id() != cur.id())
            .collect();
        let nothing = |n: &Node<'t>| literal(*n, src, lang) == Some(Lit::Null);
        match part {
            // `ISSUERS[claims.iss] === undefined`
            Part::Selected(_, Known::When(true)) if others.iter().all(nothing) => {
                Known::When(!equal)
            }
            // `"example.com" in issuer` finds a part of it only.
            Part::Selector(_)
                if (first || !is_membership(parent))
                    && !others
                        .iter()
                        .any(|n| nothing(n) || self.reads_token(*n) || self.reads_request(*n)) =>
            {
                Known::When(equal)
            }
            _ => Known::Never,
        }
    }

    /// An `if` statement (or a stand-alone `a && b()`) whose condition reads a field of the token
    /// decides something.
    fn decide(&mut self, node: Node<'t>, part: Part, kind: Kind, statement: Option<Node<'t>>) {
        let Some(field) = part.selecting() else {
            self.add(node, part, kind);
            return;
        };
        self.tests.push(node);
        let Some(statement) = statement else {
            return;
        };
        self.branches.push(statement);
        // `if (!ISSUERS.includes(claims.iss)) throw ...`
        let leaves = statement
            .child_by_field_name("consequence")
            .is_some_and(|b| statements(b).last().is_some_and(|s| leaves(*s)));
        if kind == Kind::Refuses
            && leaves
            && statement.kind() == "if_statement"
            && matches!(part, Part::Choice(_, Known::When(false)))
        {
            self.known.push((field, statement));
        }
    }

    /// The function that `node`, a `return` or an arrow function, gives its value for, when the
    /// call it is an argument of uses that value to look something up or to test it.
    fn predicate(&mut self, node: Node<'t>, part: Part) -> Option<Node<'t>> {
        let function = if is_function(node.kind()) {
            node
        } else {
            function_around(self.w, node)??
        };
        let args = self.w.parent(function)?;
        let call = self.w.parent(args)?;
        let takes = matches!(args.kind(), "arguments" | "argument_list")
            && (matches!(part, Part::Choice(..))
                || self.is_named(call, &self.tokens.lookups)
                || self.is_named(call, &self.tokens.tests));
        takes.then_some(function)
    }

    /// The call whose function `member` is (`claims.get` of `claims.get("sub")`).
    pub(super) fn called(&self, member: Node<'t>) -> Option<Node<'t>> {
        self.w
            .parent(member)
            .filter(|c| is_call(c.kind()) && holds(*c, "function", member))
    }

    /// A value read at `node` is bound to `target`.
    fn bound(&mut self, target: Node<'t>, node: Node<'t>, part: Part, passed: bool, hops: usize) {
        match target.kind() {
            "identifier" => self.follow_local(target, node, part, passed, hops),
            "object_pattern" => self.follow_pattern(target, node, part, hops),
            "attribute" | "member_expression" => {
                if !self.follow_field(target, part, hops) {
                    self.add(node, part, Kind::Acts);
                }
            }
            "subscript" | "subscript_expression" => self.add(node, part, Kind::Acts),
            _ => self.add(node, part, Kind::Unclear),
        }
    }

    /// Follow a variable of the function: every place that reads it.
    fn follow_local(
        &mut self,
        target: Node<'t>,
        value: Node<'t>,
        part: Part,
        passed: bool,
        hops: usize,
    ) {
        let name = text(target, self.w.src()).into_owned();
        self.names.push(name.clone());
        if part == Part::Token {
            self.whole.push(name.clone());
        }
        let (home, places) = match reads_of(self.w, target) {
            Some(reads) => (Some(reads.home), reads.places),
            None if self.function.is_none() => {
                // Module code that decodes the token for a name of its own. Other files read
                // the name when all of that code has run.
                if self.is_public(target) && !self.is_verified_after(target) {
                    self.add(value, part, Kind::Unclear);
                }
                match module_reads_of(self.w, target) {
                    Some(places) => (None, places),
                    None => return self.add(value, part, Kind::Unclear),
                }
            }
            None => {
                // A name of the module: other code can read it.
                self.add(value, part, Kind::Acts);
                return;
            }
        };
        let key = (home, name, part);
        if self.followed.contains(&key) {
            return;
        }
        self.followed.push(key);
        if hops >= MAX_HOPS {
            self.w.hit_bound();
            return;
        }
        // What a function made of a claim, with nobody to look at it.
        if passed && places.is_empty() {
            self.add(value, part, Kind::Unclear);
        }
        for place in places {
            self.follow(place.node, part, hops + 1);
        }
    }

    /// Is the token verified on every way from `place` through the rest of a block around it, or
    /// before it there?
    fn is_verified_after(&mut self, place: Node<'t>) -> bool {
        let mut cur = place;
        for _ in 0..MAX_CLIMB {
            let Some(around) = self.w.parent(cur) else {
                return false;
            };
            if is_block(around.kind()) && self.verifies(around, 0) {
                return true;
            }
            cur = around;
        }
        self.w.hit_bound()
    }

    /// Can other files read the variable of the module that `target` binds? In Python they can
    /// read every one, in JavaScript those declared in an `export`.
    fn is_public(&mut self, target: Node<'t>) -> bool {
        if self.w.py() {
            return true;
        }
        let mut cur = target;
        for _ in 0..MAX_CLIMB {
            match self.w.parent(cur) {
                Some(p) if p.kind() == "export_statement" => return true,
                Some(p) if p.kind() != "program" => cur = p,
                _ => return false,
            }
        }
        self.w.hit_bound();
        true
    }

    /// Follow the names an object pattern takes out of the value (`const { header, payload } =
    /// ...`).
    fn follow_pattern(&mut self, pattern: Node<'t>, value: Node<'t>, part: Part, hops: usize) {
        let (src, lang) = (self.w.src(), self.w.lang());
        for entry in named_children(pattern) {
            let (key, target) = match entry.kind() {
                "shorthand_property_identifier_pattern" => (Some(entry), Some(entry)),
                "object_assignment_pattern" => {
                    let left = entry.child_by_field_name("left");
                    (left, left)
                }
                "pair_pattern" => {
                    let target = entry.child_by_field_name("value").map(|v| match v.kind() {
                        "assignment_pattern" => v.child_by_field_name("left").unwrap_or(v),
                        _ => v,
                    });
                    (entry.child_by_field_name("key"), target)
                }
                _ => (None, None),
            };
            let name = key.and_then(|k| name_of(k, src, lang));
            let taken = self.field(part, name.as_deref());
            match target {
                Some(t) if t.kind() == "object_pattern" => {
                    if hops < MAX_HOPS {
                        self.follow_pattern(t, value, taken, hops + 1);
                    } else {
                        self.w.hit_bound();
                    }
                }
                Some(t)
                    if matches!(
                        t.kind(),
                        "identifier" | "shorthand_property_identifier_pattern"
                    ) =>
                {
                    self.follow_local(t, value, taken, false, hops);
                }
                _ => self.add(value, taken, Kind::Unclear),
            }
        }
    }

    /// Follow a private field of `self` or `this` that the value is stored in: every place in
    /// the unit that reads it. False when the field is not private, so other files can read it.
    fn follow_field(&mut self, target: Node<'t>, part: Part, hops: usize) -> bool {
        let Some(field) = self.own_field(target) else {
            return false;
        };
        let name = field.rsplit('.').next().unwrap_or_default().to_string();
        if !self.is_private(target, &name) {
            return false;
        }
        let key = (None, name.clone(), part);
        if self.followed.contains(&key) {
            return true;
        }
        self.followed.push(key);
        if hops >= MAX_HOPS {
            self.w.hit_bound();
            return true;
        }
        let Some(places) = self.places_of(&name) else {
            return false;
        };
        for place in places {
            match place {
                FieldPlace::Written => {}
                FieldPlace::Read(member) => self.follow(member, part, hops + 1),
                FieldPlace::Named(node) => self.add(node, part, Kind::Unclear),
            }
        }
        true
    }

    /// Is a field private by its name (`_claims`, `#claims`) or by its declaration in the class
    /// (`private claims`)?
    fn is_private(&mut self, member: Node<'t>, name: &str) -> bool {
        if name.starts_with(['_', '#']) {
            return !name.starts_with("__") || !name.ends_with("__");
        }
        if self.w.py() {
            return false;
        }
        let body = class_around(self.w, member).and_then(|c| c.child_by_field_name("body"));
        let Some(body) = body else { return false };
        named_children(body).iter().any(|f| {
            f.kind() == "public_field_definition"
                && f.child_by_field_name("name")
                    .is_some_and(|n| text(n, self.w.src()) == name)
                && named_children(*f).iter().any(|m| {
                    m.kind() == "accessibility_modifier" && text(*m, self.w.src()) == "private"
                })
        })
    }

    /// Is the field of this name set in one place of the unit only?
    fn is_set_once(&mut self, name: &str) -> bool {
        self.places_of(name).is_some_and(|places| {
            let written = |p: &&FieldPlace<'t>| matches!(p, FieldPlace::Written);
            places.iter().filter(written).count() <= 1
        })
    }

    /// Every place of the unit that names the field: reads, writes, and strings or keys that
    /// spell it. None (and the question bounded) when there are too many.
    fn places_of(&mut self, name: &str) -> Option<Vec<FieldPlace<'t>>> {
        let nodes = spelled(self.w, name.trim_start_matches('#'))?;
        let places = nodes.into_iter().filter_map(|n| self.field_place(n, name));
        let places: Vec<FieldPlace<'t>> = places.take(MAX_FIELD_PLACES + 1).collect();
        if places.len() > MAX_FIELD_PLACES {
            self.w.hit_bound();
            return None;
        }
        Some(places)
    }

    /// What a node that holds the name of a field does with it; None when it names something
    /// else (a variable, a key of another object, a word of a text).
    fn field_place(&self, node: Node<'t>, name: &str) -> Option<FieldPlace<'t>> {
        let parent = self.w.parent(node)?;
        let member = matches!(parent.kind(), "attribute" | "member_expression")
            && (holds(parent, "attribute", node) || holds(parent, "property", node));
        if member {
            let written = self.w.parent(parent).is_some_and(|p| {
                matches!(p.kind(), "assignment" | "assignment_expression")
                    && holds(p, "left", parent)
            });
            return Some(if written {
                FieldPlace::Written
            } else {
                FieldPlace::Read(parent)
            });
        }
        let named = match node.kind() {
            "shorthand_property_identifier_pattern" => true,
            "property_identifier" => parent.kind() == "pair_pattern",
            "string" | "string_content" | "string_fragment" => {
                text(node, self.w.src()).trim_matches(['"', '\'']) == name
            }
            _ => false,
        };
        named.then_some(FieldPlace::Named(node))
    }

    // -----------------------------------------------------------------------------------------
    // Decisions

    /// Is the token compared with `null`, `undefined` or `None`, or the word `typeof` gives?
    fn is_compared_with_nothing(&self, parent: Node<'t>, cur: Node<'t>) -> bool {
        let (src, lang) = (self.w.src(), self.w.lang());
        let equality = parent.kind() == "comparison_operator"
            || matches!(operator(parent), Some("==" | "!=" | "===" | "!=="));
        equality
            && named_children(parent)
                .iter()
                .filter(|c| c.id() != cur.id())
                .all(|c| literal(*c, src, lang) == Some(Lit::Null))
    }

    /// Does the expression stand as a statement of its own?
    pub(super) fn stands_alone(&mut self, node: Node<'t>) -> bool {
        let mut cur = node;
        for _ in 0..MAX_CLIMB {
            let Some(p) = self.w.parent(cur) else {
                return true;
            };
            if !is_wrapper(p.kind()) {
                return p.kind() == "expression_statement";
            }
            cur = p;
        }
        self.w.hit_bound()
    }

    /// Is `place` part of the arguments of a verification of the token, outside any function in
    /// them? A claim read there finds the key.
    fn is_in_arguments(&mut self, place: Node<'t>) -> bool {
        let around: Vec<Node<'t>> = self.checks_around(place).collect();
        if around.is_empty() {
            return false;
        }
        let function = function_around(self.w, place).map(|f| f.map(|f| f.id()));
        around
            .into_iter()
            .any(|c| function_around(self.w, c).map(|f| f.map(|f| f.id())) == function)
    }

    /// The verifications of the token that `place` stands in.
    pub(super) fn checks_around(&self, place: Node<'t>) -> impl Iterator<Item = Node<'t>> {
        let before = self
            .same
            .partition_point(|c| c.call.start_byte() <= place.start_byte());
        let before = self.same.get(..before).unwrap_or_default().iter();
        before.map(|c| c.call).filter(move |c| inside(place, *c))
    }

    /// Does a verification of the token stand in `node`, or make up all of it?
    pub(super) fn holds_check(&self, node: Node<'t>) -> bool {
        self.checks_in(node).next().is_some()
    }

    /// The verifications of the token that stand in `node`, or make up all of it.
    pub(super) fn checks_in(&self, node: Node<'t>) -> impl Iterator<Item = &Check<'t>> {
        let first = self
            .same
            .partition_point(|c| c.call.start_byte() < node.start_byte());
        let after = self.same.get(first..).unwrap_or_default().iter();
        after
            .take_while(move |c| c.call.start_byte() < node.end_byte())
            .filter(move |c| inside(c.call, node))
    }
}

/// The nodes that hold a word, wherever the unit spells it, in source order. None (and the
/// question bounded) when that is too much to read.
pub(super) fn spelled<'t>(w: &mut Walk<'_, 't>, word: &str) -> Option<Vec<Node<'t>>> {
    let src = w.src();
    if word.is_empty() || !w.spend(src.len() / 16 + 1) {
        return None;
    }
    let in_word = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$');
    let root = w.unit().parsed.root();
    let Ok(written) = regex::bytes::Regex::new(&regex::escape(word)) else {
        return None;
    };
    let mut out = Vec::new();
    for found in written.find_iter(src) {
        let (start, end) = (found.start(), found.end());
        let before = start.checked_sub(1).and_then(|i| src.get(i)).copied();
        let next = src.get(end).copied();
        if before.is_some_and(in_word) || next.is_some_and(in_word) {
            continue;
        }
        if !w.spend(1) {
            return None;
        }
        out.extend(root.named_descendant_for_byte_range(start, end));
    }
    Some(out)
}

/// A place that names a field.
enum FieldPlace<'t> {
    Written,
    /// The member expression that reads it.
    Read(Node<'t>),
    /// A string or a key that spells it.
    Named(Node<'t>),
}

/// Is this the kind of an expression that reads a value, or calls a function for one?
fn is_read(kind: &str) -> bool {
    is_call(kind)
        || matches!(
            kind,
            "identifier" | "attribute" | "member_expression" | "subscript" | "subscript_expression"
        )
}

/// Is a comparison a test for one of several values (`a in b`, `a not in b`)?
fn is_membership(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    operator(node) == Some("in")
        || node
            .children_by_field_name("operators", &mut cursor)
            .any(|o| matches!(o.kind(), "in" | "not in"))
}
