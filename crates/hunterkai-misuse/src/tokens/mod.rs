//! Tokens that are decoded without a signature check: whether the same token is verified before
//! its claims are used ([`order`], with [`ways`], [`ends`], [`refusals`] and [`addresses`]), and
//! where the token comes from ([`origin`], with [`own`], [`exchange`] and [`session`]), or whether
//! nothing shows that ([`given`], and in the other files of the scan [`callers`]). A class may
//! also verify the token that it keeps ([`object`]).
//!
//! Reading a token before its signature is checked is how the right key is found: the header
//! names a key id, the issuer names a key set. And a token that arrives in the answer of an
//! identity provider, over a connection whose certificate was checked, needs no second proof of
//! who issued it. The rules for unverified tokens ask this module which of these a call is.
//!
//! Which calls decode and verify, where the token stands in them, which fields select a key and
//! which words speak of a token endpoint is rule data (the `tokens` block of the rule files);
//! this module knows grammar node kinds only.

mod addresses;
mod callers;
mod ends;
mod exchange;
mod given;
mod object;
mod order;
mod origin;
mod own;
mod refusals;
mod session;
#[cfg(test)]
mod tests;
mod ways;

use std::collections::BTreeMap;

use hunterkai_parse::Node;

pub(crate) use crate::tokens::addresses::Addresses;
pub(crate) use crate::tokens::callers::callers_of;
pub(crate) use crate::tokens::given::only_given;
pub(crate) use crate::tokens::object::is_verified_by_object;
pub(crate) use crate::tokens::order::{TokenUse, token_use};
pub(crate) use crate::tokens::origin::{Origin, Origins, comes_from};

use crate::lazy_regex::Regex;
use crate::names::normalize_name;
use crate::predicates::{Paths, Predicate};
use crate::syntax::{self, ArgFound, unwrap_expr};
use crate::value_uses::Walk;

/// Most steps climbed from an entry of a call's options to the call.
const MAX_OPTION_CLIMB: usize = 8;

/// Where the token stands among the arguments of a call.
#[derive(Debug)]
pub(crate) struct Place {
    pub position: Option<usize>,
    /// The names it can be passed by.
    pub keywords: Vec<String>,
}

impl Place {
    /// The argument that stands there.
    fn argument<'t>(&self, w: &Walk<'_, 't>, call: Node<'t>) -> Option<Node<'t>> {
        let found = |f: ArgFound<'t>| match f {
            ArgFound::Found(a) => Some(unwrap_expr(a)),
            _ => None,
        };
        self.position
            .and_then(|p| found(syntax::arg_at(call, p)))
            .or_else(|| {
                self.keywords.iter().find_map(|k| {
                    let name = std::slice::from_ref(k);
                    found(syntax::arg_named(call, name, w.src(), w.lang()))
                })
            })
    }
}

/// A call that decodes a token, or one that verifies it and fails when it is not valid.
#[derive(Debug)]
pub(crate) struct TokenCall {
    pub calls: Paths,
    pub token: Place,
    /// What else the call must satisfy (a decoding call with its signature check on).
    pub conditions: Vec<Predicate>,
    /// It returns a promise, and fails only where that is awaited.
    pub awaited: bool,
    /// It reports to a function when one is given after the key, and throws otherwise.
    pub callback: bool,
}

/// How one library's tokens are decoded and verified.
#[derive(Debug)]
pub(crate) struct TokenLibrary {
    pub decoded_by: Vec<TokenCall>,
    pub verified_by: Vec<TokenCall>,
    /// Calls that sign one and give it back, or hand it to a callback.
    pub signed_by: Paths,
    /// Fields read to choose the key or the checks (`header`, `kid`, `iss`).
    pub selecting: Vec<String>,
    /// Fields of the header that bring the key along, or its address (`jwk`, `jku`).
    pub keys: Vec<String>,
    /// Those of `selecting` that the application has to settle for itself (`alg`), each with the
    /// argument by which a verification is told which values to accept (`algorithms`).
    pub fixed: BTreeMap<String, Place>,
    /// Those of `selecting` that name who issued the token and for whom (`iss`), each with the
    /// option by which a verification is told the value to expect (`issuer`).
    pub parties: BTreeMap<String, String>,
    /// Fields of the decoded token that hold its claims (`payload`).
    pub claims: Vec<String>,
}

/// The `tokens` block of the rule files. Regexes run over normalised names.
#[derive(Debug)]
pub(crate) struct Tokens {
    pub libraries: BTreeMap<String, TokenLibrary>,
    /// Names of functions that take the outcome of a check (`on_verified`), and names of its
    /// options, read after them.
    pub callbacks: Regex,
    pub options: Regex,
    /// Functions that only write a message (`debug`, `warn`).
    pub reports: Regex,
    /// Objects whose functions only write messages, and functions that do so by themselves.
    pub loggers: Regex,
    /// Functions that act on what they are given (`create`, `save`, `send`).
    pub effects: Regex,
    /// Functions that test what they are given (`is_valid`).
    pub tests: Regex,
    /// Those of them that ask whether it is a value the application knows (`includes`,
    /// `is_trusted`), and those that fail when it is not as it should be (`assert_trusted`).
    pub known: Regex,
    pub asserts: Regex,
    /// Functions that only look something up (`find_one`), and those that only convert what they
    /// are given (`lower`). What any other function does with a claim is not known.
    pub lookups: Regex,
    pub conversions: Regex,
    /// Names of keys, and of what holds them (`signing_key`).
    pub key_names: Regex,
    pub addresses: Addresses,
    /// Functions that answer with an error (`UnauthorizedError`, `reject`).
    pub refusals: Regex,
    /// Functions that take an HTTP status, and entries and fields that hold one.
    pub statuses: Regex,
    pub origins: Origins,
}

/// What becomes of the failure of a verification.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Failure {
    /// It is thrown where the call stands, for all that the code shows.
    pub throws: bool,
    /// It goes to nobody, to a callback, or only into a message: the code after the call runs
    /// either way.
    pub detached: bool,
    /// It goes, or may go, to a function that the call is given.
    pub reported: bool,
}

/// Does a call satisfy the path and the conditions of an entry?
pub(crate) type Matches<'x, 't> = dyn Fn(Node<'t>, &TokenCall) -> bool + 'x;

pub(crate) fn is_call(kind: &str) -> bool {
    matches!(kind, "call" | "call_expression" | "new_expression")
}

/// The name of the function a call calls, as written: `verify` of `jwt.verify(...)`.
fn callee_name<'t>(w: &Walk<'_, 't>, call: Node<'t>) -> Option<String> {
    let callee = call
        .child_by_field_name("function")
        .or_else(|| call.child_by_field_name("constructor"))?;
    syntax::name_of(callee, w.src(), w.lang())
}

/// Most nodes of an expression read for the names in it.
const MAX_NODES: usize = 128;

/// Does some name or string in the expression match?
fn mentions<'t>(w: &mut Walk<'_, 't>, node: Node<'t>, names: &Regex) -> bool {
    let mut stack = vec![node];
    for _ in 0..MAX_NODES {
        let Some(n) = stack.pop() else {
            return false;
        };
        let named = matches!(
            n.kind(),
            "identifier" | "property_identifier" | "string_fragment" | "string_content"
        );
        if named && names.is_match(&normalize_name(&syntax::text(n, w.src()))) {
            return true;
        }
        stack.extend(syntax::named_children(n));
    }
    // Too large to read: it may.
    w.hit_bound();
    true
}

/// The entry `field` of an object that the file puts together. None when nothing shows it, and
/// when what is spread after it may bring another one (`{ token, ...sent }`).
fn entry<'t>(w: &Walk<'_, 't>, object: Node<'t>, field: &str) -> Option<Node<'t>> {
    let ArgFound::Found(entry) = syntax::field(object, field, w.src(), w.lang()) else {
        return None;
    };
    let entries = syntax::named_children(object).into_iter();
    let mut after = entries.filter(|e| e.start_byte() > entry.start_byte());
    (!after.any(exchange::is_spread)).then_some(entry)
}

/// The call that decodes a token without a signature check: `node` itself, or the call around
/// an entry of its options (`{"verify_signature": False}`), with the library's entry for it.
fn decoding_call<'t, 'l>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    library: &'l TokenLibrary,
    matches: &Matches<'_, 't>,
) -> Option<(Node<'t>, &'l TokenCall)> {
    let mut cur = unwrap_expr(node);
    for _ in 0..MAX_OPTION_CLIMB {
        if is_call(cur.kind()) {
            let entry = library.decoded_by.iter().find(|d| matches(cur, d))?;
            return Some((cur, entry));
        }
        let in_options = matches!(
            cur.kind(),
            "pair" | "dictionary" | "object" | "keyword_argument" | "argument_list" | "arguments"
        );
        if !in_options {
            return None;
        }
        cur = w.parent(cur)?;
    }
    w.hit_bound();
    None
}
