//! Whether a random value serves only as the nonce of a signed request (`request_nonce`).
//!
//! A signed request carries a nonce, the time it was made and who signed it, and its receiver
//! refuses a nonce it has already seen for that time. Such a nonce has to be unique; nothing
//! rests on it staying secret, since whoever would guess one still cannot sign. The nonce of a
//! content security policy, of a sign-in or of a form is another matter: it works only while
//! nobody can predict it.
//!
//! So the value must be an entry named as a nonce, next to entries for the time and for the
//! signature or the key, in one object or dict or among the keyword arguments of one call that
//! holds nothing a sign-in request asks for. It may be bound to a local first, when one use of
//! that local is such an entry and every other one is another entry of that kind or part of what
//! is signed or hashed. A value that is only signed, or only signs, is no nonce: it may be the
//! key; and a digest of it that takes the name of a secret is one. Any other use answers no, and
//! so does a work bound.
//!
//! The names are rule data; this module knows grammar node kinds only.

use hunterkai_parse::Node;

use crate::bindings::reads_of;
use crate::lazy_regex::Regex;
use crate::names::normalize_name;
use crate::syntax::{name_of, named_children};
use crate::value_uses::{Walk, is_wrapper};

/// Most steps climbed from the value to the entry, binding or call that takes it.
const MAX_CLIMB: usize = 64;
/// Most locals followed in a row.
const MAX_HOPS: usize = 4;

/// The names of a signed request, as regexes over normalised names.
#[derive(Debug)]
pub(crate) struct RequestNames {
    pub nonce: Regex,
    /// The time the request was made.
    pub time: Regex,
    /// The signature, or the key or account that signs.
    pub signer: Regex,
    /// What only a sign-in request holds, whose nonce nobody may predict.
    pub sign_in: Regex,
    /// Functions that sign or hash what they are given.
    pub signing: Regex,
    /// Functions that turn a number into text or the other way round.
    pub conversions: Regex,
    /// Names of secrets, which a signature is not.
    pub secret: Regex,
}

/// Is the value of `node` only the nonce of a signed request?
pub(crate) fn is_request_nonce<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    names: &RequestNames,
) -> bool {
    serves_as(w, node, names, 0) == Some(Use::Nonce) && !w.bounded()
}

/// What one use of the value makes of it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    /// The nonce entry of a signed request.
    Nonce,
    /// Given to a function that signs or hashes, for a result that is no secret by its name.
    Signed,
}

/// The use the value of `node` is put to; `None` when it is neither of the two.
fn serves_as<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    names: &RequestNames,
    hops: usize,
) -> Option<Use> {
    let mut cur = node;
    // Set once `cur` is the result of signing or hashing the value.
    let mut signed = false;
    for _ in 0..MAX_CLIMB {
        if !w.spend(1) {
            return None;
        }
        let parent = w.parent(cur)?;
        let holds = |field: &str| {
            parent
                .child_by_field_name(field)
                .is_some_and(|c| c.id() == cur.id())
        };
        match parent.kind() {
            "pair" | "keyword_argument" | "variable_declarator" | "assignment" if signed => {
                return (!takes_secret_name(w, parent, names)).then_some(Use::Signed);
            }
            "pair" | "keyword_argument" => {
                return (holds("value") && in_request(w, parent, names)).then_some(Use::Nonce);
            }
            // `{ nonce }`
            "object" => return in_request(w, cur, names).then_some(Use::Nonce),
            "variable_declarator" | "assignment" => {
                let target = parent
                    .child_by_field_name("name")
                    .or_else(|| parent.child_by_field_name("left"))
                    .filter(|t| t.kind() == "identifier" && t.id() != cur.id())?;
                if hops >= MAX_HOPS {
                    w.hit_bound();
                    return None;
                }
                let mut found = None;
                for place in reads_of(w, target)?.places {
                    let used = serves_as(w, place.node, names, hops + 1)?;
                    if found != Some(Use::Nonce) {
                        found = Some(used);
                    }
                }
                return found;
            }
            "arguments" | "argument_list" => {
                let call = w.parent(parent)?;
                match taken_by(w, call, names) {
                    Taker::Signs => signed = true,
                    Taker::Converts => {}
                    Taker::Other => return signed.then_some(Use::Signed),
                }
                cur = call;
                continue;
            }
            // `"".join(... for ...)` has no argument list of its own.
            "call" if holds("arguments") => match taken_by(w, parent, names) {
                Taker::Signs => signed = true,
                Taker::Converts => {}
                Taker::Other => return signed.then_some(Use::Signed),
            },
            // Methods of the value itself, and larger text it becomes part of.
            "member_expression" | "attribute" if holds("object") => {}
            "call_expression" | "call" if holds("function") => {}
            "subscript" if holds("value") => {}
            "binary_expression"
            | "binary_operator"
            | "template_substitution"
            | "template_string"
            | "interpolation"
            | "string"
            | "concatenated_string"
            | "generator_expression"
            | "list_comprehension"
            | "array"
            | "list" => {}
            k if is_wrapper(k) => {}
            _ => return signed.then_some(Use::Signed),
        }
        cur = parent;
    }
    w.hit_bound();
    None
}

/// Does the entry or variable that takes a signed or hashed result have the name of a secret?
fn takes_secret_name<'t>(w: &Walk<'_, 't>, taker: Node<'t>, names: &RequestNames) -> bool {
    ["key", "name", "left"]
        .iter()
        .find_map(|field| taker.child_by_field_name(field))
        .and_then(|target| name_of(target, w.src(), w.lang()))
        .is_none_or(|name| names.secret.is_match(&normalize_name(&name)))
}

/// What a function does with the value it is given.
enum Taker {
    Signs,
    Converts,
    Other,
}

fn taken_by<'t>(w: &Walk<'_, 't>, call: Node<'t>, names: &RequestNames) -> Taker {
    let called = |n: Node<'t>| {
        name_of(n, w.src(), w.lang())
            .map(|n| normalize_name(&n))
            .unwrap_or_default()
    };
    let Some(function) = call.child_by_field_name("function") else {
        return Taker::Other;
    };
    let mut name = called(function);
    // `hmac.new(key, text)` is named by its module.
    if name == "new"
        && let Some(module) = function.child_by_field_name("object")
    {
        name = called(module);
    }
    if names.signing.is_match(&name) {
        Taker::Signs
    } else if names.conversions.is_match(&name) {
        Taker::Converts
    } else {
        Taker::Other
    }
}

/// Is `entry` named as a nonce, and does what it stands in also hold the time and the signature
/// or the key of a request that is no sign-in?
fn in_request<'t>(w: &mut Walk<'_, 't>, entry: Node<'t>, names: &RequestNames) -> bool {
    let name =
        |w: &Walk<'_, 't>, n: Node<'t>| name_of(n, w.src(), w.lang()).map(|n| normalize_name(&n));
    if !name(w, entry).is_some_and(|n| names.nonce.is_match(&n)) {
        return false;
    }
    let Some(request) = w.parent(entry) else {
        return false;
    };
    let entries = named_children(request);
    if !w.spend(entries.len()) {
        return false;
    }
    let keys: Vec<String> = entries.into_iter().filter_map(|e| name(w, e)).collect();
    let holds = |entry: &Regex| keys.iter().any(|k| entry.is_match(k));
    holds(&names.time) && holds(&names.signer) && !holds(&names.sign_in)
}
