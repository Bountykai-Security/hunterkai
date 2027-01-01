//! Values that label a kind of something, by what stands around them.
//!
//! `{VisitorAccessKey: "Visitor"}` gives a class its short name, and `Colour(syntax_token="comment")`
//! beside `Colour(syntax_token="string")` picks one of several kinds. The name in front of such a
//! value ends like that of a secret; the code around it shows that the value is a word for
//! something else.

use std::collections::hash_map::Entry;

use rustc_hash::{FxHashMap, FxHashSet};

use hunterkai_parse::Node;

use crate::context::UnitContext;
use crate::lazy_regex::Regex;
use crate::names::{has_part, normalize_name};
use crate::syntax::{name_of, named_children, string_literal, unwrap_expr};

/// Most letters of a word that names a kind: those of `namespace` and `interface`. Of the types of
/// tokens that editors share, no other that is one word in lower case is longer
/// (https://microsoft.github.io/language-server-protocol/specifications/lsp/3.17/specification/#semanticTokenTypes).
const MAX_KIND_LETTERS: usize = 9;

/// Does the string literal `value` repeat a word of the class `key`, the key of its entry in a
/// dictionary, which is a class of keys by its name? Python names classes in capitalised words
/// (`Ed25519PrivateKey`), and constants, which often hold the name of a setting, in capitals with
/// underscores. A member of an enumeration can be named like a class (`Setting.HarborPassword`).
pub(crate) fn labels_class(unit: &UnitContext<'_>, key: Node<'_>, value: Node<'_>) -> bool {
    let key = unwrap_expr(key);
    if !matches!(key.kind(), "identifier" | "attribute") {
        return false;
    }
    let (Some(class), Some(value)) = (
        name_of(key, unit.src, unit.lang()),
        string_literal(value, unit.src, unit.lang()),
    ) else {
        return false;
    };
    let is_class = class.starts_with(|c: char| c.is_ascii_uppercase())
        && class.contains(|c: char| c.is_ascii_lowercase())
        && !class.contains('_')
        && class.ends_with("Key");
    is_class
        && value.value.bytes().all(|b| b.is_ascii_alphanumeric())
        && has_part(&class, &value.value)
}

/// Is the string literal `value` a short word in lower case that a call gives one of its named
/// arguments, while another call of the same function in the file gives that argument another such
/// word? Two accounts with a token each look like that as well, so no call of the function may name
/// a user, a host (`companions`, a pattern on names) or an address.
pub(crate) fn picks_a_kind<'a>(
    unit: &UnitContext<'a>,
    value: Node<'a>,
    companions: &Regex,
) -> bool {
    let argument = unit
        .parent(value)
        .filter(|p| p.kind() == "keyword_argument");
    let call = argument
        .and_then(|a| unit.parent(a))
        .and_then(|list| unit.parent(list))
        .filter(|c| c.kind() == "call");
    let (Some(argument), Some(call)) = (argument, call) else {
        return false;
    };
    let (Some(function), Some(name)) = (called_name(call, unit.src), argument_name(argument, unit))
    else {
        return false;
    };
    if word_of(value, unit).is_none() {
        return false;
    }
    let words = unit.argument_words(|| argument_words(unit, companions));
    let differ = words
        .by_argument
        .get(&(function, name))
        .is_some_and(|words| words.differ);
    differ && !words.of_accounts.contains(function)
}

/// The words in lower case that the calls of a function give one of its named arguments.
pub(crate) struct ArgumentWords {
    first: String,
    /// Another call gives another one.
    differ: bool,
}

/// What the calls of a unit give their arguments.
#[derive(Default)]
pub(crate) struct CallWords<'a> {
    /// The words of every argument, by the function, as written, and the name of the argument.
    by_argument: FxHashMap<(&'a [u8], &'a [u8]), ArgumentWords>,
    /// The functions with a call that names a user, a host or an address.
    of_accounts: FxHashSet<&'a [u8]>,
}

/// Read every call of the unit once: a file can hold thousands of them, and each of their
/// arguments is asked about.
fn argument_words<'a>(unit: &UnitContext<'a>, companions: &Regex) -> CallWords<'a> {
    let mut out = CallWords::default();
    for call in &unit.call_index().all {
        let Some(function) = called_name(*call, unit.src) else {
            continue;
        };
        let arguments = call.child_by_field_name("arguments");
        for argument in arguments.map(named_children).unwrap_or_default() {
            if names_an_account(argument, unit, companions) {
                out.of_accounts.insert(function);
            }
            let name = argument_name(argument, unit);
            let word = argument
                .child_by_field_name("value")
                .and_then(|value| word_of(value, unit));
            let (Some(name), Some(word)) = (name, word) else {
                continue;
            };
            match out.by_argument.entry((function, name)) {
                Entry::Occupied(mut words) => {
                    let words = words.get_mut();
                    words.differ |= words.first != word;
                }
                Entry::Vacant(place) => {
                    place.insert(ArgumentWords {
                        first: word,
                        differ: false,
                    });
                }
            }
        }
    }
    out
}

/// Does an argument name a user, a host or an address, by its own name, by that of the variable it
/// is given, or in a text? Arguments that a list or a dictionary holds can.
fn names_an_account(argument: Node<'_>, unit: &UnitContext<'_>, companions: &Regex) -> bool {
    let (src, lang) = (unit.src, unit.lang());
    let is_companion = |node: Node<'_>| {
        name_of(node, src, lang).is_some_and(|name| companions.is_match(&normalize_name(&name)))
    };
    let value = match argument.kind() {
        "list_splat" | "dictionary_splat" => return true,
        "keyword_argument" if is_companion(argument) => return true,
        "keyword_argument" => argument.child_by_field_name("value").unwrap_or(argument),
        _ => argument,
    };
    match value.kind() {
        "string" | "concatenated_string" => string_literal(value, src, lang)
            .is_none_or(|text| text.value.contains(['.', '@', ':', '/'])),
        "identifier" | "attribute" | "subscript" => is_companion(value),
        _ => false,
    }
}

/// The function that `call` calls, as written, when that is a name: `Colour`, `theme.Colour`.
fn called_name<'a>(call: Node<'a>, src: &'a [u8]) -> Option<&'a [u8]> {
    let function = call.child_by_field_name("function")?;
    let written = src.get(function.byte_range())?;
    let is_name = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.') || !b.is_ascii();
    written.iter().all(is_name).then_some(written)
}

fn argument_name<'a>(argument: Node<'a>, unit: &UnitContext<'a>) -> Option<&'a [u8]> {
    if argument.kind() != "keyword_argument" {
        return None;
    }
    let name = argument.child_by_field_name("name")?;
    unit.src.get(name.byte_range())
}

/// The short word in lower case that a string literal is.
fn word_of(node: Node<'_>, unit: &UnitContext<'_>) -> Option<String> {
    string_literal(node, unit.src, unit.lang())
        .map(|s| s.value)
        .filter(|v| (1..=MAX_KIND_LETTERS).contains(&v.len()))
        .filter(|v| v.bytes().all(|b| b.is_ascii_lowercase()))
}
