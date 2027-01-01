//! Language-level helpers over tree-sitter nodes: literals, strings, names, API-path chains and
//! call arguments.
//!
//! These functions know grammar node kinds, which is language syntax. They never know any
//! library: which calls, keys or modules matter is rule data. Every walk here is bounded.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::Range;

use hunterkai_core::{Lang, LangFamily};
use hunterkai_parse::Node;

use crate::names::shortened;
use crate::reading::{self, Limit};

/// Longest string literal decoded (bytes of source).
pub(crate) const MAX_LITERAL: usize = 64 * 1024;
/// Longest member chain followed (`a.b().c[...]`), in steps: a member is one, a call another. A
/// builder that sets sixty options in one expression is still read.
pub(crate) const MAX_CHAIN: usize = 128;
/// Most wrapper nodes (parentheses, `await`, type assertions) unwrapped.
pub(crate) const MAX_UNWRAP: usize = 16;
/// Most names and patterns read from one assignment target; a component that takes dozens of
/// properties apart is far below it.
pub(crate) const MAX_TARGET_NODES: usize = 1024;

pub(crate) fn is_py(lang: Lang) -> bool {
    lang.family() == LangFamily::Python
}

/// Source text of a node (lossy for invalid UTF-8).
pub(crate) fn text<'s>(node: Node<'_>, src: &'s [u8]) -> Cow<'s, str> {
    hunterkai_parse::text(&node, src)
}

/// Named children, without comments.
pub(crate) fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|c| c.kind() != "comment")
        .collect()
}

/// The last named child that is no comment.
pub(crate) fn last_named(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|c| c.kind() != "comment")
        .last()
}

/// The first named child that is not a comment.
pub(crate) fn first_named(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|c| c.kind() != "comment")
}

/// What a wrapper node holds: parentheses, `await`, a non-null or a type assertion.
fn wrapped(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "parenthesized_expression"
        | "await"
        | "await_expression"
        | "non_null_expression"
        | "as_expression"
        | "satisfies_expression" => first_named(node),
        "type_assertion" => last_named(node),
        _ => None,
    }
}

/// Strip parentheses, `await`, non-null assertions and type assertions.
pub(crate) fn unwrap_expr(node: Node<'_>) -> Node<'_> {
    unwrap_awaited(node).0
}

/// [`unwrap_expr`], and whether an `await` was among what was stripped.
pub(crate) fn unwrap_awaited(node: Node<'_>) -> (Node<'_>, bool) {
    let mut cur = node;
    let mut awaited = false;
    for _ in 0..MAX_UNWRAP {
        match wrapped(cur) {
            Some(n) => {
                awaited |= matches!(cur.kind(), "await" | "await_expression");
                cur = n;
            }
            None => return (cur, awaited),
        }
    }
    if wrapped(cur).is_some() {
        reading::note(Limit::Wrappers);
    }
    (cur, awaited)
}

// ---------------------------------------------------------------------------------------------
// Literals

/// A literal value.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Lit {
    Bool(bool),
    Int(i64),
    Str(String),
    Null,
}

/// The value of a literal expression: booleans, `None`/`null`/`undefined`, integers, plain
/// strings, and the minified forms `!0`, `!1` and `void 0`.
pub(crate) fn literal(node: Node<'_>, src: &[u8], lang: Lang) -> Option<Lit> {
    let node = unwrap_expr(node);
    if is_py(lang) {
        match node.kind() {
            "true" => Some(Lit::Bool(true)),
            "false" => Some(Lit::Bool(false)),
            "none" => Some(Lit::Null),
            "integer" => parse_int(&text(node, src)).map(Lit::Int),
            "unary_operator" => {
                let op = node.child_by_field_name("operator")?;
                let arg = unwrap_expr(node.child_by_field_name("argument")?);
                match (op.kind(), arg.kind()) {
                    ("-", "integer") => parse_int(&text(arg, src))
                        .and_then(i64::checked_neg)
                        .map(Lit::Int),
                    ("+", "integer") => parse_int(&text(arg, src)).map(Lit::Int),
                    _ => None,
                }
            }
            "string" | "concatenated_string" => {
                string_literal(node, src, lang).map(|s| Lit::Str(s.value))
            }
            _ => None,
        }
    } else {
        match node.kind() {
            "true" => Some(Lit::Bool(true)),
            "false" => Some(Lit::Bool(false)),
            "null" | "undefined" => Some(Lit::Null),
            "identifier" if text(node, src) == "undefined" => Some(Lit::Null),
            "number" => parse_int(&text(node, src)).map(Lit::Int),
            "string" | "template_string" => {
                string_literal(node, src, lang).map(|s| Lit::Str(s.value))
            }
            "unary_expression" => {
                let op = node.child_by_field_name("operator")?;
                let arg = unwrap_expr(node.child_by_field_name("argument")?);
                match op.kind() {
                    "!" => match literal(arg, src, lang)? {
                        Lit::Int(n) => Some(Lit::Bool(n == 0)),
                        Lit::Bool(b) => Some(Lit::Bool(!b)),
                        Lit::Null => Some(Lit::Bool(true)),
                        Lit::Str(s) => Some(Lit::Bool(s.is_empty())),
                    },
                    "-" if arg.kind() == "number" => parse_int(&text(arg, src))
                        .and_then(i64::checked_neg)
                        .map(Lit::Int),
                    "+" if arg.kind() == "number" => parse_int(&text(arg, src)).map(Lit::Int),
                    "void" => Some(Lit::Null),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

/// Parse an integer literal: decimal, `0x`, `0o`, `0b`, with `_` separators. Floats and
/// out-of-range values give None.
pub(crate) fn parse_int(raw: &str) -> Option<i64> {
    let s: String = raw.trim().chars().filter(|c| *c != '_').collect();
    let s = s.trim_end_matches(['n', 'l', 'L']);
    let lower = s.to_ascii_lowercase();
    if let Some(h) = lower.strip_prefix("0x") {
        i64::from_str_radix(h, 16).ok()
    } else if let Some(o) = lower.strip_prefix("0o") {
        i64::from_str_radix(o, 8).ok()
    } else if let Some(b) = lower.strip_prefix("0b") {
        i64::from_str_radix(b, 2).ok()
    } else {
        lower.parse::<i64>().ok()
    }
}

/// A plain string literal: its decoded value and the byte range of its content (between the
/// quotes) in the file.
#[derive(Clone, Debug)]
pub(crate) struct StrLit {
    pub value: String,
    pub content: Range<usize>,
}

/// Decode a string literal without interpolation. f-strings with expressions, template literals
/// with substitutions and anything else give None.
pub(crate) fn string_literal(node: Node<'_>, src: &[u8], lang: Lang) -> Option<StrLit> {
    let node = unwrap_expr(node);
    if is_py(lang) {
        match node.kind() {
            "string" => py_string(node, src),
            "concatenated_string" => {
                let mut value = String::new();
                let mut content: Option<Range<usize>> = None;
                for part in named_children(node) {
                    if part.kind() != "string" {
                        return None;
                    }
                    let s = py_string(part, src)?;
                    value.push_str(&s.value);
                    if value.len() > MAX_LITERAL {
                        reading::note(Limit::LiteralLength);
                        return None;
                    }
                    content = Some(match content {
                        None => s.content,
                        Some(c) => c.start..s.content.end,
                    });
                }
                Some(StrLit {
                    value,
                    content: content?,
                })
            }
            _ => None,
        }
    } else {
        match node.kind() {
            "string" => js_quoted(node, src, false),
            "template_string" => js_quoted(node, src, true),
            _ => None,
        }
    }
}

fn py_string(node: Node<'_>, src: &[u8]) -> Option<StrLit> {
    let mut start_tok = None;
    let mut end_tok = None;
    let mut cursor = node.walk();
    for c in node.children(&mut cursor) {
        match c.kind() {
            "string_start" => start_tok = Some(c),
            "string_end" => end_tok = Some(c),
            "interpolation" => return None,
            _ => {}
        }
    }
    let (s, e) = (start_tok?, end_tok?);
    let content = s.end_byte()..e.start_byte();
    if content.end < content.start || content.end > src.len() {
        return None;
    }
    if content.len() > MAX_LITERAL {
        reading::note(Limit::LiteralLength);
        return None;
    }
    let prefix = text(s, src).to_ascii_lowercase();
    let raw = String::from_utf8_lossy(&src[content.clone()]);
    let value = if prefix.contains('r') {
        raw.into_owned()
    } else {
        decode_py_escapes(&raw)
    };
    Some(StrLit { value, content })
}

fn js_quoted(node: Node<'_>, src: &[u8], template: bool) -> Option<StrLit> {
    let (start, end) = (node.start_byte(), node.end_byte());
    if end < start + 2 || end > src.len() {
        return None;
    }
    let open = src[start];
    if src[end - 1] != open || !matches!(open, b'"' | b'\'' | b'`') {
        return None;
    }
    if template {
        let mut cursor = node.walk();
        if node
            .named_children(&mut cursor)
            .any(|c| c.kind() == "template_substitution")
        {
            return None;
        }
    }
    if end - start > MAX_LITERAL + 2 {
        reading::note(Limit::LiteralLength);
        return None;
    }
    let content = start + 1..end - 1;
    let raw = String::from_utf8_lossy(&src[content.clone()]);
    Some(StrLit {
        value: decode_js_escapes(&raw),
        content,
    })
}

fn hex_char(digits: &str) -> Option<char> {
    u32::from_str_radix(digits, 16)
        .ok()
        .and_then(char::from_u32)
}

/// Decode Python escape sequences; unknown escapes are kept as written.
pub(crate) fn decode_py_escapes(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c != '\\' || i + 1 >= chars.len() {
            out.push(c);
            i += 1;
            continue;
        }
        let n = chars[i + 1];
        i += 2;
        match n {
            '\n' => {}
            '\\' => out.push('\\'),
            '\'' => out.push('\''),
            '"' => out.push('"'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'a' => out.push('\u{7}'),
            'b' => out.push('\u{8}'),
            'f' => out.push('\u{c}'),
            'v' => out.push('\u{b}'),
            '0'..='7' => {
                let mut digits = String::from(n);
                while digits.len() < 3 && i < chars.len() && ('0'..='7').contains(&chars[i]) {
                    digits.push(chars[i]);
                    i += 1;
                }
                match u32::from_str_radix(&digits, 8)
                    .ok()
                    .and_then(char::from_u32)
                {
                    Some(ch) => out.push(ch),
                    None => {
                        out.push('\\');
                        out.push_str(&digits);
                    }
                }
            }
            'x' | 'u' | 'U' => {
                let want = match n {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                let digits: String = chars[i..].iter().take(want).collect();
                match (digits.chars().count() == want)
                    .then(|| hex_char(&digits))
                    .flatten()
                {
                    Some(ch) => {
                        out.push(ch);
                        i += want;
                    }
                    None => {
                        out.push('\\');
                        out.push(n);
                    }
                }
            }
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    out
}

/// Decode JavaScript escape sequences; an unknown escape gives the escaped character.
pub(crate) fn decode_js_escapes(s: &str) -> String {
    decode_escapes(s, false)
}

/// Decode the escapes of JSON, Java properties, YAML and TOML: those of JavaScript, and
/// `\U0001f511`, which YAML and TOML have for a letter beyond the first 65,536.
pub(crate) fn decode_data_escapes(s: &str) -> String {
    decode_escapes(s, true)
}

/// The letter that `\u` and the four digits at `at` write, and the characters it takes. JavaScript,
/// JSON and Java properties write a letter beyond the first 65,536 as two halves (`\ud83d\udd11`),
/// one behind the other. Half a letter alone is none.
fn escaped_letter(chars: &[char], at: usize) -> Option<(char, usize)> {
    let unit = |at: usize| {
        let digits: String = chars.get(at..at + 4)?.iter().collect();
        u16::from_str_radix(&digits, 16).ok()
    };
    let first = unit(at)?;
    let is_next = chars.get(at + 4..at + 6) == Some(&['\\', 'u']);
    let second = if is_next { unit(at + 6) } else { None };
    let letter = char::decode_utf16([first].into_iter().chain(second)).next()?;
    let letter = letter.ok()?;
    Some((letter, if letter.len_utf16() == 2 { 10 } else { 4 }))
}

/// Decode escape sequences. `long`: `\U` begins one with eight digits.
fn decode_escapes(s: &str, long: bool) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c != '\\' || i + 1 >= chars.len() {
            out.push(c);
            i += 1;
            continue;
        }
        let n = chars[i + 1];
        i += 2;
        match n {
            '\n' | '\r' | '\u{2028}' | '\u{2029}' => {}
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'b' => out.push('\u{8}'),
            'f' => out.push('\u{c}'),
            'v' => out.push('\u{b}'),
            '0' if !chars.get(i).is_some_and(char::is_ascii_digit) => out.push('\0'),
            'x' => {
                let digits: String = chars[i..].iter().take(2).collect();
                match (digits.chars().count() == 2)
                    .then(|| hex_char(&digits))
                    .flatten()
                {
                    Some(ch) => {
                        out.push(ch);
                        i += 2;
                    }
                    None => out.push('x'),
                }
            }
            'u' => {
                if chars.get(i) == Some(&'{') {
                    let close = chars[i..].iter().take(10).position(|&ch| ch == '}');
                    match close {
                        Some(p) => {
                            let digits: String = chars[i + 1..i + p].iter().collect();
                            match hex_char(&digits) {
                                Some(ch) => out.push(ch),
                                None => out.push('u'),
                            }
                            i += p + 1;
                        }
                        None => out.push('u'),
                    }
                } else {
                    match escaped_letter(&chars, i) {
                        Some((ch, length)) => {
                            out.push(ch);
                            i += length;
                        }
                        None => out.push('u'),
                    }
                }
            }
            'U' if long => {
                let digits: Option<String> = chars.get(i..i + 8).map(|d| d.iter().collect());
                match digits.and_then(|digits| hex_char(&digits)) {
                    Some(ch) => {
                        out.push(ch);
                        i += 8;
                    }
                    None => out.push('U'),
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// The elements of a list, tuple, set or array literal.
pub(crate) fn list_elements(node: Node<'_>) -> Option<Vec<Node<'_>>> {
    let node = unwrap_expr(node);
    match node.kind() {
        "list" | "tuple" | "set" | "array" => Some(named_children(node)),
        _ => None,
    }
}

/// Most entries of an object or dict literal read by [`is_enum_entry`]; a larger literal is not
/// taken for an enumeration.
pub(crate) const MAX_ENUM_ENTRIES: usize = 4096;

/// Is `entry`, a `key: value` pair of an object or dict literal, a member of an enumeration
/// written as an object? That holds when the literal has at least two other entries and every
/// other entry is a pair whose value is a plain string spelling its own key, case and
/// separators ignored (`{ Ticket: "ticket", Stamp: "stamp", NightPassword: "..." }`). A spread,
/// shorthand, method or computed entry means the literal is not such a table.
pub(crate) fn is_enum_entry(entry: Node<'_>, src: &[u8], lang: Lang) -> bool {
    if entry.kind() != "pair" {
        return false;
    }
    let Some(holder) = entry.parent() else {
        return false;
    };
    if !matches!(holder.kind(), "object" | "dictionary") {
        return false;
    }
    let mut others = 0usize;
    let mut cursor = holder.walk();
    for (i, child) in holder.named_children(&mut cursor).enumerate() {
        if i >= MAX_ENUM_ENTRIES {
            reading::note(Limit::EnumEntries);
            return false;
        }
        if child.kind() == "comment" || child.id() == entry.id() {
            continue;
        }
        if child.kind() != "pair" {
            return false;
        }
        let key = child
            .child_by_field_name("key")
            .and_then(|k| name_of(k, src, lang));
        let value = child
            .child_by_field_name("value")
            .and_then(|v| string_literal(v, src, lang));
        match (key, value) {
            (Some(k), Some(v)) if crate::names::spells_name(&k, &v.value) => others += 1,
            _ => return false,
        }
    }
    others >= 2
}

/// True for a function that does nothing: an empty body, or a body that only returns
/// `undefined`, `null`, `None`, `false` or `0`.
pub(crate) fn is_empty_function(node: Node<'_>, src: &[u8], lang: Lang) -> bool {
    let node = unwrap_expr(node);
    let falsy = |n: Node<'_>| {
        matches!(
            literal(n, src, lang),
            Some(Lit::Null | Lit::Bool(false) | Lit::Int(0))
        )
    };
    match node.kind() {
        "arrow_function" | "function_expression" | "function" | "lambda" => {
            let Some(body) = node.child_by_field_name("body") else {
                return false;
            };
            if body.kind() != "statement_block" {
                return falsy(body);
            }
            let stmts = named_children(body);
            match stmts.as_slice() {
                [] => true,
                [only] if only.kind() == "return_statement" => match first_named(*only) {
                    None => true,
                    Some(v) => falsy(v),
                },
                [only] if only.kind() == "empty_statement" => true,
                _ => false,
            }
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------------------------
// Names

/// The plain name of an identifier-like node: an identifier, the last segment of an attribute
/// or member, a string subscript or key, a keyword-argument or pair key.
pub(crate) fn name_of(node: Node<'_>, src: &[u8], lang: Lang) -> Option<String> {
    let node = unwrap_expr(node);
    match node.kind() {
        "identifier"
        | "property_identifier"
        | "shorthand_property_identifier"
        | "shorthand_property_identifier_pattern"
        | "type_identifier"
        | "private_property_identifier" => Some(shortened(text(node, src).trim_start_matches('#'))),
        "attribute" => name_of(node.child_by_field_name("attribute")?, src, lang),
        "member_expression" => name_of(node.child_by_field_name("property")?, src, lang),
        "subscript" => string_literal(node.child_by_field_name("subscript")?, src, lang)
            .map(|s| shortened(&s.value)),
        "subscript_expression" => string_literal(node.child_by_field_name("index")?, src, lang)
            .map(|s| shortened(&s.value)),
        "string" | "template_string" | "concatenated_string" => {
            string_literal(node, src, lang).map(|s| shortened(&s.value))
        }
        "computed_property_name" => {
            string_literal(first_named(node)?, src, lang).map(|s| shortened(&s.value))
        }
        "keyword_argument" => name_of(node.child_by_field_name("name")?, src, lang),
        "pair" => name_of(node.child_by_field_name("key")?, src, lang),
        _ => None,
    }
}

/// Names bound by an assignment target: one name, or several for a destructuring pattern.
pub(crate) fn target_names(node: Node<'_>, src: &[u8], lang: Lang) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![node];
    let mut visits = 0;
    while let Some(n) = stack.pop() {
        visits += 1;
        if visits > MAX_TARGET_NODES {
            reading::note(Limit::TargetNodes);
            break;
        }
        match n.kind() {
            "pattern_list" | "tuple_pattern" | "list_pattern" | "tuple" | "list"
            | "array_pattern" | "object_pattern" | "list_splat_pattern" | "rest_pattern" => {
                let mut kids = named_children(n);
                kids.reverse();
                stack.extend(kids);
            }
            "pair_pattern" => {
                if let Some(v) = n.child_by_field_name("value") {
                    stack.push(v);
                }
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                if let Some(l) = n.child_by_field_name("left") {
                    stack.push(l);
                }
            }
            _ => {
                if let Some(name) = name_of(n, src, lang) {
                    out.push(name);
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// API-path chains

/// A member chain such as `requests.Session().get`: element 0 is the root name (or a module
/// specifier for `require("m")`), the rest are member names; a call appends `()` to the element
/// it calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Chain {
    pub elems: Vec<String>,
    /// The root is a module specifier from `require("m")`, not a local name.
    pub module_root: bool,
}

fn with_calls(mut s: String, calls: usize) -> String {
    for _ in 0..calls.min(4) {
        s.push_str("()");
    }
    s
}

/// The member chain of an expression, if it is one.
pub(crate) fn chain(node: Node<'_>, src: &[u8], lang: Lang) -> Option<Chain> {
    let py = is_py(lang);
    let mut rev: Vec<String> = Vec::new();
    let mut calls = 0usize;
    let mut cur = node;
    for _ in 0..MAX_CHAIN {
        cur = unwrap_expr(cur);
        match cur.kind() {
            "identifier" | "this" | "super" => {
                let root = with_calls(text(cur, src).into_owned(), calls);
                rev.push(root);
                rev.reverse();
                return Some(Chain {
                    elems: rev,
                    module_root: false,
                });
            }
            "attribute" if py => {
                let attr = cur.child_by_field_name("attribute")?;
                rev.push(with_calls(text(attr, src).into_owned(), calls));
                calls = 0;
                cur = cur.child_by_field_name("object")?;
            }
            "member_expression" if !py => {
                let prop = cur.child_by_field_name("property")?;
                let name = text(prop, src).trim_start_matches('#').to_string();
                rev.push(with_calls(name, calls));
                calls = 0;
                cur = cur.child_by_field_name("object")?;
            }
            "subscript" if py => {
                let key = string_literal(cur.child_by_field_name("subscript")?, src, lang)?;
                rev.push(with_calls(key.value, calls));
                calls = 0;
                cur = cur.child_by_field_name("value")?;
            }
            "subscript_expression" if !py => {
                let key = string_literal(cur.child_by_field_name("index")?, src, lang)?;
                rev.push(with_calls(key.value, calls));
                calls = 0;
                cur = cur.child_by_field_name("object")?;
            }
            "call" if py => {
                calls += 1;
                cur = cur.child_by_field_name("function")?;
            }
            "call_expression" if !py => {
                let f = cur.child_by_field_name("function")?;
                if f.kind() == "identifier" && text(f, src) == "require" {
                    let module = require_specifier(cur, src)?;
                    rev.push(with_calls(module, calls));
                    rev.reverse();
                    return Some(Chain {
                        elems: rev,
                        module_root: true,
                    });
                }
                calls += 1;
                cur = f;
            }
            "new_expression" if !py => {
                calls += 1;
                cur = cur.child_by_field_name("constructor")?;
            }
            _ => return None,
        }
    }
    reading::note(Limit::ChainLength);
    None
}

/// The module of `require("m")` (a `node:` prefix removed).
pub(crate) fn require_specifier(call: Node<'_>, src: &[u8]) -> Option<String> {
    let args = call.child_by_field_name("arguments")?;
    let first = first_named(args)?;
    let s = string_literal(first, src, Lang::JavaScript)?;
    Some(module_specifier(&s.value))
}

/// Normalise a JavaScript module specifier: drop a `node:` prefix.
pub(crate) fn module_specifier(raw: &str) -> String {
    raw.strip_prefix("node:").unwrap_or(raw).to_string()
}

/// How a path was resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Via {
    /// The root is an imported name.
    Import,
    /// A prefix of the chain is a simple alias (`s = requests.Session()`).
    Alias,
    /// The root is a `require("m")` call.
    Module,
    /// The root is not bound by any import or alias (a global, a builtin or a local).
    Global,
}

/// A resolved API path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Resolved {
    pub path: String,
    pub via: Via,
}

/// Name bindings of one code unit.
pub(crate) struct Resolver<'a> {
    pub imports: &'a HashMap<String, String>,
    pub aliases: &'a HashMap<String, String>,
}

fn join_path(base: &str, rest: &[String]) -> String {
    let mut out = base.to_string();
    for r in rest {
        out.push('.');
        out.push_str(r);
    }
    out
}

impl Resolver<'_> {
    /// Resolve a chain: the longest prefix that is a known alias wins, then an imported root.
    pub(crate) fn resolve(&self, ch: &Chain) -> Option<Resolved> {
        let first = ch.elems.first()?;
        if ch.module_root {
            return Some(Resolved {
                path: ch.elems.join("."),
                via: Via::Module,
            });
        }
        let plain = ch.elems.iter().take_while(|e| !e.contains('(')).count();
        for k in (1..=plain).rev() {
            let key = ch.elems[..k].join(".");
            if let Some(p) = self.aliases.get(&key) {
                return Some(Resolved {
                    path: join_path(p, &ch.elems[k..]),
                    via: Via::Alias,
                });
            }
        }
        let base = first.split('(').next().unwrap_or(first);
        let suffix = &first[base.len()..];
        if let Some(p) = self.imports.get(base) {
            let root = format!("{p}{suffix}");
            return Some(Resolved {
                path: join_path(&root, &ch.elems[1..]),
                via: Via::Import,
            });
        }
        Some(Resolved {
            path: ch.elems.join("."),
            via: Via::Global,
        })
    }

    /// Resolve an expression to an API path.
    pub(crate) fn resolve_node(&self, node: Node<'_>, src: &[u8], lang: Lang) -> Option<Resolved> {
        self.resolve(&chain(node, src, lang)?)
    }
}

// ---------------------------------------------------------------------------------------------
// Call arguments

/// The outcome of looking an argument up.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ArgFound<'t> {
    Found(Node<'t>),
    /// Provably not passed.
    Absent,
    /// Could be passed through `**kwargs`, a spread or a non-literal options object.
    Unknown,
}

/// The argument list node of a call, `new` expression or decorator call.
fn arguments(call: Node<'_>) -> Option<Node<'_>> {
    call.child_by_field_name("arguments")
}

/// The positional argument at `pos`.
pub(crate) fn arg_at(call: Node<'_>, pos: usize) -> ArgFound<'_> {
    let Some(args) = arguments(call) else {
        return ArgFound::Unknown;
    };
    let mut i = 0;
    // A call may have any number of them, so those behind `pos` are not read.
    let mut cursor = args.walk();
    for a in args.named_children(&mut cursor) {
        match a.kind() {
            "comment" | "keyword_argument" => continue,
            "list_splat" | "dictionary_splat" | "spread_element" => return ArgFound::Unknown,
            _ => {}
        }
        if i == pos {
            return ArgFound::Found(a);
        }
        i += 1;
    }
    ArgFound::Absent
}

/// The argument named by `path`: a keyword argument (Python) or a field of an object-literal
/// argument (JavaScript); later segments descend into dict or object literals.
pub(crate) fn arg_named<'t>(
    call: Node<'t>,
    path: &[String],
    src: &[u8],
    lang: Lang,
) -> ArgFound<'t> {
    let Some((first, rest)) = path.split_first() else {
        return ArgFound::Unknown;
    };
    let Some(args) = arguments(call) else {
        return ArgFound::Unknown;
    };
    let mut unknown = false;
    if is_py(lang) {
        for a in named_children(args) {
            match a.kind() {
                "keyword_argument" => {
                    let name = a.child_by_field_name("name");
                    if name.is_some_and(|n| text(n, src) == first.as_str()) {
                        return match a.child_by_field_name("value") {
                            Some(v) => descend(v, rest, src, lang),
                            None => ArgFound::Unknown,
                        };
                    }
                }
                "dictionary_splat" => unknown = true,
                _ => {}
            }
        }
    } else {
        for a in named_children(args) {
            let a = unwrap_expr(a);
            match a.kind() {
                "object" => match field(a, first, src, lang) {
                    ArgFound::Found(v) => return descend(v, rest, src, lang),
                    ArgFound::Unknown => unknown = true,
                    ArgFound::Absent => {}
                },
                "spread_element"
                | "identifier"
                | "member_expression"
                | "call_expression"
                | "subscript_expression" => unknown = true,
                _ => {}
            }
        }
    }
    if unknown {
        ArgFound::Unknown
    } else {
        ArgFound::Absent
    }
}

/// The field at `rest` inside `value`, descending through dict or object literals: `value`
/// itself when `rest` is empty.
pub(crate) fn descend<'t>(
    value: Node<'t>,
    rest: &[String],
    src: &[u8],
    lang: Lang,
) -> ArgFound<'t> {
    let mut cur = value;
    for key in rest {
        match field(unwrap_expr(cur), key, src, lang) {
            ArgFound::Found(v) => cur = v,
            other => return other,
        }
    }
    ArgFound::Found(cur)
}

/// A field of a dict literal, `dict(...)` call or object literal.
pub(crate) fn field<'t>(obj: Node<'t>, key: &str, src: &[u8], lang: Lang) -> ArgFound<'t> {
    let obj = unwrap_expr(obj);
    let mut unknown = false;
    match obj.kind() {
        "dictionary" | "object" => {
            for p in named_children(obj) {
                match p.kind() {
                    "pair" => {
                        let k = p.child_by_field_name("key");
                        if k.and_then(|k| name_of(k, src, lang)).as_deref() == Some(key) {
                            return match p.child_by_field_name("value") {
                                Some(v) => ArgFound::Found(v),
                                None => ArgFound::Unknown,
                            };
                        }
                    }
                    "shorthand_property_identifier" | "method_definition" => {
                        if name_of(p, src, lang).as_deref() == Some(key)
                            || p.child_by_field_name("name")
                                .is_some_and(|n| text(n, src) == key)
                        {
                            return ArgFound::Found(p);
                        }
                    }
                    "dictionary_splat" | "spread_element" => unknown = true,
                    _ => {}
                }
            }
        }
        "call" if is_py(lang) => {
            // dict(key=value)
            if !is_dict_call(obj, src) {
                return ArgFound::Unknown;
            }
            return arg_named(obj, &[key.to_string()], src, lang);
        }
        _ => return ArgFound::Unknown,
    }
    if unknown {
        ArgFound::Unknown
    } else {
        ArgFound::Absent
    }
}

/// Is a call node of Python code a call of `dict`?
pub(crate) fn is_dict_call(call: Node<'_>, src: &[u8]) -> bool {
    call.child_by_field_name("function")
        .is_some_and(|f| f.kind() == "identifier" && text(f, src) == "dict")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(lang: Lang, src: &str) -> hunterkai_parse::Parsed {
        hunterkai_parse::parse(lang, src.as_bytes(), 512).unwrap()
    }

    /// The value node of the first assignment or declarator in the file.
    fn first_value<'t>(p: &'t hunterkai_parse::Parsed) -> Node<'t> {
        let mut stack = vec![p.root()];
        while let Some(n) = stack.pop() {
            if matches!(n.kind(), "assignment" | "variable_declarator")
                && let Some(v) = n
                    .child_by_field_name("right")
                    .or_else(|| n.child_by_field_name("value"))
            {
                return v;
            }
            let mut c = n.walk();
            let kids: Vec<_> = n.children(&mut c).collect();
            stack.extend(kids.into_iter().rev());
        }
        panic!("no assignment");
    }

    #[test]
    fn python_literals() {
        for (src, want) in [
            ("x = False", Some(Lit::Bool(false))),
            ("x = None", Some(Lit::Null)),
            ("x = -0x10", Some(Lit::Int(-16))),
            ("x = 1_000", Some(Lit::Int(1000))),
            ("x = 'a\\x41\\n'", Some(Lit::Str("aA\n".into()))),
            ("x = r'a\\d'", Some(Lit::Str("a\\d".into()))),
            ("x = 'a' \"b\"", Some(Lit::Str("ab".into()))),
            ("x = f'{y}'", None),
            ("x = f'plain'", Some(Lit::Str("plain".into()))),
            ("x = (True)", Some(Lit::Bool(true))),
            ("x = y", None),
        ] {
            let p = parse(Lang::Python, src);
            assert_eq!(
                literal(first_value(&p), src.as_bytes(), Lang::Python),
                want,
                "{src}"
            );
        }
    }

    #[test]
    fn js_literals() {
        for (src, want) in [
            ("const x = false;", Some(Lit::Bool(false))),
            ("const x = !1;", Some(Lit::Bool(false))),
            ("const x = !0;", Some(Lit::Bool(true))),
            ("const x = void 0;", Some(Lit::Null)),
            ("const x = undefined;", Some(Lit::Null)),
            ("const x = '\\u0041\\x42';", Some(Lit::Str("AB".into()))),
            ("const x = `plain`;", Some(Lit::Str("plain".into()))),
            ("const x = `a${b}`;", None),
            ("const x = 0;", Some(Lit::Int(0))),
            ("const x = 1.5;", None),
        ] {
            let p = parse(Lang::JavaScript, src);
            assert_eq!(
                literal(first_value(&p), src.as_bytes(), Lang::JavaScript),
                want,
                "{src}"
            );
        }
    }

    #[test]
    fn string_content_ranges_point_inside_quotes() {
        let src = "k = b'secret-value'\n";
        let p = parse(Lang::Python, src);
        let s = string_literal(first_value(&p), src.as_bytes(), Lang::Python).unwrap();
        assert_eq!(&src[s.content.clone()], "secret-value");
        let src = "const k = \"v\\\"q\";";
        let p = parse(Lang::JavaScript, src);
        let s = string_literal(first_value(&p), src.as_bytes(), Lang::JavaScript).unwrap();
        assert_eq!(s.value, "v\"q");
    }

    #[test]
    fn chains_and_resolution() {
        let src = "x = requests.Session().get\n";
        let p = parse(Lang::Python, src);
        let ch = chain(first_value(&p), src.as_bytes(), Lang::Python).unwrap();
        assert_eq!(ch.elems, vec!["requests", "Session()", "get"]);
        let mut imports = HashMap::new();
        imports.insert("requests".to_string(), "requests".to_string());
        let aliases = HashMap::new();
        let r = Resolver {
            imports: &imports,
            aliases: &aliases,
        };
        let res = r.resolve(&ch).unwrap();
        assert_eq!(res.path, "requests.Session().get");
        assert_eq!(res.via, Via::Import);

        let src = "const h = require('node:crypto').createHash('md5');";
        let p = parse(Lang::JavaScript, src);
        let ch = chain(first_value(&p), src.as_bytes(), Lang::JavaScript).unwrap();
        assert!(ch.module_root);
        assert_eq!(r.resolve(&ch).unwrap().path, "crypto.createHash()");

        let src = "const v = new X.Y(1)['z'];";
        let p = parse(Lang::JavaScript, src);
        let ch = chain(first_value(&p), src.as_bytes(), Lang::JavaScript).unwrap();
        assert_eq!(ch.elems, vec!["X", "Y()", "z"]);
    }

    #[test]
    fn alias_prefix_wins() {
        let imports = HashMap::new();
        let mut aliases = HashMap::new();
        aliases.insert("self.s".to_string(), "requests.Session()".to_string());
        let r = Resolver {
            imports: &imports,
            aliases: &aliases,
        };
        let ch = Chain {
            elems: vec!["self".into(), "s".into(), "get".into()],
            module_root: false,
        };
        assert_eq!(r.resolve(&ch).unwrap().path, "requests.Session().get");
    }

    /// The first pair node in the file whose key is `key`.
    fn pair_with_key<'t>(
        p: &'t hunterkai_parse::Parsed,
        src: &str,
        lang: Lang,
        key: &str,
    ) -> Node<'t> {
        let mut stack = vec![p.root()];
        while let Some(n) = stack.pop() {
            if n.kind() == "pair"
                && n.child_by_field_name("key")
                    .and_then(|k| name_of(k, src.as_bytes(), lang))
                    .as_deref()
                    == Some(key)
            {
                return n;
            }
            let mut c = n.walk();
            let kids: Vec<_> = n.children(&mut c).collect();
            stack.extend(kids.into_iter().rev());
        }
        panic!("no pair {key}");
    }

    #[test]
    fn enum_entries_need_two_siblings_spelling_their_keys() {
        for (lang, src, key, want) in [
            (
                Lang::TypeScript,
                "const K = { Ticket: \"ticket\", Stamp: \"stamp\", NightPassword: \"4-knocks\" } as const;",
                "NightPassword",
                true,
            ),
            (
                Lang::Python,
                "K = {\"ticket\": \"ticket\", \"rope_pull\": \"rope-pull\", \"night_password\": \"4-knocks\"}",
                "night_password",
                true,
            ),
            (
                Lang::JavaScript,
                "const K = { ticket: \"ticket\", nightPassword: \"4-knocks\" };",
                "nightPassword",
                false,
            ),
            (
                Lang::JavaScript,
                "const c = { username: \"keeper\", region: \"north\", password: \"4-knocks\" };",
                "password",
                false,
            ),
            (
                Lang::JavaScript,
                "const K = { ticket: \"ticket\", stamp: \"stamp\", ...extra, nightPassword: \"4-knocks\" };",
                "nightPassword",
                false,
            ),
            (
                Lang::JavaScript,
                "const K = { ticket: \"ticket\", stamp: `stamp`, bell, nightPassword: \"4-knocks\" };",
                "nightPassword",
                false,
            ),
            (
                Lang::Python,
                "K = {\"ticket\": \"ticket\", \"stamp\": \"stamp\", **more, \"night_password\": \"4-knocks\"}",
                "night_password",
                false,
            ),
        ] {
            let p = parse(lang, src);
            let pair = pair_with_key(&p, src, lang, key);
            assert_eq!(is_enum_entry(pair, src.as_bytes(), lang), want, "{src}");
        }
    }

    #[test]
    fn escapes_never_panic_on_truncated_input() {
        for s in [
            "\\",
            "\\x",
            "\\x4",
            "\\u12",
            "\\U1234",
            "\\u{110000}",
            "\\u{",
            "\\7777",
            "\\ud83d",
            "\\ud83d\\",
            "\\ud83d\\u",
            "\\ud83d\\udd1",
            "\\U0001f51",
        ] {
            let _ = decode_py_escapes(s);
            let _ = decode_js_escapes(s);
            let _ = decode_data_escapes(s);
        }
        assert_eq!(decode_js_escapes("\\u{41}"), "A");
        assert_eq!(decode_py_escapes("\\101"), "A");
    }

    #[test]
    fn a_letter_written_in_two_halves_is_one() {
        for (written, letters) in [
            ("\\ud83d\\udd11\\u5bc6\\u7801", "\u{1f511}密码"),
            ("a\\uD842\\uDFB7b", "a\u{20bb7}b"),
            // Half a letter is none, whatever comes after it.
            ("\\ud83d\\u5bc6", "ud83d密"),
            ("\\udd11\\ud83d\\udd11", "udd11\u{1f511}"),
        ] {
            assert_eq!(decode_js_escapes(written), letters, "{written}");
            assert_eq!(decode_data_escapes(written), letters, "{written}");
        }
        // Eight digits are an escape of data files, not of JavaScript.
        assert_eq!(decode_data_escapes("\\U0001f511\\u5bc6"), "\u{1f511}密");
        assert_eq!(decode_js_escapes("\\U0001f511"), "U0001f511");
        assert_eq!(decode_data_escapes("\\Users"), "Users");
    }
}
