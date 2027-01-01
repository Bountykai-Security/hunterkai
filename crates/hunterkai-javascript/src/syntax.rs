//! Small helpers over tree-sitter nodes and the grammar's node kinds.

use std::borrow::Cow;

use hunterkai_parse::Node;

use crate::text::decode_escapes;

/// Comments can appear between any two tokens; lowering skips them.
pub(crate) fn is_comment(node: &Node<'_>) -> bool {
    matches!(node.kind(), "comment" | "html_comment")
}

/// Whether the operator of a comparison is the start of `<!--`. The grammar takes that for `<`, `!`
/// and `--` behind an expression; a script (not a module) has a comment there, to the end of the
/// line.
pub(crate) fn is_html_comment_start(comparison: Node<'_>, src: &[u8]) -> bool {
    comparison
        .child_by_field_name("operator")
        .and_then(|operator| src.get(operator.start_byte()..))
        .is_some_and(|text| text.starts_with(b"<!--"))
}

/// Whether the `++` or `--` of an update stands behind its operand and a line end, where the
/// language has no such operator. A script has a comment there when the text is `-->`.
pub(crate) fn has_operator_behind_line_end(
    update: Node<'_>,
    operand: Node<'_>,
    src: &[u8],
) -> bool {
    update
        .child_by_field_name("operator")
        .and_then(|operator| src.get(operand.end_byte()..operator.start_byte()))
        .is_some_and(|between| {
            String::from_utf8_lossy(between).contains(['\n', '\r', '\u{2028}', '\u{2029}'])
        })
}

/// Whether a comment that starts with `<!--` or `-->` may end before the grammar has it end: a
/// carriage return alone ends the line too. Text of a literal counts as well.
pub(crate) fn may_cut_html_comment(src: &[u8]) -> bool {
    src.contains(&b'\r')
        && src.split(|&b| b == b'\n').any(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            line.contains(&b'\r')
                && [&b"<!--"[..], b"-->"]
                    .iter()
                    .any(|mark| memchr::memmem::find(line, mark).is_some())
        })
}

/// Named children without comments.
pub(crate) fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut c = node.walk();
    node.named_children(&mut c)
        .filter(|n| !is_comment(n))
        .collect()
}

/// All children, named and anonymous.
pub(crate) fn all_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut c = node.walk();
    node.children(&mut c).collect()
}

/// Children under a field name (fields can repeat).
pub(crate) fn field_children<'t>(node: Node<'t>, field: &str) -> Vec<Node<'t>> {
    let mut c = node.walk();
    node.children_by_field_name(field, &mut c)
        .filter(|n| !is_comment(n))
        .collect()
}

/// The first named, non-comment child.
pub(crate) fn first_named(node: Node<'_>) -> Option<Node<'_>> {
    let mut c = node.walk();
    node.named_children(&mut c).find(|n| !is_comment(n))
}

/// True when the node has an anonymous child token `token` (`async`, `static`, `get`, `*`).
pub(crate) fn has_token(node: Node<'_>, token: &str) -> bool {
    let mut c = node.walk();
    node.children(&mut c)
        .any(|n| !n.is_named() && n.kind() == token)
}

/// The TypeScript grammar parses the declarations `using x = v` and `await using x = v` as an
/// assignment carrying a `using` token (JavaScript has `using_declaration`). Returns that
/// assignment when `expr` is one.
pub(crate) fn ts_using_declaration(expr: Node<'_>) -> Option<Node<'_>> {
    let e = if expr.kind() == "await_expression" {
        first_named(expr)?
    } else {
        expr
    };
    (e.kind() == "assignment_expression" && has_token(e, "using")).then_some(e)
}

/// Statement kinds (JavaScript and TypeScript).
pub(crate) fn is_statement(kind: &str) -> bool {
    matches!(
        kind,
        "expression_statement"
            | "lexical_declaration"
            | "variable_declaration"
            | "using_declaration"
            | "function_declaration"
            | "generator_function_declaration"
            | "class_declaration"
            | "abstract_class_declaration"
            | "if_statement"
            | "for_statement"
            | "for_in_statement"
            | "while_statement"
            | "do_statement"
            | "switch_statement"
            | "try_statement"
            | "return_statement"
            | "throw_statement"
            | "break_statement"
            | "continue_statement"
            | "labeled_statement"
            | "statement_block"
            | "empty_statement"
            | "debugger_statement"
            | "with_statement"
            | "import_statement"
            | "export_statement"
            | "enum_declaration"
            | "module"
            | "internal_module"
            | "import_alias"
            | "ambient_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "function_signature"
    )
}

/// Expression kinds (JavaScript, TypeScript and JSX).
pub(crate) fn is_expression(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "undefined"
            | "this"
            | "super"
            | "number"
            | "string"
            | "template_string"
            | "regex"
            | "true"
            | "false"
            | "null"
            | "array"
            | "object"
            | "function_expression"
            | "function"
            | "generator_function"
            | "arrow_function"
            | "class"
            | "call_expression"
            | "new_expression"
            | "member_expression"
            | "subscript_expression"
            | "binary_expression"
            | "unary_expression"
            | "update_expression"
            | "assignment_expression"
            | "augmented_assignment_expression"
            | "ternary_expression"
            | "parenthesized_expression"
            | "sequence_expression"
            | "await_expression"
            | "yield_expression"
            | "jsx_element"
            | "jsx_self_closing_element"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
            | "type_assertion"
            | "instantiation_expression"
            | "meta_property"
    )
}

/// Function-like nodes: their bodies are separate functions.
pub(crate) fn is_function_like(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "generator_function_declaration"
            | "function_expression"
            | "function"
            | "generator_function"
            | "arrow_function"
            | "method_definition"
            | "class"
            | "class_declaration"
            | "abstract_class_declaration"
            | "class_body"
    )
}

/// Expression wrappers that do not change the value: parentheses around one expression and
/// TypeScript's `as`, `satisfies`, `!` and `<T>x`.
pub(crate) fn transparent_inner(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "parenthesized_expression" => {
            let kids = named_children(node);
            match kids.as_slice() {
                [only] if only.kind() != "sequence_expression" => Some(*only),
                _ => None,
            }
        }
        "as_expression" | "satisfies_expression" | "non_null_expression" => first_named(node),
        "type_assertion" => named_children(node)
            .into_iter()
            .find(|n| n.kind() != "type_arguments"),
        _ => None,
    }
}

/// True when `node`, a member access or a call, is in an optional chain (`a?.b`, `a?.b.c()`): it
/// gives `undefined` when what comes before a `?.` of the chain is not there. Parentheses end a
/// chain, so `(a?.b).c` is in none and throws then; TypeScript's `!` does not (`a?.b!.c`). Links
/// past the nesting limit are not looked at: the lowerer does not know their values.
pub(crate) fn in_optional_chain(node: Node<'_>) -> bool {
    let mut link = node;
    for _ in 0..crate::MAX_NESTING {
        let before = match link.kind() {
            "member_expression" | "subscript_expression" => link.child_by_field_name("object"),
            "call_expression" => link.child_by_field_name("function"),
            "non_null_expression" => first_named(link),
            _ => return false,
        };
        let mut c = link.walk();
        if link
            .children(&mut c)
            .any(|n| matches!(n.kind(), "optional_chain" | "?."))
        {
            return true;
        }
        match before {
            Some(b) => link = b,
            None => return false,
        }
    }
    false
}

/// The text of a node, lossily decoded, with the escapes of a name decoded as the language does.
pub(crate) fn text<'a>(node: &Node<'_>, src: &'a [u8]) -> Cow<'a, str> {
    let text = hunterkai_parse::text(node, src);
    if text.contains('\\') && node.kind().contains("identifier") {
        return Cow::Owned(decode_escapes(&text));
    }
    text
}

/// Most nodes [`text_without_comments`] visits.
const MAX_TEXT_NODES: usize = 4096;

/// The source text of `node`, at most `window` bytes from its start, with every comment
/// replaced by one space (`db // note` + newline + `.find` reads `db   .find`). Callers
/// normalise whitespace afterwards. Invalid UTF-8 is replaced. Past [`MAX_TEXT_NODES`] nodes the
/// remaining comments stay in the text, and `cut` is set.
pub(crate) fn text_without_comments(
    src: &[u8],
    node: Node<'_>,
    window: usize,
    cut: &mut bool,
) -> String {
    let len = src.len();
    let start = node.start_byte().min(len);
    let end = node
        .end_byte()
        .min(len)
        .min(start.saturating_add(window))
        .max(start);
    let slice = src.get(start..end).unwrap_or(&[]);
    // Every comment starts with `/` (`//`, `/*`) or `<` (`<!--` in HTML-like comments).
    if memchr::memchr2(b'/', b'<', slice).is_none() {
        return String::from_utf8_lossy(slice).into_owned();
    }
    let mut out: Vec<u8> = Vec::with_capacity(slice.len());
    let mut pos = start;
    let mut cursor = node.walk();
    let mut depth = 0usize;
    let mut visited = 0usize;
    'walk: loop {
        let n = cursor.node();
        visited += 1;
        let mut descend = true;
        let mut past_window = false;
        if n.start_byte() >= end {
            // This node and its later siblings lie outside the window.
            descend = false;
            past_window = true;
        } else if is_comment(&n) {
            descend = false;
            let comment_start = n.start_byte().max(pos);
            if let Some(before) = src.get(pos..comment_start) {
                out.extend_from_slice(before);
            }
            out.push(b' ');
            pos = pos.max(n.end_byte().min(end));
        }
        if visited >= MAX_TEXT_NODES {
            *cut = true;
            break;
        }
        if descend && cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        loop {
            if depth == 0 {
                break 'walk;
            }
            if !past_window && cursor.goto_next_sibling() {
                break;
            }
            past_window = false;
            if !cursor.goto_parent() {
                break 'walk;
            }
            depth -= 1;
        }
    }
    if let Some(rest) = src.get(pos..end) {
        out.extend_from_slice(rest);
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Strip transparent wrappers (bounded).
pub(crate) fn unwrap_transparent(mut node: Node<'_>) -> Node<'_> {
    for _ in 0..64 {
        match transparent_inner(node) {
            Some(inner) => node = inner,
            None => break,
        }
    }
    node
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::normalize_ws;
    use hunterkai_core::Lang;

    #[test]
    fn optional_chains_end_at_parentheses() {
        let chained = |lang: Lang, src: &str| {
            let parsed = hunterkai_parse::parse(lang, src.as_bytes(), 512).unwrap();
            let stmt = parsed.root().named_child(0).unwrap();
            in_optional_chain(first_named(stmt).unwrap())
        };
        for (src, expected) in [
            ("a?.b;", true),
            ("a?.[k];", true),
            ("a?.(x);", true),
            ("a?.b.c[0].d(x);", true),
            ("a.b?.c();", true),
            ("a.b /* here */ ?.(x).c;", true),
            ("a.b.c(x);", false),
            ("(a?.b).c;", false),
            ("(a?.b)(x);", false),
            ("a(b?.c);", false),
            ("a[b?.c];", false),
            ("a ? .5 : b;", false),
            ("a;", false),
        ] {
            for lang in [Lang::JavaScript, Lang::TypeScript] {
                assert_eq!(chained(lang, src), expected, "{lang:?} {src}");
            }
        }
        for (src, expected) in [("a?.b!.c;", true), ("a!.b;", false), ("a?.<T>(x);", true)] {
            assert_eq!(chained(Lang::TypeScript, src), expected, "{src}");
        }
    }

    /// The comment-free text of the first statement's expression, whitespace-normalised.
    fn expr_text(src: &str, window: usize) -> String {
        let parsed = hunterkai_parse::parse(Lang::JavaScript, src.as_bytes(), 512).unwrap();
        let stmt = parsed.root().named_child(0).unwrap();
        let expr = first_named(stmt).unwrap();
        let mut cut = false;
        let text = text_without_comments(src.as_bytes(), expr, window, &mut cut);
        assert!(!cut);
        normalize_ws(&text, 200)
    }

    #[test]
    fn texts_without_comments() {
        assert_eq!(expr_text("a.b(c);", 100), "a.b(c)");
        assert_eq!(
            expr_text("a // first\n  .b /* second */ (c);", 100),
            "a.b (c)"
        );
        assert_eq!(expr_text("x /* <!-- not html --> */ .y;", 100), "x.y");
        assert_eq!(expr_text("'http://host/' + p;", 100), "'http://host/' + p");
        // The window cuts the text; comments past it are never visited.
        assert_eq!(expr_text("abcdef.g(/* c */ h);", 3), "abc");
        assert_eq!(expr_text("a /* c */ .b;", 4), "a");
    }
}
