//! Every match [`Patterns`] finds is compared with those of tree-sitter's query cursor: the
//! pattern, the captures in their order, and the order of the matches.

use hunterkai_core::Lang;
use hunterkai_parse::{Node, Parsed};
use tree_sitter::{Query, QueryCursor, StreamingIterator};

use super::Patterns;
use crate::catalog::{MATCH_LIMIT, catalog};
use crate::test_code::{self, LANGS};

type Found<'t> = Vec<(usize, Vec<(String, Node<'t>)>)>;

fn parsed(lang: Lang, src: &str) -> Parsed {
    hunterkai_parse::parse(lang, src.as_bytes(), 512).unwrap()
}

/// The matches of tree-sitter's cursor, and whether it ran out of states.
fn by_cursor<'t>(query: &Query, tree: &'t Parsed, src: &str, limit: u32) -> (Found<'t>, bool) {
    let names = query.capture_names();
    let mut cursor = QueryCursor::new();
    cursor.set_match_limit(limit);
    let mut out = Vec::new();
    {
        let mut matches = cursor.matches(query, tree.tree().root_node(), src.as_bytes());
        while let Some(m) = matches.next() {
            let captures = m.captures().iter();
            let captures = captures.map(|c| {
                let node = tree.node(c.node).unwrap();
                (names[c.index as usize].to_string(), node)
            });
            out.push((m.pattern_index, captures.collect()));
        }
    }
    (out, cursor.did_exceed_match_limit())
}

/// The matches read from the list, or `None` where the cursor has to tell.
fn by_list<'t>(
    patterns: &Patterns,
    tree: &'t Parsed,
    src: &str,
    limit: usize,
) -> Option<Found<'t>> {
    let nodes = tree.nodes()?;
    let wanted = vec![true; patterns.list.len()];
    let matches = patterns.matches(nodes, src.as_bytes(), limit, &wanted)?;
    let found = matches.iter().map(|(pattern, captures)| {
        let captures = captures.iter();
        let captures =
            captures.map(|&(c, at)| (patterns.name(c).to_string(), nodes.node(at).unwrap()));
        (pattern, captures.collect())
    });
    Some(found.collect())
}

/// Compare both on a source. True when the list had an answer.
fn same(patterns: &Patterns, query: &Query, lang: Lang, src: &str) -> bool {
    let tree = parsed(lang, src);
    let (expected, exceeded) = by_cursor(query, &tree, src, MATCH_LIMIT);
    let Some(found) = by_list(patterns, &tree, src, MATCH_LIMIT as usize) else {
        return false;
    };
    assert!(!exceeded, "{lang:?}: the cursor ran out of states on {src}");
    assert_eq!(found, expected, "{lang:?}: {src}");
    true
}

fn read(lang: Lang, texts: &[&str]) -> (Option<Patterns>, Query) {
    let language = hunterkai_parse::language(lang);
    let query = Query::new(&language, &texts.join("\n")).unwrap();
    assert_eq!(query.pattern_count(), texts.len());
    let texts: Vec<String> = texts.iter().map(ToString::to_string).collect();
    (Patterns::read(lang, &texts), query)
}

#[test]
fn the_patterns_of_every_shipped_rule_have_this_form() {
    for lang in LANGS {
        let lp = catalog().patterns_for(lang).unwrap();
        let part = &catalog().queries_for(lang).unwrap().parts[0];
        assert_eq!(lp.pattern_rules, part.pattern_rules, "{lang:?}");
        assert_eq!(lp.patterns.list.len(), part.query.pattern_count());
    }
}

#[test]
fn shipped_patterns_match_the_snippets_of_the_rules_as_the_cursor_does() {
    for lang in LANGS {
        let lp = catalog().patterns_for(lang).unwrap();
        let query = &catalog().queries_for(lang).unwrap().parts[0].query;
        let (mut all, mut read) = (0, 0);
        for src in test_code::snippets(lang) {
            all += 1;
            read += usize::from(same(&lp.patterns, query, lang, src));
        }
        assert!(all > 200, "{lang:?}: {all} snippets");
        assert!(
            read * 20 >= all * 19,
            "{lang:?}: {read} of {all} read from the list"
        );
    }
}

#[test]
fn shipped_patterns_match_generated_code_as_the_cursor_does() {
    for lang in LANGS {
        let lp = catalog().patterns_for(lang).unwrap();
        let query = &catalog().queries_for(lang).unwrap().parts[0].query;
        let (mut all, mut read) = (0, 0);
        for src in test_code::generated(lang) {
            all += 1;
            read += usize::from(same(&lp.patterns, query, lang, &src));
        }
        assert!(
            read * 2 > all,
            "{lang:?}: {read} of {all} read from the list"
        );
    }
}

#[test]
fn shipped_patterns_match_code_that_does_not_parse_as_the_cursor_does() {
    for lang in LANGS {
        let lp = catalog().patterns_for(lang).unwrap();
        let query = &catalog().queries_for(lang).unwrap().parts[0].query;
        let (mut all, mut read) = (0, 0);
        let snippets = test_code::snippets(lang);
        let texts: Vec<String> = snippets
            .chunks(3)
            .map(|few| few.join("\n"))
            .chain(test_code::generated(lang).into_iter().step_by(4))
            .collect();
        for (n, text) in texts.iter().enumerate() {
            let places = (1..text.len()).filter(|i| text.is_char_boundary(*i));
            for i in places.skip(n % 61).step_by(61) {
                let (before, after) = text.split_at(i);
                let without: String = after.chars().skip(1 + i % 5).collect();
                for src in [
                    before.to_string(),
                    format!("{before}{without}"),
                    format!("{before} ) {after}"),
                    format!("{before} = in {after}"),
                ] {
                    let tree = parsed(lang, &src);
                    if tree.root().has_error() && tree.nodes().is_some() {
                        all += 1;
                        read += usize::from(same(&lp.patterns, query, lang, &src));
                    }
                }
            }
        }
        assert!(all > 1000, "{lang:?}: {all}");
        assert!(
            read * 10 > all * 9,
            "{lang:?}: {read} of {all} read from the list"
        );
    }
}

#[test]
fn several_nodes_that_fit_one_part_match_as_with_the_cursor() {
    let (patterns, query) = read(
        Lang::Python,
        &[
            "(comparison_operator (identifier) @a (string) @b) @c",
            "(comparison_operator (identifier) @a (string) @b)",
            "(call arguments: (argument_list (identifier) @a (string) @b (identifier) @c))",
            "(call arguments: (argument_list (keyword_argument name: (_) @k value: (_) @v)))",
            "(argument_list . (_) . (string) @s)",
            "(argument_list (_) @x) @l",
            "(module (expression_statement (call) @c) @s)",
        ],
    );
    let patterns = patterns.unwrap();
    for src in [
        "a == b == 'x' == c == 'y'\n",
        "f(a, b, 'x', c, 'y', d, e)\n",
        "f(a, k=1, j=2, *b, **c)\nf(a, 'x')\nf('x', a, 'y')\nf()\n",
        "f(g(a, 'x', b), 'y', c, h(k=a == b == 'z'))\n",
    ] {
        assert!(same(&patterns, &query, Lang::Python, src), "{src}");
    }
}

#[test]
fn the_cursor_tells_where_the_two_could_differ() {
    // A second node that the captures do not tell from the first: tree-sitter drops one state.
    let (patterns, query) = read(Lang::Python, &["(argument_list (identifier) (string) @s)"]);
    let patterns = patterns.unwrap();
    assert!(same(&patterns, &query, Lang::Python, "f(a, 'x')\n"));
    assert!(!same(&patterns, &query, Lang::Python, "f(a, b, 'x')\n"));
    // A choice of kinds with a part after it.
    let (patterns, query) = read(
        Lang::Python,
        &["(argument_list [(identifier) (string)] @a (integer) @n)"],
    );
    let patterns = patterns.unwrap();
    assert!(same(
        &patterns,
        &query,
        Lang::Python,
        "f(a, 1)\nf('x', 1)\nf(1, a)\n"
    ));
    assert!(!same(&patterns, &query, Lang::Python, "f('x', a, 1)\n"));
}

#[test]
fn comments_anywhere_leave_the_matches_as_the_cursor_finds_them() {
    for lang in LANGS {
        let lp = catalog().patterns_for(lang).unwrap();
        let query = &catalog().queries_for(lang).unwrap().parts[0].query;
        let comments: &[&str] = if lang == Lang::Python {
            &["  # c\n", "\n# c\n", "\n    # c\n", " \\\n"]
        } else {
            &["/* c */", "// c\n"]
        };
        let (mut all, mut read) = (0, 0);
        for src in test_code::snippets(lang)
            .iter()
            .filter(|s| s.len() < 160)
            .step_by(4)
        {
            let at_a_token = |i: &usize| {
                let around = src.as_bytes().get(i - 1..i + 1).unwrap_or(b"aa");
                !around
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
            };
            for i in (1..src.len()).filter(|i| src.is_char_boundary(*i) && at_a_token(i)) {
                for comment in comments {
                    let src = format!("{}{comment}{}", &src[..i], &src[i..]);
                    if !parsed(lang, &src).root().has_error() {
                        all += 1;
                        read += usize::from(same(&lp.patterns, query, lang, &src));
                    }
                }
            }
        }
        assert!(all > 1000, "{lang:?}: {all}");
        // About nine of ten in Python. Which snippets the sample takes changes with every one that a
        // rule gets, and the share by a hundredth or two.
        assert!(
            read * 10 > all * 8,
            "{lang:?}: {read} of {all} read from the list"
        );
    }
}

#[test]
fn a_field_of_a_hidden_node_is_as_the_cursor_takes_it() {
    // The body of a `case` and that of a `do` are fields of hidden and of plain nodes, with several
    // nodes in one field, and comments next to them.
    let python = [
        "(class_definition body: (_) @b) @c",
        "(if_statement consequence: (_) @b) @c",
        "(if_statement consequence: (block) @b)",
        "(subscript subscript: (_) @s)",
        "(import_from_statement name: (_) @n)",
        "(subscript [\"[\" \"]\"] @a)",
    ];
    let script = [
        "(switch_case body: (_) @b) @c",
        "(switch_case body: (expression_statement) @b)",
        "(for_in_statement left: (_) @l right: (_) @r)",
        "(for_statement initializer: (_) @i condition: (_) @k)",
    ];
    let python_code = [
        "class A:\n    # c\n    x = 1\n    # d\n    y = 2\n",
        "class A: # c\n  # e\n    x = 1\n",
        "if a: # c\n    b\nif a: b; c # d\nif a:\n    # c\n\n    # d\n    pass\n# e\nelse:\n    d\n",
        "x[a, b, c:d]\nx[a, # c\n  b]\nfrom m import (a, # c\n  b, c)\n",
    ];
    let script_code = [
        "switch (a) { case 1: /* c */ b(); /* d */ c(); break; case 2: default: d(); e(); }",
        "for (const a /* c */ of /* d */ b) {} for (a in b, c) {}",
        "for (/* c */ let i = 0; /* d */ i < 1; /* e */ i++) {} for (a; b; c);",
    ];
    for (lang, texts, sources) in [
        (Lang::Python, &python[..], &python_code[..]),
        (Lang::JavaScript, &script[..], &script_code[..]),
        (Lang::Tsx, &script[..], &script_code[..]),
    ] {
        for text in texts {
            let (patterns, query) = read(lang, &[text]);
            let patterns = patterns.unwrap();
            for src in sources {
                assert!(!parsed(lang, src).root().has_error(), "{src}");
                same(&patterns, &query, lang, src);
            }
        }
    }
}

#[test]
fn a_comment_next_to_a_field_keeps_a_unit_on_the_list() {
    let texts = ["(binary_expression left: (_) @l right: (_) @r)"];
    let (patterns, query) = read(Lang::JavaScript, &texts);
    let patterns = patterns.unwrap();
    for src in [
        "a.b /* c */ || (c && /* d */ d) || // e\n e();",
        "/* c */ (a /* d */ + /* e */ b /* f */);",
    ] {
        assert!(same(&patterns, &query, Lang::JavaScript, src), "{src}");
    }
    // Several nodes in one field, and none of them hidden from the others.
    let texts = ["(subscript value: (_) @v subscript: (_) @s)"];
    let (patterns, query) = read(Lang::Python, &texts);
    let patterns = patterns.unwrap();
    assert!(same(
        &patterns,
        &query,
        Lang::Python,
        "x.y[a, (b), c]\nx[a, # c\n b]\n"
    ));
}

#[test]
fn the_cursor_tells_when_it_could_run_out_of_states() {
    let texts = [
        "(call function: (_) @f arguments: (argument_list (string) @s)) @c",
        "(call function: (_) @f) @c",
    ];
    let (patterns, query) = read(Lang::Python, &texts);
    let patterns = patterns.unwrap();
    let limit = 64;
    let mut read = 0;
    for depth in 1..80 {
        let src = format!("{}'x'{}\n", "f(".repeat(depth), ")".repeat(depth));
        let tree = parsed(Lang::Python, &src);
        let (expected, exceeded) = by_cursor(&query, &tree, &src, limit);
        if let Some(found) = by_list(&patterns, &tree, &src, limit as usize) {
            assert!(!exceeded, "{depth}");
            assert_eq!(found, expected, "{depth}");
            read += 1;
        }
    }
    assert!((4..60).contains(&read), "{read} depths read from the list");
}

#[test]
fn patterns_written_in_other_ways_have_no_such_form() {
    for text in [
        "(call (_)* @a)",
        "(call (_)? @a)",
        "(argument_list (string)+ @a)",
        "(argument_list (_) @a .)",
        "(_) @a",
        "(ERROR) @a",
        "(call !function) @a",
        "(call [(argument_list (string)) (identifier)] @a)",
        "((call) @a (call) @b)",
        "(expression) @a",
        "(call function: (_) @a (#not-eq? @a \"x\"))",
        "(call function: (_) @a arguments: (_) @b (#eq? @a @b))",
        "(argument_list _ @a)",
        "[(call) (string)] @a (string)",
    ] {
        let texts = [text.to_string()];
        assert!(Patterns::read(Lang::Python, &texts).is_none(), "{text}");
    }
}

#[test]
fn work_and_matches_are_bounded() {
    let (patterns, _) = read(
        Lang::Python,
        &["(comparison_operator (identifier) @a (string) @b)"],
    );
    let patterns = patterns.unwrap();
    // Every name waits for every string.
    let src = format!("{}{}'x'\n", "a == ".repeat(1500), "'x' == ".repeat(1500));
    let tree = parsed(Lang::Python, &src);
    assert!(by_list(&patterns, &tree, &src, MATCH_LIMIT as usize).is_none());
}
