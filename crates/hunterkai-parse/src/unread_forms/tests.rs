//! What the grammars do not read is read, and everything else keeps its meaning.

use hunterkai_core::{FileKind, Lang};
use tree_sitter::Parser;

use super::{ReadableCopy, Search, types};
use crate::{Parsed, language, parse, parse_file, span, text};

const TYPED: [Lang; 2] = [Lang::TypeScript, Lang::Tsx];
const MARKUP: [Lang; 2] = [Lang::JavaScript, Lang::Tsx];

/// Forms that leave an error in the first tree, and the kind and the text of a node that shows
/// how each is read then.
const TYPED_FORMS: [(&str, &str, &str); 11] = [
    (
        "const rows = await db.sql<Row[]>`select ${id}`;",
        "call_expression",
        "db.sql<Row[]>`select ${id}`",
    ),
    (
        "const Box = styled.div<{ $wide?: boolean; size: 'a' | \"b\" }>`\n  color: red;\n`;",
        "template_string",
        "`\n  color: red;\n`",
    ),
    (
        "const Box = styled(Base)<\n  // the state\n  { $open: boolean }\n>`a`;",
        "call_expression",
        "styled(Base)<\n  // the state\n  { $open: boolean }\n>`a`",
    ),
    (
        "tag<{ [K in keyof T]?: (a: A, ...b: B[]) => a is C }, `x${D}`, [a: E, F?]>`b`;",
        "call_expression",
        "tag<{ [K in keyof T]?: (a: A, ...b: B[]) => a is C }, `x${D}`, [a: E, F?]>`b`",
    ),
    (
        "a.b<{ c: Map<string, Set<D[]>>; }>`d`;",
        "member_expression",
        "a.b",
    ),
    (
        "const real = await original<typeof import(\"./a\")>();",
        "await_expression",
        "await original<typeof import(\"./a\")>()",
    ),
    (
        "load<import('./a').B<C>>();",
        "call_expression",
        "load<import('./a').B<C>>()",
    ),
    (
        "import(\"./a\").then<typeof import(\"./b\")>();",
        "call_expression",
        "import(\"./a\").then<typeof import(\"./b\")>()",
    ),
    (
        "use({ ...(await load<\n  typeof import(\"./a\")\n>()), b: 1 });",
        "spread_element",
        "...(await load<\n  typeof import(\"./a\")\n>())",
    ),
    (
        "const a = <T,>(b: T) => b; c<{ d: number }>`e`;",
        "arrow_function",
        "<T,>(b: T) => b",
    ),
    (
        "const \u{e9} = '\u{4f60}\u{597d}'; tag<{ \u{e9}: string }>`\u{1f600}`;",
        "template_string",
        "`\u{1f600}`",
    ),
];

const MARKUP_FORMS: [(&str, &str, &str); 12] = [
    ("a = <b>Save & close</b>;", "jsx_text", "Save & close"),
    (
        "a = <a href=\"/list?page=2&all=1\">b</a>;",
        "string",
        "\"/list?page=2&all=1\"",
    ),
    ("a = <a title='B &'>b</a>;", "string", "'B &'"),
    (
        "a = <p>Q&A: don't {b & c} & won't</p>;",
        "binary_expression",
        "b & c",
    ),
    (
        "a = <p>Terms &\n  Conditions (all) & more; {\"x\"} & `y`</p>;",
        "jsx_text",
        "Terms &\n  Conditions (all) & more; ",
    ),
    ("a = <p>a && b & c &= d</p>;", "jsx_text", "a && b & c &= d"),
    (
        "a = <p>a &amp; b & c &#38;&#x26;</p>;",
        "html_character_reference",
        "&amp;",
    ),
    (
        "a = <p>&amp &; &#; &#1234567; &</p>;",
        "jsx_text",
        "&amp &; &#; &#1234567; &",
    ),
    (
        "a = <C d={e => <f g=\"h&i\" />}>{/* & */}j & k</C>;",
        "jsx_self_closing_element",
        "<f g=\"h&i\" />",
    ),
    (
        "function A() {\n  if (a < b) return <></>;\n  return <ul>{c.map((d) => <li key={d}>{d} & `e`</li>)}</ul>;\n}",
        "arrow_function",
        "(d) => <li key={d}>{d} & `e`</li>",
    ),
    (
        "a = <b>\u{e9} & \u{4f60}\u{597d} \u{1f600}</b>;",
        "jsx_text",
        "\u{e9} & \u{4f60}\u{597d} \u{1f600}",
    ),
    (
        "const r = /[/\"'&]<b>/g, q = \"<b>&\", t = `<b> & ${a & b} '`; c = <b>d & e</b>;",
        "jsx_text",
        "d & e",
    ),
];

/// Code without any of the forms, with the signs that they are made of.
const TYPED_CODE: [&str; 16] = [
    "a = b & c;",
    "a = b&c&&d&e;",
    "a &= b & ~c;",
    "type A = B & C & { d: E };",
    "if (a < b && c > (d)) e();",
    "if (a < b && c > `d`) e();",
    "a = b < c || d > (e);",
    "a = b << c >> (d);",
    "a = b < c + d;\ne = f > (g);",
    "const a = new Map<string, Array<Record<string, B[]>>>();",
    "a<B>(c); a<B, C[]>(d); new E<F>(g); h?.<I>(j);",
    "@a(b) class C { @d.e(f) g: H; @(i(j)) k() {} }",
    "let a: typeof import(\"b\"); type C = import(\"d\").E; g = h as typeof import(\"i\");",
    "// a<B[]>`c` & d\n/* e<typeof import(\"f\")>() & */ g();",
    "a = 'b<C[]>`d`'; e = \"f & g<typeof import('h')>()\"; i = `j<K[]>(l) & ${m & n}`;",
    "a = /b<C[]>`d` & [/&]/g; e = f / g / h; i = (j) / k / l;",
];

const MARKUP_CODE: [&str; 9] = [
    "a = b & c;",
    "a = b&c&&d&e;",
    "a &= b & ~c;",
    "if (a < b && c > (d)) e();",
    "for (i = 0; i<n; i++) a = b >> (c);",
    "// <a> & b\n/* <a> & b */ g();",
    "a = '<b> & c'; e = \"<b> & c\"; i = `<b> & c ${m & n} </b>`;",
    "a = /<b> & [/&]/g; e = f / g / h; i = (j) / k / l;",
    "a = <b c=\"d &amp; e\">&nbsp;f &#38; g</b>;",
];

fn first_tree_has_error(lang: Lang, source: &str) -> bool {
    let mut parser = Parser::new();
    parser.set_language(&language(lang)).unwrap();
    parser.parse(source, None).unwrap().root_node().has_error()
}

/// The first node of this kind and this text.
fn holds(parsed: &Parsed, source: &str, kind: &str, wanted: &str) -> bool {
    let mut nodes = vec![parsed.root()];
    while let Some(node) = nodes.pop() {
        if node.kind() == kind && text(&node, source.as_bytes()) == wanted {
            return true;
        }
        nodes.extend((0..).map_while(|i| node.child(i)));
    }
    false
}

/// The kinds, the fields and the texts of the nodes that begin in a range of the source, with the
/// place of each from the start of the range.
fn nodes_in(parsed: &Parsed, source: &str, from: usize, to: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut nodes = vec![(parsed.root(), 0)];
    while let Some((node, depth)) = nodes.pop() {
        if depth > 0 && node.start_byte() >= from && node.end_byte() <= to {
            let words = text(&node, source.as_bytes());
            let start = node.start_byte() - from;
            out.push(format!("{depth} {start} {} {words}", node.kind()));
        }
        let children = (0..).map_while(|i| node.child(i));
        nodes.extend(children.map(|child| (child, depth + 1)));
    }
    out
}

#[test]
fn forms_that_a_grammar_does_not_read_are_read() {
    let typed = TYPED.map(|lang| (lang, &TYPED_FORMS[..]));
    let markup = MARKUP.map(|lang| (lang, &MARKUP_FORMS[..]));
    for (lang, forms) in typed.into_iter().chain(markup) {
        for (source, kind, wanted) in forms {
            for source in [source.to_string(), source.replace('\n', "\r\n")] {
                let wanted = match source.contains('\r') {
                    true => wanted.replace('\n', "\r\n"),
                    false => wanted.to_string(),
                };
                assert!(first_tree_has_error(lang, &source), "{lang:?}: {source}");
                let parsed = parse(lang, source.as_bytes(), 512).unwrap();
                assert!(!parsed.is_partial(), "{lang:?}: {source}");
                assert!(
                    holds(&parsed, &source, kind, &wanted),
                    "{lang:?}: no {kind} {wanted} in {source}"
                );
            }
        }
    }
}

#[test]
fn other_code_beside_a_form_is_read_as_it_is_alone() {
    let typed = TYPED.map(|lang| (lang, &TYPED_CODE[..], "x<Y[]>`z`;"));
    let markup = MARKUP.map(|lang| (lang, &MARKUP_CODE[..], "x = <y>z & z</y>;"));
    for (lang, code, form) in typed.into_iter().chain(markup) {
        for code in code {
            for break_ in ["\n", "\r\n"] {
                let code = code.replace('\n', break_);
                let alone = parse(lang, code.as_bytes(), 512).unwrap();
                assert!(!first_tree_has_error(lang, &code), "{lang:?}: {code}");
                let expected = nodes_in(&alone, &code, 0, code.len());
                assert!(expected.len() > 2);
                // Before it, after it and on both sides.
                for (before, after) in [("", form), (form, ""), (form, form)] {
                    let source = format!("{before}{break_}{code}{break_}{after}");
                    assert!(first_tree_has_error(lang, &source), "{lang:?}: {source}");
                    let parsed = parse(lang, source.as_bytes(), 512).unwrap();
                    assert!(!parsed.is_partial(), "{lang:?}: {source}");
                    let from = before.len() + break_.len();
                    let found = nodes_in(&parsed, &source, from, from + code.len());
                    assert_eq!(found, expected, "{lang:?}: {source}");
                }
            }
        }
    }
}

#[test]
fn a_unit_without_an_error_is_read_once() {
    // The grammar takes these type arguments for two comparisons.
    let source = "a = sql<Row>`b`;";
    let parsed = parse(Lang::TypeScript, source.as_bytes(), 512).unwrap();
    assert!(!parsed.is_partial());
    assert!(holds(&parsed, source, "binary_expression", "sql<Row>`b`"));
    let source = "a = load<typeof import(\"./b\")>(\"c\");";
    let parsed = parse(Lang::TypeScript, source.as_bytes(), 512).unwrap();
    assert!(!parsed.is_partial());
    let comparisons = "load<typeof import(\"./b\")>(\"c\")";
    assert!(holds(&parsed, source, "binary_expression", comparisons));
    // And it takes the second line for a part of the type.
    let source = "const a = b as typeof f\n(c(d));";
    let parsed = parse(Lang::TypeScript, source.as_bytes(), 512).unwrap();
    assert!(!parsed.is_partial());
    assert!(holds(&parsed, source, "type_query", "typeof f\n(c(d))"));
    // Beside a form that is an error they are what they are in TypeScript.
    let source = "a = sql<Row>`b`; c = sql<Row[]>`d`;";
    let parsed = parse(Lang::TypeScript, source.as_bytes(), 512).unwrap();
    assert!(!parsed.is_partial());
    assert!(holds(&parsed, source, "call_expression", "sql<Row>`b`"));
}

#[test]
fn javascript_has_no_type_arguments() {
    let source = "a = b<C>`d` & e<f>(g); h = <i>j & k</i>;";
    let parsed = parse(Lang::JavaScript, source.as_bytes(), 512).unwrap();
    assert!(!parsed.is_partial());
    let comparisons = "b<C>`d` & e<f>(g)";
    assert!(holds(&parsed, source, "binary_expression", comparisons));
    assert!(holds(&parsed, source, "binary_expression", "b<C>`d`"));
    assert!(holds(&parsed, source, "binary_expression", "e<f>(g)"));
    assert!(!holds(&parsed, source, "call_expression", "b<C>`d`"));
}

#[test]
fn an_operator_that_is_taken_for_text_costs_the_second_tree() {
    // `{} <b> c & d` is two comparisons, and the search takes it for an element.
    let operator = "a = {} <b> c & d;";
    for lang in MARKUP {
        let source = format!("x = <y>z & z</y>;\n{operator}");
        let places = Search::places(lang, source.as_bytes(), 0).unwrap();
        assert_eq!(places.ampersands.len(), 2);
        let parsed = parse(lang, source.as_bytes(), 512).unwrap();
        assert!(parsed.is_partial(), "{lang:?}");
        // The code is read as before.
        assert!(holds(&parsed, &source, "&", "&"), "{lang:?}");
    }
}

#[test]
fn the_character_for_a_bare_ampersand_is_an_error_in_code() {
    let code = [
        "a = b \u{1} c;",
        "a = b\u{1}c;",
        "a\u{1} = b;",
        "a = b;\u{1}",
    ];
    for lang in [Lang::JavaScript, Lang::TypeScript, Lang::Tsx] {
        for source in code {
            assert!(first_tree_has_error(lang, source), "{lang:?}: {source:?}");
        }
        assert!(!first_tree_has_error(lang, "a = '\u{1}'; // \u{1}"));
    }
    assert!(first_tree_has_error(
        Lang::TypeScript,
        "type A = B \u{1} C;"
    ));
}

/// The copy of a text with these places, whatever stands there.
fn copy_with(source: &str, places: &[&str]) -> ReadableCopy {
    let mut copied = source.as_bytes().to_vec();
    let places = places.iter().map(|place| {
        let at = source.find(place).unwrap();
        copied[at..at + place.len()].fill(b' ');
        at..at + place.len()
    });
    ReadableCopy {
        type_arguments: places.collect(),
        strings: Vec::new(),
        text: copied,
    }
}

/// Does the tree of the text fit when these places are taken for type arguments?
fn fits(source: &str, places: &[&str]) -> bool {
    let copy = copy_with(source, places);
    let mut parser = Parser::new();
    parser.set_language(&language(Lang::TypeScript)).unwrap();
    let tree = parser.parse(&copy.text, None).unwrap();
    assert!(!tree.root_node().has_error(), "{source}");
    copy.fits(&tree)
}

#[test]
fn type_arguments_stand_between_what_is_called_and_its_arguments() {
    assert!(fits(
        "a<B>(c); a.d<E>`f`; new G<H>(i);",
        &["<B>", "<E>", "<H>"]
    ));
    assert!(fits("a<B>(c)<D>(e);", &["<B>", "<D>"]));
    assert!(fits("f(a /* b */<C>/* d */ (e));", &["<C>"]));
    // Spaces are no error in these places.
    assert!(!fits("a = \"b<\" , c = \">(d\";", &["<\" , c = \">"]));
    assert!(!fits("/* a<\"*/\", b>(c); /* d */", &["<\"*/\", b>"]));
    assert!(!fits("a = `b<C>(d)`;", &["<C>"]));
    assert!(!fits("// a<B>(c)\n", &["<B>"]));
    assert!(!fits("a = b as C<D>\n(e);", &["<D>"]));
    assert!(!fits("function a<B>(c) {}", &["<B>"]));
    assert!(!fits("a<B>(c); d = e<F>;", &["<B>", "<F>"]));
    // This one is in the type arguments of the call.
    assert!(!fits("a<B<C>>(d);", &["<C>"]));
    assert!(fits(
        "a = typeof b<C>(d); import.meta.e<F>(g); import(\"h\").i<J>(k);",
        &["<C>", "<F>", "<J>"]
    ));
    assert!(fits(
        "@a<B>(c) class D { @e.f<G>(h) i; @(j<K>(l)) m; }",
        &["<B>", "<G>", "<K>"]
    ));
}

#[test]
fn a_tree_with_a_call_in_a_type_does_not_fit() {
    // With the type arguments before the call, in it, and at another place.
    for ty in ["typeof b", "typeof b.c", "import(\"b\").C"] {
        let source = format!("a = d as {ty}<E>\n(f);");
        assert!(!fits(&source, &["<E>"]), "{source}");
        let source = format!("a = d as {ty}\n(e<F>(g));");
        assert!(!fits(&source, &["<F>"]), "{source}");
        let source = format!("e<F>(g); a = d as {ty}\n(h);");
        assert!(!fits(&source, &["<F>"]), "{source}");
        let source = format!("e<F>(g); a = d as {ty}\n(h).i;");
        assert!(!fits(&source, &["<F>"]), "{source}");
        let source = format!("a = d as {ty};\n(e<F>(g));");
        assert!(fits(&source, &["<F>"]), "{source}");
    }
    assert!(!fits("a<typeof b<C>(d)>(e);", &["<C>"]));
    // What begins an import type is no call.
    assert!(fits(
        "a<B>(c); let d: typeof import(\"e\"), f: import(\"g\", { with: { h: \"i\" } }).J;",
        &["<B>"]
    ));
}

/// A type, and then a line that begins with a bracket. TypeScript ends the statement between the
/// two, and the bracket holds code.
const TYPES_BEFORE_A_BRACKET: [&str; 19] = [
    "const a = b as typeof f<import(\"./t\").T>\n(c(d));",
    "const a = b as typeof f.g<import(\"./t\").T>\n(c(d));",
    "const a = b satisfies typeof f<import(\"./t\").T>\n(c(d));",
    "const a = b as E | typeof f<import(\"./t\").T>\n(c(d));",
    "const a = b as () => typeof f<import(\"./t\").T>\n(c(d));",
    "let a: typeof f<import(\"./t\").T> /* e */\n(c(d));",
    "type A = typeof f<import(\"./t\").T>\n(c(d));",
    "const a = b as import(\"./e\").E<import(\"./t\").T>\n(c(d));",
    "const a = b as E | import(\"./e\").E<import(\"./t\").T>\n(c(d));",
    "let a: import(\"./e\").E<import(\"./t\").T>\n(c(d));",
    "type A = import(\"./e\").E.F<import(\"./t\").T>\n(c(d));",
    "const a = b as typeof f\n(c(d));",
    "const a = b as typeof f\n(g<import(\"./t\").T>(c(d)));",
    "const a = b as typeof f\n[\"g\"].h(c(d));",
    "const a = b as import(\"./e\").E\n(c(d));",
    "const a = b as import(\"./e\").E\n(g<import(\"./t\").T>(c(d)));",
    "let a: import(\"./e\").E\n(c(d));",
    "const a = b as typeof import(\"./e\")\n(c(d));",
    // Two comparisons: `typeof` is an operator here.
    "a = b < typeof f<import(\"./t\").T>(c(d)) > (e);",
];

/// Is this text a call, and no part of a type?
fn is_called(parsed: &Parsed, source: &str, wanted: &str) -> bool {
    let mut nodes = vec![parsed.root()];
    while let Some(node) = nodes.pop() {
        if node.kind() == "call_expression" && text(&node, source.as_bytes()) == wanted {
            return true;
        }
        // The grammar gives a call in a type the names that one in code has.
        let is_type = node.kind() == "type_query" || {
            let callee = node.child_by_field_name("function");
            callee.is_some_and(|f| text(&f, source.as_bytes()).starts_with("import("))
        };
        if !is_type {
            nodes.extend((0..).map_while(|i| node.child(i)));
        }
    }
    false
}

#[test]
fn code_behind_a_type_is_no_part_of_it() {
    let mut lost = Vec::new();
    for lang in TYPED {
        let mut forms = vec!["g<A[]>`x`;", "h<typeof import(\"./h\")>();"];
        if lang == Lang::Tsx {
            forms.push("i = <j>k & l</j>;");
        }
        for code in TYPES_BEFORE_A_BRACKET {
            for form in &forms {
                for source in [format!("{code}\n{form}\n"), format!("{form}\n{code}\n")] {
                    assert!(first_tree_has_error(lang, &source), "{lang:?}: {source}");
                    let parsed = parse(lang, source.as_bytes(), 512).unwrap();
                    if !parsed.is_partial() && !is_called(&parsed, &source, "c(d)") {
                        lost.push((lang, source));
                    }
                }
            }
        }
    }
    assert!(lost.is_empty(), "{lost:#?}");
}

#[test]
fn a_call_with_an_import_type_is_read_wherever_it_stands() {
    for lang in TYPED {
        for (code, call) in [
            (
                "a = f<import(\"./t\").T>\n(c(d));",
                "f<import(\"./t\").T>\n(c(d))",
            ),
            (
                "a = typeof f<import(\"./t\").T> /* b */ (c(d));",
                "f<import(\"./t\").T> /* b */ (c(d))",
            ),
            (
                "a = import.meta.b<typeof import(\"./t\")>(c(d));",
                "import.meta.b<typeof import(\"./t\")>(c(d))",
            ),
            (
                "a = f<A>(b)<import(\"./t\").T>(c(d)) as typeof e;",
                "f<A>(b)<import(\"./t\").T>(c(d))",
            ),
        ] {
            let source = format!("{code}\ng<A[]>`x`;\n");
            assert!(first_tree_has_error(lang, &source), "{lang:?}: {source}");
            let parsed = parse(lang, source.as_bytes(), 512).unwrap();
            assert!(!parsed.is_partial(), "{lang:?}: {source}");
            for wanted in [call, "c(d)"] {
                assert!(is_called(&parsed, &source, wanted), "{lang:?}: {source}");
            }
        }
    }
}

fn list(source: &str) -> Option<types::Arguments> {
    types::arguments(source.as_bytes(), 0, &mut 1000)
}

#[test]
fn a_list_of_types_is_read_whole() {
    for source in [
        "<A>",
        "<A, B.C, D[]>",
        "< A , >",
        "<A<B<C>>>",
        "<A | B & C>",
        "<| A | B>",
        "<'a' | \"b\\\"\" | 1 | -2.5 | 3n | null | this>",
        "<{}>",
        "<{ a: A; b?: B, readonly 'c': C\n d: D\n }>",
        "<{ get a(): A; set a(b: A); e(f: F, ...g: G[]): void; new (h: H): I; <J>(k: J): J }>",
        "<{ [a: string]: A; [b.c]: C }>",
        "<{ -readonly [A in keyof B as `c${A}`]-?: B[A] }>",
        "<{ readonly: A; get: B; new: C }>",
        "<[A, b?: B, ...C[]]>",
        "<() => void>",
        "<(a: A, { b, c }: B, [d]: D, ...e: E) => a is F>",
        "<<A extends B = C>(a: A) => asserts a is D>",
        "<new (...a: any[]) => A>",
        "<abstract new () => A>",
        "<(A | B)[]>",
        "<(typeof a)[number]>",
        "<typeof a.b<C>>",
        "<typeof import(\"./a\")>",
        "<import('./a', { with: { b: 'c' } }).B[]>",
        "<A extends (infer B)[] ? B : never>",
        "<keyof A, readonly B[], unique symbol>",
        "<`a${B | C}\\`d`>",
        "< // a > b\n A /* c > */ >",
        "<\u{e9}\u{4f60}>",
    ] {
        assert_eq!(list(source).map(|l| l.end), Some(source.len()), "{source}");
    }
    let before = |source: &str| list(source).unwrap().before;
    assert_eq!(before("<A> /* b */\n // c\n `d`"), Some(b'`'));
    assert_eq!(before("<A>(b)"), Some(b'('));
    assert_eq!(before("<A>>(b)"), Some(b'>'));
    assert_eq!(before("<A>"), None);
    let has_import = |source: &str| list(source).unwrap().has_import;
    assert!(has_import("<A, { b: typeof import(\"./b\") }>"));
    assert!(!has_import("<{ import: A }, 'import(\"b\")'>"));
}

#[test]
fn comments_in_type_arguments_stay() {
    let comments = ["// a & b > c", "/* 'd' */", "/*e\n*/", "// f"];
    let [a, d, e, f] = comments;
    for break_ in ["\n", "\r\n"] {
        let source = format!(
            "x = g{d}<{a}\n  H[],{d} {{ i: '// j' }}{e}\n>{f}\n`k`; load<{e}typeof import('l'){a}\n>();"
        )
        .replace('\n', break_);
        assert!(first_tree_has_error(Lang::TypeScript, &source));
        let parsed = parse(Lang::TypeScript, source.as_bytes(), 512).unwrap();
        assert!(!parsed.is_partial(), "{source}");
        for comment in comments {
            let comment = comment.replace('\n', break_);
            assert!(holds(&parsed, &source, "comment", &comment), "{comment}");
        }
        assert!(!holds(&parsed, &source, "comment", "// j"));
        assert!(holds(&parsed, &source, "template_string", "`k`"));
    }
    let code = |source: &str| -> String {
        let list = list(source).unwrap();
        list.code.into_iter().map(|part| &source[part]).collect()
    };
    assert_eq!(code("</* a */b, // c\n d>/* e */(f)"), "<b, \n d>");
    assert_eq!(code("<a>"), "<a>");
}

#[test]
fn strings_in_type_arguments_are_given_beside_the_tree() {
    let outside = |source: &str| -> Vec<String> {
        let parsed = parse(Lang::TypeScript, source.as_bytes(), 512).unwrap();
        let strings = parsed.strings_outside_tree.iter();
        strings
            .map(|s| source[s.start as usize..s.end as usize].to_string())
            .collect()
    };
    let list = "<{ 'a b': \"c\\\"d\", e: '' }[], `f${'g'}h`, /* 'i' */ typeof import('./j')>";
    let source = format!("k{list}`l`; m<'n'>(o); p = 'q';");
    let expected = ["a b", "c\\\"d", "", "g", "f${'g'}h", "./j"];
    assert_eq!(outside(&source), expected);
    assert_eq!(
        outside(&format!("r = 's'; {source}{source}")),
        [expected, expected].concat()
    );
    // The first tree holds every string of its unit.
    assert!(outside(&format!("{source} t = ;")).is_empty());
    assert!(outside("k<'a'>(b); c<'d'>`e`;").is_empty());
}

#[test]
fn an_expression_that_is_no_type_is_no_list_of_types() {
    for expression in [
        "a && b",
        "a || b",
        "a ?? b",
        "a + b",
        "a - 1",
        "-a",
        "!a",
        "a!",
        "a * b",
        "a = b",
        "a == b",
        "a => b",
        "async (a) => b",
        "a ? b : c",
        "(a ? b : c)",
        "[a ? b : c]",
        "a(b)",
        "a.b(c)",
        "a[b + c]",
        "a[b](c)",
        "a\n[b]",
        "a?.b",
        "(a, b)",
        "(a + b)",
        "()",
        "new a",
        "new\u{a0}a",
        "new a()",
        "new (a)",
        "new.target",
        "import.meta",
        "import(a)",
        "typeof (a)",
        "typeof a()",
        "void 0",
        "delete a.b",
        "a in b",
        "a instanceof b",
        "a as b",
        "function () {}",
        "class {}",
        "/a/",
        "`a${b + c}`",
        "`a`.b",
        "{ ...a }",
        "{ a: b + c }",
        "{ a: b(c) }",
        "{ a: b, c() { d } }",
        "{ a() {} }",
        "{ get a() { return b } }",
        "{ [a + b]: c }",
        "{ a: 1 b: 2 }",
        "",
        "a,, b",
        "a b",
        "'a",
    ] {
        let source = format!("<{expression}>(z)");
        assert!(list(&source).is_none(), "{source}");
    }
}

#[test]
fn deep_and_long_lists_end_the_search() {
    // Deeper than any type that is written.
    let deep = |n: usize| format!("{}{}", "<A".repeat(n), ">".repeat(n));
    assert!(list(&deep(30)).is_some());
    assert!(list(&deep(100)).is_none());
    let brackets = format!("<{}A{}>", "(".repeat(5000), ")".repeat(5000));
    let mut steps = usize::MAX;
    assert!(types::arguments(brackets.as_bytes(), 0, &mut steps).is_none());

    // Each `<` begins a list that is read up to the 64th one after it, and each `/` a regular
    // expression that is read up to the end of the line.
    let lists = format!("a{}", "<[b, b, b, b, b, b, b, b, a".repeat(20_000));
    assert!(Search::places(Lang::TypeScript, lists.as_bytes(), 0).is_none());
    let expressions = "= /[".repeat(100_000);
    assert!(Search::places(Lang::JavaScript, expressions.as_bytes(), 0).is_none());
}

#[test]
fn a_script_block_keeps_the_positions_of_its_file() {
    let source = "<template><p title=\"a & b\">c & d</p></template>\r\n\
                  <script lang=\"tsx\">\r\nconst a = b & c;\r\n\
                  const d = tag<{\r\n  e: string\r\n}>`f`; const g = <h>i & j</h>;\r\n</script>\r\n<p>k & l</p>\r\n";
    let units = parse_file(FileKind::Vue, source.as_bytes(), 512).unwrap();
    let [unit] = &units[..] else {
        panic!("one script block");
    };
    assert!(!unit.is_partial());
    let last = unit.root().named_child(2).unwrap();
    assert_eq!(text(&last, source.as_bytes()), "const g = <h>i & j</h>;");
    let place = span(&last);
    assert_eq!((place.start_line, place.start_col), (6, 8));
    assert!(holds(unit, source, "binary_expression", "b & c"));
    assert!(holds(unit, source, "jsx_text", "i & j"));
}

#[test]
fn a_unit_that_is_cut_off_keeps_its_first_tree() {
    // A tag of a tag of a tag: deeper than the limit once it is read.
    let source = format!("a{};", "<b[]>`c`".repeat(100));
    let shallow = parse(Lang::TypeScript, source.as_bytes(), 64).unwrap();
    assert!(!shallow.error_ranges.is_empty());
    let deep = parse(Lang::TypeScript, source.as_bytes(), 512).unwrap();
    assert!(!deep.is_partial());
}

#[test]
fn broken_code_stays_partial() {
    for source in [
        "const a = <b>c & d</b>; const e = ;",
        "tag<{ a: b }>`c`; function () {",
        "a = <b>c & d;",
        "a = sql<Row[>`b`;",
        "a = sql<Row[]>`b;",
        "load<typeof import(\"./a\">();",
    ] {
        let parsed = parse(Lang::Tsx, source.as_bytes(), 512).unwrap();
        assert!(!parsed.error_ranges.is_empty(), "{source}");
    }
    // Python has none of the forms.
    let parsed = parse(Lang::Python, b"a = b<C[]>`d`\n", 512).unwrap();
    assert!(!parsed.error_ranges.is_empty());
}
