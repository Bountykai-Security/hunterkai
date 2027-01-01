//! Every answer of a list is compared with that of tree-sitter.

use hunterkai_core::Lang;

use super::{MAX_DEPTH, MAX_NODES, Names, Node, Of, Place};
use crate::{ParseLimits, Parsed, parse, parse_ranges};

const LANGS: [Lang; 4] = [Lang::Python, Lang::JavaScript, Lang::TypeScript, Lang::Tsx];

const PYTHON: &str = "import os.path, json as j\nfrom a.b import (c, # d\n d as e)\nfrom . import *\n\
@dec  # f\nclass A(B, metaclass=C):  # g\n    x: int = 1\n    @property\n    # h\n    def m(self, *a, k=2, **o) -> C:  # i\n        \
def inner():\n            nonlocal x\n            return x  # c\n        \
return lambda q=1: (q, inner)\n\
(a, [b, *c]), d.e = v\nfor i, (j, k) in items:  # l\n    z += i\nelse:  # m\n    pass\nif (n := g()) > 1: # n\n    # o\n    pass\n\
elif x: # p\n    pass\nwith open(p) as fh, lock:\n    s = 'a' 'b' + \"c\" + f'{d!r:>{w}}e' 'é' b'\\x00'\n\
try:\n    pass\nexcept E as err:\n    raise\nfinally:\n    pass\nw = [y for y in ys if y]\ndel a\nasync def h(): await g()\n\
match v:\n    case [1, B(c=d), {'k': r, **s}] if t:  # q\n        print >> a, b\n    case _: pass\nassert a, b\ntype T = int\n";
const SCRIPT: &str = "import x, { y as z, w } from 'm'; import * as ns from \"n\";\n\
const q = require('fs'), { a, b: { c }, ...r } = q.p, [d, , e = 1] = q; // s\n\
export default class K extends L { /* t */ static s = 1; #t = () => this.s; get g() { return 'a' + `b${/* u */ 1}` + \"c\"; } }\n\
var u = function* gen(i, { j }, [k], l = 2, ...m) /* v */ { for (const o /* w */ of i) { yield o; } for (n in j) {} return u; };\n\
label: while (a) { try { await a?.b?.(c); } catch (err) { throw err; } finally {} }\n\
({ v, w: 1, ['x']: 2, m() { return v; }, async *n() {} });\nif (a) b = c => ({ d }); /* x */ else /* y */ { do { a++; /* z */ b() } while (c) }\n\
switch (a) { case /* c */ 1: b(); /* d */ c(); break; default: d() }\nfor (let i = 0, /* e */ j; i < 1; i++, j--) ;\nnew A(/r[/]x/g, a ? b : c, 'é', -a ** 2)\n";
const TYPED: &str = "import type { T } from './t'; import r = require('r');\n\
abstract class P<T extends U = V> { constructor(private readonly o?: O, public p: string = 'q') {} abstract f(): void; }\n\
function g(this: P, a?: number, /* a */ b: string = 'c'): asserts a is number { return a as any; }\n\
enum E { A = 'x', B }\nnamespace N { export const k = <T,>(t: T) => t; }\n\
interface I { (a: /* b */ string): void; [k: string]: Q<R>; m?(): typeof x; }\ntype M = { readonly [K in keyof T]?: T[K] } | `a${B}`;\n";
const MARKUP: &str = "const m = <A b='c' {...d} e={/* f */ g}>t &amp; {h} <i.j /> {/* k */}</A>;\n";

fn sources(lang: Lang) -> Vec<String> {
    let code = match lang {
        Lang::Python => PYTHON.to_string(),
        Lang::JavaScript => format!("{SCRIPT}{MARKUP}"),
        Lang::TypeScript => format!("{TYPED}{SCRIPT}"),
        Lang::Tsx => format!("{MARKUP}{TYPED}{SCRIPT}"),
    };
    let mut out: Vec<String> = Vec::new();
    // Whole, and three lines at a time, these also broken off or without a piece of text at many
    // places: code with error nodes and missing ones too.
    let lines: Vec<&str> = code.split_inclusive('\n').collect();
    for few in lines.windows(3).step_by(2) {
        let few = few.concat();
        for (i, _) in few.char_indices().step_by(3) {
            out.push(few[..i].to_string());
            let after = few[i..].char_indices().nth(1 + i % 7);
            if let Some((n, _)) = after {
                out.push(format!("{}{}", &few[..i], &few[i + n..]));
            }
        }
        out.push(few);
    }
    out.push(code);
    out.push(String::new());
    out.push("\n\n  # a\n".to_string());
    out
}

/// Compare every answer of the list with that of the tree. Returns how many nodes there were.
fn compare(parsed: &Parsed, what: &str) -> Place {
    let Some(list) = parsed.nodes() else {
        return 0;
    };
    let names = Names::of(parsed.lang);
    let mut cursor = parsed.tree().walk();
    let mut listed_cursor = parsed.root().walk();
    let mut at: Place = 0;
    let same = |listed: Option<Node<'_>>, told: Option<tree_sitter::Node<'_>>, asked: &str| {
        let ids = (listed.map(|n| n.id()), told.map(|n| n.id()));
        assert_eq!(ids.0, ids.1, "{asked}: {told:?} in {what}");
    };
    loop {
        let told = cursor.node();
        let node = listed_cursor.node();
        let Of::List(_, place) = node.0 else {
            panic!("a node of the tree among those of the list");
        };
        assert_eq!(place, at, "{what}");
        assert_eq!(list.node(at), Some(node));
        assert_eq!(list.in_tree(at).id(), told.id());
        assert_eq!(parsed.node(told), Some(node));
        assert_eq!(format!("{node:?}"), format!("{told:?}"), "{what}");
        let numbers =
            |a: usize, b: usize, asked: &str| assert_eq!(a, b, "{asked} of {told:?} in {what}");
        numbers(node.id(), told.id(), "id");
        numbers(node.kind_id().into(), told.kind_id().into(), "kind");
        numbers(node.start_byte(), told.start_byte(), "start");
        numbers(node.end_byte(), told.end_byte(), "end");
        numbers(node.child_count(), told.child_count() as usize, "children");
        numbers(
            node.named_child_count(),
            told.named_child_count(),
            "named children",
        );
        let flags = [
            (node.is_named(), told.is_named()),
            (node.is_extra(), told.is_extra()),
            (node.is_error(), told.is_error()),
            (node.is_missing(), told.is_missing()),
            (node.has_error(), told.has_error()),
        ];
        assert!(flags.iter().all(|(a, b)| a == b), "{told:?} in {what}");
        assert_eq!(
            listed_cursor.field_id(),
            cursor.field_id().map(|id| id.get())
        );
        assert_eq!(listed_cursor.field_name(), cursor.field_name());
        same(node.parent(), told.parent(), "parent");
        same(
            node.prev_named_sibling(),
            told.prev_named_sibling(),
            "before",
        );
        for i in [0, 1, 2, 70] {
            same(node.child(i), told.child(i), "child");
            same(node.named_child(i), told.named_child(i), "named child");
        }
        let (mut a, mut b) = (node.walk(), told.walk());
        let children: Vec<usize> = node.children(&mut a).map(|n| n.id()).collect();
        assert!(told.children(&mut b).map(|n| n.id()).eq(children));
        let children: Vec<usize> = node.named_children(&mut a).map(|n| n.id()).collect();
        assert!(told.named_children(&mut b).map(|n| n.id()).eq(children));
        for name in names.fields.iter().filter(|n| !n.is_empty()) {
            let asked = format!("{name} of {told:?}");
            same(
                node.child_by_field_name(name),
                told.child_by_field_name(name),
                &asked,
            );
            let children: Vec<usize> = node
                .children_by_field_name(name, &mut a)
                .map(|n| n.id())
                .collect();
            assert!(
                told.children_by_field_name(name, &mut b)
                    .map(|n| n.id())
                    .eq(children)
            );
        }
        assert!(node.child_by_field_name("no such field").is_none());
        // Ranges at and across the node, as the readers ask for them.
        let (from, to) = (told.start_byte(), told.end_byte());
        for (from, to) in [
            (from, to),
            (from, from + 1),
            (from, from),
            (from.saturating_sub(1), to),
        ] {
            let (root, tree) = (parsed.root(), parsed.tree().root_node());
            let found = root.descendant_for_byte_range(from, to);
            same(found, tree.descendant_for_byte_range(from, to), "range");
            let found = root.named_descendant_for_byte_range(from, to);
            same(
                found,
                tree.named_descendant_for_byte_range(from, to),
                "named range",
            );
            let found = node.descendant_for_byte_range(from, to);
            same(
                found,
                told.descendant_for_byte_range(from, to),
                "range below",
            );
        }
        at += 1;
        let down = cursor.goto_first_child();
        assert_eq!(listed_cursor.goto_first_child(), down);
        if down {
            continue;
        }
        loop {
            let next = cursor.goto_next_sibling();
            assert_eq!(listed_cursor.goto_next_sibling(), next);
            if next {
                break;
            }
            let up = cursor.goto_parent();
            assert_eq!(listed_cursor.goto_parent(), up);
            if !up {
                assert_eq!(at, list.len());
                return at;
            }
        }
    }
}

#[test]
fn a_list_says_what_the_tree_says() {
    for lang in LANGS {
        let sources = sources(lang);
        let mut listed = 0;
        for src in &sources {
            let parsed = parse(lang, src.as_bytes(), 512).unwrap();
            listed += usize::from(compare(&parsed, src) > 0);
        }
        // Not those with a node that the parser made up.
        assert!(
            listed * 2 > sources.len(),
            "{lang:?}: {listed} of {}",
            sources.len()
        );
    }
}

#[test]
fn a_block_of_a_file_has_the_positions_of_the_file() {
    let limits = ParseLimits::depth(512);
    let markup = "<a>\n é</a> <script>";
    for code in [
        "\nconst a = `b\n${c}` // d\n",
        " f({ a, /* b */ c }); ",
        "",
        "\n",
    ] {
        let src = format!("{markup}{code}</script>\n");
        let range = hunterkai_core::ByteRange {
            start: markup.len() as u32,
            end: (markup.len() + code.len()) as u32,
        };
        let parsed = parse_ranges(Lang::TypeScript, src.as_bytes(), Some(range), &limits).unwrap();
        assert!(compare(&parsed, &src) > 0);
    }
}

#[test]
fn nodes_with_many_children_say_what_the_tree_says() {
    for n in [62, 63, 64, 65, 66, 200] {
        let items = "a, /* b */ ".repeat(n);
        let cases = "case 1: a(); ".repeat(n);
        let src = format!("f([{items}]); switch (x) {{ {cases} }}\n");
        let parsed = parse(Lang::JavaScript, src.as_bytes(), 512).unwrap();
        assert!(compare(&parsed, "many children") > 0);
        let elifs = "elif b:\n  pass\n".repeat(n);
        let src = format!(
            "if a:\n  pass\n{elifs}else:\n  pass\nprint({})\n",
            "a, ".repeat(n)
        );
        let parsed = parse(Lang::Python, src.as_bytes(), 512).unwrap();
        assert!(compare(&parsed, "many children") > 0);
    }
}

#[test]
fn units_past_the_bounds_have_no_list() {
    let deep = |n: usize| format!("{}1{}\n", "[".repeat(n), "]".repeat(n));
    let listed = |src: &str| {
        let parsed = parse(Lang::Python, src.as_bytes(), 512).unwrap();
        parsed.nodes().is_some()
    };
    // A list in a list is one level, and three stand around the outermost one.
    assert!(listed(&deep(MAX_DEPTH - 8)));
    assert!(!listed(&deep(MAX_DEPTH + 8)));
    // Two nodes for each element, the number and its comma.
    let wide = |n: usize| format!("[{}]\n", "1,".repeat(n));
    assert!(listed(&wide(MAX_NODES / 2 - 8)));
    assert!(!listed(&wide(MAX_NODES / 2 + 8)));
}
