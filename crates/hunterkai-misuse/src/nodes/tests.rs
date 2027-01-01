//! Every reader of the list is compared with its walk of the tree.

use std::collections::BTreeMap;

use hunterkai_core::Lang;
use hunterkai_parse::Parsed;

use crate::context::{FileContext, UnitContext};
use crate::index::CallIndex;
use crate::joined_text::joined_texts;
use crate::masking::collect_texts;
use crate::test_code::{self, LANGS};

/// Code with the constructs that the snippets of the rules and the generated code leave out.
const PYTHON: &str = "import os.path, json as j\nfrom a.b import c, d as e\nfrom . import *\n\
@dec\nclass A(B, metaclass=C):\n    x: int = 1\n    @property\n    def m(self, *a, k=2, **o):\n        \
def inner():\n            nonlocal x\n            return x  # c\n        \
return lambda q=1: (q, inner)\n\
(a, [b, *c]), d.e = v\nfor i, (j, k) in items:\n    z += i\nif (n := g()) > 1:\n    pass\n\
with open(p) as fh, lock:\n    s = 'a' 'b' + \"c\" + f'{d}e' 'f'\n\
try:\n    pass\nexcept E as err:\n    raise\nw = [y for y in ys if y]\ndel a\nasync def h(): await g()\n";
const SCRIPT: &str = "import x, { y as z, w } from 'm'; import * as ns from \"n\";\n\
const q = require('fs'), { a, b: { c }, ...r } = q.p, [d, , e = 1] = q;\n\
export default class K extends L { static s = 1; #t = () => this.s; get g() { return 'a' + `b${1}` + \"c\"; } }\n\
var u = function* gen(i, { j }, [k], l = 2, ...m) { for (const o of i) { yield o; } for (n in j) {} return u; };\n\
label: while (a) { try { await a?.b?.(c); } catch (err) { throw err; } }\n\
({ v, w: 1, ['x']: 2, m() { return v; }, async *n() {} });\nif (a) b = c => ({ d }); // e\n";
const TYPED: &str = "import type { T } from './t'; import r = require('r');\n\
abstract class P { constructor(private readonly o?: O, public p: string = 'q') {} abstract f(): void; }\n\
function g(this: P, a?: number, b: string = 'c'): asserts a is number { return a as any; }\n\
enum E { A = 'x', B }\nnamespace N { export const k = <T,>(t: T) => t; }\n";

fn sources(lang: Lang) -> Vec<String> {
    let mut out: Vec<String> = test_code::snippets(lang)
        .into_iter()
        .map(str::to_string)
        .collect();
    out.extend(test_code::generated(lang));
    let code = if lang == Lang::Python { PYTHON } else { SCRIPT };
    out.push(code.to_string());
    if matches!(lang, Lang::TypeScript | Lang::Tsx) {
        out.push(TYPED.to_string());
    }
    // Code that breaks off has error nodes and missing ones.
    let ends = (0..code.len())
        .step_by(7)
        .filter(|end| code.is_char_boundary(*end));
    out.extend(ends.map(|end| code[..end].to_string()));
    out
}

fn parsed(lang: Lang, src: &str) -> Parsed {
    hunterkai_parse::parse(lang, src.as_bytes(), 512).unwrap()
}

/// What the readers of a unit say, as text.
fn read<'t>(unit: UnitContext<'t>, src: &'t str) -> Vec<String> {
    fn calls(index: &CallIndex<'_>) -> String {
        let to: BTreeMap<_, _> = index.to.iter().collect();
        let naming: BTreeMap<_, _> = index.naming.iter().collect();
        format!("{:?}\n{to:?}\n{naming:?}", index.all)
    }
    let index = unit.index();
    let imports: BTreeMap<_, _> = index.imports.iter().collect();
    let aliases: BTreeMap<_, _> = index.aliases.iter().collect();
    let mut texts = Vec::new();
    collect_texts(&unit, &mut texts);
    let mut out = vec![
        format!("{imports:?}\n{aliases:?}\n{:?}", index.modules),
        format!("{:?}", index.defs),
        format!("{:?}", index.slots),
        format!("{:?}", unit.calls()),
        calls(unit.call_index()),
        unit.names().shown(),
        format!("{texts:?}"),
    ];
    let file = FileContext {
        bytes: src.as_bytes(),
        units: vec![unit],
        answers: &[],
        path: "app/code",
    };
    out.extend(joined_texts(&file).map(|t| String::from_utf8_lossy(&t.bytes).into_owned()));
    out
}

#[test]
fn every_reader_says_the_same_as_its_walk_of_the_tree() {
    for lang in LANGS {
        let sources = sources(lang);
        let mut read_from_lists = 0;
        for src in &sources {
            let tree = parsed(lang, src);
            let listed = UnitContext::new(&tree, src.as_bytes());
            read_from_lists += usize::from(listed.nodes().is_some());
            let walked = UnitContext::without_nodes(&tree, src.as_bytes());
            let (listed, walked) = (read(listed, src), read(walked, src));
            assert_eq!(listed, walked, "{lang:?}: {src}");
        }
        assert!(read_from_lists * 10 > sources.len() * 9, "{lang:?}");
    }
}
