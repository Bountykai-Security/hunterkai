//! Lowering details the golden dump does not print: class decorators, return and field
//! annotations, annotation texts, text caps, sums, answers and serialisation.

use hunterkai_core::FileKind;
use hunterkai_ir::{CallKind, Module, OpKind, ValueKind};

fn lower(name: &str, source: &str) -> Module {
    let units = hunterkai_parse::parse_file(FileKind::from_path(name), source.as_bytes(), 512)
        .expect("parses");
    hunterkai_javascript::lower(&units, source.as_bytes(), name)
}

#[test]
fn class_decorators_are_recorded() {
    let m = lower(
        "c.ts",
        "@Controller(\"users\")\nexport class Users {}\n@Injectable\nclass Plain {}\n",
    );
    let users = m.classes.first().expect("class Users");
    let [d] = users.decorators.as_slice() else {
        panic!("one decorator on Users: {:?}", users.decorators);
    };
    assert_eq!(d.text, "Controller");
    let body = m.body().expect("module body");
    let call = d.call.and_then(|c| body.call(c)).expect("decorator call");
    assert_eq!(call.text, "Controller");
    assert_eq!(call.result, d.value);

    let plain = m.classes.get(1).expect("class Plain");
    let [d] = plain.decorators.as_slice() else {
        panic!("one decorator on Plain: {:?}", plain.decorators);
    };
    assert_eq!(d.text, "Injectable");
    assert_eq!(d.call, None);
    assert!(matches!(
        body.value(d.value).map(|v| &v.kind),
        Some(ValueKind::Global { name }) if name == "Injectable"
    ));
}

#[test]
fn return_and_field_annotations() {
    let m = lower(
        "a.ts",
        "class Repo {\n  db: Database;\n  static cache?: Map<string, User> = new Map();\n  find(id: string): Promise<User | null> { return this.db.get(id); }\n}\nfunction handler(req: express.Request<Params>): void {}\n",
    );
    let repo = m.classes.first().expect("class Repo");
    let db = repo.fields.first().expect("field db");
    assert_eq!(db.name, "db");
    let ann = db.annotation.as_ref().expect("db annotation");
    assert_eq!(ann.name.as_deref(), Some("Database"));
    let cache = repo.fields.get(1).expect("field cache");
    assert!(cache.is_static);
    assert_eq!(
        cache.annotation.as_ref().and_then(|a| a.name.as_deref()),
        Some("Map")
    );
    assert_eq!(
        cache.annotation.as_ref().map(|a| a.text.as_str()),
        Some("Map<string, User>")
    );

    let find = m
        .functions
        .iter()
        .find(|f| f.name == "find")
        .expect("method find");
    let ret = find.return_annotation.as_ref().expect("return annotation");
    assert_eq!(ret.text, "Promise<User | null>");
    assert_eq!(ret.name.as_deref(), Some("Promise"));

    let handler = m
        .functions
        .iter()
        .find(|f| f.name == "handler")
        .expect("function handler");
    let req = handler.params.first().expect("param req");
    let ann = req.annotation.as_ref().expect("req annotation");
    assert_eq!(ann.text, "express.Request<Params>");
    assert_eq!(ann.name.as_deref(), Some("express.Request"));
    assert_eq!(
        handler
            .return_annotation
            .as_ref()
            .and_then(|a| a.name.as_deref()),
        Some("void")
    );
}

#[test]
fn callee_texts_are_capped_and_single_line() {
    let chain = (0..60).map(|i| format!(".m{i}()")).collect::<String>();
    let src = format!("obj\n  {chain};\n");
    let m = lower("t.js", &src);
    let body = m.body().expect("module body");
    assert!(!body.calls.is_empty());
    for c in &body.calls {
        assert!(c.text.len() <= 200, "{} bytes", c.text.len());
        assert!(!c.text.contains('\n'));
        assert!(c.text.starts_with("obj."));
    }
}

#[test]
fn jsx_props_and_children() {
    let m = lower(
        "v.jsx",
        "const v = <Box title=\"t\" {...rest} on>{child}text</Box>;\n",
    );
    let body = m.body().expect("module body");
    let call = body
        .calls
        .iter()
        .find(|c| c.kind == CallKind::Jsx)
        .expect("jsx call");
    assert_eq!(call.text, "<Box>");
    assert_eq!(call.args.len(), 3, "props, {{child}} and the text");
    assert!(matches!(
        body.value(call.callee).map(|v| &v.kind),
        Some(ValueKind::Global { name }) if name == "Box"
    ));
}

#[test]
fn only_plus_joins_its_operands() {
    let src = "function f(a, b) {\n  let c = a + b + a;\n  c += b;\n  c -= b;\n  c++;\n  return [a - b, a * b, a / b, a % b, a ** b, a | b, a & b, a << b, c];\n}\n";
    let m = lower("s.js", src);
    let (mut sums, mut others) = (Vec::new(), Vec::new());
    for f in &m.functions {
        for (id, v) in (0u32..).zip(&f.values) {
            let arithmetic = matches!(
                v.kind,
                ValueKind::Op {
                    op: OpKind::Arith,
                    ..
                }
            );
            if !arithmetic {
                assert!(!f.is_sum(id), "not an operator: {:?}", v.kind);
                continue;
            }
            let text = src
                .get(v.span().start_byte as usize..v.span().end_byte as usize)
                .expect("the span is in the source");
            if f.is_sum(id) {
                sums.push(text);
            } else {
                others.push(text);
            }
        }
    }
    assert_eq!(sums, ["a + b + a", "c += b"]);
    assert_eq!(
        others,
        [
            "c -= b", "c++", "a - b", "a * b", "a / b", "a % b", "a ** b", "a | b", "a & b",
            "a << b"
        ]
    );
}

#[test]
fn comparisons_and_questions_are_answers() {
    let src = "function f(a, b) {\n  let c = a;\n  c++;\n  return [a == b, a != b, a === b, a !== b, a < b, a <= b, a > b, a >= b, a in b, a instanceof b, !a, typeof a, void a, delete a.b, -a, +a, ~a, a - b, a + b, a && b, a ?? b, c];\n}\n";
    let m = lower("s.js", src);
    let (mut answers, mut others) = (Vec::new(), Vec::new());
    for f in &m.functions {
        for (id, v) in (0u32..).zip(&f.values) {
            let text = src
                .get(v.span().start_byte as usize..v.span().end_byte as usize)
                .expect("the span is in the source");
            if f.is_answer(id) {
                answers.push(text);
            } else if matches!(v.kind, ValueKind::Op { .. }) {
                others.push(text);
            }
        }
    }
    assert_eq!(
        answers,
        [
            "a == b",
            "a != b",
            "a === b",
            "a !== b",
            "a < b",
            "a <= b",
            "a > b",
            "a >= b",
            "a in b",
            "a instanceof b",
            "!a",
            "typeof a",
            "void a",
            "delete a.b"
        ]
    );
    assert_eq!(others, ["c++", "-a", "+a", "~a", "a - b", "a + b"]);
}

#[test]
fn a_function_may_end_without_the_values_it_returns() {
    let src = r#"
function onlyIf(k) { if (k) return "/a/"; }
function chosen(k) { if (k) return "/a/"; else if (k > 1) return "/b/"; }
function bare(k) { if (!k) return; return "/a/"; }
function some(k) { switch (k) { case 1: return "/a/"; case 2: return "/b/"; } }
function found(list) { for (const x of list) { if (x) return "/a/"; } }
function caught(k) { try { return k(); } catch (e) { log(e); } }
const arrow = (k) => { if (k) return "/a/"; };
class Paths { item(k) { if (k) return "/a/"; } always() { return "/a/"; } }
function effect() { log("x"); }
function inner() { return [1].map((x) => { if (x) return "/a/"; }); }
function either(k) { if (k) return "/a/"; else return "/b/"; }
function defaulted(k) { switch (k) { case 1: return "/a/"; default: return "/b/"; } }
function thrown(k) { if (k) return "/a/"; throw new Error("x"); }
function tried(k) { try { return k(); } catch (e) { return "/b/"; } }
function forever(next) { for (;;) { const x = next(); if (x) return x; } }
function written(k) { if (k) return "/a/"; return undefined; }
const short = (k) => k && "/a/";
function* given(k) { if (k) yield "/a/"; }
"#;
    let m = lower("s.js", src);
    let marked: Vec<&str> = m
        .functions
        .iter()
        .filter(|f| f.may_return_nothing)
        .map(|f| f.name.as_str())
        .collect();
    // Declared functions are lowered first, then the others.
    let expected = [
        "onlyIf", "chosen", "bare", "some", "found", "caught", "effect", "arrow", "item", "<arrow>",
    ];
    assert_eq!(marked, expected);
}

#[test]
fn the_links_of_an_optional_chain_are_marked() {
    let src = r#"
const links = [
  a?.b,
  a?.b.c,
  a?.[k],
  a?.b(x).c,
  a.b?.(x),
  (a?.b).c,
  a.b.c(x),
  a ? .5 : b.c,
];
a?.b(y);
for (const { d } of [a?.e]) log(d);
"#;
    let m = lower("s.js", src);
    let body = m.body().expect("module body");
    assert!(body.optional.is_sorted());
    let text = |&id: &u32| {
        let span = body.value(id).expect("a value of the function").span();
        src.get(span.start_byte as usize..span.end_byte as usize)
    };
    let marked: Vec<&str> = body.optional.iter().filter_map(text).collect();
    let expected = [
        "a?.b",
        "a?.b",
        "a?.b.c",
        "a?.[k]",
        "a?.b",
        "a?.b(x)",
        "a?.b(x).c",
        "a.b?.(x)",
        "a?.b",
        "a?.b",
        "a?.b(y)",
        "a?.e",
    ];
    assert_eq!(marked, expected);
    let (Some(&first), Some(&last)) = (body.optional.first(), body.optional.last()) else {
        panic!("nothing is marked");
    };
    assert!(body.is_optional(first) && body.is_optional(last));
    assert!(!body.is_optional(last + 1));
}

#[test]
fn modules_serialise_and_round_trip() {
    let m = lower(
        "r.ts",
        "import x from \"m\";\nexport const f = async (a: A) => `q ${a}`;\nclass K { #p = 1; }\nexport const g = (a, b) => a + b;\nexport function h(a) { if (a?.b) return a?.b(); }\n",
    );
    let json = serde_json::to_string(&m).expect("serialises");
    let back: Module = serde_json::from_str(&json).expect("deserialises");
    assert_eq!(back, m);
}

#[test]
fn imports_marked_as_types_are_recorded() {
    let m = lower(
        "c.ts",
        "import type { A, B } from \"./a\";\nimport { C, type D } from \"./c\";\nimport type E from \"./e\";\nimport { type } from \"./f\";\nimport F from \"./f\";\n",
    );
    let types: Vec<&str> = m
        .type_only_imports
        .iter()
        .filter_map(|&i| m.import(i))
        .map(|i| i.local.as_str())
        .collect();
    assert_eq!(types, ["A", "B", "D", "E"]);
    assert_eq!(m.imports.len(), 7);
}

#[test]
fn a_field_decorator_that_is_only_named_is_a_use() {
    let used = |field: &str| {
        let m = lower(
            "report.ts",
            &format!(
                "import {{ IsInt, lenient }} from \"checks\";\nclass Report {{\n  {field}\n}}\n"
            ),
        );
        let body = m.classes[0].def_func;
        m.functions[body as usize].also_used.len()
    };
    assert_eq!(used("@IsInt() pages: number;"), 0);
    assert_eq!(used("pages: number;"), 0);
    assert_eq!(used("@lenient @IsInt() pages: number;"), 1);
}

/// The names of the calls in code that may not run, in program order.
fn calls_that_may_not_run(src: &str) -> Vec<String> {
    let m = lower("steps.ts", src);
    let mut out = Vec::new();
    for f in &m.functions {
        for c in &f.calls {
            let within = |&(first, end): &(u32, u32)| (first..end).contains(&c.result);
            if f.conditional.iter().any(within) {
                out.push(c.text.to_string());
            }
        }
    }
    out
}

#[test]
fn code_that_may_not_run_is_named() {
    let src = r#"
always();
if (test()) {
  first();
} else {
  second();
}
for (const x of xs) third();
try {
  fourth();
} catch {
  fifth();
}
ready && sixth();
const y = ready ? seventh() : 1;
always();
function f(a) {
  always();
  { always(); }
  const g = () => always();
}
"#;
    assert_eq!(
        calls_that_may_not_run(src),
        [
            "test", "first", "second", "third", "fourth", "fifth", "sixth", "seventh"
        ]
    );
}

#[test]
fn what_follows_a_conditional_return_may_not_run() {
    let src = r#"
function f(a) {
  always();
  if (a) return;
  behind();
}
function g(a) {
  { if (a) { inside(); return; } }
  behind();
}
function h(a) {
  for (const x of a) {
    if (x) continue;
    inside();
  }
  always();
  if (!a) throw new Error("no list");
  always();
}
function i(a) {
  outer: for (const x of a) for (const y of x) if (y) break outer;
  behind();
}
function j() {
  always();
  return always();
}
"#;
    assert_eq!(
        calls_that_may_not_run(src),
        ["behind", "inside", "behind", "inside", "Error", "behind"]
    );
}

#[test]
fn a_star_export_of_types_is_marked() {
    // The names a module exports, those that are types for the compiler in brackets.
    let exports = |src: &str| {
        let m = lower("index.ts", src);
        let names = (0u32..)
            .zip(&m.exports)
            .map(|(i, e)| match m.type_only_exports.contains(&i) {
                true => format!("[{}]", e.name),
                false => e.name.to_string(),
            });
        names.collect::<Vec<_>>().join(" ")
    };
    assert_eq!(exports("export * from \"./report\";\n"), "*");
    assert_eq!(exports("export type * from \"./report\";\n"), "[*]");
    let named = "export type * as reports from \"./report\";\nexport const size = 4;\n";
    assert_eq!(exports(named), "[reports] size");
    let both = "import type { Report } from \"./report\";\nexport { Report };\n";
    assert_eq!(exports(both), "Report");
}

/// Only a variable that its function gives one value on all paths is always what a closure finds.
/// `let late;` gives a first one, `undefined`.
#[test]
fn a_captured_variable_says_whether_it_changes() {
    let m = lower(
        "t.js",
        r#"
function shelf(given, moved) {
  const fixed = {};
  let late;
  let reset = null;
  let left = null;
  let turned = {};
  var hoisted = 1;
  const use = () => [given, moved, fixed, late, reset, left, turned, hoisted];
  moved = 1;
  late = 2;
  reset = 3;
  reset = null;
  if (given) {
    left = 4;
    return use();
  }
  for (const one of given) {
    turned = one;
    const each = () => [one, turned];
    turned = {};
  }
  return early();

  function early() {
    return fixed;
  }
}
"#,
    );
    let set_once = |at: usize| -> Vec<&str> {
        let f = m.functions.get(at).expect("a function");
        let once = f.captures.iter().filter(|c| c.is_set_once);
        once.map(|c| c.name.as_str()).collect()
    };
    let with_captures: Vec<usize> = (0..m.functions.len())
        .filter(|&i| m.functions.get(i).is_some_and(|f| !f.captures.is_empty()))
        .collect();
    let mut found: Vec<Vec<&str>> = with_captures.into_iter().map(set_once).collect();
    found.sort();
    assert_eq!(found, [vec!["fixed"], vec!["given", "fixed"], vec!["one"]]);
}
