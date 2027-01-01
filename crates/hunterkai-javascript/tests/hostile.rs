//! Hostile inputs: lowering must not panic, overflow its stack or hang, and must report what it
//! could not lower as partial ranges.

use std::path::Path;

use hunterkai_core::{FileKind, Lang};
use hunterkai_ir::{Const, Module, ValueKind, binary};

#[path = "../../hunterkai-core/tests/support/work.rs"]
mod work;

/// The engine's default parser depth limit.
const PARSE_DEPTH: u32 = 512;

/// 1 MiB, half of what spawned threads get by default. On Linux, where every change is tested, it
/// is an eighth less: the same calls take more of the stack on other systems.
const SMALL_STACK: usize = if cfg!(target_os = "linux") {
    896 * 1024
} else {
    1024 * 1024
};

/// Parse and lower on a thread with a small stack, so these tests catch a lowering change that
/// makes recursion much hungrier. The thread is called `name`, which is all that is said about an
/// overflow: it ends the whole test program.
fn lower_small_stack(name: &str, source: Vec<u8>, max_depth: u32) -> Module {
    let name = name.to_string();
    std::thread::Builder::new()
        .name(name.clone())
        .stack_size(SMALL_STACK)
        .spawn(move || {
            let units = hunterkai_parse::parse_file(FileKind::from_path(&name), &source, max_depth)
                .expect("parses");
            let module = hunterkai_javascript::lower(&units, &source, &name);
            // Whatever lowering made of the file, a worker can hand it to the engine.
            assert!(binary::decode(&binary::encode(&module)).as_ref() == Ok(&module));
            module
        })
        .expect("spawn")
        .join()
        .expect("lowering does not panic")
}

fn lower_str(name: &str, source: &str) -> Module {
    lower_small_stack(name, source.as_bytes().to_vec(), PARSE_DEPTH)
}

fn nested(open: &str, middle: &str, close: &str, n: usize) -> String {
    let mut s = open.repeat(n);
    s.push_str(middle);
    s.push_str(&close.repeat(n));
    s
}

/// Builds a source text with a construct nested `n` times.
type Builder = fn(usize) -> String;

/// Every nested construct, at depths below and far above the limits.
#[test]
fn deep_nesting_is_bounded() {
    let builders: Vec<(&str, Builder)> = vec![
        ("parens", |n| format!("y = {};", nested("(", "x", ")", n))),
        ("arrays", |n| format!("y = {};", nested("[", "1", "]", n))),
        ("objects", |n| {
            format!("y = {};", nested("{a:", "1", "}", n))
        }),
        ("calls", |n| format!("{};", nested("f(", "x", ")", n))),
        ("functions", |n| nested("function f(){", "x();", "}", n)),
        ("arrows", |n| format!("y = {}x;", "() => ".repeat(n))),
        ("blocks", |n| nested("{", "x();", "}", n)),
        ("ifs", |n| nested("if (a) {", "x = 1;", "}", n)),
        ("loops", |n| nested("while (a) {", "x = x + 1;", "}", n)),
        ("for_of", |n| {
            nested("for (const v of a) {", "x = v;", "}", n)
        }),
        ("tries", |n| {
            nested("try {", "x();", "} catch (e) { y = e; }", n)
        }),
        ("switches", |n| {
            nested("switch (a) { case 1: ", "x = 2;", "}", n)
        }),
        ("classes", |n| nested("class A { m() {", "x();", "} }", n)),
        ("ternaries", |n| format!("y = {}c;", "a ? b : ".repeat(n))),
        ("jsx", |n| format!("y = {};", nested("<a>", "x", "</a>", n))),
        ("templates", |n| {
            format!("y = {};", nested("`${", "x", "}`", n))
        }),
        ("array_patterns", |n| {
            format!("const {} = x;", nested("[", "a", "]", n))
        }),
        ("object_patterns", |n| {
            format!("const {} = x;", nested("{a:", "b", "}", n))
        }),
        ("assignments", |n| format!("{}1;", "a = ".repeat(n))),
        ("unary", |n| format!("{}x;", "!".repeat(n))),
        ("awaits", |n| {
            format!("async function f() {{ {}x; }}", "await ".repeat(n))
        }),
        ("news", |n| format!("{}X;", "new ".repeat(n))),
        ("members", |n| format!("a{};", ".b".repeat(n))),
        ("method_chain", |n| format!("a{};", ".b()".repeat(n))),
        ("plus_chain", |n| format!("x = 'a'{};", " + b".repeat(n))),
        ("else_if", |n| {
            format!("if (a) {{}}{}", " else if (a) { x = 1; }".repeat(n))
        }),
        ("commas", |n| format!("x = ({}b);", "a, ".repeat(n))),
        ("labels", |n| format!("{}x;", "l: ".repeat(n))),
        ("spreads", |n| {
            format!("y = {};", nested("[...", "x", "]", n))
        }),
        ("closures", |n| {
            nested("function f(a){ return () => {", "a;", "}; }", n)
        }),
        ("default_params", |n| {
            format!("y = {};", nested("(a = ", "1", ") => a", n))
        }),
        // Mixed nesting: several lowering functions per nesting level.
        ("jsx_callbacks", |n| {
            format!("y = {};", nested("f(x => <a b={() => ", "x", "}></a>)", n))
        }),
        ("class_in_function", |n| {
            nested("function f(){ class A { m() {", "x();", "} } }", n)
        }),
        ("object_methods", |n| {
            format!("y = {};", nested("({ m() { return ", "1", "; } })", n))
        }),
        ("try_in_loop_in_switch", |n| {
            nested(
                "switch (a) { case 1: for (const v of a) { try {",
                "x = v;",
                "} catch (e) { y = e; } } }",
                n,
            )
        }),
        ("destructuring_params", |n| {
            nested("function f({ a = () => {", "x;", "} }) {}", n)
        }),
        ("templates_in_calls", |n| {
            format!("y = {};", nested("g(`${h(", "x", ")}`)", n))
        }),
    ];
    for (name, build) in builders {
        for n in [100, 300, 2000] {
            let src = build(n);
            let extension = if name.starts_with("jsx") { "jsx" } else { "js" };
            let file = format!("{name}_{n}.{extension}");
            let m = lower_small_stack(&file, src.into_bytes(), PARSE_DEPTH);
            assert!(!m.functions.is_empty(), "{name} {n}");
            if n >= 2000 && !matches!(name, "else_if" | "commas" | "plus_chain" | "labels") {
                assert!(
                    !m.partial_ranges.is_empty(),
                    "{name} {n}: deep code is partial"
                );
                // A cut-off is reported as a work bound, never as an unmodelled construct.
                assert!(
                    m.unsupported
                        .iter()
                        .any(|u| matches!(u.kind.as_str(), "nesting_limit" | "depth_limit")),
                    "{name} {n}: {:?}",
                    m.unsupported.first()
                );
            }
        }
    }
}

/// A small parser depth limit cuts subtrees off; their ranges are partial and lowering skips
/// them.
#[test]
fn parser_depth_cutoffs_become_partial_ranges() {
    let src = format!(
        "const a = 1;\ny = {};\nconst b = 2;\n",
        nested("[", "1", "]", 100)
    );
    let m = lower_small_stack("cut.js", src.into_bytes(), 32);
    assert!(!m.partial_ranges.is_empty());
    let body = m.body().expect("module body");
    assert!(
        m.bindings.iter().any(|b| b.name == "b"),
        "code after the cut is lowered"
    );
    assert!(
        body.values
            .iter()
            .any(|v| matches!(&v.kind, ValueKind::Unknown { what } if what == "depth limit"))
    );
}

#[test]
fn invalid_utf8_is_replaced_and_partial() {
    let mut src =
        b"const s = \"ok \xff\xfe bytes\";\nlet \xc3x = 1;\nf(`a \xff ${s}`);\n// \xe2\x82\n"
            .to_vec();
    src.extend_from_slice(b"const after = s;\n");
    let m = lower_small_stack("bad.js", src, PARSE_DEPTH);
    assert!(!m.partial_ranges.is_empty());
    assert!(m.bindings.iter().any(|b| b.name == "after"));
    let body = m.body().expect("module body");
    let has_replaced = body.values.iter().any(
        |v| matches!(&v.kind, ValueKind::Const { value: Const::Str(s) } if s.contains('\u{FFFD}')),
    );
    assert!(has_replaced, "invalid bytes become U+FFFD in constants");
}

/// A script (not a module) has comments that start with `<!--`, and with `-->` on a line of its own.
/// The grammar reads those behind an expression as operators, so the code after them may be a
/// comment to one and code to the other. Node runs `run()` in each of the first ones.
#[test]
fn a_comment_as_in_html_that_is_read_as_operators_marks_the_file() {
    for src in [
        "let a = 1 <!-- /*\nrun();\n// */ 0;",
        "let a = b\n<!-- /*\nrun()\n// */ 0;",
        "let a = b + 1 < 2 <!-- /*\nrun()\n// */ 0;",
        "let a = b /*\n*/ --> /*\nrun();\n// */ 0;",
        "let a = b /*\u{2028}*/ --> /*\nrun();\n// */ 0;",
        "send(b\n--> /*\n, run())\n// */ 0);",
        "send(b.c\n-->= /*\n, run())\n// */ 0);",
        "<!-- a note \rrun();\n",
        "--> a note \rrun();\r\n",
    ] {
        for name in ["m.js", "m.ts"] {
            assert!(lower_str(name, src).respelled_names, "{name}: {src}");
        }
    }
    for src in [
        "<!-- a note\nrun();\r\n--> a note\r\nrun();\r\n",
        "while (b --> 0) run();",
        "let a = b < !--c;\nlet d = b\n--c;",
        "let a = \"<!--\" + b + '-->'; // <!-- -->\n",
        "let a = 1;\rlet b = `\n<!-- -->\n`;",
    ] {
        for name in ["m.js", "m.ts"] {
            let m = lower_str(name, src);
            assert!(!m.respelled_names, "{name}: {src}");
            assert!(m.partial_ranges.is_empty(), "{name}: {src}");
        }
    }
}

/// Outside an async function `await` may be a plain name, and so may `yield` outside a generator.
/// What follows is a division then, and no regular expression.
#[test]
fn a_division_that_is_read_as_a_regular_expression_marks_the_file() {
    for src in [
        "await /run()/g;",
        "yield /run()/g;",
        "let a = yield /* b */ /run()/g.c;",
        "function f() { return await /run()/g.c + 1; }",
        "function f() { yield /run()/g; }",
        "async function f() { return () => await /run()/g; }",
        "function* f() { return () => yield /run()/g; }",
    ] {
        for name in ["m.js", "m.ts"] {
            assert!(lower_str(name, src).respelled_names, "{name}: {src}");
        }
    }
    for src in [
        "async function f() { await /a/g; }",
        "function* f() { yield /a/g; const b = yield /a/g; }",
        "class A { async f() { await /a/g; } *g() { yield /a/g; } }",
        "const a = { async *f() { yield /a/g; await /a/g; } };",
        "await run(/a/g);",
    ] {
        for name in ["m.js", "m.ts"] {
            let m = lower_str(name, src);
            assert!(!m.respelled_names, "{name}: {src}");
            assert!(m.partial_ranges.is_empty(), "{name}: {src}");
        }
    }
}

#[test]
fn huge_literals_are_capped() {
    let big = "x".repeat(3 * 1024 * 1024 / 2);
    let src = format!(
        "const s = \"{big}\";\nconst t = `{big}${{s}}`;\nconst n = {digits};\nconst r = /{big}/;\nconst {ident} = 1;\n",
        digits = "9".repeat(100_000),
        ident = "v".repeat(100_000),
    );
    let m = lower_small_stack("big.js", src.into_bytes(), PARSE_DEPTH);
    let body = m.body().expect("module body");
    for v in &body.values {
        match &v.kind {
            ValueKind::Const {
                value: Const::Str(s),
            } => assert!(s.len() <= 64 * 1024),
            ValueKind::Const {
                value: Const::Num(s),
            } => assert!(s.len() <= 256),
            ValueKind::Const {
                value: Const::Regex(regex),
            } => assert!(regex.pattern.len() <= 64 * 1024),
            ValueKind::Concat { parts } => {
                for p in parts {
                    if let hunterkai_ir::StrPart::Lit { text } = p {
                        assert!(text.len() <= 64 * 1024);
                    }
                }
            }
            _ => {}
        }
    }
}

#[test]
fn empty_and_whitespace_files() {
    for src in [
        "",
        "\n\n",
        "   ",
        "// only a comment",
        "#!/usr/bin/env node\n",
    ] {
        let m = lower_str("empty.js", src);
        assert_eq!(m.functions.len(), 1);
        assert!(m.partial_ranges.is_empty(), "{src:?}");
    }
    // A Vue file without a script block still gives a module body.
    let m = lower_str("Comp.vue", "<template><div/></template>");
    assert_eq!(m.functions.len(), 1);
    assert_eq!(m.lang, Some(Lang::JavaScript));
}

/// Every golden source cut at many points: syntax errors everywhere.
#[test]
fn truncated_sources_never_panic() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("golden dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e != "ir"))
        .collect();
    files.sort();
    for path in files {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("name")
            .to_string();
        let src = std::fs::read(&path).expect("read");
        let step = (src.len() / 40).max(1);
        let mut cut = 0;
        while cut < src.len() {
            let prefix = src[..cut].to_vec();
            let m = lower_small_stack(&name, prefix, PARSE_DEPTH);
            assert!(!m.functions.is_empty(), "{name} cut at {cut}");
            cut += step;
        }
    }
}

/// Deterministic token soup.
#[test]
fn random_token_soup_never_panics() {
    const TOKENS: &[&str] = &[
        "function",
        "(",
        ")",
        "{",
        "}",
        "[",
        "]",
        "=>",
        "=",
        "+",
        "?",
        ":",
        ";",
        ",",
        ".",
        "...",
        "const",
        "let",
        "var",
        "a",
        "b",
        "req",
        "this",
        "new",
        "class",
        "extends",
        "return",
        "if",
        "else",
        "for",
        "of",
        "in",
        "while",
        "try",
        "catch",
        "finally",
        "switch",
        "case",
        "default",
        "break",
        "continue",
        "throw",
        "async",
        "await",
        "yield",
        "import",
        "export",
        "from",
        "require",
        "(\"m\")",
        "`x${",
        "}`",
        "\"s\"",
        "1",
        "<div>",
        "</div>",
        "<a/>",
        "@d",
        "static",
        "get",
        "set",
        "#p",
        "?.",
        "??",
        "&&",
        "||",
        "!",
        "typeof",
        "delete",
        "label:",
        "enum",
        "namespace",
        "as",
        "satisfies",
        "!.",
        "<T>",
        "interface",
        "type",
    ];
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..120 {
        let mut src = String::new();
        for _ in 0..400 {
            let i = (next() % TOKENS.len() as u64) as usize;
            src.push_str(TOKENS[i]);
            src.push(' ');
        }
        let file = match round % 3 {
            0 => "soup.js",
            1 => "soup.ts",
            _ => "soup.tsx",
        };
        let m = lower_str(file, &src);
        assert!(!m.functions.is_empty());
    }
}

/// Past the value bound, lowering stops and the rest of the file is partial.
#[test]
fn work_bound_reports_the_rest_as_partial() {
    let mut src = String::from("const a = [");
    src.push_str(&"0,".repeat(hunterkai_javascript::MAX_VALUES + 10));
    src.push_str("];\nconst after = 1;\n");
    let len = src.len() as u32;
    let m = lower_small_stack("big.js", src.into_bytes(), PARSE_DEPTH);
    let last = m.partial_ranges.last().expect("a partial range");
    assert_eq!(last.end, len);
    assert!(m.unsupported.iter().any(|u| u.kind == "work_bound"));
}

/// Lowering the file that `make` writes for `size` takes work that is linear in it.
fn assert_linear(what: &str, size: usize, make: fn(usize) -> String) {
    work::assert_linear(what, size, make, |source| {
        let kind = FileKind::from_path("gen.js");
        let units = hunterkai_parse::parse_file(kind, source.as_bytes(), PARSE_DEPTH);
        let m = hunterkai_javascript::lower(&units.expect("parses"), source.as_bytes(), "gen.js");
        assert!(m.partial_ranges.is_empty(), "{what}");
    });
}

/// A generated file of `lines` lines with a handler and its route in every eleven.
fn generated_file(lines: usize) -> String {
    let mut src = String::from("const express = require(\"express\");\nconst app = express();\n");
    for i in 0..lines.div_ceil(11) {
        src.push_str(&format!(
            "function handler{i}(req, res) {{\n  let q = \"SELECT * FROM t{i} WHERE id = \" + req.params.id;\n  if (req.query.sort) {{\n    q += \" ORDER BY \" + req.query.sort;\n  }}\n  for (const k of Object.keys(req.body)) {{\n    q = q + k;\n  }}\n  return db.query(q).then((rows) => res.json(rows));\n}}\napp.get(\"/t{i}\", handler{i});\n"
        ));
    }
    src
}

#[test]
fn twenty_thousand_lines_lower_in_linear_work() {
    assert_linear("lines", 20_000, generated_file);
    let src = generated_file(2_000);
    let (m, again) = (lower_str("big.js", &src), lower_str("big.js", &src));
    assert!(m.functions.len() > 300);
    assert_eq!(format!("{m:?}"), format!("{again:?}"), "deterministic");
}

/// Merging thousands of paths stays linear: a huge `switch`, a long `try` block, a loop with
/// many `continue`s and a loop assigning many variables, as generated code has them.
#[test]
fn large_merges_stay_linear() {
    fn each(n: usize, line: impl Fn(usize) -> String) -> String {
        (0..n).map(line).collect()
    }
    assert_linear("switch", 25_000, |n| {
        let cases = each(n, |i| format!("  case {i}: x = {i}; y = x + k; break;\n"));
        format!("function f(k) {{ let x = 0, y = 0;\n switch (k) {{\n{cases}}} return [x, y]; }}\n")
    });
    assert_linear("try", 25_000, |n| {
        let calls = each(n, |i| format!("  x = g(x, {i});\n"));
        format!(
            "function f(k) {{ let x = 0;\n try {{\n{calls} }} catch (e) {{ h(x); }} return x; }}\n"
        )
    });
    assert_linear("continues", 25_000, |n| {
        let tests = each(n, |i| format!("  if (v === {i}) {{ x = v; continue; }}\n"));
        format!("function f(k) {{ let x = 0;\n for (const v of k) {{\n{tests} }} return x; }}\n")
    });
    assert_linear("variables", 25_000, |n| {
        let declared = each(n, |i| format!(" let v{i} = k;\n"));
        let changed = each(n, |i| format!("  v{i} = v{i} + q;\n"));
        format!("function f(k) {{\n{declared} for (const q of k) {{\n{changed} }} }}\n")
    });
}
