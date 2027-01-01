//! Hostile and large inputs: the lowerer must never panic, must stay within its stack and time
//! budget, and must report what it did not lower as partial ranges.

mod common;
#[path = "../../hunterkai-core/tests/support/work.rs"]
mod work;

use std::fs;
use std::path::Path;
use std::time::Duration;

use common::{MAX_DEPTH, lower, lower_with_depth};
use hunterkai_core::Lang;
use hunterkai_ir::{Const, Module, ValueKind};

/// Far more work than lowering any file here takes in a debug build.
const MOST_WORK: Duration = Duration::from_secs(20);

/// 1 MiB. On Linux, where every change is tested, it is an eighth less: the same calls take more
/// of the stack on other systems.
const SMALL_STACK: usize = if cfg!(target_os = "linux") {
    896 * 1024
} else {
    1024 * 1024
};

/// Run `f` on a thread with a small stack, so deep recursion would fail loudly here rather
/// than only on platforms with small default stacks. The thread is called `what`, which is all
/// that is said about an overflow: it ends the whole test program.
fn on_small_stack<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .name(what.to_owned())
        .stack_size(SMALL_STACK)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("lowering thread")
}

fn module_values(m: &Module) -> usize {
    m.functions.iter().map(|f| f.values.len()).sum()
}

#[test]
fn empty_and_trivial_inputs() {
    for src in [
        &b""[..],
        b"\n",
        b"   \n\t\n",
        b"# only a comment",
        b"\xef\xbb\xbfx = 1\n",
        b"x = 1\r\ny = x\r\n",
        b"\\\n",
        b";",
        b"pass",
    ] {
        let m = lower(src, "trivial.py");
        assert_eq!(m.functions.len(), 1, "{src:?}");
    }
    let m = lower(b"", "pkg/__init__.py");
    assert_eq!(m.module_name, "pkg");
    assert!(m.partial_ranges.is_empty());
}

#[test]
fn invalid_utf8_does_not_panic() {
    let inputs: [&[u8]; 6] = [
        b"x = '\xff\xfe'\n",
        b"\xff\xff = 1\n",
        b"# \xc3\x28 comment\ny = 2\n",
        b"b = b'\x80\x81'\n",
        b"def f\xe2\x82(x):\n    return x\n",
        b"s = f'{\xff}'\n",
    ];
    for src in inputs {
        lower(src, "bad.py");
    }
    let m = lower(b"x = '\xff\xfe'\n", "bad.py");
    let body = &m.functions[0];
    assert!(matches!(
        &body.values[0].kind,
        ValueKind::Const { value: Const::Str(s) } if s == "\u{fffd}\u{fffd}"
    ));
}

#[test]
fn a_file_in_an_encoding_that_changes_its_code_is_marked() {
    let m = lower(b"# coding: utf-7\nx = 1  #+AAo-y = 2\n", "encoded.py");
    assert!(m.respelled_names);
    assert_eq!(m.bindings.len(), 1, "what can be read is lowered");
    for src in [
        &b"# coding: latin-1\nx = '\xe9'\n"[..],
        b"# coding: utf-8\nx = 1\n",
        b"x = 1\n# coding: utf-7\n",
    ] {
        assert!(!lower(src, "encoded.py").respelled_names);
    }
}

#[test]
fn syntax_errors_are_partial_ranges() {
    let cases: [&[u8]; 8] = [
        b"def f(:\n    return 1\n",
        b"x = (1, 2\n",
        b"if x\n    y = 1\n",
        b"class C(\n",
        b"f(a b c)\n",
        b"x = = 2\n",
        b"lambda: (yield\n",
        b"@\ndef f(): pass\n",
    ];
    for src in cases {
        let m = lower(src, "broken.py");
        assert!(
            !m.partial_ranges.is_empty(),
            "{:?} should be partial",
            String::from_utf8_lossy(src)
        );
    }
}

#[test]
fn a_match_statement_read_as_an_annotation_is_a_partial_range() {
    // `match[x]: case[y]: run(y)` is an item with an annotation, which has a type as its bound.
    let misread = "match [x]:\n    case [y]:\n        run(y)\nz = 2\n";
    let m = lower(misread.as_bytes(), "misread.py");
    assert_eq!(m.partial_ranges.len(), 1, "{:?}", m.partial_ranges);
    for read in [
        "match [x]:\n    case [y]:\n        run(y)\n    case _:\n        pass\nz = 2\n",
        "match[x]: int\nz = 2\n",
        "match[x]: case[y] = 1\nz = 2\n",
    ] {
        let m = lower(read.as_bytes(), "read.py");
        assert!(m.partial_ranges.is_empty(), "{read}");
    }
}

#[test]
fn deep_expression_nesting_is_cut_off() {
    let src = format!("x = {}1{}\n", "(".repeat(5000), ")".repeat(5000));
    // The parser's own depth limit.
    let m = lower(src.as_bytes(), "deep.py");
    assert!(!m.partial_ranges.is_empty());
    // A parser limit far above the lowerer's: the lowerer's nesting limit applies.
    let src2 = format!("x = {}1{}\n", "[".repeat(3000), "]".repeat(3000));
    let m = on_small_stack("lists", move || {
        lower_with_depth(src2.as_bytes(), "deep.py", 1_000_000)
    });
    assert!(!m.partial_ranges.is_empty());
    assert!(m.unsupported.iter().any(|u| u.kind == "list"));
}

/// Deeper than the lowerer's nesting limit: every case below is cut off by the lowerer itself.
/// Blocks nest at most two indentation levels per level, which stays below about 510
/// indentation levels: tree-sitter-python's scanner cannot serialize a deeper indentation
/// stack (the parse stage has to keep such files away from it).
const DEEP: usize = 230;

/// `open` repeated `n` times, then `leaf`, then `close` repeated `n` times.
fn wrapped(open: &str, leaf: &str, close: &str, n: usize) -> String {
    format!("{}{leaf}{}", open.repeat(n), close.repeat(n))
}

/// Blocks nested `n` deep. `header(d, indent)` opens level `d` and `footer(d, indent)` closes
/// it after the inner levels (both may span several lines, each ending in a newline); `leaf`
/// is the innermost statement. Each level is indented `step` spaces more than the one before.
fn nested_blocks(
    n: usize,
    step: usize,
    header: impl Fn(usize, &str) -> String,
    leaf: &str,
    footer: impl Fn(usize, &str) -> String,
) -> String {
    let mut s = String::new();
    for d in 0..n {
        s.push_str(&header(d, &" ".repeat(d * step)));
    }
    s.push_str(&" ".repeat(n * step));
    s.push_str(leaf);
    s.push('\n');
    for d in (0..n).rev() {
        s.push_str(&footer(d, &" ".repeat(d * step)));
    }
    s
}

/// Inputs that nest, past the limit, every construct the lowerer recurses through.
fn deep_inputs() -> Vec<(&'static str, String)> {
    let none = |_: usize, _: &str| String::new();
    let in_async = |line: String| format!("async def f():\n    {line}\n");
    let value =
        |open: &str, close: &str| in_async(format!("v = {}", wrapped(open, "x", close, DEEP)));
    let calls = wrapped("g(", "x", ")", DEEP);
    let mut cases: Vec<(&'static str, String)> = vec![
        // Expressions.
        ("call", value("g(", ")")),
        ("method call", value("a.m(", ")")),
        ("keyword argument", value("f(k=", ")")),
        ("star argument", value("f(*", ")")),
        ("double-star argument", value("f(**", ")")),
        ("generator argument", value("f(y for y in ", ")")),
        ("lambda argument", value("f(k=lambda: ", ")")),
        ("format", value("'{}'.format(", ")")),
        ("format keyword", value("'{a}'.format(a=", ")")),
        ("join", value("','.join([", "])")),
        ("join generator", value("','.join(y for y in ", ")")),
        (
            "constant receiver",
            in_async(format!(
                "s = '{{}}'\n    v = {}",
                wrapped("s.format(", "x", ")", DEEP)
            )),
        ),
        ("percent tuple", value("'%s %s' % (1, ", ")")),
        ("percent mapping", value("'%(a)s' % {'a': ", "}")),
        ("percent", value("'%s' % (", ")")),
        ("plus", value("'s' + (", ")")),
        ("arithmetic", value("a * (", ")")),
        ("subscript", value("a[", "]")),
        ("slice", value("a[1:", "]")),
        ("slice step", value("a[1:2:", "]")),
        ("subscript tuple", value("a[1, ", "]")),
        ("list", value("[", "]")),
        ("list spread", value("[*", "]")),
        ("tuple", value("(", ",)")),
        ("set", value("{", "}")),
        ("dict value", value("{1: ", "}")),
        ("dict key", value("{", ": 1}")),
        ("dict spread", value("{**", "}")),
        ("lambda", value("lambda: ", "")),
        ("lambda default", value("lambda a=", ": a")),
        ("conditional else", value("a if b else (", ")")),
        ("conditional body", value("(", " if b else a)")),
        ("conditional test", value("a if (", ") else a")),
        ("boolean", value("a or (", ")")),
        ("comparison", value("a < (", ")")),
        ("not", value("not ", "")),
        ("negation", value("-", "")),
        ("await", value("await ", "")),
        ("walrus", value("(a := ", ")")),
        ("parentheses", value("(", ")")),
        ("yield", value("(yield ", ")")),
        // f-strings cannot nest deeply with the same quotes before Python 3.12 (see
        // `same_quote_f_strings_do_not_crash`); one interpolation holds the deep expression.
        (
            "f-string",
            in_async(format!("v = f'{{{}}}'", wrapped("g(", "x", ")", DEEP))),
        ),
        (
            "f-string format spec",
            in_async(format!(
                "v = f'{{a:{{{}}}}}'",
                wrapped("g(", "x", ")", DEEP)
            )),
        ),
        ("list comprehension", value("[y for y in ", "]")),
        ("comprehension body", value("[", " for y in a]")),
        ("comprehension condition", value("[y for y in a if ", "]")),
        (
            "comprehension inner loop",
            value("[y for y in a for z in ", "]"),
        ),
        ("set comprehension", value("{y for y in ", "}")),
        ("dict comprehension", value("{k: ", " for k in a}")),
        ("dict comprehension key", value("{", ": 1 for k in a}")),
        ("super", value("super(", ").m()")),
        // Assignment targets and patterns.
        (
            "tuple target",
            format!("{} = v\n", wrapped("(a, ", "x", ")", DEEP)),
        ),
        (
            "for target",
            format!("for {} in v:\n    pass\n", wrapped("(a, ", "x", ")", DEEP)),
        ),
        (
            "with target",
            format!("with v as {}:\n    pass\n", wrapped("(a, ", "x", ")", DEEP)),
        ),
        (
            "comprehension target",
            format!("v = [1 for {} in a]\n", wrapped("(a, ", "x", ")", DEEP)),
        ),
        ("subscript store", format!("a[{calls}] = 1\n")),
        ("attribute store", format!("{calls}.y = 1\n")),
        ("augmented subscript", format!("a[{calls}] += 1\n")),
        ("augmented name", format!("a += {calls}\n")),
        ("augmented attribute", format!("a.b += {calls}\n")),
        ("annotated", format!("a: int = {calls}\n")),
        (
            "sequence pattern",
            format!(
                "match v:\n    case {}:\n        pass\n",
                wrapped("[", "x", "]", DEEP)
            ),
        ),
        (
            "mapping pattern",
            format!(
                "match v:\n    case {}:\n        pass\n",
                wrapped("{'k': ", "x", "}", DEEP)
            ),
        ),
        (
            "keyword pattern",
            format!(
                "match v:\n    case {}:\n        pass\n",
                wrapped("P(a=", "x", ")", DEEP)
            ),
        ),
        (
            "class pattern",
            format!(
                "match v:\n    case {}:\n        pass\n",
                wrapped("P(", "x", ")", DEEP)
            ),
        ),
        (
            "or pattern",
            format!(
                "match v:\n    case {}:\n        pass\n",
                wrapped("[a] | [", "x", "]", DEEP)
            ),
        ),
        (
            "as pattern",
            format!(
                "match v:\n    case {}:\n        pass\n",
                wrapped("([", "x", "] as y)", DEEP)
            ),
        ),
        // Expressions inside statements.
        ("decorator", format!("@d({calls})\ndef f():\n    pass\n")),
        ("class base", format!("class C({calls}):\n    pass\n")),
        (
            "class keyword",
            format!("class C(metaclass={calls}):\n    pass\n"),
        ),
        ("default", format!("def f(a={calls}):\n    pass\n")),
        ("with item", format!("with {calls} as w:\n    pass\n")),
        ("for iterable", format!("for i in {calls}:\n    pass\n")),
        ("while condition", format!("while {calls}:\n    pass\n")),
        (
            "elif condition",
            format!("if a:\n    pass\nelif {calls}:\n    pass\n"),
        ),
        ("return", format!("def f():\n    return {calls}\n")),
        ("assert", format!("assert {calls}, {calls}\n")),
        ("raise", format!("raise {calls} from {calls}\n")),
        (
            "match subject",
            format!("match {calls}:\n    case 1:\n        pass\n"),
        ),
        (
            "case guard",
            format!("match v:\n    case 1 if {calls}:\n        pass\n"),
        ),
        ("yield from", format!("def f():\n    yield from {calls}\n")),
        ("print statement", format!("print {calls}\n")),
        ("exec statement", format!("exec code in {calls}\n")),
    ];
    // Statements.
    let blocks: Vec<(&'static str, String)> = vec![
        (
            "if",
            nested_blocks(DEEP, 1, |d, i| format!("{i}if x{d}:\n"), "y = 1", none),
        ),
        (
            "else",
            nested_blocks(
                DEEP,
                1,
                |_, i| format!("{i}if a:\n{i} pass\n{i}elif b:\n{i} pass\n{i}else:\n"),
                "pass",
                none,
            ),
        ),
        (
            "for",
            nested_blocks(
                DEEP,
                1,
                |d, i| format!("{i}for i{d} in xs:\n"),
                "t = i0",
                none,
            ),
        ),
        (
            "for else",
            nested_blocks(
                DEEP,
                1,
                |_, i| format!("{i}for i in xs:\n{i} pass\n{i}else:\n"),
                "pass",
                none,
            ),
        ),
        (
            "while",
            nested_blocks(DEEP, 1, |d, i| format!("{i}while c{d}:\n"), "break", none),
        ),
        (
            "while else",
            nested_blocks(
                DEEP,
                1,
                |_, i| format!("{i}while c:\n{i} pass\n{i}else:\n"),
                "pass",
                none,
            ),
        ),
        (
            "try",
            nested_blocks(
                DEEP,
                1,
                |_, i| format!("{i}try:\n"),
                "pass",
                |_, i| format!("{i}finally:\n{i} pass\n"),
            ),
        ),
        (
            "except",
            nested_blocks(
                DEEP,
                1,
                |_, i| format!("{i}try:\n{i} pass\n{i}except E as e:\n"),
                "pass",
                none,
            ),
        ),
        (
            "except star",
            nested_blocks(
                DEEP,
                1,
                |_, i| format!("{i}try:\n{i} pass\n{i}except* E as e:\n"),
                "pass",
                none,
            ),
        ),
        (
            "try else",
            nested_blocks(
                DEEP,
                1,
                |_, i| format!("{i}try:\n{i} pass\n{i}except E:\n{i} pass\n{i}else:\n"),
                "pass",
                none,
            ),
        ),
        (
            "finally",
            nested_blocks(
                DEEP,
                1,
                |_, i| format!("{i}try:\n{i} pass\n{i}finally:\n"),
                "pass",
                none,
            ),
        ),
        (
            "with",
            nested_blocks(
                DEEP,
                1,
                |d, i| format!("{i}with m{d} as w{d}:\n"),
                "w0()",
                none,
            ),
        ),
        (
            "def",
            nested_blocks(
                DEEP,
                1,
                |d, i| format!("{i}def f{d}(a{d}=g(x)):\n"),
                "return a0",
                none,
            ),
        ),
        (
            "class",
            nested_blocks(
                DEEP,
                1,
                |d, i| format!("{i}class C{d}(B):\n"),
                "z = 1",
                none,
            ),
        ),
        (
            "decorated def",
            nested_blocks(
                DEEP,
                1,
                |d, i| format!("{i}@dec(x)\n{i}def f{d}():\n"),
                "pass",
                none,
            ),
        ),
        (
            "decorated class",
            nested_blocks(
                DEEP,
                1,
                |d, i| format!("{i}@dec(x)\n{i}class C{d}:\n"),
                "pass",
                none,
            ),
        ),
        (
            "methods",
            nested_blocks(
                DEEP,
                1,
                |d, i| {
                    if d % 2 == 0 {
                        format!("{i}class C{d}:\n")
                    } else {
                        format!("{i}def m{d}(self):\n")
                    }
                },
                "pass",
                none,
            ),
        ),
        (
            "match",
            nested_blocks(
                DEEP,
                2,
                |d, i| format!("{i}match x{d}:\n{i} case {{'k': [a, *b]}} if a:\n"),
                "pass",
                none,
            ),
        ),
        (
            "async",
            format!(
                "async def f():\n{}",
                nested_blocks(
                    DEEP,
                    2,
                    |d, i| format!(" {i}async with m{d} as w{d}:\n {i} async for v{d} in w{d}:\n"),
                    " pass",
                    none
                )
            ),
        ),
    ];
    cases.extend(blocks);
    cases
}

#[test]
fn every_construct_nested_past_the_limit_lowers_on_a_small_stack() {
    let mut failures = Vec::new();
    for (name, src) in deep_inputs() {
        let (valid, m) = on_small_stack(name, move || {
            let parsed =
                hunterkai_parse::parse(Lang::Python, src.as_bytes(), u32::MAX).expect("parse");
            // Valid input: anything cut off was cut by the lowerer's own nesting limit.
            let valid = !parsed.is_partial();
            let m = hunterkai_python::lower(&parsed, src.as_bytes(), "deep.py");
            common::check_invariants(&m, src.as_bytes());
            (valid, m)
        });
        if !valid {
            failures.push(format!("{name}: the test input is not valid Python"));
        } else if m.partial_ranges.is_empty() {
            failures.push(format!(
                "{name}: no partial range for nesting past the limit"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Nested f-strings with the same quotes (Python 3.12 syntax) are not valid for the grammar:
/// they must still lower without a crash, as partial input.
#[test]
fn same_quote_f_strings_do_not_crash() {
    for (open, close) in [("f'{", "}'"), ("f'{a:{", "}}'"), ("f\"{g(", ")}\"")] {
        let src = format!("v = {}\n", wrapped(open, "x", close, 400));
        let m = on_small_stack(open, move || {
            lower_with_depth(src.as_bytes(), "deep.py", u32::MAX)
        });
        assert!(!m.partial_ranges.is_empty());
    }
}

#[test]
fn long_chains_are_lowered_iteratively() {
    let n = 20_000;
    let chains = [
        format!("v = a{}\n", ".b".repeat(n)),
        format!("v = a{}\n", "()".repeat(n)),
        format!("v = a{}\n", "[0]".repeat(n)),
        format!("v = \"s\"{}\n", " + x".repeat(n)),
        format!("v = a{}\n", " or b".repeat(n)),
        format!("v = a{}\n", " < b".repeat(n)),
        format!("v = {}1\n", "a = ".repeat(n)),
    ];
    for src in chains {
        let m = on_small_stack("a long chain", move || {
            lower_with_depth(src.as_bytes(), "chain.py", u32::MAX)
        });
        assert!(module_values(&m) > 0);
    }
    // Within the default parser depth the chain is cut, not dropped silently.
    let src = format!("v = a{}\n", ".b".repeat(n));
    let m = lower(src.as_bytes(), "chain.py");
    assert!(!m.partial_ranges.is_empty());
}

#[test]
fn huge_literals() {
    let big = "x".repeat(1 << 20);
    let src = format!("s = \"{big}\"\n");
    let m = lower(src.as_bytes(), "big.py");
    match &m.functions[0].values[0].kind {
        ValueKind::Const {
            value: Const::Str(s),
        } => assert_eq!(s.len(), 1 << 20),
        other => panic!("expected a string constant, got {other:?}"),
    }
    let interpolations = "{a}-".repeat(20_000);
    let src = format!("s = f\"{interpolations}\"\n");
    let m = lower(src.as_bytes(), "big.py");
    match &m.functions[0].values.last().map(|v| &v.kind) {
        Some(ValueKind::Concat { parts }) => assert_eq!(parts.len(), 40_000),
        other => panic!("expected a concat, got {other:?}"),
    }
    let specs = "%s,".repeat(20_000);
    let src = format!("s = \"{specs}\" % args\n");
    lower(src.as_bytes(), "big.py");
    let fields = "{}".repeat(20_000);
    let src = format!("s = \"{fields}\".format(*args)\n");
    lower(src.as_bytes(), "big.py");
}

#[test]
fn repeated_string_building_stays_linear() {
    let mut src = String::from("s = 'start'\n");
    for i in 0..20_000 {
        src.push_str(&format!("s = s + x{i}\n"));
    }
    let m = work::within(MOST_WORK, || lower(src.as_bytes(), "build.py"));
    let largest = m.functions[0]
        .values
        .iter()
        .map(|v| match &v.kind {
            ValueKind::Concat { parts } => parts.len(),
            _ => 0,
        })
        .max()
        .unwrap_or(0);
    assert!(largest <= 70, "concat parts are capped, got {largest}");
}

#[test]
fn wide_merges_and_loops() {
    let mut src = String::from("def f(x):\n    if x == 0:\n        y = 0\n");
    for i in 1..5000 {
        src.push_str(&format!("    elif x == {i}:\n        y = {i}\n"));
    }
    src.push_str("    return y\n");
    let m = work::within(MOST_WORK, || lower(src.as_bytes(), "wide.py"));
    let phi_inputs = m.functions[1]
        .values
        .iter()
        .find_map(|v| match &v.kind {
            ValueKind::Phi { inputs } => Some(inputs.len()),
            _ => None,
        })
        .unwrap_or(0);
    assert_eq!(phi_inputs, 5000);

    let mut src = String::from("for item in items:\n");
    for i in 0..5000 {
        src.push_str(&format!("    v{i} = v{i} + item\n"));
    }
    work::within(MOST_WORK, || lower(src.as_bytes(), "loop.py"));
}

/// One block of the generated file: a decorated view function and a class, numbered `i`.
fn generated_block(i: usize) -> String {
    format!(
        r#"
@app.route('/item/{i}')
def view_{i}(request, item_id={i}):
    global COUNT
    COUNT += 1
    name = request.args.get('name', '')
    sql = f"SELECT * FROM t{i} WHERE id = {{item_id}} AND name = '{{name}}'"
    rows = []
    for row in query(sql):
        if row.ok and not row.hidden:
            rows.append({{'id': row.id, 'v': row['v'] + '%s' % name}})
        elif row.retry:
            continue
        else:
            break
    try:
        data = os.path.join(name, str(len(rows)))
    except (OSError, ValueError) as e:
        data = None
    with open(data or 'x') as fh:
        text = fh.read()
    return [r for r in rows if r], text, lambda: name


class Model{i}(Base):
    table = 'm{i}'

    def save(self, value: Optional[str] = None):
        self.value = value
        return '{{}}-{{}}'.format(self.table, value)
"#
    )
}

/// A generated file of at least `lines` lines mixing every common construct.
fn generated_file(lines: usize) -> String {
    let mut src = String::from("import os\nfrom pkg.db import query\n\nCOUNT = 0\n\n");
    let mut count = src.lines().count();
    let mut i = 0;
    while count < lines {
        let block = generated_block(i);
        count += block.lines().count();
        src.push_str(&block);
        i += 1;
    }
    src
}

#[test]
fn twenty_thousand_lines_lower_in_linear_work() {
    assert!(generated_file(20_000).lines().count() >= 20_000);
    work::assert_linear("lines", 20_000, generated_file, |src| {
        let m = lower(src.as_bytes(), "big/generated.py");
        assert!(
            m.partial_ranges.is_empty(),
            "the generated file is valid Python"
        );
        assert!(m.functions.len() > 250);
    });
}

#[test]
fn lowering_is_deterministic() {
    let src = generated_file(500);
    let a = lower(src.as_bytes(), "det.py");
    let b = lower(src.as_bytes(), "det.py");
    assert_eq!(
        hunterkai_ir::display::dump(&a),
        hunterkai_ir::display::dump(&b)
    );
    assert_eq!(
        serde_json::to_string(&a).expect("json"),
        serde_json::to_string(&b).expect("json")
    );
}

fn golden_inputs() -> Vec<Vec<u8>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden");
    let mut paths: Vec<_> = fs::read_dir(dir)
        .expect("golden dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "py"))
        .collect();
    paths.sort();
    paths
        .into_iter()
        .map(|p| fs::read(p).expect("read"))
        .collect()
}

#[test]
fn every_prefix_of_every_golden_lowers() {
    for src in golden_inputs() {
        let step = (src.len() / 300).max(1);
        let mut cut = 0;
        while cut <= src.len() {
            lower(&src[..cut], "prefix.py");
            cut += step;
        }
    }
}

#[test]
fn mutated_goldens_lower() {
    // A small deterministic generator (no external crates).
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    const NOISE: &[u8] = b"()[]{}:,.=+-*/%'\"\\\n\t #@!<>|&^~fbrux0\xff\x80";
    for src in golden_inputs() {
        if src.is_empty() {
            continue;
        }
        for _ in 0..40 {
            let mut m = src.clone();
            for _ in 0..(1 + next() % 4) {
                let pos = (next() as usize) % m.len().max(1);
                let byte = NOISE[(next() as usize) % NOISE.len()];
                let last = m.len() - 1;
                match next() % 3 {
                    0 => m[pos.min(last)] = byte,
                    1 => m.insert(pos, byte),
                    _ => {
                        if m.len() > 1 {
                            m.remove(pos.min(last));
                        }
                    }
                }
            }
            lower(&m, "mutated.py");
        }
    }
}

#[test]
fn partial_ranges_cover_parser_errors() {
    let src = b"x = 1\ny = foo(a b)\nz = 2\n";
    let parsed =
        hunterkai_parse::parse(hunterkai_core::Lang::Python, src, MAX_DEPTH).expect("parse");
    let m = hunterkai_python::lower(&parsed, src, "e.py");
    for r in &parsed.error_ranges {
        assert!(
            m.partial_ranges
                .iter()
                .any(|p| p.start <= r.start && r.end <= p.end),
            "error range {r:?} missing from {:?}",
            m.partial_ranges
        );
    }
    // Code outside the error range is still lowered.
    assert_eq!(m.bindings.len(), 3);
}

/// The formulas of the checks of `src`'s functions.
fn check_formulas(m: &Module) -> Vec<&hunterkai_ir::Formula> {
    m.functions
        .iter()
        .flat_map(|f| f.checks.iter().map(|c| &c.formula))
        .collect()
}

#[test]
fn comprehension_filter_formulas_stay_bounded() {
    let n = 20_000;
    let filters = [
        // A long chain: one leaf of the whole condition.
        format!(
            "v = [c for c in s if c == 'a'{}]\n",
            " or c == 'b'".repeat(n)
        ),
        format!("v = [c for c in s if c{}]\n", " and c".repeat(n)),
        // Alternating operators, negations and parentheses nested past the formula's depth.
        format!(
            "v = [c for c in s if {}]\n",
            wrapped("(c or not (c and ", "c", "))", 40)
        ),
        format!("v = [c for c in s if {}c]\n", "not ".repeat(n)),
        format!("v = [c for c in s if {}]\n", wrapped("(", "c", ")", n)),
        // Many `if` clauses.
        format!("v = [c for c in s{}]\n", " if c".repeat(n)),
    ];
    for src in filters {
        let m = on_small_stack("a long filter", move || {
            lower_with_depth(src.as_bytes(), "filters.py", u32::MAX)
        });
        // `lower_with_depth` checks every formula against the lowerer's bounds.
        assert!(module_values(&m) > 0);
    }
    // Within the default parser depth a deep condition is cut, and the element is still checked
    // by what was lowered.
    let src = format!("v = [c for c in s if {}]\n", wrapped("(", "c", ")", n));
    let m = lower(src.as_bytes(), "filters.py");
    assert!(!m.partial_ranges.is_empty());
    assert_eq!(check_formulas(&m).len(), 1);
}

#[test]
fn a_long_chain_of_filters_keeps_at_most_the_bounded_leaves() {
    let src = format!(
        "v = [c for c in s if c == 'a'{}]\n",
        " or c == 'b'".repeat(100)
    );
    let m = lower(src.as_bytes(), "filters.py");
    let formulas = check_formulas(&m);
    assert_eq!(formulas.len(), 1);
    // Past the bound the whole chain is one leaf: its value, not a disjunction cut short.
    assert!(matches!(formulas[0], hunterkai_ir::Formula::Atom { .. }));
    let src = "v = [c for c in s if c == 'a' or c == 'b' or c.isdigit()]\n";
    let m = lower(src.as_bytes(), "filters.py");
    let formulas = check_formulas(&m);
    let hunterkai_ir::Formula::Or { parts } = formulas[0] else {
        panic!("a disjunction: {formulas:?}");
    };
    assert_eq!(parts.len(), 3);
}
