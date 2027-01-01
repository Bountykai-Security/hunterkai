//! Constants held by names, and the strings and membership tests that use them: what a module
//! copies stays in proportion to its source, no text is lost past the bounds, the module counts
//! where it reached them, the code after that place is lowered as before, and a string built
//! from a thousand lines reaches none.

use std::collections::HashMap;
use std::fmt::Write as _;

use hunterkai_core::FileKind;
use hunterkai_ir::{
    BindingTarget, Const, Function, LoweringBound, Module, StrPart, ValueId, ValueKind,
};

fn lower(source: &str) -> Module {
    let name = "strings.js";
    let units = hunterkai_parse::parse_file(FileKind::from_path(name), source.as_bytes(), 512)
        .expect("parses");
    hunterkai_javascript::lower(&units, source.as_bytes(), name)
}

/// The text and the parts of every value of a module, in bytes, as the lowering counts them.
fn held(m: &Module) -> usize {
    let of = |kind: &ValueKind| match kind {
        ValueKind::Const {
            value: Const::Str(s),
        } => s.len(),
        ValueKind::Concat { parts } => parts
            .iter()
            .map(|p| match p {
                StrPart::Lit { text } => 32 + text.len(),
                StrPart::Val { .. } => 32,
            })
            .sum(),
        _ => 0,
    };
    let values = m.functions.iter().flat_map(|f| &f.values);
    values.map(|v| of(&v.kind)).sum()
}

/// How long the text of a value is when every string in it is written out, for values built from
/// constants and strings only.
fn described(f: &Function, v: ValueId, seen: &mut HashMap<ValueId, u128>) -> u128 {
    if let Some(&n) = seen.get(&v) {
        return n;
    }
    let n = match &f.value(v).expect("a value of the function").kind {
        ValueKind::Const {
            value: Const::Str(s),
        } => s.len() as u128,
        ValueKind::Concat { parts } => parts
            .iter()
            .map(|p| match p {
                StrPart::Lit { text } => text.len() as u128,
                StrPart::Val { value } => described(f, *value, seen),
            })
            .sum(),
        other => panic!("not a string: {other:?}"),
    };
    seen.insert(v, n);
    n
}

/// A 60 KB string, then `line` three thousand times (`@` is the string).
fn reused(line: &str) -> String {
    let mut s = format!("let k = '{}';\n", "a".repeat(60_000));
    for _ in 0..3000 {
        s.push_str(&line.replace('@', "k"));
        s.push('\n');
    }
    s
}

/// A 60 KB string, an array of 64 times that string, and a function with `line` three thousand
/// times (`@` is the array).
fn tested(line: &str) -> String {
    let mut s = format!(
        "const k = '{}';\nconst names = [{}];\nfunction pick(x, y) {{\n",
        "a".repeat(60_000),
        ["k"; 64].join(", ")
    );
    for _ in 0..3000 {
        s.push_str(&line.replace('@', "names"));
        s.push('\n');
    }
    s.push_str("}\n");
    s
}

#[test]
fn what_a_module_copies_stays_in_proportion_to_its_source() {
    let strings = LoweringBound::StringParts;
    let members = LoweringBound::MembershipTest;
    let shapes = [
        ("one more character", reused("x = @ + 'b';"), strings),
        ("append", reused("y = @; y += 'b';"), strings),
        (
            "many in one string",
            reused(&format!("x = {};", vec!["@ + y"; 40].join(" + "))),
            strings,
        ),
        ("membership", tested("@.includes(x) ? x : 0;"), members),
        ("no membership", tested("!@.includes(x) ? 0 : x;"), members),
        (
            "branch",
            tested("if (@.includes(x)) { log(x); } x = read();"),
            members,
        ),
    ];
    for (name, src, bound) in shapes {
        let m = lower(&src);
        let held = held(&m);
        // What a module may copy (512 bytes for each of its first 65,536 and 32 for each of the
        // others), its own text, and one part for each place that refers to a value instead.
        let later = src.len().saturating_sub(1 << 16);
        let most = (src.len() - later) * 512 + later * 32 + src.len() * 33;
        assert!(held <= most, "{name}: {held} bytes from {}", src.len());
        let hit: Vec<LoweringBound> = m.bound_hits.keys().copied().collect();
        assert_eq!(hit, [bound], "{name}");
        // A bound on work is no code that was not lowered.
        assert!(m.partial_ranges.is_empty(), "{name}");
    }
}

#[test]
fn code_after_long_copies_is_lowered_as_if_it_stood_alone() {
    let code = "const kinds = ['asc', 'desc'];\nfunction last(a, b) {\n  \
                const order = kinds.includes(b) ? b : 'asc';\n  \
                return 'SELECT id FROM ' + a + ' ORDER BY id ' + order;\n}\n";
    let kinds = |m: &Module| -> Vec<ValueKind> {
        let last = m.functions.last().expect("the function");
        last.values.iter().map(|v| v.kind.clone()).collect()
    };
    let alone = lower(code);
    assert!(alone.bound_hits.is_empty());
    for before in [tested("@.includes(x) ? x : 0;"), reused("x = @ + 'b';")] {
        let m = lower(&format!("{before}{code}"));
        assert!(!m.bound_hits.is_empty());
        assert!(m.partial_ranges.is_empty());
        assert_eq!(kinds(&m), kinds(&alone));
    }
}

#[test]
fn a_test_of_another_value_copies_no_constants() {
    // The taken operand is not the tested one, or the condition tests no local variable: the
    // constants would not be used.
    for line in [
        "@.includes(x) ? 0 : x;",
        "@.includes(x) ? y : 0;",
        "if (@.includes(x.name)) { log(x); }",
        "if (@.includes(z)) { log(x); }",
    ] {
        let m = lower(&tested(line));
        assert!(m.bound_hits.is_empty(), "{line}: {:?}", m.bound_hits);
        assert!(held(&m) < 1 << 20, "{line}");
    }
}

#[test]
fn a_string_doubled_line_after_line_stays_small() {
    let mut src = String::from("let s0 = 'ab';\n");
    for i in 1..=40 {
        let _ = writeln!(src, "let s{i} = s{} + s{};", i - 1, i - 1);
    }
    let m = lower(&src);
    assert!(held(&m) <= src.len() * 512);
    assert_eq!(length_of(&m, "s40"), 2 << 40);
}

#[test]
fn no_text_is_lost_past_the_bounds() {
    // Three copies of a string of which one string holds at most one.
    let src = format!(
        "let k = '{}';\nlet s = k + k + '-' + k;\n",
        "a".repeat(40_000)
    );
    let m = lower(&src);
    assert_eq!(m.bound_hits.get(&LoweringBound::StringParts), Some(&2));
    assert!(m.partial_ranges.is_empty());
    assert_eq!(length_of(&m, "s"), 3 * 40_000 + 1);
}

#[test]
fn a_string_built_from_a_thousand_lines_reaches_no_bound() {
    let mut src = String::from("function page() {\n  let s = '';\n");
    for _ in 0..1000 {
        src.push_str("  s += '<li class=\"entry\"><a href=\"/help\">a line of a page</a></li>';\n");
    }
    src.push_str("  return s;\n}\n");
    let m = lower(&src);
    assert!(m.bound_hits.is_empty(), "{:?}", m.bound_hits);
}

/// How long the string bound to a module-level name is when it is written out.
fn length_of(m: &Module, name: &str) -> u128 {
    let target = m
        .bindings
        .iter()
        .find(|b| b.name == name)
        .map(|b| &b.target);
    let Some(&BindingTarget::Value { value }) = target else {
        panic!("{name} is bound to a value: {target:?}");
    };
    described(&m.functions[0], value, &mut HashMap::new())
}
