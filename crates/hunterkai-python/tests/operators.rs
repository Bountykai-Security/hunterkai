//! Which operators join their operands: `+` and `+=` are recorded as sums
//! ([`hunterkai_ir::Function::sums`]) and nothing else is, so that no reader takes a format or a
//! repeated text for text in the order it is written. And which hold nothing of them: those that
//! give a truth value whatever a class says ([`hunterkai_ir::Function::answers`]).

mod common;

use common::lower;
use hunterkai_ir::{OpKind, ValueKind};

/// The source text of every arithmetic operator of a module, first the ones recorded as sums.
fn operators(src: &str) -> (Vec<&str>, Vec<&str>) {
    let m = lower(src.as_bytes(), "operators.py");
    let mut found = (Vec::new(), Vec::new());
    for f in &m.functions {
        for (id, v) in (0u32..).zip(&f.values) {
            if !matches!(
                v.kind,
                ValueKind::Op {
                    op: OpKind::Arith,
                    ..
                }
            ) {
                assert!(!f.is_sum(id), "not an operator: {:?}", v.kind);
                continue;
            }
            let text = src
                .get(v.span().start_byte as usize..v.span().end_byte as usize)
                .expect("the span is in the source");
            if f.is_sum(id) {
                found.0.push(text);
            } else {
                found.1.push(text);
            }
        }
    }
    found
}

#[test]
fn only_plus_joins_its_operands() {
    let (sums, others) = operators(
        "\
def f(a, b):
    c = a + b + a
    c += b
    c -= b
    c %= b
    return [a % b, a * b, a / b, a // b, a - b, a | b, a & b, a ^ b, a @ b, a ** b, a << b, c]
",
    );
    assert_eq!(sums, ["a + b + a", "c += b"]);
    assert_eq!(
        others,
        [
            "c -= b", "c %= b", "a % b", "a * b", "a / b", "a // b", "a - b", "a | b", "a & b",
            "a ^ b", "a @ b", "a ** b", "a << b"
        ]
    );
}

#[test]
fn a_format_held_by_another_scope_is_no_sum() {
    let (sums, others) = operators(
        "\
URL = 'https://%s/items'

def f(host):
    a = URL % host
    b = a + host
    return URL % (host,) + b
",
    );
    assert_eq!(sums, ["a + host", "URL % (host,) + b"]);
    assert_eq!(others, ["URL % host", "URL % (host,)"]);
}

#[test]
fn a_format_too_long_to_copy_again_is_no_sum() {
    for (template, line) in [
        ("x%s".repeat(4_096), "x = letter % host\n"),
        ("x{0}".repeat(4_096), "x = letter.format(host)\n"),
    ] {
        let src = format!("letter = '{template}'\n{}", line.repeat(300));
        let (sums, others) = operators(&src);
        assert!(sums.is_empty(), "{line}: {sums:?}");
        assert!(!others.is_empty(), "{line}: every template was copied");
    }
}

#[test]
fn only_what_no_class_decides_is_an_answer() {
    let src = "\
def f(a, b, c):
    return [
        not a, a is b, a is not b, a in b, a not in b, a is b in c,
        a == b, a != b, a < b, a <= b, a > b, a >= b, a is b == c, -a, +a, ~a, a - b,
        a and b, a if b else c,
    ]
";
    let m = lower(src.as_bytes(), "operators.py");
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
            "not a",
            "a is b",
            "a is not b",
            "a in b",
            "a not in b",
            "a is b in c"
        ]
    );
    assert_eq!(
        others,
        [
            "a == b",
            "a != b",
            "a < b",
            "a <= b",
            "a > b",
            "a >= b",
            "a is b == c",
            "-a",
            "+a",
            "~a",
            "a - b"
        ]
    );
}
