//! Built texts that may hold a value converted or cut are named by their function
//! ([`hunterkai_ir::Function::converting`]), and texts that take it as it is are not.

mod common;

use common::lower;

/// The lines of `src` with a built text that converts or cuts a value it takes in.
fn converting(src: &str) -> Vec<u32> {
    let m = lower(src.as_bytes(), "texts.py");
    let texts = m
        .functions
        .iter()
        .flat_map(|f| f.converting.iter().filter_map(|&v| f.value(v)));
    let mut lines: Vec<u32> = texts.map(|v| v.span().start_line).collect();
    lines.sort_unstable();
    lines.dedup();
    lines
}

#[test]
fn conversions_and_precisions_are_named() {
    let src = r#"def f(name, size):
    a = f"<{name!r}>"
    b = f"<{name:.20}>"
    c = f"<{name:.{size}}>"
    d = f"<{name=}>"
    e = "<{!a}>".format(name)
    g = "<{0:<20.20s}>".format(name)
    h = "<%r>" % name
    i = "<%.20s> <%s>" % (name, size)
    j = "<%(name).20s>" % {"name": name}
    return a, b, c, d, e, g, h, i, j
"#;
    assert_eq!(converting(src), [2, 3, 4, 5, 6, 7, 8, 9, 10]);
}

#[test]
fn texts_that_take_a_value_as_it_is_are_not() {
    let src = r#"def f(name, size):
    a = f"<{name}>"
    b = f"<{name!s:>20}>"
    c = f"<{size:.2f}>"
    d = "<{}> {:,.0f}".format(name, size)
    e = "<%s> %5.1f" % (name, size)
    g = "<" + name + ">"
    h = "<".join([name, size])
    return a, b, c, d, e, g, h
"#;
    assert_eq!(converting(src), [0_u32; 0]);
}

#[test]
fn a_text_copied_into_another_brings_its_conversions() {
    let src = r#"def f(name):
    short = f"{name:.20}"
    a = "<" + short + ">"
    b = f"<{short}>"
    c = "<"
    c += short
    d = f"<{name}>"
    return a, b, c, d
"#;
    assert_eq!(converting(src), [2, 3, 4, 6]);
}
