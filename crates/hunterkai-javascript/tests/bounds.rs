//! The work bounds of the JavaScript lowering: code past one is still lowered, and the module
//! notes the bound; code within it notes nothing.

use hunterkai_core::FileKind;
use hunterkai_ir::{LoweringBound, Module};

fn lower(name: &str, source: &str) -> Module {
    let units = hunterkai_parse::parse_file(FileKind::from_path(name), source.as_bytes(), 512)
        .expect("parses");
    hunterkai_javascript::lower(&units, source.as_bytes(), name)
}

/// `past` notes `bound` once and `within` notes nothing.
#[track_caller]
fn check(name: &str, bound: LoweringBound, past: &str, within: &str) {
    let m = lower(name, past);
    let noted: Vec<_> = m.bound_hits.iter().map(|(&b, &n)| (b, n)).collect();
    assert_eq!(noted, [(bound, 1)]);
    let m = lower(name, within);
    assert!(m.bound_hits.is_empty(), "{:?}", m.bound_hits);
}

#[test]
fn a_template_with_many_parts_inside_a_concatenation() {
    let page = |parts: usize| {
        let inner: String = (0..parts).map(|i| format!("${{p{i}}}")).collect();
        format!("function page(q) {{ return \"<p>\" + `{inner}` + q; }}\n")
    };
    check("page.js", LoweringBound::StringParts, &page(65), &page(64));
}

#[test]
fn a_template_with_much_text_inside_a_concatenation() {
    let page = |bytes: usize| {
        format!(
            "function page(p, q) {{ return \"<p>\" + `{}${{p}}` + q; }}\n",
            "a".repeat(bytes)
        )
    };
    check(
        "page.js",
        LoweringBound::StringParts,
        &page(4097),
        &page(4096),
    );
}

#[test]
fn a_literal_longer_than_the_ir_keeps() {
    let bytes = 64 * 1024;
    let literals: [fn(&str) -> String; 5] = [
        |text| format!("const s = \"{text}\";\n"),
        |text| format!("const s = `{text}`;\n"),
        |text| format!("const s = /{text}/;\n"),
        |text| format!("const s = {{ [`{text}`]: 1 }};\n"),
        |text| format!("const s = q + \"{text}\";\n"),
    ];
    for literal in literals {
        check(
            "text.js",
            LoweringBound::LiteralBytes,
            &literal(&"a".repeat(bytes + 1)),
            &literal(&"a".repeat(bytes)),
        );
    }
    let markup = |n: usize| {
        let text = "a".repeat(n);
        format!("const s = <p title=\"{text}\">b</p>;\n")
    };
    check(
        "text.jsx",
        LoweringBound::LiteralBytes,
        &markup(bytes + 1),
        &markup(bytes),
    );
}

#[test]
fn a_membership_test_of_many_constants() {
    let kinds = |n: usize| -> String {
        let items: Vec<String> = (0..n).map(|i| format!("\"k{i}\"")).collect();
        items.join(", ")
    };
    let local = |n: usize| {
        format!(
            "function pick(k) {{ if ([{}].includes(k)) {{ return k; }} return null; }}\n",
            kinds(n)
        )
    };
    check(
        "kinds.js",
        LoweringBound::MembershipTest,
        &local(65),
        &local(64),
    );
    let module = |n: usize| {
        format!(
            "const KINDS = [{}];\nfunction pick(k) {{ if (KINDS.includes(k)) {{ return k; }} return null; }}\n",
            kinds(n)
        )
    };
    check(
        "kinds.js",
        LoweringBound::MembershipTest,
        &module(65),
        &module(64),
    );
}

#[test]
fn a_membership_test_inside_many_negations() {
    let pick = |n: usize| {
        format!(
            "function pick(k) {{ if ({}[\"a\"].includes(k)) {{ return 1; }} return null; }}\n",
            "!".repeat(n)
        )
    };
    let m = lower("kinds.js", &pick(9));
    assert_eq!(
        m.bound_hits.get(&LoweringBound::MembershipTest),
        Some(&1),
        "{:?}",
        m.bound_hits
    );
    let m = lower("kinds.js", &pick(4));
    assert!(m.bound_hits.is_empty(), "{:?}", m.bound_hits);
}

#[test]
fn a_type_nested_deeper_than_its_name_is_looked_for() {
    let typed = |n: usize| {
        format!(
            "export function run(db: {}Session{}) {{ return db; }}\n",
            "Readonly<".repeat(n),
            ">".repeat(n)
        )
    };
    check(
        "run.ts",
        LoweringBound::TypeAnnotation,
        &typed(33),
        &typed(32),
    );
}

#[test]
fn a_function_body_past_the_scan_for_its_variables() {
    let body = |n: usize| {
        format!(
            "function run() {{ {} var late = 1; return late; }}\n",
            ";".repeat(n)
        )
    };
    let m = lower("run.js", &body((1 << 20) + 1));
    assert_eq!(m.bound_hits.get(&LoweringBound::ScanNodes), Some(&1));
    let m = lower("run.js", &body(1 << 10));
    assert!(m.bound_hits.is_empty(), "{:?}", m.bound_hits);
}
