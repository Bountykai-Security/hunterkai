//! Correct code that the grammars do not read (`hunterkai_parse` reads such a file a second time):
//! the module holds the text and the positions of the file, not those of what the parser saw.

use hunterkai_core::FileKind;
use hunterkai_ir::{Call, Const, Module, ValueKind};

fn lower(name: &str, source: &str) -> Module {
    let units = hunterkai_parse::parse_file(FileKind::from_path(name), source.as_bytes(), 512)
        .expect("parses");
    assert!(units.iter().all(|unit| !unit.is_partial()), "{source}");
    hunterkai_javascript::lower(&units, source.as_bytes(), name)
}

/// Every string of the module.
fn strings(m: &Module) -> Vec<&str> {
    let values = m.functions.iter().flat_map(|f| &f.values);
    let of = |kind| match kind {
        &ValueKind::Const {
            value: Const::Str(ref s),
        } => Some(s.as_str()),
        _ => None,
    };
    values.filter_map(|v| of(&v.kind)).collect()
}

fn call<'m>(m: &'m Module, text: &str) -> &'m Call {
    let calls = m.functions.iter().flat_map(|f| &f.calls);
    let mut calls = calls.filter(|c| c.text == text);
    calls
        .next()
        .unwrap_or_else(|| panic!("no call of {text}: {m:?}"))
}

#[test]
fn a_bare_ampersand_is_text_of_the_file() {
    let source = "export const Bar = ({ q }) => (\n  <p title=\"R&D &amp; Q&A\">\n    Save & close {q & 1}\n    <a href=\"/list?page=2&all=1\">more &lt;</a>\n  </p>\n);\n";
    for name in ["bar.jsx", "bar.tsx"] {
        let m = lower(name, source);
        let strings = strings(&m);
        for wanted in ["R&D & Q&A", "Save & close ", "/list?page=2&all=1", "more "] {
            assert!(strings.contains(&wanted), "no {wanted:?} in {strings:?}");
        }
        assert!(!strings.iter().any(|s| s.contains('\u{1}')), "{strings:?}");
    }
}

#[test]
fn a_template_tag_with_type_arguments_is_a_call() {
    let source = "export async function find(id: string) {\n  return db.sql<{ id: string }[]>`select ${id}`;\n}\n";
    let m = lower("find.ts", source);
    let find = call(&m, "db.sql");
    let span = &find.span;
    let written = &source[span.start_byte as usize..span.end_byte as usize];
    assert_eq!(written, "db.sql<{ id: string }[]>`select ${id}`");
    assert_eq!((span.start_line, span.start_col), (2, 10));
    // As without the type arguments.
    let plain = lower("find.ts", &source.replace("<{ id: string }[]>", ""));
    let plain = call(&plain, "db.sql");
    assert_eq!(find.kind, plain.kind);
    assert_eq!(find.args.len(), plain.args.len());
}

#[test]
fn a_call_with_an_import_type_is_a_call() {
    let source = "const real = await load<\r\n  typeof import(\"./real\")\r\n>();\r\nreal.run(\"a & b\");\r\n";
    let m = lower("load.ts", source);
    assert!(call(&m, "load").args.is_empty());
    let run = call(&m, "real.run");
    assert_eq!((run.span.start_line, run.span.start_col), (4, 1));
    // The type is not loaded when the program runs.
    assert!(m.imports.is_empty(), "{:?}", m.imports);
    assert!(strings(&m).contains(&"a & b"));
}
