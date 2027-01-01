//! At most one finding per (construct, class, source): field-path atoms do not fire on values
//! that cannot hold the field, and when several atoms model one call, the most specific one
//! is kept with the others named in its evidence. Across classes, a field path held only as a
//! whole defers to the atom that reports the whole argument.

use hunterkai_core::VulnClass;
use hunterkai_core::record::AtomRole;
use hunterkai_flow::testkit::{ModuleBuilder, lit, run, specs, val};
use hunterkai_flow::{FlowCandidate, FlowResult};

use crate::common::*;

/// Two atoms model one query call of an invented driver: its text argument, and the `text`
/// field of a query config object passed instead.
const JS_QUERY: &str = r#"
pack: t-js-query
family: js
version: 1
sinks:
  - id: t.dbx.query
    path: dbx.query
    class: sql-injection
    args: [0]
    position: query-text
    fix_note: sql-parameterize
  - id: t.dbx.query-config
    path: dbx.query
    class: sql-injection
    args: [0]
    field: text
    position: query-text
    fix_note: sql-parameterize
"#;

/// What `dbx.query(..)` receives in one case; `x` is `location.hash`.
enum Arg0 {
    /// `"SELECT " + x`.
    Built,
    /// `{ text: "SELECT " + x }`.
    Config,
    /// `x` itself: a value of unknown shape.
    Whole,
    /// `x + y` of two unknown values (a JavaScript string or number).
    Sum,
}

fn js_query_cases(cases: &[Arg0]) -> FlowResult {
    let mut m = ModuleBuilder::js("src/queries.js");
    for (i, case) in cases.iter().enumerate() {
        let f = m.func(&format!("case{i}"), &["y"]);
        let mut b = m.f(f);
        let l = b.global("location");
        let x = b.field(l, "hash");
        let arg = match case {
            Arg0::Built => b.concat(&[lit("SELECT "), val(x)]),
            Arg0::Config => {
                let t = b.concat(&[lit("SELECT "), val(x)]);
                b.obj(&[("text", t)])
            }
            Arg0::Whole => x,
            Arg0::Sum => {
                let y = b.param(0);
                b.sum(x, y)
            }
        };
        let d = b.global("dbx");
        b.method(d, "query", &[arg]);
    }
    run(vec![m.build()], &specs(&[JS_PACK, JS_QUERY]))
}

fn sink_atoms(c: &FlowCandidate) -> Vec<String> {
    c.atoms
        .iter()
        .filter(|a| a.role == AtomRole::Sink)
        .map(|a| a.id.clone())
        .collect()
}

#[test]
fn a_field_path_atom_does_not_fire_on_built_text() {
    let r = js_query_cases(&[Arg0::Built, Arg0::Sum]);
    assert_eq!(r.candidates.len(), 2, "{:#?}", r.candidates);
    for c in &r.candidates {
        assert_eq!(c.sink_atom, "t.dbx.query");
        assert_eq!(sink_atoms(c), vec!["t.dbx.query".to_string()]);
    }
}

#[test]
fn a_field_path_atom_fires_on_the_field_it_names() {
    let r = js_query_cases(&[Arg0::Config]);
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.sink_atom, "t.dbx.query-config");
}

#[test]
fn atoms_of_one_call_class_and_source_give_one_finding() {
    let r = js_query_cases(&[Arg0::Whole]);
    let c = only(&r, VulnClass::SqlInjection);
    // The text argument itself is more specific than a field it only may hold as a whole.
    assert_eq!(c.sink_atom, "t.dbx.query");
    assert_eq!(
        sink_atoms(&c),
        vec!["t.dbx.query".to_string(), "t.dbx.query-config".to_string()]
    );
    let note = &c.witness.last().expect("a sink step").note;
    assert!(
        note.contains("also modelled by sink atom `t.dbx.query-config`"),
        "{note}"
    );
}

/// A filter whose keys the attacker controls, and the `$where` field of a filter: one class,
/// two atoms (as a document-database pack may model them).
const PY_FILTER: &str = r#"
pack: t-py-filter
family: python
version: 1
sinks:
  - id: t.docdb.operator
    path: docdb.find
    class: nosql-injection
    args: [0]
    position: property-name
    fix_note: nosql
  - id: t.docdb.where
    path: docdb.find
    class: nosql-injection
    args: [0]
    field: $where
    position: code
    fix_note: nosql
"#;

#[test]
fn a_whole_filter_is_one_operator_injection_and_a_where_clause_another() {
    let mut m = ModuleBuilder::python("app/catalog.py");
    py_request(&mut m);
    let f = m.func("whole_filter", &[]);
    let mut b = m.f(f);
    let q = py_arg(&mut b);
    let d = b.global("docdb");
    b.method(d, "find", &[q]);
    let f = m.func("where_clause", &[]);
    let mut b = m.f(f);
    let q = py_arg(&mut b);
    let code = b.concat(&[lit("this.price < "), val(q)]);
    let filter = b.obj(&[("$where", code)]);
    let d = b.global("docdb");
    b.method(d, "find", &[filter]);
    let r = run(vec![m.build()], &specs(&[PY_PACK, PY_FILTER]));
    assert_eq!(r.candidates.len(), 2, "{:#?}", r.candidates);
    let whole = r
        .candidates
        .iter()
        .find(|c| c.sink.symbol.as_deref() == Some("app.catalog.whole_filter"))
        .expect("the whole filter is reported");
    assert_eq!(whole.sink_atom, "t.docdb.operator");
    assert!(sink_atoms(whole).contains(&"t.docdb.where".to_string()));
    let clause = r
        .candidates
        .iter()
        .find(|c| c.sink.symbol.as_deref() == Some("app.catalog.where_clause"))
        .expect("the where clause is reported");
    assert_eq!(clause.sink_atom, "t.docdb.where");
}

/// Two different sources at one call are two findings; merging is per source.
#[test]
fn different_sources_at_one_call_stay_separate() {
    let mut m = ModuleBuilder::js("src/two.js");
    m.require("webfw", "webfw");
    let f = m.func("both", &[]);
    let mut b = m.f(f);
    let l = b.global("location");
    let x = b.field(l, "hash");
    let d = b.global("document");
    let cookie = b.field(d, "cookie");
    let s = b.concat(&[lit("SELECT "), val(x), lit(" AND "), val(cookie)]);
    let q = b.global("dbx");
    b.method(q, "query", &[s]);
    let pack = r#"
pack: t-js-cookie
family: js
version: 1
sources:
  - id: t.js.cookie
    path: document.cookie
"#;
    let r = run(vec![m.build()], &specs(&[JS_PACK, JS_QUERY, pack]));
    let mut roots: Vec<&str> = r
        .candidates
        .iter()
        .map(|c| c.source_atoms[0].as_str())
        .collect();
    roots.sort_unstable();
    assert_eq!(roots, vec!["t.js.cookie", "t.js.location"]);
}

/// The filter atoms of [`PY_FILTER`] with the `$where` atom in the code-injection class, as in
/// the built-in packs: JavaScript run by the database is code injection there.
const PY_FILTER_CODE: &str = r#"
pack: t-py-filter-code
family: python
version: 1
sinks:
  - id: t.docdb.operator
    path: docdb.find
    class: nosql-injection
    args: [0]
    text_keys: [$where]
    fix_note: nosql
  - id: t.docdb.where
    path: docdb.find
    class: code-injection
    args: [0]
    field: $where
    position: code
    fix_note: code
"#;

#[test]
fn a_whole_argument_is_one_finding_across_classes() {
    let mut m = ModuleBuilder::python("app/catalog.py");
    py_request(&mut m);
    // The whole filter is request data: `$where` is only inferred from that.
    let f = m.func("whole_filter", &[]);
    let mut b = m.f(f);
    let q = py_arg(&mut b);
    let d = b.global("docdb");
    b.method(d, "find", &[q]);
    // A `$where` entry built from request data is seen in the literal.
    let f = m.func("where_clause", &[]);
    let mut b = m.f(f);
    let q = py_arg(&mut b);
    let code = b.concat(&[lit("this.price < "), val(q)]);
    let filter = b.obj(&[("$where", code)]);
    let d = b.global("docdb");
    b.method(d, "find", &[filter]);
    let r = run(vec![m.build()], &specs(&[PY_PACK, PY_FILTER_CODE]));
    let at = |symbol: &str| -> Vec<(VulnClass, String)> {
        let mut v: Vec<(VulnClass, String)> = r
            .candidates
            .iter()
            .filter(|c| c.sink.symbol.as_deref() == Some(symbol))
            .map(|c| (c.class, c.sink_atom.clone()))
            .collect();
        v.sort();
        v
    };
    assert_eq!(
        at("app.catalog.whole_filter"),
        vec![(VulnClass::NosqlInjection, "t.docdb.operator".to_string())]
    );
    let whole = r
        .candidates
        .iter()
        .find(|c| c.sink.symbol.as_deref() == Some("app.catalog.whole_filter"))
        .expect("the whole filter is reported");
    assert!(sink_atoms(whole).contains(&"t.docdb.where".to_string()));
    let note = whole.witness.last().map(|s| s.note.as_str()).unwrap_or("");
    assert!(
        note.contains("also modelled by sink atom `t.docdb.where`"),
        "{note}"
    );
    // A seen `$where` entry stays its own finding next to the filter that holds it.
    assert_eq!(
        at("app.catalog.where_clause"),
        vec![
            (VulnClass::NosqlInjection, "t.docdb.operator".to_string()),
            (VulnClass::CodeInjection, "t.docdb.where".to_string()),
        ]
    );
}

#[test]
fn a_computed_key_taints_the_literal_that_holds_it() {
    // `docdb.find({[q]: 1})`: the key, not the value, comes from the request.
    let mut m = ModuleBuilder::python("app/catalog.py");
    py_request(&mut m);
    let f = m.func("chosen_operator", &[]);
    let mut b = m.f(f);
    let q = py_arg(&mut b);
    let one = b.num(1);
    let filter = b.value(hunterkai_ir::ValueKind::Container {
        container: hunterkai_ir::ContainerKind::Dict,
        entries: vec![hunterkai_ir::Entry {
            key: Some(hunterkai_ir::EntryKey::Computed { value: q }),
            value: one,
        }],
    });
    let d = b.global("docdb");
    b.method(d, "find", &[filter]);
    let r = run(vec![m.build()], &specs(&[PY_PACK, PY_FILTER_CODE]));
    let c = only(&r, VulnClass::NosqlInjection);
    assert_eq!(c.sink_atom, "t.docdb.operator");
    assert!(of_class(&r, VulnClass::CodeInjection).is_empty());
}
