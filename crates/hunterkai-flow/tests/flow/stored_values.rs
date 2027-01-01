//! Stored values: request data written to a database through a made-up ORM, read back by a
//! later read of the same model in another function, and rendered there. Such a flow is class
//! `xss-stored`, always Plausible (`modelled-store`), and pairs writes and reads by model and
//! field only.

use hunterkai_core::record::{AtomRole, StepKind};
use hunterkai_core::{BlockingCause, VulnClass};
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, lit, run, specs, val};
use hunterkai_flow::{FlowOptions, FlowResult, WorkBounds};
use hunterkai_ir::{Arg, CallKind, ParamKind, SpreadKind, ValueId};
use hunterkai_specs::SpecSet;

use crate::common::{of_class, only};

/// Made-up names: `orm.Db()` is a database whose `insert(Model, field=...)` writes fields,
/// `save(obj)` writes an object, `commit()` writes the objects a function changed, `rows(Model)`
/// and `get(Model, key)` read objects back; `orm.Model` subclasses are models whose
/// constructor's keywords set fields. `web.input()` is request data, `web.html(x)` renders HTML
/// and `web.escape(x)` encodes it.
const PACK: &str = r#"
pack: t-stored
family: python
version: 1
types:
  - id: t.stored.db
    path: "orm.Db()"
    type: orm.Db
sources:
  - id: t.stored.input
    path: "web.input()"
    tests: {must_flow: "x", must_not_flow: "y"}
sinks:
  - id: t.stored.html
    path: web.html
    class: xss-reflected
    fix_note: xss-escape-output
    tests: {must_flow: "x", must_not_flow: "y"}
sanitizers:
  - id: t.stored.escape
    path: web.escape
    classes: [xss-reflected, xss-dom, xss-stored]
    tests: {must_flow: "x", must_not_flow: "y"}
stored_writes:
  - id: t.stored.insert
    path: orm.Db.insert
    model: 0
    keywords: true
    tests: {must_flow: "x", must_not_flow: "y"}
  - id: t.stored.save
    path: orm.Db.save
    instance: 0
    tests: {must_flow: "x", must_not_flow: "y"}
  - id: t.stored.commit
    path: orm.Db.commit
    changed: true
    tests: {must_flow: "x", must_not_flow: "y"}
  - id: t.stored.object
    path: orm.Model
    builds: true
    model: callee
    keywords: true
    tests: {must_flow: "x", must_not_flow: "y"}
stored_reads:
  - id: t.stored.rows
    path: orm.Db.rows
    model: 0
    tests: {must_flow: "x", must_not_flow: "y"}
  - id: t.stored.get
    path: orm.Db.get
    model: 0
    tests: {must_flow: "x", must_not_flow: "y"}
stored_fields:
  - id: t.stored.default-key
    path: orm.Model
    site: base
    implicit: [id]
    tests: {must_flow: "x", must_not_flow: "y"}
  - id: t.stored.auto
    path: orm.Auto
    site: declaration
    tests: {must_flow: "x", must_not_flow: "y"}
  - id: t.stored.server-default
    path: orm.Column
    site: declaration
    when: [{arg: server_default, absent: false}]
    tests: {must_flow: "x", must_not_flow: "y"}
  - id: t.stored.integer-key
    path: orm.Column
    site: declaration
    when: [{arg: key, equals: true}, {arg: 0, path: "orm.{Int,Int()}"}]
    tests: {must_flow: "x", must_not_flow: "y"}
  - id: t.stored.define
    path: orm.Db.define
    site: definition
    fields: {arg: 1}
    entry_when: [{field: key, equals: true}]
    implicit: [stamp]
    tests: {must_flow: "x", must_not_flow: "y"}
"#;

fn pack() -> SpecSet {
    specs(&[PACK])
}

/// A module with `import orm`, `import web`, `db = orm.Db()` and `class Note(orm.Model)`.
fn notes_module(path: &str) -> ModuleBuilder {
    let mut m = ModuleBuilder::python(path);
    let orm = m.import_module("orm");
    m.import_module("web");
    let base = {
        let mut b = m.body();
        let o = b.import(orm);
        let db = b.method(o, "Db", &[]);
        m.bind_value("db", db);
        let mut b = m.body();
        let o = b.import(orm);
        b.field(o, "Model")
    };
    m.class("Note", &[base]);
    m
}

/// `web.<name>(args)` in a function.
fn web(b: &mut FnBuilder<'_>, name: &str, args: &[ValueId]) -> ValueId {
    let w = b.global("web");
    b.method(w, name, args)
}

/// `db.<name>(args, **kw)` in a function.
fn db(b: &mut FnBuilder<'_>, name: &str, args: &[ValueId], kw: &[(&str, ValueId)]) -> ValueId {
    let d = b.global("db");
    b.method_kw(d, name, args, kw)
}

/// `def save_note(): db.insert(Note, body=web.input())`.
fn insert_body(m: &mut ModuleBuilder, escape: bool) {
    let f = m.func("save_note", &[]);
    let mut b = m.f(f);
    let mut body = web(&mut b, "input", &[]);
    if escape {
        body = web(&mut b, "escape", &[body]);
    }
    let note = b.global("Note");
    db(&mut b, "insert", &[note], &[("body", body)]);
}

/// `def show_notes(): for n in db.rows(Note): web.html("<p>" + n.<field> + "</p>")`.
fn render_rows(m: &mut ModuleBuilder, field: &str, escape: bool) {
    let f = m.func("show_notes", &[]);
    let mut b = m.f(f);
    let note = b.global("Note");
    let rows = db(&mut b, "rows", &[note], &[]);
    let n = b.iter(rows);
    let mut v = b.field(n, field);
    if escape {
        v = web(&mut b, "escape", &[v]);
    }
    let html = b.concat(&[lit("<p>"), val(v), lit("</p>")]);
    web(&mut b, "html", &[html]);
}

fn stored(r: &FlowResult) -> Vec<&hunterkai_flow::FlowCandidate> {
    of_class(r, VulnClass::XssStored)
}

#[test]
fn a_field_written_from_the_request_and_rendered_after_a_read_is_stored_xss() {
    let mut m = notes_module("app/notes.py");
    insert_body(&mut m, false);
    render_rows(&mut m, "body", false);
    let r = run(vec![m.build()], &pack());
    let c = only(&r, VulnClass::XssStored);
    assert_eq!(c.blocking_cause, Some(BlockingCause::ModelledStore));
    assert_eq!(c.stored_hops, 1);
    assert_eq!(c.sink_atom, "t.stored.html");
    assert_eq!(
        c.source_atoms.first().map(String::as_str),
        Some("t.stored.input")
    );
    assert_eq!(c.source.symbol.as_deref(), Some("app.notes.save_note"));
    assert_eq!(c.sink.symbol.as_deref(), Some("app.notes.show_notes"));
    // The evidence runs from the request to the write, then from the read to the sink.
    let notes: Vec<&str> = c.witness.iter().map(|s| s.note.as_str()).collect();
    assert!(
        notes
            .iter()
            .any(|n| n.contains("written to the database by `t.stored.insert`")),
        "{notes:#?}"
    );
    assert!(
        notes.iter().any(
            |n| n.contains("read back from the database by `t.stored.rows`")
                && n.contains("modelled, not proved")
        ),
        "{notes:#?}"
    );
    assert_eq!(c.witness.first().map(|s| s.kind), Some(StepKind::Source));
    assert_eq!(c.witness.last().map(|s| s.kind), Some(StepKind::Sink));
    for id in ["t.stored.insert", "t.stored.rows"] {
        assert!(
            c.atoms
                .iter()
                .any(|a| a.id == id && a.role == AtomRole::Rule),
            "{id}: {:#?}",
            c.atoms
        );
    }
    // The read's internal source never reaches the record.
    assert!(c.atoms.iter().all(|a| !a.id.starts_with("stored-read-")));
    // The reflected class does not fire: the rendered value is read from the database.
    assert!(of_class(&r, VulnClass::XssReflected).is_empty());
}

#[test]
fn reading_another_field_of_the_model_is_not_stored_xss() {
    let mut m = notes_module("app/notes.py");
    insert_body(&mut m, false);
    render_rows(&mut m, "title", false);
    let r = run(vec![m.build()], &pack());
    assert!(stored(&r).is_empty(), "{:#?}", r.candidates);
}

#[test]
fn escaping_before_the_write_or_at_the_sink_stops_it() {
    for (escape_write, escape_read) in [(true, false), (false, true)] {
        let mut m = notes_module("app/notes.py");
        insert_body(&mut m, escape_write);
        render_rows(&mut m, "body", escape_read);
        let r = run(vec![m.build()], &pack());
        assert!(
            stored(&r).is_empty(),
            "escape on write {escape_write}, on read {escape_read}: {:#?}",
            r.candidates
        );
    }
}

#[test]
fn a_write_or_a_read_alone_is_nothing() {
    let mut writes = notes_module("app/notes.py");
    insert_body(&mut writes, false);
    let r = run(vec![writes.build()], &pack());
    assert!(r.candidates.is_empty(), "{:#?}", r.candidates);
    let mut reads = notes_module("app/notes.py");
    render_rows(&mut reads, "body", false);
    let r = run(vec![reads.build()], &pack());
    assert!(r.candidates.is_empty(), "{:#?}", r.candidates);
}

#[test]
fn writes_and_reads_pair_by_model() {
    // The write goes to `Note`, the read is of `Tag`.
    let mut m = notes_module("app/notes.py");
    let base = {
        let mut b = m.body();
        let o = b.global("orm");
        b.field(o, "Model")
    };
    m.class("Tag", &[base]);
    insert_body(&mut m, false);
    let f = m.func("show_tags", &[]);
    {
        let mut b = m.f(f);
        let tag = b.global("Tag");
        let rows = db(&mut b, "rows", &[tag], &[]);
        let n = b.iter(rows);
        let v = b.field(n, "body");
        web(&mut b, "html", &[v]);
    }
    let r = run(vec![m.build()], &pack());
    assert!(stored(&r).is_empty(), "{:#?}", r.candidates);
}

#[test]
fn an_object_whose_fields_are_unknown_writes_every_field() {
    // `db.insert(Note, **web.input())` lets the request choose every field.
    let mut m = notes_module("app/notes.py");
    let f = m.func("save_note", &[]);
    {
        let mut b = m.f(f);
        let data = web(&mut b, "input", &[]);
        let note = b.global("Note");
        let d = b.global("db");
        let callee = b.field(d, "insert");
        let args = vec![
            Arg {
                value: note,
                keyword: None,
                spread: None,
            },
            Arg {
                value: data,
                keyword: None,
                spread: Some(SpreadKind::Keyword),
            },
        ];
        b.call_full(
            callee,
            Some(d),
            Some("insert"),
            args,
            CallKind::Plain,
            "db.insert",
        );
    }
    render_rows(&mut m, "signature", false);
    let r = run(vec![m.build()], &pack());
    let c = only(&r, VulnClass::XssStored);
    assert_eq!(c.blocking_cause, Some(BlockingCause::ModelledStore));
}

#[test]
fn an_object_write_takes_its_builder_fields_and_the_fields_stored_into_it() {
    // `n = Note(title="x"); n.body = web.input(); db.save(n)`.
    let mut m = notes_module("app/notes.py");
    let f = m.func("save_note", &[]);
    {
        let mut b = m.f(f);
        let cls = b.global("Note");
        let t = b.str("x");
        let n = b.call_kw(cls, &[], &[("title", t)]);
        let body = web(&mut b, "input", &[]);
        b.store_field(n, "body", body);
        db(&mut b, "save", &[n], &[]);
    }
    render_rows(&mut m, "body", false);
    let r = run(vec![m.build()], &pack());
    let c = only(&r, VulnClass::XssStored);
    assert!(
        c.atoms
            .iter()
            .any(|a| a.id == "t.stored.object" && a.role == AtomRole::Rule),
        "{:#?}",
        c.atoms
    );
    assert!(c.atoms.iter().any(|a| a.id == "t.stored.save"));

    // Built and given request data, but never written: nothing is stored.
    let mut m = notes_module("app/notes.py");
    let f = m.func("preview_note", &[]);
    {
        let mut b = m.f(f);
        let cls = b.global("Note");
        let body = web(&mut b, "input", &[]);
        let n = b.call_kw(cls, &[], &[("body", body)]);
        b.ret(n);
    }
    render_rows(&mut m, "body", false);
    let r = run(vec![m.build()], &pack());
    assert!(stored(&r).is_empty(), "{:#?}", r.candidates);
}

#[test]
fn a_commit_writes_the_fields_stored_into_objects_the_function_read() {
    for commit in [true, false] {
        let mut m = notes_module("app/notes.py");
        let f = m.func("edit_note", &["key"]);
        {
            let mut b = m.f(f);
            let key = b.param(0);
            let cls = b.global("Note");
            let n = db(&mut b, "get", &[cls, key], &[]);
            let body = web(&mut b, "input", &[]);
            b.store_field(n, "body", body);
            if commit {
                db(&mut b, "commit", &[], &[]);
            }
        }
        render_rows(&mut m, "body", false);
        let r = run(vec![m.build()], &pack());
        assert_eq!(
            stored(&r).len(),
            usize::from(commit),
            "commit {commit}: {:#?}",
            r.candidates
        );
    }
}

/// `def render(item): web.html(item.body)` and `show_notes()` calling it with read objects;
/// with `other`, another function calls it with an object that is not stored.
fn helper_module(other: bool) -> ModuleBuilder {
    let mut m = notes_module("app/notes.py");
    insert_body(&mut m, false);
    let helper = m.func("render", &["item"]);
    {
        let mut b = m.f(helper);
        let item = b.param(0);
        let v = b.field(item, "body");
        web(&mut b, "html", &[v]);
    }
    let f = m.func("show_notes", &[]);
    {
        let mut b = m.f(f);
        let note = b.global("Note");
        let rows = db(&mut b, "rows", &[note], &[]);
        let n = b.iter(rows);
        let h = b.global("render");
        b.call(h, &[n]);
    }
    if other {
        let g = m.func("show_banner", &["banner"]);
        let mut b = m.f(g);
        let banner = b.param(0);
        let h = b.global("render");
        b.call(h, &[banner]);
    }
    m
}

#[test]
fn a_helper_reads_stored_fields_only_when_every_call_passes_stored_objects() {
    let r = run(vec![helper_module(false).build()], &pack());
    let c = only(&r, VulnClass::XssStored);
    assert_eq!(c.sink.symbol.as_deref(), Some("app.notes.render"));
    let r = run(vec![helper_module(true).build()], &pack());
    assert!(stored(&r).is_empty(), "{:#?}", r.candidates);
}

#[test]
fn a_model_method_reads_the_stored_fields_of_its_own_object() {
    // `class Note(orm.Model): def badge(self): web.html(self.body)`.
    let mut m = notes_module("app/notes.py");
    insert_body(&mut m, false);
    let badge = m.method(0, "badge", &[]);
    {
        let mut b = m.f(badge);
        let me = b.param(0);
        let v = b.field(me, "body");
        web(&mut b, "html", &[v]);
    }
    m.param_kind(badge, 0, ParamKind::Receiver);
    let r = run(vec![m.build()], &pack());
    let c = only(&r, VulnClass::XssStored);
    assert_eq!(c.sink.symbol.as_deref(), Some("app.notes.Note.badge"));
    assert!(
        c.witness
            .iter()
            .any(|s| s.note.contains("read in one of its methods")),
        "{:#?}",
        c.witness
    );
}

#[test]
fn models_pair_across_modules_of_the_scan() {
    // The write and the read live in different modules that import the model by name.
    let mut writer = notes_module("app/notes.py");
    insert_body(&mut writer, false);
    let mut reader = ModuleBuilder::python("app/pages.py");
    reader.import_from("app.notes", "Note");
    reader.import_from("app.notes", "db");
    reader.import_module("web");
    render_rows(&mut reader, "body", false);
    let r = run(vec![writer.build(), reader.build()], &pack());
    let c = only(&r, VulnClass::XssStored);
    assert_eq!(c.source.path, "app/notes.py");
    assert_eq!(c.sink.path, "app/pages.py");
}

#[test]
fn the_stage_is_bounded_and_says_so() {
    let mut m = notes_module("app/notes.py");
    insert_body(&mut m, false);
    render_rows(&mut m, "body", false);
    let modules = vec![m.build()];
    let opts = FlowOptions {
        bounds: WorkBounds {
            max_stored_visits: 0,
            ..WorkBounds::default()
        },
        ..FlowOptions::default()
    };
    let r = hunterkai_flow::analyze(&modules, &pack(), &opts);
    assert!(stored(&r).is_empty());
    assert!(
        r.capped
            .iter()
            .any(|c| c.stage == "stored" && c.bound == "max_stored_visits"),
        "{:?}",
        r.capped
    );
    // With room to work, nothing is capped.
    let r = run(modules, &pack());
    assert_eq!(stored(&r).len(), 1);
    assert!(
        r.capped.iter().all(|c| c.stage != "stored"),
        "{:?}",
        r.capped
    );
}

#[test]
fn many_written_fields_are_kept_up_to_the_bound_and_counted() {
    // More (call, field) groups than the stage keeps: the rest are counted, nothing hangs.
    let mut m = notes_module("app/notes.py");
    let f = m.func("save_many", &[]);
    {
        let mut b = m.f(f);
        let note = b.global("Note");
        let body = web(&mut b, "input", &[]);
        let fields: Vec<String> = (0..4200).map(|i| format!("f{i}")).collect();
        let kw: Vec<(&str, ValueId)> = fields.iter().map(|n| (n.as_str(), body)).collect();
        db(&mut b, "insert", &[note], &kw);
    }
    render_rows(&mut m, "f1", false);
    let r = run(vec![m.build()], &pack());
    assert_eq!(stored(&r).len(), 1, "{:#?}", r.candidates);
    assert!(
        r.capped
            .iter()
            .any(|c| c.stage == "stored" && c.bound == "max_stored_writes" && c.hits > 0),
        "{:?}",
        r.capped
    );
}

#[test]
fn stored_results_are_deterministic() {
    let build = || {
        let mut m = notes_module("app/notes.py");
        insert_body(&mut m, false);
        render_rows(&mut m, "body", false);
        vec![m.build(), helper_module(false).build()]
    };
    let a = serde_json::to_string(&run(build(), &pack())).unwrap_or_default();
    let b = serde_json::to_string(&run(build(), &pack())).unwrap_or_default();
    assert!(!a.is_empty());
    assert_eq!(a, b);
}

/// `def save_note(): db.insert(<model>, **web.input())`: an object whose entries are not known
/// writes every field of the model.
fn insert_unknown(m: &mut ModuleBuilder, model: &str) {
    let f = m.func("save_note", &[]);
    let mut b = m.f(f);
    let data = web(&mut b, "input", &[]);
    let note = b.global(model);
    let d = b.global("db");
    let callee = b.field(d, "insert");
    let args = vec![
        Arg {
            value: note,
            keyword: None,
            spread: None,
        },
        Arg {
            value: data,
            keyword: None,
            spread: Some(SpreadKind::Keyword),
        },
    ];
    b.call_full(
        callee,
        Some(d),
        Some("insert"),
        args,
        CallKind::Plain,
        "db.insert",
    );
}

/// `def show(): for n in db.rows(<model>): web.html(n.<field>)`.
fn render_model_rows(m: &mut ModuleBuilder, model: &str, field: &str) {
    let f = m.func("show", &[]);
    let mut b = m.f(f);
    let note = b.global(model);
    let rows = db(&mut b, "rows", &[note], &[]);
    let n = b.iter(rows);
    let v = b.field(n, field);
    web(&mut b, "html", &[v]);
}

/// `Note.<name> = orm.<kind>(**kw)` as a class attribute of `Note` (class 0).
fn declare(m: &mut ModuleBuilder, name: &str, kind: &str, kw: &[(&str, &str)]) {
    let v = {
        let mut b = m.body();
        let o = b.global("orm");
        let kw: Vec<(&str, ValueId)> = kw.iter().map(|&(k, v)| (k, b.str(v))).collect();
        b.method_kw(o, kind, &[], &kw)
    };
    m.class_field(0, name, Some((0, v)), None);
}

#[test]
fn an_object_of_unknown_entries_does_not_write_server_chosen_fields() {
    // `id` comes with every `orm.Model`; the request does not choose it.
    for (field, written) in [("id", false), ("body", true)] {
        let mut m = notes_module("app/notes.py");
        insert_unknown(&mut m, "Note");
        render_model_rows(&mut m, "Note", field);
        let r = run(vec![m.build()], &pack());
        assert_eq!(
            stored(&r).len(),
            usize::from(written),
            "{field}: {:#?}",
            r.candidates
        );
    }
    // A write that names the field writes it, server-chosen or not.
    let mut m = notes_module("app/notes.py");
    let f = m.func("save_note", &[]);
    {
        let mut b = m.f(f);
        let v = web(&mut b, "input", &[]);
        let note = b.global("Note");
        db(&mut b, "insert", &[note], &[("id", v)]);
    }
    render_model_rows(&mut m, "Note", "id");
    let r = run(vec![m.build()], &pack());
    assert_eq!(stored(&r).len(), 1, "{:#?}", r.candidates);
}

#[test]
fn declared_server_fields_are_left_out_and_other_declarations_replace_implicit_ones() {
    // An auto field, and a column with a server default.
    for (field, kind, kw) in [
        ("number", "Auto", vec![]),
        ("created", "Column", vec![("server_default", "now")]),
    ] {
        let mut m = notes_module("app/notes.py");
        declare(&mut m, field, kind, &kw);
        insert_unknown(&mut m, "Note");
        render_model_rows(&mut m, "Note", field);
        let r = run(vec![m.build()], &pack());
        assert!(stored(&r).is_empty(), "{field}: {:#?}", r.candidates);
    }
    // A column without a server default may be written.
    let mut m = notes_module("app/notes.py");
    declare(&mut m, "created", "Column", &[]);
    insert_unknown(&mut m, "Note");
    render_model_rows(&mut m, "Note", "created");
    assert_eq!(stored(&run(vec![m.build()], &pack())).len(), 1);
    // A model that declares its own `id` as a plain column replaces the implicit key.
    let mut m = notes_module("app/notes.py");
    declare(&mut m, "id", "Column", &[]);
    insert_unknown(&mut m, "Note");
    render_model_rows(&mut m, "Note", "id");
    assert_eq!(stored(&run(vec![m.build()], &pack())).len(), 1);
}

#[test]
fn indexing_the_classes_and_names_of_the_scan_is_counted_work() {
    // A whole-object write of `Note` among thousands of other classes and module-level names:
    // finding `Note`'s declarations looks at every one of them once, and that work counts
    // against `max_stored_visits` like the rest of the stage.
    let build = || {
        let mut m = notes_module("app/notes.py");
        for i in 0..3000 {
            m.class(&format!("Other{i}"), &[]);
            let v = m.body().num(i);
            m.bind_value(&format!("value_{i}"), v);
        }
        insert_unknown(&mut m, "Note");
        render_model_rows(&mut m, "Note", "body");
        vec![m.build()]
    };
    let r = run(build(), &pack());
    assert_eq!(stored(&r).len(), 1, "{:#?}", r.candidates);
    assert!(
        r.counters.stored_visits >= 6000,
        "{}",
        r.counters.stored_visits
    );
    // Below that work, the stage stops and says so.
    let opts = FlowOptions {
        bounds: WorkBounds {
            max_stored_visits: 1000,
            ..WorkBounds::default()
        },
        ..FlowOptions::default()
    };
    let r = hunterkai_flow::analyze(&build(), &pack(), &opts);
    assert!(stored(&r).is_empty(), "{:#?}", r.candidates);
    assert!(
        r.capped
            .iter()
            .any(|c| c.stage == "stored" && c.bound == "max_stored_visits"),
        "{:?}",
        r.capped
    );
}

#[test]
fn a_typed_key_condition_reads_the_type_argument() {
    // `code = orm.Column(orm.<type>, key=True)`: only a key of the type the row names (here
    // `orm.Int`, or a call of it) is server-chosen; a text key is what the request wrote.
    for (ty, called, written) in [
        ("Int", false, false),
        ("Int", true, false),
        ("Text", false, true),
    ] {
        let mut m = notes_module("app/notes.py");
        let v = {
            let mut b = m.body();
            let o = b.global("orm");
            let mut t = b.field(o, ty);
            if called {
                t = b.call(t, &[]);
            }
            let yes = b.boolean(true);
            b.method_kw(o, "Column", &[t], &[("key", yes)])
        };
        m.class_field(0, "code", Some((0, v)), None);
        insert_unknown(&mut m, "Note");
        render_model_rows(&mut m, "Note", "code");
        let r = run(vec![m.build()], &pack());
        assert_eq!(
            stored(&r).len(),
            usize::from(written),
            "{ty}: {:#?}",
            r.candidates
        );
    }
    // A key whose type is not given at the call (or not known) stays one a request may write.
    let mut m = notes_module("app/notes.py");
    let v = {
        let mut b = m.body();
        let o = b.global("orm");
        let yes = b.boolean(true);
        b.method_kw(o, "Column", &[], &[("key", yes)])
    };
    m.class_field(0, "code", Some((0, v)), None);
    insert_unknown(&mut m, "Note");
    render_model_rows(&mut m, "Note", "code");
    assert_eq!(stored(&run(vec![m.build()], &pack())).len(), 1);
}

#[test]
fn a_definition_declares_server_fields_in_its_entries() {
    // `Entry = db.define("Entry", {"key": {"key": True}, "body": {}})`.
    let build = |field: &str| {
        let mut m = notes_module("app/notes.py");
        {
            let mut b = m.body();
            let d = b.global("db");
            let name = b.str("Entry");
            let yes = b.boolean(true);
            let key_opts = b.obj(&[("key", yes)]);
            let body_opts = b.obj(&[]);
            let attrs = b.obj(&[("key", key_opts), ("body", body_opts)]);
            let entry = b.method(d, "define", &[name, attrs]);
            m.bind_value("Entry", entry);
        }
        insert_unknown(&mut m, "Entry");
        render_model_rows(&mut m, "Entry", field);
        run(vec![m.build()], &pack())
    };
    for (field, stored_flow) in [("key", false), ("stamp", false), ("body", true)] {
        let r = build(field);
        assert_eq!(
            stored(&r).len(),
            usize::from(stored_flow),
            "{field}: {:#?}",
            r.candidates
        );
    }
}

#[test]
fn models_of_unrelated_applications_do_not_pair() {
    // `other/pages.py` has a `Note` model of its own and imports nothing of `app/notes.py`.
    let mut writer = notes_module("app/notes.py");
    insert_body(&mut writer, false);
    let mut reader = notes_module("other/pages.py");
    render_rows(&mut reader, "body", false);
    let r = run(vec![writer.build(), reader.build()], &pack());
    assert!(stored(&r).is_empty(), "{:#?}", r.candidates);
    assert!(r.counters.stored_ran);
    assert_eq!(r.counters.stored_pairs, 0);
    assert!(r.counters.stored_write_groups >= 1);
}

#[test]
fn the_stage_counts_what_it_modelled() {
    let mut m = notes_module("app/notes.py");
    insert_body(&mut m, false);
    render_rows(&mut m, "body", false);
    let r = run(vec![m.build()], &pack());
    assert_eq!(stored(&r).len(), 1);
    let c = &r.counters;
    assert!(c.stored_ran);
    assert_eq!(c.stored_write_groups, 1);
    assert_eq!(c.stored_request_writes, 1);
    assert_eq!(c.stored_reads, 1);
    assert_eq!(c.stored_pairs, 1);
    assert!(c.stored_visits > 0);
    // Escaped before the write: the write is counted, but carries no request data.
    let mut m = notes_module("app/notes.py");
    insert_body(&mut m, true);
    render_rows(&mut m, "body", false);
    let r = run(vec![m.build()], &pack());
    let c = &r.counters;
    assert_eq!(
        (
            c.stored_write_groups,
            c.stored_request_writes,
            c.stored_reads
        ),
        (1, 0, 0)
    );
    // Without a sink that renders HTML, the stage does not run.
    let mut m = notes_module("app/notes.py");
    insert_body(&mut m, false);
    let r = run(vec![m.build()], &pack());
    assert!(!r.counters.stored_ran);
}

/// `def <name>(): <sink>(...)` with `web.input()` passed through `links` concatenations first:
/// a search from the sink walks the whole chain. `sink` is `"insert"` (a stored write of
/// `Note.body`) or `"html"` (rendered at once: reflected, found by the main search).
fn long_chain_into(m: &mut ModuleBuilder, name: &str, sink: &str, links: usize) {
    let f = m.func(name, &[]);
    let mut b = m.f(f);
    let mut v = web(&mut b, "input", &[]);
    for _ in 0..links {
        v = b.concat(&[val(v), lit(" ")]);
    }
    if sink == "insert" {
        let note = b.global("Note");
        db(&mut b, "insert", &[note], &[("body", v)]);
    } else {
        web(&mut b, sink, &[v]);
    }
}

fn run_within(modules: Vec<hunterkai_ir::Module>, total: u64) -> FlowResult {
    let opts = FlowOptions {
        bounds: WorkBounds {
            max_witness_total_steps: total,
            ..WorkBounds::default()
        },
        ..FlowOptions::default()
    };
    hunterkai_flow::analyze(&modules, &pack(), &opts)
}

#[test]
fn the_main_and_stored_witness_searches_share_one_budget() {
    // A long reflected flow for the main search, and a long write with a short read for the
    // stored searches.
    let program = || {
        let mut m = notes_module("app/notes.py");
        long_chain_into(&mut m, "save_note", "insert", 400);
        render_rows(&mut m, "body", false);
        long_chain_into(&mut m, "echo", "html", 400);
        vec![m.build()]
    };
    let roomy = run(program(), &pack());
    assert_eq!(stored(&roomy).len(), 1);
    assert_eq!(of_class(&roomy, VulnClass::XssReflected).len(), 1);
    let (main, stored_steps) = (
        roomy.counters.witness_steps,
        roomy.counters.stored_witness_steps,
    );
    assert!(main > 400 && stored_steps > 400, "{main} {stored_steps}");
    // Less than the scan needs: every search of the scan spends from the one budget, so all of
    // them together stay within it, and each sink has its finding or is listed.
    for total in [
        (main + stored_steps) / 2,
        main,
        stored_steps,
        (main + stored_steps) * 3 / 4,
    ] {
        let r = run_within(program(), total);
        let spent = r.counters.witness_steps + r.counters.stored_witness_steps;
        assert!(spent <= total, "{spent} steps spent of {total}");
        let found = of_class(&r, VulnClass::XssReflected).len() + stored(&r).len();
        assert!(
            found + r.unwitnessed.len() >= 2,
            "{total}: {:?}",
            r.unwitnessed
        );
    }
}

#[test]
fn what_the_main_search_leaves_passes_on_to_the_stored_searches() {
    // No flow for the main search: the stored searches get the whole budget between them.
    let program = || {
        let mut m = notes_module("app/notes.py");
        long_chain_into(&mut m, "save_note", "insert", 400);
        render_rows(&mut m, "body", false);
        vec![m.build()]
    };
    let roomy = run(program(), &pack());
    assert_eq!(stored(&roomy).len(), 1);
    assert_eq!(roomy.counters.witness_steps, 0);
    let needed = roomy.counters.stored_witness_steps;
    // Twice what the stored searches need: the write search gets half of the budget (it needs
    // nearly all of `needed`, its chain is long), and the read search all that is left.
    let r = run_within(program(), 2 * needed);
    let c = only(&r, VulnClass::XssStored);
    assert!(!c.capped);
    assert!(r.unwitnessed.is_empty(), "{:?}", r.unwitnessed);
    assert!(r.counters.stored_witness_steps <= 2 * needed);
    // With no budget at all, the write is listed as a sink without a witness.
    let r = run_within(program(), 0);
    assert!(stored(&r).is_empty());
    assert_eq!(r.counters.stored_witness_steps, 0);
    assert!(!r.unwitnessed.is_empty());
}

#[test]
fn a_write_in_test_code_is_a_root_cause_of_its_own() {
    // The application stores request data in a note's body and renders the notes; a unit test
    // stores request data of the same kind in the same field. As one root cause, the test's
    // write could stand for the application's; with the test module named as test code, each
    // keeps a finding of its own.
    let mut m = notes_module("app/notes.py");
    insert_body(&mut m, false);
    render_rows(&mut m, "body", false);
    let mut t = ModuleBuilder::python("tests/test_notes.py");
    t.import_module("web");
    t.import_from("app.notes", "db");
    t.import_from("app.notes", "Note");
    insert_body(&mut t, false);
    let modules = vec![m.build(), t.build()];
    let sources = |r: &FlowResult| {
        let mut v: Vec<String> = stored(r).iter().map(|c| c.source.path.clone()).collect();
        v.sort();
        v
    };
    let plain = run(modules.clone(), &pack());
    assert_eq!(sources(&plain).len(), 1, "{:#?}", plain.candidates);
    let opts = FlowOptions {
        test_code_files: vec!["tests/test_notes.py".into()],
        ..FlowOptions::default()
    };
    let r = hunterkai_flow::analyze(&modules, &pack(), &opts);
    assert_eq!(sources(&r), vec!["app/notes.py", "tests/test_notes.py"]);
    assert!(
        stored(&r)
            .iter()
            .all(|c| c.sink.path == "app/notes.py" && c.stored_hops == 1)
    );
}
