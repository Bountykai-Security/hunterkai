//! Classes and objects: fields across methods, constructors, inheritance, overrides, `super`,
//! and the precision of instance fields.

use hunterkai_core::{EdgeTier, VulnClass};
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, lit, run, val};
use hunterkai_ir::FunctionKind;

use crate::common::*;

fn eval(b: &mut FnBuilder<'_>, x: hunterkai_ir::ValueId) {
    let e = b.global("eval");
    b.call(e, &[x]);
}

/// `class Repo` with `__init__(self, name)` storing `self.name` and `self.table`, and methods
/// that read them.
fn repo_module() -> ModuleBuilder {
    let mut m = ModuleBuilder::python("app/repo.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let repo = m.class("Repo", &[]);
    let init = m.method(repo, "__init__", &["name"]);
    {
        let mut b = m.f(init);
        let s = b.param(0);
        let name = b.param(1);
        b.store_field(s, "name", name);
        let t = b.str("users");
        b.store_field(s, "table", t);
    }
    let by_name = m.method(repo, "by_name", &[]);
    {
        let mut b = m.f(by_name);
        let s = b.param(0);
        let n = b.field(s, "name");
        let sql = b.concat(&[lit("SELECT * FROM users WHERE name = '"), val(n), lit("'")]);
        py_execute(&mut b, sql);
    }
    let all = m.method(repo, "all", &[]);
    {
        let mut b = m.f(all);
        let s = b.param(0);
        let t = b.field(s, "table");
        let sql = b.concat(&[lit("SELECT * FROM "), val(t)]);
        let c = b.global("cur");
        b.method(c, "execute", &[sql]);
    }
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let cls = b.global("Repo");
        let r = b.call(cls, &[q]);
        b.method(r, "by_name", &[]);
        b.method(r, "all", &[]);
    }
    m
}

#[test]
fn constructor_field_reaches_another_method() {
    let r = run(vec![repo_module().build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.sink.symbol.as_deref(), Some("app.repo.Repo.by_name"));
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    let syms = step_symbols(&c);
    assert!(
        syms.contains(&"app.repo.Repo.__init__".to_string()),
        "{syms:?}"
    );
}

#[test]
fn storing_one_field_does_not_taint_the_others() {
    // `only` above already proves `all()` (which reads `self.table`) does not fire; check the
    // sink site explicitly too.
    let r = run(vec![repo_module().build()], &py_specs());
    assert!(
        r.candidates
            .iter()
            .all(|c| c.sink.symbol.as_deref() != Some("app.repo.Repo.all")),
        "{:#?}",
        r.candidates
    );
}

#[test]
fn js_this_fields_across_constructor_and_method() {
    let mut m = ModuleBuilder::js("src/svc.js");
    m.require("sqldb", "sqldb");
    let svc = m.class("Svc", &[]);
    let ctor = m.method(svc, "constructor", &["q"]);
    {
        let mut b = m.f(ctor);
        let this = b.this();
        let q = b.param(0);
        b.store_field(this, "q", q);
        let k = b.str("id");
        b.store_field(this, "order", k);
    }
    let run_m = m.method(svc, "run", &[]);
    {
        let mut b = m.f(run_m);
        let this = b.this();
        let q = b.field(this, "q");
        let o = b.field(this, "order");
        let sql = b.concat(&[
            lit("SELECT * FROM t WHERE a = "),
            val(q),
            lit(" ORDER BY "),
            val(o),
        ]);
        let db = b.global("sqldb");
        b.method(db, "query", &[sql]);
        let sql2 = b.concat(&[lit("SELECT * FROM t ORDER BY "), val(o)]);
        b.method(db, "query", &[sql2]);
    }
    let f = m.func("handler", &[]);
    {
        let mut b = m.f(f);
        let l = b.global("location");
        let h = b.field(l, "hash");
        let cls = b.global("Svc");
        let s = b.new_obj(cls, &[h]);
        b.method(s, "run", &[]);
    }
    let r = run(vec![m.build()], &js_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.sink.symbol.as_deref(), Some("src/svc:Svc.run"));
    assert_eq!(c.edge_tier, EdgeTier::Strict);
}

#[test]
fn inherited_method_resolves_through_the_hierarchy() {
    let mut m = ModuleBuilder::python("app/inh.py");
    py_request(&mut m);
    let base = m.class("Base", &[]);
    let runm = m.method(base, "run", &["x"]);
    {
        let mut b = m.f(runm);
        let x = b.param(1);
        eval(&mut b, x);
    }
    let base_v = m.body().global("Base");
    let child = m.class("Child", &[base_v]);
    let _ = child;
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let cls = b.global("Child");
        let o = b.call(cls, &[]);
        b.method(o, "run", &[q]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.sink.symbol.as_deref(), Some("app.inh.Base.run"));
    assert_eq!(c.edge_tier, EdgeTier::Strict);
}

#[test]
fn self_call_may_reach_an_override() {
    let mut m = ModuleBuilder::python("app/ovr.py");
    py_request(&mut m);
    let base = m.class("Base", &[]);
    let handle = m.method(base, "handle", &["x"]);
    {
        let mut b = m.f(handle);
        let s = b.param(0);
        let x = b.param(1);
        b.method(s, "hook", &[x]);
    }
    m.method(base, "hook", &["x"]);
    let base_v = m.body().global("Base");
    let child = m.class("Child", &[base_v]);
    let hook = m.method(child, "hook", &["x"]);
    {
        let mut b = m.f(hook);
        let x = b.param(1);
        eval(&mut b, x);
    }
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let cls = b.global("Child");
        let o = b.call(cls, &[]);
        b.method(o, "handle", &[q]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.sink.symbol.as_deref(), Some("app.ovr.Child.hook"));
    assert_eq!(
        c.edge_tier,
        EdgeTier::Wide,
        "`self.hook` in the base may be the base's or the override"
    );
}

#[test]
fn super_calls_pass_arguments_not_the_receiver() {
    let mut m = ModuleBuilder::python("app/sup.py");
    py_request(&mut m);
    let base = m.class("Base", &[]);
    let binit = m.method(base, "__init__", &["x"]);
    {
        let mut b = m.f(binit);
        let s = b.param(0);
        let x = b.param(1);
        b.store_field(s, "x", x);
    }
    let brun = m.method(base, "run", &["y"]);
    {
        let mut b = m.f(brun);
        let y = b.param(1);
        eval(&mut b, y);
    }
    let base_v = m.body().global("Base");
    let child = m.class("Child", &[base_v]);
    let cinit = m.method(child, "__init__", &["x"]);
    {
        let mut b = m.f(cinit);
        let sup = b.super_();
        let x = b.param(1);
        b.method(sup, "__init__", &[x]);
    }
    let crun = m.method(child, "run", &["y"]);
    {
        let mut b = m.f(crun);
        let sup = b.super_();
        let y = b.param(1);
        b.method(sup, "run", &[y]);
    }
    let show = m.method(child, "show", &[]);
    {
        let mut b = m.f(show);
        let s = b.param(0);
        let x = b.field(s, "x");
        let sql = b.concat(&[lit("SELECT "), val(x)]);
        let c = b.global("cur");
        b.method(c, "execute", &[sql]);
    }
    py_cursor(&mut m);
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let cls = b.global("Child");
        let o = b.call(cls, &[q]);
        b.method(o, "show", &[]);
        let k = b.str("k");
        let o2 = b.call(cls, &[k]);
        b.method(o2, "run", &[q]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.sink.symbol.as_deref(), Some("app.sup.Base.run"));
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.sink.symbol.as_deref(), Some("app.sup.Child.show"));
}

#[test]
fn class_attribute_initial_value_is_read_through_instances() {
    let mut m = ModuleBuilder::python("app/attr.py");
    py_request(&mut m);
    let cfg = m.class("Cfg", &[]);
    let v = {
        let mut b = m.body();
        let r = b.global("request");
        b.field(r, "form")
    };
    m.class_field(cfg, "value", Some((0, v)), None);
    let read = m.method(cfg, "read", &[]);
    {
        let mut b = m.f(read);
        let s = b.param(0);
        let x = b.field(s, "value");
        eval(&mut b, x);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.source_atoms, vec!["t.py.request".to_string()]);
}

#[test]
fn static_and_class_methods_map_arguments() {
    let mut m = ModuleBuilder::python("app/st.py");
    py_request(&mut m);
    let util = m.class("Util", &[]);
    let st = m.method_kind(util, "clean", &["x"], FunctionKind::StaticMethod);
    {
        let mut b = m.f(st);
        let x = b.param(0);
        eval(&mut b, x);
    }
    let cm = m.method_kind(util, "make", &["x"], FunctionKind::ClassMethod);
    {
        let mut b = m.f(cm);
        let x = b.param(1);
        let s = b.concat(&[lit("SELECT "), val(x)]);
        let c = b.global("cur");
        b.method(c, "execute", &[s]);
    }
    py_cursor(&mut m);
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let u = b.global("Util");
        b.method(u, "clean", &[q]);
        b.method(u, "make", &[q]);
    }
    let r = run(vec![m.build()], &py_specs());
    assert_eq!(
        only(&r, VulnClass::CodeInjection).edge_tier,
        EdgeTier::Strict
    );
    assert_eq!(
        only(&r, VulnClass::SqlInjection).edge_tier,
        EdgeTier::Strict
    );
}

#[test]
fn unbound_method_call_through_the_class() {
    let mut m = ModuleBuilder::python("app/unb.py");
    py_request(&mut m);
    let k = m.class("K", &[]);
    let meth = m.method(k, "m", &["x"]);
    {
        let mut b = m.f(meth);
        let x = b.param(1);
        eval(&mut b, x);
    }
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let cls = b.global("K");
        let o = b.call(cls, &[]);
        // `K.m(o, q)`: the instance is passed explicitly.
        b.method(cls, "m", &[o, q]);
    }
    let r = run(vec![m.build()], &py_specs());
    only(&r, VulnClass::CodeInjection);
}

#[test]
fn class_without_constructor_stores_arguments_in_the_object() {
    let mut m = ModuleBuilder::js("src/plain.js");
    let rec = m.class("Rec", &[]);
    let _ = rec;
    let f = m.func("handler", &[]);
    {
        let mut b = m.f(f);
        let l = b.global("location");
        let h = b.field(l, "hash");
        let cls = b.global("Rec");
        let o = b.new_obj(cls, &[h]);
        let c = b.global("child");
        b.method(c, "exec", &[o]);
    }
    let r = run(vec![m.build()], &js_specs());
    let c = only(&r, VulnClass::CommandInjection);
    assert!(
        c.witness
            .iter()
            .any(|s| s.note.contains("without a constructor"))
    );
}

#[test]
fn helper_storing_into_an_argument_object() {
    // `fill(o, v)` sets `o.url = v`: the caller's object then holds the value, whether it is a
    // literal (object slot) or an object of unknown origin (summary side effect).
    let mut m = ModuleBuilder::python("app/fill.py");
    py_request(&mut m);
    let fill = m.func("fill", &["o", "v"]);
    {
        let mut b = m.f(fill);
        let o = b.param(0);
        let v = b.param(1);
        b.store_field(o, "url", v);
    }
    let literal = m.func("with_literal", &[]);
    {
        let mut b = m.f(literal);
        let q = py_arg(&mut b);
        let opts = b.obj(&[]);
        let f = b.global("fill");
        b.call(f, &[opts, q]);
        let u = b.field(opts, "url");
        let n = b.global("net");
        b.method(n, "get", &[u]);
    }
    let unknown = m.func("with_param", &["cfg"]);
    {
        let mut b = m.f(unknown);
        let q = py_arg(&mut b);
        let cfg = b.param(0);
        let f = b.global("fill");
        b.call(f, &[cfg, q]);
        let u = b.field(cfg, "url");
        let e = b.global("eval");
        b.call(e, &[u]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::Ssrf);
    assert_eq!(c.sink.symbol.as_deref(), Some("app.fill.with_literal"));
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.sink.symbol.as_deref(), Some("app.fill.with_param"));
    assert!(r.counters.summary_functions > 0);
}

#[test]
fn arrow_functions_use_the_enclosing_methods_this() {
    let mut m = ModuleBuilder::js("src/arrow.js");
    let k = m.class("Keeper", &[]);
    let keep = m.method(k, "keep", &["items"]);
    let (arrow, av) = m.arrow(keep, &["x"]);
    {
        let mut b = m.f(arrow);
        let this = b.this();
        let x = b.param(0);
        b.store_field(this, "last", x);
    }
    {
        let mut b = m.f(keep);
        let items = b.param(0);
        b.method(items, "forEach", &[av]);
    }
    let run_m = m.method(k, "run", &[]);
    {
        let mut b = m.f(run_m);
        let this = b.this();
        let last = b.field(this, "last");
        let c = b.global("child");
        b.method(c, "exec", &[last]);
    }
    let f = m.func("handler", &[]);
    {
        let mut b = m.f(f);
        let l = b.global("location");
        let h = b.field(l, "hash");
        let list = b.list(&[h]);
        let cls = b.global("Keeper");
        let o = b.new_obj(cls, &[]);
        b.method(o, "keep", &[list]);
    }
    let r = run(vec![m.build()], &js_specs());
    let c = only(&r, VulnClass::CommandInjection);
    assert_eq!(c.sink.symbol.as_deref(), Some("src/arrow:Keeper.run"));
}

/// `const job = { setCmd(c) { this.cmd = c; }, run() { query(this.cmd); }, later() {
/// return () => query(this.cmd); } }`: the methods of an object literal share `this`, the
/// object they are called on, also inside an arrow function.
#[test]
fn object_literal_methods_share_this_fields() {
    let mut m = ModuleBuilder::js("src/job.js");
    m.require("sqldb", "sqldb");
    let (set_cmd, set_v) = m.object_method(0, "setCmd", &["c"]);
    {
        let mut b = m.f(set_cmd);
        let this = b.this();
        let c = b.param(0);
        b.store_field(this, "cmd", c);
        b.ret(this);
    }
    let (run_m, run_v) = m.object_method(0, "run", &[]);
    {
        let mut b = m.f(run_m);
        let this = b.this();
        let cmd = b.field(this, "cmd");
        let sql = b.concat(&[lit("SELECT "), val(cmd)]);
        let db = b.global("sqldb");
        b.method(db, "query", &[sql]);
    }
    // `later()` has no `this` of its own; the arrow inside it uses the method's.
    let (later, later_v) = m.object_method(0, "later", &[]);
    let (arrow, arrow_v) = m.arrow(later, &[]);
    {
        let mut b = m.f(arrow);
        let this = b.this();
        let cmd = b.field(this, "cmd");
        let sql = b.concat(&[lit("DELETE "), val(cmd)]);
        let db = b.global("sqldb");
        b.method(db, "query", &[sql]);
    }
    {
        let mut b = m.f(later);
        b.ret(arrow_v);
    }
    let job = {
        let mut b = m.body();
        b.obj(&[("setCmd", set_v), ("run", run_v), ("later", later_v)])
    };
    m.bind_value("job", job);
    let f = m.func("handler", &[]);
    {
        let mut b = m.f(f);
        let l = b.global("location");
        let h = b.field(l, "hash");
        let j = b.global("job");
        // `job.setCmd(h).run()`: the result of setCmd is `this`, the job.
        let same = b.method(j, "setCmd", &[h]);
        b.method(same, "run", &[]);
        let task = b.method(j, "later", &[]);
        b.call(task, &[]);
    }
    let r = run(vec![m.build()], &js_specs());
    let mut sinks: Vec<String> = of_class(&r, VulnClass::SqlInjection)
        .iter()
        .map(|c| c.sink.symbol.clone().unwrap_or_default())
        .collect();
    sinks.sort();
    assert_eq!(
        sinks,
        vec![
            "src/job:later:<arrow>".to_string(),
            "src/job:run".to_string()
        ],
        "{:#?}",
        r.candidates
    );
}

/// A propagator that copies into its first argument (`Object.assign`).
const ASSIGN: &str = r#"
pack: t-assign
family: js
version: 1
propagators:
  - id: t.assign
    path: Object.assign
    from: ["*"]
    to: 0
"#;

/// `Object.assign(settings, { mode: x })` then `settings.mode`: a read of a literal object sees
/// what a propagator copied into it, and only that object.
#[test]
fn propagator_into_a_literal_object_reaches_its_reads() {
    let mut m = ModuleBuilder::js("src/settings.js");
    m.require("sqldb", "sqldb");
    let f = m.func("apply", &[]);
    {
        let mut b = m.f(f);
        let x = {
            let l = b.global("location");
            b.field(l, "hash")
        };
        let safe = b.str("safe");
        let settings = b.obj(&[("mode", safe)]);
        let other = b.obj(&[("mode", safe)]);
        let patch = b.obj(&[("mode", x)]);
        let obj = b.global("Object");
        b.method(obj, "assign", &[settings, patch]);
        let empty = b.obj(&[]);
        b.method(obj, "assign", &[empty, other, patch]);
        let db = b.global("sqldb");
        let tainted = b.field(settings, "mode");
        let q1 = b.concat(&[lit("SELECT "), val(tainted)]);
        b.method(db, "query", &[q1]);
        let clean = b.field(other, "mode");
        let q2 = b.concat(&[lit("DELETE "), val(clean)]);
        b.method(db, "query", &[q2]);
    }
    let r = run(
        vec![m.build()],
        &hunterkai_flow::testkit::specs(&[JS_PACK, ASSIGN]),
    );
    let c = only(&r, VulnClass::SqlInjection);
    assert!(c.atoms.iter().any(|a| a.id == "t.assign"), "{:#?}", c.atoms);
}

/// A sink on an attribute that a library base class gives its subclasses.
const ORM: &str = r#"
pack: t-orm-model
family: python
version: 1
sinks:
  - id: t.orm.raw
    path: orm.Model.objects.raw
    class: sql-injection
    fix_note: sql-parameterize
"#;

/// `class Article(Model)` then `Article.objects.raw(q)`: the class attribute inherited from
/// the library base has the base's API path.
#[test]
fn class_attribute_of_a_library_base_has_its_path() {
    let mut m = ModuleBuilder::python("app/articles.py");
    py_request(&mut m);
    let model = m.import_from("orm", "Model");
    let base = {
        let mut b = m.body();
        b.import(model)
    };
    m.class("Article", &[base]);
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let cls = b.global("Article");
        let objects = b.field(cls, "objects");
        let sql = b.concat(&[lit("SELECT * FROM a WHERE t = '"), val(q), lit("'")]);
        b.method(objects, "raw", &[sql]);
    }
    let r = run(
        vec![m.build()],
        &hunterkai_flow::testkit::specs(&[PY_PACK, ORM]),
    );
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.sink_atom, "t.orm.raw");
}

/// `@dataclass class Job: name: str; command: str` (no constructor of its own), built with
/// keyword arguments: the request value as `name` or as `command`, then `eval(job.command)`.
fn keyword_fields(tainted_command: bool) -> hunterkai_flow::FlowResult {
    let mut m = ModuleBuilder::python("app/jobs.py");
    py_request(&mut m);
    let job = m.class("Job", &[]);
    m.class_field(job, "name", None, Some("str"));
    m.class_field(job, "command", None, Some("str"));
    let run_job = m.func("run_job", &["job"]);
    {
        let mut b = m.f(run_job);
        let j = b.param(0);
        let command = b.field(j, "command");
        eval(&mut b, command);
    }
    let f = m.func("handler", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let fixed = b.str("1 + 1");
        let (name, command) = if tainted_command {
            (fixed, q)
        } else {
            (q, fixed)
        };
        let cls = b.global("Job");
        let j = b.call_kw(cls, &[], &[("name", name), ("command", command)]);
        let rj = b.global("run_job");
        b.call(rj, &[j]);
    }
    run(vec![m.build()], &py_specs())
}

#[test]
fn a_keyword_argument_of_a_class_without_constructor_fills_only_its_field() {
    let r = keyword_fields(true);
    let c = only(&r, VulnClass::CodeInjection);
    // The value reaches the read through the field, not through the object as a whole.
    assert!(
        !c.witness
            .iter()
            .any(|s| s.note.contains("without a constructor")),
        "{:#?}",
        c.witness
    );
    // The request value fills `name`; `command` stays the constant.
    assert_none(&keyword_fields(false));
}

#[test]
fn a_keyword_naming_no_field_fills_the_object_as_a_whole() {
    // `Job(extra=q)` names no declared field: the new object carries it as a whole.
    let mut m = ModuleBuilder::python("app/jobs.py");
    py_request(&mut m);
    let job = m.class("Job", &[]);
    m.class_field(job, "command", None, Some("str"));
    let f = m.func("handler", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let cls = b.global("Job");
        let j = b.call_kw(cls, &[], &[("extra", q)]);
        let command = b.field(j, "command");
        eval(&mut b, command);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert!(
        c.witness
            .iter()
            .any(|s| s.note.contains("without a constructor"))
    );
}
