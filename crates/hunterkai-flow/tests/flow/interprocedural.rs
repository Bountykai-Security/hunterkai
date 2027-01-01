//! Flows across functions and modules: import resolution, summaries, context sensitivity,
//! recursion, higher-order functions, closures, globals and call-edge tiers.

use hunterkai_core::record::StepKind;
use hunterkai_core::{BlockingCause, EdgeTier, VulnClass};
use hunterkai_flow::FlowResult;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, lit, run, specs, val};
use hunterkai_ir::{CallKind, OpKind, ParamKind};

use crate::common::*;

/// `eval(x)` in the current function.
fn eval(b: &mut FnBuilder<'_>, x: hunterkai_ir::ValueId) {
    let e = b.global("eval");
    b.call(e, &[x]);
}

/// `location.hash` (a JS source of the test pack).
fn js_hash(b: &mut FnBuilder<'_>) -> hunterkai_ir::ValueId {
    let l = b.global("location");
    b.field(l, "hash")
}

/// A JS module whose function `name(x)` runs `sqldb.query("..." + x)`.
fn js_query_helper(path: &str, name: &str) -> ModuleBuilder {
    let mut m = ModuleBuilder::js(path);
    m.require("sqldb", "sqldb");
    let f = m.func(name, &["x"]);
    {
        let mut b = m.f(f);
        let x = b.param(0);
        let sql = b.concat(&[lit("SELECT * FROM t WHERE id = "), val(x)]);
        let db = b.global("sqldb");
        b.method(db, "query", &[sql]);
    }
    m.export_local(name, name);
    m
}

#[test]
fn python_helper_found_by_dotted_suffix() {
    let mut h = ModuleBuilder::python("src/app/helpers.py");
    let build = h.func("build", &["x"]);
    {
        let mut b = h.f(build);
        let x = b.param(0);
        let s = b.concat(&[lit("SELECT * FROM t WHERE a = "), val(x)]);
        b.ret(s);
    }
    let mut v = ModuleBuilder::python("src/app/views.py");
    py_request(&mut v);
    py_cursor(&mut v);
    v.import_from("app.helpers", "build");
    let search = v.func("search", &[]);
    {
        let mut b = v.f(search);
        let q = py_arg(&mut b);
        let bf = b.global("build");
        let sql = b.call(bf, &[q]);
        py_execute(&mut b, sql);
    }
    let r = run(vec![h.build(), v.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    assert_eq!(c.blocking_cause, None);
    let syms = step_symbols(&c);
    assert!(
        syms.contains(&"src.app.helpers.build".to_string()),
        "{syms:?}"
    );
    // The summary edge is expanded into the helper's own steps.
    let kinds: Vec<StepKind> = c.witness.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        vec![
            StepKind::Source,
            StepKind::Param,
            StepKind::Concat,
            StepKind::Return,
            StepKind::Sink
        ],
        "{:#?}",
        c.witness
    );
    assert_eq!(c.witness[1].location.path, "src/app/helpers.py");
    assert_eq!(c.witness[3].location.path, "src/app/views.py");
}

#[test]
fn python_sink_inside_helper_of_another_module() {
    let mut h = ModuleBuilder::python("src/app/db.py");
    py_cursor(&mut h);
    let run_f = h.func("run", &["x"]);
    {
        let mut b = h.f(run_f);
        let x = b.param(0);
        let s = b.concat(&[lit("DELETE FROM t WHERE a = "), val(x)]);
        py_execute(&mut b, s);
    }
    let mut v = ModuleBuilder::python("src/app/views.py");
    py_request(&mut v);
    v.import_from("app.db", "run");
    let search = v.func("search", &[]);
    {
        let mut b = v.f(search);
        let q = py_arg(&mut b);
        let rf = b.global("run");
        b.call(rf, &[q]);
    }
    let r = run(vec![v.build(), h.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.sink.path, "src/app/db.py");
    assert_eq!(c.sink.symbol.as_deref(), Some("src.app.db.run"));
    assert_eq!(c.source.path, "src/app/views.py");
    assert_eq!(c.witness[1].kind, StepKind::Param);
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    assert!(r.counters.summary_param_sink_facts >= 1);
}

#[test]
fn python_suffix_match_prefers_the_importers_root() {
    let helper = |path: &str| {
        let mut h = ModuleBuilder::python(path);
        let f = h.func("run", &["x"]);
        {
            let mut b = h.f(f);
            let x = b.param(0);
            eval(&mut b, x);
        }
        h.build()
    };
    let mut v = ModuleBuilder::python("src/app/views.py");
    py_request(&mut v);
    v.import_from("app.helpers", "run");
    let f = v.func("search", &[]);
    {
        let mut b = v.f(f);
        let q = py_arg(&mut b);
        let rf = b.global("run");
        b.call(rf, &[q]);
    }
    let r = run(
        vec![
            helper("tests/app/helpers.py"),
            v.build(),
            helper("src/app/helpers.py"),
        ],
        &py_specs(),
    );
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.sink.path, "src/app/helpers.py");
    assert_eq!(c.edge_tier, EdgeTier::Strict);
}

#[test]
fn python_ambiguous_suffix_gives_wide_edges() {
    let helper = |path: &str| {
        let mut h = ModuleBuilder::python(path);
        let f = h.func("run", &["x"]);
        {
            let mut b = h.f(f);
            let x = b.param(0);
            eval(&mut b, x);
        }
        h.build()
    };
    let mut v = ModuleBuilder::python("main.py");
    py_request(&mut v);
    v.import_from("lib.helpers", "run");
    let f = v.func("search", &[]);
    {
        let mut b = v.f(f);
        let q = py_arg(&mut b);
        let rf = b.global("run");
        b.call(rf, &[q]);
    }
    let r = run(
        vec![
            helper("a/lib/helpers.py"),
            helper("b/lib/helpers.py"),
            v.build(),
        ],
        &py_specs(),
    );
    let cs = of_class(&r, VulnClass::CodeInjection);
    assert_eq!(cs.len(), 2, "{:#?}", r.candidates);
    for c in cs {
        assert_eq!(c.edge_tier, EdgeTier::Wide);
        assert_eq!(c.blocking_cause, None, "wide edges do not block");
    }
    assert!(r.call_sites.wide >= 1);
}

#[test]
fn one_segment_import_does_not_capture_a_library_of_the_same_name() {
    // A scan module `pkg/sqldb.py` inside a package must not capture `import sqldb`.
    let mut pkg = ModuleBuilder::python("pkg/__init__.py");
    pkg.body();
    let mut shadow = ModuleBuilder::python("pkg/sqldb.py");
    shadow.func("connect", &[]);
    let (mut v, _) = {
        let mut m = ModuleBuilder::python("pkg/views.py");
        py_request(&mut m);
        py_cursor(&mut m);
        let f = m.func("search", &[]);
        {
            let mut b = m.f(f);
            let q = py_arg(&mut b);
            let s = b.concat(&[lit("SELECT "), val(q)]);
            py_execute(&mut b, s);
        }
        (m, f)
    };
    v.body();
    let r = run(vec![pkg.build(), shadow.build(), v.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.sink_atom, "t.py.sql", "`sqldb` stays the library");
}

#[test]
fn one_segment_import_from_a_source_root_is_internal() {
    // `src/` is a source root (no `src/__init__.py`): `from utils import build` in
    // `src/views.py` is `src/utils.py`.
    let mut u = ModuleBuilder::python("src/utils.py");
    let f = u.func("build", &["x"]);
    {
        let mut b = u.f(f);
        let x = b.param(0);
        let s = b.concat(&[lit("SELECT "), val(x)]);
        b.ret(s);
    }
    let mut v = ModuleBuilder::python("src/views.py");
    py_request(&mut v);
    py_cursor(&mut v);
    v.import_from("utils", "build");
    let g = v.func("search", &[]);
    {
        let mut b = v.f(g);
        let q = py_arg(&mut b);
        let bf = b.global("build");
        let s = b.call(bf, &[q]);
        py_execute(&mut b, s);
    }
    let r = run(vec![u.build(), v.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    assert!(step_symbols(&c).contains(&"src.utils.build".to_string()));
}

#[test]
fn python_import_of_package_then_submodule_attribute() {
    // `import app` then `app.db.run(q)`, with `app` under a source root.
    let mut init = ModuleBuilder::python("src/app/__init__.py");
    init.body();
    let mut db = ModuleBuilder::python("src/app/db.py");
    let f = db.func("run", &["x"]);
    {
        let mut b = db.f(f);
        let x = b.param(0);
        eval(&mut b, x);
    }
    let mut v = ModuleBuilder::python("src/app/views.py");
    py_request(&mut v);
    v.import_module("app");
    let g = v.func("search", &[]);
    {
        let mut b = v.f(g);
        let q = py_arg(&mut b);
        let app = b.global("app");
        let dbm = b.field(app, "db");
        b.method(dbm, "run", &[q]);
    }
    let r = run(vec![init.build(), db.build(), v.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.sink.path, "src/app/db.py");
    assert_eq!(c.edge_tier, EdgeTier::Strict);
}

#[test]
fn js_relative_specifiers_with_extensions_and_index() {
    let db = js_query_helper("src/db.ts", "run");
    let mut lib = ModuleBuilder::js("src/lib/index.js");
    let w = lib.func("wrap", &["x"]);
    {
        let mut b = lib.f(w);
        let x = b.param(0);
        b.ret(x);
    }
    lib.export_local("wrap", "wrap");
    let mut main = ModuleBuilder::js("src/routes/user.js");
    main.import_named("run", "../db", "run");
    main.import_named("wrap", "../lib", "wrap");
    let h = main.func("handler", &[]);
    {
        let mut b = main.f(h);
        let x = js_hash(&mut b);
        let wf = b.global("wrap");
        let y = b.call(wf, &[x]);
        let rf = b.global("run");
        b.call(rf, &[y]);
    }
    let r = run(vec![db.build(), lib.build(), main.build()], &js_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.sink.path, "src/db.ts");
    assert_eq!(c.source.path, "src/routes/user.js");
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    let syms = step_symbols(&c);
    assert!(syms.contains(&"src/lib/index:wrap".to_string()), "{syms:?}");
}

#[test]
fn js_reexports_are_followed() {
    let imp = js_query_helper("src/impl.js", "run");
    let mut idx = ModuleBuilder::js("src/index.js");
    idx.reexport("run", "./impl", Some("run"));
    let mut star = ModuleBuilder::js("src/all.js");
    star.reexport("*", "./index", None);
    let mut main = ModuleBuilder::js("src/main.js");
    main.import_named("run", "./all", "run");
    let h = main.func("handler", &[]);
    {
        let mut b = main.f(h);
        let x = js_hash(&mut b);
        let rf = b.global("run");
        b.call(rf, &[x]);
    }
    let r = run(
        vec![imp.build(), idx.build(), star.build(), main.build()],
        &js_specs(),
    );
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.sink.path, "src/impl.js");
    assert_eq!(c.edge_tier, EdgeTier::Strict);
}

#[test]
fn js_commonjs_exports_object_and_destructuring_require() {
    let mut h = ModuleBuilder::js("lib/h.js");
    h.require("sqldb", "sqldb");
    let f = h.func("run", &["x"]);
    {
        let mut b = h.f(f);
        let x = b.param(0);
        let db = b.global("sqldb");
        b.method(db, "query", &[x]);
    }
    {
        let mut b = h.body();
        let fv = b.func_value(f);
        let obj = b.obj(&[("run", fv)]);
        h.export_value("*", obj);
    }
    let mut main = ModuleBuilder::js("lib/main.js");
    main.import_named("run", "./h", "run");
    main.require("helpers", "./h");
    let g = main.func("handler", &[]);
    {
        let mut b = main.f(g);
        let x = js_hash(&mut b);
        let rf = b.global("run");
        b.call(rf, &[x]);
        let hs = b.global("helpers");
        b.method(hs, "run", &[x]);
    }
    let r = run(vec![h.build(), main.build()], &js_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    // Two call sites reach the one sink: one candidate, both calls resolved strictly.
    assert!(r.call_sites.strict >= 3);
    assert_eq!(r.call_sites.unknown, 0, "{:?}", r.call_sites);
}

#[test]
fn js_default_and_namespace_imports() {
    let mut h = js_query_helper("src/h.js", "run");
    h.export_local("default", "run");
    let mut main = ModuleBuilder::js("src/main.js");
    main.import_default("dflt", "./h");
    main.import(hunterkai_ir::ImportKind::Namespace, "ns", "./h", None);
    let g = main.func("a", &[]);
    {
        let mut b = main.f(g);
        let x = js_hash(&mut b);
        let d = b.global("dflt");
        b.call(d, &[x]);
    }
    let g2 = main.func("b", &[]);
    {
        let mut b = main.f(g2);
        let x = js_hash(&mut b);
        let ns = b.global("ns");
        b.method(ns, "run", &[x]);
    }
    let r = run(vec![h.build(), main.build()], &js_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    assert_eq!(
        c.alt_witnesses, 1,
        "the second caller is an alternative witness"
    );
    // Its place is kept with the candidate, beside the place the witness starts at.
    let mut places: Vec<Option<&str>> = c
        .other_sources
        .iter()
        .chain([&c.source])
        .map(|l| l.symbol.as_deref())
        .collect();
    places.sort();
    assert_eq!(places, [Some("src/main:a"), Some("src/main:b")]);
}

#[test]
fn bare_specifier_is_an_external_api_path() {
    let mut m = ModuleBuilder::js("src/run.js");
    m.import_named("exec", "child", "exec");
    let f = m.func("go", &[]);
    {
        let mut b = m.f(f);
        let x = js_hash(&mut b);
        let cmd = b.concat(&[lit("ls "), val(x)]);
        let e = b.global("exec");
        b.call(e, &[cmd]);
    }
    let r = run(vec![m.build()], &js_specs());
    let c = only(&r, VulnClass::CommandInjection);
    assert_eq!(c.sink_atom, "t.js.exec");
}

#[test]
fn helper_called_with_tainted_and_clean_arguments() {
    let mut h = ModuleBuilder::python("app/util.py");
    let id = h.func("ident", &["x"]);
    {
        let mut b = h.f(id);
        let x = b.param(0);
        b.ret(x);
    }
    let outer = h.func("outer", &["y"]);
    {
        let mut b = h.f(outer);
        let y = b.param(0);
        let i = b.global("ident");
        let r = b.call(i, &[y]);
        b.ret(r);
    }
    let mut v = ModuleBuilder::python("app/views.py");
    py_request(&mut v);
    py_cursor(&mut v);
    v.import_from("app.util", "outer");
    v.import_from("app.util", "ident");
    let f = v.func("search", &[]);
    {
        let mut b = v.f(f);
        let q = py_arg(&mut b);
        let i = b.global("ident");
        let tainted = b.call(i, &[q]);
        let k = b.str("constant");
        let clean = b.call(i, &[k]);
        py_execute(&mut b, clean);
        let o = b.global("outer");
        let tainted2 = b.call(o, &[q]);
        let k2 = b.str("constant");
        let clean2 = b.call(o, &[k2]);
        py_execute(&mut b, clean2);
        eval(&mut b, tainted);
        eval(&mut b, tainted2);
    }
    let r = run(vec![h.build(), v.build()], &py_specs());
    assert!(
        of_class(&r, VulnClass::SqlInjection).is_empty(),
        "clean calls of a helper must stay clean: {:#?}",
        r.candidates
    );
    assert_eq!(of_class(&r, VulnClass::CodeInjection).len(), 2);
}

#[test]
fn recursion_reaches_a_fixpoint() {
    let mut m = ModuleBuilder::python("app/rec.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let rec = m.func("rec", &["x", "n"]);
    {
        let mut b = m.f(rec);
        let x = b.param(0);
        let n = b.param(1);
        let one = b.num(1);
        let n1 = b.op(OpKind::Arith, &[n, one]);
        let me = b.global("rec");
        let inner = b.call(me, &[x, n1]);
        let p = b.phi(&[inner, x]);
        b.ret(p);
    }
    let even = m.func("even", &["x"]);
    let odd = m.func("odd", &["x"]);
    {
        let mut b = m.f(even);
        let x = b.param(0);
        let o = b.global("odd");
        let r = b.call(o, &[x]);
        b.ret(r);
    }
    {
        let mut b = m.f(odd);
        let x = b.param(0);
        let e = b.global("even");
        let r = b.call(e, &[x]);
        let p = b.phi(&[r, x]);
        b.ret(p);
    }
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let r = b.global("rec");
        let three = b.num(3);
        let a = b.call(r, &[q, three]);
        let s = b.concat(&[lit("SELECT "), val(a)]);
        py_execute(&mut b, s);
        let e = b.global("even");
        let k = b.str("k");
        let clean = b.call(e, &[k]);
        let s2 = b.concat(&[lit("SELECT "), val(clean)]);
        py_execute(&mut b, s2);
        let t = b.call(e, &[q]);
        eval(&mut b, t);
    }
    let r = run(vec![m.build()], &py_specs());
    // No stage stops; the quoted-text judgement of the recursive argument gives a coarser
    // answer at its depth, which its own row says.
    assert!(!r.is_stopped(), "{:?}", r.capped);
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    only(&r, VulnClass::CodeInjection);
}

#[test]
fn function_value_passed_to_a_helper_is_called() {
    let mut m = ModuleBuilder::python("app/hof.py");
    py_request(&mut m);
    let apply = m.func("apply", &["fn", "x"]);
    {
        let mut b = m.f(apply);
        let fnv = b.param(0);
        let x = b.param(1);
        let r = b.call(fnv, &[x]);
        b.ret(r);
    }
    let sink_it = m.func("sink_it", &["v"]);
    {
        let mut b = m.f(sink_it);
        let v = b.param(0);
        eval(&mut b, v);
    }
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let a = b.global("apply");
        let s = b.global("sink_it");
        b.call(a, &[s, q]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    let syms = step_symbols(&c);
    assert!(syms.contains(&"app.hof.apply".to_string()), "{syms:?}");
}

#[test]
fn callback_given_to_an_unresolved_call_is_marked_unknown() {
    let mut m = ModuleBuilder::python("app/cb.py");
    py_request(&mut m);
    m.import_from("lib", "run_later");
    let cb = m.func("cb", &["v"]);
    {
        let mut b = m.f(cb);
        let v = b.param(0);
        eval(&mut b, v);
    }
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let rl = b.global("run_later");
        let c = b.global("cb");
        b.call(rl, &[c, q]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.edge_tier, EdgeTier::Unknown);
    assert_eq!(c.blocking_cause, Some(BlockingCause::UnknownCallee));
    assert!(c.witness.iter().any(|s| s.note.contains("callback")));
}

#[test]
fn closures_read_captured_variables() {
    let mut m = ModuleBuilder::python("app/cl.py");
    py_request(&mut m);
    let outer = m.func("outer", &[]);
    let q = {
        let mut b = m.f(outer);
        py_arg(&mut b)
    };
    let inner = m.nested(outer, "inner", &[]);
    {
        let mut b = m.f(inner);
        let c = b.capture("q", Some((outer, q)));
        eval(&mut b, c);
    }
    {
        let mut b = m.f(outer);
        let iv = b.func_value(inner);
        b.call(iv, &[]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert!(c.witness.iter().any(|s| s.note.contains("captured")));
    assert_eq!(c.sink.symbol.as_deref(), Some("app.cl.outer.inner"));
}

#[test]
fn module_level_names_and_global_stores() {
    let mut m = ModuleBuilder::python("app/glob.py");
    let req = m.import_from("webfw", "request");
    {
        let mut b = m.body();
        let r = b.import(req);
        let args = b.field(r, "args");
        let k = b.str("q");
        let q = b.method(args, "get", &[k]);
        m.bind_value("Q", q);
    }
    let use_q = m.func("use_q", &[]);
    {
        let mut b = m.f(use_q);
        let q = b.global("Q");
        eval(&mut b, q);
    }
    let set_g = m.func("set_g", &[]);
    {
        let mut b = m.f(set_g);
        let q = py_arg(&mut b);
        b.store_global("G", q);
    }
    let use_g = m.func("use_g", &[]);
    {
        let mut b = m.f(use_g);
        let g = b.global("G");
        let s = b.concat(&[lit("rm "), val(g)]);
        let pr = b.global("proc");
        let t = b.boolean(true);
        let run_ = b.field(pr, "run");
        b.call_full(
            run_,
            Some(pr),
            Some("run"),
            vec![
                hunterkai_ir::Arg {
                    value: s,
                    keyword: None,
                    spread: None,
                },
                hunterkai_ir::Arg {
                    value: t,
                    keyword: Some("shell".into()),
                    spread: None,
                },
            ],
            CallKind::Plain,
            "proc.run",
        );
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.sink.symbol.as_deref(), Some("app.glob.use_q"));
    let c = only(&r, VulnClass::CommandInjection);
    assert_eq!(c.sink.symbol.as_deref(), Some("app.glob.use_g"));
    assert_eq!(c.source.symbol.as_deref(), Some("app.glob.set_g"));
}

#[test]
fn module_attribute_assigned_from_another_module() {
    let mut cfg = ModuleBuilder::python("app/cfg.py");
    cfg.body();
    let mut w = ModuleBuilder::python("app/writer.py");
    py_request(&mut w);
    w.import_from("app", "cfg");
    let f = w.func("save", &[]);
    {
        let mut b = w.f(f);
        let q = py_arg(&mut b);
        let c = b.global("cfg");
        b.store_field(c, "value", q);
    }
    let mut rd = ModuleBuilder::python("app/reader.py");
    rd.import_module("app.cfg");
    let g = rd.func("load", &[]);
    {
        let mut b = rd.f(g);
        let app = b.global("app");
        let c = b.field(app, "cfg");
        let v = b.field(c, "value");
        eval(&mut b, v);
    }
    let mut init = ModuleBuilder::python("app/__init__.py");
    init.body();
    let r = run(
        vec![cfg.build(), w.build(), rd.build(), init.build()],
        &py_specs(),
    );
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.sink.path, "app/reader.py");
}

#[test]
fn keyword_only_varargs_and_kwargs_parameters() {
    let mut m = ModuleBuilder::python("app/kw.py");
    py_request(&mut m);
    let kwf = m.func("kwf", &["a", "key"]);
    m.param_kind(kwf, 1, ParamKind::KeywordOnly);
    {
        let mut b = m.f(kwf);
        let k = b.param(1);
        eval(&mut b, k);
    }
    let star = m.func("star", &["*rest", "**opts"]);
    {
        let mut b = m.f(star);
        let rest = b.param(0);
        let opts = b.param(1);
        let s = b.concat(&[lit("SELECT "), val(rest)]);
        let c = b.global("cur");
        b.method(c, "execute", &[s]);
        let w = b.global("webfw");
        b.method(w, "render_html", &[opts]);
    }
    py_cursor(&mut m);
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let k = b.str("x");
        let kw = b.global("kwf");
        // Clean: the tainted value goes to `a`, the keyword parameter gets a constant.
        b.call_kw(kw, &[q], &[("key", k)]);
        // Tainted keyword argument.
        let one = b.num(1);
        b.call_kw(kw, &[one], &[("key", q)]);
        let st = b.global("star");
        b.call_kw(st, &[q], &[("other", q)]);
    }
    let r = run(vec![m.build()], &py_specs());
    assert_eq!(of_class(&r, VulnClass::CodeInjection).len(), 1);
    only(&r, VulnClass::SqlInjection);
    only(&r, VulnClass::XssReflected);
}

#[test]
fn name_based_method_match_on_unknown_receiver_is_wide() {
    let mut m = ModuleBuilder::python("app/svc.py");
    py_request(&mut m);
    let svc = m.class("Service", &[]);
    let process = m.method(svc, "process", &["x"]);
    {
        let mut b = m.f(process);
        let x = b.param(1);
        eval(&mut b, x);
    }
    let f = m.func("handler", &["dep"]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let dep = b.param(0);
        b.method(dep, "process", &[q]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.edge_tier, EdgeTier::Wide);
    assert_eq!(c.blocking_cause, None);
}

#[test]
fn large_name_based_fan_out_is_weak() {
    let mut m = ModuleBuilder::python("app/svc.py");
    py_request(&mut m);
    for name in ["A", "B", "C", "D"] {
        let cls = m.class(name, &[]);
        let p = m.method(cls, "process", &["x"]);
        let mut b = m.f(p);
        let x = b.param(1);
        eval(&mut b, x);
    }
    let f = m.func("handler", &["dep"]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let dep = b.param(0);
        b.method(dep, "process", &[q]);
    }
    let r = run(vec![m.build()], &py_specs());
    let cs = of_class(&r, VulnClass::CodeInjection);
    assert_eq!(cs.len(), 4);
    for c in cs {
        assert_eq!(c.edge_tier, EdgeTier::Weak);
        assert_eq!(c.blocking_cause, Some(BlockingCause::WeakEdge));
    }
    assert!(r.call_sites.weak >= 1);
}

#[test]
fn library_decorator_keeps_the_function_callable() {
    let mut m = ModuleBuilder::python("app/deco.py");
    let req = m.import_from("webfw", "request");
    m.import_from("lib", "cache");
    let helper = m.func("helper", &["x"]);
    {
        let mut b = m.f(helper);
        let x = b.param(0);
        eval(&mut b, x);
    }
    {
        let mut b = m.body();
        let fv = b.func_value(helper);
        let cache = b.import(1);
        let decorated = b.call_full(
            cache,
            None,
            None,
            vec![hunterkai_ir::Arg {
                value: fv,
                keyword: None,
                spread: None,
            }],
            CallKind::Decorator,
            "cache",
        );
        let r = b.import(req);
        let args = b.field(r, "args");
        b.call(decorated, &[args]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    assert_eq!(c.sink.symbol.as_deref(), Some("app.deco.helper"));
}

/// A library whose `wrap` gives back a way to run the function it gets, with other arguments
/// for `child.spawn`.
const WRAPPING_PACK: &str = r#"
pack: t-wrapping
family: js
version: 1
models: [lib]
detect: [lib]
value_checks:
  - id: t.wrapping.runs-function
    paths: [lib.wrap]
    says: runs-function
    except: [child.spawn]
"#;

/// The query `nosql.findAny(lib.<wrapper>(<library>.<function>)("id = " + location.hash))`.
fn call_of_wrapped(wrapper: &str, library: &str, function: &str) -> FlowResult {
    let mut m = ModuleBuilder::js("src/find.js");
    for name in ["lib", "nosql", library] {
        m.require(name, name);
    }
    {
        let mut b = m.body();
        let library = b.global(library);
        let function = b.field(library, function);
        let lib = b.global("lib");
        let wrapped = b.method(lib, wrapper, &[function]);
        let id = js_hash(&mut b);
        let text = b.concat(&[lit("id = "), val(id)]);
        let answer = b.call(wrapped, &[text]);
        let nosql = b.global("nosql");
        b.method(nosql, "findAny", &[answer]);
    }
    run(vec![m.build()], &specs(&[JS_PACK, WRAPPING_PACK]))
}

/// The call of the query that [`call_of_wrapped`] makes with the answer has no model.
fn answer_follows_the_default_rule(r: &FlowResult) {
    let c = only(r, VulnClass::NosqlInjection);
    assert_eq!(c.edge_tier, EdgeTier::Unknown);
    assert_eq!(c.blocking_cause, Some(BlockingCause::UnknownCallee));
}

#[test]
fn a_call_of_a_wrapped_library_function_is_a_call_of_it() {
    let r = call_of_wrapped("wrap", "sqldb", "query");
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.sink_atom, "t.js.sql");
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    assert_eq!(c.blocking_cause, None);
    // What the function would hand to its callback may still hold what it was given.
    answer_follows_the_default_rule(&r);
}

#[test]
fn only_a_named_wrapper_runs_the_function_and_not_every_function() {
    let r = call_of_wrapped("check", "sqldb", "query");
    assert!(of_class(&r, VulnClass::SqlInjection).is_empty());
    answer_follows_the_default_rule(&r);
    // The row leaves this function out: wrapped, it takes other arguments.
    let r = call_of_wrapped("wrap", "child", "spawn");
    assert!(of_class(&r, VulnClass::CommandInjection).is_empty());
    answer_follows_the_default_rule(&r);
}

/// `function load(name, done) { done(null, name); }` gives nothing back: what it answers goes
/// to its callback, which a call of the wrapped function does not show.
#[test]
fn a_wrapped_function_of_the_scan_keeps_the_default_rule() {
    let mut m = ModuleBuilder::js("src/load.js");
    m.require("lib", "lib");
    m.require("nosql", "nosql");
    let load = m.func("load", &["name", "done"]);
    {
        let mut b = m.f(load);
        let (name, done) = (b.param(0), b.param(1));
        let none = b.str("");
        b.call(done, &[none, name]);
    }
    {
        let mut b = m.body();
        let function = b.func_value(load);
        let lib = b.global("lib");
        let wrapped = b.method(lib, "wrap", &[function]);
        let name = js_hash(&mut b);
        let answer = b.call(wrapped, &[name]);
        let nosql = b.global("nosql");
        b.method(nosql, "findAny", &[answer]);
    }
    let r = run(vec![m.build()], &specs(&[JS_PACK, WRAPPING_PACK]));
    answer_follows_the_default_rule(&r);
}

/// Where the helper of [`two_callers_of_one_helper`] has the function from that it wraps.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Function {
    /// Its first parameter.
    Parameter,
    /// A field of its first parameter (`job.fn`, `({ fn }) => ...`).
    PartOfParameter,
    /// Its first parameter, or a function of a library (`fn || hashing.digest`).
    ParameterOrOther,
    /// The first parameter, read in a function inside the helper.
    ParameterAround,
    /// `sqldb.query`, whatever the callers pass.
    Named,
    /// A variable of the helper that holds `sqldb.query`, read in a function inside it.
    VariableAround,
}

/// `const call = (fn, text) => lib.wrap(<function>)(text)`, and two callers: one has it run the
/// query `SELECT 1`, the other `hashing.digest(location.hash)`. What the helper gives back goes
/// into the query of [`answer_follows_the_default_rule`].
fn two_callers_of_one_helper(function: Function) -> FlowResult {
    let library = |b: &mut FnBuilder<'_>, module: &str, name: &str| {
        let module = b.global(module);
        b.field(module, name)
    };
    let run_wrapped = |b: &mut FnBuilder<'_>, function, text| {
        let lib = b.global("lib");
        let wrapped = b.method(lib, "wrap", &[function]);
        let answer = b.call(wrapped, &[text]);
        b.ret(answer);
    };
    let mut m = ModuleBuilder::js("src/later.js");
    for name in ["lib", "nosql", "sqldb", "hashing"] {
        m.require(name, name);
    }
    let call = m.func("call", &["fn", "text"]);
    let mut b = m.f(call);
    let (given, text) = (b.param(0), b.param(1));
    let taken = match function {
        Function::Parameter | Function::ParameterAround => given,
        Function::PartOfParameter => b.field(given, "fn"),
        Function::ParameterOrOther => {
            let other = library(&mut b, "hashing", "digest");
            b.select(&[given, other])
        }
        Function::Named | Function::VariableAround => library(&mut b, "sqldb", "query"),
    };
    if matches!(
        function,
        Function::ParameterAround | Function::VariableAround
    ) {
        let (inner, value) = m.arrow(call, &[]);
        let mut b = m.f(inner);
        let taken = b.capture("fn", Some((call, taken)));
        let text = b.capture("text", Some((call, text)));
        run_wrapped(&mut b, taken, text);
        let mut b = m.f(call);
        let answer = b.call(value, &[]);
        b.ret(answer);
    } else {
        run_wrapped(&mut b, taken, text);
    }
    let mut b = m.body();
    let query = library(&mut b, "sqldb", "query");
    let digest = library(&mut b, "hashing", "digest");
    let fixed = b.str("SELECT 1");
    let hash = js_hash(&mut b);
    for (passed, text) in [(query, fixed), (digest, hash)] {
        let passed = match function {
            Function::PartOfParameter => b.obj(&[("fn", passed)]),
            _ => passed,
        };
        let call = b.global("call");
        let answer = b.call(call, &[passed, text]);
        let nosql = b.global("nosql");
        b.method(nosql, "findAny", &[answer]);
    }
    run(vec![m.build()], &specs(&[JS_PACK, WRAPPING_PACK]))
}

/// One parameter holds what all callers pass. So a call of what a helper wraps for its callers is
/// a call of none of these functions: the hash of one caller reaches no query of another.
#[test]
fn a_wrapped_function_that_the_callers_choose_keeps_the_default_rule() {
    for function in [
        Function::Parameter,
        Function::PartOfParameter,
        Function::ParameterOrOther,
        Function::ParameterAround,
    ] {
        let r = two_callers_of_one_helper(function);
        let queries = of_class(&r, VulnClass::SqlInjection);
        assert!(queries.is_empty(), "{function:?}: {queries:#?}");
        answer_follows_the_default_rule(&r);
    }
    // The code of the helper says itself which function it wraps.
    for function in [Function::Named, Function::VariableAround] {
        let r = two_callers_of_one_helper(function);
        let c = only(&r, VulnClass::SqlInjection);
        assert_eq!(c.edge_tier, EdgeTier::Strict, "{function:?}");
        answer_follows_the_default_rule(&r);
    }
}

/// `class Later { constructor(fn) { this.fn = fn; } call(text) { lib.wrap(this.fn)(text); } }`: a
/// field of a class holds what every object of the class got.
#[test]
fn a_wrapped_function_that_an_object_was_given_keeps_the_default_rule() {
    let mut m = ModuleBuilder::js("src/later.js");
    for name in ["lib", "nosql", "sqldb", "hashing"] {
        m.require(name, name);
    }
    let class = m.class("Later", &[]);
    let make = m.method(class, "constructor", &["fn"]);
    {
        let mut b = m.f(make);
        let (this, function) = (b.this(), b.param(0));
        b.store_field(this, "fn", function);
    }
    let call = m.method(class, "call", &["text"]);
    {
        let mut b = m.f(call);
        let (this, text) = (b.this(), b.param(0));
        let function = b.field(this, "fn");
        let lib = b.global("lib");
        let wrapped = b.method(lib, "wrap", &[function]);
        let answer = b.call(wrapped, &[text]);
        b.ret(answer);
    }
    let mut b = m.body();
    let fixed = b.str("SELECT 1");
    let hash = js_hash(&mut b);
    for (module, name, text) in [("sqldb", "query", fixed), ("hashing", "digest", hash)] {
        let module = b.global(module);
        let function = b.field(module, name);
        let class = b.global("Later");
        let later = b.new_obj(class, &[function]);
        let answer = b.method(later, "call", &[text]);
        let nosql = b.global("nosql");
        b.method(nosql, "findAny", &[answer]);
    }
    let r = run(vec![m.build()], &specs(&[JS_PACK, WRAPPING_PACK]));
    let queries = of_class(&r, VulnClass::SqlInjection);
    assert!(queries.is_empty(), "{queries:#?}");
    answer_follows_the_default_rule(&r);
}

#[test]
fn exported_object_fields_written_and_read_in_other_modules() {
    let mut cfg = ModuleBuilder::js("src/config.js");
    {
        let mut b = cfg.body();
        let o = b.obj(&[]);
        cfg.bind_value("settings", o);
    }
    cfg.export_local("settings", "settings");
    let mut w = ModuleBuilder::js("src/write.js");
    w.import_named("settings", "./config", "settings");
    let save = w.func("save", &[]);
    {
        let mut b = w.f(save);
        let s = b.global("settings");
        let x = js_hash(&mut b);
        b.store_field(s, "url", x);
    }
    let mut r = ModuleBuilder::js("src/read.js");
    r.import_named("settings", "./config", "settings");
    let go = r.func("go", &[]);
    {
        let mut b = r.f(go);
        let s = b.global("settings");
        let u = b.field(s, "url");
        let n = b.global("net");
        b.method(n, "fetch", &[u]);
        let o = b.field(s, "other");
        b.method(n, "fetch", &[o]);
    }
    let res = run(vec![cfg.build(), w.build(), r.build()], &js_specs());
    let c = only(&res, VulnClass::Ssrf);
    assert_eq!(c.sink.path, "src/read.js");
    assert_eq!(c.source.path, "src/write.js");
}

#[test]
fn dispatch_table_calls_resolve_to_the_table_functions() {
    let mut m = ModuleBuilder::python("app/dispatch.py");
    py_request(&mut m);
    let show = m.func("show", &["v"]);
    {
        let mut b = m.f(show);
        let v = b.param(0);
        eval(&mut b, v);
    }
    let other = m.func("other", &["v"]);
    m.f(other);
    {
        let mut b = m.body();
        let s = b.func_value(show);
        let o = b.func_value(other);
        let table = b.obj(&[("show", s), ("other", o)]);
        m.bind_value("HANDLERS", table);
    }
    let f = m.func("handle", &["name"]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let table = b.global("HANDLERS");
        let name = b.param(0);
        let h = b.index(table, name);
        b.call(h, &[q]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.sink.symbol.as_deref(), Some("app.dispatch.show"));
    assert_eq!(c.edge_tier, EdgeTier::Wide, "two functions may be called");
}

/// `tsconfig.json` path aliases: `@db/*` names `src/db/*` for the files under the scan root;
/// an alias scoped to another directory does not apply; an alias named like a library keeps
/// that library's API path.
#[test]
fn js_path_aliases_resolve_bare_specifiers() {
    use hunterkai_core::project::PathAlias;
    use hunterkai_flow::{FlowOptions, analyze};

    let mut helper = js_query_helper("src/db/queries.js", "search");
    helper.export_local("search", "search");
    // A local module that an alias names like the `child` library.
    let mut local_child = ModuleBuilder::js("src/vendor/child.js");
    local_child.func("exec", &["cmd"]);
    local_child.export_local("exec", "exec");
    let mut main = ModuleBuilder::js("src/routes/list.js");
    main.import_named("search", "@db/queries", "search");
    main.import_named("other", "@other/queries", "search");
    main.import_named("exec", "child", "exec");
    let f = main.func("list", &[]);
    {
        let mut b = main.f(f);
        let x = js_hash(&mut b);
        let s = b.global("search");
        b.call(s, &[x]);
        let o = b.global("other");
        b.call(o, &[x]);
        let cmd = b.concat(&[lit("ls "), val(x)]);
        let e = b.global("exec");
        b.call(e, &[cmd]);
    }
    let alias = |scope: &str, pattern: &str, target: &str| PathAlias {
        scope: scope.into(),
        pattern: pattern.into(),
        targets: vec!["src/missing/*".into(), target.into()],
    };
    let opts = FlowOptions {
        path_aliases: vec![
            alias("", "@db/*", "src/db/*"),
            alias("packages/api", "@other/*", "src/db/*"),
            alias("", "child", "src/vendor/child"),
        ],
        ..FlowOptions::default()
    };
    let modules = vec![helper.build(), local_child.build(), main.build()];
    let r = analyze(&modules, &js_specs(), &opts);
    let sql = of_class(&r, VulnClass::SqlInjection);
    assert_eq!(sql.len(), 1, "{:#?}", r.candidates);
    assert_eq!(sql[0].sink.symbol.as_deref(), Some("src/db/queries:search"));
    assert_eq!(sql[0].edge_tier, EdgeTier::Strict);
    // The aliased `child` still reaches the library's `exec` sink.
    let cmd = only(&r, VulnClass::CommandInjection);
    assert_eq!(cmd.sink_atom, "t.js.exec");
    // Without the aliases, `@db/queries` is an unmodelled library.
    let plain = analyze(&modules, &js_specs(), &FlowOptions::default());
    assert!(of_class(&plain, VulnClass::SqlInjection).is_empty());
}

/// A callback rule that says what the library passes to its callback: `reduce(cb, init)` calls
/// `cb(accumulator, element)` and returns the last callback result.
const REDUCE: &str = r#"
pack: t-reduce
family: js
version: 1
callbacks:
  - id: t.reduce
    path: "**.reduce"
    callbacks: [0]
    params: []
    param_flows:
      - {from: receiver, to: 1}
      - {from: 1, to: 0}
    returns_result: true
sanitizers:
  - id: t.number
    path: Number
    classes: [sql-injection]
"#;

#[test]
fn callback_rule_flows_model_what_the_library_passes() {
    let mut m = ModuleBuilder::js("src/totals.js");
    m.require("sqldb", "sqldb");
    // `parts.reduce((sum, part) => sum + Number(part), 0)`: the elements only reach `part`.
    let f = m.func("total", &[]);
    let (sum_cb, sum_v) = m.arrow(f, &["sum", "part"]);
    {
        let mut b = m.f(sum_cb);
        let sum = b.param(0);
        let part = b.param(1);
        let n = b.global("Number");
        let num = b.call(n, &[part]);
        let r = b.sum(sum, num);
        b.ret(r);
    }
    // `parts.reduce((acc, part) => acc + part, "")`: the result holds the elements.
    let (cat_cb, cat_v) = m.arrow(f, &["acc", "part"]);
    {
        let mut b = m.f(cat_cb);
        let acc = b.param(0);
        let part = b.param(1);
        let r = b.concat(&[val(acc), val(part)]);
        b.ret(r);
    }
    {
        let mut b = m.f(f);
        let x = js_hash(&mut b);
        let zero = b.num(0);
        let total = b.method(x, "reduce", &[sum_v, zero]);
        let db = b.global("sqldb");
        let q1 = b.concat(&[lit("SELECT "), val(total)]);
        b.method(db, "query", &[q1]);
        let empty = b.str("");
        let joined = b.method(x, "reduce", &[cat_v, empty]);
        let q2 = b.concat(&[lit("DELETE "), val(joined)]);
        b.method(db, "query", &[q2]);
    }
    let set = hunterkai_flow::testkit::specs(&[JS_PACK, REDUCE]);
    let r = run(vec![m.build()], &set);
    let c = only(&r, VulnClass::SqlInjection);
    // Through the rule, not through the unknown-callee default.
    assert_eq!(c.edge_tier, EdgeTier::Strict, "{c:#?}");
    assert_eq!(c.sink.span, r.candidates[0].sink.span);
}

/// `map(callback)` returns what the callback returns, and a rule with data flows applies only
/// where its callback position holds a function.
const MAP: &str = r#"
pack: t-map
family: js
version: 1
callbacks:
  - id: t.map
    path: "**.map"
    callbacks: [0]
    params: []
    param_flows:
      - {from: receiver, to: 0}
    returns_result: true
sanitizers:
  - id: t.escape
    path: escape
    classes: [sql-injection]
"#;

#[test]
fn callback_flow_rules_apply_where_a_callback_is_found() {
    let mut m = ModuleBuilder::js("src/rows.js");
    m.require("sqldb", "sqldb");
    m.require("lib", "lib");
    // (function name, escape inside the callback, call through `lib.map(x, cb)`)
    for (name, escape, via_lib) in [
        ("escaped", true, false),
        ("same", false, false),
        ("library", false, true),
    ] {
        let f = m.func(name, &[]);
        let (cb, cb_v) = m.arrow(f, &["v"]);
        {
            let mut b = m.f(cb);
            let v = b.param(0);
            let r = if escape {
                let e = b.global("escape");
                b.call(e, &[v])
            } else {
                v
            };
            b.ret(r);
        }
        let mut b = m.f(f);
        let x = js_hash(&mut b);
        let mapped = if via_lib {
            let lib = b.global("lib");
            b.method(lib, "map", &[x, cb_v])
        } else {
            b.method(x, "map", &[cb_v])
        };
        let q = b.concat(&[lit("SELECT "), val(mapped)]);
        let db = b.global("sqldb");
        b.method(db, "query", &[q]);
    }
    let set = hunterkai_flow::testkit::specs(&[JS_PACK, MAP]);
    let r = run(vec![m.build()], &set);
    let mut fired: Vec<String> = of_class(&r, VulnClass::SqlInjection)
        .iter()
        .map(|c| c.sink.symbol.clone().unwrap_or_default())
        .collect();
    fired.sort();
    assert_eq!(
        fired,
        vec!["src/rows:library".to_string(), "src/rows:same".to_string()],
        "{:#?}",
        r.candidates
    );
}
