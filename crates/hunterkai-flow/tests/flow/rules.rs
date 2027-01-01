//! Callback, decorator and class-method rules, annotations, naming heuristics, route facts
//! and framework detection.

use hunterkai_core::record::AtomRole;
use hunterkai_core::{AtomOrigin, BlockingCause, EdgeTier, LangFamily, VulnClass};
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, lit, run, specs, val};
use hunterkai_flow::{FlowOptions, SourceKind, analyze};
use hunterkai_ir::CallKind;
use hunterkai_specs::SpecSet;

use crate::common::*;

/// A Python web framework with a decorator rule, a class-method rule and a naming heuristic,
/// plus an ORM session type.
const PYFW: &str = r#"
pack: t-pyfw
family: python
version: 1
models: [pyfw]
detect: [pyfw]
types:
  - id: t.pyfw.app
    path: pyfw.App()
    type: pyfw.App
decorators:
  - id: t.pyfw.route
    path: pyfw.App.route
    all_params: user-input
    except_default: ["pyfw.Depends()"]
    except_type: ["pyfw.Session", "pyfw.Request"]
    annotation_types:
      pyfw.Request: pyfw.Request
    route_arg: 0
class_methods:
  - id: t.pyfw.view
    bases: pyfw.views.View
    methods: [get, post]
    params:
      - index: 1
        type: pyfw.Request
sources:
  - id: t.pyfw.request-data
    path: "pyfw.Request.{GET,POST,query_params}"
param_sources:
  - id: t.pyfw.heuristic
    names: [request, req]
    fields: [args, form]
sinks:
  - id: t.orm.execute
    path: orm.Session.execute
    class: sql-injection
    fix_note: sql-parameterize
"#;

fn pyfw_specs() -> SpecSet {
    specs(&[PY_PACK, PYFW])
}

fn eval(b: &mut FnBuilder<'_>, x: hunterkai_ir::ValueId) {
    let e = b.global("eval");
    b.call(e, &[x]);
}

/// `from pyfw import App` and `app = App()` at module level; returns the module.
fn py_app(path: &str) -> ModuleBuilder {
    let mut m = ModuleBuilder::python(path);
    let app_imp = m.import_from("pyfw", "App");
    {
        let mut b = m.body();
        let a = b.import(app_imp);
        let app = b.call(a, &[]);
        m.bind_value("app", app);
    }
    m
}

/// `@app.route(route)` on `func`, applied like the Python lowerer does (a decorator call of
/// kind `Decorator` on the function object).
fn route(m: &mut ModuleBuilder, func: hunterkai_ir::FuncId, route: &str) {
    let (d, call) = {
        let mut b = m.body();
        let app = b.global("app");
        let r = b.str(route);
        let d = b.method(app, "route", &[r]);
        let call = b.last_call();
        let fv = b.func_value(func);
        b.call_full(
            d,
            None,
            None,
            vec![hunterkai_ir::Arg {
                value: fv,
                keyword: None,
                spread: None,
            }],
            CallKind::Decorator,
            "app.route",
        );
        (d, call)
    };
    m.decorate(func, d, Some(call), "app.route");
}

#[test]
fn decorator_rule_makes_parameters_sources_and_records_the_route() {
    let mut m = py_app("app/views.py");
    let show = m.func("show", &["name"]);
    {
        let mut b = m.f(show);
        let n = b.param(0);
        eval(&mut b, n);
    }
    route(&mut m, show, "/users/<name>");
    let r = run(vec![m.build()], &pyfw_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.source_kind, SourceKind::TypedParam);
    assert_eq!(c.source_atoms, vec!["t.pyfw.route".to_string()]);
    assert_eq!(c.source_text, "parameter 0");
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    assert_eq!(c.blocking_cause, None);
    // The rule is listed under its own role and as the parameter source a judge's
    // `source_controlled` claim cites.
    let roles: Vec<(AtomRole, AtomOrigin)> = c
        .atoms
        .iter()
        .filter(|a| a.id == "t.pyfw.route")
        .map(|a| (a.role, a.origin))
        .collect();
    assert_eq!(
        roles,
        vec![
            (AtomRole::Decorator, AtomOrigin::Builtin),
            (AtomRole::ParamSource, AtomOrigin::Builtin)
        ]
    );
    assert_eq!(r.routes.len(), 1);
    assert_eq!(r.routes[0].rule, "t.pyfw.route");
    assert_eq!(r.routes[0].handler, "app.views.show");
    assert_eq!(r.routes[0].route.as_deref(), Some("/users/<name>"));
    assert_eq!(r.routes[0].location.path, "app/views.py");
}

#[test]
fn decorator_calls_are_not_unknown_call_sites() {
    let mut m = py_app("app/views.py");
    let lib = m.import_module("cachelib");
    let show = m.func("show", &[]);
    route(&mut m, show, "/");
    // `@cachelib.memoize(60)`: an unmodelled library decorator, built by a call.
    {
        let mut b = m.body();
        let c = b.import(lib);
        let ttl = b.num(60);
        let d = b.method(c, "memoize", &[ttl]);
        let fv = b.func_value(show);
        b.call_full(
            d,
            None,
            None,
            vec![hunterkai_ir::Arg {
                value: fv,
                keyword: None,
                spread: None,
            }],
            CallKind::Decorator,
            "cachelib.memoize",
        );
    }
    // The same kind of library call outside decorator syntax stays unknown.
    {
        let mut b = m.body();
        let c = b.import(lib);
        let ttl = b.num(60);
        b.method(c, "configure", &[ttl]);
    }
    let r = run(vec![m.build()], &pyfw_specs());
    // `App()` has only a type rule and `cachelib.configure(60)` has no model at all; the two
    // decorator applications and the two calls that build their decorators are modelled.
    assert_eq!(r.call_sites.unknown, 2, "{:?}", r.call_sites);
    assert_eq!(r.call_sites.strict, 4, "{:?}", r.call_sites);
}

#[test]
fn decorator_rule_exceptions_by_default_and_type() {
    let mut m = py_app("app/items.py");
    m.import_from("pyfw", "Depends");
    m.import_from("pyfw", "Session");
    py_cursor(&mut m);
    let get_db = m.func("get_db", &[]);
    let items = m.func("items", &["q", "db", "s"]);
    // `db = Depends(get_db)` is evaluated in the module body (Python defaults are values of
    // the parent function).
    let dflt = {
        let mut b = m.body();
        let dep = b.global("Depends");
        let g = b.func_value(get_db);
        b.call(dep, &[g])
    };
    m.param_default(items, 1, dflt);
    m.annotate(items, 2, "Session");
    {
        let mut b = m.f(items);
        let q = b.param(0);
        let db = b.param(1);
        let s = b.param(2);
        let sql = b.concat(&[lit("SELECT "), val(q)]);
        let c = b.global("cur");
        b.method(c, "execute", &[sql]);
        eval(&mut b, db);
        let w = b.global("webfw");
        b.method(w, "render_html", &[s]);
    }
    route(&mut m, items, "/items");
    let r = run(vec![m.build()], &pyfw_specs());
    only(&r, VulnClass::SqlInjection);
    assert!(
        of_class(&r, VulnClass::CodeInjection).is_empty(),
        "{:#?}",
        r.candidates
    );
    assert!(
        of_class(&r, VulnClass::XssReflected).is_empty(),
        "{:#?}",
        r.candidates
    );
}

#[test]
fn annotated_metadata_excludes_dependencies_like_a_default() {
    // `app/deps.py`: `SessionDep = Annotated[Session, Depends(get_db)]`.
    let mut deps = ModuleBuilder::python("app/deps.py");
    deps.import_from("pyfw", "Depends");
    deps.import_from("pyfw", "Session");
    deps.import_from("typing", "Annotated");
    let alias = {
        let mut b = deps.body();
        b.unknown("type expression")
    };
    deps.bind_value("SessionDep", alias);
    deps.type_alias(0, "SessionDep", alias, "Session", &["Depends()"]);

    let mut m = py_app("app/items.py");
    m.import_from("pyfw", "Depends");
    m.import_from("pyfw", "Query");
    m.import_from("app.deps", "SessionDep");
    py_cursor(&mut m);
    // items(q: Annotated[str, Query()], user: Annotated[str, Depends(current)],
    //       db: SessionDep)
    let items = m.func("items", &["q", "user", "db"]);
    m.annotate_with_metadata(items, 0, "str", &["Query()"]);
    m.annotate_with_metadata(items, 1, "str", &["Depends()"]);
    m.annotate(items, 2, "SessionDep");
    {
        let mut b = m.f(items);
        let q = b.param(0);
        let user = b.param(1);
        let db = b.param(2);
        let sql = b.concat(&[lit("SELECT "), val(q)]);
        let c = b.global("cur");
        b.method(c, "execute", &[sql]);
        eval(&mut b, user);
        let w = b.global("webfw");
        b.method(w, "render_html", &[db]);
    }
    route(&mut m, items, "/items");
    let r = run(vec![deps.build(), m.build()], &pyfw_specs());
    only(&r, VulnClass::SqlInjection);
    assert!(
        of_class(&r, VulnClass::CodeInjection).is_empty(),
        "{:#?}",
        r.candidates
    );
    assert!(
        of_class(&r, VulnClass::XssReflected).is_empty(),
        "{:#?}",
        r.candidates
    );
}

/// Parameter decorators of a TypeScript framework.
const PARAM_DECORATORS: &str = r#"
pack: t-param-decorators
family: js
version: 1
param_decorators:
  - id: t.web.query
    path: "webfw.{Query,Body}"
    source: user-input
  - id: t.web.req
    path: webfw.Req
    type: webfw.Request
"#;

#[test]
fn parameter_decorator_rules_mark_and_type_one_parameter() {
    let mut m = ModuleBuilder::ts("src/items.controller.ts");
    let query = m.import_named("Query", "webfw", "Query");
    let req = m.import_named("Req", "webfw", "Req");
    let lib = m.import_named("Cache", "cachelib", "Cache");
    let find = m.func("find", &["q", "request", "other"]);
    // `find(@Query("q") q, @Req() request, @Cache() other)`: the decorators are values of the
    // parent function.
    let (qv, qc, rv, rc, cv, cc) = {
        let mut b = m.body();
        let qd = b.import(query);
        let name = b.str("q");
        let qv = b.call(qd, &[name]);
        let qc = b.last_call();
        let rd = b.import(req);
        let rv = b.call(rd, &[]);
        let rc = b.last_call();
        let cd = b.import(lib);
        let cv = b.call(cd, &[]);
        let cc = b.last_call();
        (qv, qc, rv, rc, cv, cc)
    };
    m.decorate_param(find, 0, qv, Some(qc), "Query");
    m.decorate_param(find, 1, rv, Some(rc), "Req");
    m.decorate_param(find, 2, cv, Some(cc), "Cache");
    {
        let mut b = m.f(find);
        let q = b.param(0);
        let request = b.param(1);
        let other = b.param(2);
        let child = b.global("child");
        for v in [q, request, other] {
            let data = if v == request { b.field(v, "query") } else { v };
            let cmd = b.concat(&[lit("ls "), val(data)]);
            b.method(child, "exec", &[cmd]);
        }
    }
    let r = run(vec![m.build()], &specs(&[JS_PACK, PARAM_DECORATORS]));
    let cs = of_class(&r, VulnClass::CommandInjection);
    let mut atoms: Vec<String> = cs.iter().flat_map(|c| c.source_atoms.clone()).collect();
    atoms.sort();
    assert_eq!(
        atoms,
        vec!["t.js.req", "t.web.query"],
        "{:#?}",
        r.candidates
    );
    let query_flow = cs
        .iter()
        .find(|c| c.source_atoms == vec!["t.web.query".to_string()])
        .unwrap();
    assert_eq!(query_flow.source_kind, SourceKind::TypedParam);
    assert!(
        query_flow.atoms.iter().any(|a| a.id == "t.web.query"
            && a.role == AtomRole::ParamSource
            && a.origin == AtomOrigin::Builtin),
        "{:?}",
        query_flow.atoms
    );
    // The flow from the request object starts at an API source: no parameter source is listed.
    let req_flow = cs
        .iter()
        .find(|c| c.source_atoms == vec!["t.js.req".to_string()])
        .unwrap();
    assert!(
        !req_flow
            .atoms
            .iter()
            .any(|a| a.role == AtomRole::ParamSource),
        "{:?}",
        req_flow.atoms
    );
    // The three decorator factory calls are decorator calls, not unknown call sites.
    assert_eq!(r.call_sites.unknown, 0, "{:?}", r.call_sites);
}

#[test]
fn decorator_rule_types_parameters_by_annotation() {
    let mut m = py_app("app/api.py");
    m.import_from("pyfw", "Request");
    let h = m.func("handler", &["request"]);
    m.annotate(h, 0, "Request");
    {
        let mut b = m.f(h);
        let rq = b.param(0);
        let qp = b.field(rq, "query_params");
        eval(&mut b, qp);
    }
    route(&mut m, h, "/api");
    let r = run(vec![m.build()], &pyfw_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.source_atoms, vec!["t.pyfw.request-data".to_string()]);
    assert_eq!(c.source_kind, SourceKind::Api);
    assert!(
        atom_ids(&c).contains(&"t.pyfw.route".to_string()),
        "{:?}",
        c.atoms
    );
    // The rule only typed the parameter here: it is not listed as a source.
    assert!(
        !c.atoms
            .iter()
            .any(|a| a.id == "t.pyfw.route" && a.role == AtomRole::ParamSource),
        "{:?}",
        c.atoms
    );
}

#[test]
fn class_method_rule_types_view_methods() {
    let mut m = ModuleBuilder::python("app/views.py");
    m.import_from("pyfw.views", "View");
    let base = m.body().global("View");
    let search = m.class("Search", &[base]);
    let get = m.method(search, "get", &["request"]);
    {
        let mut b = m.f(get);
        let rq = b.param(1);
        let g = b.field(rq, "GET");
        eval(&mut b, g);
    }
    // A method the rule does not list: its parameter stays untyped.
    let other = m.method(search, "helper", &["request"]);
    {
        let mut b = m.f(other);
        let rq = b.param(1);
        let g = b.field(rq, "GET");
        let w = b.global("webfw");
        b.method(w, "render_html", &[g]);
    }
    let r = run(vec![m.build()], &pyfw_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.source_atoms, vec!["t.pyfw.request-data".to_string()]);
    let rule = c.atoms.iter().find(|a| a.id == "t.pyfw.view").unwrap();
    assert_eq!(rule.role, AtomRole::Rule);
    assert!(of_class(&r, VulnClass::XssReflected).is_empty());
}

#[test]
fn class_method_rule_through_an_internal_base_class() {
    let mut base_mod = ModuleBuilder::python("app/base.py");
    base_mod.import_from("pyfw.views", "View");
    let v = base_mod.body().global("View");
    base_mod.class("BaseView", &[v]);
    let mut m = ModuleBuilder::python("app/views.py");
    m.import_from("app.base", "BaseView");
    let bv = m.body().global("BaseView");
    let leaf = m.class("Leaf", &[bv]);
    let post = m.method(leaf, "post", &["request"]);
    {
        let mut b = m.f(post);
        let rq = b.param(1);
        let g = b.field(rq, "POST");
        eval(&mut b, g);
    }
    let r = run(vec![base_mod.build(), m.build()], &pyfw_specs());
    only(&r, VulnClass::CodeInjection);
}

#[test]
fn annotations_and_return_annotations_type_values() {
    let mut m = ModuleBuilder::python("app/repo.py");
    py_request(&mut m);
    m.import_from("orm", "Session");
    let mk = m.func("session", &[]);
    m.annotate_return(mk, "Session");
    let run_q = m.func("run_q", &["db", "q"]);
    m.annotate(run_q, 0, "Session");
    {
        let mut b = m.f(run_q);
        let db = b.param(0);
        let q = b.param(1);
        let sql = b.concat(&[lit("SELECT "), val(q)]);
        b.method(db, "execute", &[sql]);
    }
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let rq = b.global("run_q");
        let none = b.null();
        b.call(rq, &[none, q]);
        let mkv = b.global("session");
        let s = b.call(mkv, &[]);
        let sql = b.concat(&[lit("DELETE "), val(q)]);
        b.method(s, "execute", &[sql]);
    }
    let r = run(vec![m.build()], &pyfw_specs());
    let cs = of_class(&r, VulnClass::SqlInjection);
    assert_eq!(cs.len(), 2, "{:#?}", r.candidates);
    assert!(cs.iter().all(|c| c.sink_atom == "t.orm.execute"));
}

#[test]
fn variable_annotations_type_values_and_keep_their_own_paths() {
    let mut m = ModuleBuilder::python("app/jobs.py");
    py_request(&mut m);
    m.import_from("orm", "Session");
    // `db: Session = connect()` at module level, used inside a function.
    let db = {
        let mut b = m.body();
        let c = b.global("connect");
        b.call(c, &[])
    };
    m.bind_value("db", db);
    m.annotate_var(0, "db", db, "Session");
    let f = m.func("purge", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let dbv = b.global("db");
        let sql = b.concat(&[lit("DELETE "), val(q)]);
        b.method(dbv, "execute", &[sql]);
    }
    // `name: str = request.args.get("q")`: the annotation adds a type, the source stays.
    let g = m.func("show", &[]);
    let q = {
        let mut b = m.f(g);
        let q = py_arg(&mut b);
        eval(&mut b, q);
        q
    };
    m.annotate_var(g, "name", q, "str");
    let r = run(vec![m.build()], &pyfw_specs());
    let sql = of_class(&r, VulnClass::SqlInjection);
    assert_eq!(sql.len(), 1, "{:#?}", r.candidates);
    assert_eq!(sql[0].sink_atom, "t.orm.execute");
    assert_eq!(of_class(&r, VulnClass::CodeInjection).len(), 1);
}

#[test]
fn naming_heuristic_applies_only_to_untyped_functions() {
    let mut m = py_app("app/legacy.py");
    let view = m.func("view", &["request"]);
    {
        let mut b = m.f(view);
        let rq = b.param(0);
        let a = b.field(rq, "args");
        eval(&mut b, a);
    }
    let typed = m.func("typed", &["request"]);
    {
        let mut b = m.f(typed);
        let rq = b.param(0);
        let a = b.field(rq, "form");
        let w = b.global("webfw");
        b.method(w, "render_html", &[a]);
    }
    route(&mut m, typed, "/typed");
    let r = run(vec![m.build()], &pyfw_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.source_kind, SourceKind::ParamHeuristic);
    assert_eq!(c.source_text, "request.args");
    assert_eq!(c.blocking_cause, Some(BlockingCause::HeuristicSource));
    // In the decorated function the parameter itself is the (typed) source.
    let x = only(&r, VulnClass::XssReflected);
    assert_eq!(x.source_kind, SourceKind::TypedParam);
}

#[test]
fn express_style_callback_types_request_parameters() {
    let mut m = ModuleBuilder::js("src/server.js");
    let fw = m.require("webfw", "webfw");
    m.require("sqldb", "sqldb");
    {
        let mut b = m.body();
        let w = b.import(fw);
        let app = b.call(w, &[]);
        m.bind_value("app", app);
    }
    let (h, hv) = m.arrow(0, &["req", "res"]);
    {
        let mut b = m.f(h);
        let req = b.param(0);
        let q = b.field(req, "query");
        let id = b.field(q, "id");
        let sql = b.concat(&[lit("SELECT * FROM u WHERE id = "), val(id)]);
        let db = b.global("sqldb");
        b.method(db, "query", &[sql]);
    }
    {
        let mut b = m.body();
        let app = b.global("app");
        let p = b.str("/users");
        b.method(app, "get", &[p, hv]);
    }
    let r = run(vec![m.build()], &js_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.source_atoms, vec!["t.js.req".to_string()]);
    assert_eq!(c.family, LangFamily::Js);
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    assert_eq!(c.blocking_cause, None);
    let cb = c.atoms.iter().find(|a| a.id == "t.js.route").unwrap();
    assert_eq!(cb.role, AtomRole::Callback);
    assert!(
        atom_ids(&c).contains(&"t.js.app".to_string()),
        "{:?}",
        c.atoms
    );
    assert_eq!(r.routes.len(), 1);
    assert_eq!(r.routes[0].route.as_deref(), Some("/users"));
    assert_eq!(r.routes[0].handler, "src/server:<arrow>");
}

#[test]
fn callback_rule_with_named_handlers_routers_and_arrays() {
    let mut m = ModuleBuilder::js("src/routes.js");
    let fw = m.require("webfw", "webfw");
    {
        let mut b = m.body();
        let w = b.import(fw);
        let router = b.method(w, "Router", &[]);
        m.bind_value("router", router);
    }
    let mw = m.func("auth", &["req", "res", "next"]);
    let show = m.func("show", &["req", "res"]);
    {
        let mut b = m.f(show);
        let req = b.param(0);
        let p = b.field(req, "params");
        let cmd = b.concat(&[lit("ls "), val(p)]);
        let c = b.global("child");
        b.method(c, "exec", &[cmd]);
    }
    let list = m.func("list", &["req", "res"]);
    {
        let mut b = m.f(list);
        let req = b.param(0);
        let body = b.field(req, "body");
        let res = b.param(1);
        b.method(res, "redirect", &[body]);
    }
    {
        let mut b = m.body();
        let r = b.global("router");
        let p = b.str("/a");
        let a = b.global("auth");
        let s = b.global("show");
        b.method(r, "post", &[p, a, s]);
        let p2 = b.str("/b");
        let l = b.global("list");
        let arr = b.list(&[a, l]);
        b.method(r, "get", &[p2, arr]);
    }
    let _ = mw;
    let r = run(vec![m.build()], &js_specs());
    only(&r, VulnClass::CommandInjection);
    let c = only(&r, VulnClass::OpenRedirect);
    assert_eq!(c.sink_atom, "t.js.redirect");
    let handlers: Vec<&str> = r.routes.iter().map(|x| x.handler.as_str()).collect();
    assert_eq!(
        handlers,
        vec![
            "src/routes:auth",
            "src/routes:show",
            "src/routes:auth",
            "src/routes:list"
        ]
    );
}

#[test]
fn frameworks_are_detected_from_external_imports_only() {
    let mut m = ModuleBuilder::python("app/views.py");
    m.import_from("pyfw.views", "View");
    m.import_module("pyfw");
    let r = run(vec![m.build()], &pyfw_specs());
    assert_eq!(r.frameworks.len(), 1, "{:?}", r.frameworks);
    let f = &r.frameworks[0];
    assert_eq!(f.pack, "t-pyfw");
    assert_eq!(f.family, LangFamily::Python);
    assert_eq!(f.models, vec!["pyfw".to_string()]);
    assert_eq!(
        f.modules,
        vec!["pyfw".to_string(), "pyfw.views".to_string()]
    );

    // A module of the scan with the same name is not the library.
    let mut own = ModuleBuilder::python("pyfw.py");
    own.body();
    let mut m = ModuleBuilder::python("main.py");
    m.import_module("pyfw");
    let r = run(vec![own.build(), m.build()], &pyfw_specs());
    assert!(r.frameworks.is_empty(), "{:?}", r.frameworks);

    // JavaScript too, through the second pack.
    let mut j = ModuleBuilder::js("src/a.js");
    j.require("webfw", "webfw");
    let r = analyze(&[j.build()], &both_specs(), &Default::default());
    assert_eq!(r.frameworks.len(), 1);
    assert_eq!(r.frameworks[0].family, LangFamily::Js);
}

/// A pack that models the client of `netlib` and lists web frameworks without a model.
const UNMODELLED: &str = r#"
pack: t-netlib
family: python
version: 1
models: [netlib]
detect: [netlib]
unmodelled_frameworks:
  - {name: Netlib server, modules: [netlib.web]}
  - {name: Quill, modules: [quillweb]}
"#;

#[test]
fn frameworks_without_a_model_are_found_by_the_imports_of_production_code() {
    use hunterkai_core::ledger::FrameworkRow;
    let row = |name: &str| FrameworkRow {
        name: name.to_string(),
        family: LangFamily::Python,
        modelled: false,
    };
    let set = specs(&[UNMODELLED]);
    // Named by a submodule, by a member taken from the parent, and once per framework.
    let mut app = ModuleBuilder::python("app/views.py");
    app.import_from("quillweb.routing", "route");
    app.import_module("quillweb");
    app.import_from("netlib", "web");
    let mut jobs = ModuleBuilder::python("app/jobs.py");
    jobs.import_from("netlib", "ClientSession");
    let r = run(vec![app.build(), jobs.build()], &set);
    assert_eq!(
        r.unmodelled_frameworks,
        vec![row("Netlib server"), row("Quill")]
    );
    // The pack that models the client is found by the client's import alone.
    assert_eq!(r.frameworks.len(), 1, "{:?}", r.frameworks);
    assert_eq!(r.frameworks[0].modules, vec!["netlib".to_string()]);

    // A module of the scan with the framework's name is not the framework.
    let mut own = ModuleBuilder::python("quillweb.py");
    own.body();
    let mut main = ModuleBuilder::python("main.py");
    main.import_module("quillweb");
    let r = run(vec![own.build(), main.build()], &set);
    assert!(r.unmodelled_frameworks.is_empty(), "{r:?}");

    // Test code that starts a server says nothing about the application.
    let test = |path: &str| {
        let mut m = ModuleBuilder::python(path);
        m.import_module("quillweb");
        m.build()
    };
    let options = FlowOptions {
        test_code_files: vec!["tests/test_views.py".into()],
        test_scope_files: vec!["examples/demo.py".into(), "tests/test_views.py".into()],
        ..FlowOptions::default()
    };
    let scope = [test("tests/test_views.py"), test("examples/demo.py")];
    let r = analyze(&scope, &set, &options);
    assert!(r.unmodelled_frameworks.is_empty(), "{r:?}");
    let r = analyze(&scope, &set, &FlowOptions::default());
    assert_eq!(r.unmodelled_frameworks, vec![row("Quill")]);
}

#[test]
fn annotation_paths_are_canonicalised_by_type_rules() {
    let alias = r#"
pack: t-alias
family: python
version: 1
types:
  - id: t.alias.conn
    path: sqldb.aliases.Conn
    type: sqldb.Connection
"#;
    let mut m = ModuleBuilder::python("app/db.py");
    py_request(&mut m);
    m.import_from("sqldb.aliases", "Conn");
    let run_q = m.func("run_q", &["conn", "q"]);
    m.annotate(run_q, 0, "Conn");
    {
        let mut b = m.f(run_q);
        let c = b.param(0);
        let q = b.param(1);
        let cur = b.method(c, "cursor", &[]);
        let sql = b.concat(&[lit("SELECT "), val(q)]);
        b.method(cur, "execute", &[sql]);
    }
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let rq = b.global("run_q");
        let none = b.null();
        b.call(rq, &[none, q]);
    }
    let r = run(vec![m.build()], &specs(&[PY_PACK, alias]));
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.sink_atom, "t.py.sql");
    let ids = atom_ids(&c);
    assert!(ids.contains(&"t.alias.conn".to_string()), "{ids:?}");
    assert!(ids.contains(&"t.py.cursor".to_string()), "{ids:?}");
}

/// A JavaScript framework that finds its pages by their files, and a call that hands on what it
/// is given but decides nothing for operator injection.
const PAGEFW: &str = r#"
pack: t-pagefw
family: js
version: 1
models: [pagefw]
file_exports:
  - id: t.pagefw.page
    files: ["**/screens/**/index.{js,ts}"]
    exports: [default, meta]
    when_imported: [pagefw]
    params:
      - index: 0
        type: pagefw.Props
sources:
  - id: t.pagefw.query
    path: pagefw.Props.query
propagators:
  - id: t.pagefw.lookup
    path: "**.lookup"
    from: [receiver]
    except_classes: [nosql-injection]
sinks:
  - id: t.pagefw.eval
    path: eval
    class: code-injection
    fix_note: code
"#;

/// A module with a function that evaluates the `query` field of its first parameter.
fn evaluates_query(path: &str) -> (ModuleBuilder, hunterkai_ir::FuncId) {
    let mut m = ModuleBuilder::js(path);
    let f = m.func("view", &["props"]);
    let mut b = m.f(f);
    let props = b.param(0);
    let query = b.field(props, "query");
    eval(&mut b, query);
    (m, f)
}

/// Screens of a project whose layout imports `framework`.
fn screens(framework: &str) -> Vec<hunterkai_ir::Module> {
    // The export names the function, holds it as a value, or passes on another module's.
    let (mut named, _) = evaluates_query("web/screens/named/index.ts");
    named.export_local("default", "view");
    let (mut held, view) = evaluates_query("screens/held/index.js");
    let value = held.body().func_value(view);
    held.export_value("meta", value);
    let (mut elsewhere, _) = evaluates_query("web/views/shared.ts");
    elsewhere.export_local("view", "view");
    let mut passed_on = ModuleBuilder::ts("web/screens/passed-on/index.ts");
    passed_on.reexport("default", "../../views/shared", Some("view"));
    // Another export, another place, and no export at all.
    let (mut other_name, _) = evaluates_query("web/screens/other-name/index.ts");
    other_name.export_local("view", "view");
    let (mut other_place, _) = evaluates_query("web/views/index.ts");
    other_place.export_local("default", "view");
    let (no_export, _) = evaluates_query("web/screens/no-export/index.ts");
    let mut layout = ModuleBuilder::ts("web/layout.ts");
    layout.import_module(framework);
    let modules = [
        named,
        held,
        elsewhere,
        passed_on,
        other_name,
        other_place,
        no_export,
        layout,
    ];
    modules.into_iter().map(ModuleBuilder::build).collect()
}

#[test]
fn file_export_rule_types_the_functions_a_framework_finds_by_their_file() {
    let pages = specs(&[JS_PACK, PAGEFW]);
    let r = run(screens("pagefw/link"), &pages);
    let mut found: Vec<&str> = r.candidates.iter().map(|c| c.sink.path.as_str()).collect();
    found.sort_unstable();
    assert_eq!(
        found,
        [
            "screens/held/index.js",
            "web/screens/named/index.ts",
            "web/views/shared.ts"
        ]
    );
    for c in &r.candidates {
        assert_eq!(c.source_atoms, vec!["t.pagefw.query".to_string()]);
        assert_eq!(c.blocking_cause, None);
        let rule = c.atoms.iter().find(|a| a.id == "t.pagefw.page").unwrap();
        assert_eq!(rule.role, AtomRole::Rule);
    }
    // A name that only starts like the framework's is another module.
    assert_none(&run(screens("pagefwork"), &pages));
}

#[test]
fn looking_for_the_framework_costs_the_same_however_many_files_ask() {
    // Every import of the scan is read to see that none is the framework's.
    const PAGES: usize = 4_000;
    const IMPORTS: usize = 200_000;
    let mut modules: Vec<hunterkai_ir::Module> = (0..PAGES)
        .map(|i| ModuleBuilder::js(&format!("web/screens/s{i}/index.js")).build())
        .collect();
    let mut layout = ModuleBuilder::js("web/layout.js");
    for _ in 0..IMPORTS {
        layout.import_module("pagefwork");
    }
    modules.push(layout.build());
    let pages = specs(&[JS_PACK, PAGEFW]);
    let start = std::time::Instant::now();
    assert_none(&run(modules, &pages));
    let took = start.elapsed();
    // Loose on purpose (machines differ and may be busy): it catches a change of complexity.
    let limit = if cfg!(debug_assertions) { 20.0 } else { 5.0 };
    assert!(took.as_secs_f64() < limit, "took {took:?}");
}

#[test]
fn a_propagator_leaves_the_classes_it_excepts_undecided() {
    let mut m = ModuleBuilder::ts("web/screens/index.ts");
    m.import_module("pagefw");
    let f = m.func("view", &["props"]);
    m.export_local("default", "view");
    {
        let mut b = m.f(f);
        let props = b.param(0);
        let query = b.field(props, "query");
        let name = b.str("name");
        let value = b.method(query, "lookup", &[name]);
        eval(&mut b, value);
        let nosql = b.global("nosql");
        b.method(nosql, "findAny", &[value]);
    }
    let r = run(vec![m.build()], &specs(&[JS_PACK, PAGEFW]));
    let code = only(&r, VulnClass::CodeInjection);
    assert_eq!(code.edge_tier, EdgeTier::Strict);
    assert_eq!(code.blocking_cause, None);
    assert!(atom_ids(&code).contains(&"t.pagefw.lookup".to_string()));
    let operator = only(&r, VulnClass::NosqlInjection);
    assert_eq!(operator.edge_tier, EdgeTier::Unknown);
    assert_eq!(operator.blocking_cause, Some(BlockingCause::UnknownCallee));
}
