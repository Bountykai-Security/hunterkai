//! The structure graph queries read from a result: the call graph between the scan's own
//! functions (direct, constructor and callback calls, bounded) and the check sites on each
//! candidate's chop.

use hunterkai_core::{EdgeTier, VulnClass};
use hunterkai_flow::testkit::{ModuleBuilder, lit, run, specs, val};
use hunterkai_flow::{CallGraph, CallVia, FlowOptions, MAX_CHECK_SITES, analyze};
use hunterkai_ir::OpKind;

use crate::common::*;

/// The qualified name of a call graph function.
fn name(g: &CallGraph, i: u32) -> &str {
    g.functions
        .get(i as usize)
        .map_or("<missing>", |f| f.qualname.as_str())
}

/// Every call as (caller, callee, via).
fn calls(g: &CallGraph) -> Vec<(String, String, CallVia)> {
    g.calls
        .iter()
        .map(|c| (name(g, c.caller).into(), name(g, c.callee).into(), c.via))
        .collect()
}

/// `views.search` reads a request argument and passes it to `helpers.build`, which runs a query;
/// `helpers.audit` calls `build` too, and `views` instantiates a class with a constructor.
fn python_program() -> Vec<hunterkai_ir::Module> {
    let mut h = ModuleBuilder::python("src/app/helpers.py");
    py_cursor(&mut h);
    let build = h.func("build", &["x"]);
    {
        let mut b = h.f(build);
        let x = b.param(0);
        let sql = b.concat(&[lit("SELECT * FROM t WHERE a = "), val(x)]);
        py_execute(&mut b, sql);
    }
    let audit = h.func("audit", &["y"]);
    {
        let mut b = h.f(audit);
        let y = b.param(0);
        let f = b.global("build");
        b.call(f, &[y]);
    }
    let mut v = ModuleBuilder::python("src/app/views.py");
    py_request(&mut v);
    v.import_from("app.helpers", "build");
    let store = v.class("Store", &[]);
    let init = v.method(store, "__init__", &["self"]);
    {
        let mut b = v.f(init);
        b.str("ready");
    }
    let search = v.func("search", &[]);
    {
        let mut b = v.f(search);
        let q = py_arg(&mut b);
        let s = b.global("Store");
        b.call(s, &[]);
        let unknown = b.global("somelib");
        b.method(unknown, "send", &[q]);
        let f = b.global("build");
        b.call(f, &[q]);
    }
    vec![h.build(), v.build()]
}

#[test]
fn calls_between_functions_of_the_scan_are_listed_in_program_order() {
    let r = run(python_program(), &py_specs());
    let g = &r.call_graph;
    assert_eq!(
        calls(g),
        vec![
            (
                "src.app.helpers.audit".into(),
                "src.app.helpers.build".into(),
                CallVia::Direct
            ),
            (
                "src.app.views.search".into(),
                "src.app.views.Store.__init__".into(),
                CallVia::Constructor
            ),
            (
                "src.app.views.search".into(),
                "src.app.helpers.build".into(),
                CallVia::Direct
            ),
        ],
        "{g:#?}"
    );
    assert!(g.calls.iter().all(|c| c.edge == EdgeTier::Strict));
    assert_eq!(g.calls_omitted, 0);
    // Functions are sorted by path, then definition, and carry their definition span.
    let paths: Vec<&str> = g.functions.iter().map(|f| f.path.as_str()).collect();
    let mut sorted = paths.clone();
    sorted.sort();
    assert_eq!(paths, sorted);
    // The library call (`somelib.send`) is not part of the graph.
    assert!(!g.functions.iter().any(|f| f.qualname.contains("somelib")));
    // A call site's span is the call's own span, in the caller's module.
    let to_build = g
        .calls
        .iter()
        .find(|c| name(g, c.caller) == "src.app.views.search" && c.via == CallVia::Direct)
        .expect("the call from search to build");
    let caller = &g.functions[to_build.caller as usize];
    assert_eq!(caller.path, "src/app/views.py");
    assert!(to_build.span.start_line > caller.span.start_line);
}

#[test]
fn witness_functions_are_named_even_without_calls() {
    let r = run(python_program(), &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    let named: Vec<&str> = r
        .call_graph
        .functions
        .iter()
        .map(|f| f.qualname.as_str())
        .collect();
    for symbol in step_symbols(&c) {
        assert!(named.contains(&symbol.as_str()), "{symbol} in {named:?}");
    }
    // One candidate, one entry of check sites.
    assert_eq!(r.chop_checks.len(), r.candidates.len());
}

#[test]
fn callback_rules_give_callback_calls() {
    const MAP: &str = r#"
pack: t-map-graph
family: js
version: 1
callbacks:
  - id: t.map-graph
    path: "**.map"
    callbacks: [0]
    params: []
    param_flows:
      - {from: receiver, to: 0}
    returns_result: true
"#;
    let mut m = ModuleBuilder::js("src/rows.js");
    let f = m.func("rows", &["xs"]);
    let (cb, cb_v) = m.arrow(f, &["v"]);
    {
        let mut b = m.f(cb);
        let v = b.param(0);
        b.ret(v);
    }
    {
        let mut b = m.f(f);
        let xs = b.param(0);
        b.method(xs, "map", &[cb_v]);
    }
    let set = specs(&[JS_PACK, MAP]);
    let r = run(vec![m.build()], &set);
    assert_eq!(
        calls(&r.call_graph),
        vec![(
            "src/rows:rows".into(),
            "src/rows:rows:<arrow>".into(),
            CallVia::Callback
        )],
        "{:#?}",
        r.call_graph
    );
}

#[test]
fn the_call_graph_is_bounded_and_says_so() {
    let opts = FlowOptions {
        max_call_graph_edges: 1,
        ..FlowOptions::default()
    };
    let r = analyze(&python_program(), &py_specs(), &opts);
    assert_eq!(r.call_graph.calls.len(), 1);
    assert_eq!(r.call_graph.calls_omitted, 2);
    assert!(
        r.capped
            .iter()
            .any(|c| c.stage == "call-graph" && c.bound == "max_call_graph_edges" && c.hits == 2),
        "{:?}",
        r.capped
    );
    // The bound changes the export only, never a candidate.
    let full = run(python_program(), &py_specs());
    assert_eq!(r.candidates, full.candidates);
}

#[test]
fn check_sites_locate_the_checks_on_a_chop() {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let f = m.func("search", &[]);
    let (check, other) = {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let allowed = b.str("ok");
        let check = b.op(OpKind::Compare, &[q, allowed]);
        let other = b.op(OpKind::Unary, &[q]);
        let sql = b.concat(&[lit("SELECT "), val(q)]);
        py_execute(&mut b, sql);
        (check, other)
    };
    let check_span = m.span_of(f, check);
    let other_span = m.span_of(f, other);
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.guards_on_chop, vec!["comparison in app.views.search"]);
    let checks = &r.chop_checks[0];
    assert_eq!(checks.omitted, 0);
    let spans: Vec<_> = checks.sites.iter().map(|s| s.location.span).collect();
    assert_eq!(spans, vec![check_span, other_span]);
    assert!(checks.sites.iter().all(|s| {
        s.description == c.guards_on_chop[0]
            && s.location.path == "app/views.py"
            && s.location.symbol.as_deref() == Some("app.views.search")
    }));
}

#[test]
fn check_sites_are_bounded_per_candidate() {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        for i in 0..(MAX_CHECK_SITES + 10) {
            let allowed = b.str(&format!("value{i}"));
            b.op(OpKind::Compare, &[q, allowed]);
        }
        let sql = b.concat(&[lit("SELECT "), val(q)]);
        py_execute(&mut b, sql);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    // The record keeps one description; every site is located, up to the bound.
    assert_eq!(c.guards_on_chop.len(), 1);
    let checks = &r.chop_checks[0];
    assert_eq!(checks.sites.len(), MAX_CHECK_SITES);
    assert_eq!(checks.omitted, 10);
    let starts: Vec<u32> = checks
        .sites
        .iter()
        .map(|s| s.location.span.start_byte)
        .collect();
    let mut sorted = starts.clone();
    sorted.sort_unstable();
    assert_eq!(starts, sorted, "sites are in position order");
}

/// `app/service.py`: a service keeps the handler it is built with in a field and calls it with
/// each job; `quiet` is the production handler. `app/views.py` builds the service with `quiet`
/// and submits request data. `tests/test_service.py` builds another service with a stub of its
/// own, which evaluates the job, and `examples/demo.py` calls a helper the test module defines.
fn stubbed_service() -> Vec<hunterkai_ir::Module> {
    let mut s = ModuleBuilder::python("app/service.py");
    let service = s.class("Service", &[]);
    let init = s.method(service, "__init__", &["self", "handler"]);
    {
        let mut b = s.f(init);
        let this = b.param(0);
        let handler = b.param(1);
        b.store_field(this, "_handler", handler);
    }
    let submit = s.method(service, "submit", &["self", "job"]);
    {
        let mut b = s.f(submit);
        let this = b.param(0);
        let job = b.param(1);
        b.method(this, "_handler", &[job]);
    }
    let quiet = s.func("quiet", &["job"]);
    {
        let mut b = s.f(quiet);
        let job = b.param(0);
        b.ret(job);
    }
    let mut v = ModuleBuilder::python("app/views.py");
    py_request(&mut v);
    v.import_from("app.service", "Service");
    v.import_from("app.service", "quiet");
    {
        let mut b = v.body();
        let class = b.global("Service");
        let handler = b.global("quiet");
        let built = b.call(class, &[handler]);
        v.bind_value("service", built);
    }
    let route = v.func("submit_job", &[]);
    {
        let mut b = v.f(route);
        let q = py_arg(&mut b);
        let built = b.global("service");
        b.method(built, "submit", &[q]);
    }
    let mut t = ModuleBuilder::python("tests/test_service.py");
    t.import_from("app.service", "Service");
    let helper = t.func("sample_job", &[]);
    {
        let mut b = t.f(helper);
        let job = b.str("1 + 1");
        b.ret(job);
    }
    let test = t.func("test_submit", &[]);
    let stub = t.nested(test, "stub", &["job"]);
    {
        let mut b = t.f(stub);
        let job = b.param(0);
        let e = b.global("eval");
        b.call(e, &[job]);
    }
    {
        let mut b = t.f(test);
        let handler = b.func_value(stub);
        let class = b.global("Service");
        let built = b.call(class, &[handler]);
        let job = b.str("1 + 1");
        b.method(built, "submit", &[job]);
    }
    let mut e = ModuleBuilder::python("examples/demo.py");
    e.import_from("tests.test_service", "sample_job");
    let main = e.func("main", &[]);
    {
        let mut b = e.f(main);
        let f = b.global("sample_job");
        b.call(f, &[]);
    }
    vec![s.build(), v.build(), t.build(), e.build()]
}

/// The calls from `caller` as (callee, edge tier).
fn calls_from(r: &hunterkai_flow::FlowResult, caller: &str) -> Vec<(String, EdgeTier)> {
    let g = &r.call_graph;
    g.calls
        .iter()
        .filter(|c| name(g, c.caller) == caller)
        .map(|c| (name(g, c.callee).to_string(), c.edge))
        .collect()
}

/// The unit test is test code; the example is in test scope but not test code.
fn scoped() -> FlowOptions {
    FlowOptions {
        test_code_files: vec!["tests/test_service.py".into()],
        test_scope_files: vec!["examples/demo.py".into(), "tests/test_service.py".into()],
        ..FlowOptions::default()
    }
}

#[test]
fn a_call_in_production_code_never_runs_a_stub_a_test_hands_it() {
    // Without the test scope, the field holds both handlers, so the production call may run
    // either, and request data seems to reach the stub's sink.
    let plain = analyze(&stubbed_service(), &py_specs(), &FlowOptions::default());
    let c = only(&plain, VulnClass::CodeInjection);
    assert_eq!(c.sink.path, "tests/test_service.py");
    assert_eq!(c.source.path, "app/views.py");
    assert_eq!(
        calls_from(&plain, "app.service.Service.submit"),
        vec![
            ("app.service.quiet".to_string(), EdgeTier::Wide),
            (
                "tests.test_service.test_submit.stub".to_string(),
                EdgeTier::Wide
            ),
        ]
    );
    // With it, the production call runs the production handler only, as a strict edge, and
    // nothing reaches the stub. Calls in test and example code resolve as before.
    let r = analyze(&stubbed_service(), &py_specs(), &scoped());
    assert!(of_class(&r, VulnClass::CodeInjection).is_empty(), "{r:#?}");
    assert_eq!(
        calls_from(&r, "app.service.Service.submit"),
        vec![("app.service.quiet".to_string(), EdgeTier::Strict)]
    );
    assert_eq!(
        calls_from(&r, "tests.test_service.test_submit"),
        calls_from(&plain, "tests.test_service.test_submit")
    );
    assert_eq!(
        calls_from(&r, "examples.demo.main"),
        vec![(
            "tests.test_service.sample_job".to_string(),
            EdgeTier::Strict
        )]
    );
}

#[test]
fn a_call_left_without_targets_falls_back_to_the_default_rule() {
    // Only the test builds a service: the production call has no target left, so it is an
    // unresolved call again, with its result tainted by its inputs.
    let mut modules = stubbed_service();
    modules.retain(|m| m.path != "app/views.py");
    let mut v = ModuleBuilder::python("app/views.py");
    py_request(&mut v);
    v.import_from("app.service", "Service");
    let route = v.func("submit_job", &[]);
    {
        let mut b = v.f(route);
        let q = py_arg(&mut b);
        let handler = b.global("pick_handler");
        let picked = b.call(handler, &[]);
        let class = b.global("Service");
        let built = b.call(class, &[picked]);
        b.method(built, "submit", &[q]);
    }
    modules.push(v.build());
    let plain = analyze(&modules, &py_specs(), &FlowOptions::default());
    assert_eq!(
        calls_from(&plain, "app.service.Service.submit"),
        vec![(
            "tests.test_service.test_submit.stub".to_string(),
            EdgeTier::Strict
        )]
    );
    let r = analyze(&modules, &py_specs(), &scoped());
    assert!(calls_from(&r, "app.service.Service.submit").is_empty());
    assert!(of_class(&r, VulnClass::CodeInjection).is_empty(), "{r:#?}");
    assert!(r.call_sites.unknown > plain.call_sites.unknown);
}

#[test]
fn without_test_code_call_resolution_is_unchanged() {
    // A test scope that names no test code, or test code the scan does not have, changes
    // nothing, byte for byte.
    let plain = analyze(&stubbed_service(), &py_specs(), &FlowOptions::default());
    let json = |r: &hunterkai_flow::FlowResult| serde_json::to_string(r).unwrap_or_default();
    for opts in [
        FlowOptions {
            test_scope_files: vec!["tests/test_service.py".into()],
            ..FlowOptions::default()
        },
        FlowOptions {
            test_code_files: vec!["tests/missing.py".into()],
            test_scope_files: vec!["tests/missing.py".into()],
            ..FlowOptions::default()
        },
    ] {
        let r = analyze(&stubbed_service(), &py_specs(), &opts);
        assert_eq!(json(&r), json(&plain));
    }
}

#[test]
fn the_export_is_deterministic() {
    let a = run(python_program(), &py_specs());
    let b = run(python_program(), &py_specs());
    assert_eq!(a.call_graph, b.call_graph);
    assert_eq!(a.chop_checks, b.chop_checks);
    let json = |r: &hunterkai_flow::FlowResult| serde_json::to_string(r).unwrap_or_default();
    assert_eq!(json(&a), json(&b));
}
