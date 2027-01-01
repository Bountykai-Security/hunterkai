//! Methods matched by name only, on receivers of unknown type: candidates must be written in
//! the call's language, take its arguments and belong to a class whose instances can reach the
//! call through imports; the receiver is never bound to the matched method; a call with no
//! fitting candidate is unresolved.

use hunterkai_core::{EdgeTier, VulnClass};
use hunterkai_flow::FlowResult;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, run};
use hunterkai_ir::{FunctionKind, ValueId};

use crate::common::{both_specs, js_specs, only, py_arg, py_request, py_specs};

/// `eval(x)` in a Python function.
fn eval(b: &mut FnBuilder<'_>, x: ValueId) {
    let e = b.global("eval");
    b.call(e, &[x]);
}

/// `class Service: def process(self, <params>): eval(<first param>)` in `module`.
fn py_service(m: &mut ModuleBuilder, params: &[&str]) {
    let svc = m.class("Service", &[]);
    let process = m.method(svc, "process", params);
    let mut b = m.f(process);
    let x = b.param(1);
    eval(&mut b, x);
}

/// `def handler(dep): dep.process(request.args.get("q"), <extra args>)`.
fn py_handler(m: &mut ModuleBuilder, extra: usize) {
    py_request(m);
    let f = m.func("handler", &["dep"]);
    let mut b = m.f(f);
    let q = py_arg(&mut b);
    let dep = b.param(0);
    let mut args = vec![q];
    for _ in 0..extra {
        args.push(b.str("x"));
    }
    b.method(dep, "process", &args);
}

#[test]
fn a_method_of_another_language_is_never_a_candidate() {
    // TypeScript request data and a Python class with a method of the same name.
    let mut ts = ModuleBuilder::ts("web/server.ts");
    let h = ts.func("handle", &["job"]);
    {
        let mut b = ts.f(h);
        let loc = b.global("location");
        let hash = b.field(loc, "hash");
        let job = b.param(0);
        b.method(job, "process", &[hash]);
    }
    let mut worker = ModuleBuilder::python("worker/evaluator.py");
    py_service(&mut worker, &["source"]);
    let r = run(vec![ts.build(), worker.build()], &both_specs());
    assert!(r.candidates.is_empty(), "{:#?}", r.candidates);
    assert_eq!(r.counters.unresolved_name_matches, 1);
    assert!(r.call_sites.unknown >= 1);
}

#[test]
fn a_method_whose_parameters_do_not_fit_is_not_a_candidate() {
    // Two required parameters, one argument.
    let mut m = ModuleBuilder::python("app/svc.py");
    py_service(&mut m, &["x", "y"]);
    py_handler(&mut m, 0);
    let r = run(vec![m.build()], &py_specs());
    assert!(r.candidates.is_empty(), "{:#?}", r.candidates);
    assert_eq!(r.counters.unresolved_name_matches, 1);
    // Too many positional arguments.
    let mut m = ModuleBuilder::python("app/svc.py");
    py_service(&mut m, &["x"]);
    py_handler(&mut m, 2);
    let r = run(vec![m.build()], &py_specs());
    assert!(r.candidates.is_empty(), "{:#?}", r.candidates);
}

#[test]
fn a_method_that_collects_the_rest_or_has_defaults_fits() {
    let mut m = ModuleBuilder::python("app/svc.py");
    py_service(&mut m, &["x", "*rest"]);
    py_handler(&mut m, 2);
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.edge_tier, EdgeTier::Wide);
    // A second parameter with a default.
    let mut m = ModuleBuilder::python("app/svc.py");
    let svc = m.class("Service", &[]);
    let process = m.method(svc, "process", &["x", "mode"]);
    {
        let mut b = m.f(process);
        let x = b.param(1);
        eval(&mut b, x);
    }
    let d = {
        let mut b = m.body();
        b.str("fast")
    };
    m.param_default(process, 2, d);
    py_handler(&mut m, 0);
    let r = run(vec![m.build()], &py_specs());
    only(&r, VulnClass::CodeInjection);
}

#[test]
fn javascript_methods_take_fewer_arguments_but_not_more() {
    let build = |params: &[&str], args: usize| {
        let mut m = ModuleBuilder::js("app/jobs.js");
        let job = m.class("Job", &[]);
        let run_m = m.method(job, "run", params);
        {
            let mut b = m.f(run_m);
            let x = b.param(0);
            let cp = b.global("child");
            b.method(cp, "exec", &[x]);
        }
        let h = m.func("handle", &["queue"]);
        {
            let mut b = m.f(h);
            let loc = b.global("location");
            let hash = b.field(loc, "hash");
            let queue = b.param(0);
            let mut a = vec![hash];
            for _ in 1..args {
                a.push(b.str("x"));
            }
            b.method(queue, "run", &a);
        }
        run(vec![m.build()], &js_specs())
    };
    // Missing arguments are `undefined` in JavaScript.
    only(&build(&["cmd", "opts"], 1), VulnClass::CommandInjection);
    // More arguments than parameters: another method of that name.
    assert!(build(&["cmd"], 3).candidates.is_empty());
    // A rest parameter takes them.
    only(&build(&["cmd", "...rest"], 3), VulnClass::CommandInjection);
}

#[test]
fn a_class_no_related_module_uses_is_not_a_candidate() {
    // `app/handler.py` calls `dep.process(q)`; `plugins/service.py` defines the only
    // `process`, and no module that imports `app/handler.py` or is imported by it uses it.
    let mut handler = ModuleBuilder::python("app/handler.py");
    py_handler(&mut handler, 0);
    let mut service = ModuleBuilder::python("plugins/service.py");
    py_service(&mut service, &["source"]);
    let r = run(vec![handler.build(), service.build()], &py_specs());
    assert!(r.candidates.is_empty(), "{:#?}", r.candidates);
    assert_eq!(r.counters.unresolved_name_matches, 1);
}

#[test]
fn a_module_that_creates_the_instance_and_calls_the_handler_relates_them() {
    // `app/main.py` imports both modules, registers `handler` with a library and hands the
    // library a `Service`: the class's instances reach the call through a module that imports
    // the call's module.
    let mut handler = ModuleBuilder::python("app/handler.py");
    py_handler(&mut handler, 0);
    let mut service = ModuleBuilder::python("plugins/service.py");
    py_service(&mut service, &["source"]);
    let mut main = ModuleBuilder::python("app/main.py");
    let svc = main.import_from("plugins.service", "Service");
    let h = main.import_from("app.handler", "handler");
    let fw = main.import_module("framework");
    {
        let mut b = main.body();
        let cls = b.import(svc);
        let inst = b.call(cls, &[]);
        let handler_fn = b.import(h);
        let lib = b.import(fw);
        b.method(lib, "register", &[handler_fn, inst]);
    }
    let r = run(
        vec![handler.build(), service.build(), main.build()],
        &py_specs(),
    );
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.edge_tier, EdgeTier::Wide);
    assert_eq!(r.counters.unresolved_name_matches, 0);
}

#[test]
fn built_in_and_super_receivers_never_match_by_name() {
    // `"text".process(q)` calls a string method; `super().process(q)` in a class without
    // bases calls a method of the language's root class, never `Service.process`.
    let mut m = ModuleBuilder::python("app/svc.py");
    py_service(&mut m, &["source"]);
    py_request(&mut m);
    let view = m.class("View", &[]);
    let get = m.method(view, "get", &[]);
    {
        let mut b = m.f(get);
        let q = py_arg(&mut b);
        let s = b.super_();
        b.method(s, "process", &[q]);
        let text = b.str("text");
        b.method(text, "process", &[q]);
    }
    let r = run(vec![m.build()], &py_specs());
    assert!(r.candidates.is_empty(), "{:#?}", r.candidates);
    assert_eq!(r.counters.unresolved_name_matches, 2);
}

#[test]
fn super_of_a_library_class_is_not_a_name_match() {
    // `super().process(q)` in a class whose base is a library class calls the library's
    // method: the receiver has a known origin, so the call is no name match at all.
    let mut m = ModuleBuilder::python("app/svc.py");
    py_service(&mut m, &["source"]);
    py_request(&mut m);
    let lib = m.import_from("framework", "Base");
    let base = {
        let mut b = m.body();
        b.import(lib)
    };
    let view = m.class("View", &[base]);
    let get = m.method(view, "get", &[]);
    {
        let mut b = m.f(get);
        let q = py_arg(&mut b);
        let s = b.super_();
        b.method(s, "process", &[q]);
    }
    let r = run(vec![m.build()], &py_specs());
    assert!(r.candidates.is_empty(), "{:#?}", r.candidates);
    assert_eq!(r.counters.unresolved_name_matches, 0);
}

#[test]
fn constructors_are_never_matched_by_name() {
    let mut m = ModuleBuilder::python("app/svc.py");
    let svc = m.class("Service", &[]);
    let init = m.method(svc, "__init__", &["source"]);
    {
        let mut b = m.f(init);
        let x = b.param(1);
        eval(&mut b, x);
    }
    py_request(&mut m);
    let f = m.func("handler", &["dep"]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let dep = b.param(0);
        b.method(dep, "__init__", &[q]);
    }
    let r = run(vec![m.build()], &py_specs());
    assert!(r.candidates.is_empty(), "{:#?}", r.candidates);
}

#[test]
fn a_static_method_fits_without_a_receiver_parameter() {
    let mut m = ModuleBuilder::python("app/svc.py");
    let svc = m.class("Service", &[]);
    let process = m.method_kind(svc, "process", &["source"], FunctionKind::StaticMethod);
    {
        let mut b = m.f(process);
        let x = b.param(0);
        eval(&mut b, x);
    }
    py_handler(&mut m, 0);
    let r = run(vec![m.build()], &py_specs());
    only(&r, VulnClass::CodeInjection);
}

/// A receiver tainted as a whole (the result of a call HunterKai could not resolve, given
/// request data) calls a method that reads a field of its instance.
fn tainted_receiver() -> FlowResult {
    let mut m = ModuleBuilder::python("app/svc.py");
    let svc = m.class("Service", &[]);
    let process = m.method(svc, "process", &[]);
    {
        let mut b = m.f(process);
        let this = b.param(0);
        let name = b.field(this, "name");
        eval(&mut b, name);
    }
    py_request(&mut m);
    let f = m.func("handler", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let lib = b.global("loader");
        let dep = b.method(lib, "load", &[q]);
        b.method(dep, "process", &[]);
    }
    run(vec![m.build()], &py_specs())
}

#[test]
fn a_method_matched_by_name_does_not_receive_the_receiver() {
    // The receiver's own taint says nothing about the fields of a `Service` instance.
    let r = tainted_receiver();
    assert!(r.candidates.is_empty(), "{:#?}", r.candidates);
}
