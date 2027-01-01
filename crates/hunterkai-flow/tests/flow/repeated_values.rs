//! One value in many places of a short program: a function that returns the same value at many
//! `return`s, a function passed to one call many times, and a value that fills every parameter
//! of a function that stores each of them in all the others. The first two are one way for data
//! to go, so the graph holds it once and its size follows the program, not the product of the
//! places. For the last, a call looks up what each argument gets instead of reading all that
//! the function does for every one of them.

use std::time::{Duration, Instant};

use hunterkai_core::VulnClass;
use hunterkai_flow::FlowResult;
use hunterkai_flow::testkit::{ModuleBuilder, run};

use crate::common::*;

/// The places each program below repeats its value in.
const PLACES: usize = 200;

/// The graph holds a few edges per value of the program, far fewer than one per pair of places.
fn assert_small_graph(r: &FlowResult) {
    let (edges, values) = (r.counters.edges, r.counters.values);
    assert!(edges < 4 * values, "{edges} edges for {values} values");
    assert!(!r.is_capped(), "{:?}", r.capped);
}

#[test]
fn a_value_returned_in_many_places_is_returned_once() {
    // `def pick(x): if ...: return x; if ...: return x; ...`, called again and again.
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let pick = m.func("pick", &["x"]);
    {
        let mut b = m.f(pick);
        let x = b.param(0);
        for _ in 0..PLACES {
            b.ret(x);
        }
    }
    let view = m.func("view", &[]);
    {
        let mut b = m.f(view);
        let q = py_arg(&mut b);
        for _ in 0..PLACES {
            let callee = b.global("pick");
            b.call(callee, &[q]);
        }
        let callee = b.global("pick");
        let picked = b.call(callee, &[q]);
        py_execute(&mut b, picked);
    }
    let r = run(vec![m.build()], &py_specs());
    only(&r, VulnClass::SqlInjection);
    assert_small_graph(&r);
}

#[test]
fn a_function_passed_to_a_call_many_times_is_passed_once() {
    // `library.apply(request.args.get("q"), run_it, run_it, run_it, ...)`.
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let names: Vec<String> = (0..PLACES).map(|i| format!("p{i}")).collect();
    let params: Vec<&str> = names.iter().map(String::as_str).collect();
    let run_it = m.func("run_it", &params);
    {
        let mut b = m.f(run_it);
        let first = b.param(0);
        py_execute(&mut b, first);
    }
    let view = m.func("view", &[]);
    {
        let mut b = m.f(view);
        let q = py_arg(&mut b);
        let passed = b.global("run_it");
        let mut args = vec![q];
        args.extend(vec![passed; PLACES]);
        let library = b.global("library");
        b.method(library, "apply", &args);
    }
    let r = run(vec![m.build()], &py_specs());
    only(&r, VulnClass::SqlInjection);
    assert_small_graph(&r);
}

#[test]
fn calls_look_up_the_side_effects_of_a_function_with_many_parameters() {
    // `def link(p0, p1, ...): all = [p0, p1, ...]; p0.all = all; p1.all = all; ...`, called with
    // `link(*request.args.get("q"))` again and again.
    const PARAMETERS: usize = 250;
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let names: Vec<String> = (0..PARAMETERS).map(|i| format!("p{i}")).collect();
    let params: Vec<&str> = names.iter().map(String::as_str).collect();
    let link = m.func("link", &params);
    {
        let mut b = m.f(link);
        let each: Vec<_> = (0..PARAMETERS).map(|i| b.param(i)).collect();
        let all = b.list(&each);
        for &p in &each {
            b.store_field(p, "all", all);
        }
    }
    let view = m.func("view", &["shown"]);
    {
        let mut b = m.f(view);
        let q = py_arg(&mut b);
        let callee = b.global("link");
        for _ in 0..PARAMETERS {
            b.call_spread(callee, q);
        }
        // What one argument stores in another is still seen.
        let shown = b.param(0);
        b.call(callee, &[shown, q]);
        let sql = b.field(shown, "all");
        py_execute(&mut b, sql);
    }
    let started = Instant::now();
    let r = run(vec![m.build()], &py_specs());
    let taken = started.elapsed();
    only(&r, VulnClass::SqlInjection);
    assert!(!r.is_capped(), "{:?}", r.capped);
    // Reading all side effects for every argument takes minutes on a busy machine.
    assert!(
        taken < Duration::from_secs(30),
        "the analysis took {taken:?}"
    );
}
