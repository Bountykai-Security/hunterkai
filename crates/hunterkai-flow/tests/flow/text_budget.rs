//! Strings built from strings: a short program can describe a text no memory holds, so taking
//! one string apart, or finding the constant it always is, runs under one budget of parts and
//! bytes. Past it a string-building value stays one interpolated value at its place, and a
//! `capped` row says how many strings were cut.

use hunterkai_core::VulnClass;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, lit, run, val};
use hunterkai_flow::view::ValueRef;
use hunterkai_flow::{FlowOptions, FlowResult, analyze_with};
use hunterkai_ir::ValueId;

use crate::common::*;

/// The hits of a coarser-result row of the sink stage.
fn row(r: &FlowResult, bound: &str) -> Option<u64> {
    r.capped
        .iter()
        .find(|c| c.stage == "coarser:sinks" && c.bound == bound)
        .map(|c| c.hits)
}

/// A handler that builds a value from request data and hands it to `net.get(url)`.
fn fetching(url: impl Fn(&mut FnBuilder<'_>, ValueId) -> ValueId) -> FlowResult {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    m.import_module("net");
    let f = m.func("handler", &[]);
    let mut b = m.f(f);
    let q = py_arg(&mut b);
    let u = url(&mut b, q);
    let net = b.global("net");
    b.method(net, "get", &[u]);
    run(vec![m.build()], &py_specs())
}

#[test]
fn a_string_of_repeated_request_data_is_reported_within_the_budget() {
    // 100^7 parts: only a bounded walk ends.
    let r = fetching(|b, q| repeated(b, q, 100, 7));
    only(&r, VulnClass::Ssrf);
    assert_eq!(row(&r, "max_text_parts"), Some(1));
    assert_eq!(row(&r, "max_text_bytes"), None);
}

#[test]
fn a_repeated_constant_is_not_known_past_the_budget() {
    // One 200-byte constant, 60^6 times, then request data: the constant text before the data
    // could fix the host, so the string is reported, less precisely placed.
    let r = fetching(|b, q| {
        let k = b.str(&"k".repeat(200));
        let k = repeated(b, k, 60, 6);
        b.concat(&[val(k), val(q)])
    });
    only(&r, VulnClass::Ssrf);
    assert_eq!(row(&r, "max_text_bytes"), Some(1));
}

#[test]
fn text_before_a_string_left_whole_still_places_it() {
    // The host is fixed before the string past the budget begins, whatever that string holds.
    let r = fetching(|b, q| {
        let tail = repeated(b, q, 100, 3);
        b.concat(&[lit("https://api.example.com/items/"), val(tail)])
    });
    assert_none(&r);
    assert_eq!(row(&r, "max_text_parts"), Some(1));
}

#[test]
fn a_string_within_the_budget_is_placed_exactly_and_writes_no_row() {
    // A thousand values after a host the text fixes, one level down.
    let fixed = fetching(|b, q| {
        let base = b.concat(&[lit("https://api.example.com"), lit("/v1/")]);
        let mut parts = vec![val(base)];
        for _ in 0..1000 {
            parts.extend([val(q), lit("/")]);
        }
        b.concat(&parts)
    });
    assert_none(&fixed);
    assert!(!fixed.is_capped(), "{:?}", fixed.capped);
    // The same values with nothing before them: request data chooses the host.
    let open = fetching(|b, q| {
        let mut parts = Vec::new();
        for _ in 0..1000 {
            parts.extend([val(q), lit("/")]);
        }
        b.concat(&parts)
    });
    only(&open, VulnClass::Ssrf);
    assert!(!open.is_capped(), "{:?}", open.capped);
}

#[test]
fn each_string_has_a_budget_of_its_own() {
    // Two sinks with a string past the budget each, and one with a short string.
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    m.import_module("net");
    let f = m.func("handler", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        for (times, levels) in [(100, 3), (90, 4), (3, 2)] {
            let u = repeated(&mut b, q, times, levels);
            let net = b.global("net");
            b.method(net, "get", &[u]);
        }
    }
    let r = run(vec![m.build()], &py_specs());
    assert_eq!(of_class(&r, VulnClass::Ssrf).len(), 3);
    assert_eq!(row(&r, "max_text_parts"), Some(2));
}

/// The string constant the program view gives for a module-level value (what the route inventory
/// asks for the path of a route), and the rows of the analysis.
fn needed(value: impl Fn(&mut FnBuilder<'_>) -> ValueId) -> (Option<String>, Vec<String>) {
    let mut m = ModuleBuilder::python("app/routes.py");
    let v = value(&mut m.body());
    let (r, text) = analyze_with(&[m.build()], &py_specs(), &FlowOptions::default(), |view| {
        view.const_str(ValueRef { func: 0, value: v })
    });
    let rows = r
        .capped
        .iter()
        .map(|c| format!("{}:{}", c.stage, c.bound))
        .collect();
    (text, rows)
}

#[test]
fn a_constant_something_needs_is_cut_with_the_row_of_a_cut() {
    // The path of a route followed by many empty texts, or by one long text: past the budget it
    // is not known, and the inventory goes without it, which is no coarser answer.
    let path = "/admin/delete";
    let of_parts = |empty: usize| {
        needed(|b| {
            let mut parts = vec![lit(path)];
            parts.extend(vec![lit(""); empty]);
            b.concat(&parts)
        })
    };
    assert_eq!(of_parts(1_000), (Some(path.to_string()), vec![]));
    let cut = vec!["constants:max_text_parts".to_string()];
    assert_eq!(of_parts(5_000), (None, cut));
    let long = needed(|b| {
        let text = b.str(&"a".repeat(70_000));
        b.concat(&[lit(path), val(text)])
    });
    let cut = vec!["constants:max_text_bytes".to_string()];
    assert_eq!(long, (None, cut));
}
