//! Root causes: one witness per source atom at each sink, with the sources in test code
//! (`FlowOptions::test_code_files`) kept apart from the production sources of the same atom,
//! and never driving a search where a production one may reach the sink.

use hunterkai_core::VulnClass;
use hunterkai_flow::testkit::ModuleBuilder;
use hunterkai_flow::{FlowOptions, FlowResult, WorkBounds, analyze};
use hunterkai_ir::Module;

use crate::common::*;

/// `app/fetch.py`: `fetch(url)` passes its argument to the HTTP client.
fn fetch_module() -> ModuleBuilder {
    fetch_at("app/fetch.py")
}

/// A client module at `path`: `fetch(url)` passes its argument to the HTTP client.
fn fetch_at(path: &str) -> ModuleBuilder {
    let mut m = ModuleBuilder::python(path);
    m.import_module("net");
    let fetch = m.func("fetch", &["url"]);
    {
        let mut b = m.f(fetch);
        let url = b.param(0);
        let net = b.global("net");
        b.method(net, "get", &[url]);
    }
    m
}

/// `app/api.py`: a route handler reads a request argument and fetches it through a helper of
/// its own, a longer path than the test's.
fn api_module() -> ModuleBuilder {
    let mut m = ModuleBuilder::python("app/api.py");
    py_request(&mut m);
    m.import_from("app.fetch", "fetch");
    let tidy = m.func("tidy", &["value"]);
    {
        let mut b = m.f(tidy);
        let v = b.param(0);
        b.ret(v);
    }
    let proxy = m.func("proxy", &[]);
    {
        let mut b = m.f(proxy);
        let q = py_arg(&mut b);
        let t = b.global("tidy");
        let tidied = b.call(t, &[q]);
        let f = b.global("fetch");
        b.call(f, &[tidied]);
    }
    m
}

/// `tests/test_api.py`: a handler of a unit test reads the same request argument and fetches it
/// directly.
fn test_module() -> ModuleBuilder {
    let mut m = ModuleBuilder::python("tests/test_api.py");
    py_request(&mut m);
    m.import_from("app.fetch", "fetch");
    let handler = m.func("echo", &[]);
    {
        let mut b = m.f(handler);
        let q = py_arg(&mut b);
        let f = b.global("fetch");
        b.call(f, &[q]);
    }
    m
}

/// `tests/test_relay.py`: a handler of a unit test reads the request argument and hands it to
/// one of two relays it picks at run time (a call with two targets, a wide edge); each relay
/// fetches it.
fn relay_test_module() -> ModuleBuilder {
    let mut m = ModuleBuilder::python("tests/test_relay.py");
    py_request(&mut m);
    m.import_from("app.fetch", "fetch");
    for name in ["relay_one", "relay_two"] {
        let relay = m.func(name, &["value"]);
        let mut b = m.f(relay);
        let v = b.param(0);
        let f = b.global("fetch");
        b.call(f, &[v]);
    }
    let handler = m.func("echo", &[]);
    {
        let mut b = m.f(handler);
        let q = py_arg(&mut b);
        let one = b.global("relay_one");
        let two = b.global("relay_two");
        let relay = b.select(&[one, two]);
        b.call(relay, &[q]);
    }
    m
}

/// A module at `path` whose handler reads the request argument, passes it through `hops` calls
/// of an identity helper and fetches it with the `fetch` of the client module `client` (a
/// dotted module name).
fn chained_module(path: &str, client: &str, hops: usize) -> ModuleBuilder {
    let mut m = ModuleBuilder::python(path);
    py_request(&mut m);
    m.import_from(client, "fetch");
    let tidy = m.func("tidy", &["value"]);
    {
        let mut b = m.f(tidy);
        let v = b.param(0);
        b.ret(v);
    }
    let handler = m.func("handle", &[]);
    {
        let mut b = m.f(handler);
        let mut v = py_arg(&mut b);
        for _ in 0..hops {
            let t = b.global("tidy");
            v = b.call(t, &[v]);
        }
        let f = b.global("fetch");
        b.call(f, &[v]);
    }
    m
}

fn both() -> Vec<Module> {
    vec![
        fetch_module().build(),
        api_module().build(),
        test_module().build(),
    ]
}

fn test_code(files: &[&str]) -> FlowOptions {
    FlowOptions {
        test_code_files: files.iter().map(|f| f.to_string()).collect(),
        ..FlowOptions::default()
    }
}

/// `opts` with the first search of each group cut at `own` steps and `total` steps for the
/// whole witness stage.
fn bounded(opts: &FlowOptions, own: u64, total: u64) -> FlowOptions {
    FlowOptions {
        bounds: WorkBounds {
            max_witness_steps: own,
            max_witness_total_steps: total,
            ..WorkBounds::default()
        },
        ..opts.clone()
    }
}

/// The SSRF candidates as (source path, alternative witnesses), sorted.
fn sources(r: &FlowResult) -> Vec<(String, u8)> {
    let mut v: Vec<(String, u8)> = of_class(r, VulnClass::Ssrf)
        .iter()
        .map(|c| (c.source.path.clone(), c.alt_witnesses))
        .collect();
    v.sort();
    v
}

#[test]
fn one_atom_is_one_root_cause_without_test_code() {
    // The cheaper witness, from the unit test, stands for both sources; the production one is
    // only counted as an alternative.
    let r = analyze(&both(), &py_specs(), &FlowOptions::default());
    assert_eq!(sources(&r), vec![("tests/test_api.py".into(), 1)]);
    let c = only(&r, VulnClass::Ssrf);
    assert_eq!(c.sink.path, "app/fetch.py");
    assert_eq!(c.source_atoms, vec!["t.py.request-get".to_string()]);
}

#[test]
fn a_source_in_test_code_is_a_root_cause_of_its_own() {
    // With the test module named as test code, the production source gets a witness of its own
    // at the same sink, and neither counts the other as an alternative.
    let r = analyze(&both(), &py_specs(), &test_code(&["tests/test_api.py"]));
    assert_eq!(
        sources(&r),
        vec![("app/api.py".into(), 0), ("tests/test_api.py".into(), 0)]
    );
    for c in of_class(&r, VulnClass::Ssrf) {
        assert_eq!(c.sink.path, "app/fetch.py");
        assert_eq!(c.source_atoms, vec!["t.py.request-get".to_string()]);
        assert_eq!(
            c.witness.first().map(|s| s.location.path.as_str()),
            Some(c.source.path.as_str())
        );
        assert_eq!(
            c.witness.first().map(|s| s.note.as_str()),
            Some("source `t.py.request-get`")
        );
    }
    // Without the production handler there is one root cause, in test code.
    let r = analyze(
        &[fetch_module().build(), test_module().build()],
        &py_specs(),
        &test_code(&["tests/test_api.py"]),
    );
    assert_eq!(sources(&r), vec![("tests/test_api.py".into(), 0)]);
}

#[test]
fn test_code_that_is_not_in_the_scan_changes_nothing() {
    // Only the modules the list names split root causes: a list naming none of them gives the
    // result of an empty one, byte for byte.
    let plain = analyze(&both(), &py_specs(), &FlowOptions::default());
    let named = analyze(
        &both(),
        &py_specs(),
        &test_code(&["tests/test_other.py", "app/missing.py"]),
    );
    let json = |r: &FlowResult| serde_json::to_string(r).unwrap_or_default();
    assert_eq!(json(&plain), json(&named));
    assert!(!json(&plain).is_empty());
}

#[test]
fn a_root_cause_in_test_code_never_keeps_a_search_going() {
    // The unit test reaches the client only through a call with two targets, the production
    // route through strict edges alone. Without test code, the atom's one root cause has its
    // witness in the first, strict round, and the search ends there. With the test module
    // named as test code, its root cause is a key of its own, but a production one may reach
    // the sink, so the search ends at the same point: it takes no step and no weaker round to
    // find the unit test's witness.
    let modules = vec![
        fetch_module().build(),
        api_module().build(),
        relay_test_module().build(),
    ];
    let plain = analyze(&modules, &py_specs(), &FlowOptions::default());
    let split = analyze(&modules, &py_specs(), &test_code(&["tests/test_relay.py"]));
    assert_eq!(sources(&plain), vec![("app/api.py".into(), 0)]);
    assert_eq!(sources(&split), vec![("app/api.py".into(), 0)]);
    assert_eq!(split.counters.witness_steps, plain.counters.witness_steps);
    assert!(split.unwitnessed.is_empty(), "{:?}", split.unwitnessed);
    // Where only test code reaches the sink, its root cause decides the search, which then
    // tries the wider edge.
    let alone = analyze(
        &[fetch_module().build(), relay_test_module().build()],
        &py_specs(),
        &test_code(&["tests/test_relay.py"]),
    );
    assert_eq!(sources(&alone), vec![("tests/test_relay.py".into(), 0)]);
}

#[test]
fn a_production_root_cause_cut_off_behind_a_unit_test_witness_is_listed() {
    // The unit test reaches the client in a few steps, the production route only through a
    // long chain of calls.
    let modules = vec![
        fetch_module().build(),
        chained_module("app/api.py", "app.fetch", 400).build(),
        chained_module("tests/test_api.py", "app.fetch", 0).build(),
    ];
    let tests = test_code(&["tests/test_api.py"]);
    let roomy = analyze(&modules, &py_specs(), &tests);
    assert_eq!(
        sources(&roomy),
        vec![("app/api.py".into(), 0), ("tests/test_api.py".into(), 0)]
    );
    assert!(roomy.unwitnessed.is_empty(), "{:?}", roomy.unwitnessed);
    // A bound the unit test's witness fits in and the production one does not, with nothing
    // left to search again.
    let alone = analyze(
        &[
            fetch_module().build(),
            chained_module("tests/test_api.py", "app.fetch", 0).build(),
        ],
        &py_specs(),
        &tests,
    );
    let own = 4 * alone.counters.witness_steps + 16;
    let r = analyze(&modules, &py_specs(), &bounded(&tests, own, 2 * own));
    // The unit test's witness stands, a finding in test scope; the sink is listed with those
    // left without a witness, since the search was cut before the production root cause.
    assert_eq!(sources(&r), vec![("tests/test_api.py".into(), 0)]);
    assert_eq!(r.unwitnessed.len(), 1, "{:?}", r.unwitnessed);
    let u = &r.unwitnessed[0];
    assert_eq!(
        (u.class, u.location.path.as_str(), u.reason.as_str()),
        (VulnClass::Ssrf, "app/fetch.py", "capped")
    );
    // Without test code the atom's one root cause has the unit test's witness, and nothing is
    // listed.
    let plain = analyze(
        &modules,
        &py_specs(),
        &bounded(&FlowOptions::default(), own, 2 * own),
    );
    assert_eq!(sources(&plain), vec![("tests/test_api.py".into(), 0)]);
    assert!(plain.unwitnessed.is_empty(), "{:?}", plain.unwitnessed);
}

#[test]
fn groups_only_test_code_reaches_are_searched_again_after_production_ones() {
    // Two clients. A unit test reaches the first, whose group comes first, through a very long
    // chain; the production route reaches the second through a shorter one. Both first searches
    // are cut by their own bound and searched again from the stage budget.
    let first = || fetch_at("app/first.py").build();
    let second = || fetch_at("app/second.py").build();
    let api = || chained_module("app/api.py", "app.second", 200).build();
    let test = || chained_module("tests/test_first.py", "app.first", 2000).build();
    let tests = test_code(&["tests/test_first.py"]);
    let own = 16u64;
    let finds_production = |modules: &[Module], total: u64| {
        let r = analyze(modules, &py_specs(), &bounded(&tests, own, total));
        sources(&r).iter().any(|(p, _)| p == "app/api.py")
    };
    // The least stage budget with which the production group alone gets its witness.
    let production_alone = [second(), api()];
    let (mut lo, mut hi) = (own, 1u64 << 22);
    assert!(finds_production(&production_alone, hi));
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if finds_production(&production_alone, mid) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    // With the unit test's group as well, which takes its first share before it, that much
    // more is enough: the unit test's group is searched again only from what the production
    // group leaves.
    let all = [first(), second(), api(), test()];
    assert!(finds_production(&all, lo + own), "least budget {lo}");
}
