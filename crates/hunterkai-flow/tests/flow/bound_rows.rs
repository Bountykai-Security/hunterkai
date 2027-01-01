//! The capped rows of bounds that cut a list or give a coarser answer: each bound reached
//! writes its row with the distinct units it was reached at, and a twin just inside the bound
//! writes none. Findings do not depend on whether a row is written.

use hunterkai_core::VulnClass;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, lit, run, specs, val};
use hunterkai_flow::{CappedStage, FlowOptions, FlowResult, analyze};
use hunterkai_ir::{ContainerKind, Entry, ImportKind, Module, ValueId, ValueKind};

use crate::common::*;

/// The row `<stage>:<bound>` of a result, if it was written.
fn row<'r>(r: &'r FlowResult, stage: &str, bound: &str) -> Option<&'r CappedStage> {
    r.capped
        .iter()
        .find(|c| c.stage == stage && c.bound == bound)
}

/// A function that merges one object from each of `n` libraries (`libK.Client()`) into one
/// value and hands it to `eval`.
fn merged_library_objects(n: usize) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/clients.py");
    for i in 0..n {
        m.import_module(&format!("lib{i}"));
    }
    let f = m.func("pick", &[]);
    {
        let mut b = m.f(f);
        let objects: Vec<_> = (0..n)
            .map(|i| {
                let lib = b.global(&format!("lib{i}"));
                b.method(lib, "Client", &[])
            })
            .collect();
        let one = b.phi(&objects);
        let e = b.global("eval");
        b.call(e, &[one]);
    }
    vec![m.build()]
}

#[test]
fn a_value_past_the_per_value_cap_writes_its_row_once() {
    // The cap keeps 8 paths per value: the merge of 9 library objects loses one, the merge of
    // 8 keeps them all.
    let over = run(merged_library_objects(9), &py_specs());
    let cap = row(&over, "binding", "max_paths_per_value").expect("the per-value cap row");
    assert_eq!(cap.hits, 1, "{:?}", over.capped);
    assert_eq!(over.counters.capped_values, 1);
    let within = run(merged_library_objects(8), &py_specs());
    assert_eq!(row(&within, "binding", "max_paths_per_value"), None);
    assert_eq!(within.counters.capped_values, 0);
    // Truncated facts of one value are not a stopped binding: no binding bound that stops the
    // stage is written.
    assert!(
        over.capped
            .iter()
            .all(|c| c.stage != "binding" || c.bound == "max_paths_per_value"),
        "{:?}",
        over.capped
    );
}

/// Two functions that each read `lib.alpha.beta.gamma`.
fn long_member_chain() -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/chain.py");
    m.import_module("lib");
    for name in ["first", "second"] {
        let f = m.func(name, &[]);
        let mut b = m.f(f);
        let lib = b.global("lib");
        let a = b.field(lib, "alpha");
        let be = b.field(a, "beta");
        let g = b.field(be, "gamma");
        let e = b.global("eval");
        b.call(e, &[g]);
    }
    vec![m.build()]
}

#[test]
fn a_path_past_its_length_bound_counts_once_however_often_it_is_asked_for() {
    // `lib.alpha.beta` fits in 16 bytes, `lib.alpha.beta.gamma` does not; both functions ask
    // for it.
    let mut short = FlowOptions::default();
    short.bounds.max_path_bytes = 16;
    let over = analyze(&long_member_chain(), &py_specs(), &short);
    let cap = row(&over, "binding", "max_path_bytes").expect("the path length row");
    assert_eq!(cap.hits, 1, "{:?}", over.capped);
    assert_eq!(over.counters.too_long_paths, 1);
    assert!(over.counters.values_with_capped_paths >= 2);
    let within = run(long_member_chain(), &py_specs());
    assert_eq!(row(&within, "binding", "max_path_bytes"), None);
    assert_eq!(within.counters.too_long_paths, 0);
}

/// A tuple literal.
fn tuple_of(b: &mut FnBuilder<'_>, items: &[ValueId]) -> ValueId {
    let entries = items
        .iter()
        .map(|&value| Entry { key: None, value })
        .collect();
    b.value(ValueKind::Container {
        container: ContainerKind::Tuple,
        entries,
    })
}

/// A list of `n` (query, params) statements, the first with the request value in its query
/// text and the others constant, which `loops` loops of the function that builds it unpack
/// (`for query, params in statements: cur.execute(query)`).
fn unpacked_statements(n: usize, loops: usize) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/ledger.py");
    py_cursor(&mut m);
    py_request(&mut m);
    let f = m.func("relabel", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let text = b.concat(&[lit("UPDATE items SET label = '"), val(q), lit("'")]);
        let none = tuple_of(&mut b, &[]);
        let mut items = vec![tuple_of(&mut b, &[text, none])];
        for i in 1..n {
            let text = b.str(&format!("SELECT {i}"));
            let none = tuple_of(&mut b, &[]);
            items.push(tuple_of(&mut b, &[text, none]));
        }
        let statements = b.list(&items);
        for _ in 0..loops {
            let statement = b.iter(statements);
            let query = b.unpack(statement, 0);
            b.unpack(statement, 1);
            py_execute(&mut b, query);
        }
    }
    vec![m.build()]
}

#[test]
fn a_literal_too_large_to_tell_its_positions_apart_writes_its_row_and_keeps_the_finding() {
    // 5000 statements are more entries than one position read walks: the loop reads whole
    // statements, coarser, and the query text built from the request value still runs.
    let over = run(unpacked_statements(5000, 1), &py_specs());
    let cap = row(&over, "coarser:arguments", "max_element_visits").expect("the element row");
    assert_eq!(cap.hits, 1, "{:?}", over.capped);
    only(&over, VulnClass::SqlInjection);
    let within = run(unpacked_statements(3, 1), &py_specs());
    assert_eq!(
        row(&within, "coarser:arguments", "max_element_visits"),
        None
    );
    only(&within, VulnClass::SqlInjection);
}

#[test]
fn loops_past_the_position_edges_of_one_function_write_its_row() {
    // 1200 statements of two entries each fit one walk (3600 entries). One loop's two reads
    // add 2400 position edges; a second loop's would take the function past its 4096, so its
    // reads keep whole statements.
    let over = run(unpacked_statements(1200, 2), &py_specs());
    let cap = row(
        &over,
        "coarser:arguments",
        "max_position_edges_per_function",
    )
    .expect("the position edges row");
    assert_eq!(cap.hits, 1, "{:?}", over.capped);
    assert_eq!(row(&over, "coarser:arguments", "max_element_visits"), None);
    assert_eq!(of_class(&over, VulnClass::SqlInjection).len(), 2);
    let within = run(unpacked_statements(1200, 1), &py_specs());
    assert_eq!(
        row(
            &within,
            "coarser:arguments",
            "max_position_edges_per_function"
        ),
        None
    );
    assert_eq!(of_class(&within, VulnClass::SqlInjection).len(), 1);
}

/// `class Handler` with a method `handle`, and `n` subclasses that each override it.
fn overriding_subclasses(n: usize) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/handlers.py");
    let base = m.class("Handler", &[]);
    m.method(base, "handle", &[]);
    let base_value = m.body().class_value(base);
    for i in 0..n {
        let sub = m.class(&format!("Handler{i}"), &[base_value]);
        m.method(sub, "handle", &[]);
    }
    vec![m.build()]
}

#[test]
fn a_class_with_more_subclasses_than_dispatch_lists_writes_its_row() {
    // A class lists at most 256 subclasses for dispatch on its instances.
    let over = run(overriding_subclasses(257), &py_specs());
    let cap = row(&over, "classes", "max_descendants").expect("the descendants row");
    assert_eq!(cap.hits, 1, "{:?}", over.capped);
    let within = run(overriding_subclasses(3), &py_specs());
    assert!(within.capped.is_empty(), "{:?}", within.capped);
}

/// Made-up names for a stored-value write: `orm.Db().get(Model, key)` reads an object,
/// `save(obj)` writes it, `orm.Model` subclasses are models, `web.input()` is request data
/// and `web.html(x)` renders HTML.
const STORED_PACK: &str = r#"
pack: t-stored-bounds
family: python
version: 1
types:
  - id: t.sb.db
    path: "orm.Db()"
    type: orm.Db
sources:
  - id: t.sb.input
    path: "web.input()"
    tests: {must_flow: "x", must_not_flow: "y"}
sinks:
  - id: t.sb.html
    path: web.html
    class: xss-reflected
    fix_note: xss-escape-output
    tests: {must_flow: "x", must_not_flow: "y"}
stored_writes:
  - id: t.sb.save
    path: orm.Db.save
    instance: 0
    tests: {must_flow: "x", must_not_flow: "y"}
stored_reads:
  - id: t.sb.rows
    path: orm.Db.rows
    model: 0
    tests: {must_flow: "x", must_not_flow: "y"}
  - id: t.sb.get
    path: orm.Db.get
    model: 0
    tests: {must_flow: "x", must_not_flow: "y"}
"#;

/// `note = db.get(Note, 0) if ... else db.get(Note, 1) ...` over `origins` reads, then
/// `note.body = web.input(); db.save(note)`, and a function that renders every note's body.
fn saved_from_many_reads(origins: usize) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/notes.py");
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
    let f = m.func("save_note", &[]);
    {
        let mut b = m.f(f);
        let reads: Vec<ValueId> = (0..origins)
            .map(|i| {
                let db = b.global("db");
                let note = b.global("Note");
                let key = b.num(i as i64);
                b.method(db, "get", &[note, key])
            })
            .collect();
        let note = b.phi(&reads);
        let web = b.global("web");
        let body = b.method(web, "input", &[]);
        b.store_field(note, "body", body);
        let db = b.global("db");
        b.method(db, "save", &[note]);
    }
    let g = m.func("show_notes", &[]);
    {
        let mut b = m.f(g);
        let db = b.global("db");
        let note = b.global("Note");
        let rows = b.method(db, "rows", &[note]);
        let n = b.iter(rows);
        let body = b.field(n, "body");
        let web = b.global("web");
        b.method(web, "html", &[body]);
    }
    vec![m.build()]
}

#[test]
fn a_written_object_with_more_origins_than_one_walk_visits_writes_its_row() {
    let pack = specs(&[STORED_PACK]);
    let over = run(saved_from_many_reads(300), &pack);
    let cap = row(&over, "stored", "max_origin_visits").expect("the origins row");
    assert!(cap.hits >= 1, "{:?}", over.capped);
    // The origins found before the bound still pair the write with the read.
    only(&over, VulnClass::XssStored);
    let within = run(saved_from_many_reads(3), &pack);
    assert_eq!(row(&within, "stored", "max_origin_visits"), None);
    only(&within, VulnClass::XssStored);
}

#[test]
fn bound_rows_are_the_same_at_every_thread_count() {
    let mut modules = unpacked_statements(5000, 1);
    modules.extend(unpacked_statements(1200, 2).into_iter().map(|mut m| {
        m.path = "app/batches.py".to_string();
        m.module_name = "app.batches".to_string();
        m
    }));
    modules.extend(overriding_subclasses(257));
    let at = |threads: usize| {
        let opts = FlowOptions {
            threads,
            ..FlowOptions::default()
        };
        analyze(&modules, &py_specs(), &opts)
    };
    let one = at(1);
    assert!(one.capped.len() >= 3, "{:?}", one.capped);
    for threads in [2, 4] {
        let many = at(threads);
        assert_eq!(many.capped, one.capped, "{threads} threads");
        assert_eq!(
            many.candidates.len(),
            one.candidates.len(),
            "{threads} threads"
        );
    }
}

/// `net.get(<base> + "/items?id=" + q)` with the request value `q`, where the base is the
/// configured `CONFIG.base`, which the analysis cannot read, or a constant URL.
fn fetched_after_a_base(readable_base: bool) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/items.py");
    py_request(&mut m);
    let f = m.func("fetch_item", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let url = if readable_base {
            b.concat(&[lit("https://api.example.test"), lit("/items?id="), val(q)])
        } else {
            let config = b.global("CONFIG");
            let base = b.field(config, "base");
            b.concat(&[val(base), lit("/items?id="), val(q)])
        };
        let net = b.global("net");
        b.method(net, "get", &[url]);
    }
    vec![m.build()]
}

#[test]
fn a_host_taken_as_fixed_after_an_unreadable_base_writes_the_assumption_row() {
    // The text after the configured base closes the authority when the base is a base URL,
    // which is assumed: the request value lands in the query, and the row says so.
    let assumed = run(fetched_after_a_base(false), &py_specs());
    assert!(
        of_class(&assumed, VulnClass::Ssrf).is_empty(),
        "{:#?}",
        assumed.candidates
    );
    let cap = row(&assumed, "taint", "assumed-base-url-prefix").expect("the assumption row");
    assert_eq!(cap.hits, 1, "{:?}", assumed.capped);
    // A constant base fixes the host itself: nothing is assumed.
    let constant = run(fetched_after_a_base(true), &py_specs());
    assert!(of_class(&constant, VulnClass::Ssrf).is_empty());
    assert_eq!(row(&constant, "taint", "assumed-base-url-prefix"), None);
}

/// `net.get(<prefix> + CONFIG.base + "/items?id=" + q)` with the request value `q`.
fn fetched_after_a_prefixed_value(prefix: &str) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/items.py");
    py_request(&mut m);
    let f = m.func("fetch_item", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let config = b.global("CONFIG");
        let base = b.field(config, "base");
        let url = b.concat(&[lit(prefix), val(base), lit("/items?id="), val(q)]);
        let net = b.global("net");
        b.method(net, "get", &[url]);
    }
    vec![m.build()]
}

#[test]
fn text_that_names_the_scheme_before_an_unreadable_value_leaves_nothing_to_assume() {
    // The text before the value already says that the URL has an authority or is a path, so
    // the value cannot be an opaque scheme.
    for prefix in ["https://", "http://localhost:", "HTTPS://api.", "//", "/"] {
        let r = run(fetched_after_a_prefixed_value(prefix), &py_specs());
        assert!(of_class(&r, VulnClass::Ssrf).is_empty(), "{prefix}");
        let cap = row(&r, "taint", "assumed-base-url-prefix");
        assert_eq!(cap, None, "{prefix}");
    }
    // These leave the scheme open: the value may end it, or no authority follows it.
    for prefix in ["", "java", "https:"] {
        let r = run(fetched_after_a_prefixed_value(prefix), &py_specs());
        assert!(of_class(&r, VulnClass::Ssrf).is_empty(), "{prefix:?}");
        let cap = row(&r, "taint", "assumed-base-url-prefix");
        assert_eq!(cap.map(|c| c.hits), Some(1), "{prefix:?}");
    }
}

/// `dep.process(q)` on a value of unknown type, with `fitting` classes whose `process` takes
/// one argument and then `others` whose `process` needs two.
fn processed_by_name(fitting: usize, others: usize) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/services.py");
    py_request(&mut m);
    for i in 0..fitting + others {
        let class = m.class(&format!("Service{i}"), &[]);
        let params: &[&str] = if i < fitting { &["x"] } else { &["x", "mode"] };
        let process = m.method(class, "process", params);
        let mut b = m.f(process);
        let x = b.param(1);
        let e = b.global("eval");
        b.call(e, &[x]);
    }
    let f = m.func("handler", &["dep"]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let dep = b.param(0);
        b.method(dep, "process", &[q]);
    }
    vec![m.build()]
}

#[test]
fn a_call_by_name_writes_its_row_only_when_a_fitting_method_is_left_out() {
    let cut = |fitting: usize, others: usize| {
        let r = run(processed_by_name(fitting, others), &py_specs());
        assert_eq!(
            of_class(&r, VulnClass::CodeInjection).len(),
            fitting.min(8),
            "{fitting} fitting, {others} others"
        );
        row(&r, "calls", "max_name_targets").map(|c| c.hits)
    };
    // Eight targets are kept. A method the call does not fit is not left out by the bound.
    assert_eq!(cut(8, 0), None);
    assert_eq!(cut(8, 3), None);
    assert_eq!(cut(9, 0), Some(1));
    assert_eq!(cut(9, 3), Some(1));
}

/// `spread(fn, x)` passes `fn` on to `helpers` functions that each call it with their second
/// argument: the request value for the first, a constant for the others. The function passed
/// evaluates what it gets.
fn forwarded_to_many(helpers: usize) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/fan_out.py");
    py_request(&mut m);
    for i in 0..helpers {
        let f = m.func(&format!("helper{i}"), &["fn", "x"]);
        let mut b = m.f(f);
        let (g, x) = (b.param(0), b.param(1));
        b.call(g, &[x]);
    }
    let spread = m.func("spread", &["fn", "x"]);
    {
        let mut b = m.f(spread);
        let (g, x) = (b.param(0), b.param(1));
        for i in 0..helpers {
            let h = b.global(&format!("helper{i}"));
            let v = if i == 0 { x } else { b.str("x") };
            b.call(h, &[g, v]);
        }
    }
    let shell = m.func("shell", &["v"]);
    {
        let mut b = m.f(shell);
        let v = b.param(0);
        let e = b.global("eval");
        b.call(e, &[v]);
    }
    let f = m.func("route", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let (s, g) = (b.global("spread"), b.global("shell"));
        b.call(s, &[g, q]);
    }
    vec![m.build()]
}

#[test]
fn a_function_passed_on_to_more_helpers_than_are_followed_writes_a_row_that_says_so() {
    // What the helpers past the bound pass to the function is left out: the row is that of a
    // cut, not of a coarser answer.
    let over = run(forwarded_to_many(1100), &py_specs());
    let cap = row(&over, "closures", "max_forwarded_parameters").expect("the cut row");
    assert!(cap.hits >= 1, "{:?}", over.capped);
    assert_eq!(
        row(&over, "coarser:closures", "max_forwarded_parameters"),
        None
    );
    let within = run(forwarded_to_many(3), &py_specs());
    assert_eq!(row(&within, "closures", "max_forwarded_parameters"), None);
    only(&within, VulnClass::CodeInjection);
}

/// `net.get(host + "/items?id=" + q)` with the request value `q`, where the host is one
/// constant that `merges` branch merges in a row hand on.
fn fetched_from_a_merged_host(merges: usize) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/remote.py");
    py_request(&mut m);
    let f = m.func("fetch_item", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let mut host = b.str("https://api.example.test");
        for _ in 0..merges {
            host = b.phi(&[host, host]);
        }
        let url = b.concat(&[val(host), lit("/items?id="), val(q)]);
        let net = b.global("net");
        b.method(net, "get", &[url]);
    }
    vec![m.build()]
}

#[test]
fn a_constant_behind_a_longer_chain_than_is_followed_writes_its_row() {
    let over = run(fetched_from_a_merged_host(8), &py_specs());
    let cap = row(&over, "coarser:sinks", "max_constant_depth").expect("the constant row");
    assert!(cap.hits >= 1, "{:?}", over.capped);
    let within = run(fetched_from_a_merged_host(3), &py_specs());
    assert_eq!(row(&within, "coarser:sinks", "max_constant_depth"), None);
    // Within the bound the host is a constant, so nothing is assumed about it.
    assert_eq!(row(&within, "taint", "assumed-base-url-prefix"), None);
}

/// `net.get("https://api.example.test/" + ("a" + ("a" + ... q)))` with the request value `q`
/// inside `nested` strings built one inside the other.
fn fetched_from_nested_text(nested: usize) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/nested_text.py");
    py_request(&mut m);
    let f = m.func("fetch_item", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let mut text = b.concat(&[lit("a"), val(q)]);
        for _ in 1..nested {
            text = b.concat(&[lit("a"), val(text)]);
        }
        let url = b.concat(&[lit("https://api.example.test/"), val(text)]);
        let net = b.global("net");
        b.method(net, "get", &[url]);
    }
    vec![m.build()]
}

#[test]
fn text_nested_deeper_than_is_taken_apart_writes_its_row() {
    let over = run(fetched_from_nested_text(12), &py_specs());
    let cap = row(&over, "coarser:sinks", "max_text_nesting").expect("the nesting row");
    assert_eq!(cap.hits, 1, "{:?}", over.capped);
    let within = run(fetched_from_nested_text(3), &py_specs());
    assert_eq!(row(&within, "coarser:sinks", "max_text_nesting"), None);
}

/// `net.get(url)` with the request value in the path of `url`, awaited `awaits` times in a row
/// on its way to the call.
fn fetched_after_awaits(awaits: usize) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/awaited.py");
    py_request(&mut m);
    let f = m.func("fetch_item", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let mut url = b.concat(&[lit("https://api.example.test/items/"), val(q)]);
        for _ in 0..awaits {
            url = b.await_(url);
        }
        let net = b.global("net");
        b.method(net, "get", &[url]);
    }
    vec![m.build()]
}

#[test]
fn a_landing_past_the_chain_it_follows_writes_its_row_and_takes_the_whole_value() {
    // Followed to its end, the chain shows that the host is fixed; past the bound the request
    // value may be anywhere in the URL, so the candidate stays.
    let over = run(fetched_after_awaits(10), &py_specs());
    let cap = row(&over, "coarser:sinks", "max_landing_depth").expect("the landing row");
    assert_eq!(cap.hits, 1, "{:?}", over.capped);
    only(&over, VulnClass::Ssrf);
    let within = run(fetched_after_awaits(3), &py_specs());
    assert_eq!(row(&within, "coarser:sinks", "max_landing_depth"), None);
    assert!(of_class(&within, VulnClass::Ssrf).is_empty());
}

/// `net.get(url)` with the request value in the path of `url`, after seven rounds of `width`
/// branch merges that each merge every value of the round before.
fn fetched_after_crossed_merges(width: usize) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/merged.py");
    py_request(&mut m);
    let f = m.func("fetch_item", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let url = b.concat(&[lit("https://api.example.test/items/"), val(q)]);
        let url = crossed(&mut b, url, width, 7);
        let net = b.global("net");
        b.method(net, "get", &[url]);
    }
    vec![m.build()]
}

#[test]
fn a_landing_past_its_steps_writes_its_row_and_takes_the_whole_value() {
    // Every path through the merges shows that the host is fixed. Three values a round are 3,280
    // visits; ten are millions, so past the bound the request value may be anywhere in the URL.
    let over = run(fetched_after_crossed_merges(10), &py_specs());
    let cap = row(&over, "coarser:sinks", "max_landing_steps").expect("the landing row");
    assert_eq!(cap.hits, 1, "{:?}", over.capped);
    only(&over, VulnClass::Ssrf);
    let within = run(fetched_after_crossed_merges(3), &py_specs());
    assert!(within.capped.is_empty(), "{:?}", within.capped);
    assert!(of_class(&within, VulnClass::Ssrf).is_empty());
}

/// A function that imports `Session` for the `nested` functions defined one inside the other
/// in it, the innermost of which annotates its parameter with it.
fn annotated_below_a_local_import(nested: usize) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/scopes.py");
    let mut f = m.func("outer", &[]);
    m.import_in(f, ImportKind::Member, "Session", "store", Some("Session"));
    for i in 0..nested {
        f = m.nested(f, &format!("inner{i}"), &["db"]);
    }
    m.annotate(f, 0, "Session");
    vec![m.build()]
}

#[test]
fn an_annotation_nested_deeper_than_its_import_is_looked_for_writes_its_row() {
    let over = run(annotated_below_a_local_import(40), &py_specs());
    let cap = row(&over, "binding", "max_scope_nesting").expect("the scope row");
    assert_eq!(cap.hits, 1, "{:?}", over.capped);
    let within = run(annotated_below_a_local_import(3), &py_specs());
    assert!(within.capped.is_empty(), "{:?}", within.capped);
}

/// `eval(args.get("q"))` where `args` is `request.args` after `awaits` awaits in a row.
fn evaluated_after_awaits(awaits: usize) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/typed.py");
    py_request(&mut m);
    let f = m.func("run_item", &[]);
    {
        let mut b = m.f(f);
        let request = b.global("request");
        let mut args = b.field(request, "args");
        for _ in 0..awaits {
            args = b.await_(args);
        }
        let k = b.str("q");
        let q = b.method(args, "get", &[k]);
        let e = b.global("eval");
        b.call(e, &[q]);
    }
    vec![m.build()]
}

#[test]
fn a_source_further_from_its_parameter_than_is_followed_writes_its_row() {
    let over = run(evaluated_after_awaits(12), &py_specs());
    let cap = row(&over, "evidence", "max_typing_steps").expect("the typing row");
    assert_eq!(cap.hits, 1, "{:?}", over.capped);
    only(&over, VulnClass::CodeInjection);
    let within = run(evaluated_after_awaits(2), &py_specs());
    assert_eq!(row(&within, "evidence", "max_typing_steps"), None);
    only(&within, VulnClass::CodeInjection);
}
