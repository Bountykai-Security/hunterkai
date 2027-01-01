//! The thread count changes nothing but speed: the whole result, counters and capped markers
//! included, is the same at every [`FlowOptions::threads`].

use hunterkai_flow::testkit::{ModuleBuilder, lit, val};
use hunterkai_flow::{FlowOptions, FlowResult, MAX_THREADS, analyze, analyze_handing_over};
use hunterkai_ir::{ImportKind, Module};

use crate::common::{js_specs, py_cursor, py_request, py_specs};

fn json(r: &FlowResult) -> String {
    serde_json::to_string(r).expect("a flow result serializes")
}

fn with_threads(threads: usize) -> FlowOptions {
    FlowOptions {
        threads,
        ..FlowOptions::default()
    }
}

/// `n` Python modules: a helper chain across modules, a class keeping a cursor in a field and a
/// handler that sends request data through both. Large enough to be shared out over threads.
fn python_program(n: usize) -> Vec<Module> {
    let mut out = Vec::new();
    for i in 0..n {
        let mut m = ModuleBuilder::python(&format!("app/m{i}.py"));
        py_request(&mut m);
        py_cursor(&mut m);
        if i > 0 {
            m.import(
                ImportKind::Member,
                "prev",
                &format!("app.m{}", i - 1),
                Some("helper"),
            );
        }
        let repo = m.class("Repo", &[]);
        let init = m.method(repo, "__init__", &["cur"]);
        {
            let mut b = m.f(init);
            let me = b.param(0);
            let cur = b.param(1);
            b.store_field(me, "cur", cur);
        }
        let find = m.method(repo, "find", &["q"]);
        {
            let mut b = m.f(find);
            let me = b.param(0);
            let q = b.param(1);
            let cur = b.field(me, "cur");
            let s = b.concat(&[lit("SELECT * FROM t WHERE a = "), val(q)]);
            b.method(cur, "execute", &[s]);
        }
        let helper = m.func("helper", &["x"]);
        {
            let mut b = m.f(helper);
            let x = b.param(0);
            let up = b.method(x, "upper", &[]);
            let r = if i > 0 {
                let p = b.global("prev");
                b.call(p, &[up])
            } else {
                up
            };
            b.ret(r);
        }
        for j in 0..3 {
            let f = m.func(&format!("view{j}"), &[]);
            let mut b = m.f(f);
            let req = b.global("request");
            let args = b.field(req, "args");
            let q = b.method(args, "get", &[]);
            let h = b.global("helper");
            let r = b.call(h, &[q]);
            let cls = b.global("Repo");
            let cur = b.global("cur");
            let repo = b.call(cls, &[cur]);
            b.method(repo, "find", &[r]);
        }
        out.push(m.build());
    }
    out
}

/// `n` JavaScript modules exporting helpers to each other, with object literals and methods.
fn js_program(n: usize) -> Vec<Module> {
    let mut out = Vec::new();
    for i in 0..n {
        let mut m = ModuleBuilder::js(&format!("web/m{i}.js"));
        let db = m.import_default("sqldb", "sqldb");
        if i > 0 {
            m.import_named("prev", &format!("./m{}", i - 1), "wrap");
        }
        let wrap = m.func("wrap", &["x"]);
        {
            let mut b = m.f(wrap);
            let x = b.param(0);
            let t = b.method(x, "trim", &[]);
            let r = if i > 0 {
                let p = b.global("prev");
                b.call(p, &[t])
            } else {
                t
            };
            let o = b.obj(&[("value", r)]);
            let v = b.field(o, "value");
            b.ret(v);
        }
        m.export_local("wrap", "wrap");
        let run = m.func("run", &["input"]);
        {
            let mut b = m.f(run);
            let input = b.param(0);
            let w = b.global("wrap");
            let r = b.call(w, &[input]);
            let client = b.import(db);
            b.method(client, "query", &[r]);
        }
        out.push(m.build());
    }
    out
}

#[test]
fn python_results_are_the_same_at_every_thread_count() {
    let modules = python_program(400);
    let specs = py_specs();
    let want = json(&analyze(&modules, &specs, &with_threads(1)));
    for threads in [2, 4, 8, MAX_THREADS + 10] {
        let got = json(&analyze(&modules, &specs, &with_threads(threads)));
        assert!(got == want, "{threads} threads changed the result");
    }
}

#[test]
fn javascript_results_are_the_same_at_every_thread_count() {
    let modules = js_program(1200);
    let specs = js_specs();
    let one = analyze(&modules, &specs, &with_threads(1));
    assert!(
        one.counters.values > 16_384,
        "shared out in more than one range"
    );
    let want = json(&one);
    for threads in [3, 8] {
        let got = json(&analyze(&modules, &specs, &with_threads(threads)));
        assert!(got == want, "{threads} threads changed the result");
    }
}

#[test]
fn the_thread_count_is_between_one_and_the_maximum() {
    assert_eq!(with_threads(1).thread_count(), 1);
    assert_eq!(with_threads(5).thread_count(), 5);
    assert_eq!(with_threads(MAX_THREADS * 4).thread_count(), MAX_THREADS);
    let automatic = with_threads(0).thread_count();
    assert!((1..=MAX_THREADS).contains(&automatic));
}

#[test]
fn handing_the_analysis_tables_over_to_another_thread_changes_nothing() {
    let modules = python_program(40);
    let specs = py_specs();
    let opts = with_threads(2);
    let want = json(&analyze(&modules, &specs, &opts));
    let mut handed = 0;
    let mut release = None;
    let (got, ()) = analyze_handing_over(
        &modules,
        &specs,
        &opts,
        |_| (),
        |leftovers| {
            handed += 1;
            release = Some(std::thread::spawn(move || drop(leftovers)));
        },
    );
    assert_eq!(handed, 1, "the tables are handed over once");
    assert!(release.expect("handed over").join().is_ok());
    assert!(json(&got) == want, "the result is the one analyze gives");
}
