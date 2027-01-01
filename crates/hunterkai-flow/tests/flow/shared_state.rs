//! Flows through state kept across calls: a value one call stores into a module-level name or
//! into an object module-level code creates, and another call reads back. Such a witness is at
//! most Plausible (`shared-state`), a witness that needs no such store is preferred, and a
//! witness through more than one such store is not followed.

use hunterkai_core::{BlockingCause, VulnClass};
use hunterkai_flow::FlowResult;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, lit, run, val};
use hunterkai_ir::ValueId;

use crate::common::{assert_none, of_class, only, py_arg, py_request, py_specs};

/// `eval(x)` in a Python function.
fn eval(b: &mut FnBuilder<'_>, x: ValueId) {
    let e = b.global("eval");
    b.call(e, &[x]);
}

/// A module with `SESSIONS = {}` at module level, `login()` storing request data into it under
/// a key and `export()` reading it back by another key and passing it to `eval`.
fn session_map() -> ModuleBuilder {
    let mut m = ModuleBuilder::python("app/sessions.py");
    py_request(&mut m);
    {
        let mut b = m.body();
        let sessions = b.obj(&[]);
        m.bind_value("SESSIONS", sessions);
    }
    let login = m.func("login", &["token"]);
    {
        let mut b = m.f(login);
        let q = py_arg(&mut b);
        let token = b.param(0);
        let sessions = b.global("SESSIONS");
        b.store_index(sessions, token, q);
    }
    m
}

#[test]
fn data_stored_by_one_call_and_read_by_another_is_plausible() {
    let mut m = session_map();
    let export = m.func("export", &["token"]);
    {
        let mut b = m.f(export);
        let token = b.param(0);
        let sessions = b.global("SESSIONS");
        let email = b.index(sessions, token);
        eval(&mut b, email);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.blocking_cause, Some(BlockingCause::SharedState));
    assert_eq!(c.shared_state_hops, 1);
    assert_eq!(c.source.symbol.as_deref(), Some("app.sessions.login"));
    assert!(
        c.witness
            .iter()
            .any(|s| s.note.contains("module-level name or object")
                && s.location.symbol.as_deref() == Some("app.sessions.export")),
        "{:#?}",
        c.witness
    );
}

#[test]
fn a_witness_without_shared_state_is_preferred() {
    // `export()` also reads the request itself, through more steps than the stored value
    // takes: the witness of the root cause is the direct one.
    let mut m = session_map();
    let export = m.func("export", &["token"]);
    {
        let mut b = m.f(export);
        let token = b.param(0);
        let sessions = b.global("SESSIONS");
        let stored = b.index(sessions, token);
        let q = py_arg(&mut b);
        let mut direct = b.concat(&[lit("x = "), val(q)]);
        for _ in 0..4 {
            direct = b.phi(&[direct]);
        }
        let either = b.phi(&[stored, direct]);
        eval(&mut b, either);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.blocking_cause, None, "{:#?}", c.witness);
    assert_eq!(c.shared_state_hops, 0);
    assert_eq!(c.source.symbol.as_deref(), Some("app.sessions.export"));
}

#[test]
fn an_argument_is_preferred_to_stored_data_that_is_nearer() {
    // `write_out(text)` gets the request data of `export()` from its caller, through more steps
    // than `write_out` takes to read what `login()` stored: the witness is still the direct one.
    let mut m = session_map();
    let write_out = m.func("write_out", &["text"]);
    {
        let mut b = m.f(write_out);
        let text = b.param(0);
        let sessions = b.global("SESSIONS");
        let stored = b.index(sessions, text);
        let either = b.phi(&[stored, text]);
        eval(&mut b, either);
    }
    let export = m.func("export", &[]);
    {
        let mut b = m.f(export);
        let q = py_arg(&mut b);
        let mut direct = b.concat(&[lit("x = "), val(q)]);
        for _ in 0..4 {
            direct = b.phi(&[direct]);
        }
        let write_out = b.global("write_out");
        b.call(write_out, &[direct]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.blocking_cause, None, "{:#?}", c.witness);
    assert_eq!(c.shared_state_hops, 0);
    assert_eq!(c.source.symbol.as_deref(), Some("app.sessions.export"));
}

/// `login()` stores request data into `FIRST`, `copy_over()` moves it into `SECOND`, and
/// `export()` reads `SECOND`; with `direct`, `export()` reads `FIRST` instead.
fn two_stores(direct: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/state.py");
    py_request(&mut m);
    let login = m.func("login", &[]);
    {
        let mut b = m.f(login);
        let q = py_arg(&mut b);
        b.store_global("FIRST", q);
    }
    let carry = m.func("carry_over", &[]);
    {
        let mut b = m.f(carry);
        let first = b.global("FIRST");
        b.store_global("SECOND", first);
    }
    let export = m.func("export", &[]);
    {
        let mut b = m.f(export);
        let v = b.global(if direct { "FIRST" } else { "SECOND" });
        eval(&mut b, v);
    }
    run(vec![m.build()], &py_specs())
}

#[test]
fn a_witness_through_two_stores_into_shared_state_is_not_followed() {
    let r = two_stores(false);
    assert_none(&r);
    let cut = r
        .capped
        .iter()
        .find(|c| c.stage == "witness" && c.bound == "max_shared_state_hops")
        .expect("a capped marker for the cut search");
    assert_eq!(cut.hits, 1);
    // The sink is listed, with the reason it has no witness.
    assert_eq!(r.unwitnessed.len(), 1, "{:?}", r.unwitnessed);
    let u = &r.unwitnessed[0];
    assert_eq!(
        (u.class, u.reason.as_str(), u.location.path.as_str()),
        (VulnClass::CodeInjection, "shared-state", "app/state.py")
    );
    // One store is followed, and named.
    let r = two_stores(true);
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.blocking_cause, Some(BlockingCause::SharedState));
    assert!(r.capped.iter().all(|c| c.bound != "max_shared_state_hops"));
    assert!(r.unwitnessed.is_empty(), "{:?}", r.unwitnessed);
}

#[test]
fn module_level_initialisation_is_not_shared_state() {
    // `Q = request.args.get("q")` runs once, at import: a module-level value, not data one
    // call left for another.
    let mut m = ModuleBuilder::python("app/config.py");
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
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.blocking_cause, None);
    assert_eq!(c.shared_state_hops, 0);
}

#[test]
fn an_object_created_per_call_is_not_shared_state() {
    // `handle()` builds `ctx = {}`, stores the request value into it and passes it to
    // `run_job(ctx)`, which reads it back: one call's own object.
    let mut m = ModuleBuilder::python("app/jobs.py");
    py_request(&mut m);
    let run_job = m.func("run_job", &["ctx"]);
    {
        let mut b = m.f(run_job);
        let ctx = b.param(0);
        let code = b.field(ctx, "code");
        eval(&mut b, code);
    }
    let handle = m.func("handle", &[]);
    {
        let mut b = m.f(handle);
        let q = py_arg(&mut b);
        let ctx = b.obj(&[]);
        b.store_field(ctx, "code", q);
        let rj = b.global("run_job");
        b.call(rj, &[ctx]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.blocking_cause, None, "{:#?}", c.witness);
    assert_eq!(c.shared_state_hops, 0);
}

#[test]
fn a_field_of_a_module_level_object_is_shared_state() {
    // `CACHE = {"last": ""}` at module level; `remember()` stores request data into
    // `CACHE["last"]` and `replay()` reads it.
    let mut m = ModuleBuilder::python("app/cache.py");
    py_request(&mut m);
    {
        let mut b = m.body();
        let empty = b.str("");
        let cache = b.obj(&[("last", empty)]);
        m.bind_value("CACHE", cache);
    }
    let remember = m.func("remember", &[]);
    {
        let mut b = m.f(remember);
        let q = py_arg(&mut b);
        let cache = b.global("CACHE");
        b.store_field(cache, "last", q);
    }
    let replay = m.func("replay", &[]);
    {
        let mut b = m.f(replay);
        let cache = b.global("CACHE");
        let last = b.field(cache, "last");
        eval(&mut b, last);
    }
    let r = run(vec![m.build()], &py_specs());
    let found = of_class(&r, VulnClass::CodeInjection);
    assert_eq!(found.len(), 1, "{:#?}", r.candidates);
    assert_eq!(found[0].blocking_cause, Some(BlockingCause::SharedState));
}
