//! Literals that get taint as a whole besides their entries: a propagator writing into them
//! (`update`, `Object.assign`, an append), an element store with a key that is not a constant,
//! or a function of the scan they are passed to. A constant-key read of such a literal, returned
//! by a function or passed to a parameter, keeps the whole-object view: the entries alone would
//! miss what was written.

use hunterkai_core::VulnClass;
use hunterkai_flow::FlowResult;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, run, specs};
use hunterkai_ir::ValueId;

use crate::common::{PY_PACK, assert_none, only, py_arg, py_request};

/// The Python test pack plus an in-place dict update.
const PY_UPDATE: &str = r#"
pack: t-update
family: python
version: 1
propagators:
  - id: t.update
    path: "**.update"
    from: [0]
    to: receiver
"#;

/// A JavaScript pack: a request value, a shell sink and `Object.assign`.
const JS_ASSIGN: &str = r#"
pack: t-assign
family: js
version: 1
sources:
  - id: t.assign.input
    path: input.value
sinks:
  - id: t.assign.exec
    path: child.exec
    class: command-injection
    fix_note: command
propagators:
  - id: t.assign.object-assign
    path: Object.assign
    from: [1, 2, 3]
    to: 0
"#;

fn eval(b: &mut FnBuilder<'_>, x: ValueId) {
    let e = b.global("eval");
    b.call(e, &[x]);
}

fn py(m: ModuleBuilder) -> FlowResult {
    run(vec![m.build()], &specs(&[PY_PACK, PY_UPDATE]))
}

/// The request value, or a constant.
fn input(b: &mut FnBuilder<'_>, tainted: bool) -> ValueId {
    if tainted { py_arg(b) } else { b.str("x") }
}

/// `def helper(v)` built by `body`, then `eval(helper(<value>)[key])`.
fn returned(
    tainted: bool,
    key: &str,
    body: impl FnOnce(&mut FnBuilder<'_>, ValueId) -> ValueId,
) -> FlowResult {
    let mut m = ModuleBuilder::python("app/filters.py");
    py_request(&mut m);
    let helper = m.func("helper", &["v"]);
    {
        let mut b = m.f(helper);
        let v = b.param(0);
        let out = body(&mut b, v);
        b.ret(out);
    }
    let f = m.func("view", &[]);
    {
        let mut b = m.f(f);
        let v = input(&mut b, tainted);
        let h = b.global("helper");
        let r = b.call(h, &[v]);
        let x = b.field(r, key);
        eval(&mut b, x);
    }
    py(m)
}

/// `out = {"limit": "10"}; for key in ALLOWED: out[key] = v; return out`.
fn filled_by_key(b: &mut FnBuilder<'_>, v: ValueId) -> ValueId {
    let ten = b.str("10");
    let out = b.obj(&[("limit", ten)]);
    let allowed = b.global("ALLOWED");
    let key = b.iter(allowed);
    b.store_index(out, key, v);
    out
}

/// `opts = {"limit": "10"}; opts.update(v); return opts`.
fn updated(b: &mut FnBuilder<'_>, v: ValueId) -> ValueId {
    let ten = b.str("10");
    let opts = b.obj(&[("limit", ten)]);
    b.method(opts, "update", &[v]);
    opts
}

/// `parts = []; parts.append(v); return parts`.
fn appended(b: &mut FnBuilder<'_>, v: ValueId) -> ValueId {
    let parts = b.list(&[]);
    b.method(parts, "append", &[v]);
    parts
}

#[test]
fn a_returned_literal_filled_by_keys_that_are_not_constants_keeps_whole_reads() {
    assert_none(&returned(false, "name", filled_by_key));
    only(
        &returned(true, "name", filled_by_key),
        VulnClass::CodeInjection,
    );
}

#[test]
fn a_returned_literal_a_propagator_writes_into_keeps_whole_reads() {
    assert_none(&returned(false, "name", updated));
    only(&returned(true, "name", updated), VulnClass::CodeInjection);
}

#[test]
fn a_returned_list_appended_to_keeps_whole_reads() {
    assert_none(&returned(false, "0", appended));
    only(&returned(true, "0", appended), VulnClass::CodeInjection);
}

#[test]
fn a_returned_literal_a_function_of_the_scan_fills_keeps_whole_reads() {
    // `def fill(d, v): d.update(v)`, and `out = {"limit": "10"}; fill(out, v); return out`.
    for tainted in [false, true] {
        let mut m = ModuleBuilder::python("app/filters.py");
        py_request(&mut m);
        let fill = m.func("fill", &["d", "v"]);
        {
            let mut b = m.f(fill);
            let (d, v) = (b.param(0), b.param(1));
            b.method(d, "update", &[v]);
        }
        let helper = m.func("helper", &["v"]);
        {
            let mut b = m.f(helper);
            let v = b.param(0);
            let ten = b.str("10");
            let out = b.obj(&[("limit", ten)]);
            let fl = b.global("fill");
            b.call(fl, &[out, v]);
            b.ret(out);
        }
        let f = m.func("view", &[]);
        {
            let mut b = m.f(f);
            let v = input(&mut b, tainted);
            let h = b.global("helper");
            let r = b.call(h, &[v]);
            let x = b.field(r, "name");
            eval(&mut b, x);
        }
        let r = py(m);
        if tainted {
            only(&r, VulnClass::CodeInjection);
        } else {
            assert_none(&r);
        }
    }
}

/// `function pick(q) { const opts = { limit: "10" }; Object.assign(opts, q); return opts; }`
/// and `child.exec(pick(<value>).name)`.
fn js_assigned(tainted: bool) -> FlowResult {
    let mut m = ModuleBuilder::js("app/pick.js");
    let pick = m.func("pick", &["q"]);
    {
        let mut b = m.f(pick);
        let q = b.param(0);
        let ten = b.str("10");
        let opts = b.obj(&[("limit", ten)]);
        let o = b.global("Object");
        b.method(o, "assign", &[opts, q]);
        b.ret(opts);
    }
    let f = m.func("handler", &[]);
    {
        let mut b = m.f(f);
        let v = if tainted {
            let i = b.global("input");
            b.field(i, "value")
        } else {
            b.str("x")
        };
        let p = b.global("pick");
        let r = b.call(p, &[v]);
        let x = b.field(r, "name");
        let c = b.global("child");
        b.method(c, "exec", &[x]);
    }
    run(vec![m.build()], &specs(&[JS_ASSIGN]))
}

#[test]
fn a_returned_object_assigned_into_keeps_whole_reads() {
    assert_none(&js_assigned(false));
    only(&js_assigned(true), VulnClass::CommandInjection);
}

/// `def use(d): eval(d["name"])`, called with `d = {"limit": "10"}` that `fill` writes into
/// before the call.
fn passed(tainted: bool, fill: impl FnOnce(&mut FnBuilder<'_>, ValueId, ValueId)) -> FlowResult {
    let mut m = ModuleBuilder::python("app/use.py");
    py_request(&mut m);
    let usef = m.func("use", &["d"]);
    {
        let mut b = m.f(usef);
        let d = b.param(0);
        let x = b.field(d, "name");
        eval(&mut b, x);
    }
    let f = m.func("view", &[]);
    {
        let mut b = m.f(f);
        let v = input(&mut b, tainted);
        let ten = b.str("10");
        let d = b.obj(&[("limit", ten)]);
        fill(&mut b, d, v);
        let u = b.global("use");
        b.call(u, &[d]);
    }
    py(m)
}

#[test]
fn a_literal_argument_a_propagator_writes_into_keeps_whole_reads() {
    let update = |b: &mut FnBuilder<'_>, d: ValueId, v: ValueId| {
        b.method(d, "update", &[v]);
    };
    assert_none(&passed(false, update));
    only(&passed(true, update), VulnClass::CodeInjection);
}

#[test]
fn a_literal_argument_filled_by_keys_that_are_not_constants_keeps_whole_reads() {
    let by_key = |b: &mut FnBuilder<'_>, d: ValueId, v: ValueId| {
        let allowed = b.global("ALLOWED");
        let key = b.iter(allowed);
        b.store_index(d, key, v);
    };
    assert_none(&passed(false, by_key));
    only(&passed(true, by_key), VulnClass::CodeInjection);
}

#[test]
fn a_parameter_passed_on_to_a_function_that_fills_it_keeps_whole_reads() {
    // `def fill(t, v): t.update(v)` and `def use(d, v): fill(d, v); eval(d["name"])`, called
    // with a literal for `d`.
    for tainted in [false, true] {
        let mut m = ModuleBuilder::python("app/use.py");
        py_request(&mut m);
        let fill = m.func("fill", &["t", "v"]);
        {
            let mut b = m.f(fill);
            let (t, v) = (b.param(0), b.param(1));
            b.method(t, "update", &[v]);
        }
        let usef = m.func("use", &["d", "v"]);
        {
            let mut b = m.f(usef);
            let (d, v) = (b.param(0), b.param(1));
            let fl = b.global("fill");
            b.call(fl, &[d, v]);
            let x = b.field(d, "name");
            eval(&mut b, x);
        }
        let f = m.func("view", &[]);
        {
            let mut b = m.f(f);
            let v = input(&mut b, tainted);
            let ten = b.str("10");
            let d = b.obj(&[("limit", ten)]);
            let u = b.global("use");
            b.call(u, &[d, v]);
        }
        let r = py(m);
        if tainted {
            only(&r, VulnClass::CodeInjection);
        } else {
            assert_none(&r);
        }
    }
}
