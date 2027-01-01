//! Field-sensitive returns: a constant-key read of a call result whose functions return
//! literals sees only the matching entries, for taint the function makes itself and for taint
//! its arguments put there. A lookup by a constant key (`d.get("k")`, a propagator with `key`)
//! reads a returned, passed or local literal the same way, unless the literal also gets taint
//! as a whole.

use hunterkai_core::VulnClass;
use hunterkai_core::record::StepKind;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, run, specs};
use hunterkai_flow::{FlowOptions, FlowResult, WorkBounds, analyze};
use hunterkai_ir::{ContainerKind, Entry, EntryKey, ValueId, ValueKind};

use crate::common::{PY_PACK, assert_none, only, py_arg, py_request, py_specs};

fn eval(b: &mut FnBuilder<'_>, x: ValueId) {
    let e = b.global("eval");
    b.call(e, &[x]);
}

/// `def build(q, limit): return {"query": q, "limit": limit}`, called with a request value and
/// a constant, then `eval(result[key])`.
fn built_options(key: &str) -> FlowResult {
    let mut m = ModuleBuilder::python("app/opts.py");
    py_request(&mut m);
    let build = m.func("build", &["q", "limit"]);
    {
        let mut b = m.f(build);
        let (q, limit) = (b.param(0), b.param(1));
        let d = b.obj(&[("query", q), ("limit", limit)]);
        b.ret(d);
    }
    let f = m.func("search", &[]);
    let mut b = m.f(f);
    let q = py_arg(&mut b);
    let ten = b.str("10");
    let bl = b.global("build");
    let opts = b.call(bl, &[q, ten]);
    let v = b.field(opts, key);
    eval(&mut b, v);
    run(vec![m.build()], &py_specs())
}

#[test]
fn a_keyed_read_of_a_returned_literal_sees_only_what_its_argument_put_there() {
    assert_none(&built_options("limit"));
    only(&built_options("query"), VulnClass::CodeInjection);
}

/// `def parse(): return {"q": <request value>, "page": "1"}`, then `eval(parse()[key])`.
fn parsed_request(key: &str) -> FlowResult {
    let mut m = ModuleBuilder::python("app/parse.py");
    py_request(&mut m);
    let parse = m.func("parse", &[]);
    {
        let mut b = m.f(parse);
        let q = py_arg(&mut b);
        let one = b.str("1");
        let d = b.obj(&[("q", q), ("page", one)]);
        b.ret(d);
    }
    let f = m.func("view", &[]);
    let mut b = m.f(f);
    let p = b.global("parse");
    let a = b.call(p, &[]);
    let v = b.field(a, key);
    eval(&mut b, v);
    run(vec![m.build()], &py_specs())
}

#[test]
fn a_keyed_read_of_a_returned_literal_sees_only_the_source_in_its_entry() {
    assert_none(&parsed_request("page"));
    let r = parsed_request("q");
    let c = only(&r, VulnClass::CodeInjection);
    assert!(
        c.witness.iter().any(|s| s.note.contains("returned")),
        "{c:#?}"
    );
}

/// `def split(addr): return [addr, "443"]`, then `host, port = split(q)`; evaluates the one at
/// `index`.
fn split_address(index: u32) -> FlowResult {
    let mut m = ModuleBuilder::python("app/net.py");
    py_request(&mut m);
    let split = m.func("split", &["addr"]);
    {
        let mut b = m.f(split);
        let addr = b.param(0);
        let port = b.str("443");
        let pair = b.list(&[addr, port]);
        b.ret(pair);
    }
    let f = m.func("connect", &[]);
    let mut b = m.f(f);
    let q = py_arg(&mut b);
    let s = b.global("split");
    let r = b.call(s, &[q]);
    let part = b.unpack(r, index);
    eval(&mut b, part);
    run(vec![m.build()], &py_specs())
}

#[test]
fn an_unpacked_position_of_a_returned_list_sees_only_its_element() {
    assert_none(&split_address(1));
    only(&split_address(0), VulnClass::CodeInjection);
}

/// A JavaScript pack: a request value and a shell sink.
const JS_RETURNS: &str = r#"
pack: t-returns
family: js
version: 1
sources:
  - id: t.ret.input
    path: input.value
sinks:
  - id: t.ret.exec
    path: child.exec
    class: command-injection
    fix_note: command
  - id: t.ret.spawn-vector
    path: child.spawnVector
    class: command-injection
    field: "0"
    position: argv
    fix_note: command
"#;

/// `async function load(q) { return { cmd: q, mode: "safe" } }` and
/// `const r = await load(input.value); child.exec(r[key])`.
fn awaited_literal(key: &str) -> FlowResult {
    let mut m = ModuleBuilder::js("app/load.js");
    let load = m.func("load", &["q"]);
    {
        let mut b = m.f(load);
        let q = b.param(0);
        let safe = b.str("safe");
        let o = b.obj(&[("cmd", q), ("mode", safe)]);
        b.ret(o);
    }
    let f = m.func("handler", &[]);
    let mut b = m.f(f);
    let i = b.global("input");
    let v = b.field(i, "value");
    let l = b.global("load");
    let p = b.call(l, &[v]);
    let r = b.await_(p);
    let x = b.field(r, key);
    let c = b.global("child");
    b.method(c, "exec", &[x]);
    run(vec![m.build()], &specs(&[JS_RETURNS]))
}

#[test]
fn a_keyed_read_of_an_awaited_result_sees_only_its_entry() {
    assert_none(&awaited_literal("mode"));
    only(&awaited_literal("cmd"), VulnClass::CommandInjection);
}

/// `function makeCommand(t) { return { argv: <vector>, cwd: "/" } }` and
/// `child.spawnVector(makeCommand(input.value).argv)`: the vector holds `t` after `"git"`, or
/// as its program.
fn returned_vector(tainted_program: bool) -> FlowResult {
    let mut m = ModuleBuilder::js("app/cmd.js");
    let make = m.func("makeCommand", &["t"]);
    {
        let mut b = m.f(make);
        let t = b.param(0);
        let argv = if tainted_program {
            let s = b.str("status");
            b.list(&[t, s])
        } else {
            let g = b.str("git");
            b.list(&[g, t])
        };
        let root = b.str("/");
        let o = b.obj(&[("argv", argv), ("cwd", root)]);
        b.ret(o);
    }
    let f = m.func("handler", &[]);
    let mut b = m.f(f);
    let i = b.global("input");
    let v = b.field(i, "value");
    let mk = b.global("makeCommand");
    let spec = b.call(mk, &[v]);
    let argv = b.field(spec, "argv");
    let c = b.global("child");
    b.method(c, "spawnVector", &[argv]);
    run(vec![m.build()], &specs(&[JS_RETURNS]))
}

#[test]
fn a_field_path_through_a_keyed_read_of_a_returned_literal_keeps_positions() {
    assert_none(&returned_vector(false));
    only(&returned_vector(true), VulnClass::CommandInjection);
}

#[test]
fn a_field_stored_into_a_returned_literal_reaches_only_its_own_read() {
    // `def build(q): d = {}; d["x"] = q; return d`, then `eval(build(q)[key])`.
    for (key, fires) in [("x", true), ("y", false)] {
        let mut m = ModuleBuilder::python("app/store.py");
        py_request(&mut m);
        let build = m.func("build", &["q"]);
        {
            let mut b = m.f(build);
            let q = b.param(0);
            let d = b.obj(&[]);
            b.store_field(d, "x", q);
            b.ret(d);
        }
        let f = m.func("view", &[]);
        {
            let mut b = m.f(f);
            let q = py_arg(&mut b);
            let bl = b.global("build");
            let r = b.call(bl, &[q]);
            let v = b.field(r, key);
            eval(&mut b, v);
        }
        let r = run(vec![m.build()], &py_specs());
        if fires {
            only(&r, VulnClass::CodeInjection);
        } else {
            assert_none(&r);
        }
    }
}

#[test]
fn a_function_returning_anything_else_keeps_whole_reads() {
    // `def build(q): return make(q)` with `make` a library call: the result is of unknown
    // shape, so every key may hold the request value.
    let mut m = ModuleBuilder::python("app/opts.py");
    py_request(&mut m);
    let build = m.func("build", &["q"]);
    {
        let mut b = m.f(build);
        let q = b.param(0);
        let mk = b.global("make");
        let r = b.call(mk, &[q]);
        b.ret(r);
    }
    let f = m.func("search", &[]);
    let mut b = m.f(f);
    let q = py_arg(&mut b);
    let bl = b.global("build");
    let opts = b.call(bl, &[q]);
    let v = b.field(opts, "limit");
    eval(&mut b, v);
    only(&run(vec![m.build()], &py_specs()), VulnClass::CodeInjection);
}

/// Mapping propagators: `get` returns the entry its constant key names, or the default; `update`
/// writes its argument into the receiver as a whole.
const PY_MAPPING: &str = r#"
pack: t-mapping
family: python
version: 1
propagators:
  - id: t.map.get
    path: "**.get"
    from: [receiver, 1, default]
    key: {arg: 0}
  - id: t.map.update
    path: "**.update"
    from: [0]
    to: receiver
"#;

/// How a lookup's key is given.
#[derive(Clone, Copy)]
enum Key<'k> {
    /// A string constant.
    Const(&'k str),
    /// A module-level name of unknown value.
    Unknown,
}

/// `<mapping>.get(<key>)`.
fn lookup(b: &mut FnBuilder<'_>, mapping: ValueId, key: Key<'_>) -> ValueId {
    let k = match key {
        Key::Const(name) => b.str(name),
        Key::Unknown => b.global("key"),
    };
    b.method(mapping, "get", &[k])
}

/// `def settings(name): return {"archive": name, "label": "export"}`, then
/// `eval(settings(<request value>).get(key))`.
fn returned_settings(key: Key<'_>) -> FlowResult {
    let mut m = ModuleBuilder::python("app/exports.py");
    py_request(&mut m);
    let settings = m.func("settings", &["name"]);
    {
        let mut b = m.f(settings);
        let name = b.param(0);
        let label = b.str("export");
        let d = b.obj(&[("archive", name), ("label", label)]);
        b.ret(d);
    }
    let f = m.func("download", &[]);
    let mut b = m.f(f);
    let q = py_arg(&mut b);
    let s = b.global("settings");
    let r = b.call(s, &[q]);
    let v = lookup(&mut b, r, key);
    eval(&mut b, v);
    run(vec![m.build()], &specs(&[PY_PACK, PY_MAPPING]))
}

#[test]
fn a_constant_key_lookup_of_a_returned_literal_sees_only_its_entry() {
    assert_none(&returned_settings(Key::Const("label")));
    let r = returned_settings(Key::Const("archive"));
    let c = only(&r, VulnClass::CodeInjection);
    // The witness runs through the helper's summary into the entry, then the lookup.
    assert!(
        c.witness
            .iter()
            .any(|s| s.note.contains("enters a parameter")),
        "{c:#?}"
    );
    assert!(
        c.witness
            .iter()
            .any(|s| s.note.contains("propagator `t.map.get`")),
        "{c:#?}"
    );
    // A key that is not a constant may name any entry.
    only(&returned_settings(Key::Unknown), VulnClass::CodeInjection);
}

/// `def show(settings): eval(settings.get(key))`, called with
/// `{"archive": <request value>, "label": "export"}`.
fn passed_settings(key: Key<'_>) -> FlowResult {
    let mut m = ModuleBuilder::python("app/exports.py");
    py_request(&mut m);
    let show = m.func("show", &["settings"]);
    {
        let mut b = m.f(show);
        let s = b.param(0);
        let v = lookup(&mut b, s, key);
        eval(&mut b, v);
    }
    let f = m.func("download", &[]);
    let mut b = m.f(f);
    let q = py_arg(&mut b);
    let label = b.str("export");
    let d = b.obj(&[("archive", q), ("label", label)]);
    let s = b.global("show");
    b.call(s, &[d]);
    run(vec![m.build()], &specs(&[PY_PACK, PY_MAPPING]))
}

#[test]
fn a_constant_key_lookup_of_a_parameter_literal_sees_only_its_entry() {
    assert_none(&passed_settings(Key::Const("label")));
    let r = passed_settings(Key::Const("archive"));
    let c = only(&r, VulnClass::CodeInjection);
    // The entry enters the function where the lookup reads it, and the step says both.
    let step = c.witness.iter().find(|s| s.kind == StepKind::Param);
    assert_eq!(
        step.map(|s| s.note.as_str()),
        Some("enters a parameter of the called function by `t.map.get`"),
        "{c:#?}"
    );
    only(&passed_settings(Key::Unknown), VulnClass::CodeInjection);
}

/// `def same(value): return value`, called as `eval(same(<request value>))`: the argument is told as
/// one that enters the function, also when the steps inside the function are left out.
#[test]
fn a_call_enters_the_function_with_and_without_the_steps_inside() {
    let mut m = ModuleBuilder::python("app/exports.py");
    py_request(&mut m);
    let same = m.func("same", &["value"]);
    {
        let mut b = m.f(same);
        let v = b.param(0);
        b.ret(v);
    }
    let f = m.func("download", &[]);
    let mut b = m.f(f);
    let q = py_arg(&mut b);
    let s = b.global("same");
    let v = b.call(s, &[q]);
    eval(&mut b, v);
    let modules = vec![m.build()];
    let entering = |max_expansion_depth: u32| {
        let bounds = WorkBounds {
            max_expansion_depth,
            ..WorkBounds::default()
        };
        let options = FlowOptions {
            bounds,
            ..FlowOptions::default()
        };
        let r = analyze(&modules, &specs(&[PY_PACK, PY_MAPPING]), &options);
        let c = only(&r, VulnClass::CodeInjection);
        let steps = c.witness.iter().filter(|s| s.kind == StepKind::Param);
        steps.map(|s| s.note.clone()).collect::<Vec<_>>()
    };
    assert_eq!(
        entering(WorkBounds::default().max_expansion_depth),
        ["enters a parameter of the called function"]
    );
    assert_eq!(
        entering(0),
        ["enters a parameter of a called function, whose summary carries it on"]
    );
}

/// What is done to a local literal `{"archive": <request value>, "label": "export"}` before
/// `eval(d.get(...))`.
#[derive(Clone, Copy)]
enum Local {
    /// Nothing; the lookup reads this key.
    Read(&'static str),
    /// The lookup reads `label` with the request value as its default.
    Default,
    /// `d.update(<request value>)` on a literal without the request value, then `label`.
    Updated,
    /// `d[key] = <request value>` with a key of unknown value, then `label`.
    ElementStore,
    /// `fill(d, <request value>)`, a function of the scan that runs `target.update(value)`,
    /// then `label`.
    Passed,
}

fn local_settings(case: Local) -> FlowResult {
    let mut m = ModuleBuilder::python("app/exports.py");
    py_request(&mut m);
    let fill = m.func("fill", &["target", "value"]);
    {
        let mut b = m.f(fill);
        let (t, v) = (b.param(0), b.param(1));
        b.method(t, "update", &[v]);
    }
    let f = m.func("download", &[]);
    let mut b = m.f(f);
    let q = py_arg(&mut b);
    let label = b.str("export");
    let tainted_archive = matches!(case, Local::Read(_));
    let archive = if tainted_archive {
        q
    } else {
        b.str("export.zip")
    };
    let d = b.obj(&[("archive", archive), ("label", label)]);
    let v = match case {
        Local::Read(key) => lookup(&mut b, d, Key::Const(key)),
        Local::Default => {
            let k = b.str("label");
            b.method(d, "get", &[k, q])
        }
        Local::Updated => {
            b.method(d, "update", &[q]);
            lookup(&mut b, d, Key::Const("label"))
        }
        Local::ElementStore => {
            let k = b.global("key");
            b.store_index(d, k, q);
            lookup(&mut b, d, Key::Const("label"))
        }
        Local::Passed => {
            let fl = b.global("fill");
            b.call(fl, &[d, q]);
            lookup(&mut b, d, Key::Const("label"))
        }
    };
    eval(&mut b, v);
    run(vec![m.build()], &specs(&[PY_PACK, PY_MAPPING]))
}

#[test]
fn a_constant_key_lookup_of_a_local_literal_sees_only_its_entry() {
    assert_none(&local_settings(Local::Read("label")));
    let r = local_settings(Local::Read("archive"));
    let c = only(&r, VulnClass::CodeInjection);
    assert!(
        c.witness
            .iter()
            .any(|s| s.note.contains("propagator `t.map.get`")),
        "{c:#?}"
    );
    // The default still flows.
    only(&local_settings(Local::Default), VulnClass::CodeInjection);
}

#[test]
fn a_constant_key_lookup_sees_what_is_written_into_the_literal_as_a_whole() {
    // A value written into the literal as a whole may be under any key: by a library call
    // (`update`), by an element store with a key that is not a constant, or by a function of
    // the scan the literal is passed to.
    for case in [Local::Updated, Local::ElementStore, Local::Passed] {
        only(&local_settings(case), VulnClass::CodeInjection);
    }
}

#[test]
fn a_spread_in_a_returned_literal_may_hold_any_key() {
    // `def build(extra): return {"mode": "safe", **extra}`: the spread may replace `mode`.
    let mut m = ModuleBuilder::python("app/opts.py");
    py_request(&mut m);
    let build = m.func("build", &["extra"]);
    {
        let mut b = m.f(build);
        let extra = b.param(0);
        let safe = b.str("safe");
        let d = b.value(ValueKind::Container {
            container: ContainerKind::Dict,
            entries: vec![
                Entry {
                    key: Some(EntryKey::Name {
                        name: "mode".into(),
                    }),
                    value: safe,
                },
                Entry {
                    key: Some(EntryKey::Spread),
                    value: extra,
                },
            ],
        });
        b.ret(d);
    }
    let f = m.func("search", &[]);
    let mut b = m.f(f);
    let q = py_arg(&mut b);
    let bl = b.global("build");
    let opts = b.call(bl, &[q]);
    let v = b.field(opts, "mode");
    eval(&mut b, v);
    only(
        &run(vec![m.build()], &specs(&[PY_PACK])),
        VulnClass::CodeInjection,
    );
}
