//! Closures and functions passed as parameters run in the call that created or passed them:
//! what one caller of a helper gives it never comes back to another caller through a closure,
//! and a function one caller passes never receives what another caller passed.

use hunterkai_core::{EdgeTier, VulnClass};
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, lit, run, specs, val};
use hunterkai_flow::{FlowCandidate, FlowOptions, FlowResult, analyze};
use hunterkai_ir::{FuncId, ParamKind, Store, StoreTarget, ValueId};

use crate::common::{
    PY_PACK, assert_none, of_class, only, py_arg, py_request, py_specs, step_symbols,
};

fn eval(b: &mut FnBuilder<'_>, x: ValueId) {
    let e = b.global("eval");
    b.call(e, &[x]);
}

/// The only code-injection candidate, which must be in function `symbol`.
fn only_in(r: &FlowResult, symbol: &str) -> FlowCandidate {
    let c = only(r, VulnClass::CodeInjection);
    assert_eq!(c.sink.symbol.as_deref(), Some(symbol), "{c:#?}");
    c
}

/// A route that calls `helper(request value, ...)` and evaluates what it returns, and one that
/// calls it with constants and evaluates that.
fn two_callers(m: &mut ModuleBuilder, helper: &str, extra: &[&str]) {
    let tainted = m.func("tainted_caller", &[]);
    {
        let mut b = m.f(tainted);
        let q = py_arg(&mut b);
        let mut args = vec![q];
        for e in extra {
            args.push(b.str(e));
        }
        let h = b.global(helper);
        let r = b.call(h, &args);
        eval(&mut b, r);
    }
    let constant = m.func("constant_caller", &[]);
    {
        let mut b = m.f(constant);
        let mut args = vec![b.str("status")];
        for e in extra {
            args.push(b.str(e));
        }
        let h = b.global(helper);
        let r = b.call(h, &args);
        eval(&mut b, r);
    }
}

/// `def tag_all(label, item)` with a nested `tag(x)` returning `label + ":" + x`, which
/// `run_tag` runs on `item`; returns what it gives.
fn tagging_helper(
    m: &mut ModuleBuilder,
    run_tag: impl FnOnce(&mut FnBuilder<'_>, ValueId, ValueId) -> ValueId,
) {
    let helper = m.func("tag_all", &["label", "item"]);
    let tag = m.nested(helper, "tag", &["x"]);
    {
        let mut b = m.f(tag);
        let x = b.param(0);
        let l = b.capture("label", Some((helper, 0)));
        let s = b.concat(&[val(l), lit(":"), val(x)]);
        b.ret(s);
    }
    let mut b = m.f(helper);
    let item = b.param(1);
    let tv = b.func_value(tag);
    let r = run_tag(&mut b, tv, item);
    b.ret(r);
}

#[test]
fn a_closure_called_in_its_helper_returns_the_data_of_that_call_only() {
    let mut m = ModuleBuilder::python("app/tags.py");
    py_request(&mut m);
    tagging_helper(&mut m, |b, tag, item| b.call(tag, &[item]));
    two_callers(&mut m, "tag_all", &["disk"]);
    let r = run(vec![m.build()], &py_specs());
    let c = only_in(&r, "app.tags.tainted_caller");
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    assert!(
        c.witness.iter().any(|s| s.note.contains("captured")),
        "{c:#?}"
    );
    let syms = step_symbols(&c);
    assert!(
        syms.contains(&"app.tags.tag_all.tag".to_string()),
        "{syms:?}"
    );
}

#[test]
fn a_closure_a_library_runs_in_its_helper_returns_the_data_of_that_call_only() {
    let mut m = ModuleBuilder::python("app/tags.py");
    py_request(&mut m);
    tagging_helper(&mut m, |b, tag, item| {
        let mapper = b.global("mapper");
        b.call(mapper, &[tag, item])
    });
    two_callers(&mut m, "tag_all", &["disk"]);
    let r = run(vec![m.build()], &py_specs());
    only_in(&r, "app.tags.tainted_caller");
}

#[test]
fn a_closure_a_callback_rule_runs_in_its_helper_returns_the_data_of_that_call_only() {
    const MAP_PACK: &str = r#"
pack: t-map
family: python
version: 1
callbacks:
  - id: t.map
    path: "**.map_each"
    callbacks: [0]
    params: []
    param_flows:
      - {from: 1, to: 0}
    returns_result: true
"#;
    let mut m = ModuleBuilder::python("app/tags.py");
    py_request(&mut m);
    tagging_helper(&mut m, |b, tag, item| {
        let it = b.global("iters");
        b.method(it, "map_each", &[tag, item])
    });
    two_callers(&mut m, "tag_all", &["disk"]);
    let r = run(vec![m.build()], &specs(&[PY_PACK, MAP_PACK]));
    let c = only_in(&r, "app.tags.tainted_caller");
    assert_eq!(c.edge_tier, EdgeTier::Strict);
}

#[test]
fn a_closure_a_helper_runs_through_a_parameter_returns_the_data_of_that_call_only() {
    let mut m = ModuleBuilder::python("app/tags.py");
    py_request(&mut m);
    let each = m.func("apply_each", &["fn", "x"]);
    {
        let mut b = m.f(each);
        let (f, x) = (b.param(0), b.param(1));
        let r = b.call(f, &[x]);
        b.ret(r);
    }
    tagging_helper(&mut m, |b, tag, item| {
        let ae = b.global("apply_each");
        b.call(ae, &[tag, item])
    });
    two_callers(&mut m, "tag_all", &["disk"]);
    let r = run(vec![m.build()], &py_specs());
    only_in(&r, "app.tags.tainted_caller");
}

#[test]
fn callbacks_nested_in_callbacks_return_the_data_of_their_call() {
    // `def wrap_all(prefix, x)`: an outer closure runs an inner closure capturing `prefix`
    // through a library call, and `wrap_all` runs the outer one the same way.
    let mut m = ModuleBuilder::python("app/wrap.py");
    py_request(&mut m);
    let helper = m.func("wrap_all", &["prefix", "x"]);
    let outer = m.nested(helper, "outer", &["y"]);
    let inner = m.nested(outer, "inner", &["z"]);
    {
        let mut b = m.f(inner);
        let z = b.param(0);
        let p = b.capture("prefix", Some((helper, 0)));
        let s = b.concat(&[val(p), val(z)]);
        b.ret(s);
    }
    {
        let mut b = m.f(outer);
        let y = b.param(0);
        let iv = b.func_value(inner);
        let mapper = b.global("mapper");
        let r = b.call(mapper, &[iv, y]);
        b.ret(r);
    }
    {
        let mut b = m.f(helper);
        let x = b.param(1);
        let ov = b.func_value(outer);
        let mapper = b.global("mapper");
        let r = b.call(mapper, &[ov, x]);
        b.ret(r);
    }
    two_callers(&mut m, "wrap_all", &["disk"]);
    let r = run(vec![m.build()], &py_specs());
    only_in(&r, "app.wrap.tainted_caller");
}

/// `def make_fmt(prefix)` returning a nested `fmt(x)` that returns `prefix + x`.
fn formatter_factory(m: &mut ModuleBuilder) {
    let factory = m.func("make_fmt", &["prefix"]);
    let fmt = m.nested(factory, "fmt", &["x"]);
    {
        let mut b = m.f(fmt);
        let x = b.param(0);
        let p = b.capture("prefix", Some((factory, 0)));
        let s = b.concat(&[val(p), val(x)]);
        b.ret(s);
    }
    let mut b = m.f(factory);
    let fv = b.func_value(fmt);
    b.ret(fv);
}

#[test]
fn a_closure_a_factory_returns_gives_back_the_data_of_the_call_that_made_it() {
    let mut m = ModuleBuilder::python("app/fmt.py");
    py_request(&mut m);
    formatter_factory(&mut m);
    for (name, tainted) in [("tainted_caller", true), ("constant_caller", false)] {
        let f = m.func(name, &[]);
        let mut b = m.f(f);
        let p = if tainted { py_arg(&mut b) } else { b.str("id") };
        let mf = b.global("make_fmt");
        let fmt = b.call(mf, &[p]);
        let x = b.str("x");
        let out = b.call(fmt, &[x]);
        eval(&mut b, out);
    }
    let r = run(vec![m.build()], &py_specs());
    only_in(&r, "app.fmt.tainted_caller");
}

#[test]
fn a_sink_inside_a_closure_sees_the_data_its_creator_was_given() {
    // `def run_later(cmd)`: a nested `job()` evaluates `cmd` and is handed to a library.
    let mut m = ModuleBuilder::python("app/jobs.py");
    py_request(&mut m);
    let helper = m.func("run_later", &["cmd"]);
    let job = m.nested(helper, "job", &[]);
    {
        let mut b = m.f(job);
        let c = b.capture("cmd", Some((helper, 0)));
        eval(&mut b, c);
    }
    {
        let mut b = m.f(helper);
        let jv = b.func_value(job);
        let sched = b.global("schedule");
        b.call(sched, &[jv]);
    }
    let f = m.func("route", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let rl = b.global("run_later");
        b.call(rl, &[q]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only_in(&r, "app.jobs.run_later.job");
    assert!(
        c.witness.iter().any(|s| s.note.contains("captured")),
        "{c:#?}"
    );
}

#[test]
fn a_closure_kept_in_a_module_level_name_reads_its_captures_from_any_call() {
    // `def register(prefix)` stores a nested `fmt(x)` in a module-level registry; another
    // function runs it later. The closure may outlive the call that made it, so it keeps the
    // context-free flow.
    let mut m = ModuleBuilder::python("app/registry.py");
    py_request(&mut m);
    {
        let mut b = m.body();
        let reg = b.obj(&[]);
        m.bind_value("REGISTRY", reg);
    }
    let register = m.func("register", &["prefix"]);
    let fmt = m.nested(register, "fmt", &["x"]);
    {
        let mut b = m.f(fmt);
        let x = b.param(0);
        let p = b.capture("prefix", Some((register, 0)));
        let s = b.concat(&[val(p), val(x)]);
        b.ret(s);
    }
    {
        let mut b = m.f(register);
        let fv = b.func_value(fmt);
        let reg = b.global("REGISTRY");
        b.store_field(reg, "fmt", fv);
    }
    let setup = m.func("setup", &[]);
    {
        let mut b = m.f(setup);
        let q = py_arg(&mut b);
        let rg = b.global("register");
        b.call(rg, &[q]);
    }
    let render = m.func("render", &[]);
    {
        let mut b = m.f(render);
        let reg = b.global("REGISTRY");
        let fmt = b.field(reg, "fmt");
        let x = b.str("x");
        let out = b.call(fmt, &[x]);
        eval(&mut b, out);
    }
    let r = run(vec![m.build()], &py_specs());
    only_in(&r, "app.registry.render");
}

#[test]
fn a_closure_assigning_a_captured_variable_reaches_the_enclosing_function() {
    // `def collect()`: `acc = ""`, a nested `add(x)` does `nonlocal acc; acc = acc + x`, then
    // `collect` evaluates `acc` after calling `add(request value)`.
    let mut m = ModuleBuilder::python("app/acc.py");
    py_request(&mut m);
    let collect = m.func("collect", &[]);
    let add = m.nested(collect, "add", &["x"]);
    let acc = {
        let mut b = m.f(collect);
        b.str("")
    };
    let joined = {
        let mut b = m.f(add);
        let x = b.param(0);
        let a = b.capture("acc", Some((collect, acc)));
        b.concat(&[val(a), val(x)])
    };
    {
        let mut b = m.f(collect);
        let q = py_arg(&mut b);
        let av = b.func_value(add);
        b.call(av, &[q]);
        eval(&mut b, acc);
    }
    let mut module = m.build();
    let span = module.functions[add as usize].span;
    module.functions[add as usize].stores.push(Store {
        target: StoreTarget::Capture { capture: 0 },
        value: joined,
        augmented: false,
        span,
    });
    let r = run(vec![module], &py_specs());
    only_in(&r, "app.acc.collect");
}

/// `def apply(fn, x): return fn(x)`.
fn apply_helper(m: &mut ModuleBuilder) -> FuncId {
    let apply = m.func("apply", &["fn", "x"]);
    let mut b = m.f(apply);
    let (f, x) = (b.param(0), b.param(1));
    let r = b.call(f, &[x]);
    b.ret(r);
    apply
}

/// `def harmless(v): return v` and `def shell(v): eval(v)`.
fn handlers(m: &mut ModuleBuilder) {
    let harmless = m.func("harmless", &["v"]);
    {
        let mut b = m.f(harmless);
        let v = b.param(0);
        b.ret(v);
    }
    let shell = m.func("shell", &["v"]);
    let mut b = m.f(shell);
    let v = b.param(0);
    eval(&mut b, v);
}

/// One caller passes `harmless` with request data to `helper`, another `shell` with a
/// constant (or with request data when `shell_tainted`).
fn passing_callers(m: &mut ModuleBuilder, helper: &str, shell_tainted: bool) {
    let a = m.func("names", &[]);
    {
        let mut b = m.f(a);
        let q = py_arg(&mut b);
        let (h, f) = (b.global(helper), b.global("harmless"));
        b.call(h, &[f, q]);
    }
    let c = m.func("broadcast", &[]);
    let mut b = m.f(c);
    let v = if shell_tainted {
        py_arg(&mut b)
    } else {
        b.str("uptime")
    };
    let (h, f) = (b.global(helper), b.global("shell"));
    b.call(h, &[f, v]);
}

#[test]
fn a_function_one_caller_passes_never_receives_what_another_caller_passed() {
    let mut m = ModuleBuilder::python("app/hof.py");
    py_request(&mut m);
    apply_helper(&mut m);
    handlers(&mut m);
    passing_callers(&mut m, "apply", false);
    assert_none(&run(vec![m.build()], &py_specs()));
}

#[test]
fn a_function_receives_what_its_own_caller_passed_along_with_it() {
    let mut m = ModuleBuilder::python("app/hof.py");
    py_request(&mut m);
    apply_helper(&mut m);
    handlers(&mut m);
    passing_callers(&mut m, "apply", true);
    let r = run(vec![m.build()], &py_specs());
    let c = only_in(&r, "app.hof.shell");
    assert_eq!(c.source.symbol.as_deref(), Some("app.hof.broadcast"));
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    let syms = step_symbols(&c);
    assert!(syms.contains(&"app.hof.apply".to_string()), "{syms:?}");
}

#[test]
fn a_parameter_passed_on_keeps_each_callers_functions_apart() {
    // `def outer(fn, x): return apply(fn, x)`.
    for tainted in [false, true] {
        let mut m = ModuleBuilder::python("app/hof.py");
        py_request(&mut m);
        apply_helper(&mut m);
        handlers(&mut m);
        let outer = m.func("outer", &["fn", "x"]);
        {
            let mut b = m.f(outer);
            let (f, x) = (b.param(0), b.param(1));
            let ap = b.global("apply");
            let r = b.call(ap, &[f, x]);
            b.ret(r);
        }
        passing_callers(&mut m, "outer", tainted);
        let r = run(vec![m.build()], &py_specs());
        if tainted {
            only_in(&r, "app.hof.shell");
        } else {
            assert_none(&r);
        }
    }
}

#[test]
fn a_parameter_a_library_runs_keeps_each_callers_functions_apart() {
    // `def each(fn, x): return mapper(fn, x)`, where `mapper` is a library call.
    for tainted in [false, true] {
        let mut m = ModuleBuilder::python("app/hof.py");
        py_request(&mut m);
        let each = m.func("each", &["fn", "x"]);
        {
            let mut b = m.f(each);
            let (f, x) = (b.param(0), b.param(1));
            let mp = b.global("mapper");
            let r = b.call(mp, &[f, x]);
            b.ret(r);
        }
        handlers(&mut m);
        passing_callers(&mut m, "each", tainted);
        let r = run(vec![m.build()], &py_specs());
        if tainted {
            let c = only_in(&r, "app.hof.shell");
            assert_eq!(c.edge_tier, EdgeTier::Unknown);
        } else {
            assert_none(&r);
        }
    }
}

#[test]
fn what_a_passed_function_returns_goes_back_to_the_caller_that_passed_it() {
    // `def run_task(task): return task()`; one route passes a function reading the request,
    // the other a function returning a constant, and each evaluates what `run_task` returns.
    let mut m = ModuleBuilder::python("app/tasks.py");
    py_request(&mut m);
    let run_task = m.func("run_task", &["task"]);
    {
        let mut b = m.f(run_task);
        let t = b.param(0);
        let r = b.call(t, &[]);
        b.ret(r);
    }
    let reader = m.func("reader", &[]);
    {
        let mut b = m.f(reader);
        let q = py_arg(&mut b);
        b.ret(q);
    }
    let constant = m.func("constant", &[]);
    {
        let mut b = m.f(constant);
        let c = b.str("localhost");
        b.ret(c);
    }
    for (name, task) in [("lookup", "reader"), ("health", "constant")] {
        let f = m.func(name, &[]);
        let mut b = m.f(f);
        let (rt, t) = (b.global("run_task"), b.global(task));
        let out = b.call(rt, &[t]);
        eval(&mut b, out);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only_in(&r, "app.tasks.lookup");
    let syms = step_symbols(&c);
    assert!(syms.contains(&"app.tasks.run_task".to_string()), "{syms:?}");
}

#[test]
fn a_parameter_a_library_also_fills_keeps_the_context_free_flows() {
    // `handle(fn, x)` is called by a route and also handed to a library, which fills its
    // parameters with values HunterKai cannot tie to a call site: every flow stays.
    let mut m = ModuleBuilder::python("app/hof.py");
    py_request(&mut m);
    let handle = m.func("handle", &["fn", "x"]);
    {
        let mut b = m.f(handle);
        let (f, x) = (b.param(0), b.param(1));
        b.call(f, &[x]);
    }
    handlers(&mut m);
    let route = m.func("names", &[]);
    {
        let mut b = m.f(route);
        let q = py_arg(&mut b);
        let (h, f) = (b.global("handle"), b.global("harmless"));
        b.call(h, &[f, q]);
        let reg = b.global("register");
        let c = b.str("const");
        b.call(reg, &[h, c]);
    }
    let other = m.func("broadcast", &[]);
    {
        let mut b = m.f(other);
        let c = b.str("uptime");
        let (h, f) = (b.global("handle"), b.global("shell"));
        b.call(h, &[f, c]);
    }
    let r = run(vec![m.build()], &py_specs());
    assert_eq!(of_class(&r, VulnClass::CodeInjection).len(), 1, "{r:#?}");
}

#[test]
fn a_parameter_given_more_functions_than_the_bound_keeps_the_context_free_flows() {
    // One caller passes a choice of 17 functions (binding keeps them all here): past the
    // bound, every caller's data may reach every function again (coarser, never fewer flows).
    let mut m = ModuleBuilder::python("app/hof.py");
    py_request(&mut m);
    apply_helper(&mut m);
    handlers(&mut m);
    let mut fs: Vec<FuncId> = Vec::new();
    for i in 0..16 {
        let f = m.func(&format!("noop{i}"), &["v"]);
        let mut b = m.f(f);
        let v = b.param(0);
        b.ret(v);
        fs.push(f);
    }
    let a = m.func("names", &[]);
    {
        let mut b = m.f(a);
        let q = py_arg(&mut b);
        let (h, f) = (b.global("apply"), b.global("harmless"));
        b.call(h, &[f, q]);
    }
    let c = m.func("broadcast", &[]);
    {
        let mut b = m.f(c);
        let mut choices: Vec<ValueId> = fs.iter().map(|&f| b.func_value(f)).collect();
        choices.push(b.global("shell"));
        let any = b.phi(&choices);
        let v = b.str("uptime");
        let h = b.global("apply");
        b.call(h, &[any, v]);
    }
    let mut opts = FlowOptions::default();
    opts.bounds.max_paths_per_value = 32;
    let r = analyze(&[m.build()], &py_specs(), &opts);
    let c = only_in(&r, "app.hof.shell");
    assert_eq!(c.source.symbol.as_deref(), Some("app.hof.names"));
}

#[test]
fn a_closure_with_more_captures_than_the_bound_keeps_its_flows() {
    // `def wide(p0, ..., p69)`: a nested function returns the sum of all of them, past the
    // capture-port bound; it reads its captures context-free, so the flow stays.
    let mut m = ModuleBuilder::python("app/wide.py");
    py_request(&mut m);
    let names: Vec<String> = (0..70).map(|i| format!("p{i}")).collect();
    let params: Vec<&str> = names.iter().map(String::as_str).collect();
    let wide = m.func("wide", &params);
    let inner = m.nested(wide, "inner", &[]);
    {
        let mut b = m.f(inner);
        let parts: Vec<_> = (0..70u32)
            .map(|i| {
                let c = b.capture(&format!("p{i}"), Some((wide, i)));
                val(c)
            })
            .collect();
        let s = b.concat(&parts);
        b.ret(s);
    }
    {
        let mut b = m.f(wide);
        let iv = b.func_value(inner);
        let r = b.call(iv, &[]);
        b.ret(r);
    }
    let f = m.func("route", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let mut args = vec![q];
        for _ in 1..70 {
            args.push(b.str("x"));
        }
        let w = b.global("wide");
        let r = b.call(w, &args);
        eval(&mut b, r);
    }
    let r = run(vec![m.build()], &py_specs());
    only_in(&r, "app.wide.route");
}

#[test]
fn closures_nested_deeper_than_the_bound_keep_their_flows() {
    // A closure 80 levels inside the function whose parameter it captures, each level calling
    // the next: past the nesting bound the capture is read context-free, and the flow stays.
    let mut m = ModuleBuilder::python("app/deep.py");
    py_request(&mut m);
    let top = m.func("top", &["p"]);
    let mut chain = vec![top];
    for i in 0..80 {
        let parent = *chain.last().unwrap_or(&top);
        chain.push(m.nested(parent, &format!("level{i}"), &[]));
    }
    let innermost = *chain.last().unwrap_or(&top);
    {
        let mut b = m.f(innermost);
        let c = b.capture("p", Some((top, 0)));
        b.ret(c);
    }
    for pair in chain.windows(2).rev() {
        let (outer, inner) = (pair[0], pair[1]);
        if outer == innermost {
            continue;
        }
        let mut b = m.f(outer);
        let iv = b.func_value(inner);
        let r = b.call(iv, &[]);
        b.ret(r);
    }
    let f = m.func("route", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let t = b.global("top");
        let r = b.call(t, &[q]);
        eval(&mut b, r);
    }
    let r = run(vec![m.build()], &py_specs());
    only_in(&r, "app.deep.route");
}

#[test]
fn recursive_closures_and_parameters_passed_to_themselves_settle() {
    // `def walk(fn, x)` passes `fn` to itself and calls it; a closure in `outer` calls itself.
    let mut m = ModuleBuilder::python("app/rec.py");
    py_request(&mut m);
    let walk = m.func("walk", &["fn", "x"]);
    {
        let mut b = m.f(walk);
        let (f, x) = (b.param(0), b.param(1));
        let w = b.global("walk");
        b.call(w, &[f, x]);
        let r = b.call(f, &[x]);
        b.ret(r);
    }
    let outer = m.func("outer", &["p"]);
    let again = m.nested(outer, "again", &["y"]);
    {
        let mut b = m.f(again);
        let y = b.param(0);
        let p = b.capture("p", Some((outer, 0)));
        let me = b.capture("again", Some((outer, 1)));
        let r = b.call(me, &[y]);
        let s = b.concat(&[val(p), val(r)]);
        b.ret(s);
    }
    {
        let mut b = m.f(outer);
        let av = b.func_value(again);
        let x = b.str("x");
        let w = b.global("walk");
        let r = b.call(w, &[av, x]);
        b.ret(r);
    }
    let f = m.func("route", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let o = b.global("outer");
        let r = b.call(o, &[q]);
        eval(&mut b, r);
    }
    let r = run(vec![m.build()], &py_specs());
    assert!(!r.is_capped(), "{:?}", r.capped);
    only_in(&r, "app.rec.route");
}

/// A JavaScript pack: a request value and a shell sink.
const JS_SHELL: &str = r#"
pack: t-shell
family: js
version: 1
sources:
  - id: t.shell.input
    path: input.value
sinks:
  - id: t.shell.exec
    path: child.exec
    class: command-injection
    fix_note: command
"#;

/// The only command-injection candidate, which must be in function `symbol`.
fn only_command_in(r: &FlowResult, symbol: &str) -> FlowCandidate {
    let c = only(r, VulnClass::CommandInjection);
    assert_eq!(c.sink.symbol.as_deref(), Some(symbol), "{c:#?}");
    c
}

/// `class Task: def __init__(self, action, payload): self.code = action(payload)`,
/// `def shell(v): eval(v)`, and `Task(shell, <value>)` with a request value or a constant.
fn python_task(tainted: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/tasks.py");
    py_request(&mut m);
    let task = m.class("Task", &[]);
    let init = m.method(task, "__init__", &["action", "payload"]);
    {
        let mut b = m.f(init);
        let (s, action, payload) = (b.param(0), b.param(1), b.param(2));
        let r = b.call(action, &[payload]);
        b.store_field(s, "code", r);
    }
    handlers(&mut m);
    let route = m.func("route", &[]);
    {
        let mut b = m.f(route);
        let v = if tainted {
            py_arg(&mut b)
        } else {
            b.str("uptime")
        };
        let (t, f) = (b.global("Task"), b.global("shell"));
        b.call(t, &[f, v]);
    }
    run(vec![m.build()], &py_specs())
}

#[test]
fn a_function_a_constructor_runs_receives_what_the_caller_passed_with_it() {
    assert_none(&python_task(false));
    let r = python_task(true);
    let c = only_in(&r, "app.tasks.shell");
    assert_eq!(c.source.symbol.as_deref(), Some("app.tasks.route"));
}

/// `class Job { constructor(action, arg) { this.out = action(arg); } }`,
/// `function runShell(cmd) { child.exec(cmd) }`, and `new Job(runShell, <value>)`.
fn js_job(tainted: bool) -> FlowResult {
    let mut m = ModuleBuilder::js("app/jobs.js");
    let job = m.class("Job", &[]);
    let ctor = m.method(job, "constructor", &["action", "arg"]);
    {
        let mut b = m.f(ctor);
        let (action, arg) = (b.param(0), b.param(1));
        let r = b.call(action, &[arg]);
        let this = b.this();
        b.store_field(this, "out", r);
    }
    let shell = m.func("runShell", &["cmd"]);
    {
        let mut b = m.f(shell);
        let cmd = b.param(0);
        let c = b.global("child");
        b.method(c, "exec", &[cmd]);
    }
    let handler = m.func("handler", &[]);
    {
        let mut b = m.f(handler);
        let v = if tainted {
            let i = b.global("input");
            b.field(i, "value")
        } else {
            b.str("uptime")
        };
        let (cls, f) = (b.global("Job"), b.global("runShell"));
        b.new_obj(cls, &[f, v]);
    }
    run(vec![m.build()], &specs(&[JS_SHELL]))
}

#[test]
fn a_function_a_javascript_constructor_runs_receives_what_the_caller_passed_with_it() {
    assert_none(&js_job(false));
    only_command_in(&js_job(true), "app/jobs:runShell");
}

/// `class Job: def __init__(self, action): self.out = action()` and
/// `def lookup(host): job = Job(<lambda returning host>); eval(job.out)`, called with a
/// request value or a constant.
fn closure_run_by_a_constructor(tainted: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/jobs.py");
    py_request(&mut m);
    let job = m.class("Job", &[]);
    let init = m.method(job, "__init__", &["action"]);
    {
        let mut b = m.f(init);
        let (s, action) = (b.param(0), b.param(1));
        let r = b.call(action, &[]);
        b.store_field(s, "out", r);
    }
    let lookup = m.func("lookup", &["host"]);
    let host = m.f(lookup).param(0);
    let (lambda, lv) = m.arrow(lookup, &[]);
    {
        let mut b = m.f(lambda);
        let h = b.capture("host", Some((lookup, host)));
        let s = b.concat(&[lit("nslookup "), val(h)]);
        b.ret(s);
    }
    {
        let mut b = m.f(lookup);
        let cls = b.global("Job");
        let j = b.call(cls, &[lv]);
        let out = b.field(j, "out");
        eval(&mut b, out);
    }
    let route = m.func("route", &[]);
    {
        let mut b = m.f(route);
        let v = if tainted {
            py_arg(&mut b)
        } else {
            b.str("localhost")
        };
        let l = b.global("lookup");
        b.call(l, &[v]);
    }
    run(vec![m.build()], &py_specs())
}

#[test]
fn a_closure_a_constructor_runs_returns_what_its_creator_was_given() {
    assert_none(&closure_run_by_a_constructor(false));
    only_in(&closure_run_by_a_constructor(true), "app.jobs.lookup");
}

/// `function withRetry(opts) { return opts.task(); }` and
/// `function lookupCommand(host) { return withRetry({ task: () => "nslookup " + host }); }`,
/// then `child.exec(lookupCommand(<value>))`.
fn js_object_literal_task(tainted: bool) -> FlowResult {
    let mut m = ModuleBuilder::js("app/retry.js");
    let retry = m.func("withRetry", &["opts"]);
    {
        let mut b = m.f(retry);
        let opts = b.param(0);
        let t = b.field(opts, "task");
        let r = b.call(t, &[]);
        b.ret(r);
    }
    let lookup = m.func("lookupCommand", &["host"]);
    let host = m.f(lookup).param(0);
    let (arrow, av) = m.arrow(lookup, &[]);
    {
        let mut b = m.f(arrow);
        let h = b.capture("host", Some((lookup, host)));
        let s = b.concat(&[lit("nslookup "), val(h)]);
        b.ret(s);
    }
    {
        let mut b = m.f(lookup);
        let o = b.obj(&[("task", av)]);
        let wr = b.global("withRetry");
        let r = b.call(wr, &[o]);
        b.ret(r);
    }
    let handler = m.func("handler", &[]);
    {
        let mut b = m.f(handler);
        let v = if tainted {
            let i = b.global("input");
            b.field(i, "value")
        } else {
            b.str("localhost")
        };
        let lc = b.global("lookupCommand");
        let cmd = b.call(lc, &[v]);
        let c = b.global("child");
        b.method(c, "exec", &[cmd]);
    }
    run(vec![m.build()], &specs(&[JS_SHELL]))
}

#[test]
fn a_closure_in_an_object_literal_a_helper_runs_returns_what_its_creator_was_given() {
    assert_none(&js_object_literal_task(false));
    only_command_in(&js_object_literal_task(true), "app/retry:handler");
}

/// `def with_retry(opts): return opts["task"]()` and
/// `def lookup_command(host): return with_retry({"task": <lambda returning host>})`, then
/// `eval(lookup_command(<value>))`.
fn python_dict_task(tainted: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/retry.py");
    py_request(&mut m);
    let retry = m.func("with_retry", &["opts"]);
    {
        let mut b = m.f(retry);
        let opts = b.param(0);
        let t = b.field(opts, "task");
        let r = b.call(t, &[]);
        b.ret(r);
    }
    let lookup = m.func("lookup_command", &["host"]);
    let host = m.f(lookup).param(0);
    let (lambda, lv) = m.arrow(lookup, &[]);
    {
        let mut b = m.f(lambda);
        let h = b.capture("host", Some((lookup, host)));
        let s = b.concat(&[lit("nslookup "), val(h)]);
        b.ret(s);
    }
    {
        let mut b = m.f(lookup);
        let o = b.obj(&[("task", lv)]);
        let wr = b.global("with_retry");
        let r = b.call(wr, &[o]);
        b.ret(r);
    }
    let route = m.func("route", &[]);
    {
        let mut b = m.f(route);
        let v = if tainted {
            py_arg(&mut b)
        } else {
            b.str("localhost")
        };
        let lc = b.global("lookup_command");
        let cmd = b.call(lc, &[v]);
        eval(&mut b, cmd);
    }
    run(vec![m.build()], &py_specs())
}

#[test]
fn a_closure_in_a_dict_a_helper_runs_returns_what_its_creator_was_given() {
    assert_none(&python_dict_task(false));
    only_in(&python_dict_task(true), "app.retry.route");
}

/// `def run(action): eval(action())` and `def lookup(host)` passing a nested `job()` returning
/// `host` to it.
fn helper_evaluating_what_it_runs(tainted: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/hof.py");
    py_request(&mut m);
    let runner = m.func("run", &["action"]);
    {
        let mut b = m.f(runner);
        let a = b.param(0);
        let r = b.call(a, &[]);
        eval(&mut b, r);
    }
    let lookup = m.func("lookup", &["host"]);
    let host = m.f(lookup).param(0);
    let job = m.nested(lookup, "job", &[]);
    {
        let mut b = m.f(job);
        let h = b.capture("host", Some((lookup, host)));
        b.ret(h);
    }
    {
        let mut b = m.f(lookup);
        let jv = b.func_value(job);
        let r = b.global("run");
        b.call(r, &[jv]);
    }
    let route = m.func("route", &[]);
    {
        let mut b = m.f(route);
        let v = if tainted {
            py_arg(&mut b)
        } else {
            b.str("localhost")
        };
        let l = b.global("lookup");
        b.call(l, &[v]);
    }
    run(vec![m.build()], &py_specs())
}

#[test]
fn a_sink_on_what_a_helper_runs_through_a_parameter_sees_the_closures_captures() {
    assert_none(&helper_evaluating_what_it_runs(false));
    only_in(&helper_evaluating_what_it_runs(true), "app.hof.run");
}

/// `def last_item(items)`: `found = None`, a nested `visit(item)` doing `nonlocal found;
/// found = item` and a nested `report()` returning `found`; it calls `visit` on an element of
/// `items` and returns `report()`. The route evaluates what it returns.
fn last_item(tainted: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/items.py");
    py_request(&mut m);
    let outer = m.func("last_item", &["items"]);
    let visit = m.nested(outer, "visit", &["item"]);
    let report = m.nested(outer, "report", &[]);
    let found = {
        let mut b = m.f(outer);
        b.null()
    };
    {
        let mut b = m.f(visit);
        b.capture("found", Some((outer, found)));
    }
    {
        let mut b = m.f(report);
        let f = b.capture("found", Some((outer, found)));
        b.ret(f);
    }
    {
        let mut b = m.f(outer);
        let items = b.param(0);
        let it = b.iter(items);
        let vv = b.func_value(visit);
        b.call(vv, &[it]);
        let rv = b.func_value(report);
        let r = b.call(rv, &[]);
        b.ret(r);
    }
    let route = m.func("route", &[]);
    {
        let mut b = m.f(route);
        let v = if tainted { py_arg(&mut b) } else { b.str("x") };
        let li = b.global("last_item");
        let r = b.call(li, &[v]);
        eval(&mut b, r);
    }
    let mut module = m.build();
    let f = &mut module.functions[visit as usize];
    let (item, span) = (f.params[0].value, f.span);
    f.stores.push(Store {
        target: StoreTarget::Capture { capture: 0 },
        value: item,
        augmented: false,
        span,
    });
    run(vec![module], &py_specs())
}

#[test]
fn what_a_closure_writes_to_a_captured_variable_returns_through_a_sibling_closure() {
    assert_none(&last_item(false));
    only_in(&last_item(true), "app.items.route");
}

/// How `with_credential` runs its nested `attempt()`.
#[derive(Clone, Copy, Debug)]
enum AttemptRun {
    /// `return attempt()`.
    Direct,
    /// `return guarded(attempt)`, a library call.
    Library,
    /// `return run_now(attempt)`, with `def run_now(fn): return fn()`.
    Helper,
    /// `r = attempt(); audit(r); return r`: what it returns also reaches another call.
    Shared,
}

/// `def with_credential(credential, action)` with a nested `attempt()` returning
/// `action(credential)`, which it runs as `how` says, and `def sync(source)` with a nested
/// `compose(credential)` returning `"rsync " + source + " " + credential`, which `sync` runs
/// directly (`compose("preview")`) and passes to `with_credential`, returning what that gives.
/// One route evaluates `sync(<request value>)`, another `sync("status")`.
fn sync_with_credential(how: AttemptRun) -> FlowResult {
    let mut m = ModuleBuilder::python("app/backups.py");
    py_request(&mut m);
    let run_now = m.func("run_now", &["fn"]);
    {
        let mut b = m.f(run_now);
        let f = b.param(0);
        let r = b.call(f, &[]);
        b.ret(r);
    }
    let with_credential = m.func("with_credential", &["credential", "action"]);
    let attempt = m.nested(with_credential, "attempt", &[]);
    {
        let mut b = m.f(attempt);
        let action = b.capture("action", Some((with_credential, 1)));
        let credential = b.capture("credential", Some((with_credential, 0)));
        let r = b.call(action, &[credential]);
        b.ret(r);
    }
    {
        let mut b = m.f(with_credential);
        let av = b.func_value(attempt);
        let r = match how {
            AttemptRun::Direct => b.call(av, &[]),
            AttemptRun::Library => {
                let g = b.global("guarded");
                b.call(g, &[av])
            }
            AttemptRun::Helper => {
                let rn = b.global("run_now");
                b.call(rn, &[av])
            }
            AttemptRun::Shared => {
                let r = b.call(av, &[]);
                let audit = b.global("audit");
                b.call(audit, &[r]);
                r
            }
        };
        b.ret(r);
    }
    let sync = m.func("sync", &["source"]);
    let compose = m.nested(sync, "compose", &["credential"]);
    {
        let mut b = m.f(compose);
        let credential = b.param(0);
        let source = b.capture("source", Some((sync, 0)));
        let s = b.concat(&[lit("rsync "), val(source), lit(" "), val(credential)]);
        b.ret(s);
    }
    {
        let mut b = m.f(sync);
        let cv = b.func_value(compose);
        let preview = b.str("preview");
        b.call(cv, &[preview]);
        let wc = b.global("with_credential");
        let key = b.str("key");
        let r = b.call(wc, &[key, cv]);
        b.ret(r);
    }
    two_callers(&mut m, "sync", &[]);
    run(vec![m.build()], &py_specs())
}

#[test]
fn a_closure_run_through_a_captured_parameter_returns_the_data_of_that_call_only() {
    // `compose` runs in the call of `sync` that made it, directly and through
    // `with_credential`'s nested `attempt`, whatever runs `attempt` there: each route gets back
    // only its own data.
    for how in [AttemptRun::Direct, AttemptRun::Library, AttemptRun::Helper] {
        let r = sync_with_credential(how);
        let found = of_class(&r, VulnClass::CodeInjection);
        let symbols: Vec<_> = found.iter().map(|c| c.sink.symbol.clone()).collect();
        assert_eq!(found.len(), 1, "{how:?}: {symbols:?}");
        let c = only_in(&r, "app.backups.tainted_caller");
        // A run through a call HunterKai could not resolve is never a proved edge.
        let tier = match how {
            AttemptRun::Library => EdgeTier::Unknown,
            _ => EdgeTier::Strict,
        };
        assert_eq!(c.edge_tier, tier, "{how:?}: {c:#?}");
    }
}

#[test]
fn a_captured_parameter_run_whose_result_goes_elsewhere_reads_captures_from_any_call() {
    // What `attempt` returns also reaches another call in `with_credential`, which a summary
    // does not carry back: `compose` reads its captures context-free, and both routes get the
    // request value (coarser, never fewer flows).
    let r = sync_with_credential(AttemptRun::Shared);
    assert_eq!(of_class(&r, VulnClass::CodeInjection).len(), 2, "{r:#?}");
}

/// How a method of `class Probe` is handed to the library call `lib`.
#[derive(Clone, Copy, Debug)]
enum Handed {
    /// `lib(probe.check, <request value>)`, read through the module-level instance `probe`.
    Bound,
    /// `lib(Probe.check, probe, <request value>)`, read through the class.
    ThroughClass,
    /// `lib(Probe.make, <request value>)`, a class method read through the class.
    ClassMethod,
}

/// `class Probe` with a field `base`, a method `check(self, url)` and a class method
/// `make(cls, url)`, each evaluating the field of its receiver (`read_receiver`) or `url`; a
/// module-level `probe = Probe()`; and a route handing one of them to `lib` as `handed` says.
fn handed_method(handed: Handed, read_receiver: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/probe.py");
    py_request(&mut m);
    let probe_class = m.class("Probe", &[]);
    m.class_field(probe_class, "base", None, None);
    let check = m.method(probe_class, "check", &["url"]);
    let make = m.method_kind(
        probe_class,
        "make",
        &["url"],
        hunterkai_ir::FunctionKind::ClassMethod,
    );
    for f in [check, make] {
        let mut b = m.f(f);
        let x = if read_receiver {
            let s = b.param(0);
            b.field(s, "base")
        } else {
            b.param(1)
        };
        eval(&mut b, x);
    }
    let mut b = m.body();
    let c = b.global("Probe");
    let instance = b.call(c, &[]);
    m.bind_value("probe", instance);
    let route = m.func("route", &[]);
    let mut b = m.f(route);
    let q = py_arg(&mut b);
    let lib = b.global("lib");
    match handed {
        Handed::Bound => {
            let p = b.global("probe");
            let f = b.field(p, "check");
            b.call(lib, &[f, q]);
        }
        Handed::ThroughClass => {
            let c = b.global("Probe");
            let f = b.field(c, "check");
            let p = b.global("probe");
            b.call(lib, &[f, p, q]);
        }
        Handed::ClassMethod => {
            let c = b.global("Probe");
            let f = b.field(c, "make");
            b.call(lib, &[f, q]);
        }
    }
    run(vec![m.build()], &py_specs())
}

#[test]
fn a_bound_methods_receiver_is_not_given_the_arguments_of_the_call_that_runs_it() {
    // Reading `probe.check` binds `self`, and any read of a class method binds `cls`: the
    // library call fills only the other parameters.
    for handed in [Handed::Bound, Handed::ClassMethod] {
        assert_none(&handed_method(handed, true));
        let r = handed_method(handed, false);
        assert_eq!(
            of_class(&r, VulnClass::CodeInjection).len(),
            1,
            "{handed:?}: {r:#?}"
        );
    }
}

#[test]
fn a_method_read_through_its_class_takes_its_receiver_from_the_call() {
    // `Probe.check` is a plain function: the call may pass anything as `self`.
    let r = handed_method(Handed::ThroughClass, true);
    assert_eq!(of_class(&r, VulnClass::CodeInjection).len(), 1, "{r:#?}");
}

/// How a route gives the request value to the library call that runs `run_tool`.
#[derive(Clone, Copy, Debug)]
enum Given {
    /// `lib(run_tool, <request value>)`.
    Position,
    /// `lib(run_tool, "git", <keyword>=<request value>)`.
    Keyword(&'static str),
    /// `lib(run_tool, (), {<key>: <request value>})`: a mapping given by position, which a
    /// library may pass on as keyword arguments (`pool.apply_async(fn, args, kwds)`).
    Mapping(&'static str),
}

/// `def run_tool(program, *, timeout=30, **opts)` evaluating its parameter `read`, run by a
/// library call that gets the request value as `given` says. With `through_helper`, the route
/// passes `run_tool` and the request value to `def in_thread(fn, value)`, which runs
/// `lib(fn, value)`.
fn tool_runner(read: usize, given: Given, through_helper: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/tools.py");
    py_request(&mut m);
    let run_tool = m.func("run_tool", &["program", "timeout", "**opts"]);
    m.param_kind(run_tool, 1, ParamKind::KeywordOnly);
    {
        let mut b = m.f(run_tool);
        let x = b.param(read);
        eval(&mut b, x);
    }
    let in_thread = m.func("in_thread", &["fn", "value"]);
    {
        let mut b = m.f(in_thread);
        let (f, v) = (b.param(0), b.param(1));
        let lib = b.global("lib");
        let r = b.call(lib, &[f, v]);
        b.ret(r);
    }
    let route = m.func("route", &[]);
    let mut b = m.f(route);
    let q = py_arg(&mut b);
    let tool = b.global("run_tool");
    if through_helper {
        let it = b.global("in_thread");
        b.call(it, &[tool, q]);
    } else {
        let lib = b.global("lib");
        match given {
            Given::Position => {
                b.call(lib, &[tool, q]);
            }
            Given::Keyword(k) => {
                let git = b.str("git");
                b.call_kw(lib, &[tool, git], &[(k, q)]);
            }
            Given::Mapping(k) => {
                let none = b.value(hunterkai_ir::ValueKind::Container {
                    container: hunterkai_ir::ContainerKind::Tuple,
                    entries: Vec::new(),
                });
                let kwds = b.obj(&[(k, q)]);
                b.call(lib, &[tool, none, kwds]);
            }
        }
    }
    run(vec![m.build()], &py_specs())
}

#[test]
fn a_library_call_may_fill_any_parameter_of_the_function_it_runs() {
    // The library makes the call, not the code passing it the function: a value given to it by
    // position may come back as a keyword argument (a mapping it splats, a name it picks), so
    // keyword-only and `**kwargs` parameters may get it too.
    for read in [0, 1, 2] {
        for through_helper in [false, true] {
            only_in(
                &tool_runner(read, Given::Position, through_helper),
                "app.tools.run_tool",
            );
        }
        only_in(
            &tool_runner(read, Given::Mapping("timeout"), false),
            "app.tools.run_tool",
        );
    }
    only_in(
        &tool_runner(1, Given::Keyword("timeout"), false),
        "app.tools.run_tool",
    );
    only_in(
        &tool_runner(2, Given::Keyword("verbose"), false),
        "app.tools.run_tool",
    );
}

#[test]
fn factories_with_many_captures_and_runs_stay_within_the_flow_bound() {
    // `def make(p0, ..., p31)` returns a nested `f()` returning all of them; `run_all(a0, ...,
    // a31)` makes 64 such closures, merges them and runs the merge 500 times: one flow per
    // factory call, run, captured value and factory argument would be about 33 million. The
    // flows are counted as they are built: past the bound the closures read their captures
    // context-free, quickly, and the flow from the request stays.
    const PORTS: usize = 32;
    const FACTORY_CALLS: usize = 64;
    const RUNS: usize = 500;
    let mut m = ModuleBuilder::python("app/fanout.py");
    py_request(&mut m);
    let pnames: Vec<String> = (0..PORTS).map(|i| format!("p{i}")).collect();
    let params: Vec<&str> = pnames.iter().map(String::as_str).collect();
    let make = m.func("make", &params);
    let inner = m.nested(make, "f", &[]);
    {
        let mut b = m.f(inner);
        let parts: Vec<_> = (0..PORTS as u32)
            .map(|i| {
                let c = b.capture(&format!("p{i}"), Some((make, i)));
                val(c)
            })
            .collect();
        let s = b.concat(&parts);
        b.ret(s);
    }
    {
        let mut b = m.f(make);
        let fv = b.func_value(inner);
        b.ret(fv);
    }
    let anames: Vec<String> = (0..PORTS).map(|i| format!("a{i}")).collect();
    let aparams: Vec<&str> = anames.iter().map(String::as_str).collect();
    let runner = m.func("run_all", &aparams);
    {
        let mut b = m.f(runner);
        let args: Vec<ValueId> = (0..PORTS).map(|i| b.param(i)).collect();
        let made: Vec<ValueId> = (0..FACTORY_CALLS)
            .map(|_| {
                let mk = b.global("make");
                b.call(mk, &args)
            })
            .collect();
        let g = b.phi(&made);
        let mut last = g;
        for _ in 0..RUNS {
            last = b.call(g, &[]);
        }
        eval(&mut b, last);
    }
    let route = m.func("route", &[]);
    {
        let mut b = m.f(route);
        let mut args = vec![py_arg(&mut b)];
        for _ in 1..PORTS {
            args.push(b.str("x"));
        }
        let ra = b.global("run_all");
        b.call(ra, &args);
    }
    let module = m.build();
    let start = std::time::Instant::now();
    let r = run(vec![module], &py_specs());
    let took = start.elapsed();
    let c = only_in(&r, "app.fanout.run_all");
    assert_eq!(c.source.symbol.as_deref(), Some("app.fanout.route"));
    // Loose on purpose (machines differ and may be busy): it catches a change of complexity.
    let limit = if cfg!(debug_assertions) { 20.0 } else { 5.0 };
    assert!(took.as_secs_f64() < limit, "took {took:?}");
}
