//! Element positions and object entries kept through parameters, branch merges, returns,
//! spreads and module-level names: an argument vector whose program is a constant does not
//! fire because a later element is tainted, and a prop read by a component does not get the
//! taint of the other props.

use hunterkai_core::VulnClass;
use hunterkai_core::record::StepKind;
use hunterkai_flow::FlowResult;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, lit, run, specs, val};
use hunterkai_ir::{
    Arg, CallKind, ContainerKind, Entry, EntryKey, FuncId, SpreadKind, ValueId, ValueKind,
};

use crate::common::{assert_none, of_class, only};

/// A JavaScript pack: a source, an argument-vector sink whose program is element 0 of its first
/// argument, a sink whose first argument is the program, a timer that compiles text, and a JSX
/// property that writes markup.
const JS_POSITIONS: &str = r#"
pack: t-positions
family: js
version: 1
sources:
  - id: t.pos.input
    path: input.value
sinks:
  - id: t.pos.spawn-vector
    path: proc.spawnVector
    class: command-injection
    field: "0"
    position: argv
    fix_note: command
  - id: t.pos.exec-file
    path: proc.execFile
    class: command-injection
    position: argv
    fix_note: command
  - id: t.pos.later
    path: timers.later
    class: code-injection
    position: code
    fix_note: code
  - id: t.pos.inner-html
    path: "*.innerMarkup"
    kind: jsx-prop
    class: xss-dom
    field: __html
    fix_note: xss
"#;

/// A Python pack: a source, a program-first spawn and an argument-vector run.
const PY_POSITIONS: &str = r#"
pack: t-positions-py
family: python
version: 1
sources:
  - id: t.pos.py-input
    path: inputs.read()
sinks:
  - id: t.pos.py-spawn
    path: proc.spawn_exec
    class: command-injection
    position: argv
    fix_note: command
  - id: t.pos.py-run
    path: proc.run_vector
    class: command-injection
    field: "0"
    position: argv
    fix_note: command
  - id: t.pos.py-run-options
    path: proc.run_options
    class: command-injection
    field: command
    position: argv
    fix_note: command
  - id: t.pos.py-query
    path: db.run_query
    class: sql-injection
    position: query-text
    fix_note: sql-parameterize
propagators:
  - id: t.pos.py-add
    path: "**.{append,update}"
    from: ["*"]
    to: receiver
"#;

fn js(m: ModuleBuilder) -> FlowResult {
    run(vec![m.build()], &specs(&[JS_POSITIONS]))
}

fn py(m: ModuleBuilder) -> FlowResult {
    run(vec![m.build()], &specs(&[PY_POSITIONS]))
}

/// `input.value` in a JavaScript function.
fn js_input(b: &mut FnBuilder<'_>) -> ValueId {
    let i = b.global("input");
    b.field(i, "value")
}

/// `inputs.read()` in a Python function.
fn py_input(b: &mut FnBuilder<'_>) -> ValueId {
    let i = b.global("inputs");
    b.method(i, "read", &[])
}

/// `proc.<name>(args...)`.
fn proc_call(b: &mut FnBuilder<'_>, name: &str, args: &[ValueId]) -> ValueId {
    let p = b.global("proc");
    b.method(p, name, args)
}

/// A list literal of elements and spreads: `(true, v)` spreads `v`, `(false, v)` is an
/// element.
fn list_with(b: &mut FnBuilder<'_>, python: bool, items: &[(bool, ValueId)]) -> ValueId {
    let entries = items
        .iter()
        .map(|&(spread, value)| Entry {
            key: spread.then_some(EntryKey::Spread),
            value,
        })
        .collect();
    let container = if python {
        ContainerKind::List
    } else {
        ContainerKind::Array
    };
    b.value(ValueKind::Container { container, entries })
}

/// `function runVector(argv) { proc.spawnVector(argv) }`.
fn run_vector(m: &mut ModuleBuilder) -> FuncId {
    let f = m.func("runVector", &["argv"]);
    let mut b = m.f(f);
    let argv = b.param(0);
    proc_call(&mut b, "spawnVector", &[argv]);
    f
}

/// A handler that passes a vector to `runVector`: the program constant or tainted.
fn vector_through_a_parameter(tainted_program: bool) -> FlowResult {
    let mut m = ModuleBuilder::js("app/tools.js");
    run_vector(&mut m);
    let h = m.func("handle", &[]);
    let mut b = m.f(h);
    let t = js_input(&mut b);
    let argv = if tainted_program {
        let v = b.str("--version");
        b.list(&[t, v])
    } else {
        let (git, log) = (b.str("git"), b.str("log"));
        b.list(&[git, log, t])
    };
    let rv = b.global("runVector");
    b.call(rv, &[argv]);
    js(m)
}

#[test]
fn a_constant_program_passed_through_a_parameter_does_not_fire() {
    assert_none(&vector_through_a_parameter(false));
}

#[test]
fn a_tainted_program_passed_through_a_parameter_fires_with_the_parameter_step() {
    let r = vector_through_a_parameter(true);
    let c = only(&r, VulnClass::CommandInjection);
    assert_eq!(c.sink_atom, "t.pos.spawn-vector");
    // The witness ends at the element, then shows how it reaches the helper's argument.
    let kinds: Vec<StepKind> = c.witness.iter().map(|s| s.kind).collect();
    let n = kinds.len();
    assert!(n >= 3, "{kinds:?}");
    assert_eq!(kinds[n - 1], StepKind::Sink);
    assert_eq!(kinds[n - 2], StepKind::Param, "{:#?}", c.witness);
    assert_eq!(
        c.witness[n - 2].location.symbol.as_deref(),
        Some("app/tools:runVector")
    );
}

/// `argv` is one of two literals by branch, then passed on.
fn vectors_merged_by_branch(tainted_program: bool) -> FlowResult {
    let mut m = ModuleBuilder::js("app/tools.js");
    run_vector(&mut m);
    let h = m.func("handle", &[]);
    let mut b = m.f(h);
    let t = js_input(&mut b);
    let git = b.str("git");
    let first = if tainted_program {
        b.list(&[t])
    } else {
        b.list(&[git, t])
    };
    let v = b.str("-v");
    let second = b.list(&[git, v, t]);
    let argv = b.phi(&[first, second]);
    let rv = b.global("runVector");
    b.call(rv, &[argv]);
    js(m)
}

#[test]
fn branch_merged_vectors_keep_their_program() {
    assert_none(&vectors_merged_by_branch(false));
    only(&vectors_merged_by_branch(true), VulnClass::CommandInjection);
}

/// `proc.spawnVector(build(t))` with `build` returning a literal.
fn vector_returned_by_a_helper(tainted_program: bool) -> FlowResult {
    let mut m = ModuleBuilder::js("app/tools.js");
    let build = m.func("build", &["x"]);
    {
        let mut b = m.f(build);
        let x = b.param(0);
        let out = if tainted_program {
            let v = b.str("--version");
            b.list(&[x, v])
        } else {
            let (git, log) = (b.str("git"), b.str("log"));
            b.list(&[git, log, x])
        };
        b.ret(out);
    }
    let h = m.func("handle", &[]);
    let mut b = m.f(h);
    let t = js_input(&mut b);
    let bv = b.global("build");
    let argv = b.call(bv, &[t]);
    proc_call(&mut b, "spawnVector", &[argv]);
    js(m)
}

#[test]
fn a_returned_vector_keeps_a_constant_program() {
    assert_none(&vector_returned_by_a_helper(false));
    only(
        &vector_returned_by_a_helper(true),
        VulnClass::CommandInjection,
    );
}

#[test]
fn a_returned_element_tainted_in_another_context_does_not_fire_here() {
    // `build(x)` returns `[x]`: called with request data in one place and a constant in
    // another, only the first call's vector carries it.
    let mut m = ModuleBuilder::js("app/tools.js");
    let build = m.func("build", &["x"]);
    {
        let mut b = m.f(build);
        let x = b.param(0);
        let out = b.list(&[x]);
        b.ret(out);
    }
    let h = m.func("handle", &[]);
    {
        let mut b = m.f(h);
        let t = js_input(&mut b);
        let bv = b.global("build");
        let tainted = b.call(bv, &[t]);
        let tool = b.str("git");
        let bv = b.global("build");
        let constant = b.call(bv, &[tool]);
        proc_call(&mut b, "spawnVector", &[constant]);
        proc_call(&mut b, "execFile", &[tainted]);
    }
    let r = js(m);
    let c = only(&r, VulnClass::CommandInjection);
    assert_eq!(c.sink_atom, "t.pos.exec-file");
}

#[test]
fn elements_before_a_spread_keep_their_positions() {
    let fixed = {
        let mut m = ModuleBuilder::js("app/tools.js");
        let h = m.func("handle", &[]);
        let mut b = m.f(h);
        let t = js_input(&mut b);
        let rest = b.list(&[t]);
        let gh = b.str("gh");
        let argv = list_with(&mut b, false, &[(false, gh), (true, rest)]);
        proc_call(&mut b, "spawnVector", &[argv]);
        js(m)
    };
    assert_none(&fixed);
    // `[...[t], "x"]`: position 0 is the first element of the spread list.
    let vulnerable = {
        let mut m = ModuleBuilder::js("app/tools.js");
        let h = m.func("handle", &[]);
        let mut b = m.f(h);
        let t = js_input(&mut b);
        let inner = b.list(&[t]);
        let x = b.str("x");
        let argv = list_with(&mut b, false, &[(true, inner), (false, x)]);
        proc_call(&mut b, "spawnVector", &[argv]);
        js(m)
    };
    only(&vulnerable, VulnClass::CommandInjection);
}

#[test]
fn a_spread_constant_prefix_keeps_later_elements_away_from_the_program() {
    // `const BASE = ["convert"]` at module level, then `[...BASE, t]`.
    let mut m = ModuleBuilder::js("app/tools.js");
    {
        let mut b = m.body();
        let c = b.str("convert");
        let base = b.list(&[c]);
        m.bind_value("BASE", base);
    }
    let h = m.func("handle", &[]);
    {
        let mut b = m.f(h);
        let t = js_input(&mut b);
        let base = b.global("BASE");
        let argv = list_with(&mut b, false, &[(true, base), (false, t)]);
        proc_call(&mut b, "spawnVector", &[argv]);
    }
    assert_none(&js(m));
}

/// `function runTool(argv) { proc.execFile(argv[0]) }` called with one vector.
fn keyed_read_of_a_literal_argument(tainted_program: bool) -> FlowResult {
    let mut m = ModuleBuilder::js("app/tools.js");
    let f = m.func("runTool", &["argv"]);
    {
        let mut b = m.f(f);
        let argv = b.param(0);
        let program = b.field(argv, "0");
        proc_call(&mut b, "execFile", &[program]);
    }
    let h = m.func("handle", &[]);
    let mut b = m.f(h);
    let t = js_input(&mut b);
    let argv = if tainted_program {
        let h = b.str("--help");
        b.list(&[t, h])
    } else {
        let git = b.str("git");
        b.list(&[git, t])
    };
    let rt = b.global("runTool");
    b.call(rt, &[argv]);
    js(m)
}

#[test]
fn a_keyed_read_of_a_literal_argument_sees_only_its_entry() {
    assert_none(&keyed_read_of_a_literal_argument(false));
    let r = keyed_read_of_a_literal_argument(true);
    let c = only(&r, VulnClass::CommandInjection);
    assert_eq!(c.sink_atom, "t.pos.exec-file");
}

#[test]
fn a_parameter_with_an_argument_of_unknown_shape_keeps_whole_reads() {
    // One call passes a literal with a constant program, another passes request data whose
    // shape is unknown: `argv[0]` may be request data.
    let mut m = ModuleBuilder::js("app/tools.js");
    let f = m.func("runTool", &["argv"]);
    {
        let mut b = m.f(f);
        let argv = b.param(0);
        let program = b.field(argv, "0");
        proc_call(&mut b, "execFile", &[program]);
    }
    let h = m.func("handle", &[]);
    {
        let mut b = m.f(h);
        let t = js_input(&mut b);
        let git = b.str("git");
        let argv = b.list(&[git]);
        let rt = b.global("runTool");
        b.call(rt, &[argv]);
        let rt = b.global("runTool");
        b.call(rt, &[t]);
    }
    only(&js(m), VulnClass::CommandInjection);
}

#[test]
fn a_later_key_replaces_a_spread_in_an_options_argument() {
    // `run({ ...extra, cmd: "ls" })` reads `"ls"`; `run({ cmd: "ls", ...extra })` may read
    // `extra.cmd`.
    let build = |spread_last: bool| {
        let mut m = ModuleBuilder::js("app/tools.js");
        let f = m.func("run", &["opts"]);
        {
            let mut b = m.f(f);
            let opts = b.param(0);
            let cmd = b.field(opts, "cmd");
            proc_call(&mut b, "execFile", &[cmd]);
        }
        let h = m.func("handle", &[]);
        let mut b = m.f(h);
        let extra = js_input(&mut b);
        let ls = b.str("ls");
        let spread = Entry {
            key: Some(EntryKey::Spread),
            value: extra,
        };
        let cmd = Entry {
            key: Some(EntryKey::Name { name: "cmd".into() }),
            value: ls,
        };
        let entries = if spread_last {
            vec![cmd, spread]
        } else {
            vec![spread, cmd]
        };
        let opts = b.value(ValueKind::Container {
            container: ContainerKind::Object,
            entries,
        });
        let rv = b.global("run");
        b.call(rv, &[opts]);
        js(m)
    };
    assert_none(&build(false));
    only(&build(true), VulnClass::CommandInjection);
}

/// `function Notice(props) { timers.later(props.onClose) }` rendered as
/// `<Notice title={..} onClose={..} />`.
fn component_props(tainted_handler: bool) -> FlowResult {
    let mut m = ModuleBuilder::js("app/panel.jsx");
    let notice = m.func("Notice", &["props"]);
    {
        let mut b = m.f(notice);
        let props = b.param(0);
        let _title = b.field(props, "title");
        let on_close = b.field(props, "onClose");
        let timers = b.global("timers");
        b.method(timers, "later", &[on_close]);
    }
    let page = m.func("Page", &[]);
    let (_, handler) = m.arrow(page, &[]);
    let mut b = m.f(page);
    let t = js_input(&mut b);
    let tag = b.global("Notice");
    if tainted_handler {
        b.jsx(tag, &[("title", handler), ("onClose", t)]);
    } else {
        b.jsx(tag, &[("title", t), ("onClose", handler)]);
    }
    js(m)
}

#[test]
fn a_component_prop_does_not_get_the_taint_of_another_prop() {
    assert_none(&component_props(false));
    let r = component_props(true);
    let c = only(&r, VulnClass::CodeInjection);
    // The prop enters the component's read of it.
    assert!(
        c.witness.iter().any(|s| s.kind == StepKind::Param
            && s.location.symbol.as_deref() == Some("app/panel:Notice")),
        "{:#?}",
        c.witness
    );
}

#[test]
fn a_tainted_prop_still_reaches_a_markup_property() {
    // `function Banner(props) { return <div innerMarkup={{ __html: props.html }} /> }`.
    let mut m = ModuleBuilder::js("app/panel.jsx");
    let banner = m.func("Banner", &["props"]);
    {
        let mut b = m.f(banner);
        let props = b.param(0);
        let html = b.field(props, "html");
        let markup = b.obj(&[("__html", html)]);
        let div = b.str("div");
        let el = b.jsx(div, &[("innerMarkup", markup)]);
        b.ret(el);
    }
    let page = m.func("Page", &[]);
    {
        let mut b = m.f(page);
        let t = js_input(&mut b);
        let label = b.str("label");
        let tag = b.global("Banner");
        b.jsx(tag, &[("html", t), ("title", label)]);
    }
    let r = js(m);
    only(&r, VulnClass::XssDom);
}

/// `async def spawn(command): proc.spawn_exec(*command)` called with one vector.
fn python_spread_program(tainted_program: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/jobs.py");
    let spawn = m.func("spawn", &["command"]);
    {
        let mut b = m.f(spawn);
        let command = b.param(0);
        let p = b.global("proc");
        let callee = b.field(p, "spawn_exec");
        b.call_full(
            callee,
            Some(p),
            Some("spawn_exec"),
            vec![Arg {
                value: command,
                keyword: None,
                spread: Some(SpreadKind::Positional),
            }],
            CallKind::Plain,
            "proc.spawn_exec",
        );
    }
    let h = m.func("handle", &[]);
    let mut b = m.f(h);
    let q = py_input(&mut b);
    let argv = if tainted_program {
        let s = b.str("status");
        b.list(&[q, s])
    } else {
        let (git, pull) = (b.str("git"), b.str("pull"));
        b.list(&[git, pull, q])
    };
    let sv = b.global("spawn");
    b.call(sv, &[argv]);
    py(m)
}

#[test]
fn a_spread_argument_fills_the_program_position_with_its_first_element() {
    assert_none(&python_spread_program(false));
    only(&python_spread_program(true), VulnClass::CommandInjection);
}

/// `proc.run_vector(["git", "-C", d, *flags, "origin"])`, or the same with the request value
/// as the program.
fn python_starred_vector(tainted_program: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/remote.py");
    let h = m.func("remote", &[]);
    let mut b = m.f(h);
    let q = py_input(&mut b);
    let push = b.str("--push");
    let some = b.list(&[push]);
    let none = b.list(&[]);
    let flags = b.select(&[some, none]);
    let origin = b.str("origin");
    let argv = if tainted_program {
        list_with(&mut b, true, &[(false, q), (true, flags), (false, origin)])
    } else {
        let (git, dash_c) = (b.str("git"), b.str("-C"));
        list_with(
            &mut b,
            true,
            &[
                (false, git),
                (false, dash_c),
                (false, q),
                (true, flags),
                (false, origin),
            ],
        )
    };
    proc_call(&mut b, "run_vector", &[argv]);
    py(m)
}

#[test]
fn starred_elements_keep_the_known_positions_of_a_python_list() {
    assert_none(&python_starred_vector(false));
    only(&python_starred_vector(true), VulnClass::CommandInjection);
}

/// `spawnVector(merge)` where `merge` takes `["git", t]` and, in a loop, itself; with `depth`
/// further merges stacked on it.
fn looped_merge(depth: usize) -> FlowResult {
    let mut m = ModuleBuilder::js("app/loop.js");
    let h = m.func("handle", &[]);
    let (start, merge) = {
        let mut b = m.f(h);
        let t = js_input(&mut b);
        let git = b.str("git");
        let start = b.list(&[git, t]);
        let merge = b.phi(&[start, start]);
        let mut top = merge;
        for _ in 0..depth {
            top = b.phi(&[top]);
        }
        proc_call(&mut b, "spawnVector", &[top]);
        (start, merge)
    };
    let mut module = m.build();
    // The loop: the merge is an input of itself.
    if let Some(v) = module
        .functions
        .get_mut(h as usize)
        .and_then(|f| f.values.get_mut(merge as usize))
    {
        v.kind = ValueKind::Phi {
            inputs: vec![start, merge],
        };
    }
    run(vec![module], &specs(&[JS_POSITIONS]))
}

#[test]
fn a_merge_that_feeds_itself_is_walked_once() {
    assert_none(&looped_merge(0));
}

#[test]
fn a_chain_deeper_than_the_walk_follows_is_taken_as_a_whole() {
    // Past the walk's depth the vector is taken as a whole, so its taint counts.
    only(&looped_merge(40), VulnClass::CommandInjection);
}

#[test]
fn a_value_reached_by_two_paths_is_resolved_for_each() {
    // `cfg = {args: ["git", t], argv: [t, "-v"]}`, then `cfg.args` or `cfg.argv` by branch:
    // the merge reaches `cfg` once per field, and the second field's program is tainted.
    let mut m = ModuleBuilder::js("app/tools.js");
    let h = m.func("handle", &[]);
    let mut b = m.f(h);
    let t = js_input(&mut b);
    let git = b.str("git");
    let args = b.list(&[git, t]);
    let v = b.str("-v");
    let argv = b.list(&[t, v]);
    let cfg = b.obj(&[("args", args), ("argv", argv)]);
    let a = b.field(cfg, "args");
    let c = b.field(cfg, "argv");
    let chosen = b.phi(&[a, c]);
    proc_call(&mut b, "spawnVector", &[chosen]);
    only(&js(m), VulnClass::CommandInjection);
}

/// `proc.run_vector(cmd[1:])` (a slice) or `proc.run_vector([cmd[0]])` for
/// `cmd = ["git", q]`.
fn python_slice(slice: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/remote.py");
    let h = m.func("remote", &[]);
    let mut b = m.f(h);
    let q = py_input(&mut b);
    let git = b.str("git");
    let cmd = b.list(&[git, q]);
    let argv = if slice {
        let start = b.num(1);
        let (stop, step) = (b.null(), b.null());
        let key = b.value(ValueKind::Container {
            container: ContainerKind::Tuple,
            entries: [start, stop, step]
                .into_iter()
                .map(|value| Entry { key: None, value })
                .collect(),
        });
        b.index(cmd, key)
    } else {
        let program = b.field(cmd, "0");
        b.list(&[program])
    };
    proc_call(&mut b, "run_vector", &[argv]);
    py(m)
}

#[test]
fn a_slice_does_not_keep_the_positions_of_its_base() {
    // `cmd[1:]` starts with the request value: its positions are not those of `cmd`.
    only(&python_slice(true), VulnClass::CommandInjection);
    assert_none(&python_slice(false));
}

/// `def run(*args): proc.run_vector(args)` called as `run(q, "-l")` or `run("ls", q)`.
fn collected_vector(tainted_program: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/remote.py");
    let f = m.func("run", &["*args"]);
    {
        let mut b = m.f(f);
        let args = b.param(0);
        proc_call(&mut b, "run_vector", &[args]);
    }
    let h = m.func("remote", &[]);
    {
        let mut b = m.f(h);
        let q = py_input(&mut b);
        let args = if tainted_program {
            let flag = b.str("-l");
            [q, flag]
        } else {
            let ls = b.str("ls");
            [ls, q]
        };
        let rv = b.global("run");
        b.call(rv, &args);
    }
    py(m)
}

#[test]
fn a_parameter_that_collects_arguments_keeps_their_places() {
    only(&collected_vector(true), VulnClass::CommandInjection);
    assert_none(&collected_vector(false));
}

/// `def run(**kw): proc.run_options(kw)` called with the request value as `command` or `cwd`.
fn collected_options(tainted_command: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/remote.py");
    let f = m.func("run", &["**kw"]);
    {
        let mut b = m.f(f);
        let kw = b.param(0);
        proc_call(&mut b, "run_options", &[kw]);
    }
    let h = m.func("remote", &[]);
    {
        let mut b = m.f(h);
        let q = py_input(&mut b);
        let ls = b.str("ls");
        let (command, cwd) = if tainted_command { (q, ls) } else { (ls, q) };
        let rv = b.global("run");
        b.call_kw(rv, &[], &[("command", command), ("cwd", cwd)]);
    }
    py(m)
}

#[test]
fn a_parameter_that_collects_keywords_keeps_their_names() {
    only(&collected_options(true), VulnClass::CommandInjection);
    assert_none(&collected_options(false));
}

/// `cmd = [<own>]; cmd.append(q); proc.run_vector(cmd)`.
fn appended_vector(own_program: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/remote.py");
    let h = m.func("remote", &[]);
    let mut b = m.f(h);
    let q = py_input(&mut b);
    let cmd = if own_program {
        let git = b.str("git");
        b.list(&[git])
    } else {
        b.list(&[])
    };
    b.method(cmd, "append", &[q]);
    proc_call(&mut b, "run_vector", &[cmd]);
    py(m)
}

#[test]
fn an_element_added_in_place_fills_positions_past_the_literal() {
    // `[]` then `append(q)`: the request value is the program.
    let r = appended_vector(false);
    let c = only(&r, VulnClass::CommandInjection);
    assert_eq!(c.sink_atom, "t.pos.py-run");
    // `["git"]` then `append(q)`: the program stays `git`.
    assert_none(&appended_vector(true));
}

#[test]
fn a_dict_updated_in_place_may_get_any_key() {
    // `opts = {"command": "ls"}; opts.update(q)`: the update may replace the command.
    let mut m = ModuleBuilder::python("app/remote.py");
    let h = m.func("remote", &[]);
    let mut b = m.f(h);
    let q = py_input(&mut b);
    let ls = b.str("ls");
    let opts = b.value(ValueKind::Container {
        container: ContainerKind::Dict,
        entries: vec![Entry {
            key: Some(EntryKey::Name {
                name: "command".into(),
            }),
            value: ls,
        }],
    });
    b.method(opts, "update", &[q]);
    proc_call(&mut b, "run_options", &[opts]);
    only(&py(m), VulnClass::CommandInjection);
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

/// `for query, params in statements: db.run_query(query, params)`.
fn run_each(b: &mut FnBuilder<'_>, statements: ValueId) {
    let statement = b.iter(statements);
    let query = b.unpack(statement, 0);
    let params = b.unpack(statement, 1);
    let db = b.global("db");
    b.method(db, "run_query", &[query, params]);
}

/// The statements of one transaction, a list of (query, params) tuples: the request value in
/// the query text of the first (`f"UPDATE items SET label = '{q}'"`, no parameters) or in its
/// parameters (`("UPDATE items SET label = %s", (q,))`), then a constant statement.
fn transaction(b: &mut FnBuilder<'_>, q: ValueId, in_query: bool) -> ValueId {
    let first = if in_query {
        let text = b.concat(&[lit("UPDATE items SET label = '"), val(q), lit("'")]);
        let none = tuple_of(b, &[]);
        tuple_of(b, &[text, none])
    } else {
        let text = b.str("UPDATE items SET label = %s");
        let params = tuple_of(b, &[q]);
        tuple_of(b, &[text, params])
    };
    let audit = b.str("INSERT INTO audit (action) VALUES ('label')");
    let none = tuple_of(b, &[]);
    let second = tuple_of(b, &[audit, none]);
    b.list(&[first, second])
}

/// A transaction run where it is built, or by `def run_all(statements)` it is passed to.
fn iterated_statements(through_helper: bool, in_query: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/ledger.py");
    if through_helper {
        let f = m.func("run_all", &["statements"]);
        let mut b = m.f(f);
        let statements = b.param(0);
        run_each(&mut b, statements);
    }
    let h = m.func("relabel", &[]);
    let mut b = m.f(h);
    let q = py_input(&mut b);
    let statements = transaction(&mut b, q, in_query);
    if through_helper {
        let ra = b.global("run_all");
        b.call(ra, &[statements]);
    } else {
        run_each(&mut b, statements);
    }
    py(m)
}

#[test]
fn a_bind_parameter_of_an_iterated_statement_is_not_its_query_text() {
    assert_none(&iterated_statements(false, false));
    let r = iterated_statements(false, true);
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.sink_atom, "t.pos.py-query");
}

#[test]
fn statements_iterated_by_a_helper_keep_their_positions() {
    assert_none(&iterated_statements(true, false));
    let r = iterated_statements(true, true);
    let c = only(&r, VulnClass::SqlInjection);
    // The query text enters the helper where its loop unpacks each statement.
    let kinds: Vec<StepKind> = c.witness.iter().map(|s| s.kind).collect();
    let n = kinds.len();
    assert!(n >= 3, "{kinds:?}");
    assert_eq!(kinds[n - 1], StepKind::Sink);
    assert_eq!(kinds[n - 2], StepKind::Param, "{:#?}", c.witness);
    assert_eq!(
        c.witness[n - 2].location.symbol.as_deref(),
        Some("app.ledger.run_all")
    );
}

#[test]
fn a_statement_appended_to_the_list_may_be_any_element() {
    // `statements = [("SELECT 1", ())]; statements.append((q, ()))`: the loop may unpack the
    // appended statement, whose query text is the request value.
    let mut m = ModuleBuilder::python("app/ledger.py");
    let h = m.func("relabel", &[]);
    let mut b = m.f(h);
    let q = py_input(&mut b);
    let select = b.str("SELECT 1");
    let none = tuple_of(&mut b, &[]);
    let own = tuple_of(&mut b, &[select, none]);
    let statements = b.list(&[own]);
    let none = tuple_of(&mut b, &[]);
    let added = tuple_of(&mut b, &[q, none]);
    b.method(statements, "append", &[added]);
    run_each(&mut b, statements);
    only(&py(m), VulnClass::SqlInjection);
}

#[test]
fn a_statement_of_unknown_shape_is_read_as_a_whole() {
    // `[inputs.read(), ("SELECT 1", ())]`: the first element may hold anything anywhere.
    let mut m = ModuleBuilder::python("app/ledger.py");
    let h = m.func("relabel", &[]);
    let mut b = m.f(h);
    let q = py_input(&mut b);
    let select = b.str("SELECT 1");
    let none = tuple_of(&mut b, &[]);
    let own = tuple_of(&mut b, &[select, none]);
    let statements = b.list(&[q, own]);
    run_each(&mut b, statements);
    only(&py(m), VulnClass::SqlInjection);
}

#[test]
fn a_literal_too_large_to_walk_is_read_as_a_whole() {
    // Past the bound on the entries one read walks, the loop's `query` may be any part of any
    // statement, the request value in a parameters tuple included: coarser, never fewer flows.
    let mut m = ModuleBuilder::python("app/ledger.py");
    let h = m.func("relabel", &[]);
    let mut b = m.f(h);
    let q = py_input(&mut b);
    let select = b.str("SELECT 1");
    let none = tuple_of(&mut b, &[]);
    let constant = tuple_of(&mut b, &[select, none]);
    let text = b.str("UPDATE items SET label = %s");
    let params = tuple_of(&mut b, &[q]);
    let relabel = tuple_of(&mut b, &[text, params]);
    let mut items = vec![constant; 2048];
    items.push(relabel);
    let statements = b.list(&items);
    run_each(&mut b, statements);
    only(&py(m), VulnClass::SqlInjection);
}

/// A transaction of `statements` statements, the first with the request value in its query
/// text and the others constant, which `loops` loops of the function that builds it unpack
/// (`for query, params in statements: db.run_query(query, params)`).
fn unpacked_by_many_loops(statements: usize, loops: usize) -> FlowResult {
    let mut m = ModuleBuilder::python("app/ledger.py");
    let h = m.func("relabel", &[]);
    let mut b = m.f(h);
    let q = py_input(&mut b);
    let text = b.concat(&[lit("UPDATE items SET label = '"), val(q), lit("'")]);
    let none = tuple_of(&mut b, &[]);
    let mut items = vec![tuple_of(&mut b, &[text, none])];
    for i in 1..statements {
        let text = b.str(&format!("SELECT {i}"));
        let none = tuple_of(&mut b, &[]);
        items.push(tuple_of(&mut b, &[text, none]));
    }
    let list = b.list(&items);
    for _ in 0..loops {
        run_each(&mut b, list);
    }
    py(m)
}

#[test]
fn loops_over_one_literal_add_a_bounded_number_of_position_edges() {
    // Each of 500 loops unpacks both positions of 500 statements. The position reads of one
    // function add a bounded number of edges in all, and the loops past it read whole
    // elements, so the graph grows with the loops plus the statements, not their product.
    let r = unpacked_by_many_loops(500, 500);
    assert!(r.counters.edges < 50_000, "{} edges", r.counters.edges);
    // Every loop still runs the query text built from the request value.
    assert_eq!(of_class(&r, VulnClass::SqlInjection).len(), 500);
}

#[test]
fn a_helper_given_statements_of_unknown_shape_reads_them_as_a_whole() {
    // One call passes a literal transaction with the request value as a parameter, another
    // passes request data whose shape is unknown.
    let mut m = ModuleBuilder::python("app/ledger.py");
    let f = m.func("run_all", &["statements"]);
    {
        let mut b = m.f(f);
        let statements = b.param(0);
        run_each(&mut b, statements);
    }
    let h = m.func("relabel", &[]);
    {
        let mut b = m.f(h);
        let q = py_input(&mut b);
        let statements = transaction(&mut b, q, false);
        let ra = b.global("run_all");
        b.call(ra, &[statements]);
        let ra = b.global("run_all");
        b.call(ra, &[q]);
    }
    only(&py(m), VulnClass::SqlInjection);
}

#[test]
fn an_element_passed_to_a_function_is_read_as_a_whole() {
    // `for row in [["SELECT 1", []]]: fill(row, q); query, params = row`, with `fill` writing
    // its second argument into the first position of its first.
    let mut m = ModuleBuilder::python("app/ledger.py");
    let f = m.func("fill", &["row", "value"]);
    {
        let mut b = m.f(f);
        let (row, value) = (b.param(0), b.param(1));
        b.store_field(row, "0", value);
    }
    let h = m.func("relabel", &[]);
    let mut b = m.f(h);
    let q = py_input(&mut b);
    let select = b.str("SELECT 1");
    let params = b.list(&[]);
    let own = b.list(&[select, params]);
    let rows = b.list(&[own]);
    let row = b.iter(rows);
    let fill = b.global("fill");
    b.call(fill, &[row, q]);
    let query = b.unpack(row, 0);
    let params = b.unpack(row, 1);
    let db = b.global("db");
    b.method(db, "run_query", &[query, params]);
    only(&py(m), VulnClass::SqlInjection);
}

/// `for (const [code, delay] of jobs) timers.later(code, delay)` over a literal of jobs whose
/// code is constant and whose delay is the request value, or the other way round.
fn iterated_jobs(tainted_code: bool) -> FlowResult {
    let mut m = ModuleBuilder::js("app/jobs.js");
    let h = m.func("schedule", &[]);
    let mut b = m.f(h);
    let t = js_input(&mut b);
    let tick = b.str("tick()");
    let first = if tainted_code {
        let delay = b.num(10);
        b.list(&[t, delay])
    } else {
        b.list(&[tick, t])
    };
    let flush = b.str("flush()");
    let delay = b.num(60);
    let second = b.list(&[flush, delay]);
    let jobs = b.list(&[first, second]);
    let job = b.iter(jobs);
    let code = b.unpack(job, 0);
    let delay = b.unpack(job, 1);
    let timers = b.global("timers");
    b.method(timers, "later", &[code, delay]);
    js(m)
}

#[test]
fn array_elements_unpacked_in_a_loop_keep_their_positions() {
    assert_none(&iterated_jobs(false));
    let r = iterated_jobs(true);
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.sink_atom, "t.pos.later");
}
