//! Sink conditions decided from the shape of a value: a function, a list literal or a
//! primitive provably has no options field, and only a value HunterKai knows nothing about
//! leaves a condition undecided, which keeps the candidate Plausible.

use hunterkai_core::{BlockingCause, VulnClass};
use hunterkai_flow::FlowResult;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, lit, run, specs, val};
use hunterkai_ir::{Arg, CallKind, OpKind, ValueId};

use crate::common::*;

/// A shell-option sink of an invented process API: the options object is the third argument.
const JS_OPTIONS: &str = r#"
pack: t-js-options
family: js
version: 1
sinks:
  - id: t.proc.shell-option
    path: proc.execFile
    class: command-injection
    args: [0, 1]
    when:
      - arg: 2
        field: shell
        equals: true
    fix_note: command
"#;

/// What the third argument of `proc.execFile(x, [], <third>)` is in one case.
enum Third {
    /// A callback function.
    Callback,
    /// The function's own parameter: nothing is known about it.
    Param,
    /// `{ shell: true }`.
    ShellTrue,
    /// `{ shell: SHELL }` with a module-level `SHELL = true`.
    ShellConstant,
    /// An array literal.
    Array,
    /// A string literal.
    Text,
    /// `{ cwd: "/tmp" }`: an options object without the field.
    OtherOptions,
    /// `flag ? param : callback`: may be either.
    ParamOrCallback,
}

/// One function per case, `caseN(opts)`, each calling `proc.execFile(location.hash, [], ..)`.
fn js_option_cases(cases: &[Third]) -> FlowResult {
    let mut m = ModuleBuilder::js("src/options.js");
    let shell = {
        let mut b = m.body();
        b.boolean(true)
    };
    m.bind_value("SHELL", shell);
    for (i, case) in cases.iter().enumerate() {
        let f = m.func(&format!("case{i}"), &["opts"]);
        let (_, callback) = m.arrow(f, &["err"]);
        let mut b = m.f(f);
        let l = b.global("location");
        let x = b.field(l, "hash");
        let args = b.list(&[]);
        let third = match case {
            Third::Callback => callback,
            Third::Param => b.param(0),
            Third::ShellTrue => {
                let t = b.boolean(true);
                b.obj(&[("shell", t)])
            }
            Third::ShellConstant => {
                let s = b.global("SHELL");
                b.obj(&[("shell", s)])
            }
            Third::Array => {
                let a = b.str("-v");
                b.list(&[a])
            }
            Third::Text => b.str("shell"),
            Third::OtherOptions => {
                let d = b.str("/tmp");
                b.obj(&[("cwd", d)])
            }
            Third::ParamOrCallback => {
                let p = b.param(0);
                b.select(&[p, callback])
            }
        };
        let p = b.global("proc");
        b.method(p, "execFile", &[x, args, third]);
    }
    run(vec![m.build()], &specs(&[JS_PACK, JS_OPTIONS]))
}

fn by_symbol<'r>(r: &'r FlowResult, symbol: &str) -> Vec<&'r hunterkai_flow::FlowCandidate> {
    r.candidates
        .iter()
        .filter(|c| c.sink.symbol.as_deref() == Some(symbol))
        .collect()
}

#[test]
fn a_callback_or_a_literal_is_provably_not_an_options_object() {
    let r = js_option_cases(&[
        Third::Callback,
        Third::Array,
        Third::Text,
        Third::OtherOptions,
    ]);
    assert_none(&r);
}

#[test]
fn a_condition_that_holds_gives_a_candidate() {
    let r = js_option_cases(&[Third::ShellTrue, Third::ShellConstant]);
    assert_eq!(r.candidates.len(), 2, "{:#?}", r.candidates);
    for c in &r.candidates {
        assert_eq!(c.class, VulnClass::CommandInjection);
        assert_eq!(c.undecided_condition, None);
        assert_eq!(c.blocking_cause, None, "{c:#?}");
    }
}

#[test]
fn an_unknown_options_value_leaves_the_condition_undecided() {
    let r = js_option_cases(&[Third::Param, Third::ParamOrCallback]);
    for symbol in ["src/options:case0", "src/options:case1"] {
        let cs = by_symbol(&r, symbol);
        assert_eq!(cs.len(), 1, "{symbol}: {:#?}", r.candidates);
        let c = cs[0];
        assert_eq!(
            c.blocking_cause,
            Some(BlockingCause::UndecidedCondition),
            "{c:#?}"
        );
        assert_eq!(
            c.undecided_condition.as_deref(),
            Some("only if field `shell` of argument 2 is true")
        );
        let sink = c.witness.last().map(|s| s.note.as_str()).unwrap_or("");
        assert!(sink.contains("could not decide"), "{sink}");
    }
}

/// `subprocess.run`-style sinks with a keyword flag (the shared Python pack's `proc.run`).
#[test]
fn a_keyword_flag_of_unknown_value_is_undecided_and_a_constant_one_is_decided() {
    let mut m = ModuleBuilder::python("app/jobs.py");
    py_request(&mut m);
    let flag = {
        let mut b = m.body();
        b.boolean(true)
    };
    m.bind_value("USE_SHELL", flag);
    for (name, constant) in [("unknown_flag", false), ("constant_flag", true)] {
        let f = m.func(name, &["flag"]);
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let cmd = b.concat(&[lit("ls "), val(q)]);
        let shell = if constant {
            b.global("USE_SHELL")
        } else {
            b.param(0)
        };
        let p = b.global("proc");
        keyword_call(&mut b, p, "run", cmd, "shell", shell);
    }
    let r = run(vec![m.build()], &py_specs());
    let unknown = by_symbol(&r, "app.jobs.unknown_flag");
    assert_eq!(unknown.len(), 1, "{:#?}", r.candidates);
    assert_eq!(
        unknown[0].blocking_cause,
        Some(BlockingCause::UndecidedCondition)
    );
    let constant = by_symbol(&r, "app.jobs.constant_flag");
    assert_eq!(constant.len(), 1, "{:#?}", r.candidates);
    assert_eq!(constant[0].blocking_cause, None, "{:#?}", constant[0]);
}

/// `recv.name(first, keyword=value)`.
fn keyword_call(
    b: &mut FnBuilder<'_>,
    recv: ValueId,
    name: &str,
    first: ValueId,
    keyword: &str,
    value: ValueId,
) {
    let callee = b.field(recv, name);
    let args = vec![
        Arg {
            value: first,
            keyword: None,
            spread: None,
        },
        Arg {
            value,
            keyword: Some(keyword.into()),
            spread: None,
        },
    ];
    b.call_full(callee, Some(recv), Some(name), args, CallKind::Plain, name);
}

/// The same options sink for Python: the options mapping is the second argument.
const PY_OPTIONS: &str = r#"
pack: t-py-options
family: python
version: 1
sinks:
  - id: t.pyproc.shell-option
    path: pyproc.start
    class: command-injection
    args: [0]
    when:
      - arg: 1
        field: shell
        equals: true
    fix_note: command
"#;

/// A JavaScript `+` of two unknown values is a string or a number: it never holds an options
/// field, but in Python the same operator may join two dicts (`defaults | overrides`).
#[test]
fn arithmetic_is_a_primitive_in_javascript_only() {
    let mut m = ModuleBuilder::js("src/arith.js");
    let f = m.func("run", &["a", "b"]);
    let mut b = m.f(f);
    let l = b.global("location");
    let x = b.field(l, "hash");
    let args = b.list(&[]);
    let pa = b.param(0);
    let pb = b.param(1);
    let third = b.sum(pa, pb);
    let p = b.global("proc");
    b.method(p, "execFile", &[x, args, third]);
    let r = run(vec![m.build()], &specs(&[JS_PACK, JS_OPTIONS]));
    assert_none(&r);

    let mut m = ModuleBuilder::python("app/arith.py");
    py_request(&mut m);
    let f = m.func("run", &["a", "b"]);
    let mut b = m.f(f);
    let q = py_arg(&mut b);
    let pa = b.param(0);
    let pb = b.param(1);
    let options = b.op(OpKind::Arith, &[pa, pb]);
    let p = b.global("pyproc");
    b.method(p, "start", &[q, options]);
    let r = run(vec![m.build()], &specs(&[PY_PACK, PY_OPTIONS]));
    let c = only(&r, VulnClass::CommandInjection);
    assert_eq!(c.blocking_cause, Some(BlockingCause::UndecidedCondition));
}
