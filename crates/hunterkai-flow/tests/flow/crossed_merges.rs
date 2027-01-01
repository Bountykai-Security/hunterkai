//! Values merged from several values, each merged from the same ones again, round after round: a
//! short program with more paths back to where a value comes from than a scan could follow. A
//! look for a constant, or for the calls that built a value, goes through each merge once, so
//! its work follows the program, and its answer is the one that every path together would give.

use std::time::{Duration, Instant};

use hunterkai_core::VulnClass;
use hunterkai_flow::FlowResult;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, run, specs};
use hunterkai_ir::ValueId;

use crate::common::*;

/// A parser sink that fires only for a parser built with `resolve=True`.
const PARSER: &str = r#"
pack: t-parser
family: python
version: 1
sinks:
  - id: t.cm.parse
    path: xmlx.parse
    class: xxe
    when:
      - arg: 1
        built_with:
          arg: resolve
          equals: true
    fix_note: xxe
"#;

/// The values each round merges. After five rounds, 777 million paths lead back.
const WIDTH: usize = 60;

/// Far more than these programs take on a busy machine, far less than all their paths would.
const MOST_TIME: Duration = Duration::from_secs(30);

/// The analysis of a handler whose body gets the request value.
fn handled(body: impl FnOnce(&mut FnBuilder<'_>, ValueId)) -> FlowResult {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    let f = m.func("handler", &["other"]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        body(&mut b, q);
    }
    let started = Instant::now();
    let r = run(vec![m.build()], &specs(&[PY_PACK, PARSER]));
    let taken = started.elapsed();
    assert!(taken < MOST_TIME, "the analysis took {taken:?}");
    r
}

#[test]
fn a_constant_is_found_behind_crossed_merges() {
    // `proc.run(q, shell=<True after five rounds of merges>)`.
    let shell = |on: bool, unknown: bool| {
        handled(|b, q| {
            let mut value = b.boolean(on);
            if unknown {
                let other = b.param(0);
                value = b.phi(&[value, other]);
            }
            // With the merge above, the constant is as far away as one is followed.
            let shell = crossed(b, value, WIDTH, if unknown { 4 } else { 5 });
            let proc = b.global("proc");
            b.method_kw(proc, "run", &[q], &[("shell", shell)]);
        })
    };
    let on = shell(true, false);
    let c = only(&on, VulnClass::CommandInjection);
    assert_eq!(c.undecided_condition, None);
    assert!(!on.is_capped(), "{:?}", on.capped);
    assert_none(&shell(false, false));
    let open = only(&shell(true, true), VulnClass::CommandInjection);
    assert!(open.undecided_condition.is_some());
}

#[test]
fn the_call_that_built_a_value_is_found_behind_crossed_merges() {
    // `xmlx.parse(q, <xmlx.Parser(resolve=...) after five rounds of merges>)`.
    let parsed = |resolve: bool| {
        handled(|b, q| {
            let on = b.boolean(resolve);
            let xmlx = b.global("xmlx");
            let ctor = b.field(xmlx, "Parser");
            let parser = b.call_kw(ctor, &[], &[("resolve", on)]);
            let parser = crossed(b, parser, WIDTH, 5);
            let xmlx = b.global("xmlx");
            b.method(xmlx, "parse", &[q, parser]);
        })
    };
    let on = parsed(true);
    only(&on, VulnClass::Xxe);
    assert!(!on.is_capped(), "{:?}", on.capped);
    assert_none(&parsed(false));
}
