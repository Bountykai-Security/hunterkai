//! The memory of an analysis whose sinks all have thousands of checks and sanitizer calls in front
//! of them. What a candidate keeps of these is bounded, so the memory grows with the code, not
//! with its sinks times its checks.
//!
//! The measure is the most memory the process has had. It never shrinks and Linux tells it, so
//! this file holds one test.
#![cfg(target_os = "linux")]

use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, specs};
use hunterkai_flow::{FlowOptions, analyze};
use hunterkai_ir::{Module, OpKind, ValueId};

const PACK: &str = r#"
pack: t-memory
family: js
version: 1
callbacks:
  - id: t.memory.listener
    path: win.listen
    callbacks: [0]
    params:
      - index: 0
        type: t.MessageEvent
sources:
  - id: t.memory.data
    path: t.MessageEvent.data
    guarded_by: [origin]
sinks:
  - id: t.memory.run
    path: win.run
    class: code-injection
    fix_note: code
sanitizers:
  - id: t.memory.clean
    path: win.clean
    classes: [code-injection]
"#;

const SINKS: usize = 1_500;

/// The most memory the process has had, in megabytes.
fn peak() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("Linux has this file");
    let line = status.lines().find(|l| l.starts_with("VmHWM:"));
    let kilobytes = line.and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok());
    kilobytes.expect("a number of kilobytes") / 1024
}

/// A listener that does `each` with the event, its data and a number, `times` times, and then
/// hands the data to [`SINKS`] sinks.
fn listener(times: usize, each: impl Fn(&mut FnBuilder<'_>, ValueId, ValueId, usize)) -> Module {
    let mut m = ModuleBuilder::js("src/widget.js");
    let (f, fv) = m.arrow(0, &["event"]);
    {
        let mut b = m.f(f);
        let event = b.param(0);
        let data = b.field(event, "data");
        for i in 0..times {
            each(&mut b, event, data, i);
        }
        let win = b.global("win");
        for _ in 0..SINKS {
            b.method(win, "run", &[data]);
        }
    }
    let mut b = m.body();
    let win = b.global("win");
    b.method(win, "listen", &[fv]);
    m.build()
}

#[test]
fn what_stands_in_front_of_many_sinks_is_not_kept_for_each() {
    let cases = [
        (
            "sanitizer calls",
            listener(20_000, |b, _, data, _| {
                let win = b.global("win");
                b.method(win, "clean", &[data]);
            }),
        ),
        (
            "checks by one function",
            listener(3_000, |b, _, data, _| {
                let rules = b.global("rules");
                let answer = b.method(rules, "known", &[data]);
                b.op(OpKind::Unary, &[answer]);
            }),
        ),
        (
            "checks by many functions",
            listener(3_000, |b, _, data, i| {
                let rules = b.global("rules");
                let answer = b.method(rules, &format!("known{i}"), &[data]);
                b.op(OpKind::Unary, &[answer]);
            }),
        ),
        (
            "checks of the sender",
            listener(3_000, |b, event, _, _| {
                let origin = b.field(event, "origin");
                let trusted = b.str("https://widgets.example.com");
                b.op(OpKind::Compare, &[origin, trusted]);
            }),
        ),
    ];
    let specs = specs(&[PACK]);
    for (what, module) in cases {
        let r = analyze(&[module], &specs, &FlowOptions::default());
        assert_eq!(r.candidates.len(), SINKS, "{what}");
        assert!(!r.is_capped(), "{what}: {:?}", r.capped);
        let peak = peak();
        eprintln!("{what}: {peak} MB");
        assert!(peak < 120, "{what}: {peak} MB");
    }
}
