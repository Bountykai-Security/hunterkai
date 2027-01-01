//! Sub-stage marks (`hunterkai_flow::stages`): an analysis marks every sub-stage in the order it
//! runs them, its nested steps balanced, and gives the same result with an observer installed as
//! without one.

use std::sync::{Arc, Mutex};

use hunterkai_flow::stages::{self, FlowStage, Mark, StageObserver, names};
use hunterkai_flow::testkit::{ModuleBuilder, lit, run, val};
use hunterkai_flow::{FlowResult, analyze};
use hunterkai_ir::Module;

use crate::common::*;

#[derive(Default)]
struct Log(Mutex<Vec<Mark>>);

impl StageObserver for Log {
    fn mark(&self, mark: Mark) {
        if let Ok(mut v) = self.0.lock() {
            v.push(mark);
        }
    }
}

fn marks(log: &Log) -> Vec<Mark> {
    log.0.lock().map(|v| v.clone()).unwrap_or_default()
}

/// A Python view that builds a query through a helper of another module and runs it.
fn program(vulnerable: bool) -> Vec<Module> {
    let mut h = ModuleBuilder::python("src/app/helpers.py");
    let build = h.func("build", &["x"]);
    {
        let mut b = h.f(build);
        let x = b.param(0);
        let s = b.concat(&[lit("SELECT * FROM t WHERE a = "), val(x)]);
        b.ret(s);
    }
    let mut v = ModuleBuilder::python("src/app/views.py");
    py_request(&mut v);
    py_cursor(&mut v);
    v.import_from("app.helpers", "build");
    let search = v.func("search", &[]);
    {
        let mut b = v.f(search);
        let q = if vulnerable {
            py_arg(&mut b)
        } else {
            b.str("constant")
        };
        let bf = b.global("build");
        let sql = b.call(bf, &[q]);
        py_execute(&mut b, sql);
    }
    vec![h.build(), v.build()]
}

/// Run the analysis with a recording observer installed on this thread.
fn observed(modules: Vec<Module>) -> (FlowResult, Vec<Mark>) {
    let log = Arc::new(Log::default());
    let result = {
        let _installed = stages::install(Some(log.clone()));
        run(modules, &py_specs())
    };
    (result, marks(&log))
}

/// The stage marks in order.
fn stage_marks(marks: &[Mark]) -> Vec<FlowStage> {
    marks
        .iter()
        .filter_map(|m| match m {
            Mark::Stage(s) => Some(*s),
            _ => None,
        })
        .collect()
}

/// Every stage of [`FlowStage::ALL`] once, with the two binding stages once per round.
fn expected_stages(rounds: u32) -> Vec<FlowStage> {
    let mut out = vec![FlowStage::Program, FlowStage::BindingTables];
    for _ in 0..rounds {
        out.push(FlowStage::Binding);
        out.push(FlowStage::BindingRules);
    }
    out.extend(FlowStage::ALL.iter().skip(4).copied());
    out
}

/// Opens and closes balance, and stage and finish marks come only with nothing open.
fn assert_balanced(marks: &[Mark]) {
    let mut depth = 0usize;
    for m in marks {
        match m {
            Mark::Open(_) => depth += 1,
            Mark::Close => {
                assert!(depth > 0, "a close with no step open: {marks:?}");
                depth -= 1;
            }
            Mark::Stage(_) | Mark::Finished => assert_eq!(depth, 0, "{marks:?}"),
            Mark::Part(_) => {}
        }
    }
    assert_eq!(depth, 0);
}

/// The parts marked inside each `name` step, one list per time the step ran.
fn parts_of(marks: &[Mark], name: &str) -> Vec<Vec<&'static str>> {
    let mut out = Vec::new();
    let mut inside: Option<Vec<&'static str>> = None;
    let mut depth = 0usize;
    for m in marks {
        match *m {
            Mark::Open(n) => {
                depth += 1;
                if n == name && inside.is_none() {
                    inside = Some(Vec::new());
                    depth = 1;
                }
            }
            Mark::Close => {
                depth = depth.saturating_sub(1);
                if depth == 0
                    && let Some(parts) = inside.take()
                {
                    out.push(parts);
                }
            }
            Mark::Part(p) => {
                if let Some(parts) = inside.as_mut()
                    && depth == 1
                {
                    parts.push(p);
                }
            }
            Mark::Stage(_) | Mark::Finished => {}
        }
    }
    out
}

#[test]
fn an_observed_analysis_gives_the_same_result_as_an_unobserved_one() {
    for vulnerable in [true, false] {
        let plain = run(program(vulnerable), &py_specs());
        let (seen, _) = observed(program(vulnerable));
        assert_eq!(plain, seen);
        assert_eq!(plain.candidates.is_empty(), !vulnerable);
    }
}

#[test]
fn every_sub_stage_is_marked_in_the_order_it_runs() {
    let (r, marks) = observed(program(true));
    assert!(!r.candidates.is_empty());
    assert_eq!(
        stage_marks(&marks),
        expected_stages(r.counters.binding_rounds)
    );
    assert_eq!(marks.first(), Some(&Mark::Stage(FlowStage::Program)));
    assert_eq!(marks.last(), Some(&Mark::Finished));
    assert_eq!(marks.iter().filter(|m| **m == Mark::Finished).count(), 1);
    assert_balanced(&marks);
    // The summaries mark their two parts; the main witness search marks its parts in order.
    let summaries = marks
        .iter()
        .position(|m| *m == Mark::Stage(FlowStage::Summaries))
        .and_then(|i| marks.get(i + 1..i + 3));
    assert_eq!(
        summaries,
        Some(
            &[
                Mark::Part(names::SUMMARY_INPUTS),
                Mark::Part(names::SUMMARY_COMPONENTS)
            ][..]
        )
    );
    // Call resolution marks what every call reads, the spec lookups, then the calls.
    let calls = marks
        .iter()
        .position(|m| *m == Mark::Stage(FlowStage::CallResolution))
        .and_then(|i| marks.get(i + 1..i + 4));
    assert_eq!(
        calls,
        Some(
            &[
                Mark::Part(names::CALL_INPUTS),
                Mark::Part(names::CALL_LOOKUPS),
                Mark::Part(names::CALL_SITES)
            ][..]
        )
    );
    let witnesses = parts_of(&marks, names::WITNESSES);
    assert_eq!(
        witnesses.first().map(Vec::as_slice),
        Some(
            &[
                names::WITNESS_INDEX,
                names::WITNESS_SEARCHES,
                names::WITNESS_EXPANSIONS,
                names::WITNESS_CHOPS,
                names::WITNESS_RECORDS,
                names::WITNESS_MERGE,
            ][..]
        )
    );
    // The mask propagation is a step of the propagation stage.
    let propagation = marks
        .iter()
        .position(|m| *m == Mark::Stage(FlowStage::Propagation))
        .and_then(|i| marks.get(i + 1));
    assert_eq!(propagation, Some(&Mark::Open(names::MASK_PROPAGATION)));
}

#[test]
fn an_analysis_without_firings_marks_every_stage_but_no_witness_search() {
    let (r, marks) = observed(program(false));
    assert!(r.candidates.is_empty());
    assert_eq!(
        stage_marks(&marks),
        expected_stages(r.counters.binding_rounds)
    );
    assert_balanced(&marks);
    assert!(parts_of(&marks, names::WITNESSES).is_empty(), "{marks:?}");
}

#[test]
fn an_empty_scan_is_marked_too() {
    let log = Arc::new(Log::default());
    let r = {
        let _installed = stages::install(Some(log.clone()));
        analyze(&[], &py_specs(), &hunterkai_flow::FlowOptions::default())
    };
    let marks = marks(&log);
    assert_eq!(
        stage_marks(&marks),
        expected_stages(r.counters.binding_rounds)
    );
    assert_balanced(&marks);
    assert_eq!(marks.last(), Some(&Mark::Finished));
}

#[test]
fn an_analysis_on_another_thread_marks_nothing_here() {
    let log = Arc::new(Log::default());
    let _installed = stages::install(Some(log.clone()));
    let r = std::thread::scope(|s| {
        s.spawn(|| run(program(true), &py_specs()))
            .join()
            .map_err(|_| "the analysis thread panicked")
    });
    assert!(r.is_ok());
    assert!(marks(&log).is_empty());
}
