//! The program of an argument vector built in steps: a value that is certainly the first element
//! is a finding with nothing left open, and any other value of the list is one under the
//! condition that it is the program. The end-to-end tests of the engine
//! (`crates/hunterkai-engine/tests/argument_vectors.rs`) hold the shapes programs write; these
//! hold the calls, the evidence and the bounds behind them.

use std::time::{Duration, Instant};

use hunterkai_core::VulnClass;
use hunterkai_core::record::{AtomRole, StepKind};
use hunterkai_core::tier::BlockingCause;
use hunterkai_flow::bounds::Bound;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, lit, run, specs, val};
use hunterkai_flow::{FlowCandidate, FlowOptions, FlowResult, WorkBounds, analyze};
use hunterkai_ir::{ContainerKind, Entry, EntryKey, Module, OpKind, ParamKind, ValueId, ValueKind};

use crate::common::{assert_none, only};

/// A Python pack: two sources, a sink that runs a vector, one that names the program itself,
/// and list and text calls.
const PACK: &str = r#"
pack: t-argv
family: python
version: 1
sources:
  - id: t.argv.input
    path: inputs.read()
  - id: t.argv.setting
    path: inputs.setting()
sinks:
  - id: t.argv.run
    path: proc.run_vector
    class: command-injection
    field: "0"
    position: argv
    fix_note: command
  - id: t.argv.spawn
    path: proc.spawn
    class: command-injection
    args: [0]
    position: argv
    fix_note: command
propagators:
  - id: t.argv.add
    path: "**.{append,extend}"
    from: ["*"]
    to: receiver
  - id: t.argv.insert
    path: "**.insert"
    from: [1]
    to: receiver
    at: {arg: 0}
  - id: t.argv.split
    path: "**.split"
    from: [receiver]
  - id: t.argv.copy
    path: listx.copy
    from: [0]
  - id: t.argv.chain
    path: listx.chain
    from: ["*"]
"#;

const PROGRAM_ONLY: &str =
    "only if the value is the program to run, the first element of the argument list";

/// A module with `def handle(other)`, whose body `body` writes, after what `setup` adds.
fn module(
    setup: impl FnOnce(&mut ModuleBuilder),
    body: impl FnOnce(&mut FnBuilder<'_>),
) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/tools.py");
    setup(&mut m);
    let f = m.func("handle", &["other"]);
    body(&mut m.f(f));
    vec![m.build()]
}

fn scan(
    setup: impl FnOnce(&mut ModuleBuilder),
    body: impl FnOnce(&mut FnBuilder<'_>),
) -> FlowResult {
    run(module(setup, body), &specs(&[PACK]))
}

fn handle(body: impl FnOnce(&mut FnBuilder<'_>)) -> FlowResult {
    scan(|_| {}, body)
}

/// `inputs.read()`.
fn input(b: &mut FnBuilder<'_>) -> ValueId {
    let i = b.global("inputs");
    b.method(i, "read", &[])
}

/// `inputs.setting()`.
fn setting(b: &mut FnBuilder<'_>) -> ValueId {
    let i = b.global("inputs");
    b.method(i, "setting", &[])
}

/// `proc.run_vector(cmd)`.
fn run_vector(b: &mut FnBuilder<'_>, cmd: ValueId) {
    let p = b.global("proc");
    b.method(p, "run_vector", &[cmd]);
}

/// `a + b`.
fn plus(b: &mut FnBuilder<'_>, left: ValueId, right: ValueId) -> ValueId {
    b.op(OpKind::Arith, &[left, right])
}

/// `[<text>]`.
fn words(b: &mut FnBuilder<'_>, texts: &[&str]) -> ValueId {
    let items: Vec<ValueId> = texts.iter().map(|t| b.str(t)).collect();
    b.list(&items)
}

/// `v` handed on by `n` branch merges in a row.
fn merged(b: &mut FnBuilder<'_>, mut v: ValueId, n: usize) -> ValueId {
    for _ in 0..n {
        v = b.phi(&[v]);
    }
    v
}

/// `[*<spread>..., <last>]`.
fn spreads_then(b: &mut FnBuilder<'_>, spreads: &[ValueId], last: ValueId) -> ValueId {
    let mut entries: Vec<Entry> = spreads
        .iter()
        .map(|&value| Entry {
            key: Some(EntryKey::Spread),
            value,
        })
        .collect();
    entries.push(Entry {
        key: None,
        value: last,
    });
    b.value(ValueKind::Container {
        container: ContainerKind::List,
        entries,
    })
}

/// The value may be an argument: Plausible, under the condition.
fn held(c: &FlowCandidate) -> bool {
    let note = &c.witness.last().expect("a sink step").note;
    c.blocking_cause == Some(BlockingCause::UndecidedCondition)
        && c.undecided_condition.as_deref() == Some(PROGRAM_ONLY)
        && note.contains(PROGRAM_ONLY)
}

/// The value is the program: nothing is left open.
fn decided(c: &FlowCandidate) -> bool {
    let note = &c.witness.last().expect("a sink step").note;
    c.blocking_cause.is_none()
        && c.undecided_condition.is_none()
        && !note.contains("could not decide")
}

fn is_decided(r: &FlowResult) -> bool {
    let c = only(r, VulnClass::CommandInjection);
    assert!(held(&c) != decided(&c), "{c:#?}");
    decided(&c)
}

#[test]
fn one_source_in_both_places_is_one_candidate() {
    let r = handle(|b| {
        let (tool, picture) = (input(b), input(b));
        let (first, rest) = (b.list(&[tool]), b.list(&[picture]));
        let cmd = plus(b, first, rest);
        run_vector(b, cmd);
    });
    let c = only(&r, VulnClass::CommandInjection);
    assert!(decided(&c), "{c:#?}");
    // Its own sink is no other model of the call.
    let note = &c.witness.last().unwrap().note;
    assert!(!note.contains("also modelled"), "{note}");
    let sinks = c.atoms.iter().filter(|a| a.role == AtomRole::Sink).count();
    assert_eq!(sinks, 1, "{:?}", c.atoms);
}

#[test]
fn two_sources_are_told_apart_by_their_places() {
    let r = handle(|b| {
        let (tool, picture) = (input(b), setting(b));
        let (first, rest) = (b.list(&[tool]), b.list(&[picture]));
        let cmd = plus(b, first, rest);
        run_vector(b, cmd);
    });
    let of = |source: &str| {
        r.candidates
            .iter()
            .find(|c| c.source_atoms == [source])
            .unwrap_or_else(|| panic!("no candidate from {source}: {:#?}", r.candidates))
    };
    assert_eq!(r.candidates.len(), 2, "{:#?}", r.candidates);
    assert!(decided(of("t.argv.input")));
    assert!(held(of("t.argv.setting")));
}

/// `def build(program, option): return [program] + [option]`.
fn build(m: &mut ModuleBuilder) {
    let f = m.func("build", &["program", "option"]);
    let mut b = m.f(f);
    let (program, option) = (b.param(0), b.param(1));
    let (first, rest) = (b.list(&[program]), b.list(&[option]));
    let cmd = plus(&mut b, first, rest);
    b.ret(cmd);
}

#[test]
fn a_returned_list_is_read_with_the_arguments_of_its_own_call() {
    let r = scan(build, |b| {
        let q = input(b);
        let git = b.str("git");
        let f = b.global("build");
        let behind = b.call(f, &[git, q]);
        run_vector(b, behind);
        let f = b.global("build");
        let front = b.call(f, &[q, git]);
        run_vector(b, front);
    });
    let mut found: Vec<(u32, bool)> = r
        .candidates
        .iter()
        .map(|c| (c.sink.span.start_byte, decided(c)))
        .collect();
    found.sort_unstable();
    let answers: Vec<bool> = found.into_iter().map(|(_, d)| d).collect();
    assert_eq!(answers, [false, true], "{:#?}", r.candidates);
}

#[test]
fn a_function_that_returns_its_own_result_ends_the_walk() {
    let recursive = |start: fn(&mut FnBuilder<'_>, ValueId) -> ValueId| {
        scan(
            |m| {
                let f = m.func("grow", &["cmd"]);
                let mut b = m.f(f);
                let cmd = b.param(0);
                let more = words(&mut b, &["-v"]);
                let longer = plus(&mut b, cmd, more);
                let me = b.global("grow");
                let again = b.call(me, &[longer]);
                let out = b.phi(&[cmd, again]);
                b.ret(out);
            },
            |b| {
                let q = input(b);
                let cmd = start(b, q);
                let f = b.global("grow");
                let cmd = b.call(f, &[cmd]);
                run_vector(b, cmd);
            },
        )
    };
    let front = recursive(|b, q| b.list(&[q]));
    assert!(is_decided(&front));
    let behind = recursive(|b, q| {
        let (git, rest) = (words(b, &["git"]), b.list(&[q]));
        plus(b, git, rest)
    });
    assert!(!is_decided(&behind));
}

#[test]
fn a_value_put_in_front_of_a_list_is_its_program() {
    // `cmd = [other] + ["-v"]; cmd.insert(<at>, q)`: at the start, or at an index not known.
    let inserted = |at: fn(&mut FnBuilder<'_>) -> ValueId| {
        handle(|b| {
            let q = input(b);
            let other = b.param(0);
            let (first, rest) = (b.list(&[other]), words(b, &["-v"]));
            let cmd = plus(b, first, rest);
            let at = at(b);
            b.method(cmd, "insert", &[at, q]);
            run_vector(b, cmd);
        })
    };
    assert!(is_decided(&inserted(|b| b.num(0))));
    assert!(!is_decided(&inserted(|b| b.param(0))));
}

#[test]
fn a_value_put_into_an_empty_list_is_its_first_element_at_any_index() {
    // `cmd = []; cmd.insert(other, <first>); cmd.append(<second>)`.
    let filled = |front: bool| {
        handle(|b| {
            let (q, git) = (input(b), b.str("git"));
            let (at, cmd) = (b.param(0), b.list(&[]));
            let (first, second) = if front { (q, git) } else { (git, q) };
            b.method(cmd, "insert", &[at, first]);
            b.method(cmd, "append", &[second]);
            run_vector(b, cmd);
        })
    };
    assert!(is_decided(&filled(true)));
    assert!(!is_decided(&filled(false)));
}

#[test]
fn a_program_read_from_a_vector_is_the_first_element_of_it() {
    // `proc.spawn(cmd[0])` with `cmd = [q] + ["-v"]` or `cmd = ["git"] + [q]`.
    let read = |front: bool| {
        handle(|b| {
            let q = input(b);
            let (own, git) = (b.list(&[q]), words(b, &["git"]));
            let cmd = if front {
                plus(b, own, git)
            } else {
                plus(b, git, own)
            };
            let program = b.field(cmd, "0");
            let p = b.global("proc");
            b.method(p, "spawn", &[program]);
        })
    };
    assert!(is_decided(&read(true)));
    assert!(!is_decided(&read(false)));
    // The argument is the program, whatever it is made of.
    assert!(is_decided(&handle(|b| {
        let q = input(b);
        let p = b.global("proc");
        b.method(p, "spawn", &[q]);
    })));
}

#[test]
fn the_evidence_shows_the_calls_between_the_program_and_the_sink() {
    // `parts = q.split(); cmd = listx.copy(parts); proc.run_vector(cmd)`.
    let r = handle(|b| {
        let q = input(b);
        let parts = b.method(q, "split", &[]);
        let l = b.global("listx");
        let cmd = b.method(l, "copy", &[parts]);
        run_vector(b, cmd);
    });
    let c = only(&r, VulnClass::CommandInjection);
    assert!(decided(&c), "{c:#?}");
    let kinds: Vec<StepKind> = c.witness.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        [
            StepKind::Source,
            StepKind::Propagate,
            StepKind::Propagate,
            StepKind::Sink
        ],
        "{:#?}",
        c.witness
    );
    for id in ["t.argv.split", "t.argv.copy"] {
        assert!(
            c.atoms
                .iter()
                .any(|a| a.id == id && a.role == AtomRole::Propagator),
            "{id} is not listed: {:?}",
            c.atoms
        );
    }
}

#[test]
fn a_list_literal_at_the_call_keeps_a_constant_program() {
    assert_none(&handle(|b| {
        let q = input(b);
        let git = b.str("git");
        let cmd = b.list(&[git, q]);
        run_vector(b, cmd);
    }));
}

/// A split text that is `<program> -v`, or `git <q>`.
#[test]
fn a_split_text_starts_with_its_first_part() {
    let split = |front: bool| {
        handle(|b| {
            let q = input(b);
            let text = if front {
                b.concat(&[lit(" "), val(q), lit(" -v")])
            } else {
                b.concat(&[lit("git "), val(q)])
            };
            let cmd = b.method(text, "split", &[]);
            run_vector(b, cmd);
        })
    };
    assert!(is_decided(&split(true)));
    assert!(!is_decided(&split(false)));
}

/// `bound` is among the bounds the analysis reached.
fn reached(r: &FlowResult, bound: Bound) -> bool {
    r.capped.iter().any(|c| c.bound == bound.name())
}

#[test]
fn past_a_bound_of_the_walk_the_value_is_held_and_the_bound_has_its_row() {
    // `[q]` behind branch merges: one visit each, up to 256.
    let behind = |merges: usize| {
        handle(|b| {
            let q = input(b);
            let list = b.list(&[q]);
            let cmd = merged(b, list, merges);
            run_vector(b, cmd);
        })
    };
    // The argument itself is one of the merges; the list and its element are visited too.
    let inside = behind(254);
    assert!(is_decided(&inside));
    let past = behind(255);
    assert!(!is_decided(&past));
    assert!(reached(&past, Bound::TargetVisits), "{:?}", past.capped);
}

#[test]
fn a_long_list_is_walked_within_the_steps_of_a_landing() {
    // `[*[], *[], ..., q]`: every empty list in front is looked at.
    let after_empty_lists = |lists: usize| {
        handle(|b| {
            let q = input(b);
            let own = b.list(&[]);
            let list = spreads_then(b, &vec![own; lists], q);
            let more = words(b, &["-v"]);
            let cmd = plus(b, list, more);
            run_vector(b, cmd);
        })
    };
    assert!(is_decided(&after_empty_lists(100)));
    let past = after_empty_lists(70_000);
    assert!(!is_decided(&past));
    assert!(reached(&past, Bound::LandingSteps), "{:?}", past.capped);
}

#[test]
fn past_the_steps_of_a_scan_a_list_is_reported_without_the_condition() {
    // `cmd = [*[], *[], ..., q] + ["-v"]`, run by many calls: each walk takes all its steps. The
    // calls behind the bound are reported as if nothing had been looked at, and none is lost.
    let run_by = |calls: usize| {
        handle(|b| {
            let q = input(b);
            let own = b.list(&[]);
            let list = spreads_then(b, &vec![own; 60_000], q);
            let more = words(b, &["-v"]);
            let cmd = plus(b, list, more);
            for _ in 0..calls {
                run_vector(b, cmd);
            }
        })
    };
    let inside = run_by(20);
    assert_eq!(inside.candidates.len(), 20);
    assert!(inside.candidates.iter().all(held));
    assert!(!reached(&inside, Bound::ArgumentVectorSteps));
    let past = run_by(90);
    assert_eq!(past.candidates.len(), 90);
    assert!(past.candidates.iter().any(held));
    assert!(past.candidates.iter().any(decided));
    assert!(past.candidates.iter().all(|c| held(c) != decided(c)));
    assert!(reached(&past, Bound::ArgumentVectorSteps));
}

#[test]
fn the_texts_of_a_list_count_as_steps() {
    // `cmd = ["ls", <400,000 letters>] + [q]`, run by many calls.
    let run_by = |calls: usize| {
        handle(|b| {
            let q = input(b);
            let first = words(b, &["ls", &"a".repeat(400_000)]);
            let more = b.list(&[q]);
            let cmd = plus(b, first, more);
            for _ in 0..calls {
                run_vector(b, cmd);
            }
        })
    };
    let inside = run_by(20);
    assert!(inside.candidates.iter().all(held));
    assert!(!reached(&inside, Bound::ArgumentVectorSteps));
    let past = run_by(100);
    assert_eq!(past.candidates.len(), 100);
    assert!(reached(&past, Bound::ArgumentVectorSteps));
}

#[test]
fn a_call_with_many_arguments_is_looked_at_once_for_each_sink() {
    // `cmd = listx.chain(<first>, q.part, q.part, ..., <last>)`, run by several calls. Which
    // arguments may give the first element is found once, not again for each one behind it.
    let chained = |front: bool, many: usize| {
        handle(|b| {
            let q = input(b);
            let (own, git) = (b.list(&[q]), words(b, &["git"]));
            let (first, last) = if front { (own, git) } else { (git, own) };
            let mut args = vec![first];
            args.extend((0..many).map(|_| b.field(q, "part")));
            args.push(last);
            let l = b.global("listx");
            let cmd = b.method(l, "chain", &args);
            for _ in 0..20 {
                run_vector(b, cmd);
            }
        })
    };
    for front in [true, false] {
        let r = chained(front, 10_000);
        assert_eq!(r.candidates.len(), 20, "{front}");
        assert!(r.candidates.iter().all(|c| decided(c) == front), "{front}");
        assert!(!reached(&r, Bound::LandingSteps), "{:?}", r.capped);
    }
}

#[test]
fn the_first_of_more_arguments_than_are_looked_at_is_the_program() {
    // `cmd = listx.chain(q.part, q.part, ...)`: any argument may be the first that is not empty,
    // and the first one is found before the bound ends the walk.
    let r = handle(|b| {
        let q = input(b);
        let args: Vec<ValueId> = (0..40_000).map(|_| b.field(q, "part")).collect();
        let l = b.global("listx");
        let cmd = b.method(l, "chain", &args);
        run_vector(b, cmd);
    });
    assert!(is_decided(&r));
    assert!(reached(&r, Bound::LandingSteps), "{:?}", r.capped);
}

#[test]
fn many_arguments_that_may_be_empty_take_no_time_for_each_pair() {
    // `cmd = listx.chain(q.part, q.part, ...)`, run by many calls: no argument surely holds an
    // element, so none ends the search for those in front of the next one. The limit is loose:
    // looked at again for each argument behind it, they take minutes.
    let started = Instant::now();
    let r = handle(|b| {
        let q = input(b);
        let args: Vec<ValueId> = (0..10_000).map(|_| b.field(q, "part")).collect();
        let l = b.global("listx");
        let cmd = b.method(l, "chain", &args);
        for _ in 0..100 {
            run_vector(b, cmd);
        }
    });
    let took = started.elapsed();
    assert!(took < Duration::from_secs(60), "took {took:?}");
    assert_eq!(r.candidates.len(), 100);
    assert!(r.candidates.iter().all(decided));
}

#[test]
fn arguments_given_by_name_are_looked_at_once() {
    // `def start(**options): proc.run_vector(options["cmd"])`, called with many names.
    let started = |front: bool| {
        scan(
            |m| {
                let f = m.func("start", &["options"]);
                m.param_kind(f, 0, ParamKind::KwArgs);
                let mut b = m.f(f);
                let options = b.param(0);
                let cmd = b.field(options, "cmd");
                run_vector(&mut b, cmd);
            },
            |b| {
                let q = input(b);
                let (own, git) = (b.list(&[q]), words(b, &["git"]));
                let (left, right) = if front { (own, git) } else { (git, own) };
                let cmd = plus(b, left, right);
                let names: Vec<String> = (0..20_000).map(|i| format!("n{i}")).collect();
                let mut given: Vec<(&str, ValueId)> =
                    names.iter().map(|n| (n.as_str(), q)).collect();
                given.push(("cmd", cmd));
                let start = b.global("start");
                b.call_kw(start, &[], &given);
            },
        )
    };
    assert!(is_decided(&started(true)));
    assert!(!is_decided(&started(false)));
}

#[test]
fn a_list_behind_many_merges_is_not_taken_to_be_empty() {
    // `cmd = <[] behind merges>; cmd.append(q)`.
    let appended = |merges: usize| {
        handle(|b| {
            let q = input(b);
            let own = b.list(&[]);
            let cmd = merged(b, own, merges);
            b.method(cmd, "append", &[q]);
            run_vector(b, cmd);
        })
    };
    assert!(is_decided(&appended(15)));
    let past = appended(16);
    assert!(!is_decided(&past));
    assert!(reached(&past, Bound::TargetDepth), "{:?}", past.capped);
}

#[test]
fn a_sink_without_a_witness_is_listed_once() {
    // The program and an argument, each behind a chain of values no witness search gets through
    // within its bound.
    let modules = module(
        |_| {},
        |b| {
            let (tool, picture) = (input(b), setting(b));
            let (tool, picture) = (merged(b, tool, 40), merged(b, picture, 40));
            let (first, rest) = (b.list(&[tool]), b.list(&[picture]));
            let cmd = plus(b, first, rest);
            run_vector(b, cmd);
        },
    );
    let bounded = |steps: u64| FlowOptions {
        bounds: WorkBounds {
            max_witness_steps: steps,
            max_witness_total_steps: steps,
            ..WorkBounds::default()
        },
        ..FlowOptions::default()
    };
    let r = analyze(&modules, &specs(&[PACK]), &bounded(8));
    assert!(r.candidates.is_empty(), "{:#?}", r.candidates);
    assert_eq!(r.unwitnessed.len(), 1, "{:?}", r.unwitnessed);
    let r = analyze(&modules, &specs(&[PACK]), &FlowOptions::default());
    assert_eq!(r.candidates.len(), 2, "{:#?}", r.candidates);
    assert!(r.unwitnessed.is_empty(), "{:?}", r.unwitnessed);
}
