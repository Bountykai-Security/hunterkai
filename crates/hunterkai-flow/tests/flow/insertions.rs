//! Values inserted into a list at a known position (a propagator's `at`, a slice assignment)
//! land at that position, so an argument vector's program is the value inserted before it and
//! not the one inserted after it; an index that is not a literal may put a value anywhere.

use hunterkai_core::VulnClass;
use hunterkai_flow::FlowResult;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, run, specs};
use hunterkai_ir::{ContainerKind, Entry, ValueId, ValueKind};

use crate::common::{assert_none, only};

/// A Python pack: a request value, an argument-vector sink whose program is element 0, and list
/// methods that add at the end, at the start and at an index.
const INSERT_PACK: &str = r#"
pack: t-insert
family: python
version: 1
sources:
  - id: t.ins.input
    path: inputs.read()
sinks:
  - id: t.ins.run
    path: proc.run_vector
    class: command-injection
    field: "0"
    position: argv
    fix_note: command
propagators:
  - id: t.ins.append
    path: "**.append"
    from: [0]
    to: receiver
  - id: t.ins.prepend
    path: "**.prepend"
    from: [0]
    to: receiver
    at: start
  - id: t.ins.insert
    path: "**.insert"
    from: [1]
    to: receiver
    at: {arg: 0}
  - id: t.ins.splice
    path: "**.splice"
    from: [2, 3]
    to: receiver
    at: {arg: 0}
"#;

/// `cmd = [<own>]`, `build(b, cmd, q)` to add the request value `q`, then
/// `proc.run_vector(cmd)`.
fn vector(own: &[&str], build: impl FnOnce(&mut FnBuilder<'_>, ValueId, ValueId)) -> FlowResult {
    let mut m = ModuleBuilder::python("app/vcs.py");
    let f = m.func("handle", &["where"]);
    {
        let mut b = m.f(f);
        let i = b.global("inputs");
        let q = b.method(i, "read", &[]);
        let elements: Vec<ValueId> = own.iter().map(|s| b.str(s)).collect();
        let cmd = b.list(&elements);
        build(&mut b, cmd, q);
        let p = b.global("proc");
        b.method(p, "run_vector", &[cmd]);
    }
    run(vec![m.build()], &specs(&[INSERT_PACK]))
}

fn insert_at(at: i64) -> impl FnOnce(&mut FnBuilder<'_>, ValueId, ValueId) {
    move |b, cmd, q| {
        let i = b.num(at);
        b.method(cmd, "insert", &[i, q]);
    }
}

#[test]
fn a_value_inserted_at_index_zero_is_the_program() {
    // Taken to be added at the end, it would leave `git` the program.
    only(&vector(&["git"], insert_at(0)), VulnClass::CommandInjection);
}

#[test]
fn a_value_inserted_after_the_program_leaves_it_alone() {
    assert_none(&vector(&["git", "log"], insert_at(1)));
}

#[test]
fn a_value_added_at_the_start_is_the_program() {
    only(
        &vector(&["git"], |b, cmd, q| {
            b.method(cmd, "prepend", &[q]);
        }),
        VulnClass::CommandInjection,
    );
}

#[test]
fn spliced_values_land_at_the_index() {
    let splice = |at: i64| {
        move |b: &mut FnBuilder<'_>, cmd: ValueId, q: ValueId| {
            let (i, none) = (b.num(at), b.num(0));
            let flag = b.str("--quiet");
            b.method(cmd, "splice", &[i, none, flag, q]);
        }
    };
    // `splice(0, 0, "--quiet", q)`: the program is the constant flag, `q` comes after it.
    assert_none(&vector(&["git"], splice(0)));
    assert_none(&vector(&["git", "log"], splice(1)));
    // `splice(0, 0, q)` puts the request value first.
    only(
        &vector(&["git"], |b, cmd, q| {
            let (i, none) = (b.num(0), b.num(0));
            b.method(cmd, "splice", &[i, none, q]);
        }),
        VulnClass::CommandInjection,
    );
}

#[test]
fn an_index_that_is_not_a_literal_may_put_the_value_anywhere() {
    only(
        &vector(&["git", "log"], |b, cmd, q| {
            let i = b.param(0);
            b.method(cmd, "insert", &[i, q]);
        }),
        VulnClass::CommandInjection,
    );
    // A negative index counts from the end: where that is is not known here.
    only(
        &vector(&["git", "log"], insert_at(-1)),
        VulnClass::CommandInjection,
    );
}

#[test]
fn a_value_added_at_the_end_still_follows_the_lists_own_elements() {
    assert_none(&vector(&["git"], |b, cmd, q| {
        b.method(cmd, "append", &[q]);
    }));
}

/// `cmd[start:stop] = value` with `start` and `stop` literals (or `None`).
fn slice_assign(b: &mut FnBuilder<'_>, cmd: ValueId, start: Option<i64>, value: ValueId) {
    let s = match start {
        Some(n) => b.num(n),
        None => b.null(),
    };
    let stop = b.num(start.unwrap_or(0));
    let step = b.null();
    let key = b.value(ValueKind::Container {
        container: ContainerKind::Tuple,
        entries: [s, stop, step]
            .into_iter()
            .map(|value| Entry { key: None, value })
            .collect(),
    });
    b.store_index(cmd, key, value);
}

#[test]
fn a_slice_assignment_puts_a_list_literals_elements_at_their_positions() {
    // `cmd[1:1] = [q]` after `git`: the program stays `git`.
    assert_none(&vector(&["git", "log"], |b, cmd, q| {
        let v = b.list(&[q]);
        slice_assign(b, cmd, Some(1), v);
    }));
    // `cmd[0:0] = [q]` and `cmd[:0] = [q]`: the request value is the program.
    for start in [Some(0), None] {
        only(
            &vector(&["git"], |b, cmd, q| {
                let v = b.list(&[q]);
                slice_assign(b, cmd, start, v);
            }),
            VulnClass::CommandInjection,
        );
    }
}

#[test]
fn a_slice_assignment_of_a_value_of_unknown_length_may_land_anywhere() {
    // `cmd[1:1] = q`: its elements are not known, so any position may hold them.
    only(
        &vector(&["git", "log"], |b, cmd, q| {
            slice_assign(b, cmd, Some(1), q)
        }),
        VulnClass::CommandInjection,
    );
}
