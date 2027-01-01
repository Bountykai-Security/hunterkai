//! Checked values: the element of a filtered comprehension holds its input's data. A check the
//! flow analysis does not recognise changes no finding, and a witness through a checked value
//! has the steps of the same flow without the check. A recognised check proves which
//! characters the element can hold, which clears the classes such a value cannot carry: path
//! traversal for one path segment, and SQL injection only where a word lands inside quotes of
//! query text. A program, a host or a column a word names is still the attacker's choice.

use hunterkai_core::VulnClass;
use hunterkai_core::record::StepKind;
use hunterkai_flow::FlowResult;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, lit, run, specs, val};
use hunterkai_ir::{
    Check, CompareOp, ContainerKind, Entry, Formula, Module, OpKind, Value, ValueId, ValueKind,
};

use crate::common::*;

/// `views.py` with `search()`: `cur.execute("SELECT " + "".join([c for c in request.args.get("q")
/// if flag]))`, written without the check on the element. Returns the module, the function and
/// the element, the list and the condition values.
fn joined_query() -> (Module, usize, ValueId, ValueId, ValueId) {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let f = m.func("search", &[]);
    let (element, list, flag) = {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let element = b.iter(q);
        let flag = b.global("flag");
        let list = b.list(&[element]);
        let joined = b.concat(&[val(list)]);
        let sql = b.concat(&[lit("SELECT "), val(joined)]);
        py_execute(&mut b, sql);
        (element, list, flag)
    };
    (m.build(), f as usize, element, list, flag)
}

/// The same module with the list's element checked by `formula`. The checked value is the
/// function's last value, so every other value keeps its place and its line.
fn with_check(m: &Module, f: usize, element: ValueId, list: ValueId, formula: Formula) -> Module {
    let mut m = m.clone();
    let func = &mut m.functions[f];
    let span = func.values[list as usize].span();
    let checked = func.values.len() as ValueId;
    func.checks.push(Check { formula, span });
    func.values.push(Value {
        kind: ValueKind::Checked {
            value: element,
            check: 0,
        },
        span: span.into(),
    });
    if let ValueKind::Container { entries, .. } = &mut func.values[list as usize].kind {
        entries[0].value = checked;
    }
    m
}

fn findings(r: &FlowResult) -> &[hunterkai_flow::FlowCandidate] {
    &r.candidates
}

#[test]
fn an_unrecognised_check_changes_no_finding_and_no_witness_step() {
    let (plain, f, element, list, flag) = joined_query();
    let checked = with_check(&plain, f, element, list, Formula::Atom { value: flag });
    let specs = py_specs();
    let before = run(vec![plain], &specs);
    let after = run(vec![checked], &specs);
    let c = only(&before, VulnClass::SqlInjection);
    assert!(c.witness.len() >= 3, "{:#?}", c.witness);
    assert_eq!(findings(&after), findings(&before));
    assert_eq!(after.unwitnessed, before.unwitnessed);
}

#[test]
fn a_check_on_another_value_changes_nothing_either() {
    let (plain, f, element, list, _) = joined_query();
    // `c for c in q if not c` names the element itself, but proves nothing about it.
    let checked = with_check(
        &plain,
        f,
        element,
        list,
        Formula::Not {
            part: Box::new(Formula::Atom { value: element }),
        },
    );
    let specs = py_specs();
    let before = run(vec![plain], &specs);
    let after = run(vec![checked], &specs);
    assert_eq!(findings(&after), findings(&before));
}

/// A pack with character checks, a path sink of an invented file API, and a process sink
/// whose argument vector names the program that runs first.
const CHECKS_PACK: &str = r#"
pack: t-py-checks
family: python
version: 1
sinks:
  - id: t.py.open
    path: fsx.open
    class: path-traversal
    fix_note: path-confine
  - id: t.py.spawn
    path: procx.spawn
    class: command-injection
    field: "0"
    position: argv
    fix_note: command
character_checks:
  - id: t.py.letters-digits
    path: "**.isalnum"
    alphabet: [letters, digits]
  - id: t.py.digits
    path: "**.isdigit"
    alphabet: [digits]
"#;

/// The values a condition of [`filtered`] is built from.
struct Cond {
    /// The element `c`.
    c: ValueId,
    /// `request.args.get("p")`: another request value.
    other: ValueId,
}

/// Builds a module-level value.
type Allowed<'a> = &'a dyn Fn(&mut FnBuilder<'_>) -> ValueId;

/// `views.py` with `search()`: `c` iterates `request.args.get("q")` (and, with `objects`, an
/// object of a class of the scan too). The element `c`, checked by the formula `cond` builds,
/// is joined into a quoted string literal of query text (`cur.execute`), a path (`fsx.open`)
/// and a URL host (`net.get`), and the list of elements names the program of a process
/// (`procx.spawn([names[0], "--version"])`). A module-level `ALLOWED` is bound to what
/// `allowed` builds, when given.
fn filtered(
    objects: bool,
    allowed: Option<Allowed<'_>>,
    cond: impl FnOnce(&mut FnBuilder<'_>, &Cond) -> Formula,
) -> FlowResult {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    py_cursor(&mut m);
    m.import_module("fsx");
    m.import_module("net");
    m.import_module("procx");
    if let Some(allowed) = allowed {
        let v = allowed(&mut m.body());
        m.bind_value("ALLOWED", v);
    }
    let class = m.class("Label", &[]);
    let f = m.func("search", &[]);
    let (first, checked) = {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let iterable = if objects {
            let cls = b.class_value(class);
            let label = b.call(cls, &[]);
            b.list(&[label, q])
        } else {
            q
        };
        let c = b.iter(iterable);
        let r = b.global("request");
        let args = b.field(r, "args");
        let k = b.str("p");
        let other = b.method(args, "get", &[k]);
        let first = other + 1;
        let formula = cond(&mut b, &Cond { c, other });
        let checked = b.checked(c, formula);
        let list = b.list(&[checked]);
        let joined = b.concat(&[val(list)]);
        let sql = b.concat(&[
            lit("SELECT id FROM items WHERE name = '"),
            val(joined),
            lit("'"),
        ]);
        py_execute(&mut b, sql);
        let fsx = b.global("fsx");
        b.method(fsx, "open", &[joined]);
        let url = b.concat(&[lit("https://"), val(joined), lit("/status")]);
        let net = b.global("net");
        b.method(net, "get", &[url]);
        let zero = b.num(0);
        let program = b.index(list, zero);
        let version = b.str("--version");
        let argv = b.list(&[program, version]);
        let procx = b.global("procx");
        b.method(procx, "spawn", &[argv]);
        (first, checked)
    };
    let mut module = m.build();
    // The condition is written from its first value to the checked element.
    let func = &mut module.functions[f as usize];
    let (start, end) = (
        func.values[first as usize].span(),
        func.values[checked as usize].span(),
    );
    for check in func.checks.iter_mut() {
        check.span = hunterkai_core::Span {
            end_byte: end.end_byte,
            end_line: end.end_line,
            end_col: end.end_col,
            ..start
        };
    }
    run(vec![module], &specs(&[PY_PACK, CHECKS_PACK]))
}

/// The classes of the candidates, sorted and unique.
fn classes(r: &FlowResult) -> Vec<VulnClass> {
    let mut out: Vec<VulnClass> = r.candidates.iter().map(|c| c.class).collect();
    out.sort();
    out.dedup();
    out
}

/// `recv.name()`.
fn predicate(b: &mut FnBuilder<'_>, recv: ValueId, name: &str) -> Formula {
    Formula::Atom {
        value: b.method(recv, name, &[]),
    }
}

/// `left <op> right`, written from the value `from` on: the literals the comparison itself
/// holds are the values built from `from` on.
fn compare(
    b: &mut FnBuilder<'_>,
    op: CompareOp,
    left: ValueId,
    right: ValueId,
    from: ValueId,
) -> Formula {
    let value = b.op(OpKind::Compare, &[left, right]);
    b.span_from(value, from);
    Formula::Compare { op, value }
}

/// Every class [`filtered`] reports when nothing is cleared.
const EVERY_CLASS: [VulnClass; 4] = [
    VulnClass::SqlInjection,
    VulnClass::CommandInjection,
    VulnClass::PathTraversal,
    VulnClass::Ssrf,
];

/// What [`filtered`] reports for letters, digits and `_`: a program and a host are still the
/// attacker's choice.
const WORD_KEEPS: [VulnClass; 2] = [VulnClass::CommandInjection, VulnClass::Ssrf];

/// What [`filtered`] reports for one path segment that is not a word: the quoted query text,
/// the program and the host.
const SEGMENT_KEEPS: [VulnClass; 3] = [
    VulnClass::SqlInjection,
    VulnClass::CommandInjection,
    VulnClass::Ssrf,
];

#[test]
fn every_class_fires_without_a_recognised_check() {
    let r = filtered(false, None, |b, x| predicate(b, x.c, "isspace"));
    assert_eq!(classes(&r), EVERY_CLASS.to_vec());
}

#[test]
fn letters_and_digits_clear_quoted_query_text_and_paths_but_never_a_program_or_a_host() {
    let r = filtered(false, None, |b, x| predicate(b, x.c, "isalnum"));
    assert_eq!(classes(&r), WORD_KEEPS.to_vec());
    // The host's witness passes through the checked element without a step of its own.
    let c = only(&r, VulnClass::Ssrf);
    let kinds: Vec<StepKind> = c.witness.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        vec![
            StepKind::Source,
            StepKind::Field,
            StepKind::Assign,
            StepKind::Concat,
            StepKind::Concat,
            StepKind::Sink
        ],
        "{:#?}",
        c.witness
    );
    only(&r, VulnClass::CommandInjection);
}

#[test]
fn a_disjunction_adds_its_characters_and_a_separator_keeps_paths() {
    // `c.isalnum() or c in "-_. "`: a file name, not a word.
    let r = filtered(false, None, |b, x| {
        let marks = b.str("-_. ");
        alnum_or_in(b, x.c, marks, marks)
    });
    assert_eq!(classes(&r), SEGMENT_KEEPS.to_vec());
    // `c.isalnum() or "/" == c`: a path.
    let r = filtered(false, None, |b, x| {
        let alnum = predicate(b, x.c, "isalnum");
        let slash = b.str("/");
        let eq = compare(b, CompareOp::Eq, slash, x.c, slash);
        Formula::Or {
            parts: vec![alnum, eq],
        }
    });
    assert_eq!(classes(&r), EVERY_CLASS.to_vec());
    // `c.isalnum() or c == "'"`: a quote ends the quoted literal of the query.
    let r = filtered(false, None, |b, x| {
        let alnum = predicate(b, x.c, "isalnum");
        let quote = b.str("'");
        let eq = compare(b, CompareOp::Eq, x.c, quote, quote);
        Formula::Or {
            parts: vec![alnum, eq],
        }
    });
    assert_eq!(classes(&r), SEGMENT_KEEPS.to_vec());
    // `c.isalnum() or flag`: one part proves nothing, so the disjunction proves nothing.
    let r = filtered(false, None, |b, x| {
        let alnum = predicate(b, x.c, "isalnum");
        let flag = b.global("flag");
        Formula::Or {
            parts: vec![alnum, Formula::Atom { value: flag }],
        }
    });
    assert_eq!(classes(&r), EVERY_CLASS.to_vec());
}

#[test]
fn a_conjunction_keeps_what_every_proved_part_allows() {
    // `c.isdigit() and c != "0"`: the comparison proves nothing and leaves the digits.
    let r = filtered(false, None, |b, x| {
        let digits = predicate(b, x.c, "isdigit");
        let zero = b.str("0");
        let ne = compare(b, CompareOp::NotEq, x.c, zero, zero);
        Formula::And {
            parts: vec![digits, ne],
        }
    });
    assert_eq!(classes(&r), WORD_KEEPS.to_vec());
    // `c in "ab/" and c.isalnum()`: the slash is no letter or digit.
    let r = filtered(false, None, |b, x| {
        let text = b.str("ab/");
        let listed = compare(b, CompareOp::In, x.c, text, text);
        let alnum = predicate(b, x.c, "isalnum");
        Formula::And {
            parts: vec![listed, alnum],
        }
    });
    assert_eq!(classes(&r), WORD_KEEPS.to_vec());
}

#[test]
fn deny_tests_negations_and_other_values_prove_nothing() {
    // `c not in "/\\"`: every other character passes.
    let r = filtered(false, None, |b, x| {
        let seps = b.str("/\\");
        compare(b, CompareOp::NotIn, x.c, seps, seps)
    });
    assert_eq!(classes(&r), EVERY_CLASS.to_vec());
    // `not c.isalnum()`.
    let r = filtered(false, None, |b, x| Formula::Not {
        part: Box::new(predicate(b, x.c, "isalnum")),
    });
    assert_eq!(classes(&r), EVERY_CLASS.to_vec());
    // A predicate on another value says nothing about the element.
    let r = filtered(false, None, |b, x| predicate(b, x.other, "isalnum"));
    assert_eq!(classes(&r), EVERY_CLASS.to_vec());
    // Membership in another request value proves nothing either.
    let r = filtered(false, None, |b, x| {
        compare(b, CompareOp::In, x.c, x.other, x.other)
    });
    assert_eq!(classes(&r), EVERY_CLASS.to_vec());
}

#[test]
fn an_object_of_a_class_of_the_scan_proves_nothing() {
    // The element may be a `Label`, whose methods are code of the scan.
    let r = filtered(true, None, |b, x| predicate(b, x.c, "isalnum"));
    assert_eq!(classes(&r), EVERY_CLASS.to_vec());
}

/// `("-", "_")`.
fn dash_underscore(b: &mut FnBuilder<'_>) -> ValueId {
    let dash = b.str("-");
    let under = b.str("_");
    b.value(ValueKind::Container {
        container: ContainerKind::Tuple,
        entries: vec![
            Entry {
                key: None,
                value: dash,
            },
            Entry {
                key: None,
                value: under,
            },
        ],
    })
}

/// `c.isalnum() or c in <what>`, the comparison written from `from` on.
fn alnum_or_in(b: &mut FnBuilder<'_>, c: ValueId, what: ValueId, from: ValueId) -> Formula {
    let alnum = predicate(b, c, "isalnum");
    let listed = compare(b, CompareOp::In, c, what, from);
    Formula::Or {
        parts: vec![alnum, listed],
    }
}

#[test]
fn listed_strings_count_where_the_comparison_writes_them_or_a_module_binds_them_once() {
    let in_allowed = |b: &mut FnBuilder<'_>, x: &Cond| {
        let allowed = b.global("ALLOWED");
        alnum_or_in(b, x.c, allowed, allowed)
    };
    // A module-level tuple of strings cannot change: its characters.
    let r = filtered(false, Some(&dash_underscore), in_allowed);
    assert_eq!(classes(&r), SEGMENT_KEEPS.to_vec());
    // A module-level list may change: it proves nothing.
    let list = |b: &mut FnBuilder<'_>| {
        let dash = b.str("-");
        b.list(&[dash])
    };
    let r = filtered(false, Some(&list), in_allowed);
    assert_eq!(classes(&r), EVERY_CLASS.to_vec());
    // A list written in the comparison is built anew for every test: its characters.
    let r = filtered(false, None, |b, x| {
        let dash = b.str("-");
        let dot = b.str(".");
        let marks = b.list(&[dash, dot]);
        alnum_or_in(b, x.c, marks, dash)
    });
    assert_eq!(classes(&r), SEGMENT_KEEPS.to_vec());
    // So is a string.
    let r = filtered(false, None, |b, x| {
        let marks = b.str("-.");
        alnum_or_in(b, x.c, marks, marks)
    });
    assert_eq!(classes(&r), SEGMENT_KEEPS.to_vec());
}

#[test]
fn listed_strings_a_local_name_holds_prove_nothing() {
    // `(ok := ["-", "."]).append("/") is None and c in ok`: the list is written in the
    // condition, not in the comparison, and the condition changes it before the test.
    let r = filtered(false, None, |b, x| {
        let dash = b.str("-");
        let dot = b.str(".");
        let marks = b.list(&[dash, dot]);
        let slash = b.str("/");
        let grown = b.method(marks, "append", &[slash]);
        let listed = compare(b, CompareOp::In, x.c, marks, grown);
        Formula::And {
            parts: vec![Formula::Atom { value: grown }, listed],
        }
    });
    assert_eq!(classes(&r), EVERY_CLASS.to_vec());
    // A tuple or a string a local name holds: a generator tests later, and a `:=` or a
    // closure may rebind the name between two tests.
    let r = filtered(false, None, |b, x| {
        let allowed = dash_underscore(b);
        let flag = b.global("flag");
        alnum_or_in(b, x.c, allowed, flag)
    });
    assert_eq!(classes(&r), EVERY_CLASS.to_vec());
    let r = filtered(false, None, |b, x| {
        let marks = b.str("-.");
        let flag = b.global("flag");
        alnum_or_in(b, x.c, marks, flag)
    });
    assert_eq!(classes(&r), EVERY_CLASS.to_vec());
}

/// The element of a filtered comprehension, joined: the list and the joined text.
#[derive(Clone, Copy)]
struct Joined {
    list: ValueId,
    name: ValueId,
}

/// `request.args.get("q")`'s characters, checked by `cond` and joined (in a function of `b`).
fn joined(
    b: &mut FnBuilder<'_>,
    raw: ValueId,
    cond: impl FnOnce(&mut FnBuilder<'_>, ValueId) -> Formula,
) -> Joined {
    let c = b.iter(raw);
    let formula = cond(b, c);
    let checked = b.checked(c, formula);
    let list = b.list(&[checked]);
    let name = b.concat(&[val(list)]);
    Joined { list, name }
}

/// `views.py` with `search()`: the characters of `request.args.get("q")`, checked by `cond`
/// and joined, go into the query text `query` builds, which `cur.execute` runs.
fn query_of(
    cond: impl FnOnce(&mut FnBuilder<'_>, ValueId) -> Formula,
    query: impl FnOnce(&mut FnBuilder<'_>, Joined) -> ValueId,
) -> FlowResult {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let name = joined(&mut b, q, cond);
        let sql = query(&mut b, name);
        py_execute(&mut b, sql);
    }
    run(vec![m.build()], &specs(&[PY_PACK, CHECKS_PACK]))
}

fn alnum(b: &mut FnBuilder<'_>, c: ValueId) -> Formula {
    predicate(b, c, "isalnum")
}

/// `before + name + after`.
fn around(
    before: &'static str,
    after: &'static str,
) -> impl Fn(&mut FnBuilder<'_>, Joined) -> ValueId {
    move |b, j| b.concat(&[lit(before), val(j.name), lit(after)])
}

#[test]
fn a_word_in_quoted_query_text_cannot_leave_the_quotes() {
    for (before, after) in [
        ("SELECT id FROM items WHERE owner = '", "'"),
        ("CREATE SEQUENCE \"bell_", "\""),
        ("SELECT `", "` FROM items"),
        (
            "SELECT 'it''s', id FROM items WHERE owner = '",
            "' AND id = $1",
        ),
    ] {
        let r = query_of(alnum, around(before, after));
        assert!(r.candidates.is_empty(), "{before:?}: {:#?}", r.candidates);
    }
}

#[test]
fn a_word_outside_quotes_still_chooses_a_column_or_a_keyword() {
    for (before, after) in [
        // `owner = owner` holds on every row.
        ("SELECT id FROM items WHERE owner = ", ""),
        ("SELECT id FROM items ORDER BY ", " DESC"),
        ("SELECT 'a' FROM ", ""),
        // A comment or a prefixed string leaves the quotes unclear.
        ("SELECT id -- owner's\nFROM items WHERE owner = '", "'"),
        ("SELECT id FROM items WHERE owner = E'", "'"),
    ] {
        let r = query_of(alnum, around(before, after));
        assert_eq!(classes(&r), vec![VulnClass::SqlInjection], "{before:?}");
    }
}

#[test]
fn quoted_text_clears_only_words_of_recognised_checks() {
    let quoted = around("SELECT id FROM items WHERE owner = '", "'");
    // A check that proves nothing.
    let r = query_of(|b, c| predicate(b, c, "isspace"), &quoted);
    assert_eq!(classes(&r), vec![VulnClass::SqlInjection]);
    // Letters, digits and a quote.
    let r = query_of(
        |b, c| {
            let quote = b.str("'");
            alnum_or_in(b, c, quote, quote)
        },
        &quoted,
    );
    assert_eq!(classes(&r), vec![VulnClass::SqlInjection]);
    // A word next to the request value itself.
    let r = query_of(alnum, |b, j| {
        let raw = py_arg(b);
        b.concat(&[
            lit("SELECT id FROM items WHERE owner = '"),
            val(j.name),
            lit("' AND tag = '"),
            val(raw),
            lit("'"),
        ])
    });
    assert_eq!(classes(&r), vec![VulnClass::SqlInjection]);
    // Something else added to the list of word characters before the join.
    let r = query_of(alnum, |b, j| {
        let quote = b.str("'");
        b.method(j.list, "append", &[quote]);
        quoted(b, j)
    });
    assert_eq!(classes(&r), vec![VulnClass::SqlInjection]);
}

/// `name[:16]`: the key of a slice is its `(start, stop, step)` tuple.
fn first_sixteen(b: &mut FnBuilder<'_>, name: ValueId) -> ValueId {
    let (start, stop, step) = (b.null(), b.num(16), b.null());
    let key = b.value(ValueKind::Container {
        container: ContainerKind::Tuple,
        entries: [start, stop, step]
            .map(|value| Entry { key: None, value })
            .to_vec(),
    });
    b.index(name, key)
}

/// `name[0]`.
fn first_character(b: &mut FnBuilder<'_>, name: ValueId) -> ValueId {
    b.field(name, "0")
}

/// `name[k]`, with a key that is neither a slice nor a constant position.
fn keyed_by_name(b: &mut FnBuilder<'_>, name: ValueId) -> ValueId {
    let k = b.global("k");
    b.index(name, k)
}

#[test]
fn a_slice_or_a_character_of_a_word_stays_a_word() {
    let parts: [fn(&mut FnBuilder<'_>, ValueId) -> ValueId; 2] = [first_sixteen, first_character];
    for part in parts {
        let r = query_of(alnum, |b, j| {
            let name = part(b, j.name);
            b.concat(&[
                lit("SELECT id FROM items WHERE owner = '"),
                val(name),
                lit("'"),
            ])
        });
        assert!(r.candidates.is_empty(), "{:#?}", r.candidates);
        // Outside quotes it still names a column.
        let r = query_of(alnum, |b, j| {
            let name = part(b, j.name);
            b.concat(&[lit("SELECT id FROM items ORDER BY "), val(name)])
        });
        assert_eq!(classes(&r), vec![VulnClass::SqlInjection]);
    }
    // Another key may name something else than a part of the word.
    let r = query_of(alnum, |b, j| {
        let name = keyed_by_name(b, j.name);
        b.concat(&[
            lit("SELECT id FROM items WHERE owner = '"),
            val(name),
            lit("'"),
        ])
    });
    assert_eq!(classes(&r), vec![VulnClass::SqlInjection]);
    // A position of the list reads what is stored into the list as well, at that position
    // (`xs[0] = "'"`) or at any (`xs[i] = "'"`), through the list or another reference to it.
    for (aliased, at_position) in [(false, true), (true, true), (false, false), (true, false)] {
        let r = query_of(alnum, |b, j| {
            let target = if aliased { b.phi(&[j.list]) } else { j.list };
            let quote = b.str("'");
            if at_position {
                b.store_field(target, "0", quote);
            } else {
                let i = b.global("i");
                b.store_index(target, i, quote);
            }
            let first = first_character(b, j.list);
            b.concat(&[
                lit("SELECT id FROM items WHERE owner = '"),
                val(first),
                lit("'"),
            ])
        });
        assert_eq!(
            classes(&r),
            vec![VulnClass::SqlInjection],
            "aliased {aliased}, at a position {at_position}"
        );
    }
}

/// `views.py`: `clean(raw)` returns the alphanumeric characters of `raw`, `store(name)` puts
/// `name` in a quoted literal of query text, and `search()` stores `clean(q)` (and, with
/// `raw_too`, `q` itself as well).
fn helpers(raw_too: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let clean = m.func("clean", &["raw"]);
    {
        let mut b = m.f(clean);
        let raw = b.param(0);
        let j = joined(&mut b, raw, alnum);
        b.ret(j.name);
    }
    let store = m.func("store", &["name"]);
    {
        let mut b = m.f(store);
        let name = b.param(0);
        let sql = b.concat(&[lit("INSERT INTO tags VALUES ('"), val(name), lit("')")]);
        py_execute(&mut b, sql);
    }
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let clean_fn = b.func_value(clean);
        let name = b.call(clean_fn, &[q]);
        let store_fn = b.func_value(store);
        b.call(store_fn, &[name]);
        if raw_too {
            b.call(store_fn, &[q]);
        }
    }
    run(vec![m.build()], &specs(&[PY_PACK, CHECKS_PACK]))
}

#[test]
fn a_word_a_helper_returns_or_takes_stays_a_word() {
    let r = helpers(false);
    assert!(r.candidates.is_empty(), "{:#?}", r.candidates);
    // Another call passes the request value itself.
    let r = helpers(true);
    assert_eq!(classes(&r), vec![VulnClass::SqlInjection]);
}

#[test]
fn a_word_past_the_bounds_counts_as_landing_outside_quotes() {
    let quoted = around("SELECT id FROM items WHERE owner = '", "'");
    let merged = |depth: usize| {
        let quoted = &quoted;
        move |b: &mut FnBuilder<'_>, j: Joined| {
            let mut name = j.name;
            for _ in 0..depth {
                name = b.phi(&[name]);
            }
            quoted(b, Joined { name, ..j })
        }
    };
    // A few merges deep, within the bounds: still a word.
    let r = query_of(alnum, merged(3));
    assert!(r.candidates.is_empty(), "{:#?}", r.candidates);
    // Twelve merges deep, past them: taken as landing outside quotes.
    let r = query_of(alnum, merged(12));
    assert_eq!(classes(&r), vec![VulnClass::SqlInjection]);
}
