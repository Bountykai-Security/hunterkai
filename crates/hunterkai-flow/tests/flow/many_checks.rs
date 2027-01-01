//! What a candidate says of the checks and the sanitizer calls around its path when there are more
//! of them than it names.

use std::collections::BTreeSet;

use hunterkai_core::{Span, VulnClass};
use hunterkai_flow::testkit::{ModuleBuilder, lit, run, specs, val};
use hunterkai_flow::{FlowResult, MAX_CHECK_SITES, MAX_SANITIZER_CALLS};
use hunterkai_ir::OpKind;

use crate::common::*;

/// A view that asks each function of `names` about its query parameter, puts the parameter in a
/// query, and the place of each question.
fn view_with_checks(names: &[String]) -> (FlowResult, Vec<(String, Span)>) {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let f = m.func("search", &[]);
    let answers: Vec<_> = {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let lib = b.global("rules");
        let answers = names
            .iter()
            .map(|name| {
                let answer = b.method(lib, name, &[q]);
                b.op(OpKind::Unary, &[answer]);
                answer
            })
            .collect();
        let sql = b.concat(&[lit("SELECT "), val(q)]);
        py_execute(&mut b, sql);
        answers
    };
    let places = names
        .iter()
        .zip(answers)
        .map(|(name, answer)| {
            let description = format!("check `rules.{name}` in app.views.search");
            (description, m.span_of(f, answer))
        })
        .collect();
    (run(vec![m.build()], &py_specs()), places)
}

/// The descriptions and the places a candidate names of these checks, and how many places it
/// only counts.
fn named(places: &[(String, Span)]) -> (Vec<String>, Vec<(String, Span)>, usize) {
    let descriptions: BTreeSet<&String> = places.iter().map(|(d, _)| d).collect();
    let mut sorted = places.to_vec();
    sorted.sort_by(|a, b| (&a.0, a.1.start_byte).cmp(&(&b.0, b.1.start_byte)));
    let omitted = sorted.len().saturating_sub(MAX_CHECK_SITES);
    sorted.truncate(MAX_CHECK_SITES);
    (descriptions.into_iter().cloned().collect(), sorted, omitted)
}

fn assert_sites(r: &FlowResult, sites: &[(String, Span)], omitted: usize) {
    let checks = &r.chop_checks[0];
    let found: Vec<(String, Span)> = checks
        .sites
        .iter()
        .map(|s| (s.description.clone(), s.location.span))
        .collect();
    assert_eq!(found, sites);
    assert_eq!(checks.omitted as usize, omitted);
}

#[test]
fn many_places_of_few_checks_name_every_check() {
    // Around the length from which a list is shortened, and far past it.
    for places in [2 * MAX_CHECK_SITES, 2 * MAX_CHECK_SITES + 1, 700] {
        let names: Vec<String> = (0..places).map(|i| format!("known{}", i % 40)).collect();
        let (r, places) = view_with_checks(&names);
        let (descriptions, sites, omitted) = named(&places);
        let c = only(&r, VulnClass::SqlInjection);
        assert_eq!(c.guards_on_chop, descriptions);
        assert_eq!(c.unlisted_guards, None);
        assert_sites(&r, &sites, omitted);
    }
}

#[test]
fn many_different_checks_name_the_first_and_count_the_rest() {
    let names: Vec<String> = (0..300).map(|i| format!("known{i}")).collect();
    let (r, places) = view_with_checks(&names);
    let (descriptions, sites, omitted) = named(&places);
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.guards_on_chop, descriptions[..MAX_CHECK_SITES]);
    assert_eq!(c.unlisted_guard_count(), 300 - MAX_CHECK_SITES);
    let unlisted = c.unlisted_guards.expect("the other checks are counted");
    assert_sites(&r, &sites, omitted);

    // The digest is of the checks that are not named, whatever their order in the code.
    let digest_with = |names: &[String]| {
        let (r, _) = view_with_checks(names);
        let c = only(&r, VulnClass::SqlInjection);
        assert_eq!(c.guards_on_chop, descriptions[..MAX_CHECK_SITES]);
        c.unlisted_guards
            .expect("the other checks are counted")
            .digest
    };
    let reversed: Vec<String> = names.iter().rev().cloned().collect();
    assert_eq!(digest_with(&reversed), unlisted.digest);
    let mut one_replaced = names.clone();
    one_replaced[299] = "known299a".to_string();
    assert_ne!(digest_with(&one_replaced), unlisted.digest);
}

/// `tool.run` runs a command and is itself a sanitizer for its class, as `tool.clean` is.
const TOOL_PACK: &str = r#"
pack: t-tool
family: python
version: 1
models: [webfw]
detect: [webfw]
sources:
  - id: t.tool.request
    path: "webfw.request.args.get()"
sinks:
  - id: t.tool.run
    path: tool.run
    class: command-injection
    fix_note: command
sanitizers:
  - id: t.tool.clean
    path: "tool.{run,clean}"
    classes: [command-injection]
  - id: t.tool.escape
    path: tool.escape
    classes: [xss-reflected]
propagators:
  - id: t.tool.upper
    path: "**.upper"
    from: [receiver]
"#;

#[test]
fn a_sanitizer_call_counts_once_and_the_sink_never() {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    let tool = m.import_module("tool");
    {
        let mut b = m.body();
        let t = b.import(tool);
        m.bind_value("tool", t);
    }
    let f = m.func("start", &[]);
    let (sinks, others): (Vec<_>, Vec<_>) = {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let up = b.method(q, "upper", &[]);
        let command = b.method(up, "upper", &[]);
        let t = b.global("tool");
        let first = b.method(t, "run", &[command]);
        // Each takes one value of the path, or both, or one and a value beside the path.
        let text = b.str("x");
        let mut others: Vec<_> = Vec::new();
        for _ in 0..MAX_SANITIZER_CALLS {
            others.push(b.method(t, "clean", &[q]));
            others.push(b.method(t, "clean", &[q, up]));
            others.push(b.method(t, "clean", &[up, text]));
            b.method(t, "escape", &[q]);
        }
        let second = b.method(t, "run", &[command]);
        (vec![first, second], others)
    };
    let span = |v| m.span_of(f, v);
    let sinks: Vec<Span> = sinks.into_iter().map(span).collect();
    let others: Vec<Span> = others.into_iter().map(span).collect();
    let r = run(vec![m.build()], &specs(&[TOOL_PACK]));
    // One candidate for each sink, in the order of the program.
    let at = |i: usize| r.candidates[i].sink.span.start_byte;
    assert!(r.candidates.len() == 2 && at(0) < at(1));
    for (near, other_sink) in r.chop_checks.iter().zip(sinks.iter().rev()) {
        // What may protect is every call above and the other sink, which takes the same value.
        let mut all: Vec<Span> = others.iter().chain([other_sink]).copied().collect();
        all.sort_by_key(|s| s.start_byte);
        let found: Vec<Span> = near.sanitizers.iter().map(|s| s.location.span).collect();
        assert_eq!(found, all[..MAX_SANITIZER_CALLS]);
        assert_eq!(
            near.sanitizers_omitted as usize,
            all.len() - MAX_SANITIZER_CALLS
        );
    }
}
