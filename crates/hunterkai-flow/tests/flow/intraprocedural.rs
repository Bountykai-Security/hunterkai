//! Flows inside one function: value kinds, sanitizers, propagators, unknown callees, heuristic
//! atoms, held classes, labels, partial regions and the witness shape.

use hunterkai_core::atoms::SinkPosition;
use hunterkai_core::record::{AtomRole, StepKind};
use hunterkai_core::{AtomOrigin, BlockingCause, EdgeTier, VulnClass};
use hunterkai_flow::testkit::{ModuleBuilder, lit, run, val};
use hunterkai_flow::{FlowOptions, MAX_SANITIZER_CALLS, SourceKind, analyze};
use hunterkai_ir::OpKind;
use hunterkai_specs::SourceLabel;

use crate::common::*;

/// `views.py`: request import, cursor, and one function `search` built by `body`.
fn py_view(
    body: impl FnOnce(&mut hunterkai_flow::testkit::FnBuilder<'_>),
) -> (ModuleBuilder, hunterkai_ir::FuncId) {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let f = m.func("search", &[]);
    body(&mut m.f(f));
    (m, f)
}

#[test]
fn request_value_reaches_query_text() {
    let (m, _) = py_view(|b| {
        let q = py_arg(b);
        let sql = b.concat(&[lit("SELECT * FROM t WHERE a = '"), val(q), lit("'")]);
        py_execute(b, sql);
    });
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(
        c.sink_atom, "t.py.sql",
        "the builtin sink wins over the heuristic one"
    );
    assert_eq!(c.family, hunterkai_core::LangFamily::Python);
    assert_eq!(c.fix_note, "sql-parameterize");
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    assert_eq!(c.blocking_cause, None);
    assert!(c.region_complete && !c.capped);
    assert_eq!(c.position, Some(SinkPosition::QueryText));
    assert_eq!(c.source_atoms, vec!["t.py.request-get".to_string()]);
    assert_eq!(c.source_kind, SourceKind::Api);
    assert_eq!(c.source_label, SourceLabel::UserInput);
    assert_eq!(c.source_text, "webfw.request.args.get()");
    assert_eq!(c.sink.path, "app/views.py");
    assert_eq!(c.sink.symbol.as_deref(), Some("app.views.search"));
    assert_eq!(c.sink_text, "<recv>.execute");
    let ids = atom_ids(&c);
    for id in [
        "t.py.request-get",
        "t.py.sql",
        "t.py.connect",
        "t.py.cursor",
    ] {
        assert!(ids.contains(&id.to_string()), "{id} missing from {ids:?}");
    }
    let sink_use = c.atoms.iter().find(|a| a.id == "t.py.sql").unwrap();
    assert_eq!(sink_use.role, AtomRole::Sink);
    assert_eq!(sink_use.origin, AtomOrigin::Builtin);
    // `args.get` (a source) and `execute` (a sink) are modelled; `connect` and `cursor` are
    // only typed, which is no flow model: they stay unknown.
    assert_eq!(r.call_sites.strict, 2);
    assert_eq!(r.call_sites.unknown, 2);
    assert!(r.unmodelled_calls.is_empty());
}

#[test]
fn witness_runs_from_source_to_sink() {
    let (m, _) = py_view(|b| {
        let q = py_arg(b);
        let sql = b.concat(&[lit("SELECT "), val(q)]);
        py_execute(b, sql);
    });
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    let kinds: Vec<StepKind> = c.witness.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        vec![StepKind::Source, StepKind::Concat, StepKind::Sink]
    );
    assert_eq!(c.witness[0].note, "source `t.py.request-get`");
    assert!(c.witness.last().unwrap().note.contains("t.py.sql"));
    assert!(c.witness.iter().all(|s| s.edge == EdgeTier::Strict));
    assert!(c.witness.iter().all(|s| s.location.path == "app/views.py"
        && s.location.symbol.as_deref() == Some("app.views.search")));
    assert_eq!(c.source, c.witness[0].location);
    // Steps are in source order.
    let lines: Vec<u32> = c
        .witness
        .iter()
        .map(|s| s.location.span.start_line)
        .collect();
    assert!(lines.windows(2).all(|w| w[0] <= w[1]), "{lines:?}");
}

#[test]
fn constant_query_is_not_a_flow() {
    let (m, _) = py_view(|b| {
        let _q = py_arg(b);
        let sql = b.str("SELECT 1");
        py_execute(b, sql);
    });
    let r = run(vec![m.build()], &py_specs());
    assert_none(&r);
    assert!(r.counters.sink_sites >= 1);
    assert!(r.counters.sources >= 1);
}

#[test]
fn phi_select_and_operators_carry_taint() {
    let (m, _) = py_view(|b| {
        let q = py_arg(b);
        let c = b.str("x");
        let p = b.phi(&[c, q]);
        let s = b.select(&[p, c]);
        let one = b.num(1);
        let o = b.op(OpKind::Arith, &[s, one]);
        let sql = b.concat(&[lit("SELECT "), val(o)]);
        py_execute(b, sql);
    });
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert!(c.witness.iter().any(|s| s.kind == StepKind::Assign));
    assert!(c.witness.iter().any(|s| s.kind == StepKind::Propagate));
}

#[test]
fn dict_entry_read_by_key() {
    let (m, _) = py_view(|b| {
        let q = py_arg(b);
        let k = b.str("const");
        let d = b.obj(&[("a", q), ("b", k)]);
        let a = b.field(d, "a");
        py_execute(b, a);
        let bb = b.field(d, "b");
        let eval = b.global("eval");
        b.call(eval, &[bb]);
    });
    let r = run(vec![m.build()], &py_specs());
    only(&r, VulnClass::SqlInjection);
    assert!(
        of_class(&r, VulnClass::CodeInjection).is_empty(),
        "the clean key must stay clean"
    );
}

#[test]
fn sanitizer_clears_only_its_classes() {
    let (m, _) = py_view(|b| {
        let q = py_arg(b);
        let s = b.global("sqldb");
        let quoted = b.method(s, "quote", &[q]);
        let sql = b.concat(&[lit("SELECT "), val(quoted)]);
        py_execute(b, sql);
        let eval = b.global("eval");
        b.call(eval, &[quoted]);
    });
    let r = run(vec![m.build()], &py_specs());
    assert!(of_class(&r, VulnClass::SqlInjection).is_empty());
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.sanitizers_on_chop, vec!["t.py.quote".to_string()]);
    assert!(c.witness.iter().any(|s| s.note.contains("sanitizer")));
    assert_eq!(c.blocking_cause, None);
    // It quotes SQL, which protects no call of `eval`.
    assert!(r.chop_checks[0].sanitizers.is_empty());
}

#[test]
fn sanitizers_for_the_class_are_located() {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let f = m.func("search", &[]);
    let quoted: Vec<_> = {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let s = b.global("sqldb");
        // The query holds the value as it came, too.
        let quoted: Vec<_> = (0..MAX_SANITIZER_CALLS + 2)
            .map(|_| b.method(s, "quote", &[q]))
            .collect();
        let sql = b.concat(&[lit("SELECT "), val(quoted[0]), val(q)]);
        py_execute(&mut b, sql);
        quoted
    };
    let spans: Vec<_> = quoted.iter().map(|&v| m.span_of(f, v)).collect();
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.sanitizers_on_chop, vec!["t.py.quote".to_string()]);
    let near = &r.chop_checks[0];
    let found: Vec<_> = near.sanitizers.iter().map(|s| s.location.span).collect();
    assert_eq!(found, spans[..MAX_SANITIZER_CALLS]);
    assert_eq!(near.sanitizers_omitted, 2);
    assert!(near.sanitizers.iter().all(|s| s.callee.contains("quote")));
}

#[test]
fn propagator_from_receiver_to_result() {
    let (m, _) = py_view(|b| {
        let q = py_arg(b);
        let u = b.method(q, "upper", &[]);
        let sql = b.concat(&[lit("SELECT "), val(u)]);
        py_execute(b, sql);
    });
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    let p = c.atoms.iter().find(|a| a.id == "t.py.upper").unwrap();
    assert_eq!(p.role, AtomRole::Propagator);
    assert!(c.witness.iter().any(|s| s.note.contains("t.py.upper")));
}

#[test]
fn propagator_from_argument_into_receiver_list() {
    let (m, _) = py_view(|b| {
        let q = py_arg(b);
        let parts = b.list(&[]);
        b.method(parts, "append", &[q]);
        let eval = b.global("eval");
        b.call(eval, &[parts]);
    });
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert!(atom_ids(&c).contains(&"t.py.list-append".to_string()));
}

#[test]
fn propagator_moves_only_its_arguments() {
    let (m, _) = py_view(|b| {
        let q = py_arg(b);
        let u = b.global("util");
        let x = b.str("x");
        let first = b.method(u, "pick_second", &[q, x]);
        let eval = b.global("eval");
        b.call(eval, &[first]);
    });
    let r = run(vec![m.build()], &py_specs());
    assert_none(&r);

    let (m, _) = py_view(|b| {
        let q = py_arg(b);
        let u = b.global("util");
        let x = b.str("x");
        let second = b.method(u, "pick_second", &[x, q]);
        let eval = b.global("eval");
        b.call(eval, &[second]);
    });
    let r = run(vec![m.build()], &py_specs());
    only(&r, VulnClass::CodeInjection);
}

#[test]
fn unknown_callee_passes_taint_and_is_counted() {
    let (mut m, _) = py_view(|b| {
        let q = py_arg(b);
        let mystery = b.global("mystery");
        let x = b.call(mystery, &[q]);
        py_execute(b, x);
    });
    m.import_from("lib", "mystery");
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.edge_tier, EdgeTier::Unknown);
    assert_eq!(c.blocking_cause, Some(BlockingCause::UnknownCallee));
    assert!(c.witness.iter().any(|s| s.edge == EdgeTier::Unknown
        && s.kind == StepKind::Call
        && s.note.contains("could not resolve")));
    assert_eq!(r.unmodelled_calls.len(), 1);
    assert_eq!(r.unmodelled_calls[0].callee, "lib.mystery");
    assert_eq!(r.unmodelled_calls[0].tainted_calls, 1);
    assert!(r.call_sites.unknown >= 1);
}

#[test]
fn unmodelled_calls_are_ranked_and_skip_unknown_receivers() {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    m.import_from("lib", "alpha");
    m.import_from("lib", "beta");
    let f = m.func("handler", &["p"]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let alpha = b.global("alpha");
        let beta = b.global("beta");
        b.call(alpha, &[q]);
        b.call(beta, &[q]);
        b.call(beta, &[q]);
        let p = b.param(0);
        // A method of a value of unknown origin is not a library call.
        b.method(p, "frob", &[q]);
        // A clean call is not counted.
        let k = b.str("k");
        b.call(alpha, &[k]);
    }
    let r = run(vec![m.build()], &py_specs());
    let got: Vec<(String, u64)> = r
        .unmodelled_calls
        .iter()
        .map(|u| (u.callee.clone(), u.tainted_calls))
        .collect();
    assert_eq!(
        got,
        vec![("lib.beta".to_string(), 2), ("lib.alpha".to_string(), 1)]
    );
}

#[test]
fn heuristic_source_blocks_with_its_cause() {
    let mut m = ModuleBuilder::python("app/tool.py");
    py_cursor(&mut m);
    m.import_module("magic");
    let f = m.func("main", &[]);
    {
        let mut b = m.f(f);
        let mg = b.global("magic");
        let x = b.method(mg, "input", &[]);
        let sql = b.concat(&[lit("SELECT "), val(x)]);
        py_execute(&mut b, sql);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.blocking_cause, Some(BlockingCause::HeuristicSource));
    let a = c.atoms.iter().find(|a| a.id == "t.py.magic").unwrap();
    assert_eq!(a.origin, AtomOrigin::Heuristic);
}

#[test]
fn heuristic_sink_blocks_with_its_cause() {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    let f = m.func("search", &["conn"]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let conn = b.param(0);
        let sql = b.concat(&[lit("SELECT "), val(q)]);
        b.method(conn, "execute", &[sql]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.sink_atom, "t.py.sql-heuristic");
    assert_eq!(c.blocking_cause, Some(BlockingCause::HeuristicSink));
    assert_eq!(c.edge_tier, EdgeTier::Strict);
}

#[test]
fn held_class_is_plausible_even_on_strict_edges() {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    m.import_module("webfw");
    let f = m.func("page", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let w = b.global("webfw");
        b.method(w, "render_html", &[q]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::XssReflected);
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    assert_eq!(c.blocking_cause, Some(BlockingCause::HeldClass));
}

#[test]
fn source_classes_limit_what_fires() {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    py_cursor(&mut m);
    m.import_module("net");
    let f = m.func("proxy", &[]);
    {
        let mut b = m.f(f);
        let r = b.global("request");
        let host = b.field(r, "host");
        py_execute(&mut b, host);
        let net = b.global("net");
        b.method(net, "get", &[host]);
    }
    let r = run(vec![m.build()], &py_specs());
    assert!(of_class(&r, VulnClass::SqlInjection).is_empty());
    let c = only(&r, VulnClass::Ssrf);
    assert_eq!(c.source_atoms, vec!["t.py.ssrf-only".to_string()]);
}

#[test]
fn disabled_source_labels_create_no_candidates() {
    let build = || {
        let mut m = ModuleBuilder::python("app/cli.py");
        m.import_module("osx");
        let f = m.func("main", &[]);
        {
            let mut b = m.f(f);
            let o = b.global("osx");
            let env = b.field(o, "environ");
            let eval = b.global("eval");
            b.call(eval, &[env]);
        }
        m.build()
    };
    let r = run(vec![build()], &py_specs());
    assert_none(&r);
    let opts = FlowOptions {
        enabled_labels: vec![SourceLabel::UserInput, SourceLabel::Env],
        ..FlowOptions::default()
    };
    let r = analyze(&[build()], &py_specs(), &opts);
    let c = only(&r, VulnClass::CodeInjection);
    assert_eq!(c.source_label, SourceLabel::Env);
}

#[test]
fn await_iteration_unpacking_and_spread() {
    let (m, _) = py_view(|b| {
        let q = py_arg(b);
        let w = b.await_(q);
        let it = b.iter(w);
        let u = b.unpack(it, 0);
        let lst = b.list(&[u]);
        let eval = b.global("eval");
        b.call_spread(eval, lst);
    });
    let r = run(vec![m.build()], &py_specs());
    only(&r, VulnClass::CodeInjection);
}

#[test]
fn element_store_reaches_element_read() {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    let f = m.func("search", &["k", "k2"]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let d = b.obj(&[]);
        let k = b.param(0);
        b.store_index(d, k, q);
        let k2 = b.param(1);
        let x = b.index(d, k2);
        let eval = b.global("eval");
        b.call(eval, &[x]);
    }
    let r = run(vec![m.build()], &py_specs());
    only(&r, VulnClass::CodeInjection);
}

#[test]
fn field_store_reaches_only_that_field() {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let o = b.obj(&[]);
        b.store_field(o, "x", q);
        let y = b.field(o, "y");
        let eval = b.global("eval");
        b.call(eval, &[y]);
    }
    let r = run(vec![m.build()], &py_specs());
    assert_none(&r);

    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let o = b.obj(&[]);
        b.store_field(o, "x", q);
        let x = b.field(o, "x");
        let eval = b.global("eval");
        b.call(eval, &[x]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::CodeInjection);
    assert!(c.witness.iter().any(|s| s.kind == StepKind::Field));
}

#[test]
fn partial_region_on_the_chop_blocks() {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let f = m.func("search", &[]);
    let sql = {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let sql = b.concat(&[lit("SELECT "), val(q)]);
        py_execute(&mut b, sql);
        sql
    };
    m.mark_partial(f, sql);
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert!(!c.region_complete);
    assert_eq!(c.blocking_cause, Some(BlockingCause::IncompleteRegion));
}

#[test]
fn partial_region_off_the_chop_does_not_block() {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let f = m.func("search", &[]);
    let other = {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let sql = b.concat(&[lit("SELECT "), val(q)]);
        py_execute(&mut b, sql);
        b.str("unrelated")
    };
    m.mark_partial(f, other);
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert!(c.region_complete);
    assert_eq!(c.blocking_cause, None);
}

#[test]
fn guards_on_the_chop_are_reported() {
    let (m, _) = py_view(|b| {
        let q = py_arg(b);
        let allowed = b.str("ok");
        b.op(OpKind::Compare, &[q, allowed]);
        let sql = b.concat(&[lit("SELECT "), val(q)]);
        py_execute(b, sql);
    });
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.guards_on_chop.len(), 1, "{:?}", c.guards_on_chop);
    assert!(c.guards_on_chop[0].contains("comparison"));
}

#[test]
fn witness_prefers_strict_edges_over_a_shorter_unknown_path() {
    let (mut m, _) = py_view(|b| {
        let q = py_arg(b);
        let mystery = b.global("mystery");
        let via_unknown = b.call(mystery, &[q]);
        let a = b.concat(&[val(q), lit("")]);
        let c = b.concat(&[val(a), lit("")]);
        let d = b.concat(&[val(c), lit("")]);
        let z = b.phi(&[via_unknown, d]);
        py_execute(b, z);
    });
    m.import_from("lib", "mystery");
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    assert_eq!(c.blocking_cause, None);
    assert_eq!(c.witness.len(), 6, "{:#?}", c.witness);
}

#[test]
fn alternative_witnesses_are_counted_up_to_eight() {
    let mut m = ModuleBuilder::python("app/alts.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let sink = m.func("run", &["x"]);
    {
        let mut b = m.f(sink);
        let x = b.param(0);
        py_execute(&mut b, x);
    }
    for i in 0..10 {
        let f = m.func(&format!("caller{i}"), &[]);
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let rf = b.global("run");
        b.call(rf, &[q]);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.alt_witnesses, 8);
    // The kept witness is the first caller in program order.
    assert_eq!(c.source.symbol.as_deref(), Some("app.alts.caller0"));
    // The places of the others are kept as far as they are counted, in the order of the code.
    let others: Vec<String> = c
        .other_sources
        .iter()
        .filter_map(|l| l.symbol.clone())
        .collect();
    let expected: Vec<String> = (1..=8).map(|i| format!("app.alts.caller{i}")).collect();
    assert_eq!(others, expected);
}

#[test]
fn positional_reads_of_list_literals() {
    let (m, _) = py_view(|b| {
        let q = py_arg(b);
        let k = b.str("const");
        let pair = b.list(&[k, q]);
        // `pair[0]` is the constant, `pair[1]` and `pair[-1]` the request value.
        let first = b.field(pair, "0");
        py_execute(b, first);
        let second = b.field(pair, "1");
        let eval = b.global("eval");
        b.call(eval, &[second]);
        let last = b.field(pair, "-1");
        let w = b.global("webfw");
        b.method(w, "render_html", &[last]);
        // An element stored by index after the list was built.
        let filled = b.list(&[]);
        let i = b.num(0);
        let key = b.op(OpKind::Arith, &[i, i]);
        b.store_index(filled, key, q);
        let f0 = b.field(filled, "0");
        let n = b.global("net");
        b.method(n, "get", &[f0]);
    });
    let r = run(vec![m.build()], &py_specs());
    assert!(
        of_class(&r, VulnClass::SqlInjection).is_empty(),
        "{:#?}",
        r.candidates
    );
    only(&r, VulnClass::CodeInjection);
    only(&r, VulnClass::XssReflected);
    only(&r, VulnClass::Ssrf);
}
