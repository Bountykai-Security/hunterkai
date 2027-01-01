//! Work bounds, hostile input, determinism and scale.

use std::time::Instant;

use hunterkai_core::{BlockingCause, ByteRange, Lang, Span, VulnClass};
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, lit, run, val};
use hunterkai_flow::{FlowOptions, FlowResult, WorkBounds, analyze};
use hunterkai_ir::field_stores::{FieldStores, ReplacedFields, ReplacedStore, TouchedFields};
use hunterkai_ir::{
    Arg, Binding, BindingTarget, Call, CallKind, Capture, Class, ClassField, ContainerKind,
    Decorator, Entry, EntryKey, Export, ExportTarget, Function, FunctionKind, Import, ImportKind,
    Module, OpKind, Param, ParamKind, SpreadKind, Store, StoreTarget, StrPart, TypeAnn, Value,
    ValueKind,
};

use crate::common::*;

fn eval(b: &mut FnBuilder<'_>, x: hunterkai_ir::ValueId) {
    let e = b.global("eval");
    b.call(e, &[x]);
}

fn opts(f: impl FnOnce(&mut WorkBounds)) -> FlowOptions {
    let mut o = FlowOptions::default();
    f(&mut o.bounds);
    o
}

fn json(r: &FlowResult) -> String {
    serde_json::to_string(r).expect("a flow result serializes")
}

/// A small program with flows of several kinds: helpers in other modules, classes, a clean
/// call of a helper and a sanitizer.
fn sample_program() -> Vec<Module> {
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
    let repo = v.class("Repo", &[]);
    let init = v.method(repo, "__init__", &["n"]);
    {
        let mut b = v.f(init);
        let s = b.param(0);
        let n = b.param(1);
        b.store_field(s, "n", n);
    }
    let get = v.method(repo, "get", &[]);
    {
        let mut b = v.f(get);
        let s = b.param(0);
        let n = b.field(s, "n");
        eval(&mut b, n);
    }
    for name in ["a", "b", "c"] {
        let f = v.func(name, &[]);
        let mut b = v.f(f);
        let q = py_arg(&mut b);
        let bf = b.global("build");
        let sql = b.call(bf, &[q]);
        py_execute(&mut b, sql);
        let k = b.str("k");
        let clean = b.call(bf, &[k]);
        py_execute(&mut b, clean);
        let cls = b.global("Repo");
        let r = b.call(cls, &[q]);
        b.method(r, "get", &[]);
        let s = b.global("sqldb");
        let quoted = b.method(s, "quote", &[q]);
        let sql2 = b.concat(&[lit("SELECT "), val(quoted)]);
        py_execute(&mut b, sql2);
    }
    vec![h.build(), v.build()]
}

#[test]
fn same_input_gives_identical_output_in_any_module_order() {
    let specs = py_specs();
    let a = run(sample_program(), &specs);
    let b = run(sample_program(), &specs);
    assert_eq!(json(&a), json(&b));
    let mut rev = sample_program();
    rev.reverse();
    let c = run(rev, &specs);
    assert_eq!(json(&a), json(&c));
    // The flows themselves: three SQL sources reach one sink in `build`'s callers... one
    // candidate per sink site.
    assert_eq!(of_class(&a, VulnClass::SqlInjection).len(), 3);
    assert_eq!(of_class(&a, VulnClass::CodeInjection).len(), 1);
    assert!(!a.is_capped());
    // Candidates are sorted by sink location.
    let keys: Vec<(String, u32)> = a
        .candidates
        .iter()
        .map(|c| (c.sink.path.clone(), c.sink.span.start_byte))
        .collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);
}

#[test]
fn propagation_bound_is_reported() {
    let r = analyze(
        &sample_program(),
        &py_specs(),
        &opts(|b| b.max_propagation_visits = 3),
    );
    assert!(
        r.capped.iter().any(|c| c.stage == "propagation"
            && c.bound == "max_propagation_visits"
            && c.hits == 1)
    );
    for c in &r.candidates {
        assert!(c.capped);
    }
}

#[test]
fn witness_bound_is_reported() {
    let r = analyze(
        &sample_program(),
        &py_specs(),
        &opts(|b| b.max_witness_steps = 1),
    );
    assert!(
        r.capped
            .iter()
            .any(|c| c.stage == "witness" && c.bound == "max_witness_steps" && c.hits > 0),
        "{:?}",
        r.capped
    );
}

#[test]
fn summary_bound_falls_back_to_conservative_summaries() {
    // `constant(x)` returns a constant: with summaries, its result is clean.
    let mut m = ModuleBuilder::python("app/c.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let k = m.func("constant", &["x"]);
    {
        let mut b = m.f(k);
        let c = b.str("users");
        b.ret(c);
    }
    let f = m.func("search", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let kf = b.global("constant");
        let t = b.call(kf, &[q]);
        let s = b.concat(&[lit("SELECT * FROM "), val(t)]);
        py_execute(&mut b, s);
    }
    let module = m.build();
    let r = run(vec![module.clone()], &py_specs());
    assert_none(&r);
    let r = analyze(&[module], &py_specs(), &opts(|b| b.max_summary_visits = 0));
    assert!(r.capped.iter().any(|c| c.stage == "summaries"));
    let c = only(&r, VulnClass::SqlInjection);
    assert!(c.capped);
    assert_eq!(c.blocking_cause, Some(BlockingCause::Capped));
}

#[test]
fn long_recursive_cycle_settles_within_its_bound() {
    // f0 -> f1 -> ... -> f39 -> f0, each passing its argument on and returning the callee's
    // result: one component of 40 functions.
    let n = 40;
    let mut m = ModuleBuilder::python("app/ring.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let fs: Vec<_> = (0..n).map(|i| m.func(&format!("f{i}"), &["x"])).collect();
    for (i, &f) in fs.iter().enumerate() {
        let mut b = m.f(f);
        let x = b.param(0);
        let next = b.global(&format!("f{}", (i + 1) % n));
        let r = b.call(next, &[x]);
        let p = b.phi(&[r, x]);
        b.ret(p);
    }
    let s = m.func("search", &[]);
    {
        let mut b = m.f(s);
        let q = py_arg(&mut b);
        let f0 = b.global("f0");
        let t = b.call(f0, &[q]);
        let sql = b.concat(&[lit("SELECT "), val(t)]);
        py_execute(&mut b, sql);
        let k = b.str("k");
        let c = b.call(f0, &[k]);
        let sql2 = b.concat(&[lit("SELECT "), val(c)]);
        py_execute(&mut b, sql2);
    }
    let r = run(vec![m.build()], &py_specs());
    // No stage stops; the quoted-text judgement of the recursive argument gives a coarser
    // answer at its depth, which its own row says.
    assert!(!r.is_stopped(), "{:?}", r.capped);
    let c = only(&r, VulnClass::SqlInjection);
    assert!(!c.capped);
    assert_eq!(c.blocking_cause, None);
}

#[test]
fn binding_bound_flags_every_candidate() {
    let r = analyze(
        &sample_program(),
        &py_specs(),
        &opts(|b| b.max_binding_visits = 10),
    );
    assert!(r.capped.iter().any(|c| c.stage == "binding"));
    for c in &r.candidates {
        assert!(c.capped);
    }
}

#[test]
fn candidate_bound_drops_and_counts() {
    let r = analyze(
        &sample_program(),
        &py_specs(),
        &opts(|b| b.max_candidates = 1),
    );
    assert_eq!(r.candidates.len(), 1);
    let cap = r
        .capped
        .iter()
        .find(|c| c.stage == "candidates")
        .expect("a candidates cap");
    assert_eq!(cap.hits, 3);
}

#[test]
fn path_cap_per_value_is_counted() {
    let mut m = ModuleBuilder::python("app/many.py");
    for i in 0..12 {
        m.import_module(&format!("lib{i}"));
    }
    let f = m.func("pick", &[]);
    {
        let mut b = m.f(f);
        let vs: Vec<_> = (0..12).map(|i| b.global(&format!("lib{i}"))).collect();
        let p = b.phi(&vs);
        eval(&mut b, p);
    }
    let r = run(vec![m.build()], &py_specs());
    assert!(r.counters.values_with_capped_paths >= 1);
    assert_none(&r);
}

#[test]
fn import_and_inheritance_cycles_terminate() {
    let mut a = ModuleBuilder::js("src/a.js");
    a.reexport("x", "./b", Some("x"));
    a.reexport("*", "./b", None);
    let mut b = ModuleBuilder::js("src/b.js");
    b.reexport("x", "./a", Some("x"));
    b.reexport("*", "./a", None);
    let mut c = ModuleBuilder::js("src/c.js");
    c.import_named("x", "./a", "x");
    c.import_named("y", "./b", "missing");
    let f = c.func("go", &[]);
    {
        let mut fb = c.f(f);
        let x = fb.global("x");
        let y = fb.global("y");
        fb.call(x, &[y]);
    }
    let mut p = ModuleBuilder::python("pkg/p.py");
    p.import(ImportKind::Star, "*", "pkg.q", None);
    let mut q = ModuleBuilder::python("pkg/q.py");
    q.import(ImportKind::Star, "*", "pkg.p", None);
    let g = q.func("use", &[]);
    {
        let mut fb = q.f(g);
        let z = fb.global("nowhere");
        eval(&mut fb, z);
    }
    // class A(B), class B(A).
    let mut k = ModuleBuilder::python("pkg/k.py");
    let bv = k.body().global("B");
    let ca = k.class("A", &[bv]);
    let av = k.body().global("A");
    let cb = k.class("B", &[av]);
    k.method(ca, "m", &["x"]);
    k.method(cb, "m", &["x"]);
    let h = k.func("h", &[]);
    {
        let mut fb = k.f(h);
        let cls = fb.global("A");
        let o = fb.call(cls, &[]);
        let one = fb.num(1);
        fb.method(o, "m", &[one]);
    }
    let r = analyze(
        &[
            a.build(),
            b.build(),
            c.build(),
            p.build(),
            q.build(),
            k.build(),
        ],
        &both_specs(),
        &FlowOptions::default(),
    );
    assert!(r.candidates.is_empty());
}

fn span(n: u32) -> Span {
    Span {
        start_byte: n * 10,
        end_byte: n * 10 + 5,
        start_line: n + 1,
        start_col: 1,
        end_line: n + 1,
        end_col: 6,
    }
}

fn v(kind: ValueKind) -> Value {
    Value {
        kind,
        span: span(1).into(),
    }
}

fn arg(value: u32) -> Arg {
    Arg {
        value,
        keyword: None,
        spread: None,
    }
}

/// A module whose ids point everywhere: out of range, at themselves, at the wrong kind.
fn hostile_module(path: &str, lang: Option<Lang>) -> Module {
    let bad = 9_999;
    let mut body = Function {
        name: "<module>".into(),
        qualname: "".into(),
        kind: FunctionKind::Module,
        ..Default::default()
    };
    body.values = vec![
        v(ValueKind::Phi {
            inputs: vec![0, 1, bad],
        }),
        v(ValueKind::Field {
            base: 1,
            name: "x".into(),
        }),
        v(ValueKind::Call { call: 77 }),
        v(ValueKind::Param { param: 5 }),
        v(ValueKind::Concat {
            parts: vec![
                StrPart::Val { value: 4 },
                StrPart::Lit {
                    text: "https://".into(),
                },
                StrPart::Val { value: bad },
            ],
        }),
        v(ValueKind::Capture { capture: 3 }),
        v(ValueKind::Import { import: 42 }),
        v(ValueKind::Func { func: 99 }),
        v(ValueKind::Class { class: 99 }),
        v(ValueKind::Unpack {
            base: 9,
            index: u32::MAX,
        }),
        v(ValueKind::Index { base: 10, key: 10 }),
        v(ValueKind::Container {
            container: ContainerKind::Object,
            entries: vec![
                Entry {
                    key: Some(EntryKey::Computed { value: 11 }),
                    value: 11,
                },
                Entry {
                    key: Some(EntryKey::Spread),
                    value: bad,
                },
            ],
        }),
        v(ValueKind::Global { name: "".into() }),
        v(ValueKind::Global {
            name: "a.b..c".into(),
        }),
        v(ValueKind::Super),
        v(ValueKind::This),
        v(ValueKind::Iter { iterable: 16 }),
        v(ValueKind::Await { value: 17 }),
        v(ValueKind::Spread { value: 18 }),
        v(ValueKind::Select { inputs: vec![] }),
        v(ValueKind::Op {
            op: OpKind::Compare,
            operands: vec![20, 20, bad],
        }),
        v(ValueKind::Call { call: 0 }),
        v(ValueKind::Call { call: 2 }),
    ];
    body.calls = vec![
        Call {
            callee: 21,
            receiver: Some(bad),
            method: Some("m".into()),
            args: vec![
                arg(bad),
                Arg {
                    value: 0,
                    keyword: Some("k".into()),
                    spread: Some(SpreadKind::Keyword),
                },
                Arg {
                    value: 4,
                    keyword: None,
                    spread: Some(SpreadKind::Positional),
                },
            ],
            result: 21,
            kind: CallKind::Plain,
            text: "m".into(),
            span: span(2),
        },
        Call {
            callee: bad,
            receiver: None,
            method: None,
            args: vec![],
            result: bad,
            kind: CallKind::Jsx,
            text: "<x>".into(),
            span: span(3),
        },
        Call {
            callee: 12,
            receiver: Some(14),
            method: Some("__init__".into()),
            args: vec![arg(0), arg(22)],
            result: 0,
            kind: CallKind::Decorator,
            text: "d".into(),
            span: span(4),
        },
        Call {
            callee: 13,
            receiver: None,
            method: None,
            args: vec![arg(11)],
            result: 22,
            kind: CallKind::New,
            text: "new".into(),
            span: span(5),
        },
    ];
    body.stores = vec![
        Store {
            target: StoreTarget::Field {
                base: bad,
                name: "x".into(),
            },
            value: 0,
            augmented: false,
            span: span(6),
        },
        Store {
            target: StoreTarget::Index { base: 0, key: bad },
            value: bad,
            augmented: true,
            span: span(7),
        },
        Store {
            target: StoreTarget::Global { name: "g".into() },
            value: 12_345,
            augmented: false,
            span: span(8),
        },
        Store {
            target: StoreTarget::Capture { capture: 99 },
            value: 0,
            augmented: false,
            span: span(9),
        },
        Store {
            target: StoreTarget::Field {
                base: 11,
                name: "innerHTML".into(),
            },
            value: 4,
            augmented: false,
            span: span(10),
        },
    ];
    body.returns = vec![bad, 0];
    body.captures = vec![Capture {
        name: "c".into(),
        outer: Some((999, 999)),
        is_set_once: true,
    }];
    body.params = vec![Param {
        name: "p".into(),
        index: 0,
        kind: ParamKind::Receiver,
        value: bad,
        default: Some(bad),
        annotation: Some(
            TypeAnn {
                text: "".into(),
                name: Some("...".into()),
                metadata: Vec::new(),
            }
            .into(),
        ),
        span: span(11),
    }];
    body.decorators = vec![Decorator {
        value: bad,
        call: Some(bad),
        text: "".into(),
        span: span(12),
    }]
    .into();
    let touched = TouchedFields {
        names: vec!["f".into(), "".into()],
        any: false,
    };
    // A method whose parent is itself and whose class does not exist.
    let method = Function {
        name: "m".into(),
        qualname: "".into(),
        kind: FunctionKind::Method,
        class: Some(999),
        parent: Some(1),
        def_value: Some(bad),
        params: vec![Param {
            name: "self".into(),
            index: 0,
            kind: ParamKind::Receiver,
            value: 0,
            default: Some(0),
            annotation: Some(
                TypeAnn {
                    text: "X".into(),
                    name: Some("X.Y.Z".into()),
                    metadata: Vec::new(),
                }
                .into(),
            ),
            span: span(13),
        }],
        values: vec![
            v(ValueKind::Param { param: 0 }),
            v(ValueKind::This),
            v(ValueKind::Field {
                base: 1,
                name: "q".into(),
            }),
        ],
        decorators: vec![Decorator {
            value: 0,
            call: Some(0),
            text: "d".into(),
            span: span(14),
        }]
        .into(),
        returns: vec![2, 2],
        also_used: vec![bad, 0].into(),
        field_stores: FieldStores {
            keeps_receiver: Some(vec![String::new()]),
            base_calls: 7,
            before_base: touched.clone(),
            super_of_another: true,
            objects: [bad, 0, 1, 2]
                .into_iter()
                .map(|object| ReplacedFields {
                    object,
                    stores: vec![
                        ReplacedStore {
                            store: 0,
                            reads: vec![bad, 0, 1],
                        },
                        ReplacedStore {
                            store: 999,
                            reads: vec![2],
                        },
                    ],
                    touched: touched.clone(),
                })
                .collect(),
            cut: true,
        },
        ..Default::default()
    };
    let constructor = Function {
        name: "__init__".into(),
        kind: FunctionKind::Constructor,
        class: Some(0),
        ..method.clone()
    };
    Module {
        path: path.into(),
        lang,
        module_name: "..a..b.".into(),
        imports: vec![
            Import {
                local: "".into(),
                module: "".into(),
                member: None,
                kind: ImportKind::Member,
                func: 999,
                span: span(15),
            },
            Import {
                local: "*".into(),
                module: "....".into(),
                member: None,
                kind: ImportKind::Star,
                func: 0,
                span: span(16),
            },
            Import {
                local: "y".into(),
                module: "./../../..".into(),
                member: Some("z".into()),
                kind: ImportKind::Require,
                func: 1,
                span: span(17),
            },
        ],
        exports: vec![
            Export {
                name: "*".into(),
                target: ExportTarget::Value { value: bad },
                span: span(18),
            },
            Export {
                name: "a".into(),
                target: ExportTarget::ReExport {
                    module: format!("./{path}").into(),
                    member: Some("a".into()),
                },
                span: span(19),
            },
            Export {
                name: "b".into(),
                target: ExportTarget::Local { name: "b".into() },
                span: span(20),
            },
        ],
        bindings: vec![
            Binding {
                name: "b".into(),
                target: BindingTarget::Function { func: 999 },
                span: span(21),
            },
            Binding {
                name: "b".into(),
                target: BindingTarget::Class { class: 999 },
                span: span(22),
            },
            Binding {
                name: "b".into(),
                target: BindingTarget::Value { value: bad },
                span: span(23),
            },
            Binding {
                name: "b".into(),
                target: BindingTarget::Import { import: 999 },
                span: span(24),
            },
        ],
        classes: vec![Class {
            name: "C".into(),
            qualname: "".into(),
            def_func: 999,
            bases: vec![bad, 8, 0],
            methods: vec![999, 1, 1, 2],
            decorators: vec![],
            fields: vec![ClassField {
                name: "f".into(),
                value: Some((999, 999)),
                is_static: false,
                annotation: Some(TypeAnn {
                    text: "?".into(),
                    name: Some(".".into()),
                    metadata: Vec::new(),
                }),
                span: span(25),
            }],
            changes_attributes: false,
            span: span(26),
        }],
        functions: vec![body, method, constructor],
        partial_ranges: vec![ByteRange { start: 10, end: 5 }],
        unsupported: vec![],
        dynamic_imports: vec![hunterkai_ir::DynamicImport {
            func: 999,
            specifier: 999,
            span: span(27),
        }],
        bound_hits: Default::default(),
        respelled_names: false,
        type_only_imports: vec![999],
        type_only_exports: vec![999],
    }
}

#[test]
fn hostile_ir_never_panics_and_stays_deterministic() {
    let modules = vec![
        hostile_module("weird\u{202e}path.py", Some(Lang::Python)),
        hostile_module("x.js", Some(Lang::JavaScript)),
        hostile_module("x.js", Some(Lang::TypeScript)),
        hostile_module("no-extension", None),
        Module {
            path: "empty.py".into(),
            lang: Some(Lang::Python),
            ..Default::default()
        },
        Module::default(),
    ];
    let specs = both_specs();
    let a = analyze(&modules, &specs, &FlowOptions::default());
    let b = analyze(&modules, &specs, &FlowOptions::default());
    assert_eq!(json(&a), json(&b));
    // Tiny bounds everywhere still end cleanly.
    let tiny = FlowOptions {
        k_max: 0,
        bounds: WorkBounds {
            max_paths_per_value: 0,
            max_path_bytes: 0,
            max_binding_rounds: 0,
            max_binding_visits: 0,
            max_summary_iterations: 0,
            max_summary_visits: 0,
            max_propagation_visits: 0,
            max_witness_steps: 0,
            max_chop_nodes: 0,
            max_witness_total_steps: 0,
            max_candidates: 0,
            max_expansion_depth: 0,
            max_resolution_depth: 0,
            max_stored_visits: 0,
            max_landing_total_steps: 0,
            max_deciding_steps: 0,
            max_direct_way_steps: 0,
            // Every module still joins the program, so that the bounds above are the ones
            // reached; a values budget too small for any module analyses nothing (the
            // program's own tests).
            max_program_values: WorkBounds::default().max_program_values,
        },
        ..FlowOptions::default()
    };
    let r = analyze(&modules, &specs, &tiny);
    assert!(r.candidates.is_empty());
    let r = analyze(&sample_program(), &py_specs(), &tiny);
    assert!(r.candidates.is_empty());
    assert!(r.is_capped());
}

#[test]
fn long_chains_do_not_exhaust_the_stack() {
    let n = 20_000;
    let mut m = ModuleBuilder::python("app/deep.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let f = m.func("chain", &[]);
    {
        let mut b = m.f(f);
        let mut cur = py_arg(&mut b);
        for i in 0..n {
            cur = if i % 2 == 0 {
                b.concat(&[lit("x"), val(cur)])
            } else {
                b.phi(&[cur])
            };
        }
        py_execute(&mut b, cur);
    }
    let r = run(vec![m.build()], &py_specs());
    let c = only(&r, VulnClass::SqlInjection);
    assert!(c.witness.len() > 1000);
}

/// Functions per library module of [`synthetic`].
const LIB_FNS: usize = 12;
/// Request handlers per application module of [`synthetic`].
const HANDLERS: usize = 4;

/// A synthetic program shaped like a web application: `libs` shared library modules and
/// `apps` application modules of `fns` functions each.
///
/// Library functions build strings, call each other in chains of three, sanitize or run a
/// query now and then. In each application module the first functions are request handlers:
/// they read a request value, check it and pass it to local helpers; helpers call each other
/// in chains of four and call three library functions, store into objects and sometimes run a
/// query.
fn synthetic(libs: usize, apps: usize, fns: usize) -> Vec<Module> {
    let mut out = Vec::with_capacity(libs + apps);
    for li in 0..libs {
        let mut m = ModuleBuilder::python(&format!("lib/l{li}.py"));
        py_cursor(&mut m);
        for j in 0..LIB_FNS {
            let f = m.func(&format!("g{j}"), &["x", "y"]);
            let mut b = m.f(f);
            let x = b.param(0);
            let y = b.param(1);
            let c = b.concat(&[lit("lib:"), val(x)]);
            let r = if j + 1 < LIB_FNS && j % 3 != 2 {
                let next = b.global(&format!("g{}", j + 1));
                b.call(next, &[c, y])
            } else {
                c
            };
            let u = b.method(r, "upper", &[]);
            if j % 4 == 0 {
                let s = b.concat(&[lit("SELECT * FROM t WHERE a = "), val(u)]);
                py_execute(&mut b, s);
            }
            if j % 5 == 0 {
                let s = b.global("sqldb");
                let q = b.method(s, "quote", &[u]);
                b.ret(q);
            } else {
                let p = b.phi(&[u, y]);
                b.ret(p);
            }
        }
        out.push(m.build());
    }
    for ai in 0..apps {
        let mut m = ModuleBuilder::python(&format!("app/a{ai}.py"));
        py_request(&mut m);
        py_cursor(&mut m);
        for (k, g) in ["g0", "g3", "g6"].iter().enumerate() {
            m.import(
                ImportKind::Member,
                &format!("h{k}"),
                &format!("lib.l{}", ai % libs.max(1)),
                Some(g),
            );
        }
        let helpers = fns.saturating_sub(HANDLERS).max(1);
        for j in 0..fns {
            if j < HANDLERS {
                let f = m.func(&format!("f{j}"), &[]);
                let mut b = m.f(f);
                let q = py_arg(&mut b);
                let admin = b.str("admin");
                b.op(OpKind::Compare, &[q, admin]);
                let callee = b.global(&format!("f{}", HANDLERS + (j * 5) % helpers));
                let k = b.str("k");
                let r = b.call(callee, &[q, k]);
                let o = b.obj(&[("result", r)]);
                b.ret(o);
                continue;
            }
            let f = m.func(&format!("f{j}"), &["x", "y"]);
            let mut b = m.f(f);
            let x = b.param(0);
            let y = b.param(1);
            let c = b.concat(&[lit("a"), val(x), lit("b")]);
            let r1 = if (j - HANDLERS) % 4 != 3 && j + 1 < fns {
                let next = b.global(&format!("f{}", j + 1));
                b.call(next, &[c, y])
            } else {
                c
            };
            let lib = b.global(&format!("h{}", j % 3));
            let r2 = b.call(lib, &[r1, x]);
            let ph = b.phi(&[r2, y]);
            let o = b.obj(&[("k", ph)]);
            b.store_field(o, "j", x);
            let fk = b.field(o, "k");
            if j % 11 == 0 {
                let s = b.concat(&[lit("SELECT "), val(fk)]);
                py_execute(&mut b, s);
            }
            b.ret(fk);
        }
        out.push(m.build());
    }
    out
}

/// About 115k values and 20k calls with a few hundred candidates. The whole analysis takes
/// about 0.3 s with optimisations and about 2 s in a debug build; see the printed time with
/// `cargo test --release -p hunterkai-flow --test flow scale -- --nocapture`.
///
/// The time bounds asserted here are loose on purpose (machines differ and may be busy): they
/// catch a change of complexity, not a slower machine.
#[test]
fn scale_100k_values_and_20k_calls() {
    let modules = synthetic(60, 370, 26);
    let specs = py_specs();
    let start = Instant::now();
    let r = analyze(&modules, &specs, &FlowOptions::default());
    let took = start.elapsed();
    println!(
        "values {} calls {} edges {} candidates {} in {:?}\n{:#?}",
        r.counters.values,
        r.counters.calls,
        r.counters.edges,
        r.candidates.len(),
        took,
        r.counters
    );
    assert!(r.counters.values >= 100_000, "{}", r.counters.values);
    assert!(r.counters.calls >= 20_000, "{}", r.counters.calls);
    assert!(!r.candidates.is_empty());
    // No stage stops at this size. Merged parameters hold more than the per-value cap of API
    // paths, and that row says so.
    assert!(!r.is_stopped(), "{:?}", r.capped);
    let limit = if cfg!(debug_assertions) { 60.0 } else { 10.0 };
    assert!(took.as_secs_f64() < limit, "took {took:?}");
}

#[test]
fn helper_with_thousands_of_call_sites() {
    // One helper called from 3000 places, a third of them with request data: binding merges
    // each call site's facts once per change, and the clean calls stay clean.
    let mut m = ModuleBuilder::python("app/fanin.py");
    py_request(&mut m);
    py_cursor(&mut m);
    let helper = m.func("helper", &["x"]);
    {
        let mut b = m.f(helper);
        let x = b.param(0);
        let s = b.concat(&[lit("SELECT "), val(x)]);
        b.ret(s);
    }
    for i in 0..300 {
        let f = m.func(&format!("caller{i}"), &[]);
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let h = b.global("helper");
        for j in 0..10 {
            let arg = if j % 3 == 0 { q } else { b.str("k") };
            let r = b.call(h, &[arg]);
            if j == 1 {
                py_execute(&mut b, r);
            }
            if j == 0 {
                eval(&mut b, r);
            }
        }
    }
    let r = run(vec![m.build()], &py_specs());
    assert!(
        of_class(&r, VulnClass::SqlInjection).is_empty(),
        "clean calls stay clean"
    );
    assert_eq!(of_class(&r, VulnClass::CodeInjection).len(), 300);
    assert!(
        r.counters.binding_visits < 10 * r.counters.values,
        "{} visits for {} values",
        r.counters.binding_visits,
        r.counters.values
    );
}
