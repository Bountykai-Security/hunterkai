//! The bounds past which the analysis keeps a coarser answer ([`Effect::Coarser`]) lose no
//! finding: each has a small program here that goes past it, writes its row and still has its
//! finding. Their row says "coarser, never fewer" and SARIF gives it as a note, so a bound that
//! can lose a finding belongs to [`Effect::Truncates`] instead.

use hunterkai_core::VulnClass;
use hunterkai_flow::bounds::{Bound, Effect};
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, Part, lit, specs, val};
use hunterkai_flow::{FlowOptions, FlowResult, analyze};
use hunterkai_ir::field_stores::{ReplacedFields, ReplacedStore, TouchedFields};
use hunterkai_ir::{
    CompareOp, ContainerKind, Entry, EntryKey, Formula, FuncId, Module, OpKind, ValueId, ValueKind,
};

use crate::common::*;

/// Sinks and rules the shared packs do not have, over made-up libraries: argument vectors and
/// options read by position or name, a path sink, a query sink for text built in place, list
/// insertions, character checks, replaced characters, models whose fields are checked, and tokens
/// whose signature an option switches off.
const PY_COARSER: &str = r#"
pack: t-coarser-py
family: python
version: 1
sinks:
  - id: t.co.run-vector
    path: procx.run_vector
    class: command-injection
    field: "0"
    position: argv
    fix_note: command
  - id: t.co.run-options
    path: procx.run_options
    class: command-injection
    field: command
    fix_note: command
  - id: t.co.open
    path: fsx.open
    class: path-traversal
    fix_note: path-confine
  - id: t.co.untyped-query
    path: store.query
    class: sql-injection
    args: [0]
    when: [{arg: 0, is_concat: true}]
    fix_note: sql-parameterize
  - id: t.co.find
    path: store.find
    class: nosql-injection
    args: [0]
    fix_note: nosql
  - id: t.co.write-fields
    path: store.write_fields
    class: mass-assignment
    args: [0]
    position: property-name
    fix_note: mass-assignment
propagators:
  - id: t.co.insert
    path: "**.insert"
    from: [1]
    to: receiver
    at: {arg: 0}
  - id: t.co.replace
    path: textx.replace
    from: [0]
  - id: t.co.claims
    path: tokenx.claims
    from: [0]
  - id: t.co.checked-claims
    path: tokenx.claims
    from: [1]
    unless: [{arg: 2, field: verify, equals: false}]
    instead_of: [t.co.claims]
character_checks:
  - id: t.co.letters-digits
    path: "**.isalnum"
    alphabet: [letters, digits]
character_replacements:
  - id: t.co.replaced
    path: textx.replace
    text: 0
    form: text
    replaced: 1
    replacement: 2
checked_types:
  - id: t.co.numbers
    path: modelx.Whole
    models: [modelx.Model]
    texts: [modelx.Text]
    converted_by:
      - path: modelx.after
"#;

/// A search that takes an object, and a write through a computed name.
const JS_COARSER: &str = r#"
pack: t-coarser-js
family: js
version: 1
sinks:
  - id: t.co.untyped-search
    path: store.search
    class: nosql-injection
    args: [0]
    when: [{arg: 0, is_object: true}]
    fix_note: nosql
  - id: t.co.nested-key
    path: "**.[]"
    kind: store
    class: prototype-pollution
    position: property-name
    also_tainted: [base-key]
    fix_note: prototype
propagators:
  - id: t.co.keys
    path: objutil.keys
    from: [0]
    own_keys: true
"#;

/// A made-up database wrapper whose `save(Model, entries)` writes the fields its entries name.
const STORED_COARSER: &str = r#"
pack: t-coarser-stored
family: python
version: 1
types:
  - id: t.cs.db
    path: "orm.Db()"
    type: orm.Db
sources:
  - id: t.cs.input
    path: "web.input()"
sinks:
  - id: t.cs.html
    path: web.html
    class: xss-reflected
    fix_note: xss-escape-output
stored_writes:
  - id: t.cs.save
    path: orm.Db.save
    model: 0
    entries: [{arg: 1}]
    tests: {must_flow: "x", must_not_flow: "y"}
stored_reads:
  - id: t.cs.rows
    path: orm.Db.rows
    model: 0
    tests: {must_flow: "x", must_not_flow: "y"}
"#;

/// Past a bound: the bound, how many findings of which class the program has, and the program.
struct Case {
    bound: Bound,
    class: VulnClass,
    findings: usize,
    modules: Vec<Module>,
    opts: FlowOptions,
}

fn case(bound: Bound, class: VulnClass, modules: Vec<Module>) -> Case {
    Case {
        bound,
        class,
        findings: 1,
        modules,
        opts: FlowOptions::default(),
    }
}

fn analysed(modules: &[Module], opts: &FlowOptions) -> FlowResult {
    let set = specs(&[PY_PACK, PY_COARSER, JS_PACK, JS_COARSER, STORED_COARSER]);
    analyze(modules, &set, opts)
}

/// A Python module with the request object, what `setup` adds and `def route(): ...`, whose
/// body `body` writes from the request value.
fn routed(
    setup: impl FnOnce(&mut ModuleBuilder),
    body: impl FnOnce(&mut FnBuilder<'_>, ValueId),
) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/views.py");
    py_request(&mut m);
    py_cursor(&mut m);
    setup(&mut m);
    let f = m.func("route", &["other"]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        body(&mut b, q);
    }
    vec![m.build()]
}

/// `lib.name(args)`.
fn lib(b: &mut FnBuilder<'_>, library: &str, name: &str, args: &[ValueId]) -> ValueId {
    let l = b.global(library);
    b.method(l, name, args)
}

fn eval(b: &mut FnBuilder<'_>, x: ValueId) {
    let e = b.global("eval");
    b.call(e, &[x]);
}

/// `name(args)` for a function of the module.
fn call(b: &mut FnBuilder<'_>, name: &str, args: &[ValueId]) -> ValueId {
    let f = b.global(name);
    b.call(f, args)
}

/// `v` handed on by `n` branch merges in a row.
fn merged(b: &mut FnBuilder<'_>, mut v: ValueId, n: usize) -> ValueId {
    for _ in 0..n {
        v = b.phi(&[v]);
    }
    v
}

fn tuple(b: &mut FnBuilder<'_>, items: &[ValueId]) -> ValueId {
    let entries = items
        .iter()
        .map(|&value| Entry { key: None, value })
        .collect();
    b.value(ValueKind::Container {
        container: ContainerKind::Tuple,
        entries,
    })
}

/// `[*first, second]`.
fn spread_then(b: &mut FnBuilder<'_>, first: ValueId, second: ValueId) -> ValueId {
    let entries = vec![
        Entry {
            key: Some(EntryKey::Spread),
            value: first,
        },
        Entry {
            key: None,
            value: second,
        },
    ];
    b.value(ValueKind::Container {
        container: ContainerKind::List,
        entries,
    })
}

/// `def <name>(fn, x): return <inner>(fn, x)`, or `return fn(x)` without an inner function.
fn forwarding(m: &mut ModuleBuilder, name: &str, inner: Option<&str>) {
    let f = m.func(name, &["fn", "x"]);
    let mut b = m.f(f);
    let (g, x) = (b.param(0), b.param(1));
    let r = match inner {
        Some(inner) => call(&mut b, inner, &[g, x]),
        None => b.call(g, &[x]),
    };
    b.ret(r);
}

/// A function with one parameter `x` whose body `body` writes.
fn function(
    m: &mut ModuleBuilder,
    name: &str,
    body: impl FnOnce(&mut FnBuilder<'_>, ValueId),
) -> FuncId {
    let f = m.func(name, &["x"]);
    let mut b = m.f(f);
    let x = b.param(0);
    body(&mut b, x);
    f
}

/// 70 functions that pass `fn` and `x` on to the next, each defined before the one it calls.
fn long_forwarding(m: &mut ModuleBuilder) {
    for i in 0..70 {
        forwarding(m, &format!("hand{i}"), Some(&format!("hand{}", i + 1)));
    }
    forwarding(m, "hand70", None);
}

/// Loops that unpack each `(code, name)` tuple of one list of `n`, evaluating the code. The
/// first tuple's code is the request value.
fn unpacking_loops(n: usize, loops: usize) -> Vec<Module> {
    routed(
        |_| {},
        |b, q| {
            let items: Vec<ValueId> = (0..n)
                .map(|i| {
                    let code = if i == 0 { q } else { b.str("1") };
                    let name = b.str(&format!("n{i}"));
                    tuple(b, &[code, name])
                })
                .collect();
            let list = b.list(&items);
            for _ in 0..loops {
                let item = b.iter(list);
                let code = b.unpack(item, 0);
                eval(b, code);
            }
        },
    )
}

/// `"".join(c for c in q if <check>)`, handed to `with`.
fn checked_word(
    check: impl FnOnce(&mut FnBuilder<'_>, ValueId) -> Formula,
    with: impl FnOnce(&mut FnBuilder<'_>, ValueId),
) -> Vec<Module> {
    routed(
        |_| {},
        |b, q| {
            let c = b.iter(q);
            let formula = check(b, c);
            let checked = b.checked(c, formula);
            with(b, checked);
        },
    )
}

/// `c.isalnum()`.
fn alnum(b: &mut FnBuilder<'_>, c: ValueId) -> Formula {
    Formula::Atom {
        value: b.method(c, "isalnum", &[]),
    }
}

/// `fsx.open("".join([c]))`.
fn opened(b: &mut FnBuilder<'_>, c: ValueId) {
    let list = b.list(&[c]);
    let joined = b.concat(&[val(list)]);
    lib(b, "fsx", "open", &[joined]);
}

/// `cur.execute(... '<word>' ...)` with the word in quotes `times` times.
fn quoted_query(b: &mut FnBuilder<'_>, word: ValueId, times: usize) -> ValueId {
    let mut parts: Vec<Part> = vec![lit("SELECT id FROM items WHERE name IN (")];
    for i in 0..times {
        parts.push(lit(if i == 0 { "'" } else { ", '" }));
        parts.push(val(word));
        parts.push(lit("'"));
    }
    parts.push(lit(")"));
    b.concat(&parts)
}

/// `Order(q)`, a model with a checked field `count`, handed on by `merges` branch merges, and
/// the field evaluated.
fn checked_field(merges: usize) -> Vec<Module> {
    routed(
        |m| {
            let models = m.import_module("modelx");
            let base = {
                let mut b = m.body();
                let l = b.import(models);
                b.field(l, "Model")
            };
            let order = m.class("Order", &[base]);
            m.class_field(order, "count", None, Some("modelx.Whole"));
        },
        |b, q| {
            let order = call(b, "Order", &[q]);
            let order = merged(b, order, merges);
            let count = b.field(order, "count");
            eval(b, count);
        },
    )
}

/// `Order(q)`, a model with a text field `code` and a validator that returns what it gets after
/// `merges` branch merges, and the field in a database search that takes objects, in a function that gets the model.
fn validated_text(merges: usize) -> Vec<Module> {
    routed(
        |m| {
            let models = m.import_module("modelx");
            m.import_module("store");
            let base = {
                let mut b = m.body();
                let l = b.import(models);
                b.field(l, "Model")
            };
            let order = m.class("Order", &[base]);
            m.class_field(order, "code", None, Some("modelx.Text"));
            let clean = m.method(order, "clean", &["value"]);
            {
                let mut b = m.f(clean);
                let value = b.param(1);
                let value = merged(&mut b, value, merges);
                b.ret(value);
            }
            let (after, call) = {
                let mut b = m.body();
                let l = b.import(models);
                let name = b.str("code");
                (b.method(l, "after", &[name]), b.last_call())
            };
            m.decorate(clean, after, Some(call), "modelx.after");
            let find = function(m, "find_order", |b, order| {
                let code = b.field(order, "code");
                lib(b, "store", "find", &[code]);
            });
            m.annotate(find, 0, "Order");
        },
        |b, q| {
            let order = call(b, "Order", &[q]);
            call(b, "find_order", &[order]);
        },
    )
}

/// The claims of a token of the request evaluated, read with options that `merges` branch merges
/// handed on. They leave the check of the signature on.
fn checked_claims(merges: usize) -> Vec<Module> {
    routed(
        |m| {
            m.import_module("tokenx");
        },
        |b, q| {
            let key = b.str("from-the-settings");
            let on = b.boolean(true);
            let options = b.obj(&[("verify", on)]);
            let options = merged(b, options, merges);
            let claims = lib(b, "tokenx", "claims", &[q, key, options]);
            eval(b, claims);
        },
    )
}

/// Request data written through entries nested in five lists, and a page that renders it.
fn deeply_nested_entries() -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/notes.py");
    let orm = m.import_module("orm");
    m.import_module("web");
    let base = {
        let mut b = m.body();
        let o = b.import(orm);
        let db = b.method(o, "Db", &[]);
        m.bind_value("db", db);
        let mut b = m.body();
        let o = b.import(orm);
        b.field(o, "Model")
    };
    m.class("Note", &[base]);
    let f = m.func("save_note", &[]);
    {
        let mut b = m.f(f);
        let body = lib(&mut b, "web", "input", &[]);
        let mut entries = b.obj(&[("body", body)]);
        for _ in 0..5 {
            entries = b.list(&[entries]);
        }
        let note = b.global("Note");
        lib(&mut b, "db", "save", &[note, entries]);
    }
    let g = m.func("show_notes", &[]);
    {
        let mut b = m.f(g);
        let note = b.global("Note");
        let rows = lib(&mut b, "db", "rows", &[note]);
        let n = b.iter(rows);
        let body = b.field(n, "body");
        lib(&mut b, "web", "html", &[body]);
    }
    vec![m.build()]
}

/// A call on a value of unknown type that only `Service.process` answers, with `users` other
/// modules that refer to `Service` and `others` modules nothing imports.
fn called_by_name(users: usize, others: usize) -> Vec<Module> {
    let mut service = ModuleBuilder::python("app/service.py");
    let class = service.class("Service", &[]);
    let process = service.method(class, "process", &["x"]);
    {
        let mut b = service.f(process);
        let x = b.param(1);
        eval(&mut b, x);
    }
    let mut views = ModuleBuilder::python("app/views.py");
    py_request(&mut views);
    views.import_from("app.service", "Service");
    let f = views.func("route", &["dep"]);
    {
        let mut b = views.f(f);
        let q = py_arg(&mut b);
        let dep = b.param(0);
        b.method(dep, "process", &[q]);
    }
    let mut out = vec![service.build(), views.build()];
    for i in 0..users {
        let mut m = ModuleBuilder::python(&format!("app/user{i}.py"));
        m.import_from("app.service", "Service");
        let mut b = m.body();
        call(&mut b, "Service", &[]);
        out.push(m.build());
    }
    out.extend((0..others).map(|i| ModuleBuilder::python(&format!("lib/unit{i}.py")).build()));
    out
}

/// A closure of `wide(p0, ..., p69)` that captures and returns every parameter.
fn many_captures() -> Vec<Module> {
    routed(
        |m| {
            let names: Vec<String> = (0..70).map(|i| format!("p{i}")).collect();
            let params: Vec<&str> = names.iter().map(String::as_str).collect();
            let wide = m.func("wide", &params);
            let inner = m.nested(wide, "inner", &[]);
            {
                let mut b = m.f(inner);
                let parts: Vec<Part> = (0..70u32)
                    .map(|i| val(b.capture(&format!("p{i}"), Some((wide, i)))))
                    .collect();
                let s = b.concat(&parts);
                b.ret(s);
            }
            let mut b = m.f(wide);
            let iv = b.func_value(inner);
            let r = b.call(iv, &[]);
            b.ret(r);
        },
        |b, q| {
            let mut args = vec![q];
            args.extend((1..70).map(|_| b.str("x")));
            let r = call(b, "wide", &args);
            eval(b, r);
        },
    )
}

/// `outer(x)` with 70 functions nested one inside the other, each returning what the next one
/// returns and the innermost the `x` of `outer`.
fn deep_closures() -> Vec<Module> {
    routed(
        |m| {
            let outer = m.func("outer", &["x"]);
            let mut chain = vec![outer];
            for i in 0..70 {
                let f = m.nested(chain[i], &format!("inner{i}"), &[]);
                chain.push(f);
            }
            for w in chain.windows(2) {
                let mut b = m.f(w[0]);
                let next = b.func_value(w[1]);
                let r = b.call(next, &[]);
                b.ret(r);
            }
            let mut b = m.f(chain[70]);
            let x = b.capture("x", Some((outer, 0)));
            b.ret(x);
        },
        |b, q| {
            let r = call(b, "outer", &[q]);
            eval(b, r);
        },
    )
}

/// `apply(fn, x)`, whose `fn` gets the request value from a caller that passes `harmless`,
/// while another passes a choice of 17 functions, one of which evaluates its argument.
fn many_passed() -> Case {
    let modules = routed(
        |m| {
            forwarding(m, "apply", None);
            function(m, "harmless", |b, x| b.ret(x));
            let fs: Vec<FuncId> = (0..16)
                .map(|i| function(m, &format!("noop{i}"), |b, x| b.ret(x)))
                .collect();
            function(m, "shell", eval);
            let other = m.func("broadcast", &[]);
            let mut b = m.f(other);
            let mut choices: Vec<ValueId> = fs.iter().map(|&f| b.func_value(f)).collect();
            choices.push(b.global("shell"));
            let any = b.phi(&choices);
            let v = b.str("uptime");
            call(&mut b, "apply", &[any, v]);
        },
        |b, q| {
            let h = b.global("harmless");
            call(b, "apply", &[h, q]);
        },
    );
    let mut c = case(Bound::PassedFunctions, VulnClass::CodeInjection, modules);
    c.opts.bounds.max_paths_per_value = 32;
    c
}

/// `outer(x)` with a nested function that returns `x`, run by `apply(fn)` whose result goes
/// through 70 branch merges before it is returned.
fn long_relay() -> Vec<Module> {
    routed(
        |m| {
            let apply = m.func("apply", &["fn"]);
            {
                let mut b = m.f(apply);
                let f = b.param(0);
                let r = b.call(f, &[]);
                let r = merged(&mut b, r, 70);
                b.ret(r);
            }
            let outer = m.func("outer", &["x"]);
            let inner = m.nested(outer, "inner", &[]);
            {
                let mut b = m.f(inner);
                let x = b.capture("x", Some((outer, 0)));
                b.ret(x);
            }
            let mut b = m.f(outer);
            let f = b.func_value(inner);
            let r = call(&mut b, "apply", &[f]);
            b.ret(r);
        },
        |b, q| {
            let r = call(b, "outer", &[q]);
            eval(b, r);
        },
    )
}

/// `make(x)` returns a closure that returns `x`; the route runs it after 70 branch merges.
fn long_derived() -> Vec<Module> {
    routed(
        |m| {
            let make = m.func("make", &["x"]);
            let inner = m.nested(make, "inner", &[]);
            {
                let mut b = m.f(inner);
                let x = b.capture("x", Some((make, 0)));
                b.ret(x);
            }
            let mut b = m.f(make);
            let f = b.func_value(inner);
            b.ret(f);
        },
        |b, q| {
            let f = call(b, "make", &[q]);
            let f = merged(b, f, 70);
            let r = b.call(f, &[]);
            eval(b, r);
        },
    )
}

/// Options whose `command` is stored after the literal was made, behind `n` branch merges.
fn stored_option(n: usize) -> Vec<Module> {
    routed(
        |_| {},
        |b, q| {
            let o = b.obj(&[]);
            b.store_field(o, "command", q);
            let o = merged(b, o, n);
            lib(b, "procx", "run_options", &[o]);
        },
    )
}

/// `{"kind": "draft", **fields}`.
fn spread_fields(b: &mut FnBuilder<'_>, fields: ValueId) -> ValueId {
    let kind = b.str("draft");
    let entries = vec![
        Entry {
            key: Some(EntryKey::Name {
                name: "kind".into(),
            }),
            value: kind,
        },
        Entry {
            key: Some(EntryKey::Spread),
            value: fields,
        },
    ];
    b.value(ValueKind::Container {
        container: ContainerKind::Dict,
        entries,
    })
}

/// A write of the fields a mapping names, `n` literals around the request's own mapping.
fn nested_fields(n: usize) -> Vec<Module> {
    routed(
        |_| {},
        |b, q| {
            let mut fields = q;
            for _ in 0..n {
                fields = spread_fields(b, fields);
            }
            lib(b, "store", "write_fields", &[fields]);
        },
    )
}

/// A write of one of `n` mappings that hold request data under names the code wrote, and of
/// one that spreads the request's own mapping.
fn many_fields(n: usize) -> Vec<Module> {
    routed(
        |_| {},
        |b, q| {
            let mut choices: Vec<ValueId> = (0..n).map(|_| b.obj(&[("title", q)])).collect();
            choices.push(spread_fields(b, q));
            let any = b.phi(&choices);
            lib(b, "store", "write_fields", &[any]);
        },
    )
}

/// A write of one literal that holds request data under 400 names the code wrote, spreads 200
/// mappings with one such name each, and then the request's own mapping.
fn wide_fields() -> Vec<Module> {
    routed(
        |_| {},
        |b, q| {
            let mut entries: Vec<Entry> = Vec::new();
            for i in 0..400 {
                let name = format!("f{i}");
                let value = b.field(q, &name);
                entries.push(Entry {
                    key: Some(EntryKey::Name { name: name.into() }),
                    value,
                });
            }
            let mut mappings: Vec<ValueId> = (0..200).map(|_| b.obj(&[("title", q)])).collect();
            mappings.push(q);
            entries.extend(mappings.into_iter().map(|value| Entry {
                key: Some(EntryKey::Spread),
                value,
            }));
            let fields = b.value(ValueKind::Container {
                container: ContainerKind::Dict,
                entries,
            });
            lib(b, "store", "write_fields", &[fields]);
        },
    )
}

/// `n` options objects, the last with a `command` stored after it was made, in one merge.
fn many_options(n: usize) -> Vec<Module> {
    routed(
        |_| {},
        |b, q| {
            let mut options: Vec<ValueId> = (1..n)
                .map(|_| {
                    let c = b.str("ls");
                    b.obj(&[("command", c)])
                })
                .collect();
            let last = b.obj(&[]);
            b.store_field(last, "command", q);
            options.push(last);
            let any = b.phi(&options);
            lib(b, "procx", "run_options", &[any]);
        },
    )
}

/// A search with one of `n` object literals, the first holding the request value.
fn object_choice(n: usize) -> Vec<Module> {
    let mut m = ModuleBuilder::js("src/search.js");
    let f = m.func("find", &[]);
    {
        let mut b = m.f(f);
        let l = b.global("location");
        let q = b.field(l, "hash");
        let objects: Vec<ValueId> = (0..n)
            .map(|i| {
                let v = if i == 0 { q } else { b.str("x") };
                b.obj(&[("name", v)])
            })
            .collect();
        let any = b.phi(&objects);
        lib(&mut b, "store", "search", &[any]);
    }
    vec![m.build()]
}

/// `inner = x[x]; inner[key] = 1`, with `key` an own key of `inner` behind 40 branch merges.
fn far_own_key() -> Vec<Module> {
    let mut m = ModuleBuilder::js("src/settings.js");
    let f = m.func("update", &[]);
    {
        let mut b = m.f(f);
        let l = b.global("location");
        let x = b.field(l, "hash");
        let inner = b.index(x, x);
        let keys = lib(&mut b, "objutil", "keys", &[inner]);
        let key = b.iter(keys);
        let key = merged(&mut b, key, 40);
        let one = b.num(1);
        b.store_index(inner, key, one);
    }
    vec![m.build()]
}

/// `net.get(build(q))`, where `build` returns one of 300 URLs that hold its argument.
fn many_built_urls() -> Vec<Module> {
    routed(
        |m| {
            function(m, "build", |b, x| {
                let urls: Vec<ValueId> = (0..300)
                    .map(|i| b.concat(&[lit(&format!("https://h{i}.example.test/")), val(x)]))
                    .collect();
                let url = b.phi(&urls);
                b.ret(url);
            });
        },
        |b, q| {
            let url = call(b, "build", &[q]);
            lib(b, "net", "get", &[url]);
        },
    )
}

/// `fetch(url)`, which calls `net.get(url)`, with one function that passes it a URL with the
/// request value in its path, and `choosers` functions that pass it the request value.
fn many_fetchers(choosers: usize) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/fetchers.py");
    py_request(&mut m);
    function(&mut m, "fetch", |b, url| {
        lib(b, "net", "get", &[url]);
    });
    function(&mut m, "read", |b, _| {
        let q = py_arg(b);
        let url = b.concat(&[lit("https://api.example.test/items/"), val(q)]);
        call(b, "fetch", &[url]);
    });
    for i in 0..choosers {
        function(&mut m, &format!("open{i}"), |b, _| {
            let q = py_arg(b);
            call(b, "fetch", &[q]);
        });
    }
    vec![m.build()]
}

/// A URL whose path a method starts, with a library call that is given the object and functions
/// under `names` other names.
fn replaced_methods(names: usize) -> Vec<Module> {
    let mut m = ModuleBuilder::python("app/client.py");
    py_request(&mut m);
    function(&mut m, "bare", |b, x| b.ret(x));
    let class = m.class("Client", &[]);
    let path = m.method(class, "path", &["self", "number"]);
    let mut b = m.f(path);
    let number = b.param(1);
    let text = b.concat(&[lit("/items/"), val(number)]);
    b.ret(text);
    let route = m.func("route", &[]);
    let mut b = m.f(route);
    let q = py_arg(&mut b);
    let client = call(&mut b, "Client", &[]);
    let bare = b.global("bare");
    let names: Vec<String> = (0..names).map(|i| format!("field{i}")).collect();
    let fields: Vec<_> = names.iter().map(|n| (n.as_str(), bare)).collect();
    let fields = b.obj(&fields);
    lib(&mut b, "shared", "install", &[client, fields]);
    let path = b.method(client, "path", &[q]);
    let url = b.concat(&[lit("https://api.example.test"), val(path)]);
    lib(&mut b, "net", "get", &[url]);
    vec![m.build()]
}

/// `procx.run_vector([*prefix, q])` with the constant list `prefix` builds.
fn after_a_prefix(prefix: impl FnOnce(&mut FnBuilder<'_>) -> ValueId) -> Vec<Module> {
    routed(
        |_| {},
        |b, q| {
            let first = prefix(b);
            let argv = spread_then(b, first, q);
            lib(b, "procx", "run_vector", &[argv]);
        },
    )
}

fn one_word(b: &mut FnBuilder<'_>) -> ValueId {
    let git = b.str("git");
    b.list(&[git])
}

/// `job = Job()`, whose constructor calls `methods` methods that do nothing, then
/// `job.name = q`, `job.name = "fixed"` and `fsx.open(job.name)`.
fn replaced_field(methods: usize) -> Vec<Module> {
    let mut names: Vec<String> = (0..methods).map(|i| format!("step{i}")).collect();
    names.sort();
    let (mut constructor, mut object): (FuncId, ValueId) = (0, 0);
    let mut modules = routed(
        |m| {
            let job = m.class("Job", &[]);
            for name in &names {
                m.method(job, name, &[]);
            }
            constructor = m.method(job, "__init__", &[]);
            let mut b = m.f(constructor);
            let this = b.param(0);
            for name in &names {
                b.method(this, name, &[]);
            }
        },
        |b, q| {
            object = call(b, "Job", &[]);
            b.store_field(object, "name", q);
            let fixed = b.str("fixed");
            b.store_field(object, "name", fixed);
            let name = b.field(object, "name");
            lib(b, "fsx", "open", &[name]);
        },
    );
    let functions = &mut modules[0].functions;
    for f in functions
        .iter_mut()
        .filter(|f| names.iter().any(|n| f.name == *n))
    {
        f.field_stores.keeps_receiver = Some(vec![]);
    }
    functions[constructor as usize].field_stores.keeps_receiver = Some(names);
    if let Some(route) = functions.iter_mut().find(|f| f.name == "route") {
        route.field_stores.objects = vec![ReplacedFields {
            object,
            stores: vec![ReplacedStore {
                store: 0,
                reads: vec![],
            }],
            touched: TouchedFields {
                names: vec!["name".into()],
                any: false,
            },
        }];
    }
    modules
}

/// `fsx.open("/srv/data/" + name + ".txt")`, where `name` is the request value after calls that
/// replace `/` first, then `more` times another character, and the other separators last.
fn replaced_characters(more: usize) -> Vec<Module> {
    routed(
        |m| {
            m.import_module("textx");
        },
        |b, q| {
            let between = (0..more).map(|_| "a");
            let mut name = q;
            for from in ["/"].into_iter().chain(between).chain(["\\", ":"]) {
                let (from, to) = (b.str(from), b.str("_"));
                name = lib(b, "textx", "replace", &[name, from, to]);
            }
            let path = b.concat(&[lit("/srv/data/"), val(name), lit(".txt")]);
            lib(b, "fsx", "open", &[path]);
        },
    )
}

/// One program past every bound of the effect, but those of [`TOO_LARGE`].
#[allow(clippy::too_many_lines)]
fn cases() -> Vec<Case> {
    use VulnClass::{
        CodeInjection, CommandInjection, MassAssignment, PathTraversal, SqlInjection, Ssrf,
    };
    let mut out = vec![
        case(Bound::ClassOrigins, CodeInjection, called_by_name(70, 0)),
        case(
            Bound::ReachComponents,
            CodeInjection,
            called_by_name(0, 1 << 14),
        ),
        // `show(item)` evaluates `item.name`; its one argument is a merge of 40 literals.
        case(
            Bound::ArgumentLiteralVisits,
            CodeInjection,
            routed(
                |m| {
                    function(m, "show", |b, x| {
                        let name = b.field(x, "name");
                        eval(b, name);
                    });
                },
                |b, q| {
                    let items: Vec<ValueId> = (0..40)
                        .map(|i| {
                            let v = if i == 0 { q } else { b.str("x") };
                            b.obj(&[("name", v)])
                        })
                        .collect();
                    let any = b.phi(&items);
                    call(b, "show", &[any]);
                },
            ),
        ),
        case(
            Bound::ElementVisits,
            CodeInjection,
            unpacking_loops(5000, 1),
        ),
        Case {
            findings: 5,
            ..case(
                Bound::PositionEdgesPerFunction,
                CodeInjection,
                unpacking_loops(1200, 5),
            )
        },
        // `show(item)` again, called from 4200 places.
        case(
            Bound::EdgesPerParam,
            CodeInjection,
            routed(
                |m| {
                    function(m, "show", |b, x| {
                        let name = b.field(x, "name");
                        eval(b, name);
                    });
                },
                |b, q| {
                    for i in 0..4200 {
                        let v = if i == 0 { q } else { b.str("x") };
                        let item = b.obj(&[("name", v)]);
                        call(b, "show", &[item]);
                    }
                },
            ),
        ),
        // `make(x)` returns one of 70 literals, whose `name` the route reads 70 times.
        case(
            Bound::EdgesPerCall,
            CodeInjection,
            routed(
                |m| {
                    function(m, "make", |b, x| {
                        for i in 0..70 {
                            let v = if i == 0 { x } else { b.str("x") };
                            let o = b.obj(&[("name", v)]);
                            b.ret(o);
                        }
                    });
                },
                |b, q| {
                    let made = call(b, "make", &[q]);
                    for i in 0..70 {
                        let name = b.field(made, "name");
                        if i == 0 {
                            eval(b, name);
                        }
                    }
                },
            ),
        ),
        // `cmd[0:0] = [q, "a", ...]` with 70 elements.
        case(
            Bound::PlacedValues,
            CommandInjection,
            routed(
                |_| {},
                |b, q| {
                    let cmd = one_word(b);
                    let mut items = vec![q];
                    items.extend((1..70).map(|_| b.str("a")));
                    let items = b.list(&items);
                    let (from, to) = (b.num(0), b.num(0));
                    let slice = tuple(b, &[from, to]);
                    b.store_index(cmd, slice, items);
                    lib(b, "procx", "run_vector", &[cmd]);
                },
            ),
        ),
        // `cmd.insert(100000, q)`: a list literal is shorter, so where it lands is not known.
        case(
            Bound::PlacePosition,
            CommandInjection,
            routed(
                |_| {},
                |b, q| {
                    let cmd = one_word(b);
                    let at = b.num(100_000);
                    b.method(cmd, "insert", &[at, q]);
                    lib(b, "procx", "run_vector", &[cmd]);
                },
            ),
        ),
        case(Bound::CapturePorts, CodeInjection, many_captures()),
        many_passed(),
        case(Bound::ClosureNesting, CodeInjection, deep_closures()),
        // Past the rounds, what a caller passes along with a function reaches it, ...
        case(
            Bound::ForwardingRounds,
            CodeInjection,
            routed(
                |m| {
                    long_forwarding(m);
                    function(m, "shell", eval);
                },
                |b, q| {
                    let f = b.global("shell");
                    call(b, "hand0", &[f, q]);
                },
            ),
        ),
        // ... comes back from it, ...
        case(
            Bound::ForwardingRounds,
            CodeInjection,
            routed(
                |m| {
                    long_forwarding(m);
                    function(m, "same", |b, x| b.ret(x));
                },
                |b, q| {
                    let f = b.global("same");
                    let r = call(b, "hand0", &[f, q]);
                    eval(b, r);
                },
            ),
        ),
        // ... and what the function reads itself comes back too.
        case(
            Bound::ForwardingRounds,
            CodeInjection,
            routed(
                |m| {
                    long_forwarding(m);
                    function(m, "reader", |b, _| {
                        let q = py_arg(b);
                        b.ret(q);
                    });
                },
                |b, _| {
                    let f = b.global("reader");
                    let x = b.str("x");
                    let r = call(b, "hand0", &[f, x]);
                    eval(b, r);
                },
            ),
        ),
        case(Bound::DerivedValues, CodeInjection, long_derived()),
        case(Bound::RelayedValues, CodeInjection, long_relay()),
        // A check with 70 parts, or nested 20 deep, or against 70 strings or a long one.
        case(
            Bound::CheckVisits,
            PathTraversal,
            checked_word(
                |b, c| Formula::Or {
                    parts: (0..70).map(|_| alnum(b, c)).collect(),
                },
                opened,
            ),
        ),
        case(
            Bound::CheckDepth,
            PathTraversal,
            checked_word(
                |b, c| {
                    let mut f = alnum(b, c);
                    for _ in 0..20 {
                        f = Formula::Or { parts: vec![f] };
                    }
                    f
                },
                opened,
            ),
        ),
        case(
            Bound::CheckMembers,
            PathTraversal,
            checked_word(
                |b, c| {
                    let words: Vec<ValueId> = (0..70).map(|_| b.str("a")).collect();
                    let list = b.list(&words);
                    b.span_from(list, words[0]);
                    let value = b.op(OpKind::Compare, &[c, list]);
                    b.span_from(value, words[0]);
                    Formula::Compare {
                        op: CompareOp::In,
                        value,
                    }
                },
                opened,
            ),
        ),
        case(
            Bound::CheckTextChars,
            PathTraversal,
            checked_word(
                |b, c| {
                    let text = b.str(&"a".repeat(2000));
                    let value = b.op(OpKind::Compare, &[c, text]);
                    b.span_from(value, text);
                    Formula::Compare {
                        op: CompareOp::Eq,
                        value,
                    }
                },
                opened,
            ),
        ),
        // A word in quotes 300 times, behind ten merges, or joined from a list of 70.
        case(
            Bound::QuotedTextVisits,
            SqlInjection,
            checked_word(alnum, |b, c| {
                let sql = quoted_query(b, c, 300);
                py_execute(b, sql);
            }),
        ),
        case(
            Bound::QuotedTextDepth,
            SqlInjection,
            checked_word(alnum, |b, c| {
                let sql = quoted_query(b, c, 1);
                let sql = merged(b, sql, 10);
                py_execute(b, sql);
            }),
        ),
        case(
            Bound::QuotedWordEntries,
            SqlInjection,
            checked_word(alnum, |b, c| {
                let list = b.list(&[c; 70]);
                let joined = b.concat(&[val(list)]);
                let sql = quoted_query(b, joined, 1);
                py_execute(b, sql);
            }),
        ),
        // A checked field read forty merges away from the object it belongs to.
        case(Bound::ModelVisits, CodeInjection, checked_field(40)),
        case(
            Bound::ReturnedVisits,
            VulnClass::NosqlInjection,
            validated_text(70),
        ),
        case(Bound::OptionVisits, CodeInjection, checked_claims(70)),
        case(
            Bound::ShapeVisits,
            VulnClass::NosqlInjection,
            object_choice(40),
        ),
        // The one text built in place is behind 70 constants of the same merge.
        case(
            Bound::ConcatVisits,
            SqlInjection,
            routed(
                |_| {},
                |b, q| {
                    let mut texts = vec![b.concat(&[lit("SELECT "), val(q)])];
                    texts.extend((0..70).map(|i| b.str(&format!("SELECT {i}"))));
                    let any = b.phi(&texts);
                    lib(b, "store", "query", &[any]);
                },
            ),
        ),
        case(
            Bound::OwnKeyVisits,
            VulnClass::PrototypePollution,
            far_own_key(),
        ),
        case(Bound::CalleeLandingSteps, Ssrf, many_built_urls()),
        case(Bound::TargetVisits, CommandInjection, many_options(300)),
        // The object whose field is stored later is the value the bound falls on.
        case(Bound::TargetDepth, CommandInjection, stored_option(16)),
        // The names of a mapping (`mapping_names`) are followed within the same two bounds, and
        // within the steps of a landing.
        case(Bound::TargetVisits, MassAssignment, many_fields(300)),
        case(Bound::TargetDepth, MassAssignment, nested_fields(20)),
        case(Bound::LandingSteps, MassAssignment, wide_fields()),
        // Ninety calls that run one list of 60,000 parts: the last ones are not looked at.
        Case {
            findings: 90,
            ..case(
                Bound::ArgumentVectorSteps,
                CommandInjection,
                routed(
                    |_| {},
                    |b, q| {
                        let none = b.list(&[]);
                        let mut entries: Vec<Entry> = (0..60_000)
                            .map(|_| Entry {
                                key: Some(EntryKey::Spread),
                                value: none,
                            })
                            .collect();
                        entries.push(Entry {
                            key: None,
                            value: q,
                        });
                        let list = b.value(ValueKind::Container {
                            container: ContainerKind::List,
                            entries,
                        });
                        let more = one_word(b);
                        let cmd = b.op(OpKind::Arith, &[list, more]);
                        for _ in 0..90 {
                            lib(b, "procx", "run_vector", &[cmd]);
                        }
                    },
                ),
            )
        },
        case(
            Bound::LengthVisits,
            CommandInjection,
            after_a_prefix(|b| {
                let lists: Vec<ValueId> = (0..70).map(|_| one_word(b)).collect();
                b.phi(&lists)
            }),
        ),
        case(
            Bound::LengthDepth,
            CommandInjection,
            after_a_prefix(|b| {
                let list = one_word(b);
                merged(b, list, 12)
            }),
        ),
        // The constant base URL is behind twenty merges, or inside twelve nested strings.
        case(
            Bound::ConstantDepth,
            Ssrf,
            routed(
                |_| {},
                |b, q| {
                    let base = b.str("https://api.example.test/");
                    let base = merged(b, base, 20);
                    let url = b.concat(&[val(base), val(q)]);
                    lib(b, "net", "get", &[url]);
                },
            ),
        ),
        case(
            Bound::TextNesting,
            Ssrf,
            routed(
                |_| {},
                |b, q| {
                    let other = b.param(0);
                    let mut text = b.concat(&[lit("https://api.example.test/"), val(other)]);
                    for _ in 0..12 {
                        text = b.concat(&[val(text), lit("-")]);
                    }
                    let url = b.concat(&[val(text), val(q)]);
                    lib(b, "net", "get", &[url]);
                },
            ),
        ),
        // The request value a million times over, or after the constant base URL that ends a text
        // of 70,000 characters.
        case(
            Bound::TextParts,
            Ssrf,
            routed(
                |_| {},
                |b, q| {
                    let url = repeated(b, q, 100, 3);
                    lib(b, "net", "get", &[url]);
                },
            ),
        ),
        case(
            Bound::TextBytes,
            Ssrf,
            routed(
                |_| {},
                |b, q| {
                    let blank = " ".repeat(70_000);
                    let base = b.str(&format!("{blank}https://api.example.test/"));
                    let url = b.concat(&[val(base), val(q)]);
                    lib(b, "net", "get", &[url]);
                },
            ),
        ),
        case(
            Bound::LandingDepth,
            Ssrf,
            routed(
                |_| {},
                |b, q| {
                    let url = b.concat(&[lit("https://api.example.test/items/"), val(q)]);
                    let url = merged(b, url, 12);
                    lib(b, "net", "get", &[url]);
                },
            ),
        ),
        // Ten values merged from ten, seven times over: ten million paths to the URL.
        case(
            Bound::LandingSteps,
            Ssrf,
            routed(
                |_| {},
                |b, q| {
                    let url = b.concat(&[lit("https://api.example.test/items/"), val(q)]);
                    let url = crossed(b, url, 10, 7);
                    lib(b, "net", "get", &[url]);
                },
            ),
        ),
        case(
            Bound::StoredEntryDepth,
            VulnClass::XssStored,
            deeply_nested_entries(),
        ),
        case(Bound::HostChoosers, Ssrf, many_fetchers(300)),
        case(Bound::StoredFunctionNames, Ssrf, replaced_methods(300)),
        case(Bound::FieldOverwrites, PathTraversal, replaced_field(70)),
        case(
            Bound::CharacterReplacements,
            PathTraversal,
            replaced_characters(1500),
        ),
        // Twelve functions, each returning what the next returns.
        case(
            Bound::ExpansionDepth,
            CodeInjection,
            routed(
                |m| {
                    for i in 0..12 {
                        function(m, &format!("step{i}"), |b, x| {
                            let r = call(b, &format!("step{}", i + 1), &[x]);
                            b.ret(r);
                        });
                    }
                    function(m, "step12", |b, x| b.ret(x));
                },
                |b, q| {
                    let r = call(b, "step0", &[q]);
                    eval(b, r);
                },
            ),
        ),
    ];
    // A URL with a fixed host, when the landings before it took every step.
    let mut spent = case(
        Bound::LandingTotalSteps,
        Ssrf,
        routed(
            |_| {},
            |b, q| {
                let url = b.concat(&[lit("https://api.example.test/items/"), val(q)]);
                lib(b, "net", "get", &[url]);
            },
        ),
    );
    spent.opts.bounds.max_landing_total_steps = 0;
    out.push(spent);
    out.sort_by_key(|c| c.bound);
    out
}

/// Coarser bounds a test program would need millions of calls or flows to reach. Past either,
/// every capture edge is read context-free and every call through a parameter keeps its own
/// edges (`closures`), as past [`Bound::CapturePorts`] and [`Bound::PassedFunctions`].
const TOO_LARGE: [Bound; 2] = [Bound::FactoryWork, Bound::ClosureFlows];

/// The stage whose bounds need the tests of a source file: the programs past them are written as
/// source text, in `crates/hunterkai-conformance/tests/undecided_checks.rs`, which goes through
/// every bound of the stage.
const FROM_SOURCE: &str = "undecided-checks";

/// The bound of the objects a decorated class describes, which source text shows best: the program
/// past it is in `crates/hunterkai-engine/tests/converted_values.rs`.
const OF_DECORATED_CLASSES: Bound = Bound::CheckedClasses;

/// The bound of a question asked only for a rule held for a part of its findings, which the packs
/// here have none of: the program past it, with such a rule, is in
/// `crates/hunterkai-engine/tests/held_through_functions.rs`.
const OF_HELD_RULES: Bound = Bound::DirectWaySteps;

#[test]
fn a_coarser_answer_keeps_the_finding_and_writes_its_row() {
    let mut problems: Vec<String> = Vec::new();
    for c in cases() {
        assert_eq!(c.bound.effect(), Effect::Coarser, "{:?}", c.bound);
        let r = analysed(&c.modules, &c.opts);
        let rows: Vec<String> = r
            .capped
            .iter()
            .map(|cap| format!("{}:{}", cap.stage, cap.bound))
            .collect();
        if !rows.contains(&c.bound.layer()) {
            problems.push(format!("{:?} writes no row: {rows:?}", c.bound));
        }
        let found = of_class(&r, c.class).len();
        if found != c.findings {
            problems.push(format!(
                "{:?} leaves {found} of {} {} findings: {rows:?}",
                c.bound, c.findings, c.class
            ));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The programs of the bounds that end a proof have no finding below the bound: past it, the
/// finding is there because of the bound alone.
#[test]
fn a_proof_below_its_bound_clears_the_program() {
    for modules in [
        replaced_field(3),
        replaced_characters(3),
        validated_text(3),
        checked_claims(3),
    ] {
        let r = analysed(&modules, &FlowOptions::default());
        assert_none(&r);
        assert_eq!(r.capped, vec![]);
    }
}

#[test]
fn every_coarser_bound_has_a_program_past_it() {
    let covered: Vec<Bound> = cases().iter().map(|c| c.bound).collect();
    let missing: Vec<&Bound> = Bound::ALL
        .iter()
        .filter(|b| b.effect() == Effect::Coarser)
        .filter(|b| !covered.contains(b) && !TOO_LARGE.contains(b))
        .filter(|b| b.stage() != FROM_SOURCE && **b != OF_DECORATED_CLASSES)
        .filter(|b| **b != OF_HELD_RULES)
        .collect();
    assert!(
        missing.is_empty(),
        "a coarser bound needs a program here that keeps its finding: {missing:?}"
    );
}

#[test]
fn a_field_stored_later_is_found_at_every_distance_from_the_sink() {
    for merges in 0..24 {
        let r = analysed(&stored_option(merges), &FlowOptions::default());
        assert_eq!(
            of_class(&r, VulnClass::CommandInjection).len(),
            1,
            "{merges} merges: {:?}",
            r.capped
        );
    }
}

#[test]
fn the_names_of_a_mapping_are_followed_at_every_distance_from_the_sink() {
    for literals in 0..24 {
        let r = analysed(&nested_fields(literals), &FlowOptions::default());
        let found = of_class(&r, VulnClass::MassAssignment).len();
        assert_eq!(found, 1, "{literals} literals: {:?}", r.capped);
    }
}

#[test]
fn a_checked_field_near_its_object_holds_no_request_data() {
    assert_none(&analysed(&checked_field(3), &FlowOptions::default()));
}

#[test]
fn an_object_literal_among_many_is_still_one() {
    let within = analysed(&object_choice(3), &FlowOptions::default());
    let c = only(&within, VulnClass::NosqlInjection);
    assert_eq!(c.undecided_condition, None);
    // Past the bound the condition is undecided, which keeps the candidate and says so.
    let over = analysed(&object_choice(40), &FlowOptions::default());
    let c = only(&over, VulnClass::NosqlInjection);
    assert_eq!(
        c.undecided_condition.as_deref(),
        Some("only if argument 0 is an object literal")
    );
}
