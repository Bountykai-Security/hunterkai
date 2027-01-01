//! Sink sites: positions decided from string building, `when`/`unless` conditions, field
//! paths inside arguments, keyword arguments, store sinks and JSX property sinks.

use hunterkai_core::atoms::SinkPosition;
use hunterkai_core::{BlockingCause, VulnClass};
use hunterkai_flow::FlowResult;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, lit, run, specs, val};
use hunterkai_ir::{Arg, CallKind, Const, ContainerKind, Entry, EntryKey, ValueId, ValueKind};
use hunterkai_specs::SpecSet;

use crate::common::*;

/// Sinks with conditions and positions beyond the shared packs.
const PY_EXTRA: &str = r#"
pack: t-py-extra
family: python
version: 1
sinks:
  - id: t.sqlx.run
    path: sqlx.run
    class: sql-injection
    args: [0, params]
    position: query-text
    fix_note: sql-parameterize
  - id: t.yamlx.load
    path: yamlx.load
    class: deserialization
    unless:
      - arg: Loader
        path: "yamlx.{SafeLoader,CSafeLoader}"
    fix_note: yaml
  - id: t.tmpl.render
    path: tmpl.render
    class: template-injection
    when:
      - arg: 1
        absent: true
    fix_note: template
  - id: t.proc.call
    path: proc.call
    class: command-injection
    when:
      - arg: 0
        is_list: false
    fix_note: command
  - id: t.db.run-kw
    path: kwdb.run
    class: sql-injection
    args: [query]
    fix_note: sql-parameterize
  - id: t.argv.program
    path: argv.run
    class: command-injection
    field: "0"
    fix_note: command
  - id: t.argv.last
    path: argv.last
    class: command-injection
    field: "-1"
    fix_note: command
  - id: t.sql.fragments
    path: frag.extra
    class: sql-injection
    field: "[]"
    fix_note: sql-parameterize
"#;

const JS_EXTRA: &str = r#"
pack: t-js-extra
family: js
version: 1
sinks:
  - id: t.child.execfile
    path: child.execFile
    class: command-injection
    args: [0, 1]
    when:
      - arg: 2
        field: shell
        equals: true
    fix_note: command
  - id: t.nosql.nested
    path: nosql.findNested
    class: nosql-injection
    field: filter.$where
    fix_note: nosql
  - id: t.merge.key
    path: "**.[]"
    kind: store
    class: prototype-pollution
    position: property-name
    fix_note: prototype
"#;

/// A name-only query sink that applies only to text built in place.
const JS_CONCAT: &str = r#"
pack: t-js-concat
family: js
version: 1
sinks:
  - id: t.query.untyped
    path: "**.query"
    class: sql-injection
    args: [0]
    position: query-text
    when:
      - arg: 0
        is_concat: true
    heuristic: true
    fix_note: sql-parameterize
"#;

fn py_all() -> SpecSet {
    specs(&[PY_PACK, PY_EXTRA])
}

fn js_all() -> SpecSet {
    specs(&[JS_PACK, JS_EXTRA])
}

fn kw(value: ValueId, k: Option<&str>) -> Arg {
    Arg {
        value,
        keyword: k.map(Into::into),
        spread: None,
    }
}

/// `recv.name(args)` with explicit (possibly keyword) arguments.
fn call_m(b: &mut FnBuilder<'_>, recv: ValueId, name: &str, args: Vec<Arg>) -> ValueId {
    let callee = b.field(recv, name);
    b.call_full(callee, Some(recv), Some(name), args, CallKind::Plain, name)
}

/// The body of one test case: it receives the function builder and the source value.
type Case = dyn Fn(&mut FnBuilder<'_>, ValueId);

/// One Python function per body; every function gets the request value `q`.
fn py_cases(cases: &[&Case]) -> FlowResult {
    py_cases_with(&py_all(), cases)
}

/// [`py_cases`] with the given specs.
fn py_cases_with(set: &SpecSet, cases: &[&Case]) -> FlowResult {
    let mut m = ModuleBuilder::python("app/cases.py");
    py_request(&mut m);
    py_cursor(&mut m);
    for (i, case) in cases.iter().enumerate() {
        let f = m.func(&format!("case{i}"), &["flag"]);
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        case(&mut b, q);
    }
    run(vec![m.build()], set)
}

/// One JS function per body; every function gets the source value `x` (`location.hash`).
fn js_cases(cases: &[&Case]) -> FlowResult {
    js_cases_with(&js_all(), cases)
}

/// [`js_cases`] with the given specs.
fn js_cases_with(set: &SpecSet, cases: &[&Case]) -> FlowResult {
    let mut m = ModuleBuilder::js("src/cases.js");
    let base = {
        let mut b = m.body();
        b.str("https://api.example.com/")
    };
    m.bind_value("BASE", base);
    for (i, case) in cases.iter().enumerate() {
        let f = m.func(&format!("case{i}"), &["flag", "res"]);
        let mut b = m.f(f);
        let l = b.global("location");
        let x = b.field(l, "hash");
        case(&mut b, x);
    }
    run(vec![m.build()], set)
}

/// Symbols of the functions whose sinks fired, sorted.
fn fired(r: &FlowResult) -> Vec<String> {
    let mut v: Vec<String> = r
        .candidates
        .iter()
        .map(|c| c.sink.symbol.clone().unwrap_or_default())
        .collect();
    v.sort();
    v
}

#[test]
fn query_text_versus_bind_parameters() {
    let r = py_cases(&[
        // case0: tainted query text.
        &|b, q| {
            let s = b.concat(&[lit("SELECT * FROM t WHERE a = '"), val(q), lit("'")]);
            let x = b.global("sqlx");
            call_m(b, x, "run", vec![kw(s, None)]);
        },
        // case1: constant text, tainted bind parameters in a list.
        &|b, q| {
            let s = b.str("SELECT * FROM t WHERE a = ?");
            let p = b.list(&[q]);
            let x = b.global("sqlx");
            call_m(b, x, "run", vec![kw(s, None), kw(p, Some("params"))]);
        },
        // case2: the cursor's default dangerous argument is the text only.
        &|b, q| {
            let s = b.str("SELECT * FROM t WHERE a = %s");
            let p = b.list(&[q]);
            let c = b.global("cur");
            b.method(c, "execute", &[s, p]);
        },
    ]);
    assert_eq!(fired(&r), vec!["app.cases.case0".to_string()]);
    assert_eq!(r.candidates[0].position, Some(SinkPosition::QueryText));
}

#[test]
fn shell_string_conditions_and_argument_vectors() {
    let r = py_cases(&[
        // case0: shell=True with a built command string.
        &|b, q| {
            let s = b.concat(&[lit("ls "), val(q)]);
            let t = b.boolean(true);
            let p = b.global("proc");
            call_m(b, p, "run", vec![kw(s, None), kw(t, Some("shell"))]);
        },
        // case1: shell=True but an argument vector: no shell string.
        &|b, q| {
            let ls = b.str("ls");
            let v = b.list(&[ls, q]);
            let t = b.boolean(true);
            let p = b.global("proc");
            call_m(b, p, "run", vec![kw(v, None), kw(t, Some("shell"))]);
        },
        // case2: shell=False.
        &|b, q| {
            let s = b.concat(&[lit("ls "), val(q)]);
            let f = b.boolean(false);
            let p = b.global("proc");
            call_m(b, p, "run", vec![kw(s, None), kw(f, Some("shell"))]);
        },
        // case3: no shell argument at all.
        &|b, q| {
            let s = b.concat(&[lit("ls "), val(q)]);
            let p = b.global("proc");
            call_m(b, p, "run", vec![kw(s, None)]);
        },
        // case4: shell flag of unknown value: the condition may hold.
        &|b, q| {
            let s = b.concat(&[lit("ls "), val(q)]);
            let flag = b.param(0);
            let p = b.global("proc");
            call_m(b, p, "run", vec![kw(s, None), kw(flag, Some("shell"))]);
        },
        // case5: is_list condition: a string runs through the shell...
        &|b, q| {
            let s = b.concat(&[lit("ls "), val(q)]);
            let p = b.global("proc");
            call_m(b, p, "call", vec![kw(s, None)]);
        },
        // case6: ...an argument vector does not.
        &|b, q| {
            let ls = b.str("ls");
            let v = b.list(&[ls, q]);
            let p = b.global("proc");
            call_m(b, p, "call", vec![kw(v, None)]);
        },
    ]);
    assert_eq!(
        fired(&r),
        vec![
            "app.cases.case0".to_string(),
            "app.cases.case4".to_string(),
            "app.cases.case5".to_string(),
        ]
    );
}

#[test]
fn argv_position_accepts_vectors_and_whole_values() {
    let r = js_cases(&[
        &|b, x| {
            let c = b.global("child");
            b.method(c, "spawn", &[x]);
        },
        &|b, x| {
            let ls = b.str("ls");
            let v = b.list(&[ls, x]);
            let c = b.global("child");
            b.method(c, "spawn", &[v]);
        },
    ]);
    assert_eq!(r.candidates.len(), 2, "{:#?}", r.candidates);
}

#[test]
fn url_host_versus_path_after_a_fixed_prefix() {
    let r = py_cases(&[
        // case0: the whole URL.
        &|b, q| {
            let n = b.global("net");
            b.method(n, "get", &[q]);
        },
        // case1: path after a fixed scheme and host.
        &|b, q| {
            let u = b.concat(&[lit("https://api.example.com/items/"), val(q)]);
            let n = b.global("net");
            b.method(n, "get", &[u]);
        },
        // case2: the host itself.
        &|b, q| {
            let u = b.concat(&[lit("https://"), val(q), lit("/items")]);
            let n = b.global("net");
            b.method(n, "get", &[u]);
        },
        // case3: a same-host path.
        &|b, q| {
            let u = b.concat(&[lit("/local/"), val(q)]);
            let n = b.global("net");
            b.method(n, "get", &[u]);
        },
        // case4: protocol-relative: the host is controlled.
        &|b, q| {
            let u = b.concat(&[lit("//"), val(q)]);
            let n = b.global("net");
            b.method(n, "get", &[u]);
        },
        // case5: a host without a path separator can still be extended (`@evil`).
        &|b, q| {
            let u = b.concat(&[lit("https://api.example.com"), val(q)]);
            let n = b.global("net");
            b.method(n, "get", &[u]);
        },
        // case6: nested string building keeps the fixed prefix.
        &|b, q| {
            let inner = b.concat(&[lit("v1/"), val(q)]);
            let u = b.concat(&[lit("https://api.example.com/"), val(inner)]);
            let n = b.global("net");
            b.method(n, "get", &[u]);
        },
        // case7: one branch fixes the host, the other does not.
        &|b, q| {
            let a = b.concat(&[lit("https://api.example.com/"), val(q)]);
            let c = b.concat(&[lit("https://"), val(q)]);
            let u = b.phi(&[a, c]);
            let n = b.global("net");
            b.method(n, "get", &[u]);
        },
    ]);
    assert_eq!(
        fired(&r),
        vec![
            "app.cases.case0".to_string(),
            "app.cases.case2".to_string(),
            "app.cases.case4".to_string(),
            "app.cases.case5".to_string(),
            "app.cases.case7".to_string(),
        ]
    );
    let whole = r
        .candidates
        .iter()
        .find(|c| c.sink.symbol.as_deref() == Some("app.cases.case0"))
        .unwrap();
    assert_eq!(
        whole.position, None,
        "a wholly tainted argument names no position"
    );
    let host = r
        .candidates
        .iter()
        .find(|c| c.sink.symbol.as_deref() == Some("app.cases.case2"))
        .unwrap();
    assert_eq!(host.position, Some(SinkPosition::UrlHost));
}

/// `settings.api_base`: a base URL HunterKai cannot read, untainted.
fn unknown_base(b: &mut FnBuilder<'_>) -> ValueId {
    let s = b.global("settings");
    b.field(s, "api_base")
}

/// `get(base + text + q)` with `base` a value HunterKai cannot read: the literal text since that
/// value decides whether `q` can still reach the scheme or host.
fn after_unknown_base(text: &'static str) -> impl Fn(&mut FnBuilder<'_>, ValueId) {
    move |b: &mut FnBuilder<'_>, q: ValueId| {
        let base = unknown_base(b);
        let u = b.concat(&[val(base), lit(text), val(q)]);
        let n = b.global("net");
        b.method(n, "get", &[u]);
    }
}

#[test]
fn literal_text_after_an_unknown_base_closes_the_authority() {
    let (items, query, fragment) = (
        after_unknown_base("/items/"),
        after_unknown_base("?id="),
        after_unknown_base("#t="),
    );
    let (slash, two_slashes, nothing) = (
        after_unknown_base("/"),
        after_unknown_base("//"),
        after_unknown_base(""),
    );
    let r = py_cases(&[
        // case0..case2: a path segment, a query or a fragment after the base: the authority
        // ended before the value, whatever the base holds.
        &items,
        &query,
        &fragment,
        // case3: a lone slash: the base may be `https:`, so the value may be the host.
        &slash,
        // case4: two slashes: the value may be the host.
        &two_slashes,
        // case5: nothing between the base and the value (`f"{base}{q}"`).
        &nothing,
        // case6: two values: the slash after the first one fixes the host for the second.
        &|b, q| {
            let base = unknown_base(b);
            let region = b.param(0);
            let u = b.concat(&[val(base), val(region), lit("/v1/"), val(q)]);
            let n = b.global("net");
            b.method(n, "get", &[u]);
        },
        // case7: a constant start that leaves the host open, then a value, then the tainted
        // part: the run since the value decides.
        &|b, q| {
            let region = b.param(0);
            let u = b.concat(&[lit("https://"), val(region), lit(".example.com"), val(q)]);
            let n = b.global("net");
            b.method(n, "get", &[u]);
        },
        // case8: the same, with a path delimiter before the tainted part.
        &|b, q| {
            let region = b.param(0);
            let u = b.concat(&[lit("https://"), val(region), lit(".example.com/"), val(q)]);
            let n = b.global("net");
            b.method(n, "get", &[u]);
        },
    ]);
    assert_eq!(
        fired(&r),
        vec![
            "app.cases.case3".to_string(),
            "app.cases.case4".to_string(),
            "app.cases.case5".to_string(),
            "app.cases.case7".to_string(),
        ]
    );
    for c in &r.candidates {
        assert_eq!(c.position, Some(SinkPosition::UrlHost), "{c:#?}");
    }
}

#[test]
fn constant_prefix_from_a_module_level_name() {
    let r = js_cases(&[
        // case0: `BASE + x` with `const BASE = "https://api.example.com/"`.
        &|b, x| {
            let base = b.global("BASE");
            let u = b.concat(&[val(base), val(x)]);
            let n = b.global("net");
            b.method(n, "fetch", &[u]);
        },
        // case1: an encoded value is sanitized for SSRF.
        &|b, x| {
            let enc = b.global("encodeURIComponent");
            let e = b.call(enc, &[x]);
            let u = b.concat(&[lit("https://"), val(e)]);
            let n = b.global("net");
            b.method(n, "fetch", &[u]);
        },
        // case2: the host is controlled.
        &|b, x| {
            let u = b.concat(&[lit("https://"), val(x)]);
            let n = b.global("net");
            b.method(n, "fetch", &[u]);
        },
    ]);
    assert_eq!(fired(&r), vec!["src/cases:case2".to_string()]);
}

#[test]
fn redirect_host_position() {
    let r = js_cases(&[
        &|b, x| {
            let res = b.param(1);
            let u = b.concat(&[lit("/home?next="), val(x)]);
            b.method(res, "redirect", &[u]);
        },
        &|b, x| {
            let res = b.param(1);
            b.method(res, "redirect", &[x]);
        },
    ]);
    // `res` is untyped here: the redirect sink is matched through the typed callback in
    // `rules.rs`; with an unknown receiver nothing matches.
    assert!(r.candidates.is_empty(), "{:#?}", r.candidates);

    let mut m = ModuleBuilder::js("src/r.js");
    let fw = m.require("webfw", "webfw");
    {
        let mut b = m.body();
        let w = b.import(fw);
        let app = b.call(w, &[]);
        m.bind_value("app", app);
    }
    let (h, hv) = m.arrow(0, &["req", "res"]);
    {
        let mut b = m.f(h);
        let req = b.param(0);
        let res = b.param(1);
        let q = b.field(req, "query");
        let next = b.field(q, "next");
        let safe = b.concat(&[lit("/home?next="), val(next)]);
        b.method(res, "redirect", &[safe]);
        let open = b.concat(&[lit("https://"), val(next)]);
        b.method(res, "redirect", &[open]);
    }
    {
        let mut b = m.body();
        let app = b.global("app");
        let p = b.str("/login");
        b.method(app, "get", &[p, hv]);
    }
    let r = run(vec![m.build()], &js_all());
    let c = only(&r, VulnClass::OpenRedirect);
    assert_eq!(c.position, Some(SinkPosition::RedirectHost));
}

#[test]
fn unless_condition_on_an_argument_path() {
    let r = py_cases(&[
        // case0: a safe loader: the sink does not apply.
        &|b, q| {
            let y = b.global("yamlx");
            let safe = b.field(y, "SafeLoader");
            call_m(b, y, "load", vec![kw(q, None), kw(safe, Some("Loader"))]);
        },
        // case1: an unsafe loader.
        &|b, q| {
            let y = b.global("yamlx");
            let full = b.field(y, "FullLoader");
            call_m(b, y, "load", vec![kw(q, None), kw(full, Some("Loader"))]);
        },
        // case2: no loader.
        &|b, q| {
            let y = b.global("yamlx");
            call_m(b, y, "load", vec![kw(q, None)]);
        },
    ]);
    assert_eq!(
        fired(&r),
        vec!["app.cases.case1".to_string(), "app.cases.case2".to_string()]
    );
}

#[test]
fn when_absent_condition() {
    let r = py_cases(&[
        &|b, q| {
            let t = b.global("tmpl");
            call_m(b, t, "render", vec![kw(q, None)]);
        },
        &|b, q| {
            let t = b.global("tmpl");
            let ctx = b.obj(&[]);
            call_m(b, t, "render", vec![kw(q, None), kw(ctx, None)]);
        },
    ]);
    assert_eq!(fired(&r), vec!["app.cases.case0".to_string()]);
}

#[test]
fn when_is_concat_condition_needs_text_built_in_place() {
    let set = specs(&[JS_PACK, JS_CONCAT]);
    let r = js_cases_with(
        &set,
        &[
            // case0: query text built from a tainted part.
            &|b, x| {
                let s = b.concat(&[lit("SELECT * FROM t WHERE a = '"), val(x), lit("'")]);
                let db = b.param(1);
                b.method(db, "query", &[s]);
            },
            // case1: a tainted value passed whole is not text built in place.
            &|b, x| {
                let db = b.param(1);
                b.method(db, "query", &[x]);
            },
            // case2: one branch of a merge builds the text.
            &|b, x| {
                let s = b.concat(&[lit("SELECT * FROM t WHERE a = '"), val(x), lit("'")]);
                let k = b.str("SELECT 1");
                let q = b.phi(&[k, s]);
                let db = b.param(1);
                b.method(db, "query", &[q]);
            },
            // case3: constant text with a tainted bind parameter.
            &|b, x| {
                let s = b.str("SELECT * FROM t WHERE a = $1");
                let p = b.list(&[x]);
                let db = b.param(1);
                b.method(db, "query", &[s, p]);
            },
        ],
    );
    assert_eq!(
        fired(&r),
        vec!["src/cases:case0".to_string(), "src/cases:case2".to_string()]
    );
}

#[test]
fn condition_on_a_field_of_an_options_object() {
    let r = js_cases(&[
        &|b, x| {
            let t = b.boolean(true);
            let opts = b.obj(&[("shell", t)]);
            let args = b.list(&[]);
            let c = b.global("child");
            b.method(c, "execFile", &[x, args, opts]);
        },
        &|b, x| {
            let f = b.boolean(false);
            let opts = b.obj(&[("shell", f)]);
            let args = b.list(&[]);
            let c = b.global("child");
            b.method(c, "execFile", &[x, args, opts]);
        },
        &|b, x| {
            let args = b.list(&[]);
            let c = b.global("child");
            b.method(c, "execFile", &[x, args]);
        },
    ]);
    assert_eq!(fired(&r), vec!["src/cases:case0".to_string()]);
}

#[test]
fn field_paths_inside_object_arguments() {
    let r = js_cases(&[
        // case0: `{ $where: x }`.
        &|b, x| {
            let o = b.obj(&[("$where", x)]);
            let n = b.global("nosql");
            b.method(n, "find", &[o]);
        },
        // case1: another key.
        &|b, x| {
            let o = b.obj(&[("name", x)]);
            let n = b.global("nosql");
            b.method(n, "find", &[o]);
        },
        // case2: the field stored into the argument.
        &|b, x| {
            let o = b.obj(&[]);
            b.store_field(o, "$where", x);
            let n = b.global("nosql");
            b.method(n, "find", &[o]);
        },
        // case3: another field stored into the argument.
        &|b, x| {
            let o = b.obj(&[]);
            b.store_field(o, "name", x);
            let n = b.global("nosql");
            b.method(n, "find", &[o]);
        },
        // case4: a nested field path.
        &|b, x| {
            let inner = b.obj(&[("$where", x)]);
            let o = b.obj(&[("filter", inner)]);
            let n = b.global("nosql");
            b.method(n, "findNested", &[o]);
        },
        // case5: the whole argument is attacker data.
        &|b, x| {
            let n = b.global("nosql");
            b.method(n, "find", &[x]);
        },
    ]);
    assert_eq!(
        fired(&r),
        vec![
            "src/cases:case0".to_string(),
            "src/cases:case2".to_string(),
            "src/cases:case4".to_string(),
            "src/cases:case5".to_string(),
        ]
    );
}

#[test]
fn field_paths_name_list_positions_and_every_entry() {
    let r = py_cases(&[
        // case0: the program of an argument vector.
        &|b, q| {
            let v = b.str("--version");
            let argv = b.list(&[q, v]);
            let a = b.global("argv");
            b.method(a, "run", &[argv]);
        },
        // case1: a later element only reaches a fixed program.
        &|b, q| {
            let ls = b.str("ls");
            let argv = b.list(&[ls, q]);
            let a = b.global("argv");
            b.method(a, "run", &[argv]);
        },
        // case2: the whole vector is attacker data.
        &|b, q| {
            let a = b.global("argv");
            b.method(a, "run", &[q]);
        },
        // case3: `-1` is the last element...
        &|b, q| {
            let ls = b.str("ls");
            let argv = b.list(&[ls, q]);
            let a = b.global("argv");
            b.method(a, "last", &[argv]);
        },
        // case4: ...and not the first.
        &|b, q| {
            let ls = b.str("ls");
            let argv = b.list(&[q, ls]);
            let a = b.global("argv");
            b.method(a, "last", &[argv]);
        },
        // case5: `[]` is every element of a list...
        &|b, q| {
            let one = b.str("a = 1");
            let frags = b.list(&[one, q]);
            let f = b.global("frag");
            b.method(f, "extra", &[frags]);
        },
        // case6: ...and every entry value of a dict.
        &|b, q| {
            let d = b.obj(&[("total", q)]);
            let f = b.global("frag");
            b.method(f, "extra", &[d]);
        },
        // case7: constant fragments.
        &|b, _q| {
            let one = b.str("a = 1");
            let frags = b.list(&[one]);
            let f = b.global("frag");
            b.method(f, "extra", &[frags]);
        },
        // case8: an element stored after the list was built.
        &|b, q| {
            let frags = b.list(&[]);
            let k = b.num(0);
            b.store_index(frags, k, q);
            let f = b.global("frag");
            b.method(f, "extra", &[frags]);
        },
    ]);
    assert_eq!(
        fired(&r),
        vec![
            "app.cases.case0".to_string(),
            "app.cases.case2".to_string(),
            "app.cases.case3".to_string(),
            "app.cases.case5".to_string(),
            "app.cases.case6".to_string(),
            "app.cases.case8".to_string(),
        ]
    );
}

#[test]
fn object_with_a_stored_field_is_tainted_as_a_whole_for_whole_sinks() {
    let r = js_cases(&[&|b, x| {
        let o = b.obj(&[]);
        b.store_field(o, "user", x);
        let n = b.global("nosql");
        b.method(n, "findAny", &[o]);
    }]);
    let c = only(&r, VulnClass::NosqlInjection);
    assert!(
        c.witness
            .iter()
            .any(|s| s.note.contains("stored into a field"))
    );
}

#[test]
fn keyword_and_options_object_arguments() {
    let r = py_cases(&[
        // case0: the dangerous keyword argument.
        &|b, q| {
            let d = b.global("kwdb");
            call_m(b, d, "run", vec![kw(q, Some("query"))]);
        },
        // case1: positional: the atom names only the keyword.
        &|b, q| {
            let d = b.global("kwdb");
            call_m(b, d, "run", vec![kw(q, None)]);
        },
    ]);
    assert_eq!(fired(&r), vec!["app.cases.case0".to_string()]);

    let r = js_cases(&[
        // case0: `query({ sql: ... })` names the `sql` field of an options object.
        &|b, x| {
            let s = b.concat(&[lit("SELECT "), val(x)]);
            let o = b.obj(&[("sql", s)]);
            let d = b.global("sqldb");
            b.method(d, "query", &[o]);
        },
        // case1: values in the options object are bind parameters.
        &|b, x| {
            let s = b.str("SELECT ?");
            let v = b.list(&[x]);
            let o = b.obj(&[("sql", s), ("values", v)]);
            let d = b.global("sqldb");
            b.method(d, "query", &[o]);
        },
    ]);
    assert_eq!(fired(&r), vec!["src/cases:case0".to_string()]);
}

#[test]
fn store_sinks_match_the_field_path() {
    let r = js_cases(&[
        &|b, x| {
            let d = b.global("document");
            let k = b.str("out");
            let el = b.method(d, "getElementById", &[k]);
            b.store_field(el, "innerHTML", x);
        },
        &|b, x| {
            let d = b.global("document");
            let k = b.str("out");
            let el = b.method(d, "getElementById", &[k]);
            b.store_field(el, "textContent", x);
        },
    ]);
    let c = only(&r, VulnClass::XssDom);
    assert_eq!(c.sink_kind, hunterkai_specs::SinkKind::Store);
    assert_eq!(c.sink_text, ".innerHTML");
    assert_eq!(c.sink.symbol.as_deref(), Some("src/cases:case0"));
    assert_eq!(c.blocking_cause, Some(BlockingCause::HeldClass));
}

#[test]
fn store_sink_on_a_computed_property_name() {
    let r = js_cases(&[
        // case0: attacker-chosen key.
        &|b, x| {
            let target = b.obj(&[]);
            let v = b.str("v");
            b.store_index(target, x, v);
        },
        // case1: attacker value under a fixed key: not a property-name issue.
        &|b, x| {
            let target = b.obj(&[]);
            let k = b.param(0);
            b.store_index(target, k, x);
        },
    ]);
    let c = only(&r, VulnClass::PrototypePollution);
    assert_eq!(c.sink.symbol.as_deref(), Some("src/cases:case0"));
}

#[test]
fn jsx_property_sinks_with_a_field_path() {
    let r = js_cases(&[
        &|b, x| {
            let html = b.obj(&[("__html", x)]);
            let tag = b.str("div");
            b.jsx(tag, &[("dangerouslySetInnerHTML", html)]);
        },
        &|b, x| {
            let tag = b.str("div");
            b.jsx(tag, &[("title", x)]);
        },
        &|b, x| {
            let html = b.obj(&[("other", x)]);
            let tag = b.str("div");
            b.jsx(tag, &[("dangerouslySetInnerHTML", html)]);
        },
    ]);
    let c = only(&r, VulnClass::XssDom);
    assert_eq!(c.sink_kind, hunterkai_specs::SinkKind::JsxProp);
    assert_eq!(c.sink.symbol.as_deref(), Some("src/cases:case0"));
    // Intrinsic elements are not calls into code.
    assert_eq!(r.call_sites.unknown, 0, "{:?}", r.call_sites);
}

/// A header sink conditioned on the header name, compared without regard to case.
const HEADER: &str = r#"
pack: t-header
family: js
version: 1
sinks:
  - id: t.res.location
    path: res.setHeader
    class: open-redirect
    args: [1]
    position: redirect-host
    when:
      - arg: 0
        equals: Location
        ignore_case: true
    fix_note: redirect
  - id: t.res.exact
    path: res.setExact
    class: open-redirect
    args: [1]
    when:
      - arg: 0
        equals: Location
    fix_note: redirect
"#;

#[test]
fn equals_conditions_can_ignore_case() {
    let set = specs(&[JS_PACK, HEADER]);
    let header = |method: &'static str, name: &'static str| {
        move |b: &mut FnBuilder<'_>, x: ValueId| {
            let n = b.str(name);
            let r = b.global("res");
            b.method(r, method, &[n, x]);
        }
    };
    let (a, c, d, e) = (
        header("setHeader", "location"),
        header("setHeader", "LOCATION"),
        header("setHeader", "Content-Location-Hint"),
        header("setExact", "location"),
    );
    let r = js_cases_with(&set, &[&a, &c, &d, &e]);
    assert_eq!(
        fired(&r),
        vec!["src/cases:case0".to_string(), "src/cases:case1".to_string()]
    );
}

/// `const QUIET = { shell: false }` at module level, then `child.execFile(x, [], QUIET)`: the
/// condition reads the field of the constant options object.
#[test]
fn condition_on_a_field_of_a_module_level_options_object() {
    let mut m = ModuleBuilder::js("src/run.js");
    let (quiet, loud) = {
        let mut b = m.body();
        let f = b.boolean(false);
        let quiet = b.obj(&[("shell", f)]);
        let t = b.boolean(true);
        let loud = b.obj(&[("shell", t)]);
        (quiet, loud)
    };
    m.bind_value("QUIET", quiet);
    m.bind_value("LOUD", loud);
    for (name, opts) in [("quiet", "QUIET"), ("loud", "LOUD")] {
        let f = m.func(name, &[]);
        let mut b = m.f(f);
        let l = b.global("location");
        let x = b.field(l, "hash");
        let args = b.list(&[]);
        let o = b.global(opts);
        let c = b.global("child");
        b.method(c, "execFile", &[x, args, o]);
    }
    let r = run(vec![m.build()], &js_all());
    assert_eq!(fired(&r), vec!["src/run:loud".to_string()]);
}

/// `def fetch(url): net.get(url)`: the URL position is decided by the arguments that bring the
/// taint in, not by the parameter.
#[test]
fn url_position_through_a_helper_parameter() {
    let program = |unsafe_caller: bool| {
        let mut m = ModuleBuilder::python("app/fetch.py");
        py_request(&mut m);
        let helper = m.func("fetch", &["url"]);
        {
            let mut b = m.f(helper);
            let u = b.param(0);
            let n = b.global("net");
            b.method(n, "get", &[u]);
        }
        let safe = m.func("safe", &[]);
        {
            let mut b = m.f(safe);
            let q = py_arg(&mut b);
            let u = b.concat(&[lit("https://api.example.com/items/"), val(q)]);
            let h = b.global("fetch");
            b.call(h, &[u]);
        }
        if unsafe_caller {
            let open = m.func("open_any", &[]);
            let mut b = m.f(open);
            let q = py_arg(&mut b);
            let h = b.global("fetch");
            b.call(h, &[q]);
        }
        run(vec![m.build()], &py_all())
    };
    assert!(program(false).candidates.is_empty());
    let r = program(true);
    let c = only(&r, VulnClass::Ssrf);
    assert_eq!(c.sink.symbol.as_deref(), Some("app.fetch.fetch"));
}

/// `def service_url(host, item): return f"https://{host}/v1/{item}"` and
/// `net.get(service_url(...))`: the call's result lands where the returned text puts that call's
/// own arguments, whatever other callers pass.
#[test]
fn url_position_through_a_helper_return() {
    let program = |host_caller: bool| {
        let mut m = ModuleBuilder::python("app/urls.py");
        py_request(&mut m);
        let helper = m.func("service_url", &["host", "item"]);
        {
            let mut b = m.f(helper);
            let host = b.param(0);
            let item = b.param(1);
            let u = b.concat(&[lit("https://"), val(host), lit("/v1/"), val(item)]);
            b.ret(u);
        }
        let item_caller = m.func("read_item", &[]);
        {
            let mut b = m.f(item_caller);
            let q = py_arg(&mut b);
            let host = b.str("inventory.internal.example");
            let h = b.global("service_url");
            let u = b.call(h, &[host, q]);
            let n = b.global("net");
            b.method(n, "get", &[u]);
        }
        if host_caller {
            let f = m.func("read_region", &[]);
            let mut b = m.f(f);
            let q = py_arg(&mut b);
            let item = b.str("health");
            let h = b.global("service_url");
            let u = b.call(h, &[q, item]);
            let n = b.global("net");
            b.method(n, "get", &[u]);
        }
        run(vec![m.build()], &py_all())
    };
    // The request value is only ever the item: it lands in the path.
    assert_none(&program(false));
    // Another call passes it as the host: only that call's sink fires.
    let r = program(true);
    let c = only(&r, VulnClass::Ssrf);
    assert_eq!(c.sink.symbol.as_deref(), Some("app.urls.read_region"));
    assert_eq!(c.position, Some(SinkPosition::UrlHost));
}

/// `def keep(url): return url`, and `def nested(x): return keep(x)`: a returned parameter lands
/// where the call's argument lands, through calls of calls; a spread argument is not one
/// argument, so it is taken as a whole.
#[test]
fn a_returned_parameter_lands_where_the_argument_of_the_call_does() {
    let mut m = ModuleBuilder::python("app/keep.py");
    py_request(&mut m);
    let keep = m.func("keep", &["url"]);
    {
        let mut b = m.f(keep);
        let u = b.param(0);
        b.ret(u);
    }
    let nested = m.func("nested", &["x"]);
    {
        let mut b = m.f(nested);
        let x = b.param(0);
        let k = b.global("keep");
        let r = b.call(k, &[x]);
        b.ret(r);
    }
    for name in ["path_only", "nested_path", "whole", "spread"] {
        let f = m.func(name, &[]);
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let built = b.concat(&[lit("https://api.example.com/items/"), val(q)]);
        let u = match name {
            "path_only" => {
                let k = b.global("keep");
                b.call(k, &[built])
            }
            "nested_path" => {
                let k = b.global("nested");
                b.call(k, &[built])
            }
            "whole" => {
                let k = b.global("keep");
                b.call(k, &[q])
            }
            _ => {
                let k = b.global("keep");
                let parts = b.list(&[built]);
                b.call_spread(k, parts)
            }
        };
        let n = b.global("net");
        b.method(n, "get", &[u]);
    }
    let r = run(vec![m.build()], &py_all());
    assert_eq!(
        fired(&r),
        vec!["app.keep.spread".to_string(), "app.keep.whole".to_string()]
    );
}

/// A URL join over a made-up library: `links.join(base, target)`.
const JOIN: &str = r#"
pack: t-join
family: python
version: 1
url_joins:
  - id: t.links.join
    paths: [links.join]
    base: {arg: 0, keyword: base}
    reference: {arg: 1, keyword: target}
    tests: {must_flow: x, must_not_flow: y}
"#;

/// `net.get(links.join(base, reference))`: the reference lands as a URL of its own, the base
/// as it does in the base; a join no row names, or one whose taint may come from another
/// argument, stays a whole value.
#[test]
fn url_joins_land_the_reference_and_the_base_apart() {
    let set = specs(&[PY_PACK, PY_EXTRA, JOIN]);
    let join = |base: &'static str, prefix: Option<&'static str>, method: &'static str| {
        move |b: &mut FnBuilder<'_>, q: ValueId| {
            let base = b.str(base);
            let reference = match prefix {
                Some(p) => b.concat(&[lit(p), val(q)]),
                None => q,
            };
            let links = b.global("links");
            let u = b.method(links, method, &[base, reference]);
            let n = b.global("net");
            b.method(n, "get", &[u]);
        }
    };
    let base = "https://api.example.com/v1/";
    let (whole, relative, absolute_path, two_slashes, unnamed) = (
        join(base, None, "join"),
        join(base, Some("items/"), "join"),
        join(base, Some("/items/"), "join"),
        join(base, Some("//"), "join"),
        join(base, Some("items/"), "split"),
    );
    let r = py_cases_with(
        &set,
        &[
            // case0: the whole reference may be an absolute URL.
            &whole,
            // case1, case2: a relative path and an absolute path keep the base's host.
            &relative,
            &absolute_path,
            // case3: two slashes name a host of their own.
            &two_slashes,
            // case4: a tainted base host.
            &|b, q| {
                let base = b.concat(&[lit("https://"), val(q), lit("/v1/")]);
                let reference = b.str("items");
                let links = b.global("links");
                let u = b.method(links, "join", &[base, reference]);
                let n = b.global("net");
                b.method(n, "get", &[u]);
            },
            // case5: taint in the base's path stays in the path.
            &|b, q| {
                let base = b.concat(&[lit("https://api.example.com/"), val(q), lit("/")]);
                let reference = b.str("items");
                let links = b.global("links");
                let u = b.method(links, "join", &[base, reference]);
                let n = b.global("net");
                b.method(n, "get", &[u]);
            },
            // case6: keyword arguments name the base and the reference.
            &|b, q| {
                let base = b.str("https://api.example.com/v1/");
                let reference = b.concat(&[lit("items/"), val(q)]);
                let links = b.global("links");
                let callee = b.field(links, "join");
                let u = b.call_full(
                    callee,
                    Some(links),
                    Some("join"),
                    vec![kw(reference, Some("target")), kw(base, Some("base"))],
                    CallKind::Plain,
                    "links.join",
                );
                let n = b.global("net");
                b.method(n, "get", &[u]);
            },
            // case7: a third, tainted argument the row does not place.
            &|b, q| {
                let base = b.str("https://api.example.com/v1/");
                let reference = b.str("items/");
                let links = b.global("links");
                let u = b.method(links, "join", &[base, reference, q]);
                let n = b.global("net");
                b.method(n, "get", &[u]);
            },
            // case8: a call no row names.
            &unnamed,
        ],
    );
    assert_eq!(
        fired(&r),
        vec![
            "app.cases.case0".to_string(),
            "app.cases.case3".to_string(),
            "app.cases.case4".to_string(),
            "app.cases.case7".to_string(),
            "app.cases.case8".to_string(),
        ]
    );
    let host = |name: &str| {
        r.candidates
            .iter()
            .find(|c| c.sink.symbol.as_deref() == Some(name))
            .map(|c| c.position)
    };
    assert_eq!(host("app.cases.case3"), Some(Some(SinkPosition::UrlHost)));
    assert_eq!(host("app.cases.case4"), Some(Some(SinkPosition::UrlHost)));
    assert_eq!(host("app.cases.case0"), Some(None), "the whole reference");
}

/// `u = links.join(base, "items/" + q)` puts `q` in the path, but taint written into `u` after
/// the call may change any part of it: a field stored into it (`u.host = q`), into a branch
/// merge of such results, into the result of a helper that returns one, or by a function that
/// writes into its argument (`set_host(u, q)`). Each reaches the host sink; an untainted write,
/// or a write a helper makes with a value no caller taints, leaves the path answer.
#[test]
fn taint_written_into_a_call_result_after_the_call_may_reach_the_host() {
    let set = specs(&[PY_PACK, PY_EXTRA, JOIN]);
    let mut m = ModuleBuilder::python("app/hosts.py");
    py_request(&mut m);
    let join = |b: &mut FnBuilder<'_>, prefix: &str, item: ValueId| {
        let base = b.str("https://api.example.com/v1/");
        let reference = b.concat(&[lit(prefix), val(item)]);
        let links = b.global("links");
        b.method(links, "join", &[base, reference])
    };
    let item_url = m.func("item_url", &["item"]);
    {
        let mut b = m.f(item_url);
        let i = b.param(0);
        let u = join(&mut b, "items/", i);
        b.ret(u);
    }
    let regional_url = m.func("regional_url", &["item", "region"]);
    {
        let mut b = m.f(regional_url);
        let i = b.param(0);
        let h = b.param(1);
        let u = join(&mut b, "items/", i);
        b.store_field(u, "host", h);
        b.ret(u);
    }
    let set_host = m.func("set_host", &["url", "host"]);
    {
        let mut b = m.f(set_host);
        let u = b.param(0);
        let h = b.param(1);
        b.store_field(u, "host", h);
    }
    for name in [
        "stored",
        "not_stored",
        "constant_stored",
        "merged",
        "helper",
        "helper_not_stored",
        "helper_stores_constant",
        "argument_written",
    ] {
        let f = m.func(name, &[]);
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let u = match name {
            "merged" => {
                let a = join(&mut b, "items/", q);
                let c = join(&mut b, "parts/", q);
                b.phi(&[a, c])
            }
            "helper" | "helper_not_stored" => {
                let h = b.global("item_url");
                b.call(h, &[q])
            }
            "helper_stores_constant" => {
                let h = b.global("regional_url");
                let region = b.str("eu.api.example.com");
                b.call(h, &[q, region])
            }
            _ => join(&mut b, "items/", q),
        };
        match name {
            "stored" | "merged" | "helper" => b.store_field(u, "host", q),
            "constant_stored" => {
                let h = b.str("api.example.com");
                b.store_field(u, "host", h);
            }
            "argument_written" => {
                let s = b.global("set_host");
                b.call(s, &[u, q]);
            }
            _ => {}
        }
        let n = b.global("net");
        b.method(n, "get", &[u]);
    }
    let r = run(vec![m.build()], &set);
    assert_eq!(
        fired(&r),
        vec![
            "app.hosts.argument_written".to_string(),
            "app.hosts.helper".to_string(),
            "app.hosts.merged".to_string(),
            "app.hosts.stored".to_string(),
        ]
    );
}

/// Positions other than a URL's take a call result as a whole: a helper of the scan that
/// returns a list holding the request data (`return ["tar czf out.tgz " + name]`) or an object spreading
/// it (`return { ...data, updatedAt: 1 }`) still makes the shell line or the property names the
/// sink needs, as a call nothing is known about does.
#[test]
fn a_returned_container_is_a_whole_value_outside_url_positions() {
    let mut m = ModuleBuilder::python("app/backups.py");
    py_request(&mut m);
    let shell_line = m.func("shell_line", &["name"]);
    {
        let mut b = m.f(shell_line);
        let n = b.param(0);
        let line = b.concat(&[lit("tar czf /srv/backups/out.tgz "), val(n)]);
        let l = b.list(&[line]);
        b.ret(l);
    }
    let f = m.func("backup", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let h = b.global("shell_line");
        let cmd = b.call(h, &[q]);
        let p = b.global("proc");
        let yes = b.boolean(true);
        b.method_kw(p, "run", &[cmd], &[("shell", yes)]);
    }
    let r = run(vec![m.build()], &py_all());
    assert_eq!(fired(&r), vec!["app.backups.backup".to_string()]);
    let c = only(&r, VulnClass::CommandInjection);
    assert_eq!(c.position, None, "{c:#?}");

    let set = specs(&[JS_PACK, JS_EXTRA, ASSIGN]);
    let mut m = ModuleBuilder::js("src/accounts.js");
    let stamped = m.func("stamped", &["data"]);
    {
        let mut b = m.f(stamped);
        let d = b.param(0);
        let one = b.num(1);
        let o = b.value(ValueKind::Container {
            container: ContainerKind::Object,
            entries: vec![
                Entry {
                    key: Some(EntryKey::Spread),
                    value: d,
                },
                Entry {
                    key: Some(EntryKey::Name {
                        name: "updatedAt".into(),
                    }),
                    value: one,
                },
            ],
        });
        b.ret(o);
    }
    let f = m.func("update", &["account"]);
    {
        let mut b = m.f(f);
        let l = b.global("location");
        let x = b.field(l, "hash");
        let account = b.param(0);
        let s = b.global("stamped");
        let data = b.call(s, &[x]);
        let o = b.global("objs");
        b.method(o, "assign", &[account, data]);
    }
    let r = run(vec![m.build()], &set);
    assert_eq!(fired(&r), vec!["src/accounts:update".to_string()]);
}

/// A parser sink that fires only for a parser built with `resolve=True`.
const BUILT: &str = r#"
pack: t-built
family: python
version: 1
sinks:
  - id: t.xml.parse
    path: xmlx.parse
    class: xxe
    when:
      - arg: 1
        built_with:
          arg: resolve
          equals: true
    fix_note: xxe
"#;

#[test]
fn built_with_follows_the_value_to_the_call_that_made_it() {
    let mut m = ModuleBuilder::python("app/feeds.py");
    py_request(&mut m);
    let shared = {
        let mut b = m.body();
        let x = b.global("xmlx");
        let t = b.boolean(true);
        let ctor = b.field(x, "Parser");
        b.call_kw(ctor, &[], &[("resolve", t)])
    };
    m.bind_value("SHARED", shared);
    // (function name, how the parser is made)
    for (name, how) in [
        ("local_on", "on"),
        ("local_off", "off"),
        ("shared", "shared"),
        ("unknown", "param"),
        ("branch", "branch"),
    ] {
        let f = m.func(name, &["p"]);
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let make = |b: &mut FnBuilder<'_>, on: bool| {
            let x = b.global("xmlx");
            let v = b.boolean(on);
            let ctor = b.field(x, "Parser");
            b.call_kw(ctor, &[], &[("resolve", v)])
        };
        let parser = match how {
            "on" => make(&mut b, true),
            "off" => make(&mut b, false),
            "shared" => b.global("SHARED"),
            "param" => b.param(0),
            _ => {
                let a = make(&mut b, false);
                let c = make(&mut b, true);
                b.phi(&[a, c])
            }
        };
        let x = b.global("xmlx");
        b.method(x, "parse", &[q, parser]);
    }
    let r = run(vec![m.build()], &specs(&[PY_PACK, BUILT]));
    assert_eq!(
        fired(&r),
        vec![
            "app.feeds.branch".to_string(),
            "app.feeds.local_on".to_string(),
            "app.feeds.shared".to_string(),
        ]
    );
}

/// A copy into an existing object, which a fresh object literal makes harmless.
const ASSIGN: &str = r#"
pack: t-assign
family: js
version: 1
sinks:
  - id: t.objs.assign
    path: objs.assign
    class: mass-assignment
    args: [1]
    position: property-name
    unless:
      - arg: 0
        is_object: true
    fix_note: mass
"#;

fn undefined(b: &mut FnBuilder<'_>) -> ValueId {
    b.value(ValueKind::Const {
        value: Const::Undefined,
    })
}

/// `objs.assign(target, x)` with `unless: target is_object`: a merge of fresh object literals is
/// one, its `null` or `undefined` inputs left out (`let copy; copy ??= {}`), but not when any
/// input may be an existing object.
#[test]
fn a_nullish_merge_input_is_left_out_of_a_fresh_copy_target() {
    let set = specs(&[JS_PACK, JS_EXTRA, ASSIGN]);
    let copy_into = |target: fn(&mut FnBuilder<'_>) -> ValueId| {
        move |b: &mut FnBuilder<'_>, x: ValueId| {
            let t = target(b);
            let o = b.global("objs");
            b.method(o, "assign", &[t, x]);
        }
    };
    let (fresh, lazy, null_branch, two_literals, record, shared) = (
        copy_into(|b| b.obj(&[])),
        copy_into(|b| {
            let u = undefined(b);
            let o = b.obj(&[]);
            b.select(&[u, o])
        }),
        copy_into(|b| {
            let n = b.null();
            let v = b.num(1);
            let o = b.obj(&[("limit", v)]);
            b.phi(&[n, o])
        }),
        copy_into(|b| {
            let a = b.obj(&[]);
            let v = b.num(2);
            let c = b.obj(&[("limit", v)]);
            b.phi(&[a, c])
        }),
        copy_into(|b| {
            let p = b.param(0);
            let o = b.obj(&[]);
            b.select(&[p, o])
        }),
        copy_into(|b| {
            let u = undefined(b);
            let g = b.global("DEFAULTS");
            b.select(&[u, g])
        }),
    );
    let r = js_cases_with(
        &set,
        &[&fresh, &lazy, &null_branch, &two_literals, &record, &shared],
    );
    assert_eq!(
        fired(&r),
        vec!["src/cases:case4".to_string(), "src/cases:case5".to_string()]
    );
}

/// `child.execFile(x, [], opts)` with `when: field shell of opts is true`: an `undefined` input
/// of a merge holds no field, so a merge with a function decides the field is absent, while a
/// merge with a parameter leaves it undecided.
#[test]
fn a_nullish_merge_input_holds_no_field_of_an_options_object() {
    let mut m = ModuleBuilder::js("src/run.js");
    for name in ["callback", "unknown"] {
        let f = m.func(name, &["flag"]);
        let (_, callback) = m.arrow(f, &["err"]);
        let mut b = m.f(f);
        let l = b.global("location");
        let x = b.field(l, "hash");
        let u = undefined(&mut b);
        let other = if name == "callback" {
            callback
        } else {
            b.param(0)
        };
        let opts = b.select(&[u, other]);
        let args = b.list(&[]);
        let c = b.global("child");
        b.method(c, "execFile", &[x, args, opts]);
    }
    let r = run(vec![m.build()], &js_all());
    assert_eq!(fired(&r), vec!["src/run:unknown".to_string()]);
    let c = only(&r, VulnClass::CommandInjection);
    assert_eq!(
        c.blocking_cause,
        Some(BlockingCause::UndecidedCondition),
        "{c:#?}"
    );
}

/// A sink on building a library model class with a keyword spread.
const MODEL: &str = r#"
pack: t-model
family: python
version: 1
sinks:
  - id: t.model.spread
    path: orm.Model
    class: mass-assignment
    args: ["**"]
    position: property-name
    fix_note: mass
"#;

/// `class Account(Model)`, then `Account(**data)` and `Account(email=x)`: building a class of
/// the scan matches sinks on its library base, and `**` names only the keyword spread.
#[test]
fn constructor_of_a_model_subclass_with_a_keyword_spread() {
    let mut m = ModuleBuilder::python("app/accounts.py");
    py_request(&mut m);
    let model = m.import_from("orm", "Model");
    let base = {
        let mut b = m.body();
        b.import(model)
    };
    m.class("Account", &[base]);
    for (name, spread) in [("spread", true), ("named", false)] {
        let f = m.func(name, &[]);
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let cls = b.global("Account");
        let arg = if spread {
            Arg {
                value: q,
                keyword: None,
                spread: Some(hunterkai_ir::SpreadKind::Keyword),
            }
        } else {
            kw(q, Some("email"))
        };
        b.call_full(cls, None, None, vec![arg], CallKind::Plain, "Account");
    }
    let r = run(vec![m.build()], &specs(&[PY_PACK, MODEL]));
    assert_eq!(fired(&r), vec!["app.accounts.spread".to_string()]);
}
