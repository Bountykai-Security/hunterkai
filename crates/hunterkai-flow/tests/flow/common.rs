//! Shared helpers: inline spec packs over made-up library names, IR set-up snippets and result
//! queries. The library names (`webfw`, `sqldb`, `proc`, `net`, ...) are invented so the tests
//! never suggest a model of a real library.

#![allow(dead_code)]

use hunterkai_core::VulnClass;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, specs, val};
use hunterkai_flow::{FlowCandidate, FlowResult};
use hunterkai_ir::ValueId;
use hunterkai_specs::SpecSet;

/// A Python pack: a request object, a database API with types, a shell API, an HTTP client, a
/// sanitizer, propagators and a heuristic sink.
pub const PY_PACK: &str = r#"
pack: t-py
family: python
version: 1
models: [webfw]
detect: [webfw]
types:
  - id: t.py.connect
    path: sqldb.connect()
    type: sqldb.Connection
  - id: t.py.cursor
    path: sqldb.Connection.cursor()
    type: sqldb.Cursor
sources:
  - id: t.py.request
    path: "webfw.request.{args,form}"
  - id: t.py.request-get
    path: "webfw.request.{args,form}.get()"
  - id: t.py.environ
    path: osx.environ
    label: env
  - id: t.py.magic
    path: magic.input()
    heuristic: true
  - id: t.py.ssrf-only
    path: webfw.request.host
    classes: [ssrf]
sinks:
  - id: t.py.sql
    path: sqldb.Cursor.execute
    class: sql-injection
    position: query-text
    fix_note: sql-parameterize
  - id: t.py.sql-heuristic
    path: "**.execute"
    class: sql-injection
    heuristic: true
    fix_note: sql-parameterize
  - id: t.py.shell
    path: proc.run
    class: command-injection
    position: shell-string
    when:
      - arg: shell
        equals: true
    fix_note: command
  - id: t.py.eval
    path: builtins.eval
    class: code-injection
    fix_note: code
  - id: t.py.fetch
    path: net.get
    class: ssrf
    position: url-host
    fix_note: ssrf
  - id: t.py.render
    path: webfw.render_html
    class: xss-reflected
    fix_note: xss
sanitizers:
  - id: t.py.quote
    path: sqldb.quote
    classes: [sql-injection]
  - id: t.py.escape-html
    path: webfw.escape
    classes: [xss-reflected]
propagators:
  - id: t.py.upper
    path: "**.upper"
    from: [receiver]
  - id: t.py.list-append
    path: "**.append"
    from: [0]
    to: receiver
  - id: t.py.pick-second
    path: util.pick_second
    from: [1]
"#;

/// A JavaScript pack: an Express-style application with a callback rule, a database client,
/// child processes, an HTTP client, DOM and JSX sinks.
pub const JS_PACK: &str = r#"
pack: t-js
family: js
version: 1
models: [webfw]
detect: [webfw]
types:
  - id: t.js.app
    path: webfw()
    type: webfw.Application
  - id: t.js.router
    path: webfw.Router()
    type: webfw.Application
callbacks:
  - id: t.js.route
    path: "webfw.Application.{get,post,use}"
    callbacks_from: 1
    params:
      - index: 0
        type: webfw.Request
      - index: 1
        type: webfw.Response
    route_arg: 0
sources:
  - id: t.js.req
    path: "webfw.Request.{query,body,params}"
  - id: t.js.location
    path: location.hash
sinks:
  - id: t.js.sql
    path: sqldb.query
    class: sql-injection
    args: [0, sql]
    position: query-text
    fix_note: sql-parameterize
  - id: t.js.exec
    path: child.exec
    class: command-injection
    position: shell-string
    fix_note: command
  - id: t.js.spawn
    path: child.spawn
    class: command-injection
    position: argv
    fix_note: command
  - id: t.js.fetch
    path: net.fetch
    class: ssrf
    position: url-host
    fix_note: ssrf
  - id: t.js.redirect
    path: webfw.Response.redirect
    class: open-redirect
    position: redirect-host
    fix_note: redirect
  - id: t.js.find
    path: nosql.find
    class: nosql-injection
    field: $where
    fix_note: nosql
  - id: t.js.find-any
    path: nosql.findAny
    class: nosql-injection
    fix_note: nosql
  - id: t.js.inner-html
    path: "**.innerHTML"
    kind: store
    class: xss-dom
    fix_note: xss
  - id: t.js.dangerous-html
    path: "*.dangerouslySetInnerHTML"
    kind: jsx-prop
    class: xss-dom
    field: __html
    fix_note: xss
sanitizers:
  - id: t.js.encode
    path: encodeURIComponent
    classes: [ssrf, open-redirect, command-injection]
propagators:
  - id: t.js.trim
    path: "**.trim"
    from: [receiver]
"#;

pub fn py_specs() -> SpecSet {
    specs(&[PY_PACK])
}

pub fn js_specs() -> SpecSet {
    specs(&[JS_PACK])
}

pub fn both_specs() -> SpecSet {
    specs(&[PY_PACK, JS_PACK])
}

/// `import sqldb` and module-level `cur = sqldb.connect().cursor()` in the body.
pub fn py_cursor(m: &mut ModuleBuilder) {
    let imp = m.import_module("sqldb");
    let mut b = m.body();
    let s = b.import(imp);
    let conn = b.method(s, "connect", &[]);
    let cur = b.method(conn, "cursor", &[]);
    m.bind_value("cur", cur);
}

/// `from webfw import request` at module level.
pub fn py_request(m: &mut ModuleBuilder) {
    m.import_from("webfw", "request");
}

/// Inside a function of a module with [`py_request`]: `request.args.get("q")`.
pub fn py_arg(b: &mut hunterkai_flow::testkit::FnBuilder<'_>) -> ValueId {
    let r = b.global("request");
    let args = b.field(r, "args");
    let k = b.str("q");
    b.method(args, "get", &[k])
}

/// Inside a function of a module with [`py_cursor`]: `cur.execute(sql)`.
pub fn py_execute(b: &mut hunterkai_flow::testkit::FnBuilder<'_>, sql: ValueId) -> ValueId {
    let c = b.global("cur");
    b.method(c, "execute", &[sql])
}

/// `times` copies of `x` in one string, then as many copies of that string, `levels` deep:
/// `times` to the power of `levels` copies of `x`.
pub fn repeated(b: &mut FnBuilder<'_>, x: ValueId, times: usize, levels: usize) -> ValueId {
    let mut s = x;
    for _ in 0..levels {
        s = b.concat(&vec![val(s); times]);
    }
    s
}

/// `v` handed on by `rounds` rounds of `width` branch merges, each of which merges every value
/// of the round before: `width` to the power of `rounds` paths lead back to `v`.
pub fn crossed(b: &mut FnBuilder<'_>, v: ValueId, width: usize, rounds: usize) -> ValueId {
    let mut round = vec![v];
    for _ in 0..rounds {
        round = (0..width).map(|_| b.phi(&round)).collect();
    }
    b.phi(&round)
}

pub fn of_class(r: &FlowResult, class: VulnClass) -> Vec<&FlowCandidate> {
    r.candidates.iter().filter(|c| c.class == class).collect()
}

/// The only candidate of a class; fails with the whole result otherwise.
pub fn only(r: &FlowResult, class: VulnClass) -> FlowCandidate {
    let c = of_class(r, class);
    assert_eq!(
        c.len(),
        1,
        "expected one {class} candidate, got {:#?}",
        r.candidates
    );
    c[0].clone()
}

pub fn assert_none(r: &FlowResult) {
    assert!(
        r.candidates.is_empty(),
        "expected no candidates, got {:#?}",
        r.candidates
    );
}

/// Atom ids of a candidate.
pub fn atom_ids(c: &FlowCandidate) -> Vec<String> {
    c.atoms.iter().map(|a| a.id.clone()).collect()
}

/// Symbols of the witness steps, in order.
pub fn step_symbols(c: &FlowCandidate) -> Vec<String> {
    c.witness
        .iter()
        .map(|s| s.location.symbol.clone().unwrap_or_default())
        .collect()
}
