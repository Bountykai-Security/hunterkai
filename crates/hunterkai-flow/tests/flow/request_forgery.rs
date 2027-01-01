//! CSRF review pointers: a state-changing route that reads the cookie session, in an application
//! (the modules its imports connect) that configures no token check, no Origin check and no
//! SameSite attribute.

use hunterkai_core::{LangFamily, VulnClass};
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, run, specs};
use hunterkai_flow::{CSRF_POINTER, FlowResult};
use hunterkai_ir::ValueId;
use hunterkai_specs::SpecSet;

/// Made-up names: `webfw()` is an application whose `post`, `get` and `route` register
/// handlers, `sess(options)` sets up a cookie session whose SameSite attribute is
/// `options.cookie.sameSite`, `guard()` installs token checks, `webfw.Request.session` is the
/// session and `webfw.Request.headers.origin` the Origin header.
const PACK: &str = r#"
pack: t-forgery
family: js
version: 1
types:
  - id: t.forgery.app
    path: webfw()
    type: webfw.App
callbacks:
  - id: t.forgery.handlers
    path: "webfw.App.{get,post,route}"
    callbacks_from: 1
    params:
      - index: 0
        type: webfw.Request
csrf:
  - id: t.forgery.session
    kind: session
    paths: [sess]
    same_site: {arg: 0, field: cookie.sameSite}
  - id: t.forgery.read
    kind: session-read
    paths: ["webfw.Request.session.**"]
  - id: t.forgery.guard
    kind: protection
    paths: [guard]
  - id: t.forgery.shield
    kind: protection
    paths: [shield]
    when:
      - {arg: 0, field: tokens, absent: false}
  - id: t.forgery.origin
    kind: origin-read
    paths: [webfw.Request.headers.origin]
  - id: t.forgery.post
    kind: state-changing-route
    paths: [webfw.App.post]
  - id: t.forgery.route
    kind: methods-route
    paths: [webfw.App.route]
    methods_arg: 2
  - id: t.forgery.setting
    kind: same-site-setting
    paths: [COOKIE_SAMESITE]
"#;

fn pack() -> SpecSet {
    specs(&[PACK])
}

/// What one test app does.
#[derive(Clone, Copy)]
struct App<'a> {
    /// The registration method (`post`, `get`, `route`).
    method: &'a str,
    /// For `route`: the methods listed.
    methods: &'a [&'a str],
    /// The cookie's `sameSite` option, when written.
    same_site: Option<&'a str>,
    /// Write a session call at all.
    session: bool,
    /// The handler reads `req.session.user`.
    reads_session: bool,
    /// Install `guard()`.
    guard: bool,
    /// The handler reads `req.headers.origin`.
    reads_origin: bool,
    /// The module names the SameSite setting.
    names_setting: bool,
}

const BASE: App<'static> = App {
    method: "post",
    methods: &[],
    same_site: None,
    session: true,
    reads_session: true,
    guard: false,
    reads_origin: false,
    names_setting: false,
};

fn build(app: App<'_>) -> FlowResult {
    let mut m = ModuleBuilder::js("src/app.js");
    let body = 0;
    let (h, hv) = m.arrow(body, &["req"]);
    {
        let mut b = m.f(h);
        let req = b.param(0);
        if app.reads_session {
            let s = b.field(req, "session");
            b.field(s, "user");
        }
        if app.reads_origin {
            let hd = b.field(req, "headers");
            b.field(hd, "origin");
        }
    }
    let mut b = m.body();
    let w = b.global("webfw");
    let a = b.call(w, &[]);
    if app.session {
        let cookie: Vec<(&str, ValueId)> = match app.same_site {
            Some(v) => vec![("sameSite", b.str(v))],
            None => vec![("secure", b.boolean(true))],
        };
        let cookie = b.obj(&cookie);
        let opts = b.obj(&[("cookie", cookie)]);
        let sess = b.global("sess");
        let mw = b.call(sess, &[opts]);
        b.method(a, "use", &[mw]);
    }
    if app.guard {
        let g = b.global("guard");
        let mw = b.call(g, &[]);
        b.method(a, "use", &[mw]);
    }
    if app.names_setting {
        let v = b.str("Lax");
        b.store_field(a, "COOKIE_SAMESITE", v);
    }
    let path = b.str("/transfer");
    if app.method == "route" {
        let items: Vec<ValueId> = app.methods.iter().map(|x| b.str(x)).collect();
        let list = b.list(&items);
        b.method(a, "route", &[path, hv, list]);
    } else {
        b.method(a, app.method, &[path, hv]);
    }
    run(vec![m.build()], &pack())
}

fn pointers(r: &FlowResult) -> usize {
    r.assists.len()
}

#[test]
fn a_cookie_session_route_without_controls_gets_a_pointer() {
    let r = build(BASE);
    assert_eq!(pointers(&r), 1);
    let p = &r.assists[0];
    assert_eq!(p.class, VulnClass::Csrf);
    assert_eq!(p.family, LangFamily::Js);
    assert_eq!(p.kind, CSRF_POINTER);
    assert_eq!(p.location.path, "src/app.js");
    let ids: Vec<&str> = p.atoms.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(
        ids,
        ["t.forgery.post", "t.forgery.read", "t.forgery.session"]
    );
    // No finding: a pointer is not a flow candidate.
    assert!(r.candidates.is_empty());
}

#[test]
fn any_control_in_the_application_silences_the_pointer() {
    for app in [
        App {
            same_site: Some("lax"),
            ..BASE
        },
        App {
            guard: true,
            ..BASE
        },
        App {
            reads_origin: true,
            ..BASE
        },
        App {
            names_setting: true,
            ..BASE
        },
    ] {
        assert_eq!(pointers(&build(app)), 0);
    }
    // SameSite=None is no control.
    let none = App {
        same_site: Some("None"),
        ..BASE
    };
    assert_eq!(pointers(&build(none)), 1);
}

#[test]
fn only_state_changing_cookie_routes_count() {
    // A GET route.
    let get = App {
        method: "get",
        ..BASE
    };
    assert_eq!(pointers(&build(get)), 0);
    // A handler that never reads the session.
    let no_read = App {
        reads_session: false,
        ..BASE
    };
    assert_eq!(pointers(&build(no_read)), 0);
    // A session that is not set up in the scan: its cookie cannot be judged.
    let no_session = App {
        session: false,
        ..BASE
    };
    assert_eq!(pointers(&build(no_session)), 0);
}

#[test]
fn listed_methods_decide_a_methods_route() {
    let post = App {
        method: "route",
        methods: &["GET", "post"],
        ..BASE
    };
    assert_eq!(pointers(&build(post)), 1);
    let safe = App {
        method: "route",
        methods: &["GET", "HEAD", "OPTIONS"],
        ..BASE
    };
    assert_eq!(pointers(&build(safe)), 0);
}

#[test]
fn the_origin_header_named_as_text_silences_the_pointer() {
    let mut m = ModuleBuilder::js("src/app.js");
    let body = 0;
    let (h, hv) = m.arrow(body, &["req"]);
    {
        let mut b: FnBuilder<'_> = m.f(h);
        let req = b.param(0);
        let s = b.field(req, "session");
        b.field(s, "user");
        let name = b.str("Origin");
        b.method(req, "get", &[name]);
    }
    let mut b = m.body();
    let w = b.global("webfw");
    let a = b.call(w, &[]);
    let opts = b.obj(&[]);
    let sess = b.global("sess");
    let mw = b.call(sess, &[opts]);
    b.method(a, "use", &[mw]);
    let path = b.str("/transfer");
    b.method(a, "post", &[path, hv]);
    assert_eq!(pointers(&run(vec![m.build()], &pack())), 0);
}

/// `other.js`: its own application with `webfw()`, an optional cookie session, optional token
/// checks and a state-changing route that reads the session.
fn other_app(path: &str, session: bool, guard: bool) -> ModuleBuilder {
    let mut m = ModuleBuilder::js(path);
    let (h, hv) = m.arrow(0, &["req"]);
    {
        let mut b = m.f(h);
        let req = b.param(0);
        let s = b.field(req, "session");
        b.field(s, "user");
    }
    let mut b = m.body();
    let w = b.global("webfw");
    let a = b.call(w, &[]);
    if session {
        let opts = b.obj(&[]);
        let sess = b.global("sess");
        let mw = b.call(sess, &[opts]);
        b.method(a, "use", &[mw]);
    }
    if guard {
        let g = b.global("guard");
        let mw = b.call(g, &[]);
        b.method(a, "use", &[mw]);
    }
    let path = b.str("/admin/delete");
    b.method(a, "post", &[path, hv]);
    m
}

/// The scan of [`BASE`]'s application together with other modules.
fn with_others(others: Vec<ModuleBuilder>) -> FlowResult {
    let base = {
        let mut m = ModuleBuilder::js("src/app.js");
        let (h, hv) = m.arrow(0, &["req"]);
        {
            let mut b = m.f(h);
            let req = b.param(0);
            let s = b.field(req, "session");
            b.field(s, "user");
        }
        let mut b = m.body();
        let w = b.global("webfw");
        let a = b.call(w, &[]);
        let opts = b.obj(&[]);
        let sess = b.global("sess");
        let mw = b.call(sess, &[opts]);
        b.method(a, "use", &[mw]);
        let path = b.str("/transfer");
        b.method(a, "post", &[path, hv]);
        m
    };
    let mut modules = vec![base.build()];
    modules.extend(others.into_iter().map(ModuleBuilder::build));
    run(modules, &pack())
}

#[test]
fn controls_of_another_application_leave_the_pointer() {
    // A second application in the same scan installs token checks for its own routes.
    let r = with_others(vec![other_app("admin/server.js", true, true)]);
    let paths: Vec<&str> = r.assists.iter().map(|p| p.location.path.as_str()).collect();
    assert_eq!(paths, ["src/app.js"]);
    // Both unprotected: one pointer each.
    let r = with_others(vec![other_app("admin/server.js", true, false)]);
    let paths: Vec<&str> = r.assists.iter().map(|p| p.location.path.as_str()).collect();
    assert_eq!(paths, ["admin/server.js", "src/app.js"]);
}

#[test]
fn controls_in_a_module_the_application_imports_count() {
    // `src/app.js` imports `src/security.js`, which installs token checks.
    let mut security = ModuleBuilder::js("src/security.js");
    {
        let mut b = security.body();
        let g = b.global("guard");
        b.call(g, &[]);
    }
    let mut app = other_app("src/main.js", true, false);
    app.require("security", "./security");
    let r = run(vec![app.build(), security.build()], &pack());
    assert_eq!(pointers(&r), 0, "{:#?}", r.assists);
    // Not imported: a module of its own, which configures nothing for the application.
    let mut security = ModuleBuilder::js("src/security.js");
    {
        let mut b = security.body();
        let g = b.global("guard");
        b.call(g, &[]);
    }
    let app = other_app("src/main.js", true, false);
    let r = run(vec![app.build(), security.build()], &pack());
    assert_eq!(pointers(&r), 1, "{:#?}", r.assists);
}

#[test]
fn a_samesite_setting_in_a_module_without_a_session_counts_for_every_application() {
    // A settings module an application loads by name, which no import shows.
    let mut settings = ModuleBuilder::js("config/settings.js");
    let v = settings.body().str("Lax");
    settings.bind_value("COOKIE_SAMESITE", v);
    let r = with_others(vec![settings]);
    assert_eq!(pointers(&r), 0, "{:#?}", r.assists);
}

/// [`BASE`]'s application with `app.use(shield(options))`: `shield` checks tokens only when its
/// options name `tokens`. `options` is `None` for options passed in a parameter.
fn shielded(options: Option<&[&str]>) -> FlowResult {
    let mut m = ModuleBuilder::js("src/app.js");
    let (h, hv) = m.arrow(0, &["req"]);
    {
        let mut b = m.f(h);
        let req = b.param(0);
        let s = b.field(req, "session");
        b.field(s, "user");
    }
    let setup = m.func("setup", &["app", "options"]);
    {
        let mut b = m.f(setup);
        let a = b.param(0);
        let opts = match options {
            Some(keys) => {
                let entries: Vec<(&str, ValueId)> =
                    keys.iter().map(|k| (*k, b.boolean(true))).collect();
                b.obj(&entries)
            }
            None => b.param(1),
        };
        let shield = b.global("shield");
        let mw = b.call(shield, &[opts]);
        b.method(a, "use", &[mw]);
    }
    let mut b = m.body();
    let w = b.global("webfw");
    let a = b.call(w, &[]);
    let sess_opts = b.obj(&[]);
    let sess = b.global("sess");
    let mw = b.call(sess, &[sess_opts]);
    b.method(a, "use", &[mw]);
    let path = b.str("/transfer");
    b.method(a, "post", &[path, hv]);
    run(vec![m.build()], &pack())
}

#[test]
fn a_protection_counts_only_when_its_conditions_hold() {
    // Options that do not turn token checks on: no control.
    assert_eq!(pointers(&shielded(Some(&["frames"]))), 1);
    assert_eq!(pointers(&shielded(Some(&[]))), 1);
    // Options that do, or options HunterKai cannot see: a control.
    assert_eq!(pointers(&shielded(Some(&["tokens", "frames"]))), 0);
    assert_eq!(pointers(&shielded(None)), 0);
}
