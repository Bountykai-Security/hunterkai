//! Callback rules that apply only under a constant argument (a listener registered for one
//! event name), and source atoms whose guard is a check of a sibling field (the sender of a
//! message): the checks are listed with every finding the source starts.

use hunterkai_core::VulnClass;
use hunterkai_flow::FlowResult;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, run, specs};
use hunterkai_ir::{OpKind, ValueId};
use hunterkai_specs::SpecSet;

use crate::common::*;

/// A window that dispatches named events to listeners (made-up names), a message event type
/// whose `data` is a source guarded by `origin`, and an HTML sink.
const PACK: &str = r#"
pack: t-messages
family: js
version: 1
callbacks:
  - id: t.msg.listener
    path: win.listen
    when:
      - arg: 0
        equals: message
    callbacks: [1]
    params:
      - index: 0
        type: t.MessageEvent
sources:
  - id: t.msg.data
    path: t.MessageEvent.data
    classes: [xss-dom]
    guarded_by: [origin]
sinks:
  - id: t.msg.html
    path: page.render
    class: xss-dom
    args: [0]
    fix_note: xss
"#;

fn pack() -> SpecSet {
    specs(&[PACK])
}

/// The body of a listener: it receives the builder and the event parameter.
type Body = dyn Fn(&mut FnBuilder<'_>, ValueId);

/// `win.listen(event_name, (event) => { body })` at module level, one per case.
fn listeners(cases: &[(&str, &Body)]) -> FlowResult {
    let mut m = ModuleBuilder::js("src/widget.js");
    // The module body is function 0.
    let body = 0;
    for (name, case) in cases {
        let (f, fv) = m.arrow(body, &["event"]);
        {
            let mut b = m.f(f);
            let event = b.param(0);
            case(&mut b, event);
        }
        let mut b = m.body();
        let win = b.global("win");
        let n = b.str(name);
        b.method(win, "listen", &[n, fv]);
    }
    run(vec![m.build()], &pack())
}

fn render(b: &mut FnBuilder<'_>, v: ValueId) {
    let page = b.global("page");
    b.method(page, "render", &[v]);
}

#[test]
fn a_listener_rule_applies_only_to_the_event_it_names() {
    let r = listeners(&[
        ("message", &|b, event| {
            let data = b.field(event, "data");
            render(b, data);
        }),
        ("click", &|b, event| {
            let data = b.field(event, "data");
            render(b, data);
        }),
    ]);
    let c = only(&r, VulnClass::XssDom);
    assert_eq!(c.source_atoms, vec!["t.msg.data".to_string()]);
    assert!(c.guards_on_chop.is_empty(), "{:?}", c.guards_on_chop);
}

#[test]
fn an_event_name_that_is_not_a_constant_applies_no_rule() {
    let mut m = ModuleBuilder::js("src/widget.js");
    // The module body is function 0.
    let body = 0;
    let (f, fv) = m.arrow(body, &["event"]);
    {
        let mut b = m.f(f);
        let event = b.param(0);
        let data = b.field(event, "data");
        render(&mut b, data);
    }
    let mut b = m.body();
    let win = b.global("win");
    let chosen = b.global("eventName");
    b.method(win, "listen", &[chosen, fv]);
    let r = run(vec![m.build()], &pack());
    assert_none(&r);
}

#[test]
fn an_event_name_too_far_from_its_constant_writes_the_row_of_a_cut() {
    // `win.listen(EVENT, handler)`, where `EVENT` is `message` behind branch merges.
    let listened = |merges: usize| {
        let mut m = ModuleBuilder::js("src/widget.js");
        let (f, fv) = m.arrow(0, &["event"]);
        {
            let mut b = m.f(f);
            let event = b.param(0);
            let data = b.field(event, "data");
            render(&mut b, data);
        }
        let mut b = m.body();
        let win = b.global("win");
        let mut name = b.str("message");
        for _ in 0..merges {
            name = b.phi(&[name]);
        }
        b.method(win, "listen", &[name, fv]);
        run(vec![m.build()], &pack())
    };
    let has_row = |r: &FlowResult| {
        r.capped
            .iter()
            .any(|c| c.stage == "constants" && c.bound == "max_constant_depth")
    };
    let within = listened(3);
    only(&within, VulnClass::XssDom);
    assert!(!has_row(&within));
    // Past the bound the rule does not apply, so its source is missing and the row says so.
    let over = listened(10);
    assert_none(&over);
    assert!(has_row(&over), "{:?}", over.capped);
}

#[test]
fn checks_of_the_sender_are_listed_as_the_guard_that_matters() {
    let r = listeners(&[("message", &|b, event| {
        let origin = b.field(event, "origin");
        let trusted = b.str("https://widgets.example.com");
        b.op(OpKind::Compare, &[origin, trusted]);
        // A check of the data itself is not the guard that matters here.
        let data = b.field(event, "data");
        render(b, data);
    })]);
    let c = only(&r, VulnClass::XssDom);
    assert_eq!(c.guards_on_chop.len(), 1, "{:?}", c.guards_on_chop);
    assert!(
        c.guards_on_chop[0].starts_with("check of `origin`: comparison in "),
        "{:?}",
        c.guards_on_chop
    );
}

#[test]
fn a_listed_sender_check_is_located_for_graph_queries() {
    let r = listeners(&[("message", &|b, event| {
        let origin = b.field(event, "origin");
        let trusted = b.str("https://widgets.example.com");
        b.op(OpKind::Compare, &[origin, trusted]);
        let data = b.field(event, "data");
        render(b, data);
    })]);
    let c = only(&r, VulnClass::XssDom);
    assert_eq!(r.chop_checks.len(), r.candidates.len());
    let i = r
        .candidates
        .iter()
        .position(|x| *x == c)
        .expect("the candidate is listed");
    let sites = &r.chop_checks[i].sites;
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!(sites[0].description, c.guards_on_chop[0]);
    assert_eq!(sites[0].location.path, "src/widget.js");
}
