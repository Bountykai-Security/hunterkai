//! Classes of the scan built with a constructor a library base class gives them, which no spec
//! models: every argument fills the object that call builds, and only that object. A
//! constant-name field read of it in the function that built it sees the argument naming that
//! field (a keyword, a constant key of an object literal passed alone) and what fills the
//! object as a whole (positional arguments, spreads), not the other named fields; a read of a
//! name the class does not declare as a field sees every argument; no argument reaches another
//! object of the class; and the call stays an unmodelled call in the ledger.

use hunterkai_core::{BlockingCause, EdgeTier, VulnClass};
use hunterkai_flow::FlowResult;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, run, specs};
use hunterkai_ir::ValueId;

use crate::common::{assert_none, only, py_arg, py_request, py_specs};

fn eval(b: &mut FnBuilder<'_>, x: ValueId) {
    let e = b.global("eval");
    b.call(e, &[x]);
}

/// `class Comment(orm.Model)` with class attributes `body` and `author` (typed when `typed`).
fn comment_model(m: &mut ModuleBuilder, typed: bool) {
    let model = m.import_from("orm", "Model");
    let base = {
        let mut b = m.body();
        b.import(model)
    };
    let comment = m.class("Comment", &[base]);
    let ann = typed.then_some("str");
    m.class_field(comment, "body", None, ann);
    m.class_field(comment, "author", None, ann);
}

/// `c = Comment(...)` built by `build`, then `eval(c.<read>)`.
fn built_comment(
    typed: bool,
    read: &str,
    build: impl FnOnce(&mut FnBuilder<'_>, ValueId, ValueId) -> ValueId,
) -> FlowResult {
    let mut m = ModuleBuilder::python("app/comments.py");
    py_request(&mut m);
    comment_model(&mut m, typed);
    let f = m.func("post", &[]);
    {
        let mut b = m.f(f);
        let q = py_arg(&mut b);
        let cls = b.global("Comment");
        let c = build(&mut b, cls, q);
        let v = b.field(c, read);
        eval(&mut b, v);
    }
    run(vec![m.build()], &py_specs())
}

fn by_keyword(b: &mut FnBuilder<'_>, cls: ValueId, q: ValueId) -> ValueId {
    let admin = b.str("admin");
    b.call_kw(cls, &[], &[("body", q), ("author", admin)])
}

#[test]
fn a_keyword_argument_fills_only_the_field_it_names() {
    assert_none(&built_comment(false, "author", by_keyword));
    let r = built_comment(false, "body", by_keyword);
    let c = only(&r, VulnClass::CodeInjection);
    // The library constructor is not modelled: the flow through it is not proved, and the
    // step that reads the field back names the unresolved call and carries its tier.
    assert_eq!(c.edge_tier, EdgeTier::Unknown);
    assert_eq!(c.blocking_cause, Some(BlockingCause::UnknownCallee));
    assert!(
        c.witness
            .iter()
            .any(|s| s.edge == EdgeTier::Unknown && s.note.contains("could not resolve")),
        "{:#?}",
        c.witness
    );
    // And the call stays a hole the ledger lists.
    assert!(
        r.unmodelled_calls
            .iter()
            .any(|u| u.callee.starts_with("orm.Model") && u.tainted_calls == 1),
        "{:#?}",
        r.unmodelled_calls
    );
}

#[test]
fn a_read_of_a_name_no_class_declares_sees_every_argument() {
    // A property, a method or the instance dictionary (`c.preview`, `c.__dict__["body"]`) may
    // give the value of any field, and HunterKai does not read through them: such a read sees
    // every argument, as a use of the whole object does.
    for read in ["preview", "__dict__"] {
        let r = built_comment(false, read, by_keyword);
        let c = only(&r, VulnClass::CodeInjection);
        assert_eq!(c.edge_tier, EdgeTier::Unknown, "{read}");
    }
    // The library's own view of the fields (`user.dataValues.name`).
    let r = js_user(&["dataValues", "name"], false);
    assert_eq!(
        only(&r, VulnClass::CommandInjection).edge_tier,
        EdgeTier::Unknown
    );
}

#[test]
fn a_keyword_naming_no_declared_field_fills_the_object_as_a_whole() {
    let r = built_comment(false, "author", |b, cls, q| {
        b.call_kw(cls, &[], &[("extra", q)])
    });
    only(&r, VulnClass::CodeInjection);
}

/// `post` builds a comment from the request (`Comment(body=<request value>, author="admin")`)
/// and hands it to a library call; `show` builds one from constants and evaluates one field of
/// it, where it built it or, with `through_helper`, in `render`, which it passes the comment to.
fn two_comments(read: &str, through_helper: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/comments.py");
    py_request(&mut m);
    comment_model(&mut m, false);
    let render = m.func("render", &["comment"]);
    {
        let mut b = m.f(render);
        let c = b.param(0);
        let v = b.field(c, read);
        eval(&mut b, v);
    }
    let post = m.func("post", &[]);
    {
        let mut b = m.f(post);
        let q = py_arg(&mut b);
        let cls = b.global("Comment");
        let c = by_keyword(&mut b, cls, q);
        let db = b.global("db");
        b.method(db, "add", &[c]);
    }
    let show = m.func("show", &[]);
    {
        let mut b = m.f(show);
        let cls = b.global("Comment");
        let hello = b.str("hello");
        let admin = b.str("admin");
        let c = b.call_kw(cls, &[], &[("body", hello), ("author", admin)]);
        if through_helper {
            let r = b.global("render");
            b.call(r, &[c]);
        } else {
            let v = b.field(c, read);
            eval(&mut b, v);
        }
    }
    run(vec![m.build()], &py_specs())
}

#[test]
fn a_keyword_argument_never_reaches_another_objects_field() {
    // The request value fills the comment `post` builds, and no other: the comment `show`
    // builds holds constants only, read where it was built or in a function it is passed to.
    for through_helper in [false, true] {
        for read in ["body", "author"] {
            assert_none(&two_comments(read, through_helper));
        }
    }
}

/// `build(text)` returns `Comment(body=text, author="admin")`; `post` calls it with the request
/// value and evaluates the comment it gets back as a whole (`read` is `None`) or one field of
/// it.
fn built_by_helper(read: Option<&str>) -> FlowResult {
    let mut m = ModuleBuilder::python("app/comments.py");
    py_request(&mut m);
    comment_model(&mut m, false);
    let build = m.func("build", &["text"]);
    {
        let mut b = m.f(build);
        let text = b.param(0);
        let cls = b.global("Comment");
        let c = by_keyword(&mut b, cls, text);
        b.ret(c);
    }
    let post = m.func("post", &[]);
    {
        let mut b = m.f(post);
        let q = py_arg(&mut b);
        let h = b.global("build");
        let c = b.call(h, &[q]);
        let x = match read {
            Some(name) => b.field(c, name),
            None => c,
        };
        eval(&mut b, x);
    }
    run(vec![m.build()], &py_specs())
}

#[test]
fn a_library_built_object_a_helper_returns_carries_its_arguments() {
    // The helper's summary carries its argument into the comment it returns, through the
    // unresolved constructor: the flow is never proved, so the witness is at the unknown tier.
    for read in [None, Some("body")] {
        let r = built_by_helper(read);
        let c = only(&r, VulnClass::CodeInjection);
        assert_eq!(c.edge_tier, EdgeTier::Unknown, "{read:?}");
        assert_eq!(
            c.blocking_cause,
            Some(BlockingCause::UnknownCallee),
            "{read:?}"
        );
        assert!(
            c.witness.iter().any(|s| s.note == "returned to the caller"),
            "{:#?}",
            c.witness
        );
        assert!(
            c.witness
                .iter()
                .any(|s| s.edge == EdgeTier::Unknown && s.note.contains("could not resolve")),
            "{:#?}",
            c.witness
        );
    }
    // A function that did not build the object reads it as a whole: coarser, never fewer flows.
    only(&built_by_helper(Some("author")), VulnClass::CodeInjection);
}

/// `c = Comment(author="admin")`, then the request value is appended to the comment as a
/// whole, directly (`c.append(q)`) or, with `helper`, by a function of the scan
/// (`fill(c, q)`, which runs `target.append(value)`), then `eval(c.author)`.
fn appended_to(helper: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/comments.py");
    py_request(&mut m);
    comment_model(&mut m, false);
    let fill = m.func("fill", &["target", "value"]);
    {
        let mut b = m.f(fill);
        let (t, v) = (b.param(0), b.param(1));
        b.method(t, "append", &[v]);
    }
    let post = m.func("post", &[]);
    {
        let mut b = m.f(post);
        let q = py_arg(&mut b);
        let cls = b.global("Comment");
        let admin = b.str("admin");
        let c = b.call_kw(cls, &[], &[("author", admin)]);
        if helper {
            let f = b.global("fill");
            b.call(f, &[c, q]);
        } else {
            b.method(c, "append", &[q]);
        }
        let v = b.field(c, "author");
        eval(&mut b, v);
    }
    run(vec![m.build()], &py_specs())
}

#[test]
fn an_object_written_into_as_a_whole_keeps_whole_object_reads() {
    // A value written into the object as a whole may be any field of it, also when a function
    // the object is passed to writes it (a side effect its summary carries back).
    for helper in [false, true] {
        only(&appended_to(helper), VulnClass::CodeInjection);
    }
}

#[test]
fn a_positional_argument_fills_the_object_as_a_whole_even_with_typed_fields() {
    // The library constructor decides what a position means; it need not be the order the
    // class declares its fields in.
    let by_position = |b: &mut FnBuilder<'_>, cls: ValueId, q: ValueId| {
        let admin = b.str("admin");
        b.call(cls, &[admin, q])
    };
    for read in ["author", "body"] {
        let r = built_comment(true, read, by_position);
        assert_eq!(
            only(&r, VulnClass::CodeInjection).edge_tier,
            EdgeTier::Unknown
        );
    }
    let constant = |b: &mut FnBuilder<'_>, cls: ValueId, _q: ValueId| {
        let admin = b.str("admin");
        b.call(cls, &[admin])
    };
    assert_none(&built_comment(true, "body", constant));
}

/// `class LookupFailed(errors.Failure)` with a typed class attribute `status`, built with a
/// message (`LookupFailed("missing item " + <value>)`), then `eval(err)` or `eval(err.status)`.
fn lookup_failure(tainted: bool, read_status: bool) -> FlowResult {
    let mut m = ModuleBuilder::python("app/errors.py");
    py_request(&mut m);
    let failure = m.import_from("errors", "Failure");
    let base = {
        let mut b = m.body();
        b.import(failure)
    };
    let cls = m.class("LookupFailed", &[base]);
    m.class_field(cls, "status", None, Some("int"));
    let f = m.func("find", &[]);
    {
        let mut b = m.f(f);
        let v = if tainted { py_arg(&mut b) } else { b.str("42") };
        let msg = b.concat(&[
            hunterkai_flow::testkit::lit("missing item "),
            hunterkai_flow::testkit::val(v),
        ]);
        let c = b.global("LookupFailed");
        let err = b.call(c, &[msg]);
        let x = if read_status {
            b.field(err, "status")
        } else {
            err
        };
        eval(&mut b, x);
    }
    run(vec![m.build()], &py_specs())
}

#[test]
fn a_message_passed_by_position_to_a_library_built_exception_taints_the_error() {
    // An exception takes its message by position and keeps it apart from the fields a subclass
    // declares: `str(err)` holds the message, so the error as a whole carries it.
    assert_none(&lookup_failure(false, false));
    let r = lookup_failure(true, false);
    assert_eq!(
        only(&r, VulnClass::CodeInjection).edge_tier,
        EdgeTier::Unknown
    );
    // The field read sees the object as a whole too (coarser, never fewer flows).
    only(&lookup_failure(true, true), VulnClass::CodeInjection);
}

#[test]
fn a_positional_argument_of_untyped_class_attributes_fills_the_object_as_a_whole() {
    // Class attributes say nothing about the order a library constructor takes.
    let r = built_comment(false, "author", |b, cls, q| b.call(cls, &[q]));
    only(&r, VulnClass::CodeInjection);
}

/// A JavaScript pack: a request value and a shell sink.
const JS_FIELDS: &str = r#"
pack: t-fields
family: js
version: 1
sources:
  - id: t.fields.input
    path: input.value
sinks:
  - id: t.fields.exec
    path: child.exec
    class: command-injection
    fix_note: command
"#;

/// `class User extends orm.Model { name; role; }`, `new User({ name, role })` with the request
/// value as `name`, then `child.exec(user.<read...>)`, reading each name of `read` in turn.
fn js_user(read: &[&str], spread: bool) -> FlowResult {
    let mut m = ModuleBuilder::js("app/users.js");
    let model = m.import_named("Model", "orm", "Model");
    let base = {
        let mut b = m.body();
        b.import(model)
    };
    let user = m.class("User", &[base]);
    m.class_field(user, "name", None, None);
    m.class_field(user, "role", None, None);
    let f = m.func("register", &[]);
    {
        let mut b = m.f(f);
        let i = b.global("input");
        let v = b.field(i, "value");
        let viewer = b.str("viewer");
        let values = if spread {
            let extra = b.obj(&[("name", v)]);
            b.value(hunterkai_ir::ValueKind::Container {
                container: hunterkai_ir::ContainerKind::Object,
                entries: vec![
                    hunterkai_ir::Entry {
                        key: Some(hunterkai_ir::EntryKey::Spread),
                        value: extra,
                    },
                    hunterkai_ir::Entry {
                        key: Some(hunterkai_ir::EntryKey::Name {
                            name: "role".into(),
                        }),
                        value: viewer,
                    },
                ],
            })
        } else {
            b.obj(&[("name", v), ("role", viewer)])
        };
        let cls = b.global("User");
        let u = b.new_obj(cls, &[values]);
        let x = read.iter().fold(u, |base, name| b.field(base, name));
        let c = b.global("child");
        b.method(c, "exec", &[x]);
    }
    run(vec![m.build()], &specs(&[JS_FIELDS]))
}

#[test]
fn an_object_literal_passed_alone_fills_the_fields_its_keys_name() {
    assert_none(&js_user(&["role"], false));
    let r = js_user(&["name"], false);
    let c = only(&r, VulnClass::CommandInjection);
    assert_eq!(c.edge_tier, EdgeTier::Unknown);
}

#[test]
fn a_spread_in_the_object_literal_fills_the_object_as_a_whole() {
    only(&js_user(&["role"], true), VulnClass::CommandInjection);
}

/// `values = { name: "guest", role: "viewer" }`, then `values.name = <request value>` before
/// `new User(values)`, then `child.exec(user.<read>)`.
fn js_user_after_store(read: &str) -> FlowResult {
    let mut m = ModuleBuilder::js("app/users.js");
    let model = m.import_named("Model", "orm", "Model");
    let base = {
        let mut b = m.body();
        b.import(model)
    };
    let user = m.class("User", &[base]);
    m.class_field(user, "name", None, None);
    m.class_field(user, "role", None, None);
    let f = m.func("register", &[]);
    {
        let mut b = m.f(f);
        let guest = b.str("guest");
        let viewer = b.str("viewer");
        let values = b.obj(&[("name", guest), ("role", viewer)]);
        let i = b.global("input");
        let v = b.field(i, "value");
        b.store_field(values, "name", v);
        let cls = b.global("User");
        let u = b.new_obj(cls, &[values]);
        let x = b.field(u, read);
        let c = b.global("child");
        b.method(c, "exec", &[x]);
    }
    run(vec![m.build()], &specs(&[JS_FIELDS]))
}

#[test]
fn a_field_stored_into_the_object_literal_fills_the_object_as_a_whole() {
    // The literal's entries no longer say what it holds: it fills the object as a whole.
    for read in ["name", "role"] {
        let r = js_user_after_store(read);
        assert_eq!(
            only(&r, VulnClass::CommandInjection).edge_tier,
            EdgeTier::Unknown
        );
    }
}
