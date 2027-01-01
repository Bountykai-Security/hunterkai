//! Writes through computed property names (`obj[a][b] = v`): a store sink that needs the key
//! it writes and a key of the read its object comes from (`also_tainted: [base-key]`), through
//! set-by-path loops and recursive merges, and keys listed from the very object written to.

use hunterkai_core::{EdgeTier, VulnClass};
use hunterkai_flow::FlowResult;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, run, specs};
use hunterkai_ir::ValueId;

use crate::common::*;

/// A computed write sink in the shape of the built-in one, and a key-listing propagator over a
/// made-up library (`objutil.keys(obj)` lists the own keys of `obj`).
const PACK: &str = r#"
pack: t-computed-writes
family: js
version: 1
sources:
  - id: t.cw.input
    path: location.hash
sinks:
  - id: t.cw.nested-key
    path: "**.[]"
    kind: store
    class: prototype-pollution
    position: property-name
    also_tainted: [base-key]
    fix_note: prototype
propagators:
  - id: t.cw.keys
    path: objutil.keys
    from: [0]
    own_keys: true
  - id: t.cw.split
    path: "**.split"
    from: [receiver]
"#;

/// The body of one test case: it receives the function builder and the source value.
type Case = dyn Fn(&mut FnBuilder<'_>, ValueId);

/// One JS function per body; every function gets the source value `x` (`location.hash`) and
/// can read a module-level object `settings`.
fn cases(bodies: &[&Case]) -> FlowResult {
    let mut m = ModuleBuilder::js("src/settings.js");
    let settings = {
        let mut b = m.body();
        b.obj(&[])
    };
    m.bind_value("settings", settings);
    for (i, body) in bodies.iter().enumerate() {
        let f = m.func(&format!("case{i}"), &[]);
        let mut b = m.f(f);
        let l = b.global("location");
        let x = b.field(l, "hash");
        body(&mut b, x);
    }
    run(vec![m.build()], &specs(&[PACK]))
}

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
fn both_keys_of_a_nested_write_must_be_chosen_from_outside() {
    let r = cases(&[
        // case0: settings[x][x] = "on": both keys chosen.
        &|b, x| {
            let s = b.global("settings");
            let inner = b.index(s, x);
            let v = b.str("on");
            b.store_index(inner, x, v);
        },
        // case1: settings.theme[x] = "on": the object written to is a fixed property.
        &|b, x| {
            let s = b.global("settings");
            let inner = b.field(s, "theme");
            let v = b.str("on");
            b.store_index(inner, x, v);
        },
        // case2: settings[x][key] = x with a second key computed from constants only.
        &|b, x| {
            let s = b.global("settings");
            let inner = b.index(s, x);
            let k = b.str("enabled");
            let key = b.op(hunterkai_ir::OpKind::Unary, &[k]);
            b.store_index(inner, key, x);
        },
        // case3: settings[x] = x: one chosen key only changes the object itself.
        &|b, x| {
            let s = b.global("settings");
            b.store_index(s, x, x);
        },
    ]);
    assert_eq!(fired(&r), vec!["src/settings:case0".to_string()]);
    let c = only(&r, VulnClass::PrototypePollution);
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    let sink = c.witness.last().map(|s| s.note.clone()).unwrap_or_default();
    assert!(sink.contains("`base-key` carries the same class"), "{sink}");
}

#[test]
fn a_set_by_path_loop_walks_into_chosen_keys() {
    // keys = x.split("."); node = settings; for (key of keys) node = node[key]; node[key] = 1
    let r = cases(&[&|b, x| {
        let keys = b.method(x, "split", &[]);
        let key = b.iter(keys);
        let s = b.global("settings");
        // The loop phi's second input is the read made in the loop body, two values on.
        let probe = b.str("");
        let node = b.phi(&[s, probe + 2]);
        let next = b.index(node, key);
        assert_eq!(next, probe + 2);
        let one = b.num(1);
        b.store_index(node, key, one);
    }]);
    let c = only(&r, VulnClass::PrototypePollution);
    assert_eq!(c.sink.symbol.as_deref(), Some("src/settings:case0"));
}

/// `merge(target, source)` that copies every key of `source` into `target` and recurses into
/// `target[key]` with `source[key]`; `keys_of` says which object the keys are listed from.
fn merge_module(keys_of_target: bool) -> FlowResult {
    let mut m = ModuleBuilder::js("src/merge.js");
    let merge = m.func("merge", &["target", "source"]);
    {
        let mut b = m.f(merge);
        let target = b.param(0);
        let source = b.param(1);
        let lib = b.global("objutil");
        let listed = if keys_of_target { target } else { source };
        let keys = b.method(lib, "keys", &[listed]);
        let key = b.iter(keys);
        let incoming = b.index(source, key);
        let existing = b.index(target, key);
        let me = b.global("merge");
        let nested = b.call(me, &[existing, incoming]);
        let value = b.select(&[nested, incoming]);
        b.store_index(target, key, value);
        b.ret(target);
    }
    let handler = m.func("handler", &[]);
    {
        let mut b = m.f(handler);
        let defaults = b.obj(&[]);
        let l = b.global("location");
        let x = b.field(l, "hash");
        let parse = b.global("JSON");
        let body = b.method(parse, "parse", &[x]);
        let me = b.global("merge");
        b.call(me, &[defaults, body]);
    }
    run(vec![m.build()], &specs(&[PACK, JSON_PACK]))
}

/// `JSON.parse` keeps the taint of its text.
const JSON_PACK: &str = r#"
pack: t-json
family: js
version: 1
propagators:
  - id: t.json.parse
    path: JSON.parse
    from: [0]
"#;

#[test]
fn a_recursive_merge_writes_through_keys_of_its_input() {
    let r = merge_module(false);
    let c = only(&r, VulnClass::PrototypePollution);
    assert_eq!(c.sink.symbol.as_deref(), Some("src/merge:merge"));
    assert_eq!(c.source.symbol.as_deref(), Some("src/merge:handler"));
}

#[test]
fn keys_listed_from_the_object_written_to_name_no_new_property() {
    // The values stored into `target` taint the object as a whole, but its own keys still
    // only name properties it already has.
    let r = merge_module(true);
    assert!(
        of_class(&r, VulnClass::PrototypePollution).is_empty(),
        "{:#?}",
        r.candidates
    );
}

#[test]
fn a_loop_over_the_object_written_to_writes_into_it_only() {
    let r = cases(&[
        // case0: for (k in settings[x]) settings[x][k] = "on": every key comes from the
        // object written to, which a write through it only changes.
        &|b, x| {
            let s = b.global("settings");
            let inner = b.index(s, x);
            let k = b.iter(inner);
            let v = b.str("on");
            b.store_index(inner, k, v);
        },
        // case1: for (k of list) list[k][x] = "on" with an attacker-chosen list: an element
        // can be "__proto__", so list[k] can be a shared prototype.
        &|b, x| {
            let list = b.method(x, "split", &[]);
            let k = b.iter(list);
            let inner = b.index(list, k);
            let v = b.str("on");
            b.store_index(inner, x, v);
        },
    ]);
    assert_eq!(fired(&r), vec!["src/settings:case1".to_string()]);
}
