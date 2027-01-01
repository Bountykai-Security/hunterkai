//! Uploads into served directories: a write fires only when its path provably lies under a
//! served root of the scan and the file name ends in client data.

use hunterkai_core::{BlockingCause, VulnClass};
use hunterkai_flow::FlowResult;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, lit, run, specs, val};
use hunterkai_ir::{OpKind, ValueId};
use hunterkai_specs::SpecSet;

use crate::common::*;

/// Made-up names: `webfs.write(path)` writes a file, `webfw.serve(dir)` serves a directory,
/// `pathx.join` / `pathx.resolve` / `pathx.dirname` build paths, `pathx.Path(p)` is a path
/// object whose `/` joins, whose `parent` is its directory and whose `child(...)` joins, `here`
/// is the module's directory, `webfw.App.public_dir` is a served directory value,
/// `uploads.store` hands a name callback a typed `cb` (and a directory function its own `cb`),
/// and `public/` is served when the scan imports `pages`.
const PACK: &str = r#"
pack: t-served
family: js
version: 1
types:
  - id: t.served.app
    path: webfw.App()
    type: webfw.App
  - id: t.served.path-object
    paths: ["pathx.Path()", "pathx.Path.{child(),parent}"]
    type: pathx.Path
callbacks:
  - id: t.served.store
    path: uploads.store
    callbacks: [name]
    params:
      - index: 1
        type: uploads.NameCallback
sources:
  - id: t.served.input
    path: webfw.input()
propagators:
  - id: t.served.path
    path: "pathx.{join,resolve,dirname}"
    from: ["*"]
path_bases:
  - id: t.served.here
    paths: [here]
    base: module-directory
  - id: t.served.cwd
    paths: ["proc.cwd()"]
    base: working-directory
path_builders:
  - id: t.served.join
    paths: [pathx.join]
    op: join
  - id: t.served.resolve
    paths: [pathx.resolve]
    op: resolve
  - id: t.served.dirname
    paths: [pathx.dirname]
    op: dirname
  - id: t.served.path-new
    paths: [pathx.Path]
    op: resolve
  - id: t.served.path-child
    paths: [pathx.Path.child]
    form: method
    op: join
  - id: t.served.path-parent
    paths: [pathx.Path.parent]
    form: property
    op: dirname
  - id: t.served.path-slash
    paths: [pathx.Path]
    form: operator
    op: resolve
served_roots:
  - id: t.served.serve
    calls: [webfw.serve]
  - id: t.served.public-dir
    values: [webfw.App.public_dir]
  - id: t.served.pages-public
    directory: public
    when_imported: [pages]
    heuristic: true
sinks:
  - id: t.served.write
    path: webfs.write
    class: file-upload
    args: [0]
    position: file-path
    served: {}
    fix_note: upload-validate
  - id: t.served.name
    path: uploads.NameCallback
    class: file-upload
    args: [0]
    position: file-path
    served:
      directory: {arg: 0, field: dir}
      directory_callback: {param: 0, arg: 0}
    fix_note: upload-validate
"#;

fn pack() -> SpecSet {
    specs(&[PACK])
}

/// `pathx.join(parts...)`.
fn join(b: &mut FnBuilder<'_>, parts: &[ValueId]) -> ValueId {
    let p = b.global("pathx");
    b.method(p, "join", parts)
}

/// `webfw.input()`: client data.
fn input(b: &mut FnBuilder<'_>) -> ValueId {
    let w = b.global("webfw");
    b.method(w, "input", &[])
}

/// `webfw.serve(dir)` in the module body.
fn serve(b: &mut FnBuilder<'_>, dir: ValueId) {
    let w = b.global("webfw");
    b.method(w, "serve", &[dir]);
}

/// `webfs.write(path)`.
fn write(b: &mut FnBuilder<'_>, path: ValueId) {
    let fs = b.global("webfs");
    b.method(fs, "write", &[path]);
}

/// A module `src/app.js` that serves `here/public` and writes `path(b)` in a handler.
fn served_app(path: &dyn Fn(&mut FnBuilder<'_>) -> ValueId) -> FlowResult {
    let mut m = ModuleBuilder::js("src/app.js");
    {
        let mut b = m.body();
        let here = b.global("here");
        let public = b.str("public");
        let dir = join(&mut b, &[here, public]);
        serve(&mut b, dir);
    }
    let f = m.func("handler", &[]);
    {
        let mut b = m.f(f);
        let p = path(&mut b);
        write(&mut b, p);
    }
    run(vec![m.build()], &pack())
}

#[test]
fn a_client_name_under_a_served_root_fires_with_its_rules() {
    let r = served_app(&|b| {
        let here = b.global("here");
        let dir = b.str("public/files");
        let name = input(b);
        join(b, &[here, dir, name])
    });
    let c = only(&r, VulnClass::FileUpload);
    assert_eq!(c.sink_atom, "t.served.write");
    assert_eq!(c.blocking_cause, None);
    let ids = atom_ids(&c);
    for id in ["t.served.serve", "t.served.join", "t.served.here"] {
        assert!(ids.contains(&id.to_string()), "{id} in {ids:?}");
    }
}

#[test]
fn a_write_outside_every_served_root_is_no_sink() {
    let r = served_app(&|b| {
        let here = b.global("here");
        let dir = b.str("private");
        let name = input(b);
        join(b, &[here, dir, name])
    });
    assert_none(&r);
    // A directory merely called `public` that nothing serves is not served either.
    let mut m = ModuleBuilder::js("src/app.js");
    let f = m.func("handler", &[]);
    {
        let mut b = m.f(f);
        let dir = b.str("/srv/public");
        let name = input(&mut b);
        let p = join(&mut b, &[dir, name]);
        write(&mut b, p);
    }
    assert_none(&run(vec![m.build()], &pack()));
}

#[test]
fn a_server_chosen_extension_or_a_client_directory_does_not_fire() {
    // `public/<client>.png`: the server chose the extension.
    let r = served_app(&|b| {
        let here = b.global("here");
        let dir = b.str("public");
        let name = input(b);
        let file = b.concat(&[val(name), lit(".png")]);
        join(b, &[here, dir, file])
    });
    assert_none(&r);
    // `public/<client>/avatar.png`: the client chose a directory, not the name.
    let r = served_app(&|b| {
        let here = b.global("here");
        let dir = b.str("public");
        let user = input(b);
        let file = b.str("avatar.png");
        join(b, &[here, dir, user, file])
    });
    assert_none(&r);
    // Writing the served directory itself, with nothing after it, is not a file under it.
    let r = served_app(&|b| {
        let here = b.global("here");
        let dir = b.str("public");
        join(b, &[here, dir])
    });
    assert_none(&r);
}

#[test]
fn text_built_in_place_and_dot_segments_are_followed() {
    // `here + "/../src/public/" + name`: `src/..` cancels out.
    let r = served_app(&|b| {
        let here = b.global("here");
        let name = input(b);
        b.concat(&[val(here), lit("/../src/public/"), val(name)])
    });
    assert_eq!(of_class(&r, VulnClass::FileUpload).len(), 1);
    // `pathx.dirname(here)` is the repository root: `public` there is not `src/public`.
    let r = served_app(&|b| {
        let here = b.global("here");
        let up = b.global("pathx");
        let root = b.method(up, "dirname", &[here]);
        let dir = b.str("public");
        let name = input(b);
        join(b, &[root, dir, name])
    });
    assert_none(&r);
}

#[test]
fn every_branch_of_a_merged_directory_is_an_alternative() {
    let r = served_app(&|b| {
        let here = b.global("here");
        let a = b.str("private");
        let served = b.str("public");
        let dir = b.phi(&[a, served]);
        let name = input(b);
        join(b, &[here, dir, name])
    });
    assert_eq!(of_class(&r, VulnClass::FileUpload).len(), 1);
}

#[test]
fn a_directory_of_unknown_origin_is_never_served() {
    let mut m = ModuleBuilder::js("src/app.js");
    {
        let mut b = m.body();
        let here = b.global("here");
        let public = b.str("public");
        let dir = join(&mut b, &[here, public]);
        serve(&mut b, dir);
    }
    let f = m.func("store", &["dir"]);
    {
        let mut b = m.f(f);
        let dir = b.param(0);
        let name = input(&mut b);
        let p = join(&mut b, &[dir, name]);
        write(&mut b, p);
    }
    assert_none(&run(vec![m.build()], &pack()));
}

#[test]
fn resolve_restarts_at_an_absolute_segment() {
    let r = served_app(&|b| {
        let here = b.global("here");
        let dir = b.str("/srv/elsewhere");
        let name = input(b);
        let p = b.global("pathx");
        let public = b.str("public");
        b.method(p, "resolve", &[here, public, dir, name])
    });
    assert_none(&r);
}

#[test]
fn a_served_directory_value_is_a_root() {
    let mut m = ModuleBuilder::js("src/app.js");
    let f = m.func("handler", &[]);
    {
        let mut b = m.f(f);
        let w = b.global("webfw");
        let app = b.method(w, "App", &[]);
        let dir = b.field(app, "public_dir");
        let name = input(&mut b);
        let p = join(&mut b, &[dir, name]);
        write(&mut b, p);
    }
    let r = run(vec![m.build()], &pack());
    let c = only(&r, VulnClass::FileUpload);
    assert!(atom_ids(&c).contains(&"t.served.public-dir".to_string()));
}

/// A module writing `proc.cwd()/public/<client>`, importing `pages` or not.
fn project_dir_write(import_pages: bool) -> FlowResult {
    let mut m = ModuleBuilder::js("src/route.js");
    if import_pages {
        m.import_default("pages", "pages");
    }
    let f = m.func("handler", &[]);
    {
        let mut b = m.f(f);
        let proc_ = b.global("proc");
        let cwd = b.method(proc_, "cwd", &[]);
        let dir = b.str("public");
        let name = input(&mut b);
        let p = join(&mut b, &[cwd, dir, name]);
        write(&mut b, p);
    }
    run(vec![m.build()], &pack())
}

#[test]
fn a_heuristic_project_directory_keeps_its_findings_plausible() {
    let c = only(&project_dir_write(true), VulnClass::FileUpload);
    assert_eq!(c.blocking_cause, Some(BlockingCause::HeuristicSink));
    assert!(atom_ids(&c).contains(&"t.served.pages-public".to_string()));
    // Without the framework's import, the directory is not served.
    assert_none(&project_dir_write(false));
}

#[test]
fn a_name_callback_writes_into_the_directory_of_its_registration() {
    let mut m = ModuleBuilder::js("src/app.js");
    let body = 0;
    let (cbf, cbv) = m.arrow(body, &["file", "cb"]);
    {
        let mut b = m.f(cbf);
        let cb = b.param(1);
        let name = input(&mut b);
        b.call(cb, &[name]);
    }
    let (safe_f, safe_v) = m.arrow(body, &["file", "cb"]);
    {
        let mut b = m.f(safe_f);
        let cb = b.param(1);
        let name = input(&mut b);
        let fixed = b.concat(&[val(name), lit(".bin")]);
        b.call(cb, &[fixed]);
    }
    {
        let mut b = m.body();
        let here = b.global("here");
        let public = b.str("public");
        let root = join(&mut b, &[here, public]);
        serve(&mut b, root);
        let uploads = b.global("uploads");
        for cbv in [cbv, safe_v] {
            let sub = b.str("public/avatars");
            let dir = join(&mut b, &[here, sub]);
            let opts = b.obj(&[("dir", dir), ("name", cbv)]);
            b.method(uploads, "store", &[opts]);
        }
    }
    let r = run(vec![m.build()], &pack());
    let c = only(&r, VulnClass::FileUpload);
    assert_eq!(c.sink_atom, "t.served.name");
}

#[test]
fn long_path_chains_stay_within_the_step_budget() {
    let r = served_app(&|b| {
        let here = b.global("here");
        let public = b.str("public");
        let mut cur = join(b, &[here, public]);
        for _ in 0..600 {
            let seg = b.str("d");
            let a = join(b, &[cur, seg]);
            let other = b.str("x");
            let alt = join(b, &[cur, other]);
            cur = b.phi(&[a, alt]);
        }
        let name = input(b);
        join(b, &[cur, name])
    });
    // The evaluation gives up rather than guessing, and says so.
    assert!(of_class(&r, VulnClass::FileUpload).is_empty());
    assert!(
        r.capped.iter().any(|c| c.stage == "served-paths"),
        "{:?}",
        r.capped
    );
}

/// `pathx.Path(here)`.
fn path_object(b: &mut FnBuilder<'_>) -> ValueId {
    let here = b.global("here");
    let p = b.global("pathx");
    b.method(p, "Path", &[here])
}

#[test]
fn path_objects_join_with_an_operator_a_method_and_a_parent() {
    // `pathx.Path(here) / "public" / name`.
    let r = served_app(&|b| {
        let base = path_object(b);
        let public = b.str("public");
        let dir = b.op(OpKind::Arith, &[base, public]);
        let name = input(b);
        b.op(OpKind::Arith, &[dir, name])
    });
    let c = only(&r, VulnClass::FileUpload);
    let ids = atom_ids(&c);
    for id in ["t.served.path-slash", "t.served.path-new", "t.served.here"] {
        assert!(ids.contains(&id.to_string()), "{id} in {ids:?}");
    }
    // `pathx.Path(here).child("public", name)`.
    let r = served_app(&|b| {
        let base = path_object(b);
        let public = b.str("public");
        let name = input(b);
        b.method(base, "child", &[public, name])
    });
    assert_eq!(of_class(&r, VulnClass::FileUpload).len(), 1);
    // `pathx.Path(here).parent / "src" / "public" / name`: `here` is `src`.
    let r = served_app(&|b| {
        let base = path_object(b);
        let parent = b.field(base, "parent");
        let src = b.str("src");
        let a = b.op(OpKind::Arith, &[parent, src]);
        let public = b.str("public");
        let dir = b.op(OpKind::Arith, &[a, public]);
        let name = input(b);
        b.op(OpKind::Arith, &[dir, name])
    });
    let c = only(&r, VulnClass::FileUpload);
    assert!(atom_ids(&c).contains(&"t.served.path-parent".to_string()));
    // A directory beside the served one, and arithmetic on values that are no paths.
    let r = served_app(&|b| {
        let base = path_object(b);
        let private = b.str("private");
        let dir = b.op(OpKind::Arith, &[base, private]);
        let name = input(b);
        b.op(OpKind::Arith, &[dir, name])
    });
    assert_none(&r);
    let r = served_app(&|b| {
        let here = b.global("here");
        let name = input(b);
        b.op(OpKind::Arith, &[here, name])
    });
    assert_none(&r);
}

/// A module that serves `here/public` and has `store(dir)` write `dir/<client>`; the body
/// calls `store` with each of `dirs` (paths under `here`).
fn helper_app(dirs: &[&str]) -> FlowResult {
    let mut m = ModuleBuilder::js("src/app.js");
    let f = m.func("store", &["dir"]);
    {
        let mut b = m.f(f);
        let dir = b.param(0);
        let name = input(&mut b);
        let p = join(&mut b, &[dir, name]);
        write(&mut b, p);
    }
    {
        let mut b = m.body();
        let here = b.global("here");
        let public = b.str("public");
        let root = join(&mut b, &[here, public]);
        serve(&mut b, root);
        for d in dirs {
            let sub = b.str(d);
            let dir = join(&mut b, &[here, sub]);
            let store = b.global("store");
            b.call(store, &[dir]);
        }
    }
    run(vec![m.build()], &pack())
}

#[test]
fn a_directory_parameter_is_each_value_its_callers_pass() {
    let c = only(&helper_app(&["public/avatars"]), VulnClass::FileUpload);
    assert_eq!(c.sink_atom, "t.served.write");
    // One caller of two passes a served directory: that alternative is enough.
    assert_eq!(
        of_class(
            &helper_app(&["private", "public/avatars"]),
            VulnClass::FileUpload
        )
        .len(),
        1
    );
    // Callers that pass only directories nothing serves.
    assert_none(&helper_app(&["private", "cache"]));
}

#[test]
fn a_directory_function_hands_its_directory_to_its_callback() {
    // `uploads.store({ dir: (cb) => cb(here + "/<sub>"), name: (file, cb) => cb(<client>) })`.
    let build = |sub: &str| {
        let mut m = ModuleBuilder::js("src/app.js");
        let body = 0;
        let (dirf, dirv) = m.arrow(body, &["cb"]);
        {
            let mut b = m.f(dirf);
            let cb = b.param(0);
            let here = b.global("here");
            let s = b.str(sub);
            let dir = join(&mut b, &[here, s]);
            b.call(cb, &[dir]);
        }
        let (namef, namev) = m.arrow(body, &["file", "cb"]);
        {
            let mut b = m.f(namef);
            let cb = b.param(1);
            let name = input(&mut b);
            b.call(cb, &[name]);
        }
        {
            let mut b = m.body();
            let here = b.global("here");
            let public = b.str("public");
            let root = join(&mut b, &[here, public]);
            serve(&mut b, root);
            let uploads = b.global("uploads");
            let opts = b.obj(&[("dir", dirv), ("name", namev)]);
            b.method(uploads, "store", &[opts]);
        }
        run(vec![m.build()], &pack())
    };
    let c = only(&build("public/avatars"), VulnClass::FileUpload);
    assert_eq!(c.sink_atom, "t.served.name");
    assert_none(&build("private"));
}

/// A module that serves `here/public` and has `store(name)` write `here/public/<name>`; the
/// body calls `store` once with each value one of `names` builds.
fn name_helper_app(names: &[&dyn Fn(&mut FnBuilder<'_>) -> ValueId]) -> FlowResult {
    let mut m = ModuleBuilder::js("src/app.js");
    let f = m.func("store", &["name"]);
    {
        let mut b = m.f(f);
        let name = b.param(0);
        let here = b.global("here");
        let public = b.str("public");
        let p = join(&mut b, &[here, public, name]);
        write(&mut b, p);
    }
    {
        let mut b = m.body();
        let here = b.global("here");
        let public = b.str("public");
        let root = join(&mut b, &[here, public]);
        serve(&mut b, root);
        for name in names {
            let v = name(&mut b);
            let store = b.global("store");
            b.call(store, &[v]);
        }
    }
    run(vec![m.build()], &pack())
}

#[test]
fn a_name_parameter_keeps_its_client_value_beside_a_literal_caller() {
    let client = |b: &mut FnBuilder<'_>| input(b);
    let fixed = |b: &mut FnBuilder<'_>| b.str("default.png");
    let c = only(&name_helper_app(&[&client]), VulnClass::FileUpload);
    assert_eq!(c.sink_atom, "t.served.write");
    // One caller passes a literal name, another the client's: the literal path does not hide
    // the client's name.
    let c = only(&name_helper_app(&[&client, &fixed]), VulnClass::FileUpload);
    assert_eq!(c.sink_atom, "t.served.write");
    let c = only(&name_helper_app(&[&fixed, &client]), VulnClass::FileUpload);
    assert_eq!(c.sink_atom, "t.served.write");
    // Only literal names: the server chose every name.
    assert_none(&name_helper_app(&[&fixed]));
}

#[test]
fn a_merged_name_keeps_its_client_alternative() {
    // `pathx.join(here, "public", name || "upload.bin")`.
    let r = served_app(&|b| {
        let here = b.global("here");
        let public = b.str("public");
        let name = input(b);
        let fallback = b.str("upload.bin");
        let merged = b.select(&[name, fallback]);
        join(b, &[here, public, merged])
    });
    assert_eq!(of_class(&r, VulnClass::FileUpload).len(), 1);
    // The same through a caller: `store(name || "upload.bin")`.
    let merged = |b: &mut FnBuilder<'_>| {
        let name = input(b);
        let fallback = b.str("upload.bin");
        b.select(&[name, fallback])
    };
    let c = only(&name_helper_app(&[&merged]), VulnClass::FileUpload);
    assert_eq!(c.sink_atom, "t.served.write");
    // Two literal names merged: nothing the client chose.
    let r = served_app(&|b| {
        let here = b.global("here");
        let public = b.str("public");
        let a = b.str("a.png");
        let z = b.str("b.png");
        let merged = b.select(&[a, z]);
        join(b, &[here, public, merged])
    });
    assert_none(&r);
}

#[test]
fn a_name_parameter_also_reached_by_a_method_name_keeps_its_value() {
    // `class Store { save(name) { webfs.write(pathx.join(here, "public", name)) } }`, called
    // as `new Store().save("default.png")` and, matched by the method name only, as
    // `handler(dep) { dep.save(webfw.input()) }`: the resolved literal is not every value.
    let mut m = ModuleBuilder::js("src/app.js");
    let store = m.class("Store", &[]);
    let save = m.method(store, "save", &["name"]);
    {
        let mut b = m.f(save);
        let name = b.param(0);
        let here = b.global("here");
        let public = b.str("public");
        let p = join(&mut b, &[here, public, name]);
        write(&mut b, p);
    }
    let f = m.func("handler", &["dep"]);
    {
        let mut b = m.f(f);
        let dep = b.param(0);
        let name = input(&mut b);
        b.method(dep, "save", &[name]);
    }
    {
        let mut b = m.body();
        let here = b.global("here");
        let public = b.str("public");
        let root = join(&mut b, &[here, public]);
        serve(&mut b, root);
        let cls = b.class_value(store);
        let obj = b.new_obj(cls, &[]);
        let fixed = b.str("default.png");
        b.method(obj, "save", &[fixed]);
    }
    let c = only(&run(vec![m.build()], &pack()), VulnClass::FileUpload);
    assert_eq!(c.sink_atom, "t.served.write");
}

/// Whether the row `<stage>:<bound>` was written.
fn has_row(r: &FlowResult, stage: &str, bound: &str) -> bool {
    r.capped
        .iter()
        .any(|c| c.stage == stage && c.bound == bound)
}

#[test]
fn a_path_nested_deeper_than_is_followed_writes_the_row_of_a_cut() {
    // `join(join(join(here, "public"), "d"), ... name)`: past the bound the path is not known,
    // so the write is left out, and the row says that results may be missing.
    let nested = |joins: usize| {
        served_app(&|b| {
            let here = b.global("here");
            let public = b.str("public");
            let mut dir = join(b, &[here, public]);
            for _ in 0..joins {
                let d = b.str("d");
                dir = join(b, &[dir, d]);
            }
            let name = input(b);
            join(b, &[dir, name])
        })
    };
    let within = nested(2);
    only(&within, VulnClass::FileUpload);
    assert!(!has_row(&within, "served-paths", "max_path_depth"));
    let over = nested(20);
    assert_none(&over);
    assert!(
        has_row(&over, "served-paths", "max_path_depth"),
        "{:?}",
        over.capped
    );
    assert!(!has_row(&over, "coarser:served-paths", "max_path_depth"));
}

#[test]
fn a_directory_whose_constant_text_is_too_far_away_writes_the_row_of_a_cut() {
    // `here + "/" + DIR + "/" + name`, where `DIR` is `public` behind branch merges.
    let merged = |merges: usize| {
        served_app(&|b| {
            let here = b.global("here");
            let mut dir = b.str("public");
            for _ in 0..merges {
                dir = b.phi(&[dir]);
            }
            let name = input(b);
            b.concat(&[val(here), lit("/"), val(dir), lit("/"), val(name)])
        })
    };
    let within = merged(3);
    only(&within, VulnClass::FileUpload);
    assert!(!has_row(&within, "constants", "max_constant_depth"));
    let over = merged(10);
    assert_none(&over);
    assert!(
        has_row(&over, "constants", "max_constant_depth"),
        "{:?}",
        over.capped
    );
    // The same directory as `DIR = "pub" + "lic" + ""...`, one string built inside another.
    let built = |nested: usize| {
        served_app(&|b| {
            let here = b.global("here");
            let mut dir = b.concat(&[lit("public")]);
            for _ in 0..nested {
                dir = b.concat(&[val(dir), lit("")]);
            }
            let name = input(b);
            b.concat(&[val(here), lit("/"), val(dir), lit("/"), val(name)])
        })
    };
    let within = built(9);
    only(&within, VulnClass::FileUpload);
    assert!(!has_row(&within, "served-paths", "max_text_nesting"));
    let over = built(20);
    assert_none(&over);
    assert!(
        has_row(&over, "served-paths", "max_text_nesting"),
        "{:?}",
        over.capped
    );
}

#[test]
fn a_file_name_past_the_text_budget_is_one_piece_of_the_path() {
    // A name built from 5,000 copies of client data: not taken apart, still the end of the path.
    let r = served_app(&|b| {
        let here = b.global("here");
        let public = b.str("public");
        let i = input(b);
        let name = b.concat(&vec![val(i); 5_000]);
        join(b, &[here, public, name])
    });
    only(&r, VulnClass::FileUpload);
    assert!(
        has_row(&r, "served-paths", "max_text_parts"),
        "{:?}",
        r.capped
    );
}

#[test]
fn a_directory_past_the_text_budget_writes_the_row_of_a_cut() {
    // `here + "/" + DIR + "/" + name`, where `DIR` is `public` and many empty texts, or a long
    // way to write it: past the budget the directory is not known, so the write is left out.
    let written = |dir: &dyn Fn(&mut FnBuilder<'_>) -> ValueId| {
        served_app(&|b| {
            let here = b.global("here");
            let dir = dir(b);
            let name = input(b);
            b.concat(&[val(here), lit("/"), val(dir), lit("/"), val(name)])
        })
    };
    let of_parts = |empty: usize| {
        written(&|b| {
            let mut parts = vec![lit("public")];
            parts.extend(vec![lit(""); empty]);
            b.concat(&parts)
        })
    };
    let within = of_parts(1_000);
    only(&within, VulnClass::FileUpload);
    assert!(!within.is_capped(), "{:?}", within.capped);
    let over = of_parts(5_000);
    assert_none(&over);
    assert!(
        has_row(&over, "served-paths", "max_text_parts"),
        "{:?}",
        over.capped
    );
    let of_bytes = |dots: usize| written(&|b| b.str(&format!("public{}", "/.".repeat(dots))));
    let within = of_bytes(1_000);
    only(&within, VulnClass::FileUpload);
    assert!(!within.is_capped(), "{:?}", within.capped);
    let over = of_bytes(40_000);
    assert_none(&over);
    assert!(
        has_row(&over, "served-paths", "max_text_bytes"),
        "{:?}",
        over.capped
    );
}

#[test]
fn the_first_served_roots_are_kept_and_the_others_counted() {
    // 600 directories, the first ones served twice and the last one again and again, and a write
    // under the first and the last.
    let run_with = |name: &str| {
        let mut m = ModuleBuilder::js("src/app.js");
        {
            let mut b = m.body();
            let again = std::iter::repeat_n(599, 2000);
            for i in (0..600).chain(0..50).chain(again) {
                let dir = b.str(&format!("dir{i:03}"));
                serve(&mut b, dir);
            }
        }
        let f = m.func("upload", &[]);
        {
            let mut b = m.f(f);
            let i = input(&mut b);
            let path = b.concat(&[lit(&format!("{name}/")), val(i)]);
            write(&mut b, path);
        }
        run(vec![m.build()], &pack())
    };
    let row = |r: &FlowResult| {
        r.capped
            .iter()
            .find(|c| c.stage == "served-paths" && c.bound == "max_served_roots")
            .map(|c| c.hits)
    };
    let first = run_with("dir000");
    only(&first, VulnClass::FileUpload);
    assert_eq!(row(&first), Some(600 - 256));
    let last = run_with("dir599");
    assert_none(&last);
    assert_eq!(row(&last), Some(600 - 256));
}
