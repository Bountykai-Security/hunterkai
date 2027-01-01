//! The libraries in use: the spec packs that model what the scan imports, and the web frameworks
//! without a model that its production code uses.
//!
//! A pack is in use when a module of the scan imports a module its `detect` list names. A web
//! framework without a model (`unmodelled_frameworks` rows, see
//! [`hunterkai_specs::unmodelled`]) is in use when code outside test scope
//!
//! * imports one of its modules, or a JavaScript module re-exports from one;
//! * loads one of them with an `import()` expression that names it (`import("m")`,
//!   `import(on ? "m" : "n")`);
//! * imports a package above one of them and reaches it by its dotted name (`import tornado`,
//!   then `tornado.web.Application`), as the API paths of the code's values show.
//!
//! A module of the scan that carries a library's name is not the library. An import that names a
//! framework without a model is not counted for a pack as well, and neither is the import of a
//! package the module uses for nothing but such a framework: the pack models another part of
//! the library.
//!
//! What is loaded by a name built at run time, or in Python by a name in a string, is not seen.

use std::collections::{BTreeMap, BTreeSet};

use rustc_hash::{FxHashMap, FxHashSet};

use hunterkai_core::ledger::FrameworkRow;
use hunterkai_core::{LangFamily, Span};
use hunterkai_ir::{Const, ExportTarget, Module, ValueKind};
use hunterkai_specs::unmodelled::{UnmodelledPackage, UsedPart};

use crate::facts::{Facts, NodeFacts};
use crate::paths::{PathId, PathTable};
use crate::program::Program;
use crate::resolve::{Env, Tables};
use crate::result::FrameworkDetected;

/// The kind of `unsupported` entry the JavaScript lowering writes for an `import()` expression.
const DYNAMIC_IMPORT: &str = "dynamic_import";

/// The packs in use, by name, and a coverage ledger row for each web framework without a model
/// that production code uses, by family and name (see the module docs). `facts` holds the
/// binding facts of every value of the program.
pub(crate) fn in_use(
    env: &Env<'_, '_>,
    t: &mut Tables,
    facts: &NodeFacts,
) -> (Vec<FrameworkDetected>, Vec<FrameworkRow>) {
    let prog = env.prog;
    let test_scope: FxHashSet<&str> = env
        .opts
        .test_code_files
        .iter()
        .chain(&env.opts.test_scope_files)
        .map(String::as_str)
        .collect();
    let mut unmodelled: BTreeSet<(LangFamily, &str)> = BTreeSet::new();
    let mut found: BTreeMap<String, (LangFamily, Vec<String>)> = BTreeMap::new();
    // The packs naming each imported module, looked up once per family and module.
    let mut packs_of: FxHashMap<(LangFamily, &str), Vec<&str>> = FxHashMap::default();
    for (mi, m) in prog.mods.iter().enumerate() {
        let mi = mi as u32;
        let Some(fam) = prog.fam[mi as usize] else {
            continue;
        };
        // The frameworks without a model this module uses, and what it uses of each package
        // above one, read once per package however often it is imported.
        let mut named: BTreeSet<&str> = BTreeSet::new();
        let mut uses: FxHashMap<&str, PackageUse<'_>> = FxHashMap::default();
        for imp in &m.imports {
            let member = imp.member.as_deref();
            let framework = env.specs.unmodelled_framework(fam, &imp.module, member);
            let package = env.specs.unmodelled_package(fam, &imp.module, member);
            let packs = packs_of
                .entry((fam, imp.module.as_str()))
                .or_insert_with(|| env.specs.packs_detected_by(fam, &imp.module));
            // A module no pack names detects nothing, whether or not it is a module of the
            // scan: it is not resolved (resolution only fills caches).
            if packs.is_empty() && framework.is_none() && package.is_none() {
                continue;
            }
            if !is_external(env, t, fam, &imp.module, mi) {
                continue;
            }
            if let Some(framework) = framework {
                named.insert(framework);
                continue;
            }
            if let Some(package) = package {
                let used = uses.entry(package.path.as_str()).or_insert_with(|| {
                    PackageUse::of(package, &t.paths, facts_of_module(prog, facts, mi))
                });
                named.extend(&used.frameworks);
                if !used.frameworks.is_empty() && !used.other_parts {
                    continue;
                }
            }
            for &pack in packs.iter() {
                let e = found
                    .entry(pack.to_string())
                    .or_insert_with(|| (fam, Vec::new()));
                if !e.1.iter().any(|m| *m == imp.module) {
                    e.1.push(imp.module.to_string());
                }
            }
        }
        if fam == LangFamily::Js {
            for (module, member) in loaded_without_binding(m) {
                if let Some(framework) = env.specs.unmodelled_framework(fam, module, member)
                    && is_external(env, t, fam, module, mi)
                {
                    named.insert(framework);
                }
            }
        }
        if !test_scope.contains(m.path.as_str()) {
            unmodelled.extend(named.into_iter().map(|framework| (fam, framework)));
        }
    }
    let detected = found
        .into_iter()
        .map(|(pack, (family, mut modules))| {
            modules.sort();
            modules.truncate(8);
            let models = env
                .specs
                .packs()
                .iter()
                .find(|p| p.pack == pack)
                .map(|p| p.models.clone())
                .unwrap_or_default();
            FrameworkDetected {
                pack,
                family,
                models,
                modules,
            }
        })
        .collect();
    let unmodelled = unmodelled
        .into_iter()
        .map(|(family, name)| FrameworkRow {
            name: name.to_string(),
            family,
            modelled: false,
        })
        .collect();
    (detected, unmodelled)
}

/// True when `module`, as module `importer` of family `fam` names it, is no module of the scan.
fn is_external(
    env: &Env<'_, '_>,
    t: &mut Tables,
    fam: LangFamily,
    module: &str,
    importer: u32,
) -> bool {
    match fam {
        LangFamily::Python => t.py_modules(env, module, importer).is_empty(),
        LangFamily::Js => t.js_modules(env, module, importer).is_none(),
    }
}

/// What the code of one module uses of a package that holds a web framework without a model.
#[derive(Default)]
struct PackageUse<'s> {
    /// The names of the frameworks it uses.
    frameworks: BTreeSet<&'s str>,
    /// It uses another part of the package.
    other_parts: bool,
}

impl<'s> PackageUse<'s> {
    /// Read from the API paths of the module's values, each distinct path once.
    fn of<'f>(
        package: &'s UnmodelledPackage,
        paths: &PathTable,
        values: impl Iterator<Item = &'f Facts>,
    ) -> PackageUse<'s> {
        let mut used = PackageUse::default();
        let mut seen: FxHashSet<PathId> = FxHashSet::default();
        for path in values.flat_map(|v| v.paths.iter().copied()) {
            if !seen.insert(path) {
                continue;
            }
            match package.used_by(paths.get(path)) {
                Some(UsedPart::Unmodelled(framework)) => {
                    used.frameworks.insert(framework);
                }
                Some(UsedPart::Other) => used.other_parts = true,
                None => {}
            }
        }
        used
    }
}

/// The facts of the values of module `m`, which are numbered one after the other.
fn facts_of_module<'f>(
    prog: &Program<'_>,
    facts: &'f NodeFacts,
    m: u32,
) -> impl Iterator<Item = &'f Facts> {
    let values = match prog.gfn(m, 0).and_then(|g| prog.fns.get(g as usize)) {
        Some(body) => {
            let start = body.vbase as usize;
            let functions = &prog.module(m).functions;
            start..start + functions.iter().map(|f| f.values.len()).sum::<usize>()
        }
        None => 0..0,
    };
    facts.range(values)
}

/// The modules a JavaScript module loads without binding a name to them, and the member taken:
/// those it re-exports from (`export { App } from "m"`, `export * from "m"`) and those its
/// `import()` expressions name.
fn loaded_without_binding(m: &Module) -> impl Iterator<Item = (&str, Option<&str>)> {
    let re_exported = m.exports.iter().filter_map(|e| match &e.target {
        ExportTarget::ReExport { module, member } => Some((module.as_str(), member.as_deref())),
        _ => None,
    });
    let imported = named_by_import_expressions(m);
    re_exported.chain(imported.into_iter().map(|module| (module, None)))
}

/// The string constants inside the `import()` expressions of a JavaScript module: the modules
/// they load, or may load.
///
/// The lowering lists such an expression as unsupported and gives it an unknown value, which
/// follows the values of its arguments: the values before it that lie inside its span.
fn named_by_import_expressions(m: &Module) -> Vec<&str> {
    let imports: FxHashSet<Span> = m
        .unsupported
        .iter()
        .filter(|u| u.kind == DYNAMIC_IMPORT)
        .map(|u| u.span)
        .collect();
    let mut out = Vec::new();
    if imports.is_empty() {
        return out;
    }
    for f in &m.functions {
        for (i, v) in f.values.iter().enumerate() {
            if !matches!(v.kind, ValueKind::Unknown { .. }) || !imports.contains(&v.span()) {
                continue;
            }
            let before = f.values[..i].iter().rev();
            for argument in before.take_while(|a| v.span().contains(&a.span())) {
                if let ValueKind::Const {
                    value: Const::Str(module),
                } = &argument.kind
                {
                    out.push(module.as_str());
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::testkit::{FnBuilder, ModuleBuilder, specs};
    use crate::{FlowOptions, analyze};
    use hunterkai_ir::{ImportKind, Unsupported, ValueId};

    /// A pack that models the client of `netlib` and lists web frameworks without a model.
    const PACK: &str = r#"
pack: t-netlib
family: python
version: 1
models: [netlib]
detect: [netlib]
unmodelled_frameworks:
  - {name: Netlib server, modules: [netlib.web.server, netlib.web.page]}
  - {name: Quill, modules: [quillweb.App]}
"#;

    /// What a scan of one Python module that runs `import netlib` and `import quillweb`, as the
    /// lowering records them, finds in use.
    fn in_use_by(code: impl FnOnce(&mut FnBuilder<'_>)) -> (Vec<String>, Vec<String>) {
        let mut m = ModuleBuilder::python("app/main.py");
        for package in ["netlib", "netlib", "quillweb"] {
            m.import(ImportKind::Module, package, package, None);
        }
        let serve = m.func("serve", &[]);
        code(&mut m.f(serve));
        let r = analyze(&[m.build()], &specs(&[PACK]), &FlowOptions::default());
        (
            r.unmodelled_frameworks
                .into_iter()
                .map(|f| f.name)
                .collect(),
            r.frameworks.into_iter().map(|f| f.pack).collect(),
        )
    }

    /// The value of a dotted name read in a function.
    fn dotted(b: &mut FnBuilder<'_>, name: &str) -> ValueId {
        let mut parts = name.split('.');
        let first = b.global(parts.next().unwrap());
        parts.fold(first, |base, part| b.field(base, part))
    }

    #[test]
    fn the_code_says_which_part_of_a_package_is_in_use() {
        let one = |name: &'static str| {
            in_use_by(|b| {
                let callee = dotted(b, name);
                b.call(callee, &[]);
            })
        };
        let names = |list: &[&str]| -> Vec<String> { list.iter().map(|n| n.to_string()).collect() };
        // The framework alone: the pack models a part of the library this code does not use.
        for code in ["netlib.web.server.Site", "netlib.web.page.Page.render"] {
            assert_eq!(one(code), (names(&["Netlib server"]), names(&[])), "{code}");
        }
        assert_eq!(
            one("quillweb.App"),
            (names(&["Quill"]), names(&["t-netlib"]))
        );
        // Another part, no part, and a package on the way to one: the import counts as before.
        for code in [
            "netlib.connect",
            "print",
            "netlib.web",
            "netlib.web.client.get",
        ] {
            assert_eq!(one(code), (names(&[]), names(&["t-netlib"])), "{code}");
        }
        // Both halves of the library, and two frameworks, in one module.
        let used = in_use_by(|b| {
            let site = dotted(b, "netlib.web.server.Site");
            let session = dotted(b, "netlib.connect");
            let app = dotted(b, "quillweb.App");
            b.call(site, &[]);
            b.call(session, &[app]);
        });
        assert_eq!(
            used,
            (names(&["Netlib server", "Quill"]), names(&["t-netlib"]))
        );
    }

    #[test]
    fn import_expressions_name_the_constants_inside_them() {
        let mut m = ModuleBuilder::js("src/app.js");
        let load = m.func("load", &["name"]);
        let mut imports = Vec::new();
        {
            let mut b = m.f(load);
            // `import(<arguments>)`: the values of the arguments, then the expression's own.
            let mut import = |b: &mut FnBuilder<'_>, first: ValueId| {
                let v = b.unknown("dynamic import");
                b.span_from(v, first);
                imports.push(v);
            };
            let literal = b.str("koa");
            import(&mut b, literal);
            let after = b.str("not an argument");
            let (on, off) = (b.str("hono"), b.str("fastify"));
            let chosen = b.select(&[on, off]);
            b.span_from(chosen, on);
            import(&mut b, on);
            let name = b.param(0);
            let other = b.field(name, "module");
            import(&mut b, other);
            // An unknown value that is no import, after a constant.
            let word = b.str("elysia");
            let sent = b.unknown("generator input");
            b.span_from(sent, word);
            b.call(after, &[]);
        }
        let mut module = m.build();
        assert!(named_by_import_expressions(&module).is_empty());
        let values = &module.functions[load as usize].values;
        module.unsupported = imports
            .iter()
            .map(|&v| Unsupported {
                kind: DYNAMIC_IMPORT.into(),
                span: values[v as usize].span(),
            })
            .collect();
        let mut names = named_by_import_expressions(&module);
        names.sort_unstable();
        assert_eq!(names, ["fastify", "hono", "koa"]);
    }
}
