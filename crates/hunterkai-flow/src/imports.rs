//! Which modules of a scan import which: every import and re-export resolved the way the binder
//! resolves it, without the rest of the analysis.
//!
//! The engine uses this to find test, fixture and example code that production code imports,
//! since a path under `tests/` must not hide code the application runs.

use rustc_hash::FxHashMap;

use hunterkai_core::LangFamily;
use hunterkai_ir::{ExportTarget, ImportKind, Module, Text};
use hunterkai_specs::SpecSet;

use crate::bounds::HitLog;
use crate::options::FlowOptions;
use crate::program::Program;
use crate::resolve::{Env, Tables};

/// For each module of `modules` (by index), the modules of the scan it imports or re-exports
/// from, as sorted indices into `modules` without duplicates.
///
/// A Python import also reaches the packages that hold the imported module (`a/__init__.py` and
/// `a/b/__init__.py` for `a.b.c`), since importing a module runs them. Modules the analysis
/// leaves out at its size bound import nothing here. Specifiers that name no module of the scan
/// (libraries) are not listed.
pub fn module_imports(modules: &[Module], specs: &SpecSet, opts: &FlowOptions) -> Vec<Vec<usize>> {
    let prog = Program::with_bounds(modules, &opts.bounds);
    // The bounds these resolutions reach are those the analysis reaches when it resolves the
    // same imports, and it reports them.
    let hits = HitLog::default();
    let env = Env {
        prog: &prog,
        specs,
        opts,
        hits: &hits,
    };
    let mut t = Tables::new(&env);
    // Program order (by path) back to the caller's order.
    let caller_index: FxHashMap<*const Module, usize> = modules
        .iter()
        .enumerate()
        .map(|(i, m)| (std::ptr::from_ref(m), i))
        .collect();
    let index_of = |m: u32| -> Option<usize> {
        prog.mods
            .get(m as usize)
            .and_then(|md| caller_index.get(&std::ptr::from_ref(*md)))
            .copied()
    };
    let mut out: Vec<Vec<usize>> = vec![Vec::new(); modules.len()];
    for (mi, targets) in program_imports(&env, &mut t).into_iter().enumerate() {
        let Some(from) = index_of(mi as u32) else {
            continue;
        };
        let mut found: Vec<usize> = targets.into_iter().filter_map(index_of).collect();
        found.sort_unstable();
        found.dedup();
        if let Some(slot) = out.get_mut(from) {
            *slot = found;
        }
    }
    out
}

/// For each module of the program (by program index), the modules of the program it imports
/// or re-exports from, sorted, without duplicates and without itself. See [`module_imports`].
pub(crate) fn program_imports(env: &Env<'_, '_>, t: &mut Tables) -> Vec<Vec<u32>> {
    resolve_imports(env, t).targets
}

/// What the imports of each module of the program (by program index) lead to.
pub(crate) struct ResolvedImports {
    /// The modules of the program ([`program_imports`]).
    pub targets: Vec<Vec<u32>>,
    /// The names of the imports and re-exports that lead to none, sorted, without duplicates.
    pub unresolved: Vec<Vec<Text>>,
}

/// [`program_imports`], with the names that lead to no module of the program.
pub(crate) fn resolve_imports(env: &Env<'_, '_>, t: &mut Tables) -> ResolvedImports {
    let prog = env.prog;
    let mut out: Vec<Vec<u32>> = vec![Vec::new(); prog.mods.len()];
    let mut unresolved: Vec<Vec<Text>> = vec![Vec::new(); prog.mods.len()];
    for (mi, md) in prog.mods.iter().enumerate() {
        let m = mi as u32;
        let mut targets: Vec<u32> = Vec::new();
        let mut missing: Vec<Text> = Vec::new();
        match prog.fam[mi] {
            Some(LangFamily::Python) => {
                for import in &md.imports {
                    let before = targets.len();
                    targets.extend(t.py_package(env, &import.module, m));
                    if import.kind == ImportKind::Member
                        && let Some(member) = &import.member
                    {
                        // `from pkg import submodule` imports the submodule.
                        targets.extend(t.py_submodules(env, &import.module, member, m));
                    }
                    if targets.len() == before {
                        missing.push(import.module.clone());
                    }
                }
                // Importing `a.b.c` runs the packages `a` and `a.b` first.
                let mut packages: Vec<u32> = Vec::new();
                for &target in &targets {
                    let name = prog.module(target).module_name.as_str();
                    let mut prefix = name;
                    while let Some((parent, _)) = prefix.rsplit_once('.') {
                        packages.extend(t.py_module_exact(parent).unwrap_or_default());
                        prefix = parent;
                    }
                }
                targets.extend(packages);
            }
            Some(LangFamily::Js) => {
                let specifiers =
                    md.imports
                        .iter()
                        .map(|i| &i.module)
                        .chain(md.exports.iter().filter_map(|e| match &e.target {
                            ExportTarget::ReExport { module, .. } => Some(module),
                            _ => None,
                        }));
                for spec in specifiers {
                    let found = t.js_modules(env, spec, m).unwrap_or_default();
                    if found.is_empty() {
                        missing.push(spec.clone());
                    }
                    targets.extend(found);
                }
            }
            None => {}
        }
        targets.retain(|&target| target != m);
        targets.sort_unstable();
        targets.dedup();
        out[mi] = targets;
        missing.sort_unstable();
        missing.dedup();
        unresolved[mi] = missing;
    }
    ResolvedImports {
        targets: out,
        unresolved,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::testkit::ModuleBuilder;
    use hunterkai_core::Lang;

    fn imports_of(modules: &[Module]) -> Vec<Vec<&str>> {
        let specs = SpecSet::new(Vec::new()).unwrap();
        module_imports(modules, &specs, &FlowOptions::default())
            .into_iter()
            .map(|targets| {
                targets
                    .into_iter()
                    .map(|i| modules[i].path.as_str())
                    .collect()
            })
            .collect()
    }

    #[test]
    fn python_imports_reach_the_module_and_its_packages() {
        let mut app = ModuleBuilder::python("app/storage.py");
        app.import_from("tests.support", "make_client");
        app.import_module("json");
        let modules = vec![
            ModuleBuilder::python("tests/test_storage.py").build(),
            ModuleBuilder::python("tests/__init__.py").build(),
            app.build(),
            ModuleBuilder::python("tests/support.py").build(),
        ];
        let got = imports_of(&modules);
        // In the caller's order, whatever order the analysis keeps modules in.
        assert_eq!(got[2], vec!["tests/__init__.py", "tests/support.py"]);
        assert!(got[0].is_empty() && got[1].is_empty() && got[3].is_empty());
    }

    #[test]
    fn a_member_import_of_a_submodule_reaches_the_submodule() {
        let mut app = ModuleBuilder::python("app/main.py");
        app.import_from("helpers", "fakes");
        let modules = vec![
            app.build(),
            ModuleBuilder::python("helpers/__init__.py").build(),
            ModuleBuilder::python("helpers/fakes.py").build(),
        ];
        assert_eq!(
            imports_of(&modules)[0],
            vec!["helpers/__init__.py", "helpers/fakes.py"]
        );
    }

    #[test]
    fn the_scanned_folder_may_be_a_package_itself() {
        // `from . import ...` in a file of the folder, and `from .. import ...` one folder down.
        let importing = |path: &str, members: &[&str]| {
            let mut m = ModuleBuilder::python(path);
            for member in members {
                m.import_from("", member);
            }
            m.build()
        };
        let modules = vec![
            ModuleBuilder::new(Lang::Python, "__init__.py", "").build(),
            importing("urls.py", &["views", "requests"]),
            ModuleBuilder::python("views.py").build(),
            importing("routers/hosts.py", &["io", "crud"]),
            ModuleBuilder::python("io.py").build(),
            // Not `crud` of the scanned folder, whatever the importer.
            ModuleBuilder::python("routers/crud.py").build(),
        ];
        let got = imports_of(&modules);
        assert_eq!(got[1], vec!["__init__.py", "views.py"]);
        assert_eq!(got[3], vec!["__init__.py", "io.py"]);
        // The folder has no code of its own.
        let without_init = &modules[1..];
        assert_eq!(imports_of(without_init)[0], vec!["views.py"]);
    }

    #[test]
    fn javascript_imports_and_re_exports_reach_files_of_the_scan_only() {
        let mut server = ModuleBuilder::js("src/server.js");
        server.require("fixtures", "../test/fixtures/users");
        server.require("express", "express");
        server.require("missing", "./not-in-the-scan");
        let mut index = ModuleBuilder::ts("src/index.ts");
        index.reexport("*", "./server", None);
        let modules = vec![
            server.build(),
            index.build(),
            ModuleBuilder::js("test/fixtures/users.js").build(),
        ];
        let got = imports_of(&modules);
        assert_eq!(got[0], vec!["test/fixtures/users.js"]);
        assert_eq!(got[1], vec!["src/server.js"]);
        assert!(got[2].is_empty());
    }

    #[test]
    fn no_modules_give_no_imports() {
        assert!(imports_of(&[]).is_empty());
    }
}
