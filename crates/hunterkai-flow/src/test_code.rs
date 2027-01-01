//! Test code: the modules of the program that [`FlowOptions::test_code_files`] names, and those
//! in test scope ([`FlowOptions::test_scope_files`]).
//!
//! The caller decides both from paths and the imports of the scan (the engine's test scope,
//! `docs/engine-design.md`, section 1). Test code is unit tests and fixtures that no production
//! module imports or names in a string, directly or through other test files; test scope adds
//! the example code no production module imports or names. Every other module is production
//! code. The analysis uses them in two places:
//!
//! * a source in test code never runs in the application, so the witness search keeps its root
//!   causes apart from those of production sources of the same atom (`witness`);
//! * no production module imports or names test code, so a call in production code never
//!   resolves to a function, class or callback defined there (`calls`): only a value a test put
//!   into the call's callee could bring one to it, and that never happens when the application
//!   runs. A module loaded by a name built at run time cannot be told from test code, so the
//!   calls that lose a target this way are counted. [`TestCode::entity`] says which entities of
//!   a value's facts such a call leaves out.
//!
//! The lists are read as sets, whatever their order or repeats, and test code is always in test
//! scope. Empty lists, the default, mark nothing, and every answer is then `false` without a
//! lookup. Which value nodes lie in test code is one bit per node, built once, so asking it costs
//! one memory read wherever a stage asks it per node.

use rustc_hash::FxHashSet;

use crate::facts::Ent;
use crate::options::FlowOptions;
use crate::program::Program;

/// Which modules of one program are test code, and which are in test scope.
pub(crate) struct TestCode<'o> {
    /// The paths [`FlowOptions::test_code_files`] lists.
    files: FxHashSet<&'o str>,
    /// Per module of the program, in module order: its path is test code. Empty when no test
    /// code is listed.
    modules: Vec<bool>,
    /// Per module of the program: its path is in test scope, test code included. Empty when no
    /// test code is listed.
    scope: Vec<bool>,
    /// One bit per value node of the program, in node order: the node is a value of a function
    /// defined in test code. Slot nodes, numbered past the values, lie in no module and have no
    /// bit. Empty when no test code is listed.
    in_test: Vec<u64>,
}

impl<'o> TestCode<'o> {
    /// The test code and test scope of `prog` that `opts` names.
    pub fn new(prog: &Program<'_>, opts: &'o FlowOptions) -> TestCode<'o> {
        let files: FxHashSet<&'o str> = opts.test_code_files.iter().map(String::as_str).collect();
        if files.is_empty() {
            return TestCode {
                files,
                modules: Vec::new(),
                scope: Vec::new(),
                in_test: Vec::new(),
            };
        }
        let scope_files: FxHashSet<&str> =
            opts.test_scope_files.iter().map(String::as_str).collect();
        let modules: Vec<bool> = prog
            .mods
            .iter()
            .map(|m| files.contains(m.path.as_str()))
            .collect();
        let scope = prog
            .mods
            .iter()
            .zip(&modules)
            .map(|(m, &code)| code || scope_files.contains(m.path.as_str()))
            .collect();
        let in_test = value_bits(prog, &modules);
        TestCode {
            files,
            modules,
            scope,
            in_test,
        }
    }

    /// True when module `m` is test code.
    pub fn module(&self, m: u32) -> bool {
        self.modules.get(m as usize).copied().unwrap_or(false)
    }

    /// True when module `m` is production code: outside test scope, in a program with test code.
    /// A call there never runs test code.
    pub fn production(&self, m: u32) -> bool {
        !self.modules.is_empty() && !self.scope.get(m as usize).copied().unwrap_or(false)
    }

    /// True when module `m` is in test scope, test code included.
    pub fn in_scope(&self, m: u32) -> bool {
        self.scope.get(m as usize).copied().unwrap_or(false)
    }

    /// True when function `g` is defined in test code.
    pub fn function(&self, prog: &Program<'_>, g: u32) -> bool {
        prog.fns
            .get(g as usize)
            .is_some_and(|f| self.module(f.module))
    }

    /// True when class `c` is defined in test code.
    pub fn class(&self, prog: &Program<'_>, c: u32) -> bool {
        prog.classes
            .get(c as usize)
            .is_some_and(|i| self.module(i.module))
    }

    /// True when value node `node` of `prog`, the program the test code was built for, lies in
    /// a module of test code. A node that is not a value (a slot) lies in none. One bit lookup,
    /// so a search may ask it for every node it steps through.
    #[inline]
    pub fn node(&self, prog: &Program<'_>, node: u32) -> bool {
        debug_assert!(
            self.in_test.is_empty() || self.in_test.len() == (prog.n_values as usize).div_ceil(64)
        );
        self.in_test
            .get((node / 64) as usize)
            .is_some_and(|w| w & (1u64 << (node % 64)) != 0)
    }

    /// True for an entity a call in production code cannot run: a function or a class defined
    /// in test code, or an instance of such a class. A module object or an object a literal
    /// creates never counts: what a call reaches through one is a function or a class, which
    /// is asked about on its own.
    pub fn entity(&self, prog: &Program<'_>, e: Ent) -> bool {
        match e {
            Ent::Func(f) => self.function(prog, f),
            Ent::Class(c) | Ent::Instance { class: c, .. } => self.class(prog, c),
            Ent::Module(_) | Ent::Obj(_) => false,
        }
    }

    /// True when the file at `path` is test code.
    pub fn path(&self, path: &str) -> bool {
        self.files.contains(path)
    }
}

/// The value-node bitset of [`TestCode::node`]: the values of every function whose module
/// `modules` marks as test code. A function's values are one run of node ids (`FnInfo::vbase`
/// on), so whole words are filled at once.
fn value_bits(prog: &Program<'_>, modules: &[bool]) -> Vec<u64> {
    let n = prog.n_values as usize;
    let mut bits = vec![0u64; n.div_ceil(64)];
    for f in &prog.fns {
        if !modules.get(f.module as usize).copied().unwrap_or(false) {
            continue;
        }
        let start = (f.vbase as usize).min(n);
        let end = start.saturating_add(f.func.values.len()).min(n);
        set_range(&mut bits, start, end);
    }
    bits
}

/// Sets bits `start..end` of `bits`, which holds at least `end` bits.
fn set_range(bits: &mut [u64], start: usize, end: usize) {
    let mut i = start;
    while i < end {
        let (word, bit) = (i / 64, i % 64);
        let take = (64 - bit).min(end - i);
        let mask = if take == 64 {
            u64::MAX
        } else {
            ((1u64 << take) - 1) << bit
        };
        if let Some(w) = bits.get_mut(word) {
            *w |= mask;
        }
        i += take;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::ModuleBuilder;

    /// An application module, an example and a unit test, each with one function and one value.
    fn modules() -> (Vec<hunterkai_ir::Module>, [(u32, u32); 3]) {
        let mut app = ModuleBuilder::python("app/views.py");
        let f = app.func("show", &[]);
        let shown = app.f(f).str("shown");
        let mut example = ModuleBuilder::python("examples/demo.py");
        let e = example.func("main", &[]);
        let run = example.f(e).str("run");
        let mut test = ModuleBuilder::python("tests/test_views.py");
        let g = test.func("test_show", &[]);
        let checked = test.f(g).str("checked");
        // Modules are ordered by path: the application, the example, the test.
        (
            vec![test.build(), app.build(), example.build()],
            [(f, shown), (e, run), (g, checked)],
        )
    }

    #[test]
    fn listed_modules_are_test_code_and_in_test_scope_in_any_order() {
        let (modules, values) = modules();
        let prog = Program::new(&modules);
        let opts = FlowOptions {
            test_code_files: vec![
                "tests/test_views.py".into(),
                "tests/absent.py".into(),
                "tests/test_views.py".into(),
            ],
            test_scope_files: vec!["examples/demo.py".into()],
            ..FlowOptions::default()
        };
        let code = TestCode::new(&prog, &opts);
        assert_eq!(
            (0..4).map(|m| code.module(m)).collect::<Vec<_>>(),
            [false, false, true, false]
        );
        // Production code is outside test scope: the application only. Test code is in test
        // scope even though the test scope list does not name it.
        assert_eq!(
            (0..3).map(|m| code.production(m)).collect::<Vec<_>>(),
            [true, false, false]
        );
        let node = |m: u32, (func, v): (u32, u32)| {
            prog.gfn(m, func)
                .and_then(|gf| prog.node(gf, v))
                .unwrap_or(u32::MAX)
        };
        assert!(!code.node(&prog, node(0, values[0])));
        assert!(!code.node(&prog, node(1, values[1])));
        assert!(code.node(&prog, node(2, values[2])));
        assert!(!code.node(&prog, u32::MAX));
        assert!(code.function(&prog, prog.gfn(2, values[2].0).unwrap_or(u32::MAX)));
        assert!(!code.function(&prog, u32::MAX));
        assert!(code.path("tests/test_views.py"));
        assert!(!code.path("examples/demo.py"));
        // Every value of every function of the test module is in test code, and no other value
        // is: the bitset agrees with the module of each node's function.
        for n in 0..prog.n_values {
            let module = prog.fn_module(prog.value_fn[n as usize]);
            assert_eq!(code.node(&prog, n), module == 2, "node {n}");
        }
        assert!(!code.node(&prog, prog.n_values));
    }

    #[test]
    fn entities_of_test_code_are_its_functions_classes_and_instances() {
        let mut app = ModuleBuilder::python("app/models.py");
        let app_fn = app.func("load", &[]);
        let app_class = app.class("Store", &[]);
        let mut test = ModuleBuilder::python("tests/test_models.py");
        let test_fn = test.func("test_load", &[]);
        let test_class = test.class("FakeStore", &[]);
        let modules = vec![app.build(), test.build()];
        let prog = Program::new(&modules);
        let opts = FlowOptions {
            test_code_files: vec!["tests/test_models.py".into()],
            ..FlowOptions::default()
        };
        let code = TestCode::new(&prog, &opts);
        let func = |m: u32, f: u32| prog.gfn(m, f).unwrap_or(u32::MAX);
        let class = |m: u32, c: u32| prog.gclass(m, c).unwrap_or(u32::MAX);
        assert!(code.entity(&prog, Ent::Func(func(1, test_fn))));
        assert!(code.entity(&prog, Ent::Class(class(1, test_class))));
        for exact in [true, false] {
            let fake = Ent::Instance {
                class: class(1, test_class),
                exact,
            };
            assert!(code.entity(&prog, fake));
            let real = Ent::Instance {
                class: class(0, app_class),
                exact,
            };
            assert!(!code.entity(&prog, real));
        }
        assert!(!code.entity(&prog, Ent::Func(func(0, app_fn))));
        assert!(!code.entity(&prog, Ent::Class(class(0, app_class))));
        // A module object or an object literal is never one, even one of test code: a call
        // reaches code through it only by a function or a class, asked about on its own.
        assert!(!code.entity(&prog, Ent::Module(1)));
        assert!(!code.entity(&prog, Ent::Obj(code_node(&prog, 1))));
        // Ids out of range are not test code.
        assert!(!code.entity(&prog, Ent::Func(u32::MAX)));
        assert!(!code.entity(&prog, Ent::Class(u32::MAX)));
    }

    /// The first value node of module `m`'s body.
    fn code_node(prog: &Program<'_>, m: u32) -> u32 {
        prog.gfn(m, 0)
            .and_then(|g| prog.node(g, 0))
            .unwrap_or(u32::MAX)
    }

    #[test]
    fn value_bits_cover_exact_runs_across_word_boundaries() {
        for (start, end) in [
            (0, 0),
            (0, 1),
            (3, 64),
            (0, 64),
            (63, 65),
            (64, 128),
            (5, 200),
            (127, 129),
        ] {
            let mut bits = vec![0u64; 4];
            set_range(&mut bits, start, end);
            for i in 0..256 {
                let set = bits[i / 64] & (1u64 << (i % 64)) != 0;
                assert_eq!(set, (start..end).contains(&i), "{start}..{end} bit {i}");
            }
        }
        // A range past the end of the words sets only the bits that exist.
        let mut bits = vec![0u64; 1];
        set_range(&mut bits, 60, 70);
        assert_eq!(bits[0], 0xF << 60);
    }

    #[test]
    fn empty_lists_mark_nothing() {
        let (modules, _) = modules();
        let prog = Program::new(&modules);
        // Without test code nothing is production code either: no call is restricted.
        let opts = FlowOptions {
            test_scope_files: vec!["examples/demo.py".into()],
            ..FlowOptions::default()
        };
        for opts in [FlowOptions::default(), opts] {
            let code = TestCode::new(&prog, &opts);
            for m in 0..3 {
                assert!(!code.module(m));
                assert!(!code.production(m));
            }
            assert!(!code.node(&prog, 0));
            assert!(!code.path("tests/test_views.py"));
        }
    }
}
