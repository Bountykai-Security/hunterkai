//! The program: every module of one scan with global ids for functions, values, calls, stores
//! and classes, so later stages can use flat arrays instead of nested lookups.
//!
//! Modules are ordered by path, so every id and every tie-break below is independent of the
//! order in which the caller passed the modules.

use hunterkai_core::{FileKind, LangFamily, Span};
use hunterkai_ir::{Call, Class, Function, Module, Store, Value, ValueId};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::options::WorkBounds;

/// Most values a program may hold, whatever [`WorkBounds::max_program_values`] allows: value
/// ids are 32-bit, and the analysis numbers its own nodes (fields, entities) after the values.
pub const MAX_PROGRAM_VALUES: u64 = 1 << 30;

/// One function of the program.
pub(crate) struct FnInfo<'a> {
    pub module: u32,
    pub func: &'a Function,
    /// Global node id of the function's value 0.
    pub vbase: u32,
    /// Global call id of the function's call 0.
    pub cbase: u32,
    /// Global store id of the function's store 0.
    pub sbase: u32,
}

/// One class of the program.
pub(crate) struct ClassInfo<'a> {
    pub module: u32,
    pub class: &'a Class,
}

pub(crate) struct Program<'a> {
    pub mods: Vec<&'a Module>,
    pub fam: Vec<Option<LangFamily>>,
    pub fns: Vec<FnInfo<'a>>,
    /// Per module: global id of its function 0 (the module body).
    pub mod_fn_base: Vec<u32>,
    pub classes: Vec<ClassInfo<'a>>,
    pub mod_class_base: Vec<u32>,
    pub n_values: u32,
    /// Per value node: global function id.
    pub value_fn: Vec<u32>,
    /// Per global call id: global function id.
    pub call_fn: Vec<u32>,
    /// Per global store id: global function id.
    pub store_fn: Vec<u32>,
    /// What each function that returns a value in several places returns, by global function id
    /// (see [`Program::returned`]).
    returned_once: FxHashMap<u32, Vec<ValueId>>,
    /// The paths of the modules left out, in path order: their values did not fit in what the
    /// modules before them left of [`WorkBounds::max_program_values`].
    pub left_out: Vec<&'a str>,
    /// Per module: module-level binding indices by name, in source order.
    pub bindings_by_name: Vec<FxHashMap<&'a str, Vec<u32>>>,
    /// Per module: export indices by exported name, in source order.
    pub exports_by_name: Vec<FxHashMap<&'a str, Vec<u32>>>,
    /// Python: dotted-name suffix (`b.c` of `a.b.c`) -> modules with that suffix.
    pub py_suffix: FxHashMap<String, Vec<u32>>,
    /// JS/TS: repository path -> module.
    pub js_by_path: FxHashMap<&'a str, u32>,
}

/// The language family of a module: its `lang`, else its path's extension.
pub(crate) fn module_family(m: &Module) -> Option<LangFamily> {
    m.lang
        .map(|l| l.family())
        .or_else(|| FileKind::from_path(&m.path).lang().map(|l| l.family()))
}

impl<'a> Program<'a> {
    /// The program of `modules` under the default work bounds, for tests. The analysis builds
    /// its program with [`Program::with_bounds`], under the bounds of its options.
    #[cfg(test)]
    pub fn new(modules: &'a [Module]) -> Program<'a> {
        Program::with_bounds(modules, &WorkBounds::default())
    }

    /// The program of `modules`. They join it in path order while their values fit in
    /// `bounds.max_program_values` (at most [`MAX_PROGRAM_VALUES`]); a module that does not fit
    /// is left out and listed in [`Program::left_out`], and a later, smaller one may still
    /// join.
    pub fn with_bounds(modules: &'a [Module], bounds: &WorkBounds) -> Program<'a> {
        let max_values = bounds.max_program_values.min(MAX_PROGRAM_VALUES);
        let mut order: Vec<&'a Module> = modules.iter().collect();
        // Stable sort: equal paths (a hostile or buggy caller) keep the caller's order.
        order.sort_by(|a, b| a.path.cmp(&b.path));
        let mut p = Program {
            mods: Vec::new(),
            fam: Vec::new(),
            fns: Vec::new(),
            mod_fn_base: Vec::new(),
            classes: Vec::new(),
            mod_class_base: Vec::new(),
            n_values: 0,
            value_fn: Vec::new(),
            call_fn: Vec::new(),
            store_fn: Vec::new(),
            returned_once: FxHashMap::default(),
            left_out: Vec::new(),
            bindings_by_name: Vec::new(),
            exports_by_name: Vec::new(),
            py_suffix: FxHashMap::default(),
            js_by_path: FxHashMap::default(),
        };
        let mut total: u64 = 0;
        for m in order {
            let size: u64 = m.functions.iter().map(|f| f.values.len() as u64).sum();
            let after = total.saturating_add(size);
            if after > max_values {
                p.left_out.push(m.path.as_str());
                continue;
            }
            total = after;
            p.add_module(m);
        }
        p
    }

    fn add_module(&mut self, m: &'a Module) {
        let mi = self.mods.len() as u32;
        self.mods.push(m);
        let fam = module_family(m);
        self.fam.push(fam);
        self.mod_fn_base.push(self.fns.len() as u32);
        for f in &m.functions {
            let g = self.fns.len() as u32;
            self.fns.push(FnInfo {
                module: mi,
                func: f,
                vbase: self.n_values,
                cbase: self.call_fn.len() as u32,
                sbase: self.store_fn.len() as u32,
            });
            self.n_values += f.values.len() as u32;
            self.value_fn.extend(std::iter::repeat_n(g, f.values.len()));
            self.call_fn.extend(std::iter::repeat_n(g, f.calls.len()));
            self.store_fn.extend(std::iter::repeat_n(g, f.stores.len()));
            let mut seen: FxHashSet<ValueId> = FxHashSet::default();
            let once: Vec<ValueId> = f
                .returns
                .iter()
                .copied()
                .filter(|&v| seen.insert(v))
                .collect();
            if once.len() < f.returns.len() {
                self.returned_once.insert(g, once);
            }
        }
        self.mod_class_base.push(self.classes.len() as u32);
        for c in &m.classes {
            self.classes.push(ClassInfo {
                module: mi,
                class: c,
            });
        }
        let mut by_name: FxHashMap<&'a str, Vec<u32>> = FxHashMap::default();
        for (i, b) in m.bindings.iter().enumerate() {
            by_name.entry(b.name.as_str()).or_default().push(i as u32);
        }
        self.bindings_by_name.push(by_name);
        let mut ex: FxHashMap<&'a str, Vec<u32>> = FxHashMap::default();
        for (i, e) in m.exports.iter().enumerate() {
            ex.entry(e.name.as_str()).or_default().push(i as u32);
        }
        self.exports_by_name.push(ex);
        match fam {
            Some(LangFamily::Python) => {
                let name = m.module_name.as_str();
                if !name.is_empty() {
                    let segs: Vec<&str> = name.split('.').collect();
                    for k in 0..segs.len() {
                        let suffix = segs[k..].join(".");
                        self.py_suffix.entry(suffix).or_default().push(mi);
                    }
                }
            }
            Some(LangFamily::Js) => {
                self.js_by_path.entry(m.path.as_str()).or_insert(mi);
            }
            None => {}
        }
    }

    pub fn n_calls(&self) -> u32 {
        self.call_fn.len() as u32
    }

    pub fn n_stores(&self) -> u32 {
        self.store_fn.len() as u32
    }

    /// Global function id of `func` in module `m`.
    pub fn gfn(&self, m: u32, func: u32) -> Option<u32> {
        let base = *self.mod_fn_base.get(m as usize)?;
        let n = self.mods.get(m as usize)?.functions.len() as u32;
        (func < n).then_some(base + func)
    }

    /// Global class id of `class` in module `m`.
    pub fn gclass(&self, m: u32, class: u32) -> Option<u32> {
        let base = *self.mod_class_base.get(m as usize)?;
        let n = self.mods.get(m as usize)?.classes.len() as u32;
        (class < n).then_some(base + class)
    }

    /// Node id of value `v` of global function `g`.
    pub fn node(&self, g: u32, v: u32) -> Option<u32> {
        let f = self.fns.get(g as usize)?;
        ((v as usize) < f.func.values.len()).then_some(f.vbase + v)
    }

    /// Global call id of call `c` of global function `g`.
    pub fn gcall(&self, g: u32, c: u32) -> Option<u32> {
        let f = self.fns.get(g as usize)?;
        ((c as usize) < f.func.calls.len()).then_some(f.cbase + c)
    }

    pub fn func(&self, g: u32) -> &'a Function {
        self.fns[g as usize].func
    }

    /// True when the built text behind a node id may hold a value converted or cut
    /// ([`Function::converting`]).
    pub fn converts(&self, node: u32) -> bool {
        let f = self.value_fn.get(node as usize);
        f.and_then(|&g| self.fns.get(g as usize))
            .is_some_and(|f| f.func.converts(node - f.vbase))
    }

    /// The ranges of values that a condition may leave out in the function of a node id
    /// ([`Function::conditional`]), and what to subtract from a node of it to find its value.
    /// Python only: a range of JavaScript holds more than one branch.
    pub fn conditional(&self, node: u32) -> (&'a [(ValueId, ValueId)], u32) {
        let f = self.value_fn.get(node as usize);
        let Some(f) = f.and_then(|&g| self.fns.get(g as usize)) else {
            return (&[], 0);
        };
        let is_python = self.fam.get(f.module as usize) == Some(&Some(LangFamily::Python));
        let ranges: &[(ValueId, ValueId)] = if is_python { &f.func.conditional } else { &[] };
        (ranges, f.vbase)
    }

    /// The values function `g` returns, each once: a value returned in many places
    /// (`if (a) return x; if (b) return x;`) goes one way to each call, however many `return`s
    /// name it.
    pub fn returned(&self, g: u32) -> &[ValueId] {
        self.returned_once.get(&g).unwrap_or(&self.func(g).returns)
    }

    pub fn fn_module(&self, g: u32) -> u32 {
        self.fns[g as usize].module
    }

    pub fn module(&self, m: u32) -> &'a Module {
        self.mods[m as usize]
    }

    /// True when a module of the scan imports `module` or a part of it (`web.app` or `web/app`
    /// for `web`).
    pub fn imports(&self, module: &str) -> bool {
        let is_part = |name: &str| {
            name.strip_prefix(module)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '/']))
        };
        self.mods
            .iter()
            .any(|m| m.imports.iter().any(|i| is_part(&i.module)))
    }

    /// The value behind a node id (`None` for slot nodes).
    pub fn value(&self, node: u32) -> Option<&'a Value> {
        let g = *self.value_fn.get(node as usize)?;
        let f = &self.fns[g as usize];
        f.func.values.get((node - f.vbase) as usize)
    }

    /// True when the value behind a node id is an operator written with `+`
    /// ([`Function::sums`]).
    pub fn is_sum(&self, node: u32) -> bool {
        let f = self.value_fn.get(node as usize);
        f.and_then(|&g| self.fns.get(g as usize))
            .is_some_and(|f| f.func.is_sum(node - f.vbase))
    }

    /// True when the value behind a node id is read or called in an optional chain, which gives
    /// `undefined` when a link before it is not there ([`Function::optional`]).
    pub fn is_optional(&self, node: u32) -> bool {
        let f = self.value_fn.get(node as usize);
        f.and_then(|&g| self.fns.get(g as usize))
            .is_some_and(|f| f.func.is_optional(node - f.vbase))
    }

    pub fn call(&self, gc: u32) -> &'a Call {
        let g = self.call_fn[gc as usize];
        let f = &self.fns[g as usize];
        &f.func.calls[(gc - f.cbase) as usize]
    }

    pub fn store(&self, gs: u32) -> &'a Store {
        let g = self.store_fn[gs as usize];
        let f = &self.fns[g as usize];
        &f.func.stores[(gs - f.sbase) as usize]
    }

    pub fn family_of_fn(&self, g: u32) -> Option<LangFamily> {
        self.fam[self.fn_module(g) as usize]
    }

    /// The node of a parameter's default value. Python evaluates defaults once, where the
    /// function is defined, so they are values of the parent function; JavaScript evaluates
    /// them at each call, inside the function itself.
    pub fn param_default_node(&self, g: u32, param: &hunterkai_ir::Param) -> Option<u32> {
        let d = param.default?;
        let owner = match self.family_of_fn(g) {
            Some(LangFamily::Python) => {
                let parent = self.func(g).parent?;
                self.gfn(self.fn_module(g), parent)?
            }
            _ => g,
        };
        self.node(owner, d)
    }

    /// Span of a value node.
    pub fn span(&self, node: u32) -> Span {
        self.value(node).map(|v| v.span()).unwrap_or_default()
    }

    /// Qualified name of a function, `<module>` when the lowerer left it empty.
    pub fn qualname(&self, g: u32) -> String {
        let q = &self.func(g).qualname;
        if q.is_empty() {
            "<module>".to_string()
        } else {
            q.to_string()
        }
    }

    /// True when the span overlaps a partial range of its module.
    pub fn in_partial_range(&self, m: u32, span: &Span) -> bool {
        let r = span.bytes();
        self.module(m)
            .partial_ranges
            .iter()
            .any(|p| p.overlaps(&r) || (r.start == r.end && p.contains(r.start)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{ModuleBuilder, lit, specs, val};
    use crate::{FlowOptions, FlowResult};

    const PACK: &str = r#"
pack: t-budget
family: python
version: 1
types:
  - id: t.budget.connect
    path: sqldb.connect()
    type: sqldb.Connection
  - id: t.budget.cursor
    path: sqldb.Connection.cursor()
    type: sqldb.Cursor
sources:
  - id: t.budget.request
    path: "webfw.request.args.get()"
sinks:
  - id: t.budget.sql
    path: sqldb.Cursor.execute
    class: sql-injection
    fix_note: sql-parameterize
"#;

    /// A module whose view sends request data to `execute`, with `filler` more values.
    fn module(path: &str, filler: usize) -> Module {
        let mut m = ModuleBuilder::python(path);
        m.import_from("webfw", "request");
        let db = m.import_module("sqldb");
        let f = m.func("view", &[]);
        let mut b = m.f(f);
        for i in 0..filler {
            b.str(&format!("filler {i}"));
        }
        let s = b.import(db);
        let conn = b.method(s, "connect", &[]);
        let cur = b.method(conn, "cursor", &[]);
        let r = b.global("request");
        let args = b.field(r, "args");
        let k = b.str("q");
        let q = b.method(args, "get", &[k]);
        let sql = b.concat(&[lit("SELECT * FROM t WHERE a = "), val(q)]);
        b.method(cur, "execute", &[sql]);
        m.build()
    }

    fn values_of(m: &Module) -> u64 {
        m.functions.iter().map(|f| f.values.len() as u64).sum()
    }

    fn analysed(modules: &[Module], max_values: u64, threads: usize) -> FlowResult {
        let opts = FlowOptions {
            bounds: WorkBounds {
                max_program_values: max_values,
                ..WorkBounds::default()
            },
            threads,
            ..FlowOptions::default()
        };
        crate::analyze(modules, &specs(&[PACK]), &opts)
    }

    /// The modules whose flows were found, sorted.
    fn sink_paths(r: &FlowResult) -> Vec<&str> {
        let paths: std::collections::BTreeSet<&str> =
            r.candidates.iter().map(|c| c.sink.path.as_str()).collect();
        paths.into_iter().collect()
    }

    fn left_out(r: &FlowResult) -> Option<u64> {
        r.capped
            .iter()
            .find(|c| c.stage == "binding" && c.bound == "max_program_values")
            .map(|c| c.hits)
    }

    #[test]
    fn memory_budget_caps_modules_in_path_order() {
        // Given out of path order; `app/c.py` is the largest.
        let modules = vec![
            module("app/d.py", 0),
            module("app/c.py", 40),
            module("app/b.py", 0),
            module("app/a.py", 0),
        ];
        let small = values_of(&modules[0]);
        let large = values_of(&modules[1]);
        assert!(large > small);
        let all = analysed(&modules, WorkBounds::default().max_program_values, 1);
        assert_eq!(
            sink_paths(&all),
            ["app/a.py", "app/b.py", "app/c.py", "app/d.py"]
        );
        assert_eq!(left_out(&all), None);
        // Room for three small modules: `a` and `b` join in path order, `c` does not fit and is
        // left out, and `d`, smaller, still joins.
        let budget = 3 * small;
        for threads in [1, 4] {
            let r = analysed(&modules, budget, threads);
            assert_eq!(sink_paths(&r), ["app/a.py", "app/b.py", "app/d.py"]);
            assert_eq!(left_out(&r), Some(1));
            assert_eq!(r.left_out_modules, ["app/c.py"]);
            assert_eq!(r.counters.values, budget);
            // The same result whatever the thread count and the order the modules came in.
            let mut reversed = modules.clone();
            reversed.reverse();
            let again = analysed(&reversed, budget, 1);
            assert_eq!(
                serde_json::to_string(&r).unwrap_or_default(),
                serde_json::to_string(&again).unwrap_or_default()
            );
        }
        // One value short of the first module: every module is left out, listed in path order.
        let none = analysed(&modules, small - 1, 4);
        assert!(none.candidates.is_empty());
        assert_eq!(left_out(&none), Some(4));
        assert_eq!(
            none.left_out_modules,
            ["app/a.py", "app/b.py", "app/c.py", "app/d.py"]
        );
        // A budget past the ceiling the value ids allow is held to it, and the sums never
        // overflow.
        let program = Program::with_bounds(
            &modules,
            &WorkBounds {
                max_program_values: u64::MAX,
                ..WorkBounds::default()
            },
        );
        assert!(program.left_out.is_empty());
        assert_eq!(program.mods.len(), modules.len());
    }
}
