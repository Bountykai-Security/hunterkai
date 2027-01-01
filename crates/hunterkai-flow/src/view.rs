//! A read-only view of one analysis's bound program, for analyses that live outside this crate.
//!
//! The engine's route inventory matches spec-pack route, check and principal rows against what
//! binding found, so it needs the API paths of registration calls, decorators and handler code.
//! [`crate::analyze_with`] hands such an analysis a [`ProgramView`] once the taint has been
//! propagated. Through it, the analysis can ask:
//!
//! * for the modules, functions and classes of the program, by program-wide ids (modules in path
//!   order, then their functions and classes in IR order);
//! * for the API paths of a value, and the functions and classes of the scan it may refer to;
//! * for the internal targets of a call;
//! * for the string constant a value holds, through branches that agree and module-level names;
//! * whether a value carries data from an enabled source (HTTP request data by default);
//! * where a value comes from: the values that flow into it through local merges, module-level
//!   names, exports, imports and captured variables;
//! * the name of the model a call reads, named as the stored-values stage names models.
//!
//! The view changes nothing; it only exists inside the closure passed to
//! [`crate::analyze_with`]. Values are named by a [`ValueRef`]: a program-wide function id and the
//! value's id in that function's IR. Every walk is bounded.

use hunterkai_core::LangFamily;
use hunterkai_ir::{Class, Function, Module, Param, ValueId, ValueKind};
use hunterkai_specs::routes::ModelRef;
use hunterkai_specs::stores::StoreModel;
use rustc_hash::FxHashSet;

use crate::bind::Static;
use crate::bounds::Bound;
use crate::calls::CallInfo;
use crate::facts::{Ent, Facts, NodeFacts, SlotKey};
use crate::propagate::Masks;
use crate::resolve::{Env, Tables};

/// A value of the program: a program-wide function id and the value's id in that function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ValueRef {
    /// Program-wide function id ([`ProgramView::function`]).
    pub func: u32,
    /// The value's id in the function's IR.
    pub value: ValueId,
}

/// Most values [`ProgramView::origins`] visits for one question.
pub const MAX_ORIGIN_VISITS: usize = 256;

/// The read-only view (see the module documentation).
pub struct ProgramView<'v> {
    pub(crate) env: &'v Env<'v, 'v>,
    pub(crate) t: &'v Tables,
    pub(crate) st: &'v Static,
    pub(crate) facts: &'v NodeFacts,
    pub(crate) calls: &'v [CallInfo<'v>],
    pub(crate) masks: &'v Masks,
}

impl<'v> ProgramView<'v> {
    /// How many modules the program holds (modules beyond the node bound are left out).
    pub fn module_count(&self) -> u32 {
        self.env.prog.mods.len() as u32
    }

    /// A module by program-wide index (modules are in path order).
    pub fn module(&self, m: u32) -> Option<&'v Module> {
        self.env.prog.mods.get(m as usize).copied()
    }

    /// The language family of a module.
    pub fn module_family(&self, m: u32) -> Option<LangFamily> {
        self.env.prog.fam.get(m as usize).copied().flatten()
    }

    /// The program-wide id of function `local` of module `m` (0 is the module body).
    pub fn function_id(&self, m: u32, local: u32) -> Option<u32> {
        self.env.prog.gfn(m, local)
    }

    /// How many functions the program holds.
    pub fn function_count(&self) -> u32 {
        self.env.prog.fns.len() as u32
    }

    /// A function by program-wide id.
    pub fn function(&self, f: u32) -> Option<&'v Function> {
        self.env.prog.fns.get(f as usize).map(|i| i.func)
    }

    /// The module of a function.
    pub fn function_module(&self, f: u32) -> Option<u32> {
        self.env.prog.fns.get(f as usize).map(|i| i.module)
    }

    /// The lexically enclosing function (program-wide id), `None` for a module body.
    pub fn function_parent(&self, f: u32) -> Option<u32> {
        let m = self.function_module(f)?;
        let parent = self.function(f)?.parent?;
        self.env.prog.gfn(m, parent)
    }

    /// The qualified name of a function, `<module>` for a module body.
    pub fn qualname(&self, f: u32) -> String {
        if self.function(f).is_none() {
            return String::new();
        }
        self.env.prog.qualname(f)
    }

    /// The program-wide id of class `local` of module `m`.
    pub fn class_id(&self, m: u32, local: u32) -> Option<u32> {
        self.env.prog.gclass(m, local)
    }

    /// How many classes the program holds.
    pub fn class_count(&self) -> u32 {
        self.env.prog.classes.len() as u32
    }

    /// A class by program-wide id.
    pub fn class(&self, c: u32) -> Option<&'v Class> {
        self.env.prog.classes.get(c as usize).map(|i| i.class)
    }

    /// The module of a class.
    pub fn class_module(&self, c: u32) -> Option<u32> {
        self.env.prog.classes.get(c as usize).map(|i| i.module)
    }

    /// The external API paths a class inherits from, directly or through its internal
    /// ancestors, sorted.
    pub fn class_external_bases(&self, c: u32) -> Vec<&'v str> {
        let mut out: Vec<&str> = self
            .st
            .h
            .ext
            .get(c as usize)
            .map(|f| f.paths.iter().map(|&p| self.t.paths.get(p)).collect())
            .unwrap_or_default();
        out.retain(|p| !p.starts_with('?'));
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The class first, then its internal ancestors in lookup order.
    pub fn class_ancestors(&self, c: u32) -> &'v [u32] {
        self.st.h.mro.get(c as usize).map_or(&[], Vec::as_slice)
    }

    /// The method `name` a class has or inherits from an internal ancestor (program-wide id).
    pub fn class_method(&self, c: u32, name: &str) -> Option<u32> {
        let nid = self.t.names.lookup(name)?;
        self.st.h.lookup(c, nid)
    }

    fn node(&self, r: ValueRef) -> Option<u32> {
        self.env.prog.node(r.func, r.value)
    }

    fn facts(&self, r: ValueRef) -> Option<&'v Facts> {
        self.facts.get(self.node(r)? as usize)
    }

    /// The API paths of a value (at most the per-value cap), without paths of unknown origin.
    pub fn paths(&self, r: ValueRef) -> Vec<&'v str> {
        let Some(f) = self.facts(r) else {
            return Vec::new();
        };
        f.paths
            .iter()
            .map(|&p| self.t.paths.get(p))
            .filter(|p| !p.starts_with('?'))
            .collect()
    }

    /// The functions of the scan a value may hold, sorted.
    pub fn functions_of(&self, r: ValueRef) -> Vec<u32> {
        let mut out: Vec<u32> = self
            .facts(r)
            .map(|f| {
                f.ents
                    .iter()
                    .filter_map(|e| match e {
                        Ent::Func(g) => Some(*g),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The classes of the scan a value may hold as class objects (not instances), sorted.
    pub fn classes_of(&self, r: ValueRef) -> Vec<u32> {
        let mut out: Vec<u32> = self
            .facts(r)
            .map(|f| {
                f.ents
                    .iter()
                    .filter_map(|e| match e {
                        Ent::Class(c) => Some(*c),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The classes of the scan whose instances a value may hold, sorted.
    pub fn instance_classes_of(&self, r: ValueRef) -> Vec<u32> {
        let mut out: Vec<u32> = self
            .facts(r)
            .map(|f| {
                f.ents
                    .iter()
                    .filter_map(|e| match e {
                        Ent::Instance { class, .. } => Some(*class),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The modules of the scan a value may hold as module objects, sorted.
    pub fn modules_of(&self, r: ValueRef) -> Vec<u32> {
        let mut out: Vec<u32> = self
            .facts(r)
            .map(|f| {
                f.ents
                    .iter()
                    .filter_map(|e| match e {
                        Ent::Module(m) => Some(*m),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The functions of the scan call `call` of function `func` runs (resolved targets,
    /// constructors and the callbacks a callback rule says the library calls), sorted.
    pub fn call_targets(&self, func: u32, call: u32) -> Vec<u32> {
        let Some(gc) = self.env.prog.gcall(func, call) else {
            return Vec::new();
        };
        let Some(info) = self.calls.get(gc as usize) else {
            return Vec::new();
        };
        let mut out: Vec<u32> = info.targets.iter().map(|t| t.func).collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The API paths of the callee of call `call` of function `func`.
    pub fn callee_paths(&self, func: u32, call: u32) -> Vec<&'v str> {
        let Some(gc) = self.env.prog.gcall(func, call) else {
            return Vec::new();
        };
        let Some(info) = self.calls.get(gc as usize) else {
            return Vec::new();
        };
        info.callee_paths
            .iter()
            .map(|&p| self.t.paths.get(p))
            .filter(|p| !p.starts_with('?'))
            .collect()
    }

    /// The name of the model an object-read row names at call `call` of function `func`, as the
    /// code names it: the stored-values stage's model naming (`stored::Models::model_name`),
    /// in its display form, which keeps an import alias, names a parameter by its own name and
    /// an argument by the name its chain starts from. `None` when nothing names a model there.
    pub fn model_name(&self, func: u32, call: u32, model: &ModelRef) -> Option<String> {
        let gc = self.env.prog.gcall(func, call)?;
        let models = crate::stored::Models {
            env: self.env,
            t: self.t,
            st: self.st,
            facts: self.facts,
            calls: self.calls,
            applications: &[],
        };
        models.model_name(gc, &StoreModel::from(model), crate::stored::Naming::Display)
    }

    /// The string constant a value holds: a literal, branch inputs that all agree, or a
    /// module-level name only ever bound to one literal.
    pub fn const_str(&self, r: ValueRef) -> Option<String> {
        let n = self.node(r)?;
        crate::sinks::needed_const_str(self.env, self.t, self.st, n)
    }

    /// True when the value carries data from an enabled source (by default, remote input such
    /// as HTTP request data) in any calling context, as the taint propagation found it.
    /// Sanitizers clear their classes, so a converted value (`int(x)`) may carry none.
    pub fn carries_source_data(&self, r: ValueRef) -> bool {
        self.node(r).is_some_and(|n| self.masks.all(n) != 0)
    }

    /// True when the value is itself the start of a source (a source atom matched it or a rule
    /// marked the parameter).
    pub fn is_source(&self, r: ValueRef) -> bool {
        self.node(r).is_some_and(|n| self.masks.seed(n) != 0)
    }

    /// The default value of a parameter: Python evaluates defaults where the function is
    /// defined, so the value belongs to the parent function; JavaScript defaults belong to the
    /// function itself.
    pub fn param_default(&self, func: u32, param: &Param) -> Option<ValueRef> {
        let n = self.env.prog.param_default_node(func, param)?;
        self.value_of_node(n)
    }

    /// The API paths a parameter's annotation resolves to (with type aliases followed).
    pub fn param_annotation_paths(&self, func: u32, param: &Param) -> Vec<&'v str> {
        let Some(n) = self.env.prog.node(func, param.value) else {
            return Vec::new();
        };
        self.st
            .ann
            .get(&n)
            .map(|f| {
                f.paths
                    .iter()
                    .map(|&p| self.t.paths.get(p))
                    .filter(|p| !p.starts_with('?'))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The API paths of the `Annotated[T, ...]` metadata of a parameter's annotation
    /// (`fastapi.Depends()`), through type aliases.
    pub fn param_metadata_paths(&self, func: u32, param: &Param) -> Vec<&'v str> {
        let Some(n) = self.env.prog.node(func, param.value) else {
            return Vec::new();
        };
        self.st
            .ann_meta
            .get(&n)
            .map(|ps| ps.iter().map(|&p| self.t.paths.get(p)).collect())
            .unwrap_or_default()
    }

    /// The slot node of a module-level name of module `m`, when the name is bound to a value.
    fn module_member_slot(&self, m: u32, name: &str) -> Option<u32> {
        let name = self.t.names.lookup(name)?;
        let slot = self.t.slots.get(&SlotKey::Global { module: m, name })?;
        Some(self.t.slot_node(slot))
    }

    fn value_of_node(&self, n: u32) -> Option<ValueRef> {
        let prog = self.env.prog;
        let g = *prog.value_fn.get(n as usize)?;
        let base = prog.fns.get(g as usize)?.vbase;
        Some(ValueRef {
            func: g,
            value: n.checked_sub(base)?,
        })
    }

    /// Where a value comes from: the values that flow into it through phi and select inputs,
    /// awaits, module-level names, exports, imports and captured variables, ending at values of
    /// any other kind (calls, literals, parameters, field reads, functions, classes). The
    /// value itself is listed when it is of such a kind. Sorted; at most
    /// [`MAX_ORIGIN_VISITS`] values are visited, so a hostile chain cannot loop.
    pub fn origins(&self, r: ValueRef) -> Vec<ValueRef> {
        let prog = self.env.prog;
        let mut out: Vec<ValueRef> = Vec::new();
        let Some(start) = self.node(r) else {
            return out;
        };
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        let mut stack: Vec<u32> = vec![start];
        let mut visits = 0usize;
        while let Some(n) = stack.pop() {
            if !seen.insert(n) {
                continue;
            }
            visits += 1;
            if visits > MAX_ORIGIN_VISITS {
                self.env.hits.note(Bound::ViewOriginVisits, start);
                break;
            }
            if let Some(slot) = self.t.node_slot(n) {
                if let Some(srcs) = self.t.slots.static_sources.get(slot as usize) {
                    stack.extend(srcs.iter().copied());
                }
                continue;
            }
            let Some(v) = prog.value(n) else { continue };
            let g = prog.value_fn[n as usize];
            let local = |x: ValueId| prog.node(g, x);
            match &v.kind {
                ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                    stack.extend(inputs.iter().filter_map(|&i| local(i)));
                }
                ValueKind::Await { value } | ValueKind::Checked { value, .. } => {
                    stack.extend(local(*value))
                }
                ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
                    match self.st.res.get(&n) {
                        Some(res) if !res.nodes.is_empty() => {
                            stack.extend(res.nodes.iter().copied())
                        }
                        _ => out.extend(self.value_of_node(n)),
                    }
                }
                ValueKind::Field { base, name } => {
                    // A member of a module object of the scan (`views.router`): the values its
                    // module-level name is bound to.
                    let members: Vec<u32> = local(*base)
                        .and_then(|b| self.facts.get(b as usize))
                        .map(|f| {
                            f.ents
                                .iter()
                                .filter_map(|e| match e {
                                    Ent::Module(m) => self.module_member_slot(*m, name),
                                    _ => None,
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    if members.is_empty() {
                        out.extend(self.value_of_node(n));
                    } else {
                        stack.extend(members);
                    }
                }
                _ => out.extend(self.value_of_node(n)),
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }
}
