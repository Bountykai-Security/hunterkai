//! Server-chosen fields: the fields of a model that a write of a whole object does not set.
//!
//! A write whose object's entries are not known (`Model.create(req.body)`, `Model(**data)`)
//! writes "every field" of its model: any field read back may hold request data. Some fields
//! are chosen by the server however the object is written: a key the database generates, a
//! field the library sets on every save, a field the library adds to every model and sets
//! itself (`_id`, `createdAt`). `stored_fields` rows ([`hunterkai_specs::stores::StoreFieldRule`])
//! say which declarations make a field so, and this module finds a model's declarations:
//!
//! * **Classes.** A class of the scan with the model's name (in its family and application),
//!   and its ancestors of the scan: each class attribute whose value is a call that a
//!   `declaration` row matches, with every `when` condition holding, is server-chosen. Every
//!   other attribute is declared but not server-chosen. A `base` row matching an external base
//!   the class inherits adds its `implicit` fields.
//! * **Definitions.** A call a `definition` row matches (`sequelize.define(name, attributes)`,
//!   `new Schema({...})`) defines the model its result is bound to by a module-level name of
//!   the model's name, or the model its `model` site names (`Model.init(...)` on a class). The
//!   entries of its `fields` argument are declared fields, server-chosen when every
//!   `entry_when` condition holds on the entry's own declaration; a `fields` value that is
//!   another definition (a schema passed to `mongoose.model`) is followed. Its `implicit`
//!   fields are added.
//!
//! A field the model declares itself without a server-chosen marker is not server-chosen, even
//! when a library would add one of that name: the declaration replaces it. A condition that
//! cannot be decided does not hold, so a field stays one a request may write.

use std::collections::{BTreeMap, BTreeSet};

use hunterkai_ir::{BindingTarget, ValueKind};
use hunterkai_specs::ArgCondition;
use hunterkai_specs::pattern::PathPattern;
use hunterkai_specs::stores::{StoreFieldRule, StoreFieldSite};

use super::Budget;
use super::models::{ClassIndex, ModelKey, Models};
use crate::bounds::Bound;
use crate::rules::args_for_ref;
use crate::sinks::{const_of, entries_named, literal_eq};

/// Deepest nesting of definitions followed (a schema passed to a model definition).
const MAX_DEFINITION_DEPTH: u32 = 4;

/// Most values one walk to a declaration visits.
const MAX_WALK: usize = 64;

/// The declarations found for one model.
#[derive(Default)]
struct Declared {
    /// Declared fields: server-chosen or not.
    fields: BTreeMap<String, bool>,
    /// Fields the library adds to every model of the kind.
    implicit: BTreeSet<String>,
}

impl Declared {
    fn declare(&mut self, name: &str, server: bool) {
        *self.fields.entry(name.to_string()).or_insert(false) |= server;
    }

    /// The server-chosen fields: declared so, or implicit and not declared otherwise.
    fn server(self) -> BTreeSet<String> {
        let mut out: BTreeSet<String> = self
            .implicit
            .into_iter()
            .filter(|f| !self.fields.contains_key(f))
            .collect();
        out.extend(
            self.fields
                .into_iter()
                .filter(|(_, server)| *server)
                .map(|(name, _)| name),
        );
        out
    }
}

/// Where the scan may declare the fields of a model, by model: built once per run
/// ([`Models::declaration_index`]), so looking up one model's declarations walks nothing else.
#[derive(Default)]
pub(crate) struct DeclarationIndex<'s> {
    /// The values bound to module-level names in module bodies, by the model the name makes
    /// in its module's family and application.
    bindings: BTreeMap<ModelKey, Vec<u32>>,
    /// The definition calls whose rows name their model by a site (`Model.init` on a class).
    sited: BTreeMap<ModelKey, Vec<(u32, &'s StoreFieldRule)>>,
}

impl<'s> Models<'_, 's, '_> {
    /// The server-chosen field rules of a kind matching a path.
    fn field_rules(&self, g: u32, path: &str, site: StoreFieldSite) -> Vec<&'s StoreFieldRule> {
        let prog = self.env.prog;
        let Some(fam) = prog.family_of_fn(g) else {
            return Vec::new();
        };
        self.env
            .specs
            .stored_fields(fam, path)
            .into_iter()
            .filter(|r| r.site == site)
            .collect()
    }

    /// The rules of a kind matching a call's callee paths, sorted by id, without repeats.
    fn call_field_rules(&self, gc: u32, site: StoreFieldSite) -> Vec<&'s StoreFieldRule> {
        let prog = self.env.prog;
        let Some(&g) = prog.call_fn.get(gc as usize) else {
            return Vec::new();
        };
        let mut out: Vec<&'s StoreFieldRule> = Vec::new();
        for p in self.call_paths(gc) {
            for r in self.field_rules(g, self.t.paths.get(p), site) {
                if !out.iter().any(|x| x.id == r.id) {
                    out.push(r);
                }
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// The module-level bindings and the sited definition calls of the scan, by model (see
    /// [`DeclarationIndex`]). Each binding and each call costs one unit of `budget`; when it
    /// runs out, the rest is left out.
    pub(super) fn declaration_index(&self, budget: &mut Budget) -> DeclarationIndex<'s> {
        let prog = self.env.prog;
        let mut out = DeclarationIndex::default();
        if ![
            hunterkai_core::LangFamily::Python,
            hunterkai_core::LangFamily::Js,
        ]
        .into_iter()
        .any(|f| self.env.specs.has_stored_fields(f))
        {
            return out;
        }
        'modules: for (m, module) in prog.mods.iter().enumerate() {
            let m = m as u32;
            let Some(family) = prog.fam.get(m as usize).copied().flatten() else {
                continue;
            };
            if !self.env.specs.has_stored_fields(family) {
                continue;
            }
            let Some(body) = prog.gfn(m, 0) else { continue };
            let app = self.app_of_module(m);
            for b in &module.bindings {
                if !budget.spend(1) {
                    break 'modules;
                }
                let BindingTarget::Value { value } = b.target else {
                    continue;
                };
                if let Some(n) = prog.node(body, value) {
                    let key = ModelKey {
                        family,
                        app,
                        name: b.name.to_string(),
                    };
                    out.bindings.entry(key).or_default().push(n);
                }
            }
        }
        for gc in 0..prog.n_calls() {
            if !budget.spend(1) {
                break;
            }
            for rule in self.call_field_rules(gc, StoreFieldSite::Definition) {
                let Some(site) = &rule.model else { continue };
                if let Some(model) = self.model_of_call(gc, site) {
                    out.sited.entry(model).or_default().push((gc, rule));
                }
            }
        }
        out
    }

    /// The server-chosen fields of a model (see the module docs), sorted.
    pub(super) fn server_fields(
        &self,
        model: &ModelKey,
        classes: &ClassIndex,
        index: &DeclarationIndex<'s>,
        budget: &mut Budget,
    ) -> BTreeSet<String> {
        let mut decl = Declared::default();
        self.class_declarations(model, classes, budget, &mut decl);
        for &n in index.bindings.get(model).into_iter().flatten() {
            self.definitions_at(n, None, 0, budget, &mut decl);
        }
        for &(gc, rule) in index.sited.get(model).into_iter().flatten() {
            self.definition(gc, rule, 0, budget, &mut decl);
        }
        decl.server()
    }

    /// The declarations of the classes of the scan that are the model, and of their ancestors.
    fn class_declarations(
        &self,
        model: &ModelKey,
        classes: &ClassIndex,
        budget: &mut Budget,
        decl: &mut Declared,
    ) {
        let prog = self.env.prog;
        for &ci in classes.get(model).into_iter().flatten() {
            let Some(class) = prog.classes.get(ci as usize) else {
                continue;
            };
            if !budget.spend(1) {
                return;
            }
            let Some(def) = prog.gfn(class.module, class.class.def_func) else {
                continue;
            };
            // The class first, then its ancestors: the closest declaration of a name counts.
            let mut seen: BTreeSet<&str> = BTreeSet::new();
            let mro: Vec<u32> = self
                .st
                .h
                .mro
                .get(ci as usize)
                .cloned()
                .unwrap_or_else(|| vec![ci]);
            for c in mro {
                let Some(info) = prog.classes.get(c as usize) else {
                    continue;
                };
                for f in &info.class.fields {
                    if !budget.spend(1) {
                        return;
                    }
                    if !seen.insert(f.name.as_str()) {
                        continue;
                    }
                    let server = f
                        .value
                        .and_then(|(fid, v)| {
                            let g = prog.gfn(info.module, fid)?;
                            prog.node(g, v)
                        })
                        .is_some_and(|n| self.declares_server(n));
                    decl.declare(&f.name, server);
                }
            }
            if let Some(ext) = self.st.h.ext.get(ci as usize) {
                for &p in &ext.paths {
                    for r in self.field_rules(def, self.t.paths.get(p), StoreFieldSite::Base) {
                        decl.implicit.extend(r.implicit.iter().cloned());
                    }
                }
            }
        }
    }

    /// True when a class attribute's value is a call that a declaration row makes
    /// server-chosen.
    fn declares_server(&self, n: u32) -> bool {
        let prog = self.env.prog;
        let Some(&g) = prog.value_fn.get(n as usize) else {
            return false;
        };
        let Some(ValueKind::Call { call }) = prog.value(n).map(|v| &v.kind) else {
            return false;
        };
        let Some(gc) = prog.gcall(g, *call) else {
            return false;
        };
        self.call_field_rules(gc, StoreFieldSite::Declaration)
            .iter()
            .any(|r| r.when.iter().all(|c| self.call_holds(c, gc)))
    }

    /// The definitions a value comes from: walking module-level names, awaits and branch
    /// merges to calls a definition row matches. With `entries_of`, an object or dict literal
    /// reached is the entries of that rule's definition.
    fn definitions_at(
        &self,
        start: u32,
        entries_of: Option<&StoreFieldRule>,
        depth: u32,
        budget: &mut Budget,
        decl: &mut Declared,
    ) {
        let prog = self.env.prog;
        let mut seen: BTreeSet<u32> = BTreeSet::new();
        let mut stack: Vec<u32> = vec![start];
        while let Some(n) = stack.pop() {
            if !seen.insert(n) {
                return;
            }
            if seen.len() > MAX_WALK {
                self.env.hits.note(Bound::StoredDefinitionWalk, start);
                return;
            }
            if !budget.spend(1) {
                return;
            }
            if let Some(slot) = self.t.node_slot(n) {
                if let Some(srcs) = self.t.slots.static_sources.get(slot as usize) {
                    stack.extend(srcs.iter().copied());
                }
                continue;
            }
            let Some(&g) = prog.value_fn.get(n as usize) else {
                continue;
            };
            let local = |v: u32| prog.node(g, v);
            match prog.value(n).map(|v| &v.kind) {
                Some(ValueKind::Await { value }) | Some(ValueKind::Checked { value, .. }) => {
                    stack.extend(local(*value))
                }
                Some(ValueKind::Phi { inputs }) | Some(ValueKind::Select { inputs }) => {
                    stack.extend(inputs.iter().filter_map(|&i| local(i)));
                }
                Some(ValueKind::Global { .. } | ValueKind::Import { .. }) => {
                    if let Some(r) = self.st.res.get(&n) {
                        stack.extend(r.nodes.iter().copied());
                    }
                }
                Some(ValueKind::Call { call }) => {
                    let Some(gc) = prog.gcall(g, *call) else {
                        continue;
                    };
                    for rule in self.call_field_rules(gc, StoreFieldSite::Definition) {
                        self.definition(gc, rule, depth, budget, decl);
                    }
                }
                Some(ValueKind::Container { entries, .. }) => {
                    let Some(rule) = entries_of else { continue };
                    for e in entries {
                        let Some(hunterkai_ir::EntryKey::Name { name }) = &e.key else {
                            continue;
                        };
                        let server = !rule.entry_when.is_empty()
                            && local(e.value).is_some_and(|v| {
                                rule.entry_when.iter().all(|c| self.holds(c, &[v]))
                            });
                        decl.declare(name, server);
                    }
                }
                _ => {}
            }
        }
    }

    /// One definition call: its implicit fields and the entries of its `fields` argument.
    fn definition(
        &self,
        gc: u32,
        rule: &StoreFieldRule,
        depth: u32,
        budget: &mut Budget,
        decl: &mut Declared,
    ) {
        decl.implicit.extend(rule.implicit.iter().cloned());
        let Some(fields) = &rule.fields else {
            return;
        };
        if depth >= MAX_DEFINITION_DEPTH {
            self.env.hits.note(Bound::StoredDefinitionDepth, gc);
            return;
        }
        let prog = self.env.prog;
        let Some(&g) = prog.call_fn.get(gc as usize) else {
            return;
        };
        for n in self.entry_roots(prog.call(gc), g, fields) {
            self.definitions_at(n, Some(rule), depth + 1, budget, decl);
        }
    }

    /// Whether a condition on a call's argument holds there (undecided: no).
    fn call_holds(&self, c: &ArgCondition, gc: u32) -> bool {
        let prog = self.env.prog;
        let Some(arg) = &c.arg else {
            return false;
        };
        let Some(&g) = prog.call_fn.get(gc as usize) else {
            return false;
        };
        let nodes: Vec<u32> = args_for_ref(prog.call(gc), arg)
            .into_iter()
            .filter_map(|v| prog.node(g, v))
            .collect();
        self.holds(c, &nodes)
    }

    /// Whether a condition holds on these values (an argument, or an entry's declaration):
    /// `field` steps into an options object, `absent` asks whether anything is there, `path`
    /// asks for a value of an API path the pattern matches (a column type such as
    /// `sqlalchemy.Integer`), `equals` compares with a constant. A step into a value whose
    /// entries are not known, a value of no matching path, or a value that is not a constant
    /// does not satisfy it.
    fn holds(&self, c: &ArgCondition, values: &[u32]) -> bool {
        let mut nodes: Vec<u32> = values.to_vec();
        for seg in c
            .field
            .iter()
            .flat_map(|f| f.split('.'))
            .filter(|s| !s.is_empty())
        {
            let mut next = Vec::new();
            for n in nodes {
                match entries_named(self.env, self.t, self.facts, n, seg) {
                    Some(v) => next.extend(v),
                    None => return false,
                }
            }
            nodes = next;
        }
        if let Some(p) = &c.path {
            let Ok(pattern) = PathPattern::parse(p) else {
                return false;
            };
            let typed = nodes.iter().any(|&n| {
                self.facts.get(n as usize).is_some_and(|f| {
                    f.paths
                        .iter()
                        .any(|&x| pattern.matches(self.t.paths.get(x)))
                })
            });
            if !typed {
                return false;
            }
        }
        match (c.absent, &c.equals) {
            (Some(absent), _) => nodes.is_empty() == absent,
            (None, Some(lit)) => nodes.iter().any(|&n| {
                const_of(self.env, self.t, self.st, n, 0)
                    .is_some_and(|k| literal_eq(k, lit, c.ignore_case))
            }),
            (None, None) => !nodes.is_empty(),
        }
    }
}
