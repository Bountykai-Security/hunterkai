//! Models: the name a stored-values row gives the model of a call, and the calls that build or
//! read a model's objects.
//!
//! Writes and reads are paired by their model. A model is named like the route inventory names
//! the model of an object read: by the name a receiver chain starts from (`Comment` in
//! `Comment.objects.create`), the receiver's last field (`comment` in
//! `prisma.comment.findMany`), the first argument of the call a receiver chain comes from
//! (`session.query(Comment).all()`), an argument (`session.get(Comment, key)`, or the first
//! argument naming a model of the calls that build a statement, `select(Comment).where(...)`),
//! or the callee of a constructor. A name that refers to a class of the scan is that class's own
//! name, so an import alias names the same model. A parameter names no model: what a helper
//! receives is not known here.
//!
//! A model is also scoped to its **application** (`reach::weak_parts`, as the CSRF pointers
//! scope their controls): the modules one import connects, directly or through others. Two
//! unrelated applications of one scan that each have a `Comment` model do not pair.
//!
//! The route inventory names the model of each object read with the same helper
//! ([`Models::model_name`] with [`Naming::Display`], through `view::ProgramView`). Display
//! naming shows the name the code reads the model through: an import alias is the alias, a
//! parameter is named by its own name, and an argument is named by the name its chain starts
//! from (`get_object_or_404(Note.objects.using(REPLICA), ...)` reads `Note`, not the argument
//! of a call along the chain).

use std::collections::BTreeMap;

use hunterkai_core::LangFamily;
use hunterkai_ir::{Call, ValueKind};
use hunterkai_specs::routes::ObjectReadRule;
use hunterkai_specs::stores::{StoreModel, StoreModelSite, StoreReadRule, StoreWriteRule};

use super::Budget;
use crate::bind::Static;
use crate::bounds::Bound;
use crate::calls::CallInfo;
use crate::facts::{Ent, NodeFacts};
use crate::paths::PathId;
use crate::resolve::{Env, Tables};
use crate::rules::{args_for_ref, positional_arg};

/// Most steps of one walk to the name a model is read through.
const MAX_NAME_STEPS: usize = 16;

/// A model as stored-values rows pair writes and reads: its language family, its application
/// and its name.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct ModelKey {
    pub family: LangFamily,
    /// The application of the module that names it (see the module docs); `u32::MAX` when the
    /// scan's applications are not known, which puts every module in one application.
    pub app: u32,
    pub name: String,
}

/// The classes of the scan (program class ids, ascending) by the model their name, language
/// family and application make: built once per run ([`Models::class_index`]), so looking up the
/// classes of a model walks nothing.
pub(crate) type ClassIndex = BTreeMap<ModelKey, Vec<u32>>;

/// How [`Models::model_name`] names a model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Naming {
    /// For pairing writes and reads: only a class of the scan, a module-level name, an import
    /// or a captured name names a model; a parameter names none.
    Pairing,
    /// For showing the model of a read (the route inventory): the name the code reads it
    /// through. A class is not replaced by its own name (an import alias stays the alias), a
    /// parameter is named by its own name too, and an argument by the name its chain of
    /// receivers, fields and calls starts from.
    Display,
}

/// A read row matched at a call: a stored-values read or a route inventory object read.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ReadRow<'s> {
    Stored(&'s StoreReadRule),
    Object(&'s ObjectReadRule),
}

impl ReadRow<'_> {
    pub fn id(&self) -> &str {
        match self {
            ReadRow::Stored(r) => &r.id,
            ReadRow::Object(r) => &r.id,
        }
    }

    pub fn model(&self) -> StoreModel {
        match self {
            ReadRow::Stored(r) => r.model.clone(),
            ReadRow::Object(r) => StoreModel::from(&r.model),
        }
    }

    /// The field of the result that holds the objects, when not the result itself.
    pub fn objects(&self) -> Option<&str> {
        match self {
            ReadRow::Stored(r) => r.objects.as_deref(),
            ReadRow::Object(_) => None,
        }
    }
}

/// What model naming needs of the bound program.
pub(crate) struct Models<'c, 's, 'a> {
    pub env: &'c Env<'s, 'a>,
    pub t: &'c Tables,
    pub st: &'c Static,
    pub facts: &'c NodeFacts,
    pub calls: &'c [CallInfo<'s>],
    /// Each module's application (by program module index); a module past its end is in one
    /// shared application.
    pub applications: &'c [u32],
}

impl<'s> Models<'_, 's, '_> {
    /// The application of a function's module.
    pub fn app_of_fn(&self, g: u32) -> u32 {
        let m = self.env.prog.fn_module(g);
        self.applications
            .get(m as usize)
            .copied()
            .unwrap_or(u32::MAX)
    }

    /// The application of a module.
    pub fn app_of_module(&self, m: u32) -> u32 {
        self.applications
            .get(m as usize)
            .copied()
            .unwrap_or(u32::MAX)
    }

    /// Every class of the scan by the model it is (see [`ClassIndex`]). Each class costs one
    /// unit of `budget`; when it runs out, the classes not yet seen are left out.
    pub fn class_index(&self, budget: &mut Budget) -> ClassIndex {
        let prog = self.env.prog;
        let mut out = ClassIndex::new();
        for (ci, class) in prog.classes.iter().enumerate() {
            if !budget.spend(1) {
                break;
            }
            let m = class.module;
            let Some(family) = prog.fam.get(m as usize).copied().flatten() else {
                continue;
            };
            let key = ModelKey {
                family,
                app: self.app_of_module(m),
                name: class.class.name.to_string(),
            };
            out.entry(key).or_default().push(ci as u32);
        }
        out
    }

    /// The callee paths of a call, with the library base classes of a class of the scan it
    /// builds (`Comment(...)` of a `models.Model` subclass is a call of that base too), as call
    /// resolution lists them (without the classes a call in production code cannot build).
    pub fn call_paths(&self, gc: u32) -> Vec<PathId> {
        let mut out: Vec<PathId> = self
            .calls
            .get(gc as usize)
            .map(|c| {
                c.callee_paths
                    .iter()
                    .chain(&c.class_paths)
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The write rows a call matches, sorted by id, without repeats.
    pub fn write_rows(&self, gc: u32) -> Vec<&'s StoreWriteRule> {
        let prog = self.env.prog;
        let Some(fam) = prog.family_of_fn(prog.call_fn[gc as usize]) else {
            return Vec::new();
        };
        let mut out: Vec<&'s StoreWriteRule> = Vec::new();
        for p in self.call_paths(gc) {
            for r in self.env.specs.stored_writes(fam, self.t.paths.get(p)) {
                if !out.iter().any(|x| x.id == r.id) {
                    out.push(r);
                }
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// The first read row (by id) a call matches: a stored read before an object read.
    pub fn read_row(&self, gc: u32) -> Option<ReadRow<'s>> {
        let prog = self.env.prog;
        let fam = prog.family_of_fn(prog.call_fn[gc as usize])?;
        let paths = self.call_paths(gc);
        let mut stored: Vec<&'s StoreReadRule> = Vec::new();
        let mut objects: Vec<&'s ObjectReadRule> = Vec::new();
        for &p in &paths {
            let path = self.t.paths.get(p);
            stored.extend(self.env.specs.stored_reads(fam, path));
            objects.extend(self.env.specs.object_reads(fam, path));
        }
        stored.sort_by(|a, b| a.id.cmp(&b.id));
        objects.sort_by(|a, b| a.id.cmp(&b.id));
        stored
            .first()
            .map(|r| ReadRow::Stored(r))
            .or_else(|| objects.first().map(|r| ReadRow::Object(r)))
    }

    /// The class of the scan a value refers to as a class object, the smallest id when several.
    fn class_of(&self, n: u32) -> Option<u32> {
        self.facts
            .get(n as usize)?
            .ents
            .iter()
            .filter_map(|e| match e {
                Ent::Class(c) => Some(*c),
                _ => None,
            })
            .min()
    }

    fn class_name(&self, c: u32) -> Option<String> {
        self.env
            .prog
            .classes
            .get(c as usize)
            .map(|ci| ci.class.name.to_string())
            .filter(|n| !n.is_empty())
    }

    /// The name a value is read through: a module-level name, an import's local name or a
    /// captured name, walking down receivers, fields and calls to the value a chain starts
    /// from. When pairing, a value that refers to a class of the scan is that class's own name,
    /// and a parameter names nothing; for display, a parameter is named by its own name.
    pub fn root_name(&self, start: u32, naming: Naming) -> Option<String> {
        let prog = self.env.prog;
        let mut n = start;
        for _ in 0..MAX_NAME_STEPS {
            if naming == Naming::Pairing
                && let Some(c) = self.class_of(n)
            {
                return self.class_name(c);
            }
            let g = *prog.value_fn.get(n as usize)?;
            let func = prog.func(g);
            let local = |v: u32| prog.node(g, v);
            match &prog.value(n)?.kind {
                ValueKind::Global { name } => return Some(name.to_string()),
                ValueKind::Import { import } => {
                    let m = prog.module(prog.fn_module(g));
                    return m.import(*import).map(|i| i.local.to_string());
                }
                ValueKind::Class { class } => {
                    let m = prog.fn_module(g);
                    return prog
                        .gclass(m, *class)
                        .and_then(|c| self.class_name(c))
                        .or_else(|| prog.module(m).class(*class).map(|c| c.name.to_string()));
                }
                ValueKind::Capture { capture } => {
                    return func
                        .captures
                        .get(*capture as usize)
                        .map(|c| c.name.to_string());
                }
                ValueKind::Param { param } if naming == Naming::Display => {
                    return func.params.get(*param as usize).map(|p| p.name.to_string());
                }
                ValueKind::Field { base, .. } | ValueKind::Index { base, .. } => n = local(*base)?,
                ValueKind::Await { value } | ValueKind::Checked { value, .. } => n = local(*value)?,
                ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                    n = local(*inputs.first()?)?
                }
                ValueKind::Call { call } => {
                    let c = func.call(*call)?;
                    n = local(c.receiver.unwrap_or(c.callee))?;
                }
                _ => return None,
            }
        }
        self.env.hits.note(Bound::StoredNameSteps, start);
        None
    }

    /// True for a value that names a model: a class of the scan, or a name (not a literal, a
    /// parameter or a computed value). A captured name counts when pairing only.
    fn model_like(&self, n: u32, naming: Naming) -> bool {
        if self.class_of(n).is_some() {
            return true;
        }
        match self.env.prog.value(n).map(|v| &v.kind) {
            Some(ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Field { .. }) => {
                true
            }
            Some(ValueKind::Capture { .. }) => naming == Naming::Pairing,
            _ => false,
        }
    }

    /// The model named by the first argument of a call of a chain that names one, walking from
    /// `start` down the receivers of the calls (`select(Comment).where(...)`). With
    /// `with_receiver`, only calls that have a receiver count (`session.query(Comment)`). When
    /// pairing, the walk also goes through awaits.
    fn chain_model(
        &self,
        start: Option<u32>,
        with_receiver: bool,
        naming: Naming,
    ) -> Option<String> {
        let prog = self.env.prog;
        let mut cur = start;
        for _ in 0..MAX_NAME_STEPS {
            let n = cur?;
            let g = *prog.value_fn.get(n as usize)?;
            let local = |v: u32| prog.node(g, v);
            match &prog.value(n)?.kind {
                ValueKind::Call { call } => {
                    let c = prog.func(g).call(*call)?;
                    let first = positional_arg(c, 0).and_then(local);
                    if let Some(a) = first
                        && (!with_receiver || c.receiver.is_some())
                        && self.model_like(a, naming)
                    {
                        return self.root_name(a, naming);
                    }
                    cur = c.receiver.and_then(local);
                }
                ValueKind::Field { base, .. } => cur = local(*base),
                ValueKind::Await { value } | ValueKind::Checked { value, .. }
                    if naming == Naming::Pairing =>
                {
                    cur = local(*value)
                }
                _ => return None,
            }
        }
        if let Some(n) = cur {
            self.env.hits.note(Bound::StoredNameSteps, n);
        }
        None
    }

    /// The model a row names at call `gc`, for pairing: its family, application and name.
    pub fn model_of_call(&self, gc: u32, model: &StoreModel) -> Option<ModelKey> {
        let prog = self.env.prog;
        let g = *prog.call_fn.get(gc as usize)?;
        let family = prog.family_of_fn(g)?;
        let name = self.model_name(gc, model, Naming::Pairing)?;
        Some(ModelKey {
            family,
            app: self.app_of_fn(g),
            name,
        })
    }

    /// The name of the model a row names at call `gc`: never empty when pairing; for display,
    /// the name as written, which an unnamed class leaves empty.
    pub fn model_name(&self, gc: u32, model: &StoreModel, naming: Naming) -> Option<String> {
        let prog = self.env.prog;
        let g = *prog.call_fn.get(gc as usize)?;
        let call: &Call = prog.call(gc);
        let node = |v: u32| prog.node(g, v);
        let name = match model {
            StoreModel::Named(StoreModelSite::Receiver) => {
                self.root_name(node(call.receiver?)?, naming)
            }
            StoreModel::Named(StoreModelSite::ReceiverField) => {
                match &prog.value(node(call.receiver?)?)?.kind {
                    ValueKind::Field { name, .. } => Some(name.to_string()),
                    _ => None,
                }
            }
            StoreModel::Named(StoreModelSite::ReceiverCall) => {
                self.chain_model(call.receiver.and_then(node), true, naming)
            }
            StoreModel::Named(StoreModelSite::Callee) => self.root_name(node(call.callee)?, naming),
            StoreModel::Arg(r) => {
                let a = args_for_ref(call, r).into_iter().find_map(node)?;
                match naming {
                    // The name the argument's chain starts from: a call's argument along the
                    // chain (`.using(REPLICA)`, `.filter(VISIBLE)`) is not the model.
                    Naming::Display => self.root_name(a, naming),
                    Naming::Pairing if self.model_like(a, naming) => self.root_name(a, naming),
                    Naming::Pairing => self.chain_model(Some(a), false, naming),
                }
            }
        }?;
        (naming == Naming::Display || !name.is_empty()).then_some(name)
    }
}
