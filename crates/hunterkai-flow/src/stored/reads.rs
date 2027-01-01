//! Reads: where the stored fields of a model are read back.
//!
//! A read row (`stored_reads`, or a route inventory `object_reads` row) names a call whose
//! result holds objects of a model: one object, a list of them, a query set, a promise of them.
//! From each such result a forward walk over the value-flow graph follows the values that still
//! hold those objects: elements and iterations, awaits, merges, module-level and field slots,
//! calls the analysis does not model (`list(rows)`, `.lean()`), the parameters of callbacks a
//! library calls with them (`rows.map((row) => ...)`), and the parameters of functions of the
//! scan when every call passes them such objects. A field read of such an object whose name is
//! a written field of the model is a **stored read**: it may return what any request wrote
//! there. Reading another field, a method, or the object as a whole is not.
//!
//! Inside a method of a model that is a class of the scan, `self.body` or `this.body` reads the
//! stored field of whichever object the method runs on, so those reads are stored reads too.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use hunterkai_ir::{ParamKind, ValueKind};

use super::Budget;
use super::models::{ClassIndex, ModelKey, Models};
use crate::graph::{EdgeKind, Graph};

/// Most stored reads kept for one scan.
pub(crate) const MAX_SEEDS: usize = 65_536;

/// The written fields of one model: their names, or every field but the server-chosen ones.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Fields {
    /// A write wrote an object whose entries are not known.
    pub every: bool,
    pub names: BTreeSet<String>,
    /// Fields the server chooses however a whole object is written (see `fields`): `every`
    /// does not cover them, a write that names them does.
    pub server: BTreeSet<String>,
}

impl Fields {
    /// True when a request may have written the field `name`.
    pub fn has(&self, name: &str) -> bool {
        self.names.contains(name) || (self.every && !self.server.contains(name))
    }
}

/// One stored read: a field read of an object of a model.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Seed {
    /// The field read (value node).
    pub node: u32,
    pub model: ModelKey,
    pub field: String,
    /// The read call whose objects it reads (global call id) and the read rule, when the
    /// objects come from a read; `None` for a model method reading its own object.
    pub read: Option<(u32, String)>,
}

/// A read call (global call id), its rule, and the field of its result holding the objects.
type ReadCall = (u32, String, Option<String>);

/// What the walks need of the analysis.
pub(crate) struct ReadWalk<'w, 'c, 's, 'a> {
    pub models: &'w Models<'c, 's, 'a>,
    /// The classes of the scan by model, for the reads in a model's own methods.
    pub classes: &'w ClassIndex,
    pub graph: &'w Graph<'s>,
    /// The class bit the walk carries (edges that clear it are not followed).
    pub bit: u64,
}

impl ReadWalk<'_, '_, '_, '_> {
    /// True when value `v` of function `g` (a field read) is the callee of a call: a method,
    /// not stored data.
    fn is_callee(&self, g: u32, v: u32) -> bool {
        self.models
            .env
            .prog
            .func(g)
            .calls
            .iter()
            .any(|c| c.callee == v)
    }

    /// Every stored read of the scan, for the models with written fields. Sorted.
    pub fn seeds(
        &self,
        written: &BTreeMap<ModelKey, Fields>,
        budget: &mut Budget,
        dropped: &mut u64,
    ) -> Vec<Seed> {
        let prog = self.models.env.prog;
        // Read calls by model, in call order.
        let mut reads: BTreeMap<&ModelKey, Vec<ReadCall>> = BTreeMap::new();
        for gc in 0..prog.n_calls() {
            let Some(row) = self.models.read_row(gc) else {
                continue;
            };
            if !budget.spend(1) {
                break;
            }
            let Some(model) = self.models.model_of_call(gc, &row.model()) else {
                continue;
            };
            if let Some((key, _)) = written.get_key_value(&model) {
                reads.entry(key).or_default().push((
                    gc,
                    row.id().to_string(),
                    row.objects().map(str::to_string),
                ));
            }
        }
        let mut out: Vec<Seed> = Vec::new();
        for (model, calls) in reads {
            let Some(fields) = written.get(model) else {
                continue;
            };
            self.walk(model, fields, &calls, budget, &mut out);
        }
        for (model, fields) in written {
            self.method_reads(model, fields, budget, &mut out);
        }
        out.sort();
        out.dedup_by(|a, b| a.node == b.node && a.model == b.model);
        if out.len() > MAX_SEEDS {
            *dropped += (out.len() - MAX_SEEDS) as u64;
            out.truncate(MAX_SEEDS);
        }
        out
    }

    /// The forward walk from every read of one model.
    fn walk(
        &self,
        model: &ModelKey,
        fields: &Fields,
        calls: &[ReadCall],
        budget: &mut Budget,
        out: &mut Vec<Seed>,
    ) {
        let prog = self.models.env.prog;
        let t = self.models.t;
        // Holder node -> the read (index into `calls`) that first reached it, and whether the
        // node holds the read's whole result while the objects are a field of it (`rows`).
        let mut holders: BTreeMap<u32, (usize, bool)> = BTreeMap::new();
        let mut queue: VecDeque<u32> = VecDeque::new();
        let mut pending: BTreeMap<u32, (usize, bool)> = BTreeMap::new();
        for (i, (gc, _, objects)) in calls.iter().enumerate() {
            let g = prog.call_fn[*gc as usize];
            let Some(result) = prog.node(g, prog.call(*gc).result) else {
                continue;
            };
            if let std::collections::btree_map::Entry::Vacant(e) = holders.entry(result) {
                e.insert((i, objects.is_some()));
                queue.push_back(result);
            }
        }
        loop {
            while let Some(x) = queue.pop_front() {
                if !budget.spend(1) {
                    return;
                }
                let (from, wrapped) = holders.get(&x).copied().unwrap_or((0, false));
                let objects = if wrapped {
                    calls.get(from).and_then(|c| c.2.as_deref())
                } else {
                    None
                };
                for e in self.graph.out_edges(x) {
                    if e.keep & self.bit == 0
                        || e.kind.summary_only()
                        || matches!(
                            e.kind,
                            EdgeKind::Sanitized { .. } | EdgeKind::CtorDefault { .. }
                        )
                    {
                        continue;
                    }
                    let y = e.dst;
                    if holders.contains_key(&y) {
                        continue;
                    }
                    let next = if t.node_slot(y).is_some() {
                        Step::Holder
                    } else {
                        self.step(x, y, e.kind, fields, objects)
                    };
                    match next {
                        Step::Holder => {
                            holders.insert(y, (from, wrapped));
                            queue.push_back(y);
                        }
                        Step::Unwrapped => {
                            holders.insert(y, (from, false));
                            queue.push_back(y);
                        }
                        Step::Param => {
                            pending.entry(y).or_insert((from, wrapped));
                        }
                        Step::Seed(field) => {
                            if let Some((gc, rule, _)) = calls.get(from) {
                                out.push(Seed {
                                    node: y,
                                    model: model.clone(),
                                    field,
                                    read: Some((*gc, rule.clone())),
                                });
                            }
                        }
                        Step::Stop => {}
                    }
                }
            }
            // Parameters every call passes such objects to hold them too.
            let mut progressed = false;
            for (p, at) in std::mem::take(&mut pending) {
                if holders.contains_key(&p) {
                    continue;
                }
                let all = self
                    .graph
                    .in_edges(p)
                    .filter(|(_, e)| {
                        matches!(e.kind, EdgeKind::Arg { .. } | EdgeKind::CallbackArg { .. })
                    })
                    .all(|(_, e)| holders.get(&e.src).is_some_and(|h| h.1 == at.1));
                if all {
                    holders.insert(p, at);
                    queue.push_back(p);
                    progressed = true;
                } else {
                    pending.insert(p, at);
                }
            }
            if !progressed {
                break;
            }
        }
    }

    /// What reaching `y` from holder `x` over an edge of kind `kind` means. `objects` is set
    /// when `x` holds a read's whole result whose objects are that field of it.
    fn step(&self, x: u32, y: u32, kind: EdgeKind, fields: &Fields, objects: Option<&str>) -> Step {
        let prog = self.models.env.prog;
        let Some(&g) = prog.value_fn.get(y as usize) else {
            return Step::Stop;
        };
        let Some(v) = prog.value(y) else {
            return Step::Stop;
        };
        let local = |id: u32| prog.node(g, id);
        match &v.kind {
            ValueKind::Field { base, name } if local(*base) == Some(x) && objects.is_some() => {
                if objects == Some(name.as_str()) {
                    Step::Unwrapped
                } else {
                    Step::Stop
                }
            }
            ValueKind::Field { base, name } if local(*base) == Some(x) => {
                if name.parse::<i64>().is_ok() {
                    // An element by position (`rows[0]`).
                    return Step::Holder;
                }
                let own = y
                    .checked_sub(prog.fns[g as usize].vbase)
                    .unwrap_or(u32::MAX);
                if fields.has(name) && !self.is_callee(g, own) {
                    Step::Seed(name.to_string())
                } else {
                    Step::Stop
                }
            }
            // A read of an entry or a slot the objects were put into.
            ValueKind::Field { .. } => Step::Holder,
            ValueKind::Iter { .. }
            | ValueKind::Index { .. }
            | ValueKind::Await { .. }
            | ValueKind::Checked { .. }
            | ValueKind::Phi { .. }
            | ValueKind::Select { .. }
            | ValueKind::Spread { .. }
            | ValueKind::Unpack { .. }
            | ValueKind::Global { .. }
            | ValueKind::Import { .. }
            | ValueKind::Capture { .. } => Step::Holder,
            ValueKind::Param { .. } => match kind {
                EdgeKind::Arg { .. } | EdgeKind::CallbackArg { .. } => Step::Param,
                _ => Step::Holder,
            },
            ValueKind::Call { .. } => match kind {
                EdgeKind::Unknown { .. }
                | EdgeKind::Propagator { .. }
                | EdgeKind::Ret { .. }
                | EdgeKind::Summary { .. }
                | EdgeKind::CallbackRet { .. } => Step::Holder,
                _ => Step::Stop,
            },
            _ => Step::Stop,
        }
    }

    /// Field reads of `self` or `this` in the methods of a model that is a class of the scan.
    fn method_reads(
        &self,
        model: &ModelKey,
        fields: &Fields,
        budget: &mut Budget,
        out: &mut Vec<Seed>,
    ) {
        let prog = self.models.env.prog;
        for &ci in self.classes.get(model).into_iter().flatten() {
            let Some(class) = prog.classes.get(ci as usize) else {
                continue;
            };
            let m = class.module;
            // The class's id inside its module: classes are numbered module by module.
            let Some(local_class) = prog
                .mod_class_base
                .get(m as usize)
                .and_then(|&b| ci.checked_sub(b))
            else {
                continue;
            };
            let first = prog.mod_fn_base.get(m as usize).copied().unwrap_or(0);
            let count = prog.module(m).functions.len() as u32;
            for g in first..first.saturating_add(count) {
                let func = prog.func(g);
                if func.class != Some(local_class) {
                    continue;
                }
                if !budget.spend(func.values.len() as u64) {
                    return;
                }
                for (vi, v) in func.values.iter().enumerate() {
                    let ValueKind::Field { base, name } = &v.kind else {
                        continue;
                    };
                    if !fields.has(name) || self.is_callee(g, vi as u32) {
                        continue;
                    }
                    let on_self = match func.values.get(*base as usize).map(|b| &b.kind) {
                        Some(ValueKind::This) => true,
                        Some(ValueKind::Param { param }) => func
                            .params
                            .get(*param as usize)
                            .is_some_and(|p| p.kind == ParamKind::Receiver),
                        _ => false,
                    };
                    if on_self && let Some(n) = prog.node(g, vi as u32) {
                        out.push(Seed {
                            node: n,
                            model: model.clone(),
                            field: name.to_string(),
                            read: None,
                        });
                    }
                }
            }
        }
    }
}

/// What the forward walk does with a value it reaches.
enum Step {
    /// The value holds what its holder holds.
    Holder,
    /// The field of a read's result that holds the objects.
    Unwrapped,
    /// A parameter: it holds them when every call passes them.
    Param,
    /// A stored read of this field.
    Seed(String),
    Stop,
}
