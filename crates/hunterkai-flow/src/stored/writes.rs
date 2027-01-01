//! Writes: the calls that put values into fields of a model's stored objects, and the fields
//! and values each one writes.
//!
//! A `stored_writes` row says where the written fields are:
//!
//! * **keywords**: each keyword argument is a field (`create(body=...)`); a keyword spread
//!   (`**data`) writes the entries of its mapping;
//! * **entries**: the entries of an object or dict argument, at an optional field path inside
//!   it (`create({ data: { body } })`); a list of objects writes each element's entries;
//! * **instance**: a model object written as a whole (`comment.save()`, `session.add(comment)`):
//!   the fields its builder set (`Comment(body=...)`, `new Comment({ body })`) and the fields
//!   the writing function stores into it (`comment.body = ...`);
//! * **changed**: every model object the function built or read and stores fields into
//!   (`session.commit()` persists them).
//!
//! An object whose entries are not known (a parameter, a call result, the request body) writes
//! every field of its model: the field is then unknown, written as `None`.
//!
//! An object's model comes from where it was made: a builder row (`Comment(...)`) or a read
//! row (`Comment.objects.get(...)`), found by walking back through merges, awaits, elements of
//! collections, module-level names and method chains the analysis does not model
//! (`Model.findById(id).exec()`).

use std::collections::BTreeMap;

use hunterkai_ir::{Call, ContainerKind, EntryKey, SpreadKind, StoreTarget, ValueKind};
use hunterkai_specs::RegistrationArg;
use hunterkai_specs::stores::StoreWriteRule;
use rustc_hash::FxHashSet;

use super::Budget;
use super::models::{ModelKey, Models};
use crate::bounds::Bound;
use crate::rules::args_for_ref;
use crate::sinks::entries_named;

/// Most values one walk back to an object's origins visits.
const MAX_ORIGIN_VISITS: usize = 256;

/// Deepest nesting of literals followed for the fields an object writes.
const MAX_ENTRY_DEPTH: u32 = 4;

/// Where a model object comes from: the call that built it or read it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Origin {
    /// The building or reading call (global call id).
    pub call: u32,
    pub model: ModelKey,
    /// Built by a builder row (its fields count when the object is written), not read.
    pub built: bool,
    /// The builder or read row.
    pub rule: String,
}

/// The values one write call puts into one field of one model.
#[derive(Clone, Debug)]
pub(crate) struct Written<'s> {
    /// The write call (global call id).
    pub call: u32,
    pub rule: &'s StoreWriteRule,
    pub model: ModelKey,
    /// The field, `None` when the values may set every field.
    pub field: Option<String>,
    /// The written values (value nodes), sorted.
    pub values: Vec<u32>,
    /// The builder and read rows the written objects come from, sorted.
    pub rules: Vec<String>,
}

/// The groups of [`Models::writes`]: (call, rule, model, field) to the rule, the written values
/// and the rows the objects come from.
type WriteGroups<'s> =
    BTreeMap<(u32, &'s str, ModelKey, Option<String>), (&'s StoreWriteRule, Vec<u32>, Vec<String>)>;

/// One field a value writes: its name (`None`: any field) and the value node.
type Entry = (Option<String>, u32);

impl<'s> Models<'_, 's, '_> {
    /// The entries a value writes as an object: the named entries of an object or dict
    /// literal (spreads of literals included), each element's entries for a list literal, and
    /// the value itself as every field otherwise. `seen` holds each (value, depth) gone through
    /// already, whose entries are in `out`: a literal spread into another one many times writes
    /// its fields once.
    fn object_entries(
        &self,
        n: u32,
        depth: u32,
        seen: &mut FxHashSet<(u32, u32)>,
        out: &mut Vec<Entry>,
    ) {
        let prog = self.env.prog;
        if !seen.insert((n, depth)) {
            return;
        }
        let Some(&g) = prog.value_fn.get(n as usize) else {
            return;
        };
        let local = |v: u32| prog.node(g, v);
        let nested = matches!(
            prog.value(n).map(|v| &v.kind),
            Some(
                ValueKind::Container { .. }
                    | ValueKind::Spread { .. }
                    | ValueKind::Phi { .. }
                    | ValueKind::Select { .. }
            )
        );
        if nested && depth >= MAX_ENTRY_DEPTH {
            self.env.hits.note(Bound::StoredEntryDepth, n);
        }
        match prog.value(n).map(|v| &v.kind) {
            Some(ValueKind::Container { container, entries }) if depth < MAX_ENTRY_DEPTH => {
                let list = matches!(
                    container,
                    ContainerKind::List | ContainerKind::Tuple | ContainerKind::Array
                );
                for e in entries {
                    let Some(v) = local(e.value) else { continue };
                    match (&e.key, list) {
                        (_, true) => self.object_entries(v, depth + 1, seen, out),
                        (Some(EntryKey::Name { name }), false) => {
                            out.push((Some(name.to_string()), v))
                        }
                        (Some(EntryKey::Spread), false) => {
                            self.object_entries(v, depth + 1, seen, out)
                        }
                        // A key chosen at run time may name any field.
                        (Some(EntryKey::Computed { .. }) | None, false) => out.push((None, v)),
                    }
                }
            }
            Some(ValueKind::Spread { value }) if depth < MAX_ENTRY_DEPTH => {
                if let Some(v) = local(*value) {
                    self.object_entries(v, depth + 1, seen, out);
                }
            }
            Some(ValueKind::Phi { inputs }) | Some(ValueKind::Select { inputs })
                if depth < MAX_ENTRY_DEPTH =>
            {
                for &i in inputs {
                    if let Some(v) = local(i) {
                        self.object_entries(v, depth + 1, seen, out);
                    }
                }
            }
            _ => out.push((None, n)),
        }
    }

    /// The values an `entries` reference names at a call: the argument, then each segment of
    /// its field path. A step into an object whose entries are not known keeps that object as
    /// a whole.
    pub(super) fn entry_roots(&self, call: &Call, g: u32, r: &RegistrationArg) -> Vec<u32> {
        let prog = self.env.prog;
        let mut nodes: Vec<u32> = args_for_ref(call, &r.arg)
            .into_iter()
            .filter_map(|v| prog.node(g, v))
            .collect();
        for seg in r
            .field
            .iter()
            .flat_map(|f| f.split('.'))
            .filter(|s| !s.is_empty())
        {
            let mut next: Vec<u32> = Vec::new();
            for n in nodes {
                match entries_named(self.env, self.t, self.facts, n, seg) {
                    Some(v) => next.extend(v),
                    None => next.push(n),
                }
            }
            nodes = next;
        }
        nodes.sort_unstable();
        nodes.dedup();
        nodes
    }

    /// The fields a call writes through its `keywords` and `entries`.
    pub(super) fn call_fields(&self, gc: u32, rule: &StoreWriteRule) -> Vec<Entry> {
        let prog = self.env.prog;
        let g = prog.call_fn[gc as usize];
        let call = prog.call(gc);
        let mut out: Vec<Entry> = Vec::new();
        let mut seen: FxHashSet<(u32, u32)> = FxHashSet::default();
        if rule.keywords {
            // A keyword an `entries` reference names holds entries, not one field.
            let reserved: Vec<&str> = rule
                .entries
                .iter()
                .filter_map(|e| match &e.arg {
                    hunterkai_specs::ArgRef::Name(n) => Some(n.as_str()),
                    hunterkai_specs::ArgRef::Pos(_) => None,
                })
                .collect();
            for a in &call.args {
                let Some(v) = prog.node(g, a.value) else {
                    continue;
                };
                match (&a.keyword, a.spread) {
                    (Some(k), _) if !reserved.contains(&k.as_str()) => {
                        out.push((Some(k.to_string()), v))
                    }
                    (None, Some(SpreadKind::Keyword)) => {
                        self.object_entries(v, 0, &mut seen, &mut out)
                    }
                    _ => {}
                }
            }
        }
        for r in &rule.entries {
            for n in self.entry_roots(call, g, r) {
                self.object_entries(n, 0, &mut seen, &mut out);
            }
        }
        out
    }

    /// Where the objects a value holds come from: builder and read calls, walking back through
    /// merges, awaits, elements of collections, module-level names and the receivers of method
    /// calls no row models. Sorted, without repeats.
    pub(super) fn origins(&self, start: u32, budget: &mut Budget) -> Vec<Origin> {
        let prog = self.env.prog;
        let mut out: Vec<Origin> = Vec::new();
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        let mut stack: Vec<u32> = vec![start];
        while let Some(n) = stack.pop() {
            if !seen.insert(n) {
                continue;
            }
            if seen.len() > MAX_ORIGIN_VISITS {
                self.env.hits.note(Bound::StoredOriginVisits, start);
                break;
            }
            if !budget.spend(1) {
                break;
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
            let Some(v) = prog.value(n) else { continue };
            match &v.kind {
                ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                    stack.extend(inputs.iter().filter_map(|&i| local(i)));
                }
                ValueKind::Await { value }
                | ValueKind::Spread { value }
                | ValueKind::Checked { value, .. } => {
                    stack.extend(local(*value));
                }
                ValueKind::Iter { iterable } => stack.extend(local(*iterable)),
                // The objects of a list written at once (`add_all([a, b])`).
                ValueKind::Container {
                    container:
                        ContainerKind::List
                        | ContainerKind::Tuple
                        | ContainerKind::Array
                        | ContainerKind::Set,
                    entries,
                } => {
                    stack.extend(entries.iter().filter_map(|e| local(e.value)));
                }
                ValueKind::Index { base, .. } | ValueKind::Unpack { base, .. } => {
                    stack.extend(local(*base));
                }
                ValueKind::Field { base, name } if name.parse::<i64>().is_ok() => {
                    stack.extend(local(*base));
                }
                ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
                    if let Some(r) = self.st.res.get(&n) {
                        stack.extend(r.nodes.iter().copied());
                    }
                }
                ValueKind::Call { call } => {
                    let Some(gc) = prog.gcall(g, *call) else {
                        continue;
                    };
                    if let Some(o) = self.origin_of_call(gc) {
                        out.push(o);
                        continue;
                    }
                    // A method chain the packs do not model (`.exec()`, `.lean()`) hands on
                    // the objects of its receiver.
                    let unmodelled = self.calls.get(gc as usize).is_some_and(|c| {
                        c.resolution == crate::calls::Resolution::Unknown && c.targets.is_empty()
                    });
                    if unmodelled
                        && let Some(c) = prog.func(g).call(*call)
                        && let Some(r) = c.receiver.and_then(local)
                    {
                        stack.push(r);
                    }
                }
                _ => {}
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// The origin a call is: a builder row's model object, or a read row's.
    fn origin_of_call(&self, gc: u32) -> Option<Origin> {
        for rule in self.write_rows(gc) {
            if !rule.builds {
                continue;
            }
            if let Some(model) = rule.model.as_ref().and_then(|m| self.model_of_call(gc, m)) {
                return Some(Origin {
                    call: gc,
                    model,
                    built: true,
                    rule: rule.id.clone(),
                });
            }
        }
        let read = self.read_row(gc)?;
        let model = self.model_of_call(gc, &read.model())?;
        Some(Origin {
            call: gc,
            model,
            built: false,
            rule: read.id().to_string(),
        })
    }

    /// The fields a builder call sets.
    fn built_fields(&self, gc: u32) -> Vec<Entry> {
        let mut out = Vec::new();
        for rule in self.write_rows(gc) {
            if rule.builds {
                out.extend(self.call_fields(gc, rule));
            }
        }
        out
    }

    /// The field stores of function `g` into objects with an origin, by origin.
    fn stores_by_origin(&self, g: u32, budget: &mut Budget) -> Vec<(Origin, Entry)> {
        let prog = self.env.prog;
        let mut out: Vec<(Origin, Entry)> = Vec::new();
        for s in &prog.func(g).stores {
            let StoreTarget::Field { base, name } = &s.target else {
                continue;
            };
            let (Some(b), Some(v)) = (prog.node(g, *base), prog.node(g, s.value)) else {
                continue;
            };
            for o in self.origins(b, budget) {
                out.push((o, (Some(name.to_string()), v)));
            }
        }
        out
    }

    /// Every field write of the scan by the rows that write (builders only build), grouped by
    /// (call, rule, model, field), in call order. At most `max` groups are kept; the rest are
    /// counted in `dropped`.
    pub(super) fn writes(
        &self,
        budget: &mut Budget,
        max: usize,
        dropped: &mut u64,
    ) -> Vec<Written<'s>> {
        let prog = self.env.prog;
        let mut groups: WriteGroups<'s> = BTreeMap::new();
        for gc in 0..prog.n_calls() {
            let rows = self.write_rows(gc);
            if rows.iter().all(|r| r.builds) {
                continue;
            }
            if !budget.spend(1) {
                break;
            }
            for rule in rows.into_iter().filter(|r| !r.builds) {
                for (model, (field, v), rules) in self.written_by(gc, rule, budget) {
                    let key = (gc, rule.id.as_str(), model, field);
                    if !groups.contains_key(&key) && groups.len() >= max {
                        *dropped += 1;
                        continue;
                    }
                    let g = groups
                        .entry(key)
                        .or_insert_with(|| (rule, Vec::new(), Vec::new()));
                    g.1.push(v);
                    g.2.extend(rules);
                }
            }
        }
        groups
            .into_iter()
            .map(|((call, _, model, field), (rule, mut values, mut rules))| {
                values.sort_unstable();
                values.dedup();
                rules.sort();
                rules.dedup();
                Written {
                    call,
                    rule,
                    model,
                    field,
                    values,
                    rules,
                }
            })
            .collect()
    }

    /// What one write row writes at one call: (model, field and value, the rows the objects
    /// come from).
    fn written_by(
        &self,
        gc: u32,
        rule: &StoreWriteRule,
        budget: &mut Budget,
    ) -> Vec<(ModelKey, Entry, Vec<String>)> {
        let prog = self.env.prog;
        let g = prog.call_fn[gc as usize];
        let call = prog.call(gc);
        let mut found: Vec<(ModelKey, Entry, Vec<String>)> = Vec::new();
        if let Some(m) = &rule.model {
            if let Some(model) = self.model_of_call(gc, m) {
                for e in self.call_fields(gc, rule) {
                    found.push((model.clone(), e, Vec::new()));
                }
            }
        } else if let Some(r) = &rule.instance {
            let mut origins: Vec<Origin> = Vec::new();
            for o in args_for_ref(call, r)
                .into_iter()
                .filter_map(|v| prog.node(g, v))
            {
                origins.extend(self.origins(o, budget));
            }
            origins.sort();
            origins.dedup();
            let fields = self.call_fields(gc, rule);
            for o in &origins {
                let rules = vec![o.rule.clone()];
                for e in &fields {
                    found.push((o.model.clone(), e.clone(), rules.clone()));
                }
                if o.built {
                    for e in self.built_fields(o.call) {
                        found.push((o.model.clone(), e, rules.clone()));
                    }
                }
            }
            if !origins.is_empty() {
                for (o, e) in self.stores_by_origin(g, budget) {
                    if origins.contains(&o) {
                        found.push((o.model, e, vec![o.rule]));
                    }
                }
            }
        } else if rule.changed {
            for (o, e) in self.stores_by_origin(g, budget) {
                found.push((o.model, e, vec![o.rule]));
            }
        }
        found
    }
}
