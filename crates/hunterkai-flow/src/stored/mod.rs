//! Stored cross-site scripting: request data written to a database through an ORM or database
//! client, read back by a later read of the same model, and rendered without escaping.
//!
//! The store between the write and the read is **modelled, not proved**: nothing checks that the
//! read returns the row the write stored, that the field is not cleaned in between, or that the
//! write runs before the read. So every finding of this module stays Plausible with the
//! blocking cause `modelled-store`, and lists the write and the read it rests on.
//!
//! The stage runs after the main witnesses, on the same graph:
//!
//! 1. **Writes** ([`writes`]): calls the `stored_writes` rows name, with the model and the
//!    fields each one writes. A write counts when a written value carries the stored class in
//!    the main propagation: request data that no sanitizer for HTML cleared.
//! 2. **Write witnesses**: the main witness search, from the sources to each written value, as
//!    if the write were a sink. A write without a witness counts for nothing.
//! 3. **Reads** ([`reads`]): the field reads of the objects the read rows return (and of
//!    `self` in the model's own methods) whose name is a written field of the model, or any
//!    name when a write wrote an object whose fields are not known.
//! 4. **Stored propagation**: the stored class propagated from those reads over the graph, and
//!    the cross-site scripting sinks (reflected and DOM) fired for it.
//! 5. **Read witnesses**: the witness search from those reads to the sinks.
//! 6. **Joining**: each read witness is joined to the best write witness of each root cause that
//!    wrote its field, into one candidate of class `xss-stored` whose evidence runs from the
//!    request source to the write, then from the read to the sink. One candidate is kept per
//!    sink construct and root cause.
//!
//! Models are paired by name ([`models`]): the same model name in the same language family and
//! the same application (the modules one import connects, directly or through others). A name
//! is not a proof of the same table, which is one more reason the store stays modelled.
//!
//! A write of an object whose entries are not known (`Model.create(req.body)`) writes every
//! field of its model, except the fields the model declares as chosen by the server: keys the
//! database generates, fields the library sets on every save and the fields a library adds to
//! every model ([`fields`]).
//!
//! Every walk counts against `max_stored_visits`, and so does each class, module-level binding
//! and call indexed once per run to find a model's declarations and methods (a model is then
//! looked up, not searched for); the write groups and reads kept are bounded too. A bound
//! reached is a `stored` capped stage, and the stage then reports what it found.
//! [`StoredStats`] also counts what the stage modelled (write groups, writes of request data,
//! stored reads and write-read pairs) for the coverage ledger, so a scan without stored results
//! says where the chain stopped.

mod fields;
mod models;
mod reads;
mod writes;

pub(crate) use models::{Models, Naming};

use std::collections::BTreeMap;
use std::sync::OnceLock;

use hunterkai_core::record::{AtomRole, AtomUse, Location, StepKind, WitnessStep};
use hunterkai_core::{BlockingCause, EdgeTier, VulnClass};
use hunterkai_specs::stores::StoreWriteRule;
use hunterkai_specs::{AtomTests, SinkAtom, SinkKind, SourceLabel};

use crate::bind::Static;
use crate::calls::CallInfo;
use crate::facts::NodeFacts;
use crate::graph::{Edge, Graph};
use crate::near_sanitizers;
use crate::propagate::{self, Masks};
use crate::resolve::{Env, Tables};
use crate::result::{ChopChecks, FlowCandidate, SourceKind, UnlistedGuards, places_besides};
use crate::rules::RulesOut;
use crate::sinks::{self, SinkSite, SiteRef, Taint};
use crate::sources::SourceFact;
use crate::summary::Summaries;
use crate::test_code::TestCode;
use crate::witness::{
    self, ChopIndex, MAX_ALT, ScanBudget, Unwritten, WitnessCtx, WitnessRun, WitnessStats,
    chop_checks,
};

use fields::DeclarationIndex;
use models::{ClassIndex, ModelKey};
use reads::{Fields, ReadWalk, Seed};
use writes::Written;

/// Most (write call, rule, model, field) groups kept for one scan.
pub(crate) const MAX_WRITES: usize = 4096;

/// The fix note of the write half's internal sink atom (never reported on its own).
const WRITE_FIX_NOTE: &str = "xss-escape-output";

/// A count of the stage's work against `max_stored_visits`.
pub(crate) struct Budget {
    total: u64,
    left: u64,
    /// The bound was reached.
    pub exhausted: bool,
}

impl Budget {
    fn new(total: u64) -> Budget {
        Budget {
            total,
            left: total,
            exhausted: false,
        }
    }

    /// The units spent so far.
    fn spent(&self) -> u64 {
        self.total.saturating_sub(self.left)
    }

    /// Spend `n` units; false (and exhausted) when fewer are left.
    pub fn spend(&mut self, n: u64) -> bool {
        if self.left < n {
            self.left = 0;
            self.exhausted = true;
            return false;
        }
        self.left -= n;
        true
    }
}

/// What the stage counted, for the coverage ledger: what it modelled, and its capped stages.
#[derive(Default)]
pub(crate) struct StoredStats {
    /// The stage ran: the scan has stored-write rows and sinks that render HTML.
    pub ran: bool,
    /// Units of `max_stored_visits` spent.
    pub visits: u64,
    /// (write call, rule, model, field) groups the write rows matched.
    pub write_groups: u64,
    /// Write groups whose values carry request data, with a witness from a source.
    pub request_writes: u64,
    /// Stored reads: field reads of read objects (or of a model's own object) whose field a
    /// request may have written.
    pub reads: u64,
    /// (write group, read group) pairs of one model and field: the stores modelled.
    pub pairs: u64,
    /// `max_stored_visits` was reached.
    pub visits_capped: bool,
    /// Write groups left out past [`MAX_WRITES`].
    pub writes_dropped: u64,
    /// Stored reads left out past [`reads::MAX_SEEDS`].
    pub reads_dropped: u64,
    /// The stored propagation reached `max_propagation_visits`.
    pub propagation_capped: bool,
    /// The two witness searches of the stage.
    pub witness: WitnessStats,
}

/// Everything the stage reads of the analysis.
pub(crate) struct Inputs<'w, 's, 'a> {
    pub env: &'w Env<'s, 'a>,
    pub t: &'w Tables,
    pub st: &'w Static,
    pub facts: &'w NodeFacts,
    pub calls: &'w [CallInfo<'s>],
    pub graph: &'w Graph<'s>,
    pub masks: &'w Masks,
    pub sources: &'w [SourceFact],
    /// Every sink site of the main analysis.
    pub sites: &'w [SinkSite<'s>],
    pub sums: &'w Summaries,
    pub rules: &'w RulesOut,
    pub global_capped: bool,
    /// Each module's application (by program module index, `reach::weak_parts`); a module past
    /// its end is in one shared application.
    pub applications: &'w [u32],
    /// What the chops of the scan's witness searches are asked about.
    pub chops: &'w OnceLock<ChopIndex>,
}

/// True for the classes whose sinks render HTML: their sinks are the sinks of stored data too.
fn renders_html(class: VulnClass) -> bool {
    matches!(class, VulnClass::XssReflected | VulnClass::XssDom)
}

/// The internal sink atom of a write: the write half's witness ends there.
fn write_atom(rule: &StoreWriteRule) -> SinkAtom {
    SinkAtom {
        id: rule.id.clone(),
        paths: rule.paths.clone(),
        kind: SinkKind::Call,
        class: VulnClass::XssStored,
        args: None,
        field: None,
        position: None,
        when: Vec::new(),
        unless: Vec::new(),
        also_tainted: Vec::new(),
        backslash_escapes: false,
        values_later: false,
        heuristic: false,
        served: None,
        whole_directory: None,
        in_folder: false,
        harmful_only_if: None,
        text_keys: Vec::new(),
        pattern_keys: Vec::new(),
        shallow: false,
        deep_with: Vec::new(),
        deep_when: Vec::new(),
        fix_note: WRITE_FIX_NOTE.to_string(),
        note: None,
        tests: AtomTests::default(),
    }
}

/// A rendering sink's atom for stored data: the same atom, of the stored class.
fn stored_atom(a: &SinkAtom) -> SinkAtom {
    SinkAtom {
        class: VulnClass::XssStored,
        ..a.clone()
    }
}

/// The key a stored read's root cause is searched under: its group's index.
fn read_key(i: usize) -> String {
    format!("stored-read-{i:06}")
}

fn group_of_key(key: &str) -> Option<usize> {
    key.strip_prefix("stored-read-")?.parse().ok()
}

/// One group of stored reads with one root cause key: a model's field, read through one read.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ReadGroup {
    model: ModelKey,
    field: String,
    read: Option<(u32, String)>,
}

/// True when the stage may run on a scan with sink sites `sites`: some sink renders HTML and a
/// spec pack has stored-write rows. Otherwise it finds nothing and spends nothing.
pub(crate) fn may_run(env: &Env<'_, '_>, sites: &[SinkSite<'_>]) -> bool {
    sites.iter().any(|s| renders_html(s.atom.class))
        && [
            hunterkai_core::LangFamily::Python,
            hunterkai_core::LangFamily::Js,
        ]
        .into_iter()
        .any(|f| env.specs.has_stored_writes(f))
}

/// The stored cross-site scripting candidates of the scan, each with the check sites of its
/// chops (see the module docs). The stage's two witness searches spend from the scan's witness
/// budget `witness_budget`, after the main search.
pub(crate) fn candidates(
    inp: &Inputs<'_, '_, '_>,
    witness_budget: &mut ScanBudget,
    stats: &mut StoredStats,
) -> Vec<(FlowCandidate, ChopChecks)> {
    let env = inp.env;
    let bit = VulnClass::XssStored.bit();
    if !may_run(env, inp.sites) {
        return Vec::new();
    }
    let html_sites: Vec<&SinkSite<'_>> = inp
        .sites
        .iter()
        .filter(|s| renders_html(s.atom.class))
        .collect();
    let models = Models {
        env,
        t: inp.t,
        st: inp.st,
        facts: inp.facts,
        calls: inp.calls,
        applications: inp.applications,
    };
    stats.ran = true;
    let mut budget = Budget::new(env.opts.bounds.max_stored_visits);
    let found = run(
        inp,
        &models,
        &html_sites,
        bit,
        &mut budget,
        witness_budget,
        stats,
    );
    stats.visits_capped |= budget.exhausted;
    stats.visits = budget.spent();
    found
}

fn run(
    inp: &Inputs<'_, '_, '_>,
    models: &Models<'_, '_, '_>,
    html_sites: &[&SinkSite<'_>],
    bit: u64,
    budget: &mut Budget,
    witness_budget: &mut ScanBudget,
    stats: &mut StoredStats,
) -> Vec<(FlowCandidate, ChopChecks)> {
    let env = inp.env;
    let prog = env.prog;
    // 1. Writes whose values carry the stored class.
    let all_writes = models.writes(budget, MAX_WRITES, &mut stats.writes_dropped);
    stats.write_groups = all_writes.len() as u64;
    let written: Vec<Written<'_>> = all_writes
        .into_iter()
        .filter(|w| w.values.iter().any(|&v| inp.masks.all(v) & bit != 0))
        .collect();
    if written.is_empty() {
        return Vec::new();
    }
    // 2. Write witnesses: the written values as the dangerous arguments of internal sinks.
    let write_atoms: Vec<SinkAtom> = written.iter().map(|w| write_atom(w.rule)).collect();
    let mut write_sites: Vec<SinkSite<'_>> = Vec::with_capacity(written.len());
    for (i, (w, atom)) in written.iter().zip(&write_atoms).enumerate() {
        let call = prog.call(w.call);
        let Some(path) = inp
            .calls
            .get(w.call as usize)
            .and_then(|c| c.callee_paths.first().copied())
        else {
            continue;
        };
        write_sites.push(SinkSite {
            atom,
            site: SiteRef::Written(i as u32),
            func: prog.call_fn[w.call as usize],
            span: call.span,
            // The write's index: its candidates carry it back as their sink text.
            text: i.to_string(),
            dangerous: w.values.clone(),
            spreads: Vec::new(),
            also: Vec::new(),
            path,
            undecided: None,
            conditions_held: 0,
            served: None,
        });
    }
    let main_mask = |n: u32| inp.masks.all(n);
    let main_seeds = |n: u32| inp.masks.seed(n);
    let consts = |n: u32, budget: &mut sinks::TextBudget| {
        sinks::const_str_within(env, inp.t, inp.st, n, 0, budget)
    };
    let main_taint = Taint {
        graph: inp.graph,
        mask: &main_mask,
        seeds: &main_seeds,
        consts: &consts,
        st: inp.st,
        facts: inp.facts,
        calls: inp.calls,
        landings: sinks::SharedLandings::new(env),
    };
    let write_firings = sinks::fire(env, inp.t, &main_taint, &write_sites);
    let wctx = WitnessCtx {
        env,
        t: inp.t,
        graph: inp.graph,
        masks: inp.masks,
        calls: inp.calls,
        sites: &write_sites,
        sources: inp.sources,
        sums: inp.sums,
        rules: inp.rules,
        global_capped: inp.global_capped,
        chops: inp.chops,
    };
    let write_halves = witness::drafts(
        &wctx,
        &write_firings,
        WitnessRun::StoredWrites,
        witness_budget,
        &mut stats.witness,
    );
    // The written fields of each model, from the writes that have a witness.
    let mut fields: BTreeMap<ModelKey, Fields> = BTreeMap::new();
    let mut halves_of: Vec<(usize, usize)> = Vec::new();
    for (h, (c, _)) in write_halves.iter().enumerate() {
        let Some(w) = c
            .sink_text
            .parse::<usize>()
            .ok()
            .and_then(|i| written.get(i).map(|w| (i, w)))
        else {
            continue;
        };
        let f = fields.entry(w.1.model.clone()).or_default();
        match &w.1.field {
            Some(name) => {
                f.names.insert(name.clone());
            }
            None => f.every = true,
        }
        halves_of.push((h, w.0));
    }
    let mut with_witness: Vec<usize> = halves_of.iter().map(|&(_, w)| w).collect();
    with_witness.sort_unstable();
    with_witness.dedup();
    stats.request_writes = with_witness.len() as u64;
    if fields.is_empty() {
        return Vec::new();
    }
    // The classes of the scan by model, once: the declarations and methods of each model.
    let classes: ClassIndex = models.class_index(budget);
    // The fields the server chooses, for the models written as whole objects.
    if fields.values().any(|f| f.every) {
        let index: DeclarationIndex<'_> = models.declaration_index(budget);
        for (model, f) in fields.iter_mut().filter(|(_, f)| f.every) {
            f.server = models.server_fields(model, &classes, &index, budget);
        }
    }
    // 3. Stored reads.
    let walk = ReadWalk {
        models,
        classes: &classes,
        graph: inp.graph,
        bit,
    };
    let seeds: Vec<Seed> = walk.seeds(&fields, budget, &mut stats.reads_dropped);
    if seeds.is_empty() {
        return Vec::new();
    }
    let mut groups: Vec<ReadGroup> = seeds
        .iter()
        .map(|s| ReadGroup {
            model: s.model.clone(),
            field: s.field.clone(),
            read: s.read.clone(),
        })
        .collect();
    groups.sort();
    groups.dedup();
    stats.reads = seeds.len() as u64;
    stats.pairs = pairs(&written, &with_witness, &groups, &fields);
    let read_sources: Vec<SourceFact> = seeds
        .iter()
        .filter_map(|s| {
            let g = ReadGroup {
                model: s.model.clone(),
                field: s.field.clone(),
                read: s.read.clone(),
            };
            let i = groups.binary_search(&g).ok()?;
            Some(SourceFact {
                node: s.node,
                atom: read_key(i),
                role: AtomRole::Source,
                kind: SourceKind::Api,
                label: SourceLabel::Database,
                classes: bit,
                heuristic: false,
                text: String::new(),
                path: None,
                guarded_by: Vec::new(),
                harmful_only_if: None,
                holds: crate::texts::Holds::Anything,
            })
        })
        .collect();
    // 4. The stored class from the reads, and the rendering sinks it reaches.
    let start: Vec<(u32, u64)> = seeds.iter().map(|s| (s.node, bit)).collect();
    let is_shared = |e: &Edge| witness::is_shared_hop(env.prog, inp.t, inp.graph, e);
    let bound = env.opts.bounds.max_propagation_visits;
    let masks: Masks = propagate::propagate(inp.graph, &start, bound, is_shared);
    stats.propagation_capped |= masks.capped;
    let stored_atoms: Vec<SinkAtom> = html_sites.iter().map(|s| stored_atom(s.atom)).collect();
    let stored_sites: Vec<SinkSite<'_>> = html_sites
        .iter()
        .zip(&stored_atoms)
        .map(|(s, atom)| SinkSite {
            atom,
            site: s.site,
            func: s.func,
            span: s.span,
            text: s.text.clone(),
            dangerous: s.dangerous.clone(),
            spreads: s.spreads.clone(),
            also: s.also.clone(),
            path: s.path,
            undecided: s.undecided.clone(),
            conditions_held: s.conditions_held,
            served: s.served.clone(),
        })
        .collect();
    let stored_mask = |n: u32| masks.all(n);
    let stored_seeds = |n: u32| masks.seed(n);
    let stored_taint = Taint {
        graph: inp.graph,
        mask: &stored_mask,
        seeds: &stored_seeds,
        consts: &consts,
        st: inp.st,
        facts: inp.facts,
        calls: inp.calls,
        landings: sinks::SharedLandings::new(env),
    };
    let read_firings = sinks::fire(env, inp.t, &stored_taint, &stored_sites);
    if read_firings.is_empty() {
        return Vec::new();
    }
    // 5. Read witnesses.
    let rctx = WitnessCtx {
        env,
        t: inp.t,
        graph: inp.graph,
        masks: &masks,
        calls: inp.calls,
        sites: &stored_sites,
        sources: &read_sources,
        sums: inp.sums,
        rules: inp.rules,
        global_capped: inp.global_capped,
        chops: inp.chops,
    };
    let read_halves = witness::drafts(
        &rctx,
        &read_firings,
        WitnessRun::StoredReads,
        witness_budget,
        &mut stats.witness,
    );
    // 6. Join.
    let tests = TestCode::new(prog, env.opts);
    let join = Join {
        models,
        written: &written,
        write_ctx: &wctx,
        write_halves: &write_halves,
        halves_of: &halves_of,
        groups: &groups,
        fields: &fields,
        tests: &tests,
    };
    join.all(&rctx, &read_halves)
}

/// True when write `w` stored the field a read group reads: the same model, and the write's
/// field, or every field the server does not choose.
fn writes_field(w: &Written<'_>, g: &ReadGroup, fields: &BTreeMap<ModelKey, Fields>) -> bool {
    if w.model != g.model {
        return false;
    }
    match &w.field {
        Some(f) => *f == g.field,
        None => !fields
            .get(&g.model)
            .is_some_and(|f| f.server.contains(&g.field)),
    }
}

/// The (write group, read group) pairs of one model and field whose write has a witness: the
/// stores the stage models. Counted per model and field, so the count costs the groups, not
/// their product.
fn pairs(
    written: &[Written<'_>],
    with_witness: &[usize],
    groups: &[ReadGroup],
    fields: &BTreeMap<ModelKey, Fields>,
) -> u64 {
    // Per model: the writes of each named field, and the writes of every field.
    let mut named: BTreeMap<(&ModelKey, &str), u64> = BTreeMap::new();
    let mut every: BTreeMap<&ModelKey, u64> = BTreeMap::new();
    for w in with_witness.iter().filter_map(|&i| written.get(i)) {
        match &w.field {
            Some(f) => *named.entry((&w.model, f.as_str())).or_default() += 1,
            None => *every.entry(&w.model).or_default() += 1,
        }
    }
    let mut n = 0u64;
    for g in groups {
        n = n.saturating_add(
            named
                .get(&(&g.model, g.field.as_str()))
                .copied()
                .unwrap_or(0),
        );
        let server = fields
            .get(&g.model)
            .is_some_and(|f| f.server.contains(&g.field));
        if !server {
            n = n.saturating_add(every.get(&g.model).copied().unwrap_or(0));
        }
    }
    n
}

/// One joined candidate per sink construct (path and span) and root cause: the source atom, and
/// whether the source lies in test code.
type JoinKey<'j> = (&'j str, u32, u32, &'j str, bool);

/// A joined candidate before it is written: its halves, and how it compares with another one of
/// its key.
struct Pair {
    /// (weakest edge, steps of the whole evidence): the smaller one is kept, the first of equals.
    rank: (EdgeTier, usize),
    /// Indices of the read half, its group, the write half and its write.
    read: usize,
    group: usize,
    write_half: usize,
    write: usize,
}

/// A half with all its evidence written, and its check sites.
fn whole(
    ctx: &WitnessCtx<'_, '_>,
    (half, unwritten): &(FlowCandidate, Unwritten),
) -> (FlowCandidate, ChopChecks) {
    let mut half = half.clone();
    let checks = unwritten.write(ctx, &mut half);
    (half, checks)
}

/// Joining read witnesses to write witnesses.
struct Join<'j, 'c, 's, 'a> {
    models: &'j Models<'c, 's, 'a>,
    written: &'j [Written<'s>],
    /// What the write halves were searched with.
    write_ctx: &'j WitnessCtx<'j, 's>,
    write_halves: &'j [(FlowCandidate, Unwritten)],
    /// (write half, its write) pairs.
    halves_of: &'j [(usize, usize)],
    groups: &'j [ReadGroup],
    /// The written fields of each model, with the server-chosen ones.
    fields: &'j BTreeMap<ModelKey, Fields>,
    /// Which sources lie in test code: their root causes stay apart, as in the searches.
    tests: &'j TestCode<'j>,
}

impl<'s> Join<'_, '_, 's, '_> {
    /// The write halves that wrote a group's field, each with its write: the best one per root
    /// cause (the strongest weakest edge, then the shortest evidence, then the first in order).
    fn writers(&self, g: &ReadGroup) -> Vec<(usize, usize)> {
        let mut best: BTreeMap<(&str, bool), (usize, usize)> = BTreeMap::new();
        for &(h, w) in self.halves_of {
            let (Some(write), Some((c, u))) = (self.written.get(w), self.write_halves.get(h))
            else {
                continue;
            };
            if !writes_field(write, g, self.fields) {
                continue;
            }
            let Some(root) = c.source_atoms.first() else {
                continue;
            };
            let root = (root.as_str(), self.tests.path(&c.source.path));
            let better = match best.get(&root) {
                None => true,
                Some(&(b, _)) => {
                    let (o, ou) = &self.write_halves[b];
                    (c.edge_tier, u.steps()) < (o.edge_tier, ou.steps())
                }
            };
            if better {
                best.insert(root, (h, w));
            }
        }
        best.into_values().collect()
    }

    /// The location of a read call.
    fn read_location(&self, gc: u32) -> Location {
        let prog = self.models.env.prog;
        let g = prog.call_fn[gc as usize];
        Location {
            path: prog.module(prog.fn_module(g)).path.clone(),
            span: prog.call(gc).span,
            symbol: Some(prog.qualname(g)),
            snippet: None,
        }
    }

    /// Every joined candidate, one per sink construct and root cause; `read_ctx` is what the read
    /// halves were searched with. Only the pairs that are kept are written.
    fn all(
        &self,
        read_ctx: &WitnessCtx<'_, 's>,
        read_halves: &[(FlowCandidate, Unwritten)],
    ) -> Vec<(FlowCandidate, ChopChecks)> {
        // The writers of each group: many read halves start in one group.
        let mut writers: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
        let mut kept: BTreeMap<JoinKey<'_>, Pair> = BTreeMap::new();
        for (read, (r, ru)) in read_halves.iter().enumerate() {
            let Some(group) = r.source_atoms.first().and_then(|k| group_of_key(k)) else {
                continue;
            };
            let Some(g) = self.groups.get(group) else {
                continue;
            };
            let writers = writers.entry(group).or_insert_with(|| self.writers(g));
            for &(write_half, write) in writers.iter() {
                let Some((w, wu)) = self.write_halves.get(write_half) else {
                    continue;
                };
                let key = (
                    r.sink.path.as_str(),
                    r.sink.span.start_byte,
                    r.sink.span.end_byte,
                    w.source_atoms.first().map_or("", String::as_str),
                    self.tests.path(&w.source.path),
                );
                // The write half's sink step makes way for the step at the write, and a read has
                // a step of its own ([`Join::joined`]).
                let steps = wu.steps() + usize::from(g.read.is_some()) + ru.steps();
                let pair = Pair {
                    rank: (w.edge_tier.max(r.edge_tier), steps),
                    read,
                    group,
                    write_half,
                    write,
                };
                match kept.get_mut(&key) {
                    Some(have) if have.rank <= pair.rank => {}
                    Some(have) => *have = pair,
                    None => {
                        kept.insert(key, pair);
                    }
                }
            }
        }
        kept.into_values()
            .filter_map(|p| {
                let (r, rc) = whole(read_ctx, read_halves.get(p.read)?);
                let (w, wc) = whole(self.write_ctx, self.write_halves.get(p.write_half)?);
                let (write, g) = (self.written.get(p.write)?, self.groups.get(p.group)?);
                Some(self.joined(&w, &wc, write, &r, &rc, g))
            })
            .collect()
    }

    /// One candidate from a write witness and a read witness.
    fn joined(
        &self,
        w: &FlowCandidate,
        wc: &ChopChecks,
        write: &Written<'_>,
        r: &FlowCandidate,
        rc: &ChopChecks,
        g: &ReadGroup,
    ) -> (FlowCandidate, ChopChecks) {
        let mut witness: Vec<WitnessStep> = Vec::new();
        let n = w.witness.len();
        witness.extend(w.witness.iter().take(n.saturating_sub(1)).cloned());
        witness.push(WitnessStep {
            kind: StepKind::Call,
            location: w.sink.clone(),
            note: format!("written to the database by `{}`", write.rule.id),
            edge: EdgeTier::Strict,
        });
        let modelled = "the store between the write and this read is modelled, not proved";
        if let Some((gc, rule)) = &g.read {
            witness.push(WitnessStep {
                kind: StepKind::Call,
                location: self.read_location(*gc),
                note: format!("read back from the database by `{rule}`; {modelled}"),
                edge: EdgeTier::Strict,
            });
        }
        for (i, s) in r.witness.iter().enumerate() {
            let mut s = s.clone();
            if i == 0 {
                s.kind = StepKind::Field;
                s.note = match &g.read {
                    Some(_) => "a stored field of the objects read back".to_string(),
                    None => format!(
                        "a stored field of the model's object, read in one of its methods; {modelled}"
                    ),
                };
            }
            witness.push(s);
        }
        let mut atoms: Vec<AtomUse> = Vec::new();
        for a in &w.atoms {
            let mut a = a.clone();
            if a.id == write.rule.id && a.role == AtomRole::Sink {
                a.role = AtomRole::Rule;
            }
            atoms.push(a);
        }
        for a in &r.atoms {
            if a.role == AtomRole::Source && group_of_key(&a.id).is_some() {
                continue;
            }
            atoms.push(a.clone());
        }
        // The rows the store rests on: the write's, the builders and reads its objects come
        // from, and the read's.
        let read_rule = g.read.as_ref().map(|(_, rule)| rule);
        for id in write.rules.iter().chain(read_rule) {
            atoms.push(AtomUse {
                id: id.clone(),
                role: AtomRole::Rule,
                origin: hunterkai_core::AtomOrigin::Builtin,
                provenance: None,
            });
        }
        atoms.sort();
        atoms.dedup();
        let mut sanitizers = w.sanitizers_on_chop.clone();
        sanitizers.extend(r.sanitizers_on_chop.iter().cloned());
        sanitizers.sort();
        sanitizers.dedup();
        let mut guards = w.guards_on_chop.clone();
        guards.extend(r.guards_on_chop.iter().cloned());
        guards.sort();
        guards.dedup();
        let sites = wc.sites.iter().chain(&rc.sites).cloned().collect();
        let mut checks = chop_checks(sites, wc.omitted.saturating_add(rc.omitted));
        (checks.sanitizers, checks.sanitizers_omitted) = near_sanitizers::joined(wc, rc);
        let candidate = FlowCandidate {
            class: VulnClass::XssStored,
            family: r.family,
            sink_atom: r.sink_atom.clone(),
            sink_kind: r.sink_kind,
            fix_note: r.fix_note.clone(),
            sink: r.sink.clone(),
            sink_text: r.sink_text.clone(),
            position: r.position,
            source_atoms: w.source_atoms.clone(),
            source: w.source.clone(),
            source_kind: w.source_kind,
            source_label: w.source_label,
            source_text: w.source_text.clone(),
            witness,
            edge_tier: w.edge_tier.max(r.edge_tier),
            atoms,
            sanitizers_on_chop: sanitizers,
            guards_on_chop: guards,
            unlisted_guards: UnlistedGuards::joined(
                w.unlisted_guards.iter().chain(&r.unlisted_guards),
            ),
            region_complete: w.region_complete && r.region_complete,
            capped: w.capped || r.capped,
            blocking_cause: Some(BlockingCause::ModelledStore),
            alt_witnesses: r.alt_witnesses,
            // Both what writes into the store and what reads it back there are ways in.
            other_sources: places_besides(
                &w.source,
                w.other_sources.iter().chain(&r.other_sources).cloned(),
                MAX_ALT,
            ),
            undecided_condition: r.undecided_condition.clone(),
            shared_state_hops: w.shared_state_hops.saturating_add(r.shared_state_hops),
            stored_hops: 1,
            passes_functions: false,
        };
        (candidate, checks)
    }
}
