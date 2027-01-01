//! Witnesses: one evidence chain per (sink, class, root cause).
//!
//! The search runs backward from the sink over values that carry the class bit, in the same up
//! and down states as the propagation, so every witness is a realisable path. It prefers strict
//! edges: a first round uses strict edges only, and each later round admits the next weaker tier
//! (wide, weak, unknown) only while a root cause that may reach the sink has no witness yet and
//! the earlier round had to skip an edge. Within a round, paths with fewer non-strict edges win,
//! then shorter paths, then lower node ids (deterministic).
//!
//! The search stops at the first source it meets on a path. Sources are grouped into root
//! causes by their atom id and by whether they lie in test code
//! ([`crate::FlowOptions::test_code_files`]): a source in a unit test never runs in the
//! application, so a witness from it never stands in for a production source of the same atom.
//! Further source sites of the same root cause count as alternative witnesses (up to 8).
//! Summary edges are expanded into the callee's own steps.
//!
//! **Test code never drives a search.** A root cause in test code only ever gives a finding in
//! test scope. So where a production root cause may reach the sink, only the production root
//! causes decide when a search may end early, whether it tries weaker edges and whether a cut
//! search is searched again: the search records the witnesses from test code it meets on the
//! way, and never takes a step or any budget to find one. A group that only root causes in test
//! code may reach is searched as any other, except that it is searched again only after every
//! group a production root cause may reach, from what they left. A group whose witnesses all
//! start in test code, while a production root cause the search was cut before may still reach
//! it, is listed with the sinks left without a witness: a witness from a unit test never hides
//! that the production one is missing.
//!
//! **Shared state.** A store of a value computed at run time into state kept across calls (a
//! module-level name, or a field or element of an object a module body or class body creates)
//! may be read back by another call, possibly another request or one that runs before the
//! store. Paths through fewer such stores win before any other cost, a path through more than
//! [`MAX_SHARED_STATE_HOPS`] is not followed (a root cause found only that way is counted under
//! a capped marker), and a witness through one keeps its candidate Plausible
//! (`shared-state`), with the step that reads the value back saying so.
//!
//! **One finding per construct.** Several sink atoms may model one call, store or JSX element
//! for the same class. Of the candidates of one construct, class and root cause, the most
//! specific is kept (see `Specificity`) and the other atoms are named in its evidence.
//!
//! **Chops.** The chop of a witness is the set of values carrying the class on some path from
//! its source node to the sink that stays inside the functions the witness runs through (and
//! the fields and module-level names they read and write) and uses no edge weaker than the
//! witness's own weakest edge. A witness is judged by the code it runs through: a strict witness
//! is never judged by values reached only through calls HunterKai could not resolve, and a
//! sanitizer or a partial range on some other path between the same source and sink does not
//! change whether this path is real. A chop is only asked about a few nodes (sanitizer inputs,
//! checks, values in partial ranges).
//!
//! **Cost.** A cheap pass per class gives an upper bound of the root causes that may reach each
//! start node of the run's groups of the class: it walks back from those start nodes over the
//! edges the class follows, stopping at roots as the searches do, and propagates the root
//! causes forward over that region only (`start_keys`). The searches of the class walk the same
//! region, laid out for them once (`class_region`). A search ends once every such root
//! cause has its witness and, for a bounded number of further steps, alternatives were counted
//! (so the count is of alternatives found). Each chop walks back from its sink inside the
//! witness's functions, then forward from the source through what it marked, so its cost is
//! that of the code the witness runs through. Through a call HunterKai could not resolve, a
//! source may reach most of a large program; a chop that followed it there would make the stage
//! grow with sinks times program size. Groups with the same class and start nodes (several sink
//! atoms on one construct) share one search when it ended before its bound, each charged its
//! steps (`SearchMemo`). On several threads, searches and chops are made ahead of their turn and
//! taken in it when the budget gives the same ones (`SearchMemo`). What a candidate says about
//! its steps and checks is written once the candidate is kept ([`Unwritten`]). A chop keeps a
//! bounded part of the checks and sanitizer calls on it and counts the others (`CheckList`,
//! [`Protecting::near`]): one value may have thousands of them and reach thousands of sinks.
//!
//! **Bounds.** A scan has one witness budget, `max_witness_total_steps` ([`ScanBudget`]): the
//! main search and the stored-values stage's two searches ([`WitnessRun`]) spend from it in
//! that order, each run a weighted share of what the runs before it left, so what one run does
//! not spend passes on to the next. Within a run, the searches come first, each (sink, class)
//! group with a fair share of what is left (what is left divided by the groups still to come),
//! so early groups never starve later ones. A group's first search also stops at
//! `max_witness_steps`, so the groups that need less are done first; a group cut before every
//! root cause has its witness, by either bound, is searched again, in passes that double its
//! steps while the budget has any left. Only the budget leaves a group without a witness. The
//! chops get the rest the same way: fair shares first, then doubling shares for the chops a
//! share cut; one walk of a chop is bounded by `max_chop_nodes`, and one expansion of a summary
//! edge by `max_witness_steps`. A cut search keeps the witnesses it found, which are the best
//! ones (cheapest first); a cut chop keeps what it found. Every cut that stands is counted
//! under the bound that caused it and flags the candidates it touches as capped (a search cut
//! only while it counted alternative witnesses flags nothing); a group gets no search only when
//! nothing at all is left.
//!
//! The budget is spent run by run and, within a run, in group order (class, then sink site),
//! and nothing else decides how much a group gets: the shares, and so which groups end without
//! a witness, are the same on every run and at every thread count. A group that ends without
//! any witness has no candidate; it is recorded with the reason ([`UnwitnessedSink`]: the
//! budget, paths only through state kept across calls, or none found), so the coverage ledger
//! lists its sink.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use std::sync::OnceLock;

use hunterkai_core::atoms::SinkPosition;
use hunterkai_core::decisions::Place;
use hunterkai_core::hash::hash_fields;
use hunterkai_core::occurrence::stable_symbol;
use hunterkai_core::record::{
    ADDRESS_IS_CHECKED, AtomRole, AtomUse, Location, SINK_APPLIES, SINK_IS_REACHED, StepKind,
    VALUE_DOES_HARM, WitnessStep,
};
use hunterkai_core::{AtomOrigin, BlockingCause, ClassMask, EdgeTier, VulnClass};
use hunterkai_ir::{FunctionKind, OpKind, ValueKind};
use hunterkai_specs::PropagatorAtom;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::bounds::Bound;
use crate::calls::CallInfo;
use crate::class_region::{
    ClassGraph, ClassRegion, Components, DOWN, EdgeInto, NONE, State, UP, Walk,
};
use crate::deciding::{Decider, Flow, Tested, decided_by_checks};
use crate::direct_ways::DirectWays;
use crate::facts::SlotKey;
use crate::graph::{Edge, EdgeKind, Graph, SumTo, Trans};
use crate::near_sanitizers::{self, Protecting};
use crate::parallel::{self, Split};
use crate::paths::PathId;
use crate::program::Program;
use crate::propagate::Masks;
use crate::resolve::{Env, Tables};
use crate::result::{
    CheckSite, ChopChecks, FlowCandidate, MAX_CHECK_SITES, SourceKind, UnlistedGuards,
    UnwitnessedSink, places_besides,
};
use crate::rules::RulesOut;
use crate::sinks::{FieldMatch, Firing, SinkSite, SiteRef, site_kind};
use crate::sources::SourceFact;
use crate::summary::Summaries;
use crate::test_code::TestCode;
use crate::texts::Does;

/// The rounds of a search: each admits the edges of one more tier ([`round_of`]).
const ROUNDS: u8 = 4;

/// The round of a search that admits edges of `tier` first.
fn round_of(tier: EdgeTier) -> u8 {
    match tier {
        EdgeTier::Strict => 0,
        EdgeTier::Wide => 1,
        EdgeTier::Weak => 2,
        EdgeTier::Unknown => 3,
    }
}

/// Most further source sites counted, and kept, per root cause ([`FlowCandidate::other_sources`]).
pub const MAX_ALT: usize = 8;

/// Most stores into state kept across calls (a module-level name, an object module-level code
/// creates) one witness passes through. Data stored there by one call and read back by another
/// may come from another request, or not be there yet; a witness through a second such store
/// rests on two of those guesses, so the search does not follow it, and a root cause found only
/// that way is counted under a capped marker.
pub(crate) const MAX_SHARED_STATE_HOPS: u32 = 1;

// The searches keep a path's hops in one bit (`class_region::Cost`).
const _: () = assert!(MAX_SHARED_STATE_HOPS == 1);

/// Module-level code: a module body or a class body runs once, at import.
fn runs_once(kind: FunctionKind) -> bool {
    matches!(kind, FunctionKind::Module | FunctionKind::ClassBody)
}

/// True when node `n` belongs to a function that runs per call, not to module-level code.
pub(crate) fn at_run_time(prog: &Program<'_>, graph: &Graph<'_>, n: u32) -> bool {
    graph
        .home
        .get(n as usize)
        .is_some_and(|&g| g != u32::MAX && !runs_once(prog.func(g).kind))
}

/// True when slot node `n` is state kept across calls: a module-level name, or a field or
/// element of an object that module-level code creates (a module body or a class body runs
/// once, at import, so every call sees the same object).
pub(crate) fn shared_slot(prog: &Program<'_>, t: &Tables, n: u32) -> bool {
    let Some(s) = t.node_slot(n) else {
        return false;
    };
    match t.slots.keys.get(s as usize) {
        Some(SlotKey::Global { .. }) => true,
        Some(SlotKey::Obj { node, .. }) => prog
            .value_fn
            .get(*node as usize)
            .is_some_and(|&g| runs_once(prog.func(g).kind)),
        _ => false,
    }
}

/// True when edge `e` stores a value computed at run time (in a function that runs per call, not
/// in module-level code) into state kept across calls: whatever reads it back may run in another
/// call, another request or before the store.
pub(crate) fn is_shared_hop(prog: &Program<'_>, t: &Tables, graph: &Graph<'_>, e: &Edge) -> bool {
    e.kind == EdgeKind::Store && shared_slot(prog, t, e.dst) && at_run_time(prog, graph, e.src)
}

/// True for a checked value (`hunterkai_ir::ValueKind::Checked`). It holds its input's data,
/// so a witness passes through it without a step of its own: the steps, their number and the
/// cone signature are those of the same flow without the check (see `checks`).
fn is_checked(env: &Env<'_, '_>, n: u32) -> bool {
    matches!(
        env.prog.value(n).map(|v| &v.kind),
        Some(ValueKind::Checked { .. })
    )
}

/// True when edge `e` leads into a checked value: the step it adds to a witness is not
/// recorded and adds no length. Only the local assignment from its input leads into one, so
/// the searches look the value up only behind such an edge.
fn into_checked(env: &Env<'_, '_>, e: &Edge) -> bool {
    e.kind == EdgeKind::Local(StepKind::Assign) && is_checked(env, e.dst)
}

/// Inputs shared by every witness.
pub(crate) struct WitnessCtx<'w, 's> {
    pub env: &'w Env<'s, 'w>,
    pub t: &'w Tables,
    pub graph: &'w Graph<'s>,
    pub masks: &'w Masks,
    pub calls: &'w [CallInfo<'s>],
    pub sites: &'w [SinkSite<'s>],
    pub sources: &'w [SourceFact],
    pub sums: &'w Summaries,
    pub rules: &'w RulesOut,
    /// A global stage was capped (binding or propagation): every candidate is flagged.
    pub global_capped: bool,
    /// What the chops are asked about, found by the first run of the scan that needs it.
    pub chops: &'w OnceLock<ChopIndex>,
}

/// Counters of the witness stage.
#[derive(Default)]
pub(crate) struct WitnessStats {
    pub steps: u64,
    pub searches_capped: u64,
    pub chops_capped: u64,
    pub candidates_dropped: u64,
    /// (sink, class) groups left without a witness search: the stage budget was spent.
    pub groups_dropped: u64,
    /// Searches and chop walks cut by their fair share of the stage budget before their own
    /// bound.
    pub budget_cuts: u64,
    /// Candidates merged into a more specific one at the same construct, class and source.
    pub merged: u64,
    /// (sink, class) groups where a root cause that may reach the sink was not found because
    /// every path to it passes through more stores into state kept across calls than
    /// [`MAX_SHARED_STATE_HOPS`].
    pub shared_state_cuts: u64,
    /// The most node visits one class's key pass took ([`start_keys`]).
    pub class_key_visits: u64,
    /// Classes whose key pass `max_propagation_visits` cut: their searches could not tell the
    /// root causes that may reach their sinks apart, so none of them ended early.
    pub class_key_cuts: u64,
    /// The (sink, class) groups that ended without any witness, in group order.
    pub unwitnessed: Vec<UnwitnessedSink>,
}

/// Why a (sink, class) group ended without a witness, as the coverage ledger names it.
fn no_witness_reason(searched: Option<&Searched>) -> Option<&'static str> {
    match searched {
        // The run's part of the witness budget was spent before the group's search.
        None => Some("capped"),
        Some(s) if s.got.witnesses.iter().any(|r| !r.key.test) => None,
        // Witnesses from test code only: they stand unless the search was cut before a
        // production root cause that may still reach the sink, which a unit test's witness
        // must not hide.
        Some(s)
            if !s.got.witnesses.is_empty()
                && !(s.production_missing && (s.share_cut || s.round_cuts > 0 || s.hops_cut)) =>
        {
            None
        }
        Some(s) if s.share_cut || s.round_cuts > 0 => Some("capped"),
        Some(s) if s.hops_cut => Some("shared-state"),
        Some(_) => Some("not-found"),
    }
}

/// Sort sinks without a witness into their stable order (path, position, class, atom) and drop
/// repeats.
pub(crate) fn sort_unwitnessed(sinks: &mut Vec<UnwitnessedSink>) {
    let key = |u: &UnwitnessedSink| {
        (
            u.location.path.clone(),
            u.location.span.start_byte,
            u.location.span.end_byte,
            u.class,
            u.sink_atom.clone(),
            u.reason.clone(),
        )
    };
    sinks.sort_by_cached_key(key);
    sinks.dedup_by(|a, b| key(a) == key(b));
}

/// A step budget handed out in fair shares: an item gets at most what is left divided by the
/// items still to come (times its weight), so early items never starve later ones and the
/// budget is never exceeded. Deterministic: it depends only on the counts.
struct Budget {
    total: u64,
    spent: u64,
}

impl Budget {
    fn new(total: u64) -> Budget {
        Budget { total, spent: 0 }
    }

    fn left(&self) -> u64 {
        self.total.saturating_sub(self.spent)
    }

    /// The share of `weight` items out of `items_left` (both at least the weight).
    fn share(&self, items_left: usize, weight: usize) -> u64 {
        let items = items_left.max(1) as u128;
        let w = (weight.max(1) as u128).min(items);
        (u128::from(self.left()) * w / items) as u64
    }

    fn spend(&mut self, n: u64) {
        self.spent = self.spent.saturating_add(n);
    }
}

/// The witness runs of one scan, in the order they run. Each spends from the scan's one
/// witness budget ([`ScanBudget`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WitnessRun {
    /// The main search: from the sources to the sinks.
    Main,
    /// The stored-values stage's search from the sources to the stored writes.
    StoredWrites,
    /// The stored-values stage's search from the stored reads to the sinks that render HTML.
    StoredReads,
}

impl WitnessRun {
    /// Every run, in the order the runs go.
    const ORDER: [WitnessRun; 3] = [
        WitnessRun::Main,
        WitnessRun::StoredWrites,
        WitnessRun::StoredReads,
    ];

    /// The run's weight when what is left is split among the runs still to come. The main run
    /// counts twice: it may take half of the budget, and each stored-values run is sure of at
    /// least a quarter of it.
    fn weight(self) -> u64 {
        match self {
            WitnessRun::Main => 2,
            WitnessRun::StoredWrites | WitnessRun::StoredReads => 1,
        }
    }

    fn stored(self) -> bool {
        self != WitnessRun::Main
    }
}

/// The witness budget of one scan, `max_witness_total_steps`. Every witness run spends from it
/// in the order of [`WitnessRun::ORDER`]: a run may spend its weight's share of what the runs
/// before it left, against the weights of the runs still to come, and what it does not spend
/// passes on to them. Deterministic: it depends only on the steps each run spent.
pub(crate) struct ScanBudget {
    total: u64,
    spent: u64,
    /// The stored-values runs may come after the main one: their weights count when the main
    /// run takes its share. Without them, the main run may spend the whole budget.
    stored: bool,
}

impl ScanBudget {
    /// A budget of `total` steps; `stored` when the stored-values stage may run on the scan.
    pub fn new(total: u64, stored: bool) -> ScanBudget {
        ScanBudget {
            total,
            spent: 0,
            stored,
        }
    }

    /// Steps not spent yet.
    pub fn left(&self) -> u64 {
        self.total.saturating_sub(self.spent)
    }

    /// The steps `run` may spend: its weight's share of what is left.
    fn allowance(&self, run: WitnessRun) -> u64 {
        let to_come: u64 = WitnessRun::ORDER
            .iter()
            .skip_while(|&&r| r != run)
            .filter(|&&r| r == run || !r.stored() || self.stored)
            .map(|r| r.weight())
            .sum();
        let share = u128::from(self.left()) * u128::from(run.weight()) / u128::from(to_come.max(1));
        u64::try_from(share).unwrap_or(u64::MAX)
    }

    fn spend(&mut self, n: u64) {
        self.spent = self.spent.saturating_add(n);
    }
}

/// A path of nodes, root first, each with the index of the edge that led into it.
type RawPath = Vec<(u32, Option<u32>)>;

/// A root cause: a source atom, and whether its source lies in test code
/// ([`crate::FlowOptions::test_code_files`]). Production root causes order first, so they take
/// the low bits of their class ([`key_bit`]): a class with more root causes than bits runs out
/// of bits on test code first.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct RootKey {
    /// The source lies in test code.
    test: bool,
    /// The source atom id.
    atom: String,
}

/// The witness kept for one root cause of a (sink, class) group.
#[derive(Clone)]
struct Root {
    /// The root cause.
    key: RootKey,
    /// The root cause's index in its class's [`ClassKeys`].
    kidx: u32,
    /// The source node the witness starts at.
    node: u32,
    path: RawPath,
}

/// What one backward search found.
#[derive(Clone, Copy)]
struct Found {
    /// The search was cut by its bound before it ended.
    capped: bool,
    /// Steps it took.
    steps: u64,
    /// The search left out a path that passes through more stores into state kept across calls
    /// than [`MAX_SHARED_STATE_HOPS`].
    hops_cut: bool,
}

/// Search steps allowed for counting alternative witnesses after every reachable root cause
/// has its witness: at least this many, or as many as finding the witnesses took.
const MIN_ALT_STEPS: u64 = 4096;

/// What the walks of one chop marked, per node: the backward walk met it, and the forward walk
/// reached it in the up or in the down propagation state.
///
/// It holds the nodes of the chop only. A chop stays inside the functions its witness runs
/// through, so it is small whatever the size of the graph.
#[derive(Default)]
struct ChopMarks {
    of: FxHashMap<u32, u8>,
}

impl ChopMarks {
    const BEHIND: u8 = 4;

    /// The mark of a forward walk's state.
    fn state(down: bool) -> u8 {
        if down { 2 } else { 1 }
    }

    /// Begin a chop.
    fn clear(&mut self) {
        // Clearing a map costs its room: one that a large chop grew is not kept for the small
        // ones after it.
        if self.of.capacity() > 1 << 13 {
            self.of = FxHashMap::default();
        } else {
            self.of.clear();
        }
    }

    fn get(&self, n: u32) -> u8 {
        self.of.get(&n).copied().unwrap_or(0)
    }

    /// Mark a node the backward walk met; false when it was already marked.
    fn mark(&mut self, n: u32) -> bool {
        let m = self.of.entry(n).or_default();
        let added = *m & ChopMarks::BEHIND == 0;
        *m |= ChopMarks::BEHIND;
        added
    }

    fn marked(&self, n: u32) -> bool {
        self.get(n) & ChopMarks::BEHIND != 0
    }

    /// The forward walk reached the node, in either state.
    fn reached(&self, n: u32) -> bool {
        self.get(n) & 3 != 0
    }
}

/// Bit of the root causes past the 63rd of a class (tracked together, never terminating a
/// search early).
const OVERFLOW_BIT: u64 = 1 << 63;

fn key_bit(k: u32) -> u64 {
    if k < 63 { 1 << k } else { OVERFLOW_BIT }
}

/// Root causes of one class: the source nodes carrying the class with their root-cause key
/// (the first source atom id at the node, and whether the node lies in test code), and an upper
/// bound of the keys reaching each start node of the run's groups of the class.
struct ClassKeys {
    /// The root causes, in key order: production ones first, each part by atom id.
    names: Vec<RootKey>,
    /// Per start node: `key_bit` of every key whose roots may reach it without passing another
    /// root (a search stops at the first root on a path, and a root carries its class only in
    /// the up state, so nothing behind a root is ever found through it) and through at most
    /// [`MAX_SHARED_STATE_HOPS`] stores into shared state (a search follows no more). States
    /// are otherwise ignored, so this is an upper bound of what a search can find. Only start
    /// nodes are ever asked about, so only theirs are kept ([`start_keys`]).
    reach: FxHashMap<u32, u64>,
    /// Per start node: `key_bit` of every key whose roots reach it only through more stores
    /// into shared state than a search follows.
    beyond: FxHashMap<u32, u64>,
    /// `key_bit` of the production root causes: the keys before the first one in test code,
    /// which [`RootKey`]'s order puts first. Without test code, every key.
    production: u64,
    /// The overflow bit may stand for a production root cause: the class has more production
    /// root causes than bits, or the reach of the keys was cut (which sets it on every node).
    production_overflow: bool,
}

impl ClassKeys {
    fn reach(&self, n: u32) -> u64 {
        self.reach.get(&n).copied().unwrap_or(0)
    }

    fn beyond(&self, n: u32) -> u64 {
        self.beyond.get(&n).copied().unwrap_or(0)
    }

    /// The production root causes among `possible` (the keys that may reach a search's
    /// starts), the overflow bit included when it may stand for one.
    fn production_part(&self, possible: u64) -> u64 {
        let overflow = if self.production_overflow {
            OVERFLOW_BIT
        } else {
            0
        };
        possible & (self.production | overflow)
    }

    /// True when only root causes in test code may reach starts whose keys are `possible`.
    fn tests_only(&self, possible: u64) -> bool {
        possible != 0 && self.production_part(possible) == 0
    }

    /// The root causes of `possible` that decide a search (see the module docs): it may end
    /// early once they all have a witness, it tries weaker edges and is searched again while
    /// one is missing. The production ones when any may reach the starts; otherwise those in
    /// test code that have a bit of their own, since a search never waits for root causes in
    /// test code past the class's bits. Without test code, `possible` itself.
    fn deciding(&self, possible: u64) -> u64 {
        match self.production_part(possible) {
            0 => possible & !OVERFLOW_BIT,
            production => production,
        }
    }
}

/// The graph as the searches of one class see it: the edges that keep the class and are not
/// summary-only, and the sources of the class, where a search stops.
struct ClassEdges<'c, 'w, 's> {
    w: &'c WitnessCtx<'w, 's>,
    bit: u64,
    key_of: &'c FxHashMap<u32, u32>,
}

impl ClassGraph for ClassEdges<'_, '_, '_> {
    fn n_nodes(&self) -> usize {
        self.w.graph.n_nodes as usize
    }

    fn carries(&self, n: u32) -> bool {
        self.w.masks.all(n) & self.bit != 0
    }

    fn root(&self, n: u32) -> Option<u32> {
        self.key_of.get(&n).copied()
    }

    fn edges_into(&self, y: u32, mut each: impl FnMut(EdgeInto)) {
        let heap = self.w.graph.is_heap(y);
        for (edge, e) in self.w.graph.in_edges(y) {
            if e.keep & self.bit == 0 || e.kind.summary_only() {
                continue;
            }
            let states = |down: bool, state: u8| {
                if self.w.masks.state(e.src, down) & self.bit != 0 {
                    state
                } else {
                    0
                }
            };
            let carried = states(false, UP) | states(true, DOWN);
            let (into_up, into_down) = match e.trans(heap) {
                Trans::Same => (UP, DOWN),
                Trans::ToDown => (0, UP | DOWN),
                Trans::UpOnly => (UP, 0),
                Trans::ToUp => (UP | DOWN, 0),
                Trans::UpToDown => (0, UP),
            };
            each(EdgeInto {
                src: e.src,
                edge,
                carries: carried != 0,
                tier: round_of(e.tier),
                hop: self.w.shared_hop(&e),
                silent: into_checked(self.w.env, &e),
                into_up: into_up & carried,
                into_down: into_down & carried,
            });
        }
    }
}

/// The work of one class-key pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct KeyPass {
    /// Node visits: each node of the region once, and once more per layer propagated.
    visits: u64,
    /// `max_propagation_visits` cut the pass.
    cut: bool,
}

/// The keys of the roots that may reach each start node, as [`start_keys`] finds them.
struct StartKeys {
    /// Per start node: the keys whose roots reach it through at most [`MAX_SHARED_STATE_HOPS`]
    /// stores into state kept across calls; with the overflow bit when the bound cut the pass.
    within: FxHashMap<u32, u64>,
    /// Per start node: the keys whose roots reach it only through more such stores.
    beyond: FxHashMap<u32, u64>,
    visits: u64,
    cut: bool,
}

/// The keys that may reach each of `starts` over the links of their class's `region`, from the
/// region's roots: the least solution of "a root has its key; a followed edge passes its
/// source's keys to its destination, one layer further when it stores into state kept across
/// calls", with one layer per number of such stores up to one past what a search follows, the
/// last layer holding everything behind more.
///
/// Only the start nodes' keys are asked for, and only the nodes that can reach a start, which
/// are those of the region, can pass keys to one. So each layer is propagated once over the
/// region, its strongly connected components in topological order, a layer at a time, up to the
/// last layer anything reached. A component's nodes reach each other inside the layer, so they
/// all get the keys of the whole component.
///
/// Every node the walk back from the starts met costs one visit, and each layer propagated one
/// more per node. At most `bound` visits are made: when the region and its layers need more, the
/// pass stops before the step that would go past it, and every start node keeps the keys of the
/// layers done and gets the overflow bit (a key that is not tracked, so no search ends early),
/// and `cut` says so, which writes the ledger's `max_class_key_visits` row.
///
/// A pass the bound does not cut gives the keys an unbounded propagation over the whole graph
/// gives at every start node, whatever the order of the edges. The bound counts this pass's own
/// visits, at most four per node of the region. A propagation over the whole graph that visits
/// a node again whenever its keys grow counts differently, so under one bound either of the two
/// may be cut where the other is not. Where only the whole-graph one is cut, this pass still
/// gives the exact keys: searches end early that would otherwise run on, so they take fewer
/// steps and may count fewer alternatives, and more of the shared budget is left.
fn start_keys(region: &ClassRegion, starts: &[u32], bound: u64) -> StartKeys {
    let over = MAX_SHARED_STATE_HOPS as usize + 1;
    let mut visits = region.met().min(bound);
    let mut cut = region.met() > bound;
    // The keys of each start node: over the layers a search follows, and in the last layer.
    let mut within = vec![0u64; starts.len()];
    let mut last = vec![0u64; starts.len()];
    if !cut {
        let m = region.len();
        let mut seed: Vec<u64> = (0..m as u32)
            .map(|v| region.root(v).map_or(0, key_bit))
            .collect();
        // The components of the region without the links into the next layer (layers before
        // the last), and with them (the last layer, where they stay).
        let mut components: [Option<Components>; 2] = [None, None];
        let mut reach = vec![0u64; m];
        for layer in 0..=over {
            if seed.iter().all(|&k| k == 0) {
                // Nothing reaches this layer, so nothing reaches a later one either.
                break;
            }
            if visits.saturating_add(region.met()) > bound {
                cut = true;
                break;
            }
            visits += region.met();
            let in_last = layer == over;
            components[usize::from(in_last)]
                .get_or_insert_with(|| Components::of(region, in_last))
                .propagate(region, in_last, &seed, &mut reach);
            let keys_of_starts = if in_last { &mut last } else { &mut within };
            for (k, &s) in keys_of_starts.iter_mut().zip(starts) {
                if let Some(v) = region.place(s) {
                    *k |= reach[v as usize];
                }
            }
            if !in_last {
                // What the layer passes through stores into shared state seeds the next one.
                for (v, k) in seed.iter_mut().enumerate() {
                    *k = region
                        .links_into(v as u32)
                        .1
                        .iter()
                        .filter(|l| l.pass.hop() && l.src != NONE)
                        .fold(0, |k, l| k | reach[l.src as usize]);
                }
            }
        }
    }
    let overflow = if cut { OVERFLOW_BIT } else { 0 };
    let mut found = StartKeys {
        within: FxHashMap::default(),
        beyond: FxHashMap::default(),
        visits,
        cut,
    };
    for ((&s, &w), &b) in starts.iter().zip(&within).zip(&last) {
        found.within.insert(s, w | overflow);
        found.beyond.insert(s, b & !w);
    }
    found
}

/// Roots found so far for one (sink, class) group, per key: the witness of the first one and
/// up to `MAX_ALT` more root nodes.
#[derive(Clone, Default)]
struct KeyRoots {
    roots: BTreeMap<u32, Vec<u32>>,
    witnesses: Vec<Root>,
}

impl KeyRoots {
    fn has(&self, k: u32) -> bool {
        self.roots.contains_key(&k)
    }

    fn full(&self, k: u32) -> bool {
        self.roots.get(&k).is_some_and(|r| r.len() > MAX_ALT)
    }

    /// Every key in `keys` (a mask without the overflow bit) satisfies `pred`.
    fn all(&self, keys: u64, pred: impl Fn(&Self, u32) -> bool) -> bool {
        (0..63u32).all(|k| keys & (1 << k) == 0 || pred(self, k))
    }

    /// A root cause of `deciding` ([`ClassKeys::deciding`]) may still lack its witness: one of
    /// its keys has none, or it has the overflow bit, whose keys are not tracked. An empty mask
    /// (only root causes in test code past the class's bits may reach the starts) asks for any
    /// one witness.
    fn missing(&self, deciding: u64) -> bool {
        deciding & OVERFLOW_BIT != 0
            || !self.all(deciding, KeyRoots::has)
            || (deciding == 0 && self.witnesses.is_empty())
    }
}

/// What the root causes of a witness run come from: the sources at each node, and which nodes
/// lie in test code.
pub(crate) struct RootIndex<'r, 'o> {
    /// Per source node, the indices of its source facts.
    sources: &'r FxHashMap<u32, Vec<usize>>,
    tests: &'r TestCode<'o>,
}

impl<'s> WitnessCtx<'_, 's> {
    fn by_node(&self) -> FxHashMap<u32, Vec<usize>> {
        let mut m: FxHashMap<u32, Vec<usize>> = FxHashMap::default();
        for (i, s) in self.sources.iter().enumerate() {
            m.entry(s.node).or_default().push(i);
        }
        m
    }

    /// Root causes of a class: the source nodes that carry it, each with the index of its key
    /// among the keys, which come with them in order. A root's key is its first source atom and
    /// whether it lies in test code.
    pub(crate) fn class_roots(
        &self,
        at: &RootIndex<'_, '_>,
        bit: u64,
    ) -> (FxHashMap<u32, u32>, Vec<RootKey>) {
        let mut roots: Vec<(u32, &str, bool)> = Vec::new();
        for (&n, ixs) in at.sources {
            if self.masks.seed(n) & bit == 0 {
                continue;
            }
            if let Some(atom) = ixs
                .iter()
                .map(|&i| &self.sources[i])
                .filter(|s| s.classes & bit != 0)
                .map(|s| s.atom.as_str())
                .min()
            {
                roots.push((n, atom, at.tests.node(self.env.prog, n)));
            }
        }
        roots.sort_unstable();
        let mut names: Vec<RootKey> = roots
            .iter()
            .map(|&(_, atom, test)| RootKey {
                test,
                atom: atom.to_string(),
            })
            .collect();
        names.sort();
        names.dedup();
        let index: FxHashMap<(bool, &str), u32> = names
            .iter()
            .enumerate()
            .map(|(i, k)| ((k.test, k.atom.as_str()), i as u32))
            .collect();
        let mut key_of: FxHashMap<u32, u32> = FxHashMap::default();
        for &(n, atom, test) in &roots {
            let k = index.get(&(test, atom)).copied().unwrap_or(u32::MAX);
            key_of.insert(n, k);
        }
        (key_of, names)
    }

    /// The region the searches of a class walk from `starts`, the start nodes of the run's
    /// groups of the class.
    fn class_region(&self, key_of: &FxHashMap<u32, u32>, bit: u64, starts: &[u32]) -> ClassRegion {
        let edges = ClassEdges {
            w: self,
            bit,
            key_of,
        };
        ClassRegion::of(&edges, starts)
    }

    /// The root causes `names` of a class and the keys that may reach each of `starts`, the
    /// start nodes of the run's groups of the class (sorted), with the pass's visits and whether
    /// its bound cut it.
    fn class_keys(
        &self,
        names: Vec<RootKey>,
        region: &ClassRegion,
        starts: &[u32],
    ) -> (ClassKeys, KeyPass) {
        // Each node's keys are found once per layer; the bound only guards hostile graphs, and
        // a cut marks every start node as reachable by an untracked key (no early stop).
        let found = start_keys(region, starts, self.env.opts.bounds.max_propagation_visits);
        // Production keys come first (`RootKey` order), so they hold the low bits.
        let n_production = names.iter().take_while(|k| !k.test).count();
        let production = (0..n_production.min(63) as u32).fold(0u64, |m, k| m | key_bit(k));
        let pass = KeyPass {
            visits: found.visits,
            cut: found.cut,
        };
        let keys = ClassKeys {
            names,
            reach: found.within,
            beyond: found.beyond,
            production,
            production_overflow: n_production > 63 || found.cut,
        };
        (keys, pass)
    }

    /// [`is_shared_hop`] in this scan.
    pub(crate) fn shared_hop(&self, e: &Edge) -> bool {
        is_shared_hop(self.env.prog, self.t, self.graph, e)
    }

    /// Forward search inside a callee from a port to its return values (or another port),
    /// carrying one class over the callee's own edges and nested summaries, in at most `bound`
    /// steps. Returns the path, if found, and whether the bound cut the search.
    fn inner_path(
        &self,
        target: u32,
        from: u16,
        to: SumTo,
        bit: u64,
        bound: u64,
        stats: &mut WitnessStats,
    ) -> (Option<RawPath>, bool) {
        let prog = self.env.prog;
        let st_nodes = |port: u16| port_nodes_of(self, target, port);
        let starts = st_nodes(from);
        let goals: Vec<u32> = match to {
            SumTo::Ret => prog
                .func(target)
                .returns
                .iter()
                .filter_map(|&r| prog.node(target, r))
                .collect(),
            SumTo::Port(q) => st_nodes(q),
        };
        if starts.is_empty() || goals.is_empty() {
            return (None, false);
        }
        let mut best: FxHashMap<u32, (u32, u32)> = FxHashMap::default();
        let mut prev: FxHashMap<u32, (u32, u32)> = FxHashMap::default();
        let mut heap: BinaryHeap<Reverse<(u32, u32, u32)>> = BinaryHeap::new();
        for &s in &starts {
            best.insert(s, (0, 0));
            heap.push(Reverse((0, 0, s)));
        }
        let mut steps = 0u64;
        let mut cut = false;
        let mut hit: Option<u32> = None;
        while let Some(Reverse((w, len, x))) = heap.pop() {
            if best.get(&x) != Some(&(w, len)) {
                continue;
            }
            if steps >= bound {
                cut = true;
                break;
            }
            steps += 1;
            if goals.contains(&x) && !starts.contains(&x) {
                hit = Some(x);
                break;
            }
            for &ei in self.graph.fwd.of(x) {
                let Some(e) = self.graph.edges.get(ei as usize) else {
                    continue;
                };
                if e.keep & bit == 0 || !inner_edge(self.graph, &e, target) {
                    continue;
                }
                let nw = w + u32::from(e.tier != EdgeTier::Strict);
                let nl = len + u32::from(!into_checked(self.env, &e));
                let better = match best.get(&e.dst) {
                    None => true,
                    Some(&(bw, bl)) => (nw, nl) < (bw, bl),
                };
                if better {
                    best.insert(e.dst, (nw, nl));
                    prev.insert(e.dst, (ei, x));
                    heap.push(Reverse((nw, nl, e.dst)));
                }
            }
        }
        stats.steps += steps;
        // A port that is itself a goal (identity function): no inner steps.
        let hit = match hit.or_else(|| starts.iter().copied().find(|s| goals.contains(s))) {
            Some(h) => h,
            None => return (None, cut),
        };
        let mut rev: RawPath = Vec::new();
        let mut cur = hit;
        let mut guard = 0usize;
        while let Some(&(ei, p)) = prev.get(&cur) {
            rev.push((cur, Some(ei)));
            cur = p;
            guard += 1;
            if guard > 100_000 {
                break;
            }
        }
        rev.push((cur, None));
        rev.reverse();
        (Some(rev), cut)
    }
}

pub(crate) fn port_nodes_of(w: &WitnessCtx<'_, '_>, f: u32, port: u16) -> Vec<u32> {
    let prog = w.env.prog;
    let func = prog.func(f);
    if (port as usize) < func.params.len() {
        prog.node(f, func.params[port as usize].value)
            .into_iter()
            .collect()
    } else if (port as usize) > func.params.len() {
        // A captured variable of a closure (see `closures`).
        w.graph.closures.port_nodes(prog, f, port)
    } else {
        func.values
            .iter()
            .enumerate()
            .filter(|(_, v)| matches!(v.kind, ValueKind::This))
            .filter_map(|(i, _)| prog.node(f, i as u32))
            .collect()
    }
}

pub(crate) fn inner_edge(graph: &Graph<'_>, e: &Edge, f: u32) -> bool {
    match e.kind {
        EdgeKind::Arg { .. }
        | EdgeKind::Ret { .. }
        | EdgeKind::CallbackArg { .. }
        | EdgeKind::CallbackRet { .. }
        | EdgeKind::Capture => false,
        _ => {
            graph.home.get(e.src as usize) == Some(&f)
                && graph.home.get(e.dst as usize) == Some(&f)
                && !graph.is_heap(e.src)
                && !graph.is_heap(e.dst)
        }
    }
}

/// What expanding one witness collects, and the budget its searches inside callees draw on.
struct Expansion<'b, 's> {
    /// Propagator atom ids the witness uses, in order of first use.
    props: Vec<&'s str>,
    /// A summary the witness rests on was capped, or a search inside a callee was cut.
    capped: bool,
    /// Stores into state kept across calls the witness passes through.
    shared_hops: u32,
    budget: &'b mut Budget,
}

/// The note of a step, put into words when its witness is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StepNote {
    Text(&'static str),
    /// A propagator atom's step ([`Graph::prop_atoms`]).
    Propagator(u32),
    /// The step of a propagator atom that takes an entry of an argument into the called function.
    EntersBy(u32),
}

impl StepNote {
    const NONE: StepNote = StepNote::Text("");

    fn text(self, graph: &Graph<'_>) -> String {
        match self {
            StepNote::Text(t) => t.to_string(),
            StepNote::Propagator(atom) | StepNote::EntersBy(atom) => {
                let id = graph
                    .prop_atoms
                    .get(atom as usize)
                    .map(|a| a.id.as_str())
                    .unwrap_or("?");
                match self {
                    // Quoted as "by `<id>`", which a report leaves out (`step_text`).
                    StepNote::EntersBy(_) => format!("{ENTERS_PARAMETER_TEXT} by `{id}`"),
                    _ => format!("propagator `{id}`"),
                }
            }
        }
    }
}

/// The note of the step that reads back a value stored into state kept across calls.
const SHARED_STORE_NOTE: StepNote = StepNote::Text(
    "stored at run time into a module-level name or object and read back here, possibly in another call or request",
);

/// The note of the step that takes an argument into the called function.
const ENTERS_PARAMETER: StepNote = StepNote::Text(ENTERS_PARAMETER_TEXT);
const ENTERS_PARAMETER_TEXT: &str = "enters a parameter of the called function";

/// Slot nodes have no location: fold each into the step that reads it, which takes the
/// slot's weaker edge tier and, when it has none of its own, the slot step's note. An argument
/// that enters the slot, not the parameter it is a field of (`arguments`), enters the called
/// function at the step that reads the slot, so that step is told as the parameter.
fn fold_slots(t: &Tables, steps: Vec<RawStep>) -> Vec<RawStep> {
    let mut folded: Vec<RawStep> = Vec::new();
    let mut carry: Option<(EdgeTier, StepNote)> = None;
    let mut entered = false;
    for mut s in steps {
        if t.node_slot(s.node).is_some() {
            let note = if s.note == SHARED_STORE_NOTE {
                s.note
            } else {
                carry.as_ref().map_or(StepNote::NONE, |c| c.1)
            };
            let tier = carry.as_ref().map_or(s.tier, |c| c.0.max(s.tier));
            carry = Some((tier, note));
            entered |= s.kind == StepKind::Param;
            continue;
        }
        if std::mem::take(&mut entered) && s.kind != StepKind::Param {
            s.kind = StepKind::Param;
            s.note = match s.note {
                StepNote::Propagator(atom) => StepNote::EntersBy(atom),
                _ => ENTERS_PARAMETER,
            };
        }
        match carry.take() {
            Some((tier, note)) => {
                let note = if note == SHARED_STORE_NOTE {
                    note
                } else {
                    s.note
                };
                folded.push(RawStep {
                    tier: tier.max(s.tier),
                    note,
                    ..s
                });
            }
            None => folded.push(s),
        }
    }
    folded
}

/// An expanded witness step before it becomes a record.
struct RawStep {
    node: u32,
    kind: StepKind,
    note: StepNote,
    tier: EdgeTier,
}

fn step_for(edge: &Edge) -> (StepKind, StepNote) {
    let (kind, text) = match edge.kind {
        EdgeKind::Local(k) => {
            let note = match k {
                StepKind::Concat => "built into a string",
                StepKind::Field => "read from a field or element",
                StepKind::Propagate => "operand of an operator",
                _ => "assigned or merged",
            };
            (k, note)
        }
        EdgeKind::Store => (StepKind::Field, "stored into a field or name"),
        EdgeKind::StoreToBase => (
            StepKind::Field,
            "stored into a field of an object that is passed along",
        ),
        EdgeKind::Load => (
            StepKind::Field,
            "read from a field, module-level name or export",
        ),
        EdgeKind::Capture => (StepKind::Assign, "captured by a closure"),
        EdgeKind::Arg { .. } => return (StepKind::Param, ENTERS_PARAMETER),
        EdgeKind::Ret { .. } => (StepKind::Return, "returned to the caller"),
        EdgeKind::Unknown { .. } => (
            StepKind::Call,
            "passes through a call HunterKai could not resolve (default rule)",
        ),
        EdgeKind::Propagator { atom, .. } => {
            return (StepKind::Propagate, StepNote::Propagator(atom));
        }
        EdgeKind::Sanitized { .. } => (
            StepKind::Propagate,
            "through a sanitizer that does not clear this class",
        ),
        EdgeKind::CtorDefault { .. } => (
            StepKind::Call,
            "stored in a new object of a class without a constructor",
        ),
        EdgeKind::Summary { .. } => (StepKind::Call, "through the summary of a called function"),
        EdgeKind::CallbackArg { .. } => (
            StepKind::Param,
            "passed to a callback by a call HunterKai could not resolve (default rule)",
        ),
        EdgeKind::CallbackRet { .. } => (
            StepKind::Return,
            "returned from a callback to a call HunterKai could not resolve (default rule)",
        ),
        EdgeKind::KeyedRead => (StepKind::Field, "read from a field or element"),
    };
    (kind, StepNote::Text(text))
}

/// How a value gets into the function whose summary carries it on (an [`EdgeKind::Summary`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SummaryEntry {
    /// By a parameter, or as the object a method is called on.
    Parameter,
    /// A closure captures it where it is made.
    Captured,
    /// By a parameter of the function that creates the closure, which captures it there
    /// (`run = make(q)`, then `run()`).
    Factory,
}

impl<'s> WitnessCtx<'_, 's> {
    /// How `value` gets into `target` by port `from` of its summary.
    pub(crate) fn entry(&self, value: u32, target: u32, from: u16) -> SummaryEntry {
        let prog = self.env.prog;
        // Past the parameters and `this`: a captured variable (`closures`).
        if (from as usize) <= prog.func(target).params.len() {
            SummaryEntry::Parameter
        } else if self.graph.closures.captures(prog, target, from, value) {
            SummaryEntry::Captured
        } else {
            SummaryEntry::Factory
        }
    }

    /// The step of an edge that is told as one step.
    fn step_of(&self, e: &Edge) -> (StepKind, StepNote) {
        match e.kind {
            EdgeKind::Summary { target, from, .. }
                if self.entry(e.src, target, from) != SummaryEntry::Captured =>
            {
                let note = "enters a parameter of a called function, whose summary carries it on";
                (StepKind::Param, StepNote::Text(note))
            }
            _ => step_for(e),
        }
    }

    /// Expand a raw path into steps, expanding summary edges into callee steps.
    fn expand(
        &self,
        path: &[(u32, Option<u32>)],
        bit: u64,
        depth: u32,
        stats: &mut WitnessStats,
        ex: &mut Expansion<'_, 's>,
    ) -> Vec<RawStep> {
        let mut out: Vec<RawStep> = Vec::new();
        for &(node, ei) in path {
            let Some(ei) = ei else {
                out.push(RawStep {
                    node,
                    kind: StepKind::Source,
                    note: StepNote::NONE,
                    tier: EdgeTier::Strict,
                });
                continue;
            };
            let Some(e) = self.graph.edges.get(ei as usize) else {
                continue;
            };
            if is_checked(self.env, node) {
                continue;
            }
            let shared = self.shared_hop(&e);
            ex.shared_hops += u32::from(shared);
            if let EdgeKind::Propagator { atom, .. } = e.kind
                && let Some(a) = self.graph.prop_atoms.get(atom as usize)
                && !ex.props.contains(&a.id.as_str())
            {
                ex.props.push(&a.id);
            }
            if let EdgeKind::Summary {
                target, from, to, ..
            } = e.kind
            {
                if self.sums.capped_fn.get(target as usize) == Some(&true) {
                    ex.capped = true;
                }
                let inner = if depth < self.env.opts.bounds.max_expansion_depth {
                    let own = self.env.opts.bounds.max_witness_steps;
                    let bound = own.min(ex.budget.left());
                    let before = stats.steps;
                    let (inner, cut) = self.inner_path(target, from, to, bit, bound, stats);
                    ex.budget.spend(stats.steps.saturating_sub(before));
                    if cut && inner.is_none() {
                        // The summary edge stays one step; the candidate is flagged.
                        ex.capped = true;
                        if bound < own {
                            stats.budget_cuts += 1;
                        } else {
                            stats.searches_capped += 1;
                        }
                    }
                    inner
                } else {
                    self.env.hits.note(Bound::ExpansionDepth, target);
                    None
                };
                if let Some(inner) = inner {
                    let mut steps = self.expand(&inner, bit, depth + 1, stats, ex);
                    if let Some(first) = steps.first_mut() {
                        (first.kind, first.note) = match self.entry(e.src, target, from) {
                            SummaryEntry::Parameter => (StepKind::Param, ENTERS_PARAMETER),
                            SummaryEntry::Captured => {
                                (StepKind::Assign, StepNote::Text("captured by a closure"))
                            }
                            SummaryEntry::Factory => (
                                StepKind::Param,
                                StepNote::Text("passed to the function that creates the closure"),
                            ),
                        };
                        first.tier = e.tier;
                    }
                    out.extend(steps);
                    out.push(RawStep {
                        node,
                        kind: StepKind::Return,
                        note: StepNote::Text(match to {
                            SumTo::Ret => "returned to the caller",
                            SumTo::Port(_) => "stored by the called function into an argument",
                        }),
                        tier: e.tier,
                    });
                    continue;
                }
            }
            let (kind, mut note) = self.step_of(&e);
            if shared {
                note = SHARED_STORE_NOTE;
            }
            // An edge a call site gets for a function it passes to a called parameter runs
            // through the called function: name the place there (see `closures`).
            if let Some((through, step, through_note)) = self.graph.closures.through(ei) {
                out.push(RawStep {
                    node: through,
                    kind: step,
                    note: StepNote::Text(through_note),
                    tier: e.tier,
                });
            }
            out.push(RawStep {
                node,
                kind,
                note,
                tier: e.tier,
            });
        }
        fold_slots(self.t, out)
    }

    /// The steps from a witness's start node to the dangerous argument of its sink, when the
    /// start is an element the argument holds through merges, parameters or fields (see
    /// `sinks::Target::via`), and the stores into state kept across calls among them. Slot
    /// nodes fold into the step that reads them.
    fn via_steps(&self, via: &[(u32, Option<u32>)]) -> (Vec<RawStep>, u32) {
        let mut out: Vec<RawStep> = Vec::new();
        let mut hops = 0u32;
        for &(node, edge) in via {
            if is_checked(self.env, node) {
                continue;
            }
            let e = edge.and_then(|ei| self.graph.edges.get(ei as usize));
            let tier = e.map_or(EdgeTier::Strict, |e| e.tier);
            let shared = e.is_some_and(|e| self.shared_hop(&e));
            hops += u32::from(shared);
            let (kind, note) = match e {
                Some(_) if shared => (StepKind::Field, SHARED_STORE_NOTE),
                Some(e) => self.step_of(&e),
                None => (StepKind::Assign, StepNote::Text("assigned or merged")),
            };
            out.push(RawStep {
                node,
                kind,
                note,
                tier,
            });
        }
        (fold_slots(self.t, out), hops)
    }

    /// The propagator atoms on the way from a start node to the argument of its sink.
    fn propagators_of<'v>(
        &'v self,
        via: &'v [(u32, Option<u32>)],
    ) -> impl Iterator<Item = &'s PropagatorAtom> + 'v {
        via.iter().filter_map(
            |&(_, edge)| match self.graph.edges.get(edge? as usize)?.kind {
                EdgeKind::Propagator { atom, .. } => {
                    self.graph.prop_atoms.get(atom as usize).copied()
                }
                _ => None,
            },
        )
    }

    pub(crate) fn location(&self, node: u32) -> Location {
        let prog = self.env.prog;
        let g = prog.value_fn.get(node as usize).copied().unwrap_or(0);
        Location {
            path: prog.module(prog.fn_module(g)).path.clone(),
            span: prog.span(node),
            symbol: Some(prog.qualname(g)),
            snippet: None,
        }
    }

    fn site_location(&self, s: &SinkSite<'_>) -> Location {
        let prog = self.env.prog;
        Location {
            path: prog.module(prog.fn_module(s.func)).path.clone(),
            span: s.span,
            symbol: Some(prog.qualname(s.func)),
            snippet: None,
        }
    }

    /// True when a chop of a witness running through `funcs` (sorted) may hold node `n`: a
    /// value or local slot of one of those functions, or a heap slot (a field, module-level
    /// name or captured variable) they read or write.
    fn in_funcs(&self, funcs: &[u32], n: u32) -> bool {
        match self.graph.home.get(n as usize) {
            Some(&h) if h != u32::MAX => funcs.binary_search(&h).is_ok(),
            Some(_) => self.graph.is_heap(n),
            None => false,
        }
    }

    /// The first half of a chop: the values that reach the sink over edges up to `tier` that
    /// carry the class, inside the witness's functions `funcs` (sorted), nearest first, in at
    /// most `bound` visits. They stay marked in `marks` for [`Self::chop_forward`]. Returns
    /// (visits, cut by the bound).
    fn chop_back(
        &self,
        marks: &mut ChopMarks,
        sink: u32,
        bit: u64,
        tier: EdgeTier,
        funcs: &[u32],
        bound: u64,
    ) -> (u64, bool) {
        marks.clear();
        let mut visited = 0u64;
        let mut cut = false;
        let mut work: VecDeque<u32> = VecDeque::from([sink]);
        marks.mark(sink);
        while let Some(x) = work.pop_front() {
            if visited >= bound {
                cut = true;
                break;
            }
            visited += 1;
            for (_, e) in self.graph.in_edges(x) {
                if e.keep & bit != 0
                    && e.tier <= tier
                    && !e.kind.summary_only()
                    && !marks.marked(e.src)
                    && self.masks.all(e.src) & bit != 0
                    && self.in_funcs(funcs, e.src)
                    && marks.mark(e.src)
                {
                    work.push_back(e.src);
                }
            }
        }
        (visited, cut)
    }

    /// The second half of a chop: the states the source node reaches over edges up to `tier`
    /// that carry the class, through the values the last [`Self::chop_back`] marked, in the
    /// same up and down states as the propagation (data entering a callee does not leave it to
    /// another caller), in at most `bound` visits. What it reaches is the chop; the states stay
    /// in `marks` until the next chop. Returns (visits, cut by the bound, the chop's nodes that
    /// `interest` asks about, sorted and unique).
    #[allow(clippy::too_many_arguments)]
    fn chop_forward(
        &self,
        marks: &mut ChopMarks,
        root: u32,
        bit: u64,
        tier: EdgeTier,
        interest: &ClassInterest<'_>,
        bound: u64,
    ) -> (u64, bool, Vec<u32>) {
        let mut visited = 0u64;
        let mut cut = false;
        let mut found: Vec<u32> = Vec::new();
        if !marks.marked(root) {
            return (0, false, found);
        }
        let mut fwd: Vec<(u32, bool)> = vec![(root, false)];
        marks
            .of
            .insert(root, marks.get(root) | ChopMarks::state(false));
        if interest.asks(root) {
            found.push(root);
        }
        while let Some((x, down)) = fwd.pop() {
            if visited >= bound {
                cut = true;
                break;
            }
            visited += 1;
            for e in self.graph.out_edges(x) {
                if e.keep & bit == 0 || e.tier > tier || e.kind.summary_only() {
                    continue;
                }
                let have = marks.get(e.dst);
                if have & ChopMarks::BEHIND == 0 {
                    continue;
                }
                let to_down = match e.trans(self.graph.is_heap(e.dst)) {
                    Trans::Same => down,
                    Trans::ToDown => true,
                    Trans::UpOnly | Trans::UpToDown if down => continue,
                    Trans::UpOnly | Trans::ToUp => false,
                    Trans::UpToDown => true,
                };
                let state = ChopMarks::state(to_down);
                if have & state == 0 {
                    if have & 3 == 0 && interest.asks(e.dst) {
                        found.push(e.dst);
                    }
                    marks.of.insert(e.dst, have | state);
                    fwd.push((e.dst, to_down));
                }
            }
        }
        found.sort_unstable();
        found.dedup();
        (visited, cut, found)
    }
}

/// The nodes a chop is asked about: sanitizer inputs, checked values and values in partial
/// ranges. A chop only marks its nodes; these lists are tested against the marks. They hold ids
/// only: a check is put into words when a finding names it ([`ChopIndex::describe`]).
pub(crate) struct ChopIndex {
    /// The ids of the sanitizer atoms the scan calls, sorted.
    sanitizer_ids: Vec<String>,
    /// (input node, index of the sanitizer's id) of every call of one, sorted and unique.
    sanitizers: Vec<(u32, u32)>,
    /// Every check, sorted by the node it checks.
    checks: Vec<Check>,
    /// The same in the order findings list them, once a chop holds more than a finding keeps.
    order: OnceLock<CheckOrder>,
    /// Value nodes lying in a partial range of their module, sorted.
    partial: Vec<u32>,
    /// One bit per node: the lists name it.
    named: Vec<u64>,
}

/// A check of a value: a comparison or negation of it, or a call that takes it and whose result
/// is compared or negated.
#[derive(Clone, Copy)]
struct Check {
    /// The checked value.
    of: u32,
    /// The value that holds the check's result.
    result: u32,
    /// The call that checks it, or [`NONE`].
    call: u32,
}

impl ChopIndex {
    /// The sanitizers of `n`, by the index of their id.
    fn sanitizers_of(&self, n: u32) -> impl Iterator<Item = u32> + '_ {
        let from = self.sanitizers.partition_point(|&(m, _)| m < n);
        self.sanitizers[from..]
            .iter()
            .take_while(move |&&(m, _)| m == n)
            .map(|&(_, id)| id)
    }

    /// The checks of `n`, by their index.
    fn checks_of(&self, n: u32) -> impl Iterator<Item = u32> + '_ {
        let from = self.checks.partition_point(|c| c.of < n);
        self.checks[from..]
            .iter()
            .zip(from as u32..)
            .take_while(move |(c, _)| c.of == n)
            .map(|(_, i)| i)
    }

    fn names(&self, n: u32) -> bool {
        self.named
            .get(n as usize / 64)
            .is_some_and(|w| w & (1 << (n % 64)) != 0)
    }

    /// The check at index `i` in words, and the node of its result.
    fn describe(&self, w: &WitnessCtx<'_, '_>, i: u32) -> (String, u32) {
        let prog = w.env.prog;
        let check = self.checks[i as usize];
        // The check's result, its call and its comparison lie in one function.
        let sym = prog.qualname(prog.value_fn[check.result as usize]);
        if check.call == NONE {
            return (format!("comparison in {sym}"), check.result);
        }
        let name = w.calls[check.call as usize]
            .callee_paths
            .iter()
            .map(|&p| w.t.paths.get(p))
            .find(|p| !p.starts_with('?'))
            .map(str::to_string)
            .unwrap_or_else(|| prog.call(check.call).text.to_string());
        (format!("check `{name}` in {sym}"), check.result)
    }

    /// What a finding keeps of `checks`, given by their index.
    fn keep(&self, w: &WitnessCtx<'_, '_>, mut checks: Vec<u32>) -> CheckList {
        let mut unlisted: Option<Unlisted> = None;
        if checks.len() > 2 * MAX_CHECK_SITES {
            let order = self.order.get_or_init(|| CheckOrder::new(self, w));
            let mut placed: Vec<((u32, u32), u32)> = checks
                .iter()
                .map(|&i| (order.places[i as usize], i))
                .collect();
            placed.sort_unstable();
            placed.dedup_by_key(|(place, _)| *place);
            checks.clear();
            let mut left_out = String::new();
            let mut descriptions = 0;
            let mut last = None;
            for (k, &((_, description), i)) in placed.iter().enumerate() {
                let first = last.replace(description) != Some(description);
                descriptions += usize::from(first);
                if k < MAX_CHECK_SITES || (first && descriptions <= MAX_CHECK_SITES) {
                    checks.push(i);
                } else if first {
                    left_out.push_str(&order.digests[description as usize]);
                }
            }
            unlisted = Some(Unlisted {
                sites: (placed.len() - checks.len()) as u32,
                guards: (!left_out.is_empty()).then(|| UnlistedGuards {
                    count: (descriptions - MAX_CHECK_SITES) as u32,
                    digest: hash_fields(&[&left_out]).to_hex().to_string(),
                }),
            });
        }
        checks.shrink_to_fit();
        CheckList {
            kept: checks,
            unlisted,
        }
    }

    /// What the chops of `class` are asked about.
    fn for_class<'c>(&'c self, w: &WitnessCtx<'c, '_>, class: VulnClass) -> ClassInterest<'c> {
        ClassInterest {
            index: self,
            masks: w.masks,
            bit: ClassMask::EMPTY.with(class).0,
            protecting: Protecting::of(w.env.prog, w.calls, class),
        }
    }
}

/// The checks of a [`ChopIndex`] in the order a finding lists them: by description, path and
/// position.
struct CheckOrder {
    /// By check: its number in this order, one number for checks that read the same, and the
    /// index of its description.
    places: Vec<(u32, u32)>,
    /// A digest of every description, in their order: without the counters of its function, as
    /// signatures read it ([`stable_symbol`]).
    digests: Vec<String>,
}

impl CheckOrder {
    fn new(index: &ChopIndex, w: &WitnessCtx<'_, '_>) -> CheckOrder {
        let prog = w.env.prog;
        let mut numbers: FxHashMap<String, u32> = FxHashMap::default();
        let mut keys: Vec<(u32, &str, u32, u32)> = (0..index.checks.len() as u32)
            .map(|i| {
                let (description, result) = index.describe(w, i);
                let next = numbers.len() as u32;
                let number = *numbers.entry(description).or_insert(next);
                let module = prog.fn_module(prog.value_fn[result as usize]);
                let span = prog.span(result);
                let path = prog.module(module).path.as_str();
                (number, path, span.start_byte, span.end_byte)
            })
            .collect();
        let mut descriptions: Vec<(String, u32)> = numbers.into_iter().collect();
        descriptions.sort_unstable();
        let mut index_of: Vec<u32> = vec![0; descriptions.len()];
        for (&(_, number), at) in descriptions.iter().zip(0..) {
            index_of[number as usize] = at;
        }
        for key in &mut keys {
            key.0 = index_of[key.0 as usize];
        }
        let mut order: Vec<u32> = (0..keys.len() as u32).collect();
        order.sort_unstable_by_key(|&i| keys[i as usize]);
        let mut places: Vec<(u32, u32)> = vec![(0, 0); keys.len()];
        let mut number = 0;
        let mut last = None;
        for i in order {
            let key = keys[i as usize];
            number += u32::from(last.replace(key).is_some_and(|last| last != key));
            places[i as usize] = (number, key.0);
        }
        CheckOrder {
            places,
            digests: descriptions
                .iter()
                .map(|(d, _)| hash_fields(&[&stable_symbol(d)]).to_hex()[..32].to_string())
                .collect(),
        }
    }
}

/// Checks of values, by their index in the [`ChopIndex`], as far as a finding keeps them.
///
/// Code may check one value thousands of times before thousands of sinks, and each of their
/// chops holds all of these checks. So of more than twice [`MAX_CHECK_SITES`] checks, a list
/// keeps the first [`MAX_CHECK_SITES`] in the order findings list them, and one for each of the
/// first [`MAX_CHECK_SITES`] descriptions. A shorter list keeps all.
#[derive(Default)]
struct CheckList {
    kept: Vec<u32>,
    /// What is left of the others.
    unlisted: Option<Unlisted>,
}

/// The checks a [`CheckList`] does not keep.
struct Unlisted {
    /// How many there are, those that read the same counted once.
    sites: u32,
    /// The descriptions that none of the kept ones has.
    guards: Option<UnlistedGuards>,
}

/// The entries of a [`ChopIndex`] whose nodes carry one class.
struct ClassInterest<'c> {
    index: &'c ChopIndex,
    masks: &'c Masks,
    bit: u64,
    /// The sanitizer calls that protect against the class.
    protecting: Protecting,
}

impl ClassInterest<'_> {
    fn carries(&self, n: u32) -> bool {
        self.masks.all(n) & self.bit != 0
    }

    /// True when no chop of the class is asked about anything.
    fn is_empty(&self) -> bool {
        !(self.partial().next().is_some()
            || self.index.sanitizers.iter().any(|&(n, _)| self.carries(n))
            || self.index.checks.iter().any(|c| self.carries(c.of)))
    }

    /// The values in partial ranges that carry the class.
    fn partial(&self) -> impl Iterator<Item = u32> + '_ {
        self.index
            .partial
            .iter()
            .copied()
            .filter(|&n| self.carries(n))
    }

    /// True when a chop is asked about this node.
    fn asks(&self, n: u32) -> bool {
        self.index.names(n) && self.carries(n)
    }

    /// What a chop says, from the nodes it is asked about that lie on it (`found`) and the
    /// marks of the forward walk that found them (a check whose result lies on the chop too is
    /// part of the data, not a guard). `sink` is the call it ends at, if it ends at one.
    fn read(
        &self,
        w: &WitnessCtx<'_, '_>,
        marks: &ChopMarks,
        found: &[u32],
        sink: Option<u32>,
    ) -> ChopFacts {
        let mut facts = ChopFacts {
            near: self.protecting.near(found, sink),
            ..ChopFacts::default()
        };
        let mut checks: Vec<u32> = Vec::new();
        for &n in found {
            facts.sanitizers.extend(self.index.sanitizers_of(n));
            checks.extend(
                self.index
                    .checks_of(n)
                    .filter(|&i| !marks.reached(self.index.checks[i as usize].result)),
            );
            facts.partial_seen |= self.index.partial.binary_search(&n).is_ok();
        }
        facts.sanitizers.sort_unstable();
        facts.sanitizers.dedup();
        facts.sanitizers.shrink_to_fit();
        facts.checks = self.index.keep(w, checks);
        facts
    }
}

/// What the chop of one witness says.
#[derive(Default)]
struct ChopFacts {
    /// Sanitizers applied to values on the chop, by the index of their id in the [`ChopIndex`],
    /// sorted and unique.
    sanitizers: Vec<u32>,
    /// The sanitizer calls on the chop that concern the class, and how many more there are
    /// ([`Protecting::near`]).
    near: (Vec<u32>, u32),
    /// Checks of values on the chop whose results leave it.
    checks: CheckList,
    /// A value on the chop lies in a partial range.
    partial_seen: bool,
    /// A bound cut the chop before every value in a partial range could be placed on it or
    /// off it.
    partial_unknown: bool,
    /// A bound cut one of the chop's walks.
    cut: bool,
}

fn chop_index(prog: &Program<'_>, calls: &[CallInfo<'_>]) -> ChopIndex {
    let mut inputs_of: Vec<(u32, &str)> = Vec::new();
    let mut call_of_result: FxHashMap<u32, u32> = FxHashMap::default();
    for gc in 0..prog.n_calls() {
        let call = prog.call(gc);
        let g = prog.call_fn[gc as usize];
        if let Some(r) = prog.node(g, call.result) {
            call_of_result.insert(r, gc);
        }
        let info = &calls[gc as usize];
        if info.sanitizers.is_empty() {
            continue;
        }
        let inputs = call
            .receiver
            .into_iter()
            .chain(call.args.iter().map(|a| a.value))
            .filter_map(|v| prog.node(g, v));
        for n in inputs {
            inputs_of.extend(info.sanitizers.iter().map(|s| (n, s.id.as_str())));
        }
    }
    let mut ids: Vec<&str> = inputs_of.iter().map(|&(_, id)| id).collect();
    ids.sort_unstable();
    ids.dedup();
    let mut sanitizers: Vec<(u32, u32)> = inputs_of
        .iter()
        .filter_map(|&(n, id)| Some((n, ids.binary_search(&id).ok()? as u32)))
        .collect();
    sanitizers.sort_unstable();
    sanitizers.dedup();
    let mut checks: Vec<Check> = Vec::new();
    for n in 0..prog.n_values {
        let Some(v) = prog.value(n) else { continue };
        let ValueKind::Op { op, operands } = &v.kind else {
            continue;
        };
        if !matches!(op, OpKind::Compare | OpKind::Unary) {
            continue;
        }
        let g = prog.value_fn[n as usize];
        for &o in operands {
            let Some(on) = prog.node(g, o) else { continue };
            checks.push(Check {
                of: on,
                result: n,
                call: NONE,
            });
            // A check whose result is compared or negated: its inputs are guarded too.
            if let Some(&gc) = call_of_result.get(&on) {
                let call = prog.call(gc);
                for a in call
                    .receiver
                    .into_iter()
                    .chain(call.args.iter().map(|a| a.value))
                {
                    if let Some(an) = prog.node(g, a) {
                        checks.push(Check {
                            of: an,
                            result: on,
                            call: gc,
                        });
                    }
                }
            }
        }
    }
    checks.sort_by_key(|c| c.of);
    checks.shrink_to_fit();
    // Most modules have no partial range, and their values are not looked at.
    let partial: Vec<u32> = prog
        .fns
        .iter()
        .filter(|f| !prog.module(f.module).partial_ranges.is_empty())
        .flat_map(|f| f.vbase..f.vbase + f.func.values.len() as u32)
        .filter(|&n| {
            let g = prog.value_fn[n as usize];
            prog.in_partial_range(prog.fn_module(g), &prog.span(n))
        })
        .collect();
    let mut named = vec![0u64; (prog.n_values as usize).div_ceil(64)];
    let inputs = sanitizers.iter().map(|&(n, _)| n);
    for n in inputs
        .chain(checks.iter().map(|c| c.of))
        .chain(partial.iter().copied())
    {
        named[n as usize / 64] |= 1 << (n % 64);
    }
    ChopIndex {
        sanitizer_ids: ids.into_iter().map(str::to_string).collect(),
        sanitizers,
        checks,
        order: OnceLock::new(),
        partial,
        named,
    }
}

/// The type rules behind a path, as the evidence of a finding; `known` remembers them by path.
fn type_uses<'m>(
    w: &WitnessCtx<'_, '_>,
    known: &'m mut FxHashMap<PathId, Vec<AtomUse>>,
    path: PathId,
) -> &'m [AtomUse] {
    known.entry(path).or_insert_with(|| {
        let rules = w.t.paths.type_rules_behind(w.env.hits, path);
        rules
            .into_iter()
            .map(|id| AtomUse {
                id,
                role: AtomRole::Type,
                origin: AtomOrigin::Builtin,
                provenance: None,
            })
            .collect()
    })
}

/// Most values followed back from a source value to the parameter its fields come from.
const MAX_TYPING_STEPS: u32 = 8;

/// Typing rules behind a source value: rules that typed it or the parameter its fields come
/// from.
fn typing_uses(w: &WitnessCtx<'_, '_>, node: u32) -> Vec<AtomUse> {
    let prog = w.env.prog;
    let mut out: Vec<AtomUse> = Vec::new();
    let mut cur = node;
    for step in 1..=MAX_TYPING_STEPS {
        if let Some(u) = w.rules.typed_by.get(&cur) {
            out.extend(u.iter().cloned());
        }
        let g = match prog.value_fn.get(cur as usize) {
            Some(&g) => g,
            None => break,
        };
        let next = match prog.value(cur).map(|v| &v.kind) {
            Some(ValueKind::Field { base, .. })
            | Some(ValueKind::Index { base, .. })
            | Some(ValueKind::Unpack { base, .. }) => prog.node(g, *base),
            Some(ValueKind::Await { value }) => prog.node(g, *value),
            Some(ValueKind::Iter { iterable }) => prog.node(g, *iterable),
            Some(ValueKind::Call { call }) => prog
                .func(g)
                .call(*call)
                .and_then(|c| c.receiver)
                .and_then(|r| prog.node(g, r)),
            _ => None,
        };
        match next {
            Some(n) => cur = n,
            None => break,
        }
        if step == MAX_TYPING_STEPS {
            w.env.hits.note(Bound::TypingSteps, node);
        }
    }
    out
}

fn origin(heuristic: bool) -> AtomOrigin {
    if heuristic {
        AtomOrigin::Heuristic
    } else {
        AtomOrigin::Builtin
    }
}

/// How a start node away from the dangerous argument of its sink reaches it (see
/// `sinks::Target::via`), and the value the sink was checked at (see `sinks::Firing::value`).
#[derive(Clone)]
struct Way {
    via: Vec<(u32, Option<u32>)>,
    value: u32,
}

/// Firings of one (class, sink site) that do harm under one condition, or without one: start
/// nodes with how a field path matched them, the first decided position, and how start nodes
/// away from the argument reach it.
type FiringGroup = (
    Vec<(u32, FieldMatch)>,
    Option<SinkPosition>,
    BTreeMap<u32, Way>,
);

/// One (sink, class) group after its searches.
struct GroupOut {
    class: VulnClass,
    site_ix: usize,
    /// The condition its values do harm under, when it could not be decided.
    undecided: Option<&'static str>,
    /// Start nodes with the best way a field path matched them, sorted by node.
    matched: Vec<(u32, FieldMatch)>,
    position: Option<SinkPosition>,
    /// How start nodes away from the dangerous argument reach it.
    ways: BTreeMap<u32, Way>,
    /// A search of the group was cut before it ended.
    capped: bool,
    /// Root nodes found per root cause (the first one is the witness's).
    roots: BTreeMap<u32, Vec<u32>>,
}

/// One witness on its way to a candidate.
struct Job<'s> {
    /// Index of its group in the searched groups.
    group: usize,
    key: RootKey,
    kidx: u32,
    root: u32,
    /// The node the search started from.
    start: u32,
    /// The value the sink was checked at, where the chop ends: `start`, or a URL whose host
    /// `start` may choose.
    sink_node: u32,
    raw: Vec<RawStep>,
    props: Vec<&'s str>,
    capped_fns: bool,
    /// Stores into state kept across calls the expanded witness passes through.
    shared_hops: u32,
    /// The weakest edge of the expanded witness: its chop uses no weaker edge.
    weakest: EdgeTier,
    /// The functions the expanded witness runs through, sorted: its chop stays inside them.
    funcs: Vec<u32>,
    /// The values between the sink node and the argument, at a sink whose values are looked for
    /// behind calls (`mapping_names`, `argument_vectors`): a check of one of them is on the way
    /// too.
    through: Vec<u32>,
    chop: ChopFacts,
}

/// The functions a witness's steps lie in, sorted and unique.
fn witness_funcs(graph: &Graph<'_>, raw: &[RawStep], sink_node: u32) -> Vec<u32> {
    let mut funcs: Vec<u32> = raw
        .iter()
        .map(|s| s.node)
        .chain(std::iter::once(sink_node))
        .filter_map(|n| graph.home.get(n as usize).copied())
        .filter(|&h| h != u32::MAX)
        .collect();
    funcs.sort_unstable();
    funcs.dedup();
    funcs
}

/// The candidates of the scan's firings, each with the check sites of its chop, as witness run
/// `run` of the scan ([`drafts`]).
pub(crate) fn candidates(
    w: &WitnessCtx<'_, '_>,
    firings: &[Firing],
    run: WitnessRun,
    scan: &mut ScanBudget,
    stats: &mut WitnessStats,
) -> Vec<(FlowCandidate, ChopChecks)> {
    drafts(w, firings, run, scan, stats)
        .into_iter()
        .map(|(mut candidate, unwritten)| {
            let checks = unwritten.write(w, &mut candidate);
            (candidate, checks)
        })
        .collect()
}

/// Build candidates from firings, as witness run `run` of the scan: it spends its share of
/// `scan`, and what it leaves passes on to the runs after it. Each candidate comes with the
/// part of its evidence that is still to be put into words: a run may find many more candidates
/// than the scan keeps.
pub(crate) fn drafts(
    w: &WitnessCtx<'_, '_>,
    firings: &[Firing],
    run: WitnessRun,
    scan: &mut ScanBudget,
    stats: &mut WitnessStats,
) -> Vec<(FlowCandidate, Unwritten)> {
    if firings.is_empty() {
        return Vec::new();
    }
    let _step = crate::stages::step(crate::stages::names::WITNESSES);
    crate::stages::part(crate::stages::names::WITNESS_INDEX);
    let src_index = w.by_node();
    let tests = TestCode::new(w.env.prog, w.env.opts);
    let cidx = w.chops.get_or_init(|| chop_index(w.env.prog, w.calls));
    let total = scan.allowance(run);
    let mut groups: BTreeMap<(VulnClass, usize, Option<&'static str>), FiringGroup> =
        BTreeMap::new();
    for f in firings {
        let g = groups.entry((f.class, f.site, f.undecided)).or_default();
        g.0.push((f.node, f.field));
        if g.1.is_none() {
            g.1 = f.position;
        }
        if !f.via.is_empty() {
            g.2.entry(f.node).or_insert_with(|| Way {
                via: f.via.clone(),
                value: f.value,
            });
        }
    }
    let pending: Vec<Pending> = groups
        .into_iter()
        .map(
            |((class, site_ix, undecided), (mut matched, position, ways))| {
                // One entry per start node, with its best match.
                matched.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
                matched.dedup_by_key(|m| m.0);
                Pending {
                    class,
                    site_ix,
                    undecided,
                    matched,
                    position,
                    ways,
                }
            },
        )
        .collect();
    crate::stages::part(crate::stages::names::WITNESS_SEARCHES);
    // 1. Searches first: a finding needs its witness more than its chop needs walking.
    let mut search_budget = Budget::new(total);
    let roots = RootIndex {
        sources: &src_index,
        tests: &tests,
    };
    let searched = search_groups(w, &roots, &pending, &mut search_budget, stats);
    // A sink none of whose groups has a witness has no candidate: the ledger lists it instead.
    let witnessed: BTreeSet<(VulnClass, usize)> = pending
        .iter()
        .zip(&searched)
        .filter(|(_, s)| no_witness_reason(s.as_ref()).is_none())
        .map(|(p, _)| (p.class, p.site_ix))
        .collect();
    let mut listed: Option<(VulnClass, usize)> = None;
    for (p, s) in pending.iter().zip(&searched) {
        let sink = (p.class, p.site_ix);
        if let Some(reason) = no_witness_reason(s.as_ref())
            && !witnessed.contains(&sink)
            && listed.replace(sink) != Some(sink)
            && let Some(site) = w.sites.get(p.site_ix)
        {
            stats.unwitnessed.push(UnwitnessedSink {
                class: p.class,
                sink_atom: site.atom.id.clone(),
                location: w.site_location(site),
                reason: reason.to_string(),
            });
        }
    }
    crate::stages::part(crate::stages::names::WITNESS_EXPANSIONS);
    // 2. Expansions and chops get the rest.
    let mut budget = Budget::new(search_budget.left());
    let (outs, mut jobs) = expand_witnesses(w, pending, searched, &mut budget, stats);
    crate::stages::part(crate::stages::names::WITNESS_CHOPS);
    chop_jobs(w, cidx, &outs, &mut jobs, &mut budget, stats);
    // What the run did not spend is left for the runs after it.
    scan.spend(total.saturating_sub(budget.left()));
    crate::stages::part(crate::stages::names::WITNESS_RECORDS);
    // 3. Records, in the order the searches found the witnesses.
    let direct = (run == WitnessRun::Main).then(|| DirectWays::new(w, &roots));
    let (out, ranks) = build_candidates(w, cidx, &src_index, &outs, jobs, direct);
    crate::stages::part(crate::stages::names::WITNESS_MERGE);
    merge_duplicates(out, ranks, stats)
}

/// A (sink, class) group waiting for its searches.
struct Pending {
    class: VulnClass,
    site_ix: usize,
    /// The condition its values do harm under, when it could not be decided.
    undecided: Option<&'static str>,
    /// Start nodes with the best way a field path matched them, sorted by node.
    matched: Vec<(u32, FieldMatch)>,
    position: Option<SinkPosition>,
    /// How start nodes away from the dangerous argument reach it.
    ways: BTreeMap<u32, Way>,
}

impl Pending {
    /// The start nodes, sorted.
    fn starts(&self) -> Vec<u32> {
        self.matched.iter().map(|m| m.0).collect()
    }
}

/// What the searches of one group found.
#[derive(Clone)]
struct Searched {
    got: KeyRoots,
    /// A search was cut before every root cause that may reach the sink and decides the search
    /// ([`ClassKeys::deciding`]) had its witness.
    incomplete: bool,
    /// Only root causes in test code may reach the sink: the group is searched again only after
    /// the groups a production root cause may reach.
    tests_only: bool,
    /// A production root cause that may reach the sink has no witness.
    production_missing: bool,
    /// The group's first search was cut by `max_witness_steps` after every root cause had its
    /// witness, while it counted alternatives (0 or 1). A search cut there with a root cause
    /// still missing is searched again from the budget instead.
    round_cuts: u64,
    /// The search was cut by the steps the budget gave it: its share, or its first bound with
    /// a root cause still missing (searched again while the budget lasts).
    share_cut: bool,
    /// The steps the search could take; a search again doubles them.
    bound: u64,
    /// A root cause that may reach the sink was not found, and the search left out paths
    /// through too many stores into state kept across calls.
    hops_cut: bool,
}

/// Every group's searches. Each group's first search gets a fair share of `budget`, and at most
/// `max_witness_steps`. A group whose search was cut, by either bound, before every root cause
/// had its witness is searched again afterwards, in passes that double its steps each time
/// while anything is left, so the groups that need less are completed first and only the
/// budget leaves a group without its witnesses; with nothing left at all, a group is dropped
/// and counted. The groups only root causes in test code may reach are searched again only
/// after those a production root cause may reach, from what they left. The cuts of each
/// group's final searches are counted; a cut a later pass made good is not.
fn search_groups(
    w: &WitnessCtx<'_, '_>,
    roots: &RootIndex<'_, '_>,
    pending: &[Pending],
    budget: &mut Budget,
    stats: &mut WitnessStats,
) -> Vec<Option<Searched>> {
    let n = pending.len();
    let mut out: Vec<Option<Searched>> = Vec::with_capacity(n);
    let mut classes = ClassSearches::new(pending);
    let mut memo = SearchMemo::default();
    let split = Split::new(w.env.opts.thread_count());
    // Groups to search again: those a production root cause may reach, then those only test
    // code reaches (see the module docs).
    let mut retry: Vec<usize> = Vec::new();
    let mut retry_tests: Vec<usize> = Vec::new();
    // The groups before this one were searched ahead.
    let mut ahead_to = 0;
    for (gi, p) in pending.iter().enumerate() {
        let share = budget.share(n - gi, 1);
        if share == 0 {
            stats.groups_dropped += 1;
            out.push(None);
            continue;
        }
        let class = classes.get(w, roots, p.class, stats);
        if gi >= ahead_to {
            // The groups of the class. A share only grows from group to group, since none
            // spends more than its own: each may take at least the steps this one may.
            let bound = search_bound(w, share, true);
            let batch: Vec<(&Pending, u64)> = pending[gi..]
                .iter()
                .take_while(|q| q.class == p.class)
                .map(|q| (q, bound))
                .collect();
            ahead_to = gi + batch.len();
            memo.search_ahead(w, &class, &batch, &split);
        }
        let before = stats.steps;
        let s = memo.search(w, class, p, gi, &out, share, true, stats);
        budget.spend(stats.steps.saturating_sub(before));
        if s.incomplete {
            if s.tests_only {
                retry_tests.push(gi);
            } else {
                retry.push(gi);
            }
        }
        out.push(Some(s));
    }
    for mut retry in [retry, retry_tests] {
        while !retry.is_empty() && budget.left() > 0 {
            let mut again: Vec<usize> = Vec::new();
            let mut ahead_to = 0;
            for (k, &gi) in retry.iter().enumerate() {
                let (Some(p), Some(Some(last))) = (pending.get(gi), out.get(gi)) else {
                    continue;
                };
                let share = last.bound.saturating_mul(2).min(budget.left());
                if share <= last.bound {
                    continue;
                }
                let class = classes.get(w, roots, p.class, stats);
                if k >= ahead_to {
                    // The next groups of the class, as many as may all double their steps
                    // whatever the ones before them spend.
                    let mut left = budget.left();
                    let batch: Vec<(&Pending, u64)> = retry[k..]
                        .iter()
                        .map_while(|&gi| {
                            let (q, last) = (pending.get(gi)?, out.get(gi)?.as_ref()?);
                            let bound = last.bound.saturating_mul(2);
                            left = left.checked_sub(bound)?;
                            (q.class == p.class).then_some((q, bound))
                        })
                        .collect();
                    ahead_to = k + batch.len().max(1);
                    memo.search_ahead(w, &class, &batch, &split);
                }
                let before = stats.steps;
                let s = memo.search(w, class, p, gi, &out, share, false, stats);
                budget.spend(stats.steps.saturating_sub(before));
                if s.incomplete {
                    again.push(gi);
                }
                if let Some(slot) = out.get_mut(gi) {
                    *slot = Some(s);
                }
            }
            retry = again;
        }
    }
    for s in out.iter().flatten() {
        stats.searches_capped += s.round_cuts;
        stats.budget_cuts += u64::from(s.share_cut);
        stats.shared_state_cuts += u64::from(s.hops_cut);
    }
    out
}

/// The searches of one witness run that ended before their bound, by class and start nodes,
/// each with the group whose result it is and the steps it took.
///
/// A search reads only its class's root causes, its start nodes and its bound, and a search
/// that ended before its bound takes the same steps, in the same order, under any bound at
/// least as large as the steps it took. So a later group of the same class with the same start
/// nodes (several sink atoms on one construct, say) and such a bound gets that group's result
/// without searching, and is charged the same steps, against the stage's counters and the
/// budget, as if it had searched: every share, cut and counter stays what it was.
///
/// **Searches ahead of their turn.** On several threads, the groups of a class are searched side
/// by side before their turn comes ([`SearchMemo::search_ahead`]), each under a bound known by
/// then, and nothing is charged. In its turn, a group takes the search made ahead when its own
/// bound gives the same one: any bound that allows its steps when it was not cut, and that very
/// bound when it was. Otherwise the group is searched in its turn. So the budget is spent in
/// group order, and every result, share, cut and counter is what one thread gives.
#[derive(Default)]
struct SearchMemo {
    done: FxHashMap<(VulnClass, Vec<u32>), (usize, u64)>,
    /// The searches made ahead, by start nodes, all of one class: each with the bound it had.
    ahead: FxHashMap<Vec<u32>, (u64, GroupWalk)>,
}

/// Steps worth a thread of their own: below twice that, a batch of searches is not shared out.
const STEPS_PER_THREAD: u64 = 1 << 17;

/// Bytes the threads of one batch of searches may take together for their scratch, past the
/// first thread's.
const AHEAD_ROOM: usize = 64 << 20;

impl SearchMemo {
    /// Search the groups of `batch`, all of the class at hand, each under the bound given with
    /// it, on the threads of `split`, for [`SearchMemo::search`] to take in their turn. The
    /// threads' scratch takes a bounded room together. Does nothing on one thread, or for a
    /// batch too small to be worth more.
    fn search_ahead(
        &mut self,
        w: &WitnessCtx<'_, '_>,
        class: &ClassSearch<'_>,
        batch: &[(&Pending, u64)],
        split: &Split,
    ) {
        self.ahead.clear();
        let ClassSearch { keys, region, .. } = class;
        let states = 2 * region.len() as u64;
        // A search takes about as many steps as it has states to reach.
        let work = batch
            .iter()
            .fold(0u64, |n, &(_, bound)| n.saturating_add(bound.min(states)));
        let worth = usize::try_from(work / STEPS_PER_THREAD).unwrap_or(usize::MAX);
        let fits = 1 + AHEAD_ROOM / Walk::room(region).max(1);
        let split = split
            .at_most(fits)
            .at_most(if cfg!(test) { usize::MAX } else { worth })
            .at_most(batch.len());
        if !split.shares() {
            return;
        }
        let mut distinct: FxHashSet<Vec<u32>> = FxHashSet::default();
        let batch: Vec<&(&Pending, u64)> = batch
            .iter()
            .filter(|(p, _)| distinct.insert(p.starts()))
            .collect();
        let mut found: Vec<Option<GroupWalk>> = Vec::new();
        found.resize_with(batch.len(), || None);
        parallel::fill(
            &mut found,
            1,
            &split,
            || Walk::new(region),
            |walk, first, slots| {
                for (slot, (p, bound)) in slots.iter_mut().zip(&batch[first..]) {
                    *slot = Some(walk_group(w, keys, region, walk, p, *bound));
                }
            },
        );
        self.ahead = batch
            .iter()
            .zip(found)
            .filter_map(|((p, bound), g)| Some((p.starts(), (*bound, g?))))
            .collect();
    }

    /// The search made ahead for the start nodes `starts`, when `bound` gives the same one.
    fn take_ahead(&mut self, starts: &Vec<u32>, bound: u64) -> Option<GroupWalk> {
        let (had, g) = self.ahead.get(starts)?;
        let same = if g.found.capped {
            *had == bound
        } else {
            g.found.steps <= bound
        };
        if !same {
            return None;
        }
        // Another group of the batch may ask for a search that was cut; one that was not cut is
        // in `done` from here on.
        if g.found.capped {
            Some(g.clone())
        } else {
            self.ahead.remove(starts).map(|(_, g)| g)
        }
    }

    /// The search of group `gi` ([`search_group`]): the result of an identical search that
    /// ended before its bound when there is one, otherwise a search of its own. `out` holds the
    /// results of the groups searched so far, by group.
    #[allow(clippy::too_many_arguments)]
    fn search(
        &mut self,
        w: &WitnessCtx<'_, '_>,
        class: ClassSearch<'_>,
        p: &Pending,
        gi: usize,
        out: &[Option<Searched>],
        share: u64,
        first: bool,
        stats: &mut WitnessStats,
    ) -> Searched {
        let bound = search_bound(w, share, first);
        let key = (p.class, p.starts());
        if search_reuse()
            && let Some(&(done, steps)) = self.done.get(&key)
            && steps <= bound
            && let Some(Some(earlier)) = out.get(done)
        {
            reused_search();
            stats.steps += steps;
            return Searched {
                bound,
                ..earlier.clone()
            };
        }
        let ClassSearch { keys, region, walk } = class;
        let walked = self
            .take_ahead(&key.1, bound)
            .unwrap_or_else(|| walk_group(w, keys, region, walk, p, bound));
        let steps = walked.found.steps;
        let s = judge_walk(w, keys, walked, share, first);
        stats.steps += steps;
        // A search cut by its bound is not reused: what it found depends on where it stopped.
        if !s.share_cut && s.round_cuts == 0 {
            self.done.entry(key).or_insert((gi, steps));
        }
        s
    }
}

/// Whether identical searches are reused ([`SearchMemo`]). Tests compare runs with and without.
#[cfg(not(test))]
fn search_reuse() -> bool {
    true
}

#[cfg(not(test))]
fn reused_search() {}

#[cfg(test)]
thread_local! {
    static SEARCH_REUSE: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
    static SEARCHES_REUSED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn search_reuse() -> bool {
    SEARCH_REUSE.with(std::cell::Cell::get)
}

#[cfg(test)]
fn reused_search() {
    SEARCHES_REUSED.with(|n| n.set(n.get() + 1));
}

/// The steps a group's search may take: its share, and for its first search at most
/// `max_witness_steps`.
fn search_bound(w: &WitnessCtx<'_, '_>, share: u64, first: bool) -> u64 {
    let own = w.env.opts.bounds.max_witness_steps;
    if first { own.min(share) } else { share }
}

/// What the searches of one class need.
struct ClassSearch<'c> {
    keys: &'c ClassKeys,
    region: &'c ClassRegion,
    walk: &'c mut Walk,
}

/// What the searches of each class of a run need, found when a group of the class is first
/// searched, for the start nodes of all the run's groups of the class.
struct ClassSearches {
    /// The start nodes of the run's groups, per class, sorted.
    starts: BTreeMap<VulnClass, Vec<u32>>,
    keys: BTreeMap<VulnClass, ClassKeys>,
    /// The regions found so far, for the groups that are searched again. They are dropped once
    /// they hold more links together than the graph has edges; one is then found again when a
    /// group needs it.
    regions: BTreeMap<VulnClass, ClassRegion>,
    /// The scratch over the region of the class searched last.
    walk: Option<(VulnClass, Walk)>,
}

impl ClassSearches {
    fn new(pending: &[Pending]) -> ClassSearches {
        let mut starts: BTreeMap<VulnClass, Vec<u32>> = BTreeMap::new();
        for p in pending {
            starts
                .entry(p.class)
                .or_default()
                .extend(p.matched.iter().map(|m| m.0));
        }
        for nodes in starts.values_mut() {
            nodes.sort_unstable();
            nodes.dedup();
        }
        ClassSearches {
            starts,
            keys: BTreeMap::new(),
            regions: BTreeMap::new(),
            walk: None,
        }
    }

    /// The searches of `class`; the pass that finds its root causes is counted in `stats`.
    fn get(
        &mut self,
        w: &WitnessCtx<'_, '_>,
        roots: &RootIndex<'_, '_>,
        class: VulnClass,
        stats: &mut WitnessStats,
    ) -> ClassSearch<'_> {
        let starts = self.starts.get(&class).map_or(&[][..], Vec::as_slice);
        if !self.regions.contains_key(&class) {
            let held: usize = self.regions.values().map(ClassRegion::n_links).sum();
            if held > w.graph.edges.len() {
                self.regions.clear();
            }
        }
        // The names are needed once, when the class's keys are found.
        let mut names: Vec<RootKey> = Vec::new();
        let region = &*self.regions.entry(class).or_insert_with(|| {
            let bit = ClassMask::EMPTY.with(class).0;
            let (key_of, keys) = w.class_roots(roots, bit);
            names = keys;
            w.class_region(&key_of, bit, starts)
        });
        let keys = &*self.keys.entry(class).or_insert_with(|| {
            let (keys, pass) = w.class_keys(names, region, starts);
            stats.class_key_visits = stats.class_key_visits.max(pass.visits);
            stats.class_key_cuts += u64::from(pass.cut);
            keys
        });
        if self.walk.as_ref().is_none_or(|(c, _)| *c != class) {
            self.walk = None;
        }
        let (_, walk) = self.walk.get_or_insert_with(|| (class, Walk::new(region)));
        ClassSearch { keys, region, walk }
    }
}

/// One backward search from the states `starts` of a class's region, of at most `bound` steps in
/// all; `possible` holds the keys that may reach them. It stops at the first root on each path
/// and records roots in `got`. It runs in rounds: the first admits strict edges only, and each
/// later round admits the next weaker tier (wide, weak, unknown) only while a root cause that may
/// reach the starts has no witness yet and an earlier round had to skip an edge. A later round
/// goes on from what the earlier ones reached: it relaxes the edges they skipped, so a value is
/// walked again only when a weaker edge gives it a cheaper path. The search ends early once every
/// root cause that may reach the starts has its witness and the alternatives were counted for a
/// bounded number of further steps. Only the root causes that decide the search
/// ([`ClassKeys::deciding`]) count there: one in test code never keeps a search going where a
/// production one may reach the starts.
fn search(
    walk: &mut Walk,
    region: &ClassRegion,
    keys: &ClassKeys,
    possible: u64,
    starts: &[State],
    bound: u64,
    got: &mut KeyRoots,
) -> Found {
    let mut found = Found {
        capped: false,
        steps: 0,
        hops_cut: false,
    };
    if possible == 0 {
        return found;
    }
    let deciding = keys.deciding(possible);
    let trackable = deciding & OVERFLOW_BIT == 0;
    walk.begin();
    for &s in starts {
        walk.start(s);
    }
    let mut steps = 0u64;
    let mut deadline: Option<u64> = None;
    let mut round = 0u8;
    loop {
        let mut ended = false;
        while let Some((x, cost)) = walk.next() {
            if steps >= bound {
                found.capped = true;
                ended = true;
                break;
            }
            steps += 1;
            if deadline.is_some_and(|d| steps > d) {
                ended = true;
                break;
            }
            if !x.down()
                && let Some(k) = region.root(x.place())
            {
                let node = region.node(x.place());
                if !got.has(k) {
                    got.witnesses.push(Root {
                        key: keys.names.get(k as usize).cloned().unwrap_or_default(),
                        kidx: k,
                        node,
                        path: walk.path_from(region, x),
                    });
                }
                let rs = got.roots.entry(k).or_default();
                if rs.len() <= MAX_ALT && !rs.contains(&node) {
                    rs.push(node);
                }
                if trackable && deadline.is_none() && !got.missing(deciding) {
                    deadline = Some(steps + steps.max(MIN_ALT_STEPS));
                }
                if trackable && got.all(deciding, KeyRoots::full) {
                    ended = true;
                    break;
                }
                continue;
            }
            found.hops_cut |= !walk.relax(region, x, cost, round);
        }
        if ended || !got.missing(deciding) || !walk.has_skipped() || round + 1 >= ROUNDS {
            break;
        }
        // The next round: relax the skipped edges it admits, keep the others.
        round += 1;
        found.hops_cut |= !walk.admit(region, round);
    }
    found.steps = steps;
    found
}

/// What one search of a group walked.
#[derive(Clone)]
struct GroupWalk {
    found: Found,
    got: KeyRoots,
    /// The keys that may reach the group's start nodes, and those that reach them only through
    /// more stores into shared state than a search follows.
    possible: u64,
    beyond: u64,
}

/// The search of one group: one witness per root cause (source atom, in test code or not),
/// found with strict edges if possible, within `bound` steps.
fn walk_group(
    w: &WitnessCtx<'_, '_>,
    keys: &ClassKeys,
    region: &ClassRegion,
    walk: &mut Walk,
    p: &Pending,
    bound: u64,
) -> GroupWalk {
    let starts = p.starts();
    let bit = ClassMask::EMPTY.with(p.class).0;
    let possible = starts.iter().fold(0u64, |m, &s| m | keys.reach(s));
    let beyond = starts.iter().fold(0u64, |m, &s| m | keys.beyond(s)) & !possible;
    // A start node that does not carry the class has no place in the region.
    let states: Vec<State> = starts
        .iter()
        .filter_map(|&s| region.place(s).map(|v| (s, v)))
        .flat_map(|(s, v)| [false, true].map(|down| (s, v, down)))
        .filter(|&(s, _, down)| w.masks.state(s, down) & bit != 0)
        .map(|(_, v, down)| State::new(v, down))
        .collect();
    let mut got = KeyRoots::default();
    let found = search(walk, region, keys, possible, &states, bound, &mut got);
    GroupWalk {
        found,
        got,
        possible,
        beyond,
    }
}

/// What a group's search means for the group: whether it is searched again, and which cut
/// stands. `share` is what the budget gave it; its `first` search takes at most
/// `max_witness_steps` of that.
fn judge_walk(
    w: &WitnessCtx<'_, '_>,
    keys: &ClassKeys,
    walked: GroupWalk,
    share: u64,
    first: bool,
) -> Searched {
    let GroupWalk {
        found,
        got,
        possible,
        beyond,
    } = walked;
    let own = w.env.opts.bounds.max_witness_steps;
    // Only the root causes that decide the search count (see the module docs): one in test
    // code never makes a search a group a production one may reach incomplete.
    let missing = possible != 0 && got.missing(keys.deciding(possible));
    let incomplete = found.capped && missing;
    // A first search cut by its own bound stands only once every root cause has its witness;
    // with one still missing, the group is searched again from the budget.
    let own_cut = found.capped && first && share >= own && !incomplete;
    let tests_only = keys.tests_only(possible);
    Searched {
        got,
        incomplete,
        tests_only,
        production_missing: missing && !tests_only,
        round_cuts: u64::from(own_cut),
        share_cut: found.capped && !own_cut,
        bound: search_bound(w, share, first),
        hops_cut: beyond != 0 || (found.hops_cut && missing),
    }
}

/// Expand every witness into its steps, in group order, with summary edges expanded inside the
/// callee as far as `budget` allows.
fn expand_witnesses<'s>(
    w: &WitnessCtx<'_, 's>,
    pending: Vec<Pending>,
    searched: Vec<Option<Searched>>,
    budget: &mut Budget,
    stats: &mut WitnessStats,
) -> (Vec<GroupOut>, Vec<Job<'s>>) {
    let max = w.env.opts.bounds.max_candidates;
    let mut outs: Vec<GroupOut> = Vec::with_capacity(pending.len());
    let mut jobs: Vec<Job<'s>> = Vec::new();
    for (p, s) in pending.into_iter().zip(searched) {
        let Some(mut s) = s else { continue };
        let group = outs.len();
        let bit = ClassMask::EMPTY.with(p.class).0;
        for Root {
            key,
            kidx,
            node: root,
            path,
        } in std::mem::take(&mut s.got.witnesses)
        {
            if jobs.len() >= max {
                stats.candidates_dropped += 1;
                continue;
            }
            let mut ex = Expansion {
                props: Vec::new(),
                capped: false,
                shared_hops: 0,
                budget: &mut *budget,
            };
            let mut raw = w.expand(&path, bit, 0, stats, &mut ex);
            let start = path.last().map(|p| p.0).unwrap_or(root);
            let mut sink_node = start;
            let mut through: Vec<u32> = Vec::new();
            if let Some(way) = p.ways.get(&start) {
                let (steps, hops) = w.via_steps(&way.via);
                raw.extend(steps);
                ex.shared_hops += hops;
                sink_node = way.value;
                // At these positions the way to the argument runs through calls too.
                if let Some(SinkPosition::PropertyName | SinkPosition::Argv) =
                    w.sites.get(p.site_ix).and_then(|s| s.atom.position)
                {
                    through.extend(way.via.iter().map(|&(n, _)| n));
                    for a in w.propagators_of(&way.via) {
                        if !ex.props.contains(&a.id.as_str()) {
                            ex.props.push(&a.id);
                        }
                    }
                }
            }
            let weakest = raw.iter().map(|s| s.tier).max().unwrap_or(EdgeTier::Strict);
            let funcs = witness_funcs(w.graph, &raw, sink_node);
            jobs.push(Job {
                group,
                key,
                kidx,
                root,
                start,
                sink_node,
                raw,
                props: ex.props,
                capped_fns: ex.capped,
                shared_hops: ex.shared_hops,
                weakest,
                funcs,
                through,
                chop: ChopFacts::default(),
            });
        }
        outs.push(GroupOut {
            class: p.class,
            site_ix: p.site_ix,
            undecided: p.undecided,
            matched: p.matched,
            position: p.position,
            ways: p.ways,
            capped: s.incomplete,
            roots: s.got.roots,
        });
    }
    (outs, jobs)
}

/// How one chop ended.
struct ChopRun {
    facts: ChopFacts,
    /// Steps both walks took.
    steps: u64,
    /// A walk was cut by the share of the stage budget it ran with.
    share_cut: bool,
    /// A walk was cut by its own bound, `max_chop_nodes`.
    own_cut: bool,
}

impl ChopRun {
    /// True when the chop, run within `had` steps, is the one `share` steps give: always at the
    /// same share, and at any that allows its steps when no walk was cut.
    fn holds(&self, had: u64, share: u64) -> bool {
        had == share || (!self.facts.cut && self.steps <= share)
    }
}

/// Most steps of a chop run ahead of its turn: more than nearly every chop needs, and few enough
/// that the marks of every thread stay small. A chop that needs more is run in its turn.
const CHOP_AHEAD: u64 = 1 << 14;

/// The chops worth a thread of their own, and how many a thread takes at a time.
const CHOPS_PER_THREAD: usize = 64;
const CHOPS_PER_CHUNK: usize = 16;

/// The chop of one job of `group` within `share` steps: first what reaches the sink inside the
/// witness's functions, then what of that the source reaches.
fn chop_one(
    w: &WitnessCtx<'_, '_>,
    marks: &mut ChopMarks,
    ci: &ClassInterest<'_>,
    group: &GroupOut,
    job: &Job<'_>,
    share: u64,
) -> ChopRun {
    let bit = ci.bit;
    let walk_bound = w.env.opts.bounds.max_chop_nodes;
    let tier = job.weakest;
    let bbound = walk_bound.min(share);
    let (bsteps, bcut) = w.chop_back(marks, job.sink_node, bit, tier, &job.funcs, bbound);
    for &n in &job.through {
        marks.mark(n);
    }
    let fbound = walk_bound.min(share.saturating_sub(bsteps));
    let (fsteps, fcut, found) = w.chop_forward(marks, job.root, bit, tier, ci, fbound);
    let sink = match w.sites.get(group.site_ix).map(|s| s.site) {
        Some(SiteRef::Call(gc)) => Some(gc),
        _ => None,
    };
    let mut facts = ci.read(w, marks, &found, sink);
    facts.cut = bcut || fcut;
    // A cut walk may have missed a value in a partial range of the witness's functions: the
    // region is then not known to be complete.
    facts.partial_unknown = facts.cut && ci.partial().any(|n| w.in_funcs(&job.funcs, n));
    let share_cut = (bcut && bbound < walk_bound) || (fcut && fbound < walk_bound);
    ChopRun {
        facts,
        steps: bsteps + fsteps,
        share_cut,
        own_cut: (bcut || fcut) && !share_cut,
    }
}

/// The chop of every job, each inside the functions its witness runs through (see
/// [`WitnessCtx::chop_back`]). Jobs are taken class by class, each with a fair share of
/// `budget` and each walk at most `max_chop_nodes`; a chop its share cut is walked again
/// afterwards, in passes that double its share while anything is left, like the searches. A
/// class no chop is asked about (no sanitizer input, check or value in a partial range
/// carries it) needs no walk. The cuts of each job's final chop are counted.
fn chop_jobs(
    w: &WitnessCtx<'_, '_>,
    cidx: &ChopIndex,
    outs: &[GroupOut],
    jobs: &mut [Job<'_>],
    budget: &mut Budget,
    stats: &mut WitnessStats,
) {
    let class_of = |j: &Job<'_>| outs.get(j.group).map(|g| g.class);
    // What each class asks its chops about; a class that asks about nothing is left out.
    let mut asks: BTreeMap<VulnClass, ClassInterest<'_>> = BTreeMap::new();
    for class in jobs.iter().filter_map(class_of).collect::<BTreeSet<_>>() {
        let ci = cidx.for_class(w, class);
        if !ci.is_empty() {
            asks.insert(class, ci);
        }
    }
    let asked = |j: &Job<'_>| {
        let group = outs.get(j.group)?;
        Some((asks.get(&group.class)?, group))
    };
    let mut order: Vec<usize> = (0..jobs.len()).collect();
    order.sort_by_key(|&j| (class_of(&jobs[j]), j));
    let mut marks = ChopMarks::default();
    // Chops a share cut, with the share they ran with.
    let mut retry: Vec<(usize, u64)> = Vec::new();
    let mut own_cuts: Vec<bool> = vec![false; jobs.len()];
    let mut share_cuts: Vec<bool> = vec![false; jobs.len()];
    let mut pass: Vec<(usize, Option<u64>)> = order.iter().map(|&j| (j, None)).collect();
    // The first pass on the scan's threads, ahead of its turn and of the budget, as for the
    // searches ([`SearchMemo`]): the share of the first chop is the smallest one.
    let bound = budget.share(order.len(), 1).min(CHOP_AHEAD);
    let mut ahead: Vec<Option<ChopRun>> = Vec::new();
    ahead.resize_with(order.len(), || None);
    let split = Split::new(w.env.opts.thread_count()).at_most(if cfg!(test) {
        usize::MAX
    } else {
        order.len() / CHOPS_PER_THREAD
    });
    if split.shares() {
        parallel::fill(
            &mut ahead,
            CHOPS_PER_CHUNK,
            &split,
            ChopMarks::default,
            |marks, first, slots| {
                for (slot, &j) in slots.iter_mut().zip(&order[first..]) {
                    let job = &jobs[j];
                    *slot = asked(job).map(|(ci, group)| chop_one(w, marks, ci, group, job, bound));
                }
            },
        );
    }
    loop {
        let n = pass.len();
        for (k, &(j, last)) in pass.iter().enumerate() {
            let Some((ci, group)) = asked(&jobs[j]) else {
                continue;
            };
            let share = match last {
                None => budget.share(n - k, 1),
                Some(l) => {
                    let s = l.saturating_mul(2).min(budget.left());
                    if s <= l {
                        continue;
                    }
                    s
                }
            };
            let run = ahead
                .get_mut(k)
                .and_then(Option::take)
                .filter(|run| run.holds(bound, share))
                .unwrap_or_else(|| chop_one(w, &mut marks, ci, group, &jobs[j], share));
            stats.steps += run.steps;
            budget.spend(run.steps);
            own_cuts[j] = run.own_cut;
            share_cuts[j] = run.share_cut;
            if run.share_cut {
                retry.push((j, share));
            }
            jobs[j].chop = run.facts;
        }
        if retry.is_empty() || budget.left() == 0 {
            break;
        }
        ahead.clear();
        pass = std::mem::take(&mut retry)
            .into_iter()
            .map(|(j, s)| (j, Some(s)))
            .collect();
    }
    stats.chops_capped += own_cuts.iter().filter(|&&c| c).count() as u64;
    stats.budget_cuts += share_cuts.iter().filter(|&&c| c).count() as u64;
}

/// What the note of a request says after the checks of the address it names.
const NOT_JUDGED: &str = ", and HunterKai does not judge whether that keeps internal addresses out";

/// The evidence of a candidate that is put into words once the candidate is kept: the steps of
/// its witness before the sink, and the checks on its chop.
pub(crate) struct Unwritten {
    /// The atom of the root cause.
    source: String,
    raw: Vec<RawStep>,
    /// Checks of values on the chop.
    checks: CheckList,
    /// The same for fields the source atoms name as their guard, each with the field.
    source_checks: Vec<(String, CheckList)>,
    /// The sanitizer calls on the chop that concern the class, and how many more there are.
    near: (Vec<u32>, u32),
}

impl Unwritten {
    /// The number of steps of the whole witness, the sink's included.
    pub fn steps(&self) -> usize {
        self.raw.len() + 1
    }

    /// Write the candidate's witness, up to the sink's step it holds already, and the guards on
    /// its chop. `w` is what the witness was searched with. Returns the check sites.
    pub fn write(&self, w: &WitnessCtx<'_, '_>, candidate: &mut FlowCandidate) -> ChopChecks {
        let steps = self.raw.iter().enumerate().map(|(i, s)| WitnessStep {
            kind: s.kind,
            location: w.location(s.node),
            note: if i == 0 {
                format!("source `{}`", self.source)
            } else {
                s.note.text(w.graph)
            },
            edge: s.tier,
        });
        candidate.witness = steps
            .chain(std::mem::take(&mut candidate.witness))
            .collect();
        let Some(cidx) = w.chops.get() else {
            return ChopChecks::default();
        };
        let mut sites: Vec<CheckSite> = Vec::new();
        let mut unlisted: Vec<&Unlisted> = Vec::new();
        let of_source = self.source_checks.iter().map(|(f, list)| (Some(f), list));
        for (field, list) in std::iter::once((None, &self.checks)).chain(of_source) {
            sites.extend(list.kept.iter().map(|&i| {
                let (check, result) = cidx.describe(w, i);
                CheckSite {
                    description: match field {
                        Some(field) => format!("check of `{field}`: {check}"),
                        None => check,
                    },
                    location: w.location(result),
                }
            }));
            unlisted.extend(&list.unlisted);
        }
        let mut guards: Vec<String> = sites.iter().map(|s| s.description.clone()).collect();
        guards.sort();
        guards.dedup();
        guards.shrink_to_fit();
        candidate.guards_on_chop = guards;
        candidate.unlisted_guards =
            UnlistedGuards::joined(unlisted.iter().filter_map(|u| u.guards.as_ref()));
        let left_out = unlisted.iter().map(|u| u.sites).sum();
        let mut checks = chop_checks(sites, left_out);
        checks.sanitizers = near_sanitizers::located(w, &self.near.0);
        checks.sanitizers_omitted = self.near.1;
        checks
    }
}

/// Turn every job into a candidate, with the evidence still to be put into words, and its rank,
/// in job order.
fn build_candidates(
    w: &WitnessCtx<'_, '_>,
    cidx: &ChopIndex,
    src_index: &FxHashMap<u32, Vec<usize>>,
    outs: &[GroupOut],
    jobs: Vec<Job<'_>>,
    mut direct: Option<DirectWays<'_, '_, '_>>,
) -> (Vec<(FlowCandidate, Unwritten)>, Vec<Rank>) {
    let prog = w.env.prog;
    // Many candidates share the paths of their sources and sinks: each path is asked once.
    let mut typed: FxHashMap<PathId, Vec<AtomUse>> = FxHashMap::default();
    let mut out: Vec<(FlowCandidate, Unwritten)> = Vec::with_capacity(jobs.len());
    let mut ranks: Vec<Rank> = Vec::with_capacity(jobs.len());
    let mut decider = Decider::new(w, src_index);
    let mut tested: Vec<(usize, Tested)> = Vec::new();
    // The names of a query under which a text does harm, by the call.
    let query_names: FxHashSet<((u8, u32), &str)> = w
        .sites
        .iter()
        .flat_map(|s| {
            let names = s.atom.text_keys.iter();
            names.map(|name| (s.site.construct(), name.as_str()))
        })
        .collect();
    for job in jobs {
        let Job {
            group,
            key,
            kidx,
            root,
            start,
            sink_node,
            raw,
            props,
            capped_fns,
            shared_hops,
            weakest,
            funcs: _,
            through: _,
            chop,
        } = job;
        let Some(g) = outs.get(group) else {
            continue;
        };
        let class = g.class;
        let Some(site) = w.sites.get(g.site_ix) else {
            continue;
        };
        let bit = ClassMask::EMPTY.with(class).0;
        let field = g
            .matched
            .binary_search_by_key(&start, |m| m.0)
            .ok()
            .and_then(|i| g.matched.get(i))
            .map_or(FieldMatch::NoPath, |m| m.1);
        // A query that holds a text as a whole does not hold it under this name (`texts`).
        let name = site.atom.field.as_deref().unwrap_or_default();
        if field == FieldMatch::Whole
            && query_names.contains(&(site.site.construct(), name))
            && w.graph.texts.is_closed(raw.iter().map(|s| s.node))
        {
            continue;
        }
        // A text that another query takes for a pattern may be a plain value in this one.
        let later = site.spreads.iter().flat_map(|s| &s.later);
        let arguments = site.dangerous.iter().chain(later).copied();
        let path = raw.iter().map(|s| s.node);
        let does = match class {
            VulnClass::NosqlInjection => w.graph.texts.does_in(arguments, root, path),
            _ => Does::Harm,
        };
        if does == Does::NoHarm {
            continue;
        }
        let site_module = prog.fn_module(site.func);
        let Some(family) = prog.family_of_fn(site.func) else {
            continue;
        };
        let region_complete = !chop.partial_seen
            && !chop.partial_unknown
            && !prog.in_partial_range(site_module, &site.span)
            && !raw
                .iter()
                .any(|s| cidx.partial.binary_search(&s.node).is_ok());
        let mut sink_note = match site.site {
            SiteRef::Call(_) => format!("reaches an argument of sink `{}`", site.atom.id),
            SiteRef::Store(_) => format!("stored into sink `{}`", site.atom.id),
            SiteRef::Jsx { .. } => format!("passed as a property to sink `{}`", site.atom.id),
            SiteRef::Written(_) => format!("written to the database by `{}`", site.atom.id),
        };
        if !site.atom.also_tainted.is_empty() {
            let refs: Vec<String> = site
                .atom
                .also_tainted
                .iter()
                .map(|r| match r {
                    hunterkai_specs::ArgRef::Pos(i) => format!("`{i}`"),
                    hunterkai_specs::ArgRef::Name(n) => format!("`{n}`"),
                })
                .collect();
            sink_note.push_str(&format!(
                "; {} carr{} the same class",
                refs.join(", "),
                if refs.len() == 1 { "ies" } else { "y" }
            ));
        }
        if let Some(cond) = &site.undecided {
            sink_note.push_str(&format!(
                "{SINK_APPLIES}{cond}, which HunterKai could not decide here"
            ));
        }
        if let Some(cond) = g.undecided {
            sink_note.push_str(&format!(
                "{VALUE_DOES_HARM}{cond}, which HunterKai could not decide"
            ));
        }
        let mut src_facts: Vec<&SourceFact> = src_index
            .get(&root)
            .map(|v| v.iter().map(|&i| &w.sources[i]).collect())
            .unwrap_or_default();
        src_facts.retain(|s| s.classes & bit != 0);
        src_facts.sort_by(|a, b| (a.atom != key.atom, &a.atom).cmp(&(b.atom != key.atom, &b.atom)));
        let Some(primary) = src_facts.first().copied() else {
            continue;
        };
        let parsed_elsewhere = (class == VulnClass::NosqlInjection
            && w.graph.texts.is_open(raw.iter().map(|s| (s.node, s.tier)))
            || does == Does::HarmIfParsed && raw.iter().all(|s| s.tier != EdgeTier::Unknown))
        .then_some(crate::texts::PARSED_ELSEWHERE);
        let of_source = primary.harmful_only_if.as_deref().or(parsed_elsewhere);
        if let Some(cond) = of_source {
            sink_note.push_str(&format!(
                "{VALUE_DOES_HARM}only if {cond}, which HunterKai could not decide"
            ));
        }
        let mut sink_step = WitnessStep {
            kind: StepKind::Sink,
            location: w.site_location(site),
            note: sink_note,
            edge: EdgeTier::Strict,
        };
        let source_checks = source_guards(w, cidx, root, &src_facts);
        let mut atoms: Vec<AtomUse> = Vec::new();
        for s in &src_facts {
            atoms.push(AtomUse {
                id: s.atom.clone(),
                role: s.role,
                origin: origin(s.heuristic),
                provenance: None,
            });
            // A callback, decorator or class-method rule that made a handler parameter a source
            // is listed under its own role (it may type other parameters too) and as this
            // finding's parameter source, the role a judge's `source_controlled` claim cites.
            if s.kind == SourceKind::TypedParam {
                atoms.push(AtomUse {
                    id: s.atom.clone(),
                    role: AtomRole::ParamSource,
                    origin: origin(s.heuristic),
                    provenance: None,
                });
            }
            if let Some(p) = s.path {
                atoms.extend_from_slice(type_uses(w, &mut typed, p));
            }
        }
        atoms.push(AtomUse {
            id: site.atom.id.clone(),
            role: AtomRole::Sink,
            origin: origin(site.atom.heuristic),
            provenance: None,
        });
        atoms.extend_from_slice(type_uses(w, &mut typed, site.path));
        for p in &props {
            atoms.push(AtomUse {
                id: p.to_string(),
                role: AtomRole::Propagator,
                origin: AtomOrigin::Builtin,
                provenance: None,
            });
        }
        // An upload sink rests on the served root and path rules behind the written path.
        for r in site.served.iter().flat_map(|s| &s.rules) {
            atoms.push(AtomUse {
                id: r.clone(),
                role: AtomRole::Rule,
                origin: AtomOrigin::Builtin,
                provenance: None,
            });
        }
        atoms.extend(typing_uses(w, root));
        for s in &raw {
            if let Some(u) = w.rules.typed_by.get(&s.node) {
                atoms.extend(u.iter().cloned());
            }
        }
        atoms.sort();
        atoms.dedup();
        let capped = w.global_capped || g.capped || chop.cut || capped_fns;
        let source_heuristic = primary.heuristic;
        let blocking_cause = if class.is_held() {
            Some(BlockingCause::HeldClass)
        } else if source_heuristic {
            Some(BlockingCause::HeuristicSource)
        } else if site.atom.heuristic || site.served.as_ref().is_some_and(|s| s.heuristic) {
            // A served root that only some deployments serve is a heuristic on the sink's side.
            Some(BlockingCause::HeuristicSink)
        } else if site.undecided.is_some() || g.undecided.is_some() || of_source.is_some() {
            Some(BlockingCause::UndecidedCondition)
        } else if weakest == EdgeTier::Unknown {
            Some(BlockingCause::UnknownCallee)
        } else if weakest == EdgeTier::Weak {
            Some(BlockingCause::WeakEdge)
        } else if shared_hops > 0 {
            Some(BlockingCause::SharedState)
        } else if !region_complete {
            Some(BlockingCause::IncompleteRegion)
        } else if capped {
            Some(BlockingCause::Capped)
        } else if site.atom.harmful_only_if.is_some() {
            Some(BlockingCause::UndecidedCondition)
        } else {
            None
        };
        // The condition of the sink's row, for a finding that is weaker for no other reason.
        let of_sink = site.atom.harmful_only_if.as_ref().filter(|_| {
            blocking_cause == Some(BlockingCause::UndecidedCondition)
                && site.undecided.is_none()
                && g.undecided.is_none()
                && of_source.is_none()
        });
        if let Some(cond) = of_sink {
            sink_step.note.push_str(&format!(
                "{VALUE_DOES_HARM}only if {cond}, which HunterKai could not decide"
            ));
        }
        let roots = g.roots.get(&kidx).map_or(&[][..], Vec::as_slice);
        let n_alt = roots.len().saturating_sub(1);
        let source = w.location(root);
        let other_sources = places_besides(&source, roots.iter().map(|&n| w.location(n)), MAX_ALT);
        // Asked last: a finding that is already weaker keeps its cause. One that rests on the
        // meaning of a name, or on a row nobody reviewed, is weaker too; the engine says why.
        let reviewed = atoms.iter().all(|a| a.origin == AtomOrigin::Builtin);
        if blocking_cause.is_none() && reviewed {
            let starts: Vec<u32> = g.matched.iter().map(|m| m.0).collect();
            let witness: Vec<u32> = raw.iter().map(|s| s.node).collect();
            let checked = decider.checks_of(&Flow {
                class,
                bit,
                sink: (site.func, Place(site.span.start_byte, site.span.end_byte)),
                starts: &starts,
                source_atom: &key.atom,
                in_test_code: key.test,
                witness: &witness,
            });
            tested.extend(checked.map(|c| (out.len(), c)));
        }
        // Asked for the rules held for the findings that pass through functions, and only when
        // the witness, as the search found it, does.
        let passes_functions = blocking_cause.is_none()
            && raw.iter().any(|s| s.kind == StepKind::Param)
            && direct.as_mut().is_some_and(|ways| {
                let starts = g.matched.iter().map(|&(node, _)| {
                    let via = g.ways.get(&node).map_or(&[][..], |way| way.via.as_slice());
                    (node, via)
                });
                ways.asks(family, class) && !ways.any(class, kidx, starts, sink_node)
            });
        let source_atom = key.atom.clone();
        let unconditional = site.atom.harmful_only_if.is_none();
        ranks.push(Rank {
            construct: site.site.construct(),
            class,
            root: key,
            start: sink_node,
            specificity: Specificity {
                decided: site.undecided.is_none() && g.undecided.is_none() && unconditional,
                unconditional,
                hand_written: !site.atom.heuristic,
                field,
                conditions: site.conditions_held,
                position: matches!(site.atom.position, Some(p) if p != SinkPosition::Any),
                unblocked: blocking_cause.is_none(),
                edge: Reverse(weakest),
                atom: Reverse(site.atom.id.clone()),
            },
            heuristic: site.atom.heuristic,
        });
        let candidate = FlowCandidate {
            class,
            family,
            sink_atom: site.atom.id.clone(),
            sink_kind: site_kind(site),
            fix_note: site.atom.fix_note.clone(),
            sink: w.site_location(site),
            sink_text: site.text.clone(),
            position: g.position,
            source_atoms: src_facts.iter().map(|s| s.atom.clone()).collect(),
            source,
            source_kind: primary.kind,
            source_label: primary.label,
            source_text: primary.text.clone(),
            witness: vec![sink_step],
            edge_tier: weakest,
            atoms,
            sanitizers_on_chop: chop
                .sanitizers
                .iter()
                .filter_map(|&i| cidx.sanitizer_ids.get(i as usize).cloned())
                .collect(),
            guards_on_chop: Vec::new(),
            region_complete,
            capped,
            blocking_cause,
            alt_witnesses: n_alt.min(MAX_ALT) as u8,
            other_sources,
            undecided_condition: site
                .undecided
                .clone()
                .or_else(|| g.undecided.map(str::to_string))
                .or_else(|| {
                    let cond = of_source.or(of_sink.map(String::as_str))?;
                    Some(format!("only if {cond}"))
                }),
            unlisted_guards: None,
            shared_state_hops: shared_hops,
            stored_hops: 0,
            passes_functions,
        };
        let unwritten = Unwritten {
            source: source_atom,
            raw,
            checks: chop.checks,
            source_checks,
            near: chop.near,
        };
        out.push((candidate, unwritten));
    }
    // A check of the address is named where the finding says how the request is reached. It holds
    // nothing.
    for (i, t) in &tested {
        let last = out.get_mut(*i).and_then(|(c, _)| c.witness.last_mut());
        if let (Some(sink), Some(checks)) = (last, &t.address_checks) {
            sink.note
                .push_str(&format!("{ADDRESS_IS_CHECKED}{checks}{NOT_JUDGED}"));
        }
    }
    // The ranks keep each finding's own cause, so a check changes no choice between findings of
    // one root cause.
    for (i, condition) in decided_by_checks(tested) {
        let Some((candidate, _)) = out.get_mut(i) else {
            continue;
        };
        if let Some(sink) = candidate.witness.last_mut() {
            sink.note.push_str(&format!(
                "{SINK_IS_REACHED}{}, which HunterKai could not decide",
                condition
            ));
        }
        candidate.blocking_cause = Some(BlockingCause::UndecidedCondition);
        candidate.undecided_condition = Some(condition);
    }
    (out, ranks)
}

/// The check sites of one path: sorted by description, path and position, without repeats, at
/// most [`MAX_CHECK_SITES`] of them. `left_out` counts those that are not in `sites`.
pub(crate) fn chop_checks(mut sites: Vec<CheckSite>, left_out: u32) -> ChopChecks {
    sites.sort_by(|a, b| {
        (
            &a.description,
            &a.location.path,
            a.location.span.start_byte,
            a.location.span.end_byte,
        )
            .cmp(&(
                &b.description,
                &b.location.path,
                b.location.span.start_byte,
                b.location.span.end_byte,
            ))
    });
    sites.dedup();
    let omitted = sites.len().saturating_sub(MAX_CHECK_SITES);
    sites.truncate(MAX_CHECK_SITES);
    sites.shrink_to_fit();
    ChopChecks {
        sites,
        omitted: u32::try_from(omitted)
            .unwrap_or(u32::MAX)
            .saturating_add(left_out),
        ..ChopChecks::default()
    }
}

/// Checks of the fields the source atoms at a root name as their guard (`origin` of a message
/// event), made in the function that reads the source and on the same object, by the field. The
/// data itself is not checked there, so the chop does not see them; they are listed with the
/// finding.
fn source_guards(
    w: &WitnessCtx<'_, '_>,
    cidx: &ChopIndex,
    root: u32,
    facts: &[&SourceFact],
) -> Vec<(String, CheckList)> {
    let fields: Vec<&str> = facts
        .iter()
        .flat_map(|s| s.guarded_by.iter().map(String::as_str))
        .collect();
    if fields.is_empty() {
        return Vec::new();
    }
    let prog = w.env.prog;
    let Some(&g) = prog.value_fn.get(root as usize) else {
        return Vec::new();
    };
    let Some(ValueKind::Field { base, .. }) = prog.value(root).map(|v| &v.kind) else {
        return Vec::new();
    };
    let mut out: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for (vi, v) in prog.func(g).values.iter().enumerate() {
        let ValueKind::Field { base: b, name } = &v.kind else {
            continue;
        };
        if b != base || !fields.contains(&name.as_str()) {
            continue;
        }
        let Some(n) = prog.node(g, vi as u32) else {
            continue;
        };
        let checks = out.entry(name.to_string()).or_default();
        checks.extend(cidx.checks_of(n));
    }
    out.into_iter()
        .map(|(field, checks)| (field, cidx.keep(w, checks)))
        .collect()
}

/// How specific a candidate's sink atom is at its construct. Larger is more specific; the
/// fields compare in order.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Specificity {
    /// Every condition of the atom, and of the value at its position, was decided at this site,
    /// and the row names none that the code does not show.
    decided: bool,
    /// The row names no condition that the code does not show (`harmful_only_if`). A row that
    /// does says less than any other model of the call and never takes its place.
    unconditional: bool,
    /// A hand-written atom, not a naming heuristic.
    hand_written: bool,
    /// The taint was seen at the atom's field path, rather than in no path or in an argument
    /// that holds the path only as a whole.
    field: FieldMatch,
    /// Conditions decided in favour of the sink: a narrower atom.
    conditions: u32,
    /// The atom requires a position inside the argument.
    position: bool,
    /// Nothing keeps the candidate Plausible.
    unblocked: bool,
    /// The weakest edge of the witness (stronger first).
    edge: Reverse<EdgeTier>,
    /// Ties go to the smallest atom id.
    atom: Reverse<String>,
}

/// What [`merge_duplicates`] needs to know about one candidate.
struct Rank {
    /// The call, store or JSX element the candidate is reported at.
    construct: (u8, u32),
    class: VulnClass,
    /// The root cause.
    root: RootKey,
    /// The value at the sink the witness ends in (the argument, or the entry of it that a
    /// field path names).
    start: u32,
    specificity: Specificity,
    heuristic: bool,
}

/// At most one candidate per (construct, class, root cause): when several sink atoms model the
/// same call for the same class and source (a query's text argument and the text field of a
/// query config object), keep the most specific one and name the others in its evidence: on
/// its sink step, and as sink atoms of the candidate unless that would add a naming heuristic
/// to a hand-written finding.
///
/// Then, across classes: a field-path atom that matched only because its whole argument is
/// attacker data (`$where` of a filter that is entirely request data) says nothing an atom
/// reporting that whole argument for the same root cause does not already say (operator
/// injection through the same filter), so it is named in that candidate's evidence instead of
/// being a second finding for one mistake. It is kept when the other candidate rests on a
/// naming heuristic or an undecided condition it does not have. The order of the remaining
/// candidates is kept.
fn merge_duplicates(
    out: Vec<(FlowCandidate, Unwritten)>,
    ranks: Vec<Rank>,
    stats: &mut WitnessStats,
) -> Vec<(FlowCandidate, Unwritten)> {
    let mut best: BTreeMap<((u8, u32), VulnClass, &RootKey), usize> = BTreeMap::new();
    for (i, r) in ranks.iter().enumerate() {
        let k = (r.construct, r.class, &r.root);
        match best.get(&k) {
            Some(&j) if ranks[j].specificity >= r.specificity => {}
            _ => {
                best.insert(k, i);
            }
        }
    }
    // Losers, grouped under their winner.
    let mut merged_into: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (i, r) in ranks.iter().enumerate() {
        let k = (r.construct, r.class, &r.root);
        if let Some(&w) = best.get(&k)
            && w != i
        {
            merged_into.entry(w).or_default().push(i);
        }
    }
    // Winners that report a whole argument, by (construct, root cause, argument); the first in
    // candidate order when several classes do.
    let mut whole_args: BTreeMap<((u8, u32), &RootKey, u32), usize> = BTreeMap::new();
    for &w in best.values() {
        let r = &ranks[w];
        if r.specificity.field == FieldMatch::NoPath {
            let e = whole_args
                .entry((r.construct, &r.root, r.start))
                .or_insert(w);
            *e = (*e).min(w);
        }
    }
    let mut winners: Vec<usize> = best.values().copied().collect();
    winners.sort_unstable();
    for w in winners {
        let r = &ranks[w];
        if r.specificity.field != FieldMatch::Whole {
            continue;
        }
        let Some(&into) = whole_args.get(&(r.construct, &r.root, r.start)) else {
            continue;
        };
        let t = &ranks[into].specificity;
        if into == w
            || (!t.decided && r.specificity.decided)
            || (!t.hand_written && r.specificity.hand_written)
        {
            continue;
        }
        let mut moved = merged_into.remove(&w).unwrap_or_default();
        moved.push(w);
        merged_into.entry(into).or_default().extend(moved);
    }
    if merged_into.is_empty() {
        return out;
    }
    let mut slots: Vec<Option<(FlowCandidate, Unwritten)>> = out.into_iter().map(Some).collect();
    for (&w, losers) in &merged_into {
        // The winner's own atom is no other model of the call: its values do harm there under
        // different conditions.
        let own = &ranks[w].specificity.atom.0;
        let mut also: Vec<(String, bool)> = losers
            .iter()
            .filter_map(|&i| {
                slots
                    .get(i)
                    .and_then(Option::as_ref)
                    .map(|(c, _)| (c.sink_atom.clone(), ranks[i].heuristic))
            })
            .filter(|(id, _)| id != own)
            .collect();
        also.sort();
        also.dedup();
        let alt = losers
            .iter()
            .filter_map(|&i| slots.get(i).and_then(Option::as_ref))
            .map(|(c, _)| c.alt_witnesses)
            .max()
            .unwrap_or(0);
        let places: Vec<Location> = losers
            .iter()
            .filter_map(|&i| slots.get(i).and_then(Option::as_ref))
            .flat_map(|(c, _)| std::iter::once(&c.source).chain(&c.other_sources))
            .cloned()
            .collect();
        // A way of the same flow that another atom shows is a way of the finding too.
        let direct = losers
            .iter()
            .filter(|&&i| ranks[i].class == ranks[w].class)
            .filter_map(|&i| slots.get(i).and_then(Option::as_ref))
            .any(|(c, _)| c.blocking_cause.is_none() && !c.passes_functions);
        let keep_heuristic = ranks[w].heuristic;
        if let Some(Some((c, _))) = slots.get_mut(w) {
            c.passes_functions &= !direct;
            let ids: Vec<String> = also.iter().map(|(id, _)| format!("`{id}`")).collect();
            if !ids.is_empty()
                && let Some(sink) = c.witness.last_mut()
            {
                sink.note.push_str(&format!(
                    "; also modelled by sink atom{} {}",
                    if ids.len() == 1 { "" } else { "s" },
                    ids.join(", ")
                ));
            }
            for (id, heuristic) in &also {
                if *heuristic && !keep_heuristic {
                    continue;
                }
                c.atoms.push(AtomUse {
                    id: id.clone(),
                    role: AtomRole::Sink,
                    origin: origin(*heuristic),
                    provenance: None,
                });
            }
            c.atoms.sort();
            c.atoms.dedup();
            c.alt_witnesses = c.alt_witnesses.max(alt);
            let own = std::mem::take(&mut c.other_sources);
            c.other_sources = places_besides(&c.source, own.into_iter().chain(places), MAX_ALT);
        }
        for &i in losers {
            if let Some(s) = slots.get_mut(i) {
                *s = None;
            }
            stats.merged += 1;
        }
    }
    slots.into_iter().flatten().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{ModuleBuilder, lit, specs, val};
    use crate::{FlowOptions, WorkBounds};

    /// A request object, a typed database cursor whose `execute` two sink atoms model (one by
    /// its exact path, one by a wider pattern), and a propagator: every call to `execute` gives
    /// two groups of one class searched from the same start nodes.
    const PACK: &str = r#"
pack: t-reuse
family: python
version: 1
types:
  - id: t.reuse.connect
    path: sqldb.connect()
    type: sqldb.Connection
  - id: t.reuse.cursor
    path: sqldb.Connection.cursor()
    type: sqldb.Cursor
sources:
  - id: t.reuse.request
    path: "webfw.request.{args,form}.get()"
sinks:
  - id: t.reuse.sql
    path: sqldb.Cursor.execute
    class: sql-injection
    fix_note: sql-parameterize
  - id: t.reuse.sql-wide
    path: "sqldb.*.execute"
    class: sql-injection
    fix_note: sql-parameterize
propagators:
  - id: t.reuse.upper
    path: "**.upper"
    from: [receiver]
"#;

    /// Views that send request data, through a few steps, to `execute`, each call once.
    fn program() -> Vec<hunterkai_ir::Module> {
        let mut m = ModuleBuilder::python("app/views.py");
        m.import_from("webfw", "request");
        let db = m.import_module("sqldb");
        {
            let mut b = m.body();
            let s = b.import(db);
            let conn = b.method(s, "connect", &[]);
            let cur = b.method(conn, "cursor", &[]);
            m.bind_value("cur", cur);
        }
        for (name, field) in [("search", "args"), ("update", "form")] {
            let f = m.func(name, &[]);
            let mut b = m.f(f);
            let r = b.global("request");
            let args = b.field(r, field);
            let k = b.str("q");
            let q = b.method(args, "get", &[k]);
            let up = b.method(q, "upper", &[]);
            let sql = b.concat(&[lit("SELECT * FROM t WHERE a = "), val(up)]);
            let cur = b.global("cur");
            b.method(cur, "execute", &[sql]);
        }
        vec![m.build()]
    }

    /// The whole result of an analysis with identical searches reused or not, and how many
    /// searches were reused.
    fn analysed(opts: &FlowOptions, reuse: bool) -> (String, u64) {
        SEARCH_REUSE.with(|r| r.set(reuse));
        SEARCHES_REUSED.with(|n| n.set(0));
        let result = crate::analyze(&program(), &specs(&[PACK]), opts);
        SEARCH_REUSE.with(|r| r.set(true));
        let json = serde_json::to_string(&result).unwrap_or_default();
        (json, SEARCHES_REUSED.with(std::cell::Cell::get))
    }

    #[test]
    fn identical_searches_share_result_and_steps() {
        let default = FlowOptions::default();
        // First searches cut at one step: the groups are searched again, in passes that double
        // their steps, and an identical search is reused only once a pass allows its steps.
        let tight = FlowOptions {
            bounds: WorkBounds {
                max_witness_steps: 1,
                ..WorkBounds::default()
            },
            ..FlowOptions::default()
        };
        for opts in [default, tight] {
            let (with_reuse, reused) = analysed(&opts, true);
            let (without, none) = analysed(&opts, false);
            assert_eq!(reused, 2, "one group of each call takes the other's search");
            assert_eq!(none, 0);
            assert!(with_reuse.contains("t.reuse.sql-wide"), "both atoms fire");
            // Candidates, witnesses, steps, counters and capped rows alike.
            assert_eq!(with_reuse, without);
        }
    }

    /// Views of several request values that each reach several calls of `execute`, some through
    /// long chains and some through a check: searches and chops of very different lengths.
    fn uneven_program() -> Vec<hunterkai_ir::Module> {
        let mut m = ModuleBuilder::python("app/reports.py");
        m.import_from("webfw", "request");
        let db = m.import_module("sqldb");
        {
            let mut b = m.body();
            let s = b.import(db);
            let conn = b.method(s, "connect", &[]);
            let cur = b.method(conn, "cursor", &[]);
            m.bind_value("cur", cur);
        }
        for i in 0..12usize {
            let f = m.func(&format!("report{i}"), &[]);
            let mut b = m.f(f);
            let r = b.global("request");
            let mut parts = vec![lit("SELECT * FROM t WHERE a = ")];
            for (j, field) in ["args", "form"].into_iter().enumerate() {
                let data = b.field(r, field);
                let k = b.str("q");
                let mut q = b.method(data, "get", &[k]);
                for _ in 0..(i * 7 + j * 3) % 23 {
                    q = b.method(q, "upper", &[]);
                }
                if i % 2 == j {
                    b.op(OpKind::Compare, &[q, k]);
                }
                parts.push(val(q));
            }
            let sql = b.concat(&parts);
            let cur = b.global("cur");
            for _ in 0..1 + i % 3 {
                b.method(cur, "execute", &[sql]);
            }
        }
        vec![m.build()]
    }

    #[test]
    fn searches_ahead_of_their_turn_change_nothing_at_any_bound() {
        let modules = uneven_program();
        let pack = specs(&[PACK]);
        let at = |bounds: &WorkBounds, threads: usize| {
            let opts = FlowOptions {
                bounds: bounds.clone(),
                threads,
                ..FlowOptions::default()
            };
            crate::analyze(&modules, &pack, &opts)
        };
        let json = |r: &crate::FlowResult| serde_json::to_string(r).unwrap_or_default();
        let whole = at(&WorkBounds::default(), 1);
        assert!(!whole.candidates.is_empty());
        let steps = whole.counters.witness_steps;
        assert!(steps > 200, "{steps} steps");
        // From a budget that drops groups, over ones that cut some searches and chops or take
        // several passes, to one that cuts nothing.
        let mut rows: BTreeSet<String> = BTreeSet::new();
        for (own, chop) in [(200_000, 500_000), (9, 500_000), (200_000, 7)] {
            for twentieths in [0, 1, 2, 5, 9, 14, 19, 20, 27, 40, 80] {
                let bounds = WorkBounds {
                    max_witness_steps: own,
                    max_chop_nodes: chop,
                    max_witness_total_steps: 5 + steps * twentieths / 20,
                    ..WorkBounds::default()
                };
                let one = at(&bounds, 1);
                rows.extend(
                    one.capped
                        .iter()
                        .map(|c| format!("{}:{}", c.stage, c.bound)),
                );
                let want = json(&one);
                for threads in [2, 5, 16] {
                    let many = json(&at(&bounds, threads));
                    assert!(many == want, "{threads} threads, {bounds:?}");
                }
                let shuffled =
                    parallel::with_shuffled_chunks(steps + twentieths, || at(&bounds, 4));
                assert!(json(&shuffled) == want, "shuffled, {bounds:?}");
            }
        }
        for row in ["witness:max_witness_total_steps", "chop:max_chop_nodes"] {
            assert!(rows.contains(row), "{row} is not in {rows:?}");
        }
    }

    /// The capped row of the main search's class-key bound, if any.
    fn class_key_row(result: &crate::FlowResult) -> Option<u64> {
        result
            .capped
            .iter()
            .find(|c| c.stage == "witness" && c.bound == "max_class_key_visits")
            .map(|c| c.hits)
    }

    #[test]
    fn a_class_key_pass_cut_by_its_bound_writes_its_row() {
        let with_bound = |visits: u64| FlowOptions {
            bounds: WorkBounds {
                max_propagation_visits: visits,
                ..WorkBounds::default()
            },
            ..FlowOptions::default()
        };
        let full = crate::analyze(&program(), &specs(&[PACK]), &FlowOptions::default());
        let visits = full.counters.max_class_key_visits;
        assert!(
            visits > 1,
            "the class's key pass visits the region and a layer"
        );
        assert_eq!(class_key_row(&full), None);
        // The main propagation needs fewer visits, so the bounds below cut the key pass alone.
        assert!(
            full.counters.propagation_visits < visits - 1,
            "{:?}",
            full.counters
        );
        // The twin: a bound the pass just fits in writes no row and changes nothing.
        let fits = crate::analyze(&program(), &specs(&[PACK]), &with_bound(visits));
        assert_eq!(class_key_row(&fits), None);
        assert_eq!(
            serde_json::to_string(&fits).unwrap_or_default(),
            serde_json::to_string(&full).unwrap_or_default()
        );
        // One visit fewer cuts the pass of the one class searched: its row counts it, and the
        // searches still find their witnesses (a cut pass only keeps them from ending early).
        let cut = crate::analyze(&program(), &specs(&[PACK]), &with_bound(visits - 1));
        assert_eq!(class_key_row(&cut), Some(1));
        assert!(
            cut.capped.iter().all(|c| c.stage != "propagation"),
            "{:?}",
            cut.capped
        );
        assert_eq!(cut.candidates.len(), full.candidates.len());
    }

    /// A small deterministic generator for the property tests (splitmix64).
    struct Draw(u64);

    impl Draw {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }
    }

    /// A graph for the key passes, with the analysis's rule that no edge into a root is
    /// followed. Every node carries the class.
    struct TestKeys {
        out: Vec<Vec<(u32, bool)>>,
        into: Vec<Vec<(u32, bool)>>,
        /// Root -> the index of its key.
        roots: FxHashMap<u32, u32>,
    }

    impl TestKeys {
        /// Each edge out of `x` the keys follow: (its destination, whether it stores into
        /// state kept across calls).
        fn edges_out_of(&self, x: u32) -> impl Iterator<Item = (u32, bool)> + '_ {
            self.out
                .get(x as usize)
                .into_iter()
                .flatten()
                .copied()
                .filter(|(y, _)| !self.roots.contains_key(y))
        }
    }

    impl ClassGraph for TestKeys {
        fn n_nodes(&self) -> usize {
            self.out.len()
        }

        fn carries(&self, _: u32) -> bool {
            true
        }

        fn root(&self, n: u32) -> Option<u32> {
            self.roots.get(&n).copied()
        }

        fn edges_into(&self, y: u32, mut each: impl FnMut(EdgeInto)) {
            for &(src, hop) in self.into.get(y as usize).into_iter().flatten() {
                each(EdgeInto {
                    src,
                    edge: 0,
                    carries: true,
                    tier: 0,
                    hop,
                    silent: false,
                    into_up: UP,
                    into_down: DOWN,
                });
            }
        }
    }

    /// The keys that may reach each start node, from the region behind them.
    fn region_keys(g: &TestKeys, starts: &[u32], bound: u64) -> StartKeys {
        start_keys(&ClassRegion::of(g, starts), starts, bound)
    }

    /// The keys of every node from one propagation over the whole graph, without the restriction
    /// to the region of the start nodes: the keys within the hops a search follows, those only
    /// beyond, whether `bound` cut it, and its visits.
    fn full_keys(g: &TestKeys, bound: u64) -> (Vec<u64>, Vec<u64>, bool, u64) {
        let n_nodes = g.n_nodes();
        let over = MAX_SHARED_STATE_HOPS as usize + 1;
        let mut reach = vec![0u64; n_nodes * (over + 1)];
        let mut work: Vec<(u32, usize)> = Vec::new();
        let mut roots: Vec<(u32, u32)> = g.roots.iter().map(|(&n, &k)| (n, k)).collect();
        roots.sort_unstable();
        for (n, k) in roots {
            if let Some(r) = reach.get_mut(n as usize) {
                *r |= key_bit(k);
                work.push((n, 0));
            }
        }
        let mut visits = 0u64;
        let mut cut = false;
        while let Some((x, h)) = work.pop() {
            visits += 1;
            if visits > bound {
                cut = true;
                break;
            }
            let mx = reach[h * n_nodes + x as usize];
            for (y, hop) in g.edges_out_of(x) {
                let dh = (h + usize::from(hop)).min(over);
                let r = &mut reach[dh * n_nodes + y as usize];
                if mx & !*r != 0 {
                    *r |= mx;
                    work.push((y, dh));
                }
            }
        }
        let mut within = vec![0u64; n_nodes];
        for layer in 0..over {
            for (i, m) in within.iter_mut().enumerate() {
                *m |= reach[layer * n_nodes + i];
            }
        }
        let beyond: Vec<u64> = (0..n_nodes)
            .map(|i| reach[over * n_nodes + i] & !within[i])
            .collect();
        if cut {
            within.iter_mut().for_each(|r| *r |= OVERFLOW_BIT);
        }
        (within, beyond, cut, visits)
    }

    /// A random graph of up to 120 nodes with cycles, stores into shared state, roots of up to
    /// 70 keys (so some share the overflow bit) and a few start nodes.
    fn random_case(draw: &mut Draw) -> (TestKeys, Vec<u32>) {
        let n = 2 + draw.below(119) as usize;
        let mut out: Vec<Vec<(u32, bool)>> = vec![Vec::new(); n];
        let mut into: Vec<Vec<(u32, bool)>> = vec![Vec::new(); n];
        for (x, edges) in out.iter_mut().enumerate() {
            for _ in 0..draw.below(4) {
                // Mostly forward, as values flow, with some edges back that close cycles.
                let y = if draw.below(5) == 0 {
                    draw.below(n as u64) as usize
                } else {
                    (x + 1 + draw.below(6) as usize).min(n - 1)
                };
                let hop = draw.below(6) == 0;
                edges.push((y as u32, hop));
                into[y].push((x as u32, hop));
            }
        }
        let mut roots: FxHashMap<u32, u32> = FxHashMap::default();
        for x in 0..n as u32 {
            if draw.below(7) == 0 {
                roots.insert(x, draw.below(70) as u32);
            }
        }
        let mut starts: Vec<u32> = (0..1 + draw.below(6))
            .map(|_| draw.below(n as u64) as u32)
            .collect();
        starts.sort_unstable();
        starts.dedup();
        (TestKeys { out, into, roots }, starts)
    }

    #[test]
    fn class_keys_region_equals_full_reach() {
        let mut checked = 0;
        let mut beyond_seen = false;
        for seed in 0..400u64 {
            let mut draw = Draw(seed);
            let (g, starts) = random_case(&mut draw);
            let (within, beyond, cut, _) = full_keys(&g, u64::MAX);
            assert!(!cut);
            // Below the bound: the full propagation's keys at every start node.
            let region = region_keys(&g, &starts, u64::MAX);
            assert!(!region.cut);
            for &s in &starts {
                let i = s as usize;
                assert_eq!(
                    region.within.get(&s),
                    Some(&within[i]),
                    "seed {seed}, start {s}"
                );
                assert_eq!(
                    region.beyond.get(&s),
                    Some(&beyond[i]),
                    "seed {seed}, start {s}"
                );
                beyond_seen |= beyond[i] != 0;
                checked += 1;
            }
            // The same at the region's own number of visits, and with the edges in reverse
            // order: the result never depends on the order of the edges.
            let exact = region_keys(&g, &starts, region.visits);
            assert!(!exact.cut && exact.within == region.within && exact.beyond == region.beyond);
            let reversed = TestKeys {
                out: g
                    .out
                    .iter()
                    .map(|e| e.iter().rev().copied().collect())
                    .collect(),
                into: g
                    .into
                    .iter()
                    .map(|e| e.iter().rev().copied().collect())
                    .collect(),
                roots: g.roots.clone(),
            };
            let other = region_keys(&reversed, &starts, u64::MAX);
            assert_eq!(
                (other.within, other.beyond, other.visits),
                (region.within, region.beyond, region.visits)
            );
            // Past the bound: every start node carries the overflow bit, as with the full
            // propagation cut at its own bound.
            if region.visits > 0 {
                let short = region_keys(&g, &starts, region.visits - 1);
                assert!(short.cut, "seed {seed}");
                assert!(short.visits < region.visits);
                for &s in &starts {
                    assert_ne!(short.within.get(&s).copied().unwrap_or(0) & OVERFLOW_BIT, 0);
                }
            }
            let (cut_within, _, full_cut, _) = full_keys(&g, 0);
            assert_eq!(full_cut, !g.roots.is_empty());
            if full_cut {
                assert!(cut_within.iter().all(|k| k & OVERFLOW_BIT != 0));
            }
        }
        assert!(
            checked > 400 && beyond_seen,
            "the cases reach start nodes and the last layer"
        );
    }

    #[test]
    fn one_bound_may_cut_the_region_pass_or_the_full_propagation_alone() {
        // The two count different visits. Whichever a bound cuts, the region pass is either
        // exact or says that it was cut: its keys never differ from the full ones silently.
        let (mut only_full_cut, mut only_region_cut) = (0, 0);
        for seed in 0..400u64 {
            let mut draw = Draw(seed);
            let (g, starts) = random_case(&mut draw);
            let (within, beyond, _, full_visits) = full_keys(&g, u64::MAX);
            let region_visits = region_keys(&g, &starts, u64::MAX).visits;
            assert!(region_visits <= 4 * g.n_nodes() as u64, "seed {seed}");
            if region_visits == full_visits {
                continue;
            }
            // A bound the cheaper of the two just fits in cuts the other.
            let bound = region_visits.min(full_visits);
            let (cut_within, _, full_cut, _) = full_keys(&g, bound);
            let region = region_keys(&g, &starts, bound);
            assert_eq!(full_cut, full_visits > bound, "seed {seed}");
            assert_eq!(region.cut, region_visits > bound, "seed {seed}");
            for s in &starts {
                let i = *s as usize;
                if region.cut {
                    assert_ne!(region.within[s] & OVERFLOW_BIT, 0, "seed {seed}, start {s}");
                } else {
                    assert_ne!(cut_within[i] & OVERFLOW_BIT, 0, "seed {seed}, start {s}");
                    assert_eq!(region.within[s], within[i], "seed {seed}, start {s}");
                    assert_eq!(region.beyond[s], beyond[i], "seed {seed}, start {s}");
                }
            }
            if region.cut {
                only_region_cut += 1;
            } else {
                only_full_cut += 1;
            }
        }
        assert!(
            only_full_cut > 0 && only_region_cut > 0,
            "the cases cover both: {only_full_cut} and {only_region_cut}"
        );
    }

    #[test]
    fn a_region_pass_is_bounded_on_long_chains_and_dense_cycles() {
        // A chain of 5,000 nodes into one start, and a complete cycle of 300 nodes: one visit
        // per node and per layer, whatever the shape.
        let chain = 5_000u32;
        let mut out: Vec<Vec<(u32, bool)>> = (0..chain)
            .map(|x| {
                if x + 1 < chain {
                    vec![(x + 1, false)]
                } else {
                    Vec::new()
                }
            })
            .collect();
        let mut into: Vec<Vec<(u32, bool)>> = (0..chain)
            .map(|y| {
                if y > 0 {
                    vec![(y - 1, false)]
                } else {
                    Vec::new()
                }
            })
            .collect();
        let ring = 300u32;
        for x in chain..chain + ring {
            let edges: Vec<(u32, bool)> = (chain..chain + ring)
                .filter(|&y| y != x)
                .map(|y| (y, false))
                .collect();
            out.push(edges);
            into.push(
                (chain..chain + ring)
                    .filter(|&y| y != x)
                    .map(|y| (y, false))
                    .collect(),
            );
        }
        let g = TestKeys {
            out,
            into,
            roots: [(0, 0), (chain, 1)].into_iter().collect(),
        };
        let starts = [chain - 1, chain + ring - 1];
        let found = region_keys(&g, &starts, u64::MAX);
        assert_eq!(found.within.get(&(chain - 1)), Some(&key_bit(0)));
        assert_eq!(found.within.get(&(chain + ring - 1)), Some(&key_bit(1)));
        assert_eq!(found.visits, 2 * u64::from(chain + ring));
    }

    /// A graph for the searches: per node its edges in, and whether it is a source.
    struct TestGraph {
        into: Vec<Vec<EdgeInto>>,
        carried: Vec<u8>,
        roots: FxHashMap<u32, u32>,
    }

    impl ClassGraph for TestGraph {
        fn n_nodes(&self) -> usize {
            self.into.len()
        }

        fn carries(&self, n: u32) -> bool {
            self.carried[n as usize] != 0
        }

        fn root(&self, n: u32) -> Option<u32> {
            self.roots.get(&n).copied()
        }

        fn edges_into(&self, y: u32, each: impl FnMut(EdgeInto)) {
            self.into[y as usize].iter().copied().for_each(each);
        }
    }

    /// A random graph with cycles, edges of every tier, stores into shared state, steps without
    /// length, state rules and nodes that do not carry the class.
    fn random_graph(draw: &mut Draw) -> TestGraph {
        let n = 2 + draw.below(150) as u32;
        let mut roots: FxHashMap<u32, u32> = FxHashMap::default();
        for x in 0..n {
            if draw.below(9) == 0 {
                roots.insert(x, draw.below(5) as u32);
            }
        }
        let carried: Vec<u8> = (0..n)
            .map(|x| match draw.below(8) {
                _ if roots.contains_key(&x) => UP,
                0 => 0,
                1 | 2 => DOWN,
                3 | 4 => UP,
                _ => UP | DOWN,
            })
            .collect();
        let mut into: Vec<Vec<EdgeInto>> = vec![Vec::new(); n as usize];
        for edge in 0..u32::from(n as u16) * 3 {
            let src = draw.below(u64::from(n)) as u32;
            let dst = if draw.below(4) == 0 {
                draw.below(u64::from(n)) as u32
            } else {
                (src + 1 + draw.below(9) as u32).min(n - 1)
            };
            let (into_up, into_down) = match draw.below(8) {
                0 => (0, UP | DOWN),
                1 => (UP, 0),
                2 => (UP | DOWN, 0),
                3 => (0, UP),
                _ => (UP, DOWN),
            };
            let states = carried[src as usize];
            into[dst as usize].push(EdgeInto {
                src,
                edge,
                carries: states != 0,
                tier: [0, 0, 0, 0, 1, 2, 3, 3][draw.below(8) as usize],
                hop: draw.below(10) == 0,
                silent: draw.below(6) == 0,
                into_up: into_up & states,
                into_down: into_down & states,
            });
        }
        TestGraph {
            into,
            carried,
            roots,
        }
    }

    /// The search over the whole graph with one heap of (hops, non-strict edges, length, node,
    /// down): the reference of [`search`], which walks a region with states kept per cost.
    fn plain_search(
        g: &TestGraph,
        keys: &ClassKeys,
        possible: u64,
        starts: &[(u32, bool)],
        bound: u64,
        got: &mut KeyRoots,
    ) -> Found {
        type PlainCost = (u32, u32, u32);
        /// The edge a path takes first and the state behind it.
        type PlainNext = Option<(u32, u32, bool)>;
        type PlainItem = Reverse<(u32, u32, u32, u32, bool)>;
        #[derive(Default)]
        struct Plain {
            best: FxHashMap<(u32, bool), (PlainCost, PlainNext)>,
            heap: BinaryHeap<PlainItem>,
        }
        impl Plain {
            fn relax(&mut self, e: &EdgeInto, x: u32, down: bool, cost: PlainCost) -> bool {
                let nh = cost.0 + u32::from(e.hop);
                if nh > MAX_SHARED_STATE_HOPS {
                    return false;
                }
                let to = (
                    nh,
                    cost.1 + u32::from(e.tier != 0),
                    cost.2 + u32::from(!e.silent),
                );
                let from = if down { e.into_down } else { e.into_up };
                for (state, pd) in [(UP, false), (DOWN, true)] {
                    if from & state != 0 && self.best.get(&(e.src, pd)).is_none_or(|(c, _)| to < *c)
                    {
                        self.best.insert((e.src, pd), (to, Some((e.edge, x, down))));
                        self.heap.push(Reverse((to.0, to.1, to.2, e.src, pd)));
                    }
                }
                true
            }
        }
        let mut found = Found {
            capped: false,
            steps: 0,
            hops_cut: false,
        };
        if possible == 0 {
            return found;
        }
        let deciding = keys.deciding(possible);
        let mut p = Plain::default();
        for &(s, down) in starts {
            p.best.insert((s, down), ((0, 0, 0), None));
            p.heap.push(Reverse((0, 0, 0, s, down)));
        }
        let mut skipped: Vec<(EdgeInto, u32, bool, PlainCost)> = Vec::new();
        let mut deadline: Option<u64> = None;
        for round in 0..4u8 {
            for (e, x, down, cost) in std::mem::take(&mut skipped) {
                if e.tier <= round {
                    found.hops_cut |= !p.relax(&e, x, down, cost);
                } else {
                    skipped.push((e, x, down, cost));
                }
            }
            while let Some(Reverse((h, w, len, x, down))) = p.heap.pop() {
                if p.best.get(&(x, down)).map(|b| b.0) != Some((h, w, len)) {
                    continue;
                }
                if found.steps >= bound {
                    found.capped = true;
                    return found;
                }
                found.steps += 1;
                if deadline.is_some_and(|d| found.steps > d) {
                    return found;
                }
                if !down && let Some(&k) = g.roots.get(&x) {
                    if !got.has(k) {
                        let mut path = vec![(x, None)];
                        let mut at = (x, down);
                        while let Some((_, Some((edge, to, to_down)))) = p.best.get(&at) {
                            path.push((*to, Some(*edge)));
                            at = (*to, *to_down);
                        }
                        got.witnesses.push(Root {
                            key: keys.names[k as usize].clone(),
                            kidx: k,
                            node: x,
                            path,
                        });
                    }
                    let rs = got.roots.entry(k).or_default();
                    if rs.len() <= MAX_ALT && !rs.contains(&x) {
                        rs.push(x);
                    }
                    if deadline.is_none() && !got.missing(deciding) {
                        deadline = Some(found.steps + found.steps.max(MIN_ALT_STEPS));
                    }
                    if got.all(deciding, KeyRoots::full) {
                        return found;
                    }
                    continue;
                }
                for e in &g.into[x as usize] {
                    if e.tier > round {
                        skipped.push((*e, x, down, (h, w, len)));
                    } else {
                        found.hops_cut |= !p.relax(e, x, down, (h, w, len));
                    }
                }
            }
            if !got.missing(deciding) {
                break;
            }
        }
        found
    }

    #[test]
    fn a_search_of_the_region_equals_a_search_of_the_whole_graph() {
        let (mut witnesses, mut cut, mut hops, mut loose) = (0, 0, 0, 0);
        for seed in 0..1_500u64 {
            let mut draw = Draw(seed);
            let g = random_graph(&mut draw);
            let n = g.n_nodes() as u64;
            // The searches of one class: several groups over one region, one scratch.
            let groups: Vec<Vec<u32>> = (0..1 + draw.below(4))
                .map(|_| {
                    let mut starts: Vec<u32> = (0..1 + draw.below(3))
                        .map(|_| draw.below(n) as u32)
                        .collect();
                    starts.sort_unstable();
                    starts.dedup();
                    starts
                })
                .collect();
            let mut all: Vec<u32> = groups.iter().flatten().copied().collect();
            all.sort_unstable();
            all.dedup();
            let region = ClassRegion::of(&g, &all);
            let found = start_keys(&region, &all, u64::MAX);
            let keys = ClassKeys {
                names: (0..5)
                    .map(|k| RootKey {
                        test: k > 2,
                        atom: format!("source-{k}"),
                    })
                    .collect(),
                reach: found.within,
                beyond: found.beyond,
                production: 0b111,
                production_overflow: false,
            };
            let mut walk = Walk::new(&region);
            for starts in &groups {
                let possible = starts.iter().fold(0u64, |m, &s| m | keys.reach(s));
                let states: Vec<(u32, bool)> = starts
                    .iter()
                    .flat_map(|&s| [(s, false), (s, true)])
                    .filter(|&(s, down)| g.carried[s as usize] & if down { DOWN } else { UP } != 0)
                    .collect();
                let placed: Vec<State> = states
                    .iter()
                    .filter_map(|&(s, down)| Some(State::new(region.place(s)?, down)))
                    .collect();
                assert_eq!(placed.len(), states.len(), "seed {seed}");
                let bound = match draw.below(3) {
                    0 => draw.below(60),
                    _ => u64::MAX,
                };
                let (mut got, mut plain) = (KeyRoots::default(), KeyRoots::default());
                let a = search(
                    &mut walk, &region, &keys, possible, &placed, bound, &mut got,
                );
                let b = plain_search(&g, &keys, possible, &states, bound, &mut plain);
                assert_eq!(
                    (a.capped, a.steps, a.hops_cut),
                    (b.capped, b.steps, b.hops_cut),
                    "seed {seed}"
                );
                assert_eq!(got.roots, plain.roots, "seed {seed}");
                let of = |r: &KeyRoots| -> Vec<(u32, u32, RawPath)> {
                    r.witnesses
                        .iter()
                        .map(|w| (w.kidx, w.node, w.path.clone()))
                        .collect()
                };
                assert_eq!(of(&got), of(&plain), "seed {seed}");
                witnesses += got.witnesses.len();
                cut += usize::from(a.capped);
                hops += usize::from(a.hops_cut);
                loose += got
                    .witnesses
                    .iter()
                    .flat_map(|w| &w.path)
                    .filter_map(|&(_, e)| e)
                    .filter(|&e| g.into.iter().flatten().any(|i| i.edge == e && i.tier > 0))
                    .count();
            }
        }
        assert!(
            witnesses > 1_000 && cut > 50 && hops > 50 && loose > 50,
            "the cases cover witnesses, cuts, hops and weaker edges: \
             {witnesses}, {cut}, {hops}, {loose}"
        );
    }

    #[test]
    fn the_main_run_takes_the_whole_budget_when_no_stored_run_follows() {
        let scan = ScanBudget::new(1_000, false);
        assert_eq!(scan.allowance(WitnessRun::Main), 1_000);
    }

    #[test]
    fn each_run_gets_its_weighted_share_and_what_a_run_leaves_passes_on() {
        let mut scan = ScanBudget::new(1_000, true);
        // The main run may take half; each stored run is sure of a quarter.
        assert_eq!(scan.allowance(WitnessRun::Main), 500);
        scan.spend(100);
        // The main run left 400 of its half: the stored runs split 900.
        assert_eq!(scan.allowance(WitnessRun::StoredWrites), 450);
        scan.spend(450);
        assert_eq!(scan.allowance(WitnessRun::StoredReads), 450);
        scan.spend(450);
        assert_eq!(scan.left(), 0);
        assert_eq!(scan.allowance(WitnessRun::StoredReads), 0);
        // A run that spends its whole share leaves each later one at least its quarter.
        let mut scan = ScanBudget::new(1_000, true);
        scan.spend(scan.allowance(WitnessRun::Main));
        assert_eq!(scan.allowance(WitnessRun::StoredWrites), 250);
        scan.spend(10);
        assert_eq!(scan.allowance(WitnessRun::StoredReads), 490);
    }

    #[test]
    fn production_root_causes_order_before_those_in_test_code() {
        // Key bits go in this order: a class with more root causes than bits runs out of them
        // on test code first.
        let key = |test: bool, atom: &str| RootKey {
            test,
            atom: atom.into(),
        };
        let mut keys = vec![
            key(true, "a.source"),
            key(false, "z.source"),
            key(false, "b.source"),
            key(true, "0.source"),
        ];
        keys.sort();
        assert_eq!(
            keys,
            vec![
                key(false, "b.source"),
                key(false, "z.source"),
                key(true, "0.source"),
                key(true, "a.source"),
            ]
        );
    }

    #[test]
    fn the_budget_never_overflows_or_goes_below_zero() {
        let mut scan = ScanBudget::new(u64::MAX, true);
        assert_eq!(scan.allowance(WitnessRun::Main), u64::MAX / 2);
        scan.spend(u64::MAX);
        scan.spend(u64::MAX);
        assert_eq!(scan.left(), 0);
        assert_eq!(scan.allowance(WitnessRun::StoredWrites), 0);
        let scan = ScanBudget::new(0, true);
        for run in WitnessRun::ORDER {
            assert_eq!(scan.allowance(run), 0);
        }
    }
}
