//! Whether the data of a finding reaches its sink without being handed to another function.
//!
//! A flow rule can be held for review for the findings that pass through several functions alone
//! ([`hunterkai_specs::flow_rules::HeldForReview`]), so the engine has to say which findings those
//! are. A finding is **direct** when at least one of the ways from its source to the dangerous call
//! hands the data to no function of the project: no step of that way is the parameter of a called
//! function or of a callback ([`hands_over`]). What a helper only returns, what a closure captures
//! where it is made and what is stored into a field and read back is not handed over.
//!
//! The witness of a finding shows one way, the shortest one, and the search keeps none of the
//! others: of a source that reaches the sink by itself in ten steps and through a helper in three,
//! it shows the way through the helper. So the witness settles the question only when it hands
//! nothing over itself. For the rest this module walks forward from every place the finding's root
//! cause enters the program, over the edges a search follows without a weaker answer and without
//! those that hand the data over, and asks whether that reaches a value the search of the sink
//! starts at. The answer is that of the edges alone, whatever the order in which they are met: how
//! long the ways are, how many the search counted and how much of a witness is shown have no part in
//! it.
//!
//! Only findings that nothing else keeps at Plausible are asked about, and only those of rules held
//! this way, so a scan without such a rule does none of this. [`crate::WorkBounds::max_direct_way_steps`]
//! bounds the walks of a scan together. Past it a finding counts as one that passes through
//! functions: its rule holds it, and it is counted with the others.

use std::collections::BTreeSet;

use hunterkai_core::{ClassMask, EdgeTier, LangFamily, VulnClass};
use hunterkai_specs::SpecSet;
use hunterkai_specs::flow_rules::{HeldForReview, flow_rule_id};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::bounds::Bound;
use crate::graph::{Edge, EdgeKind, Trans};
use crate::witness::{RootIndex, SummaryEntry, WitnessCtx};

/// True when what passes over the edge becomes a parameter of a function of the project: an argument
/// of a call, a value given to a callback, or a function's summary from one of its parameters.
fn hands_over(w: &WitnessCtx<'_, '_>, e: &Edge) -> bool {
    match e.kind {
        EdgeKind::Arg { .. } | EdgeKind::CallbackArg { .. } => true,
        EdgeKind::Summary { target, from, .. } => {
            w.entry(e.src, target, from) != SummaryEntry::Captured
        }
        _ => false,
    }
}

/// The flow rules held for the findings that pass through functions.
struct Held(BTreeSet<String>);

impl Held {
    fn of(specs: &SpecSet) -> Held {
        let through = |(id, held): (&str, HeldForReview)| {
            (held == HeldForReview::ThroughFunctions).then(|| id.to_string())
        };
        Held(specs.held_flow_rules().filter_map(through).collect())
    }

    fn holds(&self, family: LangFamily, class: VulnClass) -> bool {
        !self.0.is_empty() && self.0.contains(&flow_rule_id(family, class))
    }
}

/// The way from a value a witness search starts at to the dangerous argument, as
/// `sinks::Target::via` gives it: each value on it with the edge into it.
type Via<'v> = &'v [(u32, Option<u32>)];

/// What the walks of one class found.
struct ClassWalks {
    class: VulnClass,
    /// The values the class enters the program at, each with the index of its root cause.
    key_of: FxHashMap<u32, u32>,
    /// Per root cause, the values it reaches without being handed over; `None` when the bound cut
    /// the walk.
    reached: FxHashMap<u32, Option<FxHashSet<u32>>>,
}

/// Answers for the findings of one scan which of them pass through functions.
pub(crate) struct DirectWays<'a, 'w, 's> {
    w: &'a WitnessCtx<'w, 's>,
    roots: &'a RootIndex<'a, 'a>,
    held: Held,
    /// The walks of the class asked about last: findings come class by class.
    walks: Option<ClassWalks>,
    /// Steps left for all walks of the scan.
    left: u64,
}

impl<'a, 'w, 's> DirectWays<'a, 'w, 's> {
    pub(crate) fn new(
        w: &'a WitnessCtx<'w, 's>,
        roots: &'a RootIndex<'a, 'a>,
    ) -> DirectWays<'a, 'w, 's> {
        DirectWays {
            w,
            roots,
            held: Held::of(w.env.specs),
            walks: None,
            left: w.env.opts.bounds.max_direct_way_steps,
        }
    }

    /// True when the rule of these findings is held for those that pass through functions.
    pub(crate) fn asks(&self, family: LangFamily, class: VulnClass) -> bool {
        self.held.holds(family, class)
    }

    /// True when the root cause `key` of `class` reaches one of `starts`, the values the searches of
    /// a sink start at, and goes on to the dangerous argument from there without being handed to a
    /// function. `sink` names the finding should the bound cut the walk.
    pub(crate) fn any<'v>(
        &mut self,
        class: VulnClass,
        key: u32,
        starts: impl Iterator<Item = (u32, Via<'v>)>,
        sink: u32,
    ) -> bool {
        let reached = match self.reached(class, key) {
            Some(reached) => reached,
            None => {
                self.w.env.hits.note(Bound::DirectWaySteps, sink);
                return false;
            }
        };
        let starts: Vec<(u32, Via<'v>)> = starts.filter(|(n, _)| reached.contains(n)).collect();
        starts.into_iter().any(|(n, via)| self.stays(n, via))
    }

    /// The values the root cause reaches without being handed over, from the walk of an earlier
    /// finding of it or from one now.
    fn reached(&mut self, class: VulnClass, key: u32) -> Option<&FxHashSet<u32>> {
        let bit = ClassMask::EMPTY.with(class).0;
        if self.walks.as_ref().is_none_or(|walks| walks.class != class) {
            self.walks = None;
        }
        let (w, roots) = (self.w, self.roots);
        let walks = self.walks.get_or_insert_with(|| ClassWalks {
            class,
            key_of: w.class_roots(roots, bit).0,
            reached: FxHashMap::default(),
        });
        let (key_of, left) = (&walks.key_of, &mut self.left);
        walks
            .reached
            .entry(key)
            .or_insert_with(|| walk(w, key_of, key, bit, left))
            .as_ref()
    }

    /// True when the way from `start` to the dangerous argument hands the value to no function. A
    /// step without an edge of its own builds the value inside one function; one that leads from one
    /// function into another is not known to be such a step.
    fn stays(&self, start: u32, via: Via<'_>) -> bool {
        let home = |n: u32| self.w.graph.home.get(n as usize);
        let mut from = start;
        via.iter().all(|&(n, edge)| {
            let before = std::mem::replace(&mut from, n);
            match edge.and_then(|i| self.w.graph.edges.get(i as usize)) {
                Some(e) => follows(self.w, &e),
                None => home(before) == home(n),
            }
        })
    }
}

/// True for an edge of a direct way: it hands nothing over, has few targets at most, stores nothing
/// into state kept across calls, and stands for no summary a bound cut. A finding a search shows by
/// any other edge is Plausible for that reason, so such an edge says nothing for one that is not.
fn follows(w: &WitnessCtx<'_, '_>, e: &Edge) -> bool {
    let cut = match e.kind {
        EdgeKind::Summary { target, .. } => w.sums.capped_fn.get(target as usize) == Some(&true),
        _ => false,
    };
    e.tier <= EdgeTier::Wide && !cut && !hands_over(w, e) && !w.shared_hop(e)
}

/// The values that the class of `bit` reaches from the places where its root cause `key` enters the
/// program, over the edges of a direct way, or `None` when that takes more than the steps `left`,
/// which are then spent.
///
/// It keeps to what the searches do (see `witness`): over an edge that carries the class, in the
/// same two states, and never past another root cause. Every value it meets is one step for each
/// state it is met in, and one more for each edge out of it, so whether the steps do is the same in
/// whatever order the values are met.
fn walk(
    w: &WitnessCtx<'_, '_>,
    key_of: &FxHashMap<u32, u32>,
    key: u32,
    bit: u64,
    left: &mut u64,
) -> Option<FxHashSet<u32>> {
    let mut work: Vec<(u32, bool)> = key_of
        .iter()
        .filter(|&(_, &k)| k == key)
        .map(|(&n, _)| (n, false))
        .collect();
    let mut seen: FxHashSet<(u32, bool)> = work.iter().copied().collect();
    while let Some((x, down)) = work.pop() {
        let steps = 1 + w.graph.out_degree(x) as u64;
        if *left < steps {
            *left = 0;
            return None;
        }
        *left -= steps;
        for e in w.graph.out_edges(x) {
            if e.keep & bit == 0 || e.kind.summary_only() || !follows(w, &e) {
                continue;
            }
            let to_down = match e.trans(w.graph.is_heap(e.dst)) {
                Trans::Same => down,
                Trans::ToDown => true,
                Trans::ToUp => false,
                Trans::UpOnly | Trans::UpToDown if down => continue,
                Trans::UpOnly => false,
                Trans::UpToDown => true,
            };
            if w.masks.state(e.dst, to_down) & bit == 0 || key_of.contains_key(&e.dst) {
                continue;
            }
            if seen.insert((e.dst, to_down)) {
                work.push((e.dst, to_down));
            }
        }
    }
    Some(seen.into_iter().map(|(n, _)| n).collect())
}
