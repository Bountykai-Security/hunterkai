//! The edges of the value-flow graph, sixteen bytes each.
//!
//! A graph has more edges than the program has values, and the propagation and the witness
//! searches look at most of them several times, so an edge is stored packed and read as an
//! [`Edge`]. Its two ends take four bytes each. Its kind, tier and gate share four bytes with
//! the id of its mask: a scan's edges have a few dozen distinct masks, almost all of them "every
//! class". The last four bytes hold what the kind says: the call for most kinds, the step for a
//! local edge, and for the two kinds that say more a place in a list beside the edges.
//!
//! An edge whose mask has no id left (after [`MAX_MASKS`] distinct masks) is stored whole, beside
//! the packed ones. So every edge is read as it was added, whatever the graph.

use hunterkai_core::EdgeTier;
use hunterkai_core::record::StepKind;
use rustc_hash::FxHashMap;

use crate::facts::reserve_next;
use crate::graph::{Edge, EdgeKind, Gate, SumTo};

/// Bits of [`Packed::form`], from the lowest: the kind, the tier, the gate, the mask's id.
const KIND_BITS: u32 = 5;
const TIER_BITS: u32 = 2;
const GATE_BITS: u32 = 2;
const TIER_AT: u32 = KIND_BITS;
const GATE_AT: u32 = TIER_AT + TIER_BITS;
const MASK_AT: u32 = GATE_AT + GATE_BITS;

const fn low_bits(n: u32) -> u32 {
    (1 << n) - 1
}

/// Most masks with an id, which fits in the bits left. Smaller in this crate's tests, so that
/// they reach it.
const MAX_MASKS: usize = if cfg!(test) { 40 } else { 1 << 16 };
const _: () = assert!(MAX_MASKS <= 1 << (u32::BITS - MASK_AT));

const LOCAL: u32 = 0;
const STORE: u32 = 1;
const STORE_TO_BASE: u32 = 2;
const LOAD: u32 = 3;
const CAPTURE: u32 = 4;
const ARG: u32 = 5;
const RET: u32 = 6;
const UNKNOWN: u32 = 7;
const PROPAGATOR: u32 = 8;
const SANITIZED: u32 = 9;
const CTOR_DEFAULT: u32 = 10;
const SUMMARY: u32 = 11;
const CALLBACK_ARG: u32 = 12;
const CALLBACK_RET: u32 = 13;
const KEYED_READ: u32 = 14;
/// Not a kind: the edge is stored whole, in [`EdgeList::whole`].
const WHOLE: u32 = 15;

const STEPS: [StepKind; 10] = [
    StepKind::Source,
    StepKind::Param,
    StepKind::Argument,
    StepKind::Return,
    StepKind::Assign,
    StepKind::Field,
    StepKind::Concat,
    StepKind::Call,
    StepKind::Propagate,
    StepKind::Sink,
];

/// The place of a step in [`STEPS`].
fn step_code(step: StepKind) -> u32 {
    match step {
        StepKind::Source => 0,
        StepKind::Param => 1,
        StepKind::Argument => 2,
        StepKind::Return => 3,
        StepKind::Assign => 4,
        StepKind::Field => 5,
        StepKind::Concat => 6,
        StepKind::Call => 7,
        StepKind::Propagate => 8,
        StepKind::Sink => 9,
    }
}

fn tier_code(tier: EdgeTier) -> u32 {
    match tier {
        EdgeTier::Strict => 0,
        EdgeTier::Wide => 1,
        EdgeTier::Weak => 2,
        EdgeTier::Unknown => 3,
    }
}

fn gate_code(gate: Gate) -> u32 {
    match gate {
        Gate::Kind => 0,
        Gate::UpToDown => 1,
        Gate::ToUp => 2,
    }
}

/// One edge as it is stored.
#[derive(Clone, Copy, Debug)]
struct Packed {
    src: u32,
    dst: u32,
    /// Kind, tier, gate and the id of the mask (see [`KIND_BITS`]).
    form: u32,
    /// What the kind says: a call, a step, or a place in a list of [`EdgeList`].
    data: u32,
}

/// What a [`EdgeKind::Summary`] says.
#[derive(Clone, Copy, Debug)]
struct SummaryOf {
    call: u32,
    target: u32,
    from: u16,
    to: SumTo,
}

/// The edges of a graph, in the order they were added (see the module docs).
#[derive(Debug, Default)]
pub(crate) struct EdgeList {
    edges: Vec<Packed>,
    /// Mask by id.
    masks: Vec<u64>,
    /// The ids of the masks.
    mask_ids: FxHashMap<u64, u32>,
    summaries: Vec<SummaryOf>,
    /// (call, atom) of each [`EdgeKind::Propagator`].
    propagators: Vec<(u32, u32)>,
    /// The edges whose mask got no id.
    whole: Vec<Edge>,
}

/// Add to a list that may get long.
fn append<T>(list: &mut Vec<T>, item: T) {
    reserve_next(list, 1);
    list.push(item);
}

impl EdgeList {
    pub fn len(&self) -> usize {
        self.edges.len()
    }

    /// Add an edge after the others.
    pub fn push(&mut self, e: Edge) {
        let (kind, data, mask) = match self.mask_id(e.keep) {
            Some(mask) => {
                let (kind, data) = self.pack_kind(e.kind);
                (kind, data, mask)
            }
            None => {
                append(&mut self.whole, e);
                (WHOLE, (self.whole.len() - 1) as u32, 0)
            }
        };
        let form =
            kind | tier_code(e.tier) << TIER_AT | gate_code(e.gate) << GATE_AT | mask << MASK_AT;
        let packed = Packed {
            src: e.src,
            dst: e.dst,
            form,
            data,
        };
        append(&mut self.edges, packed);
    }

    /// The edge at place `i`.
    #[inline]
    pub fn get(&self, i: usize) -> Option<Edge> {
        self.edges.get(i).map(|p| self.unpack(p))
    }

    /// The edges in their order.
    pub fn iter(&self) -> impl Iterator<Item = Edge> + '_ {
        self.edges.iter().map(|p| self.unpack(p))
    }

    /// Where each edge starts, in their order.
    pub fn sources(&self) -> impl Iterator<Item = u32> + Clone + '_ {
        self.edges.iter().map(|p| p.src)
    }

    /// Where each edge leads, in their order.
    pub fn targets(&self) -> impl Iterator<Item = u32> + Clone + '_ {
        self.edges.iter().map(|p| p.dst)
    }

    /// Give the edge at place `i` another kind.
    pub fn set_kind(&mut self, i: usize, kind: EdgeKind) {
        let Some(&Packed { form, data, .. }) = self.edges.get(i) else {
            return;
        };
        if form & low_bits(KIND_BITS) == WHOLE {
            if let Some(e) = self.whole.get_mut(data as usize) {
                e.kind = kind;
            }
            return;
        }
        let (kind, data) = self.pack_kind(kind);
        if let Some(p) = self.edges.get_mut(i) {
            p.form = p.form & !low_bits(KIND_BITS) | kind;
            p.data = data;
        }
    }

    /// Let only the classes of `keep` through the edge at place `i`.
    pub fn set_keep(&mut self, i: usize, keep: u64) {
        let Some(&Packed { form, data, .. }) = self.edges.get(i) else {
            return;
        };
        if form & low_bits(KIND_BITS) == WHOLE {
            if let Some(e) = self.whole.get_mut(data as usize) {
                e.keep = keep;
            }
            return;
        }
        match self.mask_id(keep) {
            Some(id) => {
                if let Some(p) = self.edges.get_mut(i) {
                    p.form = form & low_bits(MASK_AT) | id << MASK_AT;
                }
            }
            None => {
                let Some(mut e) = self.get(i) else { return };
                e.keep = keep;
                append(&mut self.whole, e);
                let at = (self.whole.len() - 1) as u32;
                if let Some(p) = self.edges.get_mut(i) {
                    p.form = form & !low_bits(KIND_BITS) & low_bits(MASK_AT) | WHOLE;
                    p.data = at;
                }
            }
        }
    }

    /// Give the edge at place `i` another gate.
    pub fn set_gate(&mut self, i: usize, gate: Gate) {
        let Some(p) = self.edges.get_mut(i) else {
            return;
        };
        if p.form & low_bits(KIND_BITS) == WHOLE {
            if let Some(e) = self.whole.get_mut(p.data as usize) {
                e.gate = gate;
            }
            return;
        }
        p.form = p.form & !(low_bits(GATE_BITS) << GATE_AT) | gate_code(gate) << GATE_AT;
    }

    /// Give back the room kept for more edges.
    pub fn shrink_to_fit(&mut self) {
        self.edges.shrink_to_fit();
        self.summaries.shrink_to_fit();
        self.propagators.shrink_to_fit();
        self.whole.shrink_to_fit();
    }

    /// The id of a mask, given when it is seen first; `None` when every id is taken.
    fn mask_id(&mut self, mask: u64) -> Option<u32> {
        // Almost every edge lets every class through, and that mask comes first.
        if self.masks.first() == Some(&mask) {
            return Some(0);
        }
        if let Some(&id) = self.mask_ids.get(&mask) {
            return Some(id);
        }
        if self.masks.len() >= MAX_MASKS {
            return None;
        }
        let id = self.masks.len() as u32;
        self.masks.push(mask);
        self.mask_ids.insert(mask, id);
        Some(id)
    }

    fn pack_kind(&mut self, kind: EdgeKind) -> (u32, u32) {
        match kind {
            EdgeKind::Local(step) => (LOCAL, step_code(step)),
            EdgeKind::Store => (STORE, 0),
            EdgeKind::StoreToBase => (STORE_TO_BASE, 0),
            EdgeKind::Load => (LOAD, 0),
            EdgeKind::Capture => (CAPTURE, 0),
            EdgeKind::Arg { call } => (ARG, call),
            EdgeKind::Ret { call } => (RET, call),
            EdgeKind::Unknown { call } => (UNKNOWN, call),
            EdgeKind::Propagator { call, atom } => {
                append(&mut self.propagators, (call, atom));
                (PROPAGATOR, (self.propagators.len() - 1) as u32)
            }
            EdgeKind::Sanitized { call } => (SANITIZED, call),
            EdgeKind::CtorDefault { call } => (CTOR_DEFAULT, call),
            EdgeKind::Summary {
                call,
                target,
                from,
                to,
            } => {
                let summary = SummaryOf {
                    call,
                    target,
                    from,
                    to,
                };
                append(&mut self.summaries, summary);
                (SUMMARY, (self.summaries.len() - 1) as u32)
            }
            EdgeKind::CallbackArg { call } => (CALLBACK_ARG, call),
            EdgeKind::CallbackRet { call } => (CALLBACK_RET, call),
            EdgeKind::KeyedRead => (KEYED_READ, 0),
        }
    }

    #[inline]
    fn unpack(&self, p: &Packed) -> Edge {
        let data = p.data;
        let kind = match p.form & low_bits(KIND_BITS) {
            LOCAL => EdgeKind::Local(STEPS[data as usize]),
            STORE => EdgeKind::Store,
            STORE_TO_BASE => EdgeKind::StoreToBase,
            LOAD => EdgeKind::Load,
            CAPTURE => EdgeKind::Capture,
            ARG => EdgeKind::Arg { call: data },
            RET => EdgeKind::Ret { call: data },
            UNKNOWN => EdgeKind::Unknown { call: data },
            PROPAGATOR => {
                let (call, atom) = self.propagators[data as usize];
                EdgeKind::Propagator { call, atom }
            }
            SANITIZED => EdgeKind::Sanitized { call: data },
            CTOR_DEFAULT => EdgeKind::CtorDefault { call: data },
            SUMMARY => {
                let s = self.summaries[data as usize];
                EdgeKind::Summary {
                    call: s.call,
                    target: s.target,
                    from: s.from,
                    to: s.to,
                }
            }
            CALLBACK_ARG => EdgeKind::CallbackArg { call: data },
            CALLBACK_RET => EdgeKind::CallbackRet { call: data },
            KEYED_READ => EdgeKind::KeyedRead,
            // [`WHOLE`], the only other code an edge gets.
            _ => return self.whole[data as usize],
        };
        Edge {
            src: p.src,
            dst: p.dst,
            keep: self.masks[(p.form >> MASK_AT) as usize],
            tier: match p.form >> TIER_AT & low_bits(TIER_BITS) {
                0 => EdgeTier::Strict,
                1 => EdgeTier::Wide,
                2 => EdgeTier::Weak,
                _ => EdgeTier::Unknown,
            },
            kind,
            gate: match p.form >> GATE_AT & low_bits(GATE_BITS) {
                0 => Gate::Kind,
                1 => Gate::UpToDown,
                _ => Gate::ToUp,
            },
        }
    }
}

impl Extend<Edge> for EdgeList {
    fn extend<I: IntoIterator<Item = Edge>>(&mut self, edges: I) {
        for e in edges {
            self.push(e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KINDS: [EdgeKind; 17] = [
        EdgeKind::Local(StepKind::Concat),
        EdgeKind::Store,
        EdgeKind::StoreToBase,
        EdgeKind::Load,
        EdgeKind::Capture,
        EdgeKind::Arg { call: u32::MAX },
        EdgeKind::Ret { call: 1 },
        EdgeKind::Unknown { call: 2 },
        EdgeKind::Propagator {
            call: 3,
            atom: u32::MAX,
        },
        EdgeKind::Sanitized { call: 4 },
        EdgeKind::CtorDefault { call: 5 },
        EdgeKind::Summary {
            call: 6,
            target: 7,
            from: 8,
            to: SumTo::Ret,
        },
        EdgeKind::Summary {
            call: u32::MAX,
            target: u32::MAX,
            from: u16::MAX,
            to: SumTo::Port(u16::MAX),
        },
        EdgeKind::CallbackArg { call: 9 },
        EdgeKind::CallbackRet { call: 10 },
        EdgeKind::KeyedRead,
        EdgeKind::Local(StepKind::Sink),
    ];
    const TIERS: [EdgeTier; 4] = [
        EdgeTier::Strict,
        EdgeTier::Wide,
        EdgeTier::Weak,
        EdgeTier::Unknown,
    ];
    const GATES: [Gate; 3] = [Gate::Kind, Gate::UpToDown, Gate::ToUp];

    /// Every kind with every tier and gate, over more masks than get an id.
    fn every_form() -> Vec<Edge> {
        let mut out = Vec::new();
        for kind in KINDS.into_iter().chain(STEPS.map(EdgeKind::Local)) {
            for tier in TIERS {
                for gate in GATES {
                    let n = out.len() as u32;
                    out.push(Edge {
                        src: n,
                        dst: u32::MAX - n,
                        keep: match n % 3 {
                            0 => u64::MAX,
                            _ => u64::from(n) << 40 | u64::from(n % 7),
                        },
                        tier,
                        kind,
                        gate,
                    });
                }
            }
        }
        out
    }

    fn fields(e: Edge) -> (u32, u32, u64, EdgeTier, EdgeKind, Gate) {
        (e.src, e.dst, e.keep, e.tier, e.kind, e.gate)
    }

    fn same(list: &EdgeList, want: &[Edge]) {
        assert_eq!(list.len(), want.len());
        for (i, (got, want)) in list.iter().zip(want).enumerate() {
            assert_eq!(fields(got), fields(*want), "edge {i}");
            assert_eq!(list.get(i).map(fields), Some(fields(*want)), "edge {i}");
        }
        assert!(list.get(want.len()).is_none());
        assert!(list.sources().eq(want.iter().map(|e| e.src)));
        assert!(list.targets().eq(want.iter().map(|e| e.dst)));
    }

    #[test]
    fn edges_are_read_as_they_were_added() {
        assert_eq!(std::mem::size_of::<Packed>(), 16);
        let mut want = every_form();
        let mut list = EdgeList::default();
        list.extend(want.iter().copied());
        assert_eq!(list.masks.len(), MAX_MASKS);
        assert!(!list.whole.is_empty(), "some edges are stored whole");
        same(&list, &want);
        // Changing an edge, packed or whole, changes nothing else of it and no other edge.
        for (i, e) in want.iter_mut().enumerate() {
            match i % 4 {
                0 => {
                    let kind = KINDS[i % KINDS.len()];
                    e.kind = kind;
                    list.set_kind(i, kind);
                }
                1 => {
                    let gate = GATES[(i / 4) % GATES.len()];
                    e.gate = gate;
                    list.set_gate(i, gate);
                }
                2 => {
                    // A mask that has an id, and one that may have none left.
                    let keep = if i % 8 == 2 { u64::MAX } else { i as u64 };
                    e.keep = keep;
                    list.set_keep(i, keep);
                }
                _ => {}
            }
        }
        list.set_kind(want.len(), EdgeKind::Load);
        list.set_gate(want.len(), Gate::ToUp);
        list.set_keep(want.len(), 0);
        list.shrink_to_fit();
        same(&list, &want);
    }

    #[test]
    fn codes_and_steps_agree() {
        for (i, s) in STEPS.into_iter().enumerate() {
            assert_eq!(step_code(s) as usize, i);
        }
        assert!(WHOLE <= low_bits(KIND_BITS));
        assert!(TIERS.iter().all(|&t| tier_code(t) <= low_bits(TIER_BITS)));
        assert!(GATES.iter().all(|&g| gate_code(g) <= low_bits(GATE_BITS)));
    }
}
