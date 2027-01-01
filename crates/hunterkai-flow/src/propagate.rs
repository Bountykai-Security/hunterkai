//! The main propagation: class masks from every source over the value-flow graph, in two
//! states per node.
//!
//! * **Up** facts may leave their function through return edges to every caller. Sources and
//!   everything stored in heap slots start up.
//! * **Down** facts entered a callee through an argument edge. They follow local, heap and
//!   summary edges and further argument edges, but never a return edge: the summary edge at the
//!   call site where they entered already carries them back. This rules out unrealisable
//!   call/return paths (data entering a helper from one caller and leaving to another).
//!
//! A fact present up is not recorded again down, so each node and state is visited at most once
//! per class. The visit bound stops the loop and reports a capped stage. Edges that only
//! function summaries follow (a read whose taint comes from the entries of the arguments or of
//! the returned literals instead, see `arguments` and `returns`) are not followed.
//!
//! * **Shared state comes last.** What a call stores into state kept across calls arrives up
//!   wherever it is read. Those stores are followed once everything else has arrived: read first,
//!   the stored value would leave no down fact of the data that an argument brings to the same
//!   place, and the search would find only the weaker way there (`witness`, shared state).
//!
//! * **Bound to one call.** The argument and return edges of a call of a function passed as a
//!   parameter carry only up facts, which arrive down (see `closures`): the function passed by
//!   one caller never sees what another caller passed along with it.

use std::collections::VecDeque;

use rustc_hash::FxHashMap;

use crate::graph::{Edge, Graph, Trans};

/// Propagated masks. Whatever the scan, most nodes are reached by nothing and the masks of the
/// others are often the same, so a node keeps only the place of its masks in a list of those
/// that occur.
#[derive(Default)]
pub(crate) struct Masks {
    /// Per node, the place of its masks in `distinct`.
    of: Vec<u32>,
    distinct: Vec<NodeMasks>,
    pub visits: u64,
    pub capped: bool,
}

/// The masks of one node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct NodeMasks {
    up: u64,
    down: u64,
    /// Source classes seeded at the node.
    seeds: u64,
}

impl Masks {
    /// Every class reaching a node, in either state.
    pub fn all(&self, n: u32) -> u64 {
        let m = self.at(n);
        m.up | m.down
    }

    pub fn state(&self, n: u32, down: bool) -> u64 {
        let m = self.at(n);
        if down { m.down } else { m.up }
    }

    /// The source classes seeded at a node.
    pub fn seed(&self, n: u32) -> u64 {
        self.at(n).seeds
    }

    /// The masks of a node; none for a node the graph does not have.
    #[inline]
    fn at(&self, n: u32) -> NodeMasks {
        self.of
            .get(n as usize)
            .map_or(NodeMasks::default(), |&i| self.distinct[i as usize])
    }

    /// Masks given node by node, before anything is counted.
    fn of_nodes(nodes: impl Iterator<Item = NodeMasks>) -> Masks {
        let mut distinct = vec![NodeMasks::default()];
        let mut places: FxHashMap<NodeMasks, u32> = FxHashMap::default();
        let of = nodes
            .map(|m| {
                if m == NodeMasks::default() {
                    return 0;
                }
                *places.entry(m).or_insert_with(|| {
                    distinct.push(m);
                    (distinct.len() - 1) as u32
                })
            })
            .collect();
        Masks {
            of,
            distinct,
            ..Masks::default()
        }
    }
}

/// The masks that `seeds` give in `graph`, in at most `bound` visits. `is_shared` tells the
/// stores into state kept across calls (`witness::is_shared_hop`).
pub(crate) fn propagate(
    graph: &Graph<'_>,
    seeds: &[(u32, u64)],
    bound: u64,
    is_shared: impl Fn(&Edge) -> bool,
) -> Masks {
    let _step = crate::stages::step(crate::stages::names::MASK_PROPAGATION);
    let n = graph.n_nodes as usize;
    let mut m = vec![NodeMasks::default(); n];
    let (mut visits, mut capped) = (0, false);
    let mut queued = vec![0u8; n];
    let mut queue: VecDeque<(u32, bool)> = VecDeque::new();
    for &(node, mask) in seeds {
        let i = node as usize;
        if i >= n || mask == 0 {
            continue;
        }
        m[i].seeds |= mask;
        if m[i].up | mask != m[i].up {
            m[i].up |= mask;
            if queued[i] & 1 == 0 {
                queued[i] |= 1;
                queue.push_back((node, false));
            }
        }
    }
    // The states with a store into shared state behind them, until all the rest has arrived.
    let mut waiting: Vec<(u32, bool)> = Vec::new();
    let mut is_last = false;
    loop {
        let Some((x, down)) = queue.pop_front() else {
            if is_last || waiting.is_empty() {
                break;
            }
            is_last = true;
            for (x, down) in waiting.drain(..) {
                let bit = if down { 2 } else { 1 };
                if queued[x as usize] & bit == 0 {
                    queued[x as usize] |= bit;
                    queue.push_back((x, down));
                }
            }
            continue;
        };
        let xi = x as usize;
        queued[xi] &= if down { !2 } else { !1 };
        if visits >= bound {
            capped = true;
            break;
        }
        visits += 1;
        let mx = if down { m[xi].down } else { m[xi].up };
        if mx == 0 {
            continue;
        }
        let mut waits = false;
        for e in graph.out_edges(x) {
            let nm = mx & e.keep;
            if nm == 0 || e.kind.summary_only() {
                continue;
            }
            if !is_last && is_shared(&e) {
                waits = true;
                continue;
            }
            let dst_heap = graph.is_heap(e.dst);
            let to_down = match e.trans(dst_heap) {
                Trans::Same => down,
                Trans::ToDown => true,
                Trans::UpOnly => {
                    if down {
                        continue;
                    }
                    false
                }
                Trans::ToUp => false,
                Trans::UpToDown => {
                    if down {
                        continue;
                    }
                    true
                }
            };
            let d = e.dst as usize;
            if to_down {
                let new = nm & !(m[d].down | m[d].up);
                if new != 0 {
                    m[d].down |= new;
                    if queued[d] & 2 == 0 {
                        queued[d] |= 2;
                        queue.push_back((e.dst, true));
                    }
                }
            } else {
                let new = nm & !m[d].up;
                if new != 0 {
                    m[d].up |= new;
                    if queued[d] & 1 == 0 {
                        queued[d] |= 1;
                        queue.push_back((e.dst, false));
                    }
                }
            }
        }
        if waits {
            waiting.push((x, down));
        }
    }
    drop((queued, queue));
    Masks {
        visits,
        capped,
        ..Masks::of_nodes(m.into_iter())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nodes_with_the_same_masks_share_them() {
        let node = |up, down, seeds| NodeMasks { up, down, seeds };
        let nodes = [
            node(0, 0, 0),
            node(1, 0, 0),
            node(0, 1, 0),
            node(1, 0, 1),
            node(1, 2, 0),
            node(1, 0, 0),
            node(u64::MAX, u64::MAX, u64::MAX),
            node(0, 0, 0),
        ];
        let m = Masks::of_nodes(nodes.into_iter());
        assert_eq!(m.distinct.len(), 6);
        for (n, want) in nodes.into_iter().enumerate() {
            let n = n as u32;
            let got = node(m.state(n, false), m.state(n, true), m.seed(n));
            assert_eq!(got, want);
            assert_eq!(m.all(n), want.up | want.down);
        }
        let past = nodes.len() as u32;
        assert_eq!((m.all(past), m.state(past, true), m.seed(past)), (0, 0, 0));
    }
}
