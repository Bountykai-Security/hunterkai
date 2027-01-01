//! Sets of nodes of the value flow graph, and the nodes that outside data can arrive at.

use rustc_hash::FxHashSet;

use crate::graph::Graph;

/// A set of nodes, one bit each.
#[derive(Default)]
pub(crate) struct Marks(Vec<u64>);

impl Marks {
    fn of(nodes: u32) -> Marks {
        Marks(vec![0; (nodes as usize).div_ceil(64)])
    }

    pub fn contains(&self, n: u32) -> bool {
        let word = self.0.get(n as usize / 64);
        word.is_some_and(|w| w >> (n % 64) & 1 != 0)
    }

    /// Mark `n`; whether it was not marked before.
    fn insert(&mut self, n: u32) -> bool {
        let Some(word) = self.0.get_mut(n as usize / 64) else {
            return false;
        };
        let bit = 1u64 << (n % 64);
        let new = *word & bit == 0;
        *word |= bit;
        new
    }
}

/// The values and slots that data of `sources` may reach over the edges of `graph` and the
/// closures it runs, in any call and with any class.
pub(crate) fn reached(graph: &Graph<'_>, sources: &FxHashSet<u32>) -> Marks {
    let mut seen = Marks::of(graph.n_nodes);
    let mut open: Vec<u32> = sources.iter().copied().collect();
    open.retain(|&n| seen.insert(n));
    while let Some(n) = open.pop() {
        let run = graph.closures.flows_from(n).iter().map(|fl| fl.dst);
        for d in graph.out_edges(n).map(|e| e.dst).chain(run) {
            if seen.insert(d) {
                open.push(d);
            }
        }
    }
    seen
}
