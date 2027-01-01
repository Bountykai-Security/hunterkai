//! The part of the value-flow graph that the witness searches of one class walk.
//!
//! The searches of a class start at the start nodes of its groups and go back over the edges
//! that keep the class, up to the first source on each path (`witness`). On a large program that
//! is a small part of the graph, and hundreds of groups walk the same part. [`ClassRegion`]
//! finds it once and lays it out for them: its nodes numbered in the order of their graph ids
//! (so ties that go to the smaller node id go the same way), and the edges into a node side by
//! side, in the graph's order, each with everything a search asks about it worked out. A search
//! then reads a few bytes per edge, one after the other, instead of the edge, the masks, the
//! slot and the value behind it.
//!
//! [`Walk`] is one search's scratch over a region. It takes room for the states of the region
//! that its searches reach, and beginning a search clears only what the last one set.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

/// No node, no link, no key.
pub(crate) const NONE: u32 = u32::MAX;

/// The propagation states a node may be in, as a set.
pub(crate) const UP: u8 = 1;
pub(crate) const DOWN: u8 = 2;

/// One edge into a node, as the searches of a class see it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EdgeInto {
    pub src: u32,
    /// The edge's index in the graph.
    pub edge: u32,
    /// The source may carry the class.
    pub carries: bool,
    /// Which round of a search admits the edge first: its tier, the strict one 0 (at most 3).
    pub tier: u8,
    /// The edge stores a value computed at run time into state kept across calls.
    pub hop: bool,
    /// The step adds no length to a path (it leads into a checked value).
    pub silent: bool,
    /// The states ([`UP`], [`DOWN`]) in which the source may carry the class into the
    /// destination's up state, and into its down state.
    pub into_up: u8,
    pub into_down: u8,
}

/// The graph as the searches of one class see it.
pub(crate) trait ClassGraph {
    /// The number of nodes: no id at or past it is a node.
    fn n_nodes(&self) -> usize;
    /// The node may carry the class.
    fn carries(&self, n: u32) -> bool;
    /// The key of the root cause at `n`, when `n` is a source of the class: a search stops
    /// there.
    fn root(&self, n: u32) -> Option<u32>;
    /// Every edge into `y` that keeps the class and that searches follow, in the graph's order.
    fn edges_into(&self, y: u32, each: impl FnMut(EdgeInto));
}

/// How a search passes a [`Link`], in one byte: the tier (two bits), whether it stores into
/// shared state, whether it adds no length, and the source's states into the destination's up
/// and down states (two bits each).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Pass(u8);

impl Pass {
    fn new(e: &EdgeInto) -> Pass {
        Pass(
            e.tier.min(3)
                | u8::from(e.hop) << 2
                | u8::from(e.silent) << 3
                | (e.into_up & 3) << 4
                | (e.into_down & 3) << 6,
        )
    }

    pub fn tier(self) -> u8 {
        self.0 & 3
    }

    pub fn hop(self) -> bool {
        self.0 & 4 != 0
    }

    pub fn silent(self) -> bool {
        self.0 & 8 != 0
    }

    /// The source's states that lead into the destination's down (`down`) or up state.
    pub fn sources(self, down: bool) -> u8 {
        (self.0 >> if down { 6 } else { 4 }) & 3
    }
}

/// One edge of a region, kept with its destination.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Link {
    /// The source's place in the region; [`NONE`] when it does not carry the class, which is
    /// kept only for an edge that stores into shared state: a search counts the ones it does
    /// not follow for that.
    pub src: u32,
    pub pass: Pass,
}

/// Where a node's links lie, or the key of the root cause at it.
#[derive(Clone, Copy, Debug)]
struct Place {
    /// The first link, or [`NONE`] at a root.
    at: u32,
    /// The end of the links, or the root's key.
    end: u32,
}

/// What a class's searches may walk from a set of start nodes: the nodes that carry the class
/// and reach a start node over the edges the class follows, without passing a root.
pub(crate) struct ClassRegion {
    /// The graph's id of each node of the region, ascending.
    nodes: Vec<u32>,
    places: Vec<Place>,
    links: Vec<Link>,
    /// The graph's index of each link's edge.
    edges: Vec<u32>,
    /// The start nodes and every node an edge into the region comes from, those that do not
    /// carry the class included.
    met: u64,
}

/// A set of node ids, one bit each, that also tells how many smaller ids it holds.
struct NodeSet {
    words: Vec<u64>,
    /// The ids in the words before each word; filled by [`NodeSet::rank`].
    before: Vec<u32>,
}

impl NodeSet {
    fn new(n: usize) -> NodeSet {
        NodeSet {
            words: vec![0; n.div_ceil(64)],
            before: Vec::new(),
        }
    }

    /// Add `n`; false when it was there already or is no node.
    fn insert(&mut self, n: u32) -> bool {
        let Some(word) = self.words.get_mut(n as usize / 64) else {
            return false;
        };
        let bit = 1u64 << (n % 64);
        let added = *word & bit == 0;
        *word |= bit;
        added
    }

    fn rank(&mut self) {
        let mut count = 0u32;
        self.before = self
            .words
            .iter()
            .map(|w| {
                let before = count;
                count += w.count_ones();
                before
            })
            .collect();
    }

    /// The place of `n`, which the set holds, among its ids.
    fn place(&self, n: u32) -> u32 {
        let i = n as usize / 64;
        let below = (1u64 << (n % 64)) - 1;
        self.before[i] + (self.words[i] & below).count_ones()
    }
}

impl ClassRegion {
    /// The region behind `starts` in `g`. It costs one look at every edge into its nodes.
    pub fn of(g: &impl ClassGraph, starts: &[u32]) -> ClassRegion {
        let n = g.n_nodes();
        let mut seen = NodeSet::new(n);
        let mut held = NodeSet::new(n);
        let mut met = 0u64;
        // The nodes in the order the walk meets them, each with its place once it is walked.
        let mut order: Vec<u32> = Vec::new();
        let mut found: Vec<Place> = Vec::new();
        let mut links: Vec<Link> = Vec::new();
        let mut edges: Vec<u32> = Vec::new();
        for &s in starts {
            if (s as usize) < n && seen.insert(s) {
                met += 1;
                if g.carries(s) {
                    held.insert(s);
                    order.push(s);
                }
            }
        }
        while let Some(&y) = order.get(found.len()) {
            if let Some(key) = g.root(y) {
                found.push(Place { at: NONE, end: key });
                continue;
            }
            let at = links.len() as u32;
            g.edges_into(y, |e| {
                if (e.src as usize) >= n {
                    return;
                }
                if seen.insert(e.src) {
                    met += 1;
                    if e.carries {
                        held.insert(e.src);
                        order.push(e.src);
                    }
                }
                if e.carries || e.hop {
                    links.push(Link {
                        src: if e.carries { e.src } else { NONE },
                        pass: Pass::new(&e),
                    });
                    edges.push(e.edge);
                }
            });
            found.push(Place {
                at,
                end: links.len() as u32,
            });
        }
        // The nodes get their places in the order of their ids; the links stay where they are.
        held.rank();
        let mut places = vec![Place { at: 0, end: 0 }; order.len()];
        for (&y, &p) in order.iter().zip(&found) {
            places[held.place(y) as usize] = p;
        }
        drop(found);
        order.sort_unstable();
        for l in &mut links {
            if l.src != NONE {
                l.src = held.place(l.src);
            }
        }
        links.shrink_to_fit();
        edges.shrink_to_fit();
        ClassRegion {
            nodes: order,
            places,
            links,
            edges,
            met,
        }
    }

    /// The number of nodes.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// The number of links.
    pub fn n_links(&self) -> usize {
        self.links.len()
    }

    /// How many nodes the walk back from the start nodes met, those that do not carry the class
    /// and have no place here included.
    pub fn met(&self) -> u64 {
        self.met
    }

    /// The place of the graph's node `n`, when it lies in the region.
    pub fn place(&self, n: u32) -> Option<u32> {
        self.nodes.binary_search(&n).ok().map(|i| i as u32)
    }

    /// The graph's id of the node at place `v`.
    pub fn node(&self, v: u32) -> u32 {
        self.nodes[v as usize]
    }

    /// The key of the root cause at place `v`, when it is a root.
    pub fn root(&self, v: u32) -> Option<u32> {
        let p = self.places[v as usize];
        (p.at == NONE).then_some(p.end)
    }

    /// The links into place `v`, with the number of the first one. A root has none.
    pub fn links_into(&self, v: u32) -> (u32, &[Link]) {
        let p = self.places[v as usize];
        if p.at == NONE {
            return (0, &[]);
        }
        (p.at, &self.links[p.at as usize..p.end as usize])
    }

    pub fn link(&self, l: u32) -> Link {
        self.links[l as usize]
    }

    /// The graph's index of link `l`'s edge.
    pub fn edge(&self, l: u32) -> u32 {
        self.edges[l as usize]
    }
}

/// The strongly connected components of a region's links inside one layer.
pub(crate) struct Components {
    /// The component of each node, numbered in the order they were completed: every link
    /// between two of them comes from a lower number.
    id_of: Vec<u32>,
    /// The nodes, a component's together, in that order.
    nodes: Vec<u32>,
    /// Where each component starts in `nodes`, and the end.
    first: Vec<u32>,
}

impl Components {
    /// The components of `region`'s links inside a layer, found without recursion: a component
    /// is completed only after every component a link into it comes from. Links that store into
    /// shared state lie inside the last layer only (`in_last`).
    pub fn of(region: &ClassRegion, in_last: bool) -> Components {
        let m = region.len();
        let mut order = vec![NONE; m];
        let mut low = vec![0u32; m];
        let mut stack: Vec<u32> = Vec::new();
        let mut out = Components {
            id_of: vec![NONE; m],
            nodes: Vec::with_capacity(m),
            first: vec![0],
        };
        let mut seen = 0u32;
        // The walk: each node with the place in its links of the next one to look at.
        let mut walk: Vec<(u32, u32)> = Vec::new();
        for top in 0..m as u32 {
            if order[top as usize] != NONE {
                continue;
            }
            order[top as usize] = seen;
            low[top as usize] = seen;
            seen += 1;
            stack.push(top);
            walk.push((top, 0));
            while let Some(&(v, at)) = walk.last() {
                let vi = v as usize;
                let (_, links) = region.links_into(v);
                let mut child = None;
                let mut next = at;
                while let Some(l) = links.get(next as usize) {
                    next += 1;
                    if l.src == NONE || (l.pass.hop() && !in_last) {
                        continue;
                    }
                    let wi = l.src as usize;
                    if order[wi] == NONE {
                        child = Some(l.src);
                        break;
                    }
                    // A node without a component yet is still on the stack.
                    if out.id_of[wi] == NONE {
                        low[vi] = low[vi].min(order[wi]);
                    }
                }
                if let Some(slot) = walk.last_mut() {
                    slot.1 = next;
                }
                if let Some(w) = child {
                    order[w as usize] = seen;
                    low[w as usize] = seen;
                    seen += 1;
                    stack.push(w);
                    walk.push((w, 0));
                    continue;
                }
                walk.pop();
                if let Some(&(u, _)) = walk.last() {
                    let ui = u as usize;
                    low[ui] = low[ui].min(low[vi]);
                }
                if low[vi] == order[vi] {
                    let id = (out.first.len() - 1) as u32;
                    while let Some(x) = stack.pop() {
                        out.id_of[x as usize] = id;
                        out.nodes.push(x);
                        if x == v {
                            break;
                        }
                    }
                    out.first.push(out.nodes.len() as u32);
                }
            }
        }
        out
    }

    /// Propagate one layer: each component, in the order they were completed, gets the keys
    /// `seed` holds at its nodes and those of every component a link of the layer into it comes
    /// from. `reach` gets every node's keys.
    pub fn propagate(&self, region: &ClassRegion, in_last: bool, seed: &[u64], reach: &mut [u64]) {
        for (c, ends) in self.first.windows(2).enumerate() {
            let members = &self.nodes[ends[0] as usize..ends[1] as usize];
            let mut keys = 0u64;
            for &v in members {
                keys |= seed[v as usize];
                for l in region.links_into(v).1 {
                    if l.src != NONE
                        && (in_last || !l.pass.hop())
                        && self.id_of[l.src as usize] != c as u32
                    {
                        keys |= reach[l.src as usize];
                    }
                }
            }
            for &v in members {
                reach[v as usize] = keys;
            }
        }
    }
}

/// The cost of a path in a search, ordered as (shared-state hops, non-strict edges, length):
/// fewer hops through state kept across calls win, then fewer non-strict edges, then shorter
/// paths. The hops take the highest bit (a search follows at most one), the non-strict edges
/// the 31 below and the length the low 32: a path visits a state once, and a region has fewer
/// states than that.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Cost(u64);

const HOP: u64 = 1 << 63;
const LOOSE: u64 = 1 << 32;

impl Cost {
    /// The cost of a path that begins with `pass` and goes on at this cost; `None` when it
    /// passes through more stores into shared state than a search follows.
    #[inline]
    fn through(self, pass: Pass) -> Option<Cost> {
        if pass.hop() && self.0 & HOP != 0 {
            return None;
        }
        Some(Cost(self.0 + Cost::step(pass)))
    }

    /// What `pass` adds to a cost.
    #[inline]
    fn step(pass: Pass) -> u64 {
        u64::from(pass.hop()) * HOP
            + u64::from(pass.tier() != 0) * LOOSE
            + u64::from(!pass.silent())
    }
}

/// The states waiting in a search, given back in the order of their cost, then of their number
/// (their node's place, up before down).
///
/// Paths grow by a few fixed steps, so many states wait at one cost: they are kept together per
/// cost and sorted when that cost's turn comes, which is cheaper than keeping every state in
/// one heap.
#[derive(Default)]
struct Queue {
    /// The cost whose states are given back now.
    cost: Cost,
    /// Those states, the smallest number last.
    now: Vec<u32>,
    /// States added at that very cost meanwhile.
    late: BinaryHeap<Reverse<u32>>,
    /// The greater costs, each with the index of its states in `lists`.
    waiting: BTreeMap<Cost, u32>,
    lists: Vec<Vec<u32>>,
    /// The lists not in use.
    spare: Vec<u32>,
}

impl Queue {
    fn clear(&mut self) {
        self.now.clear();
        self.late.clear();
        for (_, l) in std::mem::take(&mut self.waiting) {
            self.lists[l as usize].clear();
            self.spare.push(l);
        }
    }

    fn push(&mut self, cost: Cost, state: u32) {
        if cost == self.cost && !(self.now.is_empty() && self.late.is_empty()) {
            self.late.push(Reverse(state));
            return;
        }
        let (spare, lists) = (&mut self.spare, &mut self.lists);
        let l = *self.waiting.entry(cost).or_insert_with(|| {
            spare.pop().unwrap_or_else(|| {
                lists.push(Vec::new());
                lists.len() as u32 - 1
            })
        });
        self.lists[l as usize].push(state);
    }

    fn pop(&mut self) -> Option<(Cost, u32)> {
        let late = self.late.peek().map(|&Reverse(s)| s);
        match (self.now.last().copied(), late) {
            (Some(s), Some(l)) if l < s => {
                self.late.pop();
                Some((self.cost, l))
            }
            (Some(s), _) => {
                self.now.pop();
                Some((self.cost, s))
            }
            (None, Some(l)) => {
                self.late.pop();
                Some((self.cost, l))
            }
            (None, None) => {
                let (cost, l) = self.waiting.pop_first()?;
                self.cost = cost;
                std::mem::swap(&mut self.now, &mut self.lists[l as usize]);
                self.spare.push(l);
                self.now.sort_unstable_by(|a, b| b.cmp(a));
                self.now.pop().map(|s| (cost, s))
            }
        }
    }
}

/// A state of a search: a node of a region, by its place, in the up or down propagation state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct State(u32);

impl State {
    pub fn new(place: u32, down: bool) -> State {
        State(place * 2 + u32::from(down))
    }

    pub fn place(self) -> u32 {
        self.0 / 2
    }

    pub fn down(self) -> bool {
        self.0 % 2 == 1
    }
}

/// A link a round of a search did not admit: the link, the state it leads into and that
/// state's cost.
struct Skipped {
    link: u32,
    into: State,
    cost: Cost,
}

/// The scratch of the searches over one region. What a search reaches is cleared when the next
/// one begins, and only that, so a short search costs little however large the region is.
pub(crate) struct Walk {
    /// Per state: one more than the cost of the best path from it to a start node; zero while
    /// it was not reached. Zeroed room takes no memory before a search writes to it.
    cost: Vec<u64>,
    /// Per state reached: the link its best path takes first ([`NONE`] at a start) and the
    /// state behind it.
    next: Vec<[u32; 2]>,
    reached: Vec<u32>,
    queue: Queue,
    skipped: Vec<Skipped>,
}

impl Walk {
    /// Scratch for searches over `region`.
    pub fn new(region: &ClassRegion) -> Walk {
        Walk {
            cost: vec![0; 2 * region.len()],
            next: vec![[0; 2]; 2 * region.len()],
            reached: Vec::new(),
            queue: Queue::default(),
            skipped: Vec::new(),
        }
    }

    /// The most bytes the scratch over `region` takes for its states.
    pub fn room(region: &ClassRegion) -> usize {
        2 * region.len() * (size_of::<u64>() + size_of::<[u32; 2]>() + size_of::<u32>())
    }

    /// Begin a search.
    pub fn begin(&mut self) {
        for s in self.reached.drain(..) {
            self.cost[s as usize] = 0;
        }
        self.queue.clear();
        self.skipped.clear();
    }

    /// Start the search at `s`.
    pub fn start(&mut self, s: State) {
        if self.cost[s.0 as usize] == 0 {
            self.set(s, Cost::default(), [NONE, 0]);
        }
    }

    fn set(&mut self, s: State, cost: Cost, next: [u32; 2]) {
        let slot = &mut self.cost[s.0 as usize];
        if *slot == 0 {
            self.reached.push(s.0);
        }
        *slot = cost.0 + 1;
        self.next[s.0 as usize] = next;
        self.queue.push(cost, s.0);
    }

    /// The next state of the search, with the cost of its best path: the cheapest one waiting,
    /// ties to the smaller node, then up before down. Each state comes once per cost it had.
    pub fn next(&mut self) -> Option<(State, Cost)> {
        while let Some((cost, s)) = self.queue.pop() {
            if self.cost[s as usize] == cost.0 + 1 {
                return Some((State(s), cost));
            }
        }
        None
    }

    /// Relax the links into `x`, reached at `cost`: the source of each, in every state it may
    /// carry the class into `x` from, gets a cheaper path through `x`. Links of a tier past
    /// `tier` are kept for a later round ([`Walk::admit`]). False when a link was left out
    /// because its path would pass through more stores into shared state than a search follows.
    pub fn relax(&mut self, region: &ClassRegion, x: State, cost: Cost, tier: u8) -> bool {
        let (first, links) = region.links_into(x.place());
        let mut all = true;
        for (i, l) in links.iter().enumerate() {
            let link = first + i as u32;
            if l.pass.tier() > tier {
                self.skipped.push(Skipped {
                    link,
                    into: x,
                    cost,
                });
            } else {
                all &= self.follow(*l, link, x, cost);
            }
        }
        all
    }

    #[inline]
    fn follow(&mut self, l: Link, link: u32, x: State, cost: Cost) -> bool {
        let Some(cost) = cost.through(l.pass) else {
            return false;
        };
        let from = l.pass.sources(x.down());
        if l.src == NONE {
            return true;
        }
        for (state, down) in [(UP, false), (DOWN, true)] {
            if from & state == 0 {
                continue;
            }
            let s = State::new(l.src, down);
            let have = self.cost[s.0 as usize];
            if have == 0 || cost.0 + 1 < have {
                self.set(s, cost, [link, x.0]);
            }
        }
        true
    }

    /// True when some link waits for a later round.
    pub fn has_skipped(&self) -> bool {
        !self.skipped.is_empty()
    }

    /// The next round: relax the links kept until now that `tier` admits, in the order they
    /// were met, and keep the others. False as in [`Walk::relax`].
    pub fn admit(&mut self, region: &ClassRegion, tier: u8) -> bool {
        let mut all = true;
        let mut skipped = std::mem::take(&mut self.skipped);
        skipped.retain(|k| {
            let l = region.link(k.link);
            let admitted = l.pass.tier() <= tier;
            if admitted {
                all &= self.follow(l, k.link, k.into, k.cost);
            }
            !admitted
        });
        self.skipped = skipped;
        all
    }

    /// The best path from `root` to a start node of the last search, as the graph's nodes, each
    /// with the graph's edge that leads into it, the root first.
    pub fn path_from(&self, region: &ClassRegion, root: State) -> Vec<(u32, Option<u32>)> {
        let mut out = vec![(region.node(root.place()), None)];
        let mut s = root;
        // The successors form a tree (costs strictly grow away from the starts), so the walk
        // ends; the bound only guards a corrupted table.
        for _ in 0..self.cost.len() {
            let [link, to] = self.next[s.0 as usize];
            if self.cost[s.0 as usize] == 0 || link == NONE {
                break;
            }
            s = State(to);
            out.push((region.node(s.place()), Some(region.edge(link))));
        }
        out
    }
}
