//! Binding facts: what a value may refer to inside the scan (functions, classes, instances,
//! modules, object literals) and which API paths it may have, plus the field and name slots
//! that link stores to reads.

use std::hash::{Hash, Hasher};

use hashbrown::HashTable;
use rustc_hash::{FxHashMap, FxHasher};
use smallvec::SmallVec;

use crate::paths::PathId;

/// Something of the scan a value may refer to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Ent {
    /// A function (global function id).
    Func(u32),
    /// A class object (global class id).
    Class(u32),
    /// An instance of a class. `exact` is false when a subclass instance is possible (`self`).
    Instance { class: u32, exact: bool },
    /// A module object of the scan.
    Module(u32),
    /// The object created by a container literal (its value node).
    Obj(u32),
}

/// The hash of a key whose table holds ids into a list ([`hashbrown::HashTable`]).
#[inline]
pub(crate) fn hash_of<T: Hash + ?Sized>(key: &T) -> u64 {
    let mut h = FxHasher::default();
    key.hash(&mut h);
    h.finish()
}

/// Paths and entities of one value, each sorted, unique and capped.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Facts {
    pub paths: SmallVec<[PathId; 2]>,
    pub ents: SmallVec<[Ent; 1]>,
}

impl Facts {
    pub fn path(p: PathId) -> Facts {
        let mut f = Facts::default();
        f.paths.push(p);
        f
    }

    pub fn ent(e: Ent) -> Facts {
        let mut f = Facts::default();
        f.ents.push(e);
        f
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty() && self.ents.is_empty()
    }

    /// Remove every path and entity, keeping the allocated room (a scratch value reused
    /// across computations).
    #[inline]
    pub fn clear(&mut self) {
        self.paths.clear();
        self.ents.clear();
    }

    /// Become a copy of `other`, keeping the allocated room.
    #[inline]
    fn copy_from(&mut self, other: &Facts) {
        self.clear();
        self.paths.extend_from_slice(&other.paths);
        self.ents.extend_from_slice(&other.ents);
    }

    /// Whether every path and entity of `other` is here already.
    #[inline]
    fn holds(&self, other: &Facts) -> bool {
        other.paths.iter().all(|p| self.paths.contains(p))
            && other.ents.iter().all(|e| self.ents.contains(e))
    }

    /// Whether there are at most `cap` paths and `cap` entities.
    #[inline]
    fn fits(&self, cap: usize) -> bool {
        self.paths.len() <= cap && self.ents.len() <= cap
    }

    /// Whether the paths and the entities are in order, each once, as merging leaves them.
    #[inline]
    fn is_sorted(&self) -> bool {
        is_strictly_sorted(&self.paths) && is_strictly_sorted(&self.ents)
    }

    /// Union `other` into `self`, keeping at most `cap` of each. Returns (changed, capped).
    #[inline]
    pub fn merge(&mut self, other: &Facts, cap: usize) -> (bool, bool) {
        let (c1, k1) = merge_sorted(&mut self.paths, &other.paths, cap);
        let (c2, k2) = merge_sorted(&mut self.ents, &other.ents, cap);
        (c1 || c2, k1 || k2)
    }

    #[inline]
    pub fn add_path(&mut self, p: PathId, cap: usize) -> (bool, bool) {
        merge_sorted(&mut self.paths, &[p], cap)
    }

    #[inline]
    pub fn add_ent(&mut self, e: Ent, cap: usize) -> (bool, bool) {
        merge_sorted(&mut self.ents, &[e], cap)
    }
}

/// The facts of every graph node (the values, then the slots).
///
/// Most nodes share their facts with many others: a value nothing is known about, the calls of
/// one library function, the reads of one name. So a node holds the id of its facts, and each
/// distinct facts are kept once. Ids say nothing about the order facts were found in and are
/// never compared but for equality.
#[derive(Default)]
pub(crate) struct NodeFacts {
    /// Per node: the id of its facts in `distinct`.
    ids: Vec<u32>,
    /// Every distinct facts; id [`NodeFacts::EMPTY`] is the empty ones.
    distinct: Vec<Facts>,
    /// The ids by the hash of their facts, while facts are still merged.
    index: HashTable<u32>,
    /// By path: the id of the facts that are that path alone, as those of most nodes are
    /// ([`NodeFacts::EMPTY`] when no node had them yet).
    of_path: Vec<u32>,
    /// How many distinct facts there may be before those no node has any more are removed.
    limit: usize,
    /// Where merged facts are built before they are looked up.
    merged: Facts,
}

impl NodeFacts {
    /// The id of the empty facts.
    const EMPTY: u32 = 0;
    /// The id of facts no node has, while the ids are given out again.
    const UNUSED: u32 = u32::MAX;
    /// How many more distinct facts than nodes there may always be.
    const SPARE: usize = if cfg!(test) { 8 } else { 1 << 16 };

    /// Empty facts for `nodes` nodes, with room for `room` nodes, in the memory of `self`.
    pub fn cleared(mut self, nodes: usize, room: usize) -> NodeFacts {
        self.ids.clear();
        self.distinct.clear();
        self.index.clear();
        self.of_path.clear();
        self.limit = 0;
        self.grow(nodes, room);
        self
    }

    /// Grow to `nodes` nodes with empty facts, taking room for `room` nodes when that needs
    /// more memory.
    pub fn grow(&mut self, nodes: usize, room: usize) {
        if self.distinct.is_empty() {
            self.distinct.push(Facts::default());
        }
        grow_to(&mut self.ids, nodes, room, Self::EMPTY);
    }

    /// How many nodes there are facts for.
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// The facts of node `n`, `None` past the last one.
    #[inline]
    pub fn get(&self, n: usize) -> Option<&Facts> {
        self.distinct.get(*self.ids.get(n)? as usize)
    }

    /// The facts of a range of nodes; none when it goes past the last one.
    pub fn range(&self, nodes: std::ops::Range<usize>) -> impl Iterator<Item = &Facts> {
        self.ids
            .get(nodes)
            .unwrap_or_default()
            .iter()
            .filter_map(|&id| self.distinct.get(id as usize))
    }

    /// [`Facts::merge`] of `other` into the facts of node `n`.
    pub fn merge(&mut self, n: u32, other: &Facts, cap: usize) -> (bool, bool) {
        let id = self.ids[n as usize];
        if id == Self::EMPTY && other.fits(cap) && other.is_sorted() {
            let id = self.id_of(other);
            self.ids[n as usize] = id;
            return (id != Self::EMPTY, false);
        }
        let now = &self.distinct[id as usize];
        if now.holds(other) {
            return (false, false);
        }
        self.merged.copy_from(now);
        let (changed, capped) = self.merged.merge(other, cap);
        if changed {
            self.ids[n as usize] = self.id_of_merged();
        }
        (changed, capped)
    }

    /// [`Facts::merge`] of the facts of node `src` into those of node `dst`.
    pub fn merge_node(&mut self, dst: u32, src: u32, cap: usize) -> (bool, bool) {
        let (to, from) = (self.ids[dst as usize], self.ids[src as usize]);
        // The same facts add nothing, and no facts add nothing.
        if to == from || from == Self::EMPTY {
            return (false, false);
        }
        let other = &self.distinct[from as usize];
        if to == Self::EMPTY && other.fits(cap) {
            self.ids[dst as usize] = from;
            return (true, false);
        }
        let now = &self.distinct[to as usize];
        if now.holds(other) {
            return (false, false);
        }
        self.merged.copy_from(now);
        let (changed, capped) = self.merged.merge(other, cap);
        if changed {
            self.ids[dst as usize] = self.id_of_merged();
        }
        (changed, capped)
    }

    fn id_of_merged(&mut self) -> u32 {
        let merged = std::mem::take(&mut self.merged);
        let id = self.id_of(&merged);
        self.merged = merged;
        id
    }

    /// The id of `facts`, which are added when they are not there yet.
    fn id_of(&mut self, facts: &Facts) -> u32 {
        let NodeFacts {
            distinct,
            index,
            of_path,
            ..
        } = self;
        if facts.is_empty() {
            return Self::EMPTY;
        }
        if let ([path], []) = (&facts.paths[..], &facts.ents[..]) {
            let at = *path as usize;
            if of_path.len() <= at {
                reserve_next(of_path, at + 1 - of_path.len());
                of_path.resize(at + 1, Self::EMPTY);
            }
            if of_path[at] != Self::EMPTY {
                return of_path[at];
            }
            let id = self.add(facts);
            self.of_path[at] = id;
            return id;
        }
        let hash = hash_of(facts);
        if let Some(&id) = index.find(hash, |&id| distinct[id as usize] == *facts) {
            return id;
        }
        let id = self.add(facts);
        let distinct = &self.distinct;
        self.index
            .insert_unique(hash, id, |&id| hash_of(&distinct[id as usize]));
        id
    }

    /// Keep `facts`, which are not there yet, and return their id.
    ///
    /// Facts a node grew out of stay until there are as many of them as nodes: then they are
    /// removed, so the distinct facts never take more than a constant times the nodes, and the
    /// work of removing them is a constant per facts added.
    fn add(&mut self, facts: &Facts) -> u32 {
        if self.distinct.len() >= self.limit {
            if self.limit > 0 {
                self.remove_unused();
            }
            self.limit = self.distinct.len() + self.ids.len() + Self::SPARE;
        }
        let id = self.distinct.len() as u32;
        reserve_next(&mut self.distinct, 1);
        self.distinct.push(facts.clone());
        id
    }

    /// Remove the facts no node has, and find the others by their ids again.
    fn remove_unused(&mut self) {
        let kept = self.renumber();
        for id in &mut self.of_path {
            *id = match kept[*id as usize] {
                Self::UNUSED => Self::EMPTY,
                id => id,
            };
        }
        self.index.clear();
        for (id, facts) in self.distinct.iter().enumerate().skip(1) {
            if !matches!((&facts.paths[..], &facts.ents[..]), ([_], [])) {
                self.index.insert_unique(hash_of(facts), id as u32, |&id| {
                    hash_of(&self.distinct[id as usize])
                });
            }
        }
    }

    /// Keep only the distinct facts a node has, numbered by the first node that has them.
    /// Returns the id of each one by the id it had before.
    fn renumber(&mut self) -> Vec<u32> {
        let mut kept = vec![Self::UNUSED; self.distinct.len()];
        kept[Self::EMPTY as usize] = Self::EMPTY;
        let mut count = 1;
        for id in &mut self.ids {
            let k = &mut kept[*id as usize];
            if *k == Self::UNUSED {
                *k = count;
                count += 1;
            }
            *id = *k;
        }
        let mut distinct = vec![Facts::default(); count as usize];
        for (facts, &k) in self.distinct.drain(..).zip(&kept) {
            if k != Self::UNUSED {
                distinct[k as usize] = facts;
            }
        }
        self.distinct = distinct;
        kept
    }

    /// No facts are merged from here on: keep only the distinct facts that a node has, and
    /// give the rest of the memory back. No node's facts change.
    pub fn settle(&mut self) {
        self.index = HashTable::new();
        self.of_path = Vec::new();
        self.merged = Facts::default();
        self.renumber();
        self.ids.shrink_to_fit();
    }
}

impl std::ops::Index<usize> for NodeFacts {
    type Output = Facts;

    fn index(&self, n: usize) -> &Facts {
        &self.distinct[self.ids[n] as usize]
    }
}

/// Make room in `v` for `more` items after its last, an eighth of its length at a time. A list
/// that gets long and is kept would hold up to its own size again if its room were doubled.
#[inline]
pub(crate) fn reserve_next<T>(v: &mut Vec<T>, more: usize) {
    if v.capacity() - v.len() < more {
        v.reserve_exact(more.max(v.len() / 8).max(64));
    }
}

/// Grow `v` to `len` items of `value` when it is shorter. When that takes more memory than it
/// has, it gets room for `room` items (or `len`, when that is more) and no more: the tables of
/// binding hold an item per node, and doubling them for the few slots made while binding would
/// cost as much as the program's values do.
pub(crate) fn grow_to<T: Clone>(v: &mut Vec<T>, len: usize, room: usize, value: T) {
    if v.len() >= len {
        return;
    }
    if v.capacity() < len {
        v.reserve_exact(room.max(len) - v.len());
    }
    v.resize(len, value);
}

/// Insert the items of `src` into the sorted, unique `dst`, keeping at most `cap` items.
/// Returns (changed, an item was dropped by the cap).
///
/// The items of `src` are taken in their order, so when the cap is reached the earlier ones
/// are kept. A single item is one search; a sorted `src` merged into an empty `dst` is a copy
/// of its first `cap` items, which is what inserting them one by one gives.
#[inline]
pub(crate) fn merge_sorted<T: Ord + Copy, const N: usize>(
    dst: &mut SmallVec<[T; N]>,
    src: &[T],
    cap: usize,
) -> (bool, bool)
where
    [T; N]: smallvec::Array<Item = T>,
{
    match src {
        [] => (false, false),
        [x] => insert_sorted(dst, *x, cap),
        _ if dst.is_empty() && is_strictly_sorted(src) => {
            let take = src.len().min(cap);
            dst.extend_from_slice(&src[..take]);
            (take > 0, take < src.len())
        }
        _ => merge_each(dst, src, cap),
    }
}

/// Insert one item into the sorted, unique `dst` unless it is there or `dst` holds `cap`.
#[inline]
fn insert_sorted<T: Ord + Copy, const N: usize>(
    dst: &mut SmallVec<[T; N]>,
    x: T,
    cap: usize,
) -> (bool, bool)
where
    [T; N]: smallvec::Array<Item = T>,
{
    match dst.binary_search(&x) {
        Ok(_) => (false, false),
        Err(_) if dst.len() >= cap => (false, true),
        Err(pos) => {
            dst.insert(pos, x);
            (true, false)
        }
    }
}

fn is_strictly_sorted<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|w| w[0] < w[1])
}

/// The general case of [`merge_sorted`]: each item of `src` in turn.
fn merge_each<T: Ord + Copy, const N: usize>(
    dst: &mut SmallVec<[T; N]>,
    src: &[T],
    cap: usize,
) -> (bool, bool)
where
    [T; N]: smallvec::Array<Item = T>,
{
    let mut changed = false;
    let mut capped = false;
    for &x in src {
        let (c, k) = insert_sorted(dst, x, cap);
        changed |= c;
        capped |= k;
    }
    (changed, capped)
}

/// Interned field and binding names: ids in the order names are first interned.
#[derive(Default)]
pub(crate) struct NameTable {
    map: FxHashMap<String, u32>,
}

impl NameTable {
    pub fn intern(&mut self, s: &str) -> u32 {
        if let Some(&i) = self.map.get(s) {
            return i;
        }
        let i = self.map.len() as u32;
        self.map.insert(s.to_string(), i);
        i
    }

    pub fn lookup(&self, s: &str) -> Option<u32> {
        self.map.get(s).copied()
    }
}

/// The name used for element slots (`x[k] = v`).
pub(crate) const ELEMENT: &str = "[]";

/// Indices of the entries of a container literal of kind `kind` that a constant-key read
/// `base.name` (or `base["name"]`, `base[0]`) may return.
///
/// * **Keys** (objects and dicts): the last entry with that key, and every spread or computed
///   entry written after it, since a later one may replace it (`{...defaults, cmd: "ls"}` reads
///   `"ls"`); without such an entry, every spread and computed entry.
/// * **Positions** (lists, tuples, sets and arrays): for an integer key, the element at that
///   position, counted from the end when negative. A spread hides only the positions after it
///   (before it, for a negative position): elements written before the first spread keep their
///   positions (`["git", *args]` reads `"git"` at 0). A position at or past a spread may be in
///   that spread or in any later spread or element that can still reach it, since a spread may
///   be empty. An index past the end, or a name that is not an integer, reads no entry: a
///   spread into a list spreads elements, never named fields.
pub(crate) fn entries_read_by(
    kind: hunterkai_ir::ContainerKind,
    entries: &[hunterkai_ir::Entry],
    name: &str,
) -> SmallVec<[usize; 2]> {
    entries_read_with(kind, entries, name, |_| 0)
}

/// [`entries_read_by`], knowing the fewest elements each spread of a list-like literal holds
/// (`spread_min(i)` for the spread entry `i`): a spread of a constant non-empty list keeps
/// later elements away from the positions it fills (`[...BASE, tool]` with
/// `BASE = ["convert"]` reads only `BASE` at 0).
pub(crate) fn entries_read_with(
    kind: hunterkai_ir::ContainerKind,
    entries: &[hunterkai_ir::Entry],
    name: &str,
    spread_min: impl Fn(usize) -> u64,
) -> SmallVec<[usize; 2]> {
    use hunterkai_ir::{ContainerKind, EntryKey};
    if !matches!(kind, ContainerKind::Object | ContainerKind::Dict) {
        return match name.parse::<i64>() {
            Ok(pos) => positions_read_by(entries, pos, spread_min),
            Err(_) => SmallVec::new(),
        };
    }
    let mut out: SmallVec<[usize; 2]> = SmallVec::new();
    let last = entries
        .iter()
        .rposition(|e| matches!(&e.key, Some(EntryKey::Name { name: k }) if k == name));
    if let Some(i) = last {
        out.push(i);
    }
    let from = last.map_or(0, |i| i + 1);
    for (i, e) in entries.iter().enumerate().skip(from) {
        if matches!(e.key, Some(EntryKey::Spread | EntryKey::Computed { .. })) {
            out.push(i);
        }
    }
    out
}

/// The entries of a list-like literal (elements and spreads only) that position `pos` may
/// read; see [`entries_read_by`]. Sorted and unique.
fn positions_read_by(
    entries: &[hunterkai_ir::Entry],
    pos: i64,
    spread_min: impl Fn(usize) -> u64,
) -> SmallVec<[usize; 2]> {
    let mut out = if pos >= 0 {
        walk_positions(entries.iter().enumerate(), pos.unsigned_abs(), spread_min)
    } else {
        walk_positions(
            entries.iter().enumerate().rev(),
            pos.unsigned_abs() - 1,
            spread_min,
        )
    };
    out.sort_unstable();
    out.dedup();
    out
}

/// Walk the entries of a list-like literal from one end, for the position `want` counted from
/// that end. Elements before the first spread have fixed positions; after a spread, an entry
/// may be at `want` when the fewest positions before it (each spread holds at least
/// `spread_min` of its entry index elements) do not pass it.
fn walk_positions<'e>(
    order: impl Iterator<Item = (usize, &'e hunterkai_ir::Entry)>,
    want: u64,
    spread_min: impl Fn(usize) -> u64,
) -> SmallVec<[usize; 2]> {
    use hunterkai_ir::EntryKey;
    let mut out: SmallVec<[usize; 2]> = SmallVec::new();
    // The fewest positions before the next entry.
    let mut least: u64 = 0;
    let mut hidden = false;
    for (i, e) in order {
        if least > want {
            break;
        }
        match e.key {
            Some(EntryKey::Spread) => {
                hidden = true;
                out.push(i);
                least = least.saturating_add(spread_min(i));
            }
            None => {
                if hidden {
                    out.push(i);
                } else if least == want {
                    out.push(i);
                    break;
                }
                least += 1;
            }
            // Not a list-like literal (see the caller).
            Some(_) => {}
        }
    }
    out
}

/// A place values are stored to and read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum SlotKey {
    /// A field of one SSA value, within its function (`obj.x = v` then `obj.x`).
    Local { base: u32, name: u32 },
    /// A field of the instances of one class hierarchy (component id), across methods.
    Class { comp: u32, name: u32 },
    /// A field of the object created by one container literal.
    Obj { node: u32, name: u32 },
    /// A module-level name of one module (bindings, exports, `global` stores).
    Global { module: u32, name: u32 },
    /// A variable of an outer function captured by closures (global function id).
    Capture { func: u32, name: u32 },
    /// What the code of the scan gives a library for the fields it fills in itself, by the spec
    /// row that names them and the way it gives it (`library_fields`).
    Library { row: u32, way: u32 },
}

impl SlotKey {
    /// Heap slots are context-free: taint stored there may be read in any calling context. A
    /// captured variable is not: it belongs to the call of the function that declares it, like
    /// that function's own values (`closures` decides when a closure reads it context-free,
    /// and the graph keeps a variable that closures write context-free).
    pub fn is_heap(&self) -> bool {
        !matches!(self, SlotKey::Local { .. } | SlotKey::Capture { .. })
    }
}

/// Every slot of the program. Slot `i` is graph node `slot_base + i`.
#[derive(Default)]
pub(crate) struct SlotTable {
    pub keys: Vec<SlotKey>,
    /// The slots by their key in `keys`.
    by_key: HashTable<u32>,
    /// Values stored into the slot that are known before binding (class field initial values,
    /// module-level bindings and exports): value node ids.
    pub static_sources: Vec<SmallVec<[u32; 2]>>,
    /// Slot -> facts known before binding (field annotations); few slots have any.
    static_facts: FxHashMap<u32, Facts>,
    /// Module-level name slots (`SlotKey::Global`) created so far.
    globals: u32,
}

impl SlotTable {
    pub fn get(&self, k: &SlotKey) -> Option<u32> {
        self.by_key
            .find(hash_of(k), |&i| self.keys[i as usize] == *k)
            .copied()
    }

    pub fn get_or_create(&mut self, k: SlotKey) -> u32 {
        if let Some(i) = self.get(&k) {
            return i;
        }
        let i = self.keys.len() as u32;
        reserve_next(&mut self.keys, 1);
        self.keys.push(k);
        let keys = &self.keys;
        self.by_key
            .insert_unique(hash_of(&k), i, |&i| hash_of(&keys[i as usize]));
        reserve_next(&mut self.static_sources, 1);
        self.static_sources.push(SmallVec::new());
        if matches!(k, SlotKey::Global { .. }) {
            self.globals += 1;
        }
        i
    }

    /// How many module-level name slots (`SlotKey::Global`) exist: an answer that depended on
    /// whether one exists still holds while this count is unchanged.
    pub fn globals(&self) -> u32 {
        self.globals
    }

    pub fn add_static_source(&mut self, slot: u32, node: u32) {
        if let Some(v) = self.static_sources.get_mut(slot as usize)
            && !v.contains(&node)
        {
            v.push(node);
        }
    }

    /// The facts of a slot known before binding, if it has any.
    pub fn static_facts(&self, slot: u32) -> Option<&Facts> {
        self.static_facts.get(&slot)
    }

    pub fn add_static_facts(&mut self, slot: u32, facts: &Facts, cap: usize) {
        if !facts.is_empty() {
            self.static_facts.entry(slot).or_default().merge(facts, cap);
        }
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustc_hash::FxHashSet;

    #[test]
    fn merge_keeps_sorted_unique_and_caps() {
        let mut a: SmallVec<[u32; 2]> = SmallVec::new();
        assert_eq!(merge_sorted(&mut a, &[5, 1, 5, 3], 3), (true, false));
        assert_eq!(a.as_slice(), &[1, 3, 5]);
        assert_eq!(merge_sorted(&mut a, &[2], 3), (false, true));
        assert_eq!(merge_sorted(&mut a, &[3], 3), (false, false));
    }

    /// The merge as one insertion per item, in order: what every shortcut of [`merge_sorted`]
    /// must give.
    fn merge_one_by_one(dst: &mut Vec<u32>, src: &[u32], cap: usize) -> (bool, bool) {
        let (mut changed, mut capped) = (false, false);
        for &x in src {
            if let Err(pos) = dst.binary_search(&x) {
                if dst.len() >= cap {
                    capped = true;
                } else {
                    dst.insert(pos, x);
                    changed = true;
                }
            }
        }
        (changed, capped)
    }

    #[test]
    fn merge_shortcuts_match_one_insertion_per_item() {
        let mut seed: u64 = 0x5eed;
        let mut next = |bound: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % bound
        };
        for _ in 0..5000 {
            let cap = next(10) as usize;
            let sorted = next(4) != 0;
            let mut dst: Vec<u32> = (0..next(10)).map(|_| next(16) as u32).collect();
            dst.sort_unstable();
            dst.dedup();
            let mut src: Vec<u32> = (0..next(12)).map(|_| next(16) as u32).collect();
            if sorted {
                src.sort_unstable();
                src.dedup();
            }
            let mut want = dst.clone();
            let want_flags = merge_one_by_one(&mut want, &src, cap);
            let mut got: SmallVec<[u32; 2]> = dst.iter().copied().collect();
            let got_flags = merge_sorted(&mut got, &src, cap);
            assert_eq!(
                got.as_slice(),
                want.as_slice(),
                "{dst:?} + {src:?} cap {cap}"
            );
            assert_eq!(got_flags, want_flags, "{dst:?} + {src:?} cap {cap}");
        }
    }

    #[test]
    fn cleared_facts_are_empty_and_merge_like_new_ones() {
        let mut f = Facts::default();
        for p in 0..20 {
            f.add_path(p, 8);
            f.add_ent(Ent::Obj(p), 8);
        }
        f.clear();
        assert!(f.is_empty());
        let mut fresh = Facts::default();
        let other = Facts::path(3);
        assert_eq!(f.merge(&other, 8), fresh.merge(&other, 8));
        assert_eq!(f, fresh);
    }

    #[test]
    fn node_facts_merge_like_facts_of_their_own() {
        let mut seed: u64 = 0xfac7;
        let mut next = |bound: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((seed >> 33) % bound) as u32
        };
        const NODES: usize = 40;
        let mut shared = NodeFacts::default().cleared(NODES, NODES);
        for round in 0..2 {
            let mut own = vec![Facts::default(); NODES];
            for step in 0..6100 {
                let cap = if step % 7 == 0 { 3 } else { 4 };
                let n = next(NODES as u64);
                let (got, want) = if next(2) == 0 {
                    let from = next(NODES as u64);
                    let other = own[from as usize].clone();
                    (
                        shared.merge_node(n, from, cap),
                        own[n as usize].merge(&other, cap),
                    )
                } else {
                    let mut other = Facts::default();
                    for _ in 0..next(6) {
                        other.add_path(next(9), 5);
                    }
                    for _ in 0..next(6) {
                        other.add_ent(Ent::Obj(next(9)), 5);
                    }
                    (
                        shared.merge(n, &other, cap),
                        own[n as usize].merge(&other, cap),
                    )
                };
                assert_eq!(got, want, "round {round} step {step}");
                assert_eq!(shared[n as usize], own[n as usize]);
                // However often the facts of the nodes change, few distinct ones are kept.
                assert!(shared.distinct.len() <= 2 * (NODES + 1) + NodeFacts::SPARE);
                // The nodes that share facts keep theirs when one of them changes.
                if step % 500 == 499 {
                    let all: Vec<&Facts> = shared.range(0..NODES).collect();
                    assert_eq!(all, own.iter().collect::<Vec<_>>());
                    own = vec![Facts::default(); NODES];
                    shared = shared.cleared(NODES, NODES);
                }
            }
            for n in 0..NODES as u32 {
                let f = Facts::path(n % 5);
                assert_eq!(shared.merge(n, &f, 8), own[n as usize].merge(&f, 8));
            }
            // Settled, only the facts of some node are left, and the empty ones.
            let mut kept: FxHashSet<u32> = shared.ids.iter().copied().collect();
            kept.insert(NodeFacts::EMPTY);
            assert!(kept.len() < shared.distinct.len());
            shared.settle();
            assert_eq!(shared.distinct.len(), kept.len());
            let all: Vec<&Facts> = shared.range(0..NODES).collect();
            assert_eq!(all, own.iter().collect::<Vec<_>>());
            shared = shared.cleared(NODES, NODES);
            assert!(shared.range(0..NODES).all(Facts::is_empty));
        }
    }

    #[test]
    fn node_facts_past_the_last_node_are_absent() {
        let mut f = NodeFacts::default();
        assert!(f.get(0).is_none());
        f.grow(3, 5);
        assert_eq!(f.len(), 3);
        f.merge(2, &Facts::path(7), 8);
        assert_eq!(f.get(2), Some(&Facts::path(7)));
        assert!(f.get(3).is_none());
        assert_eq!(f.range(1..3).count(), 2);
        assert_eq!(f.range(1..4).count(), 0);
        f.settle();
        f.grow(5, 5);
        assert_eq!(f.get(2), Some(&Facts::path(7)));
        assert_eq!(f.get(4), Some(&Facts::default()));
    }

    #[test]
    fn tables_grow_to_the_room_they_are_given_and_no_further() {
        let mut v: Vec<u32> = Vec::new();
        grow_to(&mut v, 1000, 1125, 5);
        assert_eq!((v.len(), v.capacity()), (1000, 1125));
        grow_to(&mut v, 1100, 5000, 6);
        assert_eq!((v.len(), v.capacity()), (1100, 1125));
        assert_eq!((v[999], v[1000]), (5, 6));
        grow_to(&mut v, 2000, 0, 7);
        assert_eq!((v.len(), v.capacity()), (2000, 2000));
        grow_to(&mut v, 3, 0, 8);
        assert_eq!(v.len(), 2000);
    }

    #[test]
    fn constant_key_reads_of_literals() {
        use hunterkai_ir::{ContainerKind, Entry, EntryKey};
        let el = |v: u32| Entry {
            key: None,
            value: v,
        };
        let named = |n: &str, v: u32| Entry {
            key: Some(EntryKey::Name { name: n.into() }),
            value: v,
        };
        let list = [el(10), el(11), el(12)];
        assert_eq!(
            entries_read_by(ContainerKind::List, &list, "0").as_slice(),
            &[0]
        );
        assert_eq!(
            entries_read_by(ContainerKind::List, &list, "-1").as_slice(),
            &[2]
        );
        assert!(entries_read_by(ContainerKind::List, &list, "3").is_empty());
        assert!(entries_read_by(ContainerKind::List, &list, "-4").is_empty());
        assert!(entries_read_by(ContainerKind::List, &list, "x").is_empty());
        let spread = |v: u32| Entry {
            key: Some(EntryKey::Spread),
            value: v,
        };
        // `[10, ...11, 12]`: the element before the spread keeps its position; a position at
        // or past the spread may be in it or in a later element (the spread may be empty).
        let mixed = [el(10), spread(11), el(12)];
        assert_eq!(
            entries_read_by(ContainerKind::List, &mixed, "0").as_slice(),
            &[0]
        );
        assert_eq!(
            entries_read_by(ContainerKind::List, &mixed, "1").as_slice(),
            &[1, 2]
        );
        assert_eq!(
            entries_read_by(ContainerKind::List, &mixed, "2").as_slice(),
            &[1, 2]
        );
        assert_eq!(
            entries_read_by(ContainerKind::List, &mixed, "-1").as_slice(),
            &[2]
        );
        assert_eq!(
            entries_read_by(ContainerKind::List, &mixed, "-2").as_slice(),
            &[0, 1]
        );
        // `["git", "-C", dir, *selector, "origin"]`
        let argv = [el(1), el(2), el(3), spread(4), el(5)];
        assert_eq!(
            entries_read_by(ContainerKind::List, &argv, "0").as_slice(),
            &[0]
        );
        assert_eq!(
            entries_read_by(ContainerKind::List, &argv, "2").as_slice(),
            &[2]
        );
        assert_eq!(
            entries_read_by(ContainerKind::List, &argv, "3").as_slice(),
            &[3, 4]
        );
        assert_eq!(
            entries_read_by(ContainerKind::List, &argv, "-1").as_slice(),
            &[4]
        );
        // `[...xs, 7]`: position 0 is the first element of `xs`, or 7 when `xs` is empty.
        let leading = [spread(1), el(7)];
        assert_eq!(
            entries_read_by(ContainerKind::List, &leading, "0").as_slice(),
            &[0, 1]
        );
        assert_eq!(
            entries_read_by(ContainerKind::List, &leading, "-1").as_slice(),
            &[1]
        );
        let obj = [named("a", 1), named("b", 2)];
        assert_eq!(
            entries_read_by(ContainerKind::Object, &obj, "b").as_slice(),
            &[1]
        );
        assert!(entries_read_by(ContainerKind::Object, &obj, "0").is_empty());
        assert!(entries_read_by(ContainerKind::Object, &obj, &i64::MIN.to_string()).is_empty());
        assert!(entries_read_by(ContainerKind::List, &list, &i64::MAX.to_string()).is_empty());
        // A later key or spread replaces an earlier one; an earlier spread is replaced.
        let defaults = [spread(1), named("cmd", 2)];
        assert_eq!(
            entries_read_by(ContainerKind::Object, &defaults, "cmd").as_slice(),
            &[1]
        );
        assert_eq!(
            entries_read_by(ContainerKind::Object, &defaults, "env").as_slice(),
            &[0]
        );
        let overridden = [named("cmd", 1), spread(2), named("cmd", 3)];
        assert_eq!(
            entries_read_by(ContainerKind::Object, &overridden, "cmd").as_slice(),
            &[2]
        );
        let open = [named("cmd", 1), spread(2)];
        assert_eq!(
            entries_read_by(ContainerKind::Object, &open, "cmd").as_slice(),
            &[0, 1]
        );
    }

    #[test]
    fn spreads_of_known_length_keep_later_elements_away() {
        use hunterkai_ir::{ContainerKind, Entry, EntryKey};
        let el = |v: u32| Entry {
            key: None,
            value: v,
        };
        let spread = |v: u32| Entry {
            key: Some(EntryKey::Spread),
            value: v,
        };
        // `[...BASE, tool]` where `BASE` holds at least one element.
        let argv = [spread(1), el(2)];
        let one = |_: usize| 1;
        let read = |name: &str| entries_read_with(ContainerKind::Array, &argv, name, one);
        assert_eq!(read("0").as_slice(), &[0]);
        assert_eq!(read("1").as_slice(), &[0, 1]);
        assert_eq!(read("-1").as_slice(), &[1]);
        // A spread of unknown length may be empty.
        assert_eq!(
            entries_read_by(ContainerKind::Array, &argv, "0").as_slice(),
            &[0, 1]
        );
        // Huge minimal lengths saturate instead of overflowing.
        let many = |_: usize| u64::MAX;
        assert_eq!(
            entries_read_with(ContainerKind::Array, &argv, "5", many).as_slice(),
            &[0]
        );
    }

    #[test]
    fn slots_are_interned() {
        let mut t = SlotTable::default();
        let a = t.get_or_create(SlotKey::Local { base: 1, name: 2 });
        let b = t.get_or_create(SlotKey::Local { base: 1, name: 2 });
        assert_eq!(a, b);
        assert!(!SlotKey::Local { base: 1, name: 2 }.is_heap());
        assert!(!SlotKey::Capture { func: 3, name: 2 }.is_heap());
        assert!(SlotKey::Global { module: 0, name: 2 }.is_heap());
    }
}
