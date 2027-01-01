//! Interned API paths.
//!
//! An API path names a value by where it comes from (see `docs/engine-design.md`, section 3).
//! Paths are interned once and handled as [`PathId`]s. Building a path follows three rules:
//!
//! * a field read appends `.name` (a `.` inside the name becomes `_`, so a computed key never
//!   adds segments);
//! * a call appends `()` to the callee path;
//! * an element of a container (iteration, indexing with a computed key, unpacking) appends
//!   `.[]`.
//!
//! After each step the path is looked up in the spec-pack type rules; a match replaces it by
//! its canonical type. The table remembers which path each canonical type replaced, so the
//! witness can name the type rules a finding rests on.
//!
//! Ids are given in the order paths are first interned, and later stages break ties with them,
//! so the table never interns ahead of its callers. It remembers the paths it derived (`b.x`,
//! `b()` and `b.[]` from `b`): asking again gives the remembered id, and a derived path that
//! was too long is counted again, as building it again would count it. Apart from those
//! events, the table keeps each distinct path it left unbuilt once
//! ([`PathTable::too_long_paths`]), so that count does not depend on how often one was asked. A
//! derived path is built in one reused buffer, so looking up a path that is interned already
//! allocates nothing; only a path seen for the first time is copied into the table, whose texts
//! lie in one string.
//!
//! A spec lookup by path is a pure function of the path's text and the fixed spec packs, and
//! an interned path's text never changes, so a stage that asks the same question for many
//! values keeps the answers by id in a [`PathMemo`].

use hunterkai_core::LangFamily;
use hunterkai_specs::SpecSet;
use hunterkai_specs::pattern::PathPattern;
use smallvec::SmallVec;

use hashbrown::HashTable;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::bounds::{Bound, HitLog};
use crate::facts::{hash_of, reserve_next};

/// The paths a type rule gave a canonical type, for naming the rules behind it.
type Replaced = FxHashMap<PathId, (PathId, LangFamily)>;

/// Index into the [`PathTable`].
pub(crate) type PathId = u32;

/// The path of a value of unknown origin: `?`.
pub(crate) const UNKNOWN: PathId = 0;

/// [`PathTable::parent`] of a path not built by appending.
const NO_PREFIX: PathId = u32::MAX;

const NOT_COMPUTED: u32 = u32::MAX;
/// A remembered derivation whose path was longer than the bound.
const DERIVED_TOO_LONG: u32 = u32::MAX - 1;
const CANON_ROUNDS: usize = 4;
/// Most paths visited to name the type rules behind one path.
const MAX_TYPE_RULE_VISITS: usize = 64;

/// A type rule of one family, for naming the rule behind a canonical type.
struct TypeRuleRef {
    family: LangFamily,
    id: String,
    patterns: Vec<PathPattern>,
}

pub(crate) struct PathTable {
    /// The texts of the paths, one after the other in the order of their ids.
    text: String,
    /// Per path: where its text ends.
    ends: Vec<usize>,
    /// The paths by their text.
    by_text: HashTable<PathId>,
    /// For a canonical type: the path it replaced and the family of the lookup.
    canon_of: Replaced,
    /// For a path built by appending: its prefix ([`NO_PREFIX`] for another).
    parent: Vec<PathId>,
    canon_cache: [Vec<u32>; 2],
    max_bytes: usize,
    type_rules: Vec<TypeRuleRef>,
    /// Paths dropped for exceeding the length bound, each time one was asked for.
    pub too_long: u64,
    /// The distinct paths dropped for exceeding the length bound: the path each was built on
    /// and the text it would have appended.
    too_long_seen: FxHashSet<(PathId, Box<str>)>,
    /// `b()` by `b` ([`NOT_COMPUTED`] until asked, [`DERIVED_TOO_LONG`] when too long).
    call_of: Vec<u32>,
    /// `b.[]` by `b`, like `call_of`.
    element_of: Vec<u32>,
    /// `b.name` by `b` and the id of `name` in the caller's name table
    /// ([`PathTable::member_canonical`]).
    member_of: FxHashMap<(PathId, u32), Member>,
    /// Per path: whether it is `?` or built on it ([`PathTable::is_unknown_rooted`]).
    unknown_rooted: Vec<bool>,
    /// Where derived paths are built before they are looked up (see the module docs).
    buf: String,
}

/// A remembered `b.name`: the path ([`DERIVED_TOO_LONG`] when it was too long) and, per
/// family, its canonical form ([`NOT_COMPUTED`] until asked).
#[derive(Clone, Copy, Debug)]
struct Member {
    path: u32,
    canonical: [u32; 2],
}

/// The text of path `id` (see [`PathTable::text`]), if there is such a path.
#[inline]
fn text_of<'t>(text: &'t str, ends: &[usize], id: PathId) -> Option<&'t str> {
    let i = id as usize;
    let end = *ends.get(i)?;
    let start = i.checked_sub(1).map_or(0, |before| ends[before]);
    text.get(start..end)
}

fn fam_ix(f: LangFamily) -> usize {
    match f {
        LangFamily::Python => 0,
        LangFamily::Js => 1,
    }
}

impl PathTable {
    pub fn new(specs: &SpecSet, max_bytes: usize) -> PathTable {
        let mut type_rules = Vec::new();
        for pack in specs.packs() {
            for r in &pack.types {
                let patterns = r
                    .paths
                    .to_vec()
                    .iter()
                    .filter_map(|p| PathPattern::parse(p).ok())
                    .collect();
                type_rules.push(TypeRuleRef {
                    family: pack.family,
                    id: r.id.clone(),
                    patterns,
                });
            }
        }
        let mut t = PathTable {
            text: String::new(),
            ends: Vec::new(),
            by_text: HashTable::new(),
            canon_of: Replaced::default(),
            parent: Vec::new(),
            canon_cache: [Vec::new(), Vec::new()],
            max_bytes: max_bytes.max(8),
            type_rules,
            too_long: 0,
            too_long_seen: FxHashSet::default(),
            call_of: Vec::new(),
            element_of: Vec::new(),
            member_of: FxHashMap::default(),
            unknown_rooted: Vec::new(),
            buf: String::new(),
        };
        let q = t.intern("?");
        debug_assert_eq!(q, UNKNOWN);
        t
    }

    /// Intern a path string.
    pub fn intern(&mut self, s: &str) -> PathId {
        match self.find(s) {
            Some(id) => id,
            None => self.insert_new(s),
        }
    }

    /// The path with text `s`, if it is interned.
    fn find(&self, s: &str) -> Option<PathId> {
        self.by_text
            .find(hash_of(s), |&id| self.get(id) == s)
            .copied()
    }

    /// Add a path string that is not interned yet: the only place a path's text is copied.
    fn insert_new(&mut self, s: &str) -> PathId {
        let id = self.len() as PathId;
        reserve_next(&mut self.unknown_rooted, 1);
        self.unknown_rooted
            .push(s == "?" || s.starts_with("?.") || s.starts_with("?("));
        // As `reserve_next` does.
        if self.text.capacity() - self.text.len() < s.len() {
            let room = (self.text.len() / 8).max(4096);
            self.text.reserve_exact(room.max(s.len()));
        }
        self.text.push_str(s);
        reserve_next(&mut self.ends, 1);
        self.ends.push(self.text.len());
        reserve_next(&mut self.parent, 1);
        self.parent.push(NO_PREFIX);
        let (text, ends) = (&self.text, &self.ends);
        self.by_text.insert_unique(hash_of(s), id, |&id| {
            hash_of(text_of(text, ends, id).unwrap_or_default())
        });
        id
    }

    /// The distinct paths left unbuilt because they were longer than the bound, each counted
    /// once however often it was asked for (a remembered derivation answers again without
    /// building it).
    pub fn too_long_paths(&self) -> u64 {
        self.too_long_seen.len() as u64
    }

    /// Number of interned paths.
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn get(&self, id: PathId) -> &str {
        text_of(&self.text, &self.ends, id).unwrap_or("?")
    }

    /// True for `?` and every path built on it (and for an id that is not a path, which reads
    /// as `?`).
    pub fn is_unknown_rooted(&self, id: PathId) -> bool {
        self.unknown_rooted
            .get(id as usize)
            .copied()
            .unwrap_or(true)
    }

    /// Count a path over the length bound: once more in `too_long`, and once in the distinct
    /// paths left unbuilt, which the pair of its base and what it appends names.
    fn leave_unbuilt(&mut self, base: PathId, appended: &str) {
        self.too_long += 1;
        self.too_long_seen.insert((base, Box::from(appended)));
    }

    fn derived(&mut self, base: PathId, s: &str) -> Option<PathId> {
        if s.len() > self.max_bytes {
            // `s` is the base's text and what it appends.
            self.leave_unbuilt(base, s.get(self.get(base).len()..).unwrap_or(s));
            return None;
        }
        if let Some(id) = self.find(s) {
            return Some(id);
        }
        let id = self.insert_new(s);
        self.parent[id as usize] = base;
        Some(id)
    }

    /// [`PathTable::derived`] for the text of `base` followed by what `build` writes, built in
    /// the reused buffer. `extra` is the number of bytes `build` writes, so for a path over the
    /// length bound only what `build` writes is built, to count the path.
    fn derive_in_place(
        &mut self,
        base: PathId,
        extra: usize,
        build: impl FnOnce(&mut String),
    ) -> Option<PathId> {
        let base_len = self.get(base).len();
        let mut buf = std::mem::take(&mut self.buf);
        buf.clear();
        if base_len.saturating_add(extra) > self.max_bytes {
            build(&mut buf);
            debug_assert_eq!(buf.len(), extra);
            self.leave_unbuilt(base, &buf);
            self.buf = buf;
            return None;
        }
        buf.push_str(self.get(base));
        build(&mut buf);
        debug_assert_eq!(buf.len(), base_len + extra);
        let result = self.derived(base, &buf);
        self.buf = buf;
        result
    }

    /// A remembered derivation: the path, or `None` (counted again) when it was too long.
    fn recall(&mut self, memo: u32) -> Option<PathId> {
        if memo == DERIVED_TOO_LONG {
            self.too_long += 1;
            None
        } else {
            Some(memo)
        }
    }

    /// What to remember for a derivation's result.
    fn memo_of(result: Option<PathId>) -> u32 {
        result.unwrap_or(DERIVED_TOO_LONG)
    }

    /// The remembered derivation of `base` in `memo`, if any.
    fn remembered(memo: &[u32], base: PathId) -> Option<u32> {
        memo.get(base as usize)
            .copied()
            .filter(|&m| m != NOT_COMPUTED)
    }

    /// Remember a derivation of `base` (an interned path) in `memo`. Ids that collide with the
    /// markers are not remembered (they would need four billion paths).
    fn remember(memo: &mut Vec<u32>, paths: usize, base: PathId, result: Option<PathId>) {
        let value = Self::memo_of(result);
        if (base as usize) >= paths || result.is_some_and(|id| id >= DERIVED_TOO_LONG) {
            return;
        }
        if memo.len() <= base as usize {
            memo.resize(paths, NOT_COMPUTED);
        }
        memo[base as usize] = value;
    }

    /// `base.name`, not canonicalised. An empty name is written `_`, and a `.` inside the name
    /// becomes `_`: one byte for one byte, so the path's length is known before it is built.
    pub fn append(&mut self, base: PathId, name: &str) -> Option<PathId> {
        let extra = 1 + name.len().max(1);
        self.derive_in_place(base, extra, |buf| {
            buf.push('.');
            if name.is_empty() {
                buf.push('_');
                return;
            }
            let mut pieces = name.split('.');
            if let Some(first) = pieces.next() {
                buf.push_str(first);
            }
            for piece in pieces {
                buf.push('_');
                buf.push_str(piece);
            }
        })
    }

    fn remember_member(&mut self, base: PathId, name_id: u32, result: Option<PathId>) {
        if !result.is_some_and(|id| id >= DERIVED_TOO_LONG) {
            let m = Member {
                path: Self::memo_of(result),
                canonical: [NOT_COMPUTED; 2],
            };
            self.member_of.insert((base, name_id), m);
        }
    }

    /// `base.name` canonicalised for `fam`: [`PathTable::append`], then
    /// [`PathTable::canonical`] for a family, for a caller that has interned `name` as
    /// `name_id` in its own name table. Both are remembered by `(base, name_id)`: asking again
    /// gives the same path (and counts a path over the length bound again, as building it again
    /// would). `name` gives the name, asked only when the path is built for the first time.
    pub fn member_canonical<'n>(
        &mut self,
        specs: &SpecSet,
        fam: Option<LangFamily>,
        base: PathId,
        name_id: u32,
        name: impl FnOnce() -> &'n str,
    ) -> Option<PathId> {
        let path = match self.member_of.get(&(base, name_id)) {
            Some(&m) => {
                if let Some(f) = fam
                    && m.path != DERIVED_TOO_LONG
                    && m.canonical[fam_ix(f)] != NOT_COMPUTED
                {
                    return Some(m.canonical[fam_ix(f)]);
                }
                self.recall(m.path)?
            }
            None => {
                let result = self.append(base, name());
                self.remember_member(base, name_id, result);
                result?
            }
        };
        let Some(f) = fam else {
            return Some(path);
        };
        let c = self.canonical(specs, f, path);
        if let Some(m) = self.member_of.get_mut(&(base, name_id)) {
            m.canonical[fam_ix(f)] = c;
        }
        Some(c)
    }

    /// Forget the paths remembered by [`PathTable::member_canonical`] (its callers are done).
    /// The paths themselves stay interned.
    pub fn forget_named_derivations(&mut self) {
        self.member_of = FxHashMap::default();
    }

    /// `base()`, not canonicalised.
    pub fn call(&mut self, base: PathId) -> Option<PathId> {
        if let Some(memo) = Self::remembered(&self.call_of, base) {
            return self.recall(memo);
        }
        let result = self.derive_in_place(base, 2, |buf| buf.push_str("()"));
        Self::remember(&mut self.call_of, self.ends.len(), base, result);
        result
    }

    /// `base.[]`, not canonicalised.
    pub fn element(&mut self, base: PathId) -> Option<PathId> {
        if let Some(memo) = Self::remembered(&self.element_of, base) {
            return self.recall(memo);
        }
        let result = self.append(base, "[]");
        Self::remember(&mut self.element_of, self.ends.len(), base, result);
        result
    }

    /// Replace a path by its canonical type when a type rule names one.
    pub fn canonical(&mut self, specs: &SpecSet, fam: LangFamily, id: PathId) -> PathId {
        let fi = fam_ix(fam);
        if let Some(&c) = self.canon_cache[fi].get(id as usize)
            && c != NOT_COMPUTED
        {
            return c;
        }
        let mut cur = id;
        for _ in 0..CANON_ROUNDS {
            let next: &str = match specs.type_of(fam, self.get(cur)) {
                Some(t) if t != self.get(cur) => t,
                _ => break,
            };
            let nid = self.intern(next);
            self.canon_of.entry(nid).or_insert((cur, fam));
            cur = nid;
        }
        let cache = &mut self.canon_cache[fi];
        if cache.len() <= id as usize {
            cache.resize(id as usize + 1, NOT_COMPUTED);
        }
        cache[id as usize] = cur;
        cur
    }

    /// Ids of the type rules that produced this path or any path it was built from, in a
    /// stable order. The walk makes at most [`MAX_TYPE_RULE_VISITS`] visits; the bound is noted
    /// when a path was never visited, so that the rules behind it are left out. A walk that
    /// only comes back to paths it visited (a type whose own method returns that type) leaves
    /// nothing out.
    pub fn type_rules_behind(&self, hits: &HitLog, id: PathId) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut stack = vec![id];
        let mut visited: Vec<PathId> = Vec::new();
        while let Some(p) = stack.pop() {
            if visited.len() >= MAX_TYPE_RULE_VISITS {
                stack.push(p);
                if stack.iter().any(|q| !visited.contains(q)) {
                    hits.note(Bound::TypeRuleVisits, id);
                }
                break;
            }
            visited.push(p);
            if let Some((pre, fam)) = self.canon_of.get(&p) {
                let pre_s = self.get(*pre);
                if let Some(rule) = self
                    .type_rules
                    .iter()
                    .find(|r| r.family == *fam && r.patterns.iter().any(|pt| pt.matches(pre_s)))
                    && !out.contains(&rule.id)
                {
                    out.push(rule.id.clone());
                }
                stack.push(*pre);
            }
            if let Some(&prefix) = self.parent.get(p as usize)
                && prefix != NO_PREFIX
            {
                stack.push(prefix);
            }
        }
        out.sort();
        out
    }
}

/// The answers of a lookup by path for one stage, per family, remembered by [`PathId`].
///
/// Each answer is computed from the path's text on the first ask and given back on every later
/// ask. That is exact only for a lookup that is a pure function of the text (a spec lookup:
/// the packs never change during a scan). An answer that holds nothing (most of them) takes
/// no list of its own.
pub(crate) struct PathMemo<T> {
    /// Per family, per path id: [`NOT_COMPUTED`], [`NO_ANSWERS`] or the answers' index in
    /// `lists`.
    at: [Vec<u32>; 2],
    lists: Vec<SmallVec<[T; 2]>>,
    /// The answers of the last ask that could not be remembered.
    spare: SmallVec<[T; 2]>,
}

/// A remembered empty answer in [`PathMemo`].
const NO_ANSWERS: u32 = u32::MAX - 1;

impl<T: Copy> PathMemo<T> {
    pub fn new() -> PathMemo<T> {
        PathMemo {
            at: [Vec::new(), Vec::new()],
            lists: Vec::new(),
            spare: SmallVec::new(),
        }
    }

    /// The answers for path `id` of family `fam`: remembered, or computed by `lookup` from the
    /// path's text and remembered. An id that is not a path of `paths` is looked up as `?`
    /// and not remembered.
    pub fn get<I>(
        &mut self,
        paths: &PathTable,
        fam: LangFamily,
        id: PathId,
        lookup: impl FnOnce(&str) -> I,
    ) -> &[T]
    where
        I: IntoIterator<Item = T>,
    {
        let fi = fam_ix(fam);
        let i = id as usize;
        let known = self.at[fi].get(i).copied().unwrap_or(NOT_COMPUTED);
        if known == NO_ANSWERS {
            return &[];
        }
        if known != NOT_COMPUTED {
            return self.lists.get(known as usize).map_or(&[], |l| l.as_slice());
        }
        let found: SmallVec<[T; 2]> = lookup(paths.get(id)).into_iter().collect();
        let slot = self.lists.len();
        let rememberable = i < paths.len() && (found.is_empty() || slot < NO_ANSWERS as usize);
        if !rememberable {
            self.spare = found;
            return &self.spare;
        }
        if self.at[fi].len() <= i {
            self.at[fi].resize(paths.len(), NOT_COMPUTED);
        }
        if found.is_empty() {
            self.at[fi][i] = NO_ANSWERS;
            return &[];
        }
        self.at[fi][i] = slot as u32;
        self.lists.push(found);
        self.lists.last().map_or(&[], |l| l.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn specs() -> SpecSet {
        let yaml = r#"
pack: t
family: python
version: 1
types:
  - id: t.conn
    path: db.connect()
    type: db.Conn
  - id: t.cur
    path: db.Conn.cursor()
    type: db.Cursor
"#;
        SpecSet::new(vec![hunterkai_specs::parse_pack("t.yaml", yaml).unwrap()]).unwrap()
    }

    #[test]
    fn builds_and_canonicalises() {
        let s = specs();
        let mut t = PathTable::new(&s, 512);
        let db = t.intern("db");
        let f = t.append(db, "connect").unwrap();
        let c = t.call(f).unwrap();
        assert_eq!(t.get(c), "db.connect()");
        let conn = t.canonical(&s, LangFamily::Python, c);
        assert_eq!(t.get(conn), "db.Conn");
        let cur_f = t.append(conn, "cursor").unwrap();
        let cur_c = t.call(cur_f).unwrap();
        let cur = t.canonical(&s, LangFamily::Python, cur_c);
        assert_eq!(t.get(cur), "db.Cursor");
        let ex = t.append(cur, "execute").unwrap();
        assert_eq!(t.get(ex), "db.Cursor.execute");
        let hits = HitLog::default();
        assert_eq!(t.type_rules_behind(&hits, ex), vec!["t.conn", "t.cur"]);
        assert!(hits.take().is_empty());
        assert_eq!(t.canonical(&s, LangFamily::Js, c), c);
    }

    #[test]
    fn paths_keep_their_text_and_id_as_the_table_grows() {
        let mut t = PathTable::new(&specs(), 64);
        // More paths than the first room, of many lengths, letters of several bytes among them.
        let name = |i: usize| format!("{}é.{i}", "x".repeat(i % 40));
        let ids: Vec<PathId> = (0..3000).map(|i| t.intern(&name(i))).collect();
        assert_eq!(t.len(), 3001);
        for (i, &id) in ids.iter().enumerate() {
            assert_eq!(id as usize, i + 1);
            assert_eq!(t.get(id), name(i));
            assert_eq!(t.intern(&name(i)), id);
        }
        assert_eq!(t.get(UNKNOWN), "?");
        assert_eq!((t.get(3001), t.get(PathId::MAX)), ("?", "?"));
        let empty = t.intern("");
        assert_eq!(t.intern(""), empty);
        assert_eq!(t.get(empty), "");
    }

    #[test]
    fn a_path_built_from_more_paths_than_one_look_visits_notes_the_bound() {
        let s = specs();
        let mut t = PathTable::new(&s, 512);
        let hits = HitLog::default();
        let db = t.intern("db");
        let f = t.append(db, "connect").unwrap();
        let c = t.call(f).unwrap();
        let mut path = t.canonical(&s, LangFamily::Python, c);
        for _ in 0..8 {
            path = t.append(path, "x").unwrap();
        }
        assert_eq!(t.type_rules_behind(&hits, path), vec!["t.conn"]);
        assert!(hits.take().is_empty());
        for _ in 0..MAX_TYPE_RULE_VISITS {
            path = t.append(path, "x").unwrap();
        }
        // The rule lies past the paths one look visits: it is left out, and the bound says so.
        assert!(t.type_rules_behind(&hits, path).is_empty());
        assert_eq!(hits.take().finish(), vec![(Bound::TypeRuleVisits, 1)]);
    }

    #[test]
    fn a_type_its_own_method_returns_leaves_no_rule_out() {
        // `orm.Query.filter()` is an `orm.Query`, whose path is built from it in turn: the walk
        // comes back to the same few paths until its visits run out, with every rule found.
        let yaml = r#"
pack: t
family: python
version: 1
types:
  - id: t.filter
    path: orm.Query.filter()
    type: orm.Query
"#;
        let s = SpecSet::new(vec![hunterkai_specs::parse_pack("t.yaml", yaml).unwrap()]).unwrap();
        let mut t = PathTable::new(&s, 512);
        let query = t.intern("orm.Query");
        let f = t.append(query, "filter").unwrap();
        let c = t.call(f).unwrap();
        assert_eq!(t.canonical(&s, LangFamily::Python, c), query);
        let hits = HitLog::default();
        assert_eq!(t.type_rules_behind(&hits, query), vec!["t.filter"]);
        assert!(hits.take().is_empty());
    }

    #[test]
    fn remembered_derivations_match_derivations_made_again() {
        // Two tables get the same questions in the same order: one remembers what it derived,
        // the other builds every path string again. They intern the same paths in the same
        // order (so the same ids), count the same too-long paths and keep the same prefixes.
        let s = specs();
        let mut remembered = PathTable::new(&s, 24);
        let mut again = PathTable::new(&s, 24);
        let names = ["connect", "cursor", "x.y", "", "a_rather_long_member_name"];
        let mut seed: u64 = 11;
        for _ in 0..2000 {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let pick = (seed >> 33) as usize;
            let base = (pick % remembered.len()) as PathId;
            let (r, a) = match pick % 3 {
                0 => {
                    let k = (pick / 3) % names.len();
                    let fam =
                        [None, Some(LangFamily::Python), Some(LangFamily::Js)][(pick / 7) % 3];
                    let r = remembered.member_canonical(&s, fam, base, k as u32, || names[k]);
                    let a = again
                        .append(base, names[k])
                        .map(|p| fam.map_or(p, |f| again.canonical(&s, f, p)));
                    (r, a)
                }
                1 => {
                    let text = format!("{}()", again.get(base));
                    (remembered.call(base), again.derived(base, &text))
                }
                _ => (remembered.element(base), again.append(base, "[]")),
            };
            assert_eq!(r, a);
            assert_eq!(remembered.len(), again.len());
            assert_eq!(remembered.too_long, again.too_long);
            assert_eq!(remembered.too_long_paths(), again.too_long_paths());
            if let Some(p) = r {
                let (cr, ca) = (
                    remembered.canonical(&s, LangFamily::Python, p),
                    again.canonical(&s, LangFamily::Python, p),
                );
                assert_eq!(cr, ca);
                assert_eq!(remembered.parent[p as usize], again.parent[p as usize]);
            }
        }
        assert!(
            remembered.too_long > 0,
            "the length bound was reached on the way"
        );
        assert!(remembered.len() > 50);
        assert!(!remembered.member_of.contains_key(&(UNKNOWN, 999)));
    }

    #[test]
    fn a_path_too_long_counts_once_however_often_it_is_asked_for() {
        let s = specs();
        let mut t = PathTable::new(&s, 12);
        let a = t.intern("a_long_base");
        let names = ["first", "second"];
        for round in 0..3u32 {
            for (k, &name) in names.iter().enumerate() {
                // Remembered by name id, then built again once the names are forgotten.
                assert!(t.member_canonical(&s, None, a, k as u32, || name).is_none());
                assert!(t.append(a, name).is_none());
            }
            assert!(t.call(a).is_none());
            assert!(t.element(a).is_none());
            if round == 1 {
                t.forget_named_derivations();
            }
        }
        // Every ask counts an event; the paths themselves are four: `.first`, `.second`, `()`
        // and `.[]` on the one base.
        assert_eq!(t.too_long, 3 * 6);
        assert_eq!(t.too_long_paths(), 4);
    }

    #[test]
    fn dots_in_names_and_length_bound() {
        let s = specs();
        let mut t = PathTable::new(&s, 16);
        let a = t.intern("a");
        let b = t.append(a, "x.y").unwrap();
        assert_eq!(t.get(b), "a.x_y");
        assert!(t.append(b, "a_very_long_segment").is_none());
        assert_eq!(t.too_long, 1);
        assert_eq!(t.too_long_paths(), 1);
        let strip = t.append(UNKNOWN, "strip").unwrap();
        assert!(t.is_unknown_rooted(strip));
        assert!(!t.is_unknown_rooted(b));
    }

    /// The path text `append` and `call` stand for, written out the plain way.
    fn written_out(t: &PathTable, base: PathId, name: Option<&str>) -> String {
        match name {
            Some("") => format!("{}._", t.get(base)),
            Some(name) => format!("{}.{}", t.get(base), name.replace('.', "_")),
            None => format!("{}()", t.get(base)),
        }
    }

    #[test]
    fn paths_built_in_place_equal_paths_written_out() {
        // One table builds paths in its buffer, the other is handed the written-out text. They
        // must intern the same paths in the same order, with the same prefixes, and count the
        // same paths over the length bound (also paths that end exactly at it).
        let s = specs();
        let mut in_place = PathTable::new(&s, 20);
        let mut written = PathTable::new(&s, 20);
        let names = [
            "x",
            "",
            "a.b",
            "..",
            "é.ü",
            "[]",
            "seven77",
            "a_long_member_name",
            ".",
        ];
        let mut seed: u64 = 5;
        for _ in 0..3000 {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let pick = (seed >> 33) as usize;
            let base = (pick % in_place.len()) as PathId;
            let name = (!pick.is_multiple_of(4)).then(|| names[(pick / 4) % names.len()]);
            let text = written_out(&written, base, name);
            let built = match name {
                Some(name) => in_place.append(base, name),
                None => in_place.call(base),
            };
            assert_eq!(built, written.derived(base, &text), "{text}");
            if let Some(p) = built {
                assert_eq!(in_place.get(p), text);
                assert_eq!(in_place.parent[p as usize], written.parent[p as usize]);
            }
            assert_eq!(in_place.len(), written.len());
            assert_eq!(in_place.too_long, written.too_long);
        }
        assert!(in_place.too_long > 0);
        assert!(in_place.len() > 100);
        let exact = in_place.intern("a.b.c.d.e.f.g.h.ijk");
        assert_eq!(in_place.get(exact).len(), 19);
        assert!(in_place.append(exact, "").is_none(), "20 bytes plus one");
        let exact = in_place.intern("a.b.c.d.e.f.g.h.ij");
        let called = in_place.call(exact).unwrap();
        assert_eq!(
            in_place.get(called),
            "a.b.c.d.e.f.g.h.ij()",
            "exactly 20 bytes"
        );
    }

    #[test]
    fn memo_gives_each_answer_of_the_lookup_once() {
        let s = specs();
        let mut t = PathTable::new(&s, 64);
        let ids: Vec<PathId> = ["a.x", "a.yy", "b", "a.zzz"]
            .iter()
            .map(|p| t.intern(p))
            .collect();
        // Answers: the byte lengths of the path's segments that start with `a`, or nothing.
        let lookup = |text: &str| -> Vec<usize> {
            if text.starts_with('a') {
                text.split('.').map(str::len).collect()
            } else {
                Vec::new()
            }
        };
        let mut memo: PathMemo<usize> = PathMemo::new();
        let mut asked = 0;
        for pass in 0..3 {
            for &id in &ids {
                for fam in [LangFamily::Python, LangFamily::Js] {
                    let got = memo
                        .get(&t, fam, id, |text| {
                            asked += 1;
                            lookup(text)
                        })
                        .to_vec();
                    assert_eq!(got, lookup(t.get(id)), "pass {pass}");
                }
            }
        }
        assert_eq!(asked, ids.len() * 2, "one lookup per path and family");
        assert_eq!(memo.lists.len(), 6, "empty answers take no list");
        // A path interned after the memo was sized is remembered too.
        let late = t.intern("a.late");
        assert_eq!(memo.get(&t, LangFamily::Js, late, lookup), &[1, 4]);
        assert_eq!(memo.get(&t, LangFamily::Js, late, |_| vec![9]), &[1, 4]);
        // An id that is not a path reads as `?` and is never remembered.
        let missing = t.len() as PathId + 10;
        assert_eq!(
            memo.get(&t, LangFamily::Js, missing, |p| vec![p.len()]),
            &[1]
        );
        assert_eq!(
            memo.get(&t, LangFamily::Js, missing, |p| vec![p.len() + 1]),
            &[2]
        );
    }
}
