//! Texts that a query takes for regular expressions.
//!
//! A text is no operator, and in a pattern it still chooses what the query finds: with `.*` for
//! `code`, `{code: {$regex: code}}` and `{code: new RegExp(code, "i")}` match every document. So a
//! text keeps the NoSQL class where it goes into a pattern of a query: under a name the library
//! reads one from (`pattern_keys` of the sink), or into a call that makes one (`makes_pattern`).
//!
//! It loses the class there where the program escaped it, so that it matches itself alone: by a
//! function known to do so (`escapes_patterns`: `re.escape(code)`), or by a replacement of all the
//! characters with a meaning in a pattern ([`Replacements::gives_a_literal`]). What happens to an
//! escaped text afterwards may undo that (`escaped.replaceAll("\\", "")`), so an escape
//! counts only when the program does nothing else on the way from there to the pattern than hand
//! the text on, put other text around it and join it with others (`joins_texts`).

use hunterkai_ir::{EntryKey, StoreTarget, ValueKind};
use rustc_hash::FxHashSet;

use super::{Follow, Reached, Texts};
use crate::graph::{Edge, EdgeKind};
use crate::replacements::Replacements;
use crate::sinks::SinkSite;

/// The values that may choose what a pattern of a query matches.
#[derive(Debug, Default)]
pub(super) struct InPatterns {
    /// Those on a way to a pattern after which nothing rewrites them, and those before a step that
    /// does. An escape ends the first ways and not the second. None when no query has a pattern.
    ways: Option<(Reached, Reached)>,
    /// The steps that escape a text, from it to what they make of it.
    escapes: FxHashSet<(u32, u32)>,
    /// The patterns that a request may choose, and the objects that hold one.
    holders: FxHashSet<u32>,
}

impl InPatterns {
    /// Is there no pattern in any query?
    pub fn is_empty(&self) -> bool {
        self.ways.is_none()
    }

    /// The patterns and the objects that hold one, which a function may write it into.
    pub fn holders(&self) -> Vec<(u32, bool)> {
        self.holders.iter().map(|&n| (n, true)).collect()
    }

    /// Does a text that is this value choose what a pattern matches?
    pub fn holds(&self, n: u32) -> bool {
        let ways = self.ways.as_ref();
        ways.is_some_and(|(kept, rewritten)| kept.holds(n) || rewritten.holds(n))
    }

    /// The same for the text that a step makes.
    pub fn takes(&self, e: &Edge) -> bool {
        self.ways.as_ref().is_some_and(|(kept, rewritten)| {
            let escaped = self.escapes.contains(&(e.src, e.dst));
            rewritten.holds(e.dst) || kept.holds(e.dst) && !escaped
        })
    }
}

impl Texts<'_, '_, '_> {
    /// The values that go into a pattern of one of the queries. `of_request` holds the values that
    /// a request may lead to.
    pub(super) fn in_patterns(
        &self,
        in_query: &Reached,
        queries: &[&SinkSite<'_>],
        follow: Follow,
        of_request: &[bool],
    ) -> InPatterns {
        let mut pairs = self.patterns(in_query, queries);
        let starts: Vec<u32> = pairs.iter().map(|&(text, _)| text).collect();
        // What a pattern of the program's own text matches is the program's choice.
        pairs.retain(|&(text, _)| of_request.get(text as usize) != Some(&false));
        let holders: FxHashSet<u32> = pairs.into_iter().map(|(_, holder)| holder).collect();
        if starts.is_empty() {
            return InPatterns::default();
        }
        let uncut = FxHashSet::default();
        let anywhere = self.before(&starts, &uncut, follow);
        let mut replacements = Replacements::new(self.env, self.t, self.st, self.facts, self.calls);
        let into = |on_way: &Reached| -> Vec<Edge> {
            let edges = self.graph.edges.iter();
            edges
                .filter(|e| e.keep & self.class != 0 && on_way.holds(e.dst))
                .collect()
        };
        let mut escapes: FxHashSet<(u32, u32)> = FxHashSet::default();
        for e in into(&anywhere) {
            let escapes_it = match e.kind {
                EdgeKind::Sanitized { call } => self.escapes_by_row(call),
                EdgeKind::Propagator { call, .. } => replacements.gives_a_literal(call),
                _ => false,
            };
            if escapes_it {
                escapes.insert((e.src, e.dst));
            }
        }
        let kept = self.before(&starts, &escapes, follow);
        let rewrites = |e: &Edge| match e.kind {
            EdgeKind::Propagator { atom, .. } => {
                let row = self.graph.prop_atoms.get(atom as usize);
                !row.is_some_and(|a| a.makes_pattern || a.joins_texts || a.fills_template)
            }
            _ => false,
        };
        let rewritten: Vec<u32> = into(&kept)
            .iter()
            .filter(|e| rewrites(e) && !escapes.contains(&(e.src, e.dst)))
            .map(|e| e.src)
            .collect();
        let rewritten = self.before(&rewritten, &uncut, follow);
        InPatterns {
            ways: Some((kept, rewritten)),
            escapes,
            holders,
        }
    }

    /// The texts a query takes for a pattern, each with what holds it there: what stands under a
    /// name it reads one from with the object that has the name, and what a call makes one of with
    /// its result.
    fn patterns(&self, in_query: &Reached, queries: &[&SinkSite<'_>]) -> Vec<(u32, u32)> {
        let keys: FxHashSet<&str> = queries
            .iter()
            .flat_map(|s| s.atom.pattern_keys.iter().map(String::as_str))
            .collect();
        let makes = |e: &Edge| match e.kind {
            EdgeKind::Propagator { atom, .. } => {
                let row = self.graph.prop_atoms.get(atom as usize);
                row.is_some_and(|a| a.makes_pattern)
            }
            _ => false,
        };
        let mut out: Vec<(u32, u32)> = self
            .graph
            .edges
            .iter()
            .filter(|e| e.keep & self.class != 0 && in_query.holds(e.dst) && makes(e))
            .map(|e| (e.src, e.dst))
            .collect();
        if keys.is_empty() {
            return out;
        }
        let prog = self.env.prog;
        for g in 0..prog.fns.len() as u32 {
            let function = prog.func(g);
            for (v, value) in (0u32..).zip(&function.values) {
                let ValueKind::Container { entries, .. } = &value.kind else {
                    continue;
                };
                if !prog.node(g, v).is_some_and(|n| in_query.holds(n)) {
                    continue;
                }
                for e in entries {
                    if let Some(EntryKey::Name { name }) = &e.key
                        && keys.contains(name.as_str())
                    {
                        out.extend(prog.node(g, e.value).zip(prog.node(g, v)));
                    }
                }
            }
            for s in &function.stores {
                if let StoreTarget::Field { base, name } = &s.target
                    && keys.contains(name.as_str())
                    && let Some(b) = prog.node(g, *base)
                    && self.is_in_query(b, in_query)
                {
                    let holders = std::iter::once(b).chain(self.objects_of(b));
                    let text = prog.node(g, s.value);
                    out.extend(holders.filter_map(|holder| Some((text?, holder))));
                }
            }
        }
        out
    }

    /// True for a call whose every callee is known to escape the text it is given.
    pub(super) fn escapes_by_row(&self, gc: u32) -> bool {
        let prog = self.env.prog;
        let family = prog.call_fn.get(gc as usize);
        let family = family.and_then(|&g| prog.family_of_fn(g));
        let (Some(info), Some(family)) = (self.calls.get(gc as usize), family) else {
            return false;
        };
        let mut paths = info.callee_paths.iter().map(|&p| self.t.paths.get(p));
        info.targets.is_empty()
            && paths.len() > 0
            && paths.all(|path| {
                let rows = self.env.specs.sanitizers(family, path);
                rows.iter().any(|r| r.escapes_patterns)
            })
    }
}
