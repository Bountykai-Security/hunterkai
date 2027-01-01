//! Texts: values of which no part is an object.
//!
//! An operator of a NoSQL query is an object (`{"$ne": null}`), so a value injects one only where
//! the program expects a text and gets an object. A JSON body can hold one. A header, the address
//! of a request, a parameter of its route and a value a framework checked against the declared
//! type `str` cannot, and neither can a text the program builds itself (`"/rooms/" + id`, a
//! template literal, an f-string, `name.trim()`). Such a value carries the NoSQL class only when
//! the code can still make an object of it, or a name inside one, on a way to a query:
//!
//! * a call a propagator says parses it (`JSON.parse(req.get("X-Filter"))`, `parses` in the spec
//!   packs);
//! * a name of the query that a request chooses, for the text or by it (`{[field]: value}`,
//!   `filter[field] = value`), since `$where` is a name too;
//! * a name of the query under which a text does harm as it is (`text_keys` of the sink:
//!   `$function`, `$group`), written there or passed to where the name is computed
//!   (`by("$where", text)`), or a sink that runs the text (`position: code`).
//!
//! An object of texts whose names the client chose (`request.args`) is a text where it is read by
//! a name. As a whole it is not one: `find(request.args)` takes its names for operators.
//!
//! **How it is decided** ([`settle`]). Which values are texts comes from the sources (`texts` and
//! `named_texts` in the spec packs), from the declared types a library checks, from the
//! propagators and from the program. Two walks over the graph, against its edges, find the values
//! a query may hold and those that may be parsed on the way there. They follow every edge in every
//! calling context, and what a function writes into its arguments back to the caller, so they
//! reach at least what the taint does: a text outside of them is in no query as an object. There
//! the source, or the edge that makes the text, loses the class before anything is propagated
//! ([`Settled::is_closed`]). Everywhere else the flow stays what it was, with one exception: where
//! only a call without a model may make the object, nobody can say whether it does, and the
//! findings are Plausible and name that condition ([`Settled::is_open`]).
//!
//! A sink that asks for one name in a query (`$where`) also matches an argument that may hold the
//! name only as a whole. A closed text is under no such name either. A step may take the NoSQL
//! class from a value and leave the class of such a sink, so the walk from what is parsed follows
//! the steps of both.
//!
//! A text that is no object may still choose what a pattern of the query matches: see
//! [`patterns`]. It keeps the class then, and its findings stay what they were. The same text may
//! go into another query that has no pattern: what can reach the arguments of each query, whether
//! an object, a pattern or such texts alone, tells the two apart ([`Settled::does_in`]).
//!
//! Nothing is walked in a scan without a NoSQL sink.

mod patterns;

use hunterkai_core::atoms::SinkPosition;
use hunterkai_core::record::StepKind;
use hunterkai_core::{ClassMask, EdgeTier, VulnClass};
use hunterkai_ir::{Const, EntryKey, StoreTarget, StrPart, ValueKind};
use hunterkai_specs::PropagatorAtom;
use hunterkai_specs::pattern::PathPattern;
use rustc_hash::{FxHashMap, FxHashSet};

use self::patterns::InPatterns;
use crate::bind::{Static, TargetKind};
use crate::calls::{CallInfo, port_nodes, receiver_port};
use crate::facts::{Ent, NodeFacts};
use crate::graph::{Edge, EdgeKind, Graph};
use crate::paths::PathId;
use crate::resolve::{Env, Tables};
use crate::sinks::SinkSite;
use crate::sources::SourceFact;

/// What the value of a source is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Holds {
    /// It may be an object.
    #[default]
    Anything,
    /// A text, or a list or an object of texts whose names the program chose.
    Text,
    /// An object of texts whose names the client chose.
    NamedTexts,
}

impl Holds {
    /// What the row of a source says about one of its paths or fields.
    pub fn of(text: bool, named_texts: bool) -> Holds {
        match (text, named_texts) {
            (true, _) => Holds::Text,
            (false, true) => Holds::NamedTexts,
            (false, false) => Holds::Anything,
        }
    }
}

/// What must hold for an open text to do harm, written to follow "only if".
pub(crate) const PARSED_ELSEWHERE: &str =
    "a call without a model makes an object or a pattern of the text";

/// What the values of a request can do in a query, the least first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Does {
    /// They are texts that stay texts.
    NoHarm,
    /// They are texts, and a call without a model may make an object of one, or bring an object or
    /// a pattern of another place.
    HarmIfParsed,
    /// An object may be among them, or a pattern made of a text.
    Harm,
}

/// The texts of a scan that may reach a query, by their nodes.
#[derive(Debug, Default)]
pub(crate) struct Settled {
    /// Nothing on the way to a query makes an object of them.
    closed: FxHashSet<u32>,
    /// Only a call without a model may.
    open: FxHashSet<u32>,
    /// The values that choose what a pattern of a query matches.
    in_patterns: InPatterns,
    /// The texts that keep the class for a pattern of some query.
    kept: FxHashSet<u32>,
    /// What may stand in the arguments of the queries beside such texts: what the patterns do
    /// there, or what a call without a model makes of a text, and what the objects do that come
    /// with a request.
    beside: FxHashMap<u32, (Does, Does)>,
}

impl Settled {
    /// True when a path over these values passes a text that stays one.
    pub fn is_closed(&self, mut path: impl Iterator<Item = u32>) -> bool {
        !self.closed.is_empty() && path.any(|n| self.closed.contains(&n))
    }

    /// Does this value, as a text, choose what a pattern of a query matches?
    pub fn chooses_matches(&self, n: u32) -> bool {
        self.in_patterns.holds(n)
    }

    /// What the value of source `source` that comes over `path` does in the query with these
    /// arguments. Nothing but a text comes from a source that is one, so the objects of other
    /// sources are not its harm.
    pub fn does_in(
        &self,
        arguments: impl Iterator<Item = u32>,
        source: u32,
        mut path: impl Iterator<Item = u32>,
    ) -> Does {
        if self.kept.is_empty() || !path.any(|n| self.kept.contains(&n)) {
            return Does::Harm;
        }
        let of_text = self.kept.contains(&source);
        let here = arguments.map(|n| match self.beside.get(&n) {
            Some(&(patterns, objects)) if !of_text => patterns.max(objects),
            Some(&(patterns, _)) => patterns,
            None => Does::Harm,
        });
        here.max().unwrap_or(Does::NoHarm)
    }

    /// True when a path over these values, with the tiers of their steps, passes a text of which
    /// only a call without a model may make an object, and passes no such call.
    pub fn is_open(&self, path: impl Iterator<Item = (u32, EdgeTier)>) -> bool {
        if self.open.is_empty() {
            return false;
        }
        let mut open = false;
        for (n, tier) in path {
            if self.open.contains(&n) {
                open = true;
            } else if tier == EdgeTier::Unknown {
                return false;
            }
        }
        open
    }
}

/// True when one of a row's patterns matches an API path.
pub(crate) fn names_path(patterns: &[String], path: &str) -> bool {
    patterns
        .iter()
        .filter_map(|p| PathPattern::parse(p).ok())
        .any(|p| p.matches(path))
}

/// Which edges a walk follows.
#[derive(Clone, Copy)]
struct Follow {
    /// Those that let one of these classes through.
    classes: u64,
    /// Those of calls without a model too.
    unmodelled: bool,
}

/// The values a walk against the edges reached.
#[derive(Debug)]
struct Reached {
    values: Vec<bool>,
    /// Parameters reached only for what their function writes into them.
    written: FxHashSet<u32>,
}

impl Reached {
    fn holds(&self, n: u32) -> bool {
        self.values.get(n as usize).copied().unwrap_or(false) || self.written.contains(&n)
    }
}

/// Whose choice a name in a query is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Name {
    /// The program's own, and none under which a text does harm, as far as the scan shows.
    Own,
    /// A call without a model may have it from a request.
    Unknown,
    /// A request chooses it, or a text does harm under it.
    Chosen,
}

/// What the walks and the edges are judged by.
struct Texts<'c, 'g, 's> {
    env: &'c Env<'s, 'c>,
    t: &'c Tables,
    st: &'c Static,
    facts: &'c NodeFacts,
    calls: &'c [CallInfo<'s>],
    graph: &'c Graph<'g>,
    class: u64,
    /// Per propagator atom of the graph: the patterns of its `texts` and `parses`.
    patterns: Vec<(Vec<PathPattern>, Vec<PathPattern>)>,
    /// Whether a path is one of them, asked once per path and atom.
    named: FxHashMap<(u32, PathId), (bool, bool)>,
    /// What the containers read so far hold: by container and value, the strongest name the
    /// value stands for or stands under.
    entries: FxHashMap<(u32, u32), Name>,
    /// The containers read so far.
    read: FxHashSet<u32>,
    /// The reads of a name under which the result of a library call holds a text
    /// ([`Texts::text_fields`]): pairs of the object and the read.
    text_fields: FxHashSet<(u32, u32)>,
}

/// Take the NoSQL class from the texts of which no query gets an object (see the module docs).
#[allow(clippy::too_many_arguments)]
pub(crate) fn settle(
    env: &Env<'_, '_>,
    t: &Tables,
    st: &Static,
    facts: &NodeFacts,
    calls: &[CallInfo<'_>],
    sites: &[SinkSite<'_>],
    graph: &mut Graph<'_>,
    sources: &mut [SourceFact],
) {
    let class = ClassMask::EMPTY.with(VulnClass::NosqlInjection).0;
    let queries: Vec<&SinkSite<'_>> = sites
        .iter()
        .filter(|s| s.atom.class == VulnClass::NosqlInjection)
        .collect();
    if queries.is_empty() {
        return;
    }
    let mut starts: Vec<u32> = Vec::new();
    let mut keys: FxHashSet<&str> = FxHashSet::default();
    for s in &queries {
        starts.extend(&s.dangerous);
        starts.extend(s.spreads.iter().flat_map(|spread| &spread.later));
        keys.extend(s.atom.text_keys.iter().map(String::as_str));
    }
    let compiled = |list: &[String]| -> Vec<PathPattern> {
        list.iter()
            .filter_map(|p| PathPattern::parse(p).ok())
            .collect()
    };
    let patterns = graph
        .prop_atoms
        .iter()
        .map(|a| (compiled(&a.texts), compiled(&a.parses)))
        .collect();
    let mut texts = Texts {
        env,
        t,
        st,
        facts,
        calls,
        graph,
        class,
        patterns,
        named: FxHashMap::default(),
        entries: FxHashMap::default(),
        read: FxHashSet::default(),
        text_fields: FxHashSet::default(),
    };
    texts.text_fields = texts.text_fields();
    let uncut = FxHashSet::default();
    let every = Follow {
        classes: class,
        unmodelled: true,
    };
    let in_query = texts.before(&starts, &uncut, every);
    let mut choosing: Vec<(u32, bool)> = sources.iter().map(|s| (s.node, false)).collect();
    let mut names = keys.clone();
    let pattern_keys = queries.iter().flat_map(|s| &s.atom.pattern_keys);
    names.extend(pattern_keys.map(String::as_str));
    choosing.extend(
        texts
            .dangerous_names(&names)
            .into_iter()
            .map(|n| (n, false)),
    );
    let chosen = [false, true].map(|unmodelled| texts.after(&choosing, &uncut, unmodelled));
    let (mut made, mut maybe_made) = texts.made_objects(&in_query, &keys, &chosen);
    let run = |s: &&&SinkSite<'_>| s.atom.position == Some(SinkPosition::Code);
    made.extend(queries.iter().filter(run).flat_map(|s| &s.dangerous));
    // A finding of a sink that asks for one of the names is dropped by a closed text as well.
    let classes = sites
        .iter()
        .filter(|s| s.atom.field.as_deref().is_some_and(|f| keys.contains(f)))
        .fold(class, |all, s| all | s.atom.class.bit());
    let modelled = Follow {
        classes,
        unmodelled: false,
    };
    let parsed = texts.before(&made, &uncut, modelled);
    let in_patterns = texts.in_patterns(&in_query, &queries, modelled, &chosen[1]);
    // A call without a model may also stand before the one that parses.
    maybe_made.extend(made);
    let maybe_parsed = texts.before(&maybe_made, &uncut, Follow { classes, ..every });
    let of_named_texts = sources.iter().filter(|s| s.holds == Holds::NamedTexts);
    let by_name = texts.reads_by_name(of_named_texts.map(|s| s.node).collect());
    let whole = if by_name.is_empty() {
        None
    } else {
        Some(texts.before(&starts, &by_name, every))
    };
    let mut built: Vec<usize> = Vec::new();
    for (i, e) in texts.graph.edges.iter().enumerate() {
        if e.keep & class != 0 && !parsed.holds(e.dst) && texts.makes_text(&e) {
            built.push(i);
        }
    }
    let is_text = |s: &SourceFact| {
        let text = match s.holds {
            Holds::Anything => false,
            Holds::Text => true,
            Holds::NamedTexts => whole.as_ref().is_some_and(|w| !w.holds(s.node)),
        };
        text && !parsed.holds(s.node)
    };
    let mut settled = Settled::default();
    if !in_patterns.is_empty() {
        let built: Vec<Edge> = built
            .iter()
            .filter_map(|&i| texts.graph.edges.get(i))
            .collect();
        let mut objects: Vec<(u32, bool)> = Vec::new();
        let mut open: Vec<(u32, bool)> = Vec::new();
        for s in sources.iter().filter(|s| s.classes & class != 0) {
            if !is_text(s) {
                objects.push((s.node, false));
            } else if maybe_parsed.holds(s.node) {
                open.push((s.node, false));
            }
        }
        let made = built.iter().map(|e| e.dst);
        open.extend(made.filter(|&n| maybe_parsed.holds(n)).map(|n| (n, false)));
        let into_texts = built.iter().map(|e| (e.src, e.dst)).collect();
        let holders = in_patterns.holders();
        open.extend(&holders);
        // A call without a model may hand on a pattern or an object, or give something else.
        let patterns = [
            texts.after(&holders, &into_texts, false),
            texts.after(&open, &into_texts, true),
        ];
        let objects = [false, true].map(|more| texts.after(&objects, &into_texts, more));
        let does = |walks: &[Vec<bool>; 2], n: u32| {
            let reached = |w: &Vec<bool>| w.get(n as usize) != Some(&false);
            match (reached(&walks[0]), reached(&walks[1])) {
                (true, _) => Does::Harm,
                (false, true) => Does::HarmIfParsed,
                (false, false) => Does::NoHarm,
            }
        };
        let arguments = starts.iter();
        settled.beside = arguments
            .map(|&n| (n, (does(&patterns, n), does(&objects, n))))
            .collect();
    }
    let mut opened = false;
    for i in built {
        let Some(e) = graph.edges.get(i) else {
            continue;
        };
        if in_patterns.takes(&e) {
            // It is no object under any name, and does harm as it is.
            settled.kept.insert(e.dst);
            if !maybe_parsed.holds(e.dst) {
                settled.closed.insert(e.dst);
            }
            continue;
        }
        graph.edges.set_keep(i, e.keep & !class);
        if maybe_parsed.holds(e.dst) {
            // The way through the text is weaker than one around it.
            graph.edges.push(Edge {
                keep: class,
                tier: EdgeTier::Unknown,
                ..e
            });
            opened = true;
            settled.open.insert(e.dst);
        } else {
            settled.closed.insert(e.dst);
        }
    }
    if opened {
        graph.finish();
    }
    let mut of_objects: Vec<u32> = Vec::new();
    for s in sources {
        if !is_text(s) {
            if s.classes & class != 0 {
                of_objects.push(s.node);
            }
            continue;
        }
        if in_patterns.holds(s.node) {
            settled.kept.insert(s.node);
            if !maybe_parsed.holds(s.node) {
                settled.closed.insert(s.node);
            }
        } else if maybe_parsed.holds(s.node) {
            settled.open.insert(s.node);
        } else {
            s.classes &= !class;
            settled.closed.insert(s.node);
        }
    }
    // Two rows may name one value, which is then what the wider of them says.
    for n in of_objects {
        settled.kept.remove(&n);
        settled.closed.remove(&n);
        settled.open.remove(&n);
    }
    settled.in_patterns = in_patterns;
    graph.texts = settled;
}

/// True for the edges of a call without a model: into its result, and into what it calls back.
fn without_model(e: &Edge) -> bool {
    match e.kind {
        EdgeKind::Unknown { .. } => true,
        EdgeKind::CallbackArg { .. } | EdgeKind::CallbackRet { .. } => e.tier == EdgeTier::Unknown,
        _ => false,
    }
}

impl Texts<'_, '_, '_> {
    /// The values that `starts` may hold, those included, over the edges `follow` names but the
    /// ones from a value to a read of it in `cut` (pairs of the two).
    fn before(&self, starts: &[u32], cut: &FxHashSet<(u32, u32)>, follow: Follow) -> Reached {
        let mut out = Reached {
            values: vec![false; self.graph.n_nodes as usize],
            written: FxHashSet::default(),
        };
        let mut work: Vec<(u32, bool)> = Vec::new();
        let reach = |out: &mut Reached, work: &mut Vec<(u32, bool)>, n: u32| {
            if let Some(seen) = out.values.get_mut(n as usize)
                && !*seen
            {
                *seen = true;
                work.push((n, false));
            }
        };
        for &n in starts {
            reach(&mut out, &mut work, n);
        }
        while let Some((n, contents)) = work.pop() {
            for (_, e) in self.graph.in_edges(n) {
                let passed = matches!(e.kind, EdgeKind::Arg { .. } | EdgeKind::CallbackArg { .. });
                if e.keep & follow.classes == 0
                    || (contents && passed)
                    || (!follow.unmodelled && without_model(&e))
                    || cut.contains(&(e.src, e.dst))
                {
                    continue;
                }
                reach(&mut out, &mut work, e.src);
            }
            // A function may write into an argument, and a constructor writes into the object it
            // makes: what it writes is on no edge back to the caller yet.
            for e in self.graph.out_edges(n) {
                if matches!(e.kind, EdgeKind::Arg { .. }) && out.written.insert(e.dst) {
                    work.push((e.dst, true));
                }
            }
            for p in self.built_by(n) {
                if out.written.insert(p) {
                    work.push((p, true));
                }
            }
        }
        out
    }

    /// The values that `starts` lead to, those included, whatever the class: the walk of
    /// [`Texts::before`] the other way round. A start may be an object that a function writes into
    /// (`true`). Without `unmodelled`, not through calls without a model.
    fn after(
        &self,
        starts: &[(u32, bool)],
        cut: &FxHashSet<(u32, u32)>,
        unmodelled: bool,
    ) -> Vec<bool> {
        let n_nodes = self.graph.n_nodes as usize;
        // What a value leads to, and what a function writes into an argument.
        let mut seen = [vec![false; n_nodes], vec![false; n_nodes]];
        let mut work: Vec<(u32, bool)> = Vec::new();
        let reach = |seen: &mut [Vec<bool>; 2], work: &mut Vec<(u32, bool)>, n: u32, written| {
            if let Some(s) = seen[usize::from(written)].get_mut(n as usize)
                && !*s
            {
                *s = true;
                work.push((n, written));
            }
        };
        for &(n, written) in starts {
            reach(&mut seen, &mut work, n, false);
            if written {
                reach(&mut seen, &mut work, n, true);
            }
        }
        while let Some((n, written)) = work.pop() {
            if written {
                for (_, e) in self.graph.in_edges(n) {
                    if matches!(e.kind, EdgeKind::Arg { .. }) {
                        reach(&mut seen, &mut work, e.src, false);
                        reach(&mut seen, &mut work, e.src, true);
                    }
                }
                continue;
            }
            for e in self.graph.out_edges(n) {
                if (!unmodelled && without_model(&e)) || cut.contains(&(e.src, e.dst)) {
                    continue;
                }
                reach(&mut seen, &mut work, e.dst, false);
                if !matches!(e.kind, EdgeKind::Arg { .. } | EdgeKind::CallbackArg { .. }) {
                    reach(&mut seen, &mut work, e.dst, true);
                }
            }
        }
        let [mut out, written] = seen;
        for (o, w) in out.iter_mut().zip(written) {
            *o |= w;
        }
        out
    }

    /// The constants that are names under which a text does harm, or the start of one
    /// (`"$" + name`).
    fn dangerous_names(&self, keys: &FxHashSet<&str>) -> Vec<u32> {
        let prog = self.env.prog;
        let mut starts: FxHashSet<&str> = FxHashSet::default();
        for key in keys {
            starts.extend((1..=key.len()).filter_map(|end| key.get(..end)));
        }
        let mut out = Vec::new();
        for g in 0..prog.fns.len() as u32 {
            for (vi, v) in prog.func(g).values.iter().enumerate() {
                let named = match &v.kind {
                    ValueKind::Const {
                        value: Const::Str(text),
                    } => starts.contains(text.as_str()),
                    ValueKind::Concat { parts } => parts.iter().any(
                        |p| matches!(p, StrPart::Lit { text } if starts.contains(text.as_str())),
                    ),
                    _ => false,
                };
                if named {
                    out.extend(prog.node(g, vi as u32));
                }
            }
        }
        out
    }

    /// The call a value is the result of.
    fn call_of(&self, n: u32) -> Option<u32> {
        let prog = self.env.prog;
        match prog.value(n)?.kind {
            ValueKind::Call { call } => prog.gcall(prog.value_fn[n as usize], call),
            _ => None,
        }
    }

    /// The receivers of the constructors that build value `n`.
    fn built_by(&self, n: u32) -> Vec<u32> {
        let Some(info) = self.call_of(n).and_then(|gc| self.calls.get(gc as usize)) else {
            return Vec::new();
        };
        info.targets
            .iter()
            .filter(|tg| tg.kind == TargetKind::Ctor)
            .filter_map(|tg| Some((tg.func, receiver_port(self.env, self.st, tg.func)?)))
            .flat_map(|(f, port)| port_nodes(self.env, self.st, f, port))
            .collect()
    }

    /// The values of which something on the way to a query makes an object, a name in one, or a
    /// text that does harm as it is; then those of which something may: a call without a model,
    /// or a name that such a call may have from a request. `chosen` says which values a request
    /// or a name under which a text does harm leads to, without and with those calls.
    fn made_objects(
        &mut self,
        in_query: &Reached,
        keys: &FxHashSet<&str>,
        chosen: &[Vec<bool>; 2],
    ) -> (Vec<u32>, Vec<u32>) {
        let graph = self.graph;
        let is_chosen = |n: Option<u32>| {
            let of = |list: &[bool]| n.is_none_or(|n| list.get(n as usize) != Some(&false));
            match chosen {
                [sure, _] if of(sure) => Name::Chosen,
                [_, maybe] if of(maybe) => Name::Unknown,
                _ => Name::Own,
            }
        };
        let (mut out, mut maybe) = (Vec::new(), Vec::new());
        for e in graph.edges.iter() {
            if e.keep & self.class == 0 || !in_query.holds(e.dst) {
                continue;
            }
            if without_model(&e) {
                maybe.push(e.src);
                continue;
            }
            match self.makes_object(&e, keys, &is_chosen) {
                Name::Chosen => out.push(e.src),
                Name::Unknown => maybe.push(e.src),
                Name::Own => {}
            }
        }
        // Stores under a name that is computed, or that takes a text.
        let prog = self.env.prog;
        for g in 0..prog.fns.len() as u32 {
            for s in &prog.func(g).stores {
                let (base, name) = match &s.target {
                    StoreTarget::Index { base, key } => (*base, is_chosen(prog.node(g, *key))),
                    StoreTarget::Field { base, name } if keys.contains(name.as_str()) => {
                        (*base, Name::Chosen)
                    }
                    _ => continue,
                };
                let list = match name {
                    Name::Chosen => &mut out,
                    Name::Unknown => &mut maybe,
                    Name::Own => continue,
                };
                let Some(bn) = prog.node(g, base) else {
                    continue;
                };
                if self.is_in_query(bn, in_query) {
                    list.extend(prog.node(g, s.value));
                }
            }
        }
        (out, maybe)
    }

    /// True when a query may hold this value or the object it stands for.
    fn is_in_query(&self, n: u32, in_query: &Reached) -> bool {
        in_query.holds(n) || self.objects_of(n).any(|o| in_query.holds(o))
    }

    /// The objects of the program that value `n` may stand for.
    fn objects_of(&self, n: u32) -> impl Iterator<Item = u32> + '_ {
        let facts = self.facts.get(n as usize);
        facts
            .into_iter()
            .flat_map(|f| &f.ents)
            .filter_map(|e| match e {
                Ent::Obj(o) => Some(*o),
                _ => None,
            })
    }

    fn makes_object(
        &mut self,
        e: &Edge,
        keys: &FxHashSet<&str>,
        is_chosen: &dyn Fn(Option<u32>) -> Name,
    ) -> Name {
        let made = match e.kind {
            // What a cleaning function gives, and what a class of the scan inherits from a
            // library, is not known. What was escaped for a pattern is a text.
            EdgeKind::Sanitized { call } => !self.escapes_by_row(call),
            EdgeKind::CtorDefault { .. } => true,
            EdgeKind::Propagator { call, atom } => {
                self.row_of(call, atom).1 && !self.is_named_entry(call, atom, e.src)
            }
            EdgeKind::CallbackArg { call } => self.calls.get(call as usize).is_some_and(|info| {
                let func = self.env.prog.value_fn.get(e.dst as usize).copied();
                let mut callbacks = info.rule_callbacks.iter();
                callbacks.any(|cb| cb.parses && Some(cb.func) == func)
            }),
            EdgeKind::Local(StepKind::Assign) => return self.names_entry(e, keys, is_chosen),
            _ => false,
        };
        if made { Name::Chosen } else { Name::Own }
    }

    /// The name in a container literal that an edge into it stands for or stands under.
    fn names_entry(
        &mut self,
        e: &Edge,
        keys: &FxHashSet<&str>,
        is_chosen: &dyn Fn(Option<u32>) -> Name,
    ) -> Name {
        let prog = self.env.prog;
        // Every entry has an edge, so the entries are read once for all of them.
        if self.read.insert(e.dst)
            && let Some(ValueKind::Container { entries, .. }) = prog.value(e.dst).map(|v| &v.kind)
        {
            let g = prog.value_fn[e.dst as usize];
            let mut holds = |value: u32, name: Name| {
                if let Some(n) = prog.node(g, value).filter(|_| name > Name::Own) {
                    let known = self.entries.entry((e.dst, n)).or_insert(name);
                    *known = name.max(*known);
                }
            };
            for entry in entries {
                match &entry.key {
                    Some(EntryKey::Computed { value }) => {
                        holds(*value, Name::Chosen);
                        holds(entry.value, is_chosen(prog.node(g, *value)));
                    }
                    Some(EntryKey::Name { name }) if keys.contains(name.as_str()) => {
                        holds(entry.value, Name::Chosen);
                    }
                    _ => {}
                }
            }
        }
        let known = self.entries.get(&(e.dst, e.src));
        known.copied().unwrap_or(Name::Own)
    }

    /// True when what an edge leads to is a text, whatever it comes from.
    fn makes_text(&mut self, e: &Edge) -> bool {
        match e.kind {
            EdgeKind::Local(StepKind::Concat) => true,
            EdgeKind::Local(StepKind::Field) => {
                self.graph.text_reads.contains(&e.dst) || self.text_fields.contains(&(e.src, e.dst))
            }
            EdgeKind::Propagator { call, atom } => {
                self.row_of(call, atom).0 || self.text_fields.contains(&(e.src, e.dst))
            }
            EdgeKind::Sanitized { call } => self.escapes_by_row(call),
            _ => false,
        }
    }

    /// Whether value `n` is only an entry of the mapping that call `gc` makes, under a name the
    /// code writes (`dict(title=title)`). It is no mapping there, nor one of the pairs of one.
    fn is_named_entry(&self, gc: u32, atom: u32, n: u32) -> bool {
        let prog = self.env.prog;
        let row = self.graph.prop_atoms.get(atom as usize);
        let Some(&g) = prog.call_fn.get(gc as usize) else {
            return false;
        };
        let args = prog.call(gc).args.iter();
        let mut args = args.filter(|a| prog.node(g, a.value) == Some(n)).peekable();
        row.is_some_and(|row| row.keeps_names)
            && args.peek().is_some()
            && args.all(|a| a.keyword.is_some())
    }

    /// Whether row `atom` and one that stands in for it, or for which it stands in, both apply to
    /// call `gc`: their conditions cannot be decided there, so what one says alone does not hold.
    fn is_undecided(&self, gc: u32, atom: u32) -> bool {
        let (Some(row), Some(info)) = (
            self.graph.prop_atoms.get(atom as usize),
            self.calls.get(gc as usize),
        ) else {
            return true;
        };
        let stands_in = |a: &PropagatorAtom, b: &PropagatorAtom| a.instead_of.contains(&b.id);
        let mut rows = info.propagators.iter();
        rows.any(|other| stands_in(other, row) || stands_in(row, other))
    }

    /// Whether propagator `atom` says of call `gc` that it gives a text, and that it parses one.
    /// A callee that may be several functions gives a text when each of them does, and parses
    /// when one does.
    fn row_of(&mut self, gc: u32, atom: u32) -> (bool, bool) {
        let Some((texts, parses)) = self.patterns.get(atom as usize) else {
            return (false, true);
        };
        if texts.is_empty() && parses.is_empty() {
            return (false, false);
        }
        let Some(info) = self.calls.get(gc as usize) else {
            return (false, true);
        };
        let (mut text, mut parsed) = (!info.callee_paths.is_empty(), false);
        for &p in &info.callee_paths {
            let (is_text, is_parse) = *self.named.entry((atom, p)).or_insert_with(|| {
                let path = self.t.paths.get(p);
                (
                    texts.iter().any(|pt| pt.matches(path)),
                    parses.iter().any(|pt| pt.matches(path)),
                )
            });
            text &= is_text;
            parsed |= is_parse;
        }
        (text && !self.is_undecided(gc, atom), parsed)
    }

    /// The reads of the names under which the results of library calls hold texts
    /// ([`PropagatorAtom::text_fields`]).
    ///
    /// [`PropagatorAtom::text_fields`]: hunterkai_specs::PropagatorAtom::text_fields
    fn text_fields(&self) -> FxHashSet<(u32, u32)> {
        let mut out: FxHashSet<(u32, u32)> = FxHashSet::default();
        for (i, row) in self.graph.prop_atoms.iter().enumerate() {
            if row.text_fields.is_empty() {
                continue;
            }
            let of_row = |e: &Edge| match e.kind {
                EdgeKind::Propagator { call, atom } => {
                    atom as usize == i && !self.is_undecided(call, atom)
                }
                _ => false,
            };
            let edges = self.graph.edges.iter().filter(of_row);
            let results: FxHashSet<u32> = edges.map(|e| e.dst).collect();
            let mut results: Vec<u32> = results.into_iter().collect();
            results.sort_unstable();
            let reads = self.reads_by_name(results).into_iter();
            out.extend(reads.filter(|&(_, read)| {
                let name = self.name_read(read);
                name.is_some_and(|name| row.text_fields.iter().any(|f| f == name))
            }));
        }
        out
    }

    /// The constant name that value `read` reads from an object: `claims["sub"]`,
    /// `claims.get("sub")`.
    fn name_read(&self, read: u32) -> Option<&str> {
        let prog = self.env.prog;
        let g = *prog.value_fn.get(read as usize)?;
        match &prog.value(read)?.kind {
            ValueKind::Field { name, .. } => Some(name),
            ValueKind::Call { call } => {
                let gc = prog.gcall(g, *call)?;
                let rows = &self.calls.get(gc as usize)?.propagators;
                let key = rows.iter().find_map(|a| a.key)?;
                let key = crate::rules::positional_arg(prog.call(gc), key.arg)?;
                match &prog.value(prog.node(g, key)?)?.kind {
                    ValueKind::Const {
                        value: Const::Str(name),
                    } => Some(name),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The reads by a name of the objects `work`: pairs of the object and the read. An object is
    /// followed through the values that hold nothing else.
    fn reads_by_name(&self, mut work: Vec<u32>) -> FxHashSet<(u32, u32)> {
        let prog = self.env.prog;
        let mut out: FxHashSet<(u32, u32)> = FxHashSet::default();
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        while let Some(n) = work.pop() {
            if !seen.insert(n) {
                continue;
            }
            for e in self.graph.out_edges(n) {
                let kind = prog.value(e.dst).map(|v| &v.kind);
                let read = match e.kind {
                    EdgeKind::Local(StepKind::Field) => matches!(
                        kind,
                        Some(ValueKind::Field { .. } | ValueKind::Index { .. })
                    ),
                    EdgeKind::Propagator { atom, .. } => self
                        .graph
                        .prop_atoms
                        .get(atom as usize)
                        .is_some_and(|a| a.key.is_some()),
                    _ => false,
                };
                if read {
                    out.insert((e.src, e.dst));
                    continue;
                }
                let same = match e.kind {
                    EdgeKind::Local(StepKind::Assign) => {
                        !matches!(kind, Some(ValueKind::Container { .. }))
                    }
                    EdgeKind::Store
                    | EdgeKind::Load
                    | EdgeKind::Capture
                    | EdgeKind::Arg { .. }
                    | EdgeKind::Ret { .. } => true,
                    _ => false,
                };
                if same && self.graph.in_degree(e.dst) == 1 {
                    work.push(e.dst);
                }
            }
        }
        out
    }
}
