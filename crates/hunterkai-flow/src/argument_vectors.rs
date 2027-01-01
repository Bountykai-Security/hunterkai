//! Argument vectors: which value is the program a process call runs.
//!
//! A sink row at the position `argv` that names field `0` runs the first element of a list. The
//! later elements are arguments of that program: an operating system starts the program the
//! first one names, whatever the others hold. A list literal at the call shows its first
//! element. A list built in steps does not, and `sinks` then takes it as a whole, so attacker
//! data anywhere in it counts as the program. [`place_programs`] looks back for the values that
//! certainly are the first element, and every other value of such a list is reported under the
//! condition that it is.
//!
//! **Certainly the first element** is, on one path to the call at least:
//!
//! * the first entry of a literal, or of what is spread at its start, and the first of what
//!   comes next where that may be empty;
//! * the first element of the left operand of `a + b` (of the right one where the left may be
//!   empty);
//! * what a call puts at position 0 (`cmd.insert(0, tool)`, `cmd[0] = tool`);
//! * the first value added to a list that starts empty; added in a loop, by a comprehension or
//!   by a library call that collects what a callback returns (`parts.map(f)`), it is the one
//!   made from the first item there;
//! * the first value added behind the branches of a condition too, because a condition may leave
//!   out what a branch adds ([`hunterkai_ir::Function::conditional`]), and each entry in front of
//!   the first one that a filter surely lets through;
//! * the first element of the list that a merge, a parameter, a name, a field or a slice hands
//!   on, that a function of the scan returns, or that a library call copies, and the first value
//!   a generator yields;
//! * the start of a built text that is the first element, or that is split into the list:
//!   request data that opens the text names the program, and behind a constant start it does not
//!   for certain;
//! * a value of a list that is request data as a whole.
//!
//! **What a library call copies.** A call that a propagator row carries taint through is taken to
//! keep the start of the value it works on: a method works on its receiver (`cmd.copy()`,
//! `text.split()`), a function on its arguments (`list(cmd)`, `shlex.split(text)`). Where the
//! row says that the result starts at an index an argument holds (`cmd.slice(1)`), the element there
//! is the first. Where it says that the call may move the elements (`sorted(cmd)`,
//! `parts.filter(Boolean)`), or that index is not known, any of them may be the program, and the
//! values of the list are reported without the condition: what the call does is known, only its
//! result is not.
//!
//! The walk goes from the sink back to the calls that lead there: inside a function whose result
//! is the list, a parameter is what this call passes. Every walk is bounded, and so are all of
//! them together ([`MAX_ARGUMENT_VECTOR_STEPS`]): many calls that run one long list cost no more
//! than a few of them.
//!
//! **Shells.** The argument behind the command option of a shell (`sh -c text`) is a program
//! text of its own: the shell runs it. A value of a list that starts a shell this way does harm
//! without being the first element, so it is reported without the condition ([`runs_a_text`]).

use std::collections::BTreeMap;

use hunterkai_core::atoms::SinkPosition;
use hunterkai_core::record::StepKind;
use hunterkai_ir::{
    Arg, CompareOp, Const, ContainerKind, Entry, EntryKey, Formula, OpKind, ParamKind, SpreadKind,
    StrPart, ValueId, ValueKind,
};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::bounds::Bound;
use crate::facts::{ELEMENT, Ent, SlotKey, entries_read_with};
use crate::graph::{Edge, EdgeKind};
use crate::insertions::int_literal;
use crate::resolve::{Env, Tables};
use crate::rules::args_for_ref;
use crate::shell_words::{ShellWords, Word, is_shell, names_the_shell};
use crate::sinks::{
    FieldMatch, Firing, Item, Landing, MAX_LANDING_STEPS, MAX_TARGET_DEPTH, MAX_TARGET_VISITS,
    Shape, SinkSite, Taint, const_str, edge_between, fits, flatten, landing, min_len,
    min_len_within, shape_of,
};

/// Most steps of all the walks of one scan together: the values, entries and edges they look at,
/// and what they copy ([`COPIED_PER_STEP`]). Each walk has a bound of its own
/// ([`MAX_LANDING_STEPS`]), but a file can hold any number of sinks. Past it, the values of a list
/// are reported as `sinks` found them, without the condition that one is the program.
const MAX_ARGUMENT_VECTOR_STEPS: usize = 1 << 22;

/// How many bytes of text, entries of a literal or arguments of a call are copied for one step.
const COPIED_PER_STEP: usize = 8;

/// The condition of a finding whose value may be one of the arguments.
pub(crate) const PROGRAM_ONLY: &str =
    "only if the value is the program to run, the first element of the argument list";

/// Tell the firings whose value is certainly the program a sink runs from those whose value may
/// be one of its arguments: the second kind gets the condition [`PROGRAM_ONLY`], and a program
/// found further back than a list `sinks` took as a whole gets a firing of its own. The firings
/// of one site follow one another, in site order.
pub(crate) fn place_programs(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    sites: &[SinkSite<'_>],
    firings: Vec<Firing>,
) -> Vec<Firing> {
    let mut out: Vec<Firing> = Vec::with_capacity(firings.len());
    let mut left = MAX_ARGUMENT_VECTOR_STEPS;
    let mut firings = firings.into_iter().peekable();
    while let Some(first) = firings.next() {
        let at = first.site;
        let runs_program = sites
            .get(at)
            .filter(|s| s.atom.position == Some(SinkPosition::Argv));
        let Some(site) = runs_program else {
            out.push(first);
            continue;
        };
        let mut here = vec![first];
        while let Some(f) = firings.next_if(|f| f.site == at) {
            here.push(f);
        }
        place_at_site(env, t, tn, site, &mut here, &mut left);
        out.append(&mut here);
    }
    out
}

/// [`place_programs`] for the firings of one site, with the steps `left` to the scan.
fn place_at_site(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    site: &SinkSite<'_>,
    here: &mut Vec<Firing>,
    left: &mut usize,
) {
    let Some((at, class)) = here.first().map(|f| (f.site, f.class)) else {
        return;
    };
    let bit = class.bit();
    let Some(programs) = programs(env, t, tn, site, bit, left) else {
        return;
    };
    let is_program = |f: &Firing| programs.binary_search_by_key(&f.node, |p| p.node).is_ok();
    if here.iter().all(is_program) || runs_a_text(env, t, tn, site, bit, left) {
        return;
    }
    for f in here.iter_mut().filter(|f| !is_program(f)) {
        f.undecided = Some(PROGRAM_ONLY);
    }
    let field = if site.atom.field.is_some() {
        FieldMatch::Entry
    } else {
        FieldMatch::NoPath
    };
    let known: FxHashSet<u32> = here.iter().map(|f| f.node).collect();
    for p in programs {
        if known.contains(&p.node) {
            continue;
        }
        let l = if t.node_slot(p.node).is_some() {
            Landing {
                whole: true,
                ..Landing::default()
            }
        } else {
            landing(env, t, tn, p.node, class, SinkPosition::Argv).0
        };
        if fits(SinkPosition::Argv, l) {
            here.push(Firing {
                site: at,
                class,
                node: p.node,
                position: (!l.whole).then_some(SinkPosition::Argv),
                field,
                via: p.via,
                value: p.node,
                undecided: None,
            });
        }
    }
}

/// True when the list at `site` starts a shell with an option that makes it run a text, and
/// what stands behind the option is no fixed text, as far as the literal that holds the option
/// shows (`["sh", "-c", 'ls "$1"', "sh"]` runs a fixed text, and what is added are its
/// arguments). Reads the fixed texts of the list from the sink back to the sources, whatever
/// order they were added in (`shell_words`), also where a parameter names the shell, or a
/// library call that is given its name: the default of a lookup, or a search for its path. What a
/// call passes is in this list when the call passes request data too, or is the only one. Past
/// the bound, no shell is known. The steps it takes are counted in `left`.
fn runs_a_text(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    site: &SinkSite<'_>,
    bit: u64,
    left: &mut usize,
) -> bool {
    let mut steps = MAX_LANDING_STEPS;
    let found = runs_a_text_within(env, t, tn, site, bit, &mut steps);
    *left = left.saturating_sub(MAX_LANDING_STEPS.saturating_sub(steps));
    found
}

/// [`runs_a_text`] within `steps`, of which it leaves what it does not need.
fn runs_a_text_within(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    site: &SinkSite<'_>,
    bit: u64,
    steps: &mut usize,
) -> bool {
    let prog = env.prog;
    let tainted = |n: u32| (tn.mask)(n) & bit != 0;
    let mut seen: FxHashSet<u32> = FxHashSet::default();
    let mut open: Vec<u32> = site.dangerous.clone();
    let mut words = ShellWords::default();
    // The calls looked at, each with whether it passes request data.
    let mut passes: FxHashMap<u32, bool> = FxHashMap::default();
    while let Some(n) = open.pop() {
        if !seen.insert(n) {
            continue;
        }
        if *steps == 0 {
            let root = site.dangerous.first();
            env.hits
                .note(Bound::LandingSteps, root.copied().unwrap_or(n));
            return false;
        }
        *steps = steps.saturating_sub(1 + tn.graph.in_degree(n));
        if (tn.seeds)(n) & bit != 0 {
            continue;
        }
        let mut copied = 0usize;
        let passes_data = |gc: u32| {
            let call = prog.call(gc);
            let mut values = call.args.iter().map(|a| a.value).chain(call.receiver);
            let node = |v| prog.node(*prog.call_fn.get(gc as usize)?, v);
            values.any(|v| node(v).is_some_and(tainted))
        };
        let mut from = |own: bool| {
            let mut looked_at = 0;
            let passed_by = |e: &Edge| match e.kind {
                EdgeKind::Arg { call } => Some(call),
                _ => None,
            };
            let mut callers = tn.graph.in_edges(n).filter_map(|(_, e)| passed_by(&e));
            let only = callers.next().is_some_and(|gc| callers.all(|c| c == gc));
            for (_, e) in tn.graph.in_edges(n) {
                let here = passed_by(&e).is_none_or(|gc| {
                    only || tainted(e.src)
                        || *passes.entry(gc).or_insert_with(|| {
                            looked_at += prog.call(gc).args.len();
                            passes_data(gc)
                        })
                });
                let added = own || matches!(e.kind, EdgeKind::Propagator { .. });
                if added && here && !e.kind.summary_only() {
                    open.push(e.src);
                }
            }
            *steps = steps.saturating_sub(looked_at);
        };
        match prog.value(n).map(|v| &v.kind) {
            Some(ValueKind::Const {
                value: Const::Str(text),
            }) => copied += words.read(n, &[Word::Text(text.to_string())]),
            Some(ValueKind::Concat { .. }) => {
                let mut items: Vec<Item> = Vec::new();
                *steps = steps.saturating_sub(flatten(env, tn.consts, n, 0, &mut items));
                for item in items {
                    if let Item::Lit(text) = item {
                        copied += words.read(n, &[Word::Text(text)]);
                    }
                }
            }
            Some(ValueKind::Container { container, entries })
                if !matches!(container, ContainerKind::Dict | ContainerKind::Object) =>
            {
                from(false);
                let at = |e: &Entry| {
                    let g = *prog.value_fn.get(n as usize)?;
                    prog.node(g, e.value)
                };
                let mut texts: Vec<Word> = Vec::with_capacity(entries.len());
                for e in entries {
                    let x = at(e);
                    let fixed = e.key.is_none() && !x.is_some_and(tainted);
                    let text = x
                        .filter(|_| fixed)
                        .and_then(|x| const_str(env, t, tn.st, x, 0));
                    texts.push(match text {
                        Some(text) => Word::Text(text),
                        None => {
                            open.extend(x);
                            if fixed { Word::Fixed } else { Word::Open }
                        }
                    });
                }
                copied += entries.len() + words.read(n, &texts);
            }
            Some(ValueKind::Field { name, .. }) if names_the_shell(name) => {
                words.names_a_shell(n);
            }
            Some(ValueKind::Call { call }) => {
                from(true);
                let func = prog.value_fn.get(n as usize);
                let gc = func.and_then(|&g| prog.gcall(g, *call));
                let by_library = |gc: &u32| {
                    let info = tn.calls.get(*gc as usize);
                    info.is_some_and(|info| info.targets.is_empty())
                };
                if let (Some(&g), Some(gc)) = (func, gc.filter(by_library)) {
                    let args = &prog.call(gc).args;
                    *steps = steps.saturating_sub(args.len());
                    let given = args.iter().filter_map(|a| prog.node(g, a.value));
                    let mut texts = given.filter_map(|x| const_str(env, t, tn.st, x, 0));
                    if texts.any(|text| is_shell(&text) || names_the_shell(&text)) {
                        words.names_a_shell(n);
                    }
                }
            }
            _ => from(true),
        }
        *steps = steps.saturating_sub(copied / COPIED_PER_STEP);
        if words.run_a_text() {
            return true;
        }
    }
    words.run_a_text_in_all()
}

/// A value that is certainly the program.
struct Program {
    node: u32,
    /// The values between it and the dangerous argument, nearest first, each with the edge into
    /// it (`sinks::Target::via`).
    via: Vec<(u32, Option<u32>)>,
}

/// The values of class `bit` that are certainly the program `site` runs, one per value, sorted.
/// `None` for a sink that does not name the first element of a list, for a list whose first
/// element may be any of them ([`Walk::moved`]), and once no steps are `left` to the scan.
fn programs(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    site: &SinkSite<'_>,
    bit: u64,
    left: &mut usize,
) -> Option<Vec<Program>> {
    let field: Vec<Place> = site
        .atom
        .field
        .iter()
        .flat_map(|f| f.split('.'))
        .filter(|name| !name.is_empty())
        .map(Place::named)
        .collect();
    if field.last().is_some_and(|p| *p != Place::At(0)) {
        return None;
    }
    let mut out: Vec<Program> = Vec::new();
    for &d in &site.dangerous {
        if *left == 0 {
            env.hits.note(Bound::ArgumentVectorSteps, d);
            return None;
        }
        let mut w = Walk {
            env,
            t,
            tn,
            bit,
            root: d,
            visits: 0,
            steps: MAX_LANDING_STEPS,
            seen: FxHashSet::default(),
            calls: Vec::new(),
            path: Vec::new(),
            filled: None,
            leading: FxHashMap::default(),
            moved: false,
            out: Vec::new(),
        };
        match site.spreads.iter().find(|sp| sp.node == d) {
            Some(sp) => {
                w.look(d, &inside(Place::At(sp.offset as usize), &field));
                if let Some(&next) = sp.later.first()
                    && sp.offset == 0
                    && w.may_be_empty(d)
                {
                    w.look(next, &field);
                }
            }
            None => w.look(d, &field),
        }
        *left = left.saturating_sub(MAX_LANDING_STEPS.saturating_sub(w.steps));
        if w.moved {
            return None;
        }
        let literal = matches!(
            env.prog.value(d).map(|v| &v.kind),
            Some(ValueKind::Container { .. })
        );
        for mut p in w.out {
            // The argument literal itself adds nothing to the sink step.
            if literal && p.via.last().is_some_and(|&(v, _)| v == d) {
                p.via.pop();
            }
            out.push(p);
        }
    }
    out.sort_by(|a, b| (a.node, a.via.len(), &a.via).cmp(&(b.node, b.via.len(), &b.via)));
    out.dedup_by_key(|p| p.node);
    Some(out)
}

/// The arguments of a call by the value each one is.
type ByValue<'a> = FxHashMap<u32, Vec<&'a Arg>>;

/// The arguments of a call that may give its result the first element.
struct Leading {
    /// Those found so far.
    values: FxHashSet<u32>,
    /// How many arguments were looked at; all of them once one surely holds an element.
    looked_at: usize,
}

/// A place inside a value.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Place {
    /// This position of a list; position 0 of a text is its start.
    At(usize),
    /// The first element that a condition leaves in the list (`[c for c in cmd if c]`): one
    /// that is not known to be a text may be empty, and is then left out.
    Kept,
    /// Every element of a list or value of a mapping: what a loop goes over.
    Each,
    /// This field or key.
    Named(String),
    /// One that is not known.
    Somewhere,
}

impl Place {
    fn named(name: &str) -> Place {
        match name.parse::<i64>() {
            Ok(at) => usize::try_from(at).map_or(Place::Somewhere, Place::At),
            Err(_) if name == ELEMENT => Place::Each,
            Err(_) => Place::Named(name.to_string()),
        }
    }

    /// The start of a list, of which nothing or what a condition says is left out.
    fn start(kept: bool) -> Place {
        if kept { Place::Kept } else { Place::At(0) }
    }

    fn is_start(&self) -> bool {
        matches!(self, Place::At(0) | Place::Kept)
    }
}

/// `places`, inside `outer`.
fn inside(outer: Place, places: &[Place]) -> Vec<Place> {
    std::iter::once(outer)
        .chain(places.iter().cloned())
        .collect()
}

/// The branches of the function of a list that the list itself is in none of, looked at in
/// program order.
struct Branches<'a> {
    /// The ranges of [`hunterkai_ir::Function::conditional`], all of them.
    ranges: std::slice::Iter<'a, (ValueId, ValueId)>,
    /// The list's own value.
    list: ValueId,
    /// The branches begun, the innermost last.
    begun: Vec<(ValueId, ValueId)>,
    /// Before this value, what is added to the list has another element in front of it.
    covered: ValueId,
}

impl<'a> Branches<'a> {
    fn beside(w: &mut Walk<'_, '_, 'a, '_>, n: u32) -> Branches<'a> {
        let (ranges, base) = w.env.prog.conditional(n);
        let ranges = if w.spend(ranges.len()) { ranges } else { &[] };
        Branches {
            ranges: ranges.iter(),
            list: n.saturating_sub(base),
            begun: Vec::new(),
            covered: 0,
        }
    }

    /// Where the innermost branch around value `v` ends, if it is in one. `v` is no value before
    /// the one asked for last.
    fn of(&mut self, v: ValueId) -> Option<ValueId> {
        while let Some(&(first, end)) = self.ranges.as_slice().first()
            && first <= v
        {
            self.ranges.next();
            if !(first..end).contains(&self.list) {
                self.begun.push((first, end));
            }
        }
        while self.begun.last().is_some_and(|&(_, end)| end <= v) {
            self.begun.pop();
        }
        self.begun.last().map(|&(_, end)| end)
    }

    /// True when `v` is added behind another element wherever it is added.
    fn is_covered(&self, v: ValueId) -> bool {
        v < self.covered
    }
}

/// What counts as holding no element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Empty {
    /// A list without elements.
    List,
    /// That, and a value that stands for no list at all.
    Any,
}

/// A bound of a slice.
#[derive(Clone, Copy, Debug)]
enum Limit {
    LeftOut,
    At(i64),
    Unknown,
}

/// Which elements of a list a slice takes; where it stops makes no difference here.
#[derive(Clone, Copy, Debug)]
struct Slice {
    start: Limit,
    step: Limit,
}

/// A part of a list, in the order of its elements.
struct Part {
    node: u32,
    /// The part is a list whose elements are the list's own, from this one on; `None` for one
    /// element.
    elements_from: Option<usize>,
}

/// What gives a list its elements one after the other.
#[derive(Clone, Copy)]
enum Rounds {
    /// The loops written where this list is filled.
    Loop(u32),
    /// This library call, which collects what a callback returns (`parts.map(f)`).
    Callback(u32),
}

/// A call whose result the walk looks into.
struct Entered {
    call: u32,
    /// The result, and how many values lie between it and the sink.
    result: u32,
    depth: usize,
}

struct Walk<'w, 'p, 'a, 'c> {
    env: &'w Env<'p, 'a>,
    t: &'w Tables,
    tn: &'w Taint<'c>,
    bit: u64,
    /// The dangerous argument, which the bounds the walk reaches are noted against.
    root: u32,
    visits: u32,
    /// The entries, edges and values the walk may still look at.
    steps: usize,
    /// (value, places left inside it, calls entered) triples already looked at.
    seen: FxHashSet<(u32, Vec<Place>, Vec<u32>)>,
    /// The calls entered through their results, outermost first.
    calls: Vec<Entered>,
    /// The values between the sink and the current one, outermost first, each with the edge from
    /// the next one into it.
    path: Vec<(u32, Option<u32>)>,
    /// The list whose first value is being looked for among the items of a loop that fills it.
    filled: Option<u32>,
    /// For each library call looked at that joins lists, the arguments that may give its result
    /// the first element ([`Walk::leads`]).
    leading: FxHashMap<u32, Leading>,
    /// Request data is in a list whose elements were moved: which of them is the first is not
    /// known, and each may be.
    moved: bool,
    out: Vec<Program>,
}

impl<'a> Walk<'_, '_, 'a, '_> {
    fn kind(&self, n: u32) -> Option<&'a ValueKind> {
        self.env.prog.value(n).map(|v| &v.kind)
    }

    /// The node of value `v` of the function value `n` is in.
    fn beside(&self, n: u32, v: ValueId) -> Option<u32> {
        let prog = self.env.prog;
        prog.node(*prog.value_fn.get(n as usize)?, v)
    }

    /// The call value `n` is the result of.
    fn made_by(&self, n: u32) -> Option<u32> {
        let prog = self.env.prog;
        match self.kind(n) {
            Some(ValueKind::Call { call }) => prog.gcall(*prog.value_fn.get(n as usize)?, *call),
            _ => None,
        }
    }

    fn tainted(&self, n: u32) -> bool {
        (self.tn.mask)(n) & self.bit != 0
    }

    /// Count `steps` more steps; false, with the bound noted, when none was left.
    fn spend(&mut self, steps: usize) -> bool {
        if self.steps == 0 {
            self.env.hits.note(Bound::LandingSteps, self.root);
            return false;
        }
        self.steps = self.steps.saturating_sub(steps);
        true
    }

    /// `n` is certainly the program. Inside a function whose result the walk entered, what a
    /// value holds may come from another caller, so the call's result stands for it, unless the
    /// value is itself a source.
    fn found(&mut self, n: u32) {
        let source = (self.tn.seeds)(n) & self.bit != 0;
        let (node, depth) = match self.calls.first() {
            Some(entered) if !source => (entered.result, entered.depth),
            _ => (n, self.path.len()),
        };
        let via = self.path.iter().take(depth).rev().copied().collect();
        self.out.push(Program { node, via });
    }

    /// Go on at `src`, which `n` is made from, by `edge` or the edge between them.
    fn step(&mut self, n: u32, edge: Option<u32>, src: u32, places: &[Place]) {
        if !self.tainted(src) {
            return;
        }
        let edge = match edge {
            Some(edge) => Some(edge),
            None if self.spend(self.tn.graph.in_degree(n)) => edge_between(self.tn.graph, src, n),
            None => return,
        };
        self.path.push((n, edge));
        self.look(src, places);
        self.path.pop();
    }

    /// Look for the program at `places` inside value `n`.
    fn look(&mut self, n: u32, places: &[Place]) {
        if !self.tainted(n) {
            return;
        }
        let calls = self.calls.iter().map(|c| c.call).collect();
        if !self.seen.insert((n, places.to_vec(), calls)) {
            return;
        }
        if self.visits >= MAX_TARGET_VISITS {
            self.env.hits.note(Bound::TargetVisits, self.root);
            return;
        }
        self.visits += 1;
        if !self.spend(1 + self.tn.graph.in_degree(n)) {
            return;
        }
        // A value that is itself a source is attacker data as a whole, its first element too.
        if (self.tn.seeds)(n) & self.bit != 0 {
            return self.found(n);
        }
        let Some((first, rest)) = places.split_first() else {
            return self.program(n);
        };
        self.stored(n, first, rest);
        match self.kind(n) {
            Some(ValueKind::Container { container, entries }) => match container {
                ContainerKind::Dict | ContainerKind::Object => {
                    self.mapping(n, *container, entries, places);
                }
                // A set has no first element.
                ContainerKind::Set if entries.len() > 1 => {}
                _ => {
                    if !self.spend(entries.len() / COPIED_PER_STEP) {
                        return;
                    }
                    let parts = self.parts(n, entries);
                    self.in_order(n, &parts, places);
                }
            },
            // `a + b` joins two lists, or two texts.
            Some(ValueKind::Op {
                op: OpKind::Arith,
                operands,
            }) => {
                let parts: Vec<Part> = operands
                    .iter()
                    .filter_map(|&o| self.beside(n, o))
                    .map(|node| Part {
                        node,
                        elements_from: Some(0),
                    })
                    .collect();
                self.in_order(n, &parts, places);
            }
            Some(ValueKind::Concat { .. }) => self.text(n, places),
            Some(ValueKind::Field { base, name }) if name.parse::<i64>().is_ok() => {
                if let Some(place) = self.position(n, *base, name) {
                    self.read(n, *base, place, places);
                }
            }
            Some(ValueKind::Unpack { base, index }) => {
                self.read(n, *base, Place::At(*index as usize), places);
            }
            Some(ValueKind::Index { base, key }) => match self.slice(n, *key) {
                Some(slice) => {
                    let of = self.beside(n, *base);
                    if let Some(place) = of.and_then(|of| self.sliced(of, slice, first)) {
                        self.read(n, *base, place, rest);
                    }
                }
                None => self.handed_on(n, places),
            },
            Some(ValueKind::Param { param }) => self.parameter(n, *param, places),
            _ => self.handed_on(n, places),
        }
        if first.is_start() && self.starts_empty(n, Empty::Any) {
            self.first_added(n, rest, *first == Place::Kept);
        }
    }

    /// `n` is the program: what it reads from the start of a list is what the list starts with
    /// (`[cmd[0], *extra]`), a list is the command that starts with it, a built text names a
    /// program by its start (`folder + "/bin/tool"`), and a parameter of a function the walk
    /// entered is what the call passes.
    fn program(&mut self, n: u32) {
        match self.kind(n) {
            Some(ValueKind::Concat { .. }) => {
                if let Some(v) = self.opening(n) {
                    self.step(n, None, v, &[]);
                }
            }
            Some(ValueKind::Container { container, .. })
                if !matches!(container, ContainerKind::Dict | ContainerKind::Object) =>
            {
                self.look(n, &[Place::At(0)]);
            }
            Some(ValueKind::Field { base, name })
                if name == "0" || name.parse::<i64>().is_ok_and(|at| at < 0) =>
            {
                if let Some(place) = self.position(n, *base, name) {
                    self.read(n, *base, place, &[]);
                }
            }
            Some(ValueKind::Unpack { base, index: 0 }) => {
                self.read(n, *base, Place::At(0), &[]);
            }
            Some(ValueKind::Param { param }) if self.entered_by(n).is_some() => {
                self.parameter(n, *param, &[]);
            }
            _ => self.found(n),
        }
    }

    /// `n` reads `place` of its base.
    fn read(&mut self, n: u32, base: ValueId, place: Place, places: &[Place]) {
        let Some(base) = self.beside(n, base) else {
            return;
        };
        // Read from a literal, the value has an edge from the entry, not from the literal.
        let edge = edge_between(self.tn.graph, base, n).or_else(|| {
            let mut into = self.tn.graph.in_edges(n);
            into.find(|(_, e)| e.kind == EdgeKind::Local(StepKind::Field))
                .map(|(i, _)| i)
        });
        self.path.push((n, edge));
        self.look(base, &inside(place, places));
        self.path.pop();
    }

    /// The place that a read of position `name` of `base` in the function of `n` names; a negative
    /// one counts from the end (see [`Walk::sliced`]).
    fn position(&mut self, n: u32, base: ValueId, name: &str) -> Option<Place> {
        match name.parse::<i64>() {
            Ok(at) if at < 0 => {
                let slice = Slice {
                    start: Limit::At(at),
                    step: Limit::LeftOut,
                };
                self.sliced(self.beside(n, base)?, slice, &Place::At(0))
            }
            _ => Some(Place::named(name)),
        }
    }

    /// The start and the step of the slice `base[start:stop:step]` whose key, the tuple of its
    /// bounds, is value `key` of the function `n` is in; `None` when the key is no slice.
    fn slice(&self, n: u32, key: ValueId) -> Option<Slice> {
        let Some(ValueKind::Container {
            container: ContainerKind::Tuple,
            entries: bounds,
        }) = self.beside(n, key).and_then(|k| self.kind(k))
        else {
            return None;
        };
        let bound = |i: usize| bounds.get(i).and_then(|e| self.beside(n, e.value));
        let number = |i: usize| match bound(i).map(|b| (b, self.kind(b))) {
            None | Some((_, Some(ValueKind::Const { value: Const::Null }))) => Limit::LeftOut,
            Some((b, _)) => int_literal(self.env.prog, b).map_or(Limit::Unknown, Limit::At),
        };
        Some(Slice {
            start: number(0),
            step: number(2),
        })
    }

    /// The place in `base` that holds `place` of a slice of it. `None`, with the elements taken to
    /// be moved, when the slice may start anywhere.
    fn sliced(&mut self, base: u32, slice: Slice, place: &Place) -> Option<Place> {
        let from_the_start = matches!(slice.start, Limit::LeftOut | Limit::At(0))
            && matches!(slice.step, Limit::LeftOut | Limit::At(1));
        let at = match place {
            Place::At(at) => at,
            // Which elements are left out is not known, so only the start stays the start.
            Place::Kept if !from_the_start => {
                self.moved |= self.tainted(base);
                return None;
            }
            _ => return Some(place.clone()),
        };
        let step = match slice.step {
            Limit::LeftOut => 1,
            Limit::At(step) => step,
            Limit::Unknown => 0,
        };
        let there = match slice.start {
            _ if step == 0 => None,
            Limit::At(start) if start >= 0 => Some(start),
            Limit::LeftOut if step > 0 => Some(0),
            // From the end, or backwards.
            Limit::At(_) | Limit::LeftOut => self.length(base).and_then(|len| {
                let len = i64::try_from(len).ok()?;
                Some(match slice.start {
                    Limit::At(start) if step > 0 => (len + start).max(0),
                    Limit::At(start) => len + start,
                    _ => len - 1,
                })
            }),
            Limit::Unknown => None,
        };
        let there = there.and_then(|start| {
            let at = i64::try_from(*at).ok()?;
            usize::try_from(start.checked_add(at.checked_mul(step)?)?).ok()
        });
        if there.is_none() {
            self.moved |= self.tainted(base);
        }
        there.map(Place::At)
    }

    /// The value stored at `first` of `n` after it was made: by a name or a known position.
    fn stored(&mut self, n: u32, first: &Place, rest: &[Place]) {
        let name = match first {
            Place::At(at) => at.to_string(),
            Place::Kept => "0".to_string(),
            Place::Each => ELEMENT.to_string(),
            Place::Named(name) => name.clone(),
            Place::Somewhere => return,
        };
        let Some(name) = self.t.names.lookup(&name) else {
            return;
        };
        for key in [
            SlotKey::Local { base: n, name },
            SlotKey::Obj { node: n, name },
        ] {
            let Some(slot) = self.t.slots.get(&key).map(|s| self.t.slot_node(s)) else {
                continue;
            };
            if !rest.is_empty() {
                self.look(slot, rest);
            } else if self.tainted(slot) {
                self.found(slot);
            }
        }
    }

    /// The elements of a list literal.
    fn parts(&self, n: u32, entries: &[Entry]) -> Vec<Part> {
        entries
            .iter()
            .filter_map(|e| {
                Some(Part {
                    node: self.beside(n, e.value)?,
                    elements_from: matches!(e.key, Some(EntryKey::Spread)).then_some(0),
                })
            })
            .collect()
    }

    /// The program at `places` of `n`, a list made of `parts`.
    fn in_order(&mut self, n: u32, parts: &[Part], places: &[Place]) {
        let Some((first, rest)) = places.split_first() else {
            return;
        };
        let kept = *first == Place::Kept;
        let mut at = match first {
            Place::At(at) => *at,
            Place::Kept => 0,
            Place::Each => {
                for part in parts {
                    if !self.spend(1) {
                        return;
                    }
                    let places = if part.elements_from.is_some() {
                        places
                    } else {
                        rest
                    };
                    self.step(n, None, part.node, places);
                }
                return;
            }
            Place::Named(_) | Place::Somewhere => return,
        };
        for part in parts {
            if !self.spend(1) {
                return;
            }
            let Some(from) = part.elements_from else {
                if at > 0 {
                    at -= 1;
                    continue;
                }
                let x = part.node;
                self.first_round(Rounds::Loop(n), n, (None, x, x), rest, kept);
                // A list among lists that are opened later (`parts.flat()`, or a loop over each)
                // gives none when it is empty.
                let what = if rest.is_empty() {
                    Empty::List
                } else {
                    Empty::Any
                };
                let gives_none =
                    |w: &mut Self| !w.is_added_to(part.node) && w.starts_empty(part.node, what);
                if (kept && !self.holds_text(part.node, 0)) || gives_none(self) {
                    continue;
                }
                return;
            };
            let place = match at.saturating_add(from) {
                0 => Place::start(kept),
                at => Place::At(at),
            };
            self.step(n, None, part.node, &inside(place, rest));
            if kept && !self.holds_text(part.node, 0) {
                continue;
            }
            match self.length(part.node) {
                Some(len) if len.saturating_sub(from) <= at => at -= len.saturating_sub(from),
                None if at == 0 && self.may_be_empty(part.node) => {}
                _ => return,
            }
        }
    }

    /// How many elements a list literal holds, when it shows them all.
    fn length(&mut self, n: u32) -> Option<usize> {
        let Some(ValueKind::Container { container, entries }) = self.kind(n) else {
            return None;
        };
        if !self.spend(entries.len() / COPIED_PER_STEP) {
            return None;
        }
        let shown = !matches!(container, ContainerKind::Dict | ContainerKind::Object)
            && entries.iter().all(|e| e.key.is_none())
            && !self.is_added_to(n);
        let by_loop = match entries.as_slice() {
            [only] => {
                let x = self.beside(n, only.value)?;
                self.round_item(Rounds::Loop(n), x, true).is_some()
            }
            _ => false,
        };
        (shown && !by_loop).then_some(entries.len())
    }

    /// Value `x` takes the first place of list `n`. Made from the item of the rounds that fill
    /// the list, it is the one made from the first item there: what else it is made of is part
    /// of every element alike, and whether it says which program runs is not known. With `kept`,
    /// or where a condition may leave the value made at `at` out, it is the first item left in.
    fn first_round(
        &mut self,
        rounds: Rounds,
        n: u32,
        (edge, x, at): (Option<u32>, u32, u32),
        rest: &[Place],
        kept: bool,
    ) {
        let way = if rest.is_empty() && self.tainted(x) {
            self.round_item(rounds, x, false)
        } else {
            None
        };
        let Some((way, items)) = way else {
            return self.step(n, edge, x, rest);
        };
        let first = match rounds {
            Rounds::Loop(_) => self.first_left_in(at, &way, kept),
            Rounds::Callback(_) => Place::start(kept),
        };
        let depth = self.path.len();
        let filled = self.filled;
        if let Rounds::Loop(list) = rounds {
            self.filled = Some(list);
        }
        let mut into = n;
        let mut by = edge;
        let mut source = false;
        for v in way.into_iter().chain(std::iter::once(items)) {
            let edge = by.take().or_else(|| edge_between(self.tn.graph, v, into));
            self.path.push((into, edge));
            into = v;
            source = (self.tn.seeds)(v) & self.bit != 0;
            if source {
                self.found(v);
                break;
            }
        }
        if !source {
            // What a library call goes over is a value of the function that calls it.
            let left = match rounds {
                Rounds::Callback(_) => self.calls.pop(),
                Rounds::Loop(_) => None,
            };
            self.look(items, &[first]);
            self.calls.extend(left);
        }
        self.path.truncate(depth);
        self.filled = filled;
    }

    /// The way from `x`, a value of a list that `rounds` fill, to the item it is made from, and
    /// what the rounds go over; `None` when it is made from no item. A list inside `x` has loops
    /// of its own, and a built text is the item where it starts with it, or, with `texts`,
    /// wherever it holds it.
    fn round_item(&mut self, rounds: Rounds, x: u32, texts: bool) -> Option<(Vec<u32>, u32)> {
        let mut reached: Vec<(u32, usize)> = vec![(x, 0)];
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        let mut open: Vec<usize> = vec![0];
        while let Some(i) = open.pop() {
            let &(v, _) = reached.get(i)?;
            if !self.in_rounds(rounds, v) || !seen.insert(v) {
                continue;
            }
            let Some(kind) = self.kind(v) else {
                continue;
            };
            if let Some(items) = self.gone_over(rounds, v) {
                let mut way = vec![v];
                let mut at = i;
                while at != 0 {
                    at = reached.get(at)?.1;
                    way.push(reached.get(at)?.0);
                }
                way.reverse();
                return Some((way, items));
            }
            if let ValueKind::Iter { .. } = kind {
                continue;
            }
            let made_of = match kind {
                ValueKind::Concat { .. } if !texts => self.opening(v).into_iter().collect(),
                _ => self.made_of(v, kind),
            };
            if !self.spend(1 + made_of.len()) {
                return None;
            }
            for o in made_of.into_iter().rev() {
                open.push(reached.len());
                reached.push((o, i));
            }
        }
        None
    }

    /// What `rounds` go over, when `v` is what one round is given of it.
    fn gone_over(&self, rounds: Rounds, v: u32) -> Option<u32> {
        match (rounds, self.kind(v)?) {
            (Rounds::Loop(_), ValueKind::Iter { iterable }) => self.beside(v, *iterable),
            (Rounds::Callback(call), ValueKind::Param { .. }) => {
                let receiver = self.receiver(call)?;
                let mut into = self.tn.graph.in_edges(v);
                into.any(|(_, e)| e.src == receiver && e.kind == EdgeKind::CallbackArg { call })
                    .then_some(receiver)
            }
            _ => None,
        }
    }

    /// True when `v` is made in one of `rounds`.
    fn in_rounds(&self, rounds: Rounds, v: u32) -> bool {
        match rounds {
            Rounds::Loop(list) => self.fills(list, v),
            Rounds::Callback(call) => {
                let func = self.env.prog.value_fn.get(v as usize);
                func.is_some_and(|&func| self.calls_back(call, func))
            }
        }
    }

    /// True when library call `gc` calls function `func` back, as a callback rule says.
    fn calls_back(&self, gc: u32, func: u32) -> bool {
        let info = self.tn.calls.get(gc as usize);
        info.is_some_and(|info| info.rule_callbacks.iter().any(|cb| cb.func == func))
    }

    /// The value that call `gc` works on.
    fn receiver(&self, gc: u32) -> Option<u32> {
        let prog = self.env.prog;
        let g = *prog.call_fn.get(gc as usize)?;
        prog.node(g, prog.call(gc).receiver?)
    }

    /// True when `v` is made while list `list` is filled: written inside the literal
    /// (`[part.strip() for part in parts]`), or after it.
    fn fills(&self, list: u32, v: u32) -> bool {
        let prog = self.env.prog;
        let within = || {
            let (list, v) = (prog.span(list), prog.span(v));
            list.start_byte <= v.start_byte && v.end_byte <= list.end_byte
        };
        prog.value_fn.get(list as usize) == prog.value_fn.get(v as usize) && (v > list || within())
    }

    /// The values `v` is made from in its own function, but for the elements of a literal.
    fn made_of(&self, v: u32, kind: &ValueKind) -> Vec<u32> {
        let prog = self.env.prog;
        let of: Vec<ValueId> = match kind {
            ValueKind::Checked { value, .. }
            | ValueKind::Await { value }
            | ValueKind::Spread { value } => vec![*value],
            ValueKind::Field { base, .. }
            | ValueKind::Index { base, .. }
            | ValueKind::Unpack { base, .. } => vec![*base],
            ValueKind::Phi { inputs } | ValueKind::Select { inputs } => inputs.clone(),
            ValueKind::Op { operands, .. } => operands.clone(),
            ValueKind::Concat { parts } => parts
                .iter()
                .filter_map(|p| match p {
                    StrPart::Val { value } => Some(*value),
                    StrPart::Lit { .. } => None,
                })
                .collect(),
            ValueKind::Call { .. } => match self.made_by(v) {
                Some(gc) => {
                    let call = prog.call(gc);
                    let args = call.args.iter().map(|a| a.value);
                    call.receiver.into_iter().chain(args).collect()
                }
                None => Vec::new(),
            },
            _ => Vec::new(),
        };
        of.into_iter().filter_map(|o| self.beside(v, o)).collect()
    }

    /// The program at `places` of a dict or object literal.
    fn mapping(&mut self, n: u32, container: ContainerKind, entries: &[Entry], places: &[Place]) {
        let Some((first, rest)) = places.split_first() else {
            return;
        };
        let picked: Vec<usize> = match first {
            Place::Named(name) => entries_read_with(container, entries, name, |_| 0)
                .into_iter()
                .collect(),
            Place::Each => (0..entries.len()).collect(),
            // The order of its values (`Object.values(options)`) is not followed.
            Place::At(_) | Place::Kept => {
                self.moved |= self.tainted(n);
                return;
            }
            Place::Somewhere => return,
        };
        for i in picked {
            if !self.spend(1) {
                return;
            }
            let Some(e) = entries.get(i) else { continue };
            let Some(x) = self.beside(n, e.value) else {
                continue;
            };
            match e.key {
                Some(EntryKey::Spread) => self.step(n, None, x, places),
                Some(EntryKey::Computed { .. }) if *first != Place::Each => {}
                _ => self.step(n, None, x, rest),
            }
        }
        // Another mapping merged into it (`options.update(extra)`).
        let merged: Vec<(u32, u32)> = self
            .tn
            .graph
            .in_edges(n)
            .filter(|(_, e)| matches!(e.kind, EdgeKind::Propagator { .. }))
            .map(|(ei, e)| (ei, e.src))
            .collect();
        for (ei, src) in merged {
            self.step(n, Some(ei), src, places);
        }
    }

    /// The program at the start of a built text.
    fn text(&mut self, n: u32, places: &[Place]) {
        match places.first() {
            Some(place) if place.is_start() => {
                if let Some(v) = self.opening(n) {
                    self.step(n, None, v, places);
                }
            }
            // What stands further in, the text does not show.
            Some(Place::At(_)) => self.moved = true,
            _ => {}
        }
    }

    /// The value that the built text `n` starts with, but for blanks; `None` when it starts with
    /// a fixed text.
    fn opening(&mut self, n: u32) -> Option<u32> {
        let mut items: Vec<Item> = Vec::new();
        let steps = flatten(self.env, self.tn.consts, n, 0, &mut items);
        if !self.spend(steps) {
            return None;
        }
        let blank = |item: &Item| matches!(item, Item::Lit(text) if text.trim().is_empty());
        match items.into_iter().find(|item| !blank(item)) {
            Some(Item::Val(v)) => Some(v),
            _ => None,
        }
    }

    /// The call through which the walk entered the function value `n` is in, if it did.
    fn entered_by(&self, n: u32) -> Option<u32> {
        let func = *self.env.prog.value_fn.get(n as usize)?;
        let entered = self.calls.last()?;
        let targets = &self.tn.calls.get(entered.call as usize)?.targets;
        let runs = targets.iter().any(|tg| tg.func == func) || self.calls_back(entered.call, func);
        runs.then_some(entered.call)
    }

    /// The program at `places` of parameter `n`: what the calls pass, or the one call through
    /// which the walk entered the function.
    fn parameter(&mut self, n: u32, param: u32, places: &[Place]) {
        let prog = self.env.prog;
        let Some(&g) = prog.value_fn.get(n as usize) else {
            return;
        };
        let f = prog.func(g);
        let Some(kind) = f.params.get(param as usize).map(|p| p.kind) else {
            return;
        };
        let by = self.entered_by(n);
        // One for each value a call passes, however many arguments it is.
        let mut passed: Vec<(u32, u32, u32)> = Vec::new();
        let mut named: FxHashSet<(u32, u32)> = FxHashSet::default();
        let mut default: Vec<(u32, u32)> = Vec::new();
        let mut given: Vec<(u32, u32, Vec<Place>)> = Vec::new();
        for (ei, e) in self.tn.graph.in_edges(n) {
            match e.kind {
                EdgeKind::Arg { call } if by.is_none_or(|by| by == call) => {
                    if named.insert((call, e.src)) {
                        passed.push((call, ei, e.src));
                    }
                }
                // A library call gives its callback the elements of the value it works on, one
                // after the other, and other values (the start of `reduce`) as they are.
                EdgeKind::CallbackArg { call } if by.is_none_or(|by| by == call) => {
                    let there = match by {
                        _ if self.receiver(call) != Some(e.src) => places.to_vec(),
                        Some(_) => inside(Place::At(0), places),
                        None => inside(Place::Each, places),
                    };
                    given.push((ei, e.src, there));
                }
                EdgeKind::Local(_) => default.push((ei, e.src)),
                _ => {}
            }
        }
        for (ei, src) in default {
            self.step(n, Some(ei), src, places);
        }
        // The arguments are values of the function that calls.
        let left = by.and_then(|_| self.calls.pop());
        for (ei, src, there) in given {
            self.step(n, Some(ei), src, &there);
        }
        match kind {
            ParamKind::VarArgs => {
                let named = f
                    .params
                    .iter()
                    .filter(|p| p.kind == ParamKind::Positional)
                    .count();
                let mut calls: Vec<u32> = passed.iter().map(|&(call, ..)| call).collect();
                calls.sort_unstable();
                calls.dedup();
                for call in calls {
                    let parts = self.collected(call, named);
                    self.in_order(n, &parts, places);
                }
            }
            ParamKind::KwArgs => {
                let mut arguments: FxHashMap<u32, ByValue<'_>> = FxHashMap::default();
                for (call, ei, src) in passed {
                    let of_call = arguments.entry(call).or_insert_with(|| self.by_value(call));
                    for a in of_call.get(&src).into_iter().flatten() {
                        if !self.spend(1) {
                            break;
                        }
                        match (&a.keyword, places.split_first()) {
                            (Some(k), Some((Place::Named(name), rest))) if k == name => {
                                self.step(n, Some(ei), src, rest);
                            }
                            (None, _) if a.spread == Some(SpreadKind::Keyword) => {
                                self.step(n, Some(ei), src, places);
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {
                let mut arguments: FxHashMap<u32, ByValue<'_>> = FxHashMap::default();
                for (call, ei, src) in passed {
                    let of_call = arguments.entry(call).or_insert_with(|| self.by_value(call));
                    let spread = of_call
                        .get(&src)
                        .is_some_and(|args| args.iter().any(|a| a.spread.is_some()));
                    // Which element of a spread argument fills the parameter is not known.
                    if spread {
                        self.step(n, Some(ei), src, &inside(Place::Somewhere, places));
                    } else {
                        self.step(n, Some(ei), src, places);
                    }
                }
            }
        }
        self.calls.extend(left);
    }

    /// The arguments of call `gc` by their values.
    fn by_value(&mut self, gc: u32) -> ByValue<'a> {
        let prog = self.env.prog;
        let mut out = ByValue::default();
        let args = &prog.call(gc).args;
        if let Some(&g) = prog.call_fn.get(gc as usize)
            && self.spend(args.len() / COPIED_PER_STEP)
        {
            for a in args {
                if let Some(x) = prog.node(g, a.value) {
                    out.entry(x).or_default().push(a);
                }
            }
        }
        out
    }

    /// The arguments of call `gc` that a parameter collecting them after `named` others holds.
    fn collected(&mut self, gc: u32, named: usize) -> Vec<Part> {
        let prog = self.env.prog;
        let Some(&g) = prog.call_fn.get(gc as usize) else {
            return Vec::new();
        };
        if !self.spend(prog.call(gc).args.len() / COPIED_PER_STEP) {
            return Vec::new();
        }
        let mut parts: Vec<Part> = Vec::new();
        let mut open = named;
        for a in &prog.call(gc).args {
            let spread = match a.spread {
                None if a.keyword.is_none() => false,
                Some(SpreadKind::Positional) => true,
                _ => continue,
            };
            if !spread && open > 0 {
                open -= 1;
                continue;
            }
            // A spread fills the parameters before this one first.
            let from = std::mem::take(&mut open);
            if let Some(node) = prog.node(g, a.value) {
                parts.push(Part {
                    node,
                    elements_from: spread.then_some(from),
                });
            }
        }
        parts
    }

    /// The program at `places` of a value that others hand on: a merge, a name, a field, an
    /// awaited value, an element a loop yields, or the result of a call.
    fn handed_on(&mut self, n: u32, places: &[Place]) {
        let own = self.made_by(n);
        let by = self.entered_by(n);
        let mut returned: Vec<(u32, u32, u32)> = Vec::new();
        let mut collected: Vec<(u32, u32, u32)> = Vec::new();
        let mut entries: Vec<(u32, u32)> = Vec::new();
        let graph = self.tn.graph;
        for (ei, e) in graph.in_edges(n) {
            if e.kind.summary_only() || e.keep & self.bit == 0 || !self.tainted(e.src) {
                continue;
            }
            let places = match e.kind {
                EdgeKind::Local(StepKind::Field) => self.field_of(n, e.src, places),
                EdgeKind::Local(StepKind::Assign)
                | EdgeKind::Capture
                | EdgeKind::Load
                | EdgeKind::Store => places.to_vec(),
                EdgeKind::Propagator { call, atom } if own == Some(call) => {
                    match self.copied(call, atom, e.src, places) {
                        Some(places) => places,
                        None => continue,
                    }
                }
                // Into the result, or into a read of one entry of it (`returns`).
                EdgeKind::Ret { call } => {
                    returned.push((ei, e.src, call));
                    continue;
                }
                EdgeKind::CallbackRet { call } if own == Some(call) => {
                    collected.push((ei, e.src, call));
                    continue;
                }
                // The entry of a literal that a call passes, into the read of it (`arguments`).
                EdgeKind::Arg { call } if by.is_none_or(|by| by == call) => {
                    entries.push((ei, e.src));
                    continue;
                }
                _ => continue,
            };
            self.step(n, Some(ei), e.src, &places);
        }
        let left = by.and_then(|_| self.calls.pop());
        for (ei, src) in entries {
            self.step(n, Some(ei), src, places);
        }
        self.calls.extend(left);
        for (ei, src, call) in collected {
            self.collected_by(n, ei, src, call, places);
        }
        for (ei, src, call) in returned {
            if self.calls.iter().any(|c| c.call == call) {
                continue;
            }
            let Some(places) = self.given_back(src, places) else {
                continue;
            };
            self.calls.push(Entered {
                call,
                result: n,
                depth: self.path.len(),
            });
            self.step(n, Some(ei), src, &places);
            self.calls.pop();
        }
    }

    /// The program at `places` of `n`, the result of library call `gc`, made of what the callback
    /// it runs returns, `x`: the list itself (`flatMap`, `reduce`), or an element (`map`).
    fn collected_by(&mut self, n: u32, edge: u32, x: u32, gc: u32, places: &[Place]) {
        let known = self.in_rounds(Rounds::Callback(gc), x);
        if !known || self.calls.iter().any(|c| c.call == gc) {
            return;
        }
        self.calls.push(Entered {
            call: gc,
            result: n,
            depth: self.path.len(),
        });
        self.step(n, Some(edge), x, places);
        if let Some((first, rest)) = places.split_first()
            && first.is_start()
        {
            let kept = *first == Place::Kept;
            self.first_round(Rounds::Callback(gc), n, (Some(edge), x, x), rest, kept);
        }
        self.calls.pop();
    }

    /// `places` inside the result of a function of the scan, as places inside `src`, which it
    /// returns. What a generator yields are the elements of its result, in the order they are
    /// written; `None` for one that is not known to be at the place.
    fn given_back(&self, src: u32, places: &[Place]) -> Option<Vec<Place>> {
        let prog = self.env.prog;
        let g = *prog.value_fn.get(src as usize)?;
        if !prog.func(g).is_generator {
            return Some(places.to_vec());
        }
        let (first, rest) = places.split_first()?;
        let yielded_first = prog.returned(g).first().and_then(|&v| prog.node(g, v));
        let there = match first {
            Place::At(0) | Place::Kept => yielded_first == Some(src),
            Place::Each => true,
            _ => false,
        };
        there.then(|| rest.to_vec())
    }

    /// `places` inside value `n`, a read of `src`, as places inside `src`.
    fn field_of(&self, n: u32, src: u32, places: &[Place]) -> Vec<Place> {
        match self.kind(n) {
            Some(ValueKind::Field { base, name }) if self.beside(n, *base) == Some(src) => {
                inside(Place::named(name), places)
            }
            Some(ValueKind::Index { .. }) => inside(Place::Each, places),
            // The first round of a loop that fills a list gives its first element.
            Some(ValueKind::Iter { .. }) => match self.filled {
                Some(list) if self.fills(list, n) => {
                    inside(Place::start(places.first() == Some(&Place::Kept)), places)
                }
                _ => inside(Place::Each, places),
            },
            // The entry of a literal.
            _ => places.to_vec(),
        }
    }

    /// `places` inside the result of call `gc`, a copy or a part of `src` by a propagator row, as
    /// places inside `src`; `None` when `src` is not the value the call works on.
    fn copied(&mut self, gc: u32, atom: u32, src: u32, places: &[Place]) -> Option<Vec<Place>> {
        let prog = self.env.prog;
        let g = *prog.call_fn.get(gc as usize)?;
        let receiver = prog.call(gc).receiver.and_then(|r| prog.node(g, r));
        let atom = self.tn.graph.prop_atoms.get(atom as usize)?;
        // `options.get("cmd", default)` gives the entry of the receiver, or the default.
        if let Some(place @ (Place::At(_) | Place::Kept)) = places.first()
            && (atom.reorders || atom.from_index.is_some())
        {
            let slice = match atom.from_index {
                Some(index) if !atom.reorders => Slice {
                    start: self.given_index(gc, g, index.arg),
                    step: Limit::LeftOut,
                },
                _ => Slice {
                    start: Limit::Unknown,
                    step: Limit::LeftOut,
                },
            };
            let rest = places.get(1..).unwrap_or_default();
            return self
                .sliced(src, slice, place)
                .map(|place| inside(place, rest));
        }
        if atom.key.is_some() {
            if receiver != Some(src) {
                return Some(places.to_vec());
            }
            let place = match self.tn.graph.key_call(gc) {
                Some(read) => Place::named(&read.key),
                None => Place::Somewhere,
            };
            return Some(inside(place, places));
        }
        let first = receiver == Some(src) || self.leads(gc, g, receiver, src);
        first.then(|| places.to_vec())
    }

    /// The index that argument `arg` of call `gc` in function `g` holds.
    fn given_index(&self, gc: u32, g: u32, arg: u32) -> Limit {
        let prog = self.env.prog;
        let args = &prog.call(gc).args;
        if args
            .iter()
            .any(|a| a.spread.is_some() || a.keyword.is_some())
        {
            return Limit::Unknown;
        }
        match args.get(arg as usize) {
            None => Limit::LeftOut,
            Some(a) => prog
                .node(g, a.value)
                .and_then(|n| int_literal(prog, n))
                .map_or(Limit::Unknown, Limit::At),
        }
    }

    /// True when argument `src` of call `gc` in function `g`, which works on `receiver`, may give
    /// the result its first element: nothing in front of it surely holds one. Lists that one call
    /// joins come in the order of its arguments, behind its receiver (`[].concat(cmd)`).
    fn leads(&mut self, gc: u32, g: u32, receiver: Option<u32>, src: u32) -> bool {
        let (prog, tn) = (self.env.prog, self.tn);
        let args = &prog.call(gc).args;
        let mut leading = match self.leading.remove(&gc) {
            Some(leading) => leading,
            None => {
                let behind = receiver.is_some_and(|r| !self.names_code(r) && !self.may_be_empty(r));
                Leading {
                    values: FxHashSet::default(),
                    looked_at: if behind { args.len() } else { 0 },
                }
            }
        };
        while !leading.values.contains(&src)
            && let Some(a) = args.get(leading.looked_at)
        {
            leading.looked_at += 1;
            let Some(x) = prog.node(g, a.value) else {
                continue;
            };
            // A value given by name has no place among the others.
            if leading.values.insert(x) && a.keyword.is_none() {
                let mut visits = 0;
                let holds = min_len_within(self.env, tn.graph, x, &mut visits) > 0;
                if holds || !self.spend(1 + visits as usize) {
                    leading.looked_at = args.len();
                }
            }
        }
        let leads = leading.values.contains(&src);
        self.leading.insert(gc, leading);
        leads
    }

    /// True when `n` names code, not a value: a module, a class or a built-in namespace.
    fn names_code(&mut self, n: u32) -> bool {
        let mut open: Vec<u32> = vec![n];
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        while let Some(v) = open.pop() {
            if !seen.insert(v) {
                continue;
            }
            if !self.spend(1) {
                return false;
            }
            let of_class = self.tn.facts.get(v as usize).is_some_and(|f| {
                f.ents
                    .iter()
                    .any(|e| matches!(e, Ent::Module(_) | Ent::Class(_)))
            });
            if of_class {
                return true;
            }
            match self.kind(v) {
                Some(ValueKind::Import { .. }) => return true,
                Some(ValueKind::Field { base, .. }) => open.extend(self.beside(v, *base)),
                Some(ValueKind::Global { .. } | ValueKind::Capture { .. }) => {
                    match self.tn.st.res.get(&v) {
                        Some(res) if !res.nodes.is_empty() => {
                            open.extend(res.nodes.iter().copied());
                        }
                        // A name nothing in the scan binds.
                        _ => return true,
                    }
                }
                Some(_) => {}
                None => {
                    let sources = self
                        .t
                        .node_slot(v)
                        .and_then(|s| self.t.slots.static_sources.get(s as usize));
                    open.extend(sources.into_iter().flatten().copied());
                }
            }
        }
        false
    }

    /// True when calls add values to `n` after it was made.
    fn is_added_to(&self, n: u32) -> bool {
        let own = self.made_by(n);
        self.tn.graph.in_edges(n).any(|(_, e)| match e.kind {
            EdgeKind::Propagator { call, .. } => own != Some(call),
            _ => false,
        })
    }

    /// True when list `n` may hold no element on some path to here.
    fn may_be_empty(&mut self, n: u32) -> bool {
        !self.is_added_to(n) && self.starts_empty(n, Empty::Any)
    }

    /// True when list `n` may hold no element where it is made, whatever is added to it later:
    /// an empty literal, a copy of one, or what a merge, a name or a parameter hands on of one.
    /// A value that stands for no list (`None`, an empty text) holds none either, unless only
    /// lists count.
    fn starts_empty(&mut self, n: u32, what: Empty) -> bool {
        self.starts_empty_at(n, what, 0, &mut FxHashSet::default())
    }

    fn starts_empty_at(
        &mut self,
        n: u32,
        what: Empty,
        depth: usize,
        seen: &mut FxHashSet<u32>,
    ) -> bool {
        if depth >= MAX_TARGET_DEPTH {
            self.env.hits.note(Bound::TargetDepth, self.root);
            return false;
        }
        if !seen.insert(n) || !self.spend(1 + self.tn.graph.in_degree(n)) {
            return false;
        }
        let mut hollow = |w: &mut Self, x: Option<u32>| {
            x.is_some_and(|x| !w.is_added_to(x) && w.starts_empty_at(x, what, depth + 1, seen))
        };
        match self.kind(n) {
            Some(ValueKind::Container { container, entries }) => {
                !matches!(container, ContainerKind::Dict | ContainerKind::Object)
                    && entries.iter().all(|e| {
                        matches!(e.key, Some(EntryKey::Spread)) && {
                            let x = self.beside(n, e.value);
                            hollow(self, x)
                        }
                    })
            }
            Some(ValueKind::Op { operands, .. }) => operands.iter().rev().all(|&o| {
                let x = self.beside(n, o);
                hollow(self, x)
            }),
            Some(ValueKind::Const { value }) => match value {
                _ if what == Empty::List => false,
                Const::Null | Const::Undefined => true,
                Const::Str(text) => text.is_empty(),
                _ => false,
            },
            Some(ValueKind::Concat { .. }) => false,
            _ => {
                let own = self.made_by(n);
                // A library call that only passes on what it is given, given nothing: `list()`.
                if let Some(gc) = own
                    && self
                        .tn
                        .calls
                        .get(gc as usize)
                        .is_some_and(|info| !info.propagators.is_empty())
                {
                    let call = self.env.prog.call(gc);
                    let receiver = call.receiver.and_then(|r| self.beside(n, r));
                    if call.args.is_empty() && receiver.is_none_or(|r| self.names_code(r)) {
                        return true;
                    }
                }
                let mut from: Vec<u32> = Vec::new();
                for (_, e) in self.tn.graph.in_edges(n) {
                    match e.kind {
                        EdgeKind::Local(StepKind::Assign)
                        | EdgeKind::Capture
                        | EdgeKind::Load
                        | EdgeKind::Store
                        | EdgeKind::Arg { .. }
                        | EdgeKind::CallbackArg { .. } => from.push(e.src),
                        EdgeKind::Ret { call } | EdgeKind::Propagator { call, .. }
                            if own == Some(call) =>
                        {
                            from.push(e.src);
                        }
                        _ => {}
                    }
                }
                from.into_iter().any(|x| hollow(self, Some(x)))
            }
        }
    }

    /// The first value calls add to list `n`, which starts empty, in the order they are written.
    /// A call that a condition may leave out (`if slow: cmd.append("nice")`) comes before the
    /// others of its branch only: what is added behind the branch may be the first too. With
    /// `kept`, so may what is added behind a value that may be empty.
    fn first_added(&mut self, n: u32, rest: &[Place], kept: bool) {
        let prog = self.env.prog;
        let own = self.made_by(n);
        // The calls that add to the list, each with the edges from what it adds.
        let mut adding: BTreeMap<u32, FxHashMap<u32, u32>> = BTreeMap::new();
        for (ei, e) in self.tn.graph.in_edges(n) {
            if let EdgeKind::Propagator { call, .. } = e.kind
                && own != Some(call)
            {
                adding.entry(call).or_default().entry(e.src).or_insert(ei);
            }
        }
        let mut branches = Branches::beside(self, n);
        for (gc, edges) in adding {
            if !self.spend(1) {
                return;
            }
            let call = prog.call(gc);
            let here = prog.call_fn.get(gc as usize) == prog.value_fn.get(n as usize);
            let branch = here.then(|| branches.of(call.result)).flatten();
            if here && branches.is_covered(call.result) {
                continue;
            }
            let rows = self.tn.calls.get(gc as usize).map(|info| &info.propagators);
            // A row that says where the value goes tells it from the index (`insert(i, x)`).
            let placed = rows.and_then(|rows| rows.iter().find(|a| a.at.is_some()));
            let added = match placed.and_then(|a| a.from.first()) {
                Some(from) => args_for_ref(call, from).first().map(|&v| (false, v)),
                None => call
                    .args
                    .iter()
                    .find(|a| a.keyword.is_none())
                    .map(|a| (a.spread.is_some(), a.value)),
            };
            let Some((spread, x, at)) = added.and_then(|(spread, v)| {
                let g = *prog.call_fn.get(gc as usize)?;
                Some((spread, prog.node(g, v)?, prog.node(g, call.result)?))
            }) else {
                continue;
            };
            let edge = edges.get(&x).copied();
            // `append(x)` and `extend(x)` are one row: a value not known to be a list is taken
            // as one element, and as a list that may be empty where it may be one.
            if !spread && !self.holds_elements(x) {
                self.first_round(Rounds::Loop(n), n, (edge, x, at), rest, kept);
            } else {
                self.step(n, edge, x, &inside(Place::start(kept), rest));
            }
            let gives_none = self.may_be_empty(x)
                || self.may_have_no_round(n, x)
                || (kept && !self.holds_text(x, 0));
            match branch {
                _ if gives_none => {}
                Some(end) => branches.covered = end,
                None => return,
            }
        }
    }

    /// Which item of a loop is the first whose round adds an element, where `at` adds it and `way`
    /// leads from the element to the item. A condition that only asks whether the item is empty
    /// leaves every other in; under any other condition, each may be the first.
    fn first_left_in(&mut self, at: u32, way: &[u32], kept: bool) -> Place {
        let prog = self.env.prog;
        let (ranges, base) = prog.conditional(at);
        if !self.spend(ranges.len()) {
            return Place::Each;
        }
        let holds = |&(first, end): &(ValueId, ValueId), node: Option<&u32>| {
            node.and_then(|n| n.checked_sub(base))
                .is_some_and(|v| (first..end).contains(&v))
        };
        let item = way.last();
        let conditions = ranges
            .iter()
            .filter(|&r| holds(r, Some(&at)) && !holds(r, item));
        match conditions.count() {
            0 => Place::start(kept),
            1 if way.iter().any(|&v| self.asks_if_empty(v)) => Place::Kept,
            _ => Place::Each,
        }
    }

    /// True when `v` is an item that passed a condition which leaves out empty ones only
    /// (`if part`, `if part is not None`, `if part != ""`).
    fn asks_if_empty(&self, v: u32) -> bool {
        let prog = self.env.prog;
        let Some(ValueKind::Checked { value, check }) = self.kind(v) else {
            return false;
        };
        let check = prog
            .value_fn
            .get(v as usize)
            .and_then(|&g| prog.func(g).checks.get(*check as usize));
        let nothing = |o: ValueId| match self.beside(v, o).and_then(|o| self.kind(o)) {
            Some(ValueKind::Const { value }) => match value {
                Const::Null => true,
                Const::Str(text) => text.is_empty(),
                _ => false,
            },
            _ => false,
        };
        match check.map(|c| &c.formula) {
            Some(Formula::Atom { value: asked }) => asked == value,
            Some(Formula::Compare {
                op: CompareOp::IsNot | CompareOp::NotEq,
                value: asked,
            }) => match self.beside(v, *asked).and_then(|o| self.kind(o)) {
                Some(ValueKind::Op { operands, .. }) => {
                    matches!(operands.as_slice(), [a, b] if a == value && nothing(*b))
                }
                _ => false,
            },
            _ => false,
        }
    }

    /// True when `x` surely holds a text that is not empty, or is a list with one.
    fn holds_text(&mut self, x: u32, depth: usize) -> bool {
        if depth >= MAX_TARGET_DEPTH {
            self.env.hits.note(Bound::TargetDepth, self.root);
            return false;
        }
        if !self.spend(1) {
            return false;
        }
        match self.kind(x) {
            Some(ValueKind::Concat { parts }) => parts
                .iter()
                .any(|p| matches!(p, StrPart::Lit { text } if !text.is_empty())),
            Some(ValueKind::Container { container, entries })
                if !matches!(container, ContainerKind::Dict | ContainerKind::Object) =>
            {
                entries.iter().any(|e| {
                    let x = self.beside(x, e.value);
                    x.is_some_and(|x| self.holds_text(x, depth + 1))
                })
            }
            Some(ValueKind::Phi { inputs } | ValueKind::Select { inputs }) => {
                inputs.iter().all(|&i| {
                    let x = self.beside(x, i);
                    x.is_some_and(|x| self.holds_text(x, depth + 1))
                })
            }
            _ => const_str(self.env, self.t, self.tn.st, x, 0)
                .is_some_and(|text| self.spend(text.len() / COPIED_PER_STEP) && !text.is_empty()),
        }
    }

    /// True when `x`, added to list `n`, is made from the item of a loop that may have none.
    fn may_have_no_round(&mut self, n: u32, x: u32) -> bool {
        self.round_item(Rounds::Loop(n), x, true)
            .is_some_and(|(_, items)| self.may_be_empty(items))
    }

    /// True when `x`, added to a list, is known to be a list: its elements are added.
    fn holds_elements(&self, x: u32) -> bool {
        let (env, tn) = (self.env, self.tn);
        let list = |x: u32| {
            shape_of(env, self.t, tn.st, tn.facts, x) == Shape::List
                || min_len(env, tn.graph, x) > 0
        };
        match self.kind(x) {
            Some(ValueKind::Op { operands, .. }) => {
                operands.iter().filter_map(|&o| self.beside(x, o)).any(list)
            }
            _ => list(x),
        }
    }
}
