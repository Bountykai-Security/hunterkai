//! Checks the engine sees and cannot work out.
//!
//! `if not is_safe_url(target): return` decides whether `target` goes on to a redirect. Whether
//! `is_safe_url` rejects every harmful value is more than the engine can tell, and so is
//! whether the flow behind it is a vulnerability. Such a finding is held at Plausible with the
//! check in its undecided condition: "only if the check is_safe_url(target) (app/views.py:52)
//! lets a harmful value through". It stays in every report; nothing is dropped or cleared here.
//!
//! A worthless check must not hide a real finding, so a check counts only when both hold:
//!
//! * **It decides.** The next step of the flow runs only on one outcome of the test: it stands
//!   in that branch, or the other outcome left before it, or the other outcome gives the value
//!   another content. The lowering keeps no control flow, so a worker writes a table of the
//!   tests of every file from its syntax tree ([`hunterkai_core::decisions`]); [`places`] looks
//!   up what a step stands behind. A call whose result nobody uses decides when every function
//!   it runs raises on a test of the value.
//! * **It looks at what the value holds**, and says something about the class ([`votes`],
//!   [`origins`], [`texts`]), and nothing writes another value there afterwards ([`rewrites`]).
//!
//! # Ways around
//!
//! A witness is one way to a sink, and a check on it says nothing about the other ways. From
//! the sink this module walks back over the edges a witness may take, with the tests each step
//! stands behind, and stops where one of them counts for the value at hand. When any way gets
//! back to the finding's root cause without a check, the finding stays as it is. So does a
//! finding whose ways pass the two outcomes of one test: the step then follows whatever the
//! check says.
//!
//! The tests around a step hold for the call of the function they stand in. They are left
//! behind when a way enters or leaves a function, passes state kept outside of one, or goes
//! back into an earlier turn of a loop. A check of a value that is decoded, cut or taken apart
//! afterwards says nothing about what reaches the sink ([`Changes`]), and one of a variable or an
//! object says nothing about what is written into it later.
//!
//! Every bound errs the same way: a finding whose question is cut stays as it is.

mod harmful;
mod named;
mod origins;
mod patterns;
mod places;
mod rewrites;
mod texts;
mod votes;

use std::collections::VecDeque;
use std::rc::Rc;

use hunterkai_core::VulnClass;
use hunterkai_core::decisions::{Decisions, Place, Return, Test};
use hunterkai_ir::{CallKind, FunctionKind, OpKind, StoreTarget, StrPart, ValueKind};
use hunterkai_specs::PathOp;
use hunterkai_specs::value_checks::Says;
use rustc_hash::{FxHashMap, FxHashSet};

use self::origins::Origin;
use self::patterns::Patterns;
use self::places::{FileTests, Returned, place};
use self::rewrites::{Captured, Writes};
use self::votes::{Asked, Given, Judged, Vote};
use crate::bounds::Bound;
use crate::facts::SlotKey;
use crate::graph::{Edge, EdgeKind, SumTo, Trans};
use crate::sinks::SiteRef;
use crate::test_code::TestCode;
use crate::witness::{WitnessCtx, inner_edge, port_nodes_of};

/// Most work for one finding: a place on a way back from its sink is one step, and so are a
/// test asked about a value, eight conditions kept of a way and eight edges or values looked at
/// to tell what else reaches the sink.
pub(crate) const MAX_WALK_STEPS: u64 = 50_000;
/// Deepest nesting of called functions walked through for the checks inside them.
pub(crate) const MAX_WALK_DEPTH: u32 = 6;
/// Most conditions kept of one way, the nearest to its beginning first.
pub(crate) const MAX_CONDITIONS: usize = 512;
/// Answers about conditions kept for the next finding.
const MAX_KEPT_VOTES: usize = 1 << 15;
/// Parts of parts of a value are told apart up to this many: a value that lies this deep in
/// others, or deeper, counts as a part whatever is put around it later.
const MANY_PARTS: u8 = 3;
/// The set of no conditions.
const NO_CONDITIONS: u32 = 0;

/// What happens to a value between a place and the sink.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct Changes {
    /// Its text becomes another one: decoded, cut, replaced.
    rewritten: bool,
    /// Other text is put around it.
    joined: bool,
    /// It is joined to a path in a way that lets an absolute path start again.
    restarted: bool,
    /// How many times a part is taken of it; storing a value in a collection takes one back.
    parts: u8,
    /// A query takes it for a pattern or a part of one ([`crate::texts`]).
    patterned: bool,
}

impl Changes {
    /// The value reaches the sink with the text it has here.
    fn whole(&self) -> bool {
        !self.rewritten && self.parts == 0
    }

    fn and(self, other: Changes) -> Changes {
        Changes {
            rewritten: self.rewritten || other.rewritten,
            joined: self.joined || other.joined,
            restarted: self.restarted || other.restarted,
            parts: self.parts.saturating_add(other.parts).min(MANY_PARTS),
            patterned: self.patterned || other.patterned,
        }
    }

    /// What a function does to a value when that is not known: anything, on ways that put other
    /// text around it and on ways that do not.
    fn anything() -> Vec<Changes> {
        let all = Changes {
            rewritten: true,
            joined: true,
            restarted: true,
            parts: MANY_PARTS,
            patterned: true,
        };
        let alone = Changes {
            joined: false,
            ..all
        };
        vec![all, alone]
    }

    fn part(self) -> Changes {
        Changes {
            parts: self.parts.saturating_add(1).min(MANY_PARTS),
            ..self
        }
    }

    /// Stored into something the flow takes it back out of later.
    fn stored(self) -> Changes {
        Changes {
            parts: if self.parts == MANY_PARTS {
                MANY_PARTS
            } else {
                self.parts.saturating_sub(1)
            },
            ..self
        }
    }
}

/// A condition some code of function `g` stands behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Condition {
    g: u32,
    /// The code that stands behind it.
    code: Place,
    what: What,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum What {
    /// The test came out as `wanted`.
    Test { test: u32, wanted: bool },
    /// The call statement with this index in the file's table came back.
    Call { statement: u32 },
}

/// A check that counts: where it stands, and the outcome the flow needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Found {
    module: u32,
    at: Place,
    line: u32,
    /// Its index in the file's tests; None for a call statement.
    test: Option<u32>,
    statement: u32,
    wanted: bool,
}

/// A place on a way back from the sink.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct State {
    node: u32,
    down: bool,
    /// The conditions the later steps in the same call stand behind, as an index into the sets.
    set: u32,
    changes: Changes,
}

/// Where the ways of one walk end.
enum Goal<'k> {
    /// A source of this root cause: its atom, and whether it lies in test code.
    Root { atom: &'k str, test: bool },
    /// One of these values of the function the walk stays inside.
    Values { function: u32, values: Vec<u32> },
}

struct Task<'k> {
    class: VulnClass,
    bit: u64,
    goal: Goal<'k>,
    /// Only these values, those of one witness.
    only: Option<&'k FxHashSet<u32>>,
    depth: u32,
}

/// What a walk found.
#[derive(Clone, Default)]
struct Walked {
    /// A way to the goal without a check, or a cut walk.
    open: bool,
    /// The checks that end the other ways, in the order they were met.
    checks: Vec<Found>,
    /// What happens to the value on each of the open ways through a function, without repeats.
    changes: Vec<Changes>,
    /// The conditions of the open way to the root cause, as indices into the sets.
    passed: Vec<u32>,
}

/// What an answer about a condition depends on: the ways of the finding, the function and the
/// condition, the value asked about and what happens to it, and the class.
type AskedBefore = (u32, u32, What, u32, Given, Changes, VulnClass);

/// The question whether a finding stands behind a check, for the findings of one scan.
pub(crate) struct Decider<'c, 'w, 's> {
    w: &'c WitnessCtx<'w, 's>,
    /// Source facts by node.
    sources: &'c FxHashMap<u32, Vec<usize>>,
    test_code: TestCode<'s>,
    tables: FxHashMap<&'s str, &'s Decisions>,
    files: FxHashMap<u32, Option<Rc<FileTests<'s>>>>,
    returns: FxHashMap<u32, Rc<Vec<Return>>>,
    returned: FxHashMap<u32, Rc<Returned>>,
    /// Per function: the places of the functions defined right in it.
    nested: FxHashMap<u32, Rc<Vec<Place>>>,
    /// Per function: the places where it stores a value, by the value.
    stores: FxHashMap<u32, Rc<FxHashMap<u32, Vec<Place>>>>,
    /// Per function: the values its code does more with than test them.
    used: FxHashMap<u32, Rc<FxHashSet<u32>>>,
    /// Per function: its operators, choices, calls and reads of parts by place.
    values: FxHashMap<u32, Rc<FxHashMap<Place, Vec<u32>>>>,
    conditions: Vec<Condition>,
    condition_ids: FxHashMap<Condition, u32>,
    sets: Vec<Rc<[u32]>>,
    set_ids: FxHashMap<Rc<[u32]>, u32>,
    origins: FxHashMap<u32, Rc<Vec<Origin>>>,
    /// What a function gives back of the value it gets at a port.
    given_back: FxHashMap<(u32, u16), Option<Origin>>,
    /// How many functions are followed into one another to learn that.
    followed: u32,
    /// Per function: the calls that apply a decorator in it, by the decorator.
    decorators: FxHashMap<u32, Rc<FxHashMap<u32, u32>>>,
    writes: FxHashMap<u32, Rc<Writes<'w>>>,
    /// Per function: its variables that functions written inside it use.
    captured: FxHashMap<u32, Rc<[Captured<'w>]>>,
    /// Whether what two values both read may change between them.
    changed: FxHashMap<(u32, u32), bool>,
    /// What it says about a value that a function which got it does what the flow needs.
    judged: FxHashMap<Judged, Option<Vote>>,
    patterns: Patterns,
    /// The objects that some code of the scan may put more into, once a list is asked about.
    grown: Option<Rc<FxHashSet<u32>>>,
    inner: FxHashMap<(u32, u16, SumTo, VulnClass), Rc<Walked>>,
    /// The calls that are sinks.
    sinks: FxHashSet<u32>,
    /// The values on any way of the finding at hand, worked out when a check needs them, and
    /// whether that was cut.
    way: Option<(Rc<FxHashSet<u32>>, bool)>,
    starts: Vec<u32>,
    bit: u64,
    /// A number for the values the finding at hand starts from; the findings of one number have
    /// the same ways.
    ways: u32,
    way_ids: FxHashMap<(Vec<u32>, u64), u32>,
    /// What the conditions asked last say, for the next finding that asks the same.
    votes: FxHashMap<AskedBefore, Vote>,
    /// How often one of them was asked again.
    again: usize,
    /// The steps left for the finding at hand ([`MAX_WALK_STEPS`]), and whether they ran out.
    for_finding: u64,
    cut: bool,
    /// The steps left for the scan ([`crate::WorkBounds::max_deciding_steps`]).
    left: u64,
}

/// The outcome of a test the flow of a root cause needs.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Outcome {
    /// The source atom, and whether the source lies in test code.
    root: (String, bool),
    /// The test's module and place.
    test: (u32, Place),
    wanted: bool,
}

/// What the tests of the code say about one finding.
pub(crate) struct Tested {
    /// The check that every way of the finding passes: "only if the check `x` (path:line) lets a
    /// harmful value through". None for a finding with a way around.
    condition: Option<String>,
    /// The outcomes it needs: of the checks, or of all tests on a way around.
    outcomes: Vec<Outcome>,
    /// The checks of the address before a request that nothing holds, to be named.
    pub address_checks: Option<String>,
}

/// The findings held by a check, with their conditions. A finding is not when it needs both
/// outcomes of one test, alone or together with another finding of the same root cause:
/// `if is_known(place): get(place)` and `else: open(place)`. Whatever the test says, the value
/// goes on in one of them.
pub(crate) fn decided_by_checks(findings: Vec<(usize, Tested)>) -> Vec<(usize, String)> {
    let mut all: Vec<&Outcome> = findings.iter().flat_map(|(_, c)| &c.outcomes).collect();
    all.sort();
    let both: Vec<bool> = findings
        .iter()
        .map(|(_, c)| {
            c.condition.is_some()
                && c.outcomes.iter().any(|o| {
                    let other = Outcome {
                        wanted: !o.wanted,
                        ..o.clone()
                    };
                    all.binary_search(&&other).is_ok()
                })
        })
        .collect();
    findings
        .into_iter()
        .zip(both)
        .filter(|(_, both)| !both)
        .filter_map(|((i, c), _)| Some((i, c.condition?)))
        .collect()
}

/// Do the sinks of this class only show the value? A page that names the address it refuses is no
/// second way for that address.
fn only_shows(class: VulnClass) -> bool {
    matches!(
        class,
        VulnClass::XssReflected | VulnClass::XssDom | VulnClass::XssStored
    )
}

/// The finding a question is about.
pub(crate) struct Flow<'f> {
    pub class: VulnClass,
    pub bit: u64,
    /// The function and place of the sink.
    pub sink: (u32, Place),
    /// The values the sink is reached with.
    pub starts: &'f [u32],
    pub source_atom: &'f str,
    pub in_test_code: bool,
    /// The values of the witness.
    pub witness: &'f [u32],
}

impl<'c, 'w, 's> Decider<'c, 'w, 's> {
    pub fn new(
        w: &'c WitnessCtx<'w, 's>,
        sources: &'c FxHashMap<u32, Vec<usize>>,
    ) -> Decider<'c, 'w, 's> {
        let empty: Rc<[u32]> = Rc::from(Vec::new());
        Decider {
            w,
            sources,
            test_code: TestCode::new(w.env.prog, w.env.opts),
            tables: w
                .env
                .opts
                .decisions
                .iter()
                .map(|t| (t.path.as_str(), t))
                .collect(),
            files: FxHashMap::default(),
            returns: FxHashMap::default(),
            returned: FxHashMap::default(),
            nested: FxHashMap::default(),
            stores: FxHashMap::default(),
            used: FxHashMap::default(),
            values: FxHashMap::default(),
            conditions: Vec::new(),
            condition_ids: FxHashMap::default(),
            sets: vec![Rc::clone(&empty)],
            set_ids: std::iter::once((empty, NO_CONDITIONS)).collect(),
            origins: FxHashMap::default(),
            given_back: FxHashMap::default(),
            followed: 0,
            decorators: FxHashMap::default(),
            writes: FxHashMap::default(),
            captured: FxHashMap::default(),
            changed: FxHashMap::default(),
            judged: FxHashMap::default(),
            patterns: Patterns::default(),
            grown: None,
            inner: FxHashMap::default(),
            sinks: w
                .sites
                .iter()
                .filter_map(|s| match s.site {
                    SiteRef::Call(gc) => Some(gc),
                    _ => None,
                })
                .collect(),
            way: None,
            starts: Vec::new(),
            bit: 0,
            ways: 0,
            way_ids: FxHashMap::default(),
            votes: FxHashMap::default(),
            again: 0,
            for_finding: 0,
            cut: false,
            left: w.env.opts.bounds.max_deciding_steps,
        }
    }

    /// Take `steps` of what the finding at hand and the whole scan may use. False when nothing
    /// is left: what is asked then says nothing, and the finding stays as it is.
    fn spend(&mut self, steps: usize) -> bool {
        if self.cut {
            return false;
        }
        let steps = steps as u64;
        let bound = if self.left < steps {
            self.left = 0;
            Bound::DecidingWork
        } else if self.for_finding < steps {
            Bound::DecidingSteps
        } else {
            self.left -= steps;
            self.for_finding -= steps;
            return true;
        };
        let at = self.starts.first().copied().unwrap_or(0);
        self.w.env.hits.note(bound, at);
        self.cut = true;
        false
    }

    /// The check a finding is held by when its every way to the sink stands behind one the engine
    /// cannot work out, and the outcomes of tests it needs. None when there are no such outcomes.
    pub fn checks_of(&mut self, flow: &Flow<'_>) -> Option<Tested> {
        if self.tables.is_empty() || self.left == 0 {
            return None;
        }
        self.for_finding = MAX_WALK_STEPS;
        self.cut = false;
        let next = u32::try_from(self.way_ids.len()).unwrap_or(u32::MAX);
        let ways = *self
            .way_ids
            .entry((flow.starts.to_vec(), flow.bit))
            .or_insert(next);
        if self.way.is_none() || self.ways != ways {
            self.way = None;
            self.ways = ways;
            self.starts = flow.starts.to_vec();
            self.bit = flow.bit;
        }
        let (g, at) = flow.sink;
        let conditions = self.conditions_at(g, at, false);
        let set = self.set_with(NO_CONDITIONS, conditions);
        let prog = self.w.env.prog;
        let mut starts = Vec::new();
        for &node in flow.starts {
            let here = prog.value_fn.get(node as usize) == Some(&g);
            for down in [false, true] {
                if self.w.masks.state(node, down) & flow.bit != 0 {
                    starts.push(State {
                        node,
                        down,
                        set: if here { set } else { NO_CONDITIONS },
                        changes: Changes::default(),
                    });
                }
            }
        }
        // The witness first: most findings have no check on it, and its check is the one to
        // name.
        let witness: FxHashSet<u32> = flow.witness.iter().copied().collect();
        let mut task = Task {
            class: flow.class,
            bit: flow.bit,
            goal: Goal::Root {
                atom: flow.source_atom,
                test: flow.in_test_code,
            },
            only: Some(&witness),
            depth: 0,
        };
        let on_witness = self.walk(starts.clone(), &task);
        if on_witness.open {
            return self.around(flow, &on_witness);
        }
        task.only = None;
        let everywhere = self.walk(starts, &task);
        if everywhere.open {
            return self.around(flow, &everywhere);
        }
        // The witness may take a branch that never comes back (see `computed_conditions`).
        let named = on_witness.checks.first().or(everywhere.checks.first());
        let condition = self.sentence(named.copied()?)?;
        let checks = on_witness.checks.iter().chain(&everywhere.checks);
        let outcomes = checks.map(|c| ((c.module, c.at), c.wanted)).collect();
        Some(Tested {
            condition: Some(condition),
            outcomes: self.outcomes(flow, outcomes),
            address_checks: None,
        })
    }

    /// A finding with a way around the checks: the outcomes of the tests on that way, which
    /// another finding may need the other way round.
    fn around(&mut self, flow: &Flow<'_>, walked: &Walked) -> Option<Tested> {
        if only_shows(flow.class) {
            return None;
        }
        let mut open: Vec<(u32, u32, bool)> = Vec::new();
        for set in &walked.passed {
            for c in self
                .sets
                .get(*set as usize)
                .cloned()
                .iter()
                .flat_map(|s| s.iter())
            {
                if let Some(c) = self.conditions.get(*c as usize)
                    && let What::Test { test, wanted } = c.what
                {
                    open.push((c.g, test, wanted));
                }
            }
        }
        let mut seen: FxHashSet<(u32, u32, bool)> = FxHashSet::default();
        let mut outcomes = Vec::new();
        while let Some((g, id, wanted)) = open.pop() {
            if !seen.insert((g, id, wanted)) || !self.spend(1) {
                continue;
            }
            let Some(file) = self.file_of(g) else {
                continue;
            };
            match file.table.tests.get(id as usize) {
                Some(Test::Not(part)) => open.push((g, *part, !wanted)),
                Some(Test::All(parts)) if wanted => {
                    open.extend(parts.iter().map(|p| (g, *p, wanted)));
                }
                Some(Test::Any(parts)) if !wanted => {
                    open.extend(parts.iter().map(|p| (g, *p, wanted)));
                }
                Some(Test::Answer(s) | Test::Number(_, _, s) | Test::Compare(_, s)) => {
                    outcomes.push(((self.w.env.prog.fn_module(g), s.at), wanted));
                }
                _ => {}
            }
        }
        let address_checks = self.checks_of_address(flow, &walked.passed);
        (address_checks.is_some() || !outcomes.is_empty()).then(|| Tested {
            condition: None,
            outcomes: self.outcomes(flow, outcomes),
            address_checks,
        })
    }

    fn outcomes(&self, flow: &Flow<'_>, tests: Vec<((u32, Place), bool)>) -> Vec<Outcome> {
        let mut out: Vec<Outcome> = tests
            .into_iter()
            .map(|(test, wanted)| Outcome {
                root: (flow.source_atom.to_string(), flow.in_test_code),
                test,
                wanted,
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// "only if the check `x` (path:line) lets a harmful value through".
    fn sentence(&self, check: Found) -> Option<String> {
        let path = &self.w.env.prog.module(check.module).path;
        let table = self.tables.get(path.as_str())?;
        let site = match check.test {
            Some(t) => match table.tests.get(t as usize)? {
                Test::Answer(s) | Test::Number(_, _, s) | Test::Compare(_, s) => s,
                _ => return None,
            },
            None => &table.statements.get(check.statement as usize)?.call,
        };
        Some(format!(
            "only if the check {} ({path}:{}) lets a harmful value through",
            site.text, check.line
        ))
    }

    // ----- the walk back -----------------------------------------------------------------

    fn walk(&mut self, starts: Vec<State>, task: &Task<'_>) -> Walked {
        let mut out = Walked::default();
        let mut seen: FxHashSet<State> = FxHashSet::default();
        // The states in the order they are met, each with the one after it on its way.
        let mut queue: Vec<(State, usize)> = Vec::new();
        for s in starts {
            if seen.insert(s) {
                queue.push((s, usize::MAX));
            }
        }
        let mut before: Vec<State> = Vec::new();
        let mut at = 0usize;
        while let Some(&(s, _)) = queue.get(at) {
            if !self.spend(1) {
                out.open = true;
                return out;
            }
            let found = self.checked(s, task);
            match (&task.goal, found) {
                (_, Some(found)) => {
                    if !out.checks.contains(&found) {
                        out.checks.push(found);
                    }
                }
                (Goal::Root { atom, test }, None) => {
                    if !s.down
                        && let Some((a, t)) = self.root_at(s.node, task.bit)
                    {
                        if a == *atom && t == *test {
                            out.open = true;
                            let mut on_way = at;
                            while let Some((s, after)) = queue.get(on_way) {
                                out.passed.push(s.set);
                                on_way = *after;
                            }
                            return out;
                        }
                        // Another root cause: another finding.
                        at += 1;
                        continue;
                    }
                }
                (Goal::Values { values, .. }, None) => {
                    if values.contains(&s.node) {
                        out.open = true;
                        if !out.changes.contains(&s.changes) {
                            out.changes.push(s.changes);
                        }
                        at += 1;
                        continue;
                    }
                }
            }
            before.clear();
            let graph = self.w.graph;
            let mut looked = 0usize;
            for (_, e) in graph.in_edges(s.node) {
                looked += 1;
                if e.keep & task.bit == 0 {
                    continue;
                }
                match &task.goal {
                    Goal::Root { .. } if e.kind.summary_only() => continue,
                    Goal::Values { function, .. } if !inner_edge(graph, &e, *function) => continue,
                    _ => {}
                }
                if task
                    .only
                    .is_some_and(|w| !graph.is_heap(e.src) && !w.contains(&e.src))
                {
                    continue;
                }
                // A check covers what the value was when it was asked.
                if found.is_some_and(|check| !self.written_later(&e, check)) {
                    continue;
                }
                self.step(s, &e, task, &mut before, &mut out.checks);
            }
            if !self.spend(looked / 8) {
                out.open = true;
                return out;
            }
            for s in before.drain(..) {
                if seen.insert(s) {
                    queue.push((s, at));
                }
            }
            at += 1;
        }
        out
    }

    /// Does this edge into a checked value write into it when it was checked already? A closure
    /// that assigns a variable may run at any time, and an object goes on taking new entries.
    fn written_later(&mut self, e: &Edge, check: Found) -> bool {
        let prog = self.w.env.prog;
        let after = |g: u32, at: Place| prog.fn_module(g) != check.module || at.0 >= check.at.0;
        let call = |gc: u32| {
            let into = prog.value(e.dst).map(|v| &v.kind);
            let result = matches!(into, Some(ValueKind::Call { call })
                if prog.value_fn.get(e.dst as usize).and_then(|g| prog.gcall(*g, *call)) == Some(gc));
            let g = prog.call_fn.get(gc as usize);
            !result && g.is_none_or(|g| after(*g, place(&prog.call(gc).span)))
        };
        match e.kind {
            EdgeKind::Load => self
                .w
                .t
                .node_slot(e.src)
                .and_then(|s| self.w.t.slots.keys.get(s as usize))
                .is_some_and(|k| matches!(k, SlotKey::Capture { .. })),
            EdgeKind::StoreToBase => {
                let Some(&g) = prog.value_fn.get(e.src as usize) else {
                    return true;
                };
                let stores = self.stores_of(g);
                stores
                    .get(&e.src)
                    .is_none_or(|places| places.iter().any(|at| after(g, *at)))
            }
            EdgeKind::Propagator { call: gc, .. }
            | EdgeKind::Summary {
                call: gc,
                to: SumTo::Port(_),
                ..
            } => call(gc),
            _ => false,
        }
    }

    /// The first source atom of the class at a node, and whether the node lies in test code.
    fn root_at(&self, node: u32, bit: u64) -> Option<(&'c str, bool)> {
        let atom = self
            .sources
            .get(&node)?
            .iter()
            .filter_map(|&i| self.w.sources.get(i))
            .filter(|s| s.classes & bit != 0)
            .map(|s| s.atom.as_str())
            .min()?;
        Some((atom, self.test_code.node(self.w.env.prog, node)))
    }

    /// The check that ends the way at `s`, if a condition of its steps is one for its value.
    fn checked(&mut self, s: State, task: &Task<'_>) -> Option<Found> {
        let conditions = Rc::clone(self.sets.get(s.set as usize)?);
        let asked = Asked {
            z: s.node,
            given: Given::default(),
            changes: Changes {
                patterned: task.class == VulnClass::NosqlInjection
                    && self.w.graph.texts.chooses_matches(s.node),
                ..s.changes
            },
            class: task.class,
            bit: task.bit,
            depth: 0,
            awaited: false,
        };
        self.all_say(Vote::No, &conditions, asked).decides()
    }

    /// The states a way may come from over edge `e` into `s`.
    fn step(
        &mut self,
        s: State,
        e: &Edge,
        task: &Task<'_>,
        out: &mut Vec<State>,
        checks: &mut Vec<Found>,
    ) {
        let graph = self.w.graph;
        // Which propagation states the edge comes from, as in the search for witnesses.
        let downs: &[bool] = match &task.goal {
            Goal::Values { .. } => &[false],
            Goal::Root { .. } => match (e.trans(graph.is_heap(e.dst)), s.down) {
                (Trans::Same, true) => &[true],
                (Trans::Same | Trans::UpOnly, false) | (Trans::UpToDown, true) => &[false],
                (Trans::ToDown, true) | (Trans::ToUp, false) => &[false, true],
                _ => &[],
            },
        };
        let downs: Vec<bool> = downs
            .iter()
            .copied()
            .filter(|&d| {
                matches!(task.goal, Goal::Values { .. })
                    || self.w.masks.state(e.src, d) & task.bit != 0
            })
            .collect();
        if downs.is_empty() {
            return;
        }
        let mut push = |set: u32, changes: Changes| {
            out.extend(downs.iter().map(|&down| State {
                node: e.src,
                down,
                set,
                changes,
            }));
        };
        let prog = self.w.env.prog;
        match e.kind {
            // The value waits in state outside of any call.
            EdgeKind::Load => push(NO_CONDITIONS, s.changes),
            EdgeKind::Store | EdgeKind::StoreToBase => {
                let same = prog.value_fn.get(e.src as usize) == prog.value_fn.get(e.dst as usize)
                    && !graph.is_heap(e.dst);
                let from = if same { s.set } else { NO_CONDITIONS };
                let stored = self.store_conditions(e.src);
                let set = self.set_with(from, stored);
                let changes = if e.kind == EdgeKind::StoreToBase {
                    s.changes.stored()
                } else {
                    s.changes
                };
                push(set, changes);
            }
            EdgeKind::Arg { call } | EdgeKind::CallbackArg { call } => {
                let set = self.call_conditions(e.src, call, NO_CONDITIONS);
                push(set, s.changes);
            }
            EdgeKind::Capture => {
                let set = self.closure_conditions(e.src, e.dst);
                push(set, s.changes);
            }
            EdgeKind::Ret { .. } | EdgeKind::CallbackRet { .. } => {
                let Some(&g) = prog.value_fn.get(e.src as usize) else {
                    return;
                };
                let returned = self.returned(g);
                let places = returned.places(e.src);
                if places.is_empty() {
                    push(NO_CONDITIONS, s.changes);
                }
                for &at in places {
                    if !self.spend(1) {
                        return;
                    }
                    let conditions = self.conditions_at(g, at, false);
                    let set = self.set_with(NO_CONDITIONS, conditions);
                    push(set, s.changes);
                }
            }
            EdgeKind::Summary {
                call,
                target,
                from,
                to,
            } => {
                let inside = self.inside(target, from, to, task);
                if !inside.open {
                    for &c in &inside.checks {
                        if !checks.contains(&c) {
                            checks.push(c);
                        }
                    }
                    return;
                }
                let set = self.call_conditions(e.src, call, s.set);
                for &changes in &inside.changes {
                    push(set, s.changes.and(changes));
                }
            }
            // A read of an entry by its name. In a walk through a function this edge stands for
            // the entry, whatever value the caller put there.
            EdgeKind::KeyedRead
            | EdgeKind::Local(_)
            | EdgeKind::Unknown { .. }
            | EdgeKind::Propagator { .. }
            | EdgeKind::Sanitized { .. }
            | EdgeKind::CtorDefault { .. } => {
                let changes = self.changed(s.changes, e, task.class);
                match self.computed_conditions(s.set, e) {
                    Some(set) => push(set, changes),
                    // The test that keeps this way from happening may be the check.
                    None => {
                        let before = State { node: e.src, ..s };
                        if let Some(found) = self.checked(before, task)
                            && !checks.contains(&found)
                        {
                            checks.push(found);
                        }
                    }
                }
            }
        }
    }

    /// The ways through a called function from its port `from` to what it returns (or to
    /// another port): open when one passes no check.
    fn inside(&mut self, target: u32, from: u16, to: SumTo, task: &Task<'_>) -> Rc<Walked> {
        let key = (target, from, to, task.class);
        if let Some(known) = self.inner.get(&key) {
            return Rc::clone(known);
        }
        // What is not known passes no check, and may do anything to the value.
        let unknown = Rc::new(Walked {
            open: true,
            changes: Changes::anything(),
            ..Walked::default()
        });
        if task.depth >= MAX_WALK_DEPTH {
            self.w.env.hits.note(Bound::DecidingDepth, target);
            return unknown;
        }
        self.inner.insert(key, Rc::clone(&unknown));
        let state = |node: u32, set: u32| State {
            node,
            down: false,
            set,
            changes: Changes::default(),
        };
        let mut starts = Vec::new();
        match to {
            SumTo::Ret => {
                let returned = self.returned(target);
                for &node in &returned.values {
                    let places = returned.places(node);
                    if places.is_empty() {
                        starts.push(state(node, NO_CONDITIONS));
                    }
                    for &at in places {
                        if !self.spend(1) {
                            break;
                        }
                        let conditions = self.conditions_at(target, at, false);
                        let set = self.set_with(NO_CONDITIONS, conditions);
                        starts.push(state(node, set));
                    }
                }
            }
            SumTo::Port(q) => {
                let ends = port_nodes_of(self.w, target, q);
                starts.extend(ends.into_iter().map(|n| state(n, NO_CONDITIONS)));
            }
        }
        let inner = Task {
            class: task.class,
            bit: task.bit,
            goal: Goal::Values {
                function: target,
                values: port_nodes_of(self.w, target, from),
            },
            only: None,
            depth: task.depth + 1,
        };
        let mut walked = self.walk(starts, &inner);
        // No way found at all: the summary knows one the walk does not.
        if !walked.open && walked.checks.is_empty() {
            walked = (*unknown).clone();
        }
        let walked = Rc::new(walked);
        if self.cut {
            // Another finding has steps of its own for it.
            self.inner.remove(&key);
        } else {
            self.inner.insert(key, Rc::clone(&walked));
        }
        walked
    }

    // ----- the conditions of a step ------------------------------------------------------

    /// The conditions of a value computed from another one in the same function. None when the
    /// step cannot happen: it comes from the branch a later one never follows.
    fn computed_conditions(&mut self, set: u32, e: &Edge) -> Option<u32> {
        let prog = self.w.env.prog;
        let (Some(&g), Some(v)) = (prog.value_fn.get(e.dst as usize), prog.value(e.dst)) else {
            return Some(NO_CONDITIONS);
        };
        let at = place(&v.span());
        let input = |inputs: &[u32]| {
            let mut from = inputs
                .iter()
                .enumerate()
                .filter(|(_, i)| prog.node(g, **i) == Some(e.src))
                .map(|(i, _)| i);
            from.next().filter(|_| from.next().is_none())
        };
        Some(match &v.kind {
            ValueKind::Phi { inputs } => {
                let arm = input(inputs).and_then(|i| self.arm_conditions(g, at, i, inputs.len()));
                match arm {
                    // `if x not in NAMES: abort()`: the code after it runs only when the call
                    // in the branch was not reached, so no value comes from there.
                    Some(conditions) if self.contradicts(set, &conditions) => return None,
                    Some(conditions) => self.set_with(set, conditions),
                    // A loop, a `switch` or a `try`: the value may be from an earlier turn, so
                    // only what stands around the whole statement still holds.
                    None => self.set_around(set, at),
                }
            }
            ValueKind::Select { inputs } => {
                let operand = input(inputs).and_then(|i| self.operand_at(g, at, i, inputs.len()));
                let mut conditions = self.conditions_at(g, at, false);
                if let Some(operand) = operand {
                    conditions.extend(self.conditions_at(g, operand, false));
                }
                self.set_with(set, conditions)
            }
            _ => {
                let conditions = self.conditions_at(g, at, false);
                self.set_with(set, conditions)
            }
        })
    }

    /// Do the conditions need another outcome of a test than the set does? A set holds tests of
    /// one run of a statement only: what lies in a loop is dropped where the loop starts again.
    fn contradicts(&self, set: u32, conditions: &[u32]) -> bool {
        let outcome = |c: &u32| {
            let c = self.conditions.get(*c as usize)?;
            match c.what {
                What::Test { test, wanted } => Some((c.g, test, wanted)),
                What::Call { .. } => None,
            }
        };
        let needed = self.sets.get(set as usize).cloned().unwrap_or_default();
        conditions
            .iter()
            .filter_map(outcome)
            .any(|(g, test, wanted)| {
                test != 0
                    && needed
                        .iter()
                        .filter_map(outcome)
                        .any(|n| n == (g, test, !wanted))
            })
    }

    /// The conditions of a call that passes `value` on.
    fn call_conditions(&mut self, value: u32, call: u32, set: u32) -> u32 {
        let prog = self.w.env.prog;
        let g = prog.call_fn.get(call as usize).copied();
        match g.filter(|g| prog.value_fn.get(value as usize) == Some(g)) {
            Some(g) => {
                let conditions = self.conditions_at(g, place(&prog.call(call).span), false);
                self.set_with(set, conditions)
            }
            None => NO_CONDITIONS,
        }
    }

    /// The conditions of the statement that stores `value`, when there is one such statement.
    fn store_conditions(&mut self, value: u32) -> Vec<u32> {
        let Some(&g) = self.w.env.prog.value_fn.get(value as usize) else {
            return Vec::new();
        };
        let stores = self.stores_of(g);
        match stores.get(&value).map(Vec::as_slice) {
            Some([only]) => self.conditions_at(g, *only, false),
            _ => Vec::new(),
        }
    }

    /// The conditions a closure is made behind: it runs only when it was made. A JavaScript
    /// function declaration exists from the start of its block.
    fn closure_conditions(&mut self, captured: u32, inside: u32) -> u32 {
        let prog = self.w.env.prog;
        let (Some(&outer), Some(&f)) = (
            prog.value_fn.get(captured as usize),
            prog.value_fn.get(inside as usize),
        ) else {
            return NO_CONDITIONS;
        };
        let func = prog.func(f);
        let made_here = func.parent.and_then(|p| prog.gfn(prog.fn_module(f), p)) == Some(outer);
        if !made_here {
            return NO_CONDITIONS;
        }
        let hoisted = matches!(func.kind, FunctionKind::Function)
            && prog.family_of_fn(f) == Some(hunterkai_core::LangFamily::Js);
        let conditions = self.conditions_at(outer, place(&func.span), hoisted);
        self.set_with(NO_CONDITIONS, conditions)
    }

    /// What a step does to the text of the value.
    fn changed(&self, before: Changes, e: &Edge, class: VulnClass) -> Changes {
        let prog = self.w.env.prog;
        let (Some(&g), Some(v)) = (prog.value_fn.get(e.dst as usize), prog.value(e.dst)) else {
            return Changes {
                rewritten: true,
                ..before
            };
        };
        let is_src = |v: &u32| prog.node(g, *v) == Some(e.src);
        let joined = Changes {
            joined: true,
            ..before
        };
        match &v.kind {
            ValueKind::Field { base, name } if is_src(base) => {
                let same = self
                    .says_property(g, name)
                    .is_some_and(|r| r.says == Says::SameText);
                if same { before } else { before.part() }
            }
            ValueKind::Index { base, .. }
            | ValueKind::Unpack { base, .. }
            | ValueKind::Iter { iterable: base }
                if is_src(base) =>
            {
                before.part()
            }
            ValueKind::Container { .. } => before.stored(),
            ValueKind::Concat { .. } => joined,
            // Arithmetic on a path joins it, and an absolute operand starts the path again.
            ValueKind::Op {
                op: OpKind::Arith,
                operands,
            } => Changes {
                restarted: before.restarted
                    || (class == VulnClass::PathTraversal && !operands.first().is_some_and(is_src)),
                ..joined
            },
            ValueKind::Op { .. } => Changes {
                rewritten: true,
                ..before
            },
            ValueKind::Call { call } => match prog.gcall(g, *call) {
                Some(gc) => self.changed_by_call(before, gc, e),
                None => before,
            },
            // A call that puts the value into its receiver (`list.append(x)`).
            _ if matches!(e.kind, EdgeKind::Propagator { .. }) => before.stored(),
            ValueKind::Field { .. }
            | ValueKind::Phi { .. }
            | ValueKind::Select { .. }
            | ValueKind::Await { .. }
            | ValueKind::Spread { .. }
            | ValueKind::Checked { .. } => before,
            _ => Changes {
                rewritten: true,
                ..before
            },
        }
    }

    fn changed_by_call(&self, before: Changes, gc: u32, e: &Edge) -> Changes {
        if matches!(e.kind, EdgeKind::CtorDefault { .. }) {
            return before.stored();
        }
        let prog = self.w.env.prog;
        let call = prog.call(gc);
        let rewritten = Changes {
            rewritten: true,
            ..before
        };
        if let Some(rule) = self.path_builder(gc) {
            return match rule.op {
                PathOp::Join => Changes {
                    joined: true,
                    ..before
                },
                PathOp::Resolve => {
                    let first = match rule.form {
                        hunterkai_specs::PathForm::Method => call.receiver,
                        _ => call.args.first().map(|a| a.value),
                    };
                    let g = prog.call_fn.get(gc as usize).copied();
                    let starts = g
                        .zip(first)
                        .and_then(|(g, v)| prog.node(g, v))
                        .is_some_and(|n| n == e.src);
                    let alone = call.args.len() + usize::from(call.receiver.is_some()) <= 1;
                    Changes {
                        joined: before.joined || !alone,
                        restarted: before.restarted || !starts,
                        ..before
                    }
                }
                PathOp::Dirname => before.part(),
                PathOp::Normalize => before,
            };
        }
        if let Some((_, base)) = self.url_join(gc) {
            return Changes {
                joined: before.joined || base.is_some(),
                ..before
            };
        }
        // An object holds what it is made of.
        if call.kind == CallKind::New {
            return before.stored();
        }
        if let Some(row) = self.says(gc) {
            return match row.says {
                Says::SameText | Says::CompiledPattern => before,
                Says::Host
                | Says::Scheme
                | Says::Extension
                | Says::Directory
                | Says::RelativePath
                | Says::WrittenDirectory => before.part(),
                _ => rewritten,
            };
        }
        let entry = self
            .w
            .calls
            .get(gc as usize)
            .is_some_and(|i| i.propagators.iter().any(|p| p.key.is_some()));
        if entry { before.part() } else { rewritten }
    }

    // ----- shared lookups ----------------------------------------------------------------

    fn condition(&mut self, c: Condition) -> u32 {
        if let Some(&id) = self.condition_ids.get(&c) {
            return id;
        }
        let id = self.conditions.len() as u32;
        self.conditions.push(c);
        self.condition_ids.insert(c, id);
        id
    }

    fn set_of(&mut self, mut conditions: Vec<u32>) -> u32 {
        conditions.sort_unstable();
        conditions.dedup();
        let conditions: Rc<[u32]> = Rc::from(conditions);
        if let Some(&id) = self.set_ids.get(&conditions) {
            return id;
        }
        let id = self.sets.len() as u32;
        self.sets.push(Rc::clone(&conditions));
        self.set_ids.insert(conditions, id);
        id
    }

    fn set_with(&mut self, set: u32, more: Vec<u32>) -> u32 {
        let known = self.sets.get(set as usize).cloned().unwrap_or_default();
        if more.iter().all(|c| known.binary_search(c).is_ok()) {
            return set;
        }
        let mut all = more;
        all.extend(known.iter());
        if all.len() > MAX_CONDITIONS {
            self.w.env.hits.note(Bound::DecidingConditions, set);
            all.truncate(MAX_CONDITIONS);
        }
        self.spend(all.len() / 8);
        self.set_of(all)
    }

    /// The conditions of a set that hold around the whole of `at`.
    fn set_around(&mut self, set: u32, at: Place) -> u32 {
        let known = self.sets.get(set as usize).cloned().unwrap_or_default();
        let kept: Vec<u32> = known
            .iter()
            .copied()
            .filter(|&c| {
                self.conditions
                    .get(c as usize)
                    .is_some_and(|c| c.code.holds(at))
            })
            .collect();
        self.set_of(kept)
    }

    /// Where function `g` stores each value it stores.
    fn stores_of(&mut self, g: u32) -> Rc<FxHashMap<u32, Vec<Place>>> {
        let prog = self.w.env.prog;
        let stores = self.stores.entry(g).or_insert_with(|| {
            let mut out: FxHashMap<u32, Vec<Place>> = FxHashMap::default();
            for s in &prog.func(g).stores {
                if let Some(value) = prog.node(g, s.value) {
                    out.entry(value).or_default().push(place(&s.span));
                }
            }
            Rc::new(out)
        });
        Rc::clone(stores)
    }

    /// The operators, choices, calls and reads of parts of function `g` at a place.
    fn values_at(&mut self, g: u32, at: Place) -> Vec<u32> {
        let prog = self.w.env.prog;
        let values = self.values.entry(g).or_insert_with(|| {
            let mut by_place: FxHashMap<Place, Vec<u32>> = FxHashMap::default();
            for (i, v) in prog.func(g).values.iter().enumerate() {
                if matches!(
                    v.kind,
                    ValueKind::Op { .. }
                        | ValueKind::Select { .. }
                        | ValueKind::Call { .. }
                        | ValueKind::Field { .. }
                        | ValueKind::Index { .. }
                ) && let Some(n) = prog.node(g, i as u32)
                {
                    by_place.entry(place(&v.span())).or_default().push(n);
                }
            }
            Rc::new(by_place)
        });
        values.get(&at).cloned().unwrap_or_default()
    }

    /// The values of function `g` its code does something with: reads from, hands on, stores or
    /// puts into text. A test, `and`, `or`, `len` and `await` do nothing with a value by
    /// themselves, and neither does a `return`, which leaves it to the caller.
    fn used_in(&mut self, g: u32) -> Rc<FxHashSet<u32>> {
        if let Some(known) = self.used.get(&g) {
            return Rc::clone(known);
        }
        let prog = self.w.env.prog;
        let func = prog.func(g);
        let mut open: Vec<u32> = Vec::new();
        for v in &func.values {
            match &v.kind {
                ValueKind::Field { base, .. }
                | ValueKind::Unpack { base, .. }
                | ValueKind::Iter { iterable: base } => open.push(*base),
                ValueKind::Index { base, key } => open.extend([*base, *key]),
                ValueKind::Concat { parts } => open.extend(parts.iter().filter_map(|p| match p {
                    StrPart::Val { value } => Some(*value),
                    _ => None,
                })),
                ValueKind::Container { entries, .. } => {
                    open.extend(entries.iter().map(|e| e.value));
                }
                ValueKind::Op {
                    op: OpKind::Arith,
                    operands,
                } => open.extend(operands),
                _ => {}
            }
        }
        for (i, call) in func.calls.iter().enumerate() {
            let measured = prog
                .gcall(g, i as u32)
                .and_then(|gc| self.says(gc))
                .is_some_and(|r| r.says == Says::Size);
            if !measured {
                open.push(call.callee);
                open.extend(call.receiver);
                open.extend(call.args.iter().map(|a| a.value));
            }
        }
        for s in &func.stores {
            open.push(s.value);
            match &s.target {
                StoreTarget::Field { base, .. } => open.push(*base),
                StoreTarget::Index { base, key } => open.extend([*base, *key]),
                StoreTarget::Global { .. } | StoreTarget::Capture { .. } => {}
            }
        }
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        while let Some(v) = open.pop() {
            if !seen.insert(v) {
                continue;
            }
            match func.values.get(v as usize).map(|v| &v.kind) {
                Some(ValueKind::Phi { inputs } | ValueKind::Select { inputs }) => {
                    open.extend(inputs);
                }
                Some(
                    ValueKind::Await { value }
                    | ValueKind::Spread { value }
                    | ValueKind::Checked { value, .. },
                ) => open.push(*value),
                _ => {}
            }
        }
        let used = Rc::new(seen.into_iter().filter_map(|v| prog.node(g, v)).collect());
        self.used.insert(g, Rc::clone(&used));
        used
    }

    /// Does a call of function `f` answer, and raise, as the code of `f` does? A decorator may
    /// turn the answer round, catch what is raised, or call something else instead.
    fn is_itself(&mut self, f: u32) -> bool {
        let prog = self.w.env.prog;
        let func = prog.func(f);
        if func.decorators.is_empty() {
            return true;
        }
        let Some(outer) = func.parent.and_then(|p| prog.gfn(prog.fn_module(f), p)) else {
            return false;
        };
        let applied = self.decorators.entry(outer).or_insert_with(|| {
            let calls = prog.func(outer).calls.iter().enumerate();
            let applied = calls.filter(|(_, c)| c.kind == CallKind::Decorator);
            Rc::new(
                applied
                    .filter_map(|(i, c)| Some((c.callee, prog.gcall(outer, i as u32)?)))
                    .collect(),
            )
        });
        let applied = Rc::clone(applied);
        func.decorators.iter().all(|d| {
            let row = applied.get(&d.value).and_then(|gc| self.says(*gc));
            row.is_some_and(|r| r.says == Says::SameFunction)
        })
    }

    /// Does the call at `at` never come back? Only functions the spec data names count.
    fn never_returns(&mut self, g: u32, at: Place) -> bool {
        self.values_at(g, at)
            .into_iter()
            .filter_map(|v| self.call_of(v))
            .any(|gc| self.says(gc).is_some_and(|r| r.says == Says::NeverReturns))
    }

    /// Is `node` a value on some way of the finding at hand to its sink?
    fn on_the_way(&mut self, node: u32) -> bool {
        if self.way.is_none() {
            let graph = self.w.graph;
            let mut seen: FxHashSet<u32> = self.starts.iter().copied().collect();
            let mut queue: VecDeque<u32> = self.starts.iter().copied().collect();
            let mut looked = 0usize;
            let mut cut = false;
            while let Some(x) = queue.pop_front() {
                looked += 1;
                if looked.is_multiple_of(8) && !self.spend(1) {
                    cut = true;
                    break;
                }
                for (_, e) in graph.in_edges(x) {
                    if e.keep & self.bit != 0 && !e.kind.summary_only() && seen.insert(e.src) {
                        queue.push_back(e.src);
                    }
                }
            }
            self.way = Some((Rc::new(seen), cut));
        }
        // A cut walk may have missed it.
        self.way
            .as_ref()
            .is_some_and(|(way, cut)| *cut || way.contains(&node))
    }
}
