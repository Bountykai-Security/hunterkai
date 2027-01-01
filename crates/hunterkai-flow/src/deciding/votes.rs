//! What a test the engine cannot work out says about a value.
//!
//! A test counts for a value when it looks at what the value holds and says something about the
//! vulnerability class. A test of a constant text the engine can work out: when a value can
//! pass it and still be harmful, whatever the rest of it is, the test does not count. A text
//! that must stand somewhere in a value leaves room for anything around it, one excluded value
//! leaves all the others, `http://` starts every URL, and a path that starts with a directory
//! leaves it with `..`.
//!
//! What is left are the tests whose answer the engine does not know: whether a list of allowed
//! values is right, whether a function rejects every harmful value, whether a setting names
//! the right host. A test whose text stands in the code, but is not found there ([`texts`]),
//! says nothing.
//!
//! [`texts`]: super::texts

use hunterkai_core::decisions::{Comparison, Place, Test};
use hunterkai_core::{LangFamily, VulnClass};
use hunterkai_ir::{CallKind, Const, OpKind, ValueKind};
use hunterkai_specs::value_checks::{Covers, Says};
use hunterkai_specs::{ArgRef, PathOp};

use super::harmful;
use super::origins::{MAX_READING, Origin, Part};
use super::patterns::{self, COMPILE_STEPS, Seen};
use super::places::MAX_TESTS_AROUND;
use super::{Changes, Decider, Found, MAX_KEPT_VOTES, What};
use crate::bounds::Bound;

/// Most functions followed into one another to see whether a check looks at the value.
pub(crate) const MAX_CHECK_DEPTH: u32 = 4;

/// The question a test is asked.
#[derive(Clone, Copy)]
pub(super) struct Asked {
    /// The value on its way to the sink, or the parameter a function got it as.
    pub z: u32,
    /// What a function was given of the value.
    pub given: Given,
    /// What happens to the value between the test and the sink.
    pub changes: Changes,
    pub class: VulnClass,
    pub bit: u64,
    /// How many functions the question was followed into.
    pub depth: u32,
    /// The code waits for the answer the test at hand is about before it tests it.
    pub awaited: bool,
}

/// What the parameter of a function holds of the value a question is about.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) struct Given {
    part: Part,
    /// Another function's answer about it.
    answer: bool,
    /// It was resolved as a path.
    normal: bool,
    /// It was resolved behind a directory.
    placed: bool,
    /// Other text was put around it.
    joined: bool,
    /// It is a copy with another text.
    rewritten: bool,
    /// It is the last part of a path.
    last_part: bool,
    /// It may be nothing instead.
    or_nothing: bool,
    /// The caller does more with the function's answer than test it.
    kept: bool,
}

impl Given {
    fn of(o: Origin) -> Given {
        Given {
            part: o.part,
            answer: o.answer,
            normal: o.normal,
            placed: o.placed,
            joined: o.joined,
            rewritten: o.rewritten,
            last_part: o.last_part,
            or_nothing: o.or_nothing,
            kept: false,
        }
    }

    /// How a parameter that holds this was made of the value, which is `node`.
    fn origin(self, node: u32) -> Origin {
        Origin {
            node,
            part: self.part,
            joined: self.joined,
            normal: self.normal,
            placed: self.placed,
            rewritten: self.rewritten,
            answer: self.answer,
            last_part: self.last_part,
            or_nothing: self.or_nothing,
            awaited: false,
        }
    }
}

/// What the function of a call has to do for the flow to go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Outcome {
    /// Come back.
    Back,
    /// Answer something true.
    True,
    /// Answer something false, or nothing.
    False,
    /// Answer anything but nothing.
    Something,
    /// Answer nothing.
    Nothing,
}

impl Outcome {
    fn of(truthy: bool, there: bool) -> Outcome {
        match (truthy, there) {
            (true, false) => Outcome::True,
            (false, false) => Outcome::False,
            (true, true) => Outcome::Something,
            (false, true) => Outcome::Nothing,
        }
    }

    fn truthy(self) -> bool {
        matches!(self, Outcome::True | Outcome::Something)
    }
}

/// A function, the port the value enters it at, and what else its answer depends on.
pub(super) type Judged = (u32, u16, Outcome, Given, VulnClass, Changes);

/// What an outcome says about the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Vote {
    /// Nothing the class cares for.
    No,
    /// The value is empty, so there is nothing to check.
    Empty,
    /// It passed a check, and the harmful values with these bits pass it too ([`harmful`]).
    /// Without any the check counts: the engine knows no harmful value that passes.
    Passed(Bits, Found),
}

/// Which of the harmful values of a class pass a test, one bit for each.
pub(super) type Bits = u16;

pub(super) fn is_url_class(class: VulnClass) -> bool {
    matches!(class, VulnClass::Ssrf | VulnClass::OpenRedirect)
}

/// Does a test of this part of a value say anything about the class? The host decides where a
/// request or a redirect goes, the directory which file is opened, the extension what an
/// uploaded file is. The rest of the value stays free otherwise.
fn part_counts(part: Part, class: VulnClass) -> bool {
    match part {
        Part::Whole => true,
        Part::Host => is_url_class(class),
        Part::Directory | Part::Written => class == VulnClass::PathTraversal,
        Part::Extension => class == VulnClass::FileUpload,
        Part::Scheme | Part::Other => false,
    }
}

/// Does the test look at where a path leads behind a directory, while the sink opens the value
/// without one? `realpath(join(BASE, name))` lies in `BASE` for a `name` that leads out of the
/// directory the program runs in.
fn elsewhere(o: Origin, asked: Asked) -> bool {
    let place = o.placed || matches!(o.part, Part::Directory | Part::Written) && o.joined;
    asked.class == VulnClass::PathTraversal && place && !asked.changes.joined
}

/// How a text test compares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TextTest {
    Prefix,
    Suffix,
    Contains,
    Pattern(Option<Covers>),
    /// A pattern for file names: `*.png`.
    Names,
}

/// Does every URL that starts with this text stay on one host? `https://example.com/` names the
/// host to its end, `https://example.com` also starts `https://example.com.other.net`, and `/`
/// also starts `//other.net`.
fn fixes_host(prefix: &str) -> bool {
    let rest = match prefix.split_once("://") {
        Some((_, rest)) => rest,
        None => match prefix.strip_prefix("//") {
            Some(rest) => rest,
            // A path of the same site.
            None => {
                let mut chars = prefix.chars();
                return chars.next() == Some('/')
                    && chars.next().is_some_and(|c| c != '/' && c != '\\');
            }
        },
    };
    rest.find(['/', '?', '#']).is_some_and(|at| at > 0)
}

fn compared(op: Comparison, a: i64, b: i64) -> bool {
    match op {
        Comparison::Equal | Comparison::Member => a == b,
        Comparison::NotEqual | Comparison::NotMember => a != b,
        Comparison::Less => a < b,
        Comparison::LessEqual => a <= b,
        Comparison::Greater => a > b,
        Comparison::GreaterEqual => a >= b,
    }
}

impl Decider<'_, '_, '_> {
    /// What condition `id` says about the value of `asked`.
    pub(super) fn vote(&mut self, id: u32, asked: Asked) -> Vote {
        let Some(c) = self.conditions.get(id as usize).copied() else {
            return Vote::No;
        };
        let key = (
            self.ways,
            c.g,
            c.what,
            asked.z,
            asked.given,
            asked.changes,
            asked.class,
        );
        // Inside a function the answers for all its ways out are kept (`judged`).
        let keep = asked.depth == 0;
        if keep && let Some(&known) = self.votes.get(&key) {
            self.again += 1;
            if self.again.is_multiple_of(8) {
                self.spend(1);
            }
            return known;
        }
        if !self.spend(1) {
            return Vote::No;
        }
        let vote = match c.what {
            What::Test { test, wanted } => self.test(c.g, test, wanted, asked),
            What::Call { statement } => self.refusing_call(c.g, statement, asked),
        };
        if keep && !self.cut {
            if self.votes.len() >= MAX_KEPT_VOTES {
                self.votes.clear();
            }
            self.votes.insert(key, vote);
        }
        vote
    }

    /// What it says about the value that a test came out as `wanted`.
    fn test(&mut self, g: u32, id: u32, wanted: bool, asked: Asked) -> Vote {
        let Some(file) = self.file_of(g) else {
            return Vote::No;
        };
        let Some(test) = file.table.tests.get(id as usize) else {
            return Vote::No;
        };
        match test {
            Test::Other => Vote::No,
            Test::Not(part) => self.test(g, *part, !wanted, asked),
            // Every part came out this way: any of them may be the check.
            Test::All(parts) if wanted => self.any_of(g, parts, wanted, asked),
            Test::Any(parts) if !wanted => self.any_of(g, parts, wanted, asked),
            // One part came out this way, and nobody knows which: each must be a check.
            Test::All(parts) | Test::Any(parts) => self.each_of(g, parts, wanted, asked),
            Test::Data(at, operand) => self.data(g, *at, *operand, wanted, asked),
            Test::Answer(site) => {
                let found = self.found(g, site.at, site.line, id, wanted);
                if let Some(part) = site.part
                    && let Some(vote) = self.taken_apart(g, part, wanted, asked, found)
                {
                    return vote;
                }
                let outcome = Outcome::of(wanted, site.there);
                let asked = Asked {
                    awaited: site.awaited,
                    ..asked
                };
                self.answer(g, site.at, outcome, asked, found)
            }
            Test::Number(op, n, site) => {
                let found = self.found(g, site.at, site.line, id, wanted);
                let asked = Asked {
                    awaited: site.awaited,
                    ..asked
                };
                self.number(g, site.at, (*op, *n), wanted, asked, found)
            }
            Test::Compare(op, site) => {
                let found = self.found(g, site.at, site.line, id, wanted);
                self.comparison(g, site.at, *op, wanted, asked, found)
            }
        }
    }

    fn found(&self, g: u32, at: Place, line: u32, test: u32, wanted: bool) -> Found {
        Found {
            module: self.w.env.prog.fn_module(g),
            at,
            line,
            test: Some(test),
            statement: 0,
            wanted,
        }
    }

    fn any_of(&mut self, g: u32, parts: &[u32], wanted: bool, asked: Asked) -> Vote {
        let mut best = Vote::No;
        for &p in parts {
            best = best.with(self.test(g, p, wanted, asked));
            if best.decides().is_some() {
                break;
            }
        }
        best
    }

    fn each_of(&mut self, g: u32, parts: &[u32], wanted: bool, asked: Asked) -> Vote {
        let mut ways = Ways::default();
        for &p in parts {
            let vote = self.test(g, p, wanted, asked);
            if !ways.add(vote) {
                return Vote::No;
            }
        }
        ways.vote()
    }

    /// The truth of data: when the value itself is empty there is nothing to check.
    fn data(&mut self, g: u32, at: Place, operand: u32, wanted: bool, asked: Asked) -> Vote {
        if wanted {
            return Vote::No;
        }
        let prog = self.w.env.prog;
        for node in self.values_at(g, at) {
            let operands = match prog.value(node).map(|v| &v.kind) {
                Some(ValueKind::Op { operands, .. }) => operands,
                Some(ValueKind::Select { inputs }) => inputs,
                _ => continue,
            };
            let tested = operands
                .get(operand as usize)
                .and_then(|v| prog.node(g, *v));
            if asked.given == Given::default() && tested.is_some_and(|t| self.empties(t, asked.z)) {
                return Vote::Empty;
            }
        }
        Vote::No
    }

    /// Is `z` empty, or missing, when `tested` is? Either was made of the other.
    fn empties(&mut self, tested: u32, z: u32) -> bool {
        self.origin_in(tested, z).is_some_and(|o| {
            !(o.answer || o.rewritten || o.or_nothing) && o.part == Part::Whole
        })
            // `prefix + tested` still holds the prefix.
            || self
                .origin_in(z, tested)
                .is_some_and(|o| !o.answer && !o.joined)
    }

    /// The truth of a value that holds the data it was made of. An empty value needs no check.
    /// A URL without a host stays on the site, and a file name without a directory in one
    /// directory, as far as whoever reads them agrees on where the host and the directory end.
    fn emptiness(&mut self, result: u32, truthy: bool, asked: Asked, found: Found) -> Vote {
        if truthy {
            return Vote::No;
        }
        if asked.given == Given::default() && self.empties(result, asked.z) {
            return Vote::Empty;
        }
        let part = self
            .seen(result, asked)
            .filter(|o| !(o.answer || o.or_nothing) && asked.changes.whole())
            .map(|o| o.part);
        match part {
            Some(Part::Host) if is_url_class(asked.class) && !asked.changes.joined => {
                Vote::holds(found)
            }
            Some(Part::Directory) if asked.class == VulnClass::PathTraversal => Vote::holds(found),
            _ => Vote::No,
        }
    }

    /// The truth of a part of a call's answer, when the call only took the value apart
    /// (`urlparse(url).netloc`). None when the call answers a question about it.
    fn taken_apart(
        &mut self,
        g: u32,
        part: Place,
        truthy: bool,
        asked: Asked,
        found: Found,
    ) -> Option<Vote> {
        let node = self.values_at(g, part).first().copied()?;
        self.seen(node, asked)
            .filter(|o| !(o.answer || o.or_nothing))?;
        Some(self.emptiness(node, truthy, asked, found))
    }

    // ----- comparisons -------------------------------------------------------------------

    fn comparison(
        &mut self,
        g: u32,
        at: Place,
        op: Comparison,
        wanted: bool,
        asked: Asked,
        found: Found,
    ) -> Vote {
        let prog = self.w.env.prog;
        let mut sides = None;
        for node in self.values_at(g, at) {
            if let Some(ValueKind::Op {
                op: OpKind::Compare,
                operands,
            }) = prog.value(node).map(|v| &v.kind)
                && let [l, r] = operands.as_slice()
            {
                sides = prog.node(g, *l).zip(prog.node(g, *r));
            }
        }
        let Some((l, r)) = sides else {
            return Vote::No;
        };
        let holds = matches!(op, Comparison::Equal | Comparison::Member) == wanted;
        let member = matches!(op, Comparison::Member | Comparison::NotMember);
        let mut vote = self.equal(l, r, holds, member, asked, found);
        if vote == Vote::No {
            vote = if member {
                self.text(TextTest::Contains, r, Some(l), holds, asked, found)
            } else {
                self.equal(r, l, holds, member, asked, found)
            };
        }
        vote
    }

    /// `tested` is (or is not) `other`, or one of its elements.
    fn equal(
        &mut self,
        tested: u32,
        other: u32,
        holds: bool,
        member: bool,
        asked: Asked,
        found: Found,
    ) -> Vote {
        // `typeof x === "number"`: only `typeof` gives this word.
        let (tested, number) = self.asked_for_number(tested, other);
        let Some(o) = self.seen(tested, asked) else {
            return Vote::No;
        };
        if !part_counts(o.part, asked.class) {
            return Vote::No;
        }
        if number {
            return Vote::holds_if(holds && asked.changes.whole() && o.is_whole(), found);
        }
        if self.tainted(other, asked.bit) {
            // A link cannot choose the host a browser asks, so a URL with that host stays on
            // the site. Who sends the request itself can: it says nothing to a server's request.
            let stays = holds
                && !member
                && asked.class == VulnClass::OpenRedirect
                && o.part == Part::Host
                && !o.answer
                && !o.rewritten
                && !asked.changes.joined;
            if stays && self.is_own_host(other, asked.bit) {
                return Vote::holds_if(asked.changes.whole(), found);
            }
            // `basename(name) == name`: the value has no directory. A path is its own normal
            // form wherever it leads, and two values of one request say nothing about each other.
            let name_only = holds
                && !member
                && asked.class == VulnClass::PathTraversal
                && o.is_whole()
                && !o.normal
                && self
                    .origin_in(other, asked.z)
                    .is_some_and(|p| p.last_part && !p.answer);
            return Vote::holds_if(name_only && asked.changes.whole(), found);
        }
        if (o.part == Part::Written && !self.is_resolved(o, asked.z)) || elsewhere(o, asked) {
            return Vote::No;
        }
        if o.answer {
            // `KINDS[x] == "image"` finds something for a key of `KINDS` only. What else a
            // function makes of a value many others have in common: `digest(x) % 10 == 3`.
            return match self.entry_asked_for(tested) {
                Some((table, key)) if holds && !self.tainted(table, asked.bit) => {
                    let named = self.texts(other);
                    if named.all_known() && !named.nothing && !named.known.is_empty() {
                        self.equal(key, table, true, true, asked, found)
                    } else {
                        Vote::No
                    }
                }
                _ => Vote::No,
            };
        }
        // `basename(name) in NAMES` says nothing about what stands before the last slash.
        if o.rewritten {
            return Vote::No;
        }
        if holds {
            // What a function gives when it has nothing to give may be among them.
            if o.or_nothing {
                let named = self.texts(other);
                if named.nothing || !(member || named.all_known()) {
                    return Vote::No;
                }
            }
            // An allowed extension may be one a browser or the server runs.
            if o.part == Part::Extension && asked.changes.whole() {
                let named = self.texts(other);
                if !self.come_from_outside(&named.others) {
                    return Vote::No;
                }
                return harmful::passing(asked.class, asked.changes, o.part, |v| {
                    let ends = |t: &String| !t.is_empty() && v.ends_with(t.as_str());
                    named.known.iter().any(ends)
                })
                .map_or(Vote::No, |bits| Vote::Passed(bits, found));
            }
            // The value is one of those the code names, whatever is made of it later. A part of
            // it says something about this text only.
            return Vote::holds_if(o.part == Part::Whole || asked.changes.whole(), found);
        }
        if !asked.changes.whole() || o.or_nothing || o.joined && !o.normal {
            return Vote::No;
        }
        let texts = self.texts(other);
        // Excluding values leaves all the others. A list of them may be right where the harmful
        // ones are few: the keys of a prototype, or protected fields. Nobody can tell from such
        // a list of fields whether one is missing.
        let some = !texts.all_known() || texts.known.len() > 1;
        if member
            && match asked.class {
                VulnClass::PrototypePollution => !texts.all_known(),
                VulnClass::MassAssignment => some,
                _ => false,
            }
        {
            return Vote::holds(found);
        }
        if texts.either {
            return Vote::No;
        }
        harmful::passing(asked.class, asked.changes, o.part, |v| {
            !texts.known.iter().any(|t| match o.part {
                Part::Extension => v.ends_with(t.as_str()),
                _ => v == t,
            })
        })
        .map_or(Vote::No, |bits| Vote::Passed(bits, found))
    }

    /// The table and the key of `TABLE[x]`.
    fn entry_asked_for(&self, node: u32) -> Option<(u32, u32)> {
        let prog = self.w.env.prog;
        let g = *prog.value_fn.get(node as usize)?;
        match prog.value(node)?.kind {
            ValueKind::Index { base, key } => prog.node(g, base).zip(prog.node(g, key)),
            _ => None,
        }
    }

    /// The table and the key of `TABLE.get(x)`.
    fn key_looked_up(&self, gc: u32) -> Option<(u32, u32)> {
        let prog = self.w.env.prog;
        let info = self.w.calls.get(gc as usize)?;
        let g = *prog.call_fn.get(gc as usize)?;
        let call = prog.call(gc);
        let (true, [key]) = (
            info.propagators.iter().any(|p| p.key.is_some()),
            call.args.as_slice(),
        ) else {
            return None;
        };
        prog.node(g, call.receiver?).zip(prog.node(g, key.value))
    }

    /// For `typeof x` compared with a number type: `x`, and true.
    fn asked_for_number(&mut self, tested: u32, other: u32) -> (u32, bool) {
        let prog = self.w.env.prog;
        if let Some(ValueKind::Op {
            op: OpKind::Unary,
            operands,
        }) = prog.value(tested).map(|v| &v.kind)
            && let [x] = operands.as_slice()
            && let Some(x) = prog
                .value_fn
                .get(tested as usize)
                .and_then(|g| prog.node(*g, *x))
        {
            let kinds = self.texts(other);
            let number = kinds.known.iter().all(|t| t == "number" || t == "bigint");
            if kinds.all_known() && !kinds.known.is_empty() && number {
                return (x, true);
            }
        }
        (tested, false)
    }

    fn tainted(&self, node: u32, bit: u64) -> bool {
        self.w.masks.all(node) & bit != 0
    }

    // ----- texts -------------------------------------------------------------------------

    /// `value` does (or does not) start with, end with, hold or match `against`.
    fn text(
        &mut self,
        test: TextTest,
        value: u32,
        against: Option<u32>,
        holds: bool,
        asked: Asked,
        found: Found,
    ) -> Vote {
        let Some(o) = self.seen(value, asked) else {
            return Vote::No;
        };
        // `("/" + name).startswith("/")`: the test may find what stands around the value.
        let around =
            o.joined && !o.normal && o.part == Part::Whole && (holds || test != TextTest::Contains);
        if o.answer
            || o.rewritten
            || o.or_nothing && !holds
            || around
            || !part_counts(o.part, asked.class)
            || !asked.changes.whole()
            || elsewhere(o, asked)
            || against.is_some_and(|a| self.tainted(a, asked.bit))
        {
            return Vote::No;
        }
        let Some(against) = against else {
            // Rows without a pattern name the characters a text is made of.
            return Vote::holds_if(holds && matches!(test, TextTest::Pattern(_)), found);
        };
        // `host.endswith("." + known)` for an element of a fixed list.
        if asked.class == VulnClass::Ssrf
            && (test, o.part, holds) == (TextTest::Suffix, Part::Host, true)
            && let Some(ends) = self.dots_and_elements(against)
        {
            return self.known_text(test, &ends, o, holds, asked, found);
        }
        let texts = self.texts(against);
        if !holds {
            // It lacks every one of them, as far as they are known.
            return if texts.known.is_empty() || texts.either {
                Vote::No
            } else {
                self.known_text(test, &texts.known, o, holds, asked, found)
            };
        }
        // One of them is enough, and it may be any.
        let mut ways = Ways::default();
        if !texts.known.is_empty()
            && !ways.add(self.known_text(test, &texts.known, o, holds, asked, found))
            || !texts.all_known()
                && !ways.add(self.unknown_text(test, &texts.others, o, asked, found))
        {
            return Vote::No;
        }
        ways.vote()
    }

    /// A test with texts the code spells out: one of them is there, or none.
    fn known_text(
        &mut self,
        test: TextTest,
        texts: &[String],
        o: Origin,
        holds: bool,
        asked: Asked,
        found: Found,
    ) -> Vote {
        // What passes the test, as far as the harmful values of the class show.
        let passes = |f: &dyn Fn(&str, &str) -> bool| {
            harmful::passing(asked.class, asked.changes, o.part, |v| {
                texts.iter().any(|t| f(v, t)) == holds
            })
            .map_or(Vote::No, |bits| Vote::Passed(bits, found))
        };
        let (class, joined) = (asked.class, asked.changes.joined);
        let every = |f: &dyn Fn(&str) -> bool| texts.iter().all(|t| f(t));
        match test {
            // `BASE in path.parents`: the directories a path lies in.
            TextTest::Contains if holds && o.part == Part::Written => {
                Vote::holds_if(self.is_resolved(o, asked.z), found)
            }
            // Anything may stand around a text that must be there, and after or before a text
            // it must start or end with.
            TextTest::Contains if holds => Vote::No,
            TextTest::Suffix if holds => match o.part {
                // `.example.com` ends the hosts of one domain, `example.com` also `badexample.com`.
                Part::Host => Vote::holds_if(every(&|t| t.starts_with('.')), found),
                // The extension says what an uploaded file is.
                _ if class == VulnClass::FileUpload => passes(&|v, t| v.ends_with(t)),
                _ => Vote::No,
            },
            // Any domain may follow what a host starts with.
            TextTest::Prefix if holds && o.part == Part::Host => Vote::No,
            TextTest::Prefix if holds => {
                if is_url_class(class) && !joined {
                    if every(&fixes_host) {
                        Vote::holds(found)
                    } else if every(&|t| t == "/") {
                        passes(&|v, t| v.starts_with(t))
                    } else {
                        Vote::No
                    }
                } else {
                    let inside = class == VulnClass::PathTraversal
                        && (o.placed || !joined)
                        && self.is_resolved(o, asked.z);
                    Vote::holds_if(inside, found)
                }
            }
            // `relative(base, path)` starts with `..` for a path outside `base`.
            TextTest::Prefix
                if o.part == Part::Directory && o.normal && every(&|t| t.starts_with("..")) =>
            {
                Vote::holds(found)
            }
            TextTest::Prefix => passes(&|v, t| v.starts_with(t)),
            TextTest::Suffix => passes(&|v, t| v.ends_with(t)),
            TextTest::Contains => passes(&|v, t| v.contains(t)),
            TextTest::Pattern(covers) => self.pattern(texts, covers, o, holds, asked, found),
            TextTest::Names => {
                let patterns: Vec<String> = texts.iter().map(|t| patterns::of_names(t)).collect();
                self.pattern(&patterns, Some(Covers::Whole), o, holds, asked, found)
            }
        }
    }

    /// The value has to pass a test with one of these texts, which the engine does not know.
    /// Whoever set a text that comes from outside of the code may have set the right one; one
    /// the code writes, in a way the engine cannot follow, may be any, `https://` for one.
    fn unknown_text(
        &mut self,
        test: TextTest,
        texts: &[u32],
        o: Origin,
        asked: Asked,
        found: Found,
    ) -> Vote {
        let set_right = match test {
            // What a resolved path starts with is a directory, whatever it is.
            TextTest::Contains if o.part != Part::Written => return Vote::No,
            TextTest::Contains => return Vote::holds_if(self.is_resolved(o, asked.z), found),
            _ if o.part == Part::Written => return Vote::No,
            TextTest::Prefix if asked.class == VulnClass::PathTraversal => {
                let inside = (o.placed || !asked.changes.joined) && self.is_resolved(o, asked.z);
                return Vote::holds_if(inside, found);
            }
            TextTest::Prefix => {
                is_url_class(asked.class) && !asked.changes.joined && o.part == Part::Whole
            }
            TextTest::Suffix => o.part == Part::Host || asked.class == VulnClass::FileUpload,
            TextTest::Pattern(_) | TextTest::Names => true,
        };
        Vote::holds_if(set_right && self.come_from_outside(texts), found)
    }

    /// Patterns the code spells out, any of which the value must (or must not) match.
    fn pattern(
        &mut self,
        patterns: &[String],
        covers: Option<Covers>,
        o: Origin,
        holds: bool,
        asked: Asked,
        found: Found,
    ) -> Vote {
        let class = asked.class;
        if holds {
            // A pattern that need not match up to the end leaves room for anything after what it
            // matches. What follows the host of a URL does not matter.
            let bounded = patterns.iter().all(|p| {
                let (flags, body) = patterns::flags_of(p);
                let lines = flags.contains('m');
                patterns::alternatives(body).iter().all(|a| {
                    let start = covers.is_some() || patterns::starts_anchored(a, lines);
                    let end = covers == Some(Covers::Whole) || patterns::ends_anchored(a, lines);
                    let closed =
                        (start && (end || is_url_class(class))) || (end && o.part == Part::Host);
                    closed && !(o.part == Part::Whole && patterns::any_host(a))
                })
            });
            if !bounded {
                return Vote::No;
            }
        }
        // What is tried: the harmful values, and texts made of the patterns themselves.
        let seen = match o.part {
            Part::Host => Seen::Host,
            _ if asked.changes.joined => Seen::Behind,
            _ => Seen::Url,
        };
        let like: Vec<String> = if holds && is_url_class(class) {
            let all = patterns.iter().flat_map(|p| patterns::lookalikes(p, seen));
            all.collect()
        } else {
            Vec::new()
        };
        let resolved = class == VulnClass::PathTraversal && self.is_resolved(o, asked.z);
        let behind = holds && o.part == Part::Whole && !is_url_class(class) && !resolved;
        let mut starts = vec![String::new()];
        let mut ends = vec![String::new()];
        for p in patterns.iter().filter(|_| behind) {
            starts.extend(patterns::starts(p));
            // A file with any extension may lie outside the directory.
            if class == VulnClass::PathTraversal {
                ends.extend(patterns::extensions(p).iter().map(|e| format!(".{e}")));
            }
        }
        let values = harmful::values(class, asked.changes, o.part);
        let tried = like.len() + values.len() * starts.len() * ends.len();
        let read: Vec<String> = patterns
            .iter()
            .map(|p| patterns::as_read(p, covers))
            .collect();
        let new = read.iter().filter(|p| !self.patterns.is_ready(p)).count();
        if values.is_empty() || !self.spend(new * COMPILE_STEPS + tried * read.len() / 2) {
            return Vote::No;
        }
        let mut matches = |text: &str| {
            let mut any = false;
            for p in &read {
                any |= self.patterns.matches(p, text)?;
            }
            Some(any)
        };
        let mut bits: Bits = 0;
        for (i, v) in values.iter().enumerate() {
            for start in &starts {
                // A path behind a directory only leaves it upwards.
                if !start.is_empty() && class == VulnClass::PathTraversal && v.starts_with('/') {
                    continue;
                }
                for end in &ends {
                    // Of a pattern that is not worked out nobody knows what it lets through.
                    let Some(found) = matches(&format!("{start}{v}{end}")) else {
                        return Vote::No;
                    };
                    if found == holds {
                        bits |= 1 << i;
                    }
                }
            }
        }
        if like.iter().any(|v| matches(v) == Some(true)) {
            return Vote::No;
        }
        Vote::Passed(bits, found)
    }

    /// Is no `..` left in the value, or in what the test sees of it?
    fn is_resolved(&self, o: Origin, z: u32) -> bool {
        o.normal || self.resolved(z, 0)
    }

    /// Was this value resolved as a path, so that no `..` is left in it?
    fn resolved(&self, node: u32, depth: u32) -> bool {
        if self.read_enough(node, depth) {
            return false;
        }
        let Some(gc) = self.call_of(node) else {
            return false;
        };
        if self
            .path_builder(gc)
            .is_some_and(|r| r.normalizes || r.op == PathOp::Normalize)
        {
            return true;
        }
        self.says(gc).is_some_and(|r| r.says == Says::SameText)
            && self
                .operands(gc, self.says(gc).and_then(|r| r.value.as_ref()))
                .into_iter()
                .any(|n| self.resolved(n, depth + 1))
    }

    // ----- answers -----------------------------------------------------------------------

    /// What is called or looked up at `at` answers as `outcome` says.
    fn answer(&mut self, g: u32, at: Place, outcome: Outcome, asked: Asked, found: Found) -> Vote {
        let prog = self.w.env.prog;
        let truthy = outcome.truthy();
        for node in self.values_at(g, at) {
            match prog.value(node).map(|v| &v.kind) {
                Some(ValueKind::Call { .. }) => {
                    if let Some(gc) = self.call_of(node) {
                        return self.call_answer(g, gc, node, outcome, asked, found);
                    }
                }
                // `ALLOWED[x]`: is it one of the keys?
                Some(ValueKind::Index { base, key }) => {
                    if self.empties(node, asked.z) {
                        return self.emptiness(node, truthy, asked, found);
                    }
                    let (Some(base), Some(key)) = (prog.node(g, *base), prog.node(g, *key)) else {
                        return Vote::No;
                    };
                    return if truthy {
                        self.equal(key, base, true, true, asked, found)
                    } else {
                        Vote::No
                    };
                }
                _ => {}
            }
        }
        Vote::No
    }

    fn call_answer(
        &mut self,
        g: u32,
        gc: u32,
        result: u32,
        outcome: Outcome,
        asked: Asked,
        found: Found,
    ) -> Vote {
        let truthy = outcome.truthy();
        // The value itself, or something it was made of, is tested for being there.
        if self.origin_in(asked.z, result).is_some() {
            return if truthy { Vote::No } else { Vote::Empty };
        }
        if let Some(row) = self.says(gc).filter(|r| r.says != Says::Signature) {
            let test = match row.says {
                Says::Prefix => TextTest::Prefix,
                Says::Suffix => TextTest::Suffix,
                Says::Pattern => TextTest::Pattern(row.covers),
                Says::NamePattern => TextTest::Names,
                Says::Contains => TextTest::Contains,
                Says::Absolute => return self.absolute(gc, truthy, asked, found),
                Says::Type => return self.type_test(gc, truthy, asked, found),
                Says::NotNumber => return self.no_number(gc, truthy, asked, found),
                Says::Size => return self.size(g, gc, outcome, asked, found),
                Says::Nothing if asked.class == VulnClass::Ssrf => {
                    return self.of_an_element(gc, truthy, asked, found);
                }
                Says::Nothing | Says::AlwaysTrue | Says::SameFunction | Says::RunsFunction => {
                    return Vote::No;
                }
                _ => return self.emptiness(result, truthy, asked, found),
            };
            // `re.match(p, x, re.M)`: with this flag `$` matches at the end of any line.
            if row.says == Says::Pattern
                && !self
                    .pattern_flags(gc, 2)
                    .is_some_and(|f| f.chars().all(|c| c == 'i'))
            {
                return Vote::No;
            }
            let value = self.operands(gc, row.value.as_ref());
            let against = match &row.against {
                Some(r) => self.operands(gc, Some(r)),
                None => Vec::new(),
            };
            let (Some(&value), against) = (value.first(), against.first().copied()) else {
                return Vote::No;
            };
            if let Some(element) = against
                && row.says == Says::Contains
            {
                let vote = self.equal(element, value, truthy, true, asked, found);
                if vote != Vote::No {
                    return vote;
                }
            }
            return self.text(test, value, against, truthy, asked, found);
        }
        let Some(info) = self.w.calls.get(gc as usize) else {
            return Vote::No;
        };
        // `NAMES.get(x)` finds something only for a key of `NAMES`, unless it gets something to
        // answer with instead.
        let looked_up = info.propagators.iter().any(|p| p.key.is_some())
            && self.w.env.prog.call(gc).args.len() == 1
            && !self.tainted(result, asked.bit);
        if info.targets.is_empty() && !info.propagators.is_empty() && !looked_up
            || self.path_builder(gc).is_some()
        {
            return self.emptiness(result, truthy, asked, found);
        }
        self.verdict(gc, result, outcome, asked, found)
    }

    /// `HOSTS.some((known) => known === host)` was true, or `HOSTS.every((known) => known !== host)`
    /// false: for an element of a fixed list the function answered so. What does that say?
    fn of_an_element(&mut self, gc: u32, truthy: bool, asked: Asked, found: Found) -> Vote {
        let prog = self.w.env.prog;
        let call = prog.call(gc);
        let outcome = match call.method.as_deref() {
            Some("some") if truthy => Outcome::True,
            Some("every") if !truthy => Outcome::False,
            _ => return Vote::No,
        };
        let (Some(&g), Some(list), [test]) = (
            prog.call_fn.get(gc as usize),
            call.receiver,
            call.args.as_slice(),
        ) else {
            return Vote::No;
        };
        let m = prog.fn_module(g);
        let f = match prog.func(g).value(test.value).map(|v| &v.kind) {
            Some(ValueKind::Func { func }) => prog.gfn(m, *func),
            _ => None,
        };
        let (Some(f), Some(list)) = (f, prog.node(g, list)) else {
            return Vote::No;
        };
        let func = prog.func(f);
        if func.is_async || self.fixed_texts(list).is_none() || !self.spend(func.values.len() / 8) {
            return Vote::No;
        }
        if asked.depth >= MAX_CHECK_DEPTH {
            self.w.env.hits.note(Bound::AnswerDepth, f);
            return Vote::No;
        }
        // The function sees the value as a variable of the code around it.
        let mut vote = Vote::No;
        let mut known: Vec<u32> = Vec::new();
        for (i, v) in func.values.iter().enumerate() {
            let ValueKind::Capture { capture } = v.kind else {
                continue;
            };
            let outer = func.captures.get(capture as usize).and_then(|c| c.outer);
            let Some((_, outer)) = outer.filter(|(owner, _)| prog.gfn(m, *owner) == Some(g)) else {
                continue;
            };
            if known.contains(&capture) {
                continue;
            }
            known.push(capture);
            let seen = prog.node(g, outer).and_then(|n| self.seen(n, asked));
            let Some(o) = seen.filter(|o| part_counts(o.part, asked.class)) else {
                continue;
            };
            let Some(z) = prog.node(f, i as u32) else {
                continue;
            };
            let inner = Asked {
                z,
                given: Given::of(o),
                depth: asked.depth + 1,
                awaited: false,
                ..asked
            };
            if let Some(says) = self.ways_out_of(f, outcome, inner) {
                vote = vote.with(says.named(found));
            }
        }
        vote
    }

    fn absolute(&mut self, gc: u32, truthy: bool, asked: Asked, found: Found) -> Vote {
        let row = self.says(gc);
        let value = self.operands(gc, row.and_then(|r| r.value.as_ref()));
        let about = value.first().and_then(|&v| self.seen(v, asked));
        match about {
            // `isAbsolute(relative(base, path))` is only the other half of `startsWith("..")`.
            Some(o)
                if !truthy
                    && asked.class == VulnClass::PathTraversal
                    && asked.changes.whole()
                    && o.is_whole() =>
            {
                harmful::passing(asked.class, asked.changes, o.part, |v| !v.starts_with('/'))
                    .map_or(Vote::No, |bits| Vote::Passed(bits, found))
            }
            _ => Vote::No,
        }
    }

    /// `isinstance(x, int)`: a number holds no harmful text. Any other type says nothing.
    fn type_test(&mut self, gc: u32, truthy: bool, asked: Asked, found: Found) -> Vote {
        let row = self.says(gc);
        let value = self.operands(gc, row.and_then(|r| r.value.as_ref()));
        let kinds = self.operands(gc, row.and_then(|r| r.against.as_ref()));
        let prog = self.w.env.prog;
        let number = |node: u32| {
            matches!(
                prog.value(node).map(|v| &v.kind),
                Some(ValueKind::Global { name })
                    if matches!(name.as_str(), "int" | "float" | "complex" | "bool")
            )
        };
        let numbers = kinds.first().is_some_and(|&k| {
            number(k)
                || matches!(
                    prog.value(k).map(|v| &v.kind),
                    Some(ValueKind::Container { entries, .. })
                        if !entries.is_empty()
                            && entries.iter().all(|e| {
                                prog.value_fn
                                    .get(k as usize)
                                    .and_then(|g| prog.node(*g, e.value))
                                    .is_some_and(number)
                            })
                )
        });
        let counts = truthy && numbers && self.is_whole(value.first(), asked);
        Vote::holds_if(counts, found)
    }

    /// `isNaN(x)`: a number holds no harmful text.
    fn no_number(&mut self, gc: u32, truthy: bool, asked: Asked, found: Found) -> Vote {
        let row = self.says(gc);
        let value = self.operands(gc, row.and_then(|r| r.value.as_ref()));
        let counts = !truthy && self.is_whole(value.first(), asked);
        Vote::holds_if(counts, found)
    }

    /// Is this tested value the whole value, as it reaches the sink?
    fn is_whole(&mut self, tested: Option<&u32>, asked: Asked) -> bool {
        asked.changes.whole()
            && tested
                .and_then(|&v| self.seen(v, asked))
                .is_some_and(|o| o.is_whole())
    }

    /// `len(lookup(x))`, `bool(check(x))`: how long a text is says nothing about what it holds,
    /// but what is measured may itself be an answer.
    fn size(&mut self, g: u32, gc: u32, outcome: Outcome, asked: Asked, found: Found) -> Vote {
        let row = self.says(gc);
        let inner = self
            .operands(gc, row.and_then(|r| r.value.as_ref()))
            .first()
            .copied();
        let Some(inner) = inner else {
            return Vote::No;
        };
        // `bool(x)` and `len(x)` always answer something.
        let outcome = Outcome::of(outcome.truthy(), false);
        if self.empties(inner, asked.z) {
            return self.emptiness(inner, outcome.truthy(), asked, found);
        }
        match self.call_of(inner) {
            // A call never is its own argument, so this ends.
            Some(c) if self.says(c).is_none_or(|r| r.says != Says::Size) => {
                // An `await` of it would stand between the two calls.
                let asked = Asked {
                    awaited: false,
                    ..asked
                };
                self.call_answer(g, c, inner, outcome, asked, found)
            }
            _ => Vote::No,
        }
    }

    /// A call's answer compared with a number.
    fn number(
        &mut self,
        g: u32,
        at: Place,
        (op, n): (Comparison, i64),
        wanted: bool,
        asked: Asked,
        found: Found,
    ) -> Vote {
        let call = self
            .values_at(g, at)
            .into_iter()
            .find_map(|v| self.call_of(v).map(|c| (c, v)));
        let Some((gc, result)) = call else {
            return Vote::No;
        };
        let passes = |a: i64| compared(op, a, n) == wanted;
        let more = [1, 2, 1 << 40];
        let (all, none) = (more.into_iter().all(passes), !more.into_iter().any(passes));
        let row = self.says(gc);
        let (test, holds) = match row.map(|r| r.says) {
            // Where the text starts, or -1.
            Some(Says::Position) => match (passes(-1), passes(0)) {
                (true, false) if none => (TextTest::Contains, false),
                (false, true) if all => (TextTest::Contains, true),
                (false, true) if none => (TextTest::Prefix, true),
                (true, false) if all => (TextTest::Prefix, false),
                _ => return Vote::No,
            },
            // How often it is there.
            Some(Says::Count) => match passes(0) {
                true if none => (TextTest::Contains, false),
                false if passes(1) => (TextTest::Contains, true),
                _ => return Vote::No,
            },
            // How long it is: empty or not.
            Some(Says::Size) => {
                let truthy = match passes(0) {
                    true if none => false,
                    false if all => true,
                    _ => return Vote::No,
                };
                let outcome = Outcome::of(truthy, false);
                return self.size(g, gc, outcome, asked, found);
            }
            Some(_) => return Vote::No,
            // A function of the scan has to come back with it. Which way out of it gives which
            // number is not worked out, and any other number a function answers with, a size, a
            // rate or a distance, says nothing about what a value holds.
            None => {
                let calls = self.w.calls;
                let ours = calls
                    .get(gc as usize)
                    .is_some_and(|i| !i.targets.is_empty());
                return if ours {
                    self.call_answer(g, gc, result, Outcome::Back, asked, found)
                } else {
                    Vote::No
                };
            }
        };
        let value = self.operands(gc, row.and_then(|r| r.value.as_ref()));
        let against = self.operands(gc, row.and_then(|r| r.against.as_ref()));
        let (Some(&value), Some(&against)) = (value.first(), against.first()) else {
            return Vote::No;
        };
        if test == TextTest::Contains {
            // `ALLOWED.indexOf(x) !== -1`
            let vote = self.equal(against, value, holds, true, asked, found);
            if vote != Vote::No {
                return vote;
            }
        }
        self.text(test, value, Some(against), holds, asked, found)
    }

    // ----- functions that check ----------------------------------------------------------

    /// The answer of a function that gets the value. A function of the scan is asked what it
    /// tests; any other is taken to have looked at what it gets when the flow needs its answer
    /// to be true and the code only asks for the answer. Before a request to an address only one
    /// that tests a signature is. What an opened file or a found row gives is read afterwards, and
    /// says no more than that there is one. A sink of any class uses its value and checks nothing.
    fn verdict(
        &mut self,
        gc: u32,
        result: u32,
        outcome: Outcome,
        asked: Asked,
        found: Found,
    ) -> Vote {
        let calls = self.w.calls;
        let Some(info) = calls.get(gc as usize) else {
            return Vote::No;
        };
        let is_request = asked.class == VulnClass::Ssrf;
        let signature = self
            .says(gc)
            .filter(|r| is_request && r.says == Says::Signature);
        // A function of the scan may find the value in a list, and it is one of that list
        // whatever is made of it later: its tests are asked for themselves. What is made of signed
        // data is as good as the data.
        if info.targets.is_empty() && !asked.changes.whole() && signature.is_none() {
            return Vote::No;
        }
        // When its answer is the data on its way to the sink, the test asks whether there is
        // any.
        if self.tainted(result, asked.bit) && self.on_the_way(result) {
            return self.emptiness(result, outcome.truthy(), asked, found);
        }
        // Which function runs is a guess by the name of the method.
        if info.name_based {
            return Vote::No;
        }
        let prog = self.w.env.prog;
        let g = prog.call_fn.get(gc as usize).copied();
        let kept = asked.given.kept || g.is_some_and(|g| self.used_in(g).contains(&result));
        if info.targets.is_empty() {
            // What the user answers is about the user: whoever has the role may send any value.
            if !asked.awaited && self.may_be_a_promise(gc) || self.asks_the_user(gc) {
                return Vote::No;
            }
            let call = prog.call(gc);
            let gets = call
                .receiver
                .into_iter()
                .chain(call.args.iter().map(|a| a.value))
                .filter_map(|v| prog.node(g?, v))
                .any(|n| {
                    self.seen(n, asked)
                        .is_some_and(|o| !o.rewritten && part_counts(o.part, asked.class))
                });
            let sink = self.sinks.contains(&gc);
            let counts = outcome.truthy() && gets && !kept && !sink && info.sanitizers.is_empty();
            // Whether an own check of an address is complete is not judged, so one that cannot be
            // followed to its code (started in a thread, wrapped, asked through an object) holds no
            // request either. What is left is a signature over the address, or over what the code
            // takes it from, and the key of a table.
            if let Some(row) = signature {
                let data = self.is_signed(gc, row.value.as_ref(), asked);
                return Vote::holds_if(counts && data, found);
            }
            if counts && is_request {
                return match self.key_looked_up(gc) {
                    Some((table, key)) if !self.tainted(table, asked.bit) => {
                        self.equal(key, table, true, true, asked, found)
                    }
                    _ => Vote::No,
                };
            }
            return Vote::holds_if(counts, found);
        }
        let given = Given {
            kept,
            ..asked.given
        };
        let asked = Asked { given, ..asked };
        self.called(gc, outcome, asked.awaited, asked, found)
    }

    /// Does the signature that call `gc` tests cover the value? `data` is the argument with the
    /// signed data. A call that compares two codes does when a function made one of them of the
    /// value: the value itself, compared with another text of the request, is no signature.
    fn is_signed(&mut self, gc: u32, data: Option<&ArgRef>, asked: Asked) -> bool {
        let compares = data.is_some_and(ArgRef::is_all);
        self.operands(gc, data).into_iter().any(|n| {
            self.seen(n, asked).is_some_and(|o| {
                (!compares || o.answer) && !o.rewritten && part_counts(o.part, asked.class)
            })
        })
    }

    /// Every function call `gc` runs does what the flow needs. What says that about the value?
    fn called(
        &mut self,
        gc: u32,
        outcome: Outcome,
        awaited: bool,
        asked: Asked,
        found: Found,
    ) -> Vote {
        let calls = self.w.calls;
        let Some(info) = calls.get(gc as usize) else {
            return Vote::No;
        };
        if info.name_based {
            return Vote::No;
        }
        let mut ways = Ways::default();
        for t in &info.targets {
            // Without `await` the caller gets a promise or a coroutine, which is always true
            // and never raises.
            if self.w.env.prog.func(t.func).is_async && !awaited || !self.is_itself(t.func) {
                return Vote::No;
            }
            let mut vote = Vote::No;
            for &(n, port) in &t.ports {
                let Some(o) = self
                    .seen(n, asked)
                    .filter(|o| part_counts(o.part, asked.class))
                else {
                    continue;
                };
                let given = Given {
                    normal: o.normal || self.resolved(n, 0),
                    kept: asked.given.kept,
                    ..Given::of(o)
                };
                let says = self.ways_out(t.func, port, outcome, Asked { given, ..asked }, found);
                vote = vote.with(says.unwrap_or(Vote::No));
            }
            if !ways.add(vote) {
                return Vote::No;
            }
        }
        ways.vote()
    }

    /// Function `f`, which gets the value at `port`, does what the flow needs: what does that
    /// say about the value? Every way out of the function that does it has to stand behind a
    /// check. None when no way does.
    fn ways_out(
        &mut self,
        f: u32,
        port: u16,
        outcome: Outcome,
        asked: Asked,
        found: Found,
    ) -> Option<Vote> {
        let key = (f, port, outcome, asked.given, asked.class, asked.changes);
        if let Some(known) = self.judged.get(&key) {
            return known.map(|v| v.named(found));
        }
        if asked.depth >= MAX_CHECK_DEPTH {
            self.w.env.hits.note(Bound::AnswerDepth, f);
            return Some(Vote::No);
        }
        // A function that calls itself is taken to check nothing.
        self.judged.insert(key, Some(Vote::No));
        let mut says: Option<Vote> = None;
        for z in crate::witness::port_nodes_of(self.w, f, port) {
            let inner = Asked {
                z,
                depth: asked.depth + 1,
                ..asked
            };
            if let Some(vote) = self.ways_out_of(f, outcome, inner) {
                says = Some(says.map_or(vote, |s| s.with(vote)));
            }
        }
        if self.cut {
            // Another finding has steps of its own for it.
            self.judged.remove(&key);
        } else {
            self.judged.insert(key, says);
        }
        says.map(|v| v.named(found))
    }

    fn ways_out_of(&mut self, f: u32, outcome: Outcome, asked: Asked) -> Option<Vote> {
        let prog = self.w.env.prog;
        let func = prog.func(f);
        let returns = self.return_places(f);
        // A generator runs when it is read, and code the lowering left out returns anything.
        if func.is_generator || returns.len() != func.returns.len() {
            return Some(Vote::No);
        }
        if returns.len() > MAX_TESTS_AROUND {
            self.w.env.hits.note(Bound::TestsAround, f);
            return Some(Vote::No);
        }
        // A test inside the function is asked for its answer alone.
        let inside = Asked {
            given: Given {
                kept: false,
                ..asked.given
            },
            ..asked
        };
        let mut ways = Ways::default();
        for (r, value) in returns.iter().zip(&func.returns) {
            let Some(own) = self.gives(f, prog.node(f, *value), r.test, outcome, asked) else {
                continue;
            };
            let conditions = self.conditions_at(f, r.at, false);
            if !ways.add(self.all_say(own, &conditions, inside)) {
                return Some(Vote::No);
            }
        }
        if matches!(outcome, Outcome::Back | Outcome::False | Outcome::Nothing) {
            for conditions in self.ends_without_value(f)? {
                if !ways.add(self.all_say(Vote::No, &conditions, inside)) {
                    return Some(Vote::No);
                }
            }
        }
        ways.any.then(|| ways.vote())
    }

    /// What `vote` and all these conditions say together.
    pub(super) fn all_say(&mut self, vote: Vote, conditions: &[u32], asked: Asked) -> Vote {
        let mut vote = vote;
        for &c in conditions {
            if vote.decides().is_some() || self.cut {
                break;
            }
            vote = vote.with(self.vote(c, asked));
        }
        vote
    }

    /// Function `f` returns `value`, whose truth is `test`. What does it say about the value
    /// asked about that this is what the flow needs? None when it never is.
    fn gives(
        &mut self,
        f: u32,
        value: Option<u32>,
        test: u32,
        outcome: Outcome,
        asked: Asked,
    ) -> Option<Vote> {
        if outcome == Outcome::Back {
            return Some(Vote::No);
        }
        if let Some((truthy, nothing)) = value.and_then(|v| self.fixed(v, 0)) {
            let given = match outcome {
                Outcome::Back => true,
                Outcome::True => truthy,
                Outcome::False => !truthy,
                Outcome::Something => !nothing,
                Outcome::Nothing => nothing,
            };
            return given.then_some(Vote::No);
        }
        let prog = self.w.env.prog;
        match outcome {
            // A function that answers yes or no always answers something.
            Outcome::Something | Outcome::Nothing => {
                let kind = value.and_then(|v| prog.value(v)).map(|v| &v.kind);
                match kind {
                    Some(ValueKind::Op { .. }) => {
                        (outcome == Outcome::Something).then_some(Vote::No)
                    }
                    Some(ValueKind::Call { .. }) => {
                        Some(self.test(f, test, outcome.truthy(), asked))
                    }
                    _ => Some(Vote::No),
                }
            }
            _ => Some(self.test(f, test, outcome.truthy(), asked)),
        }
    }

    /// Whether a value is always true or never, and whether it is nothing, when it is written
    /// out: a constant, a filled collection, an object made here, or the answer of a function
    /// that returns only such.
    fn fixed(&mut self, node: u32, depth: u32) -> Option<(bool, bool)> {
        let prog = self.w.env.prog;
        let g = *prog.value_fn.get(node as usize)?;
        match &prog.value(node)?.kind {
            ValueKind::Const { value } => Some(match value {
                Const::Bool(b) => (*b, false),
                Const::Null | Const::Undefined => (false, true),
                Const::Str(s) | Const::Bytes(s) => (!s.is_empty(), false),
                Const::Regex { .. } => (true, false),
                Const::Num(n) => (n.contains(|c| matches!(c, '1'..='9')), false),
            }),
            ValueKind::Container { entries, .. } if !entries.is_empty() => Some((true, false)),
            ValueKind::Func { .. } | ValueKind::Class { .. } => Some((true, false)),
            ValueKind::Call { call } => {
                let gc = prog.gcall(g, *call)?;
                let calls = self.w.calls;
                let info = calls.get(gc as usize)?;
                let call = prog.call(gc);
                // An object is true, unless its class says otherwise: an empty `OrderedDict` is
                // not.
                let class = prog.node(g, call.callee);
                if call.kind == CallKind::New
                    || self.says(gc).is_some_and(|r| r.says == Says::AlwaysTrue)
                    || class.is_some_and(|c| self.makes_true_objects(c))
                {
                    return Some((true, false));
                }
                if depth > 0 || info.targets.is_empty() || info.name_based {
                    return None;
                }
                for t in &info.targets {
                    let closed = self
                        .file_of(t.func)
                        .is_some_and(|file| file.is_closed(self.body_of(t.func)));
                    let func = prog.func(t.func);
                    let plain = closed && !func.is_async && !func.is_generator;
                    if !plain || func.returns.is_empty() || !self.is_itself(t.func) {
                        return None;
                    }
                    if func.returns.len() > MAX_TESTS_AROUND {
                        self.w.env.hits.note(Bound::TestsAround, t.func);
                        return None;
                    }
                    for r in &func.returns {
                        let value = prog.node(t.func, *r)?;
                        if self.fixed(value, depth + 1) != Some((true, false)) {
                            return None;
                        }
                    }
                }
                Some((true, false))
            }
            _ => None,
        }
    }

    /// Are the objects of this class of the scan always true? Neither the class nor any it is
    /// built on says when one is not.
    fn makes_true_objects(&self, class: u32) -> bool {
        let prog = self.w.env.prog;
        let mut open = vec![class];
        let mut read = 0;
        while let Some(class) = open.pop() {
            read += 1;
            if self.read_enough(class, read) {
                return false;
            }
            let node = self.settled(class, 0).unwrap_or(class);
            let Some(&g) = prog.value_fn.get(node as usize) else {
                return false;
            };
            let Some(class) = self.class_of(node) else {
                // A class of a library, or of the language.
                let row = prog
                    .family_of_fn(g)
                    .zip(self.library_name(node, 0))
                    .and_then(|(family, name)| self.w.env.specs.value_check(family, &name));
                if row.is_some_and(|r| r.says == Says::AlwaysTrue) {
                    continue;
                }
                return false;
            };
            let module = prog.module(prog.fn_module(g));
            let Some(class) = module.classes.get(class as usize) else {
                return false;
            };
            let says = |f: &u32| {
                let name = module.functions.get(*f as usize).map(|f| f.name.as_str());
                matches!(name, Some("__bool__" | "__len__") | None)
            };
            let outer = prog.gfn(prog.fn_module(g), class.def_func);
            let bases = class.bases.iter().take(MAX_READING as usize + 1);
            for b in bases {
                match outer.and_then(|f| prog.node(f, *b)) {
                    Some(b) => open.push(b),
                    None => return false,
                }
            }
            if !class.decorators.is_empty() || class.methods.iter().any(says) {
                return false;
            }
        }
        true
    }

    /// The conditions of each way function `f` comes back without a value: its `return`
    /// statements without one, and the end of its body. None when they are too many.
    fn ends_without_value(&mut self, f: u32) -> Option<Vec<Vec<u32>>> {
        let file = self.file_of(f)?;
        let body = self.body_of(f);
        let mut out = Vec::new();
        let bare = &file.table.bare_returns;
        for at in bare.iter().skip(bare.partition_point(|p| p.0 < body.0)) {
            if at.0 >= body.1 {
                break;
            }
            if !self.is_own(f, *at) {
                continue;
            }
            if out.len() >= MAX_TESTS_AROUND {
                self.w.env.hits.note(Bound::TestsAround, f);
                return None;
            }
            out.push(self.conditions_at(f, *at, false));
        }
        if !file.is_closed(body)
            && let Some(conditions) = self.conditions_at_end(f)
        {
            out.push(conditions);
        }
        Some(out)
    }

    /// A call whose result nobody uses, before the flow goes on: a check when every function it
    /// runs raises on a test of the value, whatever way it takes.
    fn refusing_call(&mut self, g: u32, statement: u32, asked: Asked) -> Vote {
        let Some(file) = self.file_of(g) else {
            return Vote::No;
        };
        let Some(s) = file.table.statements.get(statement as usize) else {
            return Vote::No;
        };
        let call = self
            .values_at(g, s.call.at)
            .into_iter()
            .find_map(|v| self.call_of(v));
        let calls = self.w.calls;
        let Some(gc) = call.filter(|gc| {
            calls
                .get(*gc as usize)
                .is_some_and(|i| !i.targets.is_empty() && !i.name_based)
        }) else {
            return Vote::No;
        };
        if !asked.changes.whole() {
            return Vote::No;
        }
        let found = Found {
            module: self.w.env.prog.fn_module(g),
            at: s.call.at,
            line: s.call.line,
            test: None,
            statement,
            wanted: true,
        };
        self.called(gc, Outcome::Back, s.awaited, asked, found)
    }

    /// How `tested` was made of the value the question is about.
    fn seen(&mut self, tested: u32, asked: Asked) -> Option<Origin> {
        let o = self.origin_in(tested, asked.z)?;
        Some(o.of_made(asked.given.origin(asked.z)))
    }

    /// Does a JavaScript library that was set up first (`redis.createClient()`) answer here with
    /// a promise? One is always true, and which methods give one is not known.
    fn may_be_a_promise(&self, gc: u32) -> bool {
        let prog = self.w.env.prog;
        let call = prog.call(gc);
        let Some(&g) = prog.call_fn.get(gc as usize) else {
            return false;
        };
        let Some(object) = call.receiver.and_then(|r| prog.node(g, r)) else {
            return false;
        };
        prog.family_of_fn(g) == Some(LangFamily::Js)
            && self
                .call_of(object)
                .or_else(|| self.call_of(self.settled(object, 0)?))
                .is_some()
    }
}

/// What several ways say together when the value may have come any of them.
#[derive(Default)]
struct Ways {
    /// There is a way.
    any: bool,
    /// The harmful values that pass on one of them, and the first check.
    passed: Option<(Bits, Found)>,
}

impl Ways {
    /// Adds a way. False when nothing on it says anything about the value.
    fn add(&mut self, vote: Vote) -> bool {
        self.any = true;
        match vote {
            Vote::No => return false,
            Vote::Empty => {}
            Vote::Passed(bits, found) => {
                let (all, first) = self.passed.unwrap_or((0, found));
                self.passed = Some((all | bits, first));
            }
        }
        true
    }

    fn vote(&self) -> Vote {
        match self.passed {
            Some((bits, found)) => Vote::Passed(bits, found),
            None if self.any => Vote::Empty,
            None => Vote::No,
        }
    }
}

impl Vote {
    /// A check whose answer the engine does not know.
    fn holds(found: Found) -> Vote {
        Vote::Passed(0, found)
    }

    fn holds_if(counts: bool, found: Found) -> Vote {
        if counts { Vote::holds(found) } else { Vote::No }
    }

    /// The check that counts, if the vote is for one.
    pub(super) fn decides(self) -> Option<Found> {
        match self {
            Vote::Passed(0, found) => Some(found),
            _ => None,
        }
    }

    /// The same said by the check `found`.
    fn named(self, found: Found) -> Vote {
        match self {
            Vote::Passed(bits, _) => Vote::Passed(bits, found),
            other => other,
        }
    }

    /// Both hold.
    pub(super) fn with(self, other: Vote) -> Vote {
        match (self, other) {
            // The check that lets less through is the one to name.
            (Vote::Passed(a, f), Vote::Passed(b, g)) => Vote::Passed(
                a & b,
                if b.count_ones() < a.count_ones() {
                    g
                } else {
                    f
                },
            ),
            (Vote::Passed(a, f), _) | (_, Vote::Passed(a, f)) => Vote::Passed(a, f),
            (Vote::Empty, _) | (_, Vote::Empty) => Vote::Empty,
            (Vote::No, Vote::No) => Vote::No,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prefix_that_ends_its_host_keeps_a_url_there() {
        for closed in [
            "https://example.com/",
            "https://example.com/app",
            "//cdn.example.com/x",
            "/app/",
            "/a",
            "https://example.com?x=",
        ] {
            assert!(fixes_host(closed), "{closed}");
        }
        for open in [
            "https://example.com",
            "https://",
            "http",
            "/",
            "//",
            "/\\",
            "",
            "https:///",
            "example",
        ] {
            assert!(!fixes_host(open), "{open}");
        }
    }
}
