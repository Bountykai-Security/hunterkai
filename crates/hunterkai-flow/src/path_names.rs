//! Paths of which the request chooses nothing but names.
//!
//! `open(os.path.join(ROOT, re.sub(r"[^\w.-]", "_", name)))` opens a file of `ROOT` whatever
//! the request sends: the text it chooses holds no path separator, so it is one name in a
//! directory the program fixes. The taint of such a name stays taint of path traversal, because
//! what the program makes of the name later may bring a separator back. Where a path is opened,
//! [`PathNames::only_names`] reads the whole path back from there, and the sink does not fire
//! when every text the request chooses in it is one name in a place the program fixes.
//!
//! **An allow list.** Only what is named here is read: constants, built text, the calls that
//! replace characters (`replacements`), the calls that give a part of a text and the path
//! builders the spec packs name, merges, names, fields, parameters and the functions of the scan
//! that pass a text on. Whatever else the taint comes through (another call, an operator that
//! may be anything, a list, an argument given by its name) is not read, and the sink fires as it
//! would without this module. So nothing has to know what brings a separator back.
//!
//! **The path so far.** A path is read from left to right, and what counts is where the text so
//! far has got to ([`Mode`]): at its start, in a relative or an absolute path, and what its last
//! segment may be. A text the request chooses must hold neither `/` nor `\`, and:
//!
//! * at the start of the path no `:` either, which ends a drive on Windows;
//! * not after the root alone, nor after a separator that is the first character of the path
//!   when a text before it, chosen too, is empty (`f"{a}/{b}"` is `/b` then): the request would
//!   choose in the whole file system;
//! * not after a segment that may be `..` by the request's choice (`os.path.join(ROOT, a, b)`),
//!   which leads to the directories beside the one the program fixes.
//!
//! One name that may be `..` and that nothing chosen follows names a directory, not a file of the
//! request's choice, and counts as harmless, as the last part of a path a library cuts out does
//! (`os.path.basename`). It does not where the call works on a whole directory
//! (`shutil.rmtree(os.path.join(ROOT, name))` deletes all that is beside `ROOT` then), which the
//! sink rows say of their callees (`whole_directory`).
//!
//! A text that a library or a check proves harmless (`os.path.basename(b)`) carries no taint of
//! path traversal itself. Where the text before it chose the directory, the request still opens
//! a file of its choice there, so it may not follow such a text either.
//!
//! **Paths that grow.** A path may be built in a loop, by a function that calls itself or by a
//! callback that adds to a variable. Each value is read with the states its text can start in,
//! and what it gives is found in rounds that start from nothing and only add, until nothing
//! changes: the answer then covers every number of steps. Past [`MAX_NAME_STEPS`] or
//! [`MAX_NAME_DEPTH`], the path counts as not read, and a capped row says so.
//!
//! A value without taint is taken for one of the program's own, unless text of a request may be
//! in it on a way the taint graph does not follow (`unfollowed`): such a value is not read. One
//! of the program's own that is not known (a setting, an environment variable) counts as a text
//! that is neither empty nor a separator alone. The fill character of a format specification
//! (`f"{name:/>8}"`) is not in the program the analysis sees.

use std::rc::Rc;

use hunterkai_core::record::StepKind;
use hunterkai_core::{LangFamily, VulnClass};
use hunterkai_ir::{
    Const, ContainerKind, Entry, EntryKey, OpKind, ParamKind, StrPart, ValueId, ValueKind,
};
use hunterkai_specs::{ArgRef, PathBaseKind, PathForm, PathOp};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::bind::TargetKind;
use crate::bounds::Bound;
use crate::calls::{Resolution, port_nodes};
use crate::facts::{Ent, SlotKey, entries_read_by};
use crate::graph::{Edge, EdgeKind};
use crate::replacements::{
    ALL_MAY, NONE, PerChar, Replacements, argument, both, callee_path, either, except, is_plain,
    per_char,
};
use crate::resolve::{Env, Tables};
use crate::sinks::{Taint, spread_argument};

/// Most values, edges and pieces of text one path is read through, over all rounds.
const MAX_NAME_STEPS: u32 = 1 << 12;

/// Longest chain of values one path is read through.
const MAX_NAME_DEPTH: u32 = 64;

/// Where the text of a path so far has got to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// Nothing is written yet.
    Start,
    /// Nothing is written, because every text so far is chosen and may be empty.
    Blank,
    /// The root alone.
    Root,
    /// An absolute path because the chosen text before its first separator is empty.
    Stray,
    /// A relative path in its first segment.
    First,
    /// A relative path after its first segment.
    Relative,
    /// An absolute path below the root.
    Absolute,
}

const PLACES: [Place; 7] = [
    Place::Start,
    Place::Blank,
    Place::Root,
    Place::Stray,
    Place::First,
    Place::Relative,
    Place::Absolute,
];

/// What the last segment of the path so far may be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Segment {
    /// Nothing the request chose.
    Fixed,
    /// `..`, by what the request chose.
    Dots,
    /// A name with a character that is no dot.
    Named,
}

const SEGMENTS: [Segment; 3] = [Segment::Fixed, Segment::Dots, Segment::Named];

/// One way the text of a path so far can be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mode {
    place: Place,
    segment: Segment,
    /// A segment before the last one may be `..` by what the request chose.
    climbed: bool,
}

impl Mode {
    fn state(self) -> State {
        State(1 << ((self.place as u32 * 3 + self.segment as u32) * 2 + u32::from(self.climbed)))
    }

    /// The mode of a bit of a [`State`].
    fn of_bit(i: u32) -> Mode {
        Mode {
            place: PLACES[(i / 6) as usize % PLACES.len()],
            segment: SEGMENTS[(i / 2) as usize % SEGMENTS.len()],
            climbed: i % 2 == 1,
        }
    }

    fn at(self, place: Place) -> Mode {
        Mode { place, ..self }
    }

    /// The last segment ends here.
    fn closed(self) -> Mode {
        Mode {
            place: self.place,
            segment: Segment::Fixed,
            climbed: self.climbed || self.segment == Segment::Dots,
        }
    }

    /// Followed by a separator of the program's own.
    fn separator(self) -> Mode {
        let place = match self.place {
            Place::Start => Place::Root,
            Place::Blank => Place::Stray,
            Place::First => Place::Relative,
            p => p,
        };
        self.closed().at(place)
    }
}

/// The ways the text of a path so far can be, one bit for each [`Mode`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct State(u64);

impl State {
    /// No text gets here.
    const NOWHERE: State = State(0);

    fn start() -> State {
        Mode {
            place: Place::Start,
            segment: Segment::Fixed,
            climbed: false,
        }
        .state()
    }

    fn or(self, other: State) -> State {
        State(self.0 | other.0)
    }

    fn modes(self) -> impl Iterator<Item = Mode> {
        let mut bits = self.0;
        std::iter::from_fn(move || {
            let i = bits.trailing_zeros();
            bits &= bits.checked_sub(1)?;
            Some(Mode::of_bit(i))
        })
    }

    fn each(self, f: impl Fn(Mode) -> State) -> State {
        self.modes().fold(State::NOWHERE, |s, m| s.or(f(m)))
    }

    /// Followed by a constant text.
    fn text(self, text: &str) -> State {
        // `C:` names a drive, whose root it starts at or, without a separator, a directory the
        // system knows.
        let mut chars = text.chars();
        let letter = chars.next().is_some_and(|c| c.is_ascii_alphabetic());
        let drive = letter && chars.next() == Some(':');
        let rest = chars.as_str();
        self.each(|m| match m.place {
            Place::Start | Place::Blank if drive => {
                rest.chars().fold(m.separator().state(), State::char)
            }
            _ => text.chars().fold(m.state(), State::char),
        })
    }

    fn char(self, c: char) -> State {
        self.each(|m| {
            match c {
                '/' | '\\' => m.separator(),
                // Windows drops the spaces after a name, as it does the dots.
                '.' | ' ' => m.at(match m.place {
                    Place::Start | Place::Blank => Place::First,
                    p => p,
                }),
                _ => Mode {
                    segment: Segment::Named,
                    ..m.at(match m.place {
                        Place::Start | Place::Blank => Place::First,
                        Place::Root => Place::Absolute,
                        p => p,
                    })
                },
            }
            .state()
        })
    }

    /// Followed by a text of the program's own that is not known: neither empty nor a separator
    /// alone, and with separators or without.
    fn own(self) -> State {
        self.each(|m| {
            let m = m.closed();
            match m.place {
                Place::Start => m.at(Place::First).state().or(m.at(Place::Absolute).state()),
                Place::Blank => m.at(Place::First).state().or(m.at(Place::Stray).state()),
                Place::Root => m.at(Place::Absolute).state(),
                _ => m.state(),
            }
        })
    }

    /// Followed by a text the request chooses that something else proved harmless in a path
    /// (`os.path.basename`, a check): it may be `..`, or a whole path. `None` where the text
    /// before it lets the request choose the directory: the proof is about this text alone.
    fn harmless(self) -> Option<State> {
        let led = |m: Mode| m.climbed || m.place == Place::Stray;
        if self.modes().any(led) {
            return None;
        }
        Some(self.each(|m| {
            let m = Mode {
                segment: Segment::Dots,
                ..m.closed()
            };
            match m.place {
                Place::Start | Place::Blank => m
                    .at(Place::Blank)
                    .state()
                    .or(m.at(Place::First).state())
                    .or(m.at(Place::Absolute).state()),
                Place::Root => m.state().or(m.at(Place::Absolute).state()),
                _ => m.state(),
            }
        }))
    }

    /// Followed by a text the request chooses, which may be empty and may hold the characters of
    /// `may`; `None` when that is more than a name in a place the program fixes.
    fn chosen(self, may: PerChar) -> Option<State> {
        let [slash, backslash, colon, dot] = may;
        let mut out = State::NOWHERE;
        for m in self.modes() {
            let start = matches!(m.place, Place::Start | Place::Blank);
            let first = start || m.place == Place::First;
            if slash
                || backslash
                || colon && first
                || m.climbed
                || matches!(m.place, Place::Root | Place::Stray)
            {
                return None;
            }
            let segment = match m.segment {
                Segment::Fixed if dot => Segment::Dots,
                s => s,
            };
            out = out.or(if start {
                let name = if dot { Segment::Dots } else { Segment::Named };
                m.at(Place::Blank).state().or(Mode {
                    segment: name,
                    ..m.at(Place::First)
                }
                .state())
            } else {
                Mode { segment, ..m }.state()
            });
        }
        Some(out)
    }

    /// Between two parts of a path that a library joins: an empty part takes no separator.
    fn separated(self) -> State {
        self.each(|m| match m.place {
            Place::Start | Place::Blank => m.state(),
            _ => m.separator().state(),
        })
    }

    /// The path a library builds from the text so far, which may take `x/..` out of it.
    fn normalized(self) -> State {
        self.each(|m| {
            match m.segment {
                Segment::Dots => Mode {
                    segment: Segment::Named,
                    ..m.closed()
                },
                _ => m,
            }
            .state()
        })
    }

    /// The directory of the path so far: all of it but its last segment.
    fn parent(self) -> State {
        self.each(|m| {
            let m = m.closed();
            m.state()
                .or(m.at(Place::Blank).state())
                .or(m.at(Place::Stray).state())
        })
    }

    /// True when a segment may be `..` by what the request chose.
    fn may_climb(self) -> bool {
        let is_dots = |m: Mode| m.climbed || m.segment == Segment::Dots;
        self.modes().any(is_dots)
    }

    fn may_be_absolute(self) -> bool {
        self.modes()
            .any(|m| matches!(m.place, Place::Root | Place::Stray | Place::Absolute))
    }
}

/// How a value makes its text from others.
#[derive(Clone, Copy, Default)]
enum Made<'c> {
    /// It makes none: it only passes texts on.
    #[default]
    Nothing,
    Constant(&'c str),
    /// Built text, with the function its parts are values of.
    Text(u32, &'c [StrPart]),
    /// A call of a library.
    Call(u32),
    /// An arithmetic operator, with the function its operands are values of.
    Operator(u32, &'c [ValueId]),
    /// A property that gives the directory of this path.
    Parent(u32),
    /// A character, a slice or an element of this value.
    Part(u32),
}

/// What the kind of a value says about its text, before the edges into it are looked at.
#[derive(Default)]
struct Shape<'c> {
    made: Made<'c>,
    /// The value it is read from (a field, an element).
    base: Option<u32>,
    /// It is one of these, the elements of a list the program writes out.
    elements: Option<Vec<u32>>,
    /// Values written into the object it is read from by a spread (`{...options}`): it may be a
    /// field of one, never one of them.
    spread: Vec<u32>,
    /// The entries it reads of the literals its object may be, when it reads them through another
    /// name of the object: the graph has only the stores then.
    entries: Vec<u32>,
    /// One of those entries is not known.
    unknown_entry: bool,
    /// The call whose result it is.
    call: Option<u32>,
    /// It is what the functions of that call return.
    returned: bool,
    is_param: bool,
    /// Its text is not read: an object, a list, a function. What goes into it is not it.
    unread: bool,
}

/// Where a value has its text from.
struct Origin<'c> {
    made: Made<'c>,
    /// The values that are this value, one at a time.
    same: Vec<u32>,
    /// It may be a text of the program's own that is not known.
    own: bool,
    /// It may hold text of a request that something else proved harmless in a path.
    harmless: bool,
}

/// Reads the paths of one program from where they are opened.
pub(crate) struct PathNames<'c> {
    env: &'c Env<'c, 'c>,
    t: &'c Tables,
    tn: &'c Taint<'c>,
    /// The class judged.
    bit: u64,
    replacements: Replacements<'c, 'c>,
    /// Where each value asked about has its text from; `None` when a request chooses it in a
    /// way that is not read.
    origins: FxHashMap<u32, Option<Rc<Origin<'c>>>>,
    /// The texts joined from the items of a collection, found when the first text is read.
    joined: Option<FxHashSet<u32>>,
    /// The values about which a missing taint says nothing (`unfollowed`), found when the
    /// first path is read.
    unfollowed: Option<FxHashSet<u32>>,
    /// The path after a value's text, for each state it starts in, as far as the rounds found.
    after: FxHashMap<(u32, State), State>,
    /// What this round has asked for.
    asked: FxHashSet<(u32, State)>,
    /// This round added to [`PathNames::after`].
    grew: bool,
    /// The path read, which the bounds it reaches are noted against.
    root: u32,
    steps: u32,
}

impl<'c> PathNames<'c> {
    pub fn new(env: &'c Env<'c, 'c>, t: &'c Tables, tn: &'c Taint<'c>) -> Self {
        PathNames {
            env,
            t,
            tn,
            bit: VulnClass::PathTraversal.bit(),
            replacements: Replacements::new(env, t, tn.st, tn.facts, tn.calls),
            origins: FxHashMap::default(),
            joined: None,
            unfollowed: None,
            after: FxHashMap::default(),
            asked: FxHashSet::default(),
            grew: false,
            root: 0,
            steps: 0,
        }
    }

    /// True when a request chooses nothing of path `n` but names in places the program fixes
    /// (see the module docs). `whole_directory`: the call that gets the path may work on a
    /// directory, so none of the names may be `..`. `in_folder`: the path starts in a folder that
    /// the call joins it to.
    pub fn only_names(&mut self, n: u32, whole_directory: bool, in_folder: bool) -> bool {
        self.root = n;
        self.steps = 0;
        self.after.clear();
        let mut start = State::start();
        if in_folder {
            start = start.own().separated();
        }
        loop {
            self.asked.clear();
            self.grew = false;
            match self.read(n, start, 0) {
                // A value no text was found for has its text from where this does not look.
                Some(path) if !self.grew => {
                    return !(whole_directory && path.may_climb())
                        && self.asked.iter().all(|k| self.after.contains_key(k));
                }
                Some(_) => {}
                None => return false,
            }
        }
    }

    /// Count `n` more steps; `false` once the bound is reached.
    fn step(&mut self, n: usize) -> bool {
        self.steps = self
            .steps
            .saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
        if self.steps > MAX_NAME_STEPS {
            self.env.hits.note(Bound::CharacterReplacements, self.root);
            return false;
        }
        true
    }

    /// The path after the text of value `n` when it is `s` before it; `None` when a request may
    /// choose more there than a name.
    fn read(&mut self, n: u32, s: State, depth: u32) -> Option<State> {
        if s == State::NOWHERE {
            return Some(s);
        }
        if let Some(cut) = self.cut_by_library(n) {
            return s.chosen(except(ALL_MAY, cut));
        }
        let key = (n, s);
        let known = self.after.get(&key).copied().unwrap_or_default();
        if !self.asked.insert(key) {
            return Some(known);
        }
        if depth > MAX_NAME_DEPTH {
            self.env.hits.note(Bound::CharacterReplacements, self.root);
            return None;
        }
        if !self.step(1) {
            return None;
        }
        let depth = depth + 1;
        if let Some(parts) = self.tn.graph.library.joined(n) {
            let out = known.or(self.stored_path(n, &parts, s, depth)?);
            if out != known {
                self.after.insert(key, out);
                self.grew = true;
            }
            return Some(out);
        }
        let o = self.origin(n)?;
        let mut out = known;
        for &x in &o.same {
            out = out.or(self.read(x, s, depth)?);
        }
        if o.own {
            out = out.or(s.own());
        }
        if o.harmless {
            out = out.or(s.harmless()?);
        }
        out = out.or(match o.made {
            Made::Nothing => State::NOWHERE,
            Made::Constant(text) => self.constant(s, text)?,
            Made::Text(g, parts) => {
                let mut at = s;
                for p in parts {
                    at = match p {
                        StrPart::Lit { text } => self.constant(at, text)?,
                        StrPart::Val { value } => {
                            self.read(self.env.prog.node(g, *value)?, at, depth)?
                        }
                    };
                }
                at
            }
            Made::Call(gc) => self.call(n, gc, s, depth)?,
            Made::Operator(g, operands) => self.operator(g, operands, s, depth)?,
            Made::Parent(path) => self.read(path, s, depth)?.parent(),
            Made::Part(_) => s.chosen(self.held(n))?,
        });
        if out != known {
            self.after.insert(key, out);
            self.grew = true;
        }
        Some(out)
    }

    /// The path after value `n`, a path that a library makes of `parts`: for each the text the
    /// code of the scan gives it, or one of its own (`library_fields`).
    fn stored_path(&mut self, n: u32, parts: &[SlotKey], s: State, depth: u32) -> Option<State> {
        let graph = self.tn.graph;
        let parts: Vec<Option<u32>> = parts
            .iter()
            .map(|p| self.t.slots.get(p).map(|slot| self.t.slot_node(slot)))
            .collect();
        let mut path = s;
        for (i, part) in parts.iter().enumerate() {
            let before = if i == 0 { path } else { path.separated() };
            path = before.own();
            if let Some(slot) = part {
                path = path.or(self.read(*slot, before, depth)?);
            }
        }
        let mut out = path.normalized();
        // What the code stores into the field itself.
        for (_, e) in graph.in_edges(n) {
            if e.kind.summary_only() || parts.contains(&Some(e.src)) {
                continue;
            }
            if e.kind != EdgeKind::Load {
                return None;
            }
            out = out.or(self.read(e.src, s, depth)?);
        }
        Some(out)
    }

    fn constant(&mut self, s: State, text: &str) -> Option<State> {
        self.step(text.len() / 64).then(|| s.text(text))
    }

    /// The path after the result of library call `gc`, value `n`.
    fn call(&mut self, n: u32, gc: u32, s: State, depth: u32) -> Option<State> {
        // Asked first: a module's `join` is no list's.
        if let Some((parts, op)) = self.builder(gc) {
            return self.join(&parts, op, s, depth);
        }
        if let Some(r) = self.replacements.replacing(gc) {
            return if r.respells {
                self.read(r.text, s, depth)
            } else {
                s.chosen(self.held(n))
            };
        }
        match self.text_part(gc)? {
            (text, true) => self.read(text, s, depth),
            (_, false) => s.chosen(self.held(n)),
        }
    }

    /// The path a builder makes of `parts`, after `s`.
    fn join(&mut self, parts: &[u32], op: PathOp, s: State, depth: u32) -> Option<State> {
        let (&first, rest) = parts.split_first()?;
        let mut out = self.read(first, s, depth)?;
        if op == PathOp::Dirname {
            return Some(out.parent());
        }
        for &x in rest {
            let mut next = self.read(x, out.separated(), depth)?;
            // An absolute part starts the path again. So does a drive a request chooses.
            if op == PathOp::Resolve && self.read(x, State::start(), depth)?.may_be_absolute() {
                next = next.or(self.read(x, s, depth)?);
            }
            out = next;
        }
        Some(out.normalized())
    }

    /// The path after an arithmetic operator.
    fn operator(&mut self, g: u32, operands: &[ValueId], s: State, depth: u32) -> Option<State> {
        let prog = self.env.prog;
        let nodes: Vec<u32> = operands
            .iter()
            .map(|&o| prog.node(g, o))
            .collect::<Option<_>>()?;
        match prog.family_of_fn(g)? {
            // The texts in order, or a number.
            LangFamily::Js => {
                let mut out = s;
                for &x in &nodes {
                    out = self.read(x, out, depth)?;
                }
                Some(out.or(s.text("0")))
            }
            LangFamily::Python => {
                let [a, b] = nodes[..] else {
                    return None;
                };
                if self.is_path(a) {
                    return self.join(&[a, b], PathOp::Resolve, s, depth);
                }
                // `a + b`, `a % b` or `a / b`: a text of the program's own with a chosen text
                // after it, or put into it.
                if self.carries(a) || !self.carries(b) {
                    return None;
                }
                self.read(b, State::start(), depth)?;
                let before = s.or(s.own()).or(self.read(a, s, depth)?);
                let out = self.read(b, before.or(before.separated()), depth)?;
                Some(out.or(out.own()))
            }
        }
    }

    /// True for a value an operator joins paths of, by its first operands (`base / a / b`).
    fn is_path(&mut self, mut n: u32) -> bool {
        let prog = self.env.prog;
        loop {
            let Some(&g) = prog.value_fn.get(n as usize) else {
                return false;
            };
            let Some(fam) = prog.family_of_fn(g) else {
                return false;
            };
            let paths = self.tn.facts.get(n as usize).map(|f| &f.paths);
            if paths.into_iter().flatten().any(|&p| {
                let path = self.t.paths.get(p);
                self.env.specs.path_operator(fam, path).is_some()
            }) {
                return true;
            }
            let Some(ValueKind::Op {
                op: OpKind::Arith,
                operands,
            }) = prog.value(n).map(|v| &v.kind)
            else {
                return false;
            };
            let first = operands.first().and_then(|&o| prog.node(g, o));
            // An operand is a value of its own before the operator, so this ends.
            match first.filter(|&x| x < n) {
                Some(x) if self.step(1) => n = x,
                _ => return false,
            }
        }
    }

    /// The parts of the path call `gc` builds, when every callee it may have is one builder.
    fn builder(&mut self, gc: u32) -> Option<(Vec<u32>, PathOp)> {
        let prog = self.env.prog;
        let info = self.tn.calls.get(gc as usize)?;
        let g = *prog.call_fn.get(gc as usize)?;
        let fam = prog.family_of_fn(g)?;
        if !info.targets.is_empty() || info.ctor_default {
            return None;
        }
        let call = prog.call(gc);
        let mut rule: Option<(PathOp, PathForm)> = None;
        for &p in &info.callee_paths {
            let path = callee_path(self.t, call, p);
            let r = self.env.specs.path_builder(fam, &path)?;
            let r = (r.op, r.form);
            if rule.is_some_and(|o| o != r) || self.replacements.is_patched(&path) {
                return None;
            }
            rule = Some(r);
        }
        let (op, form) = rule?;
        if !call.args.iter().all(is_plain) {
            return None;
        }
        let receiver = match form {
            PathForm::Method => Some(call.receiver?),
            _ => None,
        };
        let parts = receiver
            .into_iter()
            .chain(call.args.iter().map(|a| a.value))
            .map(|v| prog.node(g, v))
            .collect::<Option<_>>()?;
        Some((parts, op))
    }

    /// The text call `gc` gives a part of, and whether it gives all of it.
    fn text_part(&mut self, gc: u32) -> Option<(u32, bool)> {
        let prog = self.env.prog;
        let info = self.tn.calls.get(gc as usize)?;
        let g = *prog.call_fn.get(gc as usize)?;
        let fam = prog.family_of_fn(g)?;
        if !info.targets.is_empty() || info.ctor_default {
            return None;
        }
        let call = prog.call(gc);
        let mut out = None;
        for &p in &info.callee_paths {
            let path = callee_path(self.t, call, p);
            let r = self.env.specs.text_part(fam, &path)?;
            // With another argument, a call that gives the text may decode it.
            let alone = call.args.len() == usize::from(!r.text.is_receiver());
            if r.whole && !alone || self.replacements.is_patched(&path) {
                return None;
            }
            let one = (prog.node(g, argument(call, &r.text)?)?, r.whole);
            if out.is_some_and(|o| o != one) {
                return None;
            }
            out = Some(one);
        }
        out
    }

    /// The character at which call `gc`, which gives a part of a text, cuts the text, and those
    /// it puts between parts.
    fn cut_and_put(&self, gc: u32) -> (PerChar, PerChar) {
        let prog = self.env.prog;
        let Some(info) = self.tn.calls.get(gc as usize) else {
            return (NONE, ALL_MAY);
        };
        let g = prog.call_fn.get(gc as usize).copied();
        let Some((g, fam)) = g.and_then(|g| Some((g, prog.family_of_fn(g)?))) else {
            return (NONE, ALL_MAY);
        };
        let call = prog.call(gc);
        let constant = |a: &ArgRef| match prog.value(prog.node(g, argument(call, a)?)?)?.kind {
            ValueKind::Const {
                value: Const::Str(ref text),
            } => Some(text),
            _ => None,
        };
        let (mut cut, mut put) = (ALL_MAY, NONE);
        for &p in &info.callee_paths {
            let path = callee_path(self.t, call, p);
            let row = self.env.specs.text_part(fam, &path);
            let at = row.and_then(|r| constant(r.without.as_ref()?));
            cut = both(cut, per_char(|c| at.is_some_and(|at| at.chars().eq([c]))));
            // Without the argument, a comma stands between them.
            let between = row.and_then(|r| r.between.as_ref());
            if let Some(a) = between.filter(|a| argument(call, a).is_some()) {
                let text = constant(a);
                put = either(put, per_char(|c| text.is_none_or(|text| text.contains(c))));
            }
        }
        (cut, put)
    }

    /// The characters a library left out of what the client sent, when value `n` is a field that
    /// holds nothing else (`library_fields`).
    fn cut_by_library(&self, n: u32) -> Option<PerChar> {
        let graph = self.tn.graph;
        let characters = graph.library.without(n)?;
        let base = match self.env.prog.value(n).map(|v| &v.kind) {
            Some(ValueKind::Field { base, .. }) => {
                let g = self.env.prog.value_fn.get(n as usize)?;
                self.env.prog.node(*g, *base)
            }
            _ => None,
        };
        graph
            .in_edges(n)
            .all(|(_, e)| Some(e.src) == base)
            .then(|| per_char(|c| characters.contains(c)))
    }

    /// Which characters the text of value `n` may hold.
    fn held(&mut self, n: u32) -> PerChar {
        let mut out = NONE;
        let mut seen: FxHashMap<u32, PerChar> = FxHashMap::default();
        let mut stack: Vec<(u32, PerChar)> = vec![(n, ALL_MAY)];
        while let Some((n, asked)) = stack.pop() {
            let before = seen.entry(n).or_insert(NONE);
            let fresh = except(asked, *before);
            if fresh == NONE {
                continue;
            }
            *before = either(*before, fresh);
            if !self.step(1) {
                return ALL_MAY;
            }
            if let Some(cut) = self.cut_by_library(n) {
                out = either(out, except(fresh, cut));
                continue;
            }
            let joined = self.tn.graph.library.joined(n).is_some();
            let read = self.origin(n).filter(|o| !o.own && !o.harmless && !joined);
            let Some(o) = read else {
                out = either(out, fresh);
                continue;
            };
            stack.extend(o.same.iter().map(|&x| (x, fresh)));
            let mut read = true;
            match o.made {
                Made::Nothing => {}
                Made::Constant(text) => out = either(out, self.held_by(text, fresh)),
                Made::Text(g, parts) => {
                    for p in parts {
                        match p {
                            StrPart::Lit { text } => out = either(out, self.held_by(text, fresh)),
                            StrPart::Val { value } => match self.env.prog.node(g, *value) {
                                Some(x) => stack.push((x, fresh)),
                                None => read = false,
                            },
                        }
                    }
                }
                Made::Call(gc) => {
                    if let Some(r) = self.replacements.replacing(gc) {
                        out = either(out, both(fresh, r.put));
                        stack.push((r.text, except(fresh, r.removed)));
                    } else if let Some((text, _)) = self.text_part(gc) {
                        let (cut, put) = self.cut_and_put(gc);
                        out = either(out, both(fresh, put));
                        stack.push((text, except(fresh, cut)));
                    } else {
                        read = false;
                    }
                }
                Made::Part(x) => stack.push((x, fresh)),
                Made::Operator(..) | Made::Parent(_) => read = false,
            }
            if !read {
                out = either(out, fresh);
            }
        }
        out
    }

    /// The characters of `asked` that a constant text holds.
    fn held_by(&mut self, text: &str, asked: PerChar) -> PerChar {
        if !self.step(text.len() / 64) {
            return asked;
        }
        both(asked, per_char(|c| text.contains(c)))
    }

    /// True when value `n` carries taint of path traversal.
    fn carries(&self, n: u32) -> bool {
        (self.tn.mask)(n) & self.bit != 0
    }

    fn origin(&mut self, n: u32) -> Option<Rc<Origin<'c>>> {
        if let Some(o) = self.origins.get(&n) {
            return o.clone();
        }
        let o = self.find_origin(n).map(Rc::new);
        if self.steps <= MAX_NAME_STEPS {
            self.origins.insert(n, o.clone());
        }
        o
    }

    /// Where value `n` has its text from. Every way taint of path traversal enters it must be
    /// one that is read.
    fn find_origin(&mut self, n: u32) -> Option<Origin<'c>> {
        let (tn, bit) = (self.tn, self.bit);
        if (tn.seeds)(n) & bit != 0 || !self.step(tn.graph.in_degree(n)) {
            return None;
        }
        let mask = (tn.mask)(n);
        let shape = self.shape(n);
        if self.is_unfollowed(n) || shape.base.is_some_and(|b| self.is_unfollowed(b)) {
            return None;
        }
        let mut out = Origin {
            made: shape.made,
            same: Vec::new(),
            own: shape.unread,
            harmless: false,
        };
        if mask & bit == 0 && self.is_separator(n) {
            out.made = Made::Constant("/");
            return Some(out);
        }
        let mut enters = false;
        let mut inputs = mask;
        let mut argued = false;
        for (_, e) in tn.graph.in_edges(n) {
            if e.kind.summary_only() {
                continue;
            }
            argued |= matches!(e.kind, EdgeKind::Arg { .. });
            let from = (tn.mask)(e.src);
            let carries = from & e.keep & bit != 0;
            if self.passes_on(n, &shape, &e) {
                if from & bit != 0 && !carries {
                    out.harmless = true;
                } else {
                    enters |= carries;
                    out.same.push(e.src);
                }
                continue;
            }
            let read = match (e.kind, shape.made) {
                // What the summary of a function says of its result repeats what it returns.
                (EdgeKind::Summary { call, .. }, _) if shape.returned => {
                    if Some(call) == shape.call {
                        continue;
                    }
                    false
                }
                (EdgeKind::Local(StepKind::Concat), Made::Text(..))
                | (EdgeKind::Local(StepKind::Propagate), Made::Operator(..)) => true,
                (
                    EdgeKind::Propagator { call, .. }
                    | EdgeKind::Unknown { call }
                    | EdgeKind::Sanitized { call },
                    Made::Call(gc),
                ) => call == gc,
                (EdgeKind::Local(StepKind::Field), Made::Part(b) | Made::Parent(b)) => e.src == b,
                (EdgeKind::Local(StepKind::Field), _) => {
                    shape.elements.is_some() && Some(e.src) == shape.base
                }
                _ => false,
            };
            inputs |= from;
            if read {
                enters |= carries;
            } else if carries {
                return None;
            } else if from != 0 {
                out.harmless = true;
            } else if Some(e.src) != shape.base {
                if self.is_unfollowed(e.src) {
                    return None;
                }
                out.own = true;
            }
        }
        out.same.extend(shape.elements.into_iter().flatten());
        out.same.extend(shape.entries);
        out.own |= shape.unknown_entry || shape.is_param && !argued;
        if mask & bit != 0 {
            return enters.then_some(out);
        }
        // Nothing in it that a path must not hold: only its texts are taken apart.
        let unknown = match out.made {
            Made::Constant(_) | Made::Text(..) => false,
            Made::Nothing => out.same.is_empty(),
            _ => true,
        };
        if unknown {
            out.made = Made::Nothing;
            out.own |= inputs == 0;
            out.harmless |= inputs != 0;
        }
        Some(out)
    }

    /// True when value `n` may hold text of a request though it carries no taint.
    fn is_unfollowed(&mut self, n: u32) -> bool {
        self.unfollowed
            .get_or_insert_with(|| crate::unfollowed::values(self.env, self.t, self.tn, self.bit))
            .contains(&n)
    }

    /// True for a value that is the separator of paths itself (`os.sep`).
    fn is_separator(&self, n: u32) -> bool {
        let prog = self.env.prog;
        let Some(fam) = prog
            .value_fn
            .get(n as usize)
            .and_then(|&g| prog.family_of_fn(g))
        else {
            return false;
        };
        let paths = self.tn.facts.get(n as usize).map(|f| &f.paths);
        paths.into_iter().flatten().any(|&p| {
            let path = self.t.paths.get(p);
            let base = self.env.specs.path_base(fam, path);
            base.is_some_and(|r| r.base == PathBaseKind::Separator)
        })
    }

    /// What the kind of value `n` says about its text.
    fn shape(&mut self, n: u32) -> Shape<'c> {
        let mut out = Shape::default();
        if self.t.node_slot(n).is_some() {
            return out;
        }
        let prog = self.env.prog;
        let (Some(&g), Some(v)) = (prog.value_fn.get(n as usize), prog.value(n)) else {
            out.unread = true;
            return out;
        };
        let node = |v: ValueId| prog.node(g, v);
        match &v.kind {
            ValueKind::Const { value } => match value {
                Const::Str(s) | Const::Bytes(s) | Const::Num(s) => out.made = Made::Constant(s),
                Const::Bool(_) | Const::Null | Const::Undefined => {
                    out.made = Made::Constant("null");
                }
                Const::Regex { .. } => out.unread = true,
            },
            ValueKind::Concat { parts } => {
                if self.is_joined(n) {
                    out.unread = true;
                } else {
                    out.made = Made::Text(g, parts);
                }
            }
            ValueKind::Phi { .. }
            | ValueKind::Select { .. }
            | ValueKind::Await { .. }
            | ValueKind::Checked { .. } => {}
            ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {}
            ValueKind::Param { param } => {
                out.is_param = true;
                let kind = prog.func(g).params.get(*param as usize).map(|p| p.kind);
                out.unread = !matches!(kind, Some(ParamKind::Positional | ParamKind::KeywordOnly));
            }
            ValueKind::Call { call } => match prog.gcall(g, *call) {
                Some(gc) => self.call_shape(gc, &mut out),
                None => out.unread = true,
            },
            ValueKind::Field { base, name } => {
                out.base = node(*base);
                let Some(b) = out.base else {
                    return out;
                };
                if self.gives_parent(n, b, name) {
                    out.made = Made::Parent(b);
                } else if name.parse::<i64>().is_ok() {
                    out.made = Made::Part(b);
                }
                if let Some(ValueKind::Container { entries, .. }) = prog.value(b).map(|v| &v.kind) {
                    self.step(entries.len());
                    out.spread = entries
                        .iter()
                        .filter(|e| matches!(e.key, Some(EntryKey::Spread)))
                        .filter_map(|e| node(e.value))
                        .collect();
                } else {
                    self.entries_through_a_name(b, name, &mut out);
                }
            }
            ValueKind::Index { base, key } => {
                out.base = node(*base);
                let slice = node(*key).is_none_or(|k| {
                    matches!(
                        prog.value(k).map(|v| &v.kind),
                        Some(ValueKind::Container { .. })
                    )
                });
                // A slice of a list is a list.
                self.element_shape(!slice, &mut out);
                out.unread = slice && !matches!(out.made, Made::Part(_));
            }
            ValueKind::Iter { iterable } => {
                out.base = node(*iterable);
                self.element_shape(true, &mut out);
            }
            ValueKind::Unpack { base, .. } => {
                out.base = node(*base);
                self.element_shape(false, &mut out);
            }
            ValueKind::Op {
                op: OpKind::Arith,
                operands,
            } => out.made = Made::Operator(g, operands),
            _ => out.unread = true,
        }
        out
    }

    /// What a read of field `name` sees of the literals that `b`, another name of them, may be.
    fn entries_through_a_name(&mut self, b: u32, name: &str, out: &mut Shape<'c>) {
        let prog = self.env.prog;
        let ents = self.tn.facts.get(b as usize).map(|f| f.ents.as_slice());
        for e in ents.unwrap_or_default() {
            let Ent::Obj(o) = *e else {
                continue;
            };
            let Some(ValueKind::Container { container, entries }) = prog.value(o).map(|v| &v.kind)
            else {
                continue;
            };
            let g = prog.value_fn.get(o as usize).copied();
            self.step(entries.len());
            for i in entries_read_by(*container, entries, name) {
                let whole = |e: &&Entry| {
                    !matches!(e.key, Some(EntryKey::Spread | EntryKey::Computed { .. }))
                };
                let entry = entries.get(i).filter(whole);
                match entry.zip(g).and_then(|(e, g)| prog.node(g, e.value)) {
                    Some(x) => out.entries.push(x),
                    None => out.unknown_entry = true,
                }
            }
        }
    }

    /// The shape of an element of `out.base`, or of a part of it.
    fn element_shape(&mut self, one: bool, out: &mut Shape<'c>) {
        let Some(b) = out.base else {
            return;
        };
        if one {
            out.elements = self.elements(b);
        }
        if out.elements.is_none() && self.carries(b) {
            out.made = Made::Part(b);
        }
    }

    /// The elements of a list the program writes out, when nothing else goes into it.
    fn elements(&mut self, n: u32) -> Option<Vec<u32>> {
        let (prog, graph) = (self.env.prog, self.tn.graph);
        let g = *prog.value_fn.get(n as usize)?;
        let ValueKind::Container {
            container:
                ContainerKind::List | ContainerKind::Tuple | ContainerKind::Set | ContainerKind::Array,
            entries,
        } = &prog.value(n)?.kind
        else {
            return None;
        };
        if graph.element_stores.contains(&n)
            || !self.step(entries.len().saturating_add(graph.in_degree(n)))
        {
            return None;
        }
        let own: FxHashSet<u32> = entries
            .iter()
            .map(|e| prog.node(g, e.value).filter(|_| e.key.is_none()))
            .collect::<Option<_>>()?;
        let only = graph
            .in_edges(n)
            .all(|(_, e)| e.kind.summary_only() || own.contains(&e.src));
        let mut out: Vec<u32> = own.into_iter().collect();
        out.sort_unstable();
        (only && !out.is_empty()).then_some(out)
    }

    /// The shape of the result of call `gc`.
    fn call_shape(&self, gc: u32, out: &mut Shape<'c>) {
        let (prog, tn) = (self.env.prog, self.tn);
        out.call = Some(gc);
        let Some(info) = tn.calls.get(gc as usize) else {
            out.unread = true;
            return;
        };
        if info.targets.is_empty() && !info.ctor_default {
            out.made = Made::Call(gc);
            return;
        }
        // A generator gives its values one by one, and a function that is passed another one may
        // make another text of what that one returns.
        out.returned = info.resolution == Resolution::Internal
            && !info.name_based
            && !info.ctor_default
            && !tn.graph.closures.passes_functions(gc)
            && info
                .targets
                .iter()
                .all(|t| t.kind == TargetKind::Direct && !prog.func(t.func).is_generator);
        out.unread = !out.returned;
    }

    /// True when property `name`, read as value `n` from `base`, is the directory of a path.
    fn gives_parent(&self, n: u32, base: u32, name: &str) -> bool {
        let prog = self.env.prog;
        let Some(fam) = prog
            .value_fn
            .get(n as usize)
            .and_then(|&g| prog.family_of_fn(g))
        else {
            return false;
        };
        let specs = self.env.specs;
        let is_parent = |path: &str| {
            let rule = specs.path_property(fam, path);
            rule.is_some_and(|r| r.op == PathOp::Dirname)
        };
        let paths = |x: u32| {
            let facts = self.tn.facts.get(x as usize);
            facts.into_iter().flat_map(|f| &f.paths)
        };
        paths(n).any(|&p| is_parent(self.t.paths.get(p)))
            || paths(base).any(|&p| is_parent(&format!("{}.{name}", self.t.paths.get(p))))
    }

    /// True for a text joined from the items of a collection with a separator between them.
    fn is_joined(&mut self, n: u32) -> bool {
        let prog = self.env.prog;
        self.joined
            .get_or_insert_with(|| {
                (0..prog.fns.len() as u32)
                    .flat_map(|g| {
                        let texts = prog.func(g).joined.iter();
                        texts.filter_map(move |j| prog.node(g, j.value))
                    })
                    .collect()
            })
            .contains(&n)
    }

    /// True when what edge `e` brings into value `n` is what it is: the value itself, stored,
    /// loaded, passed, returned or merged.
    fn passes_on(&self, n: u32, shape: &Shape<'c>, e: &Edge) -> bool {
        if shape.unread {
            return false;
        }
        match e.kind {
            EdgeKind::Store
            | EdgeKind::Load
            | EdgeKind::Capture
            | EdgeKind::Local(StepKind::Assign) => true,
            // An entry of the literal it is read from, or a store the read sees.
            EdgeKind::Local(StepKind::Field) => {
                Some(e.src) != shape.base && !shape.spread.contains(&e.src)
            }
            EdgeKind::Arg { call } => {
                !spread_argument(self.env, e)
                    && (!shape.is_param || self.is_argument(call, e.src, n))
            }
            // What the functions of its own call return, or an entry of a literal another call
            // returns.
            EdgeKind::Ret { call } => shape.returned || Some(call) != shape.call,
            _ => false,
        }
    }

    /// True when call `call` passes value `src` to parameter `n` itself. A function that is
    /// passed another one may call it with something it makes of its arguments.
    fn is_argument(&self, call: u32, src: u32, n: u32) -> bool {
        let info = self.tn.calls.get(call as usize);
        info.is_some_and(|i| {
            i.targets.iter().any(|t| {
                t.ports.iter().any(|&(a, port)| {
                    a == src && port_nodes(self.env, self.tn.st, t.func, port).contains(&n)
                })
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads a path written out: `<a>` is a text the request chooses that holds no dot, `<.>`
    /// one that may be `..`, `<:>` one that may hold a colon, `<own>` a text of the program's
    /// own that is not known, and everything else is constant.
    fn only_names(path: &str) -> bool {
        let mut at = State::start();
        let mut rest = path;
        while !rest.is_empty() {
            let (constant, after) = rest.split_once('<').unwrap_or((rest, ""));
            at = at.text(constant);
            let Some((piece, after)) = after.split_once('>') else {
                break;
            };
            at = match piece {
                "own" => at.own(),
                may => match at.chosen(per_char(|c| may.contains(c))) {
                    Some(next) => next,
                    None => return false,
                },
            };
            rest = after;
        }
        true
    }

    #[test]
    fn a_name_counts_in_a_place_the_program_fixes() {
        for path in [
            "/srv/reports/<a>",
            "/srv/reports/<.>",
            "/srv/reports/<:>",
            "/srv/reports<a>.txt",
            "/srv/reports/<.>/summary.txt",
            "/srv/reports/<a>/<a>/<.>.txt",
            "/srv/reports/x<.>/<a>",
            r"C:\reports\<a>",
            "<a>.txt",
            "<a>/summary.txt",
            "../<a>",
            "<own>/<a>",
            "<own><a>",
            "x<a>/<a>",
        ] {
            assert!(only_names(path), "{path}");
        }
        for path in [
            "/srv/reports/<.>/<a>",
            "/srv/reports/<.>/x/<a>",
            "/srv/reports/.<.>/<a>",
            "/<a>",
            "//<a>",
            "C:/<a>",
            "C:<a>",
            "<:>.txt",
            "<:>/summary.txt",
            "<a>/<a>",
            "<a><a>/x/<a>",
            "<a><own><a>",
            "/srv/reports/</>",
            r"/srv/reports/<\>",
        ] {
            assert!(!only_names(path), "{path}");
        }
    }

    #[test]
    fn a_name_that_may_be_dots_may_climb_wherever_it_stands() {
        let dots = per_char(|c| c == '.');
        let name = |s: State, may: PerChar| s.chosen(may).expect("a name in a fixed place");
        let root = State::start().text("/srv/reports/");
        for path in [
            name(root, dots),
            name(root, dots).text("/"),
            name(root, dots).text("/images"),
            name(root, dots).normalized(),
            name(State::start(), dots),
            root.harmless().expect("a name in a fixed place"),
        ] {
            assert!(path.may_climb(), "{path:?}");
        }
        for path in [
            root,
            root.text("../images"),
            name(root, NONE),
            name(root, NONE).text("/images"),
            name(root.text("job-"), dots),
        ] {
            assert!(!path.may_climb(), "{path:?}");
        }
    }

    #[test]
    fn joined_parts_take_a_separator_after_the_first_text() {
        let name = NONE;
        let joined = |s: State| s.separated().chosen(name);
        // `path.join("", a)` is the name alone, and `path.join(a, b)` is `a/b` or `b`.
        assert!(joined(State::start()).is_some());
        assert!(State::start().chosen(name).and_then(joined).is_some());
        assert!(joined(State::start().text("/srv")).is_some());
        assert!(joined(State::start().text("/")).is_none());
    }
}
