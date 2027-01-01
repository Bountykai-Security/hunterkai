//! What the checks of filtered comprehensions prove.
//!
//! The element of a filtered comprehension (`"".join(c for c in name if c.isalnum())`) is a
//! checked value (`hunterkai_ir::ValueKind::Checked`): it passed every condition of its check.
//! A condition that only some characters pass proves which characters the element can hold,
//! its *alphabet*, and a value made of those characters cannot carry some vulnerability
//! classes. The graph's edge into a checked value keeps every class but those (see `graph`).
//!
//! **What proves an alphabet.** A leaf of the check's formula proves one when it tests the
//! checked value itself:
//!
//! * a predicate a spec pack's `character_checks` row names (`str.isalnum()` holds only for
//!   letters and digits), called on the value with no arguments: the row's alphabet. A call
//!   that runs code of the scan, or a value that may be an object of a class or a module of the
//!   scan, proves nothing: a method of that name there could say anything;
//! * membership (`in`) in a string (a substring test), or in a tuple, list or set of strings,
//!   or equality (`==`) with a string: the characters of those strings. The string or the
//!   collection must be written in the comparison itself (`c in "-_."`, `c in ("-", "_")`), or
//!   be a module-level name only ever bound to one (a constant string, or a tuple of constant
//!   strings, read through the name's global slot). The value a local name holds where the
//!   comprehension is written proves nothing: a generator tests its conditions only when it is
//!   consumed, a `:=` in the comprehension or a closure (`nonlocal`) may rebind the name between
//!   two tests, and code may change a list or a set held in a name.
//!
//! **Combining.** An `or` proves the union of the alphabets of its parts, and nothing when one
//! part proves nothing. An `and` proves the intersection of the alphabets its parts prove (a
//! part that proves nothing leaves the others). A `not` proves nothing: a deny test such as
//! `c not in "/\\"` leaves every other character.
//!
//! **What an alphabet clears**, by fixed rules that are vulnerability knowledge, not library
//! knowledge:
//!
//! * path traversal, when the alphabet has neither `/` nor `\` (nor `:`, which starts a drive
//!   on Windows): the value is one path segment. This is the engine's basename convention: a
//!   lone `..` is still a segment, and stays accepted. Cleared on the edge into the element;
//! * cross-site scripting, when the alphabet has only letters, digits and `_`: no quote or
//!   markup character. Cleared on the edge into the element;
//! * SQL injection, when the alphabet has only letters, digits and `_` and the value lands in
//!   a SQL sink's query text inside a quoted string literal or quoted identifier (see
//!   [`quoted_words`]): it cannot end the quotes. Decided where the sink fires, since only the
//!   query text shows the quotes. Unquoted, such a value is still a column name, a keyword or a
//!   table of the attacker's choice (`WHERE owner = {owner}` holds on every row for `owner`),
//!   and it fires;
//! * every other class is never cleared: command injection (a program name made of letters and
//!   digits still chooses what runs, and the argument positions that hold no program already
//!   fire for nothing), server-side request forgery, open redirects, code and template
//!   injection among them. A host name, a redirect target, a program, a name of code or a
//!   template made of letters and digits is still the attacker's choice.
//!
//! A check that proves nothing clears nothing: its checked value passes its input on whole,
//! and witnesses pass through it without a step of their own (see `witness`).

use std::collections::BTreeSet;

use rustc_hash::FxHashSet;

use hunterkai_core::atoms::SinkPosition;
use hunterkai_core::{Span, VulnClass};
use hunterkai_ir::{
    CheckId, CompareOp, ContainerKind, Entry, Formula, Function, OpKind, StrPart, ValueId,
    ValueKind,
};
use hunterkai_specs::checks::CharClass;

use crate::bind::Static;
use crate::bounds::Bound;
use crate::call_results::run_as_written;
use crate::calls::{CallInfo, Resolution};
use crate::facts::{Ent, NodeFacts};
use crate::graph::{ALL, EdgeKind};
use crate::resolve::{Env, Tables};
use crate::sinks::{Item, Taint, const_str, flatten, spread_argument};

/// Most formula parts one check visits; past it, a part proves nothing.
const MAX_VISITS: u32 = 64;

/// Most nested formula parts one check follows.
const MAX_DEPTH: u32 = 16;

/// Most strings a membership test may list.
const MAX_MEMBERS: usize = 64;

/// Longest string (in characters) whose characters an alphabet takes in.
const MAX_TEXT_CHARS: usize = 1024;

/// Most values one quoted-text judgement visits (see [`quoted_words`]); past it, the taint
/// counts as landing outside quotes.
const MAX_TEXT_VISITS: u32 = 256;

/// Most nested values one quoted-text judgement follows.
const MAX_TEXT_DEPTH: u32 = 8;

/// Most elements a list, tuple or set of words may have; a longer one is not taken for words.
const MAX_WORD_ENTRIES: usize = 64;

/// The classes a value made only of letters, digits and `_` cannot carry wherever it lands.
const WORD_CLEARED: [VulnClass; 3] = [
    VulnClass::XssReflected,
    VulnClass::XssDom,
    VulnClass::XssStored,
];

/// True for a character of a word: a letter, a digit or `_`.
fn is_word_char(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

/// The characters a value can hold.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Alphabet {
    /// Every letter.
    letters: bool,
    /// Every digit and other numeric character.
    digits: bool,
    /// Further characters, each named by a literal.
    chars: BTreeSet<char>,
}

impl Alphabet {
    /// The alphabet of a `character_checks` row.
    fn of_classes(classes: &[CharClass]) -> Alphabet {
        Alphabet {
            letters: classes.contains(&CharClass::Letters),
            digits: classes.contains(&CharClass::Digits),
            chars: BTreeSet::new(),
        }
    }

    /// The characters of a string, or `None` past [`MAX_TEXT_CHARS`].
    fn of_text(s: &str) -> Option<Alphabet> {
        if s.chars().nth(MAX_TEXT_CHARS).is_some() {
            return None;
        }
        Some(Alphabet {
            chars: s.chars().collect(),
            ..Alphabet::default()
        })
    }

    fn union(mut self, other: Alphabet) -> Alphabet {
        self.letters |= other.letters;
        self.digits |= other.digits;
        self.chars.extend(other.chars);
        self
    }

    /// The characters both alphabets may hold. A named character of one side stays when the
    /// other names it too or when the other's classes may hold it.
    fn intersection(self, other: Alphabet) -> Alphabet {
        let chars = self
            .chars
            .iter()
            .filter(|&&c| other.may_hold(c))
            .chain(other.chars.iter().filter(|&&c| self.may_hold(c)))
            .copied()
            .collect();
        Alphabet {
            letters: self.letters && other.letters,
            digits: self.digits && other.digits,
            chars,
        }
    }

    /// True when the alphabet may hold `c`. A letter or digit is taken to be in either class,
    /// so the answer errs towards holding it, never the other way.
    fn may_hold(&self, c: char) -> bool {
        self.chars.contains(&c) || ((self.letters || self.digits) && c.is_alphanumeric())
    }

    /// True when the alphabet holds only letters, digits and `_`.
    fn is_word(&self) -> bool {
        self.chars.iter().all(|&c| is_word_char(c))
    }

    /// The classes a value made only of these characters cannot carry wherever it lands, as a
    /// class mask (see the module docs).
    pub(crate) fn cleared(&self) -> u64 {
        let mut out = 0u64;
        if !['/', '\\', ':'].iter().any(|c| self.chars.contains(c)) {
            out |= VulnClass::PathTraversal.bit();
        }
        if self.is_word() {
            for class in WORD_CLEARED {
                out |= class.bit();
            }
        }
        out
    }
}

/// The classes the edge into a checked value keeps: every class but those its check clears.
/// `g` is the checked value's function, `input` the value it checks and `check` its check.
#[allow(clippy::too_many_arguments)]
pub(crate) fn kept_classes(
    env: &Env<'_, '_>,
    t: &Tables,
    st: &Static,
    facts: &NodeFacts,
    calls: &[CallInfo<'_>],
    g: u32,
    input: ValueId,
    check: CheckId,
) -> u64 {
    match alphabet(env, t, st, facts, calls, g, input, check) {
        Some(a) => ALL & !a.cleared(),
        None => ALL,
    }
}

/// The alphabet the check `check` of function `g` proves for the value `input` it checks, if
/// any.
#[allow(clippy::too_many_arguments)]
fn alphabet(
    env: &Env<'_, '_>,
    t: &Tables,
    st: &Static,
    facts: &NodeFacts,
    calls: &[CallInfo<'_>],
    g: u32,
    input: ValueId,
    check: CheckId,
) -> Option<Alphabet> {
    let prog = env.prog;
    let func = prog.func(g);
    let c = func.check(check)?;
    // A method of an object of the scan may say anything, and so may `==` on one.
    let own_object = prog
        .node(g, input)
        .and_then(|n| facts.get(n as usize))
        .is_some_and(|f| {
            f.ents
                .iter()
                .any(|e| matches!(e, Ent::Instance { .. } | Ent::Class(_) | Ent::Module(_)))
        });
    if own_object {
        return None;
    }
    let mut cx = Cx {
        env,
        t,
        st,
        calls,
        g,
        func,
        subject: input,
        visits: 0,
    };
    cx.prove(&c.formula, 0)
}

/// What one check is judged with.
struct Cx<'c, 's> {
    env: &'c Env<'s, 'c>,
    t: &'c Tables,
    st: &'c Static,
    calls: &'c [CallInfo<'s>],
    /// The checked value's function.
    g: u32,
    func: &'c Function,
    /// The value the check is about: the checked value's input.
    subject: ValueId,
    visits: u32,
}

impl Cx<'_, '_> {
    /// Note that `bound` cut this check, against the checked value.
    fn cut(&self, bound: Bound) {
        if let Some(n) = self.env.prog.node(self.g, self.subject) {
            self.env.hits.note(bound, n);
        }
    }

    /// The alphabet a formula proves for the subject, if any.
    fn prove(&mut self, f: &Formula, depth: u32) -> Option<Alphabet> {
        if depth >= MAX_DEPTH {
            self.cut(Bound::CheckDepth);
            return None;
        }
        if self.visits >= MAX_VISITS {
            self.cut(Bound::CheckVisits);
            return None;
        }
        self.visits += 1;
        match f {
            Formula::Or { parts } => {
                let mut out: Option<Alphabet> = None;
                for p in parts {
                    let a = self.prove(p, depth + 1)?;
                    out = Some(match out {
                        None => a,
                        Some(o) => o.union(a),
                    });
                }
                out
            }
            Formula::And { parts } => {
                let mut out: Option<Alphabet> = None;
                for p in parts {
                    if let Some(a) = self.prove(p, depth + 1) {
                        out = Some(match out {
                            None => a,
                            Some(o) => o.intersection(a),
                        });
                    }
                }
                out
            }
            Formula::Not { .. } => None,
            Formula::Atom { value } => self.predicate(*value),
            Formula::Compare { op, value } => self.comparison(*op, *value),
        }
    }

    /// A predicate call on the subject that a `character_checks` row names.
    fn predicate(&self, value: ValueId) -> Option<Alphabet> {
        let ValueKind::Call { call } = &self.func.value(value)?.kind else {
            return None;
        };
        let c = self.func.call(*call)?;
        if c.receiver != Some(self.subject) || !c.args.is_empty() {
            return None;
        }
        let prog = self.env.prog;
        let info = self.calls.get(prog.gcall(self.g, *call)? as usize)?;
        if !info.targets.is_empty() || info.name_based || info.ctor_default {
            return None;
        }
        let fam = prog.family_of_fn(self.g)?;
        let mut out: Option<Alphabet> = None;
        for &p in &info.callee_paths {
            for row in self.env.specs.character_checks(fam, self.t.paths.get(p)) {
                let a = Alphabet::of_classes(&row.alphabet);
                out = Some(match out {
                    None => a,
                    Some(o) => o.union(a),
                });
            }
        }
        out
    }

    /// A comparison of the subject with constant strings. Its own span is where a string or a
    /// collection must be written to count (see [`Cx::members`]).
    fn comparison(&self, op: CompareOp, value: ValueId) -> Option<Alphabet> {
        let compared = self.func.value(value)?;
        let ValueKind::Op {
            op: OpKind::Compare,
            operands,
        } = &compared.kind
        else {
            return None;
        };
        let [left, right] = operands.as_slice() else {
            return None;
        };
        let within = &compared.span();
        match op {
            CompareOp::In if *left == self.subject => self.members(*right, within),
            CompareOp::Eq if *left == self.subject => self.fixed_text(*right, within),
            CompareOp::Eq if *right == self.subject => self.fixed_text(*left, within),
            _ => None,
        }
    }

    /// The characters of what `v` lists for a membership test written at `within`: a constant
    /// string (see [`Cx::fixed_text`]), a tuple, list or set of them written in the comparison
    /// itself, or the one tuple of constant strings a module-level name is ever bound to.
    fn members(&self, v: ValueId, within: &Span) -> Option<Alphabet> {
        if let Some(a) = self.fixed_text(v, within) {
            return Some(a);
        }
        let prog = self.env.prog;
        let value = self.func.value(v)?;
        match &value.kind {
            ValueKind::Container {
                container: ContainerKind::Tuple | ContainerKind::List | ContainerKind::Set,
                entries,
            } if within.contains(&value.span()) => {
                if entries.len() > MAX_MEMBERS {
                    self.cut(Bound::CheckMembers);
                }
                if entries.is_empty() || entries.len() > MAX_MEMBERS {
                    return None;
                }
                let mut out = Alphabet::default();
                for e in entries {
                    if e.key.is_some() {
                        return None;
                    }
                    out = out.union(self.fixed_text(e.value, within)?);
                }
                Some(out)
            }
            ValueKind::Global { .. } | ValueKind::Capture { .. } => {
                let r = self.st.res.get(&prog.node(self.g, v)?)?;
                let [n] = r.nodes.as_slice() else {
                    return None;
                };
                if !r.facts.is_empty() {
                    return None;
                }
                // A module-level name is a slot: the one value ever bound or assigned to it.
                let slot = self.t.node_slot(*n)?;
                let n = match self.t.slots.static_sources.get(slot as usize)?.as_slice() {
                    [only] => *only,
                    _ => return None,
                };
                let ValueKind::Container {
                    container: ContainerKind::Tuple,
                    entries,
                } = &prog.value(n)?.kind
                else {
                    return None;
                };
                // The tuple's entries were evaluated once, where it was built.
                self.texts(*prog.value_fn.get(n as usize)?, entries)
            }
            _ => None,
        }
    }

    /// The characters of every entry of a tuple of function `g`, each a constant string.
    fn texts(&self, g: u32, entries: &[Entry]) -> Option<Alphabet> {
        if entries.len() > MAX_MEMBERS {
            self.cut(Bound::CheckMembers);
        }
        if entries.is_empty() || entries.len() > MAX_MEMBERS {
            return None;
        }
        let mut out = Alphabet::default();
        for e in entries {
            if e.key.is_some() {
                return None;
            }
            out = out.union(self.text(g, e.value)?);
        }
        Some(out)
    }

    /// The characters of a constant string a comparison written at `within` tests against: a
    /// string literal written in the comparison, or a module-level name only ever bound to
    /// constant strings that agree (read through its global slot, as sink conditions read
    /// constants). A local name proves nothing (see the module docs).
    fn fixed_text(&self, v: ValueId, within: &Span) -> Option<Alphabet> {
        let value = self.func.value(v)?;
        let fixed = match &value.kind {
            ValueKind::Const { .. } => within.contains(&value.span()),
            ValueKind::Global { .. } | ValueKind::Capture { .. } => true,
            _ => false,
        };
        if !fixed {
            return None;
        }
        self.text(self.g, v)
    }

    /// The characters of the constant string value `v` of function `g` always holds.
    fn text(&self, g: u32, v: ValueId) -> Option<Alphabet> {
        let n = self.env.prog.node(g, v)?;
        let text = const_str(self.env, self.t, self.st, n, 0)?;
        let alphabet = Alphabet::of_text(&text);
        if alphabet.is_none() {
            self.cut(Bound::CheckTextChars);
        }
        alphabet
    }
}

/// True when taint of `class` (`bit`) reaching node `n`, the argument of a sink at `position`,
/// lands there only as values made of letters, digits and `_` inside quoted parts of SQL query
/// text: a string literal (`'...'`) or a quoted identifier (`"..."`, `` `...` ``). Such a value
/// holds no quote and no backslash, so it cannot end the quotes, and the sink does not fire for
/// SQL injection there.
///
/// The value must be one of the program's own words (see [`Quoted::word`]): the element of a
/// comprehension whose check proves only letters, digits and `_`, and what is built from such
/// elements and constant words alone (a `join`, a list of them, a slice, a branch merge, a
/// parameter every call passes one, a function of the scan that returns one). The text before
/// it must show the quote it is in (see [`QuoteScan`]). Any other landing, for any other class
/// or position, or past the bounds, gives `false`: the sink fires as it would without checks.
pub(crate) fn quoted_words(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    class: VulnClass,
    position: SinkPosition,
    n: u32,
    bit: u64,
) -> bool {
    class == VulnClass::SqlInjection
        && position == SinkPosition::QueryText
        && Quoted::new(env, t, tn, n, bit, Inside::Words).lands(n, 0)
}

/// The values a judgement takes as held by the quotes around them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Inside {
    /// The program's own words (see [`quoted_words`]).
    Words,
    /// Those, and values that hold the quote around them only in pairs (`doubled_quotes`). With
    /// `escapes`, the database reads a backslash in a text as an escape, which leaves only the
    /// pairs of a name in backticks.
    WordsAndDoubled { escapes: bool },
}

/// The quotes a value may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Quotes {
    /// None, and no backslash: a word.
    None,
    /// This one only in pairs, and any other.
    Doubled(char),
}

/// One judgement of whether quotes hold the taint in query text: [`quoted_words`], or
/// [`Quoted::doubled_quotes_hold`].
pub(crate) struct Quoted<'c, 's> {
    pub(crate) env: &'c Env<'s, 'c>,
    pub(crate) t: &'c Tables,
    pub(crate) tn: &'c Taint<'c>,
    bit: u64,
    inside: Inside,
    /// The query text judged, which the bounds this judgement reaches are noted against.
    root: u32,
    visits: u32,
    /// The calls taken for what the functions of the scan they run return.
    called: Vec<u32>,
}

impl<'c, 's> Quoted<'c, 's> {
    pub(crate) fn new(
        env: &'c Env<'s, 'c>,
        t: &'c Tables,
        tn: &'c Taint<'c>,
        root: u32,
        bit: u64,
        inside: Inside,
    ) -> Self {
        Quoted {
            env,
            t,
            tn,
            bit,
            inside,
            root,
            visits: 0,
            called: Vec::new(),
        }
    }
}

impl Quoted<'_, '_> {
    /// True when doubled quotes hold every way the taint lands in the query text, and nothing
    /// else in a text beside such a value may hold request data ([`Quoted::settled`]). The
    /// functions of the scan these values come through must run as they are written
    /// ([`run_as_written`]).
    pub(crate) fn doubled_quotes_hold(&mut self) -> bool {
        self.lands(self.root, 0)
            && run_as_written(self.env, self.t, self.tn, self.root, &self.called)
    }

    /// Count one visit; `false` once the bound is reached.
    fn visit(&mut self) -> bool {
        self.visits = self.visits.saturating_add(1);
        if self.visits == MAX_TEXT_VISITS + 1 {
            self.env.hits.note(Bound::QuotedTextVisits, self.root);
        }
        self.visits <= MAX_TEXT_VISITS
    }

    /// False, noting [`MAX_TEXT_DEPTH`], when `depth` is past it.
    fn shallow(&self, depth: u32) -> bool {
        if depth > MAX_TEXT_DEPTH {
            self.env.hits.note(Bound::QuotedTextDepth, self.root);
            return false;
        }
        true
    }

    pub(crate) fn tainted(&self, n: u32) -> bool {
        (self.tn.mask)(n) & self.bit != 0
    }

    /// True when every way the taint lands in query text `n` is a value the quotes around it
    /// hold. Follows the values the sink positions follow (`sinks::landing`): built text,
    /// branch merges and the arguments of a parameter.
    fn lands(&mut self, n: u32, depth: u32) -> bool {
        if !self.shallow(depth) || !self.visit() || self.t.node_slot(n).is_some() {
            return false;
        }
        let prog = self.env.prog;
        let Some(&g) = prog.value_fn.get(n as usize) else {
            return false;
        };
        match prog.value(n).map(|v| &v.kind) {
            Some(ValueKind::Concat { .. }) => self.text(n),
            Some(ValueKind::Phi { inputs } | ValueKind::Select { inputs }) => {
                let mut any = false;
                for &i in inputs {
                    let Some(x) = prog.node(g, i) else {
                        return false;
                    };
                    if self.tainted(x) {
                        if !self.lands(x, depth + 1) {
                            return false;
                        }
                        any = true;
                    }
                }
                any
            }
            Some(
                ValueKind::Await { value }
                | ValueKind::Spread { value }
                | ValueKind::Checked { value, .. },
            ) => match prog.node(g, *value) {
                Some(x) => self.lands(x, depth + 1),
                None => false,
            },
            Some(ValueKind::Param { .. }) => {
                if (self.tn.seeds)(n) & self.bit != 0 {
                    return false;
                }
                let mut any = false;
                for (_, e) in self.tn.graph.in_edges(n) {
                    if e.kind.summary_only() || (self.tn.mask)(e.src) & e.keep & self.bit == 0 {
                        continue;
                    }
                    let argument = match e.kind {
                        EdgeKind::Arg { .. } => !spread_argument(self.env, &e),
                        EdgeKind::CallbackArg { .. } => true,
                        _ => false,
                    };
                    if !argument || !self.lands(e.src, depth + 1) {
                        return false;
                    }
                    any = true;
                }
                any
            }
            _ => false,
        }
    }

    /// True when value `n` is known to hold no request data: it is written in the code, a
    /// conversion leaves none in it (`int(row)`), or it is built or chosen from such values. That
    /// a value carries no taint does not say so. The taint graph has no edge for many ways of a
    /// text: a field stored in another function, what a framework keeps for a request, a setter,
    /// the text of an exception.
    pub(crate) fn settled(&mut self, n: u32) -> bool {
        let prog = self.env.prog;
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        let mut open = vec![n];
        while let Some(x) = open.pop() {
            if !seen.insert(x) {
                continue;
            }
            if self.tainted(x) || self.rebound(x) || !self.visit() {
                return false;
            }
            if const_str(self.env, self.t, self.tn.st, x, 0).is_some() || self.converted(x) {
                continue;
            }
            let from: Option<Vec<u32>> = match prog.value(x).map(|v| &v.kind) {
                Some(ValueKind::Const { .. }) => continue,
                Some(ValueKind::Phi { inputs } | ValueKind::Select { inputs }) => {
                    let g = prog.value_fn.get(x as usize);
                    g.and_then(|&g| inputs.iter().map(|&i| prog.node(g, i)).collect())
                }
                Some(ValueKind::Concat { parts }) => {
                    let g = prog.value_fn.get(x as usize);
                    let values = parts.iter().filter_map(|p| match p {
                        StrPart::Lit { .. } => None,
                        StrPart::Val { value } => Some(*value),
                    });
                    g.and_then(|&g| values.map(|v| prog.node(g, v)).collect())
                }
                _ => None,
            };
            let Some(from) = from else {
                return false;
            };
            open.extend(from);
        }
        true
    }

    /// True when a call gives `n` that takes request data out of all it is given.
    fn converted(&self, n: u32) -> bool {
        let edges = self.tn.graph.in_edges(n).map(|(_, e)| e);
        let mut edges = edges.filter(|e| !e.kind.summary_only()).peekable();
        edges.peek().is_some()
            && edges.all(|e| matches!(e.kind, EdgeKind::Sanitized { .. }) && e.keep & self.bit == 0)
    }

    /// True when a function written inside the one of value `n` gives a variable of it another
    /// value: which values of the outer function that changes is not known.
    fn rebound(&self, n: u32) -> bool {
        let g = self.env.prog.value_fn.get(n as usize);
        g.is_some_and(|g| self.tn.landings.rebound(self.env).contains(g))
    }

    /// True when the built text `n` holds the taint only as values inside quotes that hold them.
    fn text(&mut self, n: u32) -> bool {
        let doubling = self.inside != Inside::Words;
        if doubling && self.rebound(n) {
            return false;
        }
        let mut items = Vec::new();
        flatten(self.env, self.tn.consts, n, 0, &mut items);
        let mut scan = QuoteScan::default();
        let mut any = false;
        let mut converts: Option<bool> = None;
        for it in items {
            match it {
                Item::Lit(s) => scan.text(&s),
                Item::Val(v) => {
                    let quotes = self.quotes(v);
                    let (may_go_on, held) = match quotes {
                        Some(Quotes::None) => (true, scan.quoted()),
                        Some(Quotes::Doubled(q)) => {
                            let held = scan.inside(q)
                                && !self.parted(v)
                                && !*converts.get_or_insert_with(|| self.converts(n));
                            (held, held)
                        }
                        None => (false, false),
                    };
                    if self.tainted(v) {
                        if !held {
                            return false;
                        }
                        any = true;
                    } else if doubling
                        && !(held && matches!(quotes, Some(Quotes::Doubled(_))))
                        && !self.settled(v)
                    {
                        return false;
                    }
                    if may_go_on {
                        scan.word();
                    } else {
                        scan.lose();
                    }
                }
            }
        }
        any
    }

    /// True when built text `n`, or one it is built from, may cut a value it takes in or write it
    /// another way: a cut may leave half of a pair of quotes, and `repr` puts quotes around it.
    /// Also when it is past the bounds of this judgement.
    fn converts(&mut self, n: u32) -> bool {
        let prog = self.env.prog;
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        let mut open = vec![(n, 0)];
        while let Some((x, depth)) = open.pop() {
            let Some(ValueKind::Concat { parts }) = prog.value(x).map(|v| &v.kind) else {
                continue;
            };
            if !seen.insert(x) {
                continue;
            }
            if prog.converts(x) || !self.shallow(depth) || !self.visit() {
                return true;
            }
            for part in parts {
                if let StrPart::Val { value } = part
                    && let Some(&g) = prog.value_fn.get(x as usize)
                    && let Some(v) = prog.node(g, *value)
                {
                    open.push((v, depth + 1));
                }
            }
        }
        false
    }

    /// True when a text is put between the elements of value `n`, of a text its characters
    /// (`",".join(name)`): that parts its pairs of quotes. A joined text has the value as its one
    /// part ([`hunterkai_ir::JoinedItems`]), beside any text it is a part of.
    fn parted(&self, n: u32) -> bool {
        let prog = self.env.prog;
        let Some(&g) = prog.value_fn.get(n as usize) else {
            return true;
        };
        let takes =
            |p: &StrPart| matches!(p, StrPart::Val { value } if prog.node(g, *value) == Some(n));
        let mut joined = prog.func(g).joined.iter();
        joined.any(|j| match prog.func(g).value(j.value).map(|v| &v.kind) {
            Some(ValueKind::Concat { parts }) => parts.iter().any(takes),
            _ => false,
        })
    }

    /// The quotes value `n` may hold, as far as the values this judgement takes tell.
    fn quotes(&mut self, n: u32) -> Option<Quotes> {
        if self.word(n, 0) {
            return Some(Quotes::None);
        }
        match self.inside {
            Inside::Words => None,
            Inside::WordsAndDoubled { escapes } => self
                .doubled(n)
                .filter(|&q| q == '`' || !escapes)
                .map(Quotes::Doubled),
        }
    }

    /// The quote value `n` holds only in pairs: wherever it comes from, through merges,
    /// parameters and functions of the scan, it is the result of a call that doubles that quote,
    /// or a word.
    fn doubled(&mut self, n: u32) -> Option<char> {
        let mut quote: Option<char> = None;
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        let mut next = vec![n];
        while let Some(x) = next.pop() {
            if !seen.insert(x) {
                continue;
            }
            if self.rebound(x) || !self.visit() {
                return None;
            }
            if let Some(q) = crate::doubled_quotes::doubled_by(self.env, self.t, self.tn, x) {
                if quote.is_some_and(|before| before != q) {
                    return None;
                }
                quote = Some(q);
            } else if let Some(from) = self.passed_on(x) {
                next.extend(from);
            } else if !self.word(x, 0) {
                return None;
            }
        }
        quote
    }

    /// The values that `n` may be, unchanged: the inputs of a merge, what every call passes a
    /// parameter, what the functions a call runs return. `None` when `n` may be anything else.
    fn passed_on(&mut self, n: u32) -> Option<Vec<u32>> {
        let (prog, tn) = (self.env.prog, self.tn);
        if self.t.node_slot(n).is_some() {
            return None;
        }
        let &g = prog.value_fn.get(n as usize)?;
        let from: Vec<u32> = match prog.value(n).map(|v| &v.kind)? {
            ValueKind::Phi { inputs } | ValueKind::Select { inputs } => inputs
                .iter()
                .map(|&i| prog.node(g, i))
                .collect::<Option<_>>()?,
            ValueKind::Param { .. } if (tn.seeds)(n) == 0 => tn
                .graph
                .in_edges(n)
                .filter(|(_, e)| !e.kind.summary_only())
                .map(|(_, e)| {
                    let argument =
                        matches!(e.kind, EdgeKind::Arg { .. }) && !spread_argument(self.env, &e);
                    argument.then_some(e.src)
                })
                .collect::<Option<_>>()?,
            ValueKind::Call { call } => self.returned(n, prog.gcall(g, *call)?)?,
            _ => return None,
        };
        (!from.is_empty()).then_some(from)
    }

    /// What the functions of the scan return that call `gc`, whose result is `n`, runs; `None`
    /// when anything else may be the result.
    fn returned(&mut self, n: u32, gc: u32) -> Option<Vec<u32>> {
        let tn = self.tn;
        let info = tn.calls.get(gc as usize)?;
        if info.resolution != Resolution::Internal || info.name_based || info.ctor_default {
            return None;
        }
        let mut out = Vec::new();
        for (_, e) in tn.graph.in_edges(n) {
            match e.kind {
                EdgeKind::Ret { .. } => out.push(e.src),
                // Summary edges repeat what the returns bring, per calling context.
                EdgeKind::Summary { .. } => {}
                _ if e.kind.summary_only() => {}
                _ => return None,
            }
        }
        self.called.push(gc);
        Some(out)
    }

    /// True when node `n`'s text is made only of letters, digits and `_`, as far as the
    /// program shows: a constant word; the element of a comprehension whose check proves
    /// such an alphabet; a list, tuple or set of words that nothing adds to; text built from
    /// words; a slice of a word or one character or element of it at a constant position; a
    /// merge of words; a parameter every call passes a word; the result of a call of
    /// functions of the scan that all return words.
    fn word(&mut self, n: u32, depth: u32) -> bool {
        if !self.shallow(depth) || !self.visit() {
            return false;
        }
        let (env, t, tn) = (self.env, self.t, self.tn);
        if let Some(s) = const_str(env, t, tn.st, n, 0) {
            return s.chars().all(is_word_char);
        }
        if t.node_slot(n).is_some() {
            return false;
        }
        let prog = env.prog;
        let Some(&g) = prog.value_fn.get(n as usize) else {
            return false;
        };
        let node = |v: ValueId| prog.node(g, v);
        let is_slice = |k: u32| {
            matches!(
                prog.value(k).map(|v| &v.kind),
                Some(ValueKind::Container {
                    container: ContainerKind::Tuple,
                    ..
                })
            )
        };
        match prog.value(n).map(|v| &v.kind) {
            Some(ValueKind::Checked { value, check }) => {
                alphabet(env, t, tn.st, tn.facts, tn.calls, g, *value, *check)
                    .is_some_and(|a| a.is_word())
            }
            Some(ValueKind::Container {
                container:
                    ContainerKind::List
                    | ContainerKind::Tuple
                    | ContainerKind::Set
                    | ContainerKind::Array,
                entries,
            }) => {
                if entries.len() > MAX_WORD_ENTRIES {
                    self.env.hits.note(Bound::QuotedWordEntries, self.root);
                    return false;
                }
                // What a call without a model adds (`words.push(name)`) has no edge. Beside
                // values whose quotes are doubled, no list counts.
                if tn.graph.element_stores.contains(&n) || self.inside != Inside::Words {
                    return false;
                }
                let mut own: Vec<u32> = Vec::with_capacity(entries.len());
                for e in entries {
                    let Some(x) = node(e.value).filter(|_| e.key.is_none()) else {
                        return false;
                    };
                    own.push(x);
                }
                // Nothing else goes in: no `append`, no store into an element.
                if tn
                    .graph
                    .in_edges(n)
                    .any(|(_, e)| !e.kind.summary_only() && !own.contains(&e.src))
                {
                    return false;
                }
                own.into_iter().all(|x| self.word(x, depth + 1))
            }
            Some(ValueKind::Concat { parts }) => parts.iter().all(|p| match p {
                StrPart::Lit { text } => text.chars().all(is_word_char),
                StrPart::Val { value } => node(*value).is_some_and(|x| self.word(x, depth + 1)),
            }),
            // A slice of a word (`name[:16]`, whose key is the `(start, stop, step)` tuple),
            // or one character or element of it (`name[0]`): part of a text of letters, digits
            // and `_`, or of a list of such words. Other keys may name something else.
            Some(ValueKind::Index { base, key }) if node(*key).is_some_and(is_slice) => {
                self.part(n, node(*base), depth)
            }
            Some(ValueKind::Field { base, name }) if name.parse::<i64>().is_ok() => {
                self.part(n, node(*base), depth)
            }
            Some(ValueKind::Phi { inputs } | ValueKind::Select { inputs }) => {
                !inputs.is_empty()
                    && inputs
                        .iter()
                        .all(|&i| node(i).is_some_and(|x| self.word(x, depth + 1)))
            }
            Some(ValueKind::Param { .. }) => {
                if (tn.seeds)(n) != 0 {
                    return false;
                }
                let mut any = false;
                for (_, e) in tn.graph.in_edges(n) {
                    if e.kind.summary_only() {
                        continue;
                    }
                    let argument =
                        matches!(e.kind, EdgeKind::Arg { .. }) && !spread_argument(env, &e);
                    if !argument || !self.word(e.src, depth + 1) {
                        return false;
                    }
                    any = true;
                }
                any
            }
            Some(ValueKind::Call { call }) => {
                let returned = prog.gcall(g, *call).and_then(|gc| self.returned(n, gc));
                returned.is_some_and(|r| {
                    !r.is_empty() && r.into_iter().all(|x| self.word(x, depth + 1))
                })
            }
            _ => false,
        }
    }

    /// True when `n`, a slice or a constant position of `base` (`name[:16]`, `name[0]`), is a
    /// word: `base` is one, and everything else that reaches `n` is one too (the entries a
    /// position of a list reads; an element stored into `base`, through any reference, is
    /// not).
    fn part(&mut self, n: u32, base: Option<u32>, depth: u32) -> bool {
        let Some(base) = base else {
            return false;
        };
        if !self.word(base, depth + 1) {
            return false;
        }
        let tn = self.tn;
        for (_, e) in tn.graph.in_edges(n) {
            if !e.kind.summary_only() && e.src != base && !self.word(e.src, depth + 1) {
                return false;
            }
        }
        true
    }
}

/// Where a scan of SQL query text has got to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QuoteState {
    /// Outside every quote.
    Out,
    /// Inside a string literal or quoted identifier the character opened.
    In(char),
    /// Somewhere the scan cannot tell: a comment, an escape, a prefixed or dollar-quoted
    /// string, a bracketed name, or a value whose text is not known. It stays lost.
    Lost,
}

/// What came just before the next character.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Last {
    /// Nothing yet.
    Start,
    Char(char),
    /// A word value (possibly empty, so the character before it may be adjacent too).
    Word,
}

/// A scan of SQL query text, literal text and word values in order, that tells whether the
/// next value is inside quotes.
///
/// A quote (`'`, `"` or `` ` ``) opens a quoted part, which the same quote closes; a doubled
/// quote closes and reopens it, which is how SQL writes a quote inside one. The scan gives up
/// (stays lost) where dialects disagree or quotes would not mean quotes: a backslash anywhere,
/// a line or block comment start (`--`, `#`, `/*`), a dollar quote (`$` not followed by a digit
/// of a `$1` parameter), a bracketed name (`[`), a quote right after a letter, digit or `_`
/// (`E'...'`, `N'...'`, `q'[...]'`, or a word value), and a value whose characters are not
/// known. A word value holds no quote, so it leaves the state as it is.
#[derive(Clone, Copy, Debug)]
struct QuoteScan {
    state: QuoteState,
    last: Last,
    /// The quotes the scan is inside hold, or start, what may be a query of its own: a quote of
    /// any kind, or a word with a blank or a sign of a statement behind it.
    statement: bool,
    /// The last word outside quotes, with nothing but blanks and `(` behind it.
    word: LastWord,
}

/// The end of a word in lower case, one byte for each letter, the last one lowest.
type LastWord = u128;

/// The words that run the text behind them (`EXEC('...')`, `EXECUTE IMMEDIATE '...'`,
/// `DO '...'`).
const RUNS_TEXT: [&str; 4] = ["exec", "execute", "immediate", "do"];

/// `word` with letter `c` behind it.
fn longer(word: LastWord, c: char) -> LastWord {
    let letter = u8::try_from(c.to_ascii_lowercase()).unwrap_or(u8::MAX);
    (word << 8) | LastWord::from(letter)
}

impl Default for QuoteScan {
    fn default() -> QuoteScan {
        QuoteScan {
            state: QuoteState::Out,
            last: Last::Start,
            statement: false,
            word: 0,
        }
    }
}

impl QuoteScan {
    /// True when the next value is inside quotes.
    fn quoted(&self) -> bool {
        matches!(self.state, QuoteState::In(_))
    }

    /// True when the next value is inside quotes of this character, and not in a query inside
    /// them: there it may stand where no quote is around it (`EXECUTE 'SELECT ... LIMIT `), and
    /// a doubled quote ends the inner ones (`EXECUTE 'SELECT ... = ''`).
    fn inside(&self, quote: char) -> bool {
        self.state == QuoteState::In(quote) && !self.statement
    }

    fn text(&mut self, s: &str) {
        for c in s.chars() {
            if self.state == QuoteState::Lost {
                return;
            }
            self.char(c);
        }
    }

    fn char(&mut self, c: char) {
        let was_out = self.state == QuoteState::Out;
        self.state = match self.state {
            QuoteState::Lost => QuoteState::Lost,
            QuoteState::In(_) if c == '\\' => QuoteState::Lost,
            QuoteState::In(q) if c == q => QuoteState::Out,
            QuoteState::In(q) => QuoteState::In(q),
            QuoteState::Out => match (self.last, c) {
                (Last::Char('-'), '-') | (Last::Char('/'), '*') => QuoteState::Lost,
                (Last::Char('$'), d) if !d.is_ascii_digit() => QuoteState::Lost,
                (_, '\\' | '#' | '[') => QuoteState::Lost,
                (Last::Word, '\'' | '"' | '`') => QuoteState::Lost,
                (Last::Char(p), '\'' | '"' | '`') if is_word_char(p) => QuoteState::Lost,
                (_, '\'' | '"' | '`') => QuoteState::In(c),
                _ => QuoteState::Out,
            },
        };
        let behind_word = match self.last {
            Last::Word => true,
            Last::Char(p) => is_word_char(p),
            Last::Start => false,
        };
        if was_out && matches!(self.state, QuoteState::In(_)) {
            let runs = |w: &str| w.chars().fold(0, longer) == self.word;
            self.statement = self.last == Last::Char(c) || RUNS_TEXT.iter().any(|w| runs(w));
        } else if was_out {
            self.word = match c {
                _ if is_word_char(c) && behind_word => longer(self.word, c),
                _ if is_word_char(c) => longer(0, c),
                _ if c.is_whitespace() || c == '(' => self.word,
                _ => 0,
            };
        } else {
            let sign = c.is_whitespace() || matches!(c, '(' | '=' | '<' | '>' | ';');
            self.statement |= matches!(c, '\'' | '"' | '`') || (behind_word && sign);
        }
        self.last = Last::Char(c);
    }

    /// A value made only of letters, digits and `_` (possibly empty), or one inside quotes that
    /// holds them only in pairs.
    fn word(&mut self) {
        if self.state == QuoteState::Out && matches!(self.last, Last::Char('-' | '/' | '$')) {
            self.state = QuoteState::Lost;
        }
        if self.state == QuoteState::Out {
            self.word = LastWord::MAX;
        }
        self.last = Last::Word;
    }

    /// A value whose characters are not known.
    fn lose(&mut self) {
        self.state = QuoteState::Lost;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> Alphabet {
        Alphabet::of_text(s).expect("short text")
    }

    fn word() -> Alphabet {
        Alphabet::of_classes(&[CharClass::Letters, CharClass::Digits])
    }

    fn clears(a: &Alphabet, class: VulnClass) -> bool {
        a.cleared() & class.bit() != 0
    }

    #[test]
    fn letters_and_digits_clear_paths_and_markup_only() {
        let a = word();
        for class in WORD_CLEARED {
            assert!(clears(&a, class), "{class}");
        }
        assert!(clears(&a, VulnClass::PathTraversal));
        assert!(a.is_word());
        // A program name of letters and digits still chooses what runs, and query text is
        // judged where the value lands (`quoted_words`).
        for class in [
            VulnClass::CommandInjection,
            VulnClass::SqlInjection,
            VulnClass::Ssrf,
            VulnClass::OpenRedirect,
            VulnClass::CodeInjection,
            VulnClass::TemplateInjection,
            VulnClass::NosqlInjection,
        ] {
            assert!(!clears(&a, class), "{class}");
        }
    }

    #[test]
    fn a_separator_keeps_path_traversal_and_punctuation_keeps_the_word_classes() {
        for sep in ["/", "\\", ":"] {
            let a = word().union(text(sep));
            assert!(!clears(&a, VulnClass::PathTraversal), "{sep}");
        }
        let names = word().union(text("-_. "));
        assert!(clears(&names, VulnClass::PathTraversal));
        assert!(!clears(&names, VulnClass::XssReflected));
        assert!(!names.is_word());
        let identifiers = word().union(text("_"));
        assert!(clears(&identifiers, VulnClass::XssReflected));
        assert!(identifiers.is_word());
        assert!(!clears(&text("'"), VulnClass::XssReflected));
        assert!(clears(&text("'"), VulnClass::PathTraversal));
    }

    #[test]
    fn an_intersection_keeps_only_what_both_sides_may_hold() {
        // `c.isalnum() and c in "ab/"`: the slash is no letter or digit.
        let a = word().intersection(text("ab/"));
        assert_eq!(a.chars, ['a', 'b'].into_iter().collect());
        assert!(!a.letters && !a.digits);
        assert!(clears(&a, VulnClass::PathTraversal));
        let both = text("a/").intersection(text("/b"));
        assert_eq!(both.chars, ['/'].into_iter().collect());
        // A non-ASCII letter may be in either class: it stays.
        let accented = Alphabet::of_classes(&[CharClass::Digits]).intersection(text("é"));
        assert!(accented.chars.contains(&'é'));
    }

    #[test]
    fn long_texts_prove_nothing() {
        assert!(Alphabet::of_text(&"a".repeat(MAX_TEXT_CHARS)).is_some());
        assert!(Alphabet::of_text(&"a".repeat(MAX_TEXT_CHARS + 1)).is_none());
    }

    /// Whether a word value right after `before` is inside quotes.
    fn quoted_after(before: &str) -> bool {
        let mut s = QuoteScan::default();
        s.text(before);
        s.quoted()
    }

    #[test]
    fn quoted_literals_and_identifiers_hold_the_value() {
        assert!(quoted_after("SELECT id FROM items WHERE owner = '"));
        assert!(quoted_after("CREATE SEQUENCE \"bell_"));
        assert!(quoted_after("SELECT `"));
        assert!(quoted_after("SELECT 'it''s ")); // a doubled quote stays inside
        assert!(quoted_after(
            "SELECT 'a', \"b\" FROM t WHERE x = 'a\"b' AND y = '"
        ));
        assert!(quoted_after("WHERE a = $1 AND b = '"));
        assert!(quoted_after("WHERE a = 1 - 2 AND b = '--"));
    }

    #[test]
    fn quotes_inside_quotes_hold_no_doubled_ones() {
        let inside = |before: &str| {
            let mut s = QuoteScan::default();
            s.text(before);
            s.inside('\'')
        };
        assert!(inside("SELECT id FROM items WHERE owner = '"));
        assert!(inside("SELECT 'it''s' FROM items WHERE owner = '%"));
        // The inner text ends at the pair.
        assert!(!inside("EXECUTE 'SELECT id FROM items WHERE owner = ''"));
        // A text that may be a query of its own, where the value may stand outside its quotes.
        for text in [
            "SELECT * FROM remote('SELECT id FROM items WHERE id = ",
            "SELECT * FROM remote('SELECT id FROM items LIMIT ",
            "SELECT * FROM remote('SELECT id FROM \"",
            "SELECT * FROM remote('DELETE FROM items;",
            "SELECT 'note: it''s ",
            "EXEC('",
            "exec ( '",
            "EXECUTE IMMEDIATE '",
            "DO '",
        ] {
            assert!(!inside(text), "{text}");
        }
        for text in [
            "SELECT id FROM items WHERE name LIKE '% ",
            "SELECT id FROM items WHERE path = '/files/",
            "SELECT id FROM items WHERE code = 'a-1:",
            "EXEC rename '",
            "SELECT id FROM undo WHERE owner = '",
            "SELECT redo('",
            "INSERT INTO items VALUES ('one item', '",
        ] {
            assert!(inside(text), "{text}");
        }
        assert!(!inside("SELECT id FROM items WHERE owner = \""));
        assert!(!inside("SELECT id FROM items WHERE id = "));
    }

    #[test]
    fn unquoted_and_unclear_text_does_not() {
        for before in [
            "SELECT id FROM items WHERE owner = ",
            "SELECT 'a' FROM t ORDER BY ",
            "SELECT \"col\" FROM ",
            // Comments, escapes and prefixed or dollar-quoted strings.
            "SELECT 1 -- don't\nWHERE a = '",
            "SELECT 1 # it's\nWHERE a = '",
            "SELECT 1 /* it's */ WHERE a = '",
            "SELECT 'a\\' WHERE b = '",
            "SELECT E'",
            "SELECT N'",
            "SELECT q'[it's]' x, '",
            "DO $$ SELECT '",
            "DO $body$ SELECT '",
            "SELECT [it's], '",
        ] {
            assert!(!quoted_after(before), "{before:?}");
        }
    }

    #[test]
    fn values_keep_or_lose_the_state() {
        // A word holds no quote: the next word is inside the same quotes.
        let mut s = QuoteScan::default();
        s.text("WHERE a = '");
        s.word();
        assert!(s.quoted());
        s.text("' AND b = '");
        assert!(s.quoted());
        // A quote right after a word may be a prefixed string (`E'...'`).
        let mut s = QuoteScan::default();
        s.text("SELECT ");
        s.word();
        s.text("'");
        assert!(!s.quoted());
        // A word right after `-`, `/` or `$` may start a comment or a dollar quote.
        for before in ["SELECT 1 -", "SELECT 1 /", "SELECT $"] {
            let mut s = QuoteScan::default();
            s.text(before);
            s.word();
            s.text("'");
            assert!(!s.quoted(), "{before:?}");
        }
        // A value of unknown text may hold a quote: the scan stays lost.
        let mut s = QuoteScan::default();
        s.text("WHERE a = '");
        s.lose();
        s.text("' AND b = '");
        assert!(!s.quoted());
    }
}
