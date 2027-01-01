//! What replacing the characters of a text leaves in it.
//!
//! A program makes a file name safe by replacing the characters it must not hold
//! (`re.sub(r"[^\w.-]", "_", name)`, `name.translate(TABLE)`,
//! `name.replace("/", "_").replace("\\", "_")`). The spec packs name such calls
//! (`character_replacements`); this module reads the constants a call gives them and decides
//! which *separators* its result can still hold: `/`, `\` and `:`, which starts a drive on
//! Windows, the characters the character tests of `checks` look for. It also decides whether
//! the result can hold a dot, without which it cannot be `..`. What the program makes of the
//! result, and whether that is a path that stays in its directory, is judged where a path is
//! opened (`path_names`).
//!
//! **What a call removes.** A character is gone from the result when the call replaces every
//! occurrence of it and puts none in:
//!
//! * a constant text of that one character (`"/"`);
//! * a constant regular expression that matches it on its own (see [`matched`]): one
//!   character, a class such as `[^a-z0-9_-]` or `\W`, a run of one, or several of these with
//!   `|` between them. A JavaScript literal needs the `g` flag, and a compiled Python pattern
//!   is read where it was compiled, from its text alone;
//! * a constant table: every text the table may be built from must list the character, and none
//!   of the texts it puts in may hold it. A table is a dict, so it must stay as it was built:
//!   the program may use it for nothing but such calls (`unchanged`).
//!
//! What a call puts in must be a constant text. A call whose text is known and whose
//! replacement is such a constant puts nothing else in, whatever it replaces: it removes
//! nothing then (`re.sub("^-+|-+$", "", name)`), and neither does one that puts the match back
//! (`$&`). A call with more arguments than the row names, with a keyword or a spread, that may
//! run code of the scan, whose callee may be something no row names, or that the program
//! replaces by a function of its own (`re.sub = ...`) is not read: its result may hold every
//! character.

mod literals;

use std::borrow::Cow;

use hunterkai_core::LangFamily;
use hunterkai_ir::{
    Arg, Call, Const, ContainerKind, EntryKey, OpKind, StoreTarget, StrPart, ValueKind,
};
use hunterkai_specs::ArgRef;
use hunterkai_specs::replacements::{CharacterReplacement, ReplacementForm};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::bind::Static;
use crate::bounds::Bound;
use crate::calls::CallInfo;
use crate::facts::NodeFacts;
use crate::paths::{PathId, UNKNOWN};
use crate::resolve::{Env, Tables};
use crate::sinks::const_str;
use crate::unchanged::Unchanged;

/// The characters a question is about: those that separate path segments, the one that ends a
/// drive, and the dot.
const ASKED: [char; 4] = ['/', '\\', ':', '.'];

/// Most values a constant is taken apart through, for one call. Past it, any character may be
/// left.
const MAX_STEPS: u32 = 64;

/// Longest regular expression read, in bytes; a longer one removes nothing.
const MAX_PATTERN_BYTES: usize = 1024;

/// Most entries of a table's dict that are read; a longer one removes nothing.
const MAX_TABLE_ENTRIES: usize = 1024;

/// One answer per character: `/`, `\`, `:` and the dot.
pub(crate) type PerChar = [bool; 4];

/// None of the characters.
pub(crate) const NONE: PerChar = [false; 4];

/// Every character may be there.
pub(crate) const ALL_MAY: PerChar = [true; 4];

/// The answer for each of the characters.
pub(crate) fn per_char(f: impl FnMut(char) -> bool) -> PerChar {
    ASKED.map(f)
}

pub(crate) fn either(a: PerChar, b: PerChar) -> PerChar {
    std::array::from_fn(|i| a[i] || b[i])
}

pub(crate) fn both(a: PerChar, b: PerChar) -> PerChar {
    std::array::from_fn(|i| a[i] && b[i])
}

pub(crate) fn except(a: PerChar, b: PerChar) -> PerChar {
    std::array::from_fn(|i| a[i] && !b[i])
}

/// What one call does to its text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Replacing {
    /// The text (value node).
    pub text: u32,
    /// The characters of the text that are gone.
    pub removed: PerChar,
    /// The characters the call may put in.
    pub put: PerChar,
    /// It puts `/` and `\` in the place of such characters alone, so that a path stays the same
    /// one (`path.replace("\\", "/")`).
    pub respells: bool,
}

/// What a constant table does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TableOf {
    removed: PerChar,
    put: PerChar,
}

/// A spec row with its index in the specs of its language family.
type Row<'c> = (usize, &'c CharacterReplacement);

/// The library functions a program replaces by its own (`re.sub = ...`,
/// `String.prototype.replace = ...`), of which no row says anything any more.
#[derive(Debug, Default)]
struct Patched<'c> {
    /// The paths stored into.
    paths: FxHashSet<String>,
    /// The names stored into a prototype, whose methods are read from any value.
    methods: FxHashSet<&'c str>,
}

impl<'c> Patched<'c> {
    fn find(env: &Env<'_, 'c>, t: &Tables, facts: &NodeFacts) -> Self {
        let prog = env.prog;
        let mut out = Patched::default();
        for g in 0..prog.fns.len() as u32 {
            for s in &prog.func(g).stores {
                let StoreTarget::Field { base, name } = &s.target else {
                    continue;
                };
                let paths = prog
                    .node(g, *base)
                    .and_then(|b| facts.get(b as usize))
                    .into_iter()
                    .flat_map(|f| &f.paths);
                for &p in paths.filter(|&&p| !t.paths.is_unknown_rooted(p)) {
                    let base = t.paths.get(p);
                    if base.ends_with(".prototype") {
                        out.methods.insert(name.as_str());
                    }
                    out.paths.insert(format!("{base}.{name}"));
                }
            }
        }
        out
    }

    /// True when the program may run a function of its own for a callee path: it stores into
    /// the path, into what the path is read from, or into a prototype under the method's name.
    fn covers(&self, path: &str) -> bool {
        let method = path.rsplit('.').next().unwrap_or(path);
        self.methods.contains(method)
            || !self.paths.is_empty()
                && path
                    .match_indices('.')
                    .map(|(i, _)| &path[..i])
                    .chain([path])
                    .any(|p| self.paths.contains(p))
    }
}

/// The replacement calls of one program, read once each.
pub(crate) struct Replacements<'c, 's> {
    env: &'c Env<'s, 'c>,
    t: &'c Tables,
    st: &'c Static,
    facts: &'c NodeFacts,
    calls: &'c [CallInfo<'s>],
    /// Found when the first call asks for it.
    patched: Option<Patched<'c>>,
    /// What the calls asked about do.
    read: FxHashMap<u32, Option<Replacing>>,
    /// The rows that speak of a callee path, asked for once per path.
    rows: FxHashMap<(LangFamily, PathId), Vec<Row<'c>>>,
    unchanged: Unchanged<'c, 's>,
    steps: u32,
}

impl<'c, 's> Replacements<'c, 's> {
    pub fn new(
        env: &'c Env<'s, 'c>,
        t: &'c Tables,
        st: &'c Static,
        facts: &'c NodeFacts,
        calls: &'c [CallInfo<'s>],
    ) -> Self {
        Replacements {
            env,
            t,
            st,
            facts,
            calls,
            patched: None,
            read: FxHashMap::default(),
            rows: FxHashMap::default(),
            unchanged: Unchanged::new(env, t, st, calls),
            steps: 0,
        }
    }

    fn step(&mut self) -> bool {
        self.steps += 1;
        self.steps <= MAX_STEPS
    }

    /// True when the program may run a function of its own for a callee path ([`Patched`]).
    pub fn is_patched(&mut self, path: &str) -> bool {
        let (env, t, facts) = (self.env, self.t, self.facts);
        self.patched
            .get_or_insert_with(|| Patched::find(env, t, facts))
            .covers(path)
    }

    /// What call `gc` replaces, when every callee it may have is one a row reads.
    pub fn replacing(&mut self, gc: u32) -> Option<Replacing> {
        // Every call a row names is one a propagator models.
        if self.calls.get(gc as usize)?.propagators.is_empty() {
            return None;
        }
        if let Some(r) = self.read.get(&gc) {
            return *r;
        }
        let r = self.read_call(gc);
        self.read.insert(gc, r);
        r
    }

    fn read_call(&mut self, gc: u32) -> Option<Replacing> {
        let prog = self.env.prog;
        let info = self.calls.get(gc as usize)?;
        let g = *prog.call_fn.get(gc as usize)?;
        let fam = prog.family_of_fn(g)?;
        let call = prog.call(gc);
        let mut out: Option<Replacing> = None;
        let mut unknown = false;
        // What a row says of the call does not depend on the path it matches.
        let mut by_row: FxHashMap<usize, Option<Replacing>> = FxHashMap::default();
        for &p in &info.callee_paths {
            let (specs, path) = (self.env.specs, callee_path(self.t, call, p));
            let rows = if p == UNKNOWN {
                specs.character_replacements(fam, &path)
            } else {
                self.rows
                    .entry((fam, p))
                    .or_insert_with(|| specs.character_replacements(fam, &path))
                    .clone()
            };
            if rows.is_empty() && self.t.paths.is_unknown_rooted(p) {
                unknown = true;
                continue;
            }
            if self.is_patched(&path) {
                return None;
            }
            // Each row that reads the call is right about it, so together they say more.
            let mut of_path: Option<Replacing> = None;
            for (i, row) in rows {
                let r = match by_row.get(&i) {
                    Some(r) => *r,
                    None => {
                        self.steps = 0;
                        let r = self.read_row(fam, g, call, i, row);
                        if self.steps > MAX_STEPS
                            && let Some(n) = prog.node(g, call.result)
                        {
                            self.env.hits.note(Bound::CharacterReplacements, n);
                        }
                        by_row.insert(i, r);
                        r
                    }
                };
                of_path = match (of_path, r) {
                    (o, None) => o,
                    (None, r) => r,
                    (Some(o), Some(r)) if o.text == r.text => Some(Replacing {
                        text: o.text,
                        removed: either(o.removed, r.removed),
                        put: both(o.put, r.put),
                        respells: o.respells || r.respells,
                    }),
                    (Some(_), Some(_)) => return None,
                };
            }
            let r = of_path?;
            out = Some(match out {
                None => r,
                Some(o) if o.text == r.text => Replacing {
                    text: o.text,
                    removed: both(o.removed, r.removed),
                    put: either(o.put, r.put),
                    respells: o.respells && r.respells,
                },
                Some(_) => return None,
            });
        }
        // The binder may keep "not known" beside a path it finds later. What is called is known
        // all the same when the receiver is a constant of the program.
        let receiver = call.receiver.and_then(|r| prog.node(g, r));
        self.steps = 0;
        if unknown && !receiver.is_some_and(|r| self.is_built_constant(r)) {
            return None;
        }
        // A call that may run code of the scan may do anything.
        out.filter(|_| info.targets.is_empty() && !info.ctor_default)
    }

    /// True when what a row's call replaces is always a run of `/` and `\`.
    fn finds_only_separators(
        &mut self,
        fam: LangFamily,
        index: usize,
        n: u32,
        form: ReplacementForm,
    ) -> bool {
        // A JavaScript string is searched for as it is, whatever the row reads.
        let is_text = form == ReplacementForm::Text || fam == LangFamily::Js;
        if is_text && let Some(s) = self.constant_text(n) {
            return is_separators(&s);
        }
        match form {
            ReplacementForm::Pattern => self
                .pattern_text(fam, index, n)
                .and_then(|(p, _)| matched(&p))
                .is_some_and(|m| m.only_separators),
            ReplacementForm::Text | ReplacementForm::Table => false,
        }
    }

    /// True for a value that a call of the program builds, seen through the name it is bound to
    /// once.
    fn is_built_constant(&mut self, n: u32) -> bool {
        let prog = self.env.prog;
        self.constant(n)
            .is_some_and(|c| matches!(prog.value(c).map(|v| &v.kind), Some(ValueKind::Call { .. })))
    }

    /// What a call does by one row, if the row reads it.
    fn read_row(
        &mut self,
        fam: LangFamily,
        g: u32,
        call: &Call,
        index: usize,
        row: &CharacterReplacement,
    ) -> Option<Replacing> {
        let prog = self.env.prog;
        if call.args.iter().any(|a| a.spread.is_some()) {
            return None;
        }
        // The arguments the row names, and no other.
        let positions = [&row.text, &row.replaced]
            .into_iter()
            .filter_map(|a| match a {
                ArgRef::Pos(i) => Some(*i),
                ArgRef::Name(_) => None,
            })
            .chain(row.replacement);
        let count = positions.max().map_or(0, |i| i as usize + 1);
        let exact = call.args.len() == count && call.args.iter().all(is_plain);
        let node = |a: &ArgRef| argument(call, a).and_then(|v| prog.node(g, v));
        let text = node(&row.text)?;
        if row.form == ReplacementForm::Table {
            let t = self.table(fam, index, node(&row.replaced).filter(|_| exact)?)?;
            return Some(Replacing {
                text,
                removed: t.removed,
                put: t.put,
                respells: false,
            });
        }
        let with = self.constant_text(node(&ArgRef::Pos(row.replacement?))?)?;
        // An escape of the replacement may be any character.
        if fam == LangFamily::Python && row.form == ReplacementForm::Pattern && with.contains('\\')
        {
            return None;
        }
        let mut out = Replacing {
            text,
            removed: NONE,
            put: per_char(|c| with.contains(c)),
            respells: false,
        };
        let puts_match = fam == LangFamily::Js && with.contains('$');
        if exact
            && !puts_match
            && let Some(replaced) = node(&row.replaced)
        {
            out.removed = match row.form {
                ReplacementForm::Text => self
                    .constant_text(replaced)
                    .map(|what| per_char(|c| what.chars().eq([c]))),
                _ => self.pattern(fam, index, replaced),
            }
            .unwrap_or(NONE);
            out.respells =
                is_separators(&with) && self.finds_only_separators(fam, index, replaced, row.form);
        }
        Some(out)
    }

    fn constant_text(&self, n: u32) -> Option<String> {
        const_str(self.env, self.t, self.st, n, 0)
    }

    /// The value a constant name stands for: `n` itself, or the one value ever bound to the
    /// module-level name it reads.
    fn constant(&mut self, mut n: u32) -> Option<u32> {
        loop {
            if !self.step() {
                return None;
            }
            if let Some(slot) = self.t.node_slot(n) {
                match self.t.slots.static_sources.get(slot as usize)?.as_slice() {
                    [one] => n = *one,
                    _ => return None,
                }
                continue;
            }
            let prog = self.env.prog;
            match &prog.value(n)?.kind {
                ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
                    let r = self.st.res.get(&n)?;
                    match r.nodes.as_slice() {
                        [one] if r.facts.is_empty() => n = *one,
                        _ => return None,
                    }
                }
                ValueKind::Checked { value, .. } => {
                    n = prog.node(*prog.value_fn.get(n as usize)?, *value)?;
                }
                _ => return Some(n),
            }
        }
    }

    /// The function, the call and the value `n` stands for, a call of nothing but `row`'s
    /// builders.
    fn built(&mut self, fam: LangFamily, row: usize, n: u32) -> Option<(u32, &'c Call, u32)> {
        let prog = self.env.prog;
        let n = self.constant(n)?;
        let g = *prog.value_fn.get(n as usize)?;
        let ValueKind::Call { call } = &prog.value(n)?.kind else {
            return None;
        };
        let gc = prog.gcall(g, *call)?;
        let info = self.calls.get(gc as usize)?;
        let builds = info.targets.is_empty()
            && !info.callee_paths.is_empty()
            && info.callee_paths.iter().all(|&p| {
                let path = self.t.paths.get(p);
                !self.is_patched(path) && self.env.specs.builds_replacement(fam, row, path)
            });
        let call = prog.call(gc);
        (builds && call.args.iter().all(is_plain)).then_some((g, call, n))
    }

    /// The characters a regular expression matches on their own, when every match is replaced.
    fn pattern(&mut self, fam: LangFamily, row: usize, n: u32) -> Option<PerChar> {
        let (text, every_match) = self.pattern_text(fam, row, n)?;
        if !every_match {
            return None;
        }
        Some(matched(&text)?.chars)
    }

    /// The text of a regular expression, and whether replacing it replaces every match.
    fn pattern_text(&mut self, fam: LangFamily, row: usize, n: u32) -> Option<(String, bool)> {
        let prog = self.env.prog;
        let (text, every_match) = if let Some((g, call, _)) = self.built(fam, row, n) {
            let [one] = call.args.as_slice() else {
                return None;
            };
            (self.constant_text(prog.node(g, one.value)?)?, true)
        } else {
            let c = self.constant(n)?;
            match &prog.value(c)?.kind {
                ValueKind::Const {
                    value: Const::Regex(regex),
                } => {
                    // Sticky and set-notation expressions work differently.
                    if !regex.flags.chars().all(|f| "dgimsu".contains(f)) {
                        return None;
                    }
                    (regex.pattern.to_string(), regex.flags.contains('g'))
                }
                // A JavaScript string is no pattern.
                _ if fam == LangFamily::Js => return None,
                _ => (self.constant_text(n)?, true),
            }
        };
        if text.len() > MAX_PATTERN_BYTES {
            self.steps = MAX_STEPS + 1;
            return None;
        }
        Some((text, every_match))
    }

    /// What a constant table does.
    fn table(&mut self, fam: LangFamily, row: usize, n: u32) -> Option<TableOf> {
        let prog = self.env.prog;
        let (g, call, built) = self.built(fam, row, n)?;
        if !self.unchanged.stays(built) {
            return None;
        }
        let nodes: Vec<u32> = call
            .args
            .iter()
            .map(|a| prog.node(g, a.value))
            .collect::<Option<_>>()?;
        let (from, to, dropped) = match nodes.as_slice() {
            [dict] => return self.dict_table(*dict),
            [from, to] => (*from, *to, None),
            [from, to, dropped] => (*from, *to, Some(*dropped)),
            _ => return None,
        };
        Some(TableOf {
            removed: per_char(|c| {
                self.surely_holds(from, c) || dropped.is_some_and(|d| self.surely_holds(d, c))
            }),
            put: per_char(|c| self.may_hold(to, c)),
        })
    }

    /// `{"/": "_", 92: None}`: every key and value a constant.
    fn dict_table(&mut self, n: u32) -> Option<TableOf> {
        let prog = self.env.prog;
        let n = self.constant(n)?;
        let g = *prog.value_fn.get(n as usize)?;
        let ValueKind::Container {
            container: ContainerKind::Dict,
            entries,
        } = &prog.value(n)?.kind
        else {
            return None;
        };
        if entries.len() > MAX_TABLE_ENTRIES {
            self.steps = MAX_STEPS + 1;
            return None;
        }
        if !self.unchanged.stays(n) {
            return None;
        }
        let mut out = TableOf {
            removed: NONE,
            put: NONE,
        };
        for e in entries {
            let Some(EntryKey::Name { name }) = &e.key else {
                return None;
            };
            let from = per_char(|c| name.chars().eq([c]) || code_point(name) == Some(c));
            let to = match &prog.value(prog.node(g, e.value)?)?.kind {
                ValueKind::Const { value: Const::Null } => NONE,
                ValueKind::Const {
                    value: Const::Str(s),
                } => per_char(|c| s.contains(c)),
                ValueKind::Const {
                    value: Const::Num(s),
                } => {
                    let code = code_point(s)?;
                    per_char(|c| code == c)
                }
                _ => return None,
            };
            out.removed = either(out.removed, from);
            out.put = either(out.put, to);
        }
        Some(out)
    }

    /// True when every text value `n` may be holds `c`.
    fn surely_holds(&mut self, n: u32, c: char) -> bool {
        self.holds(n, c, true)
    }

    /// True unless no text value `n` may be holds `c`.
    fn may_hold(&mut self, n: u32, c: char) -> bool {
        self.holds(n, c, false)
    }

    /// Whether a constant text built in the program holds `c`; `unknown` is the opposite of the
    /// answer for a value that is not known: with `surely`, such a value does not hold it, and
    /// otherwise it may.
    fn holds(&mut self, n: u32, c: char, surely: bool) -> bool {
        let unknown = !surely;
        if !self.step() {
            return unknown;
        }
        let prog = self.env.prog;
        let Some(n) = self.constant(n) else {
            return unknown;
        };
        let Some(&g) = prog.value_fn.get(n as usize) else {
            return unknown;
        };
        let Some(v) = prog.value(n) else {
            return unknown;
        };
        match &v.kind {
            ValueKind::Const {
                value: Const::Str(s),
            } => s.contains(c),
            ValueKind::Concat { parts } => parts.iter().any(|p| match p {
                StrPart::Lit { text } => text.contains(c),
                StrPart::Val { value } => prog
                    .node(g, *value)
                    .map_or(unknown, |x| self.holds(x, c, surely)),
            }),
            ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                let mut each = inputs.iter().map(|&i| {
                    prog.node(g, i)
                        .map_or(unknown, |x| self.holds(x, c, surely))
                });
                if surely {
                    !inputs.is_empty() && each.all(|h| h)
                } else {
                    each.any(|h| h)
                }
            }
            // `"_" * n`: the lowerers build a text from every `+` with a literal, so an
            // operator that is left repeats it, unless it formats it.
            ValueKind::Op {
                op: OpKind::Arith,
                operands,
            } if !surely => operands
                .iter()
                .find_map(|&o| match prog.value(prog.node(g, o)?).map(|v| &v.kind) {
                    Some(ValueKind::Const {
                        value: Const::Str(s),
                    }) if !s.contains('%') => Some(s.contains(c)),
                    _ => None,
                })
                .unwrap_or(unknown),
            _ => unknown,
        }
    }
}

/// Callee path `p` of a call. Where the binder knows nothing of it, the name of the method
/// called says as much as a path that starts at an unknown value (`?.trim`).
pub(crate) fn callee_path<'t>(t: &'t Tables, call: &Call, p: PathId) -> Cow<'t, str> {
    match &call.method {
        Some(name) if p == UNKNOWN => Cow::Owned(format!("{}.{name}", t.paths.get(p))),
        _ => Cow::Borrowed(t.paths.get(p)),
    }
}

/// The value of the receiver or the argument a row names by its place, when the call gives it
/// by its place.
pub(crate) fn argument(call: &Call, a: &ArgRef) -> Option<u32> {
    match a {
        ArgRef::Pos(i) => call
            .args
            .get(*i as usize)
            .filter(|a| is_plain(a))
            .map(|a| a.value),
        ArgRef::Name(_) => call.receiver,
    }
}

/// True for a text of nothing but `/` and `\`.
fn is_separators(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| matches!(c, '/' | '\\'))
}

/// An argument given by position.
pub(crate) fn is_plain(a: &Arg) -> bool {
    a.keyword.is_none() && a.spread.is_none()
}

/// The character a number written as text (`47`, `0x2f`) stands for.
fn code_point(s: &str) -> Option<char> {
    let n = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
        None => s.parse().ok()?,
    };
    char::from_u32(n)
}

/// What a regular expression matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Matched {
    /// The characters it matches on their own, so that replacing every match leaves none.
    chars: PerChar,
    /// It matches nothing but `/` and `\`.
    only_separators: bool,
}

/// What a regular expression matches. `None` for an expression that is not a list of
/// alternatives (`|`), each of which is one character, one escape or one class, alone or
/// repeated with `+`: anchors, groups and longer texts match some occurrences only. An
/// expression in a dialect where a construct differs between Python and JavaScript is not read.
fn matched(pattern: &str) -> Option<Matched> {
    let mut chars = pattern.chars().peekable();
    let mut out = Matched {
        chars: NONE,
        only_separators: true,
    };
    loop {
        let one = match chars.next()? {
            '[' => class(&mut chars)?,
            '\\' => escape(&mut chars)?.matches(),
            '.' => ANYTHING,
            '^' | '$' | '*' | '+' | '?' | '(' | ')' | '{' | '}' | '|' | ']' => return None,
            c => Atom::One(c).matches(),
        };
        out = out.or(one);
        if chars.peek() == Some(&'+') {
            chars.next();
        }
        match chars.next() {
            None => return Some(out),
            Some('|') => {}
            Some(_) => return None,
        }
    }
}

type Chars<'p> = std::iter::Peekable<std::str::Chars<'p>>;

/// Every character that is asked about, and others.
const ANYTHING: Matched = Matched {
    chars: ALL_MAY,
    only_separators: false,
};

impl Matched {
    fn or(self, other: Matched) -> Matched {
        Matched {
            chars: either(self.chars, other.chars),
            only_separators: self.only_separators && other.only_separators,
        }
    }
}

/// What an escape, or a character of a class, stands for.
#[derive(Clone, Copy)]
enum Atom {
    One(char),
    /// `\w`, `\d` or `\s`, by its letter: none of the characters asked about.
    Shorthand(char),
    /// `\W`, `\D` or `\S`, by the small letter: all of them.
    NegatedShorthand(char),
}

impl Atom {
    fn matches(self) -> Matched {
        match self {
            Atom::One(c) => Matched {
                chars: per_char(|a| a == c),
                only_separators: matches!(c, '/' | '\\'),
            },
            Atom::Shorthand(_) => Matched {
                chars: NONE,
                only_separators: false,
            },
            Atom::NegatedShorthand(_) => ANYTHING,
        }
    }
}

/// The rest of an escape after its backslash.
fn escape(chars: &mut Chars<'_>) -> Option<Atom> {
    let c = chars.next()?;
    Some(match c {
        'w' | 'd' | 's' => Atom::Shorthand(c),
        'W' | 'D' | 'S' => Atom::NegatedShorthand(c.to_ascii_lowercase()),
        't' => Atom::One('\t'),
        'n' => Atom::One('\n'),
        'r' => Atom::One('\r'),
        'f' => Atom::One('\u{c}'),
        'v' => Atom::One('\u{b}'),
        'x' => Atom::One(hex(chars, 2)?),
        'u' => Atom::One(hex(chars, 4)?),
        '0' if !chars.peek().is_some_and(char::is_ascii_digit) => Atom::One('\0'),
        // A boundary, a back reference, a property or an error.
        c if c.is_ascii_alphanumeric() => return None,
        c => Atom::One(c),
    })
}

fn hex(chars: &mut Chars<'_>, digits: u32) -> Option<char> {
    let mut n = 0;
    for _ in 0..digits {
        n = n * 16 + chars.next()?.to_digit(16)?;
    }
    char::from_u32(n)
}

/// The rest of a character class after its `[`.
fn class(chars: &mut Chars<'_>) -> Option<Matched> {
    let negated = chars.peek() == Some(&'^');
    if negated {
        chars.next();
    }
    // `[]` is an empty class in JavaScript, and starts a class holding `]` in Python.
    if chars.peek() == Some(&']') {
        return None;
    }
    let mut out = Matched {
        chars: NONE,
        only_separators: true,
    };
    let atom = |c: char, chars: &mut Chars<'_>| match c {
        '\\' => escape(chars),
        c => Some(Atom::One(c)),
    };
    loop {
        let first = match chars.next()? {
            ']' => break,
            c => atom(c, chars)?,
        };
        if chars.peek() != Some(&'-') {
            out = out.or(first.matches());
            continue;
        }
        chars.next();
        match chars.next()? {
            // A `-` at the end is itself.
            ']' => {
                out = out.or(first.matches()).or(Atom::One('-').matches());
                break;
            }
            c => {
                let last = atom(c, chars)?;
                out = out.or(match (first, last) {
                    (Atom::One(a), Atom::One(b)) if a <= b => Matched {
                        chars: per_char(|c| (a..=b).contains(&c)),
                        only_separators: a == b && matches!(a, '/' | '\\'),
                    },
                    (Atom::One(_), Atom::One(_)) => return None,
                    // `\w-.`: the `-` is itself.
                    _ => first
                        .matches()
                        .or(last.matches())
                        .or(Atom::One('-').matches()),
                });
            }
        }
    }
    Some(if negated {
        Matched {
            chars: out.chars.map(|b| !b),
            only_separators: false,
        }
    } else {
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The separators, the end of a drive and the dot.
    fn of(text: &str) -> PerChar {
        per_char(|c| text.contains(c))
    }

    #[test]
    fn single_characters_classes_and_alternatives_are_read() {
        let cases: [(&str, &str); 28] = [
            ("/", "/"),
            (r"\/", "/"),
            (r"\\", r"\"),
            (r"\.", "."),
            (r"[/\\]", r"/\"),
            (r"[\/\\:]+", r"/\:"),
            (r"\/|\\", r"/\"),
            (r"[^a-z0-9_-]", r"/\:."),
            (r"[^\w.-]+", r"/\:"),
            (r"[^\w\s-]", r"/\:."),
            (r"[^\w/.-]", r"\:"),
            (r"[^a-z\/]|\\", r"\:."),
            (r"[^\\/:]", "."),
            (r"\W", r"/\:."),
            (r"\W+", r"/\:."),
            (r"[^\W]", ""),
            (r"[\W]", r"/\:."),
            (r"[^A-z0-9]", "/:."),
            (r"[ -~]", r"/\:."),
            (r"[+-/]", "/."),
            (r"[a\-/]", "/"),
            (r"\x2f", "/"),
            (r"[\u002f\x5c]", r"/\"),
            (r"[<>\/?%*:|]", "/:"),
            (r"[\w-.]", "."),
            (".", r"/\:."),
            ("a", ""),
            (r"[^a-z.\x00]", r"/\:"),
        ];
        for (pattern, want) in cases {
            let got = matched(pattern).map(|m| m.chars);
            assert_eq!(got, Some(of(want)), "{pattern}");
        }
    }

    #[test]
    fn expressions_that_find_separators_only_are_told_apart() {
        for pattern in ["/", r"\\", r"\\+", r"[/\\]+", r"\/|\\", r"[\\]", r"[/-/]"] {
            assert!(
                matched(pattern).is_some_and(|m| m.only_separators),
                "{pattern}"
            );
        }
        for pattern in [
            "-", r"[/\\-]", "/|:", r"\W", r"[^a/\\]", ".", r"[\w/]", "[.-/]", r"[/-]",
        ] {
            assert!(
                matched(pattern).is_some_and(|m| !m.only_separators),
                "{pattern}"
            );
        }
    }

    #[test]
    fn expressions_that_match_some_occurrences_only_are_not_read() {
        for pattern in [
            "",
            "^/",
            "/$",
            "//",
            "../",
            r"\.\.\/",
            "(/)",
            "/?",
            "/*",
            "/{2}",
            "/+?",
            "/|",
            "|/",
            "[",
            "[]",
            "[^]",
            "[/",
            "[]/]",
            "[^]/]",
            r"[z-a]",
            r"[\p{L}/]",
            r"\b",
            r"[\1/]",
            r"\u{2f}",
            r"[\k]",
            "\\",
            r"[\",
            "/|(?=x)",
            "[a-",
            "[a-\\",
        ] {
            assert_eq!(matched(pattern), None, "{pattern}");
        }
    }

    #[test]
    fn numbers_name_characters() {
        assert_eq!(code_point("47"), Some('/'));
        assert_eq!(code_point("0x5C"), Some('\\'));
        assert_eq!(code_point("0x110000"), None);
        assert_eq!(code_point("-1"), None);
        assert_eq!(code_point("4e1"), None);
    }
}
