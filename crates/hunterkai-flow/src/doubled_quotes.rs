//! Quotes a program doubles before it puts a value inside quotes of SQL text.
//!
//! SQL writes a quote inside a quoted part as two of them, so a value whose quotes are doubled
//! (`name.replace("'", "''")`) cannot end the `'...'` around it in standard SQL. Where the
//! database also reads a backslash as an escape, it can: `\'` becomes `\''`, an escaped quote
//! and one that ends the text. Which of the two holds is up to the database that runs the text
//! and its settings, so [`hold`] reports such a value under the condition [`UNPROTECTED`]. A
//! sink row of a database that reads backslashes so unless told otherwise says it
//! (`backslash_escapes`): there the value stays a candidate, but for a name in backticks, which
//! have no escapes.
//!
//! The text before the value must open a quote of the character that is doubled, and hold nothing
//! in it that may be a query of its own, where the value could stand outside quotes. And nothing
//! may change the value after the doubling: a later slice may cut a pair in two, and so may the
//! precision of the text it is put into ([`hunterkai_ir::Function::converting`]). The scan of the
//! text is the one of `checks` ([`Quoted::doubled_quotes_hold`]). Which calls replace every
//! occurrence of some characters is spec data (`character_replacements`).
//!
//! **What stands beside the value.** The condition is about the whole query, so it is said only
//! when the rest of it is known: every other value of the text and every other argument of the
//! call must be written in the code or converted to something harmless ([`Quoted::settled`]). A
//! missing taint is no proof, because the taint graph does not follow every way of a text. The
//! arguments count because a driver that writes parameters into the text itself puts quotes
//! around each, also where the value names one (`%(b)s`), and those end the quotes around the
//! value. Where the call only makes a statement or a part of one, which later calls run or give
//! values (`values_later` of a sink row, `text("... = :value")`), it must be run at once, by a call
//! that passes nothing else.

use hunterkai_core::VulnClass;
use hunterkai_core::atoms::SinkPosition;
use hunterkai_ir::{Arg, Const, EntryKey, ValueId, ValueKind};
use hunterkai_specs::ArgRef;
use hunterkai_specs::replacements::{CharacterReplacement, ReplacementForm};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::checks::{Inside, Quoted};
use crate::graph::EdgeKind;
use crate::program::Program;
use crate::resolve::{Env, Tables};
use crate::sinks::{Firing, SinkSite, SiteRef, Taint, const_str};

/// The condition of a finding whose value has its quotes doubled.
pub(crate) const UNPROTECTED: &str =
    "only if doubling the quotes does not protect the value in this database";

/// Put the firings of query text that takes its values only inside quotes they double under the
/// condition [`UNPROTECTED`].
pub(crate) fn hold(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    sites: &[SinkSite<'_>],
    mut firings: Vec<Firing>,
) -> Vec<Firing> {
    let mut takers = Takers::default();
    for f in &mut firings {
        let Some(site) = sites.get(f.site) else {
            continue;
        };
        let atom = site.atom;
        let query = f.class == VulnClass::SqlInjection
            && atom.position == Some(SinkPosition::QueryText)
            && f.undecided.is_none();
        let SiteRef::Call(gc) = site.site else {
            continue;
        };
        if !query {
            continue;
        }
        let inside = Inside::WordsAndDoubled {
            escapes: atom.backslash_escapes,
        };
        let mut q = Quoted::new(env, t, tn, f.node, f.class.bit(), inside);
        if q.doubled_quotes_hold()
            && q.passes_only(gc, f.node, &site.dangerous)
            && (!atom.values_later || q.runs_at_once(gc, &mut takers))
        {
            f.undecided = Some(UNPROTECTED);
        }
    }
    firings
}

/// The calls of each function that take a value, as an argument or as the receiver, gathered
/// once for a function.
#[derive(Default)]
struct Takers(FxHashMap<u32, FxHashMap<u32, Vec<u32>>>);

impl Takers {
    /// The calls of function `g` that take value `n`.
    fn of(&mut self, prog: &Program<'_>, g: u32, n: u32) -> &[u32] {
        let gather = || {
            let mut out: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
            for (id, call) in (0u32..).zip(&prog.func(g).calls) {
                let Some(gc) = prog.gcall(g, id) else {
                    continue;
                };
                let taken = call.args.iter().map(|a| a.value).chain(call.receiver);
                for n in taken.filter_map(|v| prog.node(g, v)) {
                    out.entry(n).or_default().push(gc);
                }
            }
            out
        };
        let of_function = self.0.entry(g).or_insert_with(gather);
        of_function.get(&n).map_or(&[], Vec::as_slice)
    }
}

impl Quoted<'_, '_> {
    /// True when call `gc` passes nothing beside the query text `text` that may hold request data:
    /// a driver may write it into the text. What is written in the call itself counts by its
    /// entries (`{ text, values: [true] }`), and a list or an object made before does not: what is
    /// put into it later may not show ([`Quoted::settled`]). The values at the other places of
    /// the sink (`dangerous`) are query text of their own when they carry taint.
    fn passes_only(&mut self, gc: u32, text: u32, dangerous: &[u32]) -> bool {
        let prog = self.env.prog;
        let Some(&g) = prog.call_fn.get(gc as usize) else {
            return false;
        };
        let call = prog.call(gc);
        if call.args.iter().any(|a| a.spread.is_some()) {
            return false;
        }
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        let mut open: Vec<ValueId> = call.args.iter().map(|a| a.value).collect();
        while let Some(v) = open.pop() {
            let Some(n) = prog.node(g, v) else {
                return false;
            };
            if n == text || !seen.insert(n) {
                continue;
            }
            let value = prog.value(n);
            match value.map(|v| &v.kind) {
                Some(ValueKind::Container { entries, .. }) => {
                    if !value.is_some_and(|v| call.span.contains(&v.span())) {
                        return false;
                    }
                    for e in entries {
                        match e.key {
                            Some(EntryKey::Spread) => return false,
                            Some(EntryKey::Computed { value }) => open.push(value),
                            Some(EntryKey::Name { .. }) | None => {}
                        }
                        open.push(e.value);
                    }
                }
                Some(ValueKind::Func { .. }) => {}
                _ if self.tainted(n) && dangerous.contains(&n) => {}
                _ if self.settled(n) => {}
                _ => return false,
            }
        }
        true
    }

    /// True when the statement that call `gc` makes is run as it is: one call takes it, which
    /// runs a query and passes nothing else that may hold request data, and it goes nowhere else.
    fn runs_at_once(&mut self, gc: u32, takers: &mut Takers) -> bool {
        let prog = self.env.prog;
        let Some(&g) = prog.call_fn.get(gc as usize) else {
            return false;
        };
        let result = prog.call(gc).result;
        let Some(made) = prog.node(g, result) else {
            return false;
        };
        let &[run] = takers.of(prog, g, made) else {
            return false;
        };
        let receiver = prog.call(run).receiver.and_then(|r| prog.node(g, r));
        let goes_on = self.tn.graph.out_edges(made).any(|e| match e.kind {
            EdgeKind::Unknown { call }
            | EdgeKind::Propagator { call, .. }
            | EdgeKind::Sanitized { call } => call != run,
            kind => !kind.summary_only(),
        });
        receiver != Some(made)
            && !goes_on
            && !prog.func(g).returns.contains(&result)
            && self.runs_query(run)
            && self.passes_only(run, made, &[])
    }

    /// True for a call of a library that runs query text it is given, by its sink rows. A function
    /// of the scan may add values of its own.
    fn runs_query(&self, gc: u32) -> bool {
        let prog = self.env.prog;
        let g = prog.call_fn.get(gc as usize);
        let family = g.and_then(|&g| prog.family_of_fn(g));
        let (Some(info), Some(family)) = (self.tn.calls.get(gc as usize), family) else {
            return false;
        };
        if !info.targets.is_empty() || info.ctor_default {
            return false;
        }
        let paths = info.callee_paths.iter().map(|&p| self.t.paths.get(p));
        let mut rows = paths
            .flat_map(|path| self.env.specs.call_sinks(family, path))
            .filter(|r| r.position == Some(SinkPosition::QueryText))
            .peekable();
        rows.peek().is_some() && rows.all(|r| !r.values_later)
    }
}

/// The quote that value `n` holds only in pairs, as the result of a call that replaces every one
/// by two.
pub(crate) fn doubled_by(env: &Env<'_, '_>, t: &Tables, tn: &Taint<'_>, n: u32) -> Option<char> {
    let prog = env.prog;
    let g = *prog.value_fn.get(n as usize)?;
    let Some(ValueKind::Call { call }) = prog.value(n).map(|v| &v.kind) else {
        return None;
    };
    let gc = prog.gcall(g, *call)?;
    let info = tn.calls.get(gc as usize)?;
    // A call that may run code of the scan may do anything.
    if !info.targets.is_empty() || info.ctor_default {
        return None;
    }
    let family = prog.family_of_fn(g)?;
    let mut quote: Option<char> = None;
    for &path in &info.callee_paths {
        let rows = env.specs.character_replacements(family, t.paths.get(path));
        let by_row = rows
            .into_iter()
            .find_map(|(_, row)| doubling(env, t, tn, g, &prog.call(gc).args, row))?;
        if quote.is_some_and(|q| q != by_row) {
            return None;
        }
        quote = Some(by_row);
    }
    quote
}

/// The quote a call of function `g` with the arguments `args` doubles, as `row` reads it.
fn doubling(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    g: u32,
    args: &[Arg],
    row: &CharacterReplacement,
) -> Option<char> {
    let text = match row.text {
        ArgRef::Pos(i) => i,
        ArgRef::Name(_) => 0,
    };
    let (ArgRef::Pos(replaced), Some(replacement)) = (&row.replaced, row.replacement) else {
        return None;
    };
    // A call with more arguments than the row names (a count, flags) may replace less.
    let named = (*replaced).max(replacement).max(text) as usize + 1;
    let plain = |a: &Arg| a.keyword.is_none() && a.spread.is_none();
    if args.len() != named || !args.iter().all(plain) {
        return None;
    }
    let value = |i: u32| env.prog.node(g, args.get(i as usize)?.value);
    let what = value(*replaced)?;
    let quote = match row.form {
        ReplacementForm::Text => only_char(&const_str(env, t, tn.st, what, 0)?)?,
        ReplacementForm::Pattern => every_match(env.prog, what)?,
        ReplacementForm::Table => return None,
    };
    let put = const_str(env, t, tn.st, value(replacement)?, 0)?;
    let doubled = matches!(quote, '\'' | '"' | '`') && put.chars().eq([quote, quote]);
    doubled.then_some(quote)
}

/// The one character of `text`.
fn only_char(text: &str) -> Option<char> {
    let mut chars = text.chars();
    chars.next().filter(|_| chars.next().is_none())
}

/// The one character that regular expression literal `n` matches, everywhere in a text.
fn every_match(prog: &Program<'_>, n: u32) -> Option<char> {
    let Some(ValueKind::Const {
        value: Const::Regex(regex),
    }) = prog.value(n).map(|v| &v.kind)
    else {
        return None;
    };
    // A sticky expression stops at the first character that does not match.
    let everywhere = regex.flags.contains('g') && !regex.flags.contains('y');
    let quote = only_char(regex.pattern.strip_prefix('\\').unwrap_or(&regex.pattern))?;
    everywhere.then_some(quote)
}
