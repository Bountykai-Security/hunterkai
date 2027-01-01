//! Texts with fields that are filled in away from where the text is written.
//!
//! `ITEM_URL = "https://api.example.com/items/{}"` names a text with a field, and
//! `ITEM_URL.format(item)` fills it in, as `ITEM_URL % item` does with `%s` for the field. The
//! lowerers take these apart only when the text is written there or held by a local name.
//! Anywhere else the result is one value, with the arguments anywhere in it. For a URL that is
//! not enough: here the text shows that `item` comes after the slash that ends the host, and in
//! `"https://{}/v1"` that it is the host.
//!
//! [`filled_texts`] gives the literal text and the values of such a result, in order, for the
//! URL positions of `sinks` and `url_parts`. Which call fills in its receiver is spec data
//! ([`hunterkai_specs::PropagatorAtom::fills_template`]); `%` belongs to the Python language. It
//! is read only where the program shows every text that may be filled in ([`written_texts`]): a
//! name of a module that is only ever given constant texts ([`crate::module_names`]). For a text
//! from a setting, a parameter, a field of an object, a library or request data the result stays
//! one value.

use std::collections::{BTreeMap, BTreeSet};

use hunterkai_core::LangFamily;
use hunterkai_ir::{Const, ContainerKind, EntryKey, OpKind, StrPart, ValueId, ValueKind};
use smallvec::SmallVec;

use crate::graph::EdgeKind;
use crate::module_names::values_of;
use crate::program::Program;
use crate::resolve::Env;
use crate::sinks::{Item, LandingWalk, Taint};

/// How the fields of a text are written.
#[derive(Clone, Copy)]
enum Syntax {
    /// `{}`, `{0}` and `{name}`, which a method fills in ([`parts_of`]).
    Braces,
    /// `%s` and `%(name)s`, which the operator `%` fills in ([`percent_parts_of`]).
    Percent,
}

/// The arguments that fill in a text.
#[derive(Default)]
struct Given<'p> {
    by_position: SmallVec<[u32; 4]>,
    by_name: BTreeMap<&'p str, u32>,
    /// A value that holds what fills every other field, as the right side of `%` does when it is
    /// a tuple or a dict made elsewhere.
    whole: Option<u32>,
    /// It may be a number, by which the operator `*` repeats a text.
    or_number: bool,
}

impl<'p> Given<'p> {
    /// The arguments of call `gc` in function `g`, unless one of them holds a number of others
    /// (`**fields`).
    fn to_call(prog: &Program<'p>, g: u32, gc: u32) -> Option<Given<'p>> {
        let mut given = Given::default();
        for a in &prog.call(gc).args {
            let value = prog.node(g, a.value)?;
            match (a.spread, a.keyword.as_deref()) {
                (Some(_), _) => return None,
                (None, Some(name)) => {
                    given.by_name.insert(name, value);
                }
                (None, None) => given.by_position.push(value),
            }
        }
        Some(given)
    }

    /// What value `right` of function `g` gives the operator `n` it stands behind: the elements
    /// of a tuple, which nothing can change, the entries of a dict that is written in the
    /// operation, the last one of each name, and otherwise the value itself for every field.
    fn to_operator(prog: &Program<'p>, g: u32, n: u32, right: ValueId) -> Option<Given<'p>> {
        let node = prog.node(g, right)?;
        let value = prog.value(node)?;
        let written_here = prog.value(n)?.span().contains(&value.span());
        let mut given = Given {
            or_number: !matches!(
                &value.kind,
                ValueKind::Container { .. }
                    | ValueKind::Concat { .. }
                    | ValueKind::Const {
                        value: Const::Str(_)
                    }
            ),
            ..Given::default()
        };
        match &value.kind {
            ValueKind::Container {
                container: ContainerKind::Tuple,
                entries,
            } if entries.iter().all(|e| e.key.is_none()) => {
                let elements = entries.iter().map(|e| prog.node(g, e.value));
                given.by_position = elements.collect::<Option<_>>()?;
            }
            ValueKind::Container {
                container: ContainerKind::Dict,
                entries,
            } if written_here => {
                for e in entries {
                    let Some(EntryKey::Name { name }) = &e.key else {
                        given.whole = Some(node);
                        break;
                    };
                    given.by_name.insert(name.as_str(), prog.node(g, e.value)?);
                }
            }
            _ => given.whole = Some(node),
        }
        if given.whole.is_some() {
            given.by_name.clear();
        }
        Some(given)
    }

    /// The value that fills field `part`.
    fn value_of(&self, part: &Part<'_>) -> Option<u32> {
        let own = match part {
            Part::Text(_) => None,
            Part::Position(i) => self.by_position.get(*i),
            Part::Name(name) => self.by_name.get(name),
        };
        own.copied().or(self.whole)
    }
}

/// What a call or an operator gives that fills in a text of the program.
pub(crate) struct FilledTexts {
    /// The literal text and the values of the result, in order, for each text it may fill in.
    pub each: Vec<Vec<Item>>,
    /// The result may be empty instead. Python's `*` writes a text a number of times, none at
    /// all for zero, and the lowered operator is told from `%` only by a right side that is no
    /// number. An argument lands where the texts show either way, for `*` puts none into them,
    /// but what comes after an empty result starts the text it is in.
    pub or_empty: bool,
}

/// The texts that value `n` may be when it fills in a text of the program. `None` when it fills
/// in nothing: a call no row says it of, any operator but Python's `%`, and an operator behind a
/// text without a field. Also when a text it may fill in is not known, has a field that is no
/// plain one ([`parts_of`], [`percent_parts_of`]) or one that no argument fills.
pub(crate) fn filled_texts(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    n: u32,
    walk: &mut LandingWalk<'_>,
) -> Option<FilledTexts> {
    let prog = env.prog;
    let g = *prog.value_fn.get(n as usize)?;
    let (template, given, syntax) = match &prog.value(n)?.kind {
        ValueKind::Call { call } => {
            let gc = prog.gcall(g, *call)?;
            let atoms = &tn.graph.prop_atoms;
            walk.spend(tn.graph.in_degree(n));
            let fills = tn.graph.in_edges(n).any(|(_, e)| match e.kind {
                EdgeKind::Propagator { call, atom } if call == gc => {
                    atoms.get(atom as usize).is_some_and(|a| a.fills_template)
                }
                _ => false,
            });
            if !fills || !tn.calls.get(gc as usize)?.targets.is_empty() {
                return None;
            }
            walk.spend(prog.call(gc).args.len());
            let given = Given::to_call(prog, g, gc)?;
            (prog.call(gc).receiver?, given, Syntax::Braces)
        }
        // A text on the left takes `+`, which is told apart, `%` and `*`, and any operator that
        // the right side brings, as a path does `/`.
        ValueKind::Op {
            op: OpKind::Arith,
            operands,
        } if !prog.is_sum(n) && prog.family_of_fn(g) == Some(LangFamily::Python) => {
            let &[left, right] = operands.as_slice() else {
                return None;
            };
            let given = Given::to_operator(prog, g, n, right)?;
            walk.spend(given.by_position.len() + given.by_name.len());
            (left, given, Syntax::Percent)
        }
        _ => return None,
    };
    let template = prog.node(g, template)?;
    if (tn.mask)(template) & walk.class.bit() != 0 {
        return None;
    }
    let texts = written_texts(env, tn, template, &mut Vec::new(), walk)?;
    let mut out = Vec::with_capacity(texts.len());
    // `None` has no fields, and filling it in fails.
    for text in texts.iter().flatten() {
        if !walk.step(env, 0, text.len()) {
            return None;
        }
        let parts = match syntax {
            Syntax::Braces => parts_of(text)?,
            // Only a text with a field is there to be filled in. What `/` puts behind any other
            // may be an absolute path, which leaves nothing of the text.
            Syntax::Percent => {
                let parts = percent_parts_of(text)?;
                let mut fields = parts.iter().filter(|p| !matches!(p, Part::Text(_)));
                fields.next().is_some().then_some(parts)?
            }
        };
        let filled = parts.into_iter().map(|part| match part {
            Part::Text(text) => Some(Item::Lit(text)),
            field => given.value_of(&field).map(Item::Val),
        });
        out.push(filled.collect::<Option<Vec<Item>>>()?);
    }
    (!out.is_empty()).then_some(FilledTexts {
        each: out,
        or_empty: given.or_number,
    })
}

/// Every text that value `n` may be, when the program shows them all, with `None` for Python's
/// `None`: a text that is written there or joined from others, each value that a condition
/// chooses between, an element of a tuple, which nothing can change, and what a name of a module
/// is given ([`values_of`]). `within` holds the values it is part of.
fn written_texts(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    n: u32,
    within: &mut Vec<u32>,
    walk: &mut LandingWalk<'_>,
) -> Option<BTreeSet<Option<String>>> {
    if within.contains(&n) || !walk.step(env, within.len() as u32, 0) {
        return None;
    }
    let prog = env.prog;
    within.push(n);
    let mut each = |values: &mut dyn Iterator<Item = Option<u32>>, walk: &mut LandingWalk<'_>| {
        let mut texts = BTreeSet::new();
        for v in values {
            texts.append(&mut written_texts(env, tn, v?, within, walk)?);
        }
        Some(texts)
    };
    let texts = match values_of(env, tn, n, walk) {
        Some(given) => each(&mut given.into_iter().map(Some), walk),
        None => {
            let g = *prog.value_fn.get(n as usize)?;
            match &prog.value(n)?.kind {
                ValueKind::Const { value } => match value {
                    Const::Str(text) => {
                        walk.spend(text.len() / 64);
                        Some(BTreeSet::from([Some(text.to_string())]))
                    }
                    Const::Null => Some(BTreeSet::from([None])),
                    _ => None,
                },
                ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                    each(&mut inputs.iter().map(|&i| prog.node(g, i)), walk)
                }
                ValueKind::Checked { value, .. } => {
                    each(&mut std::iter::once(prog.node(g, *value)), walk)
                }
                ValueKind::Unpack { base, index } => {
                    let element = element_of_tuple(prog, g, *base, *index);
                    each(&mut std::iter::once(element), walk)
                }
                ValueKind::Concat { parts } => {
                    let mut joined = vec![String::new()];
                    for part in parts {
                        let next = match part {
                            StrPart::Lit { text } => vec![text.to_string()],
                            StrPart::Val { value } => {
                                let mut value = std::iter::once(prog.node(g, *value));
                                let texts = each(&mut value, walk)?;
                                texts.into_iter().collect::<Option<_>>()?
                            }
                        };
                        joined = products(env, &joined, &next, walk)?;
                    }
                    Some(joined.into_iter().map(Some).collect())
                }
                _ => None,
            }
        }
    };
    within.pop();
    texts
}

/// Each of `first` with each of `then` behind it. `None` when no step is left for all of them.
fn products(
    env: &Env<'_, '_>,
    first: &[String],
    then: &[String],
    walk: &mut LandingWalk<'_>,
) -> Option<Vec<String>> {
    let bytes = |texts: &[String]| texts.iter().map(String::len).sum::<usize>();
    let copied = (bytes(first).saturating_mul(then.len()))
        .saturating_add(bytes(then).saturating_mul(first.len()));
    walk.spend(first.len().saturating_mul(then.len()));
    walk.spend(copied / 64);
    if !walk.step(env, 0, 0) {
        return None;
    }
    let pairs = first.iter().flat_map(|f| then.iter().map(move |t| (f, t)));
    Some(pairs.map(|(f, t)| format!("{f}{t}")).collect())
}

/// Element `index` of value `base` of function `g`, a tuple that is written there.
fn element_of_tuple(prog: &Program<'_>, g: u32, base: ValueId, index: u32) -> Option<u32> {
    match &prog.func(g).value(base)?.kind {
        ValueKind::Container {
            container: ContainerKind::Tuple,
            entries,
        } if entries.iter().all(|e| e.key.is_none()) => {
            prog.node(g, entries.get(index as usize)?.value)
        }
        _ => None,
    }
}

/// A part of a text with fields.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Part<'t> {
    Text(String),
    /// A field the argument at this position fills.
    Position(usize),
    /// A field the argument of this name fills.
    Name(&'t str),
}

/// The parts of `text` in Python's format syntax, when each of its fields is a plain one: `{}`,
/// `{0}` or `{name}`. `None` for any other field (`{user.name}`, `{id:>8}`, `{name!r}`), which
/// writes something else than the argument, and for a text the syntax does not allow.
fn parts_of(text: &str) -> Option<Vec<Part<'_>>> {
    let mut parts = Vec::new();
    let mut literal = String::new();
    // The next field without a number, and whether one with a number came before.
    let (mut next, mut numbered) = (0usize, false);
    let mut rest = text;
    while let Some(at) = rest.find(['{', '}']) {
        let (before, from) = rest.split_at(at);
        literal.push_str(before);
        let doubled = ["{{", "}}"].into_iter().find(|two| from.starts_with(two));
        if let Some(two) = doubled {
            literal.push_str(two.get(1..)?);
            rest = from.get(2..)?;
            continue;
        }
        let (field, after) = from.strip_prefix('{')?.split_once('}')?;
        rest = after;
        if !literal.is_empty() {
            parts.push(Part::Text(std::mem::take(&mut literal)));
        }
        parts.push(if field.is_empty() {
            next += 1;
            Part::Position(next - 1)
        } else if field.bytes().all(|b| b.is_ascii_digit()) {
            numbered = true;
            Part::Position(field.parse().ok()?)
        } else if field.chars().all(|c| c == '_' || c.is_alphanumeric()) {
            Part::Name(field)
        } else {
            return None;
        });
        if numbered && next > 0 {
            return None;
        }
    }
    literal.push_str(rest);
    if !literal.is_empty() {
        parts.push(Part::Text(literal));
    }
    Some(parts)
}

/// The parts of `text` in the syntax of Python's operator `%`, when each of its fields is a plain
/// one: `%s`, `%d`, `%i`, or one of them with a name (`%(item)s`). `None` for any other field
/// (`%r`, `%.8s`, `%*d`), which writes something else than the argument or takes another one
/// too, and for a text the operator does not allow.
fn percent_parts_of(text: &str) -> Option<Vec<Part<'_>>> {
    let mut parts = Vec::new();
    let mut literal = String::new();
    let mut next = 0usize;
    let mut rest = text;
    while let Some((before, from)) = rest.split_once('%') {
        literal.push_str(before);
        if let Some(after) = from.strip_prefix('%') {
            literal.push('%');
            rest = after;
            continue;
        }
        let (name, from) = match from.strip_prefix('(') {
            Some(named) => {
                let (name, after) = named.split_once(')')?;
                (Some(name), after)
            }
            None => (None, from),
        };
        rest = from.strip_prefix(['s', 'd', 'i'])?;
        if !literal.is_empty() {
            parts.push(Part::Text(std::mem::take(&mut literal)));
        }
        parts.push(match name {
            // The name ends at the parenthesis that closes the first one.
            Some(name) if name.contains('(') => return None,
            Some(name) => Part::Name(name),
            None => {
                next += 1;
                Part::Position(next - 1)
            }
        });
    }
    literal.push_str(rest);
    if !literal.is_empty() {
        parts.push(Part::Text(literal));
    }
    Some(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> Part<'_> {
        Part::Text(s.to_string())
    }

    #[test]
    fn a_text_is_read_up_to_and_after_its_fields() {
        use Part::{Name, Position};
        for (given, parts) in [
            ("", vec![]),
            ("/items", vec![text("/items")]),
            ("{}", vec![Position(0)]),
            (
                "https://{}/items/{}?all",
                vec![
                    text("https://"),
                    Position(0),
                    text("/items/"),
                    Position(1),
                    text("?all"),
                ],
            ),
            (
                "/{1}/{0}/{1}",
                vec![
                    text("/"),
                    Position(1),
                    text("/"),
                    Position(0),
                    text("/"),
                    Position(1),
                ],
            ),
            (
                "/{item_id}/{}",
                vec![text("/"), Name("item_id"), text("/"), Position(0)],
            ),
            // Doubled braces are literal ones.
            ("{{{id}}}", vec![text("{"), Name("id"), text("}")]),
            ("/{{id}}", vec![text("/{id}")]),
            (
                "/\u{e9}{}\u{e9}",
                vec![text("/\u{e9}"), Position(0), text("\u{e9}")],
            ),
        ] {
            assert_eq!(parts_of(given), Some(parts), "{given:?}");
        }
    }

    #[test]
    fn a_text_with_any_other_field_is_not_read() {
        for given in [
            "{",
            "}",
            "/{id",
            "/id}",
            "{}{0}",
            "{0}{}",
            "{id:>8}",
            "{id!r}",
            "{user.name}",
            "{user[name]}",
            "{:{width}}",
            "{ id }",
            "{a b}",
        ] {
            assert_eq!(parts_of(given), None, "{given:?}");
        }
    }

    #[test]
    fn a_text_for_the_percent_operator_is_read_up_to_and_after_its_fields() {
        use Part::{Name, Position};
        for (given, parts) in [
            ("", vec![]),
            ("/items/{}", vec![text("/items/{}")]),
            ("%s", vec![Position(0)]),
            (
                "https://%s/items/%d?all",
                vec![
                    text("https://"),
                    Position(0),
                    text("/items/"),
                    Position(1),
                    text("?all"),
                ],
            ),
            (
                "/%(item)s/%(page)i",
                vec![text("/"), Name("item"), text("/"), Name("page")],
            ),
            ("/a%%20b/%s", vec![text("/a%20b/"), Position(0)]),
            ("%%s", vec![text("%s")]),
        ] {
            assert_eq!(percent_parts_of(given), Some(parts), "{given:?}");
        }
        for given in [
            "%",
            "100%",
            "/a%20b/%s",
            "%r",
            "%5s",
            "%.8s",
            "%*d",
            "%-s",
            "%(item)",
            "%(item",
            "%(item)r",
            "%(a(b))s",
        ] {
            assert_eq!(percent_parts_of(given), None, "{given:?}");
        }
    }
}
