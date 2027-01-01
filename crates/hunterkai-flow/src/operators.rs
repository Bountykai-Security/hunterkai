//! What an operator passes on of its operands.
//!
//! * An **answer** (`x !== undefined`, `!x`, `typeof x`; `x is None`, `not x`, `key in x`) says
//!   something about its operands and holds nothing of them
//!   ([`hunterkai_ir::Function::answers`]): no class passes. What the answer decides is another
//!   matter. In `x === "a" ? x : "b"` the branch gives `x`, and `x || "b"` gives one of its
//!   operands, so both pass it whole.
//! * A **number** is what every other operator of JavaScript gives but `+`, whatever it gets:
//!   `-`, `*`, `/`, `%`, `**`, the bitwise ones, `++`, `--` and the unary `-`, `+` and `~`. It
//!   holds no quote, markup, operator or separator, but it can still name a host
//!   (`http://2130706433` is `127.0.0.1`). So the classes that pass are those a conversion to a
//!   number leaves (`Number` in the spec packs; a test holds the two together).
//! * Everything else passes whole. `+` joins texts. The operators of Python work on texts, lists,
//!   sets and paths too, and a class of Python may answer `==` or `<` with any object: a column
//!   of an object-relational mapper gives a condition that holds the other side. Such a comparison
//!   is an answer all the same when every side of it is **data** ([`settle`]).
//!
//! An operand keeps its edge to the result, whose mask says what passes, so that whoever asks
//! what a value is made of still finds the operands.

use std::hash::Hash;

use hunterkai_core::{ClassMask, LangFamily, VulnClass};
use hunterkai_ir::{Function, OpKind, StrPart, ValueId, ValueKind};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::graph::{ALL, EdgeKind, Graph};
use crate::resolve::Env;
use crate::result::SourceKind;
use crate::sinks::spread_argument;
use crate::sources::SourceFact;
use crate::texts::Holds;

/// The classes that a number rules out.
const RULED_OUT_BY_A_NUMBER: [VulnClass; 13] = [
    VulnClass::SqlInjection,
    VulnClass::NosqlInjection,
    VulnClass::CommandInjection,
    VulnClass::CodeInjection,
    VulnClass::TemplateInjection,
    VulnClass::PathTraversal,
    VulnClass::Xxe,
    VulnClass::Deserialization,
    VulnClass::XssReflected,
    VulnClass::XssDom,
    VulnClass::XssStored,
    VulnClass::PrototypePollution,
    VulnClass::Redos,
];

/// The classes that pass from the operands of value `id` of `f`, an operator of kind `op`, to its
/// result.
pub(crate) fn kept_classes(
    f: &Function,
    id: ValueId,
    op: OpKind,
    family: Option<LangFamily>,
) -> u64 {
    if f.is_answer(id) {
        return 0;
    }
    let is_number = family == Some(LangFamily::Js) && op != OpKind::Compare && !f.is_sum(id);
    if is_number { kept_by_a_number() } else { ALL }
}

/// The classes that a number passes on.
pub(crate) fn kept_by_a_number() -> u64 {
    ALL & !ClassMask::of(&RULED_OUT_BY_A_NUMBER).0
}

/// Values asked about, each looked at once, where a value is what is asked for only if all that it
/// is made of is.
pub(crate) struct MadeOf<K> {
    places: FxHashMap<K, usize>,
    values: Vec<K>,
    /// By place: the places of the values that are made of this one.
    makes: Vec<SmallVec<[usize; 2]>>,
}

impl<K> Default for MadeOf<K> {
    fn default() -> Self {
        MadeOf {
            places: FxHashMap::default(),
            values: Vec::new(),
            makes: Vec::new(),
        }
    }
}

impl<K: Copy + Eq + Hash> MadeOf<K> {
    /// The place of `value` in the answer of [`MadeOf::others`].
    pub fn place(&mut self, value: K) -> usize {
        *self.places.entry(value).or_insert_with(|| {
            self.values.push(value);
            self.makes.push(SmallVec::new());
            self.values.len() - 1
        })
    }

    /// By place, whether the value may be something else than what is asked for. `parts` says what
    /// a value is made of, and `None` for one that may be anything.
    pub fn others(&mut self, mut parts: impl FnMut(K) -> Option<Vec<K>>) -> Vec<bool> {
        let mut open: Vec<usize> = Vec::new();
        let mut at = 0;
        while let Some(&value) = self.values.get(at) {
            match parts(value) {
                Some(parts) => {
                    for part in parts {
                        let place = self.place(part);
                        self.makes[place].push(at);
                    }
                }
                None => open.push(at),
            }
            at += 1;
        }
        let mut other = vec![false; self.values.len()];
        while let Some(place) = open.pop() {
            if !std::mem::replace(&mut other[place], true) {
                open.extend_from_slice(&self.makes[place]);
            }
        }
        other
    }
}

/// Let nothing pass the comparisons of Python whose sides are all data: texts, numbers, truth
/// values, `None` and collections of them. The language compares these itself, and no class is
/// asked that might answer with an object of its own.
///
/// What a source reads, out of a request for one, is data. So is what the code reads from it,
/// what a method of it gives for other data, what operators and branches make of data, and a
/// parameter that every call of its function gives data. An attribute of an object, the result
/// of a function, an element of a collection the program made and a parameter nobody fills may
/// be anything: next to one of these a value passes the comparison as it did. What a function of
/// the scan writes into the data it is given is not looked at.
pub(crate) fn settle(env: &Env<'_, '_>, graph: &mut Graph<'_>, sources: &[SourceFact]) {
    let prog = env.prog;
    let is_read = |s: &&SourceFact| s.kind == SourceKind::Api || s.holds != Holds::Anything;
    let sides = Sides {
        env,
        graph,
        read: sources.iter().filter(is_read).map(|s| s.node).collect(),
    };
    let mut asked = MadeOf::default();
    let mut comparisons: Vec<(u32, Vec<usize>)> = Vec::new();
    for g in 0..prog.fns.len() as u32 {
        if prog.family_of_fn(g) != Some(LangFamily::Python) {
            continue;
        }
        let f = prog.func(g);
        for (id, v) in (0u32..).zip(&f.values) {
            if let ValueKind::Op {
                op: OpKind::Compare,
                operands,
            } = &v.kind
                && !f.is_answer(id)
                && let Some(n) = prog.node(g, id)
            {
                let nodes = operands.iter().filter_map(|&o| prog.node(g, o));
                comparisons.push((n, nodes.map(|o| asked.place((o, false))).collect()));
            }
        }
    }
    let other = asked.others(|side| sides.made_of(side));
    let is_answer = |places: &[usize]| places.iter().all(|&p| other.get(p) == Some(&false));
    let answers: Vec<u32> = comparisons
        .iter()
        .filter(|(_, places)| is_answer(places))
        .flat_map(|&(n, _)| graph.in_edges(n).map(|(i, _)| i))
        .collect();
    for i in answers {
        graph.edges.set_keep(i as usize, 0);
    }
}

/// A value, and whether what it holds is asked for as well as the value itself: `["a", x]` is a
/// list whatever `x` is, and its elements are not.
type Side = (u32, bool);

/// What is known about the sides of comparisons.
struct Sides<'a, 'e, 's, 'g> {
    env: &'a Env<'e, 's>,
    graph: &'a Graph<'g>,
    /// What sources read.
    read: FxHashSet<u32>,
}

impl Sides<'_, '_, '_, '_> {
    /// What has to be data for a value to be data; `None` for one that may be anything.
    fn made_of(&self, (n, inside): Side) -> Option<Vec<Side>> {
        if self.read.contains(&n) {
            return Some(Vec::new());
        }
        let prog = self.env.prog;
        let Some(v) = prog.value(n) else {
            return self.given(n, inside);
        };
        let g = *prog.value_fn.get(n as usize)?;
        let f = prog.func(g);
        let mut from: Vec<Side> = Vec::new();
        let (values, inside): (Vec<ValueId>, bool) = match &v.kind {
            ValueKind::Const { .. } => (Vec::new(), inside),
            ValueKind::Container { .. } => return (!inside).then(Vec::new),
            ValueKind::Concat { parts } => {
                let value = |p: &StrPart| match p {
                    StrPart::Val { value } => Some(*value),
                    StrPart::Lit { .. } => None,
                };
                (parts.iter().filter_map(value).collect(), false)
            }
            ValueKind::Op { .. } if f.is_answer(n - prog.fns.get(g as usize)?.vbase) => {
                (Vec::new(), inside)
            }
            ValueKind::Op { operands: of, .. }
            | ValueKind::Phi { inputs: of }
            | ValueKind::Select { inputs: of } => (of.clone(), inside),
            ValueKind::Checked { value, .. }
            | ValueKind::Await { value }
            | ValueKind::Spread { value } => (vec![*value], inside),
            ValueKind::Field { base, .. }
            | ValueKind::Index { base, .. }
            | ValueKind::Unpack { base, .. }
            | ValueKind::Iter { iterable: base } => {
                // What the program stored under the name counts too; most names are only read.
                from = self.given(n, true)?;
                from.retain(|&(x, _)| prog.value(x).is_some() || self.graph.in_degree(x) > 0);
                (vec![*base], true)
            }
            // `request.args.get("page", "").strip()`
            ValueKind::Call { call } => {
                let call = f.call(*call)?;
                let args = call.args.iter().map(|a| a.value);
                (std::iter::once(call.receiver?).chain(args).collect(), true)
            }
            ValueKind::Param { .. }
            | ValueKind::Global { .. }
            | ValueKind::Import { .. }
            | ValueKind::Capture { .. } => return self.given(n, inside),
            _ => return None,
        };
        for v in values {
            from.push((prog.node(g, v)?, inside));
        }
        Some(from)
    }

    /// What names, fields and calls give a value; `None` when nothing does, or something that is
    /// not followed here.
    fn given(&self, n: u32, inside: bool) -> Option<Vec<Side>> {
        let mut from = Vec::new();
        for (_, e) in self.graph.in_edges(n) {
            let inside = match e.kind {
                EdgeKind::Local(_)
                | EdgeKind::Store
                | EdgeKind::Load
                | EdgeKind::Capture
                | EdgeKind::StoreToBase => inside,
                EdgeKind::Arg { .. } => inside || spread_argument(self.env, &e),
                _ => return None,
            };
            from.push((e.src, inside));
        }
        (!from.is_empty()).then_some(from)
    }
}

#[cfg(test)]
mod tests {
    use hunterkai_specs::SpecSet;

    use super::*;

    /// An operator that gives a number and a call that does leave the same classes.
    #[test]
    fn a_number_is_a_number_whoever_makes_it() {
        let specs = SpecSet::builtin().expect("the built-in spec packs load");
        for call in ["Number", "parseInt"] {
            let rows = specs.sanitizers(LangFamily::Js, call);
            let classes = rows.iter().fold(0, |m, r| m | ClassMask::of(&r.classes).0);
            assert_eq!(classes, ClassMask::of(&RULED_OUT_BY_A_NUMBER).0, "{call}");
        }
    }
}
