//! The length of a text or a list is a number.
//!
//! `values.length` holds nothing of what the list holds, and `String(name).length` nothing of the
//! name. Everyday code counts with them: a query numbers its placeholders by the list of its
//! values (`` where.push(`title = $${values.length}`) ``). With an object it is another matter.
//! The body of a request may name one `length` and put any text under it, so `body.ids.length` is
//! a number only when `ids` is a list, which the client decides.
//!
//! [`settle`] looks at the reads of `length` in JavaScript that data of a source may reach. Where
//! the value it is read from can only be a text or a list, what a number leaves passes the read
//! ([`crate::operators`]), and nothing else:
//!
//! * A list literal, a text the code builds, what an operator gives, the parameter that collects
//!   the rest of the arguments, a field a library checked for a text, and the result of a call when
//!   a spec row says so (`names.split(",")`, `Object.keys(fields)`, `names.map(quote)`) are one. A
//!   client sends no functions, so what it sent has a method of texts and lists only when it is one.
//! * A name, a branch, an argument, a returned value, a captured variable and a field of an object
//!   are one when all that the code puts there is.
//! * Everything else may be an object: what a source reads, something read out of request data, the
//!   result of a call no row describes, a value the scan does not show.
//!
//! What is written into a list never makes its length a text: JavaScript stores a number under
//! `length`, or the store fails. So only which object a value is counts, and no write is looked at.
//!
//! Every value is looked at once, so the walk needs no bound of its own. What an application stored
//! is no data of a source here, so the class of stored cross-site scripting passes as before.

use hunterkai_core::{LangFamily, VulnClass};
use hunterkai_ir::{ContainerKind, EntryKey, ParamKind, ValueKind};
use hunterkai_specs::PropagatorAtom;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::calls::CallInfo;
use crate::graph::{Edge, EdgeKind, Graph};
use crate::marks::{Marks, reached};
use crate::operators::{MadeOf, kept_by_a_number};
use crate::paths::PathId;
use crate::resolve::{Env, Tables};
use crate::rules::args_for_ref;
use crate::sinks::{made_by, spread_argument};
use crate::texts::names_path;

/// The name JavaScript gives the length of a text or a list.
const LENGTH: &str = "length";

/// Let the reads of a length pass what a number does (see the module docs). `sources` are the
/// nodes where request data comes in.
pub(crate) fn settle(
    env: &Env<'_, '_>,
    t: &Tables,
    calls: &[CallInfo<'_>],
    graph: &mut Graph<'_>,
    sources: &FxHashSet<u32>,
) {
    let (reads, spread) = length_reads(env, graph);
    if reads.is_empty() {
        return;
    }
    let mut sequences = Sequences {
        env,
        t,
        calls,
        graph,
        sources,
        reached: reached(graph, sources),
        spread,
        rows: FxHashMap::default(),
    };
    let mut asked = MadeOf::default();
    let reads: Vec<(u32, usize)> = reads
        .into_iter()
        .filter(|&(read, _)| sequences.reached.contains(read))
        .map(|(read, base)| (read, asked.place(base)))
        .collect();
    let other = asked.others(|n| sequences.made_of(n));
    let edges: Vec<(u32, u64)> = reads
        .iter()
        .filter(|&&(_, place)| other.get(place) == Some(&false))
        .flat_map(|&(read, _)| graph.in_edges(read).map(|(i, e)| (i, e.keep)))
        .collect();
    let passes = kept_by_a_number() | VulnClass::XssStored.bit();
    for (i, keep) in edges {
        graph.edges.set_keep(i as usize, keep & passes);
    }
}

/// The reads of a length in JavaScript that anything flows into, each with the value it is read
/// from, and the values that are spread into a literal somewhere.
fn length_reads(env: &Env<'_, '_>, graph: &Graph<'_>) -> (Vec<(u32, u32)>, FxHashSet<u32>) {
    let prog = env.prog;
    let mut reads = Vec::new();
    let mut spread = FxHashSet::default();
    for g in 0..prog.fns.len() as u32 {
        if prog.family_of_fn(g) != Some(LangFamily::Js) {
            continue;
        }
        for (id, v) in (0u32..).zip(&prog.func(g).values) {
            match &v.kind {
                ValueKind::Field { base, name } if name.as_str() == LENGTH => {
                    if let (Some(read), Some(base)) = (prog.node(g, id), prog.node(g, *base))
                        && graph.in_degree(read) > 0
                    {
                        reads.push((read, base));
                    }
                }
                ValueKind::Container { entries, .. } => {
                    let of = entries.iter().filter(|e| e.key == Some(EntryKey::Spread));
                    spread.extend(of.filter_map(|e| prog.node(g, e.value)));
                }
                _ => {}
            }
        }
    }
    (reads, spread)
}

/// What is known about the values a length is read from.
struct Sequences<'a, 'e, 's, 'g> {
    env: &'a Env<'e, 's>,
    t: &'a Tables,
    calls: &'a [CallInfo<'s>],
    graph: &'a Graph<'g>,
    sources: &'a FxHashSet<u32>,
    /// What data of a source may reach.
    reached: Marks,
    /// The values that are spread into a literal somewhere: a read out of the literal takes a part
    /// of them.
    spread: FxHashSet<u32>,
    /// By row and path of a function: whether the row says that it gives a text or a list.
    rows: FxHashMap<(&'s str, PathId), bool>,
}

impl<'s> Sequences<'_, '_, 's, '_> {
    /// The values that all have to be a text or a list for `n` to be one; `None` when `n` may be
    /// anything else.
    fn made_of(&mut self, n: u32) -> Option<Vec<u32>> {
        if self.sources.contains(&n) || self.graph.closures.flows_into(n) {
            return None;
        }
        let prog = self.env.prog;
        let Some(v) = prog.value(n) else {
            return self.given(n, None);
        };
        let g = *prog.value_fn.get(n as usize)?;
        match &v.kind {
            ValueKind::Const { .. } | ValueKind::Concat { .. } | ValueKind::Op { .. } => {
                Some(Vec::new())
            }
            ValueKind::Container { container, .. } => {
                let has_names = matches!(container, ContainerKind::Object | ContainerKind::Dict);
                (!has_names).then(Vec::new)
            }
            ValueKind::Param { param } => match prog.func(g).params.get(*param as usize)?.kind {
                ParamKind::VarArgs => Some(Vec::new()),
                _ => self.given(n, None),
            },
            ValueKind::Call { .. } if self.gives_sequence(n) => Some(self.returned(n)),
            ValueKind::Call { .. }
            | ValueKind::Phi { .. }
            | ValueKind::Select { .. }
            | ValueKind::Checked { .. }
            | ValueKind::Await { .. }
            | ValueKind::Global { .. }
            | ValueKind::Import { .. }
            | ValueKind::Capture { .. } => self.given(n, None),
            ValueKind::Field { base, .. }
            | ValueKind::Index { base, .. }
            | ValueKind::Unpack { base, .. } => self.given(n, Some(prog.node(g, *base)?)),
            _ => None,
        }
    }

    /// The values that names, branches, arguments, fields and calls bring to `n`. `None` when
    /// nothing does, or something that is not followed here. `holder` is the object that `n` is
    /// read from: a part of it may be anything once request data is in there, but for a field that
    /// a library checked for a text.
    fn given(&self, n: u32, holder: Option<u32>) -> Option<Vec<u32>> {
        let is_text = holder.is_some() && self.graph.text_reads.contains(&n);
        let mut from = Vec::new();
        for (_, e) in self.graph.in_edges(n) {
            // The entries that such a read may give have edges of their own.
            if e.kind == EdgeKind::KeyedRead {
                continue;
            }
            if holder.is_some_and(|h| h == e.src || self.spread.contains(&e.src)) {
                if self.reached.contains(e.src) && !(is_text && holder == Some(e.src)) {
                    return None;
                }
                continue;
            }
            // A field that nothing is stored in.
            if self.env.prog.value(e.src).is_none() && self.graph.in_degree(e.src) == 0 {
                continue;
            }
            match e.kind {
                EdgeKind::Local(_)
                | EdgeKind::Store
                | EdgeKind::Load
                | EdgeKind::Capture
                | EdgeKind::Ret { .. } => from.push(e.src),
                EdgeKind::Arg { .. } if !spread_argument(self.env, &e) => from.push(e.src),
                // Written into the value, which stays what it is.
                EdgeKind::StoreToBase => {}
                EdgeKind::Propagator { call, atom } if self.is_written(n, call, atom) => {}
                _ => return None,
            }
        }
        (is_text || !from.is_empty()).then_some(from)
    }

    /// Whether row `atom` says of `call` that it writes into `n`, a value it gets.
    fn is_written(&self, n: u32, call: u32, atom: u32) -> bool {
        let prog = self.env.prog;
        let Some(to) = self
            .graph
            .prop_atoms
            .get(atom as usize)
            .and_then(|r| r.to.as_ref())
        else {
            return false;
        };
        let g = prog.call_fn.get(call as usize).copied();
        !to.is_result()
            && args_for_ref(prog.call(call), to)
                .into_iter()
                .any(|v| g.and_then(|g| prog.node(g, v)) == Some(n))
    }

    /// What functions of the scan give the result `n` of a call that may run them.
    fn returned(&self, n: u32) -> Vec<u32> {
        let returns = |e: &Edge| matches!(e.kind, EdgeKind::Ret { .. });
        let edges = self.graph.in_edges(n).map(|(_, e)| e);
        edges.filter(returns).map(|e| e.src).collect()
    }

    /// Whether spec rows say of every function that may give `n` that it gives a text or a list.
    fn gives_sequence(&mut self, n: u32) -> bool {
        let calls = self.calls;
        let Some(info) = made_by(self.env, n).and_then(|gc| calls.get(gc as usize)) else {
            return false;
        };
        let mut paths = info.callee_paths.iter();
        paths.len() > 0
            && paths.all(|&p| {
                info.propagators.iter().any(|r| self.is_sequence_row(r, p)) || self.collects(p)
            })
    }

    /// Whether row `r` says that function `p` gives a text or a list.
    fn is_sequence_row(&mut self, r: &'s PropagatorAtom, p: PathId) -> bool {
        let path = self.t.paths.get(p);
        let known = self.rows.entry((r.id.as_str(), p));
        *known.or_insert_with(|| {
            names_path(&r.texts, path)
                || names_path(&r.sequences, path)
                || (r.own_keys && names_path(&r.paths.to_vec(), path))
        })
    }

    /// Whether a callback rule says that function `p` gives a list of what its callback returns.
    fn collects(&self, p: PathId) -> bool {
        let rules = self
            .env
            .specs
            .callbacks(LangFamily::Js, self.t.paths.get(p));
        rules.iter().any(|r| r.collects && r.when.is_empty())
    }
}
