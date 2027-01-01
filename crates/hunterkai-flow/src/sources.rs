//! Sources: values whose taint starts a flow.
//!
//! * **API sources**: a spec source atom matches a path the value forms itself (a field read, a
//!   call result, an element, an import or a builtin). Values that only forward another value's
//!   paths (phi, select, await, module-level names) are not sources themselves, so a witness
//!   starts where the data enters.
//! * **Typed parameters**: a callback, decorator or class-method rule marked the parameter, unless
//!   the framework converts its value first (`converted`).
//! * **Naming heuristics** (`param_sources`): in functions no rule typed, a field read of a
//!   parameter with one of the listed names. Never enough for Validated.

use hunterkai_core::ClassMask;
use hunterkai_core::record::AtomRole;
use hunterkai_ir::ValueKind;
use hunterkai_specs::{ArgRef, SourceAtom, SourceLabel};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::bind::Static;
use crate::facts::{Ent, Facts, NodeFacts};
use crate::paths::{PathId, PathMemo};
use crate::resolve::{Env, Tables};
use crate::result::SourceKind;
use crate::rules::{RulesOut, args_for_ref, const_str_of};
use crate::texts::{Holds, names_path};

/// One source occurrence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SourceFact {
    pub node: u32,
    pub atom: String,
    pub role: AtomRole,
    pub kind: SourceKind,
    pub label: SourceLabel,
    pub classes: u64,
    pub heuristic: bool,
    /// Matched API path, or a description of the parameter.
    pub text: String,
    /// The path that matched (API sources), for naming the type rules behind it.
    pub path: Option<PathId>,
    /// Fields of the object the source is read from whose checks guard it (spec data).
    pub guarded_by: Vec<String>,
    /// The condition under which its values do harm, which the engine cannot decide (spec data).
    pub harmful_only_if: Option<String>,
    /// What the value is (see `texts`).
    pub holds: Holds,
}

fn atom_classes(a: &SourceAtom) -> u64 {
    let classes = match &a.classes {
        Some(cs) => ClassMask::of(cs),
        None => ClassMask::all_flow(),
    };
    classes.0 & !ClassMask::of(&a.except_classes).0
}

/// True unless a row names the strings its call's first argument must be one of and value `n` is
/// not such a call.
fn first_argument_fits(env: &Env<'_, '_>, n: u32, a: &SourceAtom) -> bool {
    if a.first_argument.is_empty() {
        return true;
    }
    let g = env.prog.value_fn[n as usize];
    let Some(ValueKind::Call { call }) = env.prog.value(n).map(|v| &v.kind) else {
        return false;
    };
    let call = env.prog.func(g).call(*call);
    call.and_then(|c| args_for_ref(c, &ArgRef::Pos(0)).first().copied())
        .and_then(|v| env.prog.node(g, v))
        .and_then(|arg| const_str_of(env, arg))
        .is_some_and(|text| a.first_argument.contains(&text))
}

/// Paths a value forms itself (not paths forwarded from other values), into `out`, sorted and
/// without repeats. `out` is cleared first; a caller reuses it from value to value.
fn own_paths(
    env: &Env<'_, '_>,
    t: &mut Tables,
    st: &Static,
    facts: &NodeFacts,
    n: u32,
    typed: &FxHashMap<u32, Facts>,
    out: &mut Vec<PathId>,
) {
    out.clear();
    let prog = env.prog;
    let Some(v) = prog.value(n) else {
        return;
    };
    let g = prog.value_fn[n as usize];
    let fam = prog.family_of_fn(g);
    let canon = |t: &mut Tables, p: PathId| match fam {
        Some(f) => t.paths.canonical(env.specs, f, p),
        None => p,
    };
    // The facts of a value of the function (the facts are not changed while paths are built).
    let base_facts =
        |b: u32| -> Option<&Facts> { prog.node(g, b).and_then(|bn| facts.get(bn as usize)) };
    let base_paths = |b: u32| -> &[PathId] { base_facts(b).map_or(&[], |f| f.paths.as_slice()) };
    match &v.kind {
        ValueKind::Field { base, name } => {
            for &p in base_paths(*base) {
                if let Some(np) = t.paths.append(p, name) {
                    out.push(canon(t, np));
                }
            }
            // Members of module objects resolved by name keep the member's own paths.
            let ents = base_facts(*base).map_or(&[][..], |f| f.ents.as_slice());
            for e in ents {
                if let Ent::Module(mm) = *e {
                    let r = t.resolve_member(env, mm, name, 0);
                    out.extend(r.facts.paths.iter().copied());
                }
            }
        }
        ValueKind::Call { call } => {
            if let Some(c) = prog.func(g).call(*call) {
                for &p in base_paths(c.callee) {
                    if let Some(np) = t.paths.call(p) {
                        out.push(canon(t, np));
                    }
                }
            }
        }
        ValueKind::Index { base, .. } | ValueKind::Iter { iterable: base } => {
            for &p in base_paths(*base) {
                if let Some(np) = t.paths.element(p) {
                    out.push(canon(t, np));
                }
            }
        }
        ValueKind::Global { .. } | ValueKind::Import { .. } => {
            if let Some(r) = st.res.get(&n) {
                out.extend(r.facts.paths.iter().copied());
            }
        }
        ValueKind::Param { .. } => {
            if let Some(tf) = typed.get(&n) {
                out.extend(tf.paths.iter().copied());
            }
        }
        _ => {}
    }
    out.retain(|&p| !t.paths.is_unknown_rooted(p));
    out.sort_unstable();
    out.dedup();
}

pub(crate) fn find_sources(
    env: &Env<'_, '_>,
    t: &mut Tables,
    st: &Static,
    facts: &NodeFacts,
    rules: &RulesOut,
    typed: &FxHashMap<u32, Facts>,
    converted: &FxHashSet<u32>,
) -> Vec<SourceFact> {
    let prog = env.prog;
    let mut out: Vec<SourceFact> = Vec::new();
    // The source atoms of each path, looked up once per path and family.
    let mut atoms_of: PathMemo<&SourceAtom> = PathMemo::new();
    let mut paths: Vec<PathId> = Vec::new();
    for n in 0..prog.n_values {
        let g = prog.value_fn[n as usize];
        let Some(fam) = prog.family_of_fn(g) else {
            continue;
        };
        own_paths(env, t, st, facts, n, typed, &mut paths);
        for &p in &paths {
            let atoms = atoms_of.get(&t.paths, fam, p, |text| env.specs.sources(fam, text));
            for &a in atoms {
                if !env.opts.label_enabled(a.label) || !first_argument_fits(env, n, a) {
                    continue;
                }
                out.push(SourceFact {
                    node: n,
                    atom: a.id.clone(),
                    role: AtomRole::Source,
                    kind: SourceKind::Api,
                    label: a.label,
                    classes: atom_classes(a),
                    heuristic: a.heuristic,
                    text: t.paths.get(p).to_string(),
                    path: Some(p),
                    guarded_by: a.guarded_by.clone(),
                    harmful_only_if: a.harmful_only_if.clone(),
                    holds: Holds::of(
                        names_path(&a.texts, t.paths.get(p)),
                        names_path(&a.named_texts, t.paths.get(p)),
                    ),
                });
            }
        }
    }
    for ps in &rules.param_sources {
        if !env.opts.label_enabled(ps.label) || converted.contains(&ps.node) {
            continue;
        }
        out.push(SourceFact {
            node: ps.node,
            atom: ps.rule.clone(),
            role: ps.role,
            kind: SourceKind::TypedParam,
            label: ps.label,
            classes: ps.classes,
            heuristic: false,
            text: format!("parameter {}", ps.index),
            path: None,
            guarded_by: Vec::new(),
            harmful_only_if: None,
            holds: ps.holds,
        });
    }
    heuristic_sources(env, rules, &mut out);
    out.sort_by(|a, b| (a.node, &a.atom).cmp(&(b.node, &b.atom)));
    out.dedup_by(|a, b| a.node == b.node && a.atom == b.atom);
    out
}

fn heuristic_sources(env: &Env<'_, '_>, rules: &RulesOut, out: &mut Vec<SourceFact>) {
    let prog = env.prog;
    for g in 0..prog.fns.len() as u32 {
        if rules.typed_fns.contains(&g) {
            continue;
        }
        let Some(fam) = prog.family_of_fn(g) else {
            continue;
        };
        let heur = env.specs.param_sources(fam);
        if heur.is_empty() {
            continue;
        }
        let f = prog.func(g);
        for p in &f.params {
            for h in heur.iter().filter(|h| h.names.iter().any(|x| x == &p.name)) {
                if !env.opts.label_enabled(h.label) {
                    continue;
                }
                for (vi, v) in f.values.iter().enumerate() {
                    if let ValueKind::Field { base, name } = &v.kind
                        && *base == p.value
                        && h.fields.iter().any(|x| x == name)
                        && let Some(n) = prog.node(g, vi as u32)
                    {
                        out.push(SourceFact {
                            node: n,
                            atom: h.id.clone(),
                            role: AtomRole::ParamSource,
                            kind: SourceKind::ParamHeuristic,
                            label: h.label,
                            classes: ClassMask::all_flow().0 & !ClassMask::of(&h.except_classes).0,
                            heuristic: true,
                            text: format!("{}.{}", p.name, name),
                            path: None,
                            guarded_by: Vec::new(),
                            harmful_only_if: None,
                            holds: Holds::of(
                                h.texts.iter().any(|x| x == name),
                                h.named_texts.iter().any(|x| x == name),
                            ),
                        });
                    }
                }
            }
        }
    }
}
