//! Uploads into served directories: served roots and the sinks that write under them.
//!
//! A file write is an unsafe upload when the client chose the name, and with it the extension,
//! of a file the server then serves: an HTML or SVG file served from the site's own origin runs
//! script there. Sink atoms with `served` (see [`hunterkai_specs::ServedWrite`]) fire only when
//!
//! 1. the path they write provably lies under a **served root**, with at least one segment
//!    after it, and
//! 2. the last segment of that path ends in a value (the end of the file name, where the
//!    extension is), and that value carries the class.
//!
//! Served roots come from the spec packs only ([`hunterkai_specs::ServedRootRule`]): the
//! directory argument of a call (`express.static(dir)`, a `StaticFiles(directory=...)` app),
//! a value that is a served directory itself (a Flask application's `static_folder`), or a
//! directory every project of a framework serves (`public/` of a Next.js project, when the scan
//! imports Next.js). A root is a [`SymPath`] whose segments are all literal. Nothing is ever
//! guessed from a directory's name: a write under `public/` without such a root is no sink.
//!
//! A sink handed only the file name takes its directory from the registration that typed its
//! callee (multer's `diskStorage({ destination, filename })`); when that directory is a
//! function, the directory is what the function hands its callback
//! ([`hunterkai_specs::ServedWrite::directory_callback`]).
//!
//! Sites whose path never lies under a served root are dropped before propagation. Each kept
//! site records the values that end its file names and the rules its paths rest on (the served
//! root, path builders and path bases), which its candidates list as rule atoms; when every
//! root a site writes under is marked `heuristic`, its candidates stay Plausible.

use std::hash::{DefaultHasher, Hash, Hasher};

use hunterkai_ir::{Const, ValueKind};
use hunterkai_specs::{ArgRef, PathBaseKind, ServedRootRule, ServedWrite};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::rules::args_for_ref;
use crate::sinks::{SinkSite, SiteRef, entries_named};
use crate::symbolic::{Base, PathEval, Piece, SymPath};

/// Most served roots kept for one scan.
pub(crate) const MAX_ROOTS: usize = 256;

/// One served directory.
#[derive(Clone, Debug)]
pub(crate) struct Root<'s> {
    pub rule: &'s ServedRootRule,
    pub path: SymPath,
}

/// What a kept upload sink site writes under a served root.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ServedSite {
    /// The values that end the written file names: the site fires for a class one of them
    /// carries.
    pub name_ends: Vec<u32>,
    /// Ids of the served roots and path rules the written paths rest on, sorted.
    pub rules: Vec<String>,
    /// Every root the paths lie under is served only in some deployments.
    pub heuristic: bool,
}

/// Counts of the served-path stage, for the coverage ledger.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ServedStats {
    /// Sites and roots whose path evaluation ran out of steps.
    pub budget_cuts: u64,
    /// Served roots left out past [`MAX_ROOTS`].
    pub roots_dropped: u64,
}

/// The values a directory reference names at a call: the argument, or a field of an options
/// object passed there.
fn directory_nodes(
    ev: &PathEval<'_, '_, '_>,
    call: &hunterkai_ir::Call,
    g: u32,
    arg: &ArgRef,
    field: Option<&str>,
) -> Vec<u32> {
    let prog = ev.env.prog;
    let mut nodes: Vec<u32> = args_for_ref(call, arg)
        .into_iter()
        .filter_map(|v| prog.node(g, v))
        .collect();
    if let ArgRef::Name(n) = arg
        && nodes.is_empty()
        && field.is_none()
    {
        // An options object: `serve({ root: dir })`.
        for a in &call.args {
            if let Some(an) = prog.node(g, a.value)
                && let Some(es) = entries_named(ev.env, ev.t, ev.facts, an, n)
            {
                nodes.extend(es);
            }
        }
    }
    if let Some(f) = field {
        nodes = nodes
            .into_iter()
            .flat_map(|n| entries_named(ev.env, ev.t, ev.facts, n, f).unwrap_or_default())
            .collect();
    }
    nodes.sort_unstable();
    nodes.dedup();
    nodes
}

/// A value that is `None`, `null` or `undefined`: a directory switched off.
fn is_nothing(ev: &PathEval<'_, '_, '_>, n: u32) -> bool {
    matches!(
        ev.env.prog.value(n).map(|v| &v.kind),
        Some(ValueKind::Const {
            value: Const::Null | Const::Undefined
        })
    )
}

/// A path whose base and segments are all known text: a served root.
fn literal_root(p: SymPath) -> Option<SymPath> {
    p.segs
        .iter()
        .all(|s| SymPath::literal(s).is_some())
        .then_some(p)
}

/// Sort the roots, non-heuristic ones first, then by rule id and path, and keep the first
/// [`MAX_ROOTS`] distinct ones. The others go into `left_out`, each as a hash of its rule and
/// path: a directory left out may be served again later in the scan, and is still one.
fn keep_first_roots(out: &mut Vec<Root<'_>>, left_out: &mut FxHashSet<u64>) {
    out.sort_by(|a, b| {
        (a.rule.heuristic, &a.rule.id, &a.path).cmp(&(b.rule.heuristic, &b.rule.id, &b.path))
    });
    out.dedup_by(|a, b| a.rule.id == b.rule.id && a.path == b.path);
    left_out.extend(out.iter().skip(MAX_ROOTS).map(|r| {
        let mut hash = DefaultHasher::new();
        (&r.rule.id, &r.path).hash(&mut hash);
        hash.finish()
    }));
    out.truncate(MAX_ROOTS);
}

/// Every served root of the scan: non-heuristic ones first, then by rule id and path.
pub(crate) fn served_roots<'s>(
    ev: &mut PathEval<'_, 's, '_>,
    stats: &mut ServedStats,
) -> Vec<Root<'s>> {
    let env = ev.env;
    let prog = env.prog;
    let mut out: Vec<Root<'s>> = Vec::new();
    let mut left_out: FxHashSet<u64> = FxHashSet::default();
    for gc in 0..prog.n_calls() {
        let g = prog.call_fn[gc as usize];
        let Some(fam) = prog.family_of_fn(g) else {
            continue;
        };
        let Some(info) = ev.calls.get(gc as usize) else {
            continue;
        };
        let mut rules: Vec<&'s ServedRootRule> = Vec::new();
        for &p in &info.callee_paths {
            for r in env.specs.served_root_calls(fam, ev.t.paths.get(p)) {
                if !rules.iter().any(|x| x.id == r.id) {
                    rules.push(r);
                }
            }
        }
        if rules.is_empty() {
            continue;
        }
        let call = prog.call(gc);
        let Some(anchor) = prog.node(g, call.result) else {
            continue;
        };
        for rule in rules {
            ev.reset();
            let arg = rule.arg.clone().unwrap_or(ArgRef::Pos(0));
            let nodes = directory_nodes(ev, call, g, &arg, None);
            let mut paths: Vec<SymPath> = Vec::new();
            if nodes.is_empty() {
                if let Some(d) = &rule.default
                    && let Some(p) = ev
                        .base_path(rule.relative_to, anchor)
                        .and_then(|b| ev.kept(b.try_push_literal_path(d)))
                {
                    paths.push(p);
                }
            } else {
                for n in nodes {
                    if is_nothing(ev, n) {
                        continue;
                    }
                    for p in ev.paths(n) {
                        // A relative directory resolves where the rule says.
                        let p = match (&p.base, rule.relative_to) {
                            (Base::WorkingDirectory, PathBaseKind::ModuleDirectory) => {
                                match ev.base_path(PathBaseKind::ModuleDirectory, anchor) {
                                    Some(b) => ev.kept(b.join(&p)),
                                    None => continue,
                                }
                            }
                            _ => Some(p),
                        };
                        paths.extend(p);
                    }
                }
            }
            if ev.exhausted {
                stats.budget_cuts += 1;
                ev.exhausted = false;
            }
            for p in paths.into_iter().filter_map(literal_root) {
                out.push(Root {
                    rule,
                    path: p.with_rule(&rule.id),
                });
            }
            // A root may hold as much text as one string: the roots past the bound are not
            // all kept until the end.
            if out.len() > 2 * MAX_ROOTS {
                keep_first_roots(&mut out, &mut left_out);
            }
        }
    }
    for fam in [
        hunterkai_core::LangFamily::Python,
        hunterkai_core::LangFamily::Js,
    ] {
        for rule in env.specs.served_root_directories(fam) {
            let Some(dir) = &rule.directory else {
                continue;
            };
            if rule.relative_to != PathBaseKind::WorkingDirectory
                || !rule.when_imported.iter().any(|m| prog.imports(m))
            {
                continue;
            }
            if let Some(p) = SymPath::new(Base::WorkingDirectory).push_literal_path(dir) {
                out.push(Root {
                    rule,
                    path: p.with_rule(&rule.id),
                });
            }
        }
    }
    keep_first_roots(&mut out, &mut left_out);
    stats.roots_dropped += left_out.len() as u64;
    out
}

/// The served-root rule a `Served` base names.
fn value_root<'s>(ev: &PathEval<'_, 's, '_>, id: &str) -> Option<&'s ServedRootRule> {
    ev.env
        .specs
        .packs()
        .iter()
        .flat_map(|p| p.served_roots.iter())
        .find(|r| r.id == id)
}

/// The root a path lies under, with segments after it: the first in the roots' order (a
/// non-heuristic root first), or the value rule its base names.
fn root_of<'s>(
    ev: &PathEval<'_, 's, '_>,
    roots: &[Root<'s>],
    p: &SymPath,
) -> Option<&'s ServedRootRule> {
    if let Base::Served(id) = &p.base {
        return value_root(ev, id).filter(|_| !p.segs.is_empty());
    }
    roots
        .iter()
        .find(|r| {
            r.path.base == p.base
                && r.path.segs.len() < p.segs.len()
                && r.path.segs.iter().zip(&p.segs).all(|(a, b)| {
                    SymPath::literal(a).is_some() && SymPath::literal(a) == SymPath::literal(b)
                })
        })
        .map(|r| r.rule)
}

/// The paths a sink site writes: its dangerous arguments, or, for a sink handed only the file
/// name, the directory of the registration that typed its callee followed by that name.
fn site_paths(
    ev: &mut PathEval<'_, '_, '_>,
    site: &SinkSite<'_>,
    write: &ServedWrite,
    registrations: &FxHashMap<u32, Vec<u32>>,
) -> Vec<SymPath> {
    let prog = ev.env.prog;
    let mut out: Vec<SymPath> = Vec::new();
    let Some(dir) = &write.directory else {
        for &d in &site.dangerous {
            out.extend(ev.paths(d));
        }
        return out;
    };
    let SiteRef::Call(gc) = site.site else {
        return out;
    };
    let call = prog.call(gc);
    let Some(callee) = prog.node(site.func, call.callee) else {
        return out;
    };
    let mut callees = vec![callee];
    if let Some(r) = ev.st.res.get(&callee) {
        callees.extend(r.nodes.iter().copied());
    }
    let mut regs: Vec<u32> = callees
        .iter()
        .filter_map(|c| registrations.get(c))
        .flatten()
        .copied()
        .collect();
    regs.sort_unstable();
    regs.dedup();
    for reg in regs {
        let rg = prog.call_fn[reg as usize];
        let rcall = prog.call(reg);
        for n in directory_nodes(ev, rcall, rg, &dir.arg, dir.field.as_deref()) {
            let mut bases = ev.paths(n);
            // A directory given as a function hands the directory to its callback.
            if bases.is_empty()
                && let Some(cb) = write.directory_callback
            {
                for r in ev.callback_results(n, cb) {
                    bases.extend(ev.paths(r));
                }
            }
            for base in bases {
                for &d in &site.dangerous {
                    let items = ev.text_items(d);
                    out.extend(ev.kept(base.clone().push_text(&items)));
                }
            }
        }
    }
    out
}

/// Keep the upload sink sites whose paths lie under a served root, recording what they write;
/// drop the others. Sites of other atoms are kept as they are.
pub(crate) fn attach_served_sites<'s>(
    ev: &mut PathEval<'_, 's, '_>,
    roots: &[Root<'s>],
    registrations: &FxHashMap<u32, Vec<u32>>,
    sites: &mut Vec<SinkSite<'s>>,
    stats: &mut ServedStats,
) {
    sites.retain_mut(|site| {
        let Some(write) = &site.atom.served else {
            return true;
        };
        ev.reset();
        let paths = site_paths(ev, site, write, registrations);
        if ev.exhausted {
            stats.budget_cuts += 1;
            ev.exhausted = false;
        }
        let mut served = ServedSite::default();
        let mut strong = false;
        for p in &paths {
            let Some(rule) = root_of(ev, roots, p) else {
                continue;
            };
            let Some(Piece::Val(end)) = p.segs.last().and_then(|s| s.last()) else {
                continue;
            };
            strong |= !rule.heuristic;
            served.name_ends.push(*end);
            served.rules.push(rule.id.clone());
            served.rules.extend(p.rules.iter().cloned());
        }
        if served.name_ends.is_empty() {
            return false;
        }
        served.name_ends.sort_unstable();
        served.name_ends.dedup();
        served.rules.sort();
        served.rules.dedup();
        served.heuristic = !strong;
        site.served = Some(served);
        true
    });
}
