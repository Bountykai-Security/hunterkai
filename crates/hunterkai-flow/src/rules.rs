//! Callback, decorator and class-method rules: they type the parameters of handler functions,
//! mark parameters as sources and record route facts.
//!
//! * A **callback rule** matches a registration call by its callee path
//!   (`express.Application.get`); the functions passed in its callback arguments are handlers.
//! * A **decorator rule** matches a decorator by its callee path (`flask.Flask.route`) or, for a
//!   decorator without call syntax, by its own path.
//! * A **class-method rule** matches classes of the scan by the external API paths they inherit
//!   from (`django.views.View`) and applies to their methods with the listed names.
//! * A **file-export rule** matches a module by the place of its file (`app/**/page.tsx`) and
//!   applies to the functions the module exports under the listed names.

use hunterkai_core::record::AtomRole;
use hunterkai_core::record::{AtomUse, Location};
use hunterkai_core::{AtomOrigin, ClassMask, VulnClass};
use hunterkai_ir::{Const, ParamKind, ValueKind};
use hunterkai_specs::pattern::PathPattern;
use hunterkai_specs::{ArgCondition, ArgRef, ParamSpec, SourceLabel};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::bind::Static;
use crate::facts::{Ent, Facts, NodeFacts};
use crate::paths::PathId;
use crate::resolve::{Env, Tables};
use crate::result::RouteFact;
use crate::texts::{Holds, names_path};

/// A parameter a rule marked as a source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParamSourceFact {
    pub node: u32,
    pub rule: String,
    pub role: AtomRole,
    pub label: SourceLabel,
    /// Parameter position as written.
    pub index: u32,
    /// The classes it starts findings of (a [`ClassMask`]).
    pub classes: u64,
    /// What the value is (see `texts`).
    pub holds: Holds,
}

/// Every flow class but those a rule excepts.
fn classes_but(except: &[VulnClass]) -> u64 {
    ClassMask::all_flow().0 & !ClassMask::of(except).0
}

/// What the rules found in one binding round.
#[derive(Default)]
pub(crate) struct RulesOut {
    /// Param node -> facts given by rules.
    pub typed: FxHashMap<u32, Facts>,
    /// Param node -> rules that typed it or marked it as a source.
    pub typed_by: FxHashMap<u32, Vec<AtomUse>>,
    pub param_sources: Vec<ParamSourceFact>,
    /// Functions whose parameters a rule typed (naming heuristics skip them).
    pub typed_fns: FxHashSet<u32>,
    pub routes: Vec<RouteFact>,
    /// Param node -> the registration calls whose callback rule gave it a type, sorted.
    pub registrations: FxHashMap<u32, Vec<u32>>,
}

impl RulesOut {
    /// Record that `id` (and the type rules behind the path it matched) typed or marked a
    /// parameter node.
    fn note_use(&mut self, node: u32, id: &str, role: AtomRole, types: &[String]) {
        let v = self.typed_by.entry(node).or_default();
        let uses = std::iter::once(AtomUse {
            id: id.to_string(),
            role,
            origin: AtomOrigin::Builtin,
            provenance: None,
        })
        .chain(types.iter().map(|t| AtomUse {
            id: t.clone(),
            role: AtomRole::Type,
            origin: AtomOrigin::Builtin,
            provenance: None,
        }));
        for u in uses {
            if !v.contains(&u) {
                v.push(u);
            }
        }
    }
}

/// Rules matching any of `paths`, each with the first path it matched, sorted by rule id.
pub(crate) fn matching_rules<'s, R>(
    t: &Tables,
    paths: &[PathId],
    lookup: impl Fn(&str) -> Vec<&'s R>,
    id: impl Fn(&R) -> &str,
) -> Vec<(&'s R, PathId)> {
    let mut out: Vec<(&'s R, PathId)> = Vec::new();
    for &p in paths {
        for r in lookup(t.paths.get(p)) {
            if !out.iter().any(|(x, _)| id(x) == id(r)) {
                out.push((r, p));
            }
        }
    }
    out.sort_by(|a, b| id(a.0).cmp(id(b.0)));
    out
}

/// Positional (non-keyword, non-spread) argument `i` of a call.
pub(crate) fn positional_arg(call: &hunterkai_ir::Call, i: u32) -> Option<u32> {
    call.args
        .iter()
        .filter(|a| a.keyword.is_none() && a.spread.is_none())
        .nth(i as usize)
        .map(|a| a.value)
}

/// Argument value ids a rule's argument reference names (positions, keywords, `*`).
pub(crate) fn args_for_ref(call: &hunterkai_ir::Call, r: &ArgRef) -> Vec<u32> {
    match r {
        ArgRef::Pos(i) => positional_arg(call, *i).into_iter().collect(),
        ArgRef::Name(n) if n == "*" => call.args.iter().map(|a| a.value).collect(),
        ArgRef::Name(n) if n == "receiver" => call.receiver.into_iter().collect(),
        ArgRef::Name(n) => call
            .args
            .iter()
            .filter(|a| a.keyword.as_deref() == Some(n.as_str()))
            .map(|a| a.value)
            .collect(),
    }
}

/// The string constant a value holds, looking through phi and select inputs that all agree.
pub(crate) fn const_str_of(env: &Env<'_, '_>, node: u32) -> Option<String> {
    let prog = env.prog;
    let v = prog.value(node)?;
    match &v.kind {
        ValueKind::Const {
            value: Const::Str(s),
        } => Some(s.to_string()),
        _ => None,
    }
}

pub(crate) fn apply_rules(
    env: &Env<'_, '_>,
    t: &mut Tables,
    st: &Static,
    facts: &NodeFacts,
) -> RulesOut {
    let mut out = RulesOut::default();
    callback_rules(env, t, st, facts, &mut out);
    decorator_rules(env, t, st, facts, &mut out);
    param_decorator_rules(env, t, facts, &mut out);
    class_method_rules(env, t, st, &mut out);
    file_export_rules(env, t, facts, &mut out);
    out.routes.sort_by(|a, b| {
        (&a.location.path, a.location.span, &a.rule, &a.handler).cmp(&(
            &b.location.path,
            b.location.span,
            &b.rule,
            &b.handler,
        ))
    });
    out.routes.dedup();
    out.param_sources
        .sort_by(|a, b| (a.node, &a.rule).cmp(&(b.node, &b.rule)));
    out.param_sources.dedup();
    out
}

fn facts_of(facts: &NodeFacts, n: u32) -> &Facts {
    static EMPTY: std::sync::OnceLock<Facts> = std::sync::OnceLock::new();
    facts
        .get(n as usize)
        .unwrap_or_else(|| EMPTY.get_or_init(Facts::default))
}

/// Functions a callback argument may hold: function values, or arrays of them.
pub(crate) fn callback_funcs(env: &Env<'_, '_>, facts: &NodeFacts, node: u32) -> Vec<u32> {
    let prog = env.prog;
    let mut out: Vec<u32> = Vec::new();
    let push_from = |n: u32, out: &mut Vec<u32>| {
        for e in &facts_of(facts, n).ents {
            if let Ent::Func(f) = e
                && !out.contains(f)
            {
                out.push(*f);
            }
        }
    };
    push_from(node, &mut out);
    if let Some(ValueKind::Container { entries, .. }) = prog.value(node).map(|v| &v.kind) {
        let g = prog.value_fn[node as usize];
        for e in entries {
            if let Some(en) = prog.node(g, e.value) {
                push_from(en, &mut out);
            }
        }
    }
    out.sort_unstable();
    out
}

/// One rule applied to one function: its id, its role and the type rules behind the path it
/// matched.
struct Applied<'a> {
    rule: &'a str,
    role: AtomRole,
    types: &'a [String],
}

fn apply_param_specs(
    env: &Env<'_, '_>,
    t: &mut Tables,
    f: u32,
    specs: &[ParamSpec],
    a: &Applied<'_>,
    out: &mut RulesOut,
) {
    let prog = env.prog;
    let func = prog.func(f);
    let fam = prog.family_of_fn(f);
    let cap = env.cap();
    out.typed_fns.insert(f);
    for ps in specs {
        let Some(p) = func.params.iter().find(|p| p.index == ps.index) else {
            continue;
        };
        let Some(pn) = prog.node(f, p.value) else {
            continue;
        };
        if let Some(tp) = &ps.type_path {
            let id = t.paths.intern(tp);
            let id = match fam {
                Some(fm) => t.paths.canonical(env.specs, fm, id),
                None => id,
            };
            out.typed.entry(pn).or_default().add_path(id, cap);
            out.note_use(pn, a.rule, a.role, a.types);
        }
        if let Some(label) = ps.source {
            out.param_sources.push(ParamSourceFact {
                node: pn,
                rule: a.rule.to_string(),
                role: a.role,
                label,
                index: p.index,
                classes: classes_but(&[]),
                holds: Holds::of(ps.text, false),
            });
            out.note_use(pn, a.rule, a.role, a.types);
        }
    }
}

fn location(env: &Env<'_, '_>, g: u32, span: hunterkai_core::Span) -> Location {
    let prog = env.prog;
    Location {
        path: prog.module(prog.fn_module(g)).path.clone(),
        span,
        symbol: Some(prog.qualname(g)),
        snippet: None,
    }
}

/// True when a rule's condition provably holds at a registration call: the argument it
/// names is the literal it `equals` (`addEventListener("message", handler)`), directly, through
/// branches that agree or through a module-level constant, or the call gives none and the rule asks
/// for that. Anything else does not hold.
pub(crate) fn condition_holds(
    env: &Env<'_, '_>,
    t: &Tables,
    st: &Static,
    call: &hunterkai_ir::Call,
    g: u32,
    c: &ArgCondition,
) -> bool {
    let Some(r) = &c.arg else {
        return false;
    };
    let Some(lit) = &c.equals else {
        let is_spread = |a: &hunterkai_ir::Arg| a.spread.is_some();
        return c.absent == Some(true)
            && args_for_ref(call, r).is_empty()
            && !call.args.iter().any(is_spread);
    };
    let prog = env.prog;
    let nodes: Vec<u32> = args_for_ref(call, r)
        .into_iter()
        .filter_map(|v| prog.node(g, v))
        .collect();
    !nodes.is_empty()
        && nodes.iter().all(|&n| {
            crate::sinks::needed_const_of(env, t, st, n)
                .is_some_and(|k| crate::sinks::literal_eq(k, lit, c.ignore_case))
        })
}

fn callback_rules(
    env: &Env<'_, '_>,
    t: &mut Tables,
    st: &Static,
    facts: &NodeFacts,
    out: &mut RulesOut,
) {
    let prog = env.prog;
    for gc in 0..prog.n_calls() {
        let g = prog.call_fn[gc as usize];
        let Some(fam) = prog.family_of_fn(g) else {
            continue;
        };
        let call = prog.call(gc);
        let Some(ce) = prog.node(g, call.callee) else {
            continue;
        };
        let rules = matching_rules(
            t,
            &facts_of(facts, ce).paths,
            |p| env.specs.callbacks(fam, p),
            |r: &hunterkai_specs::CallbackRule| r.id.as_str(),
        );
        for (rule, path) in rules {
            if !rule
                .when
                .iter()
                .all(|c| condition_holds(env, t, st, call, g, c))
            {
                continue;
            }
            let types = t.paths.type_rules_behind(env.hits, path);
            let applied = Applied {
                rule: &rule.id,
                role: AtomRole::Callback,
                types: &types,
            };
            let mut cb_args: Vec<u32> = Vec::new();
            for r in &rule.callbacks {
                cb_args.extend(args_for_ref(call, r));
            }
            if let Some(from) = rule.callbacks_from {
                let n = call
                    .args
                    .iter()
                    .filter(|a| a.keyword.is_none() && a.spread.is_none())
                    .count() as u32;
                for i in from..n {
                    cb_args.extend(positional_arg(call, i));
                }
            }
            let route = rule
                .route_arg
                .as_ref()
                .and_then(|r| args_for_ref(call, r).first().copied())
                .and_then(|v| prog.node(g, v))
                .and_then(|n| const_str_of(env, n));
            let mut cb_nodes: Vec<u32> = cb_args.iter().filter_map(|&a| prog.node(g, a)).collect();
            cb_nodes.extend(option_callbacks(env, t, facts, call, g, &rule.callbacks));
            for an in cb_nodes {
                for f in callback_funcs(env, facts, an) {
                    apply_param_specs(env, t, f, &rule.params, &applied, out);
                    note_registration(env, f, &rule.params, gc, out);
                    if rule.route_arg.is_some() {
                        out.routes.push(RouteFact {
                            rule: rule.id.clone(),
                            location: location(env, g, call.span),
                            handler: prog.qualname(f),
                            route: route.clone(),
                        });
                    }
                }
            }
        }
    }
}

/// Callbacks a rule names by an options-object field rather than an argument: for a name with
/// no keyword argument of that name, the entries with that key of the object literals passed
/// (`diskStorage({ filename: (req, file, cb) => ... })`).
fn option_callbacks(
    env: &Env<'_, '_>,
    t: &Tables,
    facts: &NodeFacts,
    call: &hunterkai_ir::Call,
    g: u32,
    refs: &[ArgRef],
) -> Vec<u32> {
    let prog = env.prog;
    let mut out: Vec<u32> = Vec::new();
    for r in refs {
        let ArgRef::Name(name) = r else { continue };
        if matches!(name.as_str(), "receiver" | "*" | "**") || !args_for_ref(call, r).is_empty() {
            continue;
        }
        for a in &call.args {
            if a.keyword.is_some() {
                continue;
            }
            if let Some(an) = prog.node(g, a.value)
                && let Some(entries) = crate::sinks::entries_named(env, t, facts, an, name)
            {
                out.extend(entries);
            }
        }
    }
    out
}

/// Record the registration call behind each parameter a callback rule gave a type, so a sink
/// on a typed callback parameter (`cb(null, name)`) can read the registration's arguments.
fn note_registration(env: &Env<'_, '_>, f: u32, specs: &[ParamSpec], gc: u32, out: &mut RulesOut) {
    let prog = env.prog;
    let func = prog.func(f);
    for ps in specs.iter().filter(|ps| ps.type_path.is_some()) {
        let Some(p) = func.params.iter().find(|p| p.index == ps.index) else {
            continue;
        };
        let Some(pn) = prog.node(f, p.value) else {
            continue;
        };
        let regs = out.registrations.entry(pn).or_default();
        if let Err(i) = regs.binary_search(&gc) {
            regs.insert(i, gc);
        }
    }
}

fn decorator_rules(
    env: &Env<'_, '_>,
    t: &mut Tables,
    st: &Static,
    facts: &NodeFacts,
    out: &mut RulesOut,
) {
    let prog = env.prog;
    let cap = env.cap();
    for f in 0..prog.fns.len() as u32 {
        let func = prog.func(f);
        if func.decorators.is_empty() {
            continue;
        }
        let m = prog.fn_module(f);
        let Some(fam) = prog.fam[m as usize] else {
            continue;
        };
        let Some(parent) = func.parent.and_then(|p| prog.gfn(m, p)) else {
            continue;
        };
        for d in &func.decorators {
            let pfunc = prog.func(parent);
            let mut nodes: Vec<u32> = Vec::new();
            nodes.extend(prog.node(parent, d.value));
            let dcall = d.call.and_then(|c| pfunc.call(c));
            if let Some(c) = dcall {
                nodes.extend(prog.node(parent, c.callee));
            }
            let mut paths: Vec<PathId> = Vec::new();
            for n in nodes {
                paths.extend(facts_of(facts, n).paths.iter().copied());
            }
            let rules = matching_rules(
                t,
                &paths,
                |p| env.specs.decorators(fam, p),
                |r: &hunterkai_specs::DecoratorRule| r.id.as_str(),
            );
            for (rule, path) in rules {
                let types = t.paths.type_rules_behind(env.hits, path);
                let applied = Applied {
                    rule: &rule.id,
                    role: AtomRole::Decorator,
                    types: &types,
                };
                out.typed_fns.insert(f);
                apply_param_specs(env, t, f, &rule.params, &applied, out);
                if let Some(label) = rule.all_params {
                    let except_default: Vec<PathPattern> = rule
                        .except_default
                        .iter()
                        .filter_map(|p| PathPattern::parse(p).ok())
                        .collect();
                    let except_type: Vec<PathPattern> = rule
                        .except_type
                        .iter()
                        .filter_map(|p| PathPattern::parse(p).ok())
                        .collect();
                    let except_classes: Vec<(PathPattern, &[VulnClass])> = rule
                        .except_classes
                        .iter()
                        .filter_map(|(p, cs)| Some((PathPattern::parse(p).ok()?, cs.as_slice())))
                        .collect();
                    for p in &func.params {
                        if matches!(p.kind, ParamKind::Receiver) {
                            continue;
                        }
                        let Some(pn) = prog.node(f, p.value) else {
                            continue;
                        };
                        // `db: Annotated[Session, Depends(get_db)]` declares what
                        // `db: Session = Depends(get_db)` declares.
                        let default = prog.param_default_node(f, p);
                        let default =
                            default.map_or(&[][..], |dn| facts_of(facts, dn).paths.as_slice());
                        let metadata = st.ann_meta.get(&pn).map_or(&[][..], Vec::as_slice);
                        let declared_as = |pt: &PathPattern| {
                            let paths = default.iter().chain(metadata);
                            paths.into_iter().any(|&dp| pt.matches(t.paths.get(dp)))
                        };
                        let default_excluded = except_default.iter().any(declared_as);
                        let type_excluded = st.ann.get(&pn).is_some_and(|af| {
                            af.paths
                                .iter()
                                .any(|&ap| except_type.iter().any(|pt| pt.matches(t.paths.get(ap))))
                        });
                        let checked = rule.except_checked_types
                            && st.ann.get(&pn).is_some_and(|af| {
                                crate::checked_types::is_checked_type(
                                    env, t, &st.h, fam, af, metadata,
                                )
                            });
                        if default_excluded || type_excluded || checked {
                            continue;
                        }
                        let declared_text = rule.except_checked_types
                            && st.ann.get(&pn).is_some_and(|af| {
                                crate::checked_types::is_text_type(env, t, fam, af, metadata)
                            });
                        let excepted = except_classes.iter().filter(|(pt, _)| declared_as(pt));
                        let classes =
                            excepted.fold(classes_but(&[]), |mask, (_, cs)| mask & classes_but(cs));
                        out.param_sources.push(ParamSourceFact {
                            node: pn,
                            rule: rule.id.clone(),
                            role: AtomRole::Decorator,
                            label,
                            index: p.index,
                            classes,
                            holds: Holds::of(rule.all_texts || declared_text, false),
                        });
                        out.note_use(pn, &rule.id, AtomRole::Decorator, &types);
                    }
                }
                if !rule.annotation_types.is_empty() {
                    for p in &func.params {
                        let Some(pn) = prog.node(f, p.value) else {
                            continue;
                        };
                        let Some(af) = st.ann.get(&pn) else { continue };
                        for &ap in &af.paths {
                            let key = t.paths.get(ap).to_string();
                            if let Some(ty) = rule.annotation_types.get(&key) {
                                let id = t.paths.intern(ty);
                                let id = t.paths.canonical(env.specs, fam, id);
                                out.typed.entry(pn).or_default().add_path(id, cap);
                                out.note_use(pn, &rule.id, AtomRole::Decorator, &types);
                            }
                        }
                    }
                }
                if let Some(r) = &rule.route_arg {
                    let route = dcall
                        .and_then(|c| args_for_ref(c, r).first().copied())
                        .and_then(|v| prog.node(parent, v))
                        .and_then(|n| const_str_of(env, n));
                    out.routes.push(RouteFact {
                        rule: rule.id.clone(),
                        location: location(env, parent, d.span),
                        handler: prog.qualname(f),
                        route,
                    });
                }
            }
        }
    }
}

/// Decorators of single parameters (`find(@Query("q") q: string)`): a matching rule makes the
/// decorated parameter a source or gives it a type. Decorators are values of the function's
/// parent, like function decorators.
fn param_decorator_rules(env: &Env<'_, '_>, t: &mut Tables, facts: &NodeFacts, out: &mut RulesOut) {
    let prog = env.prog;
    let cap = env.cap();
    for f in 0..prog.fns.len() as u32 {
        let func = prog.func(f);
        if func.param_decorators.is_empty() {
            continue;
        }
        let m = prog.fn_module(f);
        let Some(fam) = prog.fam[m as usize] else {
            continue;
        };
        let Some(parent) = func.parent.and_then(|p| prog.gfn(m, p)) else {
            continue;
        };
        let pfunc = prog.func(parent);
        for pd in &func.param_decorators {
            let Some(param) = func.params.get(pd.param as usize) else {
                continue;
            };
            let Some(pn) = prog.node(f, param.value) else {
                continue;
            };
            let d = &pd.decorator;
            let mut nodes: Vec<u32> = Vec::new();
            nodes.extend(prog.node(parent, d.value));
            if let Some(c) = d.call.and_then(|c| pfunc.call(c)) {
                nodes.extend(prog.node(parent, c.callee));
            }
            let mut paths: Vec<PathId> = Vec::new();
            for n in nodes {
                paths.extend(facts_of(facts, n).paths.iter().copied());
            }
            let rules = matching_rules(
                t,
                &paths,
                |p| env.specs.param_decorators(fam, p),
                |r: &hunterkai_specs::ParamDecoratorRule| r.id.as_str(),
            );
            // More than the name of the value (a pipe of the program) may make something else of
            // it before the function gets it.
            let as_sent = d.call.and_then(|c| pfunc.call(c)).is_none_or(|c| {
                c.args.iter().all(|a| {
                    let name = prog.node(parent, a.value);
                    name.is_some_and(|n| const_str_of(env, n).is_some())
                })
            });
            for (rule, path) in rules {
                let types = t.paths.type_rules_behind(env.hits, path);
                out.typed_fns.insert(f);
                if let Some(label) = rule.source {
                    out.param_sources.push(ParamSourceFact {
                        node: pn,
                        rule: rule.id.clone(),
                        role: AtomRole::Decorator,
                        label,
                        index: param.index,
                        classes: classes_but(&rule.except_classes),
                        holds: Holds::of(
                            as_sent && names_path(&rule.texts, t.paths.get(path)),
                            as_sent && names_path(&rule.named_texts, t.paths.get(path)),
                        ),
                    });
                }
                if let Some(ty) = &rule.type_path {
                    let id = t.paths.intern(ty);
                    let id = t.paths.canonical(env.specs, fam, id);
                    out.typed.entry(pn).or_default().add_path(id, cap);
                }
                out.note_use(pn, &rule.id, AtomRole::Decorator, &types);
            }
        }
    }
}

fn class_method_rules(env: &Env<'_, '_>, t: &mut Tables, st: &Static, out: &mut RulesOut) {
    let prog = env.prog;
    for (ci, info) in prog.classes.iter().enumerate() {
        let Some(fam) = prog.fam[info.module as usize] else {
            continue;
        };
        let rules = matching_rules(
            t,
            &st.h.ext[ci].paths,
            |p| env.specs.class_methods(fam, p),
            |r: &hunterkai_specs::ClassMethodRule| r.id.as_str(),
        );
        for (rule, path) in rules {
            let types = t.paths.type_rules_behind(env.hits, path);
            let applied = Applied {
                rule: &rule.id,
                role: AtomRole::Rule,
                types: &types,
            };
            for mname in &rule.methods {
                let Some(nid) = t.names.lookup(mname) else {
                    continue;
                };
                let fs = st.h.methods[ci].get(&nid).cloned().unwrap_or_default();
                for f in fs {
                    apply_param_specs(env, t, f, &rule.params, &applied, out);
                }
            }
        }
    }
}

/// Functions a framework finds by the place of their file and the name they are exported under:
/// the exported function itself, or one that a name or a re-export of the module leads to.
fn file_export_rules(env: &Env<'_, '_>, t: &mut Tables, facts: &NodeFacts, out: &mut RulesOut) {
    let prog = env.prog;
    // Every file at a framework's place asks whether the scan imports the framework: each name
    // is looked for once.
    let mut imported: FxHashMap<&str, bool> = FxHashMap::default();
    for m in 0..prog.mods.len() as u32 {
        let Some(fam) = prog.fam[m as usize] else {
            continue;
        };
        for rule in env.specs.file_exports(fam, &prog.module(m).path) {
            let used = rule.when_imported.iter().any(|x| {
                *imported
                    .entry(x.as_str())
                    .or_insert_with(|| prog.imports(x))
            });
            if !used {
                continue;
            }
            let applied = Applied {
                rule: &rule.id,
                role: AtomRole::Rule,
                types: &[],
            };
            for name in &rule.exports {
                let exported = t.resolve_member(env, m, name, 0);
                let held = exported.nodes.iter().map(|&n| facts_of(facts, n));
                let mut functions: Vec<u32> = held
                    .chain([&exported.facts])
                    .flat_map(|f| &f.ents)
                    .filter_map(|e| match e {
                        Ent::Func(f) => Some(*f),
                        _ => None,
                    })
                    .collect();
                functions.sort_unstable();
                functions.dedup();
                for f in functions {
                    apply_param_specs(env, t, f, &rule.params, &applied, out);
                }
            }
        }
    }
}

/// Merge annotation types with rule types: a rule's type replaces the annotation's.
pub(crate) fn merged_typings(st: &Static, rules: &RulesOut) -> FxHashMap<u32, Facts> {
    let mut typed = st.ann.clone();
    for (n, f) in &rules.typed {
        typed.insert(*n, f.clone());
    }
    typed
}

/// Stable comparison key of a typing map (for detecting a fixpoint between rounds).
pub(crate) fn typing_key(typed: &FxHashMap<u32, Facts>) -> Vec<(u32, Vec<u32>, Vec<Ent>)> {
    let mut v: Vec<(u32, Vec<u32>, Vec<Ent>)> = typed
        .iter()
        .map(|(n, f)| (*n, f.paths.to_vec(), f.ents.to_vec()))
        .collect();
    v.sort_unstable();
    v
}
