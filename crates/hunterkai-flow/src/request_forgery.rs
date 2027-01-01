//! Cross-site request forgery review pointers.
//!
//! A browser attaches a site's cookies to every request sent to it, also to a form another site
//! submits. A route that changes state and trusts the cookie session can then be triggered from
//! anywhere, unless something tells the requests apart: a CSRF token the other site cannot
//! read, a check of the Origin header, or a SameSite attribute on the session cookie. When the
//! scan shows a cookie-authenticated, state-changing route and none of these controls, this
//! module reports an [`AssistPointer`]: a review pointer, never a vulnerability claim, because
//! the controls may also live where the scan cannot see them (a proxy, a gateway, a front end
//! that sends a custom header the server checks in code HunterKai does not model).
//!
//! Every piece of knowledge is spec data ([`hunterkai_specs::CsrfRule`]), per language family:
//!
//! * **Session**: calls that set up the cookie session, and where the cookie's SameSite
//!   attribute is set (`cookieSession({ sameSite })`, `session({ cookie: { sameSite } })`).
//!   Without such a call in the application the cookie's configuration is not visible: no
//!   pointer.
//! * **SessionRead**: values whose read in a route's handler shows the route trusts the session
//!   (`req.session`, `flask.session`).
//! * **Protection**: calls that install CSRF token checking, under the conditions their rule
//!   names on the call's options (`lusca(options)` only with `csrf` among them; a condition
//!   that cannot be decided holds). Any one in the application means protection is configured;
//!   when it is switched off, the misuse rules report that.
//! * **OriginRead**: reads of the Origin header anywhere in the application; the header's name
//!   as a string constant (`req.get("Origin")`) counts too.
//! * **StateChangingRoute** and **MethodsRoute**: registrations of POST, PUT, PATCH and DELETE
//!   routes, by call or decorator, or with a list of methods holding one other than GET, HEAD
//!   and OPTIONS.
//! * **SameSiteSetting**: setting names that configure the session cookie's SameSite
//!   attribute (`SESSION_COOKIE_SAMESITE`); a mention anywhere in the application counts as
//!   configured.
//!
//! **Applications.** A scan may hold several applications (a monorepo, a directory of
//! examples), and one application's controls say nothing about another's routes. An
//! application is a weakly connected part of the import graph: the modules one import
//! connects, directly or through others, in either direction (an entry module and the routers,
//! middleware and helpers it imports). Sessions, controls and routes count only within their
//! application. One exception keeps the silence a settings module loaded by name deserves
//! (`app.config.from_object("config.Settings")`, which no import edge shows): a SameSite
//! setting named in a part of the scan that sets up no session counts for every application
//! of its family.
//!
//! The decision leans towards silence: a SameSite option HunterKai cannot see (options passed
//! in a variable it cannot follow), a protection call or an Origin read anywhere in the
//! application ends its pointers. Only a session read in a function the route registers
//! directly counts; a read in a helper the handler calls does not.
//!
//! **Cost.** Each path is matched against the rules once per family, and the rules it matches
//! are remembered by path id; a family whose functions call no session rule has no pointer and
//! is not searched further. Once an application is known to configure a control, its remaining
//! functions are not searched for another one.

use hunterkai_core::record::{AtomRole, AtomUse, Location};
use hunterkai_core::{AtomOrigin, LangFamily, VulnClass};
use hunterkai_ir::{Const, ContainerKind, StoreTarget, ValueKind};
use hunterkai_specs::pattern::PathPattern;
use hunterkai_specs::{ArgCondition, ArgRef, CsrfRule, CsrfRuleKind};

use smallvec::SmallVec;
use std::collections::BTreeMap;

use crate::bind::Static;
use crate::bounds::Bound;
use crate::calls::CallInfo;
use crate::facts::NodeFacts;
use crate::imports::program_imports;
use crate::paths::{PathId, PathMemo, PathTable};
use crate::reach::weak_parts;
use crate::resolve::{Env, Tables};
use crate::result::AssistPointer;
use crate::rules::{args_for_ref, callback_funcs};
use crate::sinks::{entries_named, literal_eq, needed_const_of};

/// The kind of the CSRF pointers ([`AssistPointer::kind`]).
pub const CSRF_POINTER: &str = "csrf-unprotected-route";

/// Most pointers reported for one scan.
const MAX_POINTERS: usize = 256;

/// Methods that never change state.
const SAFE_METHODS: [&str; 3] = ["GET", "HEAD", "OPTIONS"];

/// One rule with its compiled patterns.
struct Compiled<'s> {
    rule: &'s CsrfRule,
    patterns: Vec<PathPattern>,
}

impl Compiled<'_> {
    fn matches(&self, path: &str) -> bool {
        self.patterns.iter().any(|p| p.matches(path))
    }
}

/// The rules of one family, with the rules each path matches remembered by path id.
struct Rules<'s> {
    fam: LangFamily,
    of: Vec<Compiled<'s>>,
    /// The names the SameSite-setting rules list, in rule order.
    setting_names: Vec<String>,
    /// Per path: the positions in `of` of the rules it matches, in rule order.
    matching: PathMemo<u32>,
}

/// The positions of the rules matching a path, in rule order.
fn rules_matching(of: &[Compiled<'_>], path: &str) -> Vec<u32> {
    (0..of.len() as u32)
        .filter(|&i| of.get(i as usize).is_some_and(|c| c.matches(path)))
        .collect()
}

impl<'s> Rules<'s> {
    fn new(fam: LangFamily, rules: &'s [CsrfRule]) -> Rules<'s> {
        let of = rules
            .iter()
            .map(|rule| Compiled {
                rule,
                patterns: if rule.kind == CsrfRuleKind::SameSiteSetting {
                    Vec::new()
                } else {
                    rule.paths
                        .to_vec()
                        .iter()
                        .filter_map(|p| PathPattern::parse(p).ok())
                        .collect()
                },
            })
            .collect();
        let setting_names = rules
            .iter()
            .filter(|r| r.kind == CsrfRuleKind::SameSiteSetting)
            .flat_map(|r| r.paths.to_vec())
            .collect();
        Rules {
            fam,
            of,
            setting_names,
            matching: PathMemo::new(),
        }
    }

    /// The positions of the rules of a kind matching any of these paths, in rule order and
    /// without repeats, each path matched once per scan.
    fn matched(
        &mut self,
        table: &PathTable,
        kind: CsrfRuleKind,
        paths: &[PathId],
    ) -> SmallVec<[u32; 2]> {
        let mut hits: SmallVec<[u32; 2]> = SmallVec::new();
        for &p in paths {
            let of = &self.of;
            let found = self
                .matching
                .get(table, self.fam, p, |text| rules_matching(of, text));
            hits.extend(
                found
                    .iter()
                    .copied()
                    .filter(|&i| of.get(i as usize).is_some_and(|c| c.rule.kind == kind)),
            );
        }
        hits.sort_unstable();
        hits.dedup();
        hits
    }

    /// The rule at a position of `of`.
    fn rule(&self, i: u32) -> Option<&'s CsrfRule> {
        self.of.get(i as usize).map(|c| c.rule)
    }

    /// The first rule of a kind, in rule order, matching any of these paths.
    fn first(
        &mut self,
        table: &PathTable,
        kind: CsrfRuleKind,
        paths: &[PathId],
    ) -> Option<&'s CsrfRule> {
        let first = self.matched(table, kind, paths).first().copied()?;
        self.rule(first)
    }

    /// The rules of a kind matching any of these paths, in rule order.
    fn all(
        &mut self,
        table: &PathTable,
        kind: CsrfRuleKind,
        paths: &[PathId],
    ) -> Vec<&'s CsrfRule> {
        let hits = self.matched(table, kind, paths);
        hits.iter().filter_map(|&i| self.rule(i)).collect()
    }
}

/// The application of each module of the program (by program module index): the weakly
/// connected part of the import graph it lies in (see the module docs). The CSRF pointers and
/// the stored-values stage (which pairs a model's writes and reads within one application)
/// read it. Empty when no family has request-forgery rules or stored-value writes, so a scan
/// without them pays nothing; an empty list puts every module in one application.
pub(crate) fn applications(env: &Env<'_, '_>, t: &mut Tables) -> Vec<u32> {
    let any = [LangFamily::Python, LangFamily::Js]
        .into_iter()
        .any(|f| !env.specs.csrf_rules(f).is_empty() || env.specs.has_stored_writes(f));
    if !any {
        return Vec::new();
    }
    let imports = program_imports(env, t);
    weak_parts(imports.len(), &imports)
}

/// Inputs of the pointer search.
pub(crate) struct Inputs<'e, 's, 'a> {
    pub env: &'e Env<'s, 'a>,
    pub t: &'e Tables,
    pub st: &'e Static,
    pub facts: &'e NodeFacts,
    pub calls: &'e [CallInfo<'s>],
    /// Each module's application ([`applications`]); a module past its end is in one shared
    /// application.
    pub applications: &'e [u32],
}

impl Inputs<'_, '_, '_> {
    fn paths_of_node(&self, n: u32) -> &[PathId] {
        self.facts
            .get(n as usize)
            .map_or(&[], |f| f.paths.as_slice())
    }

    fn callee_paths(&self, gc: u32) -> &[PathId] {
        self.calls
            .get(gc as usize)
            .map_or(&[], |c| c.callee_paths.as_slice())
    }

    /// Global function ids of a family.
    fn functions(&self, fam: LangFamily) -> impl Iterator<Item = u32> + '_ {
        let prog = self.env.prog;
        (0..prog.fns.len() as u32).filter(move |&g| prog.family_of_fn(g) == Some(fam))
    }

    /// The application of a function's module.
    fn application(&self, g: u32) -> u32 {
        let m = self.env.prog.fn_module(g);
        self.applications
            .get(m as usize)
            .copied()
            .unwrap_or(u32::MAX)
    }

    /// Value nodes of a function.
    fn values(&self, g: u32) -> std::ops::Range<u32> {
        let f = &self.env.prog.fns[g as usize];
        f.vbase..f.vbase + f.func.values.len() as u32
    }

    /// Global call ids of a function.
    fn calls_of(&self, g: u32) -> std::ops::Range<u32> {
        let f = &self.env.prog.fns[g as usize];
        f.cbase..f.cbase + f.func.calls.len() as u32
    }
}

/// The CSRF review pointers of the scan, in path and position order.
pub(crate) fn csrf_pointers(inp: &Inputs<'_, '_, '_>) -> Vec<AssistPointer> {
    let mut out = Vec::new();
    for fam in [LangFamily::Python, LangFamily::Js] {
        let mut rules = Rules::new(fam, inp.env.specs.csrf_rules(fam));
        if rules.of.is_empty() || !calls_a_session(inp, &mut rules, fam) {
            continue;
        }
        let apps = unprotected_applications(inp, &mut rules, fam);
        out.extend(routes(inp, &mut rules, fam, &apps));
    }
    out.sort_by(|a, b| {
        (&a.location.path, a.location.span.start_byte, &a.handler).cmp(&(
            &b.location.path,
            b.location.span.start_byte,
            &b.handler,
        ))
    });
    out.dedup_by(|a, b| a.location == b.location && a.handler == b.handler);
    // Each pointer left out is one unit: its place in the sorted list.
    for left_out in MAX_POINTERS..out.len() {
        inp.env.hits.note(Bound::CsrfPointers, left_out as u32);
    }
    out.truncate(MAX_POINTERS);
    out
}

/// True when a function of the family calls a session rule. Without one no application sets
/// up a cookie session, so the family has no pointer.
fn calls_a_session(inp: &Inputs<'_, '_, '_>, rules: &mut Rules<'_>, fam: LangFamily) -> bool {
    for g in inp.functions(fam) {
        for gc in inp.calls_of(g) {
            let paths = inp.callee_paths(gc);
            if rules
                .first(&inp.t.paths, CsrfRuleKind::Session, paths)
                .is_some()
            {
                return true;
            }
        }
    }
    false
}

/// What one application of a family sets up: its cookie sessions, and whether it configures a
/// control (a protection call, an Origin read, a SameSite option) or names a SameSite setting.
#[derive(Default)]
struct Application<'s> {
    sessions: Vec<&'s CsrfRule>,
    controlled: bool,
    names_setting: bool,
}

/// The applications of a family that set up a cookie session and configure no control at all,
/// by application, with their session rules. Pointers come only from these.
///
/// Every check only ever sets a flag of the application, so a check whose flag is already set
/// is skipped.
fn unprotected_applications<'s>(
    inp: &Inputs<'_, 's, '_>,
    rules: &mut Rules<'s>,
    fam: LangFamily,
) -> BTreeMap<u32, Vec<&'s CsrfRule>> {
    let mut apps: BTreeMap<u32, Application<'s>> = BTreeMap::new();
    for g in inp.functions(fam).collect::<Vec<_>>() {
        let app = apps.entry(inp.application(g)).or_default();
        for gc in inp.calls_of(g) {
            let paths = inp.callee_paths(gc);
            if !app.controlled
                && rules
                    .all(&inp.t.paths, CsrfRuleKind::Protection, paths)
                    .into_iter()
                    .any(|rule| installs_checks(inp, rule, gc, g))
            {
                app.controlled = true;
            }
            if let Some(rule) = rules.first(&inp.t.paths, CsrfRuleKind::Session, paths) {
                if !app.controlled && same_site_configured(inp, rule, gc, g) {
                    app.controlled = true;
                }
                if !app.sessions.iter().any(|r| r.id == rule.id) {
                    app.sessions.push(rule);
                }
            }
        }
        if !app.controlled {
            let reads_origin = inp.values(g).any(|n| {
                rules
                    .first(&inp.t.paths, CsrfRuleKind::OriginRead, inp.paths_of_node(n))
                    .is_some()
            });
            // The Origin header named as text (`req.get("Origin")`, `headers.get("origin")`): a
            // check HunterKai cannot follow may read it, so stay silent.
            let names_origin = || {
                inp.env.prog.func(g).values.iter().any(|v| {
                    matches!(&v.kind, ValueKind::Const { value: Const::Str(s) } if s.eq_ignore_ascii_case("origin"))
                })
            };
            if reads_origin || names_origin() {
                app.controlled = true;
            }
        }
        if !app.names_setting && mentions_setting(inp, &rules.setting_names, g) {
            app.names_setting = true;
        }
    }
    // A setting named where no session is set up belongs to a settings module an application
    // loads by name: it may configure any application of the family.
    let loaded_by_name = apps
        .values()
        .any(|a| a.names_setting && a.sessions.is_empty());
    apps.into_iter()
        .filter(|(_, a)| {
            !a.sessions.is_empty() && !a.controlled && !a.names_setting && !loaded_by_name
        })
        .map(|(id, a)| (id, a.sessions))
        .collect()
}

/// True when a protection call installs token checking: every `when` condition of its rule
/// holds, or cannot be decided at the call (options HunterKai cannot see may enable it).
fn installs_checks(inp: &Inputs<'_, '_, '_>, rule: &CsrfRule, gc: u32, g: u32) -> bool {
    rule.when
        .iter()
        .all(|c| condition_holds(inp, c, gc, g).unwrap_or(true))
}

/// Whether one condition holds at a call: `None` when it cannot be decided there.
fn condition_holds(inp: &Inputs<'_, '_, '_>, c: &ArgCondition, gc: u32, g: u32) -> Option<bool> {
    let prog = inp.env.prog;
    let call = prog.call(gc);
    let mut nodes: Vec<u32> = args_for_ref(call, c.arg.as_ref()?)
        .into_iter()
        .filter_map(|v| prog.node(g, v))
        .collect();
    for field in c.field.iter().flat_map(|f| f.split('.')) {
        let mut next = Vec::new();
        for n in nodes {
            next.extend(entries_named(inp.env, inp.t, inp.facts, n, field)?);
        }
        nodes = next;
    }
    match (c.absent, &c.equals) {
        (Some(absent), _) => Some(nodes.is_empty() == absent),
        (None, Some(lit)) => {
            let mut undecided = false;
            for &n in &nodes {
                match needed_const_of(inp.env, inp.t, inp.st, n) {
                    Some(k) if literal_eq(k, lit, c.ignore_case) => return Some(true),
                    Some(_) => {}
                    None => undecided = true,
                }
            }
            if undecided { None } else { Some(false) }
        }
        (None, None) => None,
    }
}

/// True when a session call sets its cookie's SameSite attribute, or may set it where
/// HunterKai cannot see. An explicit `false` or `"none"` sets no protection.
fn same_site_configured(inp: &Inputs<'_, '_, '_>, rule: &CsrfRule, gc: u32, g: u32) -> bool {
    let Some(at) = &rule.same_site else {
        return false;
    };
    let prog = inp.env.prog;
    let call = prog.call(gc);
    let mut nodes: Vec<u32> = args_for_ref(call, &at.arg)
        .into_iter()
        .filter_map(|v| prog.node(g, v))
        .collect();
    if nodes.is_empty() {
        // No options at all: the attribute is not set.
        return false;
    }
    for field in at.field.iter().flat_map(|f| f.split('.')) {
        let mut next = Vec::new();
        for n in nodes {
            match entries_named(inp.env, inp.t, inp.facts, n, field) {
                Some(v) => next.extend(v),
                // Options HunterKai cannot see may set it.
                None => return true,
            }
        }
        if next.is_empty() {
            return false;
        }
        nodes = next;
    }
    nodes.iter().any(|&n| {
        match needed_const_of(inp.env, inp.t, inp.st, n) {
            Some(Const::Bool(false)) | Some(Const::Null) | Some(Const::Undefined) => false,
            Some(Const::Str(s)) => !s.eq_ignore_ascii_case("none"),
            // `true`, another constant, or a value HunterKai cannot read: configured.
            _ => true,
        }
    })
}

/// True when a function names a SameSite setting (one of `names`): a string constant, a stored
/// field, a global store or a keyword argument with that name.
fn mentions_setting(inp: &Inputs<'_, '_, '_>, names: &[String], g: u32) -> bool {
    if names.is_empty() {
        return false;
    }
    let func = inp.env.prog.func(g);
    let named = |s: &str| names.iter().any(|n| n == s);
    func.values.iter().any(|v| {
        matches!(&v.kind, ValueKind::Const { value: Const::Str(s) } if named(s))
            || matches!(&v.kind, ValueKind::Global { name } if named(name))
    }) || func.stores.iter().any(|s| match &s.target {
        StoreTarget::Field { name, .. } | StoreTarget::Global { name } => named(name),
        _ => false,
    }) || func.calls.iter().any(|c| {
        c.args
            .iter()
            .any(|a| a.keyword.as_deref().is_some_and(named))
    }) || inp
        .env
        .prog
        .module(inp.env.prog.fn_module(g))
        .bindings
        .iter()
        .any(|b| named(&b.name))
}

/// True when a methods argument lists a method that changes state.
fn lists_unsafe_method(
    inp: &Inputs<'_, '_, '_>,
    call: &hunterkai_ir::Call,
    g: u32,
    arg: &ArgRef,
) -> bool {
    let prog = inp.env.prog;
    args_for_ref(call, arg)
        .into_iter()
        .filter_map(|v| prog.node(g, v))
        .any(|n| {
            let Some(ValueKind::Container {
                container:
                    ContainerKind::List
                    | ContainerKind::Tuple
                    | ContainerKind::Array
                    | ContainerKind::Set,
                entries,
            }) = prog.value(n).map(|v| &v.kind)
            else {
                return false;
            };
            entries.iter().filter_map(|e| prog.node(g, e.value)).any(|x| {
                matches!(
                    needed_const_of(inp.env, inp.t, inp.st, x),
                    Some(Const::Str(m)) if !SAFE_METHODS.iter().any(|s| s.eq_ignore_ascii_case(m))
                )
            })
        })
}

/// The session-read rule a function's values match, if any.
fn reads_session<'s>(
    inp: &Inputs<'_, 's, '_>,
    rules: &mut Rules<'s>,
    f: u32,
) -> Option<&'s CsrfRule> {
    inp.values(f).find_map(|n| {
        rules.first(
            &inp.t.paths,
            CsrfRuleKind::SessionRead,
            inp.paths_of_node(n),
        )
    })
}

/// One state-changing route registration: its call, the rule and the functions it registers.
struct Route<'s> {
    gc: u32,
    rule: &'s CsrfRule,
    handlers: Vec<u32>,
}

fn routes<'s>(
    inp: &Inputs<'_, 's, '_>,
    rules: &mut Rules<'s>,
    fam: LangFamily,
    apps: &BTreeMap<u32, Vec<&'s CsrfRule>>,
) -> Vec<AssistPointer> {
    if apps.is_empty() {
        return Vec::new();
    }
    let prog = inp.env.prog;
    let mut found: Vec<Route<'s>> = Vec::new();
    // Registration calls: `app.post(path, ...handlers)`.
    for g in inp.functions(fam).collect::<Vec<_>>() {
        for gc in inp.calls_of(g) {
            let Some(rule) = route_rule(inp, rules, gc, g) else {
                continue;
            };
            let call = prog.call(gc);
            let mut handlers: Vec<u32> = Vec::new();
            for a in &call.args {
                if let Some(an) = prog.node(g, a.value) {
                    handlers.extend(callback_funcs(inp.env, inp.facts, an));
                }
            }
            found.push(Route { gc, rule, handlers });
        }
    }
    // Decorators: `@app.post(path)` and `@app.route(path, methods=[...])` on a function.
    for f in inp.functions(fam).collect::<Vec<_>>() {
        let func = prog.func(f);
        let m = prog.fn_module(f);
        let Some(parent) = func.parent.and_then(|p| prog.gfn(m, p)) else {
            continue;
        };
        for d in &func.decorators {
            let Some(gc) = d.call.and_then(|c| prog.gcall(parent, c)) else {
                continue;
            };
            if let Some(rule) = route_rule(inp, rules, gc, parent) {
                match found.iter_mut().find(|r| r.gc == gc) {
                    Some(r) => r.handlers.push(f),
                    None => found.push(Route {
                        gc,
                        rule,
                        handlers: vec![f],
                    }),
                }
            }
        }
    }
    let mut out = Vec::new();
    for route in found {
        let g = prog.call_fn[route.gc as usize];
        // The route belongs to the application of the module that registers it.
        let Some(sessions) = apps.get(&inp.application(g)) else {
            continue;
        };
        let mut handlers = route.handlers.clone();
        handlers.sort_unstable();
        handlers.dedup();
        let Some((handler, read)) = handlers
            .iter()
            .find_map(|&h| reads_session(inp, rules, h).map(|r| (h, r)))
        else {
            continue;
        };
        let call = prog.call(route.gc);
        let mut ids: Vec<&str> = sessions.iter().map(|r| r.id.as_str()).collect();
        ids.push(read.id.as_str());
        ids.push(route.rule.id.as_str());
        ids.sort_unstable();
        ids.dedup();
        out.push(AssistPointer {
            class: VulnClass::Csrf,
            family: fam,
            kind: CSRF_POINTER.to_string(),
            location: Location {
                path: prog.module(prog.fn_module(g)).path.clone(),
                span: call.span,
                symbol: Some(prog.qualname(g)),
                snippet: None,
            },
            handler: prog.qualname(handler),
            atoms: ids
                .into_iter()
                .map(|id| AtomUse {
                    id: id.to_string(),
                    role: AtomRole::Rule,
                    origin: AtomOrigin::Builtin,
                    provenance: None,
                })
                .collect(),
        });
    }
    out
}

/// The route rule a registration call matches: a state-changing route, or a methods route
/// whose methods list one that changes state.
fn route_rule<'s>(
    inp: &Inputs<'_, 's, '_>,
    rules: &mut Rules<'s>,
    gc: u32,
    g: u32,
) -> Option<&'s CsrfRule> {
    let paths = inp.callee_paths(gc);
    if let Some(r) = rules.first(&inp.t.paths, CsrfRuleKind::StateChangingRoute, paths) {
        return Some(r);
    }
    let r = rules.first(&inp.t.paths, CsrfRuleKind::MethodsRoute, paths)?;
    let arg = r.methods_arg.as_ref()?;
    lists_unsafe_method(inp, inp.env.prog.call(gc), g, arg).then_some(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_specs::SpecSet;

    const KINDS: [CsrfRuleKind; 7] = [
        CsrfRuleKind::Session,
        CsrfRuleKind::SessionRead,
        CsrfRuleKind::Protection,
        CsrfRuleKind::OriginRead,
        CsrfRuleKind::StateChangingRoute,
        CsrfRuleKind::MethodsRoute,
        CsrfRuleKind::SameSiteSetting,
    ];

    /// Concrete paths a pattern stands for: alternatives, `*` and `**` filled in by `pick`.
    fn instance(pattern: &str, pick: usize) -> String {
        let mut segs: Vec<String> = Vec::new();
        for (i, seg) in pattern.split('.').enumerate() {
            let k = pick / (i + 1);
            match seg {
                "*" => segs.push(["id", "x"][k % 2].to_string()),
                "**" => segs.extend(
                    ["", "a", "a.b"][k % 3]
                        .split('.')
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                ),
                s if s.starts_with('{') && s.ends_with('}') => {
                    let alts: Vec<&str> = s[1..s.len() - 1].split(',').collect();
                    segs.push(alts[k % alts.len()].to_string());
                }
                s => segs.push(s.to_string()),
            }
        }
        segs.join(".")
    }

    #[test]
    fn remembered_rule_matches_equal_matching_every_rule() {
        // For every family's rules: the first rule of a kind matching a set of paths, and all
        // of them, as the remembered matches give them and as matching every pattern of every
        // rule of the kind against every path gives them.
        let specs = SpecSet::builtin().expect("builtin packs");
        let mut matched_somewhere = 0;
        for fam in [LangFamily::Python, LangFamily::Js] {
            let csrf = specs.csrf_rules(fam);
            assert!(!csrf.is_empty());
            let mut table = PathTable::new(&specs, 512);
            let mut texts: Vec<String> = vec!["x".into(), "a.b.c".into(), "session".into()];
            for r in csrf {
                for p in r.paths.to_vec() {
                    for pick in 0..6 {
                        let text = instance(&p, pick);
                        texts.push(format!("{text}.extra"));
                        texts.push(text);
                    }
                }
            }
            let ids: Vec<PathId> = texts.iter().map(|t| table.intern(t)).collect();
            let mut rules = Rules::new(fam, csrf);
            let mut seed: u64 = 3;
            for _ in 0..4000 {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let pick = (seed >> 33) as usize;
                let set: Vec<PathId> = (0..1 + pick % 3)
                    .map(|j| ids[(pick / (j + 1) / 3) % ids.len()])
                    .collect();
                let set_texts: Vec<&str> = set.iter().map(|&p| table.get(p)).collect();
                for kind in KINDS {
                    let scanned: Vec<&CsrfRule> = rules
                        .of
                        .iter()
                        .filter(|c| c.rule.kind == kind)
                        .filter(|c| set_texts.iter().any(|t| c.matches(t)))
                        .map(|c| c.rule)
                        .collect();
                    let first = rules.first(&table, kind, &set).map(|r| r.id.as_str());
                    assert_eq!(
                        first,
                        scanned.first().map(|r| r.id.as_str()),
                        "{set_texts:?}"
                    );
                    let all: Vec<&str> = rules
                        .all(&table, kind, &set)
                        .iter()
                        .map(|r| r.id.as_str())
                        .collect();
                    let all_scanned: Vec<&str> = scanned.iter().map(|r| r.id.as_str()).collect();
                    assert_eq!(all, all_scanned, "{set_texts:?}");
                    matched_somewhere += usize::from(!all.is_empty());
                }
            }
        }
        assert!(matched_somewhere > 1000, "{matched_somewhere}");
    }

    #[test]
    fn setting_names_are_the_listed_names_of_same_site_rules() {
        let specs = SpecSet::builtin().expect("builtin packs");
        for fam in [LangFamily::Python, LangFamily::Js] {
            let csrf = specs.csrf_rules(fam);
            let listed: Vec<String> = csrf
                .iter()
                .filter(|r| r.kind == CsrfRuleKind::SameSiteSetting)
                .flat_map(|r| r.paths.to_vec())
                .collect();
            assert_eq!(Rules::new(fam, csrf).setting_names, listed);
        }
    }
}
