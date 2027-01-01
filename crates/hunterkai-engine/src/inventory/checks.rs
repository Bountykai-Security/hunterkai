//! The checks on a route's way to its handler.
//!
//! * **Attached:** middleware of the registration, of its owner and of its mounts, and
//!   dependencies (`dependencies=[Depends(x)]`). A value matching a `middleware` or `dependency`
//!   row is a check of the row's kind; a function of the project is classified (below). An
//!   attached dependency hands the handler nothing, so it is there for what it does: one that no
//!   row and no function of the project tells about is listed too, as an unclassified check named
//!   as the code writes it.
//! * **Decorators** of the handler and of its class: `decorator` rows, `adapter` rows that apply
//!   the decorators in their arguments (`method_decorator(login_required)`), `list` rows written
//!   as decorators, and project decorators (classified).
//! * **Class:** base classes (`base` rows) and check classes listed in a class attribute
//!   (`list` rows with an `attribute`, `listed` rows; a listed class of the project with one of
//!   the row's `object_methods` is an ownership check).
//! * **Parameters:** dependencies declared by a parameter's default or `Annotated` metadata
//!   through a `marker` row (`= Depends(get_current_user)`). A parameter whose dependency
//!   authenticates holds the current user. Such a dependency hands the handler a value (a
//!   database session, settings, paging), so one that is no known check is not listed.
//! * **Body:** in the handler and the functions it calls (bounded): `call` and `read` rows, and
//!   tests of the current user: a negation of a principal or a comparison of it with a constant
//!   is an authentication check; the same of one of its fields is a role check.
//!
//! A function of the project used as middleware, decorator or dependency is classified by the
//! checks its own body (and its nested functions and callees, bounded) makes; the accepted
//! policy may name it instead (by the name listed, whatever the check is). Without either it is
//! an unclassified check, listed by name. A dependency made by a call
//! (`Depends(crew_only("night"))`) is named after the function that is called and classified by
//! the functions the call returns; an object of a class of the project
//! (`Depends(CrewGate("night"))`) is classified by its `__call__` method.

use std::collections::BTreeSet;
use std::rc::Rc;

use hunterkai_core::Span;
use hunterkai_core::inventory::{CheckBasis, RouteCheck, RouteCheckKind, RouteCheckVia};
use hunterkai_core::record::Location;
use hunterkai_flow::view::ValueRef;
use hunterkai_ir::{BindingTarget, Const, Decorator, OpKind, Param, ParamKind, ValueKind};
use hunterkai_misuse::mask_known_secrets;
use hunterkai_specs::routes::{CheckKind, CheckSite};

use super::Cx;
use super::registrations::{Attached, RouteDraft};

/// Call levels below a classified function searched for checks.
const MAX_CLASSIFY_DEPTH: u32 = 2;

/// Nesting levels of functions defined inside a classified function (decorator wrappers).
const MAX_NESTING: u32 = 3;

/// Names of a check written as a chain of them (`guards.staff.verify`), from its end.
const MAX_WRITTEN_NAMES: usize = 8;

/// Where a dependency is declared, which says what one of unknown purpose is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeclaredBy {
    /// A registration, a router, an application or a mount: it runs for what it does, so it is
    /// listed by name.
    Route,
    /// A parameter: it supplies a value, so it is not listed as a check.
    Parameter,
}

/// A check a project function makes, as its classification.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Inferred {
    pub kind: RouteCheckKind,
    pub basis: CheckBasis,
    pub rule: Option<String>,
}

fn kind_of(k: CheckKind) -> RouteCheckKind {
    match k {
        CheckKind::Authentication => RouteCheckKind::Authentication,
        CheckKind::Role => RouteCheckKind::Role,
        CheckKind::Ownership => RouteCheckKind::Ownership,
    }
}

fn check(
    kind: RouteCheckKind,
    via: RouteCheckVia,
    basis: CheckBasis,
    name: &str,
    rule: Option<&str>,
    location: Option<Location>,
) -> RouteCheck {
    RouteCheck {
        kind,
        via,
        basis,
        name: mask_known_secrets(name),
        rule: rule.map(str::to_string),
        location,
    }
}

fn span_of(cx: &Cx<'_>, v: ValueRef) -> Span {
    cx.value(v).map(|x| x.span()).unwrap_or_default()
}

/// The checks of a route, and the handler parameters that hold the current user.
pub(crate) fn route_checks(
    cx: &mut Cx<'_>,
    d: &RouteDraft<'_>,
) -> (Vec<RouteCheck>, Vec<ValueRef>) {
    let mut out: Vec<RouteCheck> = Vec::new();
    let mut principal_params: Vec<ValueRef> = Vec::new();
    for a in &d.attached {
        if !cx.spend(1) {
            break;
        }
        out.extend(attached_checks(cx, a).iter().cloned());
    }
    let class = d
        .handler_class
        .or_else(|| d.handler_fn.and_then(|g| method_class(cx, g)));
    if let Some(g) = d.handler_fn {
        if let Some(parent) = cx.view.function_parent(g)
            && let Some(func) = cx.function(g)
        {
            for dec in &func.decorators {
                out.extend(decorator_checks(cx, parent, dec));
            }
        }
        let (checks, principals) = param_checks(cx, g);
        out.extend(checks);
        principal_params.extend(principals);
    }
    if let Some(c) = class {
        out.extend(class_checks(cx, c));
    }
    if let Some(g) = d.handler_fn {
        out.extend(body_tree_checks(cx, g, &principal_params));
    }
    out.sort_by(|a, b| {
        (a.kind, a.via, &a.name, &a.rule, location_key(&a.location)).cmp(&(
            b.kind,
            b.via,
            &b.name,
            &b.rule,
            location_key(&b.location),
        ))
    });
    out.dedup();
    let most = cx.bounds.max_checks_per_route;
    if out.len() > most {
        cx.cap("max_checks_per_route", (out.len() - most) as u64);
        // The kinds a route carries decide its pointers and policy findings, so one check of
        // each kind stays whatever else is left out.
        let mut kinds: BTreeSet<RouteCheckKind> = BTreeSet::new();
        let mut listed = 0usize;
        out.retain(|c| {
            listed += 1;
            kinds.insert(c.kind) || listed <= most
        });
    }
    (out, principal_params)
}

/// The checks of a value attached to a route. A router's middleware and dependencies come with
/// each of its routes, so they are found once per value.
fn attached_checks(cx: &mut Cx<'_>, a: &Attached) -> Rc<[RouteCheck]> {
    if let Some(known) = cx.attached_checks.get(a) {
        return known.clone();
    }
    let checks: Rc<[RouteCheck]> = match a {
        Attached::Middleware(v) => middleware_checks(cx, *v),
        Attached::Dependency(v) => dependency_checks(cx, *v, DeclaredBy::Route).0,
    }
    .into();
    cx.attached_checks.insert(*a, checks.clone());
    checks
}

fn location_key(l: &Option<Location>) -> (String, u32) {
    l.as_ref()
        .map_or((String::new(), 0), |l| (l.path.clone(), l.span.start_byte))
}

/// The class a method belongs to.
fn method_class(cx: &Cx<'_>, g: u32) -> Option<u32> {
    let local = cx.function(g)?.class?;
    cx.view.class_id(cx.view.function_module(g)?, local)
}

/// The checks the spec rows of a site say a value is.
fn spec_checks(cx: &Cx<'_>, v: ValueRef, site: CheckSite, via: RouteCheckVia) -> Vec<RouteCheck> {
    let Some(fam) = cx.family(v.func) else {
        return Vec::new();
    };
    let loc = cx.location(v.func, span_of(cx, v));
    let mut out = Vec::new();
    for p in cx.view.paths(v) {
        for r in cx.specs.checks(fam, site, p) {
            if let Some(k) = r.kind {
                out.push(check(
                    kind_of(k),
                    via,
                    CheckBasis::Spec,
                    p,
                    Some(&r.id),
                    Some(loc.clone()),
                ));
            }
        }
    }
    out
}

/// The checks a value attached as middleware is.
fn middleware_checks(cx: &mut Cx<'_>, v: ValueRef) -> Vec<RouteCheck> {
    let via = RouteCheckVia::Middleware;
    let mut out = spec_checks(cx, v, CheckSite::Middleware, via);
    if out.is_empty() {
        let loc = cx.location(v.func, span_of(cx, v));
        for g in cx.view.functions_of(v) {
            out.extend(function_checks(cx, g, via, loc.clone()));
        }
    }
    out
}

/// The checks of a function of the project used as a check: its classification, or one
/// unclassified check named by it.
fn function_checks(cx: &mut Cx<'_>, g: u32, via: RouteCheckVia, loc: Location) -> Vec<RouteCheck> {
    let name = cx.view.qualname(g);
    named_checks(cx, &name, &[g], via, loc)
}

/// The checks of code used as a check, each under `name`: the kind the accepted policy declares
/// for that name, what the functions `run` that say what it does check, or one unclassified
/// check.
fn named_checks(
    cx: &mut Cx<'_>,
    name: &str,
    run: &[u32],
    via: RouteCheckVia,
    loc: Location,
) -> Vec<RouteCheck> {
    if let Some(kind) = cx.declared_name(name) {
        let basis = CheckBasis::Policy;
        return vec![check(kind, via, basis, name, None, Some(loc))];
    }
    let mut inferred: BTreeSet<Inferred> = BTreeSet::new();
    for &g in run {
        inferred.extend(classify_function(cx, g, 0));
    }
    if inferred.is_empty() {
        return vec![check(
            RouteCheckKind::Unclassified,
            via,
            CheckBasis::None,
            name,
            None,
            Some(loc),
        )];
    }
    inferred
        .into_iter()
        .map(|i| {
            check(
                i.kind,
                via,
                i.basis,
                name,
                i.rule.as_deref(),
                Some(loc.clone()),
            )
        })
        .collect()
}

/// The values a value stands for: itself, or what the names it is read through are bound to.
fn origins_of(cx: &Cx<'_>, v: ValueRef) -> Vec<ValueRef> {
    let origins = cx.view.origins(v);
    if origins.is_empty() { vec![v] } else { origins }
}

/// A dependency value (`Depends(x)`, a name bound to one, or `x` itself): its checks, and
/// whether it authenticates.
fn dependency_checks(cx: &mut Cx<'_>, v: ValueRef, by: DeclaredBy) -> (Vec<RouteCheck>, bool) {
    let mut out = Vec::new();
    for d in origins_of(cx, v) {
        let Some(fam) = cx.family(d.func) else {
            continue;
        };
        let mut targets: Vec<ValueRef> = Vec::new();
        let mut role = None;
        let mut names_none = false;
        if let Some((ci, call)) = cx.call_of(d) {
            for p in cx.view.callee_paths(d.func, ci) {
                for r in cx.specs.checks(fam, CheckSite::Marker, p) {
                    names_none = call.args.is_empty();
                    for a in &r.apply_args {
                        targets.extend(cx.args(d.func, call, a));
                    }
                    if let Some(ra) = &r.role_arg
                        && cx.args(d.func, call, ra).iter().any(|x| non_empty(cx, *x))
                    {
                        role = Some((p.to_string(), r.id.clone()));
                    }
                }
            }
        }
        if targets.is_empty() && !names_none {
            targets.push(d);
        }
        for t in targets {
            out.extend(target_checks(cx, t));
        }
        if let Some((name, rule)) = role {
            let loc = cx.location(d.func, span_of(cx, d));
            out.push(check(
                RouteCheckKind::Role,
                RouteCheckVia::Dependency,
                CheckBasis::Spec,
                &name,
                Some(&rule),
                Some(loc),
            ));
        }
    }
    if by == DeclaredBy::Parameter {
        out.retain(|c| c.kind != RouteCheckKind::Unclassified);
    }
    let authenticates = authenticates(&out);
    (out, authenticates)
}

/// True when one of the checks tells who the caller is.
fn authenticates(checks: &[RouteCheck]) -> bool {
    checks.iter().any(|c| {
        matches!(
            c.kind,
            RouteCheckKind::Authentication | RouteCheckKind::Role
        )
    })
}

/// The checks of what a dependency names (`x` in `Depends(x)`), or one unclassified check.
fn target_checks(cx: &mut Cx<'_>, target: ValueRef) -> Vec<RouteCheck> {
    let via = RouteCheckVia::Dependency;
    let mut out = spec_checks(cx, target, CheckSite::Dependency, via);
    if !out.is_empty() {
        return out;
    }
    let loc = cx.location(target.func, span_of(cx, target));
    for t in origins_of(cx, target) {
        let known = spec_checks(cx, t, CheckSite::Dependency, via);
        if !known.is_empty() {
            out.extend(known);
            continue;
        }
        for (name, run) in run_by(cx, t) {
            out.extend(named_checks(cx, &name, &run, via, loc.clone()));
        }
    }
    out
}

/// What the framework runs for a dependency's target, under the name the code gives it, with the
/// functions of the scan that say what it does (none when the target is not code of the scan).
fn run_by(cx: &mut Cx<'_>, t: ValueRef) -> Vec<(String, Vec<u32>)> {
    let view = cx.view;
    let class_name = |c: u32| {
        view.class(c)
            .map(|k| k.qualname.clone())
            .unwrap_or_default()
    };
    let mut out: Vec<(String, Vec<u32>)> = Vec::new();
    for c in view.instance_classes_of(t) {
        out.push((
            class_name(c).to_string(),
            view.class_method(c, "__call__").into_iter().collect(),
        ));
    }
    if out.is_empty()
        && let Some((ci, _)) = cx.call_of(t)
    {
        for f in view.call_targets(t.func, ci) {
            out.push((view.qualname(f), run_by_call_of(cx, f)));
        }
    }
    if out.is_empty() {
        for g in view.functions_of(t) {
            out.push((view.qualname(g), vec![g]));
        }
        for c in view.classes_of(t) {
            out.push((
                class_name(c).to_string(),
                view.class_method(c, "__init__").into_iter().collect(),
            ));
        }
    }
    if out.is_empty() {
        out.push((written_name(cx, t), Vec::new()));
    }
    out
}

/// The functions that say what a dependency made by a call of `f` does: those the call returns,
/// or `f` itself when none of them is known.
fn run_by_call_of(cx: &mut Cx<'_>, f: u32) -> Vec<u32> {
    let returned = returned_functions(cx, f);
    if returned.is_empty() {
        vec![f]
    } else {
        returned
    }
}

/// The functions of the scan a call of `f` returns: those it defines or names, and those the
/// calls it returns return, a few levels deep. What a caller passed in is not one: which
/// function it is depends on the call.
fn returned_functions(cx: &mut Cx<'_>, f: u32) -> Vec<u32> {
    if let Some(known) = cx.fn_returns.get(&f) {
        return known.clone();
    }
    let view = cx.view;
    let mut out: BTreeSet<u32> = BTreeSet::new();
    let mut seen: BTreeSet<u32> = BTreeSet::from([f]);
    let mut level = vec![f];
    for _ in 0..=MAX_CLASSIFY_DEPTH {
        let mut called: Vec<u32> = Vec::new();
        for g in level {
            let Some(func) = cx.function(g) else {
                continue;
            };
            if !cx.spend(func.returns.len() as u64 + 1) {
                return Vec::new();
            }
            for &value in &func.returns {
                for o in origins_of(cx, ValueRef { func: g, value }) {
                    match cx.value(o).map(|v| &v.kind) {
                        None | Some(ValueKind::Param { .. }) => continue,
                        Some(ValueKind::Call { call }) => {
                            called.extend(view.call_targets(o.func, *call));
                        }
                        Some(_) => out.extend(view.functions_of(o)),
                    }
                    for c in view.instance_classes_of(o) {
                        out.extend(view.class_method(c, "__call__"));
                    }
                }
            }
        }
        called.retain(|g| seen.insert(*g));
        level = called;
    }
    let out: Vec<u32> = out.into_iter().collect();
    cx.fn_returns.insert(f, out.clone());
    out
}

/// A value as the code writes it, for a check nothing else names: the API path of what a library
/// returned, or the names it is read through (`guards.staff`).
fn written_name(cx: &Cx<'_>, v: ValueRef) -> String {
    let paths = cx.view.paths(v);
    if let Some(p) = paths.iter().min_by_key(|p| (p.len(), **p)) {
        return (*p).to_string();
    }
    let mut names: Vec<String> = Vec::new();
    let mut calls = "";
    let mut at = v;
    while names.len() < MAX_WRITTEN_NAMES {
        let Some(func) = cx.function(at.func) else {
            break;
        };
        let mut last = |name: &str| names.push(format!("{name}{}", std::mem::take(&mut calls)));
        let next = match func.value(at.value).map(|x| &x.kind) {
            Some(ValueKind::Field { base, name }) => {
                last(name);
                *base
            }
            Some(ValueKind::Call { call }) => {
                calls = "()";
                match func.call(*call) {
                    Some(c) => c.callee,
                    None => break,
                }
            }
            Some(ValueKind::Iter { iterable: value })
            | Some(ValueKind::Index { base: value, .. })
            | Some(ValueKind::Unpack { base: value, .. })
            | Some(ValueKind::Spread { value })
            | Some(ValueKind::Await { value }) => *value,
            Some(ValueKind::Global { name }) => {
                last(name);
                break;
            }
            Some(ValueKind::Param { param }) => {
                if let Some(p) = func.params.get(*param as usize) {
                    last(&p.name);
                }
                break;
            }
            Some(ValueKind::Capture { capture }) => {
                if let Some(c) = func.captures.get(*capture as usize) {
                    last(&c.name);
                }
                break;
            }
            _ => break,
        };
        at.value = next;
    }
    if names.is_empty() {
        return "an expression".to_string();
    }
    names.reverse();
    names.join(".")
}

/// True for a value that is not an empty list or an empty string.
fn non_empty(cx: &Cx<'_>, v: ValueRef) -> bool {
    match cx.list_entries(v) {
        Some(items) => !items.is_empty(),
        None => cx.view.const_str(v).is_none_or(|s| !s.is_empty()),
    }
}

/// The checks of one decorator of a function or class defined in `pf`.
fn decorator_checks(cx: &mut Cx<'_>, pf: u32, d: &Decorator) -> Vec<RouteCheck> {
    let Some(fam) = cx.family(pf) else {
        return Vec::new();
    };
    let value = ValueRef {
        func: pf,
        value: d.value,
    };
    let call = d.call.and_then(|c| cx.function(pf).and_then(|f| f.call(c)));
    let mut paths: Vec<&str> = cx.view.paths(value);
    if let Some(c) = d.call {
        paths.extend(cx.view.callee_paths(pf, c));
    }
    let loc = cx.location(pf, d.span);
    let mut out = Vec::new();
    for p in &paths {
        for r in cx.specs.checks(fam, CheckSite::Decorator, p) {
            if let Some(k) = r.kind {
                out.push(check(
                    kind_of(k),
                    RouteCheckVia::Decorator,
                    CheckBasis::Spec,
                    p,
                    Some(&r.id),
                    Some(loc.clone()),
                ));
            }
        }
        for r in cx.specs.checks(fam, CheckSite::Adapter, p) {
            if let Some(call) = call {
                for a in &r.apply_args {
                    for applied in cx.args(pf, call, a) {
                        for x in cx.list_entries(applied).unwrap_or_else(|| vec![applied]) {
                            out.extend(applied_decorator_checks(cx, x, loc.clone()));
                        }
                    }
                }
            }
        }
        for r in cx.specs.checks(fam, CheckSite::List, p) {
            if let Some(call) = call {
                for a in &r.apply_args {
                    for listed in cx.args(pf, call, a) {
                        for x in cx.list_entries(listed).unwrap_or_else(|| vec![listed]) {
                            out.extend(listed_checks(cx, x, &r.object_methods, loc.clone()));
                        }
                    }
                }
            }
        }
    }
    if out.is_empty() {
        let mut funcs = cx.view.functions_of(value);
        if let Some(c) = call {
            funcs.extend(cx.view.functions_of(ValueRef {
                func: pf,
                value: c.callee,
            }));
        }
        funcs.sort_unstable();
        funcs.dedup();
        for g in funcs {
            out.extend(function_checks(
                cx,
                g,
                RouteCheckVia::Decorator,
                loc.clone(),
            ));
        }
    }
    out
}

/// The checks of a decorator applied through an adapter (`method_decorator(login_required)`).
fn applied_decorator_checks(cx: &mut Cx<'_>, x: ValueRef, loc: Location) -> Vec<RouteCheck> {
    let Some(fam) = cx.family(x.func) else {
        return Vec::new();
    };
    let mut paths: Vec<&str> = cx.view.paths(x);
    let mut callee_funcs = Vec::new();
    if let Some((ci, call)) = cx.call_of(x) {
        paths.extend(cx.view.callee_paths(x.func, ci));
        callee_funcs = cx.view.functions_of(ValueRef {
            func: x.func,
            value: call.callee,
        });
    }
    let mut out = Vec::new();
    for p in &paths {
        for r in cx.specs.checks(fam, CheckSite::Decorator, p) {
            if let Some(k) = r.kind {
                out.push(check(
                    kind_of(k),
                    RouteCheckVia::Decorator,
                    CheckBasis::Spec,
                    p,
                    Some(&r.id),
                    Some(loc.clone()),
                ));
            }
        }
    }
    if out.is_empty() {
        let mut funcs = cx.view.functions_of(x);
        funcs.extend(callee_funcs);
        funcs.sort_unstable();
        funcs.dedup();
        for g in funcs {
            out.extend(function_checks(
                cx,
                g,
                RouteCheckVia::Decorator,
                loc.clone(),
            ));
        }
    }
    out
}

/// The checks of a value listed as a check class.
fn listed_checks(
    cx: &mut Cx<'_>,
    x: ValueRef,
    object_methods: &[String],
    loc: Location,
) -> Vec<RouteCheck> {
    let Some(fam) = cx.family(x.func) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for p in cx.view.paths(x) {
        for r in cx.specs.checks(fam, CheckSite::Listed, p) {
            if let Some(k) = r.kind {
                out.push(check(
                    kind_of(k),
                    RouteCheckVia::Listed,
                    CheckBasis::Spec,
                    p,
                    Some(&r.id),
                    Some(loc.clone()),
                ));
            }
        }
    }
    if out.is_empty() {
        for c in cx.view.classes_of(x) {
            let name = cx
                .view
                .class(c)
                .map(|k| k.qualname.clone())
                .unwrap_or_default();
            let object_level = object_methods
                .iter()
                .any(|m| cx.view.class_method(c, m).is_some());
            let (kind, basis) = if let Some(kind) = cx.declared_name(&name) {
                (kind, CheckBasis::Policy)
            } else if object_level {
                (RouteCheckKind::Ownership, CheckBasis::Inferred)
            } else {
                (RouteCheckKind::Unclassified, CheckBasis::None)
            };
            out.push(check(
                kind,
                RouteCheckVia::Listed,
                basis,
                &name,
                None,
                Some(loc.clone()),
            ));
        }
    }
    out
}

/// The checks a class carries: its base classes, its decorators and the check classes it
/// lists (also through an internal ancestor).
fn class_checks(cx: &mut Cx<'_>, c: u32) -> Vec<RouteCheck> {
    let Some(class) = cx.view.class(c) else {
        return Vec::new();
    };
    let Some(m) = cx.view.class_module(c) else {
        return Vec::new();
    };
    let Some(def) = cx.view.function_id(m, class.def_func) else {
        return Vec::new();
    };
    let Some(fam) = cx.family(def) else {
        return Vec::new();
    };
    let loc = cx.location(def, class.span);
    let mut out = Vec::new();
    for p in cx.view.class_external_bases(c) {
        for r in cx.specs.checks(fam, CheckSite::Base, p) {
            if let Some(k) = r.kind {
                out.push(check(
                    kind_of(k),
                    RouteCheckVia::Base,
                    CheckBasis::Spec,
                    p,
                    Some(&r.id),
                    Some(loc.clone()),
                ));
            }
        }
    }
    for d in &class.decorators {
        out.extend(decorator_checks(cx, def, d));
    }
    let rows: Vec<(String, Vec<String>)> = cx
        .specs
        .check_attributes(fam)
        .into_iter()
        .filter_map(|r| r.attribute.clone().map(|a| (a, r.object_methods.clone())))
        .collect();
    for (attribute, object_methods) in rows {
        for &anc in cx.view.class_ancestors(c) {
            let Some(k) = cx.view.class(anc) else {
                continue;
            };
            let Some(field) = k.fields.iter().find(|f| f.name == attribute) else {
                continue;
            };
            let Some((ff, fv)) = field.value else {
                continue;
            };
            let Some(am) = cx.view.class_module(anc) else {
                continue;
            };
            let Some(owner) = cx.view.function_id(am, ff) else {
                continue;
            };
            let value = ValueRef {
                func: owner,
                value: fv,
            };
            let floc = cx.location(owner, field.span);
            for x in cx.list_entries(value).unwrap_or_default() {
                out.extend(listed_checks(cx, x, &object_methods, floc.clone()));
            }
            break;
        }
    }
    out
}

/// The dependencies a function's parameters declare (`= Depends(x)`, `Annotated[T,
/// Depends(x)]`): their checks, and the parameters whose dependency authenticates.
fn param_checks(cx: &mut Cx<'_>, g: u32) -> (Vec<RouteCheck>, Vec<ValueRef>) {
    let Some(func) = cx.function(g) else {
        return (Vec::new(), Vec::new());
    };
    let Some(fam) = cx.family(g) else {
        return (Vec::new(), Vec::new());
    };
    let mut out = Vec::new();
    let mut principals = Vec::new();
    for p in func.params.iter().filter(|p| p.kind != ParamKind::Receiver) {
        let mut authenticates = false;
        if let Some(dv) = cx.view.param_default(g, p) {
            let is_marker = cx.call_of(dv).is_some_and(|(ci, _)| {
                cx.view
                    .callee_paths(dv.func, ci)
                    .iter()
                    .any(|path| !cx.specs.checks(fam, CheckSite::Marker, path).is_empty())
            });
            if is_marker {
                let (checks, auth) = dependency_checks(cx, dv, DeclaredBy::Parameter);
                out.extend(checks);
                authenticates |= auth;
            }
        }
        let markers: Vec<String> = cx
            .view
            .param_metadata_paths(g, p)
            .into_iter()
            .filter_map(|m| m.strip_suffix("()"))
            .filter(|m| !cx.specs.checks(fam, CheckSite::Marker, m).is_empty())
            .map(str::to_string)
            .collect();
        for marker in markers {
            let (checks, auth) = annotated_dependency(cx, g, p, &marker);
            out.extend(checks);
            authenticates |= auth;
        }
        if authenticates {
            principals.push(ValueRef {
                func: g,
                value: p.value,
            });
        }
    }
    (out, principals)
}

/// A dependency declared in `Annotated` metadata. The IR keeps the metadata item's path but not
/// its argument, so the dependency's name is read from the annotation text (`Depends(name)`)
/// and looked up among the functions of the module and the functions it imports by that name.
fn annotated_dependency(
    cx: &mut Cx<'_>,
    g: u32,
    p: &Param,
    marker: &str,
) -> (Vec<RouteCheck>, bool) {
    let short = marker.rsplit('.').next().unwrap_or(marker);
    let text = p.annotation.as_ref().map(|a| a.text.as_str()).unwrap_or("");
    let loc = cx.location(g, p.span);
    let target = dependency_name(text, short)
        .and_then(|(name, called)| module_function(cx, g, &name).map(|f| (f, called)));
    match target {
        Some((f, called)) => {
            let run = if called {
                run_by_call_of(cx, f)
            } else {
                vec![f]
            };
            let name = cx.view.qualname(f);
            let mut checks = named_checks(cx, &name, &run, RouteCheckVia::Dependency, loc);
            checks.retain(|c| c.kind != RouteCheckKind::Unclassified);
            let auth = authenticates(&checks);
            (checks, auth)
        }
        // A dependency whose function cannot be found is not listed: what it checks is unknown.
        None => (Vec::new(), false),
    }
}

/// The name inside `<marker>(<name>` of an annotation text, when it is a plain dotted name, and
/// whether the dependency is what a call of it returns (`Depends(crew_only("night"))`).
fn dependency_name(text: &str, marker: &str) -> Option<(String, bool)> {
    let at = text.find(&format!("{marker}("))?;
    let rest = &text[at + marker.len() + 1..];
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.')
        .collect();
    let next = rest[name.len()..].trim_start().chars().next();
    (!name.is_empty() && matches!(next, Some(')' | ',' | '('))).then(|| (name, next == Some('(')))
}

/// A function of the scan a module-level name of `g`'s module stands for: a function it
/// defines, or one it imports by name from a module of the scan.
fn module_function(cx: &Cx<'_>, g: u32, name: &str) -> Option<u32> {
    let view = cx.view;
    let m = view.function_module(g)?;
    let module = view.module(m)?;
    let (head, tail) = match name.split_once('.') {
        Some((h, t)) => (h, Some(t)),
        None => (name, None),
    };
    for b in module.bindings.iter().filter(|b| b.name == head) {
        match b.target {
            BindingTarget::Function { func } if tail.is_none() => {
                return view.function_id(m, func);
            }
            BindingTarget::Import { import } => {
                let imp = module.import(import)?;
                let (target_module, member) = match (&imp.member, tail) {
                    (Some(member), None) => (imp.module.clone(), member.clone()),
                    (None, Some(t)) if !t.contains('.') => (imp.module.clone(), t.into()),
                    _ => continue,
                };
                for tm in 0..view.module_count() {
                    let Some(other) = view.module(tm) else {
                        continue;
                    };
                    if other.module_name != target_module
                        && !other.module_name.ends_with(&format!(".{target_module}"))
                    {
                        continue;
                    }
                    for ob in other.bindings.iter().filter(|ob| ob.name == member) {
                        if let BindingTarget::Function { func } = ob.target {
                            return view.function_id(tm, func);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// Classify a function of the project by the checks it makes (cached; cycles are cut).
pub(crate) fn classify_function(cx: &mut Cx<'_>, g: u32, depth: u32) -> Vec<Inferred> {
    if let Some(kind) = cx.declared(g) {
        return vec![Inferred {
            kind,
            basis: CheckBasis::Policy,
            rule: None,
        }];
    }
    if let Some(known) = cx.fn_checks.get(&g) {
        return known.clone();
    }
    cx.fn_checks.insert(g, Vec::new());
    let mut found: BTreeSet<Inferred> = BTreeSet::new();
    let mut funcs = vec![g];
    funcs.extend(nested_functions(cx, g));
    for &h in &funcs {
        let (checks, principals) = param_checks(cx, h);
        for c in checks {
            if c.kind != RouteCheckKind::Unclassified {
                found.insert(Inferred {
                    kind: c.kind,
                    basis: CheckBasis::Inferred,
                    rule: c.rule,
                });
            }
        }
        for (kind, _, _, rule, _) in body_checks(cx, h, &principals) {
            found.insert(Inferred {
                kind,
                basis: CheckBasis::Inferred,
                rule,
            });
        }
    }
    if depth < MAX_CLASSIFY_DEPTH {
        let mut callees: Vec<u32> = Vec::new();
        for &h in &funcs {
            let n = cx.function(h).map_or(0, |f| f.calls.len() as u32);
            for ci in 0..n {
                callees.extend(cx.view.call_targets(h, ci));
            }
        }
        callees.sort_unstable();
        callees.dedup();
        callees.retain(|c| !funcs.contains(c));
        for c in callees {
            for i in classify_function(cx, c, depth + 1) {
                if i.kind != RouteCheckKind::Unclassified {
                    found.insert(Inferred {
                        kind: i.kind,
                        basis: CheckBasis::Inferred,
                        rule: i.rule,
                    });
                }
            }
        }
    }
    let result: Vec<Inferred> = found.into_iter().collect();
    cx.fn_checks.insert(g, result.clone());
    result
}

/// Functions defined inside `g` (decorator wrappers), a few levels deep.
fn nested_functions(cx: &Cx<'_>, g: u32) -> Vec<u32> {
    let view = cx.view;
    let Some(m) = view.function_module(g) else {
        return Vec::new();
    };
    let Some(module) = view.module(m) else {
        return Vec::new();
    };
    let mut out: Vec<u32> = Vec::new();
    let mut frontier = vec![g];
    for _ in 0..MAX_NESTING {
        let mut next = Vec::new();
        for local in 0..module.functions.len() as u32 {
            let Some(h) = view.function_id(m, local) else {
                continue;
            };
            if view
                .function_parent(h)
                .is_some_and(|p| frontier.contains(&p))
                && !out.contains(&h)
                && h != g
            {
                next.push(h);
            }
        }
        if next.is_empty() {
            break;
        }
        out.extend(next.iter().copied());
        frontier = next;
    }
    out
}

/// A check one function's body makes: (kind, via, name, rule, location).
type BodyCheck = (
    RouteCheckKind,
    RouteCheckVia,
    String,
    Option<String>,
    Location,
);

/// True when a value holds the current user: a principal row's path, or one of `extra`.
pub(crate) fn is_principal(cx: &Cx<'_>, v: ValueRef, extra: &[ValueRef]) -> bool {
    if extra.contains(&v) {
        return true;
    }
    let Some(fam) = cx.family(v.func) else {
        return false;
    };
    cx.view
        .paths(v)
        .iter()
        .any(|p| !cx.specs.principals(fam, p).is_empty())
}

/// The checks the body of one function makes.
fn body_checks(cx: &mut Cx<'_>, h: u32, principals: &[ValueRef]) -> Vec<BodyCheck> {
    let Some(func) = cx.function(h) else {
        return Vec::new();
    };
    let Some(fam) = cx.family(h) else {
        return Vec::new();
    };
    if !cx.spend(func.values.len() as u64 + func.calls.len() as u64) {
        return Vec::new();
    }
    let mut out: Vec<BodyCheck> = Vec::new();
    for (ci, call) in func.calls.iter().enumerate() {
        for p in cx.view.callee_paths(h, ci as u32) {
            for r in cx.specs.checks(fam, CheckSite::Call, p) {
                if let Some(k) = r.kind {
                    out.push((
                        kind_of(k),
                        RouteCheckVia::Call,
                        p.to_string(),
                        Some(r.id.clone()),
                        cx.location(h, call.span),
                    ));
                }
            }
        }
    }
    let mut read_matched: BTreeSet<u32> = BTreeSet::new();
    for (vi, value) in func.values.iter().enumerate() {
        if !matches!(value.kind, ValueKind::Field { .. }) {
            continue;
        }
        let r = ValueRef {
            func: h,
            value: vi as u32,
        };
        for p in cx.view.paths(r) {
            for row in cx.specs.checks(fam, CheckSite::Read, p) {
                if let Some(k) = row.kind {
                    read_matched.insert(vi as u32);
                    out.push((
                        kind_of(k),
                        RouteCheckVia::Read,
                        p.to_string(),
                        Some(row.id.clone()),
                        cx.location(h, value.span()),
                    ));
                }
            }
        }
    }
    for value in &func.values {
        let ValueKind::Op { op, operands } = &value.kind else {
            continue;
        };
        if !matches!(op, OpKind::Compare | OpKind::Unary) {
            continue;
        }
        let constant_other = |me: u32| {
            *op == OpKind::Unary
                || operands.iter().filter(|&&o| o != me).all(|&o| {
                    matches!(
                        func.value(o).map(|v| &v.kind),
                        Some(ValueKind::Const {
                            value: Const::Str(_)
                                | Const::Num(_)
                                | Const::Bool(_)
                                | Const::Null
                                | Const::Undefined
                        })
                    )
                })
        };
        for &o in operands {
            if read_matched.contains(&o) {
                continue;
            }
            let r = ValueRef { func: h, value: o };
            if is_principal(cx, r, principals) && constant_other(o) {
                let name = cx
                    .view
                    .paths(r)
                    .first()
                    .map_or("current user", |p| *p)
                    .to_string();
                out.push((
                    RouteCheckKind::Authentication,
                    RouteCheckVia::PrincipalTest,
                    name,
                    None,
                    cx.location(h, value.span()),
                ));
                continue;
            }
            // A field of the current user, or a method called on it (`user.has_role("x")`),
            // tested against a constant or negated: a role check.
            let attribute_of = match func.value(o).map(|v| &v.kind) {
                Some(ValueKind::Field { base, .. }) => Some(*base),
                Some(ValueKind::Call { call }) => func.call(*call).and_then(|c| c.receiver),
                _ => None,
            };
            if let Some(base) = attribute_of
                && is_principal(
                    cx,
                    ValueRef {
                        func: h,
                        value: base,
                    },
                    principals,
                )
                && constant_other(o)
            {
                let name = cx
                    .view
                    .paths(r)
                    .first()
                    .map_or("current user attribute", |p| *p)
                    .to_string();
                out.push((
                    RouteCheckKind::Role,
                    RouteCheckVia::PrincipalTest,
                    name,
                    None,
                    cx.location(h, value.span()),
                ));
            }
        }
    }
    out
}

/// The checks the handler and the functions it calls make, and the functions the policy
/// declares as checks that they call.
fn body_tree_checks(cx: &mut Cx<'_>, g: u32, principals: &[ValueRef]) -> Vec<RouteCheck> {
    let mut out = Vec::new();
    for (h, depth) in call_tree(cx, g) {
        let extra: &[ValueRef] = if h == g { principals } else { &[] };
        for (kind, via, name, rule, loc) in body_checks(cx, h, extra) {
            out.push(check(
                kind,
                via,
                CheckBasis::Spec,
                &name,
                rule.as_deref(),
                Some(loc),
            ));
        }
        if depth > 0
            && let Some(kind) = cx.declared(h)
        {
            let name = cx.view.qualname(h);
            let loc = cx.function_location(h);
            out.push(check(
                kind,
                RouteCheckVia::Call,
                CheckBasis::Policy,
                &name,
                None,
                Some(loc),
            ));
        }
    }
    out
}

/// The handler and the functions it calls, breadth first, with their call depth, bounded.
pub(crate) fn call_tree(cx: &mut Cx<'_>, g: u32) -> Vec<(u32, u32)> {
    let mut out: Vec<(u32, u32)> = vec![(g, 0)];
    let mut i = 0;
    while i < out.len() {
        let (h, depth) = out[i];
        i += 1;
        if depth >= cx.bounds.max_call_depth {
            continue;
        }
        let n = cx.function(h).map_or(0, |f| f.calls.len() as u32);
        for ci in 0..n {
            for t in cx.view.call_targets(h, ci) {
                if out.iter().any(|(x, _)| *x == t) {
                    continue;
                }
                if out.len() >= cx.bounds.max_functions_per_route {
                    cx.cap("max_functions_per_route", 1);
                    return out;
                }
                out.push((t, depth + 1));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dependency_names_are_read_from_annotation_text() {
        assert_eq!(
            dependency_name("Annotated[User, Depends(get_current_user)]", "Depends"),
            Some(("get_current_user".to_string(), false))
        );
        assert_eq!(
            dependency_name(
                "Annotated[User, Security(auth.current, scopes=['me'])]",
                "Security"
            ),
            Some(("auth.current".to_string(), false))
        );
        assert_eq!(
            dependency_name("Annotated[User, Depends(auth.holds('admin'))]", "Depends"),
            Some(("auth.holds".to_string(), true))
        );
        assert_eq!(
            dependency_name("Annotated[User, Depends()]", "Depends"),
            None
        );
        assert_eq!(
            dependency_name("Annotated[User, Depends(lambda: 1)]", "Depends"),
            None
        );
        assert_eq!(dependency_name("User", "Depends"), None);
        assert_eq!(dependency_name("Depends(x", "Depends"), None);
    }
}
