//! Object reads by a key the request supplies, and whether they are limited to the caller.
//!
//! An `object_reads` row names a call that reads a stored object (`Model.objects.get(pk=...)`,
//! `Model.findById(id)`), where its key or filter is, and where the model is named. For each
//! such call in a route's handler, or in a function the handler calls (bounded):
//!
//! * **Current user.** A value holds the current user when a principal row names it
//!   (`request.user`), when it is a handler parameter whose dependency authenticates, or when it
//!   is the result of a call to a function of the project that checks authentication or a role
//!   (one the accepted policy declares, or one whose body makes such a check).
//! * **Request key.** The key carries request data when the taint analysis found data from an
//!   enabled source in it, or when a walk back from it (through conversions such as `int(x)`,
//!   fields, branches and the arguments a called function received) reaches a handler
//!   parameter the route rule lists as request data. A value of the current user ends the walk:
//!   it is never a request key.
//! * **Ownership.** The read is `filtered` when its filter (or a call its receiver comes from,
//!   `filter(owner=request.user).get(pk=pk)`) holds a value of the current user; `checked` when,
//!   in the function that reads it (or the caller it returns the object to), the object or a
//!   field of it is compared with a value of the current user, passed together with one to a
//!   call, or passed to an ownership check; or when the route itself carries an ownership
//!   check. Otherwise `unchecked`.
//! * **Model.** The model is named by the flow crate's model naming
//!   (`hunterkai_flow::view::ProgramView::model_name`), the helper the stored-values stage
//!   pairs writes and reads with, in its display form: the name the code reads the model
//!   through (an import alias, a parameter's name, the name an argument's chain starts from).

use std::collections::{BTreeMap, BTreeSet};

use hunterkai_core::inventory::{ObjectRead, Ownership, RouteCheckKind};
use hunterkai_core::record::Location;
use hunterkai_flow::view::ValueRef;
use hunterkai_ir::{Call, OpKind, ParamKind, StrPart, ValueKind};
use hunterkai_misuse::mask_known_secrets;
use hunterkai_specs::pattern::PathPattern;
use hunterkai_specs::routes::{CheckSite, ObjectReadRule};

use super::Cx;
use super::checks::{call_tree, classify_function, is_principal};
use super::registrations::RouteDraft;

/// Steps of a walk down the receiver chain of a read, for its ownership filter.
const MAX_NAME_STEPS: usize = 16;

/// Container nesting followed inside a key argument.
const MAX_KEY_DEPTH: u32 = 3;

/// How a walk reaches functions the handler calls: per callee, the calls into it.
type Bindings<'a> = BTreeMap<u32, Vec<(u32, &'a Call)>>;

/// What the walks of one route need.
struct RouteScope<'a> {
    handler: u32,
    /// Handler parameters that receive request data (by value id).
    request_params: BTreeSet<u32>,
    /// Values that hold the current user besides principal rows (authenticating dependencies).
    principals: Vec<ValueRef>,
    bindings: Bindings<'a>,
}

/// The object reads of a route, and whether its handler reads the current user.
pub(crate) fn route_objects(
    cx: &mut Cx<'_>,
    d: &RouteDraft<'_>,
    principal_params: &[ValueRef],
    route_ownership: bool,
) -> (Vec<ObjectRead>, bool) {
    let Some(handler) = d.handler_fn else {
        return (Vec::new(), false);
    };
    let tree = call_tree(cx, handler);
    let mut bindings: Bindings<'_> = BTreeMap::new();
    for &(h, _) in &tree {
        let Some(func) = cx.function(h) else { continue };
        for (ci, call) in func.calls.iter().enumerate() {
            for t in cx.view.call_targets(h, ci as u32) {
                if t != h && tree.iter().any(|(x, _)| *x == t) {
                    bindings.entry(t).or_default().push((h, call));
                }
            }
        }
    }
    let mut principals = principal_params.to_vec();
    principals.extend(check_results(cx, &tree));
    let scope = RouteScope {
        handler,
        request_params: request_params(cx, d, handler),
        principals,
        bindings,
    };
    let mut reads: Vec<ObjectRead> = Vec::new();
    let mut reads_principal = !principal_params.is_empty();
    for &(h, _) in &tree {
        let Some(func) = cx.function(h) else { continue };
        let Some(fam) = cx.family(h) else { continue };
        if !cx.spend(func.values.len() as u64 + func.calls.len() as u64) {
            break;
        }
        if !reads_principal {
            reads_principal = (0..func.values.len() as u32)
                .any(|v| is_principal(cx, ValueRef { func: h, value: v }, &scope.principals));
        }
        for (ci, call) in func.calls.iter().enumerate() {
            let mut rules: Vec<&ObjectReadRule> = Vec::new();
            for p in cx.view.callee_paths(h, ci as u32) {
                for r in cx.specs.object_reads(fam, p) {
                    if !rules.iter().any(|x| x.id == r.id) {
                        rules.push(r);
                    }
                }
            }
            rules.sort_by(|a, b| a.id.cmp(&b.id));
            if let Some(rule) = rules.first() {
                let patterns: Vec<PathPattern> = rule
                    .paths
                    .to_vec()
                    .iter()
                    .filter_map(|p| PathPattern::parse(p).ok())
                    .collect();
                let callee = cx
                    .view
                    .callee_paths(h, ci as u32)
                    .into_iter()
                    .find(|p| patterns.iter().any(|pat| pat.matches(p)))
                    .unwrap_or_default()
                    .to_string();
                let at = (h, ci as u32);
                reads.push(read(cx, &scope, at, call, rule, &callee, route_ownership));
            }
        }
    }
    reads.sort_by(|a, b| {
        (&a.location.path, a.location.span.start_byte, &a.rule).cmp(&(
            &b.location.path,
            b.location.span.start_byte,
            &b.rule,
        ))
    });
    reads.dedup();
    (reads, reads_principal)
}

/// The results of the calls, in a route's call tree, to functions of the project that check
/// authentication or a role (declared so by the accepted policy, or found so from their bodies):
/// a check that signs the caller in hands back the current user (`user = await requireUser()`).
fn check_results(cx: &mut Cx<'_>, tree: &[(u32, u32)]) -> Vec<ValueRef> {
    let mut out = Vec::new();
    for &(h, _) in tree {
        let n = cx.function(h).map_or(0, |f| f.calls.len());
        for ci in 0..n {
            let targets = cx.view.call_targets(h, ci as u32);
            let signs_in = targets.into_iter().any(|g| {
                classify_function(cx, g, 0).iter().any(|i| {
                    matches!(
                        i.kind,
                        RouteCheckKind::Authentication | RouteCheckKind::Role
                    )
                })
            });
            if signs_in && let Some(call) = cx.function(h).and_then(|f| f.calls.get(ci)) {
                out.push(ValueRef {
                    func: h,
                    value: call.result,
                });
            }
        }
    }
    out
}

/// The handler parameters the route rule lists as request data.
fn request_params(cx: &Cx<'_>, d: &RouteDraft<'_>, handler: u32) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    let Some(spec) = &d.rule.request_params else {
        return out;
    };
    let Some(func) = cx.function(handler) else {
        return out;
    };
    let except_default: Vec<PathPattern> = spec
        .except_default
        .iter()
        .filter_map(|p| PathPattern::parse(p).ok())
        .collect();
    let except_type: Vec<PathPattern> = spec
        .except_type
        .iter()
        .filter_map(|p| PathPattern::parse(p).ok())
        .collect();
    let positional = func
        .params
        .iter()
        .filter(|p| p.kind != ParamKind::Receiver)
        .enumerate();
    for (position, p) in positional {
        if (position as u32) < spec.from {
            continue;
        }
        let default_paths: Vec<&str> = cx
            .view
            .param_default(handler, p)
            .map(|dv| cx.view.paths(dv))
            .unwrap_or_default();
        let metadata = cx.view.param_metadata_paths(handler, p);
        if default_paths
            .iter()
            .chain(metadata.iter())
            .any(|x| except_default.iter().any(|pat| pat.matches(x)))
        {
            continue;
        }
        if cx
            .view
            .param_annotation_paths(handler, p)
            .iter()
            .any(|x| except_type.iter().any(|pat| pat.matches(x)))
        {
            continue;
        }
        out.insert(p.value);
    }
    out
}

/// One object read: call `at.1` of function `at.0`.
fn read(
    cx: &mut Cx<'_>,
    scope: &RouteScope<'_>,
    at: (u32, u32),
    call: &Call,
    rule: &ObjectReadRule,
    callee: &str,
    route_ownership: bool,
) -> ObjectRead {
    let h = at.0;
    let mut keys: Vec<ValueRef> = Vec::new();
    for r in &rule.key {
        for v in cx.args(h, call, r) {
            match &rule.key_field {
                Some(field) => keys.extend(cx.object_entry(v, field)),
                None => keys.push(v),
            }
        }
    }
    let leaves = key_leaves(cx, &keys);
    let request_key = leaves.iter().any(|v| request_supplied(cx, scope, *v));
    let mut ownership = Ownership::Unchecked;
    let mut ownership_location: Option<Location> = None;
    // The filter, or a call the receiver chain comes from, names the current user.
    let mut filters: Vec<ValueRef> = leaves.clone();
    filters.extend(call.args.iter().map(|a| ValueRef {
        func: h,
        value: a.value,
    }));
    let mut recv = call.receiver;
    let mut steps = 0;
    while let Some(r) = recv {
        steps += 1;
        if steps > MAX_NAME_STEPS {
            break;
        }
        let rv = ValueRef { func: h, value: r };
        match cx.call_of(rv) {
            Some((_, c)) => {
                filters.extend(c.args.iter().map(|a| ValueRef {
                    func: h,
                    value: a.value,
                }));
                recv = c.receiver;
            }
            None => match cx.value(rv).map(|v| &v.kind) {
                Some(ValueKind::Field { base, .. }) => recv = Some(*base),
                _ => break,
            },
        }
    }
    for v in key_leaves(cx, &filters) {
        if principal_derived(cx, scope, v) {
            ownership = Ownership::Filtered;
            ownership_location = Some(cx.location(h, call.span));
            break;
        }
    }
    if ownership == Ownership::Unchecked
        && let Some(loc) = ownership_check(
            cx,
            scope,
            h,
            ValueRef {
                func: h,
                value: call.result,
            },
        )
    {
        ownership = Ownership::Checked;
        ownership_location = Some(loc);
    }
    if ownership == Ownership::Unchecked && route_ownership {
        ownership = Ownership::Checked;
    }
    // Models are named as the stored-values stage names them (`ProgramView::model_name`).
    let model = cx
        .view
        .model_name(at.0, at.1, &rule.model)
        .unwrap_or_else(|| "?".into());
    ObjectRead {
        model: mask_known_secrets(&model),
        call: callee.to_string(),
        rule: rule.id.clone(),
        location: cx.location(h, call.span),
        request_key,
        ownership,
        ownership_location,
    }
}

/// The leaf values of key arguments: entries of object, dict and list literals, a few levels
/// deep, and the arguments themselves.
fn key_leaves(cx: &Cx<'_>, keys: &[ValueRef]) -> Vec<ValueRef> {
    let mut out = Vec::new();
    let mut stack: Vec<(ValueRef, u32)> = keys.iter().map(|k| (*k, 0)).collect();
    while let Some((v, depth)) = stack.pop() {
        if out.len() >= cx.bounds.max_walk {
            break;
        }
        out.push(v);
        if depth >= MAX_KEY_DEPTH {
            continue;
        }
        if let Some(ValueKind::Container { entries, .. }) = cx.value(v).map(|x| &x.kind) {
            for e in entries {
                stack.push((
                    ValueRef {
                        func: v.func,
                        value: e.value,
                    },
                    depth + 1,
                ));
                if let Some(hunterkai_ir::EntryKey::Computed { value }) = &e.key {
                    stack.push((
                        ValueRef {
                            func: v.func,
                            value: *value,
                        },
                        depth + 1,
                    ));
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The values a value is computed from, for the backward walks.
fn inputs(cx: &Cx<'_>, v: ValueRef) -> Vec<ValueRef> {
    let at = |value| ValueRef {
        func: v.func,
        value,
    };
    let Some(value) = cx.value(v) else {
        return Vec::new();
    };
    match &value.kind {
        ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
            inputs.iter().map(|&i| at(i)).collect()
        }
        ValueKind::Field { base, .. } => vec![at(*base)],
        ValueKind::Index { base, key } => vec![at(*base), at(*key)],
        ValueKind::Await { value }
        | ValueKind::Spread { value }
        | ValueKind::Checked { value, .. } => vec![at(*value)],
        ValueKind::Iter { iterable } => vec![at(*iterable)],
        ValueKind::Unpack { base, .. } => vec![at(*base)],
        ValueKind::Op { operands, .. } => operands.iter().map(|&o| at(o)).collect(),
        ValueKind::Concat { parts } => parts
            .iter()
            .filter_map(|p| match p {
                StrPart::Val { value } => Some(at(*value)),
                StrPart::Lit { .. } => None,
            })
            .collect(),
        ValueKind::Call { call } => {
            let Some(c) = cx.function(v.func).and_then(|f| f.call(*call)) else {
                return Vec::new();
            };
            let mut out: Vec<ValueRef> = c.args.iter().map(|a| at(a.value)).collect();
            out.extend(c.receiver.map(at));
            out
        }
        ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
            cx.view.origins(v).into_iter().filter(|o| *o != v).collect()
        }
        _ => Vec::new(),
    }
}

/// The caller values a parameter of a called function receives, through the calls of the
/// route's call tree.
fn caller_args(cx: &Cx<'_>, scope: &RouteScope<'_>, v: ValueRef) -> Vec<ValueRef> {
    let Some(ValueKind::Param { param }) = cx.value(v).map(|x| &x.kind) else {
        return Vec::new();
    };
    let Some(func) = cx.function(v.func) else {
        return Vec::new();
    };
    let Some(p) = func.params.get(*param as usize) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (caller, call) in scope.bindings.get(&v.func).map_or(&[][..], Vec::as_slice) {
        let at = |value| ValueRef {
            func: *caller,
            value,
        };
        if p.kind == ParamKind::Receiver {
            out.extend(call.receiver.map(at));
            continue;
        }
        if let Some(a) = call
            .args
            .iter()
            .find(|a| a.keyword.as_deref() == Some(p.name.as_str()))
        {
            out.push(at(a.value));
            continue;
        }
        let position = func
            .params
            .iter()
            .filter(|q| q.kind != ParamKind::Receiver && q.index < p.index)
            .count();
        if let Some(a) = call
            .args
            .iter()
            .filter(|a| a.keyword.is_none() && a.spread.is_none())
            .nth(position)
        {
            out.push(at(a.value));
        }
    }
    out
}

/// True when a value carries data the request supplies (see the module documentation).
fn request_supplied(cx: &mut Cx<'_>, scope: &RouteScope<'_>, start: ValueRef) -> bool {
    let mut seen: BTreeSet<ValueRef> = BTreeSet::new();
    let mut stack = vec![start];
    while let Some(v) = stack.pop() {
        if !seen.insert(v) {
            continue;
        }
        if seen.len() > cx.bounds.max_walk {
            cx.cap("max_walk", 1);
            return false;
        }
        if is_principal(cx, v, &scope.principals) {
            continue;
        }
        if cx.view.carries_source_data(v) || cx.view.is_source(v) {
            return true;
        }
        if let Some(ValueKind::Param { .. }) = cx.value(v).map(|x| &x.kind) {
            if v.func == scope.handler && scope.request_params.contains(&v.value) {
                return true;
            }
            stack.extend(caller_args(cx, scope, v));
            continue;
        }
        // Reads of fields of the current user (`request.user.id`) are not request keys.
        if let Some(ValueKind::Field { base, .. }) = cx.value(v).map(|x| &x.kind)
            && is_principal(
                cx,
                ValueRef {
                    func: v.func,
                    value: *base,
                },
                &scope.principals,
            )
        {
            continue;
        }
        stack.extend(inputs(cx, v));
    }
    false
}

/// True when a value holds, or is computed from, the current user.
fn principal_derived(cx: &mut Cx<'_>, scope: &RouteScope<'_>, start: ValueRef) -> bool {
    let mut seen: BTreeSet<ValueRef> = BTreeSet::new();
    let mut stack = vec![start];
    while let Some(v) = stack.pop() {
        if !seen.insert(v) {
            continue;
        }
        if seen.len() > cx.bounds.max_walk {
            cx.cap("max_walk", 1);
            return false;
        }
        if is_principal(cx, v, &scope.principals) {
            return true;
        }
        if let Some(ValueKind::Param { .. }) = cx.value(v).map(|x| &x.kind) {
            stack.extend(caller_args(cx, scope, v));
            continue;
        }
        stack.extend(inputs(cx, v));
    }
    false
}

/// The values of a function computed from `start` (the object read): fields, awaits, merges
/// and the results of methods called on it.
fn derived_from(cx: &Cx<'_>, start: ValueRef) -> BTreeSet<u32> {
    let mut derived: BTreeSet<u32> = BTreeSet::from([start.value]);
    let Some(func) = cx.function(start.func) else {
        return derived;
    };
    for _ in 0..4 {
        let before = derived.len();
        for (vi, value) in func.values.iter().enumerate() {
            let vi = vi as u32;
            if derived.contains(&vi) {
                continue;
            }
            let from = match &value.kind {
                ValueKind::Field { base, .. } | ValueKind::Index { base, .. } => {
                    derived.contains(base)
                }
                ValueKind::Await { value } | ValueKind::Checked { value, .. } => {
                    derived.contains(value)
                }
                ValueKind::Unpack { base, .. } => derived.contains(base),
                ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                    inputs.iter().any(|i| derived.contains(i))
                }
                ValueKind::Call { call } => func
                    .call(*call)
                    .and_then(|c| c.receiver)
                    .is_some_and(|r| derived.contains(&r)),
                _ => false,
            };
            if from {
                derived.insert(vi);
            }
        }
        if derived.len() == before {
            break;
        }
    }
    derived
}

/// Where the object read in `h` (its result `result`) is compared with the current user or
/// passed to an ownership check, in `h` or in a caller it is returned to.
fn ownership_check(
    cx: &mut Cx<'_>,
    scope: &RouteScope<'_>,
    h: u32,
    result: ValueRef,
) -> Option<Location> {
    let derived = derived_from(cx, result);
    if let Some(loc) = check_in(cx, scope, h, &derived) {
        return Some(loc);
    }
    let returned = cx
        .function(h)
        .is_some_and(|f| f.returns.iter().any(|r| derived.contains(r)));
    if !returned {
        return None;
    }
    for (caller, call) in scope.bindings.get(&h).map_or(&[][..], Vec::as_slice) {
        let d = derived_from(
            cx,
            ValueRef {
                func: *caller,
                value: call.result,
            },
        );
        if let Some(loc) = check_in(cx, scope, *caller, &d) {
            return Some(loc);
        }
    }
    None
}

/// A comparison of a derived value with the current user, or a call that receives a derived
/// value together with the current user or is an ownership check, in function `h`.
fn check_in(
    cx: &mut Cx<'_>,
    scope: &RouteScope<'_>,
    h: u32,
    derived: &BTreeSet<u32>,
) -> Option<Location> {
    let func = cx.function(h)?;
    let fam = cx.family(h)?;
    for value in &func.values {
        let ValueKind::Op {
            op: OpKind::Compare,
            operands,
        } = &value.kind
        else {
            continue;
        };
        let has_derived = operands.iter().any(|o| derived.contains(o));
        if has_derived
            && operands
                .iter()
                .filter(|o| !derived.contains(o))
                .any(|o| principal_derived(cx, scope, ValueRef { func: h, value: *o }))
        {
            return Some(cx.location(h, value.span()));
        }
    }
    for (ci, call) in func.calls.iter().enumerate() {
        let operands: Vec<u32> = call
            .receiver
            .into_iter()
            .chain(call.args.iter().map(|a| a.value))
            .collect();
        if !operands.iter().any(|o| derived.contains(o)) {
            continue;
        }
        let ownership_row = cx.view.callee_paths(h, ci as u32).iter().any(|p| {
            cx.specs
                .checks(fam, CheckSite::Call, p)
                .iter()
                .any(|r| r.kind == Some(hunterkai_specs::routes::CheckKind::Ownership))
        });
        if ownership_row
            || operands
                .iter()
                .filter(|o| !derived.contains(o))
                .any(|o| principal_derived(cx, scope, ValueRef { func: h, value: *o }))
        {
            return Some(cx.location(h, call.span));
        }
    }
    None
}

/// True when any check of a route is an ownership check.
pub(crate) fn has_ownership_check(checks: &[hunterkai_core::inventory::RouteCheck]) -> bool {
    checks.iter().any(|c| c.kind == RouteCheckKind::Ownership)
}
