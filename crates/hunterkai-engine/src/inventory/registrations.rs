//! Route registrations, mounts and router constructors, and the full paths they give.
//!
//! * **Owners.** A route is registered on something: the router, blueprint or application in
//!   the receiver of the registration (`router.get(...)`, `@bp.route(...)`), named by where that
//!   value comes from (its constructor call, through module-level names and imports), or the
//!   module itself when the registration has no receiver (`path(...)` in a URL configuration).
//!   Routes of one owner are siblings.
//! * **Mounts.** A mount row mounts owners under a prefix (`app.use("/api", router)`,
//!   `include("shop.urls")`). A mounted value that is no owner but a function of the project or
//!   a known check is middleware: it runs before every route the owner registers or mounts after
//!   it, in the same function, under the mount's prefix.
//! * **Constructors.** An owner row gives an owner its own prefix and dependencies
//!   (`APIRouter(prefix="/items", dependencies=[...])`); a mount's prefix comes before it, or
//!   replaces it when the row says so.
//! * **Handlers.** A handler is a function of the scan, or a class of the scan whose methods
//!   answer the methods the row lists (`View.as_view()` stands for the class `View`).
//!
//! A registration whose handler is not code of the scan, whose path is not a constant, or whose
//! mounted value is not an owner of the scan becomes an [`UnresolvedRoute`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use hunterkai_core::inventory::{RouteHandler, UnresolvedReason, UnresolvedRoute};
use hunterkai_core::record::Location;
use hunterkai_core::{LangFamily, Span};
use hunterkai_flow::view::ValueRef;
use hunterkai_ir::{
    BindingTarget, Call, Const, EntryKey, ExportTarget, OpKind, ValueId, ValueKind,
};
use hunterkai_specs::ArgRef;
use hunterkai_specs::routes::{FileSegment, MountRule, RouteKind, RouteRule, is_http_method};

use super::Cx;

/// What a route is registered on.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum OwnerKey {
    /// A router, blueprint or application object, named by its origin value.
    Object(ValueRef),
    /// A module (a URL configuration).
    Module(u32),
    /// Files of a directory (file conventions and directives).
    Directory(String),
}

/// A URL path part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PathPart {
    /// A constant.
    Known(String),
    /// Present but not a constant.
    Unknown,
    /// Not given.
    Absent,
}

/// Something that runs before a handler, attached to a registration, an owner or a mount.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Attached {
    /// A middleware value.
    Middleware(ValueRef),
    /// A dependency value (`Depends(x)`).
    Dependency(ValueRef),
}

/// A handler of a registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Handler {
    Function(u32),
    Class(u32),
}

/// One registration of one handler.
pub(crate) struct Registration<'s> {
    pub rule: &'s RouteRule,
    pub pack: &'s str,
    pub site: Location,
    /// The function the registration runs in, and its position there (middleware order).
    pub func: u32,
    pub start: u32,
    pub owner: OwnerKey,
    pub path: PathPart,
    pub methods: Vec<String>,
    pub handler: Handler,
    pub attached: Vec<Attached>,
}

/// One mount.
pub(crate) struct Mount<'s> {
    pub rule: &'s MountRule,
    pub func: u32,
    pub start: u32,
    pub parent: OwnerKey,
    pub child: OwnerKey,
    pub prefix: PathPart,
    pub attached: Vec<Attached>,
}

/// Middleware an owner runs before what it registers or mounts later in the same function.
pub(crate) struct OwnerUse {
    pub owner: OwnerKey,
    pub func: u32,
    pub start: u32,
    pub prefix: PathPart,
    pub value: ValueRef,
    /// Runs before every route of the owner, whatever the order.
    pub whole: bool,
}

/// An owner's own prefix and dependencies, from its constructor.
#[derive(Default)]
pub(crate) struct OwnerSetup {
    pub prefix: Option<PathPart>,
    pub attached: Vec<Attached>,
}

/// Everything [`find`] found.
#[derive(Default)]
pub(crate) struct Found<'s> {
    pub registrations: Vec<Registration<'s>>,
    pub mounts: Vec<Mount<'s>>,
    pub uses: Vec<OwnerUse>,
    pub setups: BTreeMap<OwnerKey, OwnerSetup>,
    pub unresolved: Vec<UnresolvedRoute>,
    /// Registrations, mounts and unresolved registrations left out because they are in test,
    /// fixture, example or build-tool code.
    pub test_code: u64,
}

/// A route before its checks are collected: one method on one full path.
pub(crate) struct RouteDraft<'s> {
    pub rule: &'s RouteRule,
    pub pack: &'s str,
    pub method: String,
    pub path: Option<String>,
    pub registration: Location,
    /// The function that answers (absent for a class whose methods are all inherited from a
    /// library).
    pub handler_fn: Option<u32>,
    /// The class of a class-based handler.
    pub handler_class: Option<u32>,
    pub handler: RouteHandler,
    pub group: String,
    /// Middleware and dependencies of the registration, its owner and its mounts.
    pub attached: Vec<Attached>,
    /// An action (a Server Action): no URL path of its own.
    pub action: bool,
}

/// A mount candidate whose mounted values are classified once every owner is known.
struct PendingMount<'s> {
    rule: &'s MountRule,
    func: u32,
    call: &'s Call,
    parent: OwnerKey,
    /// The prefix of a mount written as a route's handler.
    handler_prefix: Option<PathPart>,
}

/// Find every registration, mount and constructor of the program.
pub(crate) fn find<'s>(cx: &mut Cx<'s>) -> Found<'s> {
    let mut found = Found::default();
    let mut pending: Vec<PendingMount<'s>> = Vec::new();
    let view = cx.view;
    for f in 0..view.function_count() {
        let Some(func) = view.function(f) else {
            continue;
        };
        let Some(fam) = cx.family(f) else { continue };
        if !cx.spend(func.calls.len() as u64 + func.decorators.len() as u64 + 1) {
            break;
        }
        for (ci, call) in func.calls.iter().enumerate() {
            let paths = view.callee_paths(f, ci as u32);
            if paths.is_empty() {
                continue;
            }
            let mut route_rules: Vec<(&RouteRule, &str)> = Vec::new();
            let mut mount_rules: Vec<&MountRule> = Vec::new();
            for p in &paths {
                for (r, pack) in cx.specs.route_calls(fam, p) {
                    if !route_rules.iter().any(|(x, _)| x.id == r.id) {
                        route_rules.push((r, pack));
                    }
                }
                for r in cx.specs.route_mounts(fam, p) {
                    if !mount_rules.iter().any(|x| x.id == r.id) {
                        mount_rules.push(r);
                    }
                }
                for r in cx.specs.route_owners(fam, p) {
                    let owner = OwnerKey::Object(ValueRef {
                        func: f,
                        value: call.result,
                    });
                    let setup = found.setups.entry(owner).or_default();
                    if let Some(a) = &r.prefix_arg
                        && let Some(&v) = cx.args(f, call, a).first()
                    {
                        setup.prefix = Some(path_part(cx, v));
                    }
                    if let Some(a) = &r.dependencies_arg {
                        for v in cx.args(f, call, a) {
                            let listed = dependency_list(cx, v, call.span.start_byte);
                            setup.attached.extend(listed);
                        }
                    }
                }
            }
            route_rules.sort_by(|a, b| a.0.id.cmp(&b.0.id));
            mount_rules.sort_by(|a, b| a.id.cmp(&b.id));
            for (rule, pack) in route_rules {
                call_registration(cx, &mut found, &mut pending, f, call, rule, pack);
            }
            for rule in mount_rules.into_iter().filter(|r| !r.as_handler) {
                pending.push(PendingMount {
                    rule,
                    func: f,
                    call,
                    parent: owner_of_receiver(cx, f, call),
                    handler_prefix: None,
                });
            }
        }
        decorator_registrations(cx, &mut found, f);
    }
    conventions(cx, &mut found);
    resolve_mounts(cx, &mut found, pending);
    leave_out_test_code(cx, &mut found);
    found
}

/// True when a function lies in test, fixture, example or build-tool code: code the deployed
/// application does not serve. Tests often build an application of their own and mount the
/// project's routers on it, which would list every route again under the test's prefixes.
fn in_test_code(cx: &Cx<'_>, f: u32) -> bool {
    cx.view
        .function_module(f)
        .and_then(|m| cx.view.module(m))
        .is_some_and(|m| hunterkai_misuse::is_non_production_path(&m.path))
}

/// Leave out what test, fixture, example and build-tool code registers or mounts, and count it.
fn leave_out_test_code(cx: &Cx<'_>, found: &mut Found<'_>) {
    let before =
        found.registrations.len() + found.mounts.len() + found.uses.len() + found.unresolved.len();
    found.registrations.retain(|r| !in_test_code(cx, r.func));
    found.mounts.retain(|m| !in_test_code(cx, m.func));
    found.uses.retain(|u| !in_test_code(cx, u.func));
    found
        .unresolved
        .retain(|u| !hunterkai_misuse::is_non_production_path(&u.location.path));
    let after =
        found.registrations.len() + found.mounts.len() + found.uses.len() + found.unresolved.len();
    found.test_code = (before - after) as u64;
}

/// The owner a call registers on: its receiver's origin, or its module without a receiver.
fn owner_of_receiver(cx: &Cx<'_>, f: u32, call: &Call) -> OwnerKey {
    match call.receiver {
        Some(r) => owner_of(cx, ValueRef { func: f, value: r }),
        None => OwnerKey::Module(cx.view.function_module(f).unwrap_or(0)),
    }
}

/// The owner a value names: the first call among its origins (a constructor), else its first
/// origin, else the value itself.
fn owner_of(cx: &Cx<'_>, v: ValueRef) -> OwnerKey {
    let origins = cx.view.origins(v);
    let call = origins.iter().find(|o| cx.call_of(**o).is_some());
    OwnerKey::Object(*call.or(origins.first()).unwrap_or(&v))
}

fn path_part(cx: &Cx<'_>, v: ValueRef) -> PathPart {
    match cx.view.const_str(v) {
        Some(s) => PathPart::Known(s),
        None => PathPart::Unknown,
    }
}

/// Most URL paths one path argument lists; the rest are counted at the bound.
const MAX_LISTED_PATHS: usize = 16;

/// The URL paths a path argument holds: one string, or a list of strings (`app.get(["/a",
/// "/b"], handler)`), each a route of its own. One `Unknown` when any part is not a constant.
fn path_parts(cx: &mut Cx<'_>, v: ValueRef) -> Vec<PathPart> {
    match cx.strings(v) {
        Some(mut list) if !list.is_empty() => {
            let mut seen = BTreeSet::new();
            list.retain(|s| seen.insert(s.clone()));
            if list.len() > MAX_LISTED_PATHS {
                cx.cap("max_listed_paths", (list.len() - MAX_LISTED_PATHS) as u64);
                list.truncate(MAX_LISTED_PATHS);
            }
            list.into_iter().map(PathPart::Known).collect()
        }
        _ => vec![PathPart::Unknown],
    }
}

/// The paths of a registration's path argument; `Absent` when it has none.
fn arg_paths(cx: &mut Cx<'_>, f: u32, call: Option<&Call>, arg: Option<&ArgRef>) -> Vec<PathPart> {
    match (arg, call) {
        (Some(a), Some(c)) => match cx.args(f, c, a).first() {
            Some(&v) => path_parts(cx, v),
            None => vec![PathPart::Absent],
        },
        _ => vec![PathPart::Absent],
    }
}

/// A value a call adds to the list it is called on (`guards.append(x)`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Addition {
    /// Where the call starts, in the function of `value`.
    start: u32,
    /// An element, or a list of them.
    value: ValueRef,
}

/// What the calls of the program add to lists, by the value a list comes from.
pub(crate) type Additions = HashMap<ValueRef, Vec<Addition>>;

/// The program's [`Additions`]: the propagator rows that write into their receiver say which
/// calls add to it.
fn additions(cx: &mut Cx<'_>) -> Rc<Additions> {
    if let Some(known) = &cx.additions {
        return known.clone();
    }
    let (view, specs) = (cx.view, cx.specs);
    // What the rows say a method adds, as they name a method of a value of unknown type.
    let mut added_by: HashMap<(LangFamily, &str), Vec<&ArgRef>> = HashMap::new();
    let mut out = Additions::new();
    'program: for f in 0..view.function_count() {
        let (Some(func), Some(fam)) = (view.function(f), cx.family(f)) else {
            continue;
        };
        if !cx.spend(func.calls.len() as u64 + 1) {
            break;
        }
        for call in &func.calls {
            let (Some(method), Some(receiver)) = (&call.method, call.receiver) else {
                continue;
            };
            let added: Vec<Addition> = added_by
                .entry((fam, method.as_str()))
                .or_insert_with(|| {
                    specs
                        .propagators(fam, &format!("?.{method}"))
                        .into_iter()
                        .filter(|row| row.to.as_ref().is_some_and(ArgRef::is_receiver))
                        .flat_map(|row| &row.from)
                        .filter(|from| !from.is_receiver())
                        .collect()
                })
                .iter()
                .flat_map(|from| cx.args(f, call, from))
                .map(|value| Addition {
                    start: call.span.start_byte,
                    value,
                })
                .collect();
            if added.is_empty() {
                continue;
            }
            for list in view.origins(ValueRef {
                func: f,
                value: receiver,
            }) {
                if !cx.spend(added.len() as u64) {
                    break 'program;
                }
                out.entry(list).or_default().extend(&added);
            }
        }
    }
    let out = Rc::new(out);
    cx.additions = Some(out.clone());
    out
}

/// The dependencies a `dependencies=[...]` argument lists, those of the lists it spreads
/// (`[*common, Depends(x)]`) or adds (`common + [Depends(x)]`) and those calls add to a list
/// (`guards.append(Depends(x))`) included. A part that is no list literal counts as one
/// dependency: what it holds is not known, so it is listed by its name. The registration reads
/// the list at `at`: what its own function adds later comes too late.
fn dependency_list(cx: &mut Cx<'_>, v: ValueRef, at: u32) -> Vec<Attached> {
    let additions = additions(cx);
    let mut out: Vec<Attached> = Vec::new();
    let mut seen: BTreeSet<ValueRef> = BTreeSet::new();
    let mut lists = vec![v];
    while let Some(list) = lists.pop() {
        let mut parts = cx.view.origins(list);
        if parts.is_empty() {
            parts.push(list);
        }
        for part in parts {
            if !seen.insert(part) {
                continue;
            }
            if let Some(added) = additions.get(&part) {
                if !cx.spend(added.len() as u64) {
                    return out;
                }
                let in_time = |a: &&Addition| a.value.func != v.func || a.start < at;
                lists.extend(added.iter().filter(in_time).map(|a| a.value));
            }
            let within = |value: ValueId| ValueRef {
                func: part.func,
                value,
            };
            match cx.value(part).map(|x| &x.kind) {
                Some(ValueKind::Container { entries, .. }) => {
                    if !cx.spend(entries.len() as u64 + 1) {
                        return out;
                    }
                    for e in entries {
                        match e.key {
                            Some(EntryKey::Spread) => lists.push(within(e.value)),
                            _ => out.push(Attached::Dependency(within(e.value))),
                        }
                    }
                }
                Some(ValueKind::Op {
                    op: OpKind::Arith,
                    operands,
                }) => lists.extend(operands.iter().map(|&o| within(o))),
                // `dependencies=None`, or the position `insert` takes.
                Some(ValueKind::Const { .. }) | None => {}
                Some(_) => out.push(Attached::Dependency(part)),
            }
        }
    }
    out
}

/// The methods of a registration: its own method name, a methods argument, or the rule's
/// default.
fn methods(cx: &Cx<'_>, rule: &RouteRule, f: u32, call: Option<&Call>) -> Vec<String> {
    if rule.method_from_name
        && let Some(m) = call.and_then(|c| c.method.as_deref())
    {
        let upper = m.to_ascii_uppercase();
        if is_http_method(&upper) && upper != "ANY" {
            return vec![upper];
        }
    }
    if let (Some(a), Some(call)) = (&rule.method_arg, call)
        && let Some(&v) = cx.args(f, call, a).first()
        && let Some(list) = cx.strings(v)
    {
        let mut out: Vec<String> = list
            .iter()
            .map(|m| m.to_ascii_uppercase())
            .filter(|m| is_http_method(m))
            .collect();
        out.sort();
        out.dedup();
        if !out.is_empty() {
            return out;
        }
    }
    rule.default_methods()
}

fn unresolved(
    cx: &Cx<'_>,
    rule: &str,
    f: u32,
    span: Span,
    reason: UnresolvedReason,
) -> UnresolvedRoute {
    UnresolvedRoute {
        rule: rule.to_string(),
        location: cx.location(f, span),
        reason,
    }
}

/// The handlers a value holds: functions of the scan (also in a list), or classes (a class
/// object, or a call on one such as `View.as_view()`).
fn handlers_of(cx: &Cx<'_>, v: ValueRef) -> Vec<Handler> {
    let mut out: Vec<Handler> = cx
        .view
        .functions_of(v)
        .into_iter()
        .map(Handler::Function)
        .collect();
    let mut classes = cx.view.classes_of(v);
    if classes.is_empty()
        && let Some((_, call)) = cx.call_of(v)
        && let Some(recv) = call.receiver
    {
        classes = cx.view.classes_of(ValueRef {
            func: v.func,
            value: recv,
        });
    }
    out.extend(classes.into_iter().map(Handler::Class));
    out
}

/// A mount rule written as a route's handler (`include(...)`) that a value is a call of.
fn handler_mount<'s>(cx: &Cx<'s>, v: ValueRef) -> Option<(&'s MountRule, &'s Call)> {
    let (ci, call) = cx.call_of(v)?;
    let fam = cx.family(v.func)?;
    cx.view.callee_paths(v.func, ci).iter().find_map(|p| {
        cx.specs
            .route_mounts(fam, p)
            .into_iter()
            .find(|r| r.as_handler)
            .map(|r| (r, call))
    })
}

/// Calls a receiver chain of method calls is followed through, at most.
const MAX_CHAIN: usize = 16;

/// The innermost call of a receiver chain of calls (`app.route(...)` in
/// `app.route(...).get(a).post(b)`), when the receiver is a call at all.
fn chain_start<'s>(cx: &Cx<'s>, f: u32, call: &'s Call) -> Option<&'s Call> {
    let mut current: Option<&'s Call> = None;
    let mut recv = call.receiver;
    for _ in 0..MAX_CHAIN {
        let Some(r) = recv else { break };
        match cx.call_of(ValueRef { func: f, value: r }) {
            Some((_, c)) => {
                current = Some(c);
                recv = c.receiver;
            }
            None => break,
        }
    }
    current
}

#[allow(clippy::too_many_arguments)]
fn call_registration<'s>(
    cx: &mut Cx<'s>,
    found: &mut Found<'s>,
    pending: &mut Vec<PendingMount<'s>>,
    f: u32,
    call: &'s Call,
    rule: &'s RouteRule,
    pack: &'s str,
) {
    let site = cx.location(f, call.span);
    let mut paths = arg_paths(cx, f, Some(call), rule.path_arg.as_ref());
    let mut owner = owner_of_receiver(cx, f, call);
    // `app.route("/books").get(a).post(b)`: the path and the owner come from the call the
    // receiver chain starts from.
    if let Some(a) = &rule.receiver_path_arg
        && let Some(first) = chain_start(cx, f, call)
    {
        paths = match cx.args(f, first, a).first() {
            Some(&v) => path_parts(cx, v),
            None => vec![PathPart::Unknown],
        };
        owner = owner_of_receiver(cx, f, first);
    }
    // Express-style registrations: every argument from a position on is a callback, the last
    // the handler. A leading string there is the path, never a callback.
    let (handler_values, mut attached): (Vec<ValueRef>, Vec<Attached>) = match rule.handler_from {
        Some(from) => {
            let mut values: Vec<ValueRef> = cx
                .flat_args_from(f, call, from)
                .into_iter()
                .filter(|v| !cx.is_string(*v))
                .collect();
            match values.pop() {
                Some(last) => (
                    vec![last],
                    values.into_iter().map(Attached::Middleware).collect(),
                ),
                None => (Vec::new(), Vec::new()),
            }
        }
        None => {
            let mut values = Vec::new();
            for r in &rule.handler {
                values.extend(cx.args(f, call, r));
                if !values.is_empty() {
                    break;
                }
            }
            (values, Vec::new())
        }
    };
    if let Some(a) = &rule.dependencies_arg {
        for v in cx.args(f, call, a) {
            attached.extend(dependency_list(cx, v, call.span.start_byte));
        }
    }
    let methods = methods(cx, rule, f, Some(call));
    let mut any = false;
    for hv in handler_values {
        if let Some((mrule, mcall)) = handler_mount(cx, hv) {
            for path in &paths {
                pending.push(PendingMount {
                    rule: mrule,
                    func: f,
                    call: mcall,
                    parent: owner.clone(),
                    handler_prefix: Some(path.clone()),
                });
            }
            any = true;
            continue;
        }
        for h in handlers_of(cx, hv) {
            any = true;
            for path in &paths {
                found.registrations.push(Registration {
                    rule,
                    pack,
                    site: site.clone(),
                    func: f,
                    start: call.span.start_byte,
                    owner: owner.clone(),
                    path: path.clone(),
                    methods: methods.clone(),
                    handler: h,
                    attached: attached.clone(),
                });
            }
        }
    }
    if !any {
        found.unresolved.push(unresolved(
            cx,
            &rule.id,
            f,
            call.span,
            UnresolvedReason::Handler,
        ));
    }
}

/// Registrations by decorators of a function.
fn decorator_registrations<'s>(cx: &mut Cx<'s>, found: &mut Found<'s>, f: u32) {
    let view = cx.view;
    let Some(func) = view.function(f) else { return };
    if func.decorators.is_empty() {
        return;
    }
    let (Some(parent), Some(fam)) = (view.function_parent(f), cx.family(f)) else {
        return;
    };
    let Some(pfunc) = view.function(parent) else {
        return;
    };
    for d in &func.decorators {
        let dcall = d.call.and_then(|c| pfunc.call(c));
        let mut paths: Vec<&str> = view.paths(ValueRef {
            func: parent,
            value: d.value,
        });
        if let Some(c) = d.call {
            paths.extend(view.callee_paths(parent, c));
        }
        let mut rules: Vec<(&'s RouteRule, &'s str)> = Vec::new();
        for p in &paths {
            for (r, pack) in cx.specs.route_decorators(fam, p) {
                if !rules.iter().any(|(x, _)| x.id == r.id) {
                    rules.push((r, pack));
                }
            }
        }
        rules.sort_by(|a, b| a.0.id.cmp(&b.0.id));
        for (rule, pack) in rules {
            let paths = arg_paths(cx, parent, dcall, rule.path_arg.as_ref());
            let mut attached = Vec::new();
            if let (Some(a), Some(c)) = (&rule.dependencies_arg, dcall) {
                for v in cx.args(parent, c, a) {
                    attached.extend(dependency_list(cx, v, d.span.start_byte));
                }
            }
            let owner = match dcall {
                Some(c) => owner_of_receiver(cx, parent, c),
                None => OwnerKey::Module(view.function_module(f).unwrap_or(0)),
            };
            let methods = methods(cx, rule, parent, dcall);
            for path in paths {
                found.registrations.push(Registration {
                    rule,
                    pack,
                    site: cx.location(parent, d.span),
                    func: parent,
                    start: d.span.start_byte,
                    owner: owner.clone(),
                    path,
                    methods: methods.clone(),
                    handler: Handler::Function(f),
                    attached: attached.clone(),
                });
            }
        }
    }
}

/// Registrations by file conventions and directives.
fn conventions<'s>(cx: &mut Cx<'s>, found: &mut Found<'s>) {
    let view = cx.view;
    for m in 0..view.module_count() {
        let (Some(module), Some(fam)) = (view.module(m), view.module_family(m)) else {
            continue;
        };
        let rules = cx.specs.route_conventions(fam);
        if rules.is_empty() {
            continue;
        }
        let Some(body) = view.function_id(m, 0) else {
            continue;
        };
        for (rule, pack) in rules {
            match rule.kind {
                RouteKind::File => file_routes(cx, found, rule, pack, m, body),
                RouteKind::Directive => directive_routes(cx, found, rule, pack, m),
                _ => {}
            }
        }
        let _ = module;
    }
}

/// Most compiled file globs kept per thread (the patterns come from spec packs, so few exist).
const MAX_CACHED_GLOBS: usize = 1_024;

thread_local! {
    /// Compiled file globs by pattern; `None` for a pattern that does not compile.
    static GLOBS: std::cell::RefCell<std::collections::HashMap<String, Option<globset::GlobMatcher>>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

/// A file glob match: `*` within a segment, `**` across segments, `{a,b}` alternatives. A
/// pattern that does not compile matches nothing. Each pattern is compiled once per thread.
pub(crate) fn file_glob(pattern: &str, path: &str) -> bool {
    let compile = || {
        globset::GlobBuilder::new(pattern)
            .literal_separator(true)
            .build()
            .ok()
            .map(|g| g.compile_matcher())
    };
    GLOBS.with(|cache| {
        let mut cache = cache.borrow_mut();
        if let Some(m) = cache.get(pattern) {
            return m.as_ref().is_some_and(|m| m.is_match(path));
        }
        let matcher = compile();
        let matched = matcher.as_ref().is_some_and(|m| m.is_match(path));
        if cache.len() < MAX_CACHED_GLOBS {
            cache.insert(pattern.to_string(), matcher);
        }
        matched
    })
}

/// The URL path a file convention gives a module path, `None` when the module is not a route
/// of the convention.
pub(crate) fn file_url(rule: &RouteRule, module_path: &str) -> Option<String> {
    let fp = rule.file_path.as_ref()?;
    if !rule.files.iter().any(|g| file_glob(g, module_path)) {
        return None;
    }
    let segments: Vec<&str> = module_path.split('/').collect();
    let start = segments
        .iter()
        .position(|s| fp.after.iter().any(|a| a == s))?;
    let (file, dirs) = segments.split_last()?;
    let dirs = dirs.get(start + 1..)?;
    if dirs
        .iter()
        .any(|d| fp.exclude_segments.iter().any(|g| file_glob(g, d)))
    {
        return None;
    }
    let mut url: Vec<String> = dirs
        .iter()
        .filter(|d| !fp.skip_segments.iter().any(|g| file_glob(g, d)))
        .map(|d| (*d).to_string())
        .collect();
    if fp.file == FileSegment::Stem {
        let stem = file.split('.').next().unwrap_or(file);
        if stem != "index" {
            url.push(stem.to_string());
        }
    }
    Some(format!("/{}", url.join("/")))
}

/// The functions a module exports under a name (`GET`, `default`).
fn exported_functions(cx: &Cx<'_>, m: u32, name: &str) -> Vec<(u32, Span)> {
    let view = cx.view;
    let (Some(module), Some(body)) = (view.module(m), view.function_id(m, 0)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in module.exports.iter().filter(|e| e.name == name) {
        match &e.target {
            ExportTarget::Local { name: local } => {
                for b in module.bindings.iter().filter(|b| &b.name == local) {
                    match b.target {
                        BindingTarget::Function { func } => {
                            out.extend(view.function_id(m, func).map(|g| (g, e.span)));
                        }
                        BindingTarget::Value { value } => {
                            for g in view.functions_of(ValueRef { func: body, value }) {
                                out.push((g, e.span));
                            }
                        }
                        _ => {}
                    }
                }
            }
            ExportTarget::Value { value } => {
                for g in view.functions_of(ValueRef {
                    func: body,
                    value: *value,
                }) {
                    out.push((g, e.span));
                }
            }
            ExportTarget::ReExport { .. } => {}
        }
    }
    out.sort_unstable_by_key(|(g, s)| (*g, s.start_byte));
    out.dedup_by_key(|(g, _)| *g);
    out
}

fn file_routes<'s>(
    cx: &mut Cx<'s>,
    found: &mut Found<'s>,
    rule: &'s RouteRule,
    pack: &'s str,
    m: u32,
    body: u32,
) {
    let Some(module) = cx.view.module(m) else {
        return;
    };
    let Some(url) = file_url(rule, &module.path) else {
        return;
    };
    let dir = module.path.rsplit_once('/').map_or("", |(d, _)| d);
    let group = dir.rsplit_once('/').map_or(dir, |(d, _)| d).to_string();
    for (export, method) in &rule.exports {
        for (g, span) in exported_functions(cx, m, export) {
            found.registrations.push(Registration {
                rule,
                pack,
                site: cx.location(body, span),
                func: body,
                start: span.start_byte,
                owner: OwnerKey::Directory(group.clone()),
                path: PathPart::Known(url.clone()),
                methods: vec![method.clone()],
                handler: Handler::Function(g),
                attached: Vec::new(),
            });
        }
    }
}

/// True when a function's first statement is the string `directive`: no value or call of the
/// function starts before it, apart from its parameters and their defaults.
fn starts_with_directive(cx: &Cx<'_>, f: u32, directive: &str) -> Option<Span> {
    let func = cx.function(f)?;
    let in_params = |s: &Span| {
        func.params
            .iter()
            .any(|p| p.span.start_byte <= s.start_byte && s.start_byte < p.span.end_byte)
    };
    let found = func
        .values
        .iter()
        .find(|v| matches!(&v.kind, ValueKind::Const { value: Const::Str(s) } if s == directive))?;
    let at = found.span().start_byte;
    let earlier_value = func.values.iter().any(|v| {
        v.span().start_byte < at
            && !in_params(&v.span())
            && !matches!(v.kind, ValueKind::Param { .. })
    });
    let earlier_call = func
        .calls
        .iter()
        .any(|c| c.span.start_byte < at && !in_params(&c.span));
    let earlier_import = func.parent.is_none()
        && cx
            .view
            .function_module(f)
            .and_then(|m| cx.view.module(m))
            .is_some_and(|m| m.imports.iter().any(|i| i.span.start_byte < at));
    (!earlier_value && !earlier_call && !earlier_import).then_some(found.span())
}

fn directive_routes<'s>(
    cx: &mut Cx<'s>,
    found: &mut Found<'s>,
    rule: &'s RouteRule,
    pack: &'s str,
    m: u32,
) {
    let Some(directive) = rule.directive.as_deref() else {
        return;
    };
    let view = cx.view;
    let Some(module) = view.module(m) else { return };
    let Some(body) = view.function_id(m, 0) else {
        return;
    };
    let group = module.path.clone();
    let method = rule.default_methods();
    let push = |cx: &Cx<'s>, found: &mut Found<'s>, g: u32, span: Span| {
        found.registrations.push(Registration {
            rule,
            pack,
            site: cx.location(body, span),
            func: body,
            start: span.start_byte,
            owner: OwnerKey::Directory(group.clone()),
            path: PathPart::Absent,
            methods: method.clone(),
            handler: Handler::Function(g),
            attached: Vec::new(),
        });
    };
    if starts_with_directive(cx, body, directive).is_some() {
        let names: Vec<String> = if rule.exports.is_empty() {
            let mut n: Vec<String> = module.exports.iter().map(|e| e.name.to_string()).collect();
            n.sort();
            n.dedup();
            n
        } else {
            rule.exports.keys().cloned().collect()
        };
        for name in names {
            for (g, span) in exported_functions(cx, m, &name) {
                push(cx, found, g, span);
            }
        }
    }
    for local in 1..module.functions.len() as u32 {
        let Some(g) = view.function_id(m, local) else {
            continue;
        };
        if let Some(span) = starts_with_directive(cx, g, directive) {
            let def = view.function(g).map(|x| x.span).unwrap_or(span);
            push(cx, found, g, def);
        }
    }
}

/// Classify the values of every mount once all owners are known: an owner is mounted, a
/// function of the project or a known check is middleware, anything else is a library value
/// with no route meaning.
fn resolve_mounts<'s>(cx: &mut Cx<'s>, found: &mut Found<'s>, pending: Vec<PendingMount<'s>>) {
    let mut owners: std::collections::BTreeSet<OwnerKey> = found
        .registrations
        .iter()
        .map(|r| r.owner.clone())
        .collect();
    owners.extend(found.setups.keys().cloned());
    owners.extend(pending.iter().map(|p| p.parent.clone()));
    for p in pending {
        let PendingMount {
            rule,
            func: f,
            call,
            parent,
            handler_prefix,
        } = p;
        let mut values: Vec<ValueRef> = Vec::new();
        for r in &rule.mounted {
            values.extend(cx.args(f, call, r));
        }
        if let Some(from) = rule.mounted_from {
            values.extend(cx.flat_args_from(f, call, from));
        }
        let mut prefixes: Vec<PathPart> = match (&handler_prefix, &rule.prefix_arg) {
            (Some(hp), _) => vec![hp.clone()],
            (None, Some(a)) => match cx.args(f, call, a).first() {
                Some(&v) => path_parts(cx, v),
                None => vec![PathPart::Absent],
            },
            (None, None) => vec![PathPart::Absent],
        };
        // `use("/path", ...)` and `use(["/a", "/b"], ...)`: the strings before the first other
        // value are the prefixes (a list of paths arrives here flattened).
        let mut leading: Vec<String> = Vec::new();
        let mut leading_open = handler_prefix.is_none() && rule.prefix_arg.is_none();
        let mut attached = Vec::new();
        if let Some(a) = &rule.dependencies_arg {
            for v in cx.args(f, call, a) {
                attached.extend(dependency_list(cx, v, call.span.start_byte));
            }
        }
        let mut children: Vec<OwnerKey> = Vec::new();
        let mut middleware: Vec<ValueRef> = Vec::new();
        let mut unresolved_mount = false;
        for v in &values {
            if rule.module_names
                && let Some(name) = cx.view.const_str(*v)
            {
                let modules = modules_named(cx, &name);
                if modules.is_empty() {
                    unresolved_mount = true;
                }
                children.extend(modules.into_iter().map(OwnerKey::Module));
                continue;
            }
            if cx.is_string(*v) {
                if leading_open && let Some(s) = cx.view.const_str(*v) {
                    leading.push(s);
                }
                continue;
            }
            leading_open = false;
            let key = owner_of(cx, *v);
            if owners.contains(&key) {
                children.push(key);
                continue;
            }
            // `include(router.urls)`: an attribute of an owner stands for the owner.
            if let Some(ValueKind::Field { base, .. }) = cx.value(*v).map(|x| &x.kind) {
                let bk = owner_of(
                    cx,
                    ValueRef {
                        func: v.func,
                        value: *base,
                    },
                );
                if owners.contains(&bk) {
                    children.push(bk);
                    continue;
                }
            }
            middleware.push(*v);
        }
        if children.is_empty() && rule.as_handler {
            unresolved_mount = true;
        }
        if unresolved_mount {
            found.unresolved.push(unresolved(
                cx,
                &rule.id,
                f,
                call.span,
                UnresolvedReason::Mount,
            ));
        }
        if !leading.is_empty() {
            leading.dedup();
            if leading.len() > MAX_LISTED_PATHS {
                cx.cap(
                    "max_listed_paths",
                    (leading.len() - MAX_LISTED_PATHS) as u64,
                );
                leading.truncate(MAX_LISTED_PATHS);
            }
            prefixes = leading.into_iter().map(PathPart::Known).collect();
        }
        attached.extend(middleware.iter().copied().map(Attached::Middleware));
        for prefix in &prefixes {
            for v in &middleware {
                found.uses.push(OwnerUse {
                    owner: parent.clone(),
                    func: f,
                    start: call.span.start_byte,
                    prefix: prefix.clone(),
                    value: *v,
                    whole: rule.whole_owner,
                });
            }
            for child in &children {
                found.mounts.push(Mount {
                    rule,
                    func: f,
                    start: call.span.start_byte,
                    parent: parent.clone(),
                    child: child.clone(),
                    prefix: prefix.clone(),
                    attached: attached.clone(),
                });
            }
        }
    }
    found.mounts.sort_by(|a, b| {
        (&a.child, &a.parent, a.func, a.start).cmp(&(&b.child, &b.parent, b.func, b.start))
    });
}

/// Python modules of the scan an import path names (`shop.urls`): an exact module name, or a
/// module whose name ends with it after a source root.
fn modules_named(cx: &Cx<'_>, name: &str) -> Vec<u32> {
    let view = cx.view;
    let mut exact = Vec::new();
    let mut suffix = Vec::new();
    let tail = format!(".{name}");
    for m in 0..view.module_count() {
        let Some(module) = view.module(m) else {
            continue;
        };
        if module.module_name == name {
            exact.push(m);
        } else if module.module_name.ends_with(&tail) {
            suffix.push(m);
        }
    }
    if exact.is_empty() { suffix } else { exact }
}

/// Join two URL path parts with one `/` between them.
pub(crate) fn join(a: &str, b: &str) -> String {
    match (a.is_empty(), b.is_empty()) {
        (true, _) => b.to_string(),
        (_, true) => a.to_string(),
        _ => format!("{}/{}", a.trim_end_matches('/'), b.trim_start_matches('/')),
    }
}

/// A full path as the inventory prints it: always starting with `/`.
fn rooted(p: &str) -> String {
    if p.starts_with('/') {
        p.to_string()
    } else {
        format!("/{p}")
    }
}

/// One way a route's owner is reached from the top: the prefix and what runs on the way.
#[derive(Clone)]
struct Chain {
    /// `None` when a part of the prefix is not a constant.
    prefix: Option<String>,
    attached: Vec<Attached>,
}

fn prefix_text(p: &PathPart) -> Option<String> {
    match p {
        PathPart::Known(s) => Some(s.clone()),
        PathPart::Absent => Some(String::new()),
        PathPart::Unknown => None,
    }
}

/// Middleware an owner registered before a point in the same function, whose prefix covers
/// the path below it.
fn uses_before(
    found: &Found<'_>,
    owner: &OwnerKey,
    func: u32,
    start: u32,
    below: Option<&str>,
) -> Vec<Attached> {
    found
        .uses
        .iter()
        .filter(|u| &u.owner == owner && (u.whole || (u.func == func && u.start < start)))
        .filter(|u| match (&u.prefix, below) {
            (PathPart::Absent, _) => true,
            (PathPart::Known(p), Some(b)) => {
                let p = rooted(p);
                let b = rooted(b);
                p == "/" || b == p || b.starts_with(&format!("{}/", p.trim_end_matches('/')))
            }
            _ => false,
        })
        .map(|u| Attached::Middleware(u.value))
        .collect()
}

/// The ways an owner is reached, with their prefixes (the owner's own prefix included).
/// The walk up the mounts: the mounts by the owner they mount, the chains of the owners walked
/// so far, and the owners being walked (a mount cycle is cut there). Each owner's chains are
/// found once, so routers mounted many times at many levels cost what their mounts cost.
struct ChainWalk<'f, 's> {
    into: BTreeMap<&'f OwnerKey, Vec<&'f Mount<'s>>>,
    memo: BTreeMap<OwnerKey, Vec<Chain>>,
    walking: Vec<OwnerKey>,
}

impl<'f, 's> ChainWalk<'f, 's> {
    fn new(found: &'f Found<'s>) -> Self {
        let mut into: BTreeMap<&'f OwnerKey, Vec<&'f Mount<'s>>> = BTreeMap::new();
        for m in &found.mounts {
            into.entry(&m.child).or_default().push(m);
        }
        ChainWalk {
            into,
            memo: BTreeMap::new(),
            walking: Vec::new(),
        }
    }
}

fn chains(
    cx: &mut Cx<'_>,
    found: &Found<'_>,
    walk: &mut ChainWalk<'_, '_>,
    owner: &OwnerKey,
    depth: u32,
) -> Vec<Chain> {
    if let Some(known) = walk.memo.get(owner) {
        return known.clone();
    }
    let setup = found.setups.get(owner);
    let own = setup.and_then(|s| s.prefix.as_ref());
    let own_deps: Vec<Attached> = setup.map(|s| s.attached.clone()).unwrap_or_default();
    let into: Vec<&Mount<'_>> = walk.into.get(owner).cloned().unwrap_or_default();
    let base = || {
        vec![Chain {
            prefix: own.map_or(Some(String::new()), prefix_text),
            attached: own_deps.clone(),
        }]
    };
    if into.is_empty() {
        return base();
    }
    if depth >= cx.bounds.max_mount_depth || walk.walking.contains(owner) {
        cx.cap("max_mount_depth", 1);
        return base();
    }
    if !cx.spend(into.len() as u64) {
        return base();
    }
    walk.walking.push(owner.clone());
    let mut out: Vec<Chain> = Vec::new();
    'mounts: for m in into {
        let local = match (m.rule.replaces_prefix, &m.prefix) {
            (true, PathPart::Known(p)) => Some(p.clone()),
            _ => match (
                prefix_text(&m.prefix),
                own.map_or(Some(String::new()), prefix_text),
            ) {
                (Some(a), Some(b)) => Some(join(&a, &b)),
                _ => None,
            },
        };
        for pc in chains(cx, found, walk, &m.parent, depth + 1) {
            if out.len() >= cx.bounds.max_paths_per_route {
                cx.cap("max_paths_per_route", 1);
                break 'mounts;
            }
            let prefix = match (&pc.prefix, &local) {
                (Some(a), Some(b)) => Some(join(a, b)),
                _ => None,
            };
            let mut attached = pc.attached.clone();
            attached.extend(uses_before(
                found,
                &m.parent,
                m.func,
                m.start,
                local.as_deref(),
            ));
            attached.extend(m.attached.iter().cloned());
            attached.extend(own_deps.iter().cloned());
            out.push(Chain { prefix, attached });
        }
    }
    walk.walking.pop();
    walk.memo.insert(owner.clone(), out.clone());
    out
}

/// The group a route's owner names, for sibling comparisons.
fn group_of(cx: &Cx<'_>, owner: &OwnerKey) -> String {
    match owner {
        OwnerKey::Object(v) => {
            let span = cx.value(*v).map(|x| x.span()).unwrap_or_default();
            let loc = cx.location(v.func, span);
            format!("{}:{}", loc.path, span.start_line)
        }
        OwnerKey::Module(m) => cx
            .view
            .module(*m)
            .map(|x| x.path.clone())
            .unwrap_or_default(),
        OwnerKey::Directory(d) => d.clone(),
    }
}

/// Expand registrations into routes: one per method, full path and class method.
pub(crate) fn expand<'s>(
    cx: &mut Cx<'s>,
    found: &Found<'s>,
) -> (Vec<RouteDraft<'s>>, Vec<UnresolvedRoute>) {
    let mut unresolved_paths: Vec<UnresolvedRoute> = Vec::new();
    let mut out: Vec<RouteDraft<'s>> = Vec::new();
    let mut walk = ChainWalk::new(found);
    for reg in &found.registrations {
        let own = match &reg.path {
            PathPart::Known(s) => Some(s.clone()),
            PathPart::Absent => Some(String::new()),
            PathPart::Unknown => None,
        };
        let chains = chains(cx, found, &mut walk, &reg.owner, 0);
        let group = group_of(cx, &reg.owner);
        // (method, sub-path, handler function, class)
        let mut answers: Vec<(String, String, Option<u32>, Option<u32>)> = Vec::new();
        match reg.handler {
            Handler::Function(g) => {
                for m in &reg.methods {
                    answers.push((m.clone(), String::new(), Some(g), None));
                }
            }
            Handler::Class(c) => {
                for cm in &reg.rule.class_methods {
                    if let Some(g) = cx.view.class_method(c, &cm.name) {
                        answers.push((
                            cm.method.clone(),
                            cm.suffix.clone().unwrap_or_default(),
                            Some(g),
                            Some(c),
                        ));
                    }
                }
                if answers.is_empty() {
                    for m in &reg.methods {
                        answers.push((m.clone(), String::new(), None, Some(c)));
                    }
                }
            }
        }
        let action = reg.rule.kind == RouteKind::Directive;
        let mut path_unknown = own.is_none() && !action;
        for chain in &chains {
            let full = match (&chain.prefix, &own) {
                (Some(a), Some(b)) => Some(rooted(&join(a, b))),
                _ => None,
            };
            path_unknown |= full.is_none() && !action;
            let full = if action { None } else { full };
            let below = own.as_deref();
            let mut attached = chain.attached.clone();
            attached.extend(uses_before(found, &reg.owner, reg.func, reg.start, below));
            attached.extend(reg.attached.iter().cloned());
            for (method, suffix, handler_fn, handler_class) in &answers {
                let path = full.as_ref().map(|p| {
                    if suffix.is_empty() {
                        p.clone()
                    } else {
                        join(p, suffix)
                    }
                });
                let handler = match (handler_fn, handler_class) {
                    (Some(g), _) => RouteHandler {
                        name: hunterkai_misuse::mask_known_secrets(&cx.view.qualname(*g)),
                        location: cx.function_location(*g),
                    },
                    (None, Some(c)) => class_handler(cx, *c),
                    (None, None) => continue,
                };
                out.push(RouteDraft {
                    rule: reg.rule,
                    pack: reg.pack,
                    method: method.clone(),
                    path,
                    registration: reg.site.clone(),
                    handler_fn: *handler_fn,
                    handler_class: *handler_class,
                    handler,
                    group: group.clone(),
                    action,
                    attached: attached.clone(),
                });
            }
        }
        if path_unknown {
            unresolved_paths.push(UnresolvedRoute {
                rule: reg.rule.id.clone(),
                location: reg.site.clone(),
                reason: UnresolvedReason::Path,
            });
        }
    }
    out.sort_by(|a, b| {
        (
            &a.path,
            &a.method,
            &a.handler.name,
            &a.registration.path,
            a.registration.span.start_byte,
            &a.rule.id,
        )
            .cmp(&(
                &b.path,
                &b.method,
                &b.handler.name,
                &b.registration.path,
                b.registration.span.start_byte,
                &b.rule.id,
            ))
    });
    (out, unresolved_paths)
}

/// A class handler whose answering methods all come from a library base.
fn class_handler(cx: &Cx<'_>, c: u32) -> RouteHandler {
    let class = cx.view.class(c);
    let module = cx.view.class_module(c);
    let span = class.map(|x| x.span).unwrap_or_default();
    let path = module
        .and_then(|m| cx.view.module(m))
        .map(|m| m.path.clone())
        .unwrap_or_default();
    let name = class.map(|x| x.qualname.clone()).unwrap_or_default();
    RouteHandler {
        name: hunterkai_misuse::mask_known_secrets(&name),
        location: Location {
            path,
            span,
            symbol: Some(hunterkai_misuse::mask_known_secrets(&name)),
            snippet: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_specs::routes::FilePathRule;

    fn rule(files: &[&str], fp: FilePathRule) -> RouteRule {
        RouteRule {
            id: "r".into(),
            kind: RouteKind::File,
            paths: Default::default(),
            files: files.iter().map(|s| (*s).to_string()).collect(),
            file_path: Some(fp),
            exports: [("GET".to_string(), "GET".to_string())]
                .into_iter()
                .collect(),
            directive: None,
            path_arg: None,
            receiver_path_arg: None,
            method_arg: None,
            method_from_name: false,
            methods: vec![],
            handler: vec![],
            handler_from: None,
            dependencies_arg: None,
            request_params: None,
            class_methods: vec![],
            note: None,
        }
    }

    #[test]
    fn file_conventions_give_url_paths() {
        let handlers = rule(
            &["**/app/**/route.{js,ts}"],
            FilePathRule {
                after: vec!["app".into()],
                file: FileSegment::Drop,
                skip_segments: vec!["(*)".into(), "@*".into()],
                exclude_segments: vec!["_*".into()],
            },
        );
        assert_eq!(
            file_url(&handlers, "app/api/projects/[id]/route.ts").as_deref(),
            Some("/api/projects/[id]")
        );
        assert_eq!(
            file_url(&handlers, "web/app/(shop)/cart/@modal/route.js").as_deref(),
            Some("/cart")
        );
        assert_eq!(file_url(&handlers, "app/route.ts").as_deref(), Some("/"));
        assert_eq!(file_url(&handlers, "app/_lib/route.ts"), None);
        assert_eq!(file_url(&handlers, "app/api/page.ts"), None);
        assert_eq!(file_url(&handlers, "lib/route.ts"), None);
        let pages = rule(
            &["**/pages/api/**/*.{js,ts}"],
            FilePathRule {
                after: vec!["pages".into()],
                file: FileSegment::Stem,
                skip_segments: vec![],
                exclude_segments: vec!["_*".into()],
            },
        );
        assert_eq!(
            file_url(&pages, "pages/api/users/index.ts").as_deref(),
            Some("/api/users")
        );
        assert_eq!(
            file_url(&pages, "pages/api/users/[id].ts").as_deref(),
            Some("/api/users/[id]")
        );
        // A pattern that does not compile matches nothing, and is not compiled again.
        assert!(!file_glob("{unclosed", "a"));
        assert!(!file_glob("{unclosed", "a"));
        assert!(file_glob("**/a/*.py", "x/y/a/b.py"));
        assert!(!file_glob("**/a/*.py", "x/y/a/c/b.py"));
    }

    #[test]
    fn url_paths_join_with_one_slash() {
        assert_eq!(join("/api/", "/items"), "/api/items");
        assert_eq!(join("", "/items"), "/items");
        assert_eq!(join("/api", ""), "/api");
        assert_eq!(rooted("items"), "/items");
        assert_eq!(rooted("/items"), "/items");
    }
}
