//! The route inventory: every route the spec packs' route rules find, the checks on its way to
//! the handler, and the objects its handler reads by a key the request supplies
//! (`docs/engine-design.md`, section 11).
//!
//! It runs inside the flow analysis ([`hunterkai_flow::analyze_with`]), on the bound program's
//! read-only view, and changes nothing there. Every framework fact comes from spec-pack rows
//! (`routes`, `route_mounts`, `route_owners`, `checks`, `principals`, `object_reads`); this code
//! knows only the shapes the rows describe: registration calls and decorators, file conventions
//! and directives, mounts with prefixes, middleware in registration order, dependencies,
//! decorators, base classes and listed check classes.
//!
//! * [`registrations`] finds route registrations, mounts and router constructors, resolves each
//!   handler to a function or class of the scan, and joins mount prefixes into full paths. A
//!   registration whose handler, path or mount cannot be resolved is an [`UnresolvedRoute`] and
//!   a coverage-ledger route row, never dropped.
//! * [`checks`] collects the checks of each route: the middleware and dependencies of its
//!   registration, router and mounts, the decorators, base classes and listed check classes of
//!   its handler, and the guard calls, guard reads and tests of the current user in the handler
//!   and the functions it calls. A function of the project used as middleware, a decorator or a
//!   dependency is classified by the checks its own body makes, or by the accepted policy.
//! * [`objects`] finds the calls that read a stored object, decides whether the key comes from
//!   the request, and whether the read is filtered by, or compared with, the current user.
//! * [`pointers`] ranks the Assist pointers: object reads by a request key without an ownership
//!   check, and routes that lack a check most of their siblings carry.
//!
//! The route policy layer sits on top of the inventory:
//!
//! * [`policy`] reads a project's route policy (`.hunterkai/policy.yaml`, or a file outside the
//!   tree), decides whether it is in force (trusted, valid, not a draft, accepted and
//!   unchanged), and lists the routes that violate it;
//! * [`findings`] turns each violation into a finding held at Plausible, because route checks are
//!   read from the code's shape and can be wrong;
//! * [`draft`] drafts a policy from an inventory for `hunterkai policy init`;
//! * [`store`] keeps the inventory with the run and answers the `inventory` query, and
//!   [`report`] renders its section of the text and Markdown reports.
//!
//! Every walk has a bound; a bound that is reached is counted and becomes a `capped` ledger
//! row. The result is deterministic: modules are in path order and every list is sorted.

mod checks;
pub mod draft;
pub mod findings;
mod objects;
mod pointers;
pub mod policy;
mod registrations;
pub mod report;
pub mod store;

use std::collections::BTreeMap;
use std::rc::Rc;

use hunterkai_core::inventory::{
    INVENTORY_VERSION, Route, RouteCheck, RouteCheckKind, RouteInventory, UnresolvedRoute,
};
use hunterkai_core::ledger::FrameworkRow;
use hunterkai_core::record::Location;
use hunterkai_core::{LangFamily, Span};
use hunterkai_flow::view::{ProgramView, ValueRef};
use hunterkai_ir::{
    Arg, Call, Const, ContainerKind, EntryKey, Function, SpreadKind, Value, ValueKind,
};
use hunterkai_misuse::mask_known_secrets;
use hunterkai_specs::{ArgRef, SpecSet};
use std::collections::HashMap;

use crate::release::{FLOW_RELEASE, Releases};
use crate::scan::injected_fault;
use registrations::{Additions, Attached};

pub use store::{INVENTORY_FILE, InventoryError};

/// Work bounds of one inventory. Reaching one is counted (a `capped` ledger row), never a hang.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// Routes listed; further routes are counted in `routes_omitted`.
    pub max_routes: usize,
    /// Mount levels followed above a router.
    pub max_mount_depth: u32,
    /// Full paths one registration gets through its mounts.
    pub max_paths_per_route: usize,
    /// Checks listed for one route; one of each kind is listed past it.
    pub max_checks_per_route: usize,
    /// Call levels below a handler searched for checks and object reads.
    pub max_call_depth: u32,
    /// Functions searched per route.
    pub max_functions_per_route: usize,
    /// Values visited by one backward or forward walk.
    pub max_walk: usize,
    /// Values, calls and entries visited by the whole inventory.
    pub max_work: u64,
}

impl Default for Bounds {
    fn default() -> Self {
        Bounds {
            max_routes: 20_000,
            max_mount_depth: 8,
            max_paths_per_route: 8,
            max_checks_per_route: 256,
            max_call_depth: 2,
            max_functions_per_route: 32,
            max_walk: 256,
            max_work: 20_000_000,
        }
    }
}

/// A function of the project, or another check of unknown purpose the inventory lists, that the
/// accepted policy names as a check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredCheck {
    /// The check's name as the inventory prints it (a function's qualified name); `*` matches
    /// any run of characters.
    pub function: String,
    pub kind: RouteCheckKind,
}

/// Inputs of one inventory besides the program and the spec packs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InventoryOptions {
    /// Checks the accepted policy declares (empty without an accepted policy).
    pub declared_checks: Vec<DeclaredCheck>,
    pub bounds: Bounds,
}

/// What one inventory produced, besides the policy (added by the caller).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InventoryBuild {
    pub inventory: RouteInventory,
    /// Values, calls and entries visited.
    pub work: u64,
    /// Bounds reached: (bound name, times).
    pub capped: Vec<(String, u64)>,
    /// Registrations and mounts left out because they are in test, fixture or example code.
    pub test_code: u64,
}

impl InventoryBuild {
    /// Did no bound leave a route out? Two of them only end the search for the checks of one that
    /// is listed.
    pub fn knows_every_route(&self) -> bool {
        const OF_CHECKS: [&str; 2] = ["max_checks_per_route", "max_functions_per_route"];
        self.capped
            .iter()
            .all(|(bound, _)| OF_CHECKS.contains(&bound.as_str()))
    }
}

/// Build the route inventory of a bound program.
pub fn build(
    view: &ProgramView<'_>,
    specs: &SpecSet,
    options: &InventoryOptions,
) -> InventoryBuild {
    let mut cx = Cx::new(view, specs, options);
    let found = registrations::find(&mut cx);
    let test_code = found.test_code;
    let (drafts, unresolved_paths) = registrations::expand(&mut cx, &found);
    let mut routes: Vec<Route> = Vec::new();
    let mut omitted = 0u64;
    for d in &drafts {
        if routes.len() >= options.bounds.max_routes {
            omitted += 1;
            continue;
        }
        let (route_checks, principal_params) = checks::route_checks(&mut cx, d);
        let (object_reads, reads_principal) = objects::route_objects(
            &mut cx,
            d,
            &principal_params,
            objects::has_ownership_check(&route_checks),
        );
        routes.push(Route {
            id: String::new(),
            method: d.method.clone(),
            path: d.path.as_deref().map(mask_known_secrets),
            action: d.action,
            rule: d.rule.id.clone(),
            framework: d.pack.to_string(),
            registration: d.registration.clone(),
            handler: d.handler.clone(),
            group: mask_known_secrets(&d.group),
            checks: route_checks,
            reads_principal,
            object_reads,
        });
    }
    if omitted > 0 {
        cx.cap("max_routes", omitted);
    }
    store::assign_ids(&mut routes);
    let pointers = pointers::rank(&routes);
    let mut frameworks: Vec<String> = routes.iter().map(|r| r.framework.clone()).collect();
    frameworks.sort();
    frameworks.dedup();
    let mut unresolved = found.unresolved;
    unresolved.extend(unresolved_paths);
    unresolved.sort_by(|a, b| {
        (
            &a.location.path,
            a.location.span.start_byte,
            &a.rule,
            a.reason,
        )
            .cmp(&(
                &b.location.path,
                b.location.span.start_byte,
                &b.rule,
                b.reason,
            ))
    });
    unresolved.dedup();
    let capped: Vec<(String, u64)> = cx
        .capped
        .iter()
        .map(|(k, v)| ((*k).to_string(), *v))
        .collect();
    InventoryBuild {
        inventory: RouteInventory {
            version: INVENTORY_VERSION,
            routes,
            routes_omitted: omitted,
            test_code_registrations: test_code,
            pointers,
            unresolved,
            frameworks,
            // The flow analysis finds them; `analyse` adds them once it has returned.
            unmodelled_frameworks: Vec::new(),
            policy: Default::default(),
        },
        work: cx.work,
        capped,
        test_code,
    }
}

/// Stack of the thread that runs the flow analysis and the inventory. Their recursion is
/// bounded; this is margin.
const ANALYSIS_STACK_BYTES: usize = 64 * 1024 * 1024;

/// Run the flow analysis and the inventory over the lowered modules of one scan, on a thread
/// with a large stack. `None` when the flow analysis fails; the inventory is `None` alone when
/// only it fails, so a failure of the inventory never costs the scan its flows.
pub fn analyse(
    modules: &[hunterkai_ir::Module],
    specs: &SpecSet,
    flow: &hunterkai_flow::FlowOptions,
    options: &InventoryOptions,
) -> Option<(hunterkai_flow::FlowResult, Option<InventoryBuild>)> {
    run(modules, specs, flow, options, drop)
}

/// [`analyse`], handing the tables the analysis built for itself ([`hunterkai_flow::Leftovers`])
/// to `releases` once its result is out, so they are dropped on a thread of their own
/// ([`FLOW_RELEASE`]) while the scan goes on.
pub fn analyse_releasing(
    modules: &[hunterkai_ir::Module],
    specs: &SpecSet,
    flow: &hunterkai_flow::FlowOptions,
    options: &InventoryOptions,
    releases: &Releases,
) -> Option<(hunterkai_flow::FlowResult, Option<InventoryBuild>)> {
    run(modules, specs, flow, options, |leftovers| {
        releases.later(FLOW_RELEASE, leftovers);
    })
}

fn run(
    modules: &[hunterkai_ir::Module],
    specs: &SpecSet,
    flow: &hunterkai_flow::FlowOptions,
    options: &InventoryOptions,
    hand_over: impl FnOnce(hunterkai_flow::Leftovers) + Send,
) -> Option<(hunterkai_flow::FlowResult, Option<InventoryBuild>)> {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    // The caller's profile observer, if any, watches the analysis on its own thread.
    let observer = hunterkai_flow::stages::current();
    let mut analysed = std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .name("flow-analysis".into())
            .stack_size(ANALYSIS_STACK_BYTES)
            .spawn_scoped(scope, || {
                let _observed = hunterkai_flow::stages::install(observer.clone());
                catch_unwind(AssertUnwindSafe(|| {
                    assert!(!injected_fault("flows"), "a test failed the flow search");
                    let inventory = |view: &ProgramView<'_>| {
                        catch_unwind(AssertUnwindSafe(|| {
                            assert!(!injected_fault("routes"), "a test failed the inventory");
                            build(view, specs, options)
                        }))
                        .ok()
                    };
                    hunterkai_flow::analyze_handing_over(modules, specs, flow, inventory, hand_over)
                }))
                .ok()
            });
        match handle {
            Ok(h) => h.join().ok().flatten(),
            Err(e) => {
                eprintln!("hunterkai-engine: the flow analysis could not start: {e}");
                None
            }
        }
    });
    // Routes registered through a web framework without a model are missing from the
    // inventory, so it names the ones in use.
    if let Some((flow, Some(build))) = &mut analysed {
        let mut names: Vec<String> = with_unread_routes(flow, specs)
            .map(|f| f.name.clone())
            .collect();
        names.sort();
        names.dedup();
        build.inventory.unmodelled_frameworks = names;
    }
    analysed
}

/// The web frameworks without a model the flow analysis found whose routes are therefore not
/// read; not those through which applications register none (`socket.io`).
pub fn with_unread_routes<'a>(
    flow: &'a hunterkai_flow::FlowResult,
    specs: &'a SpecSet,
) -> impl Iterator<Item = &'a FrameworkRow> {
    flow.unmodelled_frameworks
        .iter()
        .filter(|f| specs.registers_routes(f.family, &f.name))
}

/// The analysis context: the view, the packs, the bounds and the caches.
pub(crate) struct Cx<'a> {
    pub view: &'a ProgramView<'a>,
    pub specs: &'a SpecSet,
    pub options: &'a InventoryOptions,
    pub bounds: Bounds,
    pub work: u64,
    pub capped: BTreeMap<&'static str, u64>,
    /// Classification of project functions used as checks (see [`checks`]).
    pub fn_checks: HashMap<u32, Vec<checks::Inferred>>,
    /// The functions a call of a project function returns (see [`checks`]).
    pub fn_returns: HashMap<u32, Vec<u32>>,
    /// The checks of what routes, owners and mounts attach (see [`checks`]).
    pub attached_checks: HashMap<Attached, Rc<[RouteCheck]>>,
    /// What calls add to lists, once a list of dependencies is read (see [`registrations`]).
    pub additions: Option<Rc<Additions>>,
}

impl<'a> Cx<'a> {
    fn new(view: &'a ProgramView<'a>, specs: &'a SpecSet, options: &'a InventoryOptions) -> Self {
        Cx {
            view,
            specs,
            options,
            bounds: options.bounds,
            work: 0,
            capped: BTreeMap::new(),
            fn_checks: HashMap::new(),
            fn_returns: HashMap::new(),
            attached_checks: HashMap::new(),
            additions: None,
        }
    }

    /// Count a reached bound.
    pub fn cap(&mut self, bound: &'static str, n: u64) {
        *self.capped.entry(bound).or_default() += n;
    }

    /// Spend `n` units of work; false once the inventory's budget is spent (counted once).
    pub fn spend(&mut self, n: u64) -> bool {
        self.work = self.work.saturating_add(n);
        if self.work > self.bounds.max_work {
            if !self.capped.contains_key("max_work") {
                self.cap("max_work", 1);
            }
            return false;
        }
        true
    }

    /// The language family of a function's module.
    pub fn family(&self, f: u32) -> Option<LangFamily> {
        self.view
            .function_module(f)
            .and_then(|m| self.view.module_family(m))
    }

    pub fn function(&self, f: u32) -> Option<&'a Function> {
        self.view.function(f)
    }

    pub fn value(&self, r: ValueRef) -> Option<&'a Value> {
        self.view.function(r.func)?.value(r.value)
    }

    /// The call whose result a value is.
    pub fn call_of(&self, r: ValueRef) -> Option<(u32, &'a Call)> {
        match &self.value(r)?.kind {
            ValueKind::Call { call } => Some((*call, self.function(r.func)?.call(*call)?)),
            _ => None,
        }
    }

    /// A place in the scan: the module's path, the span and the enclosing function's name.
    pub fn location(&self, f: u32, span: Span) -> Location {
        let path = self
            .view
            .function_module(f)
            .and_then(|m| self.view.module(m))
            .map(|m| m.path.clone())
            .unwrap_or_default();
        Location {
            path,
            span,
            symbol: Some(mask_known_secrets(&self.view.qualname(f))),
            snippet: None,
        }
    }

    /// The definition of a function, as a location.
    pub fn function_location(&self, f: u32) -> Location {
        let span = self.function(f).map(|x| x.span).unwrap_or_default();
        self.location(f, span)
    }

    /// The argument values an argument reference names: a position, a keyword (or the entry
    /// of that name in an options object argument or in a dict literal passed as keywords), `*`
    /// for every argument, `**` for every keyword argument, `receiver`.
    pub fn args(&self, f: u32, call: &Call, r: &ArgRef) -> Vec<ValueRef> {
        let at = |value| ValueRef { func: f, value };
        let positional = |a: &&Arg| a.keyword.is_none() && a.spread.is_none();
        match r {
            ArgRef::Pos(i) => call
                .args
                .iter()
                .filter(positional)
                .nth(*i as usize)
                .map(|a| at(a.value))
                .into_iter()
                .collect(),
            ArgRef::Name(n) if n == "*" => call.args.iter().map(|a| at(a.value)).collect(),
            ArgRef::Name(n) if n == "**" => call
                .args
                .iter()
                .filter(|a| a.keyword.is_some())
                .map(|a| at(a.value))
                .collect(),
            ArgRef::Name(n) if n == "receiver" => call.receiver.map(at).into_iter().collect(),
            ArgRef::Name(n) => {
                let by_keyword: Vec<ValueRef> = call
                    .args
                    .iter()
                    .filter(|a| a.keyword.as_deref() == Some(n.as_str()))
                    .map(|a| at(a.value))
                    .collect();
                if !by_keyword.is_empty() {
                    return by_keyword;
                }
                // An options object (`{ prefix: "/x" }`) names its fields like keywords, and a
                // dict passed as keywords (`**options`) gives them.
                call.args
                    .iter()
                    .filter(|a| a.keyword.is_none())
                    .flat_map(|a| match a.spread {
                        None => vec![at(a.value)],
                        Some(SpreadKind::Keyword) => self.view.origins(at(a.value)),
                        Some(SpreadKind::Positional) => Vec::new(),
                    })
                    .filter_map(|options| self.object_entry(options, n))
                    .collect()
            }
        }
    }

    /// The value of the entry `name` of an object or dict literal.
    pub fn object_entry(&self, r: ValueRef, name: &str) -> Option<ValueRef> {
        let ValueKind::Container {
            container: ContainerKind::Object | ContainerKind::Dict,
            entries,
        } = &self.value(r)?.kind
        else {
            return None;
        };
        entries.iter().find_map(|e| match &e.key {
            Some(EntryKey::Name { name: k }) if k == name => Some(ValueRef {
                func: r.func,
                value: e.value,
            }),
            _ => None,
        })
    }

    /// The positional arguments from position `from` on, with list and array literals
    /// flattened into their elements, in order.
    pub fn flat_args_from(&self, f: u32, call: &Call, from: u32) -> Vec<ValueRef> {
        let mut out = Vec::new();
        for a in call
            .args
            .iter()
            .filter(|a| a.keyword.is_none() && a.spread.is_none())
            .skip(from as usize)
        {
            let r = ValueRef {
                func: f,
                value: a.value,
            };
            match self.list_entries(r) {
                Some(items) => out.extend(items),
                None => out.push(r),
            }
        }
        out
    }

    /// The elements of a list, tuple, set or array literal, directly or through a name bound
    /// once to one (`checks = [a, b]` at module level).
    pub fn list_entries(&self, r: ValueRef) -> Option<Vec<ValueRef>> {
        let direct = |r: ValueRef| -> Option<Vec<ValueRef>> {
            match &self.value(r)?.kind {
                ValueKind::Container {
                    container:
                        ContainerKind::List
                        | ContainerKind::Tuple
                        | ContainerKind::Set
                        | ContainerKind::Array,
                    entries,
                } => Some(
                    entries
                        .iter()
                        .filter(|e| e.key.is_none())
                        .map(|e| ValueRef {
                            func: r.func,
                            value: e.value,
                        })
                        .collect(),
                ),
                _ => None,
            }
        };
        if let Some(items) = direct(r) {
            return Some(items);
        }
        let origins = self.view.origins(r);
        match origins.as_slice() {
            [one] if *one != r => direct(*one),
            _ => None,
        }
    }

    /// The string constants a value holds: one string, or a list literal of strings. `None`
    /// when any part is not a constant.
    pub fn strings(&self, r: ValueRef) -> Option<Vec<String>> {
        if let Some(s) = self.view.const_str(r) {
            return Some(vec![s]);
        }
        let items = self.list_entries(r)?;
        items.into_iter().map(|i| self.view.const_str(i)).collect()
    }

    /// True for a value that is a string literal (or a name bound to one).
    pub fn is_string(&self, r: ValueRef) -> bool {
        matches!(
            self.value(r).map(|v| &v.kind),
            Some(ValueKind::Const {
                value: Const::Str(_)
            })
        ) || self.view.const_str(r).is_some()
    }

    /// The kind the accepted policy declares this function to check, if any.
    pub fn declared(&self, f: u32) -> Option<RouteCheckKind> {
        self.declared_name(&self.view.qualname(f))
    }

    /// The kind the accepted policy declares for the check the inventory lists under `name`.
    pub fn declared_name(&self, name: &str) -> Option<RouteCheckKind> {
        self.options
            .declared_checks
            .iter()
            .find(|d| glob_match(&d.function, name))
            .map(|d| d.kind)
    }
}

/// `*` in `pattern` matches any run of characters; everything else matches itself.
pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let (first, rest) = parts.split_first().unwrap_or((&"", &[]));
    let Some(mut tail) = text.strip_prefix(first) else {
        return false;
    };
    let (last, middle) = rest.split_last().unwrap_or((&"", &[]));
    for p in middle {
        match tail.find(p) {
            Some(i) => tail = &tail[i + p.len()..],
            None => return false,
        }
    }
    tail.len() >= last.len() && tail.ends_with(last)
}

/// The unresolved rows of a build, as coverage-ledger route rows: sorted, without duplicates,
/// each text cut to [`LEDGER_TEXT_CHARS`] characters.
pub fn ledger_rows(unresolved: &[UnresolvedRoute]) -> Vec<hunterkai_core::ledger::RouteRow> {
    let cut = |s: &str| -> String { s.chars().take(LEDGER_TEXT_CHARS).collect() };
    let mut rows: Vec<hunterkai_core::ledger::RouteRow> = unresolved
        .iter()
        .map(|u| hunterkai_core::ledger::RouteRow {
            path: cut(&mask_known_secrets(&u.location.path)),
            line: u.location.span.start_line,
            rule: cut(&u.rule),
            state: u.reason.ledger_state().to_string(),
        })
        .collect();
    rows.sort();
    rows.dedup();
    rows
}

/// Longest text of a ledger route row, in characters.
pub const LEDGER_TEXT_CHARS: usize = 1_024;

/// What the route inventory and the policy did in a scan, for the coverage ledger.
pub struct LedgerAccount<'a> {
    /// The inventory's build, or `None` when the analysis it runs in failed.
    pub build: Option<&'a InventoryBuild>,
    /// Rule matches of the policy in force, or `None` without one.
    pub policy_work: Option<u64>,
}

/// Add the inventory's layer rows (`route-inventory`, one `route-inventory:<bound>` row per
/// bound it reached, `route-policy`) and its route rows to a ledger. Layer rows go after the
/// rows already there, so the ledger stays deterministic.
pub fn account(ledger: &mut hunterkai_core::ledger::CoverageLedger, a: &LedgerAccount<'_>) {
    use hunterkai_core::ledger::LayerRow;
    let layer = |name: String, state: &str, work: u64| LayerRow {
        name,
        state: state.to_string(),
        wall_ms: 0,
        work,
    };
    match a.build {
        Some(b) => {
            let state = if b.capped.is_empty() { "ran" } else { "capped" };
            ledger
                .layers
                .push(layer("route-inventory".to_string(), state, b.work));
            for (bound, hits) in &b.capped {
                ledger
                    .layers
                    .push(layer(format!("route-inventory:{bound}"), "capped", *hits));
            }
            if b.test_code > 0 {
                ledger.layers.push(layer(
                    "route-inventory:test-code".to_string(),
                    "skipped",
                    b.test_code,
                ));
            }
            ledger.routes = ledger_rows(&b.inventory.unresolved);
        }
        None => ledger
            .layers
            .push(layer("route-inventory".to_string(), "unavailable", 0)),
    }
    ledger.layers.push(match a.policy_work {
        Some(work) => layer("route-policy".to_string(), "ran", work),
        None => layer("route-policy".to_string(), "skipped", 0),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bound_on_the_checks_of_a_route_leaves_no_route_out() {
        let build = |bounds: &[&str]| InventoryBuild {
            capped: bounds.iter().map(|b| (b.to_string(), 1)).collect(),
            ..InventoryBuild::default()
        };
        assert!(build(&[]).knows_every_route());
        assert!(build(&["max_checks_per_route", "max_functions_per_route"]).knows_every_route());
        for bound in ["max_routes", "max_work", "max_walk", "max_mount_depth"] {
            assert!(!build(&["max_functions_per_route", bound]).knows_every_route());
        }
    }

    #[test]
    fn globs_match_runs_of_characters() {
        assert!(glob_match(
            "app.auth.require_admin",
            "app.auth.require_admin"
        ));
        assert!(!glob_match(
            "app.auth.require_admin",
            "app.auth.require_admin2"
        ));
        assert!(glob_match("app.auth.*", "app.auth.require_admin"));
        assert!(glob_match("*:requireUser", "src/lib/auth:requireUser"));
        assert!(glob_match("*auth*", "lib/auth:x"));
        assert!(!glob_match("*auth*", "lib/session:x"));
        assert!(glob_match("a*b*c", "aXbYc"));
        assert!(!glob_match("a*b*c", "aXcYb"));
        assert!(!glob_match("ab*ba", "aba"));
        assert!(glob_match("*", ""));
    }
}
