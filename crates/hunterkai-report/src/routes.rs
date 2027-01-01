//! The route inventory in the machine-readable reports (`docs/rpc.md`, section 3.8).
//!
//! JSON carries the inventory under `route_inventory`; SARIF carries it as the run property
//! `hk.routes`, never as results. A route, the checks found on it and the objects it reads are
//! facts for review, and an Assist pointer is a review pointer: none of them is a finding. Only a
//! route that breaks an accepted route policy is a finding, and the engine writes that one as a
//! finding record like any other, so it is a result already.
//!
//! Each format lists the inventory whole while it fits the format's [`RouteLimits`]
//! ([`JSON_ROUTE_LIMITS`], [`SARIF_ROUTE_LIMITS`]). Past them it carries a bounded summary: every
//! count, the frameworks, the route policy's state and the first routes, pointers and unresolved
//! registrations in inventory order, with `complete: false` and `full_inventory`, which names the
//! run's `inventory.json` and the scan. The engine's `inventory` method (and the CLI's surfaces
//! built on it) pages through that file.
//!
//! An inventory that names web frameworks without a model is never `complete`: it carries their
//! names under `unmodelled_frameworks` and says that their routes are missing. Nor is the inventory
//! of a scan in which a stage failed: `failures` says what did ([`crate::scan_failures`]).
//!
//! Repository strings (paths, names, URL path patterns, the acceptance record's name) go through
//! the caller's [`RoutesInput::mask`], which masks the known secret formats, and are then escaped
//! like every other string of the format. Every number prints through [`crate::numbers`].

use hunterkai_core::inventory::{
    AssistPointer, ObjectRead, PolicySummary, Route, RouteCheck, RouteInventory, UnresolvedRoute,
};
use hunterkai_core::record::Location;
use serde_json::{Value, json};

use crate::escape::{self, MACHINE};
use crate::numbers::{ColumnNo, Count, LineNo};
use crate::unmodelled;

/// The run state file that holds the whole inventory.
pub const INVENTORY_FILE: &str = "inventory.json";

/// What the inventory in a report is worth, printed with it.
pub const ROUTES_STATEMENT: &str = "Routes, the checks found on them and the objects they read \
                                    are facts for review, and Assist pointers are review pointers, \
                                    never findings. Checks are found without control flow: a \
                                    listed check is not proved to run first.";

/// How much of the inventory a format lists before it carries a bounded summary instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteLimits {
    /// Routes listed.
    pub routes: usize,
    /// Assist pointers listed.
    pub pointers: usize,
    /// Unresolved registrations listed.
    pub unresolved: usize,
    /// Checks listed per route.
    pub checks_per_route: usize,
    /// Object reads listed per route.
    pub reads_per_route: usize,
}

/// The limits of the JSON report.
pub const JSON_ROUTE_LIMITS: RouteLimits = RouteLimits {
    routes: 2_000,
    pointers: 1_000,
    unresolved: 1_000,
    checks_per_route: 64,
    reads_per_route: 64,
};

/// The limits of the SARIF report, whose run properties a code-scanning service stores whole.
pub const SARIF_ROUTE_LIMITS: RouteLimits = RouteLimits {
    routes: 200,
    pointers: 50,
    unresolved: 50,
    checks_per_route: 16,
    reads_per_route: 16,
};

/// The route inventory a JSON or SARIF report carries.
#[derive(Clone, Copy)]
pub struct RoutesInput<'a> {
    pub inventory: &'a RouteInventory,
    /// Masks the known secret formats in a repository string (prefix, length and hash only).
    /// The engine passes its secret catalogue; the report crate has none of its own.
    pub mask: &'a dyn Fn(&str) -> String,
}

impl<'a> RoutesInput<'a> {
    /// An input whose repository strings are already masked, or hold no secret.
    pub fn unmasked(inventory: &'a RouteInventory) -> Self {
        RoutesInput {
            inventory,
            mask: &unchanged,
        }
    }
}

fn unchanged(s: &str) -> String {
    s.to_string()
}

/// A repository string: masked, escaped, capped.
fn repo(input: &RoutesInput<'_>, s: &str) -> String {
    escape::machine_text(&(input.mask)(s), MACHINE.inline_chars)
}

/// An engine-written string (ids, rule names, messages): escaped and capped.
fn engine(s: &str) -> String {
    escape::machine_text(s, MACHINE.message_chars)
}

/// A location as the `inventory` method writes one: `{"path", "line", "col"}`.
fn place(input: &RoutesInput<'_>, l: &Location) -> Value {
    json!({
        "path": escape::machine_text(&(input.mask)(&l.path), MACHINE.path_chars),
        "line": LineNo(l.span.start_line),
        "col": ColumnNo(l.span.start_col),
    })
}

fn check(input: &RoutesInput<'_>, c: &RouteCheck) -> Value {
    let mut v = json!({
        "kind": c.kind.id(),
        "via": c.via.id(),
        "basis": c.basis,
        "name": repo(input, &c.name),
    });
    if let Some(rule) = &c.rule {
        v["rule"] = Value::String(engine(rule));
    }
    if let Some(l) = &c.location {
        v["location"] = place(input, l);
    }
    v
}

fn object_read(input: &RoutesInput<'_>, o: &ObjectRead) -> Value {
    let mut v = json!({
        "model": repo(input, &o.model),
        "call": engine(&o.call),
        "rule": engine(&o.rule),
        "request_key": o.request_key,
        "ownership": o.ownership,
        "location": place(input, &o.location),
    });
    if let Some(l) = &o.ownership_location {
        v["ownership_location"] = place(input, l);
    }
    v
}

/// One route, and whether its checks and object reads were all listed.
fn route(input: &RoutesInput<'_>, r: &Route, limits: &RouteLimits) -> (Value, bool) {
    let mut v = json!({
        "id": engine(&r.id),
        "method": engine(&r.method),
        "action": r.action,
        "framework": engine(&r.framework),
        "rule": engine(&r.rule),
        "registration": place(input, &r.registration),
        "handler": {
            "name": repo(input, &r.handler.name),
            "location": place(input, &r.handler.location),
        },
        "group": repo(input, &r.group),
        "reads_principal": r.reads_principal,
        "checks": r.checks.iter().take(limits.checks_per_route).map(|c| check(input, c)).collect::<Vec<_>>(),
        "object_reads": r
            .object_reads
            .iter()
            .take(limits.reads_per_route)
            .map(|o| object_read(input, o))
            .collect::<Vec<_>>(),
    });
    v["path"] = r
        .path
        .as_deref()
        .map_or(Value::Null, |p| Value::String(repo(input, p)));
    let checks_left = r.checks.len().saturating_sub(limits.checks_per_route);
    let reads_left = r.object_reads.len().saturating_sub(limits.reads_per_route);
    if checks_left > 0 {
        v["checks_omitted"] = json!(Count::of_len(checks_left));
    }
    if reads_left > 0 {
        v["object_reads_omitted"] = json!(Count::of_len(reads_left));
    }
    (v, checks_left == 0 && reads_left == 0)
}

fn pointer(input: &RoutesInput<'_>, p: &AssistPointer) -> Value {
    let mut v = json!({
        "rank": Count(u64::from(p.rank)),
        "kind": p.kind,
        "route": engine(&p.route),
        "siblings": Count(u64::from(p.siblings)),
        "siblings_with": Count(u64::from(p.siblings_with)),
        "location": place(input, &p.location),
        "message": engine(&p.message),
    });
    if let Some(c) = &p.check {
        v["check"] = Value::String(repo(input, c));
    }
    if let Some(m) = &p.model {
        v["model"] = Value::String(repo(input, m));
    }
    v
}

fn unresolved(input: &RoutesInput<'_>, u: &UnresolvedRoute) -> Value {
    json!({
        "rule": engine(&u.rule),
        "reason": u.reason.ledger_state(),
        "location": place(input, &u.location),
    })
}

fn policy(input: &RoutesInput<'_>, p: &PolicySummary) -> Value {
    let mut v = json!({
        "state": p.state.id(),
        "rules": Count(u64::from(p.rules)),
        "violations": Count(u64::from(p.violations)),
    });
    if let Some(source) = &p.source {
        v["source"] = Value::String(repo(input, source));
    }
    if let Some(hash) = &p.hash {
        v["hash"] = Value::String(engine(hash));
    }
    if let Some(by) = &p.accepted_by {
        v["accepted_by"] = Value::String(repo(input, by));
    }
    if let Some(at) = &p.accepted_at {
        v["accepted_at"] = Value::String(engine(at));
    }
    if let Some(detail) = &p.detail {
        v["detail"] = Value::String(engine(detail));
    }
    v
}

/// The inventory as a report carries it: whole within `limits`, else a bounded summary that
/// points at the run's `inventory.json`. Deterministic: the inventory's own order is kept.
pub(crate) fn value(input: &RoutesInput<'_>, scan_id: &str, limits: &RouteLimits) -> Value {
    let inv = input.inventory;
    let mut whole_routes = true;
    let routes: Vec<Value> = inv
        .routes
        .iter()
        .take(limits.routes)
        .map(|r| {
            let (v, whole) = route(input, r, limits);
            whole_routes &= whole;
            v
        })
        .collect();
    let pointers: Vec<Value> = inv
        .pointers
        .iter()
        .take(limits.pointers)
        .map(|p| pointer(input, p))
        .collect();
    let unresolved_rows: Vec<Value> = inv
        .unresolved
        .iter()
        .take(limits.unresolved)
        .map(|u| unresolved(input, u))
        .collect();
    let complete = whole_routes
        && routes.len() == inv.routes.len()
        && pointers.len() == inv.pointers.len()
        && unresolved_rows.len() == inv.unresolved.len();
    let mut v = json!({
        "version": Count(u64::from(inv.version)),
        "complete": complete,
        "total": Count::of_len(inv.routes.len()),
        "listed": Count::of_len(routes.len()),
        "routes": routes,
        "routes_omitted": Count(inv.routes_omitted),
        "test_code_registrations": Count(inv.test_code_registrations),
        "pointers": pointers,
        "pointers_total": Count::of_len(inv.pointers.len()),
        "unresolved": unresolved_rows,
        "unresolved_total": Count::of_len(inv.unresolved.len()),
        "frameworks": inv.frameworks.iter().map(|f| engine(f)).collect::<Vec<_>>(),
        "policy": policy(input, &inv.policy),
        "statement": ROUTES_STATEMENT,
    });
    if !complete {
        v["full_inventory"] = json!({
            "file": INVENTORY_FILE,
            "scan_id": engine(scan_id),
            "note": "This report carries a bounded part of the route inventory. The run's \
                     inventory.json in the HunterKai state directory holds all of it; the \
                     engine's inventory method lists it a page at a time.",
        });
    }
    unmodelled::mark_inventory(&mut v, &inv.unmodelled_frameworks);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::Span;
    use hunterkai_core::inventory::{
        CheckBasis, Ownership, PointerKind, PolicyState, RouteCheckKind, RouteCheckVia,
        RouteHandler, UnresolvedReason,
    };

    fn at(path: &str, line: u32) -> Location {
        Location {
            path: path.into(),
            span: Span {
                start_line: line,
                start_col: 1,
                end_line: line,
                end_col: 2,
                ..Span::default()
            },
            symbol: None,
            snippet: None,
        }
    }

    fn sample_route(i: usize, checks: usize) -> Route {
        Route {
            id: format!("rt1-{i:016x}"),
            method: "GET".into(),
            path: Some(format!("/items/{i}")),
            action: false,
            rule: "py.example.route".into(),
            framework: "python/example".into(),
            registration: at("app/views.py", 3),
            handler: RouteHandler {
                name: format!("app.views.item_{i}"),
                location: at("app/views.py", 4),
            },
            group: "app/views.py:1".into(),
            checks: (0..checks)
                .map(|n| RouteCheck {
                    kind: RouteCheckKind::Authentication,
                    via: RouteCheckVia::Decorator,
                    basis: CheckBasis::Spec,
                    name: format!("auth.required_{n}"),
                    rule: Some("py.example.login".into()),
                    location: Some(at("app/views.py", 2)),
                })
                .collect(),
            reads_principal: true,
            object_reads: vec![ObjectRead {
                model: "Item".into(),
                call: "orm.get".into(),
                rule: "py.example.get".into(),
                location: at("app/views.py", 5),
                request_key: true,
                ownership: Ownership::Unchecked,
                ownership_location: None,
            }],
        }
    }

    fn sample(routes: usize) -> RouteInventory {
        RouteInventory {
            routes: (0..routes).map(|i| sample_route(i, 1)).collect(),
            pointers: vec![AssistPointer {
                kind: PointerKind::UncheckedObjectRead,
                rank: 1,
                route: "rt1-0000000000000000".into(),
                siblings: 2,
                siblings_with: 2,
                check: None,
                model: Some("Item".into()),
                location: at("app/views.py", 5),
                message: "2 of 2 sibling routes check ownership of this model; this one does not."
                    .into(),
            }],
            unresolved: vec![UnresolvedRoute {
                rule: "py.example.route".into(),
                location: at("app/extra.py", 9),
                reason: UnresolvedReason::Path,
            }],
            frameworks: vec!["python/example".into()],
            policy: PolicySummary {
                state: PolicyState::Accepted,
                source: Some(".hunterkai/policy.yaml".into()),
                hash: Some("blake3-00".into()),
                rules: 2,
                violations: 1,
                accepted_by: Some("reviewer".into()),
                accepted_at: Some("2026-11-29T10:00:00Z".into()),
                detail: None,
            },
            ..RouteInventory::empty()
        }
    }

    #[test]
    fn a_small_inventory_is_carried_whole() {
        let inv = sample(3);
        let v = value(&RoutesInput::unmasked(&inv), "s-1", &JSON_ROUTE_LIMITS);
        assert_eq!(v["complete"], true);
        assert_eq!(v["total"], 3);
        assert_eq!(v["listed"], 3);
        assert_eq!(v["routes"][0]["path"], "/items/0");
        assert_eq!(v["routes"][0]["checks"][0]["kind"], "authentication");
        assert_eq!(v["routes"][0]["object_reads"][0]["ownership"], "unchecked");
        assert_eq!(v["routes"][0]["handler"]["location"]["line"], 4);
        assert_eq!(v["pointers"][0]["kind"], "unchecked-object-read");
        assert_eq!(v["unresolved"][0]["reason"], "unresolved-path");
        assert_eq!(v["policy"]["state"], "accepted");
        assert_eq!(v["policy"]["violations"], 1);
        assert!(v.get("full_inventory").is_none());
        assert!(v.get("unmodelled_frameworks").is_none());
    }

    #[test]
    fn an_inventory_with_frameworks_without_a_model_is_not_complete() {
        let mut inv = sample(2);
        inv.unmodelled_frameworks = vec!["Hono".into(), "Koa".into()];
        let v = value(&RoutesInput::unmasked(&inv), "s-1", &JSON_ROUTE_LIMITS);
        assert_eq!(v["complete"], false);
        assert_eq!(v["unmodelled_frameworks"], json!(["Hono", "Koa"]));
        assert!(
            v["unmodelled_frameworks_note"]
                .as_str()
                .is_some_and(|s| s.contains("Hono and Koa"))
        );
        // Everything the run holds is listed, so no larger file is pointed at.
        assert_eq!(v["listed"], 2);
        assert!(v.get("full_inventory").is_none());
    }

    #[test]
    fn a_large_inventory_is_a_bounded_summary_that_points_at_the_file() {
        let inv = sample(SARIF_ROUTE_LIMITS.routes + 5);
        let v = value(&RoutesInput::unmasked(&inv), "s-1", &SARIF_ROUTE_LIMITS);
        assert_eq!(v["complete"], false);
        assert_eq!(v["total"], SARIF_ROUTE_LIMITS.routes as u64 + 5);
        assert_eq!(v["listed"], SARIF_ROUTE_LIMITS.routes as u64);
        assert_eq!(v["full_inventory"]["file"], INVENTORY_FILE);
        assert_eq!(v["full_inventory"]["scan_id"], "s-1");

        let mut wide = sample(1);
        wide.routes[0] = sample_route(0, SARIF_ROUTE_LIMITS.checks_per_route + 2);
        let v = value(&RoutesInput::unmasked(&wide), "s-1", &SARIF_ROUTE_LIMITS);
        assert_eq!(v["complete"], false);
        assert_eq!(v["routes"][0]["checks_omitted"], 2);
        assert_eq!(
            v["routes"][0]["checks"].as_array().map(Vec::len),
            Some(SARIF_ROUTE_LIMITS.checks_per_route)
        );
    }

    #[test]
    fn repository_strings_are_masked_and_escaped() {
        let mut inv = sample(1);
        inv.routes[0].path = Some("/k/sk_live_SECRET\u{1b}[31m".into());
        inv.routes[0].handler.name = "h\u{202e}x".into();
        let mask = |s: &str| s.replace("sk_live_SECRET", "sk_live_…(14)");
        let input = RoutesInput {
            inventory: &inv,
            mask: &mask,
        };
        let text = value(&input, "s-1", &JSON_ROUTE_LIMITS).to_string();
        assert!(!text.contains("SECRET"), "{text}");
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "{text}"
        );
    }

    #[test]
    fn an_empty_inventory_says_so_in_counts() {
        let inv = RouteInventory::empty();
        let v = value(&RoutesInput::unmasked(&inv), "s-1", &JSON_ROUTE_LIMITS);
        assert_eq!(v["complete"], true);
        assert_eq!(v["total"], 0);
        assert_eq!(v["policy"]["state"], "none");
        assert_eq!(v["statement"], ROUTES_STATEMENT);
    }
}
