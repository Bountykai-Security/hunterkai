//! The inventory a run keeps (`inventory.json`), route ids, and the `inventory` query.
//!
//! The file is written through `hunterkai-ledger` (atomically, with a MAC) before `scan.json`,
//! like every run state file, and is deterministic: the same tree gives the same bytes. The
//! query reads only the file; it never re-reads the repository and changes nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use hunterkai_core::hash::hash_fields;
use hunterkai_core::inventory::{
    AssistPointer, INVENTORY_VERSION, Ownership, PolicyState, PolicySummary, Route, RouteInventory,
};
use hunterkai_core::record::Location;
use hunterkai_ledger::RunDir;
use hunterkai_misuse::mask_known_secrets;
use hunterkai_report::escape::term_inline;
use serde_json::{Value, json};

use crate::evidence;

/// File name of the inventory inside a run directory.
pub const INVENTORY_FILE: &str = "inventory.json";

/// Largest `inventory.json` read.
const INVENTORY_LIMIT: u64 = 256 * 1024 * 1024;

/// Default page of routes of the `inventory` query.
pub const DEFAULT_ROUTES: usize = 50;
/// Largest page of routes of the `inventory` query.
pub const MAX_ROUTES: usize = 200;

/// Default number of pointers the `inventory` query lists.
pub const DEFAULT_POINTERS: usize = 20;
/// Largest number of pointers the `inventory` query lists.
pub const MAX_POINTERS: usize = 200;

/// Default text of the `inventory` query, in characters.
pub const DEFAULT_TEXT_CHARS: usize = 8_000;
/// Largest text of the `inventory` query, in characters.
pub const MAX_TEXT_CHARS: usize = 64_000;

/// Characters of one repository value in a text.
const VALUE_CHARS: usize = 200;

/// Characters shown of a sentence the engine wrote.
const SENTENCE_CHARS: usize = 1_000;

/// The closing line of every inventory text: what a check and a pointer are worth.
pub const HONEST_LINE: &str = "Checks are found from the spec packs, the policy's declared \
                               checks and the code's shape, without control flow: a listed check \
                               is not proved to run first, and a route without one is an Assist \
                               pointer, not a finding.";

/// What a list says of a route without a listed check. It states what the engine recognised, not
/// that the route is open.
pub(crate) const NO_CHECK_RECOGNISED: &str = "none recognised";

/// Why a run's inventory could not be used.
#[derive(Debug)]
pub enum InventoryError {
    /// The run has no inventory (an engine that did not keep one recorded it).
    Missing,
    /// The inventory could not be read or verified.
    Damaged(String),
}

/// Give every route its id: `rt1-` and 16 hexadecimal characters of its rule, method, path,
/// handler and registration file and function. Routes that agree on all of them (the same
/// handler registered twice) get the next ordinal.
pub(crate) fn assign_ids(routes: &mut [Route]) {
    let mut used: BTreeSet<String> = BTreeSet::new();
    for r in routes.iter_mut() {
        let path = r.path.clone().unwrap_or_default();
        let symbol = r.registration.symbol.clone().unwrap_or_default();
        let mut ordinal = 0u32;
        loop {
            let ord = ordinal.to_string();
            let h = hash_fields(&[
                "route",
                &r.rule,
                &r.method,
                &path,
                &r.handler.name,
                &r.registration.path,
                &symbol,
                &ord,
            ]);
            let id = format!("rt1-{}", &h.to_hex()[..16]);
            if used.insert(id.clone()) {
                r.id = id;
                break;
            }
            ordinal = ordinal.saturating_add(1);
        }
    }
}

/// Write a run's inventory.
pub fn write(run: &RunDir, inventory: &RouteInventory) -> Result<(), crate::scan::ScanError> {
    crate::scan::write_json(run, INVENTORY_FILE, inventory)
}

/// Read and verify a run's inventory.
pub fn load(run: &RunDir) -> Result<RouteInventory, InventoryError> {
    let bytes = run
        .read_file(INVENTORY_FILE, INVENTORY_LIMIT)
        .map_err(|e| InventoryError::Damaged(e.to_string()))?
        .ok_or(InventoryError::Missing)?;
    let inventory: RouteInventory = serde_json::from_slice(&bytes)
        .map_err(|e| InventoryError::Damaged(format!("{INVENTORY_FILE}: {e}")))?;
    if inventory.version != INVENTORY_VERSION {
        return Err(InventoryError::Damaged(format!(
            "{INVENTORY_FILE} has format version {}, this engine reads {INVENTORY_VERSION}",
            inventory.version
        )));
    }
    Ok(inventory)
}

/// A repository value for a text: secrets masked, unsafe characters escaped, length capped.
pub(crate) fn esc(s: &str) -> String {
    term_inline(&mask_known_secrets(s), VALUE_CHARS)
}

/// `path:line` of a location, escaped.
pub(crate) fn at(l: &Location) -> String {
    format!("{}:{}", esc(&l.path), l.span.start_line)
}

fn place(l: &Location) -> Value {
    json!({"path": mask_known_secrets(&l.path), "line": l.span.start_line, "col": l.span.start_col})
}

/// A route's method and path as a text.
pub(crate) fn route_title(r: &Route) -> String {
    match (&r.path, r.action) {
        (_, true) => format!(
            "{} action (an endpoint without a path of its own)",
            r.method
        ),
        (Some(p), false) => format!("{} {}", r.method, esc(p)),
        (None, false) => format!("{} (path not a constant)", r.method),
    }
}

/// The policy state as a sentence fragment, escaped.
pub(crate) fn policy_text(p: &PolicySummary) -> String {
    let source = p.source.as_deref().map(esc).unwrap_or_default();
    let why = p
        .detail
        .as_deref()
        .map(|d| format!(" ({})", esc(d)))
        .unwrap_or_default();
    match p.state {
        PolicyState::None => format!("no route policy{why}"),
        PolicyState::IgnoredUntrusted => format!(
            "route policy {source} not read: the scan is untrusted (in-tree records are read only \
             in a trusted scan)"
        ),
        PolicyState::Invalid => {
            format!("route policy {source} is not valid and counts for nothing{why}")
        }
        PolicyState::Draft => format!(
            "route policy {source} is still a draft and counts for nothing until a person \
             reviews and accepts it (hunterkai policy accept)"
        ),
        PolicyState::Unaccepted => format!(
            "route policy {source} is not accepted and counts for nothing (hunterkai policy \
             accept){why}"
        ),
        PolicyState::Changed => format!(
            "route policy {source} changed after it was accepted and counts for nothing until \
             it is accepted again"
        ),
        PolicyState::Accepted => format!(
            "route policy {source} accepted{}; {} found (Plausible: route checks are read from the \
             code's shape and can be wrong)",
            p.accepted_by
                .as_deref()
                .map(|b| format!(" by {}", esc(b)))
                .unwrap_or_default(),
            match p.violations {
                1 => "1 violation".to_string(),
                n => format!("{n} violations"),
            }
        ),
    }
}

fn route_json(r: &Route) -> Value {
    json!({
        "id": r.id,
        "method": r.method,
        "path": r.path.as_deref().map(mask_known_secrets),
        "action": r.action,
        "framework": r.framework,
        "rule": r.rule,
        "registration": place(&r.registration),
        "handler": {"name": mask_known_secrets(&r.handler.name), "location": place(&r.handler.location)},
        "group": mask_known_secrets(&r.group),
        "checks": r.checks.iter().map(|c| json!({
            "kind": c.kind,
            "via": c.via,
            "basis": c.basis,
            "name": mask_known_secrets(&c.name),
            "rule": c.rule,
            "location": c.location.as_ref().map(place),
        })).collect::<Vec<_>>(),
        "reads_principal": r.reads_principal,
        "object_reads": r.object_reads.iter().map(|o| json!({
            "model": mask_known_secrets(&o.model),
            "call": o.call,
            "rule": o.rule,
            "request_key": o.request_key,
            "ownership": o.ownership,
            "location": place(&o.location),
            "ownership_location": o.ownership_location.as_ref().map(place),
        })).collect::<Vec<_>>(),
    })
}

fn pointer_json(p: &AssistPointer) -> Value {
    json!({
        "rank": p.rank,
        "kind": p.kind,
        "route": p.route,
        "siblings": p.siblings,
        "siblings_with": p.siblings_with,
        "check": p.check.as_deref().map(mask_known_secrets),
        "model": p.model.as_deref().map(mask_known_secrets),
        "location": place(&p.location),
        "message": p.message,
    })
}

/// How an object read's ownership reads in a text.
pub(crate) fn ownership_text(o: Ownership) -> &'static str {
    match o {
        Ownership::Filtered => "filtered by the current user",
        Ownership::Checked => "checked",
        Ownership::Unchecked => "not checked",
    }
}

/// One route as text lines.
pub(crate) fn route_lines(out: &mut String, r: &Route) {
    let _ = writeln!(
        out,
        "  {}  -> {}  ({})",
        route_title(r),
        esc(&r.handler.name),
        at(&r.registration)
    );
    if r.checks.is_empty() {
        let _ = writeln!(out, "      checks: {NO_CHECK_RECOGNISED}");
    } else {
        let list: Vec<String> = r
            .checks
            .iter()
            .map(|c| format!("{} {} {}", c.kind.id(), c.via.id(), esc(&c.name)))
            .collect();
        let _ = writeln!(out, "      checks: {}", list.join("; "));
    }
    for o in &r.object_reads {
        let _ = writeln!(
            out,
            "      reads {} {}: ownership {} ({})",
            esc(&o.model),
            if o.request_key {
                "by a request key"
            } else {
                "by a key the request does not supply"
            },
            ownership_text(o.ownership),
            at(&o.location)
        );
    }
}

/// What a pointer points at, as a text.
pub(crate) fn pointer_what(p: &AssistPointer) -> String {
    match (&p.model, &p.check) {
        (Some(m), _) => format!("unchecked object read of {}", esc(m)),
        (None, Some(c)) => format!("missing sibling check ({})", esc(c)),
        (None, None) => "deviation".to_string(),
    }
}

/// One pointer as a text line.
pub(crate) fn pointer_line(out: &mut String, p: &AssistPointer, inventory: &RouteInventory) {
    let title = inventory
        .route(&p.route)
        .map(route_title)
        .unwrap_or_else(|| esc(&p.route));
    let _ = writeln!(
        out,
        "  {}. {}: {} at {}. {}",
        p.rank,
        title,
        pointer_what(p),
        at(&p.location),
        p.message
    );
}

/// The frameworks of an inventory's routes with their route counts (`python/flask 10`).
pub(crate) fn framework_counts(inventory: &RouteInventory) -> Vec<String> {
    let mut by_framework: BTreeMap<&str, usize> = BTreeMap::new();
    for r in &inventory.routes {
        *by_framework.entry(r.framework.as_str()).or_default() += 1;
    }
    by_framework
        .iter()
        .map(|(f, n)| format!("{} {n}", esc(f)))
        .collect()
}

/// What a list says when some of its routes can declare dependencies (their route rule has a
/// `dependencies_arg`). Those a route, a router or an application is made with are listed. A
/// dependency a handler takes as a parameter supplies a value (a database session, settings), so
/// it is listed only when the inventory recognises it as a check, and what the code adds to a
/// router it has made is not read. The packs say which frameworks these are. `None` when no
/// route can.
pub(crate) fn parameter_dependencies_line(inventory: &RouteInventory) -> Option<String> {
    let specs = crate::scan::builtin_specs().ok()?;
    let takes_dependencies: BTreeSet<&str> = specs
        .packs()
        .iter()
        .flat_map(|p| &p.routes)
        .filter(|rule| rule.dependencies_arg.is_some())
        .map(|rule| rule.id.as_str())
        .collect();
    let frameworks: BTreeSet<&str> = inventory
        .routes
        .iter()
        .filter(|r| takes_dependencies.contains(r.rule.as_str()))
        .map(|r| r.framework.as_str())
        .collect();
    if frameworks.is_empty() {
        return None;
    }
    let names: Vec<String> = frameworks.into_iter().map(esc).collect();
    Some(format!(
        "A {} dependency that a handler takes as a parameter is listed only when HunterKai \
         recognises it as a check, and one added to a router that is already made is not \
         listed, so a route may have a check that this list does not show.",
        names.join(" or ")
    ))
}

/// The inventory as text: the policy, the routes `offset..offset + limit`, the first
/// `pointers` Assist pointers, and counts for the rest. `heading` starts the first line.
pub(crate) fn summary_text(
    heading: &str,
    inventory: &RouteInventory,
    offset: usize,
    limit: usize,
    pointers: usize,
) -> String {
    let total = inventory.routes.len();
    let mut text = String::new();
    let frameworks = framework_counts(inventory);
    let _ = writeln!(
        text,
        "{heading}: {total}{}; {}",
        if frameworks.is_empty() {
            String::new()
        } else {
            format!(" ({})", frameworks.join(", "))
        },
        policy_text(&inventory.policy)
    );
    if inventory.routes_omitted > 0 {
        let _ = writeln!(
            text,
            "  {} more routes were left out at the inventory's bound (a capped ledger row says so)",
            inventory.routes_omitted
        );
    }
    if inventory.test_code_registrations > 0 {
        let _ = writeln!(
            text,
            "  {} registrations and mounts in test, fixture or example code were left out (a \
             skipped ledger row counts them)",
            inventory.test_code_registrations
        );
    }
    if let Some(line) = hunterkai_report::unmodelled_routes_statement(inventory) {
        let _ = writeln!(text, "  {}", term_inline(&line, SENTENCE_CHARS));
    }
    let page: Vec<&Route> = inventory.routes.iter().skip(offset).take(limit).collect();
    if !page.is_empty() {
        if let Some(line) = parameter_dependencies_line(inventory) {
            let _ = writeln!(text, "{line}");
        }
        let _ = writeln!(
            text,
            "routes {} to {} of {total}:",
            offset + 1,
            offset + page.len()
        );
        for r in &page {
            route_lines(&mut text, r);
        }
    }
    let rest = total.saturating_sub(offset.saturating_add(page.len()));
    if rest > 0 {
        let _ = writeln!(text, "  {rest} more routes are not listed here.");
    }
    let _ = writeln!(
        text,
        "Assist pointers (review pointers ranked by how far a route deviates from its siblings; \
         never findings): {}",
        inventory.pointers.len()
    );
    for p in inventory.pointers.iter().take(pointers) {
        pointer_line(&mut text, p, inventory);
    }
    if inventory.pointers.len() > pointers {
        let _ = writeln!(
            text,
            "  {} more pointers are not listed here.",
            inventory.pointers.len() - pointers
        );
    }
    if !inventory.unresolved.is_empty() {
        let _ = writeln!(
            text,
            "registrations not resolved completely: {} (each is a route row of the coverage \
             ledger)",
            inventory.unresolved.len()
        );
    }
    let _ = writeln!(text, "{HONEST_LINE}");
    text
}

/// The `inventory` query (`docs/rpc.md`, section 3.22). The text says first what failed in the
/// scan ([`hunterkai_report::scan_failures`]), because routes may be missing from it then.
pub fn query(
    scan_id: &str,
    failures: &[String],
    inventory: &RouteInventory,
    offset: usize,
    limit: usize,
    pointers: usize,
    max_chars: usize,
) -> Value {
    let total = inventory.routes.len();
    let page: Vec<&Route> = inventory.routes.iter().skip(offset).take(limit).collect();
    let listed_pointers: Vec<&AssistPointer> = inventory.pointers.iter().take(pointers).collect();
    let mut text = String::new();
    for failed in failures {
        let _ = writeln!(text, "{}", term_inline(failed, SENTENCE_CHARS));
    }
    text.push_str(&summary_text(
        &format!("routes of scan {}", esc(scan_id)),
        inventory,
        offset,
        limit,
        pointers,
    ));
    let (text, truncated) = evidence::cut_chars(&text, max_chars.min(MAX_TEXT_CHARS));
    json!({
        "scan_id": scan_id,
        "total": total,
        "offset": offset,
        "routes": page.into_iter().map(route_json).collect::<Vec<_>>(),
        "routes_omitted": inventory.routes_omitted,
        "test_code_registrations": inventory.test_code_registrations,
        "pointers": listed_pointers.into_iter().map(pointer_json).collect::<Vec<_>>(),
        "pointers_total": inventory.pointers.len(),
        "unresolved_total": inventory.unresolved.len(),
        "frameworks": inventory.frameworks,
        "unmodelled_frameworks": inventory.unmodelled_frameworks,
        "policy": inventory.policy,
        "text": text,
        "truncated": truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::inventory::RouteHandler;

    fn route(path: &str, handler: &str) -> Route {
        Route {
            id: String::new(),
            method: "GET".into(),
            path: Some(path.into()),
            action: false,
            rule: "r".into(),
            framework: "python/x".into(),
            registration: Location::default(),
            handler: RouteHandler {
                name: handler.into(),
                location: Location::default(),
            },
            group: "g".into(),
            checks: vec![],
            reads_principal: false,
            object_reads: vec![],
        }
    }

    #[test]
    fn ids_are_content_derived_and_unique() {
        let mut a = vec![route("/a", "h"), route("/a", "h"), route("/b", "h")];
        assign_ids(&mut a);
        assert!(
            a.iter()
                .all(|r| r.id.starts_with("rt1-") && r.id.len() == 20)
        );
        assert_ne!(a[0].id, a[1].id);
        let mut b = vec![route("/a", "h"), route("/a", "h"), route("/b", "h")];
        assign_ids(&mut b);
        assert_eq!(
            a.iter().map(|r| &r.id).collect::<Vec<_>>(),
            b.iter().map(|r| &r.id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn query_text_escapes_repository_strings_and_is_bounded() {
        let mut inv = RouteInventory::empty();
        inv.routes = vec![route("/x\u{1b}[31m\u{202e}", "h\nforged line")];
        assign_ids(&mut inv.routes);
        let v = query("s-1", &[], &inv, 0, 10, 10, 8000);
        let text = v["text"].as_str().unwrap();
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains('\u{202e}'));
        assert!(!text.contains("\nforged line"));
        assert!(text.contains("no route policy"));
        assert!(text.ends_with(&format!("{HONEST_LINE}\n")));
        assert!(!text.contains('%'));
        assert_eq!(v["total"], 1);
        let short = query("s-1", &[], &inv, 0, 10, 10, 20);
        assert_eq!(short["truncated"], true);
        assert!(short["text"].as_str().unwrap().chars().count() <= 20);
        let none = query("s-1", &[], &inv, 5, 10, 10, 8000);
        assert_eq!(none["routes"].as_array().unwrap().len(), 0);
        let failed = query("s-1", &["It failed.".to_string()], &inv, 0, 10, 10, 8000);
        assert_eq!(failed["text"], format!("It failed.\n{text}"));
    }

    #[test]
    fn a_route_without_a_listed_check_is_not_said_to_have_none() {
        let mut inv = RouteInventory::empty();
        inv.routes = vec![route("/a", "h")];
        assign_ids(&mut inv.routes);
        let text = summary_text("Routes", &inv, 0, 10, 0);
        assert!(text.contains("checks: none recognised\n"), "{text}");
        assert!(!text.contains("none found"));
        // Its framework runs no dependencies the packs know of.
        assert!(!text.contains("dependency"), "{text}");
    }

    #[test]
    fn lists_with_routes_that_declare_dependencies_say_which_are_not_listed() {
        let specs = crate::scan::builtin_specs().unwrap();
        let (pack, rule) = specs
            .packs()
            .iter()
            .flat_map(|p| p.routes.iter().map(move |r| (&p.pack, r)))
            .find(|(_, r)| r.dependencies_arg.is_some())
            .unwrap();
        let mut inv = RouteInventory::empty();
        inv.routes = vec![route("/a", "h"), route("/b", "h")];
        inv.routes[1].framework = pack.clone();
        inv.routes[1].rule = rule.id.clone();
        assign_ids(&mut inv.routes);
        let line = format!("A {pack} dependency that a handler takes as a parameter is listed ");
        let text = summary_text("Routes", &inv, 0, 10, 0);
        assert_eq!(text.matches(&line).count(), 1, "{text}");
        // The line comes before the routes, so a shortened text keeps it.
        assert!(text.find(&line) < text.find("routes 1 to 2 of 2:"));
        // A page that lists no route has nothing to say about their checks.
        assert!(!summary_text("Routes", &inv, 5, 10, 0).contains(&line));
    }

    #[test]
    fn actions_and_unlisted_rest_read_plainly() {
        let mut inv = RouteInventory::empty();
        let mut action = route("/ignored", "app/actions:save");
        action.path = None;
        action.action = true;
        action.method = "POST".into();
        inv.routes = vec![action, route("/a", "h"), route("/b", "h")];
        assign_ids(&mut inv.routes);
        let text = summary_text("Routes", &inv, 0, 1, 0);
        assert!(text.contains("POST action (an endpoint without a path of its own)"));
        assert!(text.contains("2 more routes are not listed here."));
        assert!(text.starts_with("Routes: 3 (python/x 3); no route policy"));
    }

    #[test]
    fn policy_states_read_as_sentences() {
        let mut p = PolicySummary {
            state: PolicyState::Accepted,
            source: Some(".hunterkai/policy.yaml".into()),
            accepted_by: Some("Ada\u{1b}".into()),
            violations: 1,
            ..PolicySummary::default()
        };
        let t = policy_text(&p);
        assert!(t.contains("accepted by Ada"));
        assert!(t.contains("1 violation found"));
        assert!(!t.contains('\u{1b}'));
        for state in [
            PolicyState::None,
            PolicyState::IgnoredUntrusted,
            PolicyState::Invalid,
            PolicyState::Draft,
            PolicyState::Unaccepted,
            PolicyState::Changed,
        ] {
            p.state = state;
            let t = policy_text(&p);
            assert!(!t.is_empty());
            if state != PolicyState::None {
                assert!(t.contains("policy"), "{t}");
            }
        }
    }
}
