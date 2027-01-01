//! The route inventory in JSON and SARIF reports: carried whole while it is small, as a bounded
//! summary that points at the run's `inventory.json` when it is not, never as SARIF results,
//! with every repository string masked by the caller and escaped, and byte-identical output for
//! the same input. Terminal and Markdown reports do not change.

// Test helpers outside `#[test]` functions unwrap freely: a failure is a test failure.
#![allow(clippy::unwrap_used)]

use hunterkai_core::inventory::{
    AssistPointer, CheckBasis, ObjectRead, Ownership, PointerKind, PolicyState, PolicySummary,
    Route, RouteCheck, RouteCheckKind, RouteCheckVia, RouteHandler, RouteInventory,
};
use hunterkai_core::ledger::{CoverageLedger, FileRow, FileStatus, LayerRow};
use hunterkai_core::record::{Finding, Location};
use hunterkai_core::{
    AttemptOutcome, ClaimType, Disposition, FileKind, PathCondition, Span, Tier, VulnClass,
};
use hunterkai_report::escape::is_unsafe_char;
use hunterkai_report::routes::{INVENTORY_FILE, JSON_ROUTE_LIMITS, SARIF_ROUTE_LIMITS};
use hunterkai_report::{Format, ReportInput, RoutesInput, ScanMeta, render, render_with_routes};
use serde_json::Value;

/// A value the masking function must hide.
const FAKE_SECRET: &str = "hkfixture_route_secret_0123456789";

fn at(path: &str, line: u32) -> Location {
    Location {
        path: path.into(),
        span: Span {
            start_byte: line * 10,
            end_byte: line * 10 + 4,
            start_line: line,
            start_col: 3,
            end_line: line,
            end_col: 7,
        },
        symbol: None,
        snippet: None,
    }
}

fn finding() -> Finding {
    let class = VulnClass::SqlInjection;
    Finding {
        id: "HK-0001".into(),
        occurrence_id: format!("hk1-{:024x}", 1),
        rule_id: "test.sql-injection".into(),
        class,
        cwe: class.cwe().to_vec(),
        severity: class.default_severity(),
        claim_type: ClaimType::Flow,
        tier: Tier::Candidate,
        blocking_cause: None,
        edge_tier: None,
        title: "SQL injection: test finding".into(),
        message: "A test finding.".into(),
        location: at("app/db.py", 12),
        source: None,
        witness: Vec::new(),
        atoms: Vec::new(),
        guards_on_chop: Vec::new(),
        sanitizers_on_chop: Vec::new(),
        cone_signature: "cone1-000000000000000000000000".into(),
        region_complete: true,
        path_condition: PathCondition::Unchecked,
        attempt: AttemptOutcome::NotAttempted,
        disposition: Disposition::Open,
        alt_witnesses: 0,
        other_sources: vec![],
        fix_note: class.id().into(),
        precision: "unmeasured".into(),
        secret: None,
        scope: Default::default(),
    }
}

fn ledger() -> CoverageLedger {
    let mut l = CoverageLedger {
        schema: hunterkai_core::SCHEMA_VERSION.into(),
        files: ["app/db.py", "app/views.py"]
            .into_iter()
            .map(|p| FileRow {
                path: p.into(),
                kind: FileKind::from_path(p),
                size: 10,
                hash: None,
                status: FileStatus::Analysed,
            })
            .collect(),
        ..CoverageLedger::default()
    };
    l.recompute_totals();
    l
}

fn meta() -> ScanMeta {
    ScanMeta {
        scan_id: "s-0123456789abcdef".into(),
        root_name: "demo".into(),
        started_at: "2026-11-11T10:00:00Z".into(),
        finished_at: "2026-11-11T10:00:01Z".into(),
        ..ScanMeta::default()
    }
}

fn route(i: usize, path: &str) -> Route {
    Route {
        id: format!("rt1-{i:016x}"),
        method: "POST".into(),
        path: Some(path.into()),
        action: false,
        rule: "py.example.route".into(),
        framework: "python/example".into(),
        registration: at("app/views.py", 3),
        handler: RouteHandler {
            name: format!("app.views.handler_{i}"),
            location: at("app/views.py", 4),
        },
        group: "app/views.py:1".into(),
        checks: vec![RouteCheck {
            kind: RouteCheckKind::Role,
            via: RouteCheckVia::Decorator,
            basis: CheckBasis::Spec,
            name: "auth.role_required".into(),
            rule: Some("py.example.role".into()),
            location: Some(at("app/views.py", 2)),
        }],
        reads_principal: true,
        object_reads: vec![ObjectRead {
            model: "Invoice".into(),
            call: "orm.Query.get".into(),
            rule: "py.example.get".into(),
            location: at("app/views.py", 5),
            request_key: true,
            ownership: Ownership::Unchecked,
            ownership_location: None,
        }],
    }
}

fn inventory(routes: usize) -> RouteInventory {
    let mut routes: Vec<Route> = (0..routes)
        .map(|i| route(i, &format!("/invoices/{i}")))
        .collect();
    if let Some(first) = routes.first_mut() {
        first.path = Some(format!("/hooks/{FAKE_SECRET}/\u{1b}[31mred\u{202e}"));
    }
    RouteInventory {
        routes,
        pointers: vec![AssistPointer {
            kind: PointerKind::UncheckedObjectRead,
            rank: 1,
            route: "rt1-0000000000000000".into(),
            siblings: 3,
            siblings_with: 3,
            check: None,
            model: Some("Invoice".into()),
            location: at("app/views.py", 5),
            message: "3 of 3 sibling routes check ownership of this model; this one does not."
                .into(),
        }],
        frameworks: vec!["python/example".into()],
        policy: PolicySummary {
            state: PolicyState::Unaccepted,
            source: Some(".hunterkai/policy.yaml".into()),
            hash: Some(format!("blake3-{}", "0".repeat(64))),
            rules: 3,
            violations: 0,
            accepted_by: None,
            accepted_at: None,
            detail: None,
        },
        ..RouteInventory::empty()
    }
}

fn mask(s: &str) -> String {
    s.replace(FAKE_SECRET, "hkfixture_…(33)")
}

fn rendered(format: Format, inv: &RouteInventory) -> String {
    let findings = [finding()];
    let ledger = ledger();
    let input = ReportInput::new(&findings, &ledger, meta());
    let routes = RoutesInput {
        inventory: inv,
        mask: &mask,
    };
    render_with_routes(format, &input, Some(&routes))
        .unwrap()
        .output
}

#[test]
fn json_carries_a_small_inventory_whole() {
    let inv = inventory(3);
    let doc: Value = serde_json::from_str(&rendered(Format::Json, &inv)).unwrap();
    let r = &doc["route_inventory"];
    assert_eq!(r["complete"], true);
    assert_eq!(r["total"], 3);
    assert_eq!(r["routes"].as_array().unwrap().len(), 3);
    assert_eq!(r["routes"][1]["method"], "POST");
    assert_eq!(r["routes"][1]["path"], "/invoices/1");
    assert_eq!(r["routes"][1]["handler"]["name"], "app.views.handler_1");
    assert_eq!(r["routes"][1]["checks"][0]["kind"], "role");
    assert_eq!(r["routes"][1]["checks"][0]["via"], "decorator");
    assert_eq!(r["routes"][1]["object_reads"][0]["ownership"], "unchecked");
    assert_eq!(r["pointers"][0]["kind"], "unchecked-object-read");
    assert_eq!(r["pointers_total"], 1);
    assert_eq!(r["policy"]["state"], "unaccepted");
    assert!(r.get("full_inventory").is_none());
    assert!(r.get("failures").is_none());
    // The findings are unchanged: routes and pointers never become findings.
    assert_eq!(doc["findings"].as_array().unwrap().len(), 1);
}

#[test]
fn json_carries_a_bounded_summary_of_a_large_inventory() {
    let inv = inventory(JSON_ROUTE_LIMITS.routes + 3);
    let doc: Value = serde_json::from_str(&rendered(Format::Json, &inv)).unwrap();
    let r = &doc["route_inventory"];
    assert_eq!(r["complete"], false);
    assert_eq!(r["total"], JSON_ROUTE_LIMITS.routes as u64 + 3);
    assert_eq!(r["listed"], JSON_ROUTE_LIMITS.routes as u64);
    assert_eq!(r["full_inventory"]["file"], INVENTORY_FILE);
    assert_eq!(r["full_inventory"]["scan_id"], "s-0123456789abcdef");
}

#[test]
fn sarif_carries_the_inventory_as_a_run_property_never_as_results() {
    let inv = inventory(SARIF_ROUTE_LIMITS.routes + 1);
    let doc: Value = serde_json::from_str(&rendered(Format::Sarif, &inv)).unwrap();
    let run = &doc["runs"][0];
    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), 1, "only the finding is a result");
    assert_eq!(results[0]["ruleId"], "test.sql-injection");
    let r = &run["properties"]["hk.routes"];
    assert_eq!(r["complete"], false);
    assert_eq!(r["total"], SARIF_ROUTE_LIMITS.routes as u64 + 1);
    assert_eq!(r["listed"], SARIF_ROUTE_LIMITS.routes as u64);
    assert_eq!(r["full_inventory"]["file"], INVENTORY_FILE);
    let small = inventory(2);
    let doc: Value = serde_json::from_str(&rendered(Format::Sarif, &small)).unwrap();
    assert_eq!(doc["runs"][0]["properties"]["hk.routes"]["complete"], true);
}

/// No route in the report of a scan in which a stage failed does not mean that there is none.
#[test]
fn the_inventory_of_a_scan_in_which_a_stage_failed_is_not_complete() {
    let mut ledger = ledger();
    ledger.layers = vec![LayerRow {
        name: "route-inventory".into(),
        state: "unavailable".into(),
        wall_ms: 0,
        work: 0,
    }];
    let input = ReportInput::new(&[], &ledger, meta());
    let empty = RouteInventory::empty();
    for (format, section) in [
        (Format::Json, "/route_inventory"),
        (Format::Sarif, "/runs/0/properties/hk.routes"),
    ] {
        let routes = RoutesInput::unmasked(&empty);
        let report = render_with_routes(format, &input, Some(&routes)).unwrap();
        let doc: Value = serde_json::from_str(&report.output).unwrap();
        let r = doc.pointer(section).unwrap();
        assert_eq!(r["total"], 0);
        assert_eq!(r["complete"], false);
        assert_eq!(
            r["failures"],
            serde_json::json!(hunterkai_report::scan_failures(&ledger))
        );
        assert_eq!(r["failures"].as_array().unwrap().len(), 1);
    }
}

#[test]
fn repository_strings_are_masked_and_escaped_in_both_formats() {
    let inv = inventory(2);
    for format in [Format::Json, Format::Sarif] {
        let out = rendered(format, &inv);
        assert!(!out.contains(FAKE_SECRET), "{format:?}");
        assert!(out.contains("hkfixture_…(33)"), "{format:?}");
        assert!(
            !out.chars().any(|c| c != '\n' && is_unsafe_char(c)),
            "{format:?}"
        );
    }
}

#[test]
fn output_is_deterministic() {
    let inv = inventory(5);
    for format in [Format::Json, Format::Sarif] {
        assert_eq!(rendered(format, &inv), rendered(format, &inv));
    }
}

#[test]
fn without_an_inventory_and_in_the_other_formats_nothing_changes() {
    let findings = [finding()];
    let ledger = ledger();
    let input = ReportInput::new(&findings, &ledger, meta());
    let inv = inventory(2);
    let routes = RoutesInput::unmasked(&inv);
    for format in [
        Format::Json,
        Format::Sarif,
        Format::Markdown,
        Format::Text { color: false },
    ] {
        let plain = render(format, &input).unwrap().output;
        assert_eq!(
            render_with_routes(format, &input, None).unwrap().output,
            plain
        );
        if matches!(format, Format::Markdown | Format::Text { .. }) {
            assert_eq!(
                render_with_routes(format, &input, Some(&routes))
                    .unwrap()
                    .output,
                plain
            );
        } else {
            assert!(!plain.contains("route_inventory") && !plain.contains("hk.routes"));
        }
    }
}
