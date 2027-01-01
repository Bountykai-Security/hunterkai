//! The route inventory in the text and Markdown reports. A text report says in one line how many
//! routes there are ([`summary_line`]). The section, in Markdown and on request in text, holds the
//! policy's state, the
//! routes with the checks found on them and the objects they read, the Assist pointers, and the
//! registrations that were not resolved. At most [`REPORT_ROUTES`] routes and
//! [`REPORT_POINTERS`] pointers are listed, with counts for the rest. Every repository string is
//! escaped for its format, and the section says what a listed check is worth.
//!
//! A scan whose inventory is empty (no route, no unresolved registration, no policy) adds no
//! section, so the reports of a project without web routes do not change.

use std::fmt::Write as _;

use hunterkai_core::inventory::{PolicyState, Route, RouteInventory};
use hunterkai_misuse::mask_known_secrets;
use hunterkai_report::escape::{
    md_code_span, md_table_cell, md_text, term_inline, without_runner_commands,
};

use super::store::{
    HONEST_LINE, NO_CHECK_RECOGNISED, framework_counts, ownership_text,
    parameter_dependencies_line, pointer_what, policy_text, summary_text,
};

/// Most routes a report lists.
pub const REPORT_ROUTES: usize = 50;

/// Most Assist pointers a report lists.
pub const REPORT_POINTERS: usize = 20;

/// Characters of one repository value in a Markdown report.
const MD_VALUE_CHARS: usize = 160;

/// True when the inventory has nothing to report.
fn is_empty(inv: &RouteInventory) -> bool {
    inv.routes.is_empty()
        && inv.unresolved.is_empty()
        && inv.routes_omitted == 0
        && inv.unmodelled_frameworks.is_empty()
        && inv.policy.state == PolicyState::None
        && inv.policy.detail.is_none()
}

/// A line on where the policy findings are, when there are any.
fn violations_line(inv: &RouteInventory) -> Option<String> {
    (inv.policy.state == PolicyState::Accepted && inv.policy.violations > 0).then(|| {
        format!(
            "Policy violations are findings at Plausible (route checks are read from the code's \
             shape and can be wrong): {}. List them with --show plausible.",
            inv.policy.violations
        )
    })
}

/// The one line of a text report (starting with a blank line): how many routes there are, how
/// many of them have no recognised check, the state of a policy, the web frameworks whose routes
/// are not read, and the option that lists them. Nothing for an empty inventory.
pub fn summary_line(inv: &RouteInventory) -> String {
    if is_empty(inv) {
        return String::new();
    }
    let total = (inv.routes.len() as u64).saturating_add(inv.routes_omitted);
    let unchecked = inv.routes.iter().filter(|r| r.checks.is_empty()).count();
    let mut line = format!("\nRoutes: {total} found, {unchecked} without a recognised check");
    if !inv.unresolved.is_empty() {
        let _ = write!(
            line,
            "; {} not resolved completely",
            match inv.unresolved.len() {
                1 => "1 registration".to_string(),
                n => format!("{n} registrations"),
            }
        );
    }
    if inv.policy.state != PolicyState::None || inv.policy.detail.is_some() {
        let _ = write!(line, "; {}", policy_text(&inv.policy));
    }
    if let Some(s) = hunterkai_report::unmodelled_routes_statement(inv) {
        let _ = write!(line, ". {}", term_inline(s.trim_end_matches('.'), 400));
    }
    line.push_str(". --routes lists them.\n");
    without_runner_commands(line)
}

/// The section of the text report (starting with a blank line), or nothing.
pub fn text_section(inv: &RouteInventory) -> String {
    if is_empty(inv) {
        return String::new();
    }
    let mut out = String::from("\n");
    out.push_str(&summary_text(
        "Routes",
        inv,
        0,
        REPORT_ROUTES,
        REPORT_POINTERS,
    ));
    if let Some(line) = violations_line(inv) {
        let _ = writeln!(out, "{line}");
    }
    without_runner_commands(out)
}

fn md_value(s: &str) -> String {
    md_code_span(&mask_known_secrets(s), MD_VALUE_CHARS, true)
}

fn md_route_title(r: &Route) -> String {
    match (&r.path, r.action) {
        (_, true) => format!("`{}` action", r.method),
        (Some(p), false) => format!("`{}` {}", r.method, md_value(p)),
        (None, false) => format!("`{}` (path not a constant)", r.method),
    }
}

/// The section of the Markdown report (starting with a blank line), or nothing.
pub fn markdown_section(inv: &RouteInventory) -> String {
    if is_empty(inv) {
        return String::new();
    }
    let mut out = String::from("\n## Routes\n\n");
    let frameworks = framework_counts(inv);
    let _ = writeln!(
        out,
        "{} in the route inventory{}. {}.",
        match inv.routes.len() {
            1 => "1 route".to_string(),
            n => format!("{n} routes"),
        },
        if frameworks.is_empty() {
            String::new()
        } else {
            format!(" ({})", md_text(&frameworks.join(", "), 400))
        },
        md_text(&capitalised(&policy_text(&inv.policy)), 1_000)
    );
    if let Some(line) = hunterkai_report::unmodelled_routes_statement(inv) {
        let _ = writeln!(out, "\n{}", md_text(&line, 400));
    }
    if let Some(line) = violations_line(inv) {
        let _ = writeln!(out, "\n{}", md_text(&line, 400));
    }
    if !inv.routes.is_empty() {
        if let Some(line) = parameter_dependencies_line(inv) {
            let _ = writeln!(out, "\n{}", md_text(&line, 1_000));
        }
        out.push_str("\n| Route | Handler | Checks | Objects read by a key |\n|---|---|---|---|\n");
        for r in inv.routes.iter().take(REPORT_ROUTES) {
            let checks = if r.checks.is_empty() {
                NO_CHECK_RECOGNISED.to_string()
            } else {
                r.checks
                    .iter()
                    .map(|c| format!("{} ({} {})", c.kind.id(), c.via.id(), md_value(&c.name)))
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            let reads = if r.object_reads.is_empty() {
                "none".to_string()
            } else {
                r.object_reads
                    .iter()
                    .map(|o| {
                        format!(
                            "{} ({}; ownership {})",
                            md_value(&o.model),
                            if o.request_key {
                                "request key"
                            } else {
                                "key not from the request"
                            },
                            ownership_text(o.ownership)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            let _ = writeln!(
                out,
                "| {} | {} | {checks} | {reads} |",
                md_route_title(r),
                md_value(&r.handler.name)
            );
        }
        if inv.routes.len() > REPORT_ROUTES {
            let _ = writeln!(
                out,
                "\n{} more routes are not listed here.",
                inv.routes.len() - REPORT_ROUTES
            );
        }
    }
    if inv.routes_omitted > 0 {
        let _ = writeln!(
            out,
            "\n{} more routes were left out at the inventory's bound (a capped ledger row says so).",
            inv.routes_omitted
        );
    }
    let _ = writeln!(
        out,
        "\n**Assist pointers** (review pointers ranked by how far a route deviates from its \
         siblings; never findings): {}\n",
        inv.pointers.len()
    );
    for p in inv.pointers.iter().take(REPORT_POINTERS) {
        let title = inv
            .route(&p.route)
            .map(md_route_title)
            .unwrap_or_else(|| md_value(&p.route));
        let _ = writeln!(
            out,
            "{}. {title}: {} at {}. {}",
            p.rank,
            md_table_cell(&pointer_what(p), 400),
            md_value(&format!(
                "{}:{}",
                p.location.path, p.location.span.start_line
            )),
            md_text(&p.message, 1_000)
        );
    }
    if inv.pointers.len() > REPORT_POINTERS {
        let _ = writeln!(
            out,
            "\n{} more pointers are not listed here.",
            inv.pointers.len() - REPORT_POINTERS
        );
    }
    if !inv.unresolved.is_empty() {
        let _ = writeln!(
            out,
            "\nRegistrations not resolved completely: {} (each is a route row of the coverage \
             ledger).",
            inv.unresolved.len()
        );
    }
    let _ = writeln!(out, "\n{}", md_text(HONEST_LINE, 1_000));
    without_runner_commands(out)
}

fn capitalised(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::inventory::{
        AssistPointer, CheckBasis, PointerKind, PolicySummary, RouteCheck, RouteCheckKind,
        RouteCheckVia, RouteHandler,
    };
    use hunterkai_core::record::Location;

    fn inventory() -> RouteInventory {
        let mut inv = RouteInventory::empty();
        for i in 0..(REPORT_ROUTES + 2) {
            inv.routes.push(Route {
                id: format!("rt1-{i:016x}"),
                method: "GET".into(),
                path: Some(format!("/r{i}|`<b>@team")),
                action: false,
                rule: "r".into(),
                framework: "python/flask".into(),
                registration: Location::default(),
                handler: RouteHandler {
                    name: "app.views.h\u{1b}[31m".into(),
                    location: Location::default(),
                },
                group: "g".into(),
                checks: vec![RouteCheck {
                    kind: RouteCheckKind::Authentication,
                    via: RouteCheckVia::Decorator,
                    basis: CheckBasis::Spec,
                    name: "flask_login.login_required".into(),
                    rule: None,
                    location: None,
                }],
                reads_principal: false,
                object_reads: vec![],
            });
        }
        inv.pointers = vec![AssistPointer {
            kind: PointerKind::MissingSiblingCheck,
            rank: 1,
            route: "rt1-0000000000000000".into(),
            siblings: 3,
            siblings_with: 3,
            check: Some("authentication".into()),
            model: None,
            location: Location::default(),
            message: "3 of 3 sibling routes carry an authentication check; none was recognised \
                      on this route."
                .into(),
        }];
        inv.policy = PolicySummary {
            state: PolicyState::Accepted,
            source: Some(".hunterkai/policy.yaml".into()),
            violations: 2,
            ..PolicySummary::default()
        };
        inv
    }

    #[test]
    fn an_empty_inventory_adds_nothing() {
        let inv = RouteInventory::empty();
        assert!(summary_line(&inv).is_empty());
        assert!(text_section(&inv).is_empty());
        assert!(markdown_section(&inv).is_empty());
    }

    #[test]
    fn an_inventory_without_routes_still_names_the_frameworks_it_misses() {
        let inv = RouteInventory {
            unmodelled_frameworks: vec!["Hono".into(), "Koa".into()],
            ..RouteInventory::empty()
        };
        let line = "Routes registered through Hono and Koa are not read, so they are missing \
                    from this inventory.";
        let text = text_section(&inv);
        assert!(text.starts_with("\nRoutes: 0;"), "{text}");
        assert!(text.contains(line), "{text}");
        let md = markdown_section(&inv);
        assert!(md.contains("0 routes in the route inventory."), "{md}");
        assert!(md.contains(line), "{md}");
        // The one line of a text report says it too: no route was found because none was read.
        assert_eq!(
            summary_line(&inv),
            format!(
                "\nRoutes: 0 found, 0 without a recognised check. {line} --routes lists them.\n"
            )
        );
    }

    #[test]
    fn the_text_section_is_bounded_and_escaped() {
        let t = text_section(&inventory());
        assert!(t.starts_with("\nRoutes: 52 (python/flask 52); route policy"));
        assert!(t.contains("2 more routes are not listed here."));
        assert!(t.contains("Policy violations are findings at Plausible"));
        assert!(t.contains("--show plausible"));
        assert!(!t.contains('\u{1b}'));
        assert!(!t.contains('%'));
    }

    #[test]
    fn the_summary_is_one_escaped_line() {
        let mut inv = inventory();
        inv.routes[0].checks.clear();
        inv.policy.source = Some("policy\u{1b}[31m.yaml".into());
        let line = summary_line(&inv);
        assert!(
            line.starts_with("\nRoutes: 52 found, 1 without a recognised check; route policy"),
            "{line}"
        );
        assert!(line.ends_with(". --routes lists them.\n"), "{line}");
        assert_eq!(line.matches('\n').count(), 2, "{line}");
        assert!(!line.contains('\u{1b}') && !line.contains("GET"), "{line}");
    }

    #[test]
    fn a_route_without_a_listed_check_reads_none_recognised() {
        let mut inv = inventory();
        inv.routes[0].checks.clear();
        for section in [text_section(&inv), markdown_section(&inv)] {
            assert_eq!(section.matches("none recognised").count(), 1, "{section}");
            assert!(!section.contains("none found"));
        }
    }

    #[test]
    fn the_markdown_section_keeps_repository_text_inert() {
        let md = markdown_section(&inventory());
        assert!(md.starts_with("\n## Routes\n\n52 routes in the route inventory"));
        assert!(!md.contains('\u{1b}'));
        // Pipes cannot split a table cell; mentions and HTML stay inside code spans.
        for line in md.lines().filter(|l| l.starts_with("| `GET`")) {
            assert_eq!(line.matches(" | ").count(), 3, "{line}");
            assert!(line.contains("\\|"));
        }
        assert!(!md.contains(" @team"));
        assert!(md.contains("**Assist pointers**"));
        assert!(md.contains("2 more routes are not listed here."));
    }
}
