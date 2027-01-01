//! Policy findings: one finding record per violation of the accepted route policy, held at
//! Plausible with the blocking cause `policy-pilot`.
//!
//! * **Classes.** A route the policy says needs authentication, without an authentication or
//!   role check, is `broken-auth` (missing authentication); one that needs a role without a role
//!   check is `bfla` (broken function-level authorization); a read by a request key of a model
//!   the policy says needs an ownership check, without one, is `bola` (broken object-level
//!   authorization).
//! * **Why Plausible.** Route checks are found from spec data, the policy's declared checks and
//!   the code's shape, without control flow: a check the inventory does not know, or a check on
//!   another path, can make a violation wrong. So a policy finding is never raised above
//!   Plausible, and claim atoms cannot raise it either (they apply to flow findings only).
//! * **Text.** Titles and messages are engine-written and carry no repository text. The route,
//!   the policy rule's patterns and the checks found go into the finding's notes, which every
//!   renderer escapes.
//! * **Identity.** The occurrence id hashes the rule id, the registration's (or the read's)
//!   file, the handler, the method and path (and the model), and the policy rule, never a line
//!   number. The cone signature covers the route's checks and the policy rule, so a dismissal
//!   lapses when either changes.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use hunterkai_core::inventory::{Route, RouteCheckKind, RouteInventory};
use hunterkai_core::ledger::ClassRow;
use hunterkai_core::occurrence::{ConeToken, cone_signature, stable_symbol};
use hunterkai_core::record::{AtomRole, AtomUse, Finding, Location};
use hunterkai_core::{
    AtomOrigin, AttemptOutcome, BlockingCause, ByteRange, ClaimType, Disposition, PathCondition,
    Tier, UNMEASURED, VulnClass,
};
use hunterkai_misuse::mask_known_secrets;
use hunterkai_specs::SpecSet;

use super::policy::{Policy, RuleRef, Violation, ViolationKind};
use crate::records::{Draft, FileTexts, KeyParts};

/// The rule id, class, fix note and title of a violation kind.
pub fn rule_of(kind: ViolationKind) -> (&'static str, VulnClass, &'static str, &'static str) {
    match kind {
        ViolationKind::MissingAuthentication => (
            "policy.missing-authentication",
            VulnClass::BrokenAuth,
            "route-require-authentication",
            "Missing authentication: the accepted route policy requires it on this route",
        ),
        ViolationKind::MissingRole => (
            "policy.missing-role-check",
            VulnClass::Bfla,
            "route-require-role",
            "Missing role check: the accepted route policy requires one on this route",
        ),
        ViolationKind::MissingOwnership => (
            "policy.missing-ownership-check",
            VulnClass::Bola,
            "object-check-ownership",
            "Missing ownership check: the accepted route policy requires one for this model",
        ),
    }
}

/// The fix notes policy findings name (`rules/fix-notes/<id>.md`).
pub const FIX_NOTES: [&str; 3] = [
    "route-require-authentication",
    "route-require-role",
    "object-check-ownership",
];

/// Why every policy finding is held at Plausible (a note of each finding).
pub const HELD_NOTE: &str = "held at Plausible (a policy violation; route checks are read from \
                             the code's shape and can be wrong): the spec packs and the policy's \
                             declared checks say what a check is, and control flow is not \
                             followed";

fn unclassified_count(route: &Route) -> usize {
    route
        .checks
        .iter()
        .filter(|c| c.kind == RouteCheckKind::Unclassified)
        .count()
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The finding's message: engine-written, without repository text, short enough for every view
/// to show whole (at most 200 characters).
fn message(kind: ViolationKind, rule: RuleRef) -> String {
    match kind {
        ViolationKind::MissingAuthentication => format!(
            "The accepted route policy requires authentication on this route ({}); no \
             authentication or role check was found on its way to the handler.",
            rule.text()
        ),
        ViolationKind::MissingRole => format!(
            "The accepted route policy requires a role on this route ({}); no role, permission \
             or scope check was found on its way to the handler.",
            rule.text()
        ),
        ViolationKind::MissingOwnership => format!(
            "The accepted route policy requires an ownership check for this model ({}); the \
             route reads an object of it by a request key without one.",
            rule.text()
        ),
    }
}

/// Engine-written notes on what else the route carries.
fn context_notes(kind: ViolationKind, route: &Route) -> Vec<String> {
    let mut out = Vec::new();
    if kind == ViolationKind::MissingRole && route.has_check(RouteCheckKind::Authentication) {
        out.push(
            "the route carries an authentication check, which does not limit which signed-in \
             callers may use it"
                .to_string(),
        );
    }
    let unknown = unclassified_count(route);
    if unknown > 0 {
        out.push(format!(
            "the route carries {} of unknown purpose; if one checks this, declare it under \
             `checks` in the policy",
            plural(unknown, "check", "checks")
        ));
    }
    out
}

/// A route's method and path as notes print them.
fn route_text(route: &Route) -> String {
    match (&route.path, route.action) {
        (_, true) => format!(
            "{} action (an endpoint without a path of its own)",
            route.method
        ),
        (Some(p), false) => format!("{} {}", route.method, mask_known_secrets(p)),
        (None, false) => format!("{} (path not a constant)", route.method),
    }
}

/// The policy rule's matchers, as a note prints them.
fn rule_text(policy: &Policy, rule: RuleRef) -> String {
    match rule {
        RuleRef::Default => "the policy's default".to_string(),
        RuleRef::Route(n) => {
            let Some(r) = policy.routes.iter().find(|r| r.number == n) else {
                return rule.text();
            };
            let mut parts: Vec<String> = Vec::new();
            if let Some(p) = &r.path {
                parts.push(format!("path {p}"));
            }
            if !r.methods.is_empty() {
                parts.push(format!("methods {}", r.methods.join(", ")));
            }
            if let Some(h) = &r.handler {
                parts.push(format!("handler {h}"));
            }
            if let Some(a) = r.action {
                parts.push(format!("action {a}"));
            }
            if let Some(f) = &r.framework {
                parts.push(format!("framework {f}"));
            }
            format!("{} ({})", rule.text(), parts.join("; "))
        }
        RuleRef::Object(n) => {
            let Some(o) = policy.objects.iter().find(|o| o.number == n) else {
                return rule.text();
            };
            if o.except.is_empty() {
                format!("{} (model {})", rule.text(), o.model)
            } else {
                format!(
                    "{} (model {}; except routes matching {})",
                    rule.text(),
                    o.model,
                    o.except.join(", ")
                )
            }
        }
    }
}

fn checks_text(route: &Route) -> String {
    if route.checks.is_empty() {
        return "checks found on this route: none".to_string();
    }
    let list: Vec<String> = route
        .checks
        .iter()
        .map(|c| {
            format!(
                "{} {} {}",
                c.kind.id(),
                c.via.id(),
                mask_known_secrets(&c.name)
            )
        })
        .collect();
    format!("checks found on this route: {}", list.join("; "))
}

fn at(l: &Location) -> String {
    format!("{}:{}", l.path, l.span.start_line)
}

fn complete(partial: &BTreeMap<String, Vec<ByteRange>>, paths: &[&str]) -> bool {
    paths
        .iter()
        .all(|p| partial.get(*p).is_none_or(|r| r.is_empty()))
}

fn masked(texts: &FileTexts<'_>, loc: &Location) -> Location {
    Location {
        path: loc.path.clone(),
        span: loc.span,
        symbol: loc.symbol.as_ref().map(|s| mask_known_secrets(s)),
        snippet: texts.snippet(&loc.path, &loc.span),
    }
}

/// What [`drafts`] needs besides the violations.
pub struct PolicyContext<'a> {
    pub inventory: &'a RouteInventory,
    pub policy: &'a Policy,
    /// Where the policy was read (the summary's `source`).
    pub source: &'a str,
    /// The ranges of each file that were not fully analysed.
    pub partial: &'a BTreeMap<String, Vec<ByteRange>>,
}

/// One draft record per violation, with the notes `explain` prints for it (in the same order).
pub fn drafts(
    cx: &PolicyContext<'_>,
    violations: &[Violation],
    texts: &FileTexts<'_>,
) -> (Vec<Draft>, Vec<Vec<String>>) {
    let mut drafts = Vec::with_capacity(violations.len());
    let mut notes = Vec::with_capacity(violations.len());
    for v in violations {
        let Some(route) = cx.inventory.routes.get(v.route) else {
            continue;
        };
        let read = v.read.and_then(|i| route.object_reads.get(i));
        let (rule_id, class, fix_note, title) = rule_of(v.kind);
        let site = match read {
            Some(o) => &o.location,
            None => &route.registration,
        };
        let location = masked(texts, site);
        let handler = mask_known_secrets(&route.handler.name);
        // Ids and signatures hash the handler without its counter.
        let handler_key = stable_symbol(&handler);
        let route_line = route_text(route);
        let model = read
            .map(|o| mask_known_secrets(&o.model))
            .unwrap_or_default();
        let mut checks: Vec<String> = route
            .checks
            .iter()
            .map(|c| {
                format!(
                    "{} {} {}",
                    c.kind.id(),
                    c.via.id(),
                    mask_known_secrets(&c.name)
                )
            })
            .collect();
        checks.sort();
        checks.dedup();
        let rule_key = v.rule.key();
        let tokens: Vec<ConeToken<'_>> = vec![
            ("policy", handler_key.as_str(), rule_key.as_str()),
            ("route", route_line.as_str(), route.rule.as_str()),
            (
                "model",
                model.as_str(),
                read.map_or("", |o| o.rule.as_str()),
            ),
        ];
        let cone = cone_signature(&tokens, &checks, &[]);
        let mut atoms = vec![
            AtomUse {
                id: route.rule.clone(),
                role: AtomRole::Rule,
                origin: AtomOrigin::Builtin,
                provenance: None,
            },
            AtomUse {
                id: format!("policy.{rule_key}"),
                role: AtomRole::Rule,
                origin: AtomOrigin::User,
                provenance: None,
            },
        ];
        if let Some(o) = read {
            atoms.push(AtomUse {
                id: o.rule.clone(),
                role: AtomRole::Rule,
                origin: AtomOrigin::Builtin,
                provenance: None,
            });
        }
        let mut files = vec![
            route.registration.path.as_str(),
            route.handler.location.path.as_str(),
        ];
        if let Some(o) = read {
            files.push(o.location.path.as_str());
        }
        let key = KeyParts {
            rule_id: rule_id.to_string(),
            path: location.path.clone(),
            symbol: if handler_key.is_empty() {
                "<module>".to_string()
            } else {
                handler_key.clone()
            },
            sink_text: route_line.clone(),
            root_kind: "policy".to_string(),
            root_symbol: rule_key.clone(),
            root_text: model.clone(),
        };
        let finding = Finding {
            id: String::new(),
            occurrence_id: String::new(),
            rule_id: rule_id.to_string(),
            class,
            cwe: class.cwe().to_vec(),
            severity: class.default_severity(),
            claim_type: ClaimType::Policy,
            tier: Tier::Plausible,
            blocking_cause: Some(BlockingCause::PolicyPilot),
            edge_tier: None,
            title: title.to_string(),
            message: message(v.kind, v.rule),
            location,
            source: None,
            witness: Vec::new(),
            atoms,
            guards_on_chop: Vec::new(),
            sanitizers_on_chop: Vec::new(),
            cone_signature: cone,
            region_complete: complete(cx.partial, &files),
            path_condition: PathCondition::Unchecked,
            attempt: AttemptOutcome::NotAttempted,
            disposition: Disposition::Open,
            alt_witnesses: 0,
            other_sources: Vec::new(),
            fix_note: fix_note.to_string(),
            precision: UNMEASURED.to_string(),
            secret: None,
            scope: Default::default(),
        };
        let mut n = vec![
            format!(
                "policy {}: {} requires {}",
                mask_known_secrets(cx.source),
                rule_text(cx.policy, v.rule),
                match v.kind {
                    ViolationKind::MissingAuthentication => "authentication",
                    ViolationKind::MissingRole => "a role",
                    ViolationKind::MissingOwnership => "an ownership check",
                }
            ),
            format!(
                "route {route_line}, answered by {handler} (registered at {}; route id {})",
                at(&route.registration),
                route.id
            ),
            checks_text(route),
        ];
        if let Some(o) = read {
            let mut line = String::new();
            let _ = write!(
                line,
                "object read: {model} through {} at {}, by a key the request supplies, with no \
                 ownership filter or check",
                o.call,
                at(&o.location)
            );
            n.push(line);
        }
        n.extend(context_notes(v.kind, route));
        n.push(HELD_NOTE.to_string());
        drafts.push(Draft {
            finding,
            key,
            position: (site.span.start_byte, site.span.end_byte, 0, 0),
            candidate: None,
            passes_functions: false,
        });
        notes.push(n);
    }
    (drafts, notes)
}

/// The classes the route policy can report, and what each says about it.
const POLICY_CLASSES: [(VulnClass, &str); 3] = [
    (
        VulnClass::BrokenAuth,
        "routes an accepted route policy says need authentication are checked for an \
         authentication check",
    ),
    (
        VulnClass::Bfla,
        "routes an accepted route policy says need a role are checked for a role check",
    ),
    (
        VulnClass::Bola,
        "reads by a request key of models an accepted route policy names are checked for an \
         ownership filter or check",
    ),
];

/// The class rows of a scan, with the classes the route policy covers: their statements say
/// how, and a class nothing else covers is held (its findings stay at Plausible). Without route
/// rows in the spec packs, the rows are returned as they are.
pub fn with_policy_classes(rows: &[ClassRow], specs: &SpecSet) -> Vec<ClassRow> {
    let has_routes = [
        hunterkai_core::LangFamily::Python,
        hunterkai_core::LangFamily::Js,
    ]
    .into_iter()
    .any(|f| specs.has_route_rules(f));
    let mut out = rows.to_vec();
    if !has_routes {
        return out;
    }
    for row in &mut out {
        let Some((_, what)) = POLICY_CLASSES.iter().find(|(c, _)| *c == row.class) else {
            continue;
        };
        if row.state == "not-applicable" {
            row.state = "held".to_string();
            row.statement = format!(
                "Held at Plausible (a policy violation; route checks are read from the code's \
                 shape and can be wrong): {what}; without an accepted policy, the route inventory \
                 lists Assist pointers only."
            );
        } else {
            let base = row.statement.trim_end_matches('.');
            row.statement = format!(
                "{base}. Also, {what} (held at Plausible: a policy violation; route checks are \
                 read from the code's shape and can be wrong)."
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::policy::{parse, violations};
    use hunterkai_core::inventory::{
        CheckBasis, ObjectRead, Ownership, RouteCheck, RouteCheckVia, RouteHandler,
    };
    use hunterkai_core::{Severity, Span};
    use hunterkai_universe::Universe;

    fn loc(path: &str, line: u32) -> Location {
        Location {
            path: path.into(),
            span: Span {
                start_byte: line * 10,
                end_byte: line * 10 + 5,
                start_line: line,
                start_col: 1,
                end_line: line,
                end_col: 6,
            },
            symbol: None,
            snippet: None,
        }
    }

    fn route(path: &str, checks: &[(RouteCheckKind, &str)]) -> Route {
        Route {
            id: "rt1-00000000000000aa".into(),
            method: "POST".into(),
            path: Some(path.into()),
            action: false,
            rule: "py.flask.route-decorator".into(),
            framework: "python/flask".into(),
            registration: loc("billing/views.py", 30),
            handler: RouteHandler {
                name: "billing.views.void".into(),
                location: loc("billing/views.py", 31),
            },
            group: "g".into(),
            checks: checks
                .iter()
                .map(|(kind, name)| RouteCheck {
                    kind: *kind,
                    via: RouteCheckVia::Middleware,
                    basis: CheckBasis::None,
                    name: (*name).into(),
                    rule: None,
                    location: None,
                })
                .collect(),
            reads_principal: false,
            object_reads: vec![ObjectRead {
                model: "Invoice".into(),
                call: "flask_sqlalchemy.query.Query.get_or_404".into(),
                rule: "py.db.flask-sqlalchemy-query-key".into(),
                location: loc("billing/views.py", 33),
                request_key: true,
                ownership: Ownership::Unchecked,
                ownership_location: None,
            }],
        }
    }

    fn universe() -> Universe {
        Universe {
            root: std::path::PathBuf::new(),
            kind: hunterkai_core::ledger::UniverseKind::Filesystem,
            files: vec![],
            skipped_dirs: vec![],
            ignore_files: vec![],
            git: Default::default(),
        }
    }

    #[test]
    fn violations_become_plausible_records_without_repository_text() {
        let policy = parse(
            b"version: 1\ndefault: authentication\nobjects: [{model: Invoice, require: ownership}]\n"
                as &[u8],
        )
        .unwrap();
        let mut inv = RouteInventory::empty();
        inv.routes = vec![route(
            "/billing/<int:id>/void\u{1b}[2J",
            &[(RouteCheckKind::Unclassified, "billing.audit")],
        )];
        let (v, _) = violations(&inv, &policy);
        assert_eq!(v.len(), 2);
        let partial = BTreeMap::new();
        let u = universe();
        let secrets = BTreeMap::new();
        let texts = FileTexts::new(&u, &secrets);
        let cx = PolicyContext {
            inventory: &inv,
            policy: &policy,
            source: ".hunterkai/policy.yaml",
            partial: &partial,
        };
        let (drafts, notes) = drafts(&cx, &v, &texts);
        assert_eq!((drafts.len(), notes.len()), (2, 2));
        let auth = &drafts[0].finding;
        assert_eq!(auth.class, VulnClass::BrokenAuth);
        assert_eq!(auth.tier, Tier::Plausible);
        assert_eq!(auth.blocking_cause, Some(BlockingCause::PolicyPilot));
        assert_eq!(auth.claim_type, ClaimType::Policy);
        assert_eq!(auth.severity, Severity::High);
        assert_eq!(auth.location.span.start_line, 30);
        assert!(auth.message.contains("the default"));
        assert!(!auth.message.contains("billing"), "{}", auth.message);
        assert!(!auth.message.contains('%'));
        for d in &drafts {
            assert!(
                d.finding.message.chars().count() <= 200,
                "{}",
                d.finding.message
            );
        }
        assert!(
            notes[0]
                .iter()
                .any(|n| n.contains("1 check of unknown purpose"))
        );
        assert_eq!(notes[0].last().map(String::as_str), Some(HELD_NOTE));
        let owner = &drafts[1].finding;
        assert_eq!(owner.class, VulnClass::Bola);
        assert_eq!(owner.location.span.start_line, 33);
        assert_eq!(drafts[1].key.root_text, "Invoice");
        assert!(
            notes[1]
                .iter()
                .any(|n| n.starts_with("object read: Invoice"))
        );
        assert!(notes[0][2].contains("unclassified middleware billing.audit"));
        // The repository text of the notes stays raw here; explain escapes it.
        assert!(notes[0][1].contains('\u{1b}'));
        for f in [auth, owner] {
            assert!(FIX_NOTES.contains(&f.fix_note.as_str()));
            assert_eq!(f.precision, UNMEASURED);
        }
    }

    #[test]
    fn a_changed_check_changes_the_cone_signature() {
        let policy = parse(b"version: 1\ndefault: role\n" as &[u8]).unwrap();
        let u = universe();
        let secrets = BTreeMap::new();
        let partial = BTreeMap::new();
        let mut cones = Vec::new();
        for checks in [
            vec![],
            vec![(RouteCheckKind::Authentication, "flask_login.login_required")],
        ] {
            let mut inv = RouteInventory::empty();
            inv.routes = vec![route("/a", &checks)];
            let (v, _) = violations(&inv, &policy);
            let texts = FileTexts::new(&u, &secrets);
            let cx = PolicyContext {
                inventory: &inv,
                policy: &policy,
                source: "s",
                partial: &partial,
            };
            let (d, notes) = drafts(&cx, &v, &texts);
            assert_eq!(d.len(), 1);
            cones.push(d[0].finding.cone_signature.clone());
            let says_auth = notes[0]
                .iter()
                .any(|n| n.contains("carries an authentication check"));
            assert_eq!(says_auth, !checks.is_empty());
        }
        assert_ne!(cones[0], cones[1]);
    }

    #[test]
    fn policy_classes_say_how_they_are_checked() {
        let specs = SpecSet::builtin().unwrap();
        let rows = crate::coverage::class_rows(&specs);
        let amended = with_policy_classes(&rows, &specs);
        assert_eq!(amended.len(), rows.len());
        for (class, _) in POLICY_CLASSES {
            let row = amended.iter().find(|r| r.class == class).unwrap();
            assert!(
                row.statement
                    .contains(hunterkai_core::BlockingCause::PolicyPilot.label()),
                "{row:?}"
            );
            assert!(["held", "enabled"].contains(&row.state.as_str()));
            assert!(row.statement.ends_with('.'));
        }
        let untouched = amended
            .iter()
            .find(|r| r.class == VulnClass::SqlInjection)
            .unwrap();
        assert_eq!(
            untouched,
            rows.iter()
                .find(|r| r.class == VulnClass::SqlInjection)
                .unwrap()
        );
    }

    #[test]
    fn every_fix_note_exists() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/fix-notes");
        for id in FIX_NOTES {
            let text = std::fs::read_to_string(root.join(format!("{id}.md")))
                .unwrap_or_else(|e| panic!("{id}: {e}"));
            assert!(text.starts_with("# "), "{id}: a title");
            for section in [
                "## What is wrong",
                "## How to fix",
                "## Python",
                "## JavaScript",
                "## When the finding does not apply",
            ] {
                assert!(text.contains(section), "{id}: {section}");
            }
            assert!(text.ends_with('\n'), "{id}: ends with a newline");
        }
    }
}
