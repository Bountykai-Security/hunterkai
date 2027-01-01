//! Assist pointers: where a route deviates from its siblings. Never findings, never a
//! percentage: each pointer carries the exact counts its rank rests on.
//!
//! * **Missing sibling check.** In a group of at least three routes (the routes of one router,
//!   blueprint, application, URL configuration or directory), a route that lacks a check which
//!   at least two of its siblings, and more than half of them, carry: an authentication check, or
//!   a role check (which also authenticates). Only checks whose purpose is known count: code of
//!   unknown purpose that runs before most handlers (request metrics, body parsers) says
//!   nothing about access, and the policy's `checks` can say what a project's own check does.
//! * **Unchecked object read.** A route whose handler reads an object by a key the request
//!   supplies without an ownership filter or check, compared with the other routes that read
//!   the same model by a request key.
//!
//! Pointers are ranked by the share of siblings that carry what the route lacks (compared as
//! exact fractions), then by how many siblings there are, then by route.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use hunterkai_core::inventory::{AssistPointer, Ownership, PointerKind, Route, RouteCheckKind};

/// Most pointers kept; the rest are the least deviating ones.
pub const MAX_POINTERS: usize = 1_000;

/// Smallest group compared.
const MIN_GROUP: usize = 3;

/// The checks sibling routes are compared on, strongest first: a route that lacks a role check
/// most siblings carry is pointed at once, for the role.
const SIBLING_KINDS: [RouteCheckKind; 2] = [RouteCheckKind::Role, RouteCheckKind::Authentication];

fn missing_message(kind: RouteCheckKind, with: u32, siblings: u32) -> String {
    let what = match kind {
        RouteCheckKind::Authentication => "an authentication check",
        RouteCheckKind::Role => "a role check",
        _ => "a check",
    };
    format!(
        "{with} of {siblings} sibling routes (registered on the same router, blueprint, \
         application, URL configuration or directory) carry {what}; none was recognised on this \
         route."
    )
}

fn read_message(with: u32, siblings: u32) -> String {
    if siblings == 0 {
        "The handler reads this model by a key the request supplies, and no ownership filter \
         or check was found; no other route reads it by a request key."
            .to_string()
    } else {
        format!(
            "The handler reads this model by a key the request supplies, and no ownership \
             filter or check was found; {with} of {siblings} other routes that read it by a \
             request key check ownership."
        )
    }
}

/// Rank the pointers of an inventory's routes.
pub(crate) fn rank(routes: &[Route]) -> Vec<AssistPointer> {
    let mut out: Vec<AssistPointer> = Vec::new();
    let mut groups: BTreeMap<&str, Vec<&Route>> = BTreeMap::new();
    for r in routes {
        groups.entry(r.group.as_str()).or_default().push(r);
    }
    for members in groups.values() {
        if members.len() < MIN_GROUP {
            continue;
        }
        let siblings = (members.len() - 1) as u32;
        // How many members carry each kind: a route that lacks it is not among them, so for such
        // a route this is exactly how many of its siblings carry it.
        let carriers: Vec<u32> = SIBLING_KINDS
            .iter()
            .map(|k| members.iter().filter(|o| o.has_check(*k)).count() as u32)
            .collect();
        for r in members {
            for (&kind, &with) in SIBLING_KINDS.iter().zip(&carriers) {
                if r.has_check(kind) || with < 2 || 2 * with <= siblings {
                    continue;
                }
                out.push(AssistPointer {
                    kind: PointerKind::MissingSiblingCheck,
                    rank: 0,
                    route: r.id.clone(),
                    siblings,
                    siblings_with: with,
                    check: Some(kind.id().to_string()),
                    model: None,
                    location: r.registration.clone(),
                    message: missing_message(kind, with, siblings),
                });
                // One pointer per route: a role its siblings carry also authenticates them.
                break;
            }
        }
    }
    // Object reads by a request key, compared per model across the inventory.
    let mut by_model: BTreeMap<&str, Vec<(&Route, bool)>> = BTreeMap::new();
    for r in routes {
        let mut seen: BTreeMap<&str, bool> = BTreeMap::new();
        for o in r.object_reads.iter().filter(|o| o.request_key) {
            let checked = o.ownership != Ownership::Unchecked;
            let e = seen.entry(o.model.as_str()).or_insert(true);
            *e &= checked;
        }
        for (model, checked) in seen {
            by_model.entry(model).or_default().push((r, checked));
        }
    }
    for (model, readers) in &by_model {
        // The readers that check ownership; an unchecked reader is never among them.
        let with = readers.iter().filter(|(_, c)| *c).count() as u32;
        let siblings = (readers.len() - 1) as u32;
        for (r, checked) in readers {
            if *checked {
                continue;
            }
            let location = r
                .object_reads
                .iter()
                .find(|o| o.model == *model && o.request_key && o.ownership == Ownership::Unchecked)
                .map(|o| o.location.clone())
                .unwrap_or_else(|| r.registration.clone());
            out.push(AssistPointer {
                kind: PointerKind::UncheckedObjectRead,
                rank: 0,
                route: r.id.clone(),
                siblings,
                siblings_with: with,
                check: None,
                model: Some((*model).to_string()),
                location,
                message: read_message(with, siblings),
            });
        }
    }
    let route_order: BTreeMap<&str, usize> = routes
        .iter()
        .enumerate()
        .map(|(i, r)| (r.id.as_str(), i))
        .collect();
    out.sort_by(|a, b| {
        deviation(b, a)
            .then_with(|| b.siblings.cmp(&a.siblings))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| {
                route_order
                    .get(a.route.as_str())
                    .cmp(&route_order.get(b.route.as_str()))
            })
            .then_with(|| (&a.check, &a.model).cmp(&(&b.check, &b.model)))
    });
    out.truncate(MAX_POINTERS);
    for (i, p) in out.iter_mut().enumerate() {
        p.rank = u32::try_from(i + 1).unwrap_or(u32::MAX);
    }
    out
}

/// Compare the share of siblings that carry what a pointer's route lacks, exactly.
fn deviation(a: &AssistPointer, b: &AssistPointer) -> Ordering {
    let share = |p: &AssistPointer| (u64::from(p.siblings_with), u64::from(p.siblings.max(1)));
    let (an, ad) = share(a);
    let (bn, bd) = share(b);
    (an * bd).cmp(&(bn * ad))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::inventory::{
        CheckBasis, ObjectRead, RouteCheck, RouteCheckVia, RouteHandler,
    };
    use hunterkai_core::record::Location;

    fn route(id: &str, group: &str, checks: &[(RouteCheckKind, &str)]) -> Route {
        Route {
            id: id.into(),
            method: "GET".into(),
            path: Some(format!("/{id}")),
            action: false,
            rule: "r".into(),
            framework: "python/x".into(),
            registration: Location::default(),
            handler: RouteHandler {
                name: id.into(),
                location: Location::default(),
            },
            group: group.into(),
            checks: checks
                .iter()
                .map(|(kind, name)| RouteCheck {
                    kind: *kind,
                    via: RouteCheckVia::Decorator,
                    basis: CheckBasis::Spec,
                    name: (*name).into(),
                    rule: None,
                    location: None,
                })
                .collect(),
            reads_principal: false,
            object_reads: vec![],
        }
    }

    fn read(model: &str, ownership: Ownership) -> ObjectRead {
        ObjectRead {
            model: model.into(),
            call: "m.get".into(),
            rule: "r".into(),
            location: Location::default(),
            request_key: true,
            ownership,
            ownership_location: None,
        }
    }

    #[test]
    fn a_route_lacking_what_most_siblings_carry_is_pointed_at() {
        let auth = (RouteCheckKind::Authentication, "login_required");
        let routes = vec![
            route("a", "g", &[auth]),
            route("b", "g", &[auth]),
            route("c", "g", &[auth]),
            route("d", "g", &[]),
            route("e", "other", &[]),
        ];
        let p = rank(&routes);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].route, "d");
        assert_eq!((p[0].siblings, p[0].siblings_with), (3, 3));
        assert_eq!(p[0].check.as_deref(), Some("authentication"));
        assert_eq!(p[0].rank, 1);
        assert!(p[0].message.starts_with("3 of 3 sibling routes"));
        assert!(!p[0].message.contains('%'));
    }

    #[test]
    fn half_or_fewer_carriers_point_at_nothing() {
        let auth = (RouteCheckKind::Authentication, "x");
        let routes = vec![
            route("a", "g", &[auth]),
            route("b", "g", &[auth]),
            route("c", "g", &[]),
            route("d", "g", &[]),
            route("e", "g", &[]),
        ];
        assert!(rank(&routes).is_empty());
        // A group of two is never compared.
        let pair = vec![route("a", "g", &[auth]), route("b", "g", &[])];
        assert!(rank(&pair).is_empty());
    }

    #[test]
    fn role_checks_count_as_authentication_and_point_once() {
        let role = (RouteCheckKind::Role, "permission_required");
        let routes = vec![
            route("a", "g", &[role]),
            route("b", "g", &[role]),
            route("c", "g", &[role]),
            route("d", "g", &[]),
        ];
        let p = rank(&routes);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].check.as_deref(), Some("role"));
    }

    #[test]
    fn checks_of_unknown_purpose_point_at_nothing() {
        let metrics = (RouteCheckKind::Unclassified, "app.metrics");
        let routes = vec![
            route("a", "g", &[metrics]),
            route("b", "g", &[metrics]),
            route("c", "g", &[metrics]),
            route("d", "g", &[]),
        ];
        assert!(rank(&routes).is_empty());
    }

    #[test]
    fn large_groups_are_ranked_without_comparing_every_pair() {
        // One group of 6,000 routes with 60 middleware names: counting carriers per kind keeps
        // the ranking linear in the routes.
        let names: Vec<String> = (0..60).map(|i| format!("app.mw{i}")).collect();
        let mut routes = Vec::new();
        for i in 0..6_000 {
            let checks: Vec<(RouteCheckKind, &str)> = if i % 100 == 0 {
                vec![]
            } else {
                vec![
                    (RouteCheckKind::Authentication, "login"),
                    (RouteCheckKind::Unclassified, names[i % 60].as_str()),
                ]
            };
            routes.push(route(&format!("r{i:05}"), "big", &checks));
        }
        let started = std::time::Instant::now();
        let p = rank(&routes);
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        // The 60 routes without a check lack the authentication most siblings carry.
        assert_eq!(
            p.iter()
                .filter(|x| x.check.as_deref() == Some("authentication"))
                .count(),
            60
        );
        assert!(p.len() <= MAX_POINTERS);
    }

    #[test]
    fn unchecked_reads_rank_by_how_many_readers_check_ownership() {
        let mut a = route("a", "g1", &[]);
        a.object_reads = vec![read("Invoice", Ownership::Unchecked)];
        let mut b = route("b", "g2", &[]);
        b.object_reads = vec![read("Invoice", Ownership::Filtered)];
        let mut c = route("c", "g3", &[]);
        c.object_reads = vec![read("Invoice", Ownership::Checked)];
        let mut d = route("d", "g4", &[]);
        d.object_reads = vec![read("Note", Ownership::Unchecked)];
        let p = rank(&[a, b, c, d]);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].route, "a");
        assert_eq!((p[0].siblings, p[0].siblings_with), (2, 2));
        assert_eq!(p[0].model.as_deref(), Some("Invoice"));
        assert_eq!(p[1].route, "d");
        assert_eq!((p[1].siblings, p[1].siblings_with), (0, 0));
        assert_eq!((p[0].rank, p[1].rank), (1, 2));
    }
}
