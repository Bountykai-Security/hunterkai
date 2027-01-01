//! Policy drafts: `hunterkai policy init` asks the engine for a draft route policy built from a
//! scan's route inventory. Every rule in it is a suggestion. The draft says `draft: true`, so it
//! counts for nothing until a person has reviewed it, deleted that line and accepted it.
//!
//! * **Routes.** Each route gets what it carries today: `role` when it carries a role check,
//!   else `authentication` when it carries an authentication check. A route that an Assist
//!   pointer says lacks the check most of its siblings carry gets what its siblings carry. Any
//!   other route gets `public`, and a comment asks the reviewer to confirm it. Routes under one
//!   path segment that all get the same suggestion share one `<prefix>/**` rule; when every
//!   route gets the same, the draft says so with `default`. Actions, routes whose path is not a
//!   constant and routes whose path cannot be written as a pattern get rules by handler. The
//!   inventory shows a detected secret in a path masked, so such a path is no pattern either.
//! * **Objects.** A model that some route reads by a request key and some route checks ownership
//!   of gets an ownership rule, with `except` patterns for the role-checked routes that read it
//!   without one. Other models read by a request key are listed in comments.
//! * **Checks.** Project functions found as checks of unknown purpose are listed in comments, for
//!   the reviewer to declare with their kind.
//!
//! Repository strings appear only inside YAML double-quoted scalars in which every character
//! outside printable ASCII is escaped, so a draft cannot hide text from its reviewer or break a
//! line; every other word is engine-written. A draft is always a valid policy (with
//! `draft: true`) and never holds more than [`super::policy::MAX_POLICY_RULES`] rules: what
//! does not fit is counted in a comment.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use hunterkai_core::inventory::{Ownership, PointerKind, Route, RouteCheckKind, RouteInventory};
use hunterkai_misuse::mask_known_secrets;

use super::policy::{
    MAX_PATTERN_SEGMENTS, MAX_POLICY_RULES, Requirement, valid_model, valid_name_pattern,
    valid_path_pattern,
};

/// A draft policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draft {
    /// The policy text (YAML).
    pub content: String,
    /// Rules the draft holds (route, object and check rules, and the default).
    pub rules: u32,
    /// Routes of the inventory.
    pub routes: u32,
    /// Rules left out because the draft would hold more than a policy may.
    pub rules_omitted: u32,
    /// Routes left out because neither their path nor their handler can be written in a policy.
    pub routes_unwritable: u32,
}

/// A YAML double-quoted scalar: printable ASCII as it is, everything else escaped.
pub fn yaml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            c if u32::from(c) <= 0xFFFF => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => {
                let _ = write!(out, "\\U{:08X}", u32::from(c));
            }
        }
    }
    out.push('"');
    out
}

/// True when `s` shows a detected secret masked, as in `Rk47…(16 chars, #f15ffeb3)`. The name in
/// the code does not hold this text, so a pattern with it matches nothing.
fn shows_a_mask(s: &str) -> bool {
    s.contains("…(")
}

/// Why a route got its suggestion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Basis {
    /// The route carries the check today.
    Carried,
    /// Most of its siblings carry it; the route does not.
    Siblings,
    /// No check was found on it.
    Nothing,
}

fn suggestion(route: &Route, sibling_kinds: &[String]) -> (Requirement, Basis) {
    if route.has_check(RouteCheckKind::Role) {
        (Requirement::Role, Basis::Carried)
    } else if sibling_kinds.iter().any(|k| k == "role") {
        (Requirement::Role, Basis::Siblings)
    } else if route.has_check(RouteCheckKind::Authentication) {
        (Requirement::Authentication, Basis::Carried)
    } else if sibling_kinds.iter().any(|k| k == "authentication") {
        (Requirement::Authentication, Basis::Siblings)
    } else {
        (Requirement::Public, Basis::Nothing)
    }
}

/// A trie node over path segments.
#[derive(Default)]
struct Node {
    /// Suggestions of the routes whose path ends here: (method, requirement, basis).
    here: Vec<(String, Requirement, Basis)>,
    children: BTreeMap<String, Node>,
}

impl Node {
    fn insert(&mut self, segments: &[&str], item: (String, Requirement, Basis)) {
        let mut node = self;
        for s in segments {
            node = node.children.entry((*s).to_string()).or_default();
        }
        node.here.push(item);
    }

    /// The requirement every route below shares, if they share one; with the count and how
    /// many carry it today.
    fn uniform(&self) -> Option<(Requirement, usize, usize)> {
        let mut req: Option<Requirement> = None;
        let mut count = 0usize;
        let mut carried = 0usize;
        let mut stack: Vec<&Node> = vec![self];
        while let Some(n) = stack.pop() {
            for (_, r, b) in &n.here {
                if req.is_some_and(|x| x != *r) {
                    return None;
                }
                req = Some(*r);
                count += 1;
                carried += usize::from(*b == Basis::Carried);
            }
            stack.extend(n.children.values());
        }
        req.map(|r| (r, count, carried))
    }
}

/// Rule text being written, with the budget of rules a policy may hold.
struct Rules {
    text: String,
    rules: usize,
    omitted: usize,
    budget: usize,
}

impl Rules {
    fn push(&mut self, text: &str) {
        if self.rules >= self.budget {
            self.omitted += 1;
            return;
        }
        self.text.push_str(text);
        self.rules += 1;
    }
}

fn what(r: Requirement) -> &'static str {
    match r {
        Requirement::Role => "a role check",
        Requirement::Authentication => "an authentication check",
        Requirement::Public => "no check",
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// An engine-written comment line (indented for a list item) on why a rule is suggested.
fn comment(requirement: Requirement, count: usize, carried: usize) -> String {
    match requirement {
        Requirement::Public => format!(
            "  # {} with no check found: confirm {} meant to be public\n",
            plural(count, "route", "routes"),
            if count == 1 { "it is" } else { "they are" }
        ),
        r if carried == count => format!(
            "  # {}: {} {} today\n",
            plural(count, "route", "routes"),
            if count == 1 {
                "it carries"
            } else {
                "all carry"
            },
            what(r)
        ),
        r => format!(
            "  # {}: {carried} carry {} today; the others are suggested from their siblings\n",
            plural(count, "route", "routes"),
            what(r)
        ),
    }
}

/// Write the rules of a trie node. `path` is the node's URL path (empty for the root) and
/// `empty_segment` says whether its own segment is empty (a trailing `/`). Routes below a masked
/// segment are left to their rules by handler.
fn emit(node: &Node, path: &str, empty_segment: bool, depth: usize, out: &mut Rules) {
    if depth > 0 && !empty_segment {
        let pattern = format!("{path}/**");
        if let Some((r, count, carried)) = node.uniform()
            && count >= 2
            && valid_path_pattern(&pattern)
        {
            out.push(&format!(
                "{}  - path: {}\n    require: {}\n",
                comment(r, count, carried),
                yaml_str(&pattern),
                r.id()
            ));
            return;
        }
    }
    if !node.here.is_empty() {
        let own = if path.is_empty() { "/" } else { path };
        if node.here.iter().all(|(_, r, _)| *r == node.here[0].1) {
            let r = node.here[0].1;
            let carried = node
                .here
                .iter()
                .filter(|(_, _, b)| *b == Basis::Carried)
                .count();
            out.push(&format!(
                "{}  - path: {}\n    require: {}\n",
                comment(r, node.here.len(), carried),
                yaml_str(own),
                r.id()
            ));
        } else {
            let mut by_method: BTreeMap<&str, (Requirement, Basis)> = BTreeMap::new();
            for (m, r, b) in &node.here {
                by_method.entry(m.as_str()).or_insert((*r, *b));
            }
            // A route answering every method is listed last, after the rules by method.
            let mut ordered: Vec<(&str, (Requirement, Basis))> = by_method.into_iter().collect();
            ordered.sort_by_key(|(m, _)| *m == "ANY");
            for (m, (r, b)) in ordered {
                let methods = if m == "ANY" {
                    String::new()
                } else {
                    format!("    methods: [{m}]\n")
                };
                out.push(&format!(
                    "{}  - path: {}\n{methods}    require: {}\n",
                    comment(r, 1, usize::from(b == Basis::Carried)),
                    yaml_str(own),
                    r.id()
                ));
            }
        }
    }
    for (seg, child) in node.children.iter().filter(|(seg, _)| !shows_a_mask(seg)) {
        emit(
            child,
            &format!("{path}/{seg}"),
            seg.is_empty(),
            depth + 1,
            out,
        );
    }
}

/// A route that gets a rule by its handler: (handler, requirement, basis, action).
type ByHandler = (String, Requirement, Basis, bool);

/// The draft policy of an inventory.
pub fn draft(inventory: &RouteInventory, scan_id: &str) -> Draft {
    // What each route's Assist pointers say its siblings carry.
    let mut sibling: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for p in &inventory.pointers {
        if p.kind == PointerKind::MissingSiblingCheck
            && let Some(c) = &p.check
        {
            sibling.entry(p.route.as_str()).or_default().push(c.clone());
        }
    }
    let none: Vec<String> = Vec::new();
    let mut root = Node::default();
    let mut by_handler: Vec<ByHandler> = Vec::new();
    // Rules by handler of routes that are in the trie too: a masked path is no pattern, but the
    // route counts in what its siblings share.
    let mut masked: Vec<ByHandler> = Vec::new();
    let mut unwritable = 0usize;
    for r in &inventory.routes {
        let (req, basis) = suggestion(r, sibling.get(r.id.as_str()).unwrap_or(&none));
        let path = r
            .path
            .as_deref()
            .filter(|_| !r.action)
            .map(mask_known_secrets)
            .filter(|p| valid_path_pattern(p) && p.split('/').count() < MAX_PATTERN_SEGMENTS);
        let rules_by_handler = match &path {
            Some(p) => {
                let segments: Vec<&str> = p.split('/').collect();
                // The leading empty segment of `/a/b` is the root itself.
                root.insert(
                    segments.get(1..).unwrap_or(&[]),
                    (r.method.clone(), req, basis),
                );
                if !shows_a_mask(p) {
                    continue;
                }
                &mut masked
            }
            None => &mut by_handler,
        };
        let handler = mask_known_secrets(&r.handler.name);
        if valid_name_pattern(&handler) && !handler.contains('*') && !shows_a_mask(&handler) {
            rules_by_handler.push((handler, req, basis, r.action));
        } else {
            unwritable += 1;
        }
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Route policy for HunterKai, drafted by `hunterkai policy init` from the route \
         inventory\n# of scan {}.",
        yaml_str(scan_id)
    );
    out.push_str(
        "#\n\
         # Every rule below is a suggestion from what the routes carry today. Review each one,\n\
         # fix what is wrong, then delete the `draft: true` line and run `hunterkai policy \
         accept`.\n\
         # Until a person accepts it, this policy counts for nothing.\n\
         #\n\
         # Routes: the first rule that matches a route decides what it requires\n\
         # (authentication, role or public); `default` covers every route no rule matches.\n\
         # In a path pattern, `*` matches within one segment and `**` any number of segments.\n\
         version: 1\n\
         draft: true\n",
    );

    let mut rules = Rules {
        text: String::new(),
        rules: 0,
        omitted: 0,
        budget: MAX_POLICY_RULES,
    };
    let mut default_line = String::new();
    match root.uniform() {
        Some((r, count, carried)) if by_handler.is_empty() && count >= 2 => {
            default_line = format!(
                "{}default: {}\n",
                comment(r, count, carried).trim_start(),
                r.id()
            );
            rules.rules += 1;
        }
        _ => {
            emit(&root, "", true, 0, &mut rules);
            by_handler.append(&mut masked);
        }
    }
    by_handler.sort_by(|a, b| (a.3, &a.0).cmp(&(b.3, &b.0)));
    by_handler.dedup_by(|a, b| a.0 == b.0 && a.3 == b.3);
    // Actions, by handler unless they all get the same suggestion.
    let actions: Vec<&ByHandler> = by_handler.iter().filter(|h| h.3).collect();
    if actions.len() >= 2 && actions.windows(2).all(|w| w[0].1 == w[1].1) {
        let carried = actions.iter().filter(|a| a.2 == Basis::Carried).count();
        rules.push(&format!(
            "{}  - action: true\n    require: {}\n",
            comment(actions[0].1, actions.len(), carried),
            actions[0].1.id()
        ));
    } else {
        for (name, r, b, _) in &actions {
            rules.push(&format!(
                "{}  - action: true\n    handler: {}\n    require: {}\n",
                comment(*r, 1, usize::from(*b == Basis::Carried)),
                yaml_str(name),
                r.id()
            ));
        }
    }
    for (name, r, b, _) in by_handler.iter().filter(|h| !h.3) {
        rules.push(&format!(
            "{}  - handler: {}\n    require: {}\n",
            comment(*r, 1, usize::from(*b == Basis::Carried)),
            yaml_str(name),
            r.id()
        ));
    }
    out.push_str(&default_line);
    if rules.text.is_empty() {
        out.push_str("routes: []\n");
    } else {
        out.push_str("routes:\n");
        out.push_str(&rules.text);
    }
    write_objects(&mut out, inventory, &mut rules);
    write_checks(&mut out, inventory);
    if unwritable > 0 {
        let _ = writeln!(
            out,
            "# {} left out: neither the path nor the handler can be written as a \
             pattern.\n# Cover {} with `default` or a broader pattern.",
            plural(unwritable, "route was", "routes were"),
            if unwritable == 1 { "it" } else { "them" }
        );
    }
    if rules.omitted > 0 {
        let _ = writeln!(
            out,
            "# {} left out: a policy holds at most {MAX_POLICY_RULES} rules. Cover the \
             remaining\n# routes with broader patterns or `default`.",
            plural(rules.omitted, "more rule was", "more rules were")
        );
    }
    Draft {
        content: out,
        rules: u32::try_from(rules.rules).unwrap_or(u32::MAX),
        routes: u32::try_from(inventory.routes.len()).unwrap_or(u32::MAX),
        rules_omitted: u32::try_from(rules.omitted).unwrap_or(u32::MAX),
        routes_unwritable: u32::try_from(unwritable).unwrap_or(u32::MAX),
    }
}

/// Readers of one model by a request key.
#[derive(Default)]
struct Readers {
    count: usize,
    checked: usize,
    /// Paths of role-checked routes that read it without an ownership check.
    role_unchecked: Vec<String>,
}

fn write_objects(out: &mut String, inventory: &RouteInventory, rules: &mut Rules) {
    let mut models: BTreeMap<String, Readers> = BTreeMap::new();
    for r in &inventory.routes {
        let mut seen: BTreeMap<String, bool> = BTreeMap::new();
        for o in r.object_reads.iter().filter(|o| o.request_key) {
            let checked = o.ownership != Ownership::Unchecked;
            let e = seen.entry(mask_known_secrets(&o.model)).or_insert(true);
            *e &= checked;
        }
        for (model, checked) in seen {
            let e = models.entry(model).or_default();
            e.count += 1;
            e.checked += usize::from(checked);
            if !checked
                && r.has_check(RouteCheckKind::Role)
                && let Some(p) = r.path.as_deref().filter(|_| !r.action)
            {
                let p = mask_known_secrets(p);
                if valid_path_pattern(&p) && !shows_a_mask(&p) {
                    e.role_unchecked.push(p);
                }
            }
        }
    }
    let mut written = String::new();
    let mut commented = String::new();
    for (model, readers) in &models {
        let writable = valid_model(model) && !model.contains('*');
        if readers.checked > 0 && writable {
            let mut text = format!(
                "  # read by a request key in {}; {} ownership today\n  - model: {}\n    \
                 require: ownership\n",
                plural(readers.count, "route", "routes"),
                plural(readers.checked, "checks", "check"),
                yaml_str(model)
            );
            let mut except = readers.role_unchecked.clone();
            except.sort();
            except.dedup();
            if !except.is_empty() {
                let list: Vec<String> = except.iter().map(|p| yaml_str(p)).collect();
                let _ = writeln!(
                    text,
                    "    # routes with a role check that read any object of it\n    except: [{}]",
                    list.join(", ")
                );
            }
            let before = rules.rules;
            rules.push("");
            if rules.rules > before {
                written.push_str(&text);
            }
        } else {
            let _ = writeln!(
                commented,
                "  # - model: {}   # read by a request key in {}; {}. Add it if its objects \
                 belong to users.\n  #   require: ownership",
                yaml_str(model),
                plural(readers.count, "route", "routes"),
                if readers.checked == 0 {
                    "none checks ownership"
                } else {
                    "its name cannot be written as a pattern"
                }
            );
        }
    }
    out.push_str(
        "# Objects: reads by a request key of these models need an ownership filter or check.\n",
    );
    if written.is_empty() {
        out.push_str("objects: []\n");
    } else {
        out.push_str("objects:\n");
        out.push_str(&written);
    }
    out.push_str(&commented);
}

fn write_checks(out: &mut String, inventory: &RouteInventory) {
    let mut unknown: BTreeMap<String, usize> = BTreeMap::new();
    for r in &inventory.routes {
        let mut names: Vec<String> = r
            .checks
            .iter()
            .filter(|c| c.kind == RouteCheckKind::Unclassified)
            .map(|c| mask_known_secrets(&c.name))
            .collect();
        names.sort();
        names.dedup();
        for n in names {
            *unknown.entry(n).or_default() += 1;
        }
    }
    out.push_str(
        "# Checks: project functions that check, which the spec packs do not know. Declare one\n\
         # with its kind (authentication, role or ownership) so the inventory counts it.\n\
         checks: []\n",
    );
    for (name, n) in &unknown {
        let _ = writeln!(
            out,
            "  # - function: {}   # on {} as a check of unknown purpose\n  #   kind: \
             authentication",
            yaml_str(name),
            plural(*n, "route", "routes")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::policy::{parse, requirement_of};
    use hunterkai_core::inventory::{
        AssistPointer, CheckBasis, ObjectRead, RouteCheck, RouteCheckVia, RouteHandler,
    };
    use hunterkai_core::record::{Location, MaskedSecret};

    use RouteCheckKind::{Authentication as Auth, Role, Unclassified};

    fn route(id: &str, method: &str, path: Option<&str>, checks: &[RouteCheckKind]) -> Route {
        Route {
            id: id.into(),
            method: method.into(),
            path: path.map(str::to_string),
            action: false,
            rule: "r".into(),
            framework: "python/x".into(),
            registration: Location::default(),
            handler: RouteHandler {
                name: format!("app.views.{id}"),
                location: Location::default(),
            },
            group: "g".into(),
            checks: checks
                .iter()
                .map(|&kind| RouteCheck {
                    kind,
                    via: RouteCheckVia::Decorator,
                    basis: CheckBasis::Spec,
                    name: if kind == Unclassified {
                        "app.audit".into()
                    } else {
                        "x".into()
                    },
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

    fn inventory() -> RouteInventory {
        let mut inv = RouteInventory::empty();
        inv.routes = vec![
            route("a", "GET", Some("/billing/invoices"), &[Auth]),
            route("b", "GET", Some("/billing/invoices/<int:id>"), &[Auth]),
            route("c", "POST", Some("/billing/invoices/<int:id>/void"), &[]),
            route("d", "GET", Some("/staff/invoices"), &[Auth, Role]),
            route("e", "GET", Some("/staff/export"), &[Role]),
            route("f", "GET", Some("/health"), &[Unclassified]),
            route("g", "GET", Some("/"), &[]),
            route("h", "POST", None, &[]),
            route("i", "POST", Some("/odd\"path\u{202e}\n"), &[]),
            route("j", "GET", Some("/notes/"), &[Auth]),
            route("k", "POST", Some("/notes/"), &[]),
            route("l", "GET", Some("/notes/<int:pk>/"), &[]),
        ];
        inv.routes[7].action = true;
        inv.routes[1].object_reads = vec![read("Invoice", Ownership::Unchecked)];
        inv.routes[0].object_reads = vec![read("Invoice", Ownership::Filtered)];
        inv.routes[3].object_reads = vec![read("Invoice", Ownership::Unchecked)];
        inv.routes[4].object_reads = vec![read("Report\u{1b}", Ownership::Unchecked)];
        inv.pointers = vec![AssistPointer {
            kind: PointerKind::MissingSiblingCheck,
            rank: 1,
            route: "c".into(),
            siblings: 2,
            siblings_with: 2,
            check: Some("authentication".into()),
            model: None,
            location: Location::default(),
            message: String::new(),
        }];
        inv
    }

    #[test]
    fn a_draft_parses_as_a_draft_and_suggests_what_routes_carry() {
        let inv = inventory();
        let d = draft(&inv, "s-1");
        let policy = parse(d.content.as_bytes()).unwrap_or_else(|e| panic!("{e}\n{}", d.content));
        assert!(policy.draft, "{}", d.content);
        assert_eq!(d.routes, 12);
        assert_eq!((d.rules_omitted, d.routes_unwritable), (0, 0));
        let req = |i: usize| requirement_of(&policy, &inv.routes[i]).map(|r| r.0);
        // The billing routes share one rule: two carry a check, the third is suggested from
        // its siblings.
        assert!(d.content.contains("\"/billing/**\""), "{}", d.content);
        for (i, want) in [
            (0, Requirement::Authentication),
            (2, Requirement::Authentication),
            (3, Requirement::Role),
            (4, Requirement::Role),
            (5, Requirement::Public),
            (6, Requirement::Public),
            (7, Requirement::Public),
            (8, Requirement::Public),
            (9, Requirement::Authentication),
            (10, Requirement::Public),
            (11, Requirement::Public),
        ] {
            assert_eq!(req(i), Some(want), "route {i}\n{}", d.content);
        }
        assert!(d.content.contains("confirm it is meant to be public"));
        // Invoice: one reader checks ownership, so it gets a rule; the role-checked reader is
        // excepted. Report: nobody checks, so it is only a comment.
        assert_eq!(policy.objects.len(), 1);
        assert_eq!(policy.objects[0].model, "Invoice");
        assert_eq!(
            policy.objects[0].except,
            vec!["/staff/invoices".to_string()]
        );
        assert!(d.content.contains("#   require: ownership"));
        assert!(d.content.contains("app.audit"));
        assert!(policy.checks.is_empty());
        // Repository text is escaped: no raw control or bidi character, no broken line.
        assert!(!d.content.contains('\u{202e}') && !d.content.contains('\u{1b}'));
        assert!(d.content.contains("\\u001B"));
        assert_eq!(d.rules, policy.rule_count(), "{}", d.content);
    }

    /// The inventory as a scan stores it: each of these secrets in its paths masked.
    fn masked(inv: &RouteInventory, secrets: &[&str]) -> RouteInventory {
        let mut inv = inv.clone();
        for path in inv.routes.iter_mut().filter_map(|r| r.path.as_mut()) {
            for s in secrets {
                *path = path.replace(s, &MaskedSecret::new(s).display());
            }
        }
        inv
    }

    #[test]
    fn a_route_whose_path_holds_a_masked_secret_still_gets_its_rule() {
        // What the scan masks in the paths below: a token, a word, and a token of three segments.
        let secrets = ["Rk47vTq9Lw2Zp8Xs", "dashboard", "Hn63/bWd5/Ke9Yc4Mu"];
        let mut inv = RouteInventory::empty();
        inv.routes = vec![
            // Two siblings agree, and the third needs more than they do.
            route("a", "GET", Some("/admin/users"), &[Auth]),
            route("b", "GET", Some("/admin/logs"), &[Auth]),
            route("c", "GET", Some("/admin/dashboard"), &[Role]),
            // A webhook beside a route whose name starts like the mask.
            route("d", "POST", Some("/bot/Rk47vTq9Lw2Zp8Xs/update"), &[]),
            route("e", "GET", Some("/bot/Rk47"), &[Auth]),
            // A secret of several segments, and one that is the whole path.
            route("f", "POST", Some("/in/Hn63/bWd5/Ke9Yc4Mu"), &[Auth]),
            route("g", "POST", Some("/Rk47vTq9Lw2Zp8Xs"), &[]),
            // All routes of one segment agree, so one rule covers them.
            route("h", "GET", Some("/open/Rk47vTq9Lw2Zp8Xs"), &[]),
            route("i", "GET", Some("/open/status"), &[]),
        ];
        inv.routes[0].object_reads = vec![read("Invoice", Ownership::Filtered)];
        inv.routes[2].object_reads = vec![read("Invoice", Ownership::Unchecked)];
        let d = draft(&masked(&inv, &secrets), "s-5");
        let policy = parse(d.content.as_bytes()).unwrap_or_else(|e| panic!("{e}\n{}", d.content));
        for (r, want) in inv.routes.iter().zip([
            Requirement::Authentication,
            Requirement::Authentication,
            Requirement::Role,
            Requirement::Public,
            Requirement::Authentication,
            Requirement::Authentication,
            Requirement::Public,
            Requirement::Public,
            Requirement::Public,
        ]) {
            let got = requirement_of(&policy, r).map(|x| x.0);
            assert_eq!(got, Some(want), "{:?}\n{}", r.path, d.content);
        }
        assert_eq!(d.routes_unwritable, 0);
        assert!(d.content.contains("\"/open/**\""), "{}", d.content);
        // No rule spells a mask out: it would match no route.
        assert!(!d.content.contains("\\u2026"), "{}", d.content);

        // Routes that all agree still share the default.
        inv.routes.retain(|r| r.checks.is_empty());
        let d = draft(&masked(&inv, &secrets), "s-6");
        let policy = parse(d.content.as_bytes()).unwrap();
        assert_eq!(policy.default, Some(Requirement::Public), "{}", d.content);
        assert!(policy.routes.is_empty(), "{}", d.content);
    }

    #[test]
    fn uniform_routes_become_a_default() {
        let mut inv = RouteInventory::empty();
        inv.routes = vec![
            route("a", "GET", Some("/a"), &[Auth]),
            route("b", "GET", Some("/b/c"), &[Auth]),
        ];
        let d = draft(&inv, "s-2");
        let policy = parse(d.content.as_bytes()).unwrap();
        assert_eq!(policy.default, Some(Requirement::Authentication));
        assert!(policy.routes.is_empty());
        assert_eq!(d.rules, 1);
        let empty = draft(&RouteInventory::empty(), "s-3");
        let p = parse(empty.content.as_bytes()).unwrap();
        assert!(p.draft && p.routes.is_empty() && p.default.is_none());
        assert_eq!(empty.rules, 0);
    }

    #[test]
    fn a_huge_inventory_stays_within_the_rule_limit() {
        let mut inv = RouteInventory::empty();
        for i in 0..(MAX_POLICY_RULES + 50) {
            let checks: &[RouteCheckKind] = if i % 2 == 0 { &[Auth] } else { &[] };
            inv.routes.push(route(
                &format!("r{i}"),
                "GET",
                Some(&format!("/r{i}")),
                checks,
            ));
        }
        let d = draft(&inv, "s-4");
        let policy = parse(d.content.as_bytes()).unwrap();
        assert!(policy.rule_count() as usize <= MAX_POLICY_RULES);
        assert_eq!(d.rules_omitted, 50);
        assert!(d.content.contains("50 more rules were left out"));
    }

    #[test]
    fn yaml_strings_round_trip() {
        for s in [
            "/a/b",
            "q\"uote\\back",
            "line\nbreak",
            "\u{202e}rtl",
            "emoji \u{1F600}",
        ] {
            let doc = format!(
                "version: 1\nchecks: [{{function: {}, kind: role}}]\n",
                yaml_str(s)
            );
            let p = parse(doc.as_bytes());
            if s.chars()
                .any(|c| c.is_control() || hunterkai_report::escape::is_unsafe_char(c))
            {
                // Valid YAML, refused by the policy's own checks.
                assert!(p.is_err(), "{s:?}");
            } else {
                assert_eq!(p.unwrap().checks[0].function, s);
            }
            assert!(yaml_str(s).chars().all(|c| (' '..='~').contains(&c)));
        }
    }
}
