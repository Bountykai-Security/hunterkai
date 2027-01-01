//! The route inventory of one scan (`inventory.json`): every route the spec packs' route rules
//! found, the checks on its way to the handler, the objects its handler reads by a key the
//! request supplies, and the Assist pointers ranked from them.
//!
//! The inventory is a list of facts for review, never a list of findings. Its pointers are
//! Assist pointers: they say where a route differs from its siblings, with the exact counts the
//! ranking rests on, and never a percentage. Only a route that breaks an accepted policy becomes
//! a finding, and that finding is written by the engine as a finding record, at Plausible.
//!
//! Repository text (paths, names, URL path patterns) is raw data with known secret formats
//! masked; whoever displays it escapes it first. Messages are engine-written.

use serde::{Deserialize, Serialize};

use crate::record::Location;

/// Format version of [`RouteInventory`].
pub const INVENTORY_VERSION: u32 = 1;

/// What a check on a route establishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteCheckKind {
    /// The caller is signed in.
    Authentication,
    /// The caller holds a role, permission or scope.
    Role,
    /// The caller may act on this object.
    Ownership,
    /// Code that runs before the handler (middleware or a decorator of the project, a
    /// dependency declared for the route) whose purpose the vocabulary does not tell.
    Unclassified,
}

impl RouteCheckKind {
    /// The kind's id, as serialized.
    pub fn id(self) -> &'static str {
        match self {
            RouteCheckKind::Authentication => "authentication",
            RouteCheckKind::Role => "role",
            RouteCheckKind::Ownership => "ownership",
            RouteCheckKind::Unclassified => "unclassified",
        }
    }
}

/// How a check reaches a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteCheckVia {
    /// A decorator of the handler or of its class.
    Decorator,
    /// Middleware that runs before the handler (on the route, its router or the application).
    Middleware,
    /// A dependency the framework resolves before the handler runs.
    Dependency,
    /// A guard call in the handler or in a function it calls.
    Call,
    /// A guard read in the handler or in a function it calls.
    Read,
    /// A base class of the handler's class.
    Base,
    /// A check class listed on the handler or its class.
    Listed,
    /// A test of the current user (its presence or one of its attributes) in the handler.
    PrincipalTest,
}

impl RouteCheckVia {
    /// The id, as serialized.
    pub fn id(self) -> &'static str {
        match self {
            RouteCheckVia::Decorator => "decorator",
            RouteCheckVia::Middleware => "middleware",
            RouteCheckVia::Dependency => "dependency",
            RouteCheckVia::Call => "call",
            RouteCheckVia::Read => "read",
            RouteCheckVia::Base => "base",
            RouteCheckVia::Listed => "listed",
            RouteCheckVia::PrincipalTest => "principal-test",
        }
    }
}

/// What made a check's kind known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckBasis {
    /// A spec-pack check row matched the check itself.
    Spec,
    /// A project function whose body holds a check the spec packs know, or a test of the
    /// current user.
    Inferred,
    /// The accepted policy names the project function as a check.
    Policy,
    /// Nothing: the check's purpose is not known.
    None,
}

/// One check found on a route's way to its handler.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteCheck {
    pub kind: RouteCheckKind,
    pub via: RouteCheckVia,
    pub basis: CheckBasis,
    /// What the check is: an API path (`flask_login.login_required`), the qualified name of a
    /// function or class of the project, or the names the code reads it through
    /// (`guards.staff`). Repository data when it names project code.
    pub name: String,
    /// The spec-pack row that classified it, when one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Where the check is attached or made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<Location>,
}

/// Whether an object read by a request key is limited to what the caller may see.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ownership {
    /// The read's filter holds a value of the current user.
    Filtered,
    /// The object, or a field of it, is compared with the current user, or passed to an
    /// object-level check, in the same function.
    Checked,
    /// Nothing of the kind was found.
    Unchecked,
}

/// A call in a route's handler (or a function it calls) that reads a stored object by a key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectRead {
    /// The model, as the code names it (`Invoice`). Repository data.
    pub model: String,
    /// The callee's API path (`django.db.models.Manager.get`).
    pub call: String,
    /// The object-read row of the spec packs.
    pub rule: String,
    /// The call site.
    pub location: Location,
    /// The key or the filter carries data the request supplies (a URL capture, a query or body
    /// value).
    pub request_key: bool,
    pub ownership: Ownership,
    /// Where the ownership filter or check is, when one was found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ownership_location: Option<Location>,
}

/// The function that answers a route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteHandler {
    /// Qualified name. Repository data.
    pub name: String,
    /// The definition.
    pub location: Location,
}

/// One route: one HTTP method on one URL path pattern, answered by one handler.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    /// `rt1-` and 16 hexadecimal characters, derived from the rule, the method, the path, the
    /// handler and the registration's file and enclosing function (no line number).
    pub id: String,
    /// The HTTP method in upper case, or `ANY`.
    pub method: String,
    /// The URL path pattern as the framework writes it, with mount prefixes joined; absent
    /// when a part of it is not a constant (the ledger lists such a route), and for an action.
    /// Repository data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The framework exposes the handler as an endpoint by itself rather than at a URL path
    /// of its own (a Server Action, which clients call with POST from any page).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub action: bool,
    /// The route rule (a spec-pack row id) and its pack.
    pub rule: String,
    pub framework: String,
    /// Where the route is registered: the decorator, the registration call or the module.
    pub registration: Location,
    pub handler: RouteHandler,
    /// Routes registered on the same router, blueprint, application or URL configuration
    /// share a group, the siblings the pointers compare a route with.
    pub group: String,
    /// The checks found on its way to the handler, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<RouteCheck>,
    /// The handler, or a function it calls, reads the current user.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_principal: bool,
    /// Objects the handler, or a function it calls, reads by a key, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_reads: Vec<ObjectRead>,
}

impl Route {
    /// True when a check of this kind is on the route. A role check also counts as an
    /// authentication check: a request that is not signed in holds no role.
    pub fn has_check(&self, kind: RouteCheckKind) -> bool {
        self.checks.iter().any(|c| {
            c.kind == kind
                || (kind == RouteCheckKind::Authentication && c.kind == RouteCheckKind::Role)
        })
    }
}

/// What an Assist pointer is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PointerKind {
    /// The handler reads an object by a key the request supplies, and no ownership filter or
    /// check was found.
    UncheckedObjectRead,
    /// Most routes of the route's group carry a check this route does not.
    MissingSiblingCheck,
}

/// A review pointer of the inventory: never a finding, never a percentage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistPointer {
    pub kind: PointerKind,
    /// 1 for the pointer that deviates most from its siblings, then 2, 3, ...
    pub rank: u32,
    /// The route's id.
    pub route: String,
    /// The other routes of its group the comparison counts.
    pub siblings: u32,
    /// How many of them carry the check, or check ownership of the same model.
    pub siblings_with: u32,
    /// The check the siblings carry (missing-sibling-check), as `<kind> <name>`. Repository
    /// data when it names project code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    /// The model read (unchecked-object-read). Repository data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Where to look: the object read, or the route's registration.
    pub location: Location,
    /// Engine-written explanation, without repository text.
    pub message: String,
}

/// Why a route registration did not become a complete route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnresolvedReason {
    /// The handler is not a function or class of the scan.
    Handler,
    /// A part of the URL path is not a constant.
    Path,
    /// What a mount mounts is not a router, application or module of the scan.
    Mount,
    /// A work bound of the inventory was reached.
    Capped,
}

impl UnresolvedReason {
    /// The ledger state of a route row with this reason.
    pub fn ledger_state(self) -> &'static str {
        match self {
            UnresolvedReason::Handler => "unresolved-handler",
            UnresolvedReason::Path => "unresolved-path",
            UnresolvedReason::Mount => "unresolved-mount",
            UnresolvedReason::Capped => "capped",
        }
    }
}

/// A registration, or a part of one, the inventory could not resolve. Each is also a
/// coverage-ledger route row: never dropped silently.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnresolvedRoute {
    /// The route or mount rule.
    pub rule: String,
    pub location: Location,
    pub reason: UnresolvedReason,
}

/// Whether a route policy is in force for the scan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyState {
    /// No policy file.
    #[default]
    None,
    /// An in-tree policy in an untrusted scan: not read.
    IgnoredUntrusted,
    /// The policy file is not valid.
    Invalid,
    /// The policy is still marked as a draft.
    Draft,
    /// No acceptance record names this policy.
    Unaccepted,
    /// The policy changed after it was accepted.
    Changed,
    /// Accepted and unchanged: in force.
    Accepted,
}

impl PolicyState {
    /// The state's id, as serialized.
    pub fn id(self) -> &'static str {
        match self {
            PolicyState::None => "none",
            PolicyState::IgnoredUntrusted => "ignored-untrusted",
            PolicyState::Invalid => "invalid",
            PolicyState::Draft => "draft",
            PolicyState::Unaccepted => "unaccepted",
            PolicyState::Changed => "changed",
            PolicyState::Accepted => "accepted",
        }
    }
}

/// The route policy of a scan, as the engine found it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySummary {
    pub state: PolicyState,
    /// Where the policy was read: its in-tree path, or `outside the tree`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// `blake3-` and the hash of the policy file's bytes (line endings normalised to LF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    /// Rules in the policy.
    #[serde(default)]
    pub rules: u32,
    /// Policy findings written for this scan (0 unless the policy is accepted).
    #[serde(default)]
    pub violations: u32,
    /// Who accepted it and when (accepted policies only). Repository data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_at: Option<String>,
    /// Why the policy is not in force, engine-written (invalid, changed, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The route inventory of one scan.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteInventory {
    pub version: u32,
    /// Sorted by path, method, handler and id.
    pub routes: Vec<Route>,
    /// Routes left out at the inventory's bound (a capped ledger row says so).
    #[serde(default)]
    pub routes_omitted: u64,
    /// Registrations and mounts in test, fixture, example and build-tool code, left out: such
    /// code is not served by the deployed application (a skipped ledger row counts them).
    #[serde(default)]
    pub test_code_registrations: u64,
    /// Ranked: the route that deviates most from its siblings first.
    #[serde(default)]
    pub pointers: Vec<AssistPointer>,
    /// Registrations the inventory could not resolve, sorted by place.
    #[serde(default)]
    pub unresolved: Vec<UnresolvedRoute>,
    /// The spec packs whose route rules found routes, sorted.
    #[serde(default)]
    pub frameworks: Vec<String>,
    /// The web frameworks in use that HunterKai has no model for, sorted. The routes registered
    /// through them are missing, so an inventory that names one is not complete. A library through
    /// which applications register no route (`socket.io`) is not named here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmodelled_frameworks: Vec<String>,
    #[serde(default)]
    pub policy: PolicySummary,
}

impl RouteInventory {
    /// An empty inventory of the current version.
    pub fn empty() -> RouteInventory {
        RouteInventory {
            version: INVENTORY_VERSION,
            ..RouteInventory::default()
        }
    }

    /// A route by id.
    pub fn route(&self, id: &str) -> Option<&Route> {
        self.routes.iter().find(|r| r.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(checks: &[RouteCheckKind]) -> Route {
        Route {
            id: "rt1-0000000000000000".into(),
            method: "GET".into(),
            path: Some("/a".into()),
            action: false,
            rule: "r".into(),
            framework: "python/x".into(),
            registration: Location::default(),
            handler: RouteHandler {
                name: "a.f".into(),
                location: Location::default(),
            },
            group: "g".into(),
            checks: checks
                .iter()
                .map(|&kind| RouteCheck {
                    kind,
                    via: RouteCheckVia::Decorator,
                    basis: CheckBasis::Spec,
                    name: "x".into(),
                    rule: None,
                    location: None,
                })
                .collect(),
            reads_principal: false,
            object_reads: vec![],
        }
    }

    #[test]
    fn a_role_check_counts_as_authentication() {
        assert!(route(&[RouteCheckKind::Role]).has_check(RouteCheckKind::Authentication));
        assert!(!route(&[RouteCheckKind::Authentication]).has_check(RouteCheckKind::Role));
        assert!(!route(&[RouteCheckKind::Unclassified]).has_check(RouteCheckKind::Authentication));
        assert!(!route(&[]).has_check(RouteCheckKind::Ownership));
    }

    #[test]
    fn ids_and_states_serialize_as_written() {
        for k in [
            RouteCheckKind::Authentication,
            RouteCheckKind::Role,
            RouteCheckKind::Ownership,
            RouteCheckKind::Unclassified,
        ] {
            assert_eq!(serde_json::to_value(k).unwrap(), k.id());
        }
        for s in [
            PolicyState::None,
            PolicyState::IgnoredUntrusted,
            PolicyState::Invalid,
            PolicyState::Draft,
            PolicyState::Unaccepted,
            PolicyState::Changed,
            PolicyState::Accepted,
        ] {
            assert_eq!(serde_json::to_value(s).unwrap(), s.id());
        }
        assert_eq!(
            serde_json::to_value(RouteCheckVia::PrincipalTest).unwrap(),
            "principal-test"
        );
        assert_eq!(
            UnresolvedReason::Handler.ledger_state(),
            "unresolved-handler"
        );
        let inv = RouteInventory::empty();
        let back: RouteInventory =
            serde_json::from_str(&serde_json::to_string(&inv).unwrap()).unwrap();
        assert_eq!(back, inv);
        assert_eq!(back.version, INVENTORY_VERSION);
    }
}
