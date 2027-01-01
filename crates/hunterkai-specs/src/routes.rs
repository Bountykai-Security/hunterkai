//! Route inventory vocabulary: how frameworks register routes, which code checks who may call
//! them, where the current user comes from, and which calls read a stored object by a key.
//!
//! These rows feed the engine's route inventory (`hunterkai-engine`, `inventory`), never the
//! taint analysis. Like every spec row, they are library knowledge written from each library's
//! own documentation, true for every project that uses the library:
//!
//! * [`RouteRule`]: one way a framework registers a route: a registration call
//!   (`app.get(path, handler)`), a decorator (`@app.route(path)`), a file convention (an
//!   `app/**/route.ts` module exporting `GET`) or a directive (`"use server"`), with where the URL
//!   path, the methods and the handler are;
//! * [`MountRule`]: a call that mounts a router, a blueprint or a URL configuration under a
//!   prefix (`app.use("/api", router)`, `include("shop.urls")`);
//! * [`OwnerRule`]: a constructor of routers and applications with its own prefix or
//!   dependencies (`APIRouter(prefix="/items")`);
//! * [`CheckRule`]: authentication, role and ownership checks: decorators, middleware,
//!   dependencies, guard calls and reads, base classes and listed permission classes;
//! * [`PrincipalRule`]: values that hold the current user (`request.user`);
//! * [`ObjectReadRule`]: calls that read a stored object by a key or a filter
//!   (`Model.objects.get(pk=...)`, `Model.findById(id)`).
//!
//! HTTP methods are written in upper case (`GET`, `POST`, ...); `ANY` means every method.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{ArgRef, OneOrMany};

/// The HTTP methods a row may name, plus `ANY`.
pub const HTTP_METHODS: [&str; 9] = [
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "ANY",
];

/// True for an HTTP method name a row may use.
pub fn is_http_method(m: &str) -> bool {
    HTTP_METHODS.contains(&m)
}

/// How a route is registered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteKind {
    /// A registration call; `paths` match its callee path (`express.Application.get`).
    #[default]
    Call,
    /// A decorator of the handler; `paths` match the decorator's callee path
    /// (`flask.Flask.route`), or its own path when it is written without a call.
    Decorator,
    /// A file convention: modules whose path matches `files` export their handlers by name.
    File,
    /// A directive string at the top of a module or a function body (`"use server"`) makes
    /// functions callable endpoints.
    Directive,
}

/// Handler parameters that receive request data (URL captures, query and body values).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestParams {
    /// The first parameter position that receives request data, counted without a receiver
    /// parameter (`self`), so function views and methods share one count.
    #[serde(default)]
    pub from: u32,
    /// Parameters left out when their default value's API path matches one of these
    /// (dependencies such as `fastapi.Depends()`), or an item of their `Annotated` metadata does.
    #[serde(default)]
    pub except_default: Vec<String>,
    /// Parameters left out when their annotation resolves to one of these types (framework
    /// objects such as the request itself).
    #[serde(default)]
    pub except_type: Vec<String>,
}

/// One method of a class used as a handler, and the HTTP method it answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassRoute {
    /// The method name (`get`, `retrieve`).
    pub name: String,
    /// The HTTP method it answers.
    pub method: String,
    /// Path text the method adds after the registered path (`/{pk}` for one object of a
    /// collection), when it answers a sub-path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<String>,
}

/// How a file convention turns a module path into a URL path.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilePathRule {
    /// The URL path is the part of the module path after the first directory with one of these
    /// names (`app`, `pages`).
    pub after: Vec<String>,
    /// `drop`: the file name is not part of the URL path (`route.ts`); `stem`: the file name
    /// without its extension is the last segment, and `index` stands for the directory.
    #[serde(default)]
    pub file: FileSegment,
    /// Directory segment globs that never appear in the URL path (`(*)` route groups).
    #[serde(default)]
    pub skip_segments: Vec<String>,
    /// Directory segment globs under which no file is a route (`_*` private folders).
    #[serde(default)]
    pub exclude_segments: Vec<String>,
}

/// What the file name contributes to a file-convention URL path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileSegment {
    /// Nothing: the directory is the path.
    #[default]
    Drop,
    /// The file stem is the last segment; `index` stands for the directory itself.
    Stem,
}

/// One way a framework registers a route.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRule {
    pub id: String,
    #[serde(default)]
    pub kind: RouteKind,
    /// Call kind: registration call paths; decorator kind: decorator paths.
    #[serde(default, alias = "path")]
    pub paths: OneOrMany,
    /// File kind: module path globs, relative to the scan root (`**/app/**/route.{js,ts}`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    /// File kind: how the URL path follows from the module path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<FilePathRule>,
    /// File and directive kinds: exported names that are handlers, each with the HTTP method
    /// it answers (`GET: GET`); `default` is the default export. A directive kind without
    /// entries takes every exported function.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub exports: BTreeMap<String, String>,
    /// Directive kind: the directive string (`use server`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directive: Option<String>,
    /// The argument holding the URL path pattern.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_arg: Option<ArgRef>,
    /// The argument holding the URL path pattern in the call the receiver chain starts from
    /// (`app.route("/books").get(handler)`); that call's receiver is then the owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receiver_path_arg: Option<ArgRef>,
    /// The argument holding the methods: a string or a list of strings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method_arg: Option<ArgRef>,
    /// The registration's own method name is the HTTP method (`get`, `post`, ...); a name
    /// that is not a method (`route`, `all`) leaves the method to `method_arg` and `methods`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub method_from_name: bool,
    /// The methods when nothing else names them (default: `ANY`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Call kind: the arguments holding the handler (a function, a list of functions or a
    /// class).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handler: Vec<ArgRef>,
    /// Call kind: every argument from this position on is a callback; the last one is the
    /// handler and the ones before it run first, as middleware.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler_from: Option<u32>,
    /// The argument holding dependencies that run before the handler (`dependencies=[...]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependencies_arg: Option<ArgRef>,
    /// Handler parameters that receive request data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_params: Option<RequestParams>,
    /// When the handler is a class: the methods that answer requests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub class_methods: Vec<ClassRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl RouteRule {
    /// The methods when nothing else names them.
    pub fn default_methods(&self) -> Vec<String> {
        if self.methods.is_empty() {
            vec!["ANY".to_string()]
        } else {
            self.methods.clone()
        }
    }
}

/// A call that mounts routes under a prefix.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountRule {
    pub id: String,
    /// Mount call paths (`express.Application.use`, `django.urls.include`).
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// The arguments holding what is mounted: routers, blueprints, applications, a URL
    /// configuration module's import path, or a list of route registrations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounted: Vec<ArgRef>,
    /// Every argument from this position on may be mounted; a string constant there is the
    /// prefix, and a function or check is middleware for every route mounted after it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mounted_from: Option<u32>,
    /// The argument holding the prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_arg: Option<ArgRef>,
    /// A prefix given here replaces the mounted router's own prefix instead of preceding it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replaces_prefix: bool,
    /// The argument holding dependencies that run before every mounted route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependencies_arg: Option<ArgRef>,
    /// The mount is written in place of a route's handler, and the route's path is the prefix
    /// (`path("api/", include("shop.urls"))`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub as_handler: bool,
    /// A string constant mounted here names a module of the scan by its import path, whose
    /// route registrations are mounted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub module_names: bool,
    /// Middleware registered here runs before every route of the owner, wherever the owner
    /// registers it (request hooks such as `before_request`), not only before the routes
    /// registered after it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub whole_owner: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// A constructor of routers or applications that takes their own prefix or dependencies.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerRule {
    pub id: String,
    /// Constructor callee paths (`fastapi.APIRouter`, `flask.Blueprint`).
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// The argument holding the prefix of every route registered on the object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_arg: Option<ArgRef>,
    /// The argument holding dependencies that run before every route registered on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependencies_arg: Option<ArgRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// What a check establishes about the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckKind {
    /// The caller is signed in.
    Authentication,
    /// The caller holds a role, permission or scope.
    Role,
    /// The caller may act on this object (an object-level permission).
    Ownership,
}

impl CheckKind {
    /// The kind's id, as serialized.
    pub fn id(self) -> &'static str {
        match self {
            CheckKind::Authentication => "authentication",
            CheckKind::Role => "role",
            CheckKind::Ownership => "ownership",
        }
    }
}

/// Where a check row matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckSite {
    /// A decorator of the handler or of its class.
    Decorator,
    /// A decorator that applies the decorators in its `apply_args` (`method_decorator(...)`).
    Adapter,
    /// A value that runs before the handler as middleware.
    Middleware,
    /// A dependency the framework resolves before the handler runs.
    Dependency,
    /// A call that declares a dependency on its `apply_args` (`Depends(x)`).
    Marker,
    /// A call in the handler, or in a function it calls.
    Call,
    /// A field read in the handler, or in a function it calls.
    Read,
    /// A base class of the handler's class (a mixin).
    Base,
    /// A class attribute (`attribute`) or a decorator (`paths`, `apply_args`) that lists
    /// check classes.
    List,
    /// A value listed by a `list` site (`IsAuthenticated`).
    Listed,
}

/// An authentication, role or ownership check, or a site that applies checks.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckRule {
    pub id: String,
    pub on: CheckSite,
    /// What the check establishes; required for every site but `adapter`, `marker` and
    /// `list`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<CheckKind>,
    /// API paths the site matches (the decorator, the value, the callee, the field read, the
    /// base class, the listed value).
    #[serde(default, alias = "path")]
    pub paths: OneOrMany,
    /// `adapter`, `marker` and decorator `list` sites: the arguments holding what they apply.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apply_args: Vec<ArgRef>,
    /// `list` sites written as a class attribute: the attribute's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute: Option<String>,
    /// `marker` sites: an argument whose non-empty value makes the dependency a role check
    /// (`scopes=[...]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_arg: Option<ArgRef>,
    /// `list` sites: methods of a listed class of the scan that make it an object-level
    /// (ownership) check (`has_object_permission`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// A value that holds the current user. What a method of it answers is about the user, also when it
/// gets another value (`current_user.can("ping", host)`), so it checks no value of a flow.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalRule {
    pub id: String,
    /// API paths of the value (`django.http.HttpRequest.user`).
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Where the model of an object read is named.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ModelRef {
    /// `receiver`: the name the receiver chain starts from (`Invoice` in
    /// `Invoice.objects.get`); `receiver-field`: the receiver's last field name (`invoice` in
    /// `client.invoice.findUnique`); `receiver-call`: the first argument of the call the
    /// receiver chain comes from (`Invoice` in `session.query(Invoice).filter_by(...)`).
    Named(ModelSite),
    /// An argument (`get_object_or_404(Invoice, pk=pk)`).
    Arg(ArgRef),
}

/// A model site named by a word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModelSite {
    Receiver,
    ReceiverField,
    ReceiverCall,
}

/// A call that reads a stored object by a key or a filter.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectReadRule {
    pub id: String,
    /// Callee paths (`django.db.models.Manager.get`).
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// The arguments holding the key or the filter: positions, keywords, `*` (every argument)
    /// or `**` (every keyword argument).
    pub key: Vec<ArgRef>,
    /// A field of the key argument that holds the filter (`where`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_field: Option<String>,
    /// Where the model is named.
    pub model: ModelRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

fn check_method(id: &str, m: &str) -> Result<(), String> {
    if is_http_method(m) {
        Ok(())
    } else {
        Err(format!(
            "`{id}`: `{m}` is not an upper-case HTTP method or ANY"
        ))
    }
}

/// Format checks of a route rule.
pub(crate) fn validate_route(r: &RouteRule) -> Result<(), String> {
    for m in &r.methods {
        check_method(&r.id, m)?;
    }
    for c in &r.class_methods {
        check_method(&r.id, &c.method)?;
        if c.name.is_empty() {
            return Err(format!("`{}`: a class method has no name", r.id));
        }
    }
    for m in r.exports.values() {
        check_method(&r.id, m)?;
    }
    let has_paths = !r.paths.to_vec().is_empty();
    match r.kind {
        RouteKind::Call => {
            if !has_paths {
                return Err(format!("route rule `{}` has no paths", r.id));
            }
            if r.handler.is_empty() && r.handler_from.is_none() {
                return Err(format!(
                    "route rule `{}` names no handler argument (`handler` or `handler_from`)",
                    r.id
                ));
            }
        }
        RouteKind::Decorator => {
            if !has_paths {
                return Err(format!("route rule `{}` has no paths", r.id));
            }
        }
        RouteKind::File => {
            if r.files.is_empty() || r.file_path.is_none() || r.exports.is_empty() {
                return Err(format!(
                    "file route rule `{}` needs `files`, `file_path` and `exports`",
                    r.id
                ));
            }
            if r.file_path.as_ref().is_some_and(|f| f.after.is_empty()) {
                return Err(format!(
                    "file route rule `{}`: `file_path.after` names no directory",
                    r.id
                ));
            }
        }
        RouteKind::Directive => {
            if r.directive.as_deref().is_none_or(str::is_empty) {
                return Err(format!("directive route rule `{}` has no directive", r.id));
            }
        }
    }
    Ok(())
}

/// Format checks of a mount rule.
pub(crate) fn validate_mount(r: &MountRule) -> Result<(), String> {
    if r.paths.to_vec().is_empty() {
        return Err(format!("mount rule `{}` has no paths", r.id));
    }
    if r.mounted.is_empty() && r.mounted_from.is_none() {
        return Err(format!(
            "mount rule `{}` names nothing mounted (`mounted` or `mounted_from`)",
            r.id
        ));
    }
    Ok(())
}

/// Format checks of an owner rule.
pub(crate) fn validate_owner(r: &OwnerRule) -> Result<(), String> {
    if r.paths.to_vec().is_empty() {
        return Err(format!("owner rule `{}` has no paths", r.id));
    }
    if r.prefix_arg.is_none() && r.dependencies_arg.is_none() {
        return Err(format!(
            "owner rule `{}` names neither `prefix_arg` nor `dependencies_arg`",
            r.id
        ));
    }
    Ok(())
}

/// Format checks of a check rule.
pub(crate) fn validate_check(r: &CheckRule) -> Result<(), String> {
    let has_paths = !r.paths.to_vec().is_empty();
    match r.on {
        CheckSite::Adapter | CheckSite::Marker => {
            if !has_paths || r.apply_args.is_empty() {
                return Err(format!(
                    "check rule `{}` needs `paths` and `apply_args`",
                    r.id
                ));
            }
        }
        CheckSite::List => {
            let as_attribute = r.attribute.as_deref().is_some_and(|a| !a.is_empty());
            let as_decorator = has_paths && !r.apply_args.is_empty();
            if !as_attribute && !as_decorator {
                return Err(format!(
                    "list check rule `{}` needs an `attribute`, or `paths` with `apply_args`",
                    r.id
                ));
            }
        }
        _ => {
            if !has_paths {
                return Err(format!("check rule `{}` has no paths", r.id));
            }
            if r.kind.is_none() {
                return Err(format!(
                    "check rule `{}` does not say what it checks (`kind`)",
                    r.id
                ));
            }
        }
    }
    if r.role_arg.is_some() && r.on != CheckSite::Marker {
        return Err(format!(
            "check rule `{}`: only a marker takes a `role_arg`",
            r.id
        ));
    }
    Ok(())
}

/// Format checks of a principal rule.
pub(crate) fn validate_principal(r: &PrincipalRule) -> Result<(), String> {
    if r.paths.to_vec().is_empty() {
        return Err(format!("principal rule `{}` has no paths", r.id));
    }
    Ok(())
}

/// Format checks of an object-read rule.
pub(crate) fn validate_object_read(r: &ObjectReadRule) -> Result<(), String> {
    if r.paths.to_vec().is_empty() {
        return Err(format!("object-read rule `{}` has no paths", r.id));
    }
    if r.key.is_empty() {
        return Err(format!("object-read rule `{}` names no key argument", r.id));
    }
    Ok(())
}
