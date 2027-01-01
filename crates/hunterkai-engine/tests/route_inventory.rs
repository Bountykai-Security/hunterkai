//! The route inventory and the route policy, end to end, over the fixture applications of
//! `tests/fixtures/routes/` (see its README).
//!
//! * Each framework's application has protected and unprotected routes, an object read checked
//!   for ownership and one that is not, an accepted policy that some routes violate, and a
//!   fixed twin (`<app>_fixed/`) that must not violate it.
//! * The inventory is checked in process (the routes, their checks, their object reads and
//!   the Assist pointers), and the policy through the engine binary (trusted and untrusted
//!   scans, a policy outside the tree, a changed, unaccepted or draft policy).
//! * A framework that exists only in a spec pack written in this test must fill the inventory
//!   too: nothing about frameworks is written in the engine's code.
//!
//! The fixtures' acceptance records name the hash of their policy. After a deliberate edit of a
//! fixture policy, accept it again with
//! `HUNTERKAI_ACCEPT_FIXTURE_POLICIES=1 cargo test -p hunterkai-engine --test route_inventory`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::{Path, PathBuf};

use common::{Client, State, Tree, json_scan, scan};
use hunterkai_core::config::ScanConfig;
use hunterkai_core::inventory::{
    CheckBasis, Ownership, PointerKind, PolicyState, Route, RouteCheckKind, RouteInventory,
};
use hunterkai_core::{FileKind, Lang};
use hunterkai_engine::inventory::policy::{Acceptance, acceptance_path, policy_hash};
use hunterkai_engine::inventory::{DeclaredCheck, InventoryBuild, InventoryOptions};
use hunterkai_flow::FlowOptions;
use hunterkai_ir::Module;
use hunterkai_specs::SpecSet;
use serde_json::{Value, json};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixtures() -> PathBuf {
    repo_root().join("tests").join("fixtures").join("routes")
}

/// The fixture applications, each with a fixed twin.
const APPS: [&str; 5] = [
    "django/notes",
    "express/orders",
    "fastapi/projects",
    "flask/invoices",
    "nextjs/workspace",
];

/// Lower every code file of a directory, as the analysis workers would (in process).
fn modules_of(dir: &Path) -> Vec<Module> {
    let config = ScanConfig::default();
    let universe = hunterkai_universe::enumerate(dir, &config).unwrap();
    let mut modules = Vec::new();
    for f in universe
        .files
        .iter()
        .filter(|f| f.is_pending() && f.kind.is_code())
    {
        let bytes = hunterkai_universe::read(f).unwrap();
        let units = hunterkai_parse::parse_file(f.kind, &bytes, config.max_depth).unwrap();
        let module = match f.kind {
            FileKind::Source(Lang::Python) => units
                .first()
                .map(|u| hunterkai_python::lower(u, &bytes, &f.path)),
            _ => Some(hunterkai_javascript::lower(&units, &bytes, &f.path)),
        };
        modules.extend(module);
    }
    modules
}

fn build_with(dir: &Path, specs: &SpecSet, declared: Vec<DeclaredCheck>) -> InventoryBuild {
    let modules = modules_of(dir);
    let options = InventoryOptions {
        declared_checks: declared,
        ..InventoryOptions::default()
    };
    let (_, build) =
        hunterkai_engine::inventory::analyse(&modules, specs, &FlowOptions::default(), &options)
            .expect("the analysis runs");
    build.expect("the inventory is built")
}

fn inventory(app: &str) -> RouteInventory {
    let specs = SpecSet::builtin().unwrap();
    build_with(&fixtures().join(app), &specs, Vec::new()).inventory
}

fn route<'a>(inv: &'a RouteInventory, method: &str, path: &str) -> &'a Route {
    inv.routes
        .iter()
        .find(|r| r.method == method && r.path.as_deref() == Some(path))
        .unwrap_or_else(|| {
            let all: Vec<String> = inv
                .routes
                .iter()
                .map(|r| format!("{} {:?}", r.method, r.path))
                .collect();
            panic!("no route {method} {path}; routes: {all:?}")
        })
}

fn kinds(r: &Route) -> Vec<RouteCheckKind> {
    let mut k: Vec<RouteCheckKind> = r.checks.iter().map(|c| c.kind).collect();
    k.sort();
    k.dedup();
    k
}

fn ownership(r: &Route, model: &str) -> Vec<(bool, Ownership)> {
    r.object_reads
        .iter()
        .filter(|o| o.model == model)
        .map(|o| (o.request_key, o.ownership))
        .collect()
}

fn pointed(inv: &RouteInventory, kind: PointerKind) -> Vec<String> {
    let mut out: Vec<String> = inv
        .pointers
        .iter()
        .filter(|p| p.kind == kind)
        .filter_map(|p| inv.route(&p.route))
        .map(|r| format!("{} {}", r.method, r.path.as_deref().unwrap_or("(action)")))
        .collect();
    out.sort();
    out
}

use RouteCheckKind::{Authentication as Auth, Ownership as Owner, Role};

#[test]
fn flask_routes_carry_their_decorators_hooks_and_reads() {
    let inv = inventory("flask/invoices");
    assert_eq!(inv.frameworks, vec!["python/flask".to_string()]);
    assert_eq!(inv.routes.len(), 10, "{:#?}", inv.routes);
    assert!(inv.unresolved.is_empty(), "{:?}", inv.unresolved);
    assert_eq!(kinds(route(&inv, "GET", "/billing/invoices")), vec![Auth]);
    // Blueprint prefixes are joined; register_blueprint's url_prefix replaces the blueprint's.
    assert_eq!(
        kinds(route(&inv, "GET", "/staff/invoices/<int:invoice_id>")),
        vec![Auth, Role]
    );
    let void = route(&inv, "POST", "/billing/invoices/<int:invoice_id>/void");
    assert!(void.checks.is_empty());
    assert_eq!(
        ownership(void, "Invoice"),
        vec![(true, Ownership::Filtered)]
    );
    assert_eq!(
        ownership(
            route(&inv, "GET", "/billing/invoices/<int:invoice_id>"),
            "Invoice"
        ),
        vec![(true, Ownership::Unchecked)]
    );
    assert_eq!(
        ownership(
            route(&inv, "GET", "/billing/invoices/<int:invoice_id>/pdf"),
            "Invoice"
        ),
        vec![(true, Ownership::Checked)]
    );
    assert!(route(&inv, "GET", "/health").checks.is_empty());
    assert_eq!(
        pointed(&inv, PointerKind::MissingSiblingCheck),
        vec![
            "GET /staff/export".to_string(),
            "POST /billing/invoices/<int:invoice_id>/void".to_string()
        ]
    );
    assert_eq!(
        pointed(&inv, PointerKind::UncheckedObjectRead),
        vec![
            "GET /billing/invoices/<int:invoice_id>".to_string(),
            "GET /staff/invoices/<int:invoice_id>".to_string()
        ]
    );
    // Ranks follow the deviation, and no pointer carries a percentage.
    let ranks: Vec<u32> = inv.pointers.iter().map(|p| p.rank).collect();
    assert_eq!(ranks, (1..=inv.pointers.len() as u32).collect::<Vec<_>>());
    assert!(inv.pointers.iter().all(|p| !p.message.contains('%')));
}

#[test]
fn django_routes_follow_url_configurations_routers_and_permission_classes() {
    let inv = inventory("django/notes");
    assert_eq!(inv.frameworks, vec!["python/django".to_string()]);
    assert_eq!(kinds(route(&inv, "ANY", "/notes/")), vec![Auth]);
    assert!(
        route(&inv, "ANY", "/notes/<int:pk>/delete/")
            .checks
            .is_empty()
    );
    assert_eq!(
        ownership(route(&inv, "ANY", "/notes/<int:pk>/"), "Note"),
        vec![(true, Ownership::Unchecked)]
    );
    assert_eq!(
        ownership(route(&inv, "ANY", "/notes/<int:pk>/rename/"), "Note"),
        vec![(true, Ownership::Filtered)]
    );
    // A class-based view: its mixin authenticates, and its comparison checks ownership.
    let history = route(&inv, "GET", "/notes/<int:pk>/history/");
    assert_eq!(kinds(history), vec![Auth]);
    assert_eq!(ownership(history, "Note"), vec![(true, Ownership::Checked)]);
    assert_eq!(kinds(route(&inv, "ANY", "/reports/")), vec![Role]);
    // A REST framework router mounted through include(router.urls): the viewset's permission
    // classes, one of them an object-level check of the project.
    let viewset = inv
        .routes
        .iter()
        .find(|r| {
            r.path
                .as_deref()
                .is_some_and(|p| p.starts_with("/api/notes"))
        })
        .unwrap();
    assert_eq!(kinds(viewset), vec![Auth, Owner]);
    assert_eq!(
        pointed(&inv, PointerKind::MissingSiblingCheck),
        vec!["ANY /notes/<int:pk>/delete/".to_string()]
    );
    assert_eq!(
        pointed(&inv, PointerKind::UncheckedObjectRead),
        vec!["ANY /notes/<int:pk>/".to_string()]
    );
}

/// A scan may start in the package of the views, whose files import each other with
/// `from . import`.
#[test]
fn django_routes_of_the_scanned_package_itself_are_listed() {
    let tree = Tree::new();
    tree.write(
        "__init__.py",
        "from django.http import JsonResponse\n\n\ndef status(request):\n    return JsonResponse({})\n",
    )
    .write(
        "urls.py",
        "from django.urls import path\n\nfrom . import status, views\n\nurlpatterns = [path(\"status/\", status), path(\"hosts/\", views.hosts)]\n",
    )
    .write(
        "views.py",
        "from django.http import JsonResponse\n\n\ndef hosts(request):\n    return JsonResponse({})\n",
    );
    let inv = build_with(tree.path(), &SpecSet::builtin().unwrap(), Vec::new()).inventory;
    for (path, file) in [("/status/", "__init__.py"), ("/hosts/", "views.py")] {
        let handler = &route(&inv, "ANY", path).handler;
        assert_eq!(handler.location.path, file, "{path}");
    }
    assert!(inv.unresolved.is_empty(), "{:?}", inv.unresolved);
}

/// The checks a project writes itself count as role checks when they ask the signed-in user, or
/// compare a field of that user with a constant, whoever loaded the user or named the role. The
/// others are listed by their name, or as the sign-in check they make as well: section 11 of the
/// design document says so.
#[test]
fn a_role_check_of_the_project_asks_the_signed_in_user() {
    let tree = Tree::new();
    tree.write(
        "checks.py",
        r#"
from functools import wraps

from flask import abort, session
from flask_login import current_user

from store import find_user


def holds(role):
    def outer(view):
        @wraps(view)
        def inner(*args, **kwargs):
            if not current_user.has_role(role):
                abort(403)
            return view(*args, **kwargs)

        return inner

    return outer


def is_exactly(role):
    def outer(view):
        @wraps(view)
        def inner(*args, **kwargs):
            if current_user.role != role:
                abort(403)
            return view(*args, **kwargs)

        return inner

    return outer


def admin_required(view):
    @wraps(view)
    def inner(*args, **kwargs):
        user = find_user(session["id"])
        if user.role != "admin":
            abort(403)
        return view(*args, **kwargs)

    return inner
"#,
    )
    .write("store.py", "def find_user(ident):\n    return None\n")
    .write(
        "app.py",
        r#"
from flask import Flask

from checks import admin_required, holds, is_exactly

app = Flask(__name__)


@app.get("/tools")
@holds("admin")
def tools():
    return "ok"


@app.get("/desks")
@is_exactly("admin")
def desks():
    return "ok"


@app.get("/keys")
@admin_required
def keys():
    return "ok"
"#,
    )
    .write(
        "server.js",
        r#"
const express = require("express");
const { User } = require("./users");

const app = express();

async function loadsAndAsks(req, res, next) {
  req.user = await User.findById(req.session.userId);
  if (req.user.role !== "admin") return res.sendStatus(403);
  next();
}

const isExactly = (role) => (req, res, next) => {
  if (!req.user || req.user.role !== role) return res.sendStatus(403);
  next();
};

async function requireAdmin(req, res, next) {
  const user = await User.findById(req.session.userId);
  if (user.role !== "admin") return res.sendStatus(403);
  next();
}

app.get("/rooms", loadsAndAsks, (req, res) => res.send("ok"));
app.get("/lamps", isExactly("admin"), (req, res) => res.send("ok"));
app.get("/locks", requireAdmin, (req, res) => res.send("ok"));
"#,
    )
    .write(
        "users.js",
        "const mongoose = require(\"mongoose\");\n\nexports.User = mongoose.model(\"User\", new mongoose.Schema({ role: String }));\n",
    );
    let inv = build_with(tree.path(), &SpecSet::builtin().unwrap(), Vec::new()).inventory;
    for (path, expected) in [
        ("/tools", Role),
        ("/desks", RouteCheckKind::Unclassified),
        ("/keys", RouteCheckKind::Unclassified),
        ("/rooms", Role),
        ("/lamps", Auth),
        ("/locks", RouteCheckKind::Unclassified),
    ] {
        assert_eq!(kinds(route(&inv, "GET", path)), vec![expected], "{path}");
    }
}

#[test]
fn fastapi_routes_carry_router_and_parameter_dependencies() {
    let inv = inventory("fastapi/projects");
    assert_eq!(inv.frameworks, vec!["python/fastapi".to_string()]);
    // include_router's prefix and dependencies apply to every route of the router.
    assert_eq!(
        kinds(route(&inv, "GET", "/admin/projects")),
        vec![Auth, Role]
    );
    assert_eq!(
        kinds(route(&inv, "GET", "/projects/{project_id}")),
        vec![Auth]
    );
    assert!(
        route(&inv, "DELETE", "/projects/{project_id}")
            .checks
            .is_empty()
    );
    assert!(route(&inv, "GET", "/health").checks.is_empty());
    assert_eq!(
        ownership(route(&inv, "PUT", "/projects/{project_id}"), "Project"),
        vec![(true, Ownership::Checked)]
    );
    assert_eq!(
        ownership(route(&inv, "GET", "/projects/{project_id}"), "Project"),
        vec![(true, Ownership::Unchecked)]
    );
    assert_eq!(
        ownership(route(&inv, "GET", "/projects/"), "Project"),
        vec![(false, Ownership::Filtered)]
    );
    assert_eq!(
        pointed(&inv, PointerKind::MissingSiblingCheck),
        vec!["DELETE /projects/{project_id}".to_string()]
    );
}

/// Functions and objects a garden application attaches to its routes. `signed_in` reads a
/// security scheme; the others are code of the project no row knows.
const GATES: &str = r#"
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPBearer

bearer = HTTPBearer()


def signed_in(token=Depends(bearer)):
    return token.credentials


def count_visit(request: Request):
    request.app.state.visits += 1


def gardener_of(plots):
    def allowed(plot_id: int, member=Depends(signed_in)):
        if plot_id not in plots:
            raise HTTPException(status_code=403)

    return allowed


def badge_of(desks):
    async def shown(request: Request):
        if request.headers.get("x-badge") not in desks:
            raise HTTPException(status_code=403)

    return shown


def night_watch():
    return count_visit


def shift(name):
    if name == "night":
        return night_watch()
    return signed_in


class Quota:
    def __init__(self, limit):
        self.limit = limit

    def __call__(self, request: Request):
        if request.app.state.visits > self.limit:
            raise HTTPException(status_code=429)


class Members:
    def __init__(self, level):
        self.level = level

    def __call__(self, member=Depends(signed_in)):
        return member


office_badge = badge_of(["office"])
common = [Depends(count_visit)]
"#;

/// The routes of the garden application; `<DEPS name>` stands for a list of dependencies.
const GARDEN: &str = r#"
from fastapi import APIRouter, Depends, FastAPI
from fastapi_limiter.depends import RateLimiter

from app import gates
from app.gates import Members, Quota, badge_of, common, count_visit, gardener_of, night_watch, office_badge, shift

app = FastAPI(<DEPS app>)
plots = APIRouter(prefix="/plots")
tools = APIRouter(prefix="/tools", <DEPS router>)
seeds = APIRouter()


def paging(page: int = 1):
    return page * 20


@plots.get("/", <DEPS none>)
def list_plots(first=Depends(paging)):
    return []


@plots.get("/{plot_id}", <DEPS function>)
def read_plot(plot_id: int):
    return {}


@plots.put("/{plot_id}", <DEPS factory>)
def rename_plot(plot_id: int):
    return {}


@plots.delete("/{plot_id}", <DEPS unknown factory>)
def remove_plot(plot_id: int):
    return {}


@plots.post("/", <DEPS named>)
def add_plot():
    return {}


@plots.post("/{plot_id}/water", <DEPS library>)
def water_plot(plot_id: int):
    return {}


@plots.post("/{plot_id}/share", <DEPS through calls>)
def share_plot(plot_id: int):
    return {}


@tools.get("/")
def list_tools():
    return []


@seeds.get("/seeds")
def list_seeds():
    return []


app.include_router(plots)
app.include_router(tools)
app.include_router(seeds, <DEPS mount>)


def shed(guards):
    router = APIRouter(dependencies=guards)

    @router.get("/shed")
    def open_shed():
        return {}

    return router
"#;

/// The inventory of the garden application with these lists of dependencies, by their names in
/// [`GARDEN`]; a list that is not named is left out.
fn garden(lists: &[(&str, &str)]) -> RouteInventory {
    garden_with_policy(lists, Vec::new())
}

/// [`garden`], with the checks an accepted policy declares.
fn garden_with_policy(lists: &[(&str, &str)], declared: Vec<DeclaredCheck>) -> RouteInventory {
    let mut routes = GARDEN.to_string();
    while let Some(at) = routes.find("<DEPS ") {
        let end = at + routes[at..].find('>').unwrap();
        let name = routes[at + "<DEPS ".len()..end].to_string();
        let list = lists.iter().find(|(n, _)| *n == name);
        let text = list.map_or(String::new(), |(_, l)| format!("dependencies={l}"));
        routes.replace_range(at..=end, &text);
    }
    let tree = Tree::new();
    tree.write("app/__init__.py", "")
        .write("app/gates.py", GATES)
        .write("app/main.py", &routes);
    build_with(tree.path(), &SpecSet::builtin().unwrap(), declared).inventory
}

/// The checks of a route: their kinds, how they reach it and their names.
fn checks_of(inv: &RouteInventory, method: &str, path: &str) -> Vec<String> {
    route(inv, method, path)
        .checks
        .iter()
        .map(|c| format!("{} {} {}", c.kind.id(), c.via.id(), c.name))
        .collect()
}

#[test]
fn dependencies_declared_for_a_route_are_listed_by_name() {
    let inv = garden(&[
        ("function", "[Depends(count_visit)]"),
        ("factory", "[Depends(gardener_of([3, 4]))]"),
        ("unknown factory", "[Depends(badge_of([\"office\"]))]"),
        ("named", "[Depends(office_badge), Depends(gates.signed_in)]"),
        ("library", "[Depends(RateLimiter(times=2, seconds=5))]"),
        ("through calls", "[Depends(shift(\"night\"))]"),
        ("router", "[Depends(Quota(5)), Depends(Members(\"full\"))]"),
        ("mount", "common + [Depends(night_watch())]"),
    ]);
    let checks = |method: &str, path: &str| checks_of(&inv, method, path);
    assert_eq!(
        checks("GET", "/plots/{plot_id}"),
        ["unclassified dependency app.gates.count_visit"]
    );
    // What a call returns says what the dependency does; the function that is called names it.
    assert_eq!(
        checks("PUT", "/plots/{plot_id}"),
        ["authentication dependency app.gates.gardener_of"]
    );
    assert_eq!(
        checks("DELETE", "/plots/{plot_id}"),
        ["unclassified dependency app.gates.badge_of"]
    );
    assert_eq!(
        checks("POST", "/plots/"),
        [
            "authentication dependency app.gates.signed_in",
            "unclassified dependency app.gates.badge_of",
        ]
    );
    assert_eq!(
        checks("POST", "/plots/{plot_id}/water"),
        ["unclassified dependency fastapi_limiter.depends.RateLimiter()"]
    );
    assert_eq!(
        checks("POST", "/plots/{plot_id}/share"),
        ["authentication dependency app.gates.shift"]
    );
    // An object is called through its class.
    assert_eq!(
        checks("GET", "/tools/"),
        [
            "authentication dependency app.gates.Members",
            "unclassified dependency app.gates.Quota",
        ]
    );
    assert_eq!(
        checks("GET", "/seeds"),
        [
            "unclassified dependency app.gates.count_visit",
            "unclassified dependency app.gates.night_watch",
        ]
    );
    // A list the scan cannot read is one dependency, named as the code names it.
    assert_eq!(checks("GET", "/shed"), ["unclassified dependency guards"]);
    // A parameter's dependency supplies a value: one that is no known check is not listed.
    assert!(checks("GET", "/plots/").is_empty());
}

#[test]
fn a_policy_declares_a_dependency_by_the_name_the_inventory_lists() {
    let lists = [
        ("function", "[Depends(Quota(5))]"),
        ("unknown factory", "[Depends(badge_of([\"office\"]))]"),
        ("library", "[Depends(RateLimiter(times=2, seconds=5))]"),
    ];
    let declare = |function: &str, kind| DeclaredCheck {
        function: function.into(),
        kind,
    };
    let inv = garden_with_policy(
        &lists,
        vec![
            declare("app.gates.Quota", Role),
            declare("app.gates.badge_of", Auth),
            declare("fastapi_limiter.*", Auth),
        ],
    );
    for (method, path, check) in [
        ("GET", "/plots/{plot_id}", "role dependency app.gates.Quota"),
        (
            "DELETE",
            "/plots/{plot_id}",
            "authentication dependency app.gates.badge_of",
        ),
        (
            "POST",
            "/plots/{plot_id}/water",
            "authentication dependency fastapi_limiter.depends.RateLimiter()",
        ),
    ] {
        assert_eq!(checks_of(&inv, method, path), [check]);
        assert_eq!(
            route(&inv, method, path).checks[0].basis,
            CheckBasis::Policy
        );
    }
}

#[test]
fn a_policy_declares_a_permission_class_by_its_name() {
    let tree = Tree::new();
    tree.write("sheds/__init__.py", "")
        .write(
            "sheds/permissions.py",
            r#"
from rest_framework.permissions import BasePermission


class HoldsKey(BasePermission):
    def has_permission(self, request, view):
        return request.headers.get("x-shed-key") in view.keys
"#,
        )
        .write(
            "sheds/views.py",
            r#"
from rest_framework.response import Response
from rest_framework.views import APIView

from sheds.permissions import HoldsKey


class ShedList(APIView):
    permission_classes = [HoldsKey]

    def get(self, request):
        return Response([])
"#,
        )
        .write(
            "sheds/urls.py",
            r#"
from django.urls import path

from sheds.views import ShedList

urlpatterns = [path("sheds/", ShedList.as_view())]
"#,
        );
    let specs = SpecSet::builtin().unwrap();
    let listed = |declared| {
        let inv = build_with(tree.path(), &specs, declared).inventory;
        checks_of(&inv, "GET", "/sheds/")
    };
    assert_eq!(
        listed(Vec::new()),
        ["unclassified listed sheds.permissions.HoldsKey"]
    );
    let holds_key = DeclaredCheck {
        function: "sheds.permissions.HoldsKey".into(),
        kind: Role,
    };
    assert_eq!(
        listed(vec![holds_key]),
        ["role listed sheds.permissions.HoldsKey"]
    );
}

#[test]
fn routes_without_declared_dependencies_show_none() {
    let inv = garden(&[("none", "[]"), ("router", "None")]);
    let open: Vec<&Route> = inv
        .routes
        .iter()
        .filter(|r| r.path.as_deref() != Some("/shed"))
        .collect();
    assert_eq!(open.len(), 9, "{:#?}", inv.routes);
    for r in open {
        assert!(r.checks.is_empty(), "{r:#?}");
    }
}

#[test]
fn an_application_s_dependencies_run_before_every_route() {
    let inv = garden(&[
        ("app", "[Depends(count_visit)]"),
        ("mount", "[Depends(gates.signed_in)]"),
    ]);
    assert_eq!(
        checks_of(&inv, "GET", "/tools/"),
        ["unclassified dependency app.gates.count_visit"]
    );
    assert_eq!(
        checks_of(&inv, "GET", "/seeds"),
        [
            "authentication dependency app.gates.signed_in",
            "unclassified dependency app.gates.count_visit",
        ]
    );
}

#[test]
fn a_parameter_s_dependency_made_by_a_call_is_what_the_call_returns() {
    let tree = Tree::new();
    tree.write("app/__init__.py", "")
        .write("app/gates.py", GATES)
        .write(
            "app/main.py",
            r#"
from typing import Annotated

from fastapi import Depends, FastAPI

from app.gates import badge_of, gardener_of

app = FastAPI()


@app.get("/beds")
def list_beds(member=Depends(gardener_of([3, 4]))):
    return []


@app.get("/paths")
def list_paths(member: Annotated[dict, Depends(gardener_of([3, 4]))]):
    return []


@app.get("/desks")
def list_desks(badge: Annotated[str, Depends(badge_of(["office"]))], other=Depends(badge_of([]))):
    return []
"#,
        );
    let inv = build_with(tree.path(), &SpecSet::builtin().unwrap(), Vec::new()).inventory;
    for path in ["/beds", "/paths"] {
        assert_eq!(
            checks_of(&inv, "GET", path),
            ["authentication dependency app.gates.gardener_of"]
        );
    }
    // A parameter supplies a value: what is no known check is not listed as one.
    assert!(checks_of(&inv, "GET", "/desks").is_empty());
}

#[test]
fn a_name_bound_to_several_dependencies_lists_each() {
    let gates = format!(
        "{GATES}\n\nif os.environ.get(\"GARDEN_OPEN\"):\n    gate = count_visit\nelse:\n    \
         gate = signed_in\n"
    );
    let tree = Tree::new();
    tree.write("app/__init__.py", "")
        .write("app/gates.py", &format!("import os\n{gates}"))
        .write(
            "app/main.py",
            "from fastapi import Depends, FastAPI\n\nfrom app.gates import gate\n\napp = \
             FastAPI()\n\n\n@app.get(\"/beds\", dependencies=[Depends(gate)])\ndef \
             list_beds():\n    return []\n",
        );
    let inv = build_with(tree.path(), &SpecSet::builtin().unwrap(), Vec::new()).inventory;
    assert_eq!(
        checks_of(&inv, "GET", "/beds"),
        [
            "authentication dependency app.gates.signed_in",
            "unclassified dependency app.gates.count_visit",
        ]
    );
}

#[test]
fn dependencies_that_calls_add_to_a_list_are_listed() {
    let tree = Tree::new();
    tree.write("app/__init__.py", "")
        .write("app/gates.py", GATES)
        .write("app/shared.py", "mounted = []\n")
        .write(
            "app/extra.py",
            "from fastapi import Depends\n\nfrom app.gates import night_watch\nfrom app.shared \
             import mounted\n\nmounted.insert(0, Depends(night_watch()))\n",
        )
        .write(
            "app/main.py",
            r#"
import os

from fastapi import APIRouter, Depends, FastAPI

from app.gates import count_visit, signed_in
from app.shared import mounted

everywhere = []
if os.environ.get("SIGN_IN"):
    everywhere.append(Depends(signed_in))

app = FastAPI(dependencies=everywhere)
beds = APIRouter()
paths = APIRouter()

some = [Depends(count_visit)]
some.extend([Depends(signed_in)])


def protect(gate):
    held.append(Depends(gate))


held = []
protect(count_visit)
late = []


@beds.get("/beds", dependencies=some)
def list_beds():
    return []


@beds.get("/desks", dependencies=held)
def list_desks():
    return []


@beds.get("/late", dependencies=late)
def list_late():
    return []


late.append(Depends(count_visit))
app.include_router(paths, prefix="/paths", dependencies=mounted)
app.include_router(beds)


@paths.get("/")
def list_paths():
    return []
"#,
        );
    let inv = build_with(tree.path(), &SpecSet::builtin().unwrap(), Vec::new()).inventory;
    let signed_in = "authentication dependency app.gates.signed_in";
    let count_visit = "unclassified dependency app.gates.count_visit";
    // The application's own list, filled where the settings ask for it.
    for (path, own) in [
        ("/beds", Some(count_visit)),
        ("/desks", Some(count_visit)),
        // The route has read its list before the call adds to it.
        ("/late", None),
        (
            "/paths/",
            Some("unclassified dependency app.gates.night_watch"),
        ),
    ] {
        let want: Vec<&str> = [Some(signed_in), own].into_iter().flatten().collect();
        assert_eq!(checks_of(&inv, "GET", path), want, "{path}");
    }
}

#[test]
fn dependencies_passed_as_keywords_from_a_dict_are_listed() {
    let tree = Tree::new();
    tree.write("app/__init__.py", "")
        .write("app/gates.py", GATES)
        .write(
            "app/main.py",
            r#"
from fastapi import APIRouter, Depends, FastAPI

from app.gates import count_visit, signed_in

OPTIONS = {"prefix": "/tools", "dependencies": [Depends(signed_in)]}


def make_router():
    router = APIRouter(**OPTIONS)

    @router.get("/", **{"dependencies": [Depends(count_visit)]})
    def list_tools():
        return []

    return router


app = FastAPI()
app.include_router(make_router())
"#,
        );
    let inv = build_with(tree.path(), &SpecSet::builtin().unwrap(), Vec::new()).inventory;
    assert_eq!(
        checks_of(&inv, "GET", "/tools/"),
        [
            "authentication dependency app.gates.signed_in",
            "unclassified dependency app.gates.count_visit",
        ]
    );
}

#[test]
fn a_route_with_very_many_dependencies_lists_a_bounded_number() {
    // Every route of the application runs each of its dependencies: listed whole, 200 routes
    // with 2,000 dependencies each would be 400,000 checks.
    const ROUTES: usize = 200;
    const GATES_BEFORE: usize = 2_000;
    let mut code = String::from(
        "from fastapi import Depends, FastAPI\nfrom fastapi.security import HTTPBearer\n\n",
    );
    for i in 0..GATES_BEFORE {
        code.push_str(&format!("\n\ndef gate_{i}():\n    return {i}\n"));
    }
    code.push_str("\n\napp = FastAPI(dependencies=[\n");
    for i in 0..GATES_BEFORE {
        code.push_str(&format!("    Depends(gate_{i}),\n"));
    }
    code.push_str("    Depends(HTTPBearer()),\n])\n");
    for i in 0..ROUTES {
        code.push_str(&format!(
            "\n\n@app.get(\"/r{i}\")\ndef read_{i}():\n    return {i}\n"
        ));
    }
    let tree = Tree::new();
    tree.write("app.py", &code);
    let build = build_with(tree.path(), &SpecSet::builtin().unwrap(), Vec::new());
    assert_eq!(build.inventory.routes.len(), ROUTES);
    for r in &build.inventory.routes {
        assert_eq!(r.checks.len(), 256, "{}", r.id);
        // What the route is known to check is not among what is left out.
        assert!(r.has_check(Auth));
    }
    let left_out = build
        .capped
        .iter()
        .find(|(bound, _)| bound == "max_checks_per_route");
    assert_eq!(
        left_out.map(|(_, n)| *n),
        Some((ROUTES * (GATES_BEFORE + 1 - 256)) as u64),
        "{:?}",
        build.capped
    );
}

#[test]
fn express_routes_carry_middleware_in_registration_order() {
    let inv = inventory("express/orders");
    assert_eq!(inv.frameworks, vec!["js/express".to_string()]);
    let admin = route(&inv, "GET", "/admin/orders/:id");
    assert_eq!(kinds(admin), vec![Auth, Role]);
    assert_eq!(kinds(route(&inv, "GET", "/orders/:id")), vec![Auth]);
    assert!(route(&inv, "DELETE", "/orders/:id").checks.is_empty());
    assert!(route(&inv, "GET", "/health").checks.is_empty());
    assert_eq!(
        ownership(route(&inv, "GET", "/orders/:id"), "Order"),
        vec![(true, Ownership::Unchecked)]
    );
    assert_eq!(
        ownership(route(&inv, "GET", "/orders/:id/receipt"), "Order"),
        vec![(true, Ownership::Checked)]
    );
    assert_eq!(
        ownership(route(&inv, "DELETE", "/orders/:id"), "Order"),
        vec![(true, Ownership::Filtered)]
    );
    assert_eq!(
        pointed(&inv, PointerKind::MissingSiblingCheck),
        vec!["DELETE /orders/:id".to_string()]
    );
}

#[test]
fn nextjs_route_handlers_api_routes_and_server_actions_are_endpoints() {
    let inv = inventory("nextjs/workspace");
    assert_eq!(inv.frameworks, vec!["js/nextjs".to_string()]);
    assert_eq!(inv.routes.len(), 7, "{:#?}", inv.routes);
    route(&inv, "GET", "/api/projects");
    route(&inv, "POST", "/api/projects");
    route(&inv, "DELETE", "/api/projects/[id]");
    route(&inv, "ANY", "/api/health");
    let actions: Vec<&Route> = inv.routes.iter().filter(|r| r.action).collect();
    assert_eq!(actions.len(), 2);
    assert!(
        actions
            .iter()
            .all(|r| r.method == "POST" && r.path.is_none())
    );
    assert_eq!(
        ownership(route(&inv, "GET", "/api/projects/[id]"), "project"),
        vec![(true, Ownership::Unchecked)]
    );
    // Without the policy, the project's own sign-in helper is a function like any other: the
    // inventory finds no check, and says so instead of guessing.
    assert!(inv.routes.iter().all(|r| !r.has_check(Auth)));
    // With the helper declared (as the accepted policy does), each route that calls it
    // carries it, and the user it returns is the current user.
    let specs = SpecSet::builtin().unwrap();
    let declared = build_with(
        &fixtures().join("nextjs/workspace"),
        &specs,
        vec![DeclaredCheck {
            function: "lib/auth:requireUser".into(),
            kind: Auth,
        }],
    )
    .inventory;
    assert!(route(&declared, "GET", "/api/projects").has_check(Auth));
    assert!(!route(&declared, "ANY", "/api/health").has_check(Auth));
    let rename = declared
        .routes
        .iter()
        .find(|r| r.handler.name.ends_with(":renameProject"))
        .unwrap();
    assert!(rename.has_check(Auth));
    assert!(
        rename
            .object_reads
            .iter()
            .filter(|o| o.model == "project" && o.request_key)
            .all(|o| o.ownership == Ownership::Filtered),
        "{:#?}",
        rename.object_reads
    );
}

/// A framework that exists only in this test's spec pack.
const MADE_UP_PACK: &str = r#"
pack: test/quillweb
family: python
version: 1
description: A framework that exists only in this test.
models: [quillweb]
detect: [quillweb]
routes:
  - id: py.quillweb.expose
    kind: decorator
    paths: ["quillweb.App().expose", "quillweb.Section().expose"]
    path_arg: 0
    method_arg: verbs
    methods: [GET]
    request_params: {from: 0}
  - id: py.quillweb.bind
    paths: ["quillweb.App().bind"]
    path_arg: 0
    handler: [1, target]
    method_from_name: false
    methods: [POST]
    request_params: {from: 0}
route_mounts:
  - id: py.quillweb.attach
    paths: ["quillweb.App().attach"]
    mounted: [1, section]
    prefix_arg: 0
route_owners:
  - id: py.quillweb.section
    paths: [quillweb.Section]
    prefix_arg: base
checks:
  - id: py.quillweb.signed-in
    on: decorator
    kind: authentication
    paths: [quillweb.guards.signed_in]
  - id: py.quillweb.clerk
    on: decorator
    kind: role
    paths: ["quillweb.guards.clerk_only"]
principals:
  - id: py.quillweb.visitor
    paths: [quillweb.visitor]
object_reads:
  - id: py.quillweb.lookup
    paths: [quillweb.lookup]
    key: [1, key]
    model: 0
"#;

fn made_up_specs() -> SpecSet {
    let mut packs: Vec<_> = SpecSet::builtin().unwrap().packs().to_vec();
    packs.push(hunterkai_specs::parse_pack("quillweb.yaml", MADE_UP_PACK).unwrap());
    SpecSet::new(packs).unwrap()
}

#[test]
fn a_framework_known_only_from_a_test_pack_fills_the_inventory() {
    let dir = fixtures().join("quillweb/library");
    // The shipped packs know nothing about it.
    let plain = build_with(&dir, &SpecSet::builtin().unwrap(), Vec::new()).inventory;
    assert!(plain.routes.is_empty());
    let inv = build_with(&dir, &made_up_specs(), Vec::new()).inventory;
    assert_eq!(inv.frameworks, vec!["test/quillweb".to_string()]);
    assert_eq!(kinds(route(&inv, "GET", "/books")), vec![Auth]);
    let one = route(&inv, "GET", "/books/<key>");
    assert_eq!(kinds(one), vec![Auth]);
    assert_eq!(ownership(one, "Book"), vec![(true, Ownership::Unchecked)]);
    let mine = route(&inv, "GET", "/books/<key>/notes");
    assert_eq!(ownership(mine, "Note"), vec![(true, Ownership::Filtered)]);
    // A route bound with a call, and one mounted under a section's own prefix.
    assert!(route(&inv, "POST", "/books/<key>/return").checks.is_empty());
    assert_eq!(kinds(route(&inv, "GET", "/desk/loans")), vec![Auth, Role]);
    assert_eq!(
        pointed(&inv, PointerKind::MissingSiblingCheck),
        vec!["POST /books/<key>/return".to_string()]
    );
    assert_eq!(
        pointed(&inv, PointerKind::UncheckedObjectRead),
        vec!["GET /books/<key>".to_string()]
    );
}

/// Write the acceptance record of a fixture policy (record mode), or check it.
fn check_acceptance(dir: &Path, record: bool) -> Result<(), String> {
    let policy = dir.join(".hunterkai").join("policy.yaml");
    let bytes = std::fs::read(&policy).map_err(|e| format!("{}: {e}", policy.display()))?;
    let hash = policy_hash(&bytes);
    let record_path = acceptance_path(&policy);
    if record {
        let a = Acceptance {
            version: 1,
            policy_hash: hash,
            accepted_by: "fixture reviewer".into(),
            accepted_at: "2026-11-29T00:00:00Z".into(),
        };
        let mut text = serde_json::to_string_pretty(&a).unwrap();
        text.push('\n');
        std::fs::write(&record_path, text).unwrap();
        return Ok(());
    }
    let a: Acceptance = serde_json::from_slice(
        &std::fs::read(&record_path).map_err(|e| format!("{}: {e}", record_path.display()))?,
    )
    .map_err(|e| e.to_string())?;
    if a.policy_hash != hash {
        return Err(format!(
            "{}: the acceptance record names {}, the policy's hash is {hash}; accept it again \
             with HUNTERKAI_ACCEPT_FIXTURE_POLICIES=1",
            dir.display(),
            a.policy_hash
        ));
    }
    Ok(())
}

#[test]
fn fixture_policies_are_accepted() {
    let record = std::env::var_os("HUNTERKAI_ACCEPT_FIXTURE_POLICIES").is_some();
    let mut problems = Vec::new();
    for app in APPS {
        for dir in [app.to_string(), format!("{app}_fixed")] {
            if let Err(e) = check_acceptance(&fixtures().join(&dir), record) {
                problems.push(e);
            }
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

/// The policy findings of a JSON report: (rule id, path, line), sorted.
fn policy_findings(report: &Value) -> Vec<(String, String, u64)> {
    let mut out: Vec<(String, String, u64)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["claim_type"] == "policy")
        .map(|f| {
            assert_eq!(f["tier"], "plausible", "{f}");
            assert_eq!(f["blocking_cause"], "policy-pilot", "{f}");
            assert_eq!(f["precision"], "unmeasured");
            (
                f["rule_id"].as_str().unwrap().to_string(),
                f["location"]["path"].as_str().unwrap().to_string(),
                f["location"]["span"]["start_line"].as_u64().unwrap(),
            )
        })
        .collect();
    out.sort();
    out
}

fn rows(expected: &[(&str, &str, u64)]) -> Vec<(String, String, u64)> {
    let mut v: Vec<(String, String, u64)> = expected
        .iter()
        .map(|(r, p, l)| ((*r).to_string(), (*p).to_string(), *l))
        .collect();
    v.sort();
    v
}

const AUTH: &str = "policy.missing-authentication";
const ROLE: &str = "policy.missing-role-check";
const OWNER: &str = "policy.missing-ownership-check";

/// The policy findings each application must give in a trusted scan; its fixed twin gives none.
fn expected_violations(app: &str) -> Vec<(String, String, u64)> {
    match app {
        "flask/invoices" => rows(&[
            (AUTH, "billing/views.py", 32),
            (ROLE, "staff/views.py", 32),
            (OWNER, "billing/views.py", 19),
        ]),
        "django/notes" => rows(&[(AUTH, "notes/urls.py", 9), (OWNER, "notes/views.py", 19)]),
        "fastapi/projects" => rows(&[
            (AUTH, "app/routers/projects.py", 33),
            (OWNER, "app/routers/projects.py", 35),
            (OWNER, "app/routers/projects.py", 17),
        ]),
        "express/orders" => rows(&[
            (AUTH, "routes/orders.js", 27),
            (OWNER, "routes/orders.js", 15),
        ]),
        "nextjs/workspace" => rows(&[
            (AUTH, "app/actions.ts", 15),
            (OWNER, "app/actions.ts", 16),
            (OWNER, "app/api/projects/[id]/route.ts", 6),
        ]),
        other => panic!("no expectations for {other}"),
    }
}

#[test]
fn accepted_policies_turn_violations_into_plausible_findings_and_twins_stay_clean() {
    let state = State::new();
    for app in APPS {
        let (report, scan_id) = json_scan(&fixtures().join(app), &state, &["--trusted"]);
        assert_eq!(policy_findings(&report), expected_violations(app), "{app}");
        let inv: RouteInventory = serde_json::from_slice(
            &std::fs::read(state.run(&scan_id).join("inventory.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(inv.policy.state, PolicyState::Accepted, "{app}");
        assert_eq!(
            inv.policy.violations as usize,
            expected_violations(app).len()
        );
        let config = report["ledger"]["config"].as_array().unwrap();
        for file in [
            ".hunterkai/policy.yaml",
            ".hunterkai/policy-acceptance.json",
        ] {
            assert!(
                config
                    .iter()
                    .any(|r| r["path"] == file && r["state"] == "honoured"),
                "{app}: {config:?}"
            );
        }
        let twin = format!("{app}_fixed");
        let (fixed, _) = json_scan(&fixtures().join(&twin), &state, &["--trusted"]);
        assert_eq!(policy_findings(&fixed), Vec::new(), "{twin}");
    }
}

#[test]
fn untrusted_scans_read_no_in_tree_policy() {
    let state = State::new();
    let (report, scan_id) = json_scan(&fixtures().join("flask/invoices"), &state, &[]);
    assert!(policy_findings(&report).is_empty());
    let config = report["ledger"]["config"].as_array().unwrap();
    assert!(
        config
            .iter()
            .any(|r| r["path"] == ".hunterkai/policy.yaml" && r["state"] == "ignored-untrusted"),
        "{config:?}"
    );
    let inv: RouteInventory =
        serde_json::from_slice(&std::fs::read(state.run(&scan_id).join("inventory.json")).unwrap())
            .unwrap();
    assert_eq!(inv.policy.state, PolicyState::IgnoredUntrusted);
    // The inventory and its pointers are there all the same.
    assert_eq!(inv.routes.len(), 10);
    assert!(!inv.pointers.is_empty());
}

/// Copy a fixture application into a temporary tree.
fn copy_app(app: &str) -> Tree {
    let tree = Tree::new();
    let base = fixtures().join(app);
    let mut stack = vec![base.clone()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let e = e.unwrap();
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let rel = p
                    .strip_prefix(&base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                tree.write_bytes(&rel, &std::fs::read(&p).unwrap());
            }
        }
    }
    tree
}

#[test]
fn a_policy_outside_the_tree_counts_in_untrusted_scans() {
    let state = State::new();
    let tree = copy_app("express/orders");
    let outside = Tree::new();
    outside.write("orders/policy.yaml", &tree.read(".hunterkai/policy.yaml"));
    outside.write(
        "orders/policy-acceptance.json",
        &tree.read(".hunterkai/policy-acceptance.json"),
    );
    let file = outside.path().join("orders/policy.yaml");
    let (report, scan_id) = json_scan(tree.path(), &state, &["--policy", file.to_str().unwrap()]);
    assert_eq!(
        policy_findings(&report),
        expected_violations("express/orders")
    );
    let inv: RouteInventory =
        serde_json::from_slice(&std::fs::read(state.run(&scan_id).join("inventory.json")).unwrap())
            .unwrap();
    assert_eq!(inv.policy.state, PolicyState::Accepted);
    assert_eq!(
        inv.policy.source.as_deref(),
        Some("configuration outside the tree")
    );
    // The user's own path stays out of the run's records.
    let stored = std::fs::read_to_string(state.run(&scan_id).join("inventory.json")).unwrap();
    assert!(!stored.contains(outside.path().to_str().unwrap()));
}

#[test]
fn a_scan_with_a_policy_outside_the_tree_verifies_only_with_that_policy() {
    let state = State::new();
    let tree = copy_app("express/orders");
    let outside = Tree::new();
    outside.write("orders/policy.yaml", &tree.read(".hunterkai/policy.yaml"));
    outside.write(
        "orders/policy-acceptance.json",
        &tree.read(".hunterkai/policy-acceptance.json"),
    );
    let file = outside.path().join("orders/policy.yaml");
    let (report, scan_id) = json_scan(tree.path(), &state, &["--policy", file.to_str().unwrap()]);
    assert!(!policy_findings(&report).is_empty());
    let verify = |extra: &[&str]| {
        std::process::Command::new(common::engine())
            .args(["verify", scan_id.as_str(), "--path"])
            .arg(tree.path())
            .args(extra)
            .env("HUNTERKAI_STATE_DIR", state.path())
            .output()
            .unwrap()
    };
    let with = verify(&["--policy", file.to_str().unwrap()]);
    assert_eq!(
        with.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&with.stdout)
    );
    // Without it, the re-derivation says which input it lacked, and its policy findings differ.
    let without = verify(&[]);
    assert_eq!(without.status.code(), Some(1));
    let text = String::from_utf8_lossy(&without.stdout);
    assert!(text.contains("policy_file"), "{text}");
    // The bundle records that the scan read such a policy, never the user's own path.
    let bundle = std::fs::read_to_string(state.run(&scan_id).join("verify.json")).unwrap();
    let raw = outside.path().to_str().unwrap();
    let escaped = serde_json::to_string(raw).unwrap();
    assert!(!bundle.contains(raw) && !bundle.contains(escaped.trim_matches('"')));
    assert!(bundle.contains("\"outside_policy\":true"), "{bundle}");
}

#[test]
fn a_changed_unaccepted_or_draft_policy_counts_for_nothing() {
    let state = State::new();
    let tree = copy_app("flask/invoices");
    let original = tree.read(".hunterkai/policy.yaml");
    // Changed after it was accepted.
    tree.write(
        ".hunterkai/policy.yaml",
        &original.replace("require: role", "require: authentication"),
    );
    let (report, scan_id) = json_scan(tree.path(), &state, &["--trusted"]);
    assert!(policy_findings(&report).is_empty());
    let config = report["ledger"]["config"].as_array().unwrap();
    assert!(
        config
            .iter()
            .any(|r| r["path"] == ".hunterkai/policy-acceptance.json"
                && r["state"] == "lapsed-policy-changed")
    );
    let inv: RouteInventory =
        serde_json::from_slice(&std::fs::read(state.run(&scan_id).join("inventory.json")).unwrap())
            .unwrap();
    assert_eq!(inv.policy.state, PolicyState::Changed);
    // A draft, even with an acceptance record that names it.
    tree.write(
        ".hunterkai/policy.yaml",
        &format!("{original}draft: true\n"),
    );
    let (report, _) = json_scan(tree.path(), &state, &["--trusted"]);
    assert!(policy_findings(&report).is_empty());
    // Not accepted at all.
    tree.write(".hunterkai/policy.yaml", &original);
    std::fs::remove_file(tree.path().join(".hunterkai/policy-acceptance.json")).unwrap();
    let (report, _) = json_scan(tree.path(), &state, &["--trusted"]);
    assert!(policy_findings(&report).is_empty());
    let config = report["ledger"]["config"].as_array().unwrap();
    assert!(
        config
            .iter()
            .any(|r| r["path"] == ".hunterkai/policy.yaml" && r["state"] == "ignored-unaccepted")
    );
}

#[test]
fn the_coverage_of_a_scan_names_the_policy_that_was_in_force() {
    let state = State::new();
    let tree = copy_app("flask/invoices");
    let mut c = Client::start();
    c.initialize(state.path());
    let mut coverage = |trusted: bool| {
        let (response, _) = c.call(
            "scan",
            json!({"root": tree.path(), "config": {"trusted": trusted}}),
        );
        let scan_id = response["result"]["scan_id"].as_str().unwrap().to_string();
        c.ok("coverage", json!({"scan_id": scan_id}))
    };
    let accepted = tree.read(".hunterkai/policy.yaml");
    assert_eq!(
        coverage(true)["policy_hash"],
        policy_hash(accepted.as_bytes())
    );
    // A scan that does not trust the tree reads no policy of it, and a policy that was changed
    // after it was accepted is not in force either.
    assert_eq!(coverage(false).get("policy_hash"), None);
    tree.write(".hunterkai/policy.yaml", &format!("{accepted}# reviewed\n"));
    assert_eq!(coverage(true).get("policy_hash"), None);
}

#[test]
fn the_inventory_is_deterministic_and_reports_carry_its_section() {
    let state = State::new();
    let dir = fixtures().join("fastapi/projects");
    let a = scan(&dir, &state, &["--trusted", "--format", "md"]);
    let b = scan(&dir, &state, &["--trusted", "--format", "text", "--routes"]);
    assert!(a.status.success() && b.status.success());
    let md = String::from_utf8(a.stdout.clone()).unwrap();
    assert!(md.contains("\n## Routes\n"), "{md}");
    assert!(md.contains("**Assist pointers**"));
    let text = String::from_utf8(b.stdout.clone()).unwrap();
    assert!(text.contains("\nRoutes: 7 (python/fastapi 7); route policy"));
    assert!(text.contains("Policy violations are findings at Plausible"));
    // Both reports say which of this framework's dependencies are not listed.
    for report in [&md, &text] {
        assert_eq!(
            report
                .matches("A python/fastapi dependency that a handler takes as a parameter is ")
                .count(),
            1,
            "{report}"
        );
        assert!(!report.contains("does not read"), "{report}");
        assert!(report.contains("none recognised"), "{report}");
        assert!(!report.contains("none found"), "{report}");
    }
    // Without --routes a text report says how many there are and lists none.
    let brief = scan(&dir, &State::new(), &["--trusted", "--format", "text"]);
    let brief = String::from_utf8(brief.stdout).unwrap();
    let line = brief
        .lines()
        .find(|l| l.starts_with("Routes: 7 found, "))
        .unwrap_or_else(|| panic!("no route line in {brief}"));
    assert!(line.ends_with(". --routes lists them."), "{line}");
    assert!(!brief.contains("  GET ") && !brief.contains("Assist pointers ("));
    let runs = state.runs();
    assert_eq!(runs.len(), 2);
    let first = std::fs::read(runs[0].join("inventory.json")).unwrap();
    let second = std::fs::read(runs[1].join("inventory.json")).unwrap();
    assert_eq!(first, second);
    let coverage: Value =
        serde_json::from_slice(&std::fs::read(runs[0].join("coverage.json")).unwrap()).unwrap();
    let layers = coverage["layers"].as_array().unwrap();
    assert!(
        layers
            .iter()
            .any(|l| l["name"] == "route-inventory" && l["state"] == "ran")
    );
    assert!(
        layers
            .iter()
            .any(|l| l["name"] == "route-policy" && l["state"] == "ran")
    );
    // Bola, Bfla and broken authentication say how the policy checks them.
    let classes = coverage["classes"].as_array().unwrap();
    for class in ["bola", "bfla", "broken-auth"] {
        let row = classes.iter().find(|c| c["class"] == class).unwrap();
        assert!(
            row["statement"]
                .as_str()
                .unwrap()
                .contains("a policy violation; route checks are read from the code's shape"),
            "{row}"
        );
    }
}

#[test]
fn unresolved_registrations_are_ledger_rows_and_hostile_text_stays_escaped() {
    let state = State::new();
    let tree = Tree::new();
    tree.write(
        "app.py",
        "from flask import Flask\nfrom vendor_views import external_view\n\napp = Flask(__name__)\nprefix = input()\n\n\n@app.route(\"/\\u001b[2J\\u202eevil\")\ndef hostile():\n    return \"x\"\n\n\n@app.route(prefix + \"/dynamic\")\ndef dynamic():\n    return \"y\"\n\n\napp.add_url_rule(\"/elsewhere\", view_func=external_view)\n",
    );
    let (report, scan_id) = json_scan(tree.path(), &state, &[]);
    let routes = report["ledger"]["routes"].as_array().unwrap();
    let states: Vec<(&str, &str)> = routes
        .iter()
        .map(|r| (r["rule"].as_str().unwrap(), r["state"].as_str().unwrap()))
        .collect();
    assert!(
        states.contains(&("py.flask.route-decorator", "unresolved-path")),
        "{routes:?}"
    );
    assert!(
        states.contains(&("py.flask.url-rule", "unresolved-handler")),
        "{routes:?}"
    );
    let out = scan(tree.path(), &state, &["--format", "text"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("; 2 registrations not resolved completely. --routes"));
    let out = scan(tree.path(), &state, &["--format", "text", "--routes"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains('\u{1b}') && !text.contains('\u{202e}'));
    assert!(text.contains("registrations not resolved completely: 2"));
    let inv: RouteInventory =
        serde_json::from_slice(&std::fs::read(state.run(&scan_id).join("inventory.json")).unwrap())
            .unwrap();
    assert_eq!(inv.unresolved.len(), 2);
}

#[test]
fn routes_of_test_code_are_left_out_and_counted() {
    let state = State::new();
    let tree = Tree::new();
    tree.write(
        "app/views.py",
        "from flask import Blueprint\n\nnotes = Blueprint(\"notes\", __name__, url_prefix=\"/notes\")\n\n\n@notes.route(\"/\")\ndef index():\n    return \"notes\"\n",
    )
    .write(
        "tests/test_views.py",
        "from flask import Flask\n\nfrom app.views import notes\n\napp = Flask(__name__)\napp.register_blueprint(notes, url_prefix=\"/under-test\")\n\n\n@app.route(\"/_probe\")\ndef probe():\n    return \"ok\"\n",
    );
    let (report, scan_id) = json_scan(tree.path(), &state, &[]);
    let inv: RouteInventory =
        serde_json::from_slice(&std::fs::read(state.run(&scan_id).join("inventory.json")).unwrap())
            .unwrap();
    let paths: Vec<&str> = inv
        .routes
        .iter()
        .filter_map(|r| r.path.as_deref())
        .collect();
    assert_eq!(paths, vec!["/notes/"], "{:#?}", inv.routes);
    assert_eq!(inv.test_code_registrations, 2);
    let layers = report["ledger"]["layers"].as_array().unwrap();
    assert!(
        layers
            .iter()
            .any(|l| l["name"] == "route-inventory:test-code"
                && l["state"] == "skipped"
                && l["work"] == 2)
    );
}

#[test]
fn routes_of_files_named_for_fixtures_are_listed() {
    // A league has fixtures too: the name of a file is no proof that only tests run it.
    let tree = Tree::new();
    tree.write(
        "main.py",
        "from fastapi import FastAPI\nfrom routers import match_fixtures\n\napp = FastAPI()\napp.include_router(match_fixtures.router)\n",
    )
    .write("routers/__init__.py", "")
    .write(
        "routers/match_fixtures.py",
        "from fastapi import APIRouter\n\nrouter = APIRouter()\n\n\n@router.get(\"/fixtures\")\ndef fixtures():\n    return []\n",
    )
    .write(
        "src/app.js",
        "const express = require(\"express\");\n\nconst app = express();\napp.use(\"/league\", require(\"./routes/matchFixtures\"));\n\nmodule.exports = app;\n",
    )
    .write(
        "src/routes/matchFixtures.js",
        "const express = require(\"express\");\n\nconst router = express.Router();\nrouter.get(\"/fixtures\", (req, res) => res.json([]));\n\nmodule.exports = router;\n",
    )
    .write(
        "pages/api/teamFixtures.ts",
        "import type { NextApiRequest, NextApiResponse } from \"next\";\n\nexport default function handler(req: NextApiRequest, res: NextApiResponse) {\n  res.json([]);\n}\n",
    );
    let build = build_with(tree.path(), &SpecSet::builtin().unwrap(), Vec::new());
    let inv = &build.inventory;
    route(inv, "GET", "/fixtures");
    route(inv, "GET", "/league/fixtures");
    route(inv, "ANY", "/api/teamFixtures");
    assert_eq!(inv.test_code_registrations, 0);
}

#[test]
fn lists_of_paths_register_one_route_each() {
    // Express takes a list of paths wherever it takes a path: for a route, and for the prefix
    // of middleware and of a mounted router.
    let tree = Tree::new();
    tree.write(
        "app.js",
        "const express = require(\"express\");\nconst passport = require(\"passport\");\n\nconst app = express();\nconst staff = express.Router();\n\nstaff.get(\"/report\", (req, res) => res.json({}));\napp.get([\"/status\", \"/healthz\"], (req, res) => res.json({ ok: true }));\napp.use([\"/admin\", \"/staff\"], passport.authenticate(\"jwt\"), staff);\n\nmodule.exports = app;\n",
    );
    let build = build_with(tree.path(), &SpecSet::builtin().unwrap(), Vec::new());
    let inv = &build.inventory;
    route(inv, "GET", "/status");
    route(inv, "GET", "/healthz");
    for prefix in ["/admin", "/staff"] {
        let r = route(inv, "GET", &format!("{prefix}/report"));
        assert_eq!(kinds(r), vec![Auth], "{prefix}");
    }
    assert!(inv.unresolved.is_empty(), "{:?}", inv.unresolved);
}

#[test]
fn routers_mounted_everywhere_and_in_cycles_stay_cheap() {
    // Ten levels of six routers, each mounting every router of the next level, and the last
    // level mounting the first: walked naively, the mount chains of one route number six to the
    // tenth. The walk finds each router's chains once, and its bounds are counted.
    const LEVELS: usize = 10;
    const WIDTH: usize = 6;
    let tree = Tree::new();
    let mut code =
        String::from("const express = require(\"express\");\n\nconst app = express();\n");
    for level in 0..LEVELS {
        for i in 0..WIDTH {
            code.push_str(&format!("const r{level}_{i} = express.Router();\n"));
        }
    }
    for i in 0..WIDTH {
        code.push_str(&format!("app.use(\"/top{i}\", r0_{i});\n"));
    }
    for level in 0..LEVELS {
        let next = (level + 1) % LEVELS;
        for i in 0..WIDTH {
            for j in 0..WIDTH {
                code.push_str(&format!("r{level}_{i}.use(\"/l{next}\", r{next}_{j});\n"));
            }
            code.push_str(&format!(
                "r{level}_{i}.get(\"/item\", (req, res) => res.json({{ level: {level} }}));\n"
            ));
        }
    }
    tree.write("app.js", &code);
    let specs = SpecSet::builtin().unwrap();
    let started = std::time::Instant::now();
    let build = build_with(tree.path(), &specs, Vec::new());
    assert!(
        started.elapsed() < std::time::Duration::from_secs(60),
        "the walk took {:?}",
        started.elapsed()
    );
    assert!(!build.inventory.routes.is_empty());
    assert!(
        build
            .capped
            .iter()
            .any(|(b, _)| b == "max_paths_per_route" || b == "max_mount_depth"),
        "{:?}",
        build.capped
    );
}

#[test]
fn many_routes_stay_within_the_bounds() {
    let tree = Tree::new();
    let mut code = String::from("from flask import Flask\n\napp = Flask(__name__)\n");
    for i in 0..3_000 {
        code.push_str(&format!(
            "\n\n@app.route(\"/r{i}\")\ndef view_{i}():\n    return \"{i}\"\n"
        ));
    }
    tree.write("app.py", &code);
    let specs = SpecSet::builtin().unwrap();
    let mut options = InventoryOptions::default();
    options.bounds.max_routes = 1_000;
    let modules = modules_of(tree.path());
    let (_, build) =
        hunterkai_engine::inventory::analyse(&modules, &specs, &FlowOptions::default(), &options)
            .unwrap();
    let build = build.unwrap();
    assert_eq!(build.inventory.routes.len(), 1_000);
    assert_eq!(build.inventory.routes_omitted, 2_000);
    assert!(build.capped.iter().any(|(b, _)| b == "max_routes"));
}

#[test]
fn the_inventory_and_policy_methods_answer_over_rpc() {
    let state = State::new();
    let mut c = Client::start();
    let (init, _) = c.call(
        "initialize",
        json!({"schema": "0.1", "client": {"name": "test"}, "state_dir": state.path()}),
    );
    let methods = init["result"]["methods"].as_array().unwrap();
    for m in ["inventory", "policy_draft", "policy_check"] {
        assert!(methods.iter().any(|x| x == m), "{m}");
    }
    let root = std::fs::canonicalize(fixtures().join("flask/invoices")).unwrap();
    let (scan, _) = c.call("scan", json!({"root": root, "config": {"trusted": true}}));
    let scan_id = scan["result"]["scan_id"].as_str().unwrap().to_string();

    let (inv, _) = c.call(
        "inventory",
        json!({"scan_id": scan_id, "limit": 2, "pointers": 1, "max_chars": 4000}),
    );
    let r = &inv["result"];
    assert_eq!(r["total"], 10);
    assert_eq!(r["routes"].as_array().unwrap().len(), 2);
    assert_eq!(r["pointers"].as_array().unwrap().len(), 1);
    assert_eq!(r["policy"]["state"], "accepted");
    assert_eq!(r["policy"]["violations"], 3);
    assert!(r["text"].as_str().unwrap().contains("Assist pointers"));
    // Strict parameters.
    let (bad, _) = c.call("inventory", json!({"scan_id": scan_id, "colour": 1}));
    assert_eq!(bad["error"]["data"]["kind"], "invalid_params");
    let (big, _) = c.call("inventory", json!({"scan_id": scan_id, "limit": 201}));
    assert_eq!(big["error"]["data"]["kind"], "invalid_params");
    let (unknown, _) = c.call("inventory", json!({"scan_id": "s-00000000000000ff"}));
    assert_eq!(unknown["error"]["data"]["kind"], "unknown_scan");

    let (draft, _) = c.call("policy_draft", json!({"scan_id": scan_id}));
    let content = draft["result"]["content"].as_str().unwrap();
    assert!(content.contains("draft: true"));
    let parsed = hunterkai_engine::inventory::policy::parse(content.as_bytes()).unwrap();
    assert!(parsed.draft);

    let (check, _) = c.call("policy_check", json!({"root": root, "trusted": true}));
    let r = &check["result"];
    assert_eq!(r["policy"]["state"], "accepted");
    assert_eq!(r["draft"], false);
    assert!(r["policy"]["hash"].as_str().unwrap().starts_with("blake3-"));
    assert!(r["text"].as_str().unwrap().contains("route rule 1"));
    let (untrusted, _) = c.call("policy_check", json!({"root": root}));
    assert_eq!(untrusted["result"]["policy"]["state"], "ignored-untrusted");
    let (relative, _) = c.call("policy_check", json!({"root": "relative/path"}));
    assert_eq!(relative["error"]["data"]["kind"], "invalid_params");

    // A run recorded without an inventory answers not_applicable, and its reports still render.
    std::fs::remove_file(state.run(&scan_id).join("inventory.json")).unwrap();
    let mut fresh = Client::start();
    fresh.call(
        "initialize",
        json!({"schema": "0.1", "client": {"name": "test"}, "state_dir": state.path()}),
    );
    let (missing, _) = fresh.call("inventory", json!({"scan_id": scan_id}));
    assert_eq!(missing["error"]["data"]["kind"], "not_applicable");
    let (text, _) = fresh.call("report", json!({"scan_id": scan_id, "format": "text"}));
    assert!(
        !text["result"]["content"]
            .as_str()
            .unwrap()
            .contains("\nRoutes:")
    );
    fresh.call("shutdown", json!({}));
    c.call("shutdown", json!({}));
}

/// Every object read of every fixture application, one line each: the application, the
/// route, the read's rule, its location and the model it names.
fn object_read_lines(app: &str, specs: &SpecSet) -> Vec<String> {
    let inv = build_with(&fixtures().join(app), specs, Vec::new()).inventory;
    let mut out = Vec::new();
    for r in &inv.routes {
        for o in &r.object_reads {
            out.push(format!(
                "{app} {} {} {} {}:{} {}",
                r.method,
                r.path.as_deref().unwrap_or("(action)"),
                o.rule,
                o.location.path,
                o.location.span.start_byte,
                o.model
            ));
        }
    }
    out
}

/// The models the inventory names for the object reads of the route fixtures. The inventory
/// names models with the stored-values stage's helper; this pins its names.
const OBJECT_READ_MODELS: &str = "
django/notes ANY /api/stats/ py.django.manager-lookup api/views.py:654 Note
django/notes ANY /notes/ py.django.manager-lookup notes/views.py:388 Note
django/notes ANY /notes/<int:pk>/ py.django.get-object-or-404 notes/views.py:548 Note
django/notes ANY /notes/<int:pk>/delete/ py.django.get-object-or-404 notes/views.py:916 Note
django/notes ANY /notes/<int:pk>/rename/ py.django.get-object-or-404 notes/views.py:704 Note
django/notes GET /notes/<int:pk>/history/ py.django.manager-lookup notes/views.py:1120 Note
django/notes_fixed ANY /api/stats/ py.django.manager-lookup api/views.py:654 Note
django/notes_fixed ANY /notes/ py.django.manager-lookup notes/views.py:388 Note
django/notes_fixed ANY /notes/<int:pk>/ py.django.get-object-or-404 notes/views.py:548 Note
django/notes_fixed ANY /notes/<int:pk>/delete/ py.django.get-object-or-404 notes/views.py:952 Note
django/notes_fixed ANY /notes/<int:pk>/rename/ py.django.get-object-or-404 notes/views.py:724 Note
django/notes_fixed GET /notes/<int:pk>/history/ py.django.manager-lookup notes/views.py:1156 Note
express/orders DELETE /orders/:id js.db.mongoose-lookups routes/orders.js:813 Order
express/orders GET /admin/orders js.db.mongoose-lookups routes/admin.js:175 Order
express/orders GET /admin/orders/:id js.db.mongoose-lookups routes/admin.js:262 Order
express/orders GET /orders/ js.db.mongoose-lookups routes/orders.js:290 Order
express/orders GET /orders/:id js.db.mongoose-lookups routes/orders.js:427 Order
express/orders GET /orders/:id/receipt js.db.mongoose-lookups routes/orders.js:563 Order
express/orders_fixed DELETE /orders/:id js.db.mongoose-lookups routes/orders.js:854 Order
express/orders_fixed GET /admin/orders js.db.mongoose-lookups routes/admin.js:175 Order
express/orders_fixed GET /admin/orders/:id js.db.mongoose-lookups routes/admin.js:262 Order
express/orders_fixed GET /orders/ js.db.mongoose-lookups routes/orders.js:290 Order
express/orders_fixed GET /orders/:id js.db.mongoose-lookups routes/orders.js:427 Order
express/orders_fixed GET /orders/:id/receipt js.db.mongoose-lookups routes/orders.js:594 Order
fastapi/projects DELETE /projects/{project_id} py.db.sqlalchemy-session-get app/routers/projects.py:1229 Project
fastapi/projects GET /admin/projects/{project_id} py.db.sqlalchemy-session-get app/routers/admin.py:392 Project
fastapi/projects GET /projects/ py.db.sqlalchemy-query-filter app/routers/projects.py:337 Project
fastapi/projects GET /projects/{project_id} py.db.sqlalchemy-session-get app/routers/projects.py:550 Project
fastapi/projects PUT /projects/{project_id} py.db.sqlalchemy-session-get app/routers/projects.py:870 Project
fastapi/projects_fixed DELETE /projects/{project_id} py.db.sqlalchemy-session-get app/routers/projects.py:1295 Project
fastapi/projects_fixed GET /admin/projects/{project_id} py.db.sqlalchemy-session-get app/routers/admin.py:392 Project
fastapi/projects_fixed GET /projects/ py.db.sqlalchemy-query-filter app/routers/projects.py:337 Project
fastapi/projects_fixed GET /projects/{project_id} py.db.sqlalchemy-session-get app/routers/projects.py:550 Project
fastapi/projects_fixed PUT /projects/{project_id} py.db.sqlalchemy-session-get app/routers/projects.py:904 Project
flask/invoices GET /billing/invoices py.db.flask-sqlalchemy-query-filter billing/views.py:280 Invoice
flask/invoices GET /billing/invoices/<int:invoice_id> py.db.flask-sqlalchemy-query-key billing/views.py:510 Invoice
flask/invoices GET /billing/invoices/<int:invoice_id>/pdf py.db.flask-sqlalchemy-query-key billing/views.py:720 Invoice
flask/invoices GET /staff/invoices/<int:invoice_id> py.db.flask-sqlalchemy-query-key staff/views.py:461 Invoice
flask/invoices GET /staff/reports py.db.flask-sqlalchemy-query-filter staff/views.py:662 Invoice
flask/invoices POST /billing/invoices/<int:invoice_id>/void py.db.flask-sqlalchemy-query-filter billing/views.py:982 Invoice
flask/invoices_fixed GET /billing/invoices py.db.flask-sqlalchemy-query-filter billing/views.py:280 Invoice
flask/invoices_fixed GET /billing/invoices/<int:invoice_id> py.db.flask-sqlalchemy-query-filter billing/views.py:510 Invoice
flask/invoices_fixed GET /billing/invoices/<int:invoice_id>/pdf py.db.flask-sqlalchemy-query-key billing/views.py:763 Invoice
flask/invoices_fixed GET /staff/invoices/<int:invoice_id> py.db.flask-sqlalchemy-query-key staff/views.py:461 Invoice
flask/invoices_fixed GET /staff/reports py.db.flask-sqlalchemy-query-filter staff/views.py:662 Invoice
flask/invoices_fixed POST /billing/invoices/<int:invoice_id>/void py.db.flask-sqlalchemy-query-filter billing/views.py:1041 Invoice
nextjs/workspace DELETE /api/projects/[id] js.db.prisma-delegate app/api/projects/[id]/route.ts:457 project
nextjs/workspace DELETE /api/projects/[id] js.db.prisma-delegate lib/auth.ts:242 session
nextjs/workspace GET /api/projects js.db.prisma-delegate app/api/projects/route.ts:183 project
nextjs/workspace GET /api/projects js.db.prisma-delegate lib/auth.ts:242 session
nextjs/workspace GET /api/projects/[id] js.db.prisma-delegate app/api/projects/[id]/route.ts:231 project
nextjs/workspace GET /api/projects/[id] js.db.prisma-delegate lib/auth.ts:242 session
nextjs/workspace POST (action) js.db.prisma-delegate app/actions.ts:219 project
nextjs/workspace POST (action) js.db.prisma-delegate app/actions.ts:346 project
nextjs/workspace POST (action) js.db.prisma-delegate app/actions.ts:478 project
nextjs/workspace POST (action) js.db.prisma-delegate lib/auth.ts:242 session
nextjs/workspace POST /api/projects js.db.prisma-delegate lib/auth.ts:242 session
nextjs/workspace_fixed DELETE /api/projects/[id] js.db.prisma-delegate app/api/projects/[id]/route.ts:487 project
nextjs/workspace_fixed DELETE /api/projects/[id] js.db.prisma-delegate lib/auth.ts:242 session
nextjs/workspace_fixed GET /api/projects js.db.prisma-delegate app/api/projects/route.ts:183 project
nextjs/workspace_fixed GET /api/projects js.db.prisma-delegate lib/auth.ts:242 session
nextjs/workspace_fixed GET /api/projects/[id] js.db.prisma-delegate app/api/projects/[id]/route.ts:244 project
nextjs/workspace_fixed GET /api/projects/[id] js.db.prisma-delegate lib/auth.ts:242 session
nextjs/workspace_fixed POST (action) js.db.prisma-delegate app/actions.ts:219 project
nextjs/workspace_fixed POST (action) js.db.prisma-delegate app/actions.ts:346 project
nextjs/workspace_fixed POST (action) js.db.prisma-delegate app/actions.ts:514 project
nextjs/workspace_fixed POST (action) js.db.prisma-delegate lib/auth.ts:242 session
nextjs/workspace_fixed POST (action) js.db.prisma-delegate lib/auth.ts:242 session
nextjs/workspace_fixed POST /api/projects js.db.prisma-delegate lib/auth.ts:242 session
quillweb/library GET /books/<key> py.quillweb.lookup app.py:302 Book
quillweb/library GET /books/<key>/notes py.quillweb.lookup app.py:440 Note
quillweb/library POST /books/<key>/return py.quillweb.lookup app.py:536 Loan
";

#[test]
fn object_reads_name_their_models_as_pinned() {
    let builtin = SpecSet::builtin().unwrap();
    let mut lines = Vec::new();
    for app in APPS {
        lines.extend(object_read_lines(app, &builtin));
        lines.extend(object_read_lines(&format!("{app}_fixed"), &builtin));
    }
    lines.extend(object_read_lines("quillweb/library", &made_up_specs()));
    lines.sort();
    let actual = lines.join("\n");
    assert_eq!(actual, OBJECT_READ_MODELS.trim(), "\n{actual}\n");
}

const ALIAS_MODELS: &str = r#"from django.db import models


class Note(models.Model):
    title = models.CharField(max_length=120)
"#;

const ALIAS_VIEWS: &str = r#"from django.db.models import Q
from django.http import JsonResponse
from django.shortcuts import get_object_or_404

from notes.models import Note
from notes.models import Note as Entry

REPLICA = "replica"
VISIBLE = Q(archived=False)


def replica_note(request, pk):
    note = get_object_or_404(Note.objects.using(REPLICA), pk=pk)
    return JsonResponse({"title": note.title})


def visible_note(request, pk):
    note = get_object_or_404(Note.objects.filter(VISIBLE), pk=pk)
    return JsonResponse({"title": note.title})


def entry_note(request, pk):
    note = get_object_or_404(Entry, pk=pk)
    return JsonResponse({"title": note.title})
"#;

const ALIAS_URLS: &str = r#"from django.urls import path

from notes import views

urlpatterns = [
    path("notes/<int:pk>/replica/", views.replica_note),
    path("notes/<int:pk>/visible/", views.visible_note),
    path("entries/<int:pk>/", views.entry_note),
]
"#;

#[test]
fn object_reads_name_the_model_the_code_reads_through() {
    // An argument of a call along the read's chain (`.using(REPLICA)`, `.filter(VISIBLE)`) is
    // not the model, and an import alias is shown as the code writes it.
    let tree = Tree::new();
    tree.write("notes/__init__.py", "")
        .write("notes/models.py", ALIAS_MODELS)
        .write("notes/views.py", ALIAS_VIEWS)
        .write("notes/urls.py", ALIAS_URLS);
    let inv = build_with(tree.path(), &SpecSet::builtin().unwrap(), Vec::new()).inventory;
    let mut reads: Vec<String> = inv
        .routes
        .iter()
        .flat_map(|r| &r.object_reads)
        .filter(|o| o.rule == "py.django.get-object-or-404")
        .map(|o| {
            format!(
                "{}:{} {} {}",
                o.location.path, o.location.span.start_line, o.rule, o.model
            )
        })
        .collect();
    reads.sort();
    assert_eq!(
        reads,
        [
            "notes/views.py:13 py.django.get-object-or-404 Note",
            "notes/views.py:18 py.django.get-object-or-404 Note",
            "notes/views.py:23 py.django.get-object-or-404 Entry",
        ],
        "{reads:#?}"
    );
}

#[test]
fn json_and_sarif_reports_carry_the_inventory_and_never_as_results() {
    let state = State::new();
    let app = fixtures().join("flask/invoices");
    let (report, scan_id) = json_scan(&app, &state, &[]);
    let inv: RouteInventory =
        serde_json::from_slice(&std::fs::read(state.run(&scan_id).join("inventory.json")).unwrap())
            .unwrap();
    let carried = &report["route_inventory"];
    assert_eq!(carried["complete"], true);
    assert_eq!(carried["total"].as_u64(), Some(inv.routes.len() as u64));
    assert_eq!(
        carried["routes"].as_array().map(Vec::len),
        Some(inv.routes.len())
    );
    assert_eq!(
        carried["pointers_total"].as_u64(),
        Some(inv.pointers.len() as u64)
    );
    assert_eq!(carried["policy"]["state"], "ignored-untrusted");
    assert_eq!(carried["routes"][0]["id"], inv.routes[0].id.as_str());
    assert!(carried.get("full_inventory").is_none());

    let out = scan(&app, &state, &["--format", "sarif"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sarif: Value = serde_json::from_slice(&out.stdout).unwrap();
    let run = &sarif["runs"][0];
    let routes = &run["properties"]["hk.routes"];
    assert_eq!(routes["total"].as_u64(), Some(inv.routes.len() as u64));
    assert_eq!(routes["complete"], true);
    // Routes and Assist pointers are review pointers: no result names a route.
    for result in run["results"].as_array().unwrap() {
        let text = result.to_string();
        assert!(!text.contains("rt1-"), "{text}");
    }
    // The same report over JSON-RPC carries the same inventory.
    let mut c = Client::start();
    c.initialize(state.path());
    let rendered = c.ok("report", json!({"scan_id": scan_id, "format": "json"}));
    let over_rpc: Value = serde_json::from_str(rendered["content"].as_str().unwrap()).unwrap();
    assert_eq!(over_rpc["route_inventory"], report["route_inventory"]);
    c.close_and_wait();
}
