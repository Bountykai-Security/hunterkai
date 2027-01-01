//! Review records written by the engine alone (`docs/rpc.md`, sections 3.15 to 3.19): dismissals
//! and the baseline, how scans honour them by trust mode, how they lapse, and every write path's
//! refusals (hostile ids, oversized reasons, a file where a directory should be, read-only
//! directories, concurrent writers).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::Path;

use common::{Client, State, Tree, skeleton};
use hunterkai_engine::review::{self, BaselineRequest, Confirmation, DismissRequest};
use hunterkai_engine::scan::{self, Engine};
use hunterkai_ledger::StateStore;
use serde_json::{Value, json};

fn scan_root(c: &mut Client, root: &Path, trusted: bool) -> (String, Value) {
    let r = c.ok(
        "scan",
        json!({"root": root, "config": {"trusted": trusted}}),
    );
    (
        r["scan_id"].as_str().unwrap().to_string(),
        r["summary"].clone(),
    )
}

fn all_findings(c: &mut Client, scan_id: &str) -> Vec<Value> {
    c.ok(
        "findings",
        json!({"scan_id": scan_id, "limit": 1000, "include_tests": true}),
    )["findings"]
        .as_array()
        .unwrap()
        .clone()
}

fn sql(findings: &[Value]) -> Value {
    findings
        .iter()
        .find(|f| f["rule_id"] == "py.sql-injection")
        .unwrap()
        .clone()
}

fn dismiss_params(root: &Path, id: &Value) -> Value {
    json!({"root": root, "id": id, "reason": "the name is checked against an allowlist upstream",
           "author": "reviewer", "confirmation": "terminal"})
}

#[test]
fn a_dismissal_is_one_engine_written_record_that_trusted_scans_honour() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let (scan_id, _) = scan_root(&mut c, tree.path(), true);
    let target = sql(&all_findings(&mut c, &scan_id));
    let occurrence = target["occurrence_id"].as_str().unwrap();

    let out = c.ok("dismiss", dismiss_params(tree.path(), &target["id"]));
    assert_eq!(out["occurrence_id"], occurrence);
    assert_eq!(out["scan_id"], scan_id.as_str());
    assert_eq!(out["replaced"], false);
    assert_eq!(out["confirmation"], "terminal");
    assert_eq!(out["journal"]["recorded"], true);
    assert_eq!(out["scan_trusted"], true);
    let rel = format!(".hunterkai/dismissals/{occurrence}.json");
    assert_eq!(out["path"], rel.as_str());
    let record: Value = serde_json::from_str(&tree.read(&rel)).unwrap();
    assert_eq!(record["occurrence_id"], occurrence);
    assert_eq!(record["cone_signature"], target["cone_signature"]);
    assert_eq!(record["disposition"], "human_dismissed");
    assert_eq!(record["author"], "reviewer");
    assert_eq!(record["engine_version"], hunterkai_core::ENGINE_VERSION);
    assert_eq!(record["confirmation"], "terminal");
    assert!(record["time"].as_str().unwrap().ends_with('Z'));

    // A trusted scan honours it; an untrusted one lists it and applies nothing.
    let (trusted_id, summary) = scan_root(&mut c, tree.path(), true);
    assert_eq!(summary["review"]["dismissed"], 1);
    let again = sql(&all_findings(&mut c, &trusted_id));
    assert_eq!(again["disposition"], "human_dismissed");
    let (audit_id, summary) = scan_root(&mut c, tree.path(), false);
    assert_eq!(summary["review"]["dismissed"], 0);
    assert_eq!(sql(&all_findings(&mut c, &audit_id))["disposition"], "open");
    let cov = c.ok("coverage", json!({"scan_id": audit_id}));
    assert!(
        cov["ledger"]["config"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["path"] == rel.as_str() && r["state"] == "ignored-untrusted")
    );

    // The listing shows it active against the latest scan, and a second dismissal replaces it.
    let list = c.ok("list_dismissals", json!({"root": tree.path()}));
    assert_eq!(list["total"], 1);
    assert_eq!(list["dismissals"][0]["state"], "active");
    assert_eq!(
        list["dismissals"][0]["reason"],
        "the name is checked against an allowlist upstream"
    );
    let out = c.ok("dismiss", dismiss_params(tree.path(), &json!(occurrence)));
    assert_eq!(out["replaced"], true);

    // Removal reopens it, once.
    let removed = c.ok(
        "remove_dismissal",
        json!({"root": tree.path(), "id": occurrence, "author": "reviewer"}),
    );
    assert_eq!(removed["removed"], true);
    assert_eq!(removed["journal"]["recorded"], true);
    assert!(!tree.path().join(&rel).exists());
    let removed = c.ok(
        "remove_dismissal",
        json!({"root": tree.path(), "id": occurrence, "author": "reviewer"}),
    );
    assert_eq!(removed["removed"], false);
    let (_, summary) = scan_root(&mut c, tree.path(), true);
    assert_eq!(summary["review"]["dismissed"], 0);
}

#[test]
fn a_dismissal_lapses_when_the_evidence_changes_and_says_so() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let (scan_id, _) = scan_root(&mut c, tree.path(), true);
    let target = sql(&all_findings(&mut c, &scan_id));
    let out = c.ok("dismiss", dismiss_params(tree.path(), &target["id"]));
    let rel = out["path"].as_str().unwrap().to_string();
    // The evidence the person saw is no longer the evidence: the record names another cone.
    let mut record: Value = serde_json::from_str(&tree.read(&rel)).unwrap();
    record["cone_signature"] = json!("cone1-000000000000000000000000");
    tree.write(&rel, &record.to_string());

    let (rescan, summary) = scan_root(&mut c, tree.path(), true);
    assert_eq!(summary["review"]["dismissed"], 0);
    assert_eq!(summary["review"]["lapsed"], 1);
    let f = sql(&all_findings(&mut c, &rescan));
    assert_eq!(f["disposition"], "open");
    let explained = c.ok("explain", json!({"scan_id": rescan, "id": f["id"]}));
    assert!(explained["text"].as_str().unwrap().contains("lapsed"));
    let list = c.ok("list_dismissals", json!({"root": tree.path()}));
    assert_eq!(list["counts"]["lapsed"], 1);
    assert_eq!(list["dismissals"][0]["state"], "lapsed");
    assert_eq!(list["dismissals"][0]["finding"]["id"], f["id"]);
}

#[test]
fn a_record_written_in_test_scope_lapses_once_production_code_runs_the_finding() {
    // A flow inside a test helper is in test scope; the records written for it keep that scope.
    let tree = Tree::new();
    tree.write("tests/__init__.py", "")
        .write("tests/helpers.py", common::PY_VULNERABLE);
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let (scan_id, _) = scan_root(&mut c, tree.path(), true);
    let target = sql(&all_findings(&mut c, &scan_id));
    assert_eq!(target["scope"], "test");
    let baseline = c.ok(
        "write_baseline",
        json!({"root": tree.path(), "author": "ci", "confirmation": "ci-yes"}),
    );
    assert_eq!(baseline["test_scope"], 1);
    let out = c.ok("dismiss", dismiss_params(tree.path(), &target["id"]));
    let rel = out["path"].as_str().unwrap().to_string();
    let record: Value = serde_json::from_str(&tree.read(&rel)).unwrap();
    assert_eq!(record["scope"], "test");
    let file: Value = serde_json::from_str(&tree.read(".hunterkai/baseline.json")).unwrap();
    let occurrence = target["occurrence_id"].as_str().unwrap();
    assert_eq!(file["findings"][occurrence]["scope"], "test");
    let (_, summary) = scan_root(&mut c, tree.path(), true);
    assert_eq!(summary["review"]["dismissed"], 1);
    assert_eq!(summary["review"]["lapsed"], 0);

    // Production code imports the helper: the same finding, with the same evidence, is now
    // production code, and neither record covers it.
    tree.write("app/__init__.py", "").write(
        "app/main.py",
        "from tests.helpers import users\n\nhandler = users\n",
    );
    let (rescan, summary) = scan_root(&mut c, tree.path(), true);
    let f = sql(&all_findings(&mut c, &rescan));
    assert_eq!(f["occurrence_id"], target["occurrence_id"]);
    assert_eq!(f["cone_signature"], target["cone_signature"]);
    assert_ne!(f["scope"], "test");
    assert_eq!(f["disposition"], "open");
    assert_eq!(summary["review"]["dismissed"], 0);
    assert_eq!(summary["review"]["baselined"], 0);
    assert_eq!(summary["review"]["lapsed"], 2);
    let explained = c.ok("explain", json!({"scan_id": rescan, "id": f["id"]}));
    assert!(
        explained["text"]
            .as_str()
            .unwrap()
            .contains("written while the finding was in test scope"),
        "{}",
        explained["text"]
    );
    let list = c.ok("list_dismissals", json!({"root": tree.path()}));
    assert_eq!(list["counts"]["lapsed"], 1);
    assert_eq!(list["dismissals"][0]["state"], "lapsed");
    assert_eq!(list["dismissals"][0]["scope"], "test");
    let shown = c.ok("read_baseline", json!({"root": tree.path()}));
    assert_eq!(shown["counts"]["lapsed"], 1);
    assert_eq!(shown["entries"][0]["scope"], "test");

    // Accepting it again records a production entry, which holds.
    let again = c.ok(
        "write_baseline",
        json!({"root": tree.path(), "author": "ci", "confirmation": "ci-yes"}),
    );
    assert_eq!(again["kept"], 0);
    assert_eq!(again["added"], 1);
    let file: Value = serde_json::from_str(&tree.read(".hunterkai/baseline.json")).unwrap();
    assert!(file["findings"][occurrence].get("scope").is_none());
    let (_, summary) = scan_root(&mut c, tree.path(), true);
    assert_eq!(summary["review"]["baselined"], 1);
    assert_eq!(summary["review"]["lapsed"], 1);
}

/// An Express application whose routes are the handlers in `routes`, each a callback without a
/// name of its own.
fn express_app(routes: &[&str]) -> String {
    format!(
        "const express = require(\"express\");\n\
         const {{ exec }} = require(\"child_process\");\n\n\
         const app = express();\n\n{}\napp.listen(3000);\n",
        routes.join("\n")
    )
}

const PING_ROUTE: &str = r#"app.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, (err, out) => res.json({ out }));
});
"#;

const TRACE_ROUTE: &str = r#"app.get("/trace", (req, res) => {
  exec("traceroute " + req.query.host, (err, out) => res.json({ out }));
});
"#;

const HEALTH_ROUTE: &str = r#"app.get("/health", (req, res) => {
  res.json({ ok: true });
});
"#;

/// (line, occurrence id, disposition) of every command injection of a scan, by line.
fn command_injections(c: &mut Client, scan_id: &str) -> Vec<(u64, String, String)> {
    let mut rows: Vec<(u64, String, String)> = all_findings(c, scan_id)
        .iter()
        .filter(|f| f["rule_id"] == "js.command-injection")
        .map(|f| {
            (
                f["location"]["span"]["start_line"].as_u64().unwrap(),
                f["occurrence_id"].as_str().unwrap().to_string(),
                f["disposition"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    rows.sort();
    rows
}

#[test]
fn a_route_added_above_others_changes_no_id_and_lapses_no_record() {
    let tree = Tree::new();
    tree.write("server.js", &express_app(&[PING_ROUTE, TRACE_ROUTE]));
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let (scan_id, summary) = scan_root(&mut c, tree.path(), true);
    let total = summary["findings"]["total"].as_u64().unwrap();
    let before = command_injections(&mut c, &scan_id);
    assert_eq!(before.len(), 2);
    c.ok(
        "write_baseline",
        json!({"root": tree.path(), "author": "ci", "confirmation": "ci-yes"}),
    );

    // The handlers have no names, so the program tells them apart by a counter, which the new
    // route shifts. The findings, their evidence and their records stay the same.
    tree.write(
        "server.js",
        &express_app(&[HEALTH_ROUTE, PING_ROUTE, TRACE_ROUTE]),
    );
    let (rescan, summary) = scan_root(&mut c, tree.path(), true);
    let after = command_injections(&mut c, &rescan);
    let ids = |rows: &[(u64, String, String)]| -> Vec<String> {
        rows.iter().map(|r| r.1.clone()).collect()
    };
    assert_eq!(ids(&after), ids(&before));
    assert_ne!(after[0].0, before[0].0);
    assert_eq!(summary["review"]["lapsed"], 0);
    assert_eq!(summary["review"]["baselined"].as_u64().unwrap(), total);
}

/// A route of [`express_app`] that runs its request's command; `check` is what stands in front of
/// its handler (`"adminOnly, "`), or empty.
fn command_route(path: &str, check: &str) -> String {
    format!(
        "app.get(\"{path}\", {check}(req, res) => {{\n  exec(req.query.command);\n  \
         res.end();\n}});\n"
    )
}

#[test]
fn a_dismissal_of_one_route_never_covers_another_with_the_same_statement() {
    let admin = command_route("/admin/run", "adminOnly, ");
    let public = command_route("/run", "");
    let tree = Tree::new();
    tree.write("server.js", &express_app(&[&admin, HEALTH_ROUTE]));
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let (scan_id, _) = scan_root(&mut c, tree.path(), true);
    let before = command_injections(&mut c, &scan_id);
    assert_eq!(before.len(), 1);
    let dismissed = before[0].1.clone();
    c.ok("dismiss", dismiss_params(tree.path(), &json!(dismissed)));
    let mut scanned = |routes: &[&str]| -> (Vec<(String, String)>, u64) {
        tree.write("server.js", &express_app(routes));
        let (id, summary) = scan_root(&mut c, tree.path(), true);
        let rows = command_injections(&mut c, &id)
            .into_iter()
            .map(|(_, id, disposition)| (id, disposition))
            .collect();
        (rows, summary["review"]["lapsed"].as_u64().unwrap())
    };

    // Another route takes the place of the dismissed one.
    let (rows, _) = scanned(&[HEALTH_ROUTE, &public]);
    assert_eq!(rows.len(), 1);
    assert_ne!(rows[0].0, dismissed);
    assert_eq!(rows[0].1, "open");

    // The dismissal stays with its route wherever that stands.
    let is_dismissed = |(id, disposition): &(String, String)| {
        assert_eq!(*id == dismissed, disposition == "human_dismissed");
        *id == dismissed
    };
    for (routes, at) in [([&admin, &public], 0), ([&public, &admin], 1)] {
        let (rows, lapsed) = scanned(&[routes[0], routes[1]]);
        assert_eq!(rows.iter().position(is_dismissed), Some(at));
        assert_eq!((rows.len(), lapsed), (2, 0));
    }

    // Without the check in front of the handler, the evidence is no longer what was reviewed.
    let (rows, lapsed) = scanned(&[&command_route("/admin/run", ""), HEALTH_ROUTE]);
    assert_eq!(rows, vec![(dismissed.clone(), "open".to_string())]);
    assert_eq!(lapsed, 1);
}

#[test]
fn a_record_of_one_of_several_alike_findings_never_covers_another_one() {
    // Two handlers with the same statement and the same evidence, and nothing next to either that
    // names it: nothing but their order tells the findings apart.
    let handler = |rest: &str| {
        format!("app.use((req, res) => {{\n  exec(req.query.command);\n  {rest}\n}});\n")
    };
    let (first, second, third) = (
        handler("res.end();"),
        handler("res.json({});"),
        handler("res.send(\"\");"),
    );
    let tree = Tree::new();
    tree.write("server.js", &express_app(&[&first, &second]));
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let (scan_id, _) = scan_root(&mut c, tree.path(), true);
    let before = command_injections(&mut c, &scan_id);
    assert_eq!(before.len(), 2);
    assert_ne!(before[0].1, before[1].1);
    c.ok("dismiss", dismiss_params(tree.path(), &json!(before[0].1)));
    let states = |c: &mut Client| -> (Vec<String>, u64) {
        let (id, summary) = scan_root(c, tree.path(), true);
        (
            command_injections(c, &id)
                .into_iter()
                .map(|r| r.2)
                .collect(),
            summary["review"]["lapsed"].as_u64().unwrap(),
        )
    };
    assert_eq!(
        states(&mut c),
        (vec!["human_dismissed".to_string(), "open".to_string()], 0)
    );

    // Without the first handler, the second finding is the first of its kind. The dismissal was
    // about the other one, so it lapses.
    tree.write("server.js", &express_app(&[&second]));
    assert_eq!(states(&mut c), (vec!["open".to_string()], 1));

    // The same when a handler of the kind is added above the dismissed one.
    tree.write("server.js", &express_app(&[&third, &first, &second]));
    assert_eq!(states(&mut c), (vec!["open".to_string(); 3], 1));
}

/// What becomes of the record of a finding when the code changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Record {
    /// It still holds.
    Holds,
    /// The finding has the same id and other evidence.
    Lapses,
    /// The finding has another id.
    IsOfAnother,
}

/// The files of a project, by path.
type Files<'a> = &'a [(&'a str, String)];

/// What becomes of a dismissal of the one finding of `before` in each of the changed projects.
fn records_after(c: &mut Client, before: Files<'_>, changes: &[(&str, Files<'_>, Record)]) {
    let tree = Tree::new();
    let replace = |files: Files<'_>| {
        for entry in std::fs::read_dir(tree.path()).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file() {
                std::fs::remove_file(path).unwrap();
            }
        }
        for (path, text) in files {
            tree.write(path, text);
        }
    };
    replace(before);
    let (scan_id, _) = scan_root(c, tree.path(), true);
    let findings = all_findings(c, &scan_id);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let dismissed = &findings[0]["occurrence_id"];
    c.ok("dismiss", dismiss_params(tree.path(), dismissed));
    for (name, files, expected) in changes {
        assert_ne!(*files, before, "{name}");
        replace(files);
        let (scan_id, summary) = scan_root(c, tree.path(), true);
        let findings = all_findings(c, &scan_id);
        let same = findings.iter().find(|f| f["occurrence_id"] == *dismissed);
        let disposition = same.map(|f| f["disposition"].as_str().unwrap());
        let got = match disposition {
            Some("human_dismissed") => Record::Holds,
            Some(_) => Record::Lapses,
            None => Record::IsOfAnother,
        };
        assert!(!findings.is_empty(), "{name}: the finding is gone");
        assert_eq!(got, *expected, "{name}: {findings:#?}");
        let lapsed = u64::from(got == Record::Lapses);
        assert_eq!(summary["review"]["lapsed"], lapsed, "{name}");
    }
}

/// `text` with `from` replaced by `to`, which must change it.
fn edited(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from}");
    text.replace(from, to)
}

#[test]
fn a_record_lapses_when_the_code_of_its_finding_changes_and_not_otherwise() {
    use Record::{Holds, IsOfAnother, Lapses};
    let db = "import sqlite3\n\n\ndef find_user(name):\n    \
              cur = sqlite3.connect(\"app.db\").cursor()\n    \
              cur.execute(\"SELECT id, first_name, last_name, address, city, country, phone, birthday, \
              language, created, changed, last_seen FROM users WHERE active = 1 AND deleted = 0 \
              AND name = '\" + name + \"' ORDER BY id\")\n    \
              return cur.fetchall()\n"
        .to_string();
    let app = "from flask import Flask, request\nfrom flask_login import login_required\n\n\
               from db import find_user\n\napp = Flask(__name__)\n\n\n\
               @app.route(\"/users\")\n@login_required\ndef users():\n    \
               name = request.args.get(\"name\", \"\")\n    \
               return {\"rows\": find_user(name)}\n"
        .to_string();
    let before = [("app.py", app.clone()), ("db.py", db.clone())];
    let with_app = |app: String| [("app.py", app), ("db.py", db.clone())];
    let with_db = |db: String| [("app.py", app.clone()), ("db.py", db)];
    let windows = |text: &str| text.replace('\n', "\r\n");

    let formatted = [
        (
            "app.py",
            edited(
                &format!("\"\"\"The pages.\"\"\"\n\n# Users\n{app}"),
                "request.args.get(\"name\", \"\")",
                "request.args.get(  # from the form\n        \"name\",\n        \"\",\n    )",
            ),
        ),
        (
            "db.py",
            edited(
                &db,
                "+ name + \"' ORDER BY id\")",
                "\n        + name  # a name\n        + \"' ORDER BY id\",\n    )",
            ),
        ),
    ];
    let line_ends = [("app.py", windows(&app)), ("db.py", windows(&db))];
    let renamed = [("web.py", app.clone()), ("db.py", db.clone())];
    let elsewhere = [
        (
            "app.py",
            format!("{app}\n\n@app.route(\"/health\")\ndef health():\n    return \"ok\"\n"),
        ),
        (
            "db.py",
            format!("{db}\n\ndef close(conn):\n    conn.close()\n"),
        ),
        (
            "tools.py",
            "import hashlib\n\n\ndef digest(password):\n    \
             return hashlib.md5(password).hexdigest()\n"
                .to_string(),
        ),
    ];
    let read_otherwise = with_app(edited(&app, "\"name\", \"\")", "\"name\", \"\").strip()"));
    let check_removed = with_app(edited(&app, "@login_required\n", ""));
    let another_route = with_app(format!(
        "{app}\n\n@app.route(\"/admins\")\n@login_required\ndef admins():\n    \
         return {{\"rows\": find_user(request.args.get(\"admin\", \"\"))}}\n"
    ));
    let statement_ends_otherwise = with_db(edited(&db, "ORDER BY id\")", "ORDER BY name\")"));
    let mut c = Client::start();
    let state = State::new();
    c.initialize(state.path());
    records_after(
        &mut c,
        &before,
        &[
            ("layout, comments and lines above", &formatted, Holds),
            ("the line ends of Windows", &line_ends, Holds),
            ("the file of the route is renamed", &renamed, Holds),
            ("other code and another finding", &elsewhere, Holds),
            ("the value is read otherwise", &read_otherwise, Lapses),
            (
                "the check in front of the page goes",
                &check_removed,
                Lapses,
            ),
            ("another page calls the function", &another_route, Lapses),
            (
                "the end of the statement",
                &statement_ends_otherwise,
                IsOfAnother,
            ),
        ],
    );
}

#[test]
fn a_record_lapses_when_a_handler_with_a_name_loses_a_check() {
    use Record::{Holds, Lapses};
    let guards = "function staffOnly(req, res, next) {\n  \
                  if (!req.session.staff) return res.sendStatus(403);\n  next();\n}\n\n\
                  function signedIn(req, res, next) {\n  \
                  if (!req.isAuthenticated()) return res.sendStatus(401);\n  next();\n}\n\n\
                  function logged(req, res, next) {\n  console.log(req.path);\n  next();\n}\n\n\
                  module.exports = { staffOnly, signedIn, logged };\n"
        .to_string();
    let server = |setup: &str, routes: &str| {
        [
            ("guards.js", guards.clone()),
            (
                "server.js",
                format!(
                    "const express = require(\"express\");\n\
                     const {{ exec }} = require(\"child_process\");\n\
                     const {{ staffOnly, signedIn, logged }} = require(\"./guards\");\n\n\
                     const app = express();\n{setup}\n\
                     function ping(req, res) {{\n  \
                     exec(\"ping -c 1 \" + req.query.host, (err, out) => res.json({{ out }}));\n}}\n\n\
                     {routes}app.listen(3000);\n"
                ),
            ),
        ]
    };
    let signed_in = "app.use(signedIn);\n";
    let route = "app.get(\"/ping\", staffOnly, ping);\n";
    let before = server(signed_in, route);
    let answer = before
        .clone()
        .map(|(path, text)| (path, text.replace("res.json({ out })", "res.send(out)")));
    let logger = server(&format!("app.use(logged);\n{signed_in}"), route);
    let other_route = server(
        signed_in,
        &format!("app.get(\"/health\", (req, res) => res.json({{ ok: true }}));\n{route}"),
    );
    let open = server(signed_in, "app.get(\"/ping\", ping);\n");
    let open_as_well = server(signed_in, &format!("{route}app.get(\"/status\", ping);\n"));
    let no_sign_in = server("", route);
    let mut c = Client::start();
    let state = State::new();
    c.initialize(state.path());
    records_after(
        &mut c,
        &before,
        &[
            ("what is done with the output", &answer, Holds),
            ("a logger of the application", &logger, Holds),
            ("another route", &other_route, Holds),
            ("the check of the route goes", &open, Lapses),
            ("a second route without the check", &open_as_well, Lapses),
            ("the check of the application goes", &no_sign_in, Lapses),
        ],
    );
}

#[test]
fn a_record_lapses_when_a_route_or_what_it_asks_of_a_check_changes() {
    use Record::{Holds, Lapses};
    let guards = "function requireRole(role) {\n  return (req, res, next) => {\n    \
                  if (req.user.role !== role) return res.sendStatus(403);\n    next();\n  };\n}\n\n\
                  module.exports = { requireRole };\n"
        .to_string();
    let server = |routes: &str| {
        let text = format!(
            "const express = require(\"express\");\n\
             const {{ exec }} = require(\"child_process\");\n\
             const {{ requireRole }} = require(\"./guards\");\n\nconst app = express();\n\n\
             function health(req, res) {{\n  res.json({{ ok: true }});\n}}\n\n\
             function ping(req, res) {{\n  \
             exec(\"ping -c 1 \" + req.query.host, (err, out) => res.json({{ out }}));\n}}\n\n\
             {routes}\napp.listen(3000);\n"
        );
        [("guards.js", guards.clone()), ("server.js", text)]
    };
    let route = "app.get(\"/internal/ping\", requireRole(\"admin\"), ping);\n";
    let layout = "app.get(\n  \"/internal/ping\", // for the staff\n  \
                  requireRole( \"admin\" ),\n  ping,\n);\n";
    let other = format!("app.get(\"/health\", health);\n{route}");
    let again = format!("{route}app.get(\"/status\", requireRole(\"admin\"), ping);\n");
    let mut c = Client::start();
    let state = State::new();
    c.initialize(state.path());
    records_after(
        &mut c,
        &server(route),
        &[
            ("the layout of the route", &server(layout), Holds),
            ("a route of another handler", &server(&other), Holds),
            (
                "another path",
                &server(&edited(route, "/internal", "/public")),
                Lapses,
            ),
            (
                "another method",
                &server(&edited(route, "app.get", "app.post")),
                Lapses,
            ),
            (
                "another role",
                &server(&edited(route, "\"admin\"", "\"guest\"")),
                Lapses,
            ),
            ("one more route", &server(&again), Lapses),
        ],
    );

    // One check is made beside the route.
    let beside = |role: &str| {
        let named = edited(route, "requireRole(\"admin\")", "staff");
        server(&format!("const staff = requireRole(\"{role}\");\n{named}"))
    };
    records_after(
        &mut c,
        &beside("staff"),
        &[(
            "another role where the check is made",
            &beside("guest"),
            Lapses,
        )],
    );

    // One is for the whole application, in another file than the route.
    let mounted = |file: &'static str, strategy: &str| {
        let module = file.trim_end_matches(".js");
        let app = format!(
            "const express = require(\"express\");\nconst passport = require(\"passport\");\n\
             const pages = require(\"./{module}\");\n\nconst app = express();\n\
             app.use(passport.authenticate(\"{strategy}\"));\napp.use(\"/internal\", pages);\n\
             app.listen(3000);\n"
        );
        let run = "const { exec } = require(\"child_process\");\n\n\
                   function run(command, done) {\n  exec(command, done);\n}\n\nmodule.exports = { run };\n";
        let pages = "const express = require(\"express\");\n\
                     const { requireRole } = require(\"./guards\");\nconst { run } = require(\"./run\");\n\n\
                     const router = express.Router();\n\nfunction ping(req, res) {\n  \
                     run(\"ping -c 1 \" + req.query.host, (err, out) => res.json({ out }));\n}\n\n\
                     router.get(\"/ping\", requireRole(\"admin\"), ping);\n\nmodule.exports = router;\n";
        [
            ("guards.js", guards.clone()),
            ("run.js", run.to_string()),
            ("app.js", app),
            (file, pages.to_string()),
        ]
    };
    records_after(
        &mut c,
        &mounted("pages.js", "jwt"),
        &[
            (
                "the file of the route has another name",
                &mounted("admin.js", "jwt"),
                Holds,
            ),
            (
                "another way to sign in to the whole application",
                &mounted("pages.js", "anonymous"),
                Lapses,
            ),
        ],
    );

    let page = |path: &str, asked: &str| {
        let text = format!(
            "import subprocess\n\nfrom django.contrib.auth.decorators import (\n    \
             permission_required,\n    user_passes_test,\n)\nfrom django.http import HttpResponse\n\
             from django.urls import path\n\n\n{asked}\ndef ping(request):\n    \
             subprocess.call(\"ping -c 1 \" + request.GET[\"host\"], shell=True)\n    \
             return HttpResponse(\"ok\")\n\n\nurlpatterns = [path(\"{path}\", ping)]\n"
        );
        [("urls.py", text)]
    };
    let permission = "@permission_required(\"ops.run\")";
    records_after(
        &mut c,
        &page("staff/ping", permission),
        &[
            (
                "the layout of the decorator",
                &page(
                    "staff/ping",
                    "@permission_required(\n    \"ops.run\",  # may run commands\n)",
                ),
                Holds,
            ),
            ("another path", &page("public/ping", permission), Lapses),
            (
                "another permission",
                &page("staff/ping", "@permission_required(\"blog.view\")"),
                Lapses,
            ),
        ],
    );
    let test = "@user_passes_test(lambda user: user.is_staff)";
    records_after(
        &mut c,
        &page("staff/ping", test),
        &[(
            "another test of the user",
            &page("staff/ping", &edited(test, "is_staff", "is_active")),
            Lapses,
        )],
    );
}

#[test]
fn a_record_outlives_line_ends_and_moves_next_to_a_handler_without_a_name() {
    use Record::{Holds, Lapses};
    let server = "const fastify = require(\"fastify\")();\n\
                  const { exec } = require(\"child_process\");\n\n\
                  fastify.route({\n  method: \"GET\",\n  url: \"/ping\",\n  \
                  schema: { description: `Pings a host.\nReturns nothing.` },\n  \
                  handler: (req, reply) => {\n    \
                  exec(\"ping -c 1 \" + req.query.host, (err, out) => reply.send({ out }));\n  \
                  },\n});\n\nfastify.listen({ port: 3000 });\n";
    let mut c = Client::start();
    let state = State::new();
    c.initialize(state.path());
    let windows = server.replace('\n', "\r\n");
    let described = edited(server, "Returns nothing.", "Returns the answer.");
    records_after(
        &mut c,
        &[("server.js", server.to_string())],
        &[
            ("the line ends of Windows", &[("server.js", windows)], Holds),
            ("another description", &[("server.js", described)], Lapses),
        ],
    );
    let two_lines = edited(server, "\"/ping\"", "`/ping\n/all`");
    let windows = two_lines.replace('\n', "\r\n");
    records_after(
        &mut c,
        &[("server.js", two_lines)],
        &[(
            "the line ends of Windows in a path over two lines",
            &[("server.js", windows)],
            Holds,
        )],
    );

    let run = "const { exec } = require(\"child_process\");\n\n\
               function run(command, done) {\n  exec(command, done);\n}\n\nmodule.exports = { run };\n";
    let auth = "function signedIn(req, res, next) {\n  \
                if (!req.isAuthenticated()) return res.sendStatus(401);\n  next();\n}\n\n\
                module.exports = { signedIn };\n";
    let disk = "const express = require(\"express\");\nconst { run } = require(\"./run\");\n\
                const { signedIn } = require(\"./auth\");\n\nconst router = express.Router();\n\n\
                function staff(req, res, next) {\n  \
                if (!req.user.staff) return res.sendStatus(403);\n  next();\n}\n\n\
                router.get(\"/disk\", signedIn, staff, (req, res) => {\n  \
                run(\"df \" + req.query.disk, (err, out) => res.json({ out }));\n});\n\n\
                module.exports = router;\n";
    let with = |path: &'static str, disk: String| {
        [
            ("run.js", run.to_string()),
            ("auth.js", auth.to_string()),
            (path, disk),
        ]
    };
    let folder = edited(
        &edited(disk, "\"./run\"", "\"../run\""),
        "\"./auth\"",
        "\"../auth\"",
    );
    records_after(
        &mut c,
        &with("disk.js", disk.to_string()),
        &[
            (
                "the check of the file goes",
                &with("disk.js", edited(disk, "signedIn, staff, ", "signedIn, ")),
                Lapses,
            ),
            (
                "the file has another name",
                &with("storage.js", disk.to_string()),
                Holds,
            ),
            // The last one, since a folder stays.
            (
                "the file is in a folder",
                &with("pages/disk.js", folder),
                Holds,
            ),
        ],
    );
}

#[test]
fn a_record_lapses_when_its_finding_is_no_longer_only_plausible() {
    let app = "import subprocess\n\nfrom flask import Flask, request\n\n\
               from settings import USE_SHELL\n\napp = Flask(__name__)\n\n\n\
               @app.route(\"/ping\")\ndef ping():\n    host = request.args.get(\"host\", \"\")\n    \
               subprocess.call(\"ping -c 1 \" + host, shell=USE_SHELL)\n    return \"ok\"\n"
        .to_string();
    let with_settings =
        |settings: &str| [("app.py", app.clone()), ("settings.py", settings.into())];
    let chosen = "import os\n\nUSE_SHELL = os.environ.get(\"USE_SHELL\") == \"1\"\n";
    let other_name = edited(chosen, "\"USE_SHELL\"", "\"SHELL\"");
    let mut c = Client::start();
    let state = State::new();
    c.initialize(state.path());
    records_after(
        &mut c,
        &with_settings(chosen),
        &[
            (
                "another variable decides",
                &with_settings(&other_name),
                Record::Holds,
            ),
            (
                "the shell always runs",
                &with_settings("USE_SHELL = True\n"),
                Record::Lapses,
            ),
        ],
    );
}

#[test]
fn hostile_references_and_texts_are_refused_before_anything_is_written() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let (scan_id, _) = scan_root(&mut c, tree.path(), true);
    let target = sql(&all_findings(&mut c, &scan_id));
    for id in [
        "../../etc/passwd",
        "hk1-../../../../outside",
        "HK-0001/../../x",
        "hk1-0123456789ABCDEF01234567",
        "C:\\Windows\\win.ini",
        "",
    ] {
        let mut p = dismiss_params(tree.path(), &json!(id));
        assert_eq!(c.err("dismiss", p.clone()).1, "invalid_params", "{id}");
        p["author"] = json!("reviewer");
        let removal = json!({"root": tree.path(), "id": id, "author": "reviewer"});
        assert_eq!(
            c.err("remove_dismissal", removal).1,
            "invalid_params",
            "{id}"
        );
    }
    let mut cases: Vec<Value> = Vec::new();
    for (field, value) in [
        ("reason", json!("x".repeat(review::MAX_REASON_CHARS + 1))),
        ("reason", json!("   ")),
        ("reason", json!("ok\u{1b}]0;title\u{7}")),
        ("reason", json!("two\nlines")),
        ("author", json!("a".repeat(review::MAX_AUTHOR_CHARS + 1))),
        ("author", json!("rev\u{202e}iewer")),
        ("confirmation", json!("yes")),
        ("confirmation", json!("mcp")),
        ("reason", json!(42)),
    ] {
        let mut p = dismiss_params(tree.path(), &target["id"]);
        p[field] = value;
        cases.push(p);
    }
    let mut missing = dismiss_params(tree.path(), &target["id"]);
    missing.as_object_mut().unwrap().remove("confirmation");
    cases.push(missing);
    let mut extra = dismiss_params(tree.path(), &target["id"]);
    extra["tier"] = json!("suppressed");
    cases.push(extra);
    let mut relative = dismiss_params(tree.path(), &target["id"]);
    relative["root"] = json!("relative/path");
    cases.push(relative);
    for p in cases {
        assert_eq!(c.err("dismiss", p.clone()).1, "invalid_params", "{p}");
    }
    // An unknown id of the right form, and a root that was never scanned.
    let p = dismiss_params(tree.path(), &json!("HK-9999"));
    assert_eq!(c.err("dismiss", p).1, "unknown_finding");
    let other = Tree::new();
    other.write("a.py", "x = 1\n");
    let p = dismiss_params(other.path(), &json!("HK-0001"));
    assert_eq!(c.err("dismiss", p).1, "unknown_scan");
    // A scan of another root cannot dismiss into this one.
    let (other_scan, _) = scan_root(&mut c, other.path(), true);
    let mut p = dismiss_params(tree.path(), &target["id"]);
    p["scan_id"] = json!(other_scan);
    assert_eq!(c.err("dismiss", p).1, "invalid_params");
    assert!(!tree.path().join(".hunterkai").exists());
}

#[test]
fn a_file_where_the_directory_should_be_fails_the_write_and_changes_nothing() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let (scan_id, _) = scan_root(&mut c, tree.path(), true);
    let target = sql(&all_findings(&mut c, &scan_id));
    tree.write(".hunterkai", "not a directory");
    let (code, kind) = c.err("dismiss", dismiss_params(tree.path(), &target["id"]));
    assert_eq!(
        (code, kind.as_str()),
        (review::RECORD_FAILED, "record_failed")
    );
    let (_, kind) = c.err(
        "write_baseline",
        json!({"root": tree.path(), "author": "reviewer", "confirmation": "terminal"}),
    );
    assert_eq!(kind, "record_failed");
    assert_eq!(tree.read(".hunterkai"), "not a directory");
    // The listing reports the problem instead of failing.
    let list = c.ok("list_dismissals", json!({"root": tree.path()}));
    assert_eq!(list["counts"]["invalid"], 1);
    let baseline = c.ok("read_baseline", json!({"root": tree.path()}));
    assert_eq!(baseline["file"], "invalid");
}

#[cfg(unix)]
#[test]
fn a_read_only_directory_fails_the_write() {
    use std::os::unix::fs::PermissionsExt;
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let (scan_id, _) = scan_root(&mut c, tree.path(), true);
    let target = sql(&all_findings(&mut c, &scan_id));
    let dir = tree.path().join(".hunterkai");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    // A user that ignores permissions (root) can still write: nothing to check then.
    let probe = dir.join("probe");
    if std::fs::write(&probe, b"x").is_ok() {
        let _ = std::fs::remove_file(&probe);
    } else {
        let (_, kind) = c.err("dismiss", dismiss_params(tree.path(), &target["id"]));
        assert_eq!(kind, "record_failed");
        let (_, kind) = c.err(
            "write_baseline",
            json!({"root": tree.path(), "author": "reviewer", "confirmation": "ci-yes"}),
        );
        assert_eq!(kind, "record_failed");
        // Nothing half-written: no record, no temporary file.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        // A read-only dismissals directory: the record cannot be written or removed.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let out = c.ok("dismiss", dismiss_params(tree.path(), &target["id"]));
        let file = tree.path().join(out["path"].as_str().unwrap());
        let before = std::fs::read(&file).unwrap();
        let dismissals = dir.join("dismissals");
        std::fs::set_permissions(&dismissals, std::fs::Permissions::from_mode(0o555)).unwrap();
        let (_, kind) = c.err("dismiss", dismiss_params(tree.path(), &target["id"]));
        assert_eq!(kind, "record_failed");
        let (_, kind) = c.err(
            "remove_dismissal",
            json!({"root": tree.path(), "id": target["occurrence_id"], "author": "reviewer"}),
        );
        assert_eq!(kind, "record_failed");
        assert_eq!(std::fs::read(&file).unwrap(), before);
        assert_eq!(std::fs::read_dir(&dismissals).unwrap().count(), 1);
        std::fs::set_permissions(&dismissals, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn a_baseline_lets_ci_fail_only_on_new_findings() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let (scan_id, summary) = scan_root(&mut c, tree.path(), false);
    let before = summary["findings"]["total"].as_u64().unwrap();
    assert!(before >= 2);

    let out = c.ok(
        "write_baseline",
        json!({"root": tree.path(), "scan_id": scan_id, "author": "ci", "confirmation": "ci-yes"}),
    );
    assert_eq!(out["entries"].as_u64().unwrap(), before);
    assert_eq!(out["added"].as_u64().unwrap(), before);
    assert_eq!(out["kept"], 0);
    assert_eq!(out["scan_trusted"], false);
    // Occurrence ids, rule ids and cone signatures only: no code, no path, no snippet.
    let text = tree.read(".hunterkai/baseline.json");
    for leaked in ["SELECT", "views.py", "ping", "request"] {
        assert!(!text.contains(leaked), "{leaked} in the baseline");
    }
    let file: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(file["version"], 1);
    for (id, entry) in file["findings"].as_object().unwrap() {
        assert!(id.starts_with("hk1-"));
        let keys: Vec<&String> = entry.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["added_at", "added_by", "cone_signature", "rule_id"]);
    }

    // Untrusted scans ignore it; trusted scans baseline every accepted finding.
    let (_, summary) = scan_root(&mut c, tree.path(), false);
    assert_eq!(summary["review"]["baselined"], 0);
    let (_, summary) = scan_root(&mut c, tree.path(), true);
    assert_eq!(summary["review"]["baselined"].as_u64().unwrap(), before);

    // A new finding is the only open one.
    tree.write("app/admin.py", common::PY_VULNERABLE);
    let (new_scan, _) = scan_root(&mut c, tree.path(), true);
    let open = c.ok(
        "findings",
        json!({"scan_id": new_scan, "dispositions": ["open"], "limit": 1000}),
    );
    let paths: Vec<&str> = open["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["location"]["path"].as_str().unwrap())
        .collect();
    assert!(!paths.is_empty());
    assert!(paths.iter().all(|p| *p == "app/admin.py"), "{paths:?}");

    let shown = c.ok("read_baseline", json!({"root": tree.path()}));
    assert_eq!(shown["file"], "valid");
    assert_eq!(shown["counts"]["active"].as_u64().unwrap(), before);
    // Writing it again keeps the entries it had and adds the new finding.
    let again = c.ok(
        "write_baseline",
        json!({"root": tree.path(), "author": "ci", "confirmation": "terminal"}),
    );
    assert_eq!(again["kept"].as_u64().unwrap(), before);
    assert!(again["added"].as_u64().unwrap() >= 1);
    assert_eq!(again["dropped"], 0);
}

#[test]
fn concurrent_writers_leave_valid_records_and_a_verified_journal() {
    let tree = skeleton();
    let state = State::new();
    let store = StateStore::open(state.path()).unwrap();
    let engine = Engine {
        state: store.clone(),
        worker_program: common::engine(),
    };
    let config = hunterkai_core::config::ScanConfig {
        trusted: true,
        threads: Some(2),
        ..Default::default()
    };
    let outcome = scan::scan(
        &engine,
        tree.path(),
        &config,
        &hunterkai_engine::progress::Silent,
    )
    .unwrap();
    let target = outcome
        .findings
        .iter()
        .find(|f| f.rule_id == "py.sql-injection")
        .unwrap()
        .clone();
    let root = tree.path().to_path_buf();
    let threads: Vec<_> = (0..8)
        .map(|n| {
            let store = store.clone();
            let root = root.clone();
            let id = target.occurrence_id.clone();
            std::thread::spawn(move || {
                let reason = format!("reason number {n}");
                if n % 2 == 0 {
                    review::dismiss(
                        &store,
                        &DismissRequest {
                            root: &root,
                            reference: &id,
                            scan_id: None,
                            reason: &reason,
                            author: "reviewer",
                            confirmation: Confirmation::Terminal,
                        },
                    )
                    .map(|_| ())
                } else {
                    review::write_baseline(
                        &store,
                        &BaselineRequest {
                            root: &root,
                            scan_id: None,
                            author: "ci",
                            confirmation: Confirmation::CiYes,
                        },
                    )
                    .map(|_| ())
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap().unwrap();
    }
    let rel = format!(".hunterkai/dismissals/{}.json", target.occurrence_id);
    let record: Value = serde_json::from_str(&tree.read(&rel)).unwrap();
    assert!(
        record["reason"]
            .as_str()
            .unwrap()
            .starts_with("reason number ")
    );
    let baseline: Value = serde_json::from_str(&tree.read(".hunterkai/baseline.json")).unwrap();
    assert!(!baseline["findings"].as_object().unwrap().is_empty());
    let leftovers: Vec<String> = std::fs::read_dir(tree.path().join(".hunterkai/dismissals"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(leftovers.len(), 1, "{leftovers:?}");
    let log = outcome.repo.dispositions();
    assert_eq!(log.verify().unwrap().entries, 4);
}

#[test]
fn hostile_scan_ids_and_roots_are_refused_before_anything_is_written() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let (scan_id, _) = scan_root(&mut c, tree.path(), true);
    let target = sql(&all_findings(&mut c, &scan_id));
    for bad in [
        "../../etc",
        "..",
        "s-1/../../x",
        "C:\\Windows",
        "",
        "s-\u{202e}1",
    ] {
        let mut p = dismiss_params(tree.path(), &target["id"]);
        p["scan_id"] = json!(bad);
        assert_eq!(c.err("dismiss", p).1, "invalid_params", "{bad:?}");
        for (method, mut params) in [
            ("list_dismissals", json!({"root": tree.path()})),
            ("read_baseline", json!({"root": tree.path()})),
            (
                "write_baseline",
                json!({"root": tree.path(), "author": "ci", "confirmation": "ci-yes"}),
            ),
            (
                "remove_dismissal",
                json!({"root": tree.path(), "id": "HK-0001", "author": "ci"}),
            ),
        ] {
            params["scan_id"] = json!(bad);
            assert_eq!(
                c.err(method, params).1,
                "invalid_params",
                "{method} {bad:?}"
            );
        }
    }
    // A root that is a file, that does not exist, or that holds the state directory.
    let file = tree.path().join("app/views.py");
    let missing = tree.path().join("no-such-directory");
    for root in [file.as_path(), missing.as_path()] {
        let mut p = dismiss_params(root, &target["id"]);
        p["scan_id"] = json!(scan_id);
        assert_eq!(c.err("dismiss", p).1, "invalid_params", "{root:?}");
    }
    let outer = Tree::new();
    let mut inside = Client::start();
    inside.initialize(&outer.path().join("state"));
    let p = json!({"root": outer.path(), "author": "ci", "confirmation": "ci-yes"});
    assert_eq!(inside.err("write_baseline", p).1, "invalid_params");
    assert!(!tree.path().join(".hunterkai").exists());
    assert!(!outer.path().join(".hunterkai").exists());
}

#[test]
fn a_reason_of_the_longest_length_round_trips_and_one_more_character_is_refused() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let (scan_id, _) = scan_root(&mut c, tree.path(), true);
    let target = sql(&all_findings(&mut c, &scan_id));
    // Four-byte characters and characters JSON escapes, at the bound in characters.
    let longest: String = "\u{1f50d}\"\\".repeat(review::MAX_REASON_CHARS / 3)
        + &"x".repeat(review::MAX_REASON_CHARS % 3);
    assert_eq!(longest.chars().count(), review::MAX_REASON_CHARS);
    let mut p = dismiss_params(tree.path(), &target["id"]);
    p["reason"] = json!(longest);
    p["author"] = json!("\u{1f464}".repeat(review::MAX_AUTHOR_CHARS));
    let out = c.ok("dismiss", p.clone());
    let list = c.ok("list_dismissals", json!({"root": tree.path()}));
    assert_eq!(list["counts"]["active"], 1, "{list}");
    assert_eq!(list["dismissals"][0]["reason"], longest.as_str());
    let written = tree
        .path()
        .join(out["path"].as_str().unwrap())
        .metadata()
        .unwrap()
        .len();
    assert!(written <= hunterkai_ledger::in_tree::MAX_DISMISSAL_BYTES);
    p["reason"] = json!(format!("{longest}y"));
    assert_eq!(c.err("dismiss", p).1, "invalid_params");
    let (_, summary) = scan_root(&mut c, tree.path(), true);
    assert_eq!(summary["review"]["dismissed"], 1);
}

#[test]
fn writers_in_separate_engine_processes_leave_one_valid_record_each() {
    let tree = skeleton();
    let state = State::new();
    let mut first = Client::start();
    first.initialize(state.path());
    let (scan_id, _) = scan_root(&mut first, tree.path(), true);
    let findings = all_findings(&mut first, &scan_id);
    drop(first);
    let occurrences: Vec<String> = findings
        .iter()
        .map(|f| f["occurrence_id"].as_str().unwrap().to_string())
        .collect();
    let workers: Vec<_> = (0..4)
        .map(|n| {
            let root = tree.path().to_path_buf();
            let state_dir = state.path().to_path_buf();
            let occurrences = occurrences.clone();
            std::thread::spawn(move || {
                let mut c = Client::start();
                c.initialize(&state_dir);
                for round in 0..3 {
                    for id in &occurrences {
                        c.ok(
                            "dismiss",
                            json!({"root": root, "id": id,
                                   "reason": format!("process {n} round {round}"),
                                   "author": format!("reviewer {n}"),
                                   "confirmation": "terminal"}),
                        );
                    }
                    c.ok(
                        "write_baseline",
                        json!({"root": root, "author": format!("ci {n}"),
                               "confirmation": "ci-yes"}),
                    );
                    if n % 2 == 1 {
                        c.ok(
                            "remove_dismissal",
                            json!({"root": root, "id": occurrences[0],
                                   "author": format!("reviewer {n}")}),
                        );
                    }
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    // Every file is a whole record, with no temporary file left behind.
    let names: Vec<String> = std::fs::read_dir(tree.path().join(".hunterkai/dismissals"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names
            .iter()
            .all(|n| n.starts_with("hk1-") && n.ends_with(".json")),
        "{names:?}"
    );
    let leftovers: Vec<String> = std::fs::read_dir(tree.path().join(".hunterkai"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    let mut c = Client::start();
    c.initialize(state.path());
    let list = c.ok("list_dismissals", json!({"root": tree.path()}));
    assert_eq!(list["counts"]["invalid"], 0, "{list}");
    assert_eq!(list["total"].as_u64().unwrap() as usize, names.len());
    let baseline = c.ok("read_baseline", json!({"root": tree.path()}));
    assert_eq!(baseline["file"], "valid");
    // The disposition log outside the tree is one hash chain whatever the interleaving.
    let store = StateStore::open(state.path()).unwrap();
    let repo = store
        .repository(&std::fs::canonicalize(tree.path()).unwrap())
        .unwrap();
    let entries = repo.dispositions().verify().unwrap().entries;
    assert!(entries >= (4 * 3 * occurrences.len()) as u64, "{entries}");
}

#[cfg(unix)]
#[test]
fn a_record_that_is_a_symbolic_link_is_replaced_never_written_through() {
    let tree = skeleton();
    let outside = Tree::new();
    outside.write("target.json", "kept");
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let (scan_id, _) = scan_root(&mut c, tree.path(), true);
    let target = sql(&all_findings(&mut c, &scan_id));
    let occurrence = target["occurrence_id"].as_str().unwrap();
    let dir = tree.path().join(".hunterkai/dismissals");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(format!("{occurrence}.json"));
    std::os::unix::fs::symlink(outside.path().join("target.json"), &link).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("target.json"),
        tree.path().join(".hunterkai/baseline.json"),
    )
    .unwrap();
    // The listings report the links as invalid records and follow neither.
    let list = c.ok("list_dismissals", json!({"root": tree.path()}));
    assert_eq!(list["counts"]["invalid"], 1, "{list}");
    assert_eq!(
        c.ok("read_baseline", json!({"root": tree.path()}))["file"],
        "invalid"
    );
    // Writing replaces each link with a regular file; the file outside is untouched.
    let out = c.ok("dismiss", dismiss_params(tree.path(), &target["id"]));
    assert_eq!(out["replaced"], true);
    c.ok(
        "write_baseline",
        json!({"root": tree.path(), "author": "ci", "confirmation": "terminal"}),
    );
    assert_eq!(outside.read("target.json"), "kept");
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_file()
    );
    // Removing a link removes the link only.
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(outside.path().join("target.json"), &link).unwrap();
    let removed = c.ok(
        "remove_dismissal",
        json!({"root": tree.path(), "id": occurrence, "author": "reviewer"}),
    );
    assert_eq!(removed["removed"], true);
    assert!(std::fs::symlink_metadata(&link).is_err());
    assert_eq!(outside.read("target.json"), "kept");
}
