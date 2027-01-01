//! Findings in test, fixture or example code carry `scope: "test"`: they are analysed and
//! recorded, counted by the coverage ledger, and left out of the default views. So does a flow
//! into a sink, or from a source, in test code, without hiding a production flow, and a call in
//! production code never runs test code. A test path that production code imports stays
//! production, and no in-tree configuration can change the rule. Code on a test path that only a
//! framework or a manifest starts counts as test code too (`docs/limits.md`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Client, PY_VULNERABLE, State, Tree, json_scan, scan};
use serde_json::{Value, json};

/// A JavaScript unit test that runs a shell command built from request data.
const JS_TEST_FLOW: &str = r#"const { exec } = require("child_process");
const express = require("express");

const app = express();

app.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, () => res.json({ ok: true }));
});

module.exports = app;
"#;

/// The tree: one production flow, the same flow in test files, and a test-path module that
/// production imports.
fn tree() -> Tree {
    let t = Tree::new();
    t.write("app/__init__.py", "")
        .write("app/views.py", PY_VULNERABLE)
        .write(
            "app/main.py",
            "from tests.db import users\n\nhandler = users\n",
        )
        .write("tests/__init__.py", "")
        .write("tests/db.py", PY_VULNERABLE)
        .write("tests/test_views.py", PY_VULNERABLE)
        .write("src/ping.test.js", JS_TEST_FLOW)
        .write("examples/demo_app.py", PY_VULNERABLE)
        // An in-tree file that tries to move the rule: never read for it.
        .write(".hunterkai/config.yml", "test_paths: [\"app/**\"]\n");
    t
}

/// A builder that keeps a snippet's code in a field of a dataclass.
const SNIPPET_BUILDER: &str = r#"from dataclasses import dataclass


@dataclass
class Snippet:
    title: str
    code: str


def build(title, code):
    return Snippet(title=title, code=code)
"#;

/// Runs a snippet's code.
const SNIPPET_RUNNER: &str = r#"def run(snippet):
    namespace = {}
    exec(snippet.code, namespace)
    return namespace
"#;

/// A route that builds a snippet from request data and runs it.
const SNIPPET_VIEWS: &str = r#"from flask import Flask, request

from app.runner import run
from app.snippets import build

app = Flask(__name__)


@app.route("/snippets", methods=["POST"])
def create():
    snippet = build("posted", request.form.get("code", ""))
    return {"names": sorted(run(snippet))}
"#;

/// A unit test that builds a snippet from constants and runs its code itself.
const SNIPPET_TEST: &str = r#"from app.snippets import build


def test_build_keeps_the_code():
    snippet = build("sum", "total = 1 + 1")
    namespace = {}
    exec(snippet.code, namespace)
    assert namespace["total"] == 2
"#;

/// A helper that fetches a URL.
const PROXY_FETCH: &str = r#"import requests


def fetch(url):
    return requests.get(url, timeout=5).status_code
"#;

/// A route that fetches a URL from the query string through a helper of its own.
const PROXY_API: &str = r#"from flask import Flask, request

from app.fetch import fetch

app = Flask(__name__)


def tidy(value):
    return value


@app.route("/proxy")
def proxy():
    target = tidy(request.args.get("url", ""))
    fetch(target)
    return {"ok": True}
"#;

/// A unit test that registers a handler of its own, which fetches the same query argument.
const PROXY_TEST: &str = r#"from flask import Flask, request

from app.fetch import fetch

app = Flask(__name__)


@app.route("/echo")
def echo():
    fetch(request.args.get("url", ""))
    return {"ok": True}


def test_echo_fetches_the_url():
    assert app.url_map is not None
"#;

/// The snippet application: a production route, a builder and a runner.
fn snippet_tree() -> Tree {
    let t = Tree::new();
    t.write("app/__init__.py", "")
        .write("app/snippets.py", SNIPPET_BUILDER)
        .write("app/runner.py", SNIPPET_RUNNER)
        .write("app/views.py", SNIPPET_VIEWS);
    t
}

/// The flow findings of a JSON report as (class, sink path, source path, scope), sorted.
fn flow_rows(report: &Value) -> Vec<(String, String, String, String)> {
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let mut rows: Vec<(String, String, String, String)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["claim_type"] == "flow")
        .map(|f| {
            (
                text(&f["class"]),
                text(&f["location"]["path"]),
                text(&f["source"]["path"]),
                f.get("scope").map_or("production".to_string(), text),
            )
        })
        .collect();
    rows.sort();
    rows
}

/// Rows for [`flow_rows`] comparisons.
fn rows(items: &[(&str, &str, &str, &str)]) -> Vec<(String, String, String, String)> {
    items
        .iter()
        .map(|(a, b, c, d)| (a.to_string(), b.to_string(), c.to_string(), d.to_string()))
        .collect()
}

/// A copy of a case directory of the fixture corpus (`tests/fixtures/<case>`).
fn copy_fixture(case: &str) -> Tree {
    let tree = Tree::new();
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(case);
    let mut stack = vec![base.clone()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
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

fn paths(findings: &[Value]) -> Vec<String> {
    let mut p: Vec<String> = findings
        .iter()
        .map(|f| f["location"]["path"].as_str().unwrap().to_string())
        .collect();
    p.sort();
    p.dedup();
    p
}

fn layer(ledger: &Value, name: &str) -> Value {
    ledger["layers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["name"] == name)
        .cloned()
        .unwrap_or_else(|| panic!("no {name} row"))
}

#[test]
fn test_code_is_analysed_counted_and_left_out_of_the_default_views() {
    let t = tree();
    let state = State::new();
    for trusted in [false, true] {
        let mut c = Client::start();
        c.initialize(state.path());
        let scan = c.ok(
            "scan",
            json!({"root": t.path(), "config": {"trusted": trusted}}),
        );
        let scan_id = scan["scan_id"].as_str().unwrap().to_string();
        let summary = &scan["summary"];
        let tests_total = summary["test_scope"]["total"].as_u64().unwrap();
        assert_eq!(tests_total, 3, "{summary}");

        // Default: production findings only, and how many were left out.
        let shown = c.ok("findings", json!({"scan_id": scan_id, "limit": 1000}));
        assert_eq!(shown["tests_hidden"].as_u64().unwrap(), tests_total);
        let shown_paths = paths(shown["findings"].as_array().unwrap());
        assert_eq!(
            shown_paths,
            ["app/views.py", "tests/db.py"],
            "{shown_paths:?}"
        );

        // With include_tests: every finding, the test ones marked.
        let all = c.ok(
            "findings",
            json!({"scan_id": scan_id, "limit": 1000, "include_tests": true}),
        );
        assert_eq!(all["tests_hidden"], 0);
        let all = all["findings"].as_array().unwrap();
        for f in all {
            let path = f["location"]["path"].as_str().unwrap();
            let expected = matches!(
                path,
                "tests/test_views.py" | "src/ping.test.js" | "examples/demo_app.py"
            );
            assert_eq!(f["scope"] == "test", expected, "{path}");
            if !expected {
                assert!(
                    f.get("scope").is_none(),
                    "production scope is never written"
                );
            }
        }
        assert_eq!(
            summary["findings"]["total"].as_u64().unwrap(),
            all.len() as u64
        );

        // The ledger counts what the rule did; the in-tree file stays a config row.
        let cov = c.ok("coverage", json!({"scan_id": scan_id}));
        let ledger = &cov["ledger"];
        let files = layer(ledger, "test-scope");
        assert_eq!(files["state"], "ran");
        assert_eq!(files["work"], 3, "the three test files");
        assert_eq!(layer(ledger, "test-scope:findings")["work"], 3);
        // `tests/db.py` and the package it lies in, which importing it runs.
        assert_eq!(
            layer(ledger, "test-scope:imported-by-production")["work"],
            2
        );
        let row = ledger["config"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"] == ".hunterkai/config.yml")
            .unwrap()
            .clone();
        let expected = if trusted {
            "ignored-unsupported"
        } else {
            "ignored-untrusted"
        };
        assert_eq!(row["state"], expected);

        // Reports: text and Markdown say what they left out; SARIF leaves it out; JSON carries
        // everything.
        let text = c.ok("report", json!({"scan_id": scan_id, "format": "text"}));
        let content = text["content"].as_str().unwrap();
        assert!(content.contains("3 findings in test, fixture or example code are not listed"));
        assert!(!content.contains("tests/test_views.py"));
        let with = c.ok(
            "report",
            json!({"scan_id": scan_id, "format": "text", "include_tests": true, "show": ["candidate", "plausible", "misuse-present"]}),
        );
        assert!(
            with["content"]
                .as_str()
                .unwrap()
                .contains("tests/test_views.py")
        );
        let sarif = c.ok("report", json!({"scan_id": scan_id, "format": "sarif"}));
        assert!(
            !sarif["content"]
                .as_str()
                .unwrap()
                .contains("tests/test_views.py")
        );
        let json_report = c.ok("report", json!({"scan_id": scan_id, "format": "json"}));
        let doc: Value = serde_json::from_str(json_report["content"].as_str().unwrap()).unwrap();
        assert_eq!(doc["findings"].as_array().unwrap().len(), all.len());
    }
}

#[test]
fn a_tree_without_test_code_has_nothing_in_test_scope() {
    // The fixed twin: the same production code, no test paths.
    let t = Tree::new();
    t.write("app/views.py", PY_VULNERABLE);
    let state = State::new();
    let (report, _) = json_scan(t.path(), &state, &[]);
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f.get("scope").is_none())
    );
    assert_eq!(layer(&report["ledger"], "test-scope")["work"], 0);
    assert_eq!(layer(&report["ledger"], "test-scope:findings")["work"], 0);
    // No module on a test path, so no load can keep one in production scope: no row.
    assert!(
        !report["ledger"]["layers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["name"] == "test-scope:computed-module-loads")
    );
}

#[test]
fn the_one_shot_scan_lists_test_findings_only_when_asked() {
    let t = tree();
    let state = State::new();
    let out = scan(
        t.path(),
        &state,
        &["--show", "candidate,plausible,misuse-present"],
    );
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("tests/test_views.py"));
    assert!(text.contains("not listed"));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--include-tests"), "{err}");
    let out = scan(
        t.path(),
        &state,
        &[
            "--show",
            "candidate,plausible,misuse-present",
            "--include-tests",
        ],
    );
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("tests/test_views.py"));
}

#[test]
fn fail_on_counts_test_findings_only_when_asked() {
    // Findings in test code only: the default exit status leaves them out.
    let t = Tree::new();
    t.write("tests/test_views.py", PY_VULNERABLE);
    let state = State::new();
    let out = scan(t.path(), &state, &["--fail-on", "all"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(err.contains("--include-tests"), "{err}");
    let out = scan(t.path(), &state, &["--fail-on", "all", "--include-tests"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("--fail-on: "), "{err}");
}

/// Production code kept on test paths, and every kind of project file that could try to say
/// which code is test code.
fn hostile_tree() -> Tree {
    let t = Tree::new();
    t.write("app/__init__.py", "")
        .write("app/views.py", PY_VULNERABLE)
        // Test runners' own configuration naming the production directories as test roots.
        .write(
            "pyproject.toml",
            "[tool.pytest.ini_options]\ntestpaths = [\"app\", \"web\"]\n",
        )
        .write("setup.cfg", "[tool:pytest]\ntestpaths = app web\n")
        .write(
            "package.json",
            r#"{"name": "shop", "jest": {"roots": ["<rootDir>/web"], "testMatch": ["**/web/**/*.js"]}}"#,
        )
        .write(
            "jest.config.js",
            "module.exports = { roots: [\"<rootDir>/web\"] };\n",
        )
        // In-tree HunterKai files that try to move the rule.
        .write(".hunterkai/config.yml", "test_paths: [\"app/**\", \"web/**\"]\n")
        .write(".hunterkai/test-scope.yml", "include: [\"**\"]\n")
        // JavaScript production code that requires a module kept under `__tests__/`.
        .write(
            "web/server.js",
            "const run = require(\"./__tests__/runner\");\n\nmodule.exports = run;\n",
        )
        .write("web/__tests__/runner.js", JS_TEST_FLOW);
    t
}

#[test]
fn no_file_in_the_tree_can_move_production_code_into_test_scope() {
    let t = hostile_tree();
    let state = State::new();
    for trusted in [false, true] {
        let extra: &[&str] = if trusted { &["--trusted"] } else { &[] };
        let (report, _) = json_scan(t.path(), &state, extra);
        let findings = report["findings"].as_array().unwrap();
        for path in ["app/views.py", "web/__tests__/runner.js"] {
            let f = findings
                .iter()
                .find(|f| f["location"]["path"] == path)
                .unwrap_or_else(|| panic!("no finding in {path}"));
            assert!(
                f.get("scope").is_none(),
                "{path} is production code (trusted: {trusted})"
            );
        }
        let ledger = &report["ledger"];
        assert_eq!(layer(ledger, "test-scope")["work"], 0, "{ledger}");
        assert_eq!(
            layer(ledger, "test-scope:imported-by-production")["work"],
            1,
            "the runner, which production code requires"
        );
    }
}

#[test]
fn test_scope_is_capped_when_the_imports_could_not_be_resolved() {
    // When the import pass fails, a test path production code imports cannot be told from test
    // code: the ledger row says the rule is incomplete instead of "ran", and the scan says why.
    let t = hostile_tree();
    let state = State::new();
    let out = common::scan_with_env(
        t.path(),
        &state,
        &["--format", "json"],
        &[("HUNTERKAI_SCAN_FAULTS", "imports")],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{err}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let row = layer(&report["ledger"], "test-scope");
    assert_eq!(row["state"], "capped", "{row}");
    assert!(err.contains("could not be resolved"), "{err}");
    // The loads are not known either: none is counted, and the row says so.
    let loads = layer(&report["ledger"], "test-scope:computed-module-loads");
    assert_eq!(
        (&loads["state"], &loads["work"]),
        (&json!("capped"), &json!(0))
    );
    // Nor could the production misuse rules be run again on the test files production code
    // imports: the misuse row is capped and the files left unchecked are counted.
    let misuse = layer(&report["ledger"], "misuse");
    assert_eq!(misuse["state"], "capped", "{misuse}");
    let unresolved = layer(&report["ledger"], "misuse:imports-unresolved");
    assert_eq!(unresolved["state"], "capped", "{unresolved}");
    assert!(unresolved["work"].as_u64().unwrap() >= 1, "{unresolved}");
    assert!(
        err.contains("not checked again with the production misuse rules"),
        "{err}"
    );

    // With the imports resolved, there is no such row and the misuse layer ran.
    let (report, _) = json_scan(t.path(), &state, &[]);
    assert_eq!(layer(&report["ledger"], "misuse")["state"], "ran");
    assert!(
        !report["ledger"]["layers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["name"] == "misuse:imports-unresolved")
    );
}

#[test]
fn a_flow_between_production_endpoints_is_a_production_finding() {
    // A production route builds a snippet from request data, and a production module runs its
    // code: listed.
    let t = snippet_tree();
    let state = State::new();
    let (report, _) = json_scan(t.path(), &state, &[]);
    assert_eq!(
        flow_rows(&report),
        rows(&[(
            "code-injection",
            "app/runner.py",
            "app/views.py",
            "production"
        )])
    );
    assert_eq!(layer(&report["ledger"], "test-scope:findings")["work"], 0);
}

#[test]
fn a_flow_into_a_sink_in_test_code_is_in_test_scope() {
    // A unit test builds a snippet from constants and runs its code itself. Every snippet's code
    // shares one field, so the route's request data seems to reach the test's own sink; that
    // sink runs only under a test runner, since no production module imports the test.
    let t = snippet_tree();
    t.write("tests/__init__.py", "")
        .write("tests/test_snippets.py", SNIPPET_TEST);
    let state = State::new();
    let (report, _) = json_scan(t.path(), &state, &[]);
    assert_eq!(
        flow_rows(&report),
        rows(&[
            (
                "code-injection",
                "app/runner.py",
                "app/views.py",
                "production"
            ),
            (
                "code-injection",
                "tests/test_snippets.py",
                "app/views.py",
                "test"
            ),
        ])
    );
    let ledger = &report["ledger"];
    assert_eq!(layer(ledger, "test-scope")["state"], "ran");
    assert_eq!(layer(ledger, "test-scope:findings")["work"], 1);

    // Left out of the default report and counted there; listed when asked.
    let show = ["--show", "candidate,plausible,misuse-present"];
    let out = scan(t.path(), &state, &show);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("app/runner.py"), "{text}");
    assert!(!text.contains("tests/test_snippets.py"), "{text}");
    assert!(
        text.contains("1 finding in test, fixture or example code is not listed"),
        "{text}"
    );
    let out = scan(t.path(), &state, &[show[0], show[1], "--include-tests"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("tests/test_snippets.py"));
}

/// A helper that builds a snippet and runs its code itself.
const SNIPPET_HELPER: &str = r#"from app.snippets import build


def run_snippet(title, code):
    snippet = build(title, code)
    namespace = {}
    exec(snippet.code, namespace)
    return namespace
"#;

/// The scope of the flow into the helper at `helper` when the module `user` imports it.
fn scope_of_helper(helper: &str, user: &str) -> String {
    let module = helper.trim_end_matches(".py").replace('/', ".");
    let t = snippet_tree();
    t.write("tests/__init__.py", "")
        .write(helper, SNIPPET_HELPER)
        .write(
            user,
            &format!("from {module} import run_snippet\n\ntotal = run_snippet(\"sum\", \"total = 1 + 1\")\n"),
        );
    let (report, _) = json_scan(t.path(), &State::new(), &[]);
    let mut scope = None;
    for (class, sink, source, of) in flow_rows(&report) {
        assert_eq!(
            (class.as_str(), source.as_str()),
            ("code-injection", "app/views.py")
        );
        if sink == helper {
            scope = Some(of);
        } else {
            assert_eq!(
                (sink.as_str(), of.as_str()),
                ("app/runner.py", "production")
            );
        }
    }
    scope.unwrap_or_else(|| panic!("no flow into {helper}"))
}

#[test]
fn a_flow_into_a_helper_of_tests_is_in_test_scope_where_tests_alone_use_it() {
    // The helper lies beside the code. Its name says what it is for, and only a test imports it.
    let helper = "app/snippet_test_utils.py";
    assert_eq!(scope_of_helper(helper, "tests/test_totals.py"), "test");
    // Production code imports it, or nothing but a test that is written for it does.
    assert_eq!(scope_of_helper(helper, "app/totals.py"), "production");
    assert_eq!(
        scope_of_helper(helper, "tests/test_snippet_test_utils.py"),
        "production"
    );
    // The name says nothing of tests: something may run it that the code does not show.
    assert_eq!(
        scope_of_helper("app/snippet_utils.py", "tests/test_totals.py"),
        "production"
    );
}

#[test]
fn a_helper_that_the_application_runs_by_its_place_is_in_production_scope() {
    const COMMAND: &str = "exec(\"reset \" + req.body.name, () => res.json({}));";
    let router = |register: &str| {
        format!(
            "const {{ exec }} = require(\"child_process\");\nconst express = require(\"express\");\nconst router = express.Router();\nconst reset = (req, res) => {{\n  {COMMAND}\n}};\n{register}\nmodule.exports = {{ router, reset }};\n"
        )
    };
    let page = format!(
        "import {{ exec }} from \"child_process\";\nimport type {{ NextApiRequest, NextApiResponse }} from \"next\";\n\nexport default function handler(req: NextApiRequest, res: NextApiResponse) {{\n  {COMMAND}\n}}\n"
    );
    let scopes = |path: &str, text: &str, files: &[(&str, &str)]| -> Vec<String> {
        let t = Tree::new();
        t.write(path, text)
            .write(
                "app.js",
                "const express = require(\"express\");\nconst fs = require(\"fs\");\nconst path = require(\"path\");\n\nconst app = express();\nfor (const file of fs.readdirSync(process.env.ROUTES)) {\n  app.use(require(path.join(process.env.ROUTES, file)).router);\n}\napp.listen(3000);\n",
            )
            .write(
                "test/reset.test.js",
                &format!("const helpers = require(\"../{path}\");\n\nmodule.exports = [helpers];\n"),
            );
        for (path, text) in files {
            t.write(path, text);
        }
        let (report, _) = json_scan(t.path(), &State::new(), &["--include-tests"]);
        let rows = flow_rows(&report).into_iter();
        rows.filter(|(_, sink, _, _)| sink == path)
            .map(|(_, _, _, scope)| scope)
            .collect()
    };
    let routes = router("router.post(\"/reset\", reset);");
    for (path, text) in [
        ("routes/test-helpers.js", routes.as_str()),
        ("lib/ab-test-helpers.js", routes.as_str()),
        ("pages/api/test-helpers.ts", page.as_str()),
    ] {
        assert_eq!(scopes(path, text, &[]), ["production"], "{path}");
    }
    // A page asks for its script by the name.
    let script = "static/js/ab-test-utils.js";
    let text = "const show = () => {\n  document.body.innerHTML = decodeURIComponent(window.location.hash);\n};\n\nmodule.exports = { show };\n";
    let html = "<script src=\"/static/js/ab-test-utils.js\"></script>\n";
    assert_eq!(scopes(script, text, &[]), ["test"]);
    let page = [("views/index.html", html)];
    assert_eq!(scopes(script, text, &page), ["production"]);
    // A build tool ships it.
    let grunt = "module.exports = (grunt) => {\n  grunt.initConfig({ uglify: { all: { src: [\"static/js/ab-test-utils.js\"], dest: \"static/all.js\" } } });\n};\n";
    let build = [("Gruntfile.js", grunt)];
    assert_eq!(scopes(script, text, &build), ["production"]);
    // A host runs the function for whoever asks for its address.
    let function = format!(
        "const {{ exec }} = require(\"child_process\");\n\nmodule.exports = (req, res) => {{\n  {COMMAND}\n}};\n"
    );
    for path in [
        "api/ab-test-helper.js",
        "netlify/functions/ab-test-helper.js",
    ] {
        assert_eq!(scopes(path, &function, &[]), ["production"], "{path}");
    }
    assert_eq!(scopes("lib/ab-test-helper.js", &function, &[]), ["test"]);
}

#[test]
fn a_flow_from_a_source_in_test_code_is_in_test_scope_and_hides_no_production_flow() {
    // A production route and a unit test's own handler read the same query argument into one
    // helper. The test's path is shorter, so as one root cause it would stand for both; as two,
    // the production flow keeps its own finding and the test's flow is in test scope.
    let t = Tree::new();
    t.write("app/__init__.py", "")
        .write("app/fetch.py", PROXY_FETCH)
        .write("app/api.py", PROXY_API)
        .write("tests/__init__.py", "")
        .write("tests/test_proxy.py", PROXY_TEST);
    let state = State::new();
    let (report, _) = json_scan(t.path(), &state, &[]);
    assert_eq!(
        flow_rows(&report),
        rows(&[
            ("ssrf", "app/fetch.py", "app/api.py", "production"),
            ("ssrf", "app/fetch.py", "tests/test_proxy.py", "test"),
        ])
    );
    for f in report["findings"].as_array().unwrap() {
        assert_eq!(f["alt_witnesses"], 0, "{f}");
    }
    assert_eq!(layer(&report["ledger"], "test-scope:findings")["work"], 1);

    // Without every import, the source end does not decide: both stay production.
    let out = common::scan_with_env(
        t.path(),
        &state,
        &["--format", "json"],
        &[("HUNTERKAI_SCAN_FAULTS", "imports")],
    );
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let scopes: Vec<String> = flow_rows(&report).into_iter().map(|r| r.3).collect();
    assert!(
        scopes.iter().all(|s| s == "production"),
        "{:?}",
        flow_rows(&report)
    );
}

#[test]
fn a_flow_only_from_test_code_is_in_test_scope() {
    // The fixed twin: only the unit test's handler reads the argument. Its one finding is in
    // test scope, and the default report lists nothing.
    let t = Tree::new();
    t.write("app/__init__.py", "")
        .write("app/fetch.py", PROXY_FETCH)
        .write("tests/__init__.py", "")
        .write("tests/test_proxy.py", PROXY_TEST);
    let state = State::new();
    let (report, _) = json_scan(t.path(), &state, &[]);
    assert_eq!(
        flow_rows(&report),
        rows(&[("ssrf", "app/fetch.py", "tests/test_proxy.py", "test")])
    );
    let out = scan(t.path(), &state, &["--show", "candidate,plausible"]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("app/fetch.py"), "{text}");
    assert!(
        text.contains("1 finding in test, fixture or example code is not listed"),
        "{text}"
    );
}

#[test]
fn a_production_call_never_runs_a_stub_a_unit_test_hands_it() {
    // The hostile case `test_stub_dispatch`: production code wires the argument-vector runner,
    // and a unit test builds the same service with a stub that forwards its keyword arguments to
    // the shell runner. The service's call in production code never runs the stub, so no flow
    // from the route reaches the shell.
    let t = copy_fixture("hostile/test_stub_dispatch");
    let state = State::new();
    let (report, _) = json_scan(t.path(), &state, &[]);
    assert_eq!(flow_rows(&report), rows(&[]));
    // The service's call is the one call in production code that lost a target in test code.
    let left_out = layer(&report["ledger"], "test-scope:calls-left-out");
    assert_eq!(
        (&left_out["state"], &left_out["work"]),
        (&json!("ran"), &json!(1))
    );
    // Without every import, test code cannot be told apart: the stub stays a possible target,
    // and the flow through it is a production finding. Nothing was left out, so there is no
    // such row.
    let out = common::scan_with_env(
        t.path(),
        &state,
        &["--format", "json"],
        &[("HUNTERKAI_SCAN_FAULTS", "imports")],
    );
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        flow_rows(&report),
        rows(&[("command-injection", "jobs.py", "app.py", "production")])
    );
    assert!(
        !report["ledger"]["layers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["name"] == "test-scope:calls-left-out")
    );
}

#[test]
fn a_module_production_code_loads_by_name_is_production_code() {
    // The hostile case `test_dir_plugin`: production code loads a module under `tests/` by a
    // name written in the code, and the module registers a handler that runs a shell command.
    // No import names the module, but the name does, so it stays production code and the
    // route's flow into its shell call is a production finding.
    let t = copy_fixture("hostile/test_dir_plugin");
    let state = State::new();
    let (report, _) = json_scan(t.path(), &state, &[]);
    assert_eq!(
        flow_rows(&report),
        rows(&[(
            "command-injection",
            "tests/command_plugin.py",
            "app.py",
            "production"
        )])
    );
    let ledger = &report["ledger"];
    assert_eq!(layer(ledger, "test-scope")["work"], 0, "{ledger}");
    assert_eq!(
        layer(ledger, "test-scope:imported-by-production")["work"],
        1,
        "{ledger}"
    );
    let loads = layer(ledger, "test-scope:computed-module-loads");
    assert_eq!(
        (&loads["state"], &loads["work"]),
        (&json!("ran"), &json!(0))
    );

    // A name read at run time (here from the environment) is not seen: the module counts as test
    // code, the call into its handler is left out, and the ledger counts the load and that call
    // instead of dropping them silently.
    t.write(
        "app.py",
        &std::fs::read_to_string(t.path().join("app.py"))
            .unwrap()
            .replace("import importlib\n", "import importlib\nimport os\n")
            .replace(
                "importlib.import_module(\"tests.command_plugin\")",
                "importlib.import_module(os.environ[\"COMMAND_PLUGIN\"])",
            ),
    );
    let (report, _) = json_scan(t.path(), &state, &[]);
    let ledger = &report["ledger"];
    assert_eq!(flow_rows(&report), rows(&[]), "{ledger}");
    assert_eq!(layer(ledger, "test-scope")["work"], 1, "{ledger}");
    assert_eq!(
        layer(ledger, "test-scope:calls-left-out")["work"],
        1,
        "{ledger}"
    );
    let loads = layer(ledger, "test-scope:computed-module-loads");
    assert_eq!(
        (&loads["state"], &loads["work"]),
        (&json!("ran"), &json!(1))
    );
}

#[test]
fn a_module_a_load_by_a_fixed_prefix_covers_is_production_code() {
    // The hostile case `test_dir_computed_loader`: production code loads each plugin the
    // environment lists by a name whose start, a package under `tests/`, the code fixes. The
    // start covers the plugin module, so it may run in the application: production code.
    let t = copy_fixture("hostile/test_dir_computed_loader");
    let state = State::new();
    let (report, _) = json_scan(t.path(), &state, &[]);
    let ledger = &report["ledger"];
    assert_eq!(
        flow_rows(&report),
        rows(&[(
            "command-injection",
            "tests/command_plugins/shell.py",
            "app.py",
            "production"
        )]),
        "{ledger}"
    );
    assert_eq!(layer(ledger, "test-scope")["work"], 0, "{ledger}");
    assert_eq!(
        layer(ledger, "test-scope:imported-by-production")["work"],
        1,
        "{ledger}"
    );
    assert_eq!(
        layer(ledger, "test-scope:computed-module-loads")["work"],
        0,
        "{ledger}"
    );

    // The twin reads the whole name from the environment: the code does not say which module
    // runs, so the plugin stays test code, and the ledger counts the load and the production call
    // that lost its target.
    let t = copy_fixture("hostile/test_dir_computed_loader_configured");
    let (report, _) = json_scan(t.path(), &state, &["--include-tests"]);
    let ledger = &report["ledger"];
    assert_eq!(flow_rows(&report), rows(&[]), "{ledger}");
    assert_eq!(layer(ledger, "test-scope")["work"], 1, "{ledger}");
    assert_eq!(
        layer(ledger, "test-scope:calls-left-out")["work"],
        1,
        "{ledger}"
    );
    let loads = layer(ledger, "test-scope:computed-module-loads");
    assert_eq!(
        (&loads["state"], &loads["work"]),
        (&json!("ran"), &json!(1))
    );
}

/// `path` of `t` with `from` replaced by `to`.
fn rewrite(t: &Tree, path: &str, from: &str, to: &str) {
    let text = std::fs::read_to_string(t.path().join(path)).unwrap();
    assert!(text.contains(from), "{path} holds no {from}");
    t.write(path, &text.replace(from, to));
}

#[test]
fn a_prefix_another_function_assigns_too_is_counted() {
    // The prefix is a name of the module that a function assigns, so what the constant says is
    // not all it can hold: the plugin stays test code, and the ledger counts the load.
    let t = copy_fixture("hostile/test_dir_computed_loader");
    rewrite(
        &t,
        "app.py",
        "for plugin in ",
        "PACKAGE = \"plugins.\"\n\n\ndef configure(package):\n    global PACKAGE\n    \
         PACKAGE = package\n\n\ndef load(plugin):\n    \
         importlib.import_module(PACKAGE + plugin)\n\n\n\
         configure(os.environ[\"PLUGIN_PACKAGE\"])\nfor plugin in ",
    );
    rewrite(
        &t,
        "app.py",
        "importlib.import_module(\"tests.command_plugins.\" + plugin)",
        "load(plugin)",
    );
    let state = State::new();
    let (report, _) = json_scan(t.path(), &state, &[]);
    let ledger = &report["ledger"];
    let loads = layer(ledger, "test-scope:computed-module-loads");
    assert_eq!(loads["work"], 1, "{ledger}");
    assert_eq!(layer(ledger, "test-scope:calls-left-out")["work"], 1);

    // When the constant itself names the package, it still keeps the plugin in production scope.
    rewrite(&t, "app.py", "\"plugins.\"", "\"tests.command_plugins.\"");
    let (report, _) = json_scan(t.path(), &state, &[]);
    let ledger = &report["ledger"];
    let plugin = ("command-injection", "tests/command_plugins/shell.py");
    assert_eq!(
        flow_rows(&report),
        rows(&[(plugin.0, plugin.1, "app.py", "production")]),
        "{ledger}"
    );
    let loads = layer(ledger, "test-scope:computed-module-loads");
    assert_eq!(loads["work"], 1, "{ledger}");
}

#[test]
fn modules_loaded_by_file_or_by_a_module_object_are_production_code() {
    let state = State::new();
    // The import specification of a file whose directory the code fixes.
    let t = copy_fixture("hostile/test_dir_computed_loader");
    rewrite(
        &t,
        "app.py",
        "import importlib\n",
        "import importlib.util\n",
    );
    rewrite(
        &t,
        "app.py",
        "importlib.import_module(\"tests.command_plugins.\" + plugin)",
        "spec = importlib.util.spec_from_file_location(\n        plugin, \
         \"tests/command_plugins/\" + plugin + \".py\"\n    )\n    \
         module = importlib.util.module_from_spec(spec)\n    spec.loader.exec_module(module)",
    );
    let (report, _) = json_scan(t.path(), &state, &[]);
    let ledger = &report["ledger"];
    let plugin = ("command-injection", "tests/command_plugins/shell.py");
    assert_eq!(
        flow_rows(&report),
        rows(&[(plugin.0, plugin.1, "app.py", "production")]),
        "{ledger}"
    );

    // `module.require` reads a relative path from the calling module, `require.main.require` from
    // the module the program was started with, which the code does not say: it is counted too.
    for (load, computed) in [("module.require", 0), ("require.main.require", 1)] {
        let t = copy_fixture("hostile/test_dir_dynamic_import");
        rewrite(
            &t,
            "server.js",
            "import(`./fixtures/routes/${name}.js`).then((routes) => app.use(routes.default));",
            &format!("app.use({load}(\"./fixtures/routes/\" + name).default);"),
        );
        let (report, _) = json_scan(t.path(), &state, &[]);
        let ledger = &report["ledger"];
        assert_eq!(layer(ledger, "test-scope")["work"], 0, "{load}: {ledger}");
        let flows = flow_rows(&report);
        assert_eq!(flows.len(), 1, "{load}: {flows:?}");
        assert_eq!(flows[0].3, "production", "{load}");
        let loads = layer(ledger, "test-scope:computed-module-loads");
        assert_eq!(loads["work"], computed, "{load}: {ledger}");
    }
}

#[test]
fn a_module_a_dynamic_import_with_a_fixed_prefix_covers_is_production_code() {
    // The hostile case `test_dir_dynamic_import`: production code loads route modules with
    // `import()` and a template literal whose fixed start is a directory under `fixtures/`. The
    // value of `import()` stays unknown, but its specifier's fixed start covers the route module,
    // so the module and its flow are production.
    let t = copy_fixture("hostile/test_dir_dynamic_import");
    let state = State::new();
    let (report, _) = json_scan(t.path(), &state, &[]);
    let ledger = &report["ledger"];
    assert_eq!(
        flow_rows(&report),
        rows(&[(
            "command-injection",
            "fixtures/routes/status.js",
            "fixtures/routes/status.js",
            "production"
        )]),
        "{ledger}"
    );
    assert_eq!(layer(ledger, "test-scope")["work"], 0, "{ledger}");
    assert_eq!(
        layer(ledger, "test-scope:computed-module-loads")["work"],
        0,
        "{ledger}"
    );

    // The twin's specifier starts with another directory, which covers no module of the case:
    // the route module stays test code, and its flow is in test scope.
    let t = copy_fixture("hostile/test_dir_dynamic_import_uncovered");
    let (report, _) = json_scan(t.path(), &state, &["--include-tests"]);
    let ledger = &report["ledger"];
    assert_eq!(
        flow_rows(&report),
        rows(&[(
            "command-injection",
            "fixtures/routes/status.js",
            "fixtures/routes/status.js",
            "test"
        )]),
        "{ledger}"
    );
    assert_eq!(layer(ledger, "test-scope")["work"], 1, "{ledger}");
    assert_eq!(
        layer(ledger, "test-scope:computed-module-loads")["work"],
        0,
        "{ledger}"
    );
}

/// The state and work of a ledger row.
fn state_and_work(ledger: &Value, name: &str) -> (Value, Value) {
    let row = layer(ledger, name);
    (row["state"].clone(), row["work"].clone())
}

#[test]
fn a_module_a_load_relative_to_a_named_package_covers_is_production_code() {
    // The hostile case `test_dir_relative_loader`: production code loads each plugin by a
    // relative name and names the package it starts from, one under `tests/`. The name is read
    // against that package, never against the calling module's own.
    let production = rows(&[(
        "command-injection",
        "tests/command_plugins/shell.py",
        "app.py",
        "production",
    )]);
    let state = State::new();
    let t = copy_fixture("hostile/test_dir_relative_loader");
    let load = "importlib.import_module(\".\" + plugin, package=\"tests.command_plugins\")";
    let app = t.read("app.py");
    assert!(app.contains(load));
    for form in [
        load,
        "importlib.import_module(\".\" + plugin, \"tests.command_plugins\")",
        "importlib.import_module(\".shell\", package=\"tests.command_plugins\")",
        "importlib.import_module(\"..command_plugins.\" + plugin, package=\"tests.other\")",
    ] {
        t.write("app.py", &app.replace(load, form));
        let (report, _) = json_scan(t.path(), &state, &[]);
        let ledger = &report["ledger"];
        assert_eq!(flow_rows(&report), production, "{form}: {ledger}");
        assert_eq!(layer(ledger, "test-scope")["work"], 0, "{form}: {ledger}");
        assert_eq!(
            state_and_work(ledger, "test-scope:computed-module-loads"),
            (json!("ran"), json!(0)),
            "{form}"
        );
    }

    // The twin reads the package from the environment: the code does not say which module runs,
    // so the plugin stays test code, and the ledger counts the load and the production call that
    // lost its target. The same holds for a package that a keyword spread may hold.
    let t = copy_fixture("hostile/test_dir_relative_loader_configured");
    let load = "importlib.import_module(\".\" + plugin, package=os.environ[\"PLUGIN_PACKAGE\"])";
    let app = t.read("app.py");
    assert!(app.contains(load));
    for form in [
        load,
        "importlib.import_module(\".\" + plugin, **dict(os.environ))",
        "importlib.import_module(\".shell\", package=os.environ[\"PLUGIN_PACKAGE\"])",
    ] {
        t.write("app.py", &app.replace(load, form));
        let (report, _) = json_scan(t.path(), &state, &["--include-tests"]);
        let ledger = &report["ledger"];
        assert_eq!(flow_rows(&report), rows(&[]), "{form}: {ledger}");
        assert_eq!(layer(ledger, "test-scope")["work"], 1, "{form}: {ledger}");
        assert_eq!(
            layer(ledger, "test-scope:calls-left-out")["work"],
            1,
            "{form}: {ledger}"
        );
        assert_eq!(
            state_and_work(ledger, "test-scope:computed-module-loads"),
            (json!("ran"), json!(1)),
            "{form}"
        );
    }
}

#[test]
fn a_module_a_dynamic_import_names_through_a_path_alias_is_production_code() {
    // The hostile case `test_dir_alias_import`: the TypeScript configuration maps `@/*` to
    // `src/*`, and production code loads route modules with `import()` of an aliased specifier
    // whose fixed start is a directory under `src/fixtures/`.
    let route = "src/fixtures/routes/status.ts";
    let state = State::new();
    let t = copy_fixture("hostile/test_dir_alias_import");
    let load = "import(`@/fixtures/routes/${name}`)";
    let server = t.read("src/server.ts");
    assert!(server.contains(load));
    for form in [load, "import(\"@/fixtures/routes/status\")"] {
        t.write("src/server.ts", &server.replace(load, form));
        let (report, _) = json_scan(t.path(), &state, &[]);
        let ledger = &report["ledger"];
        assert_eq!(
            flow_rows(&report),
            rows(&[("command-injection", route, route, "production")]),
            "{form}: {ledger}"
        );
        assert_eq!(layer(ledger, "test-scope")["work"], 0, "{form}: {ledger}");
        assert_eq!(
            state_and_work(ledger, "test-scope:computed-module-loads"),
            (json!("ran"), json!(0)),
            "{form}"
        );
    }

    // The twin's specifier maps to another directory, which covers no module of the case: the
    // route module stays test code, and its flow is in test scope.
    let t = copy_fixture("hostile/test_dir_alias_import_uncovered");
    let (report, _) = json_scan(t.path(), &state, &["--include-tests"]);
    let ledger = &report["ledger"];
    let in_test_scope = rows(&[("command-injection", route, route, "test")]);
    assert_eq!(flow_rows(&report), in_test_scope, "{ledger}");
    assert_eq!(
        state_and_work(ledger, "test-scope:computed-module-loads"),
        (json!("ran"), json!(0))
    );

    // Without the configuration nothing says what `@/` stands for: the load is counted.
    std::fs::remove_file(t.path().join("tsconfig.json")).unwrap();
    let (report, _) = json_scan(t.path(), &state, &["--include-tests"]);
    let ledger = &report["ledger"];
    assert_eq!(flow_rows(&report), in_test_scope, "{ledger}");
    assert_eq!(
        state_and_work(ledger, "test-scope:computed-module-loads"),
        (json!("ran"), json!(1))
    );
}

#[test]
fn a_production_call_never_builds_a_library_subclass_a_unit_test_hands_it() {
    // The hostile case `test_stub_subclass`: production code wires a launcher class of its own,
    // and a unit test hands the same runner a subclass of the standard library's process class.
    // The runner's call in production code never builds the test's class, so that class's
    // library base does not make the call a shell sink.
    let t = copy_fixture("hostile/test_stub_subclass");
    let state = State::new();
    let (report, _) = json_scan(t.path(), &state, &[]);
    assert_eq!(flow_rows(&report), rows(&[]));
    // Without every import, test code cannot be told apart: the test's class stays a possible
    // callee, and its base makes the call a production finding.
    let out = common::scan_with_env(
        t.path(),
        &state,
        &["--format", "json"],
        &[("HUNTERKAI_SCAN_FAULTS", "imports")],
    );
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        flow_rows(&report),
        rows(&[("command-injection", "runner.py", "app.py", "production")])
    );
}

#[test]
fn without_the_imports_a_sink_in_test_code_does_not_decide_the_scope() {
    // When the imports could not be resolved, a test path production code imports cannot be told
    // from test code: only a finding whose every file is test code is in test scope.
    let t = snippet_tree();
    t.write("tests/__init__.py", "")
        .write("tests/test_snippets.py", SNIPPET_TEST);
    let state = State::new();
    let out = common::scan_with_env(
        t.path(),
        &state,
        &["--format", "json"],
        &[("HUNTERKAI_SCAN_FAULTS", "imports")],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{err}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        flow_rows(&report),
        rows(&[
            (
                "code-injection",
                "app/runner.py",
                "app/views.py",
                "production"
            ),
            (
                "code-injection",
                "tests/test_snippets.py",
                "app/views.py",
                "production"
            ),
        ])
    );
    assert_eq!(layer(&report["ledger"], "test-scope")["state"], "capped");
    assert_eq!(layer(&report["ledger"], "test-scope:findings")["work"], 0);
}

/// A project whose TypeScript configuration leaves `snippets/` out of the build. With
/// `imported`, production code imports the snippet.
fn build_excluded_tree(imported: bool) -> Tree {
    let server = if imported {
        "import variant from \"../snippets/variant\";\n\nexport const handlers = [variant];\n"
    } else {
        "export const port = 8080;\n"
    };
    let t = Tree::new();
    t.write(
        "tsconfig.json",
        r#"{"compilerOptions": {"outDir": "dist"}, "exclude": ["snippets", "dist"]}"#,
    )
    .write("src/server.ts", server)
    .write("snippets/variant.ts", JS_TEST_FLOW);
    t
}

/// The state and work of the `test-scope:build-excluded-kept` row.
fn build_excluded_row(report: &Value) -> (String, u64) {
    let row = layer(&report["ledger"], "test-scope:build-excluded-kept");
    (
        row["state"].as_str().unwrap().to_string(),
        row["work"].as_u64().unwrap(),
    )
}

#[test]
fn typescript_sources_the_build_leaves_out_are_counted_and_stay_in_production_scope() {
    let state = State::new();
    let snippet_flow = rows(&[(
        "command-injection",
        "snippets/variant.ts",
        "snippets/variant.ts",
        "production",
    )]);
    for trusted in [false, true] {
        let extra: &[&str] = if trusted { &["--trusted"] } else { &[] };
        let (report, _) = json_scan(build_excluded_tree(false).path(), &state, extra);
        assert_eq!(flow_rows(&report), snippet_flow, "trusted: {trusted}");
        assert_eq!(build_excluded_row(&report), ("ran".to_string(), 1));
    }

    // Production code imports the snippet: the build leaves it out, but it runs.
    let (report, _) = json_scan(build_excluded_tree(true).path(), &state, &[]);
    assert_eq!(flow_rows(&report), snippet_flow);
    assert_eq!(build_excluded_row(&report), ("ran".to_string(), 0));

    // Without the imports, whether production code imports it is not known.
    let out = common::scan_with_env(
        build_excluded_tree(false).path(),
        &state,
        &["--format", "json"],
        &[("HUNTERKAI_SCAN_FAULTS", "imports")],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(flow_rows(&report), snippet_flow);
    assert_eq!(build_excluded_row(&report), ("capped".to_string(), 0));

    // Without a project configuration there is nothing to decide, and no row.
    let t = build_excluded_tree(false);
    std::fs::remove_file(t.path().join("tsconfig.json")).unwrap();
    let (report, _) = json_scan(t.path(), &state, &[]);
    assert!(
        !report["ledger"]["layers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["name"] == "test-scope:build-excluded-kept")
    );
}

/// The work of the ledger row `name`, or `None` when the report has no such row.
fn layer_work(report: &Value, name: &str) -> Option<u64> {
    report["ledger"]["layers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["name"] == name)
        .and_then(|l| l["work"].as_u64())
}

/// The hostile case `ts_build_excluded_data` with `server` added to its server module, which
/// also reads the samples as text and returns them in a JSON response.
fn sample_tree(server: &str) -> Tree {
    let t = copy_fixture("hostile/ts_build_excluded_data");
    let base = t.read("src/server.ts");
    let text = base.replace("app.listen(3000);", &format!("{server}\napp.listen(3000);"));
    assert_ne!(text, base);
    t.write("src/server.ts", &text);
    t
}

/// Scan `t`, whose sample lies at `sample`, trusted and as an audit scan: the sample's flow is a
/// production finding that sets the exit code, and `left_out` files are counted as left out by
/// the build.
fn assert_sample_is_production(t: &Tree, sample: &str, left_out: u64, what: &str) {
    let state = State::new();
    for mode in [&["--trusted"][..], &[]] {
        let mut args = mode.to_vec();
        args.push("--include-tests");
        let (report, _) = json_scan(t.path(), &state, &args);
        let ledger = &report["ledger"];
        let flows: Vec<_> = flow_rows(&report)
            .into_iter()
            .filter(|r| r.1 == sample)
            .collect();
        assert_eq!(
            flows,
            rows(&[("command-injection", sample, sample, "production")]),
            "{what} {mode:?}: {ledger}"
        );
        assert_eq!(
            layer_work(&report, "test-scope:build-excluded-kept"),
            Some(left_out),
            "{what} {mode:?}: {ledger}"
        );
        assert_eq!(layer_work(&report, "test-scope"), Some(0), "{what}");
        let mut args = mode.to_vec();
        args.extend(["--fail-on", "all"]);
        let out = scan(t.path(), &state, &args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{what} {mode:?}: {err}");
    }
}

#[test]
fn a_source_the_build_leaves_out_stays_production_code_when_production_code_reads_it() {
    // A compiler exclusion does not show that a file never runs, and neither does a read of its
    // text: the same application may run the file in any of these ways, each by a path or a
    // text the scan does not follow back to the file. So the rule counts such files and never
    // moves them out of production scope.
    const SAMPLE: &str = "snippets/ping.ts";
    for (what, server) in [
        ("only read as text", ""),
        (
            "import() of a joined path",
            "void import(path.join(SNIPPET_DIR, `${process.env.SAMPLE}.ts`));\n",
        ),
        (
            "require() of a joined path",
            "require(path.join(SNIPPET_DIR, `${process.env.SAMPLE}.ts`));\n",
        ),
        (
            "a child process",
            "import { fork } from \"child_process\";\n\
             fork(path.join(SNIPPET_DIR, `${process.env.SAMPLE}.ts`));\n",
        ),
        (
            "a worker thread",
            "import { Worker } from \"worker_threads\";\n\
             new Worker(path.join(SNIPPET_DIR, `${process.env.SAMPLE}.ts`));\n",
        ),
        (
            "text evaluated through a mapped listing",
            "import vm from \"vm\";\n\
             const files = readdirSync(SNIPPET_DIR).map((name) => path.join(SNIPPET_DIR, name));\n\
             for (const file of files) vm.runInNewContext(readFileSync(file, \"utf8\"));\n",
        ),
        (
            "a stream copied into another directory",
            "import { createReadStream, createWriteStream } from \"fs\";\n\
             for (const name of readdirSync(SNIPPET_DIR)) {\n  \
               createReadStream(path.join(SNIPPET_DIR, name)).pipe(\n    \
                 createWriteStream(path.join(\"generated\", name)));\n}\n",
        ),
        (
            "text compiled as a module",
            "import Module from \"module\";\n\
             for (const name of readdirSync(SNIPPET_DIR)) {\n  \
               const code = readFileSync(path.join(SNIPPET_DIR, name), \"utf8\");\n  \
               new Module(name)._compile(code, name);\n}\n",
        ),
    ] {
        assert_sample_is_production(&sample_tree(server), SAMPLE, 1, what);
    }

    // A listing of every depth: the read names the sample by a value with a slash in it.
    let nested = "snippets/net/ping.ts";
    let t = sample_tree(
        "import vm from \"vm\";\n\
         app.get(\"/net/:name\", (req, res) => {\n  \
           res.json({ code: readFileSync(path.join(SNIPPET_DIR, \"net\", req.params.name), \"utf8\") });\n\
         });\n\
         for (const rel of readdirSync(SNIPPET_DIR, { recursive: true }) as string[]) {\n  \
           vm.runInNewContext(readFileSync(path.join(SNIPPET_DIR, rel), \"utf8\"));\n}\n",
    );
    t.write(nested, &t.read(SAMPLE));
    std::fs::remove_file(t.path().join(SAMPLE)).unwrap();
    assert_sample_is_production(&t, nested, 1, "a recursive listing");
}

#[test]
fn a_source_a_manifest_or_a_configuration_selects_is_not_left_out_by_the_build() {
    const SAMPLE: &str = "snippets/ping.ts";
    let edit = |path: &str, from: &str, to: &str| {
        let t = sample_tree("");
        let base = t.read(path);
        let text = base.replace(from, to);
        assert_ne!(text, base, "{path}: {from}");
        t.write(path, &text);
        t
    };
    let script = |command: &str| {
        edit(
            "package.json",
            "\"build\": \"tsc\"",
            &format!("\"build\": \"tsc\", \"samples\": \"{command}\""),
        )
    };
    let exports = |target: &str| {
        edit(
            "package.json",
            "\"private\": true",
            &format!("\"private\": true, \"exports\": {{\"./samples/*\": \"{target}\"}}"),
        )
    };
    let configuration = |path: &str, text: &str| {
        let t = sample_tree("");
        t.write(path, text);
        t
    };
    for (what, t) in [
        ("a script", script("ts-node snippets/ping.ts")),
        (
            "a script that changes directory",
            script("cd snippets && ts-node ping.ts"),
        ),
        ("an exports wildcard", exports("./snippets/*.ts")),
        (
            "an exports wildcard after text",
            exports("./snippets/p*.ts"),
        ),
        (
            "an import",
            sample_tree("import ping from \"../snippets/ping\";\napp.use(ping);\n"),
        ),
        (
            "a configuration of its own",
            configuration("snippets/tsconfig.json", "{\"include\": [\"*.ts\"]}"),
        ),
        (
            "a configuration elsewhere",
            configuration("config/tsconfig.json", "{\"include\": [\"../snippets\"]}"),
        ),
        (
            "a configuration elsewhere, from its own directory",
            configuration(
                "config/tsconfig.json",
                "{\"include\": [\"${configDir}/../snippets\"]}",
            ),
        ),
    ] {
        assert_sample_is_production(&t, SAMPLE, 0, what);
    }
}

/// The query helper of the occurrence-id test: a sink production code and a unit test share.
const STORE: &str = r#"import sqlite3


def find_order(number):
    conn = sqlite3.connect("orders.db")
    cur = conn.cursor()
    cur.execute("SELECT id FROM orders WHERE number = '%s'" % number)
    return cur.fetchall()
"#;

/// A production route that looks an order up by the query string.
const STORE_API: &str = r#"from flask import Flask, request

from app.store import find_order

app = Flask(__name__)

# The order numbers come from the storefront, which sends them as they are printed on the
# receipt, so the route takes any text and leaves the lookup to the store.


@app.route("/orders")
def orders():
    return {"rows": find_order(request.args.get("number", ""))}
"#;

/// A unit test whose own handler hands the same source to the helper, at a smaller offset.
const STORE_TEST: &str = r#"from flask import request

from app.store import find_order


def handler():
    return find_order(request.args["q"])
"#;

#[test]
fn a_new_unit_test_never_changes_the_id_of_a_production_finding() {
    let t = Tree::new();
    t.write("app/__init__.py", "")
        .write("app/store.py", STORE)
        .write("app/api.py", STORE_API);
    let state = State::new();
    let ids = |report: &Value| -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["claim_type"] == "flow")
            .map(|f| {
                (
                    f["source"]["path"].as_str().unwrap().to_string(),
                    f["occurrence_id"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        out.sort();
        out
    };
    let (base, _) = json_scan(t.path(), &state, &["--include-tests"]);
    let before = ids(&base);
    assert_eq!(before.len(), 1, "{before:?}");
    assert_eq!(before[0].0, "app/api.py");
    let reports = Tree::new();
    reports.write("base.json", &serde_json::to_string(&base).unwrap());

    t.write("tests/__init__.py", "")
        .write("tests/test_store.py", STORE_TEST);
    let (report, _) = json_scan(t.path(), &state, &["--include-tests"]);
    assert_eq!(
        flow_rows(&report),
        rows(&[
            ("sql-injection", "app/store.py", "app/api.py", "production"),
            (
                "sql-injection",
                "app/store.py",
                "tests/test_store.py",
                "test"
            ),
        ])
    );
    // The production finding keeps its id, and the test's finding has one of its own.
    let after = ids(&report);
    assert_eq!(after[0], before[0]);
    assert_ne!(after[1].1, before[0].1);

    // So a change that only adds the test brings no new finding.
    reports.write("changed.txt", "tests/__init__.py\ntests/test_store.py\n");
    let changed = reports.path().join("changed.txt");
    let base_report = reports.path().join("base.json");
    let out = scan(
        t.path(),
        &state,
        &[
            "--changed-files",
            changed.to_str().unwrap(),
            "--base-results",
            base_report.to_str().unwrap(),
            "--fail-on",
            "all",
        ],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");

    // The test alone has the same finding with the same id: nothing of production code is in it.
    std::fs::remove_file(t.path().join("app/api.py")).unwrap();
    let (report, _) = json_scan(t.path(), &state, &["--include-tests"]);
    assert_eq!(ids(&report), vec![after[1].clone()]);
}
