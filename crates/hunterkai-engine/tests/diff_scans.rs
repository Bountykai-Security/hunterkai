//! Diff scans end to end: Git repositories made here, scanned by the engine binary with
//! `--diff` and `--changed-files` and over JSON-RPC. The whole tree is analysed; the reports
//! list the findings whose evidence touches the change (or that are new since the base results);
//! a base that cannot be read lists every finding and says why; `--fail-on` counts new findings,
//! and fails on a changed source file that an ignore rule hides.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::{
    Client, JS_VULNERABLE, PY_FIXED, PY_VULNERABLE, State, Tree, file_status, scan, scan_id_of,
};
use serde_json::{Value, json};

/// A view that runs a shell command built from the query string.
const PY_COMMAND: &str = r#"import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    subprocess.call("ping -c 1 " + host, shell=True)
    return {"ok": True}
"#;

/// The same view with an argument vector and no shell.
const PY_COMMAND_FIXED: &str = r#"import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    subprocess.call(["ping", "-c", "1", "--", host])
    return {"ok": True}
"#;

/// Plausible findings fail a run too. A flow through a helper is one where its rule is held for
/// findings that pass through functions.
const FAIL_ON: [&str; 2] = [
    "--fail-on",
    "validated,validated-policy,misuse-present,candidate,plausible",
];

/// A query helper whose callers decide what reaches it.
const PY_DB: &str = r#"import sqlite3


def find_user(name):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE name = '%s'" % name)
    return cur.fetchall()
"#;

const PY_CALLER_CONSTANT: &str = r#"from flask import Flask

from app.db import find_user

app = Flask(__name__)


@app.route("/admins")
def admins():
    return {"rows": find_user("admin")}
"#;

const PY_CALLER_REQUEST: &str = r#"from flask import Flask, request

from app.db import find_user

app = Flask(__name__)


@app.route("/admins")
def admins():
    return {"rows": find_user(request.args.get("name", ""))}
"#;

const GIT: &str = if cfg!(windows) { "git.exe" } else { "git" };

fn git_program() -> PathBuf {
    let path = std::env::var_os("PATH").expect("a search path");
    std::env::split_paths(&path)
        .map(|d| d.join(GIT))
        .find(|p| p.is_file())
        .expect("git must be installed to test diff scans")
}

/// The test's own Git, with no user or system configuration.
fn git(dir: &Path, args: &[&str]) {
    let out = Command::new(git_program())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .args([
            "-c",
            "user.name=HunterKai Tests",
            "-c",
            "user.email=tests@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.autocrlf=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A repository whose `main` holds a vulnerable Python view and a vulnerable Express route,
/// with a `feature` branch checked out.
fn repository() -> Tree {
    let t = Tree::new();
    git(t.path(), &["init", "-q", "."]);
    t.write("app/__init__.py", "")
        .write("app/views.py", PY_VULNERABLE)
        .write("web/server.js", JS_VULNERABLE);
    git(t.path(), &["add", "-A"]);
    git(t.path(), &["commit", "-q", "-m", "base"]);
    git(t.path(), &["checkout", "-q", "-b", "feature"]);
    t
}

fn commit(t: &Tree, message: &str) {
    git(t.path(), &["add", "-A"]);
    git(t.path(), &["commit", "-q", "-m", message]);
}

fn report_of(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "no JSON report ({e}): {}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn report_of_file(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// (rule, path) of every finding a JSON report lists.
fn listed(report: &Value) -> Vec<(String, String)> {
    let mut rows: Vec<(String, String)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["class"].as_str().unwrap().to_string(),
                f["location"]["path"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn layer<'a>(report: &'a Value, name: &str) -> Option<&'a Value> {
    report["ledger"]["layers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["name"] == name)
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn a_diff_scan_lists_the_findings_the_change_touches_and_fails_on_new_ones() {
    let t = repository();
    t.write("app/search.py", PY_COMMAND);
    commit(&t, "add a ping view");
    let state = State::new();

    let full = scan(t.path(), &state, &["--format", "json"]);
    assert!(full.status.success(), "{}", stderr(&full));
    let full = report_of(&full);
    let everything = listed(&full);
    assert!(everything.len() >= 3, "{everything:?}");
    assert!(full.get("diff").is_none());

    let out = scan(t.path(), &state, &["--format", "json", "--diff", "main"]);
    assert_eq!(out.status.code(), Some(1), "a new candidate fails the run");
    let err = stderr(&out);
    assert!(err.contains("diff scan: 1 changed file;"), "{err}");
    assert!(err.contains("--fail-on: "), "{err}");
    let report = report_of(&out);
    assert_eq!(
        listed(&report),
        vec![("command-injection".to_string(), "app/search.py".to_string())]
    );
    assert_eq!(report["diff"]["state"], "applied");
    assert_eq!(report["diff"]["base"], "main");
    assert_eq!(report["diff"]["changed_files"], 1);
    assert_eq!(
        report["diff"]["total_findings"].as_u64().unwrap() as usize,
        everything.len()
    );
    assert_eq!(
        report["summary"]["outside_diff"].as_u64().unwrap() as usize,
        everything.len() - 1
    );
    let row = layer(&report, "diff").unwrap();
    assert_eq!(
        (row["state"].as_str(), row["work"].as_u64()),
        (Some("ran"), Some(1))
    );

    // The run keeps every finding; only its reports are a diff selection.
    let run = state.run(&scan_id_of(&out));
    let (stored, ledger) = common::stored(&run);
    assert_eq!(stored.len(), everything.len());
    assert!(ledger.layers.iter().any(|l| l.name == "diff"));

    // --fail-on none passes; a tier the new finding does not have passes.
    let out = scan(
        t.path(),
        &state,
        &["--format", "json", "--diff", "main", "--fail-on", "none"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = scan(
        t.path(),
        &state,
        &["--format", "json", "--diff", "main", "--fail-on", "assist"],
    );
    assert_eq!(out.status.code(), Some(0));

    // SARIF carries only the selection and says it is a diff scan, and against what.
    let out = scan(
        t.path(),
        &state,
        &["--format", "sarif", "--diff", "main", "--fail-on", "none"],
    );
    let sarif = report_of(&out);
    let run = &sarif["runs"][0];
    assert_eq!(run["results"].as_array().unwrap().len(), 1);
    assert_eq!(run["properties"]["hk.diff"]["state"], "applied");
    assert_eq!(run["properties"]["hk.diff"]["base"], "main");
    assert_eq!(run["properties"]["hk.diff"]["source"], "git");
    assert!(
        run["properties"]["hk.diff"]["base_commit"]
            .as_str()
            .is_some_and(|c| c.len() == 40)
    );
    assert_eq!(
        run["results"][0]["properties"]["hk.diff"]["touches_change"],
        true
    );
}

#[test]
fn the_fixed_twin_of_a_change_selects_nothing() {
    let t = repository();
    t.write("app/search.py", PY_COMMAND_FIXED);
    commit(&t, "add a safe ping view");
    let state = State::new();
    let out = scan(t.path(), &state, &["--format", "text", "--diff", "main"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Diff scan against main"), "{text}");
    assert!(text.contains("No finding to list"), "{text}");
    assert!(
        !text.contains("Routes"),
        "a diff scan is about the change: {text}"
    );
    for (format, heading) in [("text", "\nRoutes: "), ("md", "\n## Routes\n")] {
        let args = ["--format", format, "--diff", "main"];
        let out = scan(t.path(), &state, &args);
        assert!(!String::from_utf8_lossy(&out.stdout).contains(heading));
        let out = scan(t.path(), &state, &[&args[..], &["--routes"]].concat());
        assert!(String::from_utf8_lossy(&out.stdout).contains(heading));
    }
    assert!(text.contains("This does not mean the code is secure."));
    assert!(!text.contains("No findings in"), "{text}");
}

#[test]
fn a_change_without_source_files_says_so_and_passes() {
    let t = repository();
    t.write("docs/guide.md", "# Guide\n");
    commit(&t, "write the guide");
    let state = State::new();
    let out = scan(t.path(), &state, &["--format", "text", "--diff", "main"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains(
            "Nothing in this change was analysed as code: it adds or edits no Python or \
             JavaScript/TypeScript file that this scan analysed, and no listed finding touches \
             it. The rest of the tree has "
        ),
        "{text}"
    );
    assert!(text.contains("This does not mean the code is secure."));
}

/// A script the scan skips is still a script: the report never says that the change has none,
/// and it says what kind of file was left out.
#[test]
fn a_change_to_a_skipped_script_says_that_files_were_left_out() {
    let t = repository();
    t.write("web/app.min.js", &"function a(b){return b}".repeat(400));
    commit(&t, "update the bundled script");
    let state = State::new();
    let lists = tempfile::tempdir().unwrap();
    let list = lists.path().join("changed.txt");
    std::fs::write(&list, "web/app.min.js\n").unwrap();
    for base in [
        ["--diff", "main"],
        ["--changed-files", list.to_str().unwrap()],
    ] {
        let out = scan(
            t.path(),
            &state,
            &[&["--format", "text"], &base[..]].concat(),
        );
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains(
                "JavaScript/TypeScript file that this scan analysed, and no listed finding \
                 touches it. Of the whole tree, 1 file was left out: minified (1)."
            ),
            "{text}"
        );
    }
}

/// A change that adds a file together with a rule that ignores it hides nothing: the index lists
/// the file.
#[test]
fn a_change_cannot_hide_a_file_behind_its_own_ignore_rule() {
    let t = repository();
    t.write("app/search.py", PY_COMMAND);
    commit(&t, "add a ping view");
    let state = State::new();
    let args = ["--format", "json", "--diff", "main"];
    let plain = scan(t.path(), &state, &args);

    t.write(".gitignore", "search.py\n");
    commit(&t, "ignore the ping view");
    let hidden = scan(t.path(), &state, &args);
    for out in [plain, hidden] {
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        let report = report_of(&out);
        assert_eq!(
            listed(&report),
            vec![("command-injection".to_string(), "app/search.py".to_string())]
        );
        assert!(report["diff"].get("skipped_changes").is_none());
    }
}

/// Where no index says what the repository holds, a trusted scan applies the ignore rules. A run
/// that fails on findings then fails on a changed file they hide, whatever is in it.
#[test]
fn a_changed_file_that_an_ignore_rule_hides_fails_the_run_and_is_named() {
    let t = repository();
    t.write("app/quiet.py", "LIMIT = 10\n")
        .write("app/gen/table.py", "ROWS = 3\n");
    git(t.path(), &["add", "-A"]);
    t.write("app/.gitignore", "quiet.py\ngen/\n");
    commit(&t, "add settings");
    let state = State::new();
    let app = t.path().join("app");
    let trusted = ["--format", "json", "--diff", "main", "--trusted"];
    let out = scan(&app, &state, &trusted);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains(
            "--fail-on: 2 changed source files were not analysed because an ignore rule of the \
             repository matches them: gen (1 file, ignored by .gitignore), quiet.py (ignored by \
             .gitignore)"
        ),
        "{err}"
    );
    let report = report_of(&out);
    assert!(listed(&report).is_empty());
    let skipped = &report["diff"]["skipped_changes"];
    assert_eq!(
        (&skipped["files"], &skipped["ignored"]),
        (&json!(2), &json!(2))
    );
    assert_eq!(
        skipped["named"][1],
        json!({ "path": "quiet.py", "status": "skipped", "rule": "git-ignored" })
    );

    // Without tiers to fail on it is only said.
    let out = scan(
        &app,
        &state,
        &[&trusted[..], &["--fail-on", "none"]].concat(),
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stderr(&out).contains("and 2 changed source files that were not analysed"));

    // An untrusted scan does not take the rules' word: the files are analysed.
    let out = scan(&app, &state, &["--format", "json", "--diff", "main"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let report = report_of(&out);
    assert!(report["diff"].get("skipped_changes").is_none());
    assert_eq!(report["diff"]["changed_source_files"], 2);
}

/// A change to a workflow alone holds no source file, so the report says itself when nobody
/// checked it.
#[test]
fn a_changed_workflow_that_cannot_be_read_is_named() {
    let path = ".github/workflows/release.yml";
    let t = repository();
    t.write(path, "on: push\njobs: {}\n");
    commit(&t, "add a workflow");
    let state = State::new();
    let args = |format| ["--format", format, "--diff", "main"];
    let readable = scan(t.path(), &state, &args("json"));
    assert!(
        report_of(&readable)["diff"]
            .get("unread_workflows")
            .is_none()
    );

    t.write(path, "on: push\njobs: {\n");
    commit(&t, "break the workflow");
    let report = report_of(&scan(t.path(), &state, &args("json")));
    assert_eq!(report["diff"]["changed_source_files"], 0);
    assert_eq!(
        report["diff"]["unread_workflows"],
        json!({"files": 1, "ignored": 0, "named": [
            {"path": path, "status": "partial", "reason": "parse-errors", "ranges": []}
        ]})
    );
    let said = "1 changed workflow file was not checked completely";
    for format in ["text", "md"] {
        let out = scan(t.path(), &state, &args(format));
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let line = text.lines().find(|l| l.contains(said)).expect(&text);
        assert!(line.contains("release.yml"), "{line}");
        let reason = "(code that HunterKai's parser could not read)";
        assert!(line.contains(reason), "{line}");
    }
}

/// A script without an extension is source code too: its `#!` line says so.
#[test]
fn a_changed_script_that_an_ignore_rule_hides_fails_the_run_and_is_named() {
    let t = repository();
    t.write("app/run", "#!/usr/bin/env python3\nLIMIT = 10\n")
        .write("app/bin/serve", "#!/usr/bin/env node\nlet rows = 3;\n")
        .write("app/bin/deploy", "#!/bin/sh\nexit 0\n");
    git(t.path(), &["add", "-A"]);
    t.write("app/.gitignore", "run\nbin/\n");
    commit(&t, "add scripts");
    let state = State::new();
    let app = t.path().join("app");
    let args = ["--format", "text", "--diff", "main", "--trusted"];
    let out = scan(&app, &state, &args);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains(
            "--fail-on: 2 changed source files were not analysed because an ignore rule of the \
             repository matches them: bin (1 file, ignored by .gitignore), run (ignored by \
             .gitignore)"
        ),
        "{err}"
    );
    // The report of a whole scan names them as well.
    let out = scan(&app, &state, &["--format", "text", "--trusted"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains(
            "Ignore rules of the repository left out 1 source file (run) and 1 folder (bin)."
        ),
        "{text}"
    );
}

/// Bundles and dependencies change in ordinary pull requests: they are named, and fail nothing.
#[test]
fn a_changed_bundle_or_dependency_is_named_and_passes() {
    let t = repository();
    t.write("web/app.min.js", &"function a(b){return b}".repeat(400))
        .write("node_modules/lib/index.js", "module.exports = 1;\n")
        .write("node_modules/lib/util.js", "module.exports = 2;\n");
    commit(&t, "update the bundle and a dependency");
    let state = State::new();
    let out = scan(t.path(), &state, &["--format", "text", "--diff", "main"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains(
            "3 changed source files were not analysed: node_modules (2 files, vendored or \
             installed dependency), web/app.min.js (minified)."
        ),
        "{text}"
    );
}

/// The code of a packed script stays unread, but its text is searched for keys. A change that brings
/// one with a key lists the finding and fails; a later change of something else does not.
#[test]
fn a_key_in_a_changed_packed_script_is_listed() {
    let t = repository();
    // Assembled here, so this file holds no key that a service would report.
    let key = ["sk", "live", "FEDCBAfedcba9876543210"].join("_");
    let code = "function a(b){return b}".repeat(400);
    t.write("web/till.min.js", &format!("{code}var k=\"{key}\";\n"));
    commit(&t, "add the packed till");
    let state = State::new();
    let lists = tempfile::tempdir().unwrap();
    let list = lists.path().join("changed.txt");
    std::fs::write(&list, "web/till.min.js\n").unwrap();
    let scan_from = |base: [&str; 2]| {
        let out = scan(
            t.path(),
            &state,
            &[&["--format", "json"], &base[..]].concat(),
        );
        (out.status.code(), listed(&report_of(&out)))
    };
    let found = vec![(
        "hardcoded-secret".to_string(),
        "web/till.min.js".to_string(),
    )];
    for base in [
        ["--diff", "main"],
        ["--changed-files", list.to_str().unwrap()],
    ] {
        assert_eq!(scan_from(base), (Some(1), found.clone()), "{base:?}");
    }

    git(t.path(), &["branch", "-q", "-f", "main"]);
    t.write("web/app.js", "export const name = 'till';\n");
    commit(&t, "name the till");
    assert_eq!(scan_from(["--diff", "main"]), (Some(0), Vec::new()));
}

/// A link is never followed. A change that puts one in the place of a source file, with the code in
/// a file no scan reads as source, is told as it is and fails nothing.
#[cfg(unix)]
#[test]
fn a_changed_link_with_the_name_of_a_source_file_is_named_and_passes() {
    let t = repository();
    t.write("app/view.txt", PY_COMMAND);
    std::fs::remove_file(t.path().join("app/views.py")).unwrap();
    for link in ["app/search.py", "app/views.py"] {
        std::os::unix::fs::symlink("view.txt", t.path().join(link)).unwrap();
    }
    commit(&t, "serve both views from one file");
    let state = State::new();
    let out = scan(t.path(), &state, &["--format", "text", "--diff", "main"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains(
            "2 changed source files were not analysed: app/search.py (symbolic link), \
             app/views.py (symbolic link)."
        ),
        "{text}"
    );
}

#[test]
fn a_flow_into_an_unchanged_file_is_selected_through_its_changed_source() {
    let t = repository();
    t.write("app/db.py", PY_DB)
        .write("app/admin.py", PY_CALLER_CONSTANT);
    commit(&t, "query helper");
    git(t.path(), &["branch", "-q", "-f", "main"]);
    t.write("app/admin.py", PY_CALLER_REQUEST);
    commit(&t, "filter admins by name");
    let state = State::new();
    let out = scan(
        t.path(),
        &state,
        &["--format", "json", "--diff", "main", "--fail-on", "none"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let report = report_of(&out);
    let findings = report["findings"].as_array().unwrap();
    let cross = findings
        .iter()
        .find(|f| f["location"]["path"] == "app/db.py")
        .unwrap_or_else(|| panic!("the cross-file flow is not selected: {report}"));
    assert_eq!(cross["source"]["path"], "app/admin.py");
    assert!(
        findings
            .iter()
            .all(|f| f["location"]["path"] != "app/views.py"),
        "the unchanged view's finding stays out"
    );
}

#[test]
fn an_unreadable_base_lists_every_finding_and_says_why() {
    let t = Tree::new();
    t.write("app/views.py", PY_VULNERABLE)
        .write("web/server.js", JS_VULNERABLE);
    let state = State::new();
    let full = report_of(&scan(t.path(), &state, &["--format", "json"]));
    let out = scan(t.path(), &state, &["--format", "json", "--diff", "main"]);
    assert_eq!(out.status.code(), Some(1), "every finding counts as new");
    let err = stderr(&out);
    assert!(
        err.contains("the change set could not be read") && err.contains("every finding"),
        "{err}"
    );
    let report = report_of(&out);
    assert_eq!(listed(&report), listed(&full));
    assert_eq!(report["diff"]["state"], "base-unavailable");
    let reason = report["diff"]["reason"].as_str().unwrap();
    assert!(reason.contains("not inside a Git working tree"), "{reason}");
    let row = layer(&report, "diff").unwrap();
    assert_eq!(row["state"], "unavailable");
    let statement = report["summary"]["diff_statement"].as_str().unwrap();
    assert!(statement.contains("could not be read"), "{statement}");

    let out = scan(t.path(), &state, &["--format", "text", "--diff", "main"]);
    let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
    assert!(
        !text.contains("no new") && !text.contains("unchanged"),
        "{text}"
    );

    // An unknown revision in a real repository is unavailable too, never "nothing changed".
    let repo = repository();
    let out = scan(
        repo.path(),
        &state,
        &["--format", "json", "--diff", "origin/no-such-branch"],
    );
    let report = report_of(&out);
    assert_eq!(report["diff"]["state"], "base-unavailable");
    assert!(
        report["diff"]["reason"]
            .as_str()
            .unwrap()
            .contains("does not name a commit")
    );
    assert!(!listed(&report).is_empty());

    // Git runs in a repository that includes a file from elsewhere only when the user trusts it.
    let config = repo.path().join(".git").join("config");
    let text = std::fs::read_to_string(&config).unwrap() + "[include]\n\tpath = ../../more\n";
    std::fs::write(&config, text).unwrap();
    let args = ["--format", "json", "--diff", "main"];
    let report = report_of(&scan(repo.path(), &state, &args));
    assert_eq!(report["diff"]["state"], "base-unavailable");
    let reason = report["diff"]["reason"].as_str().unwrap();
    assert!(reason.contains(".git/config includes another"), "{reason}");
    let row = layer(&report, "diff").unwrap();
    assert_eq!(row["state"], "unavailable");
    assert!(!listed(&report).is_empty());
    let trusted = [&args[..], &["--trusted"]].concat();
    let report = report_of(&scan(repo.path(), &state, &trusted));
    assert_eq!(report["diff"]["state"], "applied");
}

#[test]
fn a_changed_file_list_selects_whole_files() {
    let t = repository();
    let state = State::new();
    let lists = tempfile::tempdir().unwrap();
    let list = lists.path().join("changed.txt");
    std::fs::write(&list, "web/server.js\r\nREADME.md\n").unwrap();
    let out = scan(
        t.path(),
        &state,
        &[
            "--format",
            "json",
            "--changed-files",
            list.to_str().unwrap(),
            "--fail-on",
            "none",
        ],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let report = report_of(&out);
    assert_eq!(
        listed(&report),
        vec![("command-injection".to_string(), "web/server.js".to_string())]
    );
    assert_eq!(report["diff"]["source"], "changed-files");
    assert_eq!(report["diff"]["unmatched_entries"], 1);
    assert_eq!(
        report["diff"]["unmatched_names"],
        serde_json::json!(["README.md"])
    );
    let statement = report["summary"]["diff_statement"].as_str().unwrap();
    assert!(
        statement.contains("1 listed path names no file of the scan (README.md)"),
        "{statement}"
    );
    assert!(report["diff"].get("base").is_none());

    // A list naming nothing of the scan cannot select: everything is listed, with the reason.
    std::fs::write(&list, "elsewhere/server.js\n").unwrap();
    let out = scan(
        t.path(),
        &state,
        &[
            "--format",
            "json",
            "--changed-files",
            list.to_str().unwrap(),
        ],
    );
    let report = report_of(&out);
    assert_eq!(report["diff"]["state"], "base-unavailable");
    let reason = report["diff"]["reason"].as_str().unwrap();
    assert!(reason.ends_with(": elsewhere/server.js"), "{reason}");
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn base_results_tell_new_findings_from_old_ones() {
    let t = repository();
    let state = State::new();
    let saved = tempfile::tempdir().unwrap();
    let base_report = saved.path().join("base.json");
    let out = scan(
        t.path(),
        &state,
        &[
            "--format",
            "json",
            "--output",
            base_report.to_str().unwrap(),
        ],
    );
    assert!(out.status.success(), "{}", stderr(&out));

    // The change edits the line the vulnerable view reads its source on, without fixing
    // anything: its finding is touched but old.
    let edited = PY_VULNERABLE.replace(
        "request.args.get(\"name\", \"\")",
        "request.args.get(\"name\", \"nobody\")",
    );
    assert_ne!(edited, PY_VULNERABLE);
    t.write("app/views.py", &edited);
    commit(&t, "count rows");
    let args = |extra: &[&str]| {
        let mut a = vec!["--format", "json", "--diff", "main"];
        a.extend_from_slice(extra);
        a.into_iter().map(String::from).collect::<Vec<_>>()
    };
    let run = |extra: &[&str]| {
        let a = args(extra);
        let refs: Vec<&str> = a.iter().map(String::as_str).collect();
        scan(t.path(), &state, &refs)
    };
    let without = run(&[]);
    assert_eq!(
        without.status.code(),
        Some(1),
        "without base results a touched finding counts as new"
    );
    let with = run(&["--base-results", base_report.to_str().unwrap()]);
    assert_eq!(
        with.status.code(),
        Some(0),
        "the base results show it is old: {}",
        stderr(&with)
    );
    let report = report_of(&with);
    assert_eq!(report["diff"]["base_results"]["state"], "read");
    assert_eq!(
        listed(&report),
        vec![("sql-injection".to_string(), "app/views.py".to_string())]
    );
    let selected = &report["diff"]["selected"][0];
    assert_eq!(selected["touches_change"], true);
    assert_eq!(selected["in_base"], true);
    assert_eq!(layer(&report, "diff-base-results").unwrap()["state"], "ran");

    // A new finding elsewhere is new and fails the run; SARIF marks both.
    t.write("app/search.py", PY_COMMAND);
    commit(&t, "add a ping view");
    let base_arg = base_report.to_str().unwrap();
    let out = scan(
        t.path(),
        &state,
        &[
            "--format",
            "sarif",
            "--diff",
            "main",
            "--base-results",
            base_arg,
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let sarif = report_of(&out);
    let mut states: Vec<(String, String)> = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                    .as_str()
                    .unwrap()
                    .to_string(),
                r["baselineState"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    states.sort();
    assert_eq!(
        states,
        vec![
            ("app/search.py".to_string(), "new".to_string()),
            ("app/views.py".to_string(), "unchanged".to_string())
        ]
    );

    // Unreadable base results are said to be so; nothing is called new from them.
    std::fs::write(saved.path().join("broken.json"), "{").unwrap();
    let broken = saved.path().join("broken.json");
    let out = scan(
        t.path(),
        &state,
        &[
            "--format",
            "json",
            "--diff",
            "main",
            "--base-results",
            broken.to_str().unwrap(),
        ],
    );
    let report = report_of(&out);
    assert_eq!(report["diff"]["base_results"]["state"], "unreadable");
    assert_eq!(
        layer(&report, "diff-base-results").unwrap()["state"],
        "unavailable"
    );
}

/// Write the JSON report of a full scan of `t` to `report`.
fn save_base_results(t: &Tree, state: &State, report: &Path) {
    let args = ["--format", "json", "--output", report.to_str().unwrap()];
    let out = scan(t.path(), state, &args);
    assert!(out.status.success(), "{}", stderr(&out));
}

#[test]
fn a_finding_that_production_code_starts_to_run_is_new_to_the_base() {
    let t = Tree::new();
    git(t.path(), &["init", "-q", "."]);
    t.write("app/__init__.py", "")
        .write("app/main.py", "import json\n")
        .write("tests/__init__.py", "")
        .write("tests/helpers.py", PY_VULNERABLE);
    git(t.path(), &["add", "-A"]);
    git(t.path(), &["commit", "-q", "-m", "base"]);
    git(t.path(), &["checkout", "-q", "-b", "feature"]);
    let state = State::new();
    let saved = tempfile::tempdir().unwrap();
    let base = saved.path().join("base.json");
    save_base_results(&t, &state, &base);
    let base_finding = report_of_file(&base)["findings"][0].clone();
    assert_eq!(base_finding["scope"], "test");

    let run = || {
        let base = base.to_str().unwrap();
        let args = ["--format", "json", "--diff", "main", "--base-results", base];
        scan(t.path(), &state, &args)
    };
    // A change that leaves the helper to the tests selects nothing.
    t.write("app/main.py", "import json\nimport sys\n");
    commit(&t, "read the arguments");
    let out = run();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(listed(&report_of(&out)).is_empty());

    // Now the application imports the helper, so it runs the finding.
    t.write(
        "app/main.py",
        "import json\n\nfrom tests.helpers import users\n",
    );
    commit(&t, "serve the users");
    let out = run();
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let report = report_of(&out);
    let selected = &report["diff"]["selected"][0];
    assert_eq!(selected["occurrence_id"], base_finding["occurrence_id"]);
    assert_eq!(selected["new_since_base"], true);
    assert_ne!(selected["touches_change"], true);
}

/// The exit status of a diff scan of `t` against `main`, with and without `base`, and the places
/// each one calls new (`path:line`).
fn new_places(t: &Tree, state: &State, base: &Path) -> Vec<(Option<i32>, Vec<String>)> {
    let plain = [&["--format", "json", "--diff", "main"][..], &FAIL_ON].concat();
    let with_base = [&plain[..], &["--base-results", base.to_str().unwrap()]].concat();
    [&plain[..], &with_base]
        .into_iter()
        .map(|args| {
            let out = scan(t.path(), state, args);
            let report = report_of(&out);
            let selected = report["diff"]["selected"].as_array().unwrap();
            let places = selected
                .iter()
                .flat_map(|s| s["new_places"].as_array().into_iter().flatten())
                .map(|l| {
                    let path = l["path"].as_str().unwrap();
                    format!("{path}:{}", l["span"]["start_line"])
                })
                .collect();
            (out.status.code(), places)
        })
        .collect()
}

#[test]
fn a_new_way_into_an_old_finding_fails_the_run_and_is_named() {
    let t = Tree::new();
    git(t.path(), &["init", "-q", "."]);
    let route = |path: &str| {
        format!(
            "\n\n@app.route(\"/{path}\")\ndef {path}():\n    \
             return {{\"rows\": find_user(request.args.get(\"name\", \"\"))}}\n"
        )
    };
    let views = |routes: &[&str]| {
        let routes: String = routes.iter().map(|r| route(r)).collect();
        format!(
            "from flask import Flask, request\n\nfrom app.db import find_user\n\n\
             app = Flask(__name__)\n{routes}"
        )
    };
    t.write("app/__init__.py", "")
        .write("app/db.py", PY_DB)
        .write("app/views.py", &views(&["users", "admins"]));
    git(t.path(), &["add", "-A"]);
    git(t.path(), &["commit", "-q", "-m", "base"]);
    git(t.path(), &["checkout", "-q", "-b", "feature"]);
    let state = State::new();
    let saved = tempfile::tempdir().unwrap();
    let base = saved.path().join("base.json");
    save_base_results(&t, &state, &base);

    // Lines above the routes, and the routes in another order, are the old ways in.
    let moved = views(&["admins", "users"]).replace("import find_user", "import find_user  # rows");
    t.write("app/views.py", &moved);
    commit(&t, "sort the routes");
    let [_, with_base] = new_places(&t, &state, &base).try_into().unwrap();
    assert_eq!(with_base, (Some(0), vec![]));

    t.write("app/views.py", &views(&["users", "admins", "guests"]));
    commit(&t, "list the guests");
    let guests = (Some(1), vec!["app/views.py:20".to_string()]);
    assert_eq!(new_places(&t, &state, &base), [guests.clone(), guests]);
    let base = base.to_str().unwrap();
    let args = ["--diff", "main", "--base-results", base];
    let shown = ["--show", "candidate,plausible"];
    let out = scan(t.path(), &state, &[&args[..], &shown].concat());
    let text = String::from_utf8_lossy(&out.stdout);
    let change = "change: touches the change; also in the base results; data also enters at \
                  app/views.py:20, which the base results do not list";
    assert!(text.contains(change), "{text}");
    let sarif = report_of(&scan(
        t.path(),
        &state,
        &[
            &args[..],
            &["--format", "sarif", "--sarif-include", "plausible"],
        ]
        .concat(),
    ));
    let result = &sarif["runs"][0]["results"][0];
    assert_eq!(result["baselineState"], "updated");
    let marks = &result["properties"]["hk.diff"];
    assert_eq!(marks["new_places"], json!(["app/views.py:20"]));
}

/// `path:line` of the last line of `text` that holds `what`.
fn place_of(path: &str, text: &str, what: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let line = lines.iter().rposition(|l| l.contains(what)).unwrap() + 1;
    format!("{path}:{line}")
}

/// What [`new_places`] says without and with base results when a change turns the files of `before`
/// into those of `after`.
fn new_places_of(
    before: &[(&str, &str)],
    after: &[(&str, &str)],
) -> [(Option<i32>, Vec<String>); 2] {
    let t = Tree::new();
    git(t.path(), &["init", "-q", "."]);
    for (path, text) in before {
        t.write(path, text);
    }
    git(t.path(), &["add", "-A"]);
    git(t.path(), &["commit", "-q", "-m", "base"]);
    git(t.path(), &["checkout", "-q", "-b", "feature"]);
    let state = State::new();
    let saved = tempfile::tempdir().unwrap();
    let base = saved.path().join("base.json");
    save_base_results(&t, &state, &base);
    for (path, text) in after {
        t.write(path, text);
    }
    commit(&t, "change");
    new_places(&t, &state, &base).try_into().unwrap()
}

#[test]
fn a_page_that_a_change_connects_to_an_old_finding_is_named() {
    let views = |export: &str| {
        format!(
            "from flask import Flask, request\n\nfrom app.db import find_user\n\n\
             app = Flask(__name__)\n\n\ndef narrow(name):\n    return str(int(name))\n\n\n\
             @app.route(\"/users\")\ndef users():\n    name = request.args.get(\"name\", \"\")\n    \
             return {{\"rows\": find_user(name)}}\n\n\n\
             @app.route(\"/export\")\ndef export():\n    name = request.args.get(\"id\", \"\")\n    \
             app.logger.info(\"export\")\n{export}"
        )
    };
    let find = "    return {\"rows\": find_user(name)}\n";
    let of_python = |before: &str, after: &str| {
        let before = views(before);
        let before = [
            ("app/__init__.py", ""),
            ("app/db.py", PY_DB),
            ("app/views.py", &before),
        ];
        new_places_of(&before, &[("app/views.py", &views(after))])
    };
    let named = || {
        (
            Some(1),
            vec![place_of("app/views.py", &views(""), "\"id\"")],
        )
    };
    // The line that reads the request stays as it is: the change calls the old query with it.
    let count = "    return {\"rows\": len(name)}\n";
    assert_eq!(of_python(count, find), [named(), named()]);
    let safe = "    return {\"rows\": find_user(narrow(name))}\n";
    assert_eq!(of_python(safe, find), [named(), named()]);
    // A line between the two is deleted, and none of its neighbours is one of them.
    let log = "    app.logger.info(\"rows\")\n";
    let narrowed = format!("    name = narrow(name)\n{log}{find}");
    let raw = format!("{log}{find}");
    assert_eq!(of_python(&narrowed, &raw), [named(), named()]);
    // The page was a way in before, and the change is not about it.
    let nothing = || (Some(0), vec![]);
    let logged = format!("{log}{log}{find}");
    assert_eq!(of_python(&raw, &logged), [nothing(), nothing()]);

    let server = |export: &str| {
        format!(
            "const express = require(\"express\");\nconst {{ list }} = require(\"./files\");\n\n\
             const app = express();\n\n\
             app.get(\"/files\", (req, res) => {{\n  list(req.query.folder, res);\n}});\n\n\
             app.get(\"/export\", (req, res) => {{\n  const folder = req.query.id;\n  \
             setImmediate(() => {{\n    {export}\n  }});\n}});\n\napp.listen(3000);\n"
        )
    };
    let files = "const { exec } = require(\"child_process\");\n\n\
                 function list(folder, res) {\n  \
                 exec(\"ls \" + folder, (err, out) => res.json({ out }));\n}\n\n\
                 module.exports = { list };\n";
    let before = server("res.json({ folder: Number(folder) });");
    let after = server("list(folder, res);");
    let named = || (Some(1), vec![place_of("server.js", &after, "query.id")]);
    let before = [("files.js", files), ("server.js", &before)];
    let got = new_places_of(&before, &[("server.js", &after)]);
    assert_eq!(got, [named(), named()]);
}

#[test]
fn base_results_tell_a_new_way_in_through_another_function_of_the_file() {
    let views = |staff: &str, all: &str, name: &str| {
        format!(
            "from flask import Flask, request\nfrom flask_login import login_required\n\n\
             from app.db import find_user\n\napp = Flask(__name__)\n\n\n\
             @app.route(\"/staff\")\n@login_required\ndef {name}():\n    \
             name = request.args.get(\"name\", \"\")\n    return {{\"rows\": {staff}}}\n\n\n\
             @app.route(\"/search\")\ndef search():\n    \
             name = request.args.get(\"name\", \"\")\n    return {{\"rows\": {all}}}\n"
        )
    };
    let (raw, safe) = ("find_user(name)", "find_user(str(int(name)))");
    let changed = |after: &str| {
        let before = views(raw, safe, "staff_search");
        let before = [
            ("app/__init__.py", ""),
            ("app/db.py", PY_DB),
            ("app/views.py", &before),
        ];
        let [_, with_base] = new_places_of(&before, &[("app/views.py", after)]);
        with_base
    };
    // Both functions read the request with the same line, which the change does not touch.
    let after = views(safe, raw, "staff_search");
    let read = place_of("app/views.py", &after, "args.get");
    assert_eq!(changed(&after), (Some(1), vec![read]));
    // The function of the base has another name now.
    let renamed = changed(&views(raw, safe, "search_staff"));
    assert_eq!(renamed, (Some(0), vec![]));
}

/// How many findings a diff scan selects when a change turns the files of `before` into those of
/// `after`. Each of them must fail the run.
fn selected_of(before: &[(&str, &str)], after: &[(&str, &str)]) -> usize {
    let t = Tree::new();
    git(t.path(), &["init", "-q", "."]);
    for (files, message) in [(before, "base"), (after, "change")] {
        for (path, text) in files {
            t.write(path, text);
        }
        commit(&t, message);
        git(t.path(), &["branch", message]);
    }
    let state = State::new();
    let args = [&["--format", "json", "--diff", "base"][..], &FAIL_ON].concat();
    let out = scan(t.path(), &state, &args);
    let report = report_of(&out);
    let selected = report["diff"]["selected"].as_array().unwrap().len();
    assert_eq!(
        out.status.code(),
        Some(i32::from(selected > 0)),
        "{report:#}"
    );
    selected
}

#[test]
fn a_change_of_a_call_between_two_steps_is_told_without_base_results() {
    // The line that reads the request and the statement stay as they are: the change is about the
    // call between them.
    let page = |lines: &str| {
        format!(
            "from flask import Flask, request\n\nfrom app.db import find_user\n\n\
             app = Flask(__name__)\n\n\ndef narrow(name):\n    return str(int(name))\n\n\n\
             def rows_of(name):\n    app.logger.info(\"rows\")\n    return find_user(name)\n\n\n\
             @app.route(\"/users\")\ndef users():\n    name = request.args.get(\"name\", \"\")\n    \
             app.logger.info(\"users\")\n{lines}"
        )
    };
    let of_page = |before: &str, after: &str| {
        let base = [
            ("app/__init__.py", ""),
            ("app/db.py", PY_DB),
            ("app/views.py", before),
        ];
        selected_of(&base, &[("app/views.py", after)])
    };
    let of_lines = |before: &str, after: &str| of_page(&page(before), &page(after));
    let (find, count) = (
        "    return find_user(name)\n",
        "    return str(len(name))\n",
    );
    assert_eq!(of_lines(count, find), 1);
    assert_eq!(of_lines("    return find_user(narrow(name))\n", find), 1);
    let on_two_lines = |name: &str| format!("    return find_user(\n        {name}\n    )\n");
    let (narrowed, raw) = (on_two_lines("narrow(name)"), on_two_lines("name"));
    assert_eq!(of_lines(&narrowed, &raw), 1);
    // What is deleted stands before the call, and no neighbour of it is a line of the evidence.
    let log = "    app.logger.info(\"find\")\n";
    let narrowed = format!("    name = narrow(name)\n{log}{find}");
    let raw = format!("{log}{find}");
    assert_eq!(of_lines(&narrowed, &raw), 1);
    // The call is one that a helper on the way makes.
    let through = page("    return rows_of(name)\n");
    let cleans = edited(
        &through,
        "    return find_user(name)",
        "    return find_user(narrow(name))",
    );
    assert_eq!(of_page(&cleans, &through), 1);
    // Beside the call the change says nothing about the finding.
    assert_eq!(of_lines(&raw, &format!("{log}{log}{find}")), 0);
    assert_eq!(
        of_page(&through, &edited(&through, "\"rows\"", "\"find\"")),
        0
    );

    let files = "const { exec } = require(\"child_process\");\n\n\
                 function list(folder, done) {\n  \
                 exec(\"ls \" + folder, (err, out) => done(err, out));\n}\n\n\
                 module.exports = { list };\n";
    let server = |call: &str, answer: &str| {
        format!(
            "const express = require(\"express\");\nconst {{ list }} = require(\"./files\");\n\n\
             const app = express();\n\napp.get(\"/files\", (req, res) => {{\n  \
             const folder = req.query.folder;\n  console.log(\"files\");\n  \
             {call}, (err, out) => {{\n    console.log(\"answer\");\n    {answer}\n    \
             res.json({{ out }});\n  }});\n}});\n\napp.listen(3000);\n"
        )
    };
    let of_server = |before: &str, after: &str| {
        let base = [("files.js", files), ("server.js", before)];
        selected_of(&base, &[("server.js", after)])
    };
    let raw = server("list(folder", "const tries = 1;");
    assert_eq!(
        of_server(&server("list(\"/srv\"", "const tries = 1;"), &raw),
        1
    );
    // The callback that is written into the call gets the answer.
    let answer = server("list(folder", "const tries = 2;");
    assert_eq!(of_server(&raw, &answer), 0);
}

/// `text` with `from`, which it holds once, as `to`.
fn edited(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "{from} in {text}");
    text.replace(from, to)
}

#[test]
fn a_change_that_only_deletes_a_protection_is_told_without_base_results() {
    let page = |clean: &str, count: &str, end: &str| {
        format!(
            "import shlex\nimport subprocess\n\nfrom flask import Flask, request\n\n\
             app = Flask(__name__)\n\n\n\
             @app.route(\"/ping\")\ndef ping():\n    host = request.args.get(\"host\", \"\")\n    \
             tries = 1\n    app.logger.info(\"ping\")\n{clean}    app.logger.info(\"start\")\n\
             {count}    limit = 5\n    \
             subprocess.call(\"ping -c 1 \" + host, shell=True)\n    app.logger.info(\"end\")\n\
             {end}    return \"ok\"\n"
        )
    };
    let clean = "    host = shlex.quote(host)\n";
    let selected = |path: &str, before: &str, after: &str| {
        let t = Tree::new();
        git(t.path(), &["init", "-q", "."]);
        t.write(path, before);
        commit(&t, "base");
        git(t.path(), &["branch", "-M", "main"]);
        git(t.path(), &["checkout", "-q", "-b", "feature"]);
        t.write(path, after);
        commit(&t, "change");
        let state = State::new();
        let out = scan(t.path(), &state, &["--format", "json", "--diff", "main"]);
        let report = report_of(&out);
        let selected = report["diff"]["selected"].as_array().unwrap().len();
        assert_eq!(out.status.code(), Some(selected as i32), "{report:#}");
        selected
    };
    let of_page = |before: &str, after: &str| selected("app.py", before, after);
    // No line beside the deleted one is a line of the evidence.
    assert_eq!(of_page(&page(clean, "", ""), &page("", "", "")), 1);
    // A deletion behind the last step, and a line that is only added between two.
    let end = "    tries = 2\n";
    assert_eq!(of_page(&page("", "", end), &page("", "", "")), 0);
    let count = "    tries = 3\n";
    assert_eq!(of_page(&page("", "", ""), &page("", count, "")), 0);
    // The command runs in a callback inside the handler: `clean` stands before it, `end` behind the
    // handler.
    let server = |clean: &str, end: &str| {
        format!(
            "const express = require(\"express\");\nconst fs = require(\"fs\");\n\
             const {{ exec }} = require(\"child_process\");\n\nconst app = express();\n\n\
             app.get(\"/list\", (req, res) => {{\n  let name = req.query.name;\n  \
             const tries = 1;\n  console.log(\"list\");\n{clean}  console.log(\"start\");\n  \
             const limit = 5;\n  fs.stat(\"/srv\", (err, info) => {{\n    console.log(info);\n    \
             exec(\"ls \" + name, (e, out) => res.json({{ out }}));\n  }});\n}});\n\n\
             const port = 3000;\n{end}app.listen(port);\n"
        )
    };
    let clean = "  name = String(Number(name));\n";
    let of_server = |before: &str, after: &str| selected("server.js", before, after);
    assert_eq!(of_server(&server(clean, ""), &server("", "")), 1);
    let end = "console.log(\"ready\");\n";
    assert_eq!(of_server(&server("", end), &server("", "")), 0);
}

#[test]
fn a_finding_a_change_makes_stronger_is_new_to_the_base() {
    let t = Tree::new();
    git(t.path(), &["init", "-q", "."]);
    let settings = "import os\n\nUSE_SHELL = os.environ.get(\"USE_SHELL\") == \"1\"\n";
    let shell = PY_COMMAND
        .replace(
            "import Flask, request\n",
            "import Flask, request\n\nfrom settings import USE_SHELL\n",
        )
        .replace("shell=True", "shell=USE_SHELL");
    assert_ne!(shell, PY_COMMAND);
    t.write("settings.py", settings).write("app.py", &shell);
    git(t.path(), &["add", "-A"]);
    git(t.path(), &["commit", "-q", "-m", "base"]);
    git(t.path(), &["checkout", "-q", "-b", "feature"]);
    let state = State::new();
    let saved = tempfile::tempdir().unwrap();
    let base = saved.path().join("base.json");
    save_base_results(&t, &state, &base);
    assert_eq!(report_of_file(&base)["findings"][0]["tier"], "plausible");

    t.write("settings.py", "USE_SHELL = True\n");
    commit(&t, "always use the shell");
    let args = ["--diff", "main", "--base-results", base.to_str().unwrap()];
    let out = scan(t.path(), &state, &args);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{text}");
    let change = "change: only Plausible in the base results";
    assert!(text.contains(change), "{text}");
}

#[test]
fn a_route_that_takes_the_place_of_another_is_new_to_the_base() {
    let server = |routes: &str| {
        format!(
            "const express = require(\"express\");\n\
             const {{ exec }} = require(\"child_process\");\n\n\
             const app = express();\n\n{routes}\napp.listen(3000);\n"
        )
    };
    let route = |start: &str| {
        format!("app.get({start}(req, res) => {{\n  exec(req.query.command);\n  res.end();\n}});\n")
    };
    let health = "app.get(\"/health\", (req, res) => {\n  res.json({ ok: true });\n});\n";
    let admin = route("\"/admin/run\", adminOnly, ");
    let t = Tree::new();
    git(t.path(), &["init", "-q", "."]);
    t.write("server.js", &server(&format!("{admin}{health}")));
    git(t.path(), &["add", "-A"]);
    git(t.path(), &["commit", "-q", "-m", "base"]);
    git(t.path(), &["checkout", "-q", "-b", "feature"]);
    let state = State::new();
    let saved = tempfile::tempdir().unwrap();
    let base = saved.path().join("base.json");
    save_base_results(&t, &state, &base);
    let run = || {
        let base = base.to_str().unwrap();
        let args = ["--format", "json", "--diff", "main", "--base-results", base];
        scan(t.path(), &state, &args)
    };

    t.write(
        "server.js",
        &server(&format!("{health}{}", route("\"/run\", "))),
    );
    commit(&t, "make the command public");
    let out = run();
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_ne!(report_of(&out)["diff"]["selected"][0]["in_base"], true);

    // The same route below the other one is the old finding.
    t.write("server.js", &server(&format!("{health}{admin}")));
    commit(&t, "keep the command for administrators");
    let out = run();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

#[test]
fn diff_options_are_checked() {
    let t = repository();
    let state = State::new();
    for bad in [
        vec!["--base-results", "base.json"],
        vec!["--diff", "main", "--changed-files", "list.txt"],
        vec!["--diff=-c"],
        vec!["--diff", "main branch"],
        vec!["--diff", "main", "--fail-on", "nope"],
        vec!["--diff", "main", "--fail-on", ""],
    ] {
        let out = scan(t.path(), &state, &bad);
        assert_eq!(out.status.code(), Some(2), "{bad:?}: {}", stderr(&out));
    }
    assert!(state.runs().is_empty(), "no scan ran");
}

#[test]
fn diff_scans_are_deterministic() {
    let t = repository();
    t.write("app/search.py", PY_COMMAND)
        .write("app/views.py", PY_FIXED);
    let state = State::new();
    let a = scan(t.path(), &state, &["--format", "json", "--diff", "main"]);
    let b = scan(t.path(), &state, &["--format", "json", "--diff", "main"]);
    let (fa, la) = common::stored(&state.run(&scan_id_of(&a)));
    let (fb, lb) = common::stored(&state.run(&scan_id_of(&b)));
    assert_eq!(fa, fb);
    assert_eq!(la, lb);
    let mut ra = report_of(&a);
    let mut rb = report_of(&b);
    for r in [&mut ra, &mut rb] {
        r["meta"] = Value::Null;
    }
    assert_eq!(ra, rb);
    // Uncommitted and untracked files count as changes.
    assert_eq!(ra["diff"]["changed_files"], 2);
    let _ = file_status(&ra, "app/search.py");
}

#[test]
fn the_sidecar_runs_diff_scans_and_filters_findings_by_scope() {
    let t = repository();
    t.write("app/search.py", PY_COMMAND);
    commit(&t, "add a ping view");
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let root = std::fs::canonicalize(t.path()).unwrap();
    let root = root.to_str().unwrap();
    let git = git_program();
    let result = c.ok(
        "scan",
        json!({"root": root, "config": {}, "diff": {"base": "main", "git": git}}),
    );
    let scan_id = result["scan_id"].as_str().unwrap().to_string();
    let diff = &result["summary"]["diff"];
    assert_eq!(diff["state"], "applied");
    assert_eq!(diff["source"], "git");
    assert_eq!(diff["base"], "main");
    assert_eq!(diff["changed_files"], 1);
    assert_eq!(diff["selected"]["total"], 1);
    assert_eq!(diff["new"]["total"], 1);
    let total = result["summary"]["findings"]["total"].as_u64().unwrap();
    assert!(total >= 3);

    let count = |c: &mut Client, scope: Option<&str>| {
        let mut params = json!({"scan_id": scan_id, "limit": 0});
        if let Some(s) = scope {
            params["scope"] = json!(s);
        }
        c.ok("findings", params)["total"].as_u64().unwrap()
    };
    assert_eq!(count(&mut c, None), total);
    assert_eq!(count(&mut c, Some("all")), total);
    assert_eq!(count(&mut c, Some("selected")), 1);
    assert_eq!(count(&mut c, Some("new")), 1);
    let (code, kind) = c.err("findings", json!({"scan_id": scan_id, "scope": "changed"}));
    assert_eq!((code, kind.as_str()), (-32602, "invalid_params"));

    let report = c.ok("report", json!({"scan_id": scan_id, "format": "sarif"}));
    let sarif: Value = serde_json::from_str(report["content"].as_str().unwrap()).unwrap();
    assert_eq!(sarif["runs"][0]["properties"]["hk.diff"]["base"], "main");
    assert_eq!(report["findings"], 1);

    for bad in [
        json!({"base": "-x"}),
        json!({"base": "main", "changed_files": "/x"}),
        json!({}),
        json!({"changed_files": "relative.txt"}),
        json!({"base": "main", "git": "git"}),
        json!({"changed_files": "/abs/list.txt", "git": "/usr/bin/git"}),
        json!({"base": "main", "fetch": true}),
        json!("main"),
    ] {
        let (code, kind) = c.err("scan", json!({"root": root, "diff": bad}));
        assert_eq!((code, kind.as_str()), (-32602, "invalid_params"), "{bad}");
    }

    // A full scan's findings are all in every scope.
    let full = c.ok("scan", json!({"root": root}));
    assert!(full["summary"].get("diff").is_none());
    let full_id = full["scan_id"].as_str().unwrap();
    let n = c.ok(
        "findings",
        json!({"scan_id": full_id, "scope": "new", "limit": 0}),
    )["total"]
        .as_u64()
        .unwrap();
    assert_eq!(n, total);
    c.close_and_wait();
}

#[test]
fn git_names_the_program_of_a_one_shot_diff_scan() {
    let t = repository();
    t.write("app/search.py", PY_COMMAND);
    commit(&t, "add a ping view");
    let state = State::new();
    let program = git_program();
    let git = program.to_str().unwrap();
    let out = scan(
        t.path(),
        &state,
        &[
            "--format",
            "json",
            "--diff",
            "main",
            "--git",
            git,
            "--fail-on",
            "none",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let report = report_of(&out);
    assert_eq!(report["diff"]["state"], "applied");
    assert_eq!(
        listed(&report),
        vec![("command-injection".to_string(), "app/search.py".to_string())]
    );

    // A relative program, and --git without a Git base, are usage errors: nothing runs.
    for bad in [
        vec!["--diff", "main", "--git", GIT],
        vec!["--git", git],
        vec!["--changed-files", "list.txt", "--git", git],
    ] {
        let out = scan(t.path(), &state, &bad);
        assert_eq!(out.status.code(), Some(2), "{bad:?}: {}", stderr(&out));
        assert!(stderr(&out).contains("--git"), "{bad:?}: {}", stderr(&out));
    }

    // A program inside the scanned tree is never run: the base is unavailable, every finding
    // is listed, and the report says why.
    t.write(&format!("tools/{GIT}"), "not a program");
    let inside = t.path().join("tools").join(GIT);
    let out = scan(
        t.path(),
        &state,
        &[
            "--format",
            "json",
            "--diff",
            "main",
            "--git",
            inside.to_str().unwrap(),
            "--fail-on",
            "none",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let report = report_of(&out);
    assert_eq!(report["diff"]["state"], "base-unavailable");
    let reason = report["diff"]["reason"].as_str().unwrap();
    assert!(reason.contains("inside the scanned tree"), "{reason}");
    assert!(listed(&report).len() >= 3);
}
