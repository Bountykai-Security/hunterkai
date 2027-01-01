//! A scan of a Git working tree: Git's listing of the repository's index guides the universe
//! (`hunterkai_universe::listing`), the ledger says so, the installed dependencies the ignore
//! files ignore are one row each whose files are not counted, and when Git cannot be used the
//! walk runs alone and the ledger and the log say why. The findings never depend on it. A client
//! names the Git program for an engine whose own search path has none, and a verify bundle
//! re-derives with the listing its scan used.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{Client, PY_VULNERABLE, State, Tree, json_scan, scan};
use serde_json::{Value, json};

const GIT: &str = if cfg!(windows) { "git.exe" } else { "git" };

fn git_program() -> PathBuf {
    let path = std::env::var_os("PATH").expect("a search path");
    std::env::split_paths(&path)
        .map(|d| d.join(GIT))
        .find(|p| p.is_file())
        .expect("git must be installed to test Git's listing")
}

/// Run the test's own Git (not HunterKai's) with no user or system configuration.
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

/// A vulnerable view, committed, with dependencies installed afterwards.
fn repository() -> Tree {
    let t = Tree::new();
    t.write("app/views.py", PY_VULNERABLE)
        .write(".gitignore", "node_modules/\n");
    git(t.path(), &["init", "-q", "."]);
    git(t.path(), &["add", "-A"]);
    git(t.path(), &["commit", "-q", "-m", "app"]);
    for p in 0..5 {
        t.write(
            &format!("node_modules/pkg{p}/index.js"),
            "module.exports = function () { return 1; };\n",
        );
    }
    t
}

fn layer<'a>(ledger: &'a Value, name: &str) -> Option<&'a Value> {
    ledger["layers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["name"] == name)
}

fn dir_row<'a>(ledger: &'a Value, path: &str) -> &'a Value {
    ledger["skipped_dirs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["path"] == path)
        .unwrap_or_else(|| panic!("no row for {path}: {ledger}"))
}

fn sql_findings(report: &Value) -> usize {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "py.sql-injection")
        .count()
}

#[test]
fn a_git_working_tree_is_listed_by_git_and_its_ignored_dependencies_are_not_counted() {
    let t = repository();
    let state = State::new();
    let (report, _) = json_scan(t.path(), &state, &[]);
    let ledger = &report["ledger"];
    assert_eq!(ledger["universe"], "git", "{ledger}");
    let listed = layer(ledger, "universe:git").unwrap();
    assert_eq!(listed["state"], "ran");
    assert_eq!(listed["work"], 2, "app/views.py and .gitignore");
    let uncounted = layer(ledger, "universe:uncounted-directories").unwrap();
    assert_eq!(uncounted["work"], 2, "{ledger}");
    let deps = dir_row(ledger, "node_modules");
    assert_eq!(deps["uncounted"], true);
    assert_eq!(deps["files"], 0);
    assert_eq!(deps["rule"], "vendored");
    assert_eq!(dir_row(ledger, ".git")["uncounted"], true);
    // The universe holds the repository's files: the two tracked ones.
    assert_eq!(ledger["totals"]["universe"], 2, "{ledger}");
    assert_eq!(ledger["totals"]["skipped_dir_files"], 0);
    assert_eq!(sql_findings(&report), 1);

    // The same tree scanned again gives the same ledger.
    let (again, _) = json_scan(t.path(), &state, &[]);
    assert_eq!(again["ledger"], report["ledger"]);
}

#[test]
fn without_a_repository_the_walk_counts_everything_and_the_ledger_says_why() {
    let t = Tree::new();
    t.write("app/views.py", PY_VULNERABLE);
    for p in 0..5 {
        t.write(&format!("node_modules/pkg{p}/index.js"), "x\n");
    }
    let state = State::new();
    let (report, _) = json_scan(t.path(), &state, &[]);
    let ledger = &report["ledger"];
    assert_eq!(ledger["universe"], "filesystem");
    assert_eq!(
        layer(ledger, "universe:git:no-repository").unwrap()["state"],
        "skipped"
    );
    assert!(layer(ledger, "universe:git").is_none());
    let deps = dir_row(ledger, "node_modules");
    assert_eq!(deps["files"], 5);
    assert!(deps.get("uncounted").is_none(), "{deps}");
    assert_eq!(sql_findings(&report), 1);
}

#[test]
fn when_git_fails_the_walk_runs_alone_and_the_scan_says_so() {
    let t = repository();
    std::fs::write(t.path().join(".git/index"), b"DIRC damaged index").unwrap();
    let state = State::new();
    let out = scan(t.path(), &state, &["--format", "json"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(
        err.contains("the file universe was built by walking every directory"),
        "{err}"
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let ledger = &report["ledger"];
    assert_eq!(ledger["universe"], "filesystem");
    assert_eq!(
        layer(ledger, "universe:git:git-failed").unwrap()["state"],
        "unavailable"
    );
    assert_eq!(dir_row(ledger, "node_modules")["files"], 5);
    assert_eq!(sql_findings(&report), 1);
}

/// An engine session whose own search path holds no program, as when a client starts it with a
/// minimal environment.
fn session_without_git(state: &State, nowhere: &Tree) -> Client {
    let path = nowhere.path().to_str().unwrap().to_string();
    let mut c = Client::start_with_env(&[("PATH", path.as_str())]);
    c.initialize(state.path());
    c
}

#[test]
fn the_git_program_a_client_names_lists_the_universe_whatever_the_search_path() {
    let t = repository();
    let state = State::new();
    let nowhere = Tree::new();
    let mut c = session_without_git(&state, &nowhere);
    let named = c.ok(
        "scan",
        json!({"root": t.path(), "config": {}, "git": git_program()}),
    );
    assert_eq!(named["summary"]["universe"], "git", "{named}");
    let cov = c.ok(
        "coverage",
        json!({"scan_id": named["scan_id"], "files": true}),
    );
    assert_eq!(
        layer(&cov["ledger"], "universe:git").unwrap()["state"],
        "ran"
    );
    assert_eq!(dir_row(&cov["ledger"], "node_modules")["uncounted"], true);

    // Without one, this engine finds no Git of its own: the walk runs alone and says why.
    let unnamed = c.ok("scan", json!({"root": t.path(), "config": {}}));
    assert_eq!(unnamed["summary"]["universe"], "filesystem");
    let cov = c.ok(
        "coverage",
        json!({"scan_id": unnamed["scan_id"], "files": true}),
    );
    assert_eq!(
        layer(&cov["ledger"], "universe:git:git-not-found").unwrap()["state"],
        "unavailable"
    );
    assert_eq!(dir_row(&cov["ledger"], "node_modules")["files"], 5);

    // A program that is not an absolute path is refused before any scan.
    for bad in [json!("git"), json!(""), json!(7)] {
        let (_, kind) = c.err(
            "scan",
            json!({"root": t.path(), "config": {}, "git": bad.clone()}),
        );
        assert_eq!(kind, "invalid_params", "{bad}");
    }
}

#[test]
fn a_bundle_re_derives_with_the_listing_its_scan_used_wherever_git_is() {
    let t = repository();
    let state = State::new();
    let nowhere = Tree::new();
    let mut c = session_without_git(&state, &nowhere);
    let git = git_program();

    // Walked, since this engine finds no Git; re-derived where Git is, it is walked again and
    // gives the same universe.
    let walked = c.ok("scan", json!({"root": t.path(), "config": {}}));
    assert_eq!(walked["summary"]["universe"], "filesystem");
    let r = c.ok(
        "verify",
        json!({"scan_id": walked["scan_id"], "root": t.path(), "git": git}),
    );
    assert_eq!(r["ok"], true, "{r}");

    // Listed by Git, and re-derived with Git.
    let listed = c.ok("scan", json!({"root": t.path(), "config": {}, "git": git}));
    assert_eq!(listed["summary"]["universe"], "git");
    let r = c.ok(
        "verify",
        json!({"scan_id": listed["scan_id"], "root": t.path(), "git": git}),
    );
    assert_eq!(r["ok"], true, "{r}");

    // Re-derived where Git cannot list the checkout: the listing is the one difference, not the
    // tree, which did not change.
    let r = c.ok(
        "verify",
        json!({"scan_id": listed["scan_id"], "root": t.path()}),
    );
    assert_eq!(r["ok"], false, "{r}");
    let differences = r["differences"].as_array().unwrap();
    assert_eq!(differences.len(), 1, "{r}");
    assert_eq!(differences[0]["kind"], "config");
    assert_eq!(differences[0]["subject"], "universe");
    assert_eq!(differences[0]["expected"], "git");
    assert_eq!(differences[0]["found"], "filesystem (git-not-found)");
    assert!(r["text"].as_str().unwrap().contains("universe"), "{r}");

    // An analysed file that did change is still found.
    t.write("app/views.py", &format!("{PY_VULNERABLE}\n# edited\n"));
    let r = c.ok(
        "verify",
        json!({"scan_id": listed["scan_id"], "root": t.path()}),
    );
    let kinds: Vec<(&str, &str)> = r["differences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| (d["kind"].as_str().unwrap(), d["subject"].as_str().unwrap()))
        .collect();
    assert!(kinds.contains(&("config", "universe")), "{kinds:?}");
    assert!(kinds.contains(&("file", "app/views.py")), "{kinds:?}");
    assert!(!kinds.iter().any(|(k, _)| *k == "tree"), "{kinds:?}");
}
