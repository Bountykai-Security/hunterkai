//! Untrusted and trusted scans. An untrusted scan (the default) lists every in-tree
//! `.hunterkai/` item and every inline ignore marker as a ledger row and applies none of them. A
//! trusted scan honours dismissals, the baseline and inline markers while each finding's cone
//! signature is unchanged, and reopens a finding whose evidence changed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, json_scan};
use serde_json::{Value, json};

const VIEWS: &str = r#"import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/users")
def users():
    name = request.args.get("name", "")
    conn = sqlite3.connect("app.db")
    rows = conn.execute("SELECT id FROM users WHERE name = '" + name + "'").fetchall()
    return {"count": len(rows)}


@app.route("/backup", methods=["POST"])
def backup():
    target = request.form.get("target", "nightly")
    subprocess.call("tar czf /var/backups/" + target + ".tgz /srv/data", shell=True)
    return {"ok": True}


@app.route("/report")
def report():
    day = request.args.get("day", "")
    # hunterkai: ignore[sql-injection] reviewed
    rows = sqlite3.connect("app.db").execute("SELECT * FROM log WHERE day = '" + day + "'").fetchall()
    return {"count": len(rows)}
"#;

fn tree() -> Tree {
    let t = Tree::new();
    t.write("app/views.py", VIEWS)
        .write(
            ".hunterkai/config.yml",
            "trusted: true\nexclude: [\"**/*.py\"]\n",
        )
        .write(".hunterkai/specs/barrier.yaml", "pack: in-tree/barrier\n");
    t
}

fn findings(report: &Value) -> Vec<Value> {
    report["findings"].as_array().unwrap().clone()
}

fn find<'a>(all: &'a [Value], rule: &str, line: u64) -> &'a Value {
    all.iter()
        .find(|f| f["rule_id"] == rule && f["location"]["span"]["start_line"] == line)
        .unwrap_or_else(|| panic!("no {rule} finding on line {line}: {all:?}"))
}

fn config_rows(report: &Value) -> Vec<(String, String)> {
    report["ledger"]["config"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["path"].as_str().unwrap().to_string(),
                r["state"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// Plant a dismissal of `f` with the cone signature `cone`.
fn dismiss(t: &Tree, f: &Value, cone: &str) {
    let id = f["occurrence_id"].as_str().unwrap();
    let body = json!({
        "occurrence_id": id,
        "cone_signature": cone,
        "disposition": "human_dismissed",
        "reason": "reviewed",
        "author": "a reviewer",
        "time": "2026-11-01T00:00:00Z",
    });
    t.write(
        &format!(".hunterkai/dismissals/{id}.json"),
        &body.to_string(),
    );
}

#[test]
fn untrusted_scans_list_in_tree_configuration_and_apply_none_of_it() {
    let t = tree();
    let state = State::new();
    let (first, _) = json_scan(t.path(), &state, &[]);
    let all = findings(&first);
    let sql = find(&all, "py.sql-injection", 13).clone();
    dismiss(&t, &sql, sql["cone_signature"].as_str().unwrap());
    t.write(
        ".hunterkai/baseline.json",
        &json!({"version": 1, "findings": {}}).to_string(),
    );

    let (report, scan_id) = json_scan(t.path(), &state, &["--audit"]);
    let rows = config_rows(&report);
    let id = sql["occurrence_id"].as_str().unwrap();
    for expected in [
        ".hunterkai/baseline.json".to_string(),
        ".hunterkai/config.yml".to_string(),
        format!(".hunterkai/dismissals/{id}.json"),
        ".hunterkai/specs/barrier.yaml".to_string(),
        "app/views.py:27".to_string(),
    ] {
        assert!(
            rows.contains(&(expected.clone(), "ignored-untrusted".to_string())),
            "{expected} is not an ignored-untrusted row: {rows:?}"
        );
    }
    // Every finding stays open, the inline-ignored one included.
    let all = findings(&report);
    assert!(all.iter().all(|f| f["disposition"] == "open"));
    find(&all, "py.sql-injection", 13);
    find(&all, "py.sql-injection", 28);
    find(&all, "py.command-injection", 20);
    let record: Value =
        serde_json::from_slice(&std::fs::read(state.run(&scan_id).join("scan.json")).unwrap())
            .unwrap();
    assert_eq!(record["trusted"], false);
}

#[test]
fn trusted_scans_honour_dispositions_until_the_evidence_changes() {
    let t = tree();
    let state = State::new();
    let (first, _) = json_scan(t.path(), &state, &[]);
    let all = findings(&first);
    let sql = find(&all, "py.sql-injection", 13).clone();
    let cmd = find(&all, "py.command-injection", 20).clone();
    dismiss(&t, &sql, sql["cone_signature"].as_str().unwrap());
    let mut baseline = serde_json::Map::new();
    baseline.insert(
        cmd["occurrence_id"].as_str().unwrap().to_string(),
        json!({"rule_id": "py.command-injection", "cone_signature": cmd["cone_signature"]}),
    );
    t.write(
        ".hunterkai/baseline.json",
        &json!({"version": 1, "findings": baseline}).to_string(),
    );

    let (trusted, scan_id) = json_scan(t.path(), &state, &["--trusted"]);
    let all = findings(&trusted);
    assert_eq!(
        find(&all, "py.sql-injection", 13)["disposition"],
        "human_dismissed"
    );
    assert_eq!(
        find(&all, "py.command-injection", 20)["disposition"],
        "baselined"
    );
    assert_eq!(
        find(&all, "py.sql-injection", 28)["disposition"],
        "human_dismissed"
    );
    let rows = config_rows(&trusted);
    assert!(rows.contains(&(".hunterkai/baseline.json".into(), "honoured".into())));
    assert!(rows.contains(&("app/views.py:27".into(), "honoured".into())));
    assert!(rows.contains(&(".hunterkai/config.yml".into(), "ignored-unsupported".into())));
    let record: Value =
        serde_json::from_slice(&std::fs::read(state.run(&scan_id).join("scan.json")).unwrap())
            .unwrap();
    assert_eq!(record["trusted"], true);
    // A dismissed finding is still listed (never deleted), with its tier.
    assert_eq!(find(&all, "py.sql-injection", 13)["tier"], "candidate");

    // The evidence of the dismissed flow changes (a new step on its path); the sink, the source
    // and the occurrence id stay. The dismissal lapses and the finding reopens.
    let changed = VIEWS.replace(
        "    name = request.args.get(\"name\", \"\")\n",
        "    name = request.args.get(\"name\", \"\").strip()\n",
    );
    t.write("app/views.py", &changed);
    let (after, _) = json_scan(t.path(), &state, &["--trusted"]);
    let all = findings(&after);
    let reopened = find(&all, "py.sql-injection", 13);
    assert_eq!(reopened["occurrence_id"], sql["occurrence_id"]);
    assert_ne!(reopened["cone_signature"], sql["cone_signature"]);
    assert_eq!(reopened["disposition"], "open");
    let id = sql["occurrence_id"].as_str().unwrap();
    assert!(
        config_rows(&after).contains(&(
            format!(".hunterkai/dismissals/{id}.json"),
            "lapsed-cone-changed".into()
        )),
        "{:?}",
        config_rows(&after)
    );
    assert_eq!(
        find(&all, "py.command-injection", 20)["disposition"],
        "baselined"
    );
}

#[test]
fn the_explanation_says_why_a_finding_reopened() {
    let t = tree();
    let state = State::new();
    let (first, _) = json_scan(t.path(), &state, &[]);
    let sql = find(&findings(&first), "py.sql-injection", 13).clone();
    dismiss(&t, &sql, "cone1-000000000000000000000000");
    let (report, scan_id) = json_scan(t.path(), &state, &["--trusted"]);
    let reopened = find(&findings(&report), "py.sql-injection", 13).clone();
    assert_eq!(reopened["disposition"], "open");
    let mut c = common::Client::start();
    c.initialize(state.path());
    let e = c.ok("explain", json!({"scan_id": scan_id, "id": reopened["id"]}));
    assert!(
        e["text"]
            .as_str()
            .unwrap()
            .contains("a dismissal of this finding lapsed"),
        "{}",
        e["text"]
    );
}
