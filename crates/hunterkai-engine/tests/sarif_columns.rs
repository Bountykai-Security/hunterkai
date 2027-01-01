//! SARIF character columns through the binary: a finding on a line with multi-byte characters
//! before it gets start and end columns counted in Unicode code points, both in the report of the
//! scan itself and in a report rendered later from the stored run (`report` over JSON-RPC), which
//! has no access to the scanned text.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Client, State, Tree, scan, scan_id_of, stored};
use serde_json::{Value, json};

/// A Flask view whose SQL sink sits after two- and four-byte characters on its line.
const VIEW: &str = "import sqlite3\n\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n\
@app.route(\"/users\")\ndef users():\n    name = request.args.get(\"name\", \"\")\n    conn = \
sqlite3.connect(\"app.db\")\n    étiquette = \"😀\"; rows = conn.execute(\"SELECT id FROM users \
WHERE name = '\" + name + \"'\").fetchall()\n    return {\"rows\": rows, \"label\": étiquette}\n";

/// The 1-based character column of 1-based byte column `byte_col` of `line`.
fn char_col(line: &str, byte_col: u64) -> u64 {
    line[..(byte_col - 1) as usize].chars().count() as u64 + 1
}

/// The SQL result of a SARIF document, and the stored finding it renders.
fn sql_result(doc: &Value) -> &Value {
    doc["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["ruleId"] == "py.sql-injection")
        .expect("the SQL finding is a SARIF result")
}

fn check_columns(doc: &Value, start_col: u64, end_col: u64) {
    assert_eq!(doc["runs"][0]["columnKind"], "unicodeCodePoints");
    let line = VIEW.lines().nth(11).unwrap();
    let region = &sql_result(doc)["locations"][0]["physicalLocation"]["region"];
    assert_eq!(region["startLine"], 12, "{region}");
    let start = char_col(line, start_col);
    // The multi-byte characters before the sink make the two counts differ.
    assert!(start < start_col);
    assert_eq!(region["startColumn"], start, "{region}");
    assert_eq!(region["endColumn"], char_col(line, end_col), "{region}");
}

#[test]
fn sarif_regions_count_code_points_now_and_from_the_stored_run() {
    let tree = Tree::new();
    tree.write("app/views.py", VIEW);
    let state = State::new();
    let out = scan(tree.path(), &state, &["--format", "sarif"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let one_shot: Value = serde_json::from_slice(&out.stdout).unwrap();
    let scan_id = scan_id_of(&out);
    let (findings, _) = stored(&state.run(&scan_id));
    let sql = findings
        .iter()
        .find(|f| f.rule_id == "py.sql-injection")
        .unwrap();
    assert_eq!(sql.location.span.start_line, 12);
    assert_eq!(sql.location.span.end_line, 12);
    let (start_col, end_col) = (
        u64::from(sql.location.span.start_col),
        u64::from(sql.location.span.end_col),
    );
    check_columns(&one_shot, start_col, end_col);

    // The SARIF file kept with the run.
    let kept: Value =
        serde_json::from_slice(&std::fs::read(state.run(&scan_id).join("report.sarif")).unwrap())
            .unwrap();
    check_columns(&kept, start_col, end_col);

    // A report rendered later, from the stored run alone: the scanned file is gone.
    std::fs::remove_file(tree.path().join("app/views.py")).unwrap();
    let mut client = Client::start();
    client.initialize(state.path());
    let report = client.ok("report", json!({"scan_id": scan_id, "format": "sarif"}));
    let later: Value = serde_json::from_str(report["content"].as_str().unwrap()).unwrap();
    check_columns(&later, start_col, end_col);
}
