//! The walking skeleton through the binary: a Python query built from request data and a
//! JavaScript shell command built from the query string are reported, in SARIF and JSON, as
//! candidates; their fixed twins are not. Also the command line's exit statuses.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, json_scan, scan, skeleton};
use serde_json::Value;

fn sarif_results(doc: &Value) -> Vec<(String, String, u64)> {
    doc["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let loc = &r["locations"][0]["physicalLocation"];
            (
                r["ruleId"].as_str().unwrap().to_string(),
                loc["artifactLocation"]["uri"].as_str().unwrap().to_string(),
                loc["region"]["startLine"].as_u64().unwrap(),
            )
        })
        .collect()
}

#[test]
fn the_vulnerable_files_reach_sarif_and_their_twins_do_not() {
    let tree = skeleton();
    let state = State::new();
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("report.sarif");
    let run = scan(
        tree.path(),
        &state,
        &["--format", "sarif", "--output", out.to_str().unwrap()],
    );
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(run.stdout.is_empty(), "the report went to the output file");
    let doc: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(doc["version"], "2.1.0");
    let results = sarif_results(&doc);
    assert!(
        results.contains(&("py.sql-injection".into(), "app/views.py".into(), 13)),
        "{results:?}"
    );
    assert!(
        results.contains(&("js.command-injection".into(), "web/server.js".into(), 7)),
        "{results:?}"
    );
    for (_, uri, _) in &results {
        assert!(
            !uri.contains("_fixed"),
            "a fixed twin was reported: {results:?}"
        );
    }
    // Every result carries its evidence chain.
    for r in doc["runs"][0]["results"].as_array().unwrap() {
        assert!(
            r["codeFlows"][0]["threadFlows"][0]["locations"]
                .as_array()
                .unwrap()
                .len()
                >= 2
        );
    }
}

#[test]
fn the_json_report_holds_candidates_with_their_evidence() {
    let tree = skeleton();
    let state = State::new();
    let (report, scan_id) = json_scan(tree.path(), &state, &[]);
    let findings = report["findings"].as_array().unwrap();
    let flows: Vec<&Value> = findings
        .iter()
        .filter(|f| f["claim_type"] == "flow" && f["tier"] == "candidate")
        .collect();
    let rows: Vec<(String, String)> = flows
        .iter()
        .map(|f| {
            (
                f["rule_id"].as_str().unwrap().to_string(),
                f["location"]["path"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert!(
        rows.contains(&("py.sql-injection".into(), "app/views.py".into())),
        "{rows:?}"
    );
    assert!(
        rows.contains(&("js.command-injection".into(), "web/server.js".into())),
        "{rows:?}"
    );
    for f in findings {
        let path = f["location"]["path"].as_str().unwrap();
        assert!(!path.contains("_fixed"), "a fixed twin was reported: {f}");
    }
    let sql = flows
        .iter()
        .find(|f| f["rule_id"] == "py.sql-injection")
        .unwrap();
    assert_eq!(sql["edge_tier"], "strict");
    assert_eq!(sql["region_complete"], true);
    assert_eq!(sql["precision"], "unmeasured");
    assert_eq!(sql["source"]["span"]["start_line"], 10);
    assert!(sql["occurrence_id"].as_str().unwrap().starts_with("hk1-"));
    assert!(
        sql["cone_signature"]
            .as_str()
            .unwrap()
            .starts_with("cone1-")
    );
    assert!(sql["witness"].as_array().unwrap().len() >= 2);
    assert_eq!(
        sql["witness"].as_array().unwrap().last().unwrap()["kind"],
        "sink"
    );
    // Display ids follow report order.
    let ids: Vec<&str> = findings.iter().map(|f| f["id"].as_str().unwrap()).collect();
    let expected: Vec<String> = (1..=ids.len()).map(|n| format!("HK-{n:04}")).collect();
    assert_eq!(ids, expected);
    // The run state is complete.
    let run = state.run(&scan_id);
    for name in [
        "findings.jsonl",
        "coverage.json",
        "scan.json",
        "evidence.json",
        "report.sarif",
        "report.json",
        "report.md",
        "report.txt",
    ] {
        assert!(run.join(name).is_file(), "{name} is missing");
        assert!(
            run.join(format!("{name}.mac")).is_file(),
            "{name}.mac is missing"
        );
    }
    let record: Value =
        serde_json::from_slice(&std::fs::read(run.join("scan.json")).unwrap()).unwrap();
    assert_eq!(record["trusted"], false);
    assert_eq!(record["scan_id"], scan_id.as_str());
}

#[test]
fn every_format_renders_and_text_is_the_default() {
    let tree = skeleton();
    let state = State::new();
    let text = scan(tree.path(), &state, &[]);
    assert!(text.status.success());
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("Candidates, not yet judged"), "{text}");
    assert!(
        text.contains("so a candidate may already be protected."),
        "{text}"
    );
    let md = scan(tree.path(), &state, &["--format", "md"]);
    assert!(md.status.success());
    assert!(
        String::from_utf8(md.stdout)
            .unwrap()
            .starts_with("## HunterKai report")
    );
    let shown = scan(tree.path(), &state, &["--show", "candidate,plausible"]);
    assert!(shown.status.success());
}

#[test]
fn usage_errors_exit_with_status_two_and_failures_with_three() {
    let state = State::new();
    let tree = skeleton();
    for args in [
        vec!["--format", "html"],
        vec!["--audit", "--trusted"],
        vec!["--show", "bogus"],
        vec!["--threads", "0"],
        vec!["--max-file-bytes", "0"],
    ] {
        let out = scan(tree.path(), &state, &args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
    let missing = tree.path().join("does-not-exist");
    let out = scan(&missing, &state, &[]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("scan root"));
    let file = tree.path().join("app/views.py");
    assert_eq!(scan(&file, &state, &[]).status.code(), Some(3));
    let out_missing_dir = tree.path().join("no/such/dir/report.txt");
    let out = scan(
        tree.path(),
        &state,
        &["--output", out_missing_dir.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn a_state_directory_inside_the_tree_is_refused() {
    let tree = skeleton();
    let inside = tree.path().join(".state");
    std::fs::create_dir_all(&inside).unwrap();
    let out = std::process::Command::new(common::engine())
        .arg("scan")
        .arg(tree.path())
        .env("HUNTERKAI_STATE_DIR", &inside)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("state directory"));
}

#[test]
fn version_is_printed() {
    for args in [vec!["version"], vec!["--version"]] {
        let out = std::process::Command::new(common::engine())
            .args(&args)
            .output()
            .unwrap();
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            text.trim(),
            format!("hunterkai-engine {}", hunterkai_core::ENGINE_VERSION)
        );
    }
}
