//! The memory budgets of a scan (`hunterkai_engine::budgets`): the source it analyses
//! (`--max-source-bytes`) and the values of the flow analysis's program (`--max-values`). Each
//! leaves out whole files or modules in path order, each with a `capped` ledger row and a layer
//! row that counts them, and the records are the same at every thread count.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

use common::{JS_VULNERABLE, PY_FIXED, PY_VULNERABLE, State, Tree, json_scan, scan, stored};
use hunterkai_core::ClaimType;
use hunterkai_core::config::ScanConfig;
use hunterkai_core::ledger::{CoverageLedger, FileStatus};
use hunterkai_core::record::Finding;
use hunterkai_engine::budgets::LAYER_SOURCE_BYTES;
use hunterkai_engine::serve::check_config;

/// The files of [`budget_tree`] in path order.
const VIEWS: &str = "app/a_views.py";
const REPORTS: &str = "app/b_reports.py";
const FORMS: &str = "app/c_forms.py";
const MANIFEST: &str = "package.json";
const SERVER: &str = "web/server.js";

/// A tree whose analysed files are, in path order: a view with a SQL injection, a much larger
/// copy of it, the view's fixed twin, a package manifest and a route with a command injection.
/// A README is not analysed. Returns the tree and the bytes of every analysed file but the
/// large copy: the budget that leaves out only that copy, and lets the smaller files after it
/// in.
fn budget_tree() -> (Tree, u64) {
    let reports = format!(
        "{PY_VULNERABLE}{}",
        "# report columns, kept for the export\n".repeat(200)
    );
    let manifest = "{\"name\": \"budget-demo\", \"version\": \"1.0.0\"}\n";
    let t = Tree::new();
    t.write(VIEWS, PY_VULNERABLE)
        .write(REPORTS, &reports)
        .write(FORMS, PY_FIXED)
        .write(MANIFEST, manifest)
        .write(SERVER, JS_VULNERABLE)
        .write("README.md", "# demo\n");
    let budget = [PY_VULNERABLE, PY_FIXED, manifest, JS_VULNERABLE]
        .iter()
        .map(|s| s.len() as u64)
        .sum::<u64>();
    // The large copy does not fit in what the first view leaves.
    assert!(reports.len() as u64 > budget - PY_VULNERABLE.len() as u64);
    (t, budget)
}

/// The state and work of a ledger layer row.
fn layer(ledger: &CoverageLedger, name: &str) -> Option<(String, u64)> {
    ledger
        .layers
        .iter()
        .find(|l| l.name == name)
        .map(|l| (l.state.clone(), l.work))
}

/// The paths of the flow findings.
fn flow_paths(findings: &[Finding]) -> BTreeSet<String> {
    findings
        .iter()
        .filter(|f| f.claim_type == ClaimType::Flow)
        .map(|f| f.location.path.clone())
        .collect()
}

/// The files with a `capped` row, each with its stage and bound.
fn capped(ledger: &CoverageLedger) -> Vec<(String, String, String)> {
    ledger
        .files
        .iter()
        .filter_map(|f| match &f.status {
            FileStatus::Capped { stage, bound } => {
                Some((f.path.clone(), stage.clone(), bound.clone()))
            }
            _ => None,
        })
        .collect()
}

/// The findings and the coverage ledger, byte for byte, are the same in every run.
fn assert_same_records(runs: &[PathBuf]) {
    for name in ["findings.jsonl", "coverage.json"] {
        let first = std::fs::read(runs[0].join(name)).unwrap();
        // A run may have no finding; it always has a ledger.
        assert!(name == "findings.jsonl" || !first.is_empty());
        for run in &runs[1..] {
            let other = std::fs::read(run.join(name)).unwrap();
            assert!(first == other, "{name} differs between thread counts");
        }
    }
}

fn set(paths: &[&str]) -> BTreeSet<String> {
    paths.iter().map(|p| p.to_string()).collect()
}

#[test]
fn analysed_bytes_budget_caps_in_universe_order() {
    let (tree, budget) = budget_tree();
    let state = State::new();
    // At the default budget every file is analysed.
    let (_, full) = json_scan(tree.path(), &state, &["--threads", "1"]);
    let (findings, ledger) = stored(&state.run(&full));
    assert_eq!(flow_paths(&findings), set(&[VIEWS, REPORTS, SERVER]));
    assert!(capped(&ledger).is_empty());
    assert_eq!(layer(&ledger, LAYER_SOURCE_BYTES), None);
    assert_eq!(layer(&ledger, "parse"), Some(("ran".into(), 5)));

    // With room for every file but the large copy, the copy does not fit after the first view
    // and is not analysed; the smaller files after it still are.
    let budget_arg = budget.to_string();
    let mut runs = Vec::new();
    for threads in ["1", "3"] {
        let (_, id) = json_scan(
            tree.path(),
            &state,
            &["--threads", threads, "--max-source-bytes", &budget_arg],
        );
        let run = state.run(&id);
        let (findings, ledger) = stored(&run);
        assert_eq!(flow_paths(&findings), set(&[VIEWS, SERVER]));
        let rows = capped(&ledger);
        assert_eq!(rows.len(), 1, "{rows:?}");
        let (path, stage, bound) = &rows[0];
        assert_eq!(path, REPORTS);
        assert_eq!(stage, "parse");
        assert!(
            bound.starts_with(&format!("max_source_bytes {budget}: ")),
            "{bound}"
        );
        assert_eq!(
            layer(&ledger, LAYER_SOURCE_BYTES),
            Some(("capped".into(), 1))
        );
        assert_eq!(layer(&ledger, "parse"), Some(("capped".into(), 4)));
        // Only the source budget was reached: every module of the analysed files joined the
        // flow analysis, so the values budget wrote no row and the bind row is not capped.
        assert_eq!(layer(&ledger, "binding:max_program_values"), None);
        assert_eq!(layer(&ledger, "bind").map(|(s, _)| s), Some("ran".into()));
        assert_eq!(ledger.totals.capped, 1);
        ledger.check_conservation().unwrap();
        runs.push(run);
    }
    assert_same_records(&runs);

    // One byte less: the route, last in path order, no longer fits after the files before it.
    let (_, id) = json_scan(
        tree.path(),
        &state,
        &["--max-source-bytes", &(budget - 1).to_string()],
    );
    let (findings, ledger) = stored(&state.run(&id));
    assert_eq!(flow_paths(&findings), set(&[VIEWS]));
    let left_out: Vec<String> = capped(&ledger).into_iter().map(|(p, _, _)| p).collect();
    assert_eq!(left_out, [REPORTS, SERVER]);
    assert_eq!(
        layer(&ledger, LAYER_SOURCE_BYTES),
        Some(("capped".into(), 2))
    );
    assert_eq!(layer(&ledger, "parse"), Some(("capped".into(), 3)));
}

#[test]
fn values_budget_leaves_modules_out_with_capped_rows() {
    let (tree, _) = budget_tree();
    let state = State::new();
    // At the default budget every module joins the flow analysis.
    let (_, full) = json_scan(tree.path(), &state, &["--threads", "1"]);
    let (_, ledger) = stored(&state.run(&full));
    assert_eq!(layer(&ledger, "binding:max_program_values"), None);

    // A budget of one value: every module of the tree holds more, so each is left out of the
    // flow analysis, and its file says so.
    let mut runs = Vec::new();
    for threads in ["1", "3"] {
        let (_, id) = json_scan(
            tree.path(),
            &state,
            &["--threads", threads, "--max-values", "1"],
        );
        let run = state.run(&id);
        let (findings, ledger) = stored(&run);
        assert_eq!(flow_paths(&findings), BTreeSet::new());
        let rows = capped(&ledger);
        let paths: Vec<&str> = rows.iter().map(|(p, _, _)| p.as_str()).collect();
        assert_eq!(paths, [VIEWS, REPORTS, FORMS, SERVER]);
        for (_, stage, bound) in &rows {
            assert_eq!(stage, "binding");
            assert!(bound.starts_with("max_program_values 1: "), "{bound}");
        }
        assert_eq!(
            layer(&ledger, "binding:max_program_values"),
            Some(("capped".into(), 4))
        );
        assert_eq!(
            layer(&ledger, "bind").map(|(s, _)| s),
            Some("capped".into())
        );
        // The budget leaves modules out of the flow analysis, not files out of parsing: all
        // five analysed files were parsed, so the parse row is not capped and the source
        // budget wrote no row.
        assert_eq!(layer(&ledger, "parse"), Some(("ran".into(), 5)));
        assert_eq!(layer(&ledger, LAYER_SOURCE_BYTES), None);
        // The manifest has no module, and its row is untouched.
        let manifest = ledger.files.iter().find(|f| f.path == MANIFEST).unwrap();
        assert_eq!(manifest.status, FileStatus::Analysed);
        ledger.check_conservation().unwrap();
        runs.push(run);
    }
    assert_same_records(&runs);
}

#[test]
fn budgets_out_of_range_are_refused() {
    let ceiling = hunterkai_flow::MAX_PROGRAM_VALUES;
    let with = |source: u64, values: Option<u64>| ScanConfig {
        max_source_bytes: source,
        max_program_values: values,
        ..ScanConfig::default()
    };
    assert!(check_config(&ScanConfig::default()).is_ok());
    assert!(check_config(&with(1, Some(1))).is_ok());
    assert!(check_config(&with(u64::MAX, Some(ceiling))).is_ok());
    for bad in [with(0, None), with(1, Some(0)), with(1, Some(ceiling + 1))] {
        assert!(check_config(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn a_budgeted_scan_verifies_under_its_own_budget() {
    let (tree, budget) = budget_tree();
    let state = State::new();
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("scan.bundle.json");
    let out = scan(
        tree.path(),
        &state,
        &[
            "--format",
            "json",
            "--max-source-bytes",
            &budget.to_string(),
            "--max-values",
            "50000",
            "--bundle",
            bundle.to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let written: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&bundle).unwrap()).unwrap();
    assert_eq!(written["config"]["max_source_bytes"], budget);
    assert_eq!(written["config"]["max_program_values"], 50000);
    // The re-derivation runs under the bundle's budgets, so it finds what the scan found: with
    // the default budget it would also analyse the large copy and list its finding.
    let verify = Command::new(common::engine())
        .args(["verify", bundle.to_str().unwrap(), "--path"])
        .arg(tree.path())
        .env("HUNTERKAI_STATE_DIR", state.path())
        .output()
        .unwrap();
    assert_eq!(
        verify.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&verify.stdout)
    );
}
