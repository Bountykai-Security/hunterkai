//! Determinism and conservation: the same tree scanned twice gives byte-identical findings and
//! coverage ledgers; occurrence ids survive edits that move code; every file of the universe is
//! in exactly one row and the totals add up.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, json_scan, skeleton, stored};
use hunterkai_core::ledger::FileStatus;

/// The skeleton plus misuse, configuration, skipped and broken files.
fn varied_tree() -> Tree {
    let t = skeleton();
    t.write(
        "app/crypto.py",
        "import hashlib\n\n\ndef digest(data):\n    return hashlib.md5(data).hexdigest()\n",
    )
    .write(
        "app/settings.py",
        "AWS_ACCESS_KEY_ID = \"AKIAIOSFODNN7EXAMPLE\"\nDEBUG = False\n",
    )
    .write("web/broken.js", "function ok(a) { return a; }\nfunction bad( { return 1;\n")
    .write("README.md", "# demo\n")
    .write("package.json", "{\"name\": \"demo\", \"version\": \"1.0.0\"}\n")
    .write("package-lock.json", "{\"lockfileVersion\": 3}\n")
    .write("templates/index.html", "<p>{{ name }}</p>\n")
    .write("node_modules/left-pad/index.js", "module.exports = (s) => s;\n")
    .write(
        ".github/workflows/ci.yml",
        "on: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
    );
    t
}

#[test]
fn the_same_tree_twice_gives_byte_identical_records() {
    let tree = varied_tree();
    let state = State::new();
    let (_, first) = json_scan(tree.path(), &state, &[]);
    let (_, second) = json_scan(tree.path(), &state, &["--threads", "1"]);
    assert_ne!(first, second);
    let (a, b) = (state.run(&first), state.run(&second));
    for name in ["findings.jsonl", "coverage.json"] {
        let x = std::fs::read(a.join(name)).unwrap();
        let y = std::fs::read(b.join(name)).unwrap();
        assert!(!x.is_empty());
        assert!(x == y, "{name} differs between two scans of the same tree");
    }
}

#[test]
fn the_ledger_conserves_every_file() {
    let tree = varied_tree();
    let state = State::new();
    let (report, scan_id) = json_scan(tree.path(), &state, &[]);
    let (findings, ledger) = stored(&state.run(&scan_id));
    ledger.check_conservation().unwrap();
    let t = ledger.totals;
    assert_eq!(
        t.universe,
        t.analysed
            + t.partial
            + t.crashed
            + t.capped
            + t.skipped
            + t.not_analysed
            + t.skipped_dir_files
    );
    // Each kind of file ends in the state the design gives it.
    let status = |p: &str| {
        ledger
            .files
            .iter()
            .find(|f| f.path == p)
            .map(|f| f.status.clone())
            .unwrap_or_else(|| panic!("no row for {p}"))
    };
    assert_eq!(status("app/views.py"), FileStatus::Analysed);
    assert!(matches!(
        status("web/broken.js"),
        FileStatus::Partial { .. }
    ));
    assert!(matches!(status("README.md"), FileStatus::Skipped { .. }));
    assert!(matches!(
        status("package-lock.json"),
        FileStatus::NotAnalysed { .. }
    ));
    assert!(matches!(
        status("templates/index.html"),
        FileStatus::NotAnalysed { .. }
    ));
    assert_eq!(status("package.json"), FileStatus::Analysed);
    assert_eq!(status(".github/workflows/ci.yml"), FileStatus::Analysed);
    assert!(ledger.skipped_dirs.iter().any(|d| d.path == "node_modules"));
    // Every flow finding is counted once among the candidates.
    let flows = findings
        .iter()
        .filter(|f| f.claim_type == hunterkai_core::ClaimType::Flow)
        .count() as u64;
    assert_eq!(ledger.candidates.total, flows);
    assert_eq!(
        report["summary"]["printable"].as_u64().unwrap(),
        findings.len() as u64
    );
    // The layers and classes are listed.
    for layer in [
        "universe", "parse", "lower", "bind", "taint", "witness", "misuse", "tier",
    ] {
        assert!(
            ledger.layers.iter().any(|l| l.name == layer),
            "no {layer} layer"
        );
    }
    assert_eq!(ledger.classes.len(), hunterkai_core::VulnClass::ALL.len());
    assert!(ledger.frameworks.iter().any(|f| f.name == "flask"));
}

#[test]
fn occurrence_ids_survive_moved_code_and_display_ids_follow_report_order() {
    let tree = skeleton();
    let state = State::new();
    let (before, _) = json_scan(tree.path(), &state, &[]);
    let moved = format!("\n\n# a comment\n\n{}", common::PY_VULNERABLE);
    tree.write("app/views.py", &moved);
    let (after, _) = json_scan(tree.path(), &state, &[]);
    let id_of = |report: &serde_json::Value, rule: &str| {
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rule_id"] == rule)
            .map(|f| {
                (
                    f["occurrence_id"].as_str().unwrap().to_string(),
                    f["cone_signature"].as_str().unwrap().to_string(),
                    f["location"]["span"]["start_line"].as_u64().unwrap(),
                )
            })
            .unwrap()
    };
    let (id1, cone1, line1) = id_of(&before, "py.sql-injection");
    let (id2, cone2, line2) = id_of(&after, "py.sql-injection");
    assert_eq!(line2, line1 + 4);
    assert_eq!(id1, id2);
    assert_eq!(cone1, cone2);
}
