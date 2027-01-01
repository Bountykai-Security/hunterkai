//! The output formats that later features fill, reserved with the names they keep
//! (`docs/rpc.md`, "Reserved format fields"): how a scan was derived, the band of every analysed
//! language, the files of planned languages, the schema version of the state directory, and the
//! baseline's count of findings the engine refuted.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Client, State, Tree, file_status, json_scan, scan, skeleton};
use hunterkai_core::Disposition;
use hunterkai_engine::review::{self, BaselineRequest, Confirmation};
use hunterkai_engine::scan::{self as scanning, Engine};
use hunterkai_ledger::StateStore;
use serde_json::{Value, json};

/// One file of each planned language, and files of other kinds that stay unsupported.
fn tree_with_planned_languages() -> Tree {
    let t = skeleton();
    t.write("cmd/main.go", "package main\n\nfunc main() {}\n")
        .write("src/Main.java", "class Main {}\n")
        .write("public/index.php", "<?php echo 1;\n")
        .write("Program.cs", "class Program {}\n")
        .write("app/Main.kt", "fun main() {}\n")
        .write("lib/tool.rb", "puts 1\n")
        .write("NOTES.md", "# notes\n")
        .write("data/table.csv", "a,b\n1,2\n");
    t
}

#[test]
fn a_scan_names_the_band_of_every_analysed_language() {
    let tree = tree_with_planned_languages();
    let state = State::new();
    let (report, scan_id) = json_scan(tree.path(), &state, &[]);
    assert_eq!(report["meta"]["derivation"], "cold");
    let languages = &report["ledger"]["languages"];
    assert_eq!(
        languages,
        &json!([
            {"language": "javascript", "band": "deep", "files": 2},
            {"language": "python", "band": "deep", "files": 2}
        ])
    );

    // What the run stored says the same, and says it byte for byte again on a second scan.
    let run = state.run(&scan_id);
    let ledger: Value =
        serde_json::from_slice(&std::fs::read(run.join("coverage.json")).unwrap()).unwrap();
    assert_eq!(&ledger["languages"], languages);
    let record: Value =
        serde_json::from_slice(&std::fs::read(run.join("scan.json")).unwrap()).unwrap();
    assert_eq!(record["derivation"], "cold");

    // SARIF carries both too.
    let out = scan(tree.path(), &state, &["--format", "sarif"]);
    assert!(out.status.success());
    let sarif: Value = serde_json::from_slice(&out.stdout).unwrap();
    let props = &sarif["runs"][0]["properties"];
    assert_eq!(props["hk.derivation"], "cold");
    assert_eq!(&props["hk.languages"], languages);
}

#[test]
fn files_of_planned_languages_are_listed_as_not_analysed_with_what_is_missing() {
    let tree = tree_with_planned_languages();
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    for (path, what) in [
        ("cmd/main.go", "Go: no profile"),
        ("src/Main.java", "Java: no profile"),
        ("public/index.php", "PHP: no profile"),
        ("Program.cs", "C#: no profile"),
        ("app/Main.kt", "Kotlin: no profile"),
        ("lib/tool.rb", "Ruby: no profile"),
    ] {
        let row = file_status(&report, path);
        assert_eq!(row["status"], "not-analysed", "{path}: {row}");
        assert_eq!(row["what"], what, "{path}");
    }
    // Other files nobody plans for stay what they were.
    for path in ["NOTES.md", "data/table.csv"] {
        let row = file_status(&report, path);
        assert_eq!(row["status"], "skipped", "{path}: {row}");
        assert_eq!(row["rule"], "unsupported-language", "{path}");
    }
    // None of them was analysed, so none has a band.
    let languages: Vec<&str> = report["ledger"]["languages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["language"].as_str().unwrap())
        .collect();
    assert_eq!(languages, ["javascript", "python"]);
    // The ledger still conserves every file.
    let totals = &report["ledger"]["totals"];
    assert_eq!(totals["not_analysed"], 6);
}

#[test]
fn the_rpc_scan_result_and_coverage_carry_the_reserved_fields() {
    let tree = tree_with_planned_languages();
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let result = c.ok("scan", json!({"root": tree.path()}));
    assert_eq!(result["summary"]["derivation"], "cold");
    let scan_id = result["scan_id"].as_str().unwrap();
    let coverage = c.ok("coverage", json!({"scan_id": scan_id, "files": true}));
    assert_eq!(
        coverage["ledger"]["languages"],
        json!([
            {"language": "javascript", "band": "deep", "files": 2},
            {"language": "python", "band": "deep", "files": 2}
        ])
    );
    let go = coverage["ledger"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "cmd/main.go")
        .unwrap();
    assert_eq!(go["what"], "Go: no profile");
    // A finding of a deep language names no reserved cause or origin.
    let found = c.ok("findings", json!({"scan_id": scan_id, "limit": 1000}));
    for f in found["findings"].as_array().unwrap() {
        for atom in f["atoms"].as_array().unwrap() {
            assert_eq!(atom["origin"], "builtin", "{f}");
            assert!(atom.get("provenance").is_none(), "{atom}");
        }
    }
}

#[test]
fn a_bundle_says_cold_and_verify_always_derives_cold() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let scan_id = c.ok("scan", json!({"root": tree.path()}))["scan_id"]
        .as_str()
        .unwrap()
        .to_string();
    let bundle = c.ok("bundle", json!({"scan_id": scan_id}))["bundle"].clone();
    assert_eq!(bundle["derivation"], "cold");

    // A bundle that says warm (the reserved value) is accepted, and still re-derived cold.
    let mut warm = bundle.clone();
    warm["derivation"] = json!("warm");
    warm["digest"] = json!("");
    let mut parsed: hunterkai_engine::verify::VerifyBundle =
        serde_json::from_value(warm).expect("the reserved value reads");
    parsed.seal();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("bundle.json");
    std::fs::write(&file, serde_json::to_vec(&parsed).unwrap()).unwrap();
    let checked = c.ok("verify", json!({"bundle": file, "root": tree.path()}));
    assert_eq!(checked["ok"], true, "{checked}");

    // A bundle written before the field existed reads as cold.
    let mut old = bundle;
    old.as_object_mut().unwrap().remove("derivation");
    old["digest"] = json!("");
    let mut parsed: hunterkai_engine::verify::VerifyBundle = serde_json::from_value(old).unwrap();
    assert_eq!(parsed.derivation, hunterkai_core::Derivation::Cold);
    parsed.seal();
    assert!(parsed.digest_holds());
}

#[test]
fn a_state_directory_of_a_newer_version_is_refused_with_a_clear_message() {
    let tree = skeleton();
    let state = State::new();
    // The first start writes the version file.
    let mut c = Client::start();
    c.initialize(state.path());
    drop(c);
    assert_eq!(
        std::fs::read_to_string(state.path().join("state-version")).unwrap(),
        "1\n"
    );

    std::fs::write(state.path().join("state-version"), "2\n").unwrap();
    let mut c = Client::start();
    let (reply, _) = c.call(
        "initialize",
        json!({"schema": "0.1", "client": {"name": "tests", "version": "0"}, "state_dir": state.path()}),
    );
    assert_eq!(reply["error"]["data"]["kind"], "invalid_params", "{reply}");
    let message = reply["error"]["message"].as_str().unwrap();
    assert!(message.contains("newer HunterKai"), "{message}");
    assert!(message.contains("state version 2"), "{message}");
    assert!(message.contains("HUNTERKAI_STATE_DIR"), "{message}");

    // The one-shot form refuses it too, and writes nothing.
    let out = scan(tree.path(), &state, &["--format", "json"]);
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("newer HunterKai"), "{stderr}");
    assert!(state.runs().is_empty());
    assert_eq!(
        std::fs::read_to_string(state.path().join("state-version")).unwrap(),
        "2\n"
    );

    // The current version, and a directory with no version file at all, both work.
    std::fs::write(state.path().join("state-version"), "1\n").unwrap();
    assert!(
        scan(tree.path(), &state, &["--format", "json"])
            .status
            .success()
    );
    std::fs::remove_file(state.path().join("state-version")).unwrap();
    let mut c = Client::start();
    c.initialize(state.path());
    assert!(
        !state.runs().is_empty(),
        "the run of an unversioned directory is kept"
    );
    assert_eq!(
        std::fs::read_to_string(state.path().join("state-version")).unwrap(),
        "1
"
    );
}

#[test]
fn a_version_file_that_is_not_a_version_is_refused() {
    let tree = skeleton();
    let state = State::new();
    std::fs::write(state.path().join("state-version"), "one\n").unwrap();
    let out = scan(tree.path(), &state, &["--format", "json"]);
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("state directory cannot be used"),
        "{stderr}"
    );
    assert!(stderr.contains("unusable"), "{stderr}");
}

#[test]
fn the_baseline_counts_refuted_findings_under_their_own_name() {
    let tree = skeleton();
    tree.write(
        "app/crypto.py",
        "import hashlib


def digest(data):
    return hashlib.md5(data).hexdigest()
",
    )
    .write(
        "app/settings.py",
        "AWS_ACCESS_KEY_ID = \"AKIAIOSFODNN7EXAMPLE\"
DEBUG = False
",
    );
    let state = State::new();
    let store = StateStore::open(state.path()).unwrap();
    let engine = Engine {
        state: store.clone(),
        worker_program: common::engine(),
    };
    let config = hunterkai_core::config::ScanConfig {
        threads: Some(2),
        ..Default::default()
    };
    let outcome = scanning::scan(
        &engine,
        tree.path(),
        &config,
        &hunterkai_engine::progress::Silent,
    )
    .unwrap();
    let mut findings = outcome.findings.clone();
    assert!(findings.len() >= 3, "the skeleton has several findings");
    findings[0].disposition = Disposition::HumanDismissed;
    findings[1].disposition = Disposition::RefutedWithEngineCertificate;
    outcome.run.write_findings(&findings).unwrap();

    let written = review::write_baseline(
        &store,
        &BaselineRequest {
            root: tree.path(),
            scan_id: None,
            author: "ci",
            confirmation: Confirmation::CiYes,
        },
    )
    .unwrap();
    assert_eq!(written.dismissed, 1);
    assert_eq!(written.refuted, 1);
    assert_eq!(written.entries as usize, findings.len() - 2);
    let wire = serde_json::to_value(&written).unwrap();
    assert_eq!(wire["dismissed"], 1);
    assert_eq!(wire["refuted"], 1);

    // Neither of the two is in the baseline file.
    let baseline: Value = serde_json::from_str(&tree.read(".hunterkai/baseline.json")).unwrap();
    let listed = baseline["findings"].as_object().unwrap();
    assert!(!listed.contains_key(&findings[0].occurrence_id));
    assert!(!listed.contains_key(&findings[1].occurrence_id));
    assert!(listed.contains_key(&findings[2].occurrence_id));
}
