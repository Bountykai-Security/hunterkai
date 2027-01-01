//! The JSON-RPC sidecar over standard input and output (`docs/rpc.md`): every method, the
//! progress notifications, claim checking, the error contract and the lifecycle.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Client, State, skeleton};
use serde_json::{Value, json};

/// Initialize, scan the skeleton and return the scan id with its findings.
fn scanned(client: &mut Client, state: &State, root: &std::path::Path) -> (String, Vec<Value>) {
    client.initialize(state.path());
    let (resp, notes) = client.call("scan", json!({"root": root, "config": {"trusted": false}}));
    let result = &resp["result"];
    let scan_id = result["scan_id"].as_str().unwrap().to_string();
    // Progress: `started` first, `done` last, all of this scan, all before the response.
    assert!(!notes.is_empty());
    assert!(notes.iter().all(|n| n["method"] == "progress"));
    assert!(
        notes
            .iter()
            .all(|n| n["params"]["scan_id"] == scan_id.as_str())
    );
    assert_eq!(notes.first().unwrap()["params"]["phase"], "started");
    assert_eq!(notes.first().unwrap()["params"]["total"], Value::Null);
    assert_eq!(notes.last().unwrap()["params"]["phase"], "done");
    let all = client.ok("findings", json!({"scan_id": scan_id, "limit": 1000}));
    (scan_id, all["findings"].as_array().unwrap().clone())
}

#[test]
fn every_method_round_trips() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    let (scan_id, findings) = scanned(&mut c, &state, tree.path());

    // findings: filters, paging and the total.
    let candidates = c.ok(
        "findings",
        json!({"scan_id": scan_id, "tiers": ["candidate"], "dispositions": ["open"], "limit": 0}),
    );
    let n_candidates = candidates["total"].as_u64().unwrap();
    assert!(n_candidates >= 2);
    assert!(candidates["findings"].as_array().unwrap().is_empty());
    let page = c.ok(
        "findings",
        json!({"scan_id": scan_id, "offset": 1, "limit": 1}),
    );
    assert_eq!(page["offset"], 1);
    assert_eq!(page["findings"].as_array().unwrap().len(), 1);
    assert_eq!(page["findings"][0]["id"], findings[1]["id"]);

    let sql = findings
        .iter()
        .find(|f| f["rule_id"] == "py.sql-injection")
        .unwrap()
        .clone();
    let sql_id = sql["id"].as_str().unwrap().to_string();

    // explain: by display id, by occurrence id, and by root.
    let e = c.ok("explain", json!({"scan_id": scan_id, "id": sql_id}));
    let text = e["text"].as_str().unwrap();
    assert!(text.starts_with(&sql_id));
    assert!(text.contains("tier: candidate, not yet judged"));
    assert!(text.contains("so a candidate may already be protected."));
    assert!(text.contains("evidence chain"));
    assert!(text.contains("\nWhat is wrong\n") && text.contains("\nHow to fix it\n"));
    assert!(!text.contains("\nPython\n"));
    for word in [" atom", "chop", "`py.", "propagator", "region:"] {
        assert!(!text.contains(word), "{word}: {text}");
    }
    let more = c.ok(
        "explain",
        json!({"scan_id": scan_id, "id": sql_id, "full": true, "details": true}),
    );
    let more = more["text"].as_str().unwrap();
    assert!(more.contains("\nPython\n") && more.contains("spec atoms: "));
    assert!(!text.contains('\u{1b}'));
    let by_occurrence = c.ok(
        "explain",
        json!({"scan_id": scan_id, "id": sql["occurrence_id"]}),
    );
    assert_eq!(by_occurrence["finding"]["id"], sql_id.as_str());
    let by_root = c.ok("explain", json!({"root": tree.path(), "id": sql_id}));
    assert_eq!(by_root["scan_id"], scan_id.as_str());

    // coverage: without and with the file rows.
    let cov = c.ok("coverage", json!({"scan_id": scan_id}));
    assert!(cov["ledger"]["files"].as_array().unwrap().is_empty());
    assert_eq!(cov["files_omitted"], 4);
    assert_eq!(cov["ledger"]["totals"]["universe"], 4);
    assert!(
        cov["text"]
            .as_str()
            .unwrap()
            .starts_with("Coverage: analysed 4 of 4 files")
    );
    let cov = c.ok(
        "coverage",
        json!({"scan_id": scan_id, "files": true, "max_chars": 20}),
    );
    assert_eq!(cov["ledger"]["files"].as_array().unwrap().len(), 4);
    assert_eq!(cov["files_omitted"], 0);
    assert_eq!(cov["truncated"], true);
    assert_eq!(cov["text"].as_str().unwrap().chars().count(), 20);

    // slice: redacted, with citable nodes.
    let slice = c.ok("slice", json!({"scan_id": scan_id, "id": sql_id}));
    assert_eq!(slice["redaction"], "redact-v1");
    let slice_text = slice["text"].as_str().unwrap();
    assert!(slice_text.contains("<str>"));
    assert!(!slice_text.contains("SELECT id FROM users"), "{slice_text}");
    assert!(
        !slice_text.contains("app/views.py"),
        "a repository path reached the slice"
    );
    assert!(slice_text.contains("file-1"));
    let nodes = slice["nodes"].as_array().unwrap();
    let node = |role: &str| {
        nodes.iter().find(|n| n["role"] == role).unwrap()["node"]
            .as_u64()
            .unwrap()
    };
    let (source, sink) = (node("source"), node("sink"));
    let witness = slice["witness"].as_str().unwrap().to_string();
    let short = c.ok(
        "slice",
        json!({"scan_id": scan_id, "id": sql_id, "max_chars": 10}),
    );
    assert_eq!(short["truncated"], true);

    // submit_claims: a fully verified hunter claim validates the candidate.
    let source_atom = sql["atoms"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["role"] == "source")
        .unwrap()["id"]
        .clone();
    let judge = json!({"kind": "byok", "role": "hunter", "provider": "test", "model": "m", "prompt": "hunter-v1"});
    let claim = json!({
        "scan_id": scan_id,
        "id": sql_id,
        "judge": judge,
        "atoms": [
            {"atom": "flows", "source": {"scan_id": scan_id, "node": source}, "sink": {"scan_id": scan_id, "node": sink}, "class": "sql-injection", "witness": witness},
            {"atom": "source_controlled", "source": {"scan_id": scan_id, "node": source}, "spec_atom": source_atom},
            {"atom": "reaches_position", "sink": {"scan_id": scan_id, "node": sink}, "position": "query-text"},
            {"atom": "no_class_sanitizer", "witness": witness, "class": "sql-injection"},
            {"atom": "judgement_note", "code": "reachable"}
        ],
        "usage": {"input_tokens": 100, "output_tokens": 20, "cache_read_tokens": 0, "cache_write_tokens": 0, "cost_usd": 0.001, "cost_is_upper_bound": false, "price_table_date": "2026-11-03"}
    });
    let verdict = c.ok("submit_claims", claim.clone());
    assert_eq!(verdict["tier"], "validated", "{verdict}");
    let checks = verdict["atoms"].as_array().unwrap();
    assert_eq!(checks.len(), 5);
    assert!(
        checks[..4].iter().all(|a| a["verified"] == true),
        "{verdict}"
    );
    assert_eq!(checks[4]["verified"], false);
    let now = c.ok(
        "findings",
        json!({"scan_id": scan_id, "tiers": ["validated"]}),
    );
    assert_eq!(now["total"], 1);
    assert_eq!(now["findings"][0]["id"], sql_id.as_str());

    // A new submission of the same role replaces the earlier one.
    let budget = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": sql_id, "judge": judge, "not_judged": "budget"}),
    );
    assert_eq!(budget["tier"], "candidate");
    assert_eq!(budget["blocking_cause"], "budget");
    assert!(budget["atoms"].as_array().unwrap().is_empty());

    // Judgement-only atoms never validate; unknown and foreign nodes are rejected.
    let notes_only = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": sql_id, "judge": judge, "atoms": [
            {"atom": "judgement_note", "code": "exploitable"},
            {"atom": "path_feasible", "witness": witness, "condition": "always"}
        ]}),
    );
    assert_ne!(notes_only["tier"], "validated");
    let unknown = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": sql_id, "judge": judge, "atoms": [
            {"atom": "source_controlled", "source": {"scan_id": scan_id, "node": 999_999}, "spec_atom": source_atom}
        ]}),
    );
    assert_eq!(unknown["atoms"][0]["verified"], false);
    assert!(
        unknown["atoms"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("not a node of this scan")
    );
    assert_ne!(unknown["tier"], "validated");

    // A misuse or other non-flow finding has no slice.
    if let Some(misuse) = findings.iter().find(|f| f["claim_type"] != "flow") {
        let (code, kind) = c.err("slice", json!({"scan_id": scan_id, "id": misuse["id"]}));
        assert_eq!((code, kind.as_str()), (-32007, "not_applicable"));
    }

    // report: inline text (capped) and SARIF written to a file.
    let r = c.ok(
        "report",
        json!({"scan_id": scan_id, "format": "text", "max_chars": 50}),
    );
    assert_eq!(r["truncated"], true);
    assert_eq!(r["content"].as_str().unwrap().chars().count(), 50);
    assert!(r["findings"].as_u64().unwrap() >= 1);
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("hunterkai.sarif");
    let r = c.ok(
        "report",
        json!({"scan_id": scan_id, "format": "sarif", "output": out, "sarif_include": ["candidate", "plausible", "unresolved"]}),
    );
    assert!(r.get("content").is_none());
    let doc: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(
        doc["runs"][0]["results"].as_array().unwrap().len() as u64,
        r["findings"].as_u64().unwrap()
    );
    assert_eq!(
        r["bytes"].as_u64().unwrap(),
        std::fs::metadata(&out).unwrap().len()
    );
    let json_report = c.ok("report", json!({"scan_id": scan_id, "format": "json"}));
    let parsed: Value = serde_json::from_str(json_report["content"].as_str().unwrap()).unwrap();
    assert_eq!(parsed["kind"], "hunterkai-report");

    // shutdown answers null and the engine exits with status 0.
    let (resp, _) = c.call("shutdown", json!({}));
    assert_eq!(resp["result"], Value::Null);
    assert!(c.wait().success());
}

#[test]
fn errors_follow_the_contract() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    assert_eq!(
        c.err("findings", json!({"scan_id": "s-1"})),
        (-32001, "not_initialized".into())
    );
    assert_eq!(
        c.err("no_such_method", json!({})),
        (-32601, "method_not_found".into())
    );
    assert_eq!(
        c.err(
            "initialize",
            json!({"schema": "9.9", "state_dir": state.path()})
        ),
        (-32602, "invalid_params".into())
    );
    c.initialize(state.path());
    assert_eq!(
        c.err(
            "initialize",
            json!({"schema": "0.1", "state_dir": state.path()})
        ),
        (-32600, "invalid_request".into())
    );

    // Framing errors answer with a null id.
    c.send_line("{this is not json");
    let m = c.read();
    assert_eq!(m["id"], Value::Null);
    assert_eq!(m["error"]["code"], -32700);
    c.send_line(r#"[{"jsonrpc":"2.0","id":5,"method":"findings"}]"#);
    let m = c.read();
    assert_eq!(m["id"], Value::Null);
    assert_eq!(m["error"]["data"]["kind"], "invalid_request");
    c.send_line(&format!(
        r#"{{"jsonrpc":"2.0","id":6,"method":"findings","params":{{"pad":"{}"}}}}"#,
        "x".repeat(1_100_000)
    ));
    let m = c.read();
    assert_eq!(m["error"]["code"], -32600);

    assert_eq!(
        c.err("findings", json!({})),
        (-32602, "invalid_params".into())
    );
    assert_eq!(
        c.err("findings", json!({"scan_id": "20991231T000000Z-00000000"})),
        (-32002, "unknown_scan".into())
    );
    assert_eq!(
        c.err("scan", json!({"root": "relative/path"})),
        (-32602, "invalid_params".into())
    );
    assert_eq!(
        c.err("scan", json!({"root": tree.path().join("missing")})),
        (-32004, "scan_failed".into())
    );
    assert_eq!(
        c.err(
            "scan",
            json!({"root": tree.path(), "config": {"trusted": "yes"}})
        ),
        (-32602, "invalid_params".into())
    );
    let scan = c.ok("scan", json!({"root": tree.path(), "config": {}}));
    let scan_id = scan["scan_id"].as_str().unwrap().to_string();
    assert_eq!(scan["summary"]["trusted"], false);
    assert_eq!(scan["summary"]["mode"], "offline");
    assert_eq!(
        c.err("explain", json!({"scan_id": scan_id, "id": "HK-9999"})),
        (-32003, "unknown_finding".into())
    );
    assert_eq!(
        c.err(
            "explain",
            json!({"scan_id": scan_id, "root": tree.path(), "id": "HK-0001"})
        ),
        (-32602, "invalid_params".into())
    );
    let never_scanned = tempfile::tempdir().unwrap();
    assert_eq!(
        c.err(
            "explain",
            json!({"root": never_scanned.path(), "id": "HK-0001"})
        ),
        (-32002, "unknown_scan".into())
    );
    assert_eq!(
        c.err(
            "findings",
            json!({"scan_id": scan_id, "tiers": ["certain"]})
        ),
        (-32602, "invalid_params".into())
    );
    assert_eq!(
        c.err("findings", json!({"scan_id": scan_id, "limit": 5000})),
        (-32602, "invalid_params".into())
    );
    assert_eq!(
        c.err("report", json!({"scan_id": scan_id, "format": "pdf"})),
        (-32602, "invalid_params".into())
    );
    let blocked = tree.path().join("no/such/dir/report.txt");
    assert_eq!(
        c.err(
            "report",
            json!({"scan_id": scan_id, "format": "text", "output": blocked})
        ),
        (-32005, "output_failed".into())
    );
    assert_eq!(
        c.err(
            "submit_claims",
            json!({"scan_id": scan_id, "id": "HK-0001", "judge": {"kind": "byok", "role": "hunter"}})
        ),
        (-32602, "invalid_params".into())
    );

    // A notification is never answered; a request after shutdown is refused.
    c.send_line(r#"{"jsonrpc":"2.0","method":"findings","params":{}}"#);
    c.send_line(r#"{"jsonrpc":"2.0","id":100,"method":"shutdown"}"#);
    c.send_line(r#"{"jsonrpc":"2.0","id":101,"method":"findings","params":{}}"#);
    let first = c.read();
    assert_eq!(first["id"], 100);
    assert_eq!(first["result"], Value::Null);
    let second = c.read();
    assert_eq!(second["id"], 101);
    assert_eq!(second["error"]["data"]["kind"], "shutting_down");
    assert!(c.wait().success());
}

#[test]
fn the_end_of_input_ends_the_engine() {
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    assert!(c.close_and_wait().success());
}

#[test]
fn a_restarted_engine_answers_for_earlier_scans() {
    let tree = skeleton();
    let state = State::new();
    let mut first = Client::start();
    let (scan_id, findings) = scanned(&mut first, &state, tree.path());
    first.ok("shutdown", json!({}));
    assert!(first.wait().success());

    let mut second = Client::start();
    second.initialize(state.path());
    let again = second.ok("findings", json!({"scan_id": scan_id, "limit": 1000}));
    assert_eq!(again["findings"].as_array().unwrap(), &findings);
    let e = second.ok("explain", json!({"scan_id": scan_id, "id": "HK-0001"}));
    assert_eq!(e["finding"], findings[0]);
    let r = second.ok("report", json!({"scan_id": scan_id, "format": "md"}));
    assert!(
        r["content"]
            .as_str()
            .unwrap()
            .starts_with("## HunterKai report")
    );
    // Which engine made the scan is said with its coverage, as in its report.
    let cov = second.ok("coverage", json!({"scan_id": scan_id}));
    assert_eq!(cov["scan_id"], scan_id.as_str());
    assert_eq!(cov["engine_version"], hunterkai_core::ENGINE_VERSION);
    let report = second.ok("report", json!({"scan_id": scan_id, "format": "json"}));
    let report: Value = serde_json::from_str(report["content"].as_str().unwrap()).unwrap();
    assert_eq!(cov["engine_version"], report["meta"]["engine_version"]);
}

#[test]
fn a_client_that_goes_away_mid_scan_leaves_no_engine_behind() {
    let tree = common::Tree::new();
    for i in 0..400 {
        tree.write(
            &format!("pkg/module_{i}.py"),
            "import os\n\n\ndef f(x):\n    return os.path.join(x, 'a')\n",
        );
    }
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    c.send_line(
        &json!({"jsonrpc": "2.0", "id": 9, "method": "scan", "params": {"root": tree.path()}})
            .to_string(),
    );
    let first = c.read();
    assert_eq!(first["method"], "progress");
    assert_eq!(first["params"]["phase"], "started");
    // The client goes away while the scan runs: the engine stops its workers and exits.
    assert!(c.close_and_wait().success());
    // The scan lock it held is free again.
    let (report, _) = common::json_scan(tree.path(), &state, &[]);
    assert_eq!(report["ledger"]["totals"]["universe"], 400);
}
