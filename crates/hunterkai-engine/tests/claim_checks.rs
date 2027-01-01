//! Claim atoms an agent host or a BYOK judge submits (`submit_claims`, `docs/rpc.md` section
//! 3.7) and the findings the engine raised after re-checking them (`list_validated`, section
//! 3.14): the engine alone decides every tier, refuses anything that is not a valid claim atom,
//! and records nothing of a refused submission. A judge that cannot confirm a candidate leaves it
//! listed, and so does a check on its chop the engine cannot rule out as a guard; a skeptic's
//! objection makes it Unresolved only when the engine certifies it, and any other objection on
//! the evidence path is a dispute the reports show under the finding.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Client, State, skeleton};
use serde_json::{Value, json};

/// A scanned skeleton: the scan id and its flow candidates with their slices, SQL first.
fn scanned(c: &mut Client, state: &State, root: &std::path::Path) -> (String, Vec<(Value, Value)>) {
    c.initialize(state.path());
    let scan = c.ok("scan", json!({"root": root, "config": {"mode": "agent"}}));
    let scan_id = scan["scan_id"].as_str().unwrap().to_string();
    let found = c.ok(
        "findings",
        json!({"scan_id": scan_id, "tiers": ["candidate"]}),
    );
    let mut flows: Vec<(Value, Value)> = found["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let slice = c.ok("slice", json!({"scan_id": scan_id, "id": f["id"]}));
            (f.clone(), slice)
        })
        .collect();
    flows.sort_by_key(|(f, _)| f["rule_id"] != "py.sql-injection");
    assert!(flows.len() >= 2, "{found}");
    (scan_id, flows)
}

fn node(slice: &Value, role: &str) -> u64 {
    slice["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["role"] == role)
        .unwrap()["node"]
        .as_u64()
        .unwrap()
}

/// The four load-bearing atoms of a finding, as its slice and record name them.
fn full_claim(scan_id: &str, finding: &Value, slice: &Value, position: &str) -> Value {
    let (source, sink) = (node(slice, "source"), node(slice, "sink"));
    let witness = &slice["witness"];
    let class = &finding["class"];
    let source_atom = finding["atoms"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["role"] == "source")
        .unwrap()["id"]
        .clone();
    json!([
        {"atom": "flows", "source": {"scan_id": scan_id, "node": source}, "sink": {"scan_id": scan_id, "node": sink}, "class": class, "witness": witness},
        {"atom": "source_controlled", "source": {"scan_id": scan_id, "node": source}, "spec_atom": source_atom},
        {"atom": "reaches_position", "sink": {"scan_id": scan_id, "node": sink}, "position": position},
        {"atom": "no_class_sanitizer", "witness": witness, "class": class}
    ])
}

/// The judge of an agent host acting as hunter.
fn agent() -> Value {
    json!({"kind": "agent", "role": "hunter"})
}

#[test]
fn verified_claims_raise_a_candidate_and_are_listed() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    let (scan_id, flows) = scanned(&mut c, &state, tree.path());
    let (sql, sql_slice) = &flows[0];
    let (other, other_slice) = &flows[1];

    let none = c.ok("list_validated", json!({"scan_id": scan_id}));
    assert_eq!(none["total"], 0);
    assert!(none["text"].as_str().unwrap().contains("none yet"));

    // An agent host's verified claims give agent-observed, never Validated.
    let verdict = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": sql["id"], "judge": agent(),
               "atoms": full_claim(&scan_id, sql, sql_slice, "query-text")}),
    );
    assert_eq!(verdict["tier"], "agent-observed", "{verdict}");
    assert!(
        verdict["atoms"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["verified"] == true)
    );

    // A BYOK judge's verified claims give Validated.
    let position = if other["rule_id"] == "js.command-injection" {
        "shell-string"
    } else {
        "any"
    };
    let byok = json!({"kind": "byok", "role": "hunter", "provider": "test", "model": "m-1", "prompt": "hunter-v1"});
    let verdict = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": other["id"], "judge": byok,
               "atoms": full_claim(&scan_id, other, other_slice, position)}),
    );
    assert_eq!(verdict["tier"], "validated", "{verdict}");

    let listed = c.ok("list_validated", json!({"scan_id": scan_id}));
    assert_eq!(listed["total"], 2);
    let rows = listed["findings"].as_array().unwrap();
    let row = |id: &Value| rows.iter().find(|r| &r["id"] == id).unwrap().clone();
    let agent_row = row(&sql["id"]);
    assert_eq!(agent_row["tier"], "agent-observed");
    assert_eq!(agent_row["judge"]["kind"], "agent");
    assert_eq!(agent_row["judge"]["role"], "hunter");
    assert_eq!(agent_row["atoms"], 4);
    assert_eq!(agent_row["verified"], 4);
    assert_eq!(agent_row["occurrence_id"], sql["occurrence_id"]);
    assert!(agent_row["received_at"].as_str().unwrap().ends_with('Z'));
    let byok_row = row(&other["id"]);
    assert_eq!(byok_row["tier"], "validated");
    assert_eq!(byok_row["judge"]["model"], "m-1");
    let text = listed["text"].as_str().unwrap();
    assert!(text.contains("1 Validated by a BYOK judge, 1 agent-observed by an agent host"));
    assert!(!text.contains("Confirmed"));

    // Paging and text caps.
    let page = c.ok(
        "list_validated",
        json!({"scan_id": scan_id, "offset": 1, "limit": 1, "max_chars": 40}),
    );
    assert_eq!(page["findings"].as_array().unwrap().len(), 1);
    assert_eq!(page["offset"], 1);
    assert_eq!(page["truncated"], true);

    // A decline replaces the earlier submission: the finding is a candidate again, judged and not
    // raised, and no longer listed as raised.
    let declined = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": sql["id"], "judge": agent(),
               "atoms": [{"atom": "decline", "reason": "not-a-vulnerability"}]}),
    );
    assert_eq!(declined["tier"], "candidate");
    assert_eq!(declined["blocking_cause"], "judge-unconfirmed");
    let listed = c.ok("list_validated", json!({"scan_id": scan_id}));
    assert_eq!(listed["total"], 1);
}

#[test]
fn claims_citing_another_findings_nodes_do_not_verify() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    let (scan_id, flows) = scanned(&mut c, &state, tree.path());
    let (sql, sql_slice) = &flows[0];
    let (_, other_slice) = &flows[1];
    let mut atoms = full_claim(&scan_id, sql, sql_slice, "query-text");
    // The flows atom cites the other finding's source node.
    atoms[0]["source"]["node"] = json!(node(other_slice, "source"));
    // The source_controlled atom cites a node id beyond the scan.
    atoms[1]["source"]["node"] = json!(4_000_000_000_u64);
    let verdict = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": sql["id"], "judge": agent(), "atoms": atoms}),
    );
    let checks = verdict["atoms"].as_array().unwrap();
    assert_eq!(checks[0]["verified"], false);
    assert!(
        checks[0]["reason"]
            .as_str()
            .unwrap()
            .contains("not in this finding's slice")
    );
    assert!(
        checks[1]["reason"]
            .as_str()
            .unwrap()
            .contains("not a node of this scan")
    );
    assert_eq!(verdict["tier"], "candidate");
    assert_eq!(verdict["blocking_cause"], "judge-unconfirmed");
    assert_eq!(
        c.ok("list_validated", json!({"scan_id": scan_id}))["total"],
        0
    );
}

#[test]
fn anything_that_is_not_a_claim_atom_is_refused_and_nothing_is_recorded() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    let (scan_id, flows) = scanned(&mut c, &state, tree.path());
    let (sql, sql_slice) = &flows[0];
    let good = full_claim(&scan_id, sql, sql_slice, "query-text");
    let with = |i: usize, key: &str, value: Value| {
        let mut atoms = good.clone();
        atoms[i][key] = value;
        atoms
    };
    let cases: Vec<(Value, &str)> = vec![
        (json!("flows"), "atoms must be a list of claim atoms"),
        (json!([]), "atoms is empty"),
        (
            json!([{"atom": "verdict", "value": "vulnerable"}]),
            "atoms[0]: \"verdict\" is not a claim atom kind",
        ),
        (
            json!([{"atom": "decline", "reason": "other", "tier": "validated"}]),
            "atoms[0]: unknown field \"tier\"",
        ),
        (
            with(3, "class", json!("sqli")),
            "atoms[3]: class: \"sqli\" is not a vulnerability class",
        ),
        (
            with(2, "position", json!("everywhere")),
            "atoms[2]: position:",
        ),
        (
            with(0, "witness", json!("w".repeat(129))),
            "atoms[0]: witness is longer than 128 characters",
        ),
        (
            with(0, "source", json!({"scan_id": "../../etc", "node": 1})),
            "atoms[0]: source.scan_id is not a valid scan id",
        ),
        (
            with(
                0,
                "source",
                json!({"scan_id": scan_id, "node": 4_294_967_296_u64}),
            ),
            "atoms[0]: source.node must be an integer",
        ),
        (
            with(0, "source", json!({"scan_id": scan_id, "node": -3})),
            "atoms[0]: source.node must be an integer",
        ),
        (
            with(
                0,
                "source",
                json!({"scan_id": scan_id, "node": 1, "trust": true}),
            ),
            "atoms[0]: source: unknown field \"trust\"",
        ),
        (
            with(1, "spec_atom", json!(null)),
            "atoms[1]: a source_controlled atom needs \"spec_atom\"",
        ),
        (
            json!([{"atom": "judgement_note", "code": ""}]),
            "atoms[0]: code must not be empty",
        ),
        (
            json!([{"atom": "unguarded", "witness": "w-1", "guard_kinds": vec!["k"; 17]}]),
            "atoms[0]: guard_kinds holds more than 16 kinds",
        ),
        (json!([42]), "atoms[0]: a claim atom must be an object"),
    ];
    for (atoms, expected) in cases {
        let (m, _) = c.call(
            "submit_claims",
            json!({"scan_id": scan_id, "id": sql["id"], "judge": agent(), "atoms": atoms}),
        );
        assert_eq!(m["error"]["code"], -32602, "{m}");
        let message = m["error"]["message"].as_str().unwrap();
        assert!(message.starts_with(expected), "{message} vs {expected}");
    }
    // Oversized claim lists: more atoms than one submission may hold, and a line over 1 MiB.
    let many = Value::Array(vec![json!({"atom": "decline", "reason": "other"}); 257]);
    let (m, _) = c.call(
        "submit_claims",
        json!({"scan_id": scan_id, "id": sql["id"], "judge": agent(), "atoms": many}),
    );
    assert_eq!(m["error"]["message"], "at most 256 atoms in one submission");
    let huge = Value::Array(vec![
        json!({"atom": "judgement_note", "code": "x".repeat(60)});
        20_000
    ]);
    c.send_line(
        &json!({"jsonrpc": "2.0", "id": 900, "method": "submit_claims",
                "params": {"scan_id": scan_id, "id": sql["id"], "judge": agent(), "atoms": huge}})
        .to_string(),
    );
    let m = c.read();
    assert_eq!(m["id"], Value::Null, "{m}");
    assert_eq!(m["error"]["data"]["kind"], "invalid_request");
    // A judge field the contract does not know.
    let (m, _) = c.call(
        "submit_claims",
        json!({"scan_id": scan_id, "id": sql["id"], "judge": {"kind": "agent", "role": "hunter", "tier": "validated"}, "atoms": good}),
    );
    assert_eq!(m["error"]["code"], -32602);

    // Nothing was recorded: the candidate is untouched and the run has no judgements.
    let now = c.ok(
        "findings",
        json!({"scan_id": scan_id, "tiers": ["candidate"]}),
    );
    assert!(
        now["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["id"] == sql["id"])
    );
    assert!(!state.run(&scan_id).join("judgements.json").exists());
    assert_eq!(
        c.ok("list_validated", json!({"scan_id": scan_id}))["total"],
        0
    );
}

/// A FastAPI handler whose typed parameter (a source by the route decorator's rule, not by an
/// API source) reaches a query, and its fixed twin with a bind parameter.
const FASTAPI_TYPED_PARAMETER: &str = r#"import sqlite3

from fastapi import FastAPI

app = FastAPI()


@app.get("/users")
def users(name: str):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(f"SELECT id FROM users WHERE name = '{name}'")
    return {"rows": cur.fetchall()}
"#;

const FASTAPI_TYPED_PARAMETER_FIXED: &str = r#"import sqlite3

from fastapi import FastAPI

app = FastAPI()


@app.get("/users")
def users(name: str):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE name = ?", (name,))
    return {"rows": cur.fetchall()}
"#;

#[test]
fn a_typed_handler_parameter_source_can_be_claimed_and_forged_sources_cannot() {
    let tree = common::Tree::new();
    tree.write("app/api.py", FASTAPI_TYPED_PARAMETER)
        .write("app/api_fixed.py", FASTAPI_TYPED_PARAMETER_FIXED);
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let scan = c.ok(
        "scan",
        json!({"root": tree.path(), "config": {"mode": "agent"}}),
    );
    let scan_id = scan["scan_id"].as_str().unwrap().to_string();
    let found = c.ok(
        "findings",
        json!({"scan_id": scan_id, "tiers": ["candidate"]}),
    );
    let flows: Vec<&Value> = found["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "py.sql-injection")
        .collect();
    // The vulnerable handler only: the fixed twin binds the parameter.
    assert_eq!(flows.len(), 1, "{found}");
    let finding = flows[0];
    assert_eq!(finding["location"]["path"], "app/api.py", "{finding}");
    let atoms = finding["atoms"].as_array().unwrap();
    // The decorator rule is listed under its own role and as the parameter source.
    let route_roles: Vec<&str> = atoms
        .iter()
        .filter(|a| a["id"] == "py.fastapi.route")
        .map(|a| a["role"].as_str().unwrap())
        .collect();
    assert_eq!(route_roles, vec!["decorator", "param-source"], "{finding}");
    assert!(
        !atoms.iter().any(|a| a["role"] == "source"),
        "no API source: the parameter itself is the source ({finding})"
    );
    let slice = c.ok("slice", json!({"scan_id": scan_id, "id": finding["id"]}));
    let (source, sink) = (node(&slice, "source"), node(&slice, "sink"));
    let witness = &slice["witness"];
    let claim = |spec_atom: &str, source: u64| {
        json!([
            {"atom": "flows", "source": {"scan_id": scan_id, "node": source}, "sink": {"scan_id": scan_id, "node": sink}, "class": "sql-injection", "witness": witness},
            {"atom": "source_controlled", "source": {"scan_id": scan_id, "node": source}, "spec_atom": spec_atom},
            {"atom": "reaches_position", "sink": {"scan_id": scan_id, "node": sink}, "position": "query-text"},
            {"atom": "no_class_sanitizer", "witness": witness, "class": "sql-injection"}
        ])
    };

    // Forged source claims: an atom that is no source of the finding, a source atom of another
    // finding's kind, and the right rule at the sink's node. None verifies, and the finding is
    // not raised.
    let type_atom = atoms
        .iter()
        .find(|a| a["role"] == "type" || a["role"] == "sink")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    for (spec_atom, at) in [
        (type_atom.as_str(), source),
        ("py.flask.request.args", source),
        ("py.fastapi.route", sink),
    ] {
        let verdict = c.ok(
            "submit_claims",
            json!({"scan_id": scan_id, "id": finding["id"], "judge": agent(),
                   "atoms": claim(spec_atom, at)}),
        );
        assert_eq!(verdict["tier"], "candidate", "{spec_atom}: {verdict}");
        assert_eq!(verdict["blocking_cause"], "judge-unconfirmed", "{verdict}");
        assert_eq!(verdict["atoms"][1]["verified"], false, "{verdict}");
    }

    // The rule that made the parameter a source verifies; with the other load-bearing atoms the
    // finding becomes agent-observed.
    let verdict = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": finding["id"], "judge": agent(),
               "atoms": claim("py.fastapi.route", source)}),
    );
    assert_eq!(verdict["tier"], "agent-observed", "{verdict}");
    assert!(
        verdict["atoms"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["verified"] == true),
        "{verdict}"
    );
}

/// The judge of a BYOK skeptic.
fn byok_skeptic() -> Value {
    json!({"kind": "byok", "role": "skeptic", "provider": "test", "model": "m-1", "prompt": "skeptic-v1"})
}

/// The node of a slice with this role, as a node reference.
fn cite(scan_id: &str, slice: &Value, role: &str) -> Value {
    json!({"scan_id": scan_id, "node": node(slice, role)})
}

#[test]
fn a_judge_that_cannot_confirm_a_candidate_leaves_it_listed() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    let (scan_id, flows) = scanned(&mut c, &state, tree.path());
    let (sql, sql_slice) = &flows[0];
    let (other, other_slice) = &flows[1];
    let byok = json!({"kind": "byok", "role": "hunter", "provider": "test", "model": "m-1", "prompt": "hunter-v2"});

    // The load-bearing source_controlled atom is missing: the finding stays a candidate.
    let mut atoms = full_claim(&scan_id, sql, sql_slice, "query-text");
    atoms.as_array_mut().unwrap().remove(1);
    let verdict = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": sql["id"], "judge": byok, "atoms": atoms}),
    );
    assert_eq!(verdict["tier"], "candidate", "{verdict}");
    assert_eq!(verdict["blocking_cause"], "judge-unconfirmed", "{verdict}");
    // The slice says so too; before any judgement it names no blocking cause.
    assert!(sql_slice.get("blocking_cause").is_none(), "{sql_slice}");
    let judged_slice = c.ok("slice", json!({"scan_id": scan_id, "id": sql["id"]}));
    assert_eq!(judged_slice["tier"], "candidate");
    assert_eq!(judged_slice["blocking_cause"], "judge-unconfirmed");

    // A failed load-bearing atom: the same, for an agent host too.
    let verdict = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": other["id"], "judge": agent(),
               "atoms": full_claim(&scan_id, other, other_slice, "bind-parameter")}),
    );
    assert_eq!(verdict["atoms"][2]["verified"], false, "{verdict}");
    assert_eq!(verdict["tier"], "candidate", "{verdict}");
    assert_eq!(verdict["blocking_cause"], "judge-unconfirmed");

    // Both are still listed with the candidates, and a report lists them by default.
    let listed = c.ok(
        "findings",
        json!({"scan_id": scan_id, "tiers": ["candidate"]}),
    );
    let ids: Vec<&Value> = listed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| &f["id"])
        .collect();
    assert!(
        ids.contains(&&sql["id"]) && ids.contains(&&other["id"]),
        "{listed}"
    );
    let report = c.ok("report", json!({"scan_id": scan_id, "format": "text"}));
    let text = report["content"].as_str().unwrap();
    // A judged candidate never reads "not yet judged": not on its tier line, not in the heading.
    assert!(
        text.contains(
            "tier: candidate, judged, not raised (a model judged it and it was not raised: \
             a decline, a load-bearing claim that did not verify, or a check on the path that may \
             be a guard)"
        ),
        "{text}"
    );
    assert!(
        !text.contains("not yet judged (a model judged it"),
        "{text}"
    );
    assert!(!text.contains("Candidates, not yet judged"), "{text}");
    let explained = c.ok("explain", json!({"scan_id": scan_id, "id": sql["id"]}));
    let explanation = explained["text"].as_str().unwrap();
    assert!(
        explanation.contains("tier: candidate, judged, not raised (a model judged it"),
        "{explanation}"
    );
    assert!(!explanation.contains("not yet judged"), "{explanation}");

    // A decline is a judgement: the candidate stays listed, judged and not raised.
    let verdict = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": sql["id"], "judge": byok,
               "atoms": [{"atom": "decline", "reason": "insufficient-context"}]}),
    );
    assert_eq!(verdict["tier"], "candidate");
    assert_eq!(verdict["blocking_cause"], "judge-unconfirmed");
    let explained = c.ok("explain", json!({"scan_id": scan_id, "id": sql["id"]}));
    let explanation = explained["text"].as_str().unwrap();
    assert!(
        explanation.contains("tier: candidate, judged, not raised (a model judged it"),
        "{explanation}"
    );
    assert!(explanation.contains("a decline"), "{explanation}");
    assert!(!explanation.contains("not yet judged"), "{explanation}");
    assert_eq!(
        c.ok("list_validated", json!({"scan_id": scan_id}))["total"],
        0
    );
}

#[test]
fn a_skeptic_objection_the_engine_cannot_certify_is_a_dispute_and_the_finding_stays_listed() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    let (scan_id, flows) = scanned(&mut c, &state, tree.path());
    let (sql, sql_slice) = &flows[0];
    let sink_line = sql["location"]["span"]["start_line"].as_u64().unwrap();

    // The hunter raised it; the skeptic cites the sink as not dangerous at this position.
    let byok = json!({"kind": "byok", "role": "hunter", "provider": "test", "model": "m-1", "prompt": "hunter-v2"});
    let raised = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": sql["id"], "judge": byok,
               "atoms": full_claim(&scan_id, sql, sql_slice, "query-text")}),
    );
    assert_eq!(raised["tier"], "validated", "{raised}");
    let verdict = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": sql["id"], "judge": byok_skeptic(),
               "atoms": [{"atom": "neutralizer_at", "node": cite(&scan_id, sql_slice, "sink"), "mechanism": "sink-not-dangerous"}]}),
    );
    // No engine fact can certify it: a dispute, recorded, and the hunter's outcome stands.
    assert_eq!(verdict["tier"], "validated", "{verdict}");
    assert!(verdict.get("blocking_cause").is_none(), "{verdict}");
    assert_eq!(verdict["atoms"][0]["verified"], false);
    let reason = verdict["atoms"][0]["reason"].as_str().unwrap();
    assert!(
        reason.starts_with(
            "recorded as a dispute; the engine could not certify the objection: no engine fact \
             can certify that a sink is not dangerous"
        ),
        "{reason}"
    );
    let objection = &verdict["objection"];
    assert_eq!(objection["state"], "disputed", "{verdict}");
    assert_eq!(objection["mechanism"], "sink-not-dangerous");
    assert_eq!(objection["node"], node(sql_slice, "sink"));
    assert_eq!(objection["location"]["path"], "app/views.py");
    assert_eq!(objection["location"]["line"], sink_line);
    assert_eq!(
        c.ok("list_validated", json!({"scan_id": scan_id}))["total"],
        1
    );

    // The default text report lists it, with the objection under it.
    let report = c.ok("report", json!({"scan_id": scan_id, "format": "text"}));
    let text = report["content"].as_str().unwrap();
    assert!(!text.contains("Unresolved"), "{text}");
    let line = text
        .lines()
        .find(|l| l.contains("objection:"))
        .unwrap_or_else(|| panic!("{text}"));
    assert!(
        line.contains(&format!("app/views.py:{sink_line}")),
        "{line}"
    );
    assert!(
        line.contains("A model disputed this finding (sink-not-dangerous) at app/views.py:"),
        "{line}"
    );
    assert!(
        line.contains(
            "the engine could not certify the objection (no engine fact can certify that a sink \
             is not dangerous), so it stays listed."
        ),
        "{line}"
    );

    // JSON and SARIF keep its tier, and carry the dispute.
    let json_report = c.ok("report", json!({"scan_id": scan_id, "format": "json"}));
    let doc: Value = serde_json::from_str(json_report["content"].as_str().unwrap()).unwrap();
    let record = doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == sql["id"])
        .unwrap();
    assert_eq!(record["tier"], "validated");
    assert!(record.get("blocking_cause").is_none(), "{record}");
    let dispute = &record["dispute"];
    assert_eq!(dispute["certified"], false, "{record}");
    assert_eq!(dispute["mechanism"], "sink-not-dangerous");
    assert_eq!(dispute["location"]["path"], "app/views.py");
    assert_eq!(dispute["location"]["line"], sink_line);
    let sarif = c.ok("report", json!({"scan_id": scan_id, "format": "sarif"}));
    let doc: Value = serde_json::from_str(sarif["content"].as_str().unwrap()).unwrap();
    let result = doc["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["properties"]["hk.id"] == sql["id"])
        .unwrap_or_else(|| panic!("{doc}"));
    assert_eq!(result["properties"]["hk.dispute"], *dispute);

    // A guard objection at the sink: a dispute that says the node is not a check.
    let verdict = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": sql["id"], "judge": byok_skeptic(),
               "atoms": [{"atom": "neutralizer_at", "node": cite(&scan_id, sql_slice, "sink"), "mechanism": "guard"}]}),
    );
    assert_eq!(verdict["tier"], "validated", "{verdict}");
    assert_eq!(
        verdict["objection"]["reason"],
        "the cited node is the sink, not a check on the chop"
    );

    // A skeptic that has no objection gives the hunter's outcome back, and says nothing of one.
    let verdict = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": sql["id"], "judge": byok_skeptic(),
               "atoms": [{"atom": "judgement_note", "code": "no-objection"}]}),
    );
    assert_eq!(verdict["tier"], "validated", "{verdict}");
    assert!(verdict.get("objection").is_none(), "{verdict}");
}

#[test]
fn forged_objections_are_refused_recorded_and_change_nothing() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    let (scan_id, flows) = scanned(&mut c, &state, tree.path());
    let (sql, sql_slice) = &flows[0];
    let (_, other_slice) = &flows[1];
    let objection =
        |node: Value| json!([{"atom": "neutralizer_at", "node": node, "mechanism": "guard"}]);
    let forged = [
        // A node of another finding's evidence path.
        (
            objection(cite(&scan_id, other_slice, "source")),
            "not in this finding's slice",
        ),
        // A node id the scan does not have.
        (
            objection(json!({"scan_id": scan_id, "node": 4_000_000_000_u64})),
            "not a node of this scan",
        ),
        // The right node, cited in another scan.
        (
            objection(
                json!({"scan_id": "20260101T000000Z-00000000", "node": node(sql_slice, "source")}),
            ),
            "another scan",
        ),
        // No objection at all: a claim about a witness the engine does not know.
        (
            json!([{"atom": "no_class_sanitizer", "witness": "w-999", "class": "sql-injection"}]),
            "another witness",
        ),
    ];
    for (atoms, reason) in forged {
        let verdict = c.ok(
            "submit_claims",
            json!({"scan_id": scan_id, "id": sql["id"], "judge": byok_skeptic(), "atoms": atoms}),
        );
        assert_eq!(verdict["tier"], "candidate", "{reason}: {verdict}");
        assert!(verdict.get("blocking_cause").is_none(), "{verdict}");
        assert_eq!(verdict["atoms"][0]["verified"], false);
        if atoms[0]["atom"] == "neutralizer_at" {
            assert_eq!(verdict["objection"]["state"], "refused", "{verdict}");
        } else {
            assert!(verdict.get("objection").is_none(), "{verdict}");
        }
        let got = verdict["atoms"][0]["reason"].as_str().unwrap();
        assert!(got.contains(reason), "{got} vs {reason}");
        // The refused objection is recorded with its reason.
        let judgements: Value = serde_json::from_slice(
            &std::fs::read(state.run(&scan_id).join("judgements.json")).unwrap(),
        )
        .unwrap();
        let recorded = &judgements["findings"][sql["id"].as_str().unwrap()];
        assert_eq!(recorded["skeptic"]["atoms"], atoms);
        assert_eq!(recorded["skeptic"]["checks"][0]["verified"], false);
        assert_eq!(recorded["tier"], "candidate");
    }
    // An objection to a finding the scan does not have is an error, and nothing is recorded.
    let (m, _) = c.call(
        "submit_claims",
        json!({"scan_id": scan_id, "id": "HK-9999", "judge": byok_skeptic(),
               "atoms": objection(cite(&scan_id, sql_slice, "source"))}),
    );
    assert_eq!(m["error"]["data"]["kind"], "unknown_finding", "{m}");
    // A malformed objection is refused before anything is checked.
    let (m, _) = c.call(
        "submit_claims",
        json!({"scan_id": scan_id, "id": sql["id"], "judge": byok_skeptic(),
               "atoms": [{"atom": "neutralizer_at", "node": cite(&scan_id, sql_slice, "source")}]}),
    );
    assert_eq!(m["error"]["code"], -32602, "{m}");
    // The candidate is listed as before.
    let report = c.ok("report", json!({"scan_id": scan_id, "format": "text"}));
    let text = report["content"].as_str().unwrap();
    assert!(text.contains(sql["id"].as_str().unwrap()), "{text}");
    assert!(!text.contains("Unresolved"), "{text}");
}

#[test]
fn a_slice_names_what_the_load_bearing_atoms_cite() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    let (scan_id, flows) = scanned(&mut c, &state, tree.path());
    for (finding, slice) in &flows {
        let sources = slice["source_atoms"].as_array().unwrap();
        assert!(!sources.is_empty(), "{slice}");
        for s in sources {
            let id = s.as_str().unwrap();
            assert!(
                finding["atoms"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|a| a["id"] == id
                        && (a["role"] == "source" || a["role"] == "param-source")
                        && a["origin"] == "builtin"),
                "{id}: {finding}"
            );
            let text = slice["text"].as_str().unwrap();
            assert!(
                text.contains(&format!("hand-written source atoms: `{id}`")),
                "{text}"
            );
        }
        let position = slice["position"].as_str().unwrap();
        assert!(
            slice["text"].as_str().unwrap().contains(&format!(
                "position of the tainted data in the sink: {position}"
            )),
            "{slice}"
        );
        // Citing exactly what the slice names raises the candidate.
        let verdict = c.ok(
            "submit_claims",
            json!({"scan_id": scan_id, "id": finding["id"], "judge": agent(), "atoms": [
                {"atom": "flows", "source": cite(&scan_id, slice, "source"), "sink": cite(&scan_id, slice, "sink"), "class": finding["class"], "witness": slice["witness"]},
                {"atom": "source_controlled", "source": cite(&scan_id, slice, "source"), "spec_atom": sources[0]},
                {"atom": "reaches_position", "sink": cite(&scan_id, slice, "sink"), "position": position},
                {"atom": "no_class_sanitizer", "witness": slice["witness"], "class": finding["class"]}
            ]}),
        );
        assert_eq!(verdict["tier"], "agent-observed", "{verdict}");
    }
}

/// A route that reads a note named by a query parameter after checking only its suffix: the
/// check stops some names, but nothing the engine knows shows it stops a traversal.
const SUFFIX_CHECK: &str = r#"const express = require("express");
const fs = require("fs");
const path = require("path");

const app = express();
const NOTES_DIR = path.join(__dirname, "notes");

app.get("/notes", (req, res) => {
  const name = String(req.query.name);
  if (!name.endsWith(".txt")) {
    res.status(400).send("only text notes");
    return;
  }
  res.send(fs.readFileSync(path.join(NOTES_DIR, name), "utf8"));
});

module.exports = app;
"#;

/// A route that returns early when a query parameter is missing, then reads the file it names.
const EARLY_EXIT: &str = r#"const express = require("express");
const fs = require("fs");
const path = require("path");

const app = express();
const FILES_DIR = path.join(__dirname, "files");

app.get("/files", (req, res) => {
  const name = req.query.name;
  if (name === undefined) {
    res.status(400).send("a name is required");
    return;
  }
  res.send(fs.readFileSync(path.join(FILES_DIR, name), "utf8"));
});

module.exports = app;
"#;

/// The same route without the early exit.
const NO_EXIT: &str = r#"const express = require("express");
const fs = require("fs");
const path = require("path");

const app = express();
const FILES_DIR = path.join(__dirname, "files");

app.get("/files", (req, res) => {
  const name = req.query.name;
  res.send(fs.readFileSync(path.join(FILES_DIR, name), "utf8"));
});

module.exports = app;
"#;

/// The scan id and the path-traversal candidate of each file, with its slice, by path.
fn traversals(
    c: &mut Client,
    state: &State,
    root: &std::path::Path,
) -> (String, std::collections::BTreeMap<String, (Value, Value)>) {
    c.initialize(state.path());
    let scan = c.ok("scan", json!({"root": root, "config": {"mode": "agent"}}));
    let scan_id = scan["scan_id"].as_str().unwrap().to_string();
    let found = c.ok(
        "findings",
        json!({"scan_id": scan_id, "tiers": ["candidate"]}),
    );
    let mut out = std::collections::BTreeMap::new();
    for f in found["findings"].as_array().unwrap() {
        if f["class"] != "path-traversal" {
            continue;
        }
        let slice = c.ok("slice", json!({"scan_id": scan_id, "id": f["id"]}));
        let path = f["location"]["path"].as_str().unwrap().to_string();
        let previous = out.insert(path, (f.clone(), slice));
        assert!(previous.is_none(), "{found}");
    }
    (scan_id, out)
}

/// A BYOK hunter.
fn byok_hunter() -> Value {
    json!({"kind": "byok", "role": "hunter", "provider": "test", "model": "m-1", "prompt": "hunter-v2"})
}

fn position(slice: &Value) -> String {
    slice["position"].as_str().unwrap().to_string()
}

/// A read after a suffix check: the hunter's claim cannot raise it, and the engine names the check;
/// every objection to it is a dispute the engine cannot certify, or refused.
#[test]
fn a_read_after_a_suffix_check_is_not_raised_and_objections_to_it_are_disputes() {
    let tree = common::Tree::new();
    tree.write("web/notes.js", SUFFIX_CHECK);
    let state = State::new();
    let mut c = Client::start();
    let (scan_id, flows) = traversals(&mut c, &state, tree.path());
    let (finding, slice) = flows
        .get("web/notes.js")
        .unwrap_or_else(|| panic!("{flows:?}"));
    let guard = slice["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["role"] == "guard")
        .unwrap_or_else(|| panic!("no guard node: {slice}"))["node"]
        .clone();

    let sanitizer = slice["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["role"] == "sanitizer")
        .unwrap_or_else(|| panic!("no sanitizer node: {slice}"))["node"]
        .clone();

    // The suffix test's true-or-false result is a sanitizer on the chop, and the check is a
    // check the engine cannot rule out as a guard: `no_class_sanitizer` fails, and so does an
    // `unguarded` atom, with the engine's reason naming the check's line. The finding stays a
    // candidate.
    let mut atoms = full_claim(&scan_id, finding, slice, &position(slice));
    atoms
        .as_array_mut()
        .unwrap()
        .push(json!({"atom": "unguarded", "witness": slice["witness"], "guard_kinds": []}));
    let verdict = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": finding["id"], "judge": byok_hunter(), "atoms": atoms}),
    );
    let checks = verdict["atoms"].as_array().unwrap();
    assert!(
        checks[..3].iter().all(|a| a["verified"] == true),
        "{verdict}"
    );
    assert_eq!(checks[3]["reason"], "a sanitizer is applied on the chop");
    assert_eq!(checks[4]["verified"], false);
    assert_eq!(
        checks[4]["reason"],
        "the chop holds checks the engine cannot rule out as guards (first at web/notes.js:10)",
        "{verdict}"
    );
    assert_eq!(verdict["tier"], "candidate", "{verdict}");
    assert_eq!(verdict["blocking_cause"], "judge-unconfirmed");
    // The checks were not the only block, so the result does not single them out.
    assert!(verdict.get("guarded_chop").is_none(), "{verdict}");

    let skeptic = |c: &mut Client, node: Value, mechanism: &str| {
        c.ok(
            "submit_claims",
            json!({"scan_id": scan_id, "id": finding["id"], "judge": byok_skeptic(),
                   "atoms": [{"atom": "neutralizer_at", "node": node, "mechanism": mechanism}]}),
        )
    };
    // A guard objection at the check: the engine records no fact that the check decides
    // whether the sink runs, so it cannot certify it. The finding stays a listed candidate.
    let verdict = skeptic(&mut c, json!({"scan_id": scan_id, "node": guard}), "guard");
    assert_eq!(verdict["tier"], "candidate", "{verdict}");
    assert_eq!(verdict["blocking_cause"], "judge-unconfirmed");
    assert_eq!(verdict["objection"]["state"], "disputed");
    assert_eq!(
        verdict["objection"]["reason"],
        "no recorded fact shows that this check decides whether the sink runs"
    );
    assert_eq!(verdict["objection"]["location"]["path"], "web/notes.js");
    assert_eq!(verdict["objection"]["location"]["line"], 10);
    assert!(
        verdict["atoms"][0]["reason"]
            .as_str()
            .unwrap()
            .starts_with("recorded as a dispute"),
        "{verdict}"
    );
    // Every report lists the finding and cites the check's line for the dispute: the guard's
    // first located check site.
    let report = c.ok("report", json!({"scan_id": scan_id, "format": "text"}));
    let text = report["content"].as_str().unwrap();
    assert!(text.contains(finding["id"].as_str().unwrap()), "{text}");
    assert!(!text.contains("Unresolved"), "{text}");
    let line = text
        .lines()
        .find(|l| l.contains("objection:"))
        .unwrap_or_else(|| panic!("{text}"));
    assert!(
        line.ends_with(&format!(
            "objection: A model disputed this finding (guard) at web/notes.js:10 (node {guard}, \
             guard); the engine could not certify the objection (no recorded fact shows that this \
             check decides whether the sink runs), so it stays listed."
        )),
        "{line}"
    );
    let md = c.ok("report", json!({"scan_id": scan_id, "format": "md"}));
    let md = md["content"].as_str().unwrap();
    let line = md
        .lines()
        .find(|l| l.contains("**Objection:**"))
        .unwrap_or_else(|| panic!("{md}"));
    assert!(
        line.contains("A model disputed this finding (guard) at `web/notes.js:10`"),
        "{line}"
    );
    let json_report = c.ok("report", json!({"scan_id": scan_id, "format": "json"}));
    let doc: Value = serde_json::from_str(json_report["content"].as_str().unwrap()).unwrap();
    let record = doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == finding["id"])
        .unwrap_or_else(|| panic!("{doc}"));
    assert_eq!(record["tier"], "candidate", "{record}");
    let dispute = &record["dispute"];
    assert_eq!(
        *dispute,
        json!({
            "mechanism": "guard",
            "reason": "no recorded fact shows that this check decides whether the sink runs",
            "certified": false,
            "location": {"path": "web/notes.js", "line": 10},
        }),
        "{record}"
    );
    let sarif = c.ok("report", json!({"scan_id": scan_id, "format": "sarif"}));
    let doc: Value = serde_json::from_str(sarif["content"].as_str().unwrap()).unwrap();
    let result = doc["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["properties"]["hk.id"] == finding["id"])
        .unwrap_or_else(|| panic!("{doc}"));
    assert_eq!(result["properties"]["hk.dispute"], *dispute, "{result}");

    // The same objection at the sink or the source names what the node is.
    for (role, reason) in [
        (
            "sink",
            "the cited node is the sink, not a check on the chop",
        ),
        (
            "source",
            "the cited node is the source, not a check on the chop",
        ),
    ] {
        let verdict = skeptic(&mut c, cite(&scan_id, slice, role), "guard");
        assert_eq!(verdict["tier"], "candidate", "{verdict}");
        assert_eq!(verdict["objection"]["state"], "disputed");
        assert_eq!(verdict["objection"]["reason"], reason);
    }
    // A sanitizer objection at the sanitizer: no recorded fact that its result carries the value.
    let verdict = skeptic(
        &mut c,
        json!({"scan_id": scan_id, "node": sanitizer}),
        "sanitizer",
    );
    assert_eq!(verdict["objection"]["state"], "disputed", "{verdict}");
    assert_eq!(
        verdict["objection"]["reason"],
        "no recorded fact shows that this call's result carries the value to the sink"
    );
    assert_eq!(verdict["tier"], "candidate");
    // A sink that is not dangerous: no engine fact can certify it.
    let verdict = skeptic(&mut c, cite(&scan_id, slice, "sink"), "sink-not-dangerous");
    assert_eq!(verdict["objection"]["state"], "disputed");
    assert_eq!(
        verdict["objection"]["reason"],
        "no engine fact can certify that a sink is not dangerous"
    );
    // A node of no slice: refused, and nothing changes.
    let verdict = skeptic(
        &mut c,
        json!({"scan_id": scan_id, "node": 4_000_000_000_u64}),
        "guard",
    );
    assert_eq!(verdict["objection"]["state"], "refused", "{verdict}");
    assert_eq!(verdict["tier"], "candidate");
    assert_eq!(verdict["blocking_cause"], "judge-unconfirmed");

    // The finding is listed with the candidates, never hidden.
    let report = c.ok("report", json!({"scan_id": scan_id, "format": "text"}));
    let text = report["content"].as_str().unwrap();
    assert!(text.contains(finding["id"].as_str().unwrap()), "{text}");
    assert!(!text.contains("Unresolved"), "{text}");
}

/// An early exit between the source and the sink is a check the engine cannot rule out as a
/// guard: the complete claim leaves the finding a candidate, while the same route without it is
/// raised.
#[test]
fn an_early_exit_between_source_and_sink_keeps_the_finding_a_candidate() {
    let tree = common::Tree::new();
    tree.write("web/files.js", EARLY_EXIT)
        .write("web/files_open.js", NO_EXIT);
    let state = State::new();
    let mut c = Client::start();
    let (scan_id, flows) = traversals(&mut c, &state, tree.path());
    let witness_of = |path: &str| flows[path].1["witness"].clone();
    // The four load-bearing atoms, and an `unguarded` atom citing the given witness, if any.
    let submit = |c: &mut Client, path: &str, unguarded: Option<Value>| {
        let (finding, slice) = flows
            .get(path)
            .unwrap_or_else(|| panic!("{path}: {flows:?}"));
        let mut atoms = full_claim(&scan_id, finding, slice, &position(slice));
        if let Some(witness) = unguarded {
            atoms
                .as_array_mut()
                .unwrap()
                .push(json!({"atom": "unguarded", "witness": witness, "guard_kinds": []}));
        }
        c.ok(
            "submit_claims",
            json!({"scan_id": scan_id, "id": finding["id"], "judge": byok_hunter(), "atoms": atoms}),
        )
    };
    let reason =
        "the chop holds checks the engine cannot rule out as guards (first at web/files.js:10)";
    let guarded = submit(&mut c, "web/files.js", None);
    assert_eq!(guarded["tier"], "candidate", "{guarded}");
    assert_eq!(guarded["blocking_cause"], "judge-unconfirmed");
    assert_eq!(guarded["guarded_chop"]["reason"], reason, "{guarded}");
    // An `unguarded` atom with the complete claim fails for the same checks alone, so the result
    // still names them as what kept the finding from a raise.
    let claimed = submit(&mut c, "web/files.js", Some(witness_of("web/files.js")));
    assert_eq!(claimed["tier"], "candidate", "{claimed}");
    assert_eq!(claimed["blocking_cause"], "judge-unconfirmed");
    let checks = claimed["atoms"].as_array().unwrap();
    assert!(
        checks[..4].iter().all(|a| a["verified"] == true),
        "{claimed}"
    );
    assert_eq!(checks[4]["verified"], false, "{claimed}");
    assert_eq!(checks[4]["reason"], reason, "{claimed}");
    assert_eq!(claimed["guarded_chop"]["reason"], reason, "{claimed}");
    assert_eq!(claimed["guarded_chop"], guarded["guarded_chop"]);
    // One that cites another witness fails on its own, checks or not: the checks are not
    // singled out.
    let other = submit(&mut c, "web/files.js", Some(json!("w-other")));
    assert_eq!(other["tier"], "candidate", "{other}");
    assert_eq!(
        other["atoms"][4]["reason"], "the atom cites another witness",
        "{other}"
    );
    assert!(other.get("guarded_chop").is_none(), "{other}");
    let open = submit(&mut c, "web/files_open.js", None);
    assert_eq!(open["tier"], "validated", "{open}");
    assert!(open.get("guarded_chop").is_none(), "{open}");
    let open = submit(
        &mut c,
        "web/files_open.js",
        Some(witness_of("web/files_open.js")),
    );
    assert_eq!(open["tier"], "validated", "{open}");
    assert!(open.get("guarded_chop").is_none(), "{open}");
}

/// A route that returns early when a query parameter is missing, sets `filler` response headers,
/// then reads the file the parameter names: the early exit's check is on line 10 and the read on
/// line `14 + filler`.
fn early_exit_after(filler: usize) -> String {
    let mut headers = String::new();
    for i in 0..filler {
        headers.push_str(&format!("  res.set(\"X-Served-By-{i}\", \"files\");\n"));
    }
    format!(
        r#"const express = require("express");
const fs = require("fs");
const path = require("path");

const app = express();
const FILES_DIR = path.join(__dirname, "files");

app.get("/files", (req, res) => {{
  const name = req.query.name;
  if (name === undefined) {{
    res.status(400).send("a name is required");
    return;
  }}
{headers}  res.send(fs.readFileSync(path.join(FILES_DIR, name), "utf8"));
}});

module.exports = app;
"#
    )
}

/// A route that refuses `checks` reserved names, each written as a long sum of names, before it
/// reads the file a query parameter names: one guard (the route's comparisons) with a check site
/// on each of lines 10 to `9 + checks`, and the read on line `10 + checks`.
fn reserved_names_before_read(checks: usize) -> String {
    let parts: Vec<String> = (0..20).map(|k| format!("reservedPart{k:02}")).collect();
    let sum = parts.join(" + ");
    let mut refusals = String::new();
    for i in 0..checks {
        refusals.push_str(&format!(
            "  if (name === reservedName{i:02} + {sum}) return;\n"
        ));
    }
    format!(
        r#"const express = require("express");
const fs = require("fs");
const path = require("path");

const app = express();
const FILES_DIR = path.join(__dirname, "files");

app.get("/files", (req, res) => {{
  const name = req.query.name;
{refusals}  res.send(fs.readFileSync(path.join(FILES_DIR, name), "utf8"));
}});

module.exports = app;
"#
    )
}

/// Many long checks before a read: the slice marks only as many check sites as keep the read and
/// the path facts within the characters every default reader asks for, and says how many sites
/// it left unmarked.
#[test]
fn a_slice_with_many_check_sites_keeps_the_read_and_the_path_facts_in_reach() {
    use hunterkai_engine::evidence::SLICE_READ_CHARS;
    use hunterkai_engine::graph::MAX_SITES_PER_GUARD;

    let tree = common::Tree::new();
    tree.write("web/files.js", &reserved_names_before_read(64));
    let state = State::new();
    let mut c = Client::start();
    let (scan_id, flows) = traversals(&mut c, &state, tree.path());
    let (finding, _) = flows
        .get("web/files.js")
        .unwrap_or_else(|| panic!("{flows:?}"));
    // The engine's default slice, and the smallest slice a default reader asks for.
    for max_chars in [None, Some(SLICE_READ_CHARS)] {
        let mut params = json!({"scan_id": scan_id, "id": finding["id"]});
        if let Some(n) = max_chars {
            params["max_chars"] = json!(n);
        }
        let slice = c.ok("slice", params);
        let text = slice["text"].as_str().unwrap();
        assert_eq!(slice["truncated"], false, "{max_chars:?}: {text}");
        assert!(text.chars().count() <= SLICE_READ_CHARS, "{text}");
        let guard = node(&slice, "guard");
        let shown = text.split("path facts:").next().unwrap();
        assert!(
            shown.lines().any(|l| l.starts_with("     74 | ")
                && l.contains("readFileSync")
                && l.ends_with(" sink")),
            "{max_chars:?}: the read is not shown: {text}"
        );
        // The guard's first sites are marked; the others are counted.
        assert_eq!(
            shown.matches(&format!("node {guard} guard")).count(),
            MAX_SITES_PER_GUARD,
            "{text}"
        );
        assert!(
            shown
                .lines()
                .find(|l| l.contains(&format!("node {guard} guard")))
                .is_some_and(|l| l.starts_with("     10 | ")),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "\n  guard check sites not marked: {} of 64\n",
                64 - MAX_SITES_PER_GUARD
            )),
            "{text}"
        );
        assert!(
            text.ends_with(&format!(
                "\n  position of the tainted data in the sink: {}\n",
                position(&slice)
            )),
            "{text}"
        );
    }
}

/// The slice shows a judge where an early exit's check is: its guard node is marked on the check's
/// line. The windows around the check and the read are shown as one when a few lines separate
/// them, and as two, with `...` between, when many do.
#[test]
fn a_slice_marks_an_early_exit_at_its_check_and_joins_only_a_short_gap() {
    let tree = common::Tree::new();
    tree.write("web/files_near.js", &early_exit_after(8))
        .write("web/files_far.js", &early_exit_after(16));
    let state = State::new();
    let mut c = Client::start();
    let (_scan_id, flows) = traversals(&mut c, &state, tree.path());
    for (path, joined) in [("web/files_near.js", true), ("web/files_far.js", false)] {
        let (_, slice) = flows
            .get(path)
            .unwrap_or_else(|| panic!("{path}: {flows:?}"));
        let guard = slice["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["role"] == "guard")
            .unwrap_or_else(|| panic!("{path}: no guard node: {slice}"))["node"]
            .as_u64()
            .unwrap();
        let text = slice["text"].as_str().unwrap();
        let check = text
            .lines()
            .find(|l| l.contains("=== undefined"))
            .unwrap_or_else(|| panic!("{path}: no check line: {text}"));
        assert!(check.starts_with("     10 | "), "{path}: {check}");
        assert!(
            check.ends_with(&format!("<- node {guard} guard")),
            "{path}: {text}"
        );
        let shown = text.split("path facts:").next().unwrap();
        assert_eq!(!shown.contains("  ...\n"), joined, "{path}: {text}");
        // The read is shown and marked as the sink either way.
        assert!(
            shown
                .lines()
                .any(|l| l.contains("readFileSync") && l.contains(" sink")),
            "{path}: {text}"
        );
    }
}

/// A redirect, a template, two queries and an answer, each with a call near its path that a spec
/// atom calls a sanitizer.
fn sanitizers_near_paths() -> common::Tree {
    let tree = common::Tree::new();
    // Both answers reflect nothing as markup, and both calls are dangerous in another way.
    tree.write(
        "app/links.py",
        "from flask import Flask, redirect, render_template_string, request\n\n\
         app = Flask(__name__)\n\n\n\
         @app.route(\"/go\")\ndef go():\n    return redirect(request.args[\"target\"])\n\n\n\
         @app.route(\"/card\")\ndef card():\n\
         \x20   return render_template_string(request.args[\"layout\"])\n",
    );
    // What a finder returns is clean for every class, and its filter is where a query is injected.
    tree.write(
        "web/accounts.js",
        "const express = require(\"express\");\nconst mongoose = require(\"mongoose\");\n\n\
         const app = express();\napp.use(express.json());\n\
         const Account = mongoose.model(\"Account\", new mongoose.Schema({ name: String }));\n\n\
         app.post(\"/accounts/one\", async (req, res) => {\n\
         \x20 const account = await Account.findOne({ name: req.body.name });\n\
         \x20 res.json({ found: Boolean(account) });\n});\n\n\
         app.post(\"/accounts/both\", async (req, res) => {\n\
         \x20 const filter = { name: req.body.name };\n\
         \x20 const first = await Account.findOne(filter);\n\
         \x20 const all = await Account.find(filter);\n\
         \x20 res.json({ first: Boolean(first), all: all.length });\n});\n\n\
         app.listen(3000);\n",
    );
    // The name is escaped in the title and not below it.
    tree.write(
        "app/hello.py",
        "import html\n\nfrom flask import Flask, make_response, request\n\n\
         app = Flask(__name__)\n\n\n@app.route(\"/hello\")\ndef hello():\n\
         \x20   name = request.args[\"name\"]\n    title = html.escape(name)\n\
         \x20   return make_response(\"<h1>\" + title + \"</h1><p>\" + name + \"</p>\")\n",
    );
    tree
}

/// What an agent's four load-bearing claims do for the candidate of `class` at `path` and `line`:
/// the verdict, the record and the text that explains the finding.
fn claimed(
    c: &mut Client,
    scan_id: &str,
    found: &Value,
    (class, path, line): (&str, &str, u64),
) -> (Value, Value, String) {
    let finding = found["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| {
            f["class"] == class
                && f["location"]["path"] == path
                && f["location"]["span"]["start_line"] == line
        })
        .unwrap_or_else(|| panic!("no {class} at {path}:{line}: {found}"));
    let slice = c.ok("slice", json!({"scan_id": scan_id, "id": finding["id"]}));
    let position = position(&slice);
    let verdict = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": finding["id"], "judge": agent(),
               "atoms": full_claim(scan_id, finding, &slice, &position)}),
    );
    let explained = c.ok("explain", json!({"scan_id": scan_id, "id": finding["id"]}));
    let text = explained["text"].as_str().unwrap().to_string();
    (verdict, finding.clone(), text)
}

/// Only a sanitizer that protects against the finding's class keeps an agent's claims from raising
/// it, and never the dangerous call itself. The record goes on naming the atom of every one.
#[test]
fn a_sanitizer_blocks_a_claim_only_when_it_protects_against_the_finding() {
    let tree = sanitizers_near_paths();
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let scan = c.ok(
        "scan",
        json!({"root": tree.path(), "config": {"mode": "agent"}}),
    );
    let scan_id = scan["scan_id"].as_str().unwrap().to_string();
    let found = c.ok(
        "findings",
        json!({"scan_id": scan_id, "tiers": ["candidate", "plausible"]}),
    );

    for (place, atom, tier) in [
        (
            ("template-injection", "app/links.py", 13),
            "py.flask.safe-response",
            "agent-observed",
        ),
        // The rule is held for review, so no claim raises the finding. Every claim verifies.
        (
            ("open-redirect", "app/links.py", 8),
            "py.flask.safe-response",
            "plausible",
        ),
        (
            ("nosql-injection", "web/accounts.js", 9),
            "js.db.mongoose.finder-documents",
            "agent-observed",
        ),
    ] {
        let (verdict, finding, text) = claimed(&mut c, &scan_id, &found, place);
        let atoms = verdict["atoms"].as_array().unwrap();
        assert!(atoms.iter().all(|a| a["verified"] == true), "{verdict}");
        assert_eq!(verdict["tier"], tier, "{verdict}");
        let listed = finding["sanitizers_on_chop"].as_array().unwrap();
        assert!(listed.iter().any(|id| id == atom), "{finding}");
        assert!(
            text.contains("sanitizers for this problem near the path: none\n"),
            "{text}"
        );
    }

    for (place, near, tier) in [
        // Findings of this class stay plausible whatever is claimed.
        (
            ("xss-reflected", "app/hello.py", 12),
            "html.escape at app/hello.py:11",
            "plausible",
        ),
        // The other query is not the one the finding is about.
        (
            ("nosql-injection", "web/accounts.js", 16),
            "Account.findOne at web/accounts.js:15",
            "candidate",
        ),
    ] {
        let (verdict, _, text) = claimed(&mut c, &scan_id, &found, place);
        assert_eq!(verdict["tier"], tier, "{verdict}");
        assert_eq!(
            verdict["atoms"][3]["reason"],
            "a sanitizer is applied on the chop"
        );
        assert!(
            text.contains(&format!(
                "sanitizers for this problem near the path: {near}\n"
            )),
            "{text}"
        );
    }
}
