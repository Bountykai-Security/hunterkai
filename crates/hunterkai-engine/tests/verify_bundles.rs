//! Verify bundles (`docs/rpc.md`, sections 3.20 and 3.21): every scan writes one, and `verify`
//! re-derives every finding and every claim cold from the code. A tampered bundle, tampered run
//! state or changed code is a listed difference, never a pass.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::process::Command;

use common::{Client, PY_FIXED, State, Tree, engine, scan, scan_id_of, skeleton};
use serde_json::{Value, json};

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
fn full_claim(scan_id: &str, finding: &Value, slice: &Value) -> Value {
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
        {"atom": "reaches_position", "sink": {"scan_id": scan_id, "node": sink}, "position": "query-text"},
        {"atom": "no_class_sanitizer", "witness": witness, "class": class}
    ])
}

/// A scanned skeleton with an agent host's verified claims on the SQL finding.
fn scanned_with_claims(c: &mut Client, state: &State, tree: &Tree) -> String {
    c.initialize(state.path());
    let scan = c.ok(
        "scan",
        json!({"root": tree.path(), "config": {"mode": "agent"}}),
    );
    let scan_id = scan["scan_id"].as_str().unwrap().to_string();
    let found = c.ok("findings", json!({"scan_id": scan_id, "limit": 1000}));
    let sql = found["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "py.sql-injection")
        .unwrap()
        .clone();
    let slice = c.ok("slice", json!({"scan_id": scan_id, "id": sql["id"]}));
    let verdict = c.ok(
        "submit_claims",
        json!({"scan_id": scan_id, "id": sql["id"], "judge": {"kind": "agent", "role": "hunter"},
               "atoms": full_claim(&scan_id, &sql, &slice)}),
    );
    assert_eq!(verdict["tier"], "agent-observed", "{verdict}");
    scan_id
}

fn kinds(result: &Value) -> Vec<String> {
    let mut k: Vec<String> = result["differences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["kind"].as_str().unwrap().to_string())
        .collect();
    k.sort();
    k.dedup();
    k
}

#[test]
fn every_scan_writes_a_bundle_that_re_derives_with_no_difference() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    let scan_id = scanned_with_claims(&mut c, &state, &tree);

    // In the run state, written by the scan and updated with the claims.
    let stored: Value =
        serde_json::from_slice(&std::fs::read(state.run(&scan_id).join("verify.json")).unwrap())
            .unwrap();
    assert_eq!(stored["format"], "hunterkai-verify-bundle");
    assert_eq!(stored["version"], 1);
    assert_eq!(stored["claims"].as_array().unwrap().len(), 1);
    let claim = &stored["claims"][0];
    assert_eq!(claim["tier"], "agent-observed");
    assert_eq!(claim["hunter"]["results"].as_array().unwrap().len(), 4);
    assert!(!claim["nodes"].as_array().unwrap().is_empty());
    assert!(
        stored["tree"]["universe_hash"]
            .as_str()
            .unwrap()
            .starts_with("univ1-")
    );
    assert!(
        stored["pipeline"]["key"]
            .as_str()
            .unwrap()
            .starts_with("pipe1-")
    );
    assert_eq!(
        stored["candidates"].as_array().unwrap().len(),
        c.ok(
            "findings",
            json!({"scan_id": scan_id, "limit": 0, "include_tests": true})
        )["total"]
            .as_u64()
            .unwrap() as usize
    );

    // By scan id and from an exported file: both re-derive with no difference.
    let same = c.ok("verify", json!({"scan_id": scan_id, "root": tree.path()}));
    assert_eq!(same["ok"], true, "{same}");
    assert_eq!(same["differences_total"], 0);
    assert_eq!(same["checked"]["claims"], 1);
    assert_eq!(same["checked"]["atoms"], 4);
    assert!(same["text"].as_str().unwrap().contains("no difference"));
    assert_ne!(same["rescan_id"], scan_id.as_str());

    let out_dir = tempfile::tempdir().unwrap();
    let file = out_dir.path().join("bundle.json");
    let exported = c.ok("bundle", json!({"scan_id": scan_id, "output": file}));
    assert!(exported["bytes"].as_u64().unwrap() > 0);
    let from_file = c.ok("verify", json!({"bundle": file, "root": tree.path()}));
    assert_eq!(from_file["ok"], true, "{from_file}");
    let inline = c.ok("bundle", json!({"scan_id": scan_id}));
    assert_eq!(inline["bundle"]["digest"], exported["digest"]);
}

#[test]
fn a_tampered_bundle_never_passes() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    let scan_id = scanned_with_claims(&mut c, &state, &tree);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("bundle.json");
    c.ok("bundle", json!({"scan_id": scan_id, "output": file}));
    let original: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();

    // An edited verdict without a new digest: the digest and the re-derivation both object.
    let mut edited = original.clone();
    let i = edited["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .position(|f| f["rule_id"] == "py.sql-injection")
        .unwrap();
    edited["candidates"][i]["tier"] = json!("validated");
    std::fs::write(&file, edited.to_string()).unwrap();
    let r = c.ok("verify", json!({"bundle": file, "root": tree.path()}));
    assert_eq!(r["ok"], false);
    assert_eq!(kinds(&r), ["bundle", "changed-finding"], "{r}");

    // The same edit with a recomputed digest: the stored verdict is still not trusted.
    let forged = reseal(edited);
    std::fs::write(&file, forged.to_string()).unwrap();
    let r = c.ok("verify", json!({"bundle": file, "root": tree.path()}));
    assert_eq!(r["ok"], false);
    assert_eq!(kinds(&r), ["changed-finding"], "{r}");
    let d = &r["differences"][0];
    assert_eq!(d["field"], "tier");
    assert_eq!(d["expected"], "validated");
    assert_eq!(d["found"], "candidate");

    // A claim's recorded tier and an atom's recorded result, forged.
    let mut claim = original.clone();
    claim["claims"][0]["tier"] = json!("validated");
    claim["claims"][0]["hunter"]["results"][0]["verified"] = json!(false);
    std::fs::write(&file, reseal(claim).to_string()).unwrap();
    let r = c.ok("verify", json!({"bundle": file, "root": tree.path()}));
    assert_eq!(kinds(&r), ["claim-atom", "claim-tier"], "{r}");

    // A finding removed from the bundle is a new finding of the checkout.
    let mut fewer = original.clone();
    let claimed = original["claims"][0]["occurrence_id"].clone();
    let unclaimed = fewer["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .position(|f| f["occurrence_id"] != claimed)
        .unwrap();
    fewer["candidates"]
        .as_array_mut()
        .unwrap()
        .remove(unclaimed);
    std::fs::write(&file, reseal(fewer).to_string()).unwrap();
    let r = c.ok("verify", json!({"bundle": file, "root": tree.path()}));
    assert_eq!(kinds(&r), ["new-finding"], "{r}");

    // Not a bundle at all.
    for bad in ["{}", "not json", "[[[[[[[[[[[[[[", ""] {
        std::fs::write(&file, bad).unwrap();
        assert_eq!(
            c.err("verify", json!({"bundle": file, "root": tree.path()}))
                .1,
            "invalid_params"
        );
    }
    let mut unknown = original.clone();
    unknown["extra"] = json!(true);
    std::fs::write(&file, unknown.to_string()).unwrap();
    assert_eq!(
        c.err("verify", json!({"bundle": file, "root": tree.path()}))
            .1,
        "invalid_params"
    );
    // Parameters are strict.
    for p in [
        json!({"root": tree.path()}),
        json!({"bundle": file, "scan_id": scan_id, "root": tree.path()}),
        json!({"bundle": "relative.json", "root": tree.path()}),
        json!({"scan_id": scan_id}),
        json!({"scan_id": scan_id, "root": tree.path(), "trust": true}),
    ] {
        assert_eq!(c.err("verify", p.clone()).1, "invalid_params", "{p}");
    }
}

#[test]
fn a_bundle_that_repeats_or_strays_from_its_findings_is_refused() {
    // The engine writes each finding once and claims only about its findings. A bundle that
    // repeats either, or claims about a finding it does not list, was not written by the engine:
    // it is refused before any work, never passed by re-checking the same claim twice.
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    let scan_id = scanned_with_claims(&mut c, &state, &tree);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("bundle.json");
    c.ok("bundle", json!({"scan_id": scan_id, "output": file}));
    let original: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let verify = |c: &mut Client, bundle: Value| {
        std::fs::write(&file, reseal(bundle).to_string()).unwrap();
        c.err("verify", json!({"bundle": file, "root": tree.path()}))
    };

    let mut claims = original.clone();
    let claim = claims["claims"][0].clone();
    claims["claims"].as_array_mut().unwrap().push(claim);
    let (_, kind) = verify(&mut c, claims);
    assert_eq!(kind, "invalid_params");

    let mut candidates = original.clone();
    let candidate = candidates["candidates"][0].clone();
    candidates["candidates"]
        .as_array_mut()
        .unwrap()
        .push(candidate);
    let (_, kind) = verify(&mut c, candidates);
    assert_eq!(kind, "invalid_params");

    let mut stray = original.clone();
    stray["claims"][0]["occurrence_id"] = json!("hk1-000000000000000000000000");
    let (_, kind) = verify(&mut c, stray);
    assert_eq!(kind, "invalid_params");

    // The bundle as the engine wrote it still passes.
    std::fs::write(&file, original.to_string()).unwrap();
    let r = c.ok("verify", json!({"bundle": file, "root": tree.path()}));
    assert_eq!(r["ok"], true, "{r}");
}

/// The bundle with its digest recomputed, as a forger would.
fn reseal(mut bundle: Value) -> Value {
    bundle["digest"] = json!("");
    let parsed: hunterkai_engine::verify::VerifyBundle = serde_json::from_value(bundle).unwrap();
    let mut b = parsed;
    b.seal();
    serde_json::to_value(&b).unwrap()
}

#[test]
fn tampered_run_state_is_refused() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    let scan_id = scanned_with_claims(&mut c, &state, &tree);
    let path = state.run(&scan_id).join("verify.json");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replace("agent-observed", "validated")).unwrap();
    // A fresh engine reads the run from disk: its MAC no longer holds.
    let mut fresh = Client::start();
    fresh.initialize(state.path());
    assert_eq!(
        fresh
            .err("verify", json!({"scan_id": scan_id, "root": tree.path()}))
            .1,
        "internal_error"
    );
    // A state file that fails its MAC is dropped, never trusted: the run has no bundle now.
    assert_eq!(
        fresh.err("bundle", json!({"scan_id": scan_id})).1,
        "not_applicable"
    );
    assert!(!path.exists());
}

#[test]
fn changed_code_is_listed_file_by_file_and_finding_by_finding() {
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    let scan_id = scanned_with_claims(&mut c, &state, &tree);
    // The fix: the SQL finding is gone, and so is the evidence the claims cited.
    tree.write("app/views.py", PY_FIXED);
    let r = c.ok("verify", json!({"scan_id": scan_id, "root": tree.path()}));
    assert_eq!(r["ok"], false);
    let k = kinds(&r);
    for expected in ["claim-evidence", "file", "missing-finding", "tree"] {
        assert!(k.contains(&expected.to_string()), "{expected} in {k:?}");
    }
    let file = r["differences"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["kind"] == "file")
        .unwrap();
    assert_eq!(file["subject"], "app/views.py");
    assert!(r["text"].as_str().unwrap().contains("app/views.py"));
}

/// A trusted scan of the skeleton whose SQL finding a person dismissed: its bundle says
/// `trusted` and records the finding as `human_dismissed`.
fn trusted_scan_with_a_dismissal(c: &mut Client, state: &State, tree: &Tree) -> String {
    c.initialize(state.path());
    let first = c.ok(
        "scan",
        json!({"root": tree.path(), "config": {"trusted": true}}),
    );
    let found = c.ok(
        "findings",
        json!({"scan_id": first["scan_id"], "limit": 1000}),
    );
    let sql = found["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "py.sql-injection")
        .unwrap()
        .clone();
    c.ok(
        "dismiss",
        json!({"root": tree.path(), "id": sql["id"], "reason": "checked upstream",
               "author": "reviewer", "confirmation": "terminal"}),
    );
    let second = c.ok(
        "scan",
        json!({"root": tree.path(), "config": {"trusted": true}}),
    );
    assert_eq!(second["summary"]["review"]["dismissed"], 1);
    second["scan_id"].as_str().unwrap().to_string()
}

#[test]
fn a_bundle_never_makes_its_re_derivation_trusted() {
    // A bundle is data anyone can hand over: whether the checkout's in-tree records are
    // honoured is the caller's decision, never the bundle's.
    let tree = skeleton();
    let state = State::new();
    let mut c = Client::start();
    let scan_id = trusted_scan_with_a_dismissal(&mut c, &state, &tree);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("bundle.json");
    let exported = c.ok("bundle", json!({"scan_id": scan_id, "output": file}));
    assert!(exported["bytes"].as_u64().unwrap() > 0);
    let stored: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(stored["config"]["trusted"], true);

    for source in [json!({"scan_id": scan_id}), json!({"bundle": file})] {
        // Not trusted by the caller (the default): the re-derivation ignores the dismissal and
        // says why the results differ.
        let mut p = source.clone();
        p["root"] = json!(tree.path());
        let r = c.ok("verify", p.clone());
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(kinds(&r), ["changed-finding", "config"], "{r}");
        let config = r["differences"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["kind"] == "config")
            .unwrap();
        assert_eq!(config["subject"], "trusted");
        let changed = r["differences"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["kind"] == "changed-finding")
            .unwrap();
        assert_eq!(changed["field"], "disposition");
        assert_eq!(changed["expected"], "human_dismissed");
        assert_eq!(changed["found"], "open");
        let rescan = c.ok("coverage", json!({"scan_id": r["rescan_id"]}));
        assert!(
            rescan["ledger"]["config"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["state"] == "ignored-untrusted"),
            "{rescan}"
        );

        // Trusted by the caller: the same records, the same results.
        p["trusted"] = json!(true);
        let r = c.ok("verify", p);
        assert_eq!(r["ok"], true, "{r}");
    }

    // An untrusted bundle stays untrusted whatever the caller says.
    let audit = c.ok("scan", json!({"root": tree.path()}));
    let r = c.ok(
        "verify",
        json!({"scan_id": audit["scan_id"], "root": tree.path(), "trusted": true}),
    );
    assert_eq!(r["ok"], true, "{r}");
    let open = c.ok(
        "findings",
        json!({"scan_id": r["rescan_id"], "dispositions": ["human_dismissed"], "limit": 0}),
    );
    assert_eq!(open["total"], 0, "an untrusted bundle re-derives untrusted");

    // The one-shot form: `--trusted` is the caller's decision too.
    let verify = |extra: &[&str]| {
        Command::new(engine())
            .args(["verify", file.to_str().unwrap(), "--path"])
            .arg(tree.path())
            .args(extra)
            .env("HUNTERKAI_STATE_DIR", state.path())
            .output()
            .unwrap()
    };
    let untrusted = verify(&[]);
    assert_eq!(untrusted.status.code(), Some(1));
    let text = String::from_utf8_lossy(&untrusted.stdout);
    assert!(text.contains("config trusted"), "{text}");
    assert_eq!(verify(&["--trusted"]).status.code(), Some(0));
}

#[test]
fn the_one_shot_engine_writes_and_verifies_bundles_with_exit_codes() {
    let tree = skeleton();
    let state = State::new();
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("scan.bundle.json");
    let out = scan(
        tree.path(),
        &state,
        &["--format", "json", "--bundle", bundle.to_str().unwrap()],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let scan_id = scan_id_of(&out);
    let verify = |arg: &str, path: &std::path::Path| {
        Command::new(engine())
            .args(["verify", arg, "--path"])
            .arg(path)
            .env("HUNTERKAI_STATE_DIR", state.path())
            .output()
            .unwrap()
    };
    let same = verify(bundle.to_str().unwrap(), tree.path());
    assert_eq!(
        same.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&same.stdout)
    );
    let by_id = verify(&scan_id, tree.path());
    assert_eq!(by_id.status.code(), Some(0));
    tree.write("web/server.js", common::JS_FIXED);
    let differs = verify(bundle.to_str().unwrap(), tree.path());
    assert_eq!(differs.status.code(), Some(1));
    let text = String::from_utf8_lossy(&differs.stdout);
    assert!(text.contains("web/server.js"), "{text}");
    assert!(text.contains("missing-finding"), "{text}");
    let unknown = verify("s-0000000000000000", tree.path());
    assert_eq!(unknown.status.code(), Some(2));
    let garbage = dir.path().join("garbage.json");
    std::fs::write(&garbage, "{").unwrap();
    assert_eq!(
        verify(garbage.to_str().unwrap(), tree.path()).status.code(),
        Some(3)
    );
}

/// A copy of a route fixture application (`tests/fixtures/routes/<app>`).
fn copy_route_fixture(app: &str) -> Tree {
    let tree = Tree::new();
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/routes")
        .join(app);
    let mut stack = vec![base.clone()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let rel = p
                    .strip_prefix(&base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                tree.write_bytes(&rel, &std::fs::read(&p).unwrap());
            }
        }
    }
    tree
}

#[test]
fn a_bundle_names_the_outside_policy_its_scan_read_by_hash() {
    let state = State::new();
    let tree = copy_route_fixture("express/orders");
    let policy = tree.read(".hunterkai/policy.yaml");
    let acceptance = tree.read(".hunterkai/policy-acceptance.json");
    let outside = Tree::new();
    outside.write("orders/policy.yaml", &policy);
    outside.write("orders/policy-acceptance.json", &acceptance);
    let file = outside.path().join("orders/policy.yaml");
    let out = scan(
        tree.path(),
        &state,
        &["--format", "json", "--policy", file.to_str().unwrap()],
    );
    assert!(out.status.success());
    let scan_id = scan_id_of(&out);
    let bundle: Value =
        serde_json::from_slice(&std::fs::read(state.run(&scan_id).join("verify.json")).unwrap())
            .unwrap();
    let hash = bundle["config"]["outside_policy_hash"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        hash,
        hunterkai_engine::inventory::policy::policy_hash(policy.replace("\r\n", "\n").as_bytes())
    );
    let verify = |policy: &std::path::Path| {
        let out = Command::new(engine())
            .args(["verify", scan_id.as_str(), "--format", "json", "--path"])
            .arg(tree.path())
            .arg("--policy")
            .arg(policy)
            .env("HUNTERKAI_STATE_DIR", state.path())
            .output()
            .unwrap();
        let result: Value = serde_json::from_slice(&out.stdout).unwrap();
        (out.status.code(), result)
    };

    // The same policy kept at another place: the same input, no difference.
    let elsewhere = Tree::new();
    elsewhere.write("kept/policy.yaml", &policy);
    elsewhere.write("kept/policy-acceptance.json", &acceptance);
    let (code, r) = verify(&elsewhere.path().join("kept/policy.yaml"));
    assert_eq!(code, Some(0), "{r}");

    // Another policy, accepted again, that gives the same findings: still not the input the
    // scan read, and verify says so.
    let changed = format!("{policy}\n# Reviewed again.\n");
    let new_hash =
        hunterkai_engine::inventory::policy::policy_hash(changed.replace("\r\n", "\n").as_bytes());
    outside.write("orders/policy.yaml", &changed);
    outside.write(
        "orders/policy-acceptance.json",
        &acceptance.replace(
            &serde_json::from_str::<Value>(&acceptance).unwrap()["policy_hash"]
                .as_str()
                .unwrap()
                .to_string(),
            &new_hash,
        ),
    );
    let (code, r) = verify(&file);
    assert_eq!(code, Some(1), "{r}");
    assert_eq!(kinds(&r), ["config"], "{r}");
    let d = &r["differences"][0];
    assert_eq!(d["subject"], "policy_file");
    assert_eq!(d["expected"], hash.as_str());
    assert_eq!(d["found"], new_hash.as_str());
}
