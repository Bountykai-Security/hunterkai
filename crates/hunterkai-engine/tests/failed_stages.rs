//! A scan in which a stage failed never looks like a scan that found nothing. The report is
//! written, in every format, and says what failed; standard error says it in one sentence; and
//! the exit status is 3, or 1 when a finding matched `--fail-on` all the same. Neither a baseline
//! nor a route policy is taken from such a scan, and a verification that was not complete is no
//! match. What a scan leaves out by design is no failure, and keeps exit status 0.
//!
//! The failures are planted with the fault injection that only debug builds have
//! (`HUNTERKAI_SCAN_FAULTS`, `HUNTERKAI_WORKER_FAULTS`), so these tests are compiled out of
//! release test runs.

#![cfg(debug_assertions)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::process::{Command, Output};

use common::{Client, PY_FIXED, PY_VULNERABLE, State, Tree, engine, scan, scan_with_env};
use serde_json::{Value, json};

/// Environment variables of an engine.
type Env = &'static [(&'static str, &'static str)];

/// A stage that a test makes fail, and what a scan says then.
struct Failure {
    env: Env,
    sentence: &'static str,
}

/// Analysis workers that never report ready.
const WORKERS: Failure = Failure {
    env: &[
        ("HUNTERKAI_WORKER_FAULTS", "slow-start:60000"),
        ("HUNTERKAI_WORKER_STARTUP_MS", "300"),
    ],
    sentence: "The analysis workers stopped before every file was analysed, so findings may be \
               missing.",
};

/// Every file of [`application`] but one crashes its worker: too few for the workers to stop.
const CRASHES: Failure = Failure {
    env: &[("HUNTERKAI_WORKER_FAULTS", "exit:app/main;exit:tests/")],
    sentence: "The analysis crashed on more source files than it finished, so findings may be \
               missing.",
};

const IMPORTS: Failure = Failure {
    env: &[("HUNTERKAI_SCAN_FAULTS", "imports")],
    sentence: "The imports between modules could not be resolved, so findings in test, fixture \
               and example files that production code imports may be missing.",
};

const FLOWS: Failure = Failure {
    env: &[("HUNTERKAI_SCAN_FAULTS", "flows")],
    sentence: "The search for data flows failed, so only local rules were checked and findings \
               may be missing.",
};

const ROUTES: Failure = Failure {
    env: &[("HUNTERKAI_SCAN_FAULTS", "routes")],
    sentence: "The route inventory failed, so no route is listed, the route policy was not \
               checked and findings may be missing.",
};

/// A request without a certificate check: a finding of a local rule, which needs no search for
/// data flows.
const PY_NO_TLS_CHECK: &str = r#"import requests


def load(url):
    return requests.get(url, verify=False)
"#;

/// An application whose vulnerable view lies on a test path. Production code imports it, so its
/// finding is one of production code.
fn application() -> Tree {
    let t = Tree::new();
    t.write("app/__init__.py", "")
        .write(
            "app/main.py",
            "from tests.support import app\n\napp.run()\n",
        )
        .write("tests/__init__.py", "")
        .write("tests/support.py", PY_VULNERABLE);
    t
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Checks the exit status, and that standard error says once what failed.
fn assert_failed(out: &Output, code: i32, failure: &Failure, what: &str) {
    let err = stderr(out);
    assert_eq!(out.status.code(), Some(code), "{what}: {err}");
    let line = format!("hunterkai-engine: {}", failure.sentence);
    assert_eq!(
        err.lines().filter(|l| *l == line).count(),
        1,
        "{what}: {err}"
    );
}

#[test]
fn a_scan_in_which_a_stage_failed_ends_with_three_and_every_report_says_so() {
    let tree = application();
    let state = State::new();
    let reports = tempfile::tempdir().unwrap();
    for failure in [WORKERS, CRASHES, IMPORTS, FLOWS, ROUTES] {
        for format in ["text", "md", "json", "sarif"] {
            let what = format!("{format}, {:?}", failure.env);
            let out = scan_with_env(tree.path(), &state, &["--format", format], failure.env);
            assert_failed(&out, 3, &failure, &what);
            let printed = String::from_utf8(out.stdout).unwrap();
            assert!(printed.contains(failure.sentence), "{what}: {printed}");
            match format {
                "json" => {
                    let report: Value = serde_json::from_str(&printed).unwrap();
                    assert_eq!(report["summary"]["failures"], json!([failure.sentence]));
                }
                "sarif" => {
                    let report: Value = serde_json::from_str(&printed).unwrap();
                    let run = &report["runs"][0]["invocations"][0];
                    assert_eq!(run["executionSuccessful"], false, "{what}");
                }
                _ => {}
            }

            // Written to a file, it is the same report, and nothing is printed instead.
            let file = reports.path().join(format);
            let args = ["--format", format, "--output", file.to_str().unwrap()];
            let out = scan_with_env(tree.path(), &state, &args, failure.env);
            assert_failed(&out, 3, &failure, &what);
            assert!(out.stdout.is_empty(), "{what}");
            let written = std::fs::read_to_string(&file).unwrap();
            assert!(written.contains(failure.sentence), "{what}: {written}");
        }
    }
    // The same tree without a failure.
    for format in ["text", "md", "json", "sarif"] {
        let out = scan(tree.path(), &state, &["--format", format]);
        assert!(out.status.success(), "{}", stderr(&out));
        let printed = String::from_utf8(out.stdout).unwrap();
        assert!(!printed.contains("may be missing."), "{format}: {printed}");
    }
}

#[test]
fn a_gate_never_passes_on_a_scan_in_which_a_stage_failed() {
    // Without a failure, the candidate fails the job.
    let tree = application();
    let state = State::new();
    let gate = ["--fail-on", "candidate"];
    let out = scan(tree.path(), &state, &gate);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    // These failures leave it out of what the job counts.
    for failure in [WORKERS, CRASHES, IMPORTS, FLOWS] {
        let out = scan_with_env(tree.path(), &state, &gate, failure.env);
        assert_failed(&out, 3, &failure, "no finding matched");
        assert!(!stderr(&out).contains("--fail-on:"), "{}", stderr(&out));
    }
    // The flows are found without the inventory: a finding that matches is the stronger message.
    let out = scan_with_env(tree.path(), &state, &gate, ROUTES.env);
    assert_failed(&out, 1, &ROUTES, "a candidate matched");
    assert!(
        stderr(&out).contains("--fail-on: 1 open finding in candidate"),
        "{}",
        stderr(&out)
    );

    // So is a finding of a local rule when the search for data flows failed.
    tree.write("app/client.py", PY_NO_TLS_CHECK);
    let local = ["--fail-on", "misuse-present"];
    let out = scan_with_env(tree.path(), &state, &local, FLOWS.env);
    assert_failed(&out, 1, &FLOWS, "a local finding matched");
    let out = scan_with_env(tree.path(), &state, &gate, FLOWS.env);
    assert_failed(&out, 3, &FLOWS, "no candidate was looked for");
}

#[test]
fn a_diff_scan_in_which_a_stage_failed_never_passes() {
    let tree = Tree::new();
    tree.write("app/__init__.py", "")
        .write("app/views.py", PY_VULNERABLE)
        .write("app/client.py", PY_NO_TLS_CHECK);
    let state = State::new();
    let lists = tempfile::tempdir().unwrap();
    let changed = |name: &str| {
        let list = lists.path().join(name.replace('/', "-"));
        std::fs::write(&list, format!("{name}\n")).unwrap();
        list.to_str().unwrap().to_string()
    };
    // The change adds a candidate, which only the search for data flows finds.
    let views = changed("app/views.py");
    let args = ["--changed-files", views.as_str()];
    let out = scan(tree.path(), &state, &args);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let out = scan_with_env(tree.path(), &state, &args, FLOWS.env);
    assert_failed(&out, 3, &FLOWS, "the changed view");
    let printed = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(printed.contains(FLOWS.sentence), "{printed}");
    // The change adds a finding of a local rule.
    let client = changed("app/client.py");
    let args = ["--changed-files", client.as_str()];
    let out = scan_with_env(tree.path(), &state, &args, FLOWS.env);
    assert_failed(&out, 1, &FLOWS, "the changed client");
}

#[test]
fn crashes_are_a_failure_when_they_outnumber_the_source_files_that_were_finished() {
    const NONE_FINISHED: Failure = Failure {
        env: &[("HUNTERKAI_WORKER_FAULTS", "exit:crash_")],
        sentence: "The analysis failed and finished no source file, so findings may be missing.",
    };
    let more_crashed = Failure {
        env: NONE_FINISHED.env,
        ..CRASHES
    };
    // Two files: too few for the workers to stop.
    let tree = Tree::new();
    tree.write("app/crash_views.py", PY_VULNERABLE)
        .write("app/crash_client.py", PY_NO_TLS_CHECK)
        .write("package.json", "{\"name\": \"demo\"}\n");
    let state = State::new();
    let gate = ["--fail-on", "all"];
    let out = scan_with_env(tree.path(), &state, &gate, NONE_FINISHED.env);
    assert_failed(&out, 3, &NONE_FINISHED, "every source file");
    let printed = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(printed.contains("app/crash_client.py"), "{printed}");
    // One empty file that is analysed does not make up for two that crashed.
    tree.write("app/__init__.py", "");
    let out = scan_with_env(tree.path(), &state, &gate, more_crashed.env);
    assert_failed(&out, 3, &more_crashed, "two of three source files");
    // With one more, the crashed files are rows of the ledger only.
    tree.write("app/main.py", "print(1)\n");
    let out = scan_with_env(tree.path(), &state, &gate, more_crashed.env);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

#[test]
fn mostly_crashed_files_are_a_failure_with_any_number_of_threads() {
    // One worker meets every crash before the file it can finish, and the workers stop. With more
    // of them another one finishes that file in the meantime, and they go on to the end.
    let tree = Tree::new();
    for i in 0..18 {
        tree.write(&format!("app/crash_{i:02}.py"), "value = 1\n");
    }
    tree.write("app/__init__.py", "");
    let state = State::new();
    for threads in ["1", "4"] {
        let args = ["--fail-on", "all", "--threads", threads];
        let faults = [("HUNTERKAI_WORKER_FAULTS", "exit:crash_")];
        let out = scan_with_env(tree.path(), &state, &args, &faults);
        let what = format!("{threads} threads: {}", stderr(&out));
        assert_eq!(out.status.code(), Some(3), "{what}");
        assert!(stderr(&out).contains("findings may be missing."), "{what}");
    }
}

#[test]
fn what_a_scan_leaves_out_by_design_is_no_failure() {
    let tree = Tree::new();
    tree.write("app/__init__.py", "")
        .write("app/views.py", PY_FIXED)
        .write("app/broken.py", "def f(:\n    return ((\n")
        .write("app/large.py", &"value = 1\n".repeat(400))
        .write("app/planted_crash.py", "value = 1\n")
        .write("service/main.go", "package main\n\nfunc main() {}\n");
    let state = State::new();
    let cases: [(&[&str], Env); 3] = [
        // A file that crashes its worker, one that does not parse, one that is too large and one
        // in a language without support.
        (
            &["--format", "sarif", "--max-file-bytes", "2000"],
            &[("HUNTERKAI_WORKER_FAULTS", "exit:planted_crash")],
        ),
        // The work bounds of a scan.
        (&["--format", "sarif", "--max-source-bytes", "200"], &[]),
        (&["--format", "sarif", "--max-values", "1"], &[]),
    ];
    for (args, env) in cases {
        let out = scan_with_env(tree.path(), &state, args, env);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        let run = &report["runs"][0]["invocations"][0];
        assert_eq!(run["executionSuccessful"], true, "{args:?}");
        // What was left out is in the report all the same.
        let notes = run["toolExecutionNotifications"].as_array().unwrap();
        assert!(!notes.is_empty(), "{args:?}");
        for note in notes {
            assert_ne!(note["descriptor"]["id"], "hk.scan.stage-failed", "{note}");
        }
    }
}

#[test]
fn a_client_is_told_what_failed() {
    let tree = application();
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let complete = c.ok("scan", json!({"root": tree.path()}));
    assert!(complete["summary"].get("failures").is_none(), "{complete}");
    let coverage = c.ok("coverage", json!({"scan_id": complete["scan_id"]}));
    assert!(coverage.get("failures").is_none(), "{coverage}");
    drop(c);

    for failure in [WORKERS, CRASHES, IMPORTS, FLOWS, ROUTES] {
        let mut c = Client::start_with_env(failure.env);
        c.initialize(state.path());
        let result = c.ok("scan", json!({"root": tree.path()}));
        let summary = &result["summary"];
        assert_eq!(summary["failures"], json!([failure.sentence]), "{summary}");
        // A client that does not know the field shows the notices.
        assert_eq!(summary["notices"][0], failure.sentence, "{summary}");
        drop(c);

        // The stored run says the same to an engine in which nothing fails.
        let mut c = Client::start();
        c.initialize(state.path());
        for method in ["coverage", "inventory"] {
            let answer = c.ok(method, json!({"scan_id": result["scan_id"]}));
            let text = answer["text"].as_str().unwrap();
            assert!(text.starts_with(failure.sentence), "{method}: {text}");
            if method == "coverage" {
                assert_eq!(answer["failures"], json!([failure.sentence]), "{answer}");
            }
        }
    }
}

#[test]
fn no_record_is_taken_from_an_incomplete_scan() {
    let tree = application();
    let state = State::new();
    let request = json!({"root": tree.path(), "author": "ci", "confirmation": "ci-yes"});
    let mut c = Client::start();
    c.initialize(state.path());
    let complete = c.ok("scan", json!({"root": tree.path()}));
    assert_eq!(c.ok("write_baseline", request.clone())["entries"], 1);
    let accepted = tree.read(".hunterkai/baseline.json");
    drop(c);

    for failure in [WORKERS, CRASHES, IMPORTS, FLOWS, ROUTES] {
        let mut c = Client::start_with_env(failure.env);
        c.initialize(state.path());
        let scan_id = c.ok("scan", json!({"root": tree.path()}))["scan_id"].clone();
        for (method, params) in [
            ("write_baseline", request.clone()),
            ("policy_draft", json!({"scan_id": scan_id})),
        ] {
            let (response, _) = c.call(method, params);
            let error = &response["error"];
            assert_eq!(error["code"], -32007, "{method}: {response}");
            let message = error["message"].as_str().unwrap();
            assert!(message.contains(failure.sentence), "{method}: {message}");
        }
        assert_eq!(tree.read(".hunterkai/baseline.json"), accepted);
    }

    // An earlier complete scan still gives both.
    let mut c = Client::start();
    c.initialize(state.path());
    let mut earlier = request;
    earlier["scan_id"] = complete["scan_id"].clone();
    assert_eq!(c.ok("write_baseline", earlier)["entries"], 1);
    let draft = c.ok("policy_draft", json!({"scan_id": complete["scan_id"]}));
    let content = draft["content"].as_str().unwrap();
    assert!(content.contains("draft: true"), "{content}");
}

#[test]
fn a_listing_of_accepted_findings_says_that_the_scan_is_not_complete() {
    let tree = application();
    let state = State::new();
    let root = json!({"root": tree.path()});
    let listings = [
        ("read_baseline", "entries"),
        ("list_dismissals", "dismissals"),
    ];
    let mut c = Client::start();
    c.initialize(state.path());
    c.ok("scan", root.clone());
    let accept = json!({"root": tree.path(), "author": "ci", "confirmation": "ci-yes"});
    let mut dismiss = accept.clone();
    dismiss["id"] = json!("HK-0001");
    dismiss["reason"] = json!("the name is checked before the call");
    c.ok("write_baseline", accept);
    c.ok("dismiss", dismiss);
    for (method, records) in listings {
        let list = c.ok(method, root.clone());
        assert_eq!(list[records][0]["state"], "active", "{list}");
        assert!(list.get("failures").is_none(), "{list}");
    }
    drop(c);

    // The accepted finding is still in the code, but the next scan did not look for it.
    let mut c = Client::start_with_env(FLOWS.env);
    c.initialize(state.path());
    c.ok("scan", root.clone());
    drop(c);
    let mut c = Client::start();
    c.initialize(state.path());
    for (method, records) in listings {
        let list = c.ok(method, root.clone());
        assert_eq!(list[records][0]["state"], "no-finding", "{list}");
        assert_eq!(list["failures"], json!([FLOWS.sentence]), "{list}");
    }
}

#[test]
fn a_verification_that_was_not_complete_is_no_match() {
    let state = State::new();
    let bundles = tempfile::tempdir().unwrap();
    let bundle = bundles.path().join("verify.json");
    let bundle = bundle.to_str().unwrap();
    let verify = |tree: &Tree, format: &str, env: &[(&str, &str)]| -> Output {
        Command::new(engine())
            .args(["verify", bundle, "--format", format, "--path"])
            .arg(tree.path())
            .env("HUNTERKAI_STATE_DIR", state.path())
            .envs(env.iter().copied())
            .output()
            .unwrap()
    };

    // No flow to find: the re-derivation differs in nothing, but it did not look for flows.
    let tree = Tree::new();
    tree.write("app/views.py", "import os\n\nprint(os.getcwd())\n");
    let out = scan(tree.path(), &state, &["--bundle", bundle]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = verify(&tree, "text", &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = verify(&tree, "text", FLOWS.env);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_failed(&out, 3, &FLOWS, &text);
    assert!(text.contains(FLOWS.sentence), "{text}");
    assert!(!text.contains("with no difference"), "{text}");
    let out = verify(&tree, "json", FLOWS.env);
    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["ok"], false, "{result}");
    assert_eq!(result["differences_total"], 0, "{result}");
    assert_eq!(result["failures"], json!([FLOWS.sentence]), "{result}");

    // The candidate that is missing now is a difference, which is the stronger message.
    tree.write("app/views.py", PY_VULNERABLE);
    let out = scan(tree.path(), &state, &["--bundle", bundle]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = verify(&tree, "text", FLOWS.env);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_failed(&out, 1, &FLOWS, &text);
    assert!(text.contains("differs in"), "{text}");
}
