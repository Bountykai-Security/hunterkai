//! Crash isolation: a file that kills its analysis worker costs one `crashed` row, never the
//! scan; a file that hangs is a `capped` row; a known grammar abort trigger is refused before
//! the grammar runs. Every file keeps exactly one row and the ledger conserves.
//!
//! Crashes that stay rare relative to the work done are each isolated and named; only workers
//! that crash on most files stop the pool. A worker that reaches its memory cap gives its file a
//! `capped` row that names the cap.
//!
//! The planted crashes, hangs and memory growth use the workers' fault injection, which only
//! debug builds have (`HUNTERKAI_WORKER_FAULTS`); those tests are compiled out of release test
//! runs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, json_scan, skeleton, stored};
use hunterkai_core::ledger::{FileStatus, PartialReason};

/// A Python file nested far deeper than the grammar's scanner can serialise, ending in a string.
fn deep_python() -> String {
    let mut src = String::new();
    for depth in 0..600 {
        src.push_str(&" ".repeat(depth));
        src.push_str("if x:\n");
    }
    src.push_str(&" ".repeat(600));
    src.push_str("y = 'text'\n");
    src
}

#[test]
fn deep_python_indentation_is_refused_with_a_partial_row() {
    let tree = skeleton();
    tree.write("deep/nested.py", &deep_python());
    let state = State::new();
    let (report, scan_id) = json_scan(tree.path(), &state, &[]);
    let (findings, ledger) = stored(&state.run(&scan_id));
    ledger.check_conservation().unwrap();
    let row = ledger
        .files
        .iter()
        .find(|f| f.path == "deep/nested.py")
        .unwrap();
    match &row.status {
        FileStatus::Partial { reason, ranges } => {
            assert_eq!(*reason, PartialReason::DepthLimit);
            assert_eq!(ranges.len(), 1);
        }
        other => panic!("unexpected status {other:?}"),
    }
    assert_eq!(ledger.totals.crashed, 0);
    // The rest of the tree is analysed as usual.
    assert!(findings.iter().any(|f| f.rule_id == "py.sql-injection"));
    assert!(findings.iter().any(|f| f.rule_id == "js.command-injection"));
    assert!(report["findings"].as_array().unwrap().len() >= 2);
}

#[cfg(debug_assertions)]
mod faults {
    use super::*;
    use common::{Client, own_tier, scan_with_env};
    use serde_json::{Value, json};

    /// The JSON report of a scan that ends with exit status `code`.
    fn run_ending_with(
        code: i32,
        tree: &Tree,
        state: &State,
        env: &[(&str, &str)],
        threads: &str,
    ) -> Value {
        let out = scan_with_env(
            tree.path(),
            state,
            &["--format", "json", "--threads", threads],
            env,
        );
        assert_eq!(
            out.status.code(),
            Some(code),
            "the scan failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn run(tree: &Tree, state: &State, env: &[(&str, &str)], threads: &str) -> Value {
        run_ending_with(0, tree, state, env, threads)
    }

    /// A scan whose workers stopped before their work was done ends with status 3.
    fn run_with_stopped_pool(
        tree: &Tree,
        state: &State,
        env: &[(&str, &str)],
        threads: &str,
    ) -> Value {
        run_ending_with(3, tree, state, env, threads)
    }

    #[test]
    fn a_planted_crash_gives_one_crash_row_and_a_complete_scan() {
        let tree = skeleton();
        tree.write("app/planted_crash.py", "def harmless():\n    return 1\n");
        for i in 0..20 {
            tree.write(&format!("lib/module_{i}.py"), "def f(x):\n    return x\n");
        }
        let state = State::new();
        let report = run(
            &tree,
            &state,
            &[("HUNTERKAI_WORKER_FAULTS", "abort:planted_crash")],
            "2",
        );
        let ledger: hunterkai_core::ledger::CoverageLedger =
            serde_json::from_value(report["ledger"].clone()).unwrap();
        ledger.check_conservation().unwrap();
        let crashed: Vec<&str> = ledger
            .files
            .iter()
            .filter(|f| matches!(f.status, FileStatus::Crashed { .. }))
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(crashed, vec!["app/planted_crash.py"]);
        let row = ledger
            .files
            .iter()
            .find(|f| f.path == "app/planted_crash.py")
            .unwrap();
        let FileStatus::Crashed { detail } = &row.status else {
            unreachable!()
        };
        assert!(
            detail.contains("running the file alone reproduced it"),
            "{detail}"
        );
        // Every other file was analysed, and the findings are all there.
        assert_eq!(ledger.totals.analysed, ledger.totals.universe - 1);
        let rules: Vec<&str> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["rule_id"].as_str().unwrap())
            .collect();
        assert!(rules.contains(&"py.sql-injection"), "{rules:?}");
        assert!(rules.contains(&"js.command-injection"), "{rules:?}");
    }

    #[test]
    fn a_hanging_file_is_capped_and_the_scan_finishes() {
        let tree = skeleton();
        tree.write("web/stuck_file.js", "module.exports = 1;\n");
        let state = State::new();
        let started = std::time::Instant::now();
        let report = run(
            &tree,
            &state,
            &[
                ("HUNTERKAI_WORKER_FAULTS", "hang:stuck_file"),
                ("HUNTERKAI_FILE_LIMIT_MS", "1500"),
            ],
            "2",
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(120));
        let row = common::file_status(&report, "web/stuck_file.js");
        assert_eq!(row["status"], "capped", "{row}");
        assert_eq!(row["stage"], "worker");
        assert!(
            row["bound"].as_str().unwrap().contains("no result within"),
            "{row}"
        );
        assert_eq!(
            common::file_status(&report, "app/views.py")["status"],
            "analysed"
        );
    }

    /// A key that only a code rule recognises.
    const KEY: &str = "f8d7c6b5a4e3d2c1x9";

    /// An Express route with a command injection whose line holds [`KEY`], and calls nested so
    /// deeply that the queries of the code rules would take minutes on them.
    fn route_and_nested_calls() -> String {
        format!(
            "const cp = require('child_process');\nconst app = require('express')();\n\
             const jwt = require('jsonwebtoken');\n{}1{};\n\
             app.get('/run', (req, res) => {{\n  \
             cp.exec('ls ' + req.query.dir + jwt.sign({{ a: 1 }}, '{KEY}'));\n  \
             res.send('ok');\n}});\n",
            "f(".repeat(40_000),
            ")".repeat(40_000)
        )
    }

    #[test]
    fn a_file_whose_rule_queries_are_stopped_keeps_its_flows() {
        // The budget of slow files is spent from the start, so the queries get one second.
        let tree = skeleton();
        for name in ["web/first.js", "web/second.js"] {
            tree.write(name, &route_and_nested_calls());
        }
        let state = State::new();
        let env = [("HUNTERKAI_SLOW_FILES_BUDGET_MS", "0")];
        let report = run(&tree, &state, &env, "2");
        ledger_of(&report);
        for name in ["web/first.js", "web/second.js"] {
            let row = common::file_status(&report, name);
            assert_eq!(row["status"], "capped", "{row}");
            assert_eq!(row["stage"], "misuse code-rules", "{row}");
            assert_eq!(
                row["bound"], "after 1 s the queries of the code rules were stopped",
                "{row}"
            );
            let kept =
                report["findings"].as_array().unwrap().iter().any(|f| {
                    f["location"]["path"] == name && f["rule_id"] == "js.command-injection"
                });
            assert!(kept, "{name}: {}", report["findings"]);
        }
        // The queries did not come to the key, so no literal of these files is quoted.
        let text = report.to_string();
        assert!(text.contains("+ req.query.dir + jwt.sign("), "{text}");
        assert!(!text.contains(KEY), "{text}");
        assert_eq!(
            common::file_status(&report, "app/views.py")["status"],
            "analysed"
        );
    }

    #[test]
    fn a_slow_worker_start_is_not_charged_to_any_file() {
        // Each worker takes longer to start than one file may take. Every file is still
        // analysed: a file's clock starts only once its worker has reported ready.
        let tree = skeleton();
        let state = State::new();
        let report = run(
            &tree,
            &state,
            &[
                ("HUNTERKAI_WORKER_FAULTS", "slow-start:2500"),
                ("HUNTERKAI_FILE_LIMIT_MS", "1500"),
            ],
            "2",
        );
        let ledger: hunterkai_core::ledger::CoverageLedger =
            serde_json::from_value(report["ledger"].clone()).unwrap();
        ledger.check_conservation().unwrap();
        assert_eq!(
            ledger.totals.analysed, ledger.totals.universe,
            "{:?}",
            ledger.files
        );
    }

    #[test]
    fn workers_that_never_report_ready_leave_capped_rows_that_say_why() {
        let tree = skeleton();
        let state = State::new();
        let started = std::time::Instant::now();
        let report = run_with_stopped_pool(
            &tree,
            &state,
            &[
                ("HUNTERKAI_WORKER_FAULTS", "slow-start:60000"),
                ("HUNTERKAI_WORKER_STARTUP_MS", "300"),
            ],
            "2",
        );
        // The silent workers were stopped at the start-up limit, not waited out.
        assert!(started.elapsed() < std::time::Duration::from_secs(50));
        let ledger: hunterkai_core::ledger::CoverageLedger =
            serde_json::from_value(report["ledger"].clone()).unwrap();
        ledger.check_conservation().unwrap();
        assert_eq!(ledger.totals.analysed, 0);
        assert!(!ledger.files.is_empty());
        for f in &ledger.files {
            let FileStatus::Capped { bound, .. } = &f.status else {
                panic!("{f:?}")
            };
            assert!(bound.contains("did not report ready"), "{bound}");
        }
    }

    fn ledger_of(report: &Value) -> hunterkai_core::ledger::CoverageLedger {
        let ledger: hunterkai_core::ledger::CoverageLedger =
            serde_json::from_value(report["ledger"].clone()).unwrap();
        ledger.check_conservation().unwrap();
        ledger
    }

    #[test]
    fn scattered_crashes_are_each_isolated_while_the_work_done_earns_restarts() {
        // Four crashing files, more than a fixed budget of three restarts would isolate, after
        // twelve files that analyse cleanly (they are larger, so they run first). The floor alone
        // (one restart) would not cover four crashes; the files analysed earn the rest, so every
        // culprit is named and every other file analysed.
        let tree = Tree::new();
        for i in 0..12 {
            tree.write(
                &format!("lib/fine_{i:02}.py"),
                "# a module that analyses cleanly\ndef f(x):\n    return x\n",
            );
        }
        for i in 0..4 {
            tree.write(&format!("crash_{i}.py"), "x = 1\n");
        }
        let state = State::new();
        let report = run(
            &tree,
            &state,
            &[
                ("HUNTERKAI_WORKER_FAULTS", "abort:crash_"),
                ("HUNTERKAI_RESTART_FLOOR", "1"),
            ],
            "1",
        );
        let ledger = ledger_of(&report);
        assert_eq!(ledger.files.len(), 16);
        let crashed: Vec<&str> = ledger
            .files
            .iter()
            .filter(|f| matches!(f.status, FileStatus::Crashed { .. }))
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(
            crashed,
            (0..4).map(|i| format!("crash_{i}.py")).collect::<Vec<_>>(),
            "{:?}",
            ledger.files
        );
        assert_eq!(ledger.totals.analysed, 12, "{:?}", ledger.totals);
        assert_eq!(ledger.totals.capped, 0, "{:?}", ledger.files);
        // The pool kept running: its layers ran to the end.
        let parse = ledger.layers.iter().find(|l| l.name == "parse").unwrap();
        assert_eq!(parse.state, "ran");
    }

    #[test]
    fn a_default_scan_of_a_small_tree_reads_past_the_files_that_stop_its_first_worker() {
        // So little source starts one worker, and with no restart to spend the crash of the
        // largest file ends its slot. The pool then grows to a worker for every core.
        if std::thread::available_parallelism().map_or(1, |n| n.get()) < 2 {
            return;
        }
        let tree = skeleton();
        tree.write(
            "crash_first.py",
            &"# the largest file goes to a worker first\n".repeat(200),
        );
        for i in 0..40 {
            tree.write(&format!("lib/fine_{i:02}.py"), "def f(x):\n    return x\n");
        }
        let state = State::new();
        let out = scan_with_env(
            tree.path(),
            &state,
            &["--format", "json"],
            &[
                ("HUNTERKAI_WORKER_FAULTS", "exit:crash_first"),
                ("HUNTERKAI_RESTART_FLOOR", "0"),
            ],
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        let totals = ledger_of(&report).totals;
        assert_eq!((totals.crashed, totals.capped), (1, 0), "{totals:?}");
        assert!(totals.analysed >= 40, "{totals:?}");
        assert!(!report["findings"].as_array().unwrap().is_empty());
        assert_eq!(out.status.code(), Some(0));
    }

    #[test]
    fn workers_that_crash_on_most_files_stop_and_every_file_keeps_a_row() {
        // Every file crashes its worker: systematic failure. Once the floor's restarts are spent
        // with nothing analysed, the pool stops, and the rows of the files left say why.
        let tree = Tree::new();
        for i in 0..12 {
            tree.write(&format!("crash_{i:02}.py"), "x = 1\n");
        }
        let state = State::new();
        let report = run_with_stopped_pool(
            &tree,
            &state,
            &[
                ("HUNTERKAI_WORKER_FAULTS", "abort:crash_"),
                ("HUNTERKAI_RESTART_FLOOR", "2"),
            ],
            "1",
        );
        let ledger = ledger_of(&report);
        assert_eq!(ledger.files.len(), 12);
        assert_eq!(ledger.totals.analysed, 0);
        // The first crash and one per restart were isolated and named; no more.
        assert_eq!(ledger.totals.crashed, 3, "{:?}", ledger.files);
        assert_eq!(ledger.totals.capped, 9, "{:?}", ledger.files);
        for f in &ledger.files {
            match &f.status {
                FileStatus::Crashed { .. } => {}
                FileStatus::Capped { bound, .. } => assert!(
                    bound.contains("crashed on more files than they analysed"),
                    "{bound}"
                ),
                other => panic!("{}: {other:?}", f.path),
            }
        }
        let parse = ledger.layers.iter().find(|l| l.name == "parse").unwrap();
        assert_eq!(parse.state, "capped");
    }

    #[test]
    fn a_failure_of_the_local_rules_gives_a_crashed_row_and_keeps_the_flows_of_the_file() {
        // The local rules fail on the vulnerable view. What they would have found there is
        // missing, and the row says why: the file has no syntax error. It is searched for flows
        // all the same.
        let tree = skeleton();
        let state = State::new();
        let on_one_file = [("HUNTERKAI_WORKER_FAULTS", "rules:app/views.py")];
        let report = run(&tree, &state, &on_one_file, "2");
        let row = common::file_status(&report, "app/views.py");
        assert_eq!(row["status"], "crashed", "{row}");
        assert_eq!(row["detail"], "the local rules failed on this file");
        assert_eq!(
            ledger_of(&report).totals.analysed,
            3,
            "{}",
            report["ledger"]
        );
        let flow = |report: &Value| {
            let found = report["findings"].as_array().unwrap().iter().find(|f| {
                f["rule_id"] == "py.sql-injection" && f["location"]["path"] == "app/views.py"
            });
            found.unwrap_or_else(|| panic!("{report:#}")).clone()
        };
        assert_eq!(flow(&report)["tier"], "candidate");

        // No claim about that flow is taken for a complete one.
        let mut client = Client::start_with_env(&on_one_file);
        client.initialize(state.path());
        let scan_id = client.ok("scan", json!({"root": tree.path()}))["scan_id"].clone();
        let id = flow(&report)["id"].clone();
        let slice = client.ok("slice", json!({"scan_id": scan_id, "id": id}));
        assert_ne!(slice["incomplete_regions"], 0, "{slice}");
        client.close_and_wait();

        // When they fail on every file, the scan did not finish its work.
        let on_every_file = [("HUNTERKAI_WORKER_FAULTS", "rules:/")];
        let report = run_ending_with(3, &tree, &state, &on_every_file, "2");
        assert_eq!(ledger_of(&report).totals.crashed, 4, "{}", report["ledger"]);
        assert_eq!(flow(&report)["tier"], "candidate");

        // A report without findings gives the reason in words.
        let tree = Tree::new();
        tree.write("app/__init__.py", "")
            .write("app/main.py", "print(1)\n");
        let out = scan_with_env(
            tree.path(),
            &state,
            &[],
            &[("HUNTERKAI_WORKER_FAULTS", "rules:app/main")],
        );
        assert_eq!(out.status.code(), Some(0));
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains("the analysis failed on them"), "{text}");
        assert!(!text.contains("parser could not read"), "{text}");
    }

    /// Production code that imports a helper from `tests/`; the helper passes synthetic
    /// AWS-shaped keys to a client constructor (a production-only misuse rule). Each file is larger
    /// than the one-line files the fault tests add, so they are analysed first.
    fn importing_tree() -> Tree {
        let tree = Tree::new();
        tree.write("app/__init__.py", "# the application package\n")
            .write(
                "app/storage.py",
                "from tests.support import make_client\n\nclient = make_client()\n",
            )
            .write("tests/__init__.py", "# shared test helpers\n")
            .write(
                "tests/support.py",
                r#"import boto3


def make_client():
    return boto3.client("s3", aws_access_key_id="AKIAIQC3ZZCV5EXAMPLE", aws_secret_access_key="woRvOw7XO+xo1q/Q2rGAXy7RT36SOuEXAMPLEKEY")
"#,
            );
        tree
    }

    #[test]
    fn imported_test_code_left_unchecked_by_a_stopped_pool_is_a_capped_layer() {
        // Production code imports a helper from tests/, and every other file crashes its worker.
        // With no restart floor, the four files analysed first earn four restarts; the sixth
        // crash stops the pool. The helper was analysed, but it is not checked again with the
        // production misuse rules by a fresh pool, and the ledger says so (for it and for the
        // package that holds it).
        let tree = importing_tree();
        for i in 0..6 {
            tree.write(&format!("crash_{i}.py"), "x = 1\n");
        }
        let state = State::new();
        let report = run_with_stopped_pool(
            &tree,
            &state,
            &[
                ("HUNTERKAI_WORKER_FAULTS", "abort:crash_"),
                ("HUNTERKAI_RESTART_FLOOR", "0"),
            ],
            "1",
        );
        let ledger = ledger_of(&report);
        assert_eq!(ledger.files.len(), 10);
        assert_eq!(ledger.totals.analysed, 4, "{:?}", ledger.files);
        assert_eq!(ledger.totals.crashed, 5, "{:?}", ledger.files);
        assert_eq!(ledger.totals.capped, 1, "{:?}", ledger.files);
        let helper = ledger
            .files
            .iter()
            .find(|f| f.path == "tests/support.py")
            .unwrap();
        assert_eq!(helper.status, FileStatus::Analysed);
        let layer = |name: &str| {
            ledger
                .layers
                .iter()
                .find(|l| l.name == name)
                .map(|l| (l.state.clone(), l.work))
        };
        assert_eq!(layer("misuse").unwrap().0, "capped");
        assert_eq!(
            layer("misuse:imported-test-code"),
            Some(("capped".to_string(), 2))
        );
    }

    /// A certificate check that a setting turns off, the module that defines the setting, with a
    /// finding of its own, and a few more files.
    fn configured_tree(setting: &str) -> Tree {
        let tree = Tree::new();
        tree.write(
            "relay/client.py",
            "import requests\n\nfrom relay import settings\n\nsession = requests.Session()\n\
             if not settings.VERIFY_CERTIFICATES:\n    session.verify = False\n",
        )
        .write(
            "relay/settings.py",
            &format!(
                "import ssl\n\nVERIFY_CERTIFICATES = {setting}\n\
                 FEED = ssl._create_unverified_context()\n"
            ),
        );
        for i in 0..4 {
            tree.write(&format!("relay/module_{i}.py"), "def f(x):\n    return x\n");
        }
        tree
    }

    /// The tier of the only finding of each of the tree's two files that have one.
    fn configured_tiers(report: &Value) -> (String, String) {
        let tier = |path: &str| {
            let found: Vec<&Value> = report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|f| f["location"]["path"] == path)
                .collect();
            assert_eq!(found.len(), 1, "{path}: {found:?}");
            own_tier(found[0]).to_string()
        };
        (tier("relay/client.py"), tier("relay/settings.py"))
    }

    #[test]
    fn a_file_that_cannot_be_asked_about_settings_counts_as_an_insecure_default() {
        let tree = configured_tree("True");
        let state = State::new();
        let report = run(&tree, &state, &[], "1");
        let (client, settings) = configured_tiers(&report);
        assert_eq!(
            (client.as_str(), settings.as_str()),
            ("plausible", "misuse-present")
        );
        let ledger = ledger_of(&report);
        assert_eq!(ledger.totals.analysed, 6, "{:?}", ledger.files);

        // The settings module kills the worker that asks it, after its own analysis.
        let faults = [("HUNTERKAI_WORKER_FAULTS", "asked-abort:settings")];
        let report = run(&tree, &State::new(), &faults, "1");
        let (client, settings) = configured_tiers(&report);
        assert_eq!(
            (client.as_str(), settings.as_str()),
            ("misuse-present", "misuse-present")
        );
        let ledger = ledger_of(&report);
        let status = |path: &str| {
            let row = ledger.files.iter().find(|f| f.path == path).unwrap();
            row.status.clone()
        };
        assert!(matches!(
            status("relay/settings.py"),
            FileStatus::Crashed { .. }
        ));
        assert!(matches!(
            status("relay/client.py"),
            FileStatus::Capped { .. }
        ));
        assert_eq!(ledger.totals.analysed, 4, "{:?}", ledger.files);
    }

    #[test]
    fn settings_left_unasked_by_a_stopped_pool_are_a_capped_layer() {
        let tree = configured_tree("False");
        let state = State::new();
        let faults = [
            ("HUNTERKAI_WORKER_FAULTS", "asked-abort:relay/"),
            ("HUNTERKAI_RESTART_FLOOR", "0"),
        ];
        let report = run_with_stopped_pool(&tree, &state, &faults, "1");
        assert_eq!(configured_tiers(&report).0, "plausible");
        let ledger = ledger_of(&report);
        // Every file was analysed; only the question to them is missing.
        assert_eq!(ledger.totals.analysed, 6, "{:?}", ledger.files);
        let layer = |name: &str| {
            let row = ledger.layers.iter().find(|l| l.name == name);
            row.map(|l| (l.state.clone(), l.work))
        };
        assert_eq!(layer("parse").unwrap().0, "ran");
        assert_eq!(layer("misuse").unwrap().0, "capped");
        assert_eq!(
            layer("misuse:setting-defaults"),
            Some(("capped".to_string(), 1))
        );

        // The twin: the workers run, and the default of the settings module decides.
        let report = run(&tree, &State::new(), &[], "1");
        assert_eq!(configured_tiers(&report).0, "misuse-present");
        let ledger = ledger_of(&report);
        assert!(
            ledger
                .layers
                .iter()
                .all(|l| l.name != "misuse:setting-defaults" && l.state != "capped"),
            "{:?}",
            ledger.layers
        );
    }

    #[test]
    fn imported_test_code_is_checked_again_while_the_pool_runs() {
        // The twin: one crash, which the files analysed cover, so the pool keeps running, the
        // helper is checked with the production rules and no capped misuse layer is written.
        let tree = importing_tree();
        tree.write("crash_0.py", "x = 1\n");
        let state = State::new();
        let report = run(
            &tree,
            &state,
            &[
                ("HUNTERKAI_WORKER_FAULTS", "abort:crash_"),
                ("HUNTERKAI_RESTART_FLOOR", "0"),
            ],
            "1",
        );
        let ledger = ledger_of(&report);
        assert_eq!(ledger.totals.crashed, 1, "{:?}", ledger.files);
        assert_eq!(ledger.totals.analysed, 4, "{:?}", ledger.files);
        let misuse = ledger.layers.iter().find(|l| l.name == "misuse").unwrap();
        assert_eq!(misuse.state, "ran");
        assert!(
            !ledger
                .layers
                .iter()
                .any(|l| l.name == "misuse:imported-test-code")
        );
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["location"]["path"] == "tests/support.py"),
            "{:#}",
            report["findings"]
        );
    }

    /// Whether this platform enforces the workers' memory cap.
    fn memory_cap_enforced() -> bool {
        cfg!(any(windows, target_os = "linux", target_os = "android"))
    }

    #[test]
    fn a_worker_stopped_by_the_memory_cap_gives_a_capped_row_that_says_so() {
        // `grow` makes the worker hold 1 GiB on this file, four times the configured cap.
        let tree = skeleton();
        tree.write("data/memory_hog.py", "VALUE = 1\n");
        let state = State::new();
        let mut client = Client::start_with_env(&[("HUNTERKAI_WORKER_FAULTS", "grow:memory_hog")]);
        client.initialize(state.path());
        let config = json!({"trusted": false, "max_memory_mib": 256, "threads": 2});
        let (resp, _) = client.call("scan", json!({"root": tree.path(), "config": config}));
        let scan_id = resp["result"]["scan_id"].as_str().unwrap().to_string();
        client.close_and_wait();
        let (findings, ledger) = stored(&state.run(&scan_id));
        ledger.check_conservation().unwrap();
        let row = ledger
            .files
            .iter()
            .find(|f| f.path == "data/memory_hog.py")
            .unwrap();
        let cap = ledger
            .layers
            .iter()
            .find(|l| l.name == "worker-memory-cap")
            .unwrap();
        if memory_cap_enforced() {
            assert_eq!((cap.state.as_str(), cap.work), ("ran", 256));
            let FileStatus::Capped { stage, bound } = &row.status else {
                panic!("{row:?}")
            };
            assert_eq!(stage, "worker");
            assert!(
                bound.contains("reached its memory cap of 256 MiB"),
                "{bound}"
            );
            assert_eq!(ledger.totals.capped, 1, "{:?}", ledger.files);
        } else {
            // The ledger says the cap is not enforced here; the file was analysed as usual.
            assert_eq!(cap.state, "unavailable");
        }
        // Every other file was analysed under the cap, and their findings are all there.
        assert_eq!(ledger.totals.crashed, 0, "{:?}", ledger.files);
        assert!(findings.iter().any(|f| f.rule_id == "py.sql-injection"));
        assert!(findings.iter().any(|f| f.rule_id == "js.command-injection"));
    }

    #[test]
    fn a_parser_that_fills_the_memory_cap_gives_a_capped_row_too() {
        // The parser keeps many readings of these lines at once, and its lists of them grow until
        // the memory is used up. Without a cap nothing would stop it.
        if !memory_cap_enforced() {
            return;
        }
        let tree = skeleton();
        tree.write(
            "data/banner.py",
            &format!("{}\n", "/*".repeat(30)).repeat(58),
        );
        let state = State::new();
        let mut client = Client::start();
        client.initialize(state.path());
        let config = json!({"trusted": false, "max_memory_mib": 256, "threads": 2});
        let scan = client.ok("scan", json!({"root": tree.path(), "config": config}));
        let scan_id = scan["scan_id"].as_str().unwrap().to_string();
        client.close_and_wait();
        let (findings, ledger) = stored(&state.run(&scan_id));
        let of = |path: &str| ledger.files.iter().find(|f| f.path == path).unwrap();
        let row = &of("data/banner.py").status;
        let FileStatus::Capped { bound, .. } = row else {
            panic!("{row:?}")
        };
        assert!(
            bound.contains("reached its memory cap of 256 MiB"),
            "{bound}"
        );
        assert_eq!(ledger.totals.crashed, 0, "{:?}", ledger.files);
        assert!(findings.iter().any(|f| f.rule_id == "py.sql-injection"));
    }
}
