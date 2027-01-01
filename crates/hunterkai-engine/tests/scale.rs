//! Scale: a generated tree of thousands of small Python and JavaScript modules scans to
//! completion with parallel analysis workers, reports exactly the planted flows (and nothing for
//! their safe variants), and conserves every file. The wall time and files per second of the run
//! are printed (run with `--nocapture` to see them); they are measurements of this machine and
//! build, never asserted.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, json_scan, stored};
use serde_json::Value;

/// Files generated; every 50th of each language carries a planted flow.
const FILES: usize = 2_400;

fn python_module(i: usize, vulnerable: bool) -> String {
    let query = if vulnerable {
        "    rows = conn.execute(\"SELECT * FROM items WHERE name = '\" + name + \"'\").fetchall()"
    } else {
        "    rows = conn.execute(\"SELECT * FROM items WHERE name = ?\", (name,)).fetchall()"
    };
    format!(
        "import sqlite3\n\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n\
         def helper_{i}(value, factor=2):\n    total = 0\n    for n in range(factor):\n        \
         total += len(str(value)) * n\n    return total\n\n\n@app.route(\"/items/{i}\")\n\
         def view_{i}():\n    name = request.args.get(\"name\", \"\")\n    conn = \
         sqlite3.connect(\"app.db\")\n{query}\n    return {{\"rows\": rows, \"score\": \
         helper_{i}(name)}}\n"
    )
}

fn javascript_module(i: usize, vulnerable: bool) -> String {
    let call = if vulnerable {
        "  exec(\"convert \" + req.query.file + \" out.png\", (error) => res.json({ ok: !error }));"
    } else {
        "  execFile(\"convert\", [\"--\", String(req.query.file), \"out.png\"], { timeout: 5000 }, \
         (error) => res.json({ ok: !error }));"
    };
    format!(
        "const {{ exec, execFile }} = require(\"child_process\");\nconst express = \
         require(\"express\");\n\nconst router = express.Router();\n\nfunction format{i}(value) \
         {{\n  const parts = String(value).split(\",\");\n  return parts.map((p) => \
         p.trim()).filter(Boolean).join(\" \");\n}}\n\nrouter.get(\"/run/{i}\", (req, res) => \
         {{\n{call}\n  res.set(\"x-format\", format{i}(req.query.name));\n}});\n\n\
         module.exports = router;\n"
    )
}

/// Write the tree; returns the number of planted flows.
fn generate(tree: &Tree) -> usize {
    let mut planted = 0;
    for i in 0..FILES {
        let dir = format!("pkg{}", i / 100);
        if i % 2 == 0 {
            let vulnerable = i % 50 == 0;
            planted += usize::from(vulnerable);
            tree.write(
                &format!("{dir}/module_{i}.py"),
                &python_module(i, vulnerable),
            );
        } else {
            let vulnerable = i % 50 == 1;
            planted += usize::from(vulnerable);
            tree.write(
                &format!("{dir}/route_{i}.js"),
                &javascript_module(i, vulnerable),
            );
        }
    }
    planted
}

#[test]
fn thousands_of_files_scan_in_parallel_and_report_exactly_the_planted_flows() {
    let tree = Tree::new();
    let planted = generate(&tree);
    let state = State::new();
    let started = std::time::Instant::now();
    let (report, scan_id) = json_scan(tree.path(), &state, &[]);
    let wall = started.elapsed();
    let run = state.run(&scan_id);
    let (findings, ledger) = stored(&run);
    ledger.check_conservation().unwrap();
    assert_eq!(ledger.totals.universe, FILES as u64);
    assert_eq!(ledger.totals.analysed, FILES as u64, "{:?}", ledger.totals);
    let flows: Vec<_> = findings
        .iter()
        .filter(|f| f.claim_type == hunterkai_core::ClaimType::Flow)
        .collect();
    assert_eq!(flows.len(), planted, "{:?}", report["summary"]["by_tier"]);
    for f in &flows {
        assert_eq!(f.tier, hunterkai_core::Tier::Candidate, "{}", f.id);
        let line = &f.location.span.start_line;
        assert!(*line == 19 || *line == 12, "{}:{line}", f.location.path);
    }
    let timings: Value =
        serde_json::from_slice(&std::fs::read(run.join("timings.json")).unwrap()).unwrap();
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    if cores > 1 {
        assert!(
            timings["workers_started"].as_u64().unwrap() > 1,
            "the analysis did not run in parallel: {timings}"
        );
    }
    let secs = wall.as_secs_f64().max(0.001);
    eprintln!(
        "scale: {FILES} files in {:.2} s wall ({:.0} files/s; engine {} ms: universe {} ms, \
         workers {} ms with {} processes, flow {} ms, records {} ms, write {} ms)",
        secs,
        FILES as f64 / secs,
        timings["wall_ms"],
        timings["universe_ms"],
        timings["analysis_ms"],
        timings["workers_started"],
        timings["flow_ms"],
        timings["records_ms"],
        timings["write_ms"],
    );
}
