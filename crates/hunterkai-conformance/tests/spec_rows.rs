//! Every `must_flow` and `must_not_flow` snippet of every built-in spec pack, run through the
//! flow analysis and compared with `spec-row-baseline.txt`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use hunterkai_conformance::{baseline, crate_dir, spec_rows};

const HEADER: &str =
    "Spec-row conformance baseline: one line per snippet of every built-in spec pack.
`pass` or `fail`, then `<row id> <must_flow|must_not_flow> #<index>`.
Written by `HUNTERKAI_RECORD_BASELINE=1 cargo test -p hunterkai-conformance`; it only gets better.";

fn report_dir() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&dir).expect("create the report directory");
    dir
}

#[test]
fn spec_row_snippets_behave_as_their_rows_say() {
    let report = spec_rows::run_builtin().expect("the spec-row runner runs");
    let path = report_dir().join("spec-rows.md");
    std::fs::write(&path, report.to_markdown()).expect("write the spec-row report");
    let totals = report.totals();
    println!(
        "spec rows: {} of {} rows pass, {} of {} snippets pass; report: {}",
        totals.rows_passed,
        totals.rows,
        totals.snippets_passed,
        totals.snippets,
        path.display()
    );
    let mut results: BTreeMap<String, bool> = BTreeMap::new();
    for row in &report.rows {
        for s in &row.snippets {
            results.insert(
                format!("{} {} #{}", row.id, s.kind.key(), s.index),
                s.passed,
            );
        }
    }
    // Every snippet runs on every platform.
    let not_run = BTreeSet::new();
    match baseline::enforce(
        &crate_dir().join("spec-row-baseline.txt"),
        HEADER,
        &results,
        &not_run,
    ) {
        Ok(notes) => {
            if !notes.is_empty() {
                println!("{notes}");
            }
        }
        Err(failure) => panic!("{failure}\nreport: {}", path.display()),
    }
}
