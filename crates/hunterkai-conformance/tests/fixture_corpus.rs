//! The fixture corpus (`tests/fixtures`) scanned case by case, checked against
//! `tests/fixtures/expected.yaml`, tallied into a scoreboard and compared with
//! `fixture-baseline.txt`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use hunterkai_conformance::fixtures::{self, Corpus};
use hunterkai_conformance::scoreboard::Scoreboard;
use hunterkai_conformance::{baseline, crate_dir, fixture_root};
use hunterkai_flow::FlowOptions;
use hunterkai_specs::SpecSet;

const HEADER: &str =
    "Fixture conformance baseline: one line per check of tests/fixtures/expected.yaml.
`pass` or `fail`, then the check id: `finding`, `known-false-positive`, `false-positive`,
`ledger`, `size` or `scope`, the fixture path, and for findings the sink line and the class.
Written by `HUNTERKAI_RECORD_BASELINE=1 cargo test -p hunterkai-conformance`; it only gets better.";

fn report_dir() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&dir).expect("create the report directory");
    dir
}

#[test]
fn fixture_expectations_are_consistent_with_the_corpus() {
    let corpus = Corpus::load(&fixture_root()).expect("expected.yaml loads");
    let errors = corpus.check();
    assert!(
        errors.is_empty(),
        "the fixture corpus and expected.yaml disagree:\n{}",
        errors
            .iter()
            .map(|e| e.0.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn fixture_scoreboard_only_gets_better() {
    let corpus = Corpus::load(&fixture_root()).expect("expected.yaml loads");
    let specs = SpecSet::builtin().expect("the built-in spec packs load");
    let report = fixtures::run_corpus(&corpus, &specs, &FlowOptions::default())
        .expect("every case can be scanned");
    let board = Scoreboard::of(&report);
    let path = report_dir().join("fixture-scoreboard.md");
    std::fs::write(&path, board.to_markdown(&report)).expect("write the scoreboard");
    println!("{}\nscoreboard: {}", board.summary(), path.display());
    let results: BTreeMap<String, bool> = report
        .checks()
        .into_iter()
        .map(|c| (c.id(), c.outcome.passed()))
        .collect();
    let not_run = report.not_on_this_platform();
    match baseline::enforce(
        &crate_dir().join("fixture-baseline.txt"),
        HEADER,
        &results,
        &not_run,
    ) {
        Ok(notes) => {
            if !notes.is_empty() {
                println!("{notes}");
            }
        }
        Err(failure) => panic!("{failure}\nscoreboard: {}", path.display()),
    }
}
