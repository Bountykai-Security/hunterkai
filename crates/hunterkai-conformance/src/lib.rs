//! Conformance harnesses: does the analysis find what the spec packs and the fixture corpus say
//! it must?
//!
//! This crate is test support. It runs the analysis libraries directly (universe, parse,
//! lower, flow and misuse; see [`pipeline`]), never the engine binary, and never anything it
//! scans. It holds two harnesses:
//!
//! * [`spec_rows`] runs every `must_flow` and `must_not_flow` snippet of every built-in spec
//!   pack and reports per pack and per row;
//! * [`fixtures`] scans every case of `tests/fixtures` on its own, applies the matching rules
//!   of `tests/fixtures/README.md` to `tests/fixtures/expected.yaml`, and tallies a
//!   [`scoreboard`] of detected, missed and falsely reported findings per class and language.
//!
//! Both results are compared with committed [`baseline`]s that can only get better: a check
//! that passed before and fails now fails the test. The tests write their reports to
//! `target/tmp/conformance/` (`spec-rows.md`, `fixture-scoreboard.md`). To record a baseline
//! after an improvement, run
//!
//! ```text
//! HUNTERKAI_RECORD_BASELINE=1 cargo test -p hunterkai-conformance
//! ```
//!
//! Recording refuses a baseline with a regression.

pub mod baseline;
pub mod expected;
pub mod fixtures;
pub mod pipeline;
pub mod scoreboard;
pub mod spec_rows;

use std::path::PathBuf;

/// The repository root (two levels above this crate).
pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The fixture corpus root, `tests/fixtures`.
pub fn fixture_root() -> PathBuf {
    repo_root().join("tests").join("fixtures")
}

/// This crate's directory, where its baselines live.
pub fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}
