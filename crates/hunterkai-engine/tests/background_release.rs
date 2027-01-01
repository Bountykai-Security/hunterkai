//! A scan drops its lowered modules and the flow analysis's tables on threads of their own
//! while it writes its records and reports (`hunterkai_engine::release`), and waits for them
//! before it returns. A process that runs one scan after another in-process, as `serve` does,
//! therefore never keeps an earlier scan's structures alive: memory does not grow from scan to
//! scan through the releases.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, skeleton};
use hunterkai_engine::release;
use hunterkai_engine::scan::{self, Engine};
use hunterkai_ledger::StateStore;
use hunterkai_universe::GitListingOptions;

#[test]
fn scans_in_one_process_free_their_structures_before_they_return() {
    let tree = skeleton();
    let state = State::new();
    let engine = Engine {
        state: StateStore::open(state.path()).unwrap(),
        worker_program: common::engine(),
    };
    let config = hunterkai_core::config::ScanConfig {
        threads: Some(2),
        ..Default::default()
    };
    let mut findings = Vec::new();
    for _ in 0..3 {
        // The call `serve` makes for each `scan` request.
        let outcome = scan::scan_with_listing(
            &engine,
            tree.path(),
            &config,
            None,
            &GitListingOptions::default(),
            &hunterkai_engine::progress::Silent,
        )
        .unwrap();
        assert_eq!(release::in_flight(), 0, "a release outlived its scan");
        findings.push(
            outcome
                .findings
                .iter()
                .map(|f| f.occurrence_id.clone())
                .collect::<Vec<_>>(),
        );
    }
    assert!(!findings[0].is_empty());
    assert!(findings.iter().all(|f| f == &findings[0]));
}
