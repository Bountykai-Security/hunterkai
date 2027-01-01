//! The scan profile (`profile.json`): every scan writes where its time and memory went, per
//! stage and per flow sub-stage, into its run state, and nothing of it reaches the findings, the
//! coverage ledger, the graph, the route inventory or the reports, which stay byte-identical from
//! one scan to the next.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::{Path, PathBuf};

use common::{State, json_scan, skeleton, stored};
use hunterkai_engine::profile::{EntryKind, PROFILE_FILE, ScanProfile, ScanStage};
use hunterkai_flow::stages::{FlowStage, names};
use serde_json::Value;

fn profile_of(run: &Path) -> ScanProfile {
    serde_json::from_slice(&std::fs::read(run.join(PROFILE_FILE)).unwrap()).unwrap()
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
}

/// The top-level entries of a list, by name, in order.
fn top_level(entries: &[hunterkai_engine::profile::ProfileEntry]) -> Vec<&str> {
    entries
        .iter()
        .filter(|e| e.depth == 0)
        .map(|e| e.name.as_str())
        .collect()
}

#[test]
fn every_scan_profiles_its_stages_and_flow_sub_stages() {
    let tree = skeleton();
    let state = State::new();
    let (_, scan_id) = json_scan(tree.path(), &state, &["--threads", "2"]);
    let run = state.run(&scan_id);
    let p = profile_of(&run);
    let meta: Value =
        serde_json::from_slice(&std::fs::read(run.join("meta.json")).unwrap()).unwrap();
    assert_eq!(p.version, hunterkai_engine::profile::PROFILE_VERSION);
    assert_eq!(p.scan_id, scan_id);
    assert_eq!(p.engine_version, hunterkai_core::ENGINE_VERSION);
    assert_eq!(Some(p.pipeline_key.as_str()), meta["spec_hash"].as_str());
    assert_eq!(p.workers, 2);
    assert_eq!(p.work.analysed_files, 4);
    assert_eq!(p.work.modules, 4);
    assert!(p.work.candidates >= 2, "{:?}", p.work);

    // Every stage of the scan once, in the order it runs them.
    let want: Vec<&str> = ScanStage::ALL.iter().map(|s| s.name()).collect();
    assert_eq!(top_level(&p.stages), want);
    assert!(
        p.stages
            .iter()
            .all(|e| e.entries == 1 && e.kind == EntryKind::Stage)
    );
    let stage_wall: u64 = p.stages.iter().map(|e| e.wall_us).sum();
    assert!(
        stage_wall <= p.totals.wall_us,
        "{stage_wall} > {}",
        p.totals.wall_us
    );

    // Every flow sub-stage in run order; the binding stages ran once per round.
    assert!(p.flow.finished);
    let flow_want: Vec<&str> = FlowStage::ALL.iter().map(|s| s.name()).collect();
    assert_eq!(top_level(&p.flow.stages), flow_want);
    let counters = p.flow.counters.as_ref().expect("the flow's work counters");
    let entry = |name: &str| p.flow.stages.iter().find(|e| e.name == name);
    assert_eq!(
        entry("binding").map(|e| e.entries),
        Some(counters.binding_rounds)
    );
    assert!(counters.sink_firings >= 2, "{counters:?}");
    // Flows fired: the witness search ran with its parts, and the propagation as its step.
    for name in [
        format!("witness-search/{}", names::WITNESSES),
        format!(
            "witness-search/{}/{}",
            names::WITNESSES,
            names::WITNESS_SEARCHES
        ),
        format!(
            "witness-search/{}/{}",
            names::WITNESSES,
            names::WITNESS_CHOPS
        ),
        format!("propagation/{}", names::MASK_PROPAGATION),
        format!("summaries/{}", names::SUMMARY_COMPONENTS),
    ] {
        assert!(entry(&name).is_some(), "no {name} in {:#?}", p.flow.stages);
    }
    // The sub-stages run inside the scan's flow stage, on the same clock.
    let flow_stage = p.stages.iter().find(|e| e.name == "flow").unwrap();
    let flow_wall: u64 = p
        .flow
        .stages
        .iter()
        .filter(|e| e.depth == 0)
        .map(|e| e.wall_us)
        .sum();
    assert!(
        flow_wall <= flow_stage.wall_us,
        "{flow_wall} > {}",
        flow_stage.wall_us
    );
    assert!(p.profiler.flow_marks >= FlowStage::ALL.len() as u64);
    assert!(p.profiler.flow_self_us <= flow_stage.wall_us);

    // What the platform reports is said, and only that is filled in.
    let m = &p.measures;
    assert!(m.wall.measured);
    assert_eq!(p.totals.cpu_us.is_some(), m.cpu.measured);
    assert_eq!(p.totals.worker_cpu_us.is_some(), m.worker_cpu.measured);
    assert_eq!(p.totals.peak_rss_bytes.is_some(), m.memory.measured);
    assert_eq!(flow_stage.cpu_us.is_some(), m.cpu.measured);
    assert_eq!(flow_stage.raised_peak.is_some(), m.memory.measured);
    assert!(p.totals.workers_started >= 1);
    if m.worker_memory.measured {
        assert!(p.totals.workers_measured >= 1, "{:?}", p.totals);
        let max = p.totals.worker_peak_rss_bytes_max.unwrap();
        assert!(max > 0 && p.totals.worker_peak_rss_bytes_sum.unwrap() >= max);
    } else {
        assert_eq!(p.totals.workers_measured, 0);
        assert_eq!(p.totals.worker_peak_rss_bytes_sum, None);
    }
    if cfg!(target_os = "linux") {
        for measure in [&m.cpu, &m.worker_cpu, &m.memory, &m.worker_memory] {
            assert!(measure.measured, "{measure:?}");
        }
        let flow_entry = p.flow.stages.first().unwrap();
        assert!(flow_entry.cpu_us.is_some() && flow_entry.peak_rss_bytes.is_some());
        // Flow sub-stages start no process, so they read no worker CPU time.
        assert!(p.flow.stages.iter().all(|e| e.worker_cpu_us.is_none()));
    }
    if cfg!(windows) {
        for measure in [&m.cpu, &m.worker_cpu, &m.memory, &m.worker_memory] {
            assert!(
                !measure.measured && !measure.source.is_empty(),
                "{measure:?}"
            );
        }
    }
}

/// The run-state files that must not change from one scan of a tree to the next.
const DETERMINISTIC: [&str; 4] = [
    "findings.jsonl",
    "coverage.json",
    "graph.json",
    "inventory.json",
];

#[test]
fn the_profile_stays_out_of_every_deterministic_output() {
    for family in ["python", "js"] {
        let root = fixtures().join(family);
        let state = State::new();
        let (first_report, first) = json_scan(&root, &state, &[]);
        let (second_report, second) = json_scan(&root, &state, &["--threads", "1"]);
        let (a, b) = (state.run(&first), state.run(&second));
        for name in DETERMINISTIC {
            let x = std::fs::read(a.join(name)).unwrap();
            let y = std::fs::read(b.join(name)).unwrap();
            assert!(!x.is_empty(), "{family}: {name} is empty");
            assert!(
                x == y,
                "{family}: {name} differs between two scans of the fixtures"
            );
            let text = String::from_utf8_lossy(&x);
            for measured in ["wall_us", "cpu_us", "rss_bytes", PROFILE_FILE] {
                assert!(
                    !text.contains(measured),
                    "{family}: {name} holds {measured}"
                );
            }
        }
        // The reports hold no profile either: the JSON report's findings and ledger match.
        for report in [&first_report, &second_report] {
            let text = report.to_string();
            assert!(!text.contains("wall_us") && !text.contains(PROFILE_FILE));
        }
        assert_eq!(first_report["findings"], second_report["findings"]);
        assert_eq!(first_report["ledger"], second_report["ledger"]);
        // Each run has its own profile, of the same shape.
        let (pa, pb) = (profile_of(&a), profile_of(&b));
        assert_eq!(top_level(&pa.stages), top_level(&pb.stages));
        assert_eq!(top_level(&pa.flow.stages), top_level(&pb.flow.stages));
        assert_eq!(pa.flow.counters, pb.flow.counters);
        assert_eq!(pa.flow.capped, pb.flow.capped);
        assert_eq!(pb.workers, 1);
        let (findings, ledger) = stored(&a);
        assert!(!findings.is_empty());
        ledger.check_conservation().unwrap();
    }
}

#[test]
fn stored_values_profile_their_own_witness_searches() {
    // The stored cross-site scripting fixtures write request data and render it after a read:
    // the stored-values stage runs a write search, a propagation and a read search of its own.
    let root = fixtures().join("python").join("xss-stored");
    let state = State::new();
    let (_, scan_id) = json_scan(&root, &state, &[]);
    let p = profile_of(&state.run(&scan_id));
    let entry = |name: &str| p.flow.stages.iter().find(|e| e.name == name);
    let witnesses = entry(&format!("stored-values/{}", names::WITNESSES))
        .unwrap_or_else(|| panic!("no stored witness search in {:#?}", p.flow.stages));
    assert_eq!(witnesses.kind, EntryKind::Step);
    assert_eq!(witnesses.depth, 1);
    assert!(witnesses.entries >= 2, "{witnesses:?}");
    let propagation = entry(&format!("stored-values/{}", names::MASK_PROPAGATION)).unwrap();
    assert_eq!(propagation.entries, 1);
    // A nested step's time lies within its stage's.
    let stage = entry("stored-values").unwrap();
    assert!(witnesses.wall_us + propagation.wall_us <= stage.wall_us);
}
