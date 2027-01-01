//! Cases scanned together rather than one by one, as a scan of a directory of examples or of a
//! monorepo sees them: one case's controls must not hide another case's review pointers, and a
//! fixed twin stays silent next to its vulnerable partner.

use std::collections::BTreeSet;

use hunterkai_conformance::fixtures::Corpus;
use hunterkai_conformance::{fixture_root, pipeline};
use hunterkai_core::ClaimType;
use hunterkai_flow::FlowOptions;
use hunterkai_specs::SpecSet;

#[test]
fn csrf_pointers_hold_when_every_case_of_the_class_is_scanned_at_once() {
    let corpus = Corpus::load(&fixture_root()).expect("expected.yaml loads");
    let specs = SpecSet::builtin().expect("the built-in spec packs load");
    for family in ["js", "python"] {
        let dir = format!("{family}/csrf");
        let root = fixture_root().join(family).join("csrf");
        let scan = pipeline::with_analysis_stack(|| {
            pipeline::scan_directory(&root, &specs, &FlowOptions::default())
        })
        .expect("analysis thread")
        .expect("the directory scans");
        let reported: BTreeSet<(String, u32)> = scan
            .flow
            .assists
            .iter()
            .map(|p| {
                (
                    format!("{dir}/{}", p.location.path),
                    p.location.span.start_line,
                )
            })
            .collect();
        let expected: BTreeSet<(String, u32)> = corpus
            .expectations
            .files
            .iter()
            .filter(|(path, _)| path.starts_with(&format!("{dir}/")))
            .flat_map(|(path, file)| {
                file.findings
                    .iter()
                    .filter(|f| f.claim == ClaimType::Fact && !f.expected_miss)
                    .map(move |f| (path.clone(), f.sink.line))
            })
            .collect();
        assert!(!expected.is_empty(), "{dir}: no pointer is expected");
        assert_eq!(reported, expected, "{dir} scanned as one directory");
    }
}
