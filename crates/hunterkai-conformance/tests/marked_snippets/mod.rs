//! Snippets that mark their sink calls: a line ending in `flows` must be the sink of a
//! candidate, a line ending in `clean` must not.

use std::collections::BTreeSet;

use hunterkai_conformance::pipeline;
use hunterkai_core::LangFamily;
use hunterkai_core::ledger::FileStatus;
use hunterkai_flow::FlowOptions;
use hunterkai_specs::{SpecSet, parse_pack};

/// Check every marked line of each snippet: (name, text), each after the lines `head`.
pub fn check(family: LangFamily, head: &str, cases: &[(&str, &str)]) {
    check_marks(&specs(), family, head, cases, true);
}

/// The same for snippets with code that the engine says it did not read.
#[allow(dead_code)] // Few of the test files that share this module have any.
pub fn check_partly_read(family: LangFamily, head: &str, cases: &[(&str, &str)]) {
    check_marks(&specs(), family, head, cases, false);
}

/// The same with the rows of one more pack.
#[allow(dead_code)] // Few of the test files that share this module need one.
pub fn check_with_rows(pack: &str, family: LangFamily, head: &str, cases: &[(&str, &str)]) {
    let mut packs = specs().packs().to_vec();
    packs.push(parse_pack("more-rows.yaml", pack).expect("the rows are read"));
    let specs = SpecSet::new(packs).expect("the rows are valid");
    check_marks(&specs, family, head, cases, true);
}

fn specs() -> SpecSet {
    SpecSet::builtin_with_test_pack().expect("the built-in spec packs load")
}

fn check_marks(
    specs: &SpecSet,
    family: LangFamily,
    head: &str,
    cases: &[(&str, &str)],
    is_read: bool,
) {
    let mut failures = Vec::new();
    for (name, body) in cases {
        let text = format!("{head}{body}");
        let scan = pipeline::with_analysis_stack(|| {
            pipeline::scan_snippet(family, &text, specs, &FlowOptions::default())
        })
        .expect("the analysis thread runs");
        assert_eq!(
            scan.status == FileStatus::Analysed,
            is_read,
            "{name}: {:?}: {text}",
            scan.status
        );
        let reported: BTreeSet<u32> = scan
            .flow
            .candidates
            .iter()
            .map(|c| c.sink.span.start_line)
            .collect();
        let mut marked = 0;
        for (i, line) in text.lines().enumerate() {
            let n = i as u32 + 1;
            let wanted = match line.rsplit(' ').next() {
                Some("flows") => true,
                Some("clean") => false,
                _ => continue,
            };
            marked += 1;
            if reported.contains(&n) != wanted {
                failures.push(format!("{name}, line {n}: `{}`", line.trim()));
            }
        }
        assert!(marked > 0, "{name} marks no line");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
