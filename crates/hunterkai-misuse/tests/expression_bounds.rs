//! Work bounds of the workflow expression reading and of the nested-quantifier check: past
//! each bound the rule writes a capped row, and below it the same file is checked with none.

use hunterkai_core::FileKind;
use hunterkai_misuse::{CheckOptions, FileInput, MisuseReport, check_file_with};

fn check(path: &str, src: &str) -> MisuseReport {
    let kind = FileKind::from_path(path);
    let units = if kind.is_code() {
        hunterkai_parse::parse_file(kind, src.as_bytes(), 512).unwrap_or_default()
    } else {
        Vec::new()
    };
    check_file_with(
        &FileInput {
            path,
            kind,
            bytes: src.as_bytes(),
            units: &units,
        },
        &CheckOptions::default(),
    )
}

/// An issue workflow whose one step runs `script`.
fn workflow(script: &str) -> String {
    let mut out = String::from(
        "on:\n  issues:\n    types: [opened]\njobs:\n  triage:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n",
    );
    for line in script.lines() {
        out.push_str("          ");
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn injections(r: &MisuseReport) -> usize {
    r.findings
        .iter()
        .filter(|f| f.rule_id == "gha.script-injection")
        .count()
}

fn workflow_rows<'r>(r: &'r MisuseReport, text: &str) -> Vec<&'r str> {
    r.capped
        .iter()
        .filter(|c| c.stage == "workflow-rules" && c.bound.contains(text))
        .map(|c| c.bound.as_str())
        .collect()
}

/// `n` harmless expressions, then the issue title.
fn script_with_title_last(n: usize) -> String {
    let mut script = String::new();
    for _ in 0..n {
        script.push_str("echo \"${{ github.run_id }}\"\n");
    }
    script.push_str("echo \"${{ github.event.issue.title }}\"\n");
    script
}

#[test]
fn a_script_past_the_expression_bound_writes_a_capped_row() {
    let path = ".github/workflows/triage.yml";
    // 500 expressions are read; the title is the 501st and is left out, with a row.
    let r = check(path, &workflow(&script_with_title_last(500)));
    assert_eq!(injections(&r), 0, "{:?}", r.findings);
    assert_eq!(workflow_rows(&r, "expressions").len(), 1, "{:?}", r.capped);
    // Below the bound the title is reported and nothing is capped.
    let r = check(path, &workflow(&script_with_title_last(10)));
    assert_eq!(injections(&r), 1, "{:?}", r.findings);
    assert!(r.capped.is_empty(), "{:?}", r.capped);
}

#[test]
fn a_long_expression_writes_a_capped_row() {
    let path = ".github/workflows/triage.yml";
    // The title path is 7 tokens and each `|| a` adds 2: 2049 tokens in all.
    let long = format!(
        "echo \"${{{{ github.event.issue.title{} }}}}\"",
        " || a".repeat(1021)
    );
    let r = check(path, &workflow(&long));
    assert_eq!(injections(&r), 1, "{:?}", r.findings);
    assert_eq!(workflow_rows(&r, "tokens").len(), 1, "{:?}", r.capped);
    // 2047 tokens are read whole.
    let below = format!(
        "echo \"${{{{ github.event.issue.title{} }}}}\"",
        " || a".repeat(1020)
    );
    let r = check(path, &workflow(&below));
    assert_eq!(injections(&r), 1, "{:?}", r.findings);
    assert!(r.capped.is_empty(), "{:?}", r.capped);
}

#[test]
fn a_deeply_nested_expression_writes_a_capped_row() {
    let path = ".github/workflows/triage.yml";
    let nested = |depth: usize| {
        format!(
            "echo \"${{{{ {}github.event.issue.title{} }}}}\"",
            "(".repeat(depth),
            ")".repeat(depth)
        )
    };
    let r = check(path, &workflow(&nested(65)));
    assert_eq!(injections(&r), 1, "{:?}", r.findings);
    assert_eq!(workflow_rows(&r, "nested").len(), 1, "{:?}", r.capped);
    let r = check(path, &workflow(&nested(10)));
    assert_eq!(injections(&r), 1, "{:?}", r.findings);
    assert!(r.capped.is_empty(), "{:?}", r.capped);
}

#[test]
fn a_regex_too_long_to_analyse_writes_a_capped_row() {
    let path = "src/patterns.js";
    let long = format!("const TAG = /^(a+)+{}$/;\n", "b".repeat(5000));
    let r = check(path, &long);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert!(
        r.capped
            .iter()
            .any(|c| c.stage == "js.regex-redos" && c.bound.contains("too long")),
        "{:?}",
        r.capped
    );
    let short = format!("const TAG = /^(a+)+{}$/;\n", "b".repeat(50));
    let r = check(path, &short);
    assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
    assert!(r.capped.is_empty(), "{:?}", r.capped);
}
