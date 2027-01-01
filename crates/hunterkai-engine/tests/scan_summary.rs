//! The lines a one-shot scan writes on standard error: the totals, with the candidate count in
//! the singular when it is one, and what the report format does with findings in test,
//! fixture or example code.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{PY_VULNERABLE, State, Tree, scan};
use serde_json::Value;

/// One production flow, and the same flow in a unit test.
fn tree() -> Tree {
    let t = Tree::new();
    t.write("app/__init__.py", "")
        .write("app/views.py", PY_VULNERABLE)
        .write("tests/__init__.py", "")
        .write("tests/test_views.py", PY_VULNERABLE);
    t
}

/// The number before ` candidate` in the totals line, and the word after it.
fn candidates(err: &str) -> (u64, String) {
    let line = err
        .lines()
        .find(|l| l.contains("not yet judged"))
        .unwrap_or_else(|| panic!("no totals line in {err}"));
    let open = line.find('(').expect("an opening parenthesis");
    let mut words = line[open + 1..].split_whitespace();
    let n = words.next().unwrap().parse().unwrap();
    let word = words.next().unwrap().trim_end_matches(',').to_string();
    (n, word)
}

#[test]
fn a_single_candidate_is_counted_in_the_singular() {
    let t = Tree::new();
    t.write("app/views.py", PY_VULNERABLE);
    let state = State::new();
    let out = scan(t.path(), &state, &[]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert_eq!(candidates(&err), (1, "candidate".to_string()), "{err}");
    let t = Tree::new();
    t.write("app/views.py", PY_VULNERABLE)
        .write("app/admin.py", PY_VULNERABLE);
    let out = scan(t.path(), &state, &[]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(candidates(&err), (2, "candidates".to_string()), "{err}");
}

#[test]
fn the_test_scope_line_says_what_the_report_format_does() {
    let t = tree();
    let state = State::new();
    // JSON carries the test finding with its scope.
    let out = scan(t.path(), &state, &["--format", "json"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(
        err.contains(
            "1 of the findings is in test, fixture or example code: the report marks them scope \
             \"test\"; text, Markdown and SARIF reports leave them out unless --include-tests"
        ),
        "{err}"
    );
    assert!(!err.contains("not listed"), "{err}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let scopes: Vec<&Value> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| &f["scope"])
        .collect();
    assert!(scopes.iter().any(|s| *s == "test"), "{scopes:?}");
    // The other formats leave it out.
    for format in ["text", "md", "sarif"] {
        let out = scan(t.path(), &state, &["--format", format]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(
                "1 of the findings is in test, fixture or example code and is not listed; \
                 --include-tests lists them"
            ),
            "{format}: {err}"
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(!text.contains("tests/test_views.py"), "{format}: {text}");
    }
    // Listing them leaves nothing to say.
    let out = scan(t.path(), &state, &["--format", "sarif", "--include-tests"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("test, fixture or example code"), "{err}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("tests/test_views.py"), "{text}");
}
