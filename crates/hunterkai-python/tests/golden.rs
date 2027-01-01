//! Golden tests: every `tests/golden/<case>.py` is lowered and its `hunterkai_ir::display::dump` is
//! compared with `tests/golden/<case>.ir`.
//!
//! Run with `HUNTERKAI_BLESS=1` to write the expected files after a deliberate change, then review
//! the diff by hand: a golden that encodes a bug is worse than none.
//!
//! A first line `# path: pkg/mod.py` sets the repository path the case is lowered as (module
//! name and relative imports); otherwise the path is `<case>.py`.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
}

fn case_path(case: &str, src: &[u8]) -> String {
    let first = src.split(|&b| b == b'\n').next().unwrap_or_default();
    let first = String::from_utf8_lossy(first);
    match first.trim_end().strip_prefix("# path: ") {
        Some(p) => p.trim().to_owned(),
        None => format!("{case}.py"),
    }
}

fn first_difference(expected: &str, actual: &str) -> String {
    for (i, (e, a)) in expected.lines().zip(actual.lines()).enumerate() {
        if e != a {
            return format!("line {}:\n  expected: {e}\n  actual:   {a}", i + 1);
        }
    }
    format!(
        "line counts differ: expected {}, actual {}",
        expected.lines().count(),
        actual.lines().count()
    )
}

#[test]
fn golden_cases() {
    let dir = golden_dir();
    let mut cases: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("golden directory")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "py"))
        .collect();
    cases.sort();
    let bless = std::env::var("HUNTERKAI_BLESS").is_ok_and(|v| v == "1");
    let mut failures = Vec::new();
    for py in &cases {
        let case = py
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("case name")
            .to_owned();
        let src = fs::read(py).expect("read case");
        let module = common::lower(&src, &case_path(&case, &src));
        let actual = hunterkai_ir::display::dump(&module);
        let ir = py.with_extension("ir");
        if bless {
            fs::write(&ir, &actual).expect("write golden");
            continue;
        }
        match fs::read_to_string(&ir) {
            Ok(expected) => {
                let expected = expected.replace("\r\n", "\n");
                if expected != actual {
                    failures.push(format!("{case}: {}", first_difference(&expected, &actual)));
                }
            }
            Err(_) => failures.push(format!("{case}: missing {}", ir.display())),
        }
    }
    assert!(
        failures.is_empty(),
        "{} golden case(s) differ (run with HUNTERKAI_BLESS=1 to update, then review):\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert!(
        cases.len() >= 45,
        "expected at least 45 golden cases, found {}",
        cases.len()
    );
}
