//! Golden tests: every `tests/golden/<case>.<ext>` is parsed, lowered and dumped with
//! `hunterkai_ir::display::dump`; the dump must equal `tests/golden/<case>.ir`.
//!
//! Run with `HUNTERKAI_BLESS=1` to write the expected files after a deliberate change, then review
//! every changed `.ir` file by hand: a golden that encodes a bug is worse than none.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use hunterkai_core::FileKind;
use hunterkai_ir::binary;

const SOURCE_EXTENSIONS: &[&str] = &["js", "jsx", "mjs", "cjs", "ts", "tsx", "vue", "svelte"];

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
}

fn cases() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(golden_dir())
        .expect("tests/golden exists")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| SOURCE_EXTENSIONS.contains(&e))
        })
        .collect();
    out.sort();
    out
}

/// Lower one file the way the engine does and dump it.
fn lower_and_dump(path: &Path) -> String {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .expect("UTF-8 file name")
        .to_string();
    let raw = std::fs::read(path).expect("readable case");
    // Checkouts may convert line endings; goldens are written for LF.
    let source = hunterkai_core::hash::lf_normalize(&raw).into_owned();
    let units =
        hunterkai_parse::parse_file(FileKind::from_path(&name), &source, 512).expect("parses");
    let module = hunterkai_javascript::lower(&units, &source, &name);
    assert!(binary::decode(&binary::encode(&module)).as_ref() == Ok(&module));
    hunterkai_ir::display::dump(&module)
}

fn diff(expected: &str, got: &str) -> String {
    let e: Vec<&str> = expected.lines().collect();
    let g: Vec<&str> = got.lines().collect();
    let mut out = String::new();
    let first = e
        .iter()
        .zip(&g)
        .position(|(a, b)| a != b)
        .unwrap_or(e.len().min(g.len()));
    let from = first.saturating_sub(3);
    let _ = writeln!(out, "  first difference at line {}:", first + 1);
    for i in from..(first + 8).min(e.len().max(g.len())) {
        let a = e.get(i).copied().unwrap_or("<end>");
        let b = g.get(i).copied().unwrap_or("<end>");
        if a == b {
            let _ = writeln!(out, "    {a}");
        } else {
            let _ = writeln!(out, "  - {a}");
            let _ = writeln!(out, "  + {b}");
        }
    }
    out
}

#[test]
fn golden_cases_match() {
    let bless = std::env::var("HUNTERKAI_BLESS").is_ok_and(|v| v == "1");
    let cases = cases();
    assert!(
        cases.len() >= 50,
        "expected at least 50 golden cases, found {}",
        cases.len()
    );
    let mut failures = String::new();
    for case in &cases {
        let got = lower_and_dump(case);
        let expected_path = case.with_extension("ir");
        if bless {
            std::fs::write(&expected_path, &got).expect("write golden");
            continue;
        }
        let expected = match std::fs::read_to_string(&expected_path) {
            Ok(s) => s.replace("\r\n", "\n"),
            Err(_) => {
                let _ = writeln!(
                    failures,
                    "{}: no .ir file (run with HUNTERKAI_BLESS=1)",
                    case.display()
                );
                continue;
            }
        };
        if expected != got {
            let _ = writeln!(failures, "{}: dump differs", case.display());
            failures.push_str(&diff(&expected, &got));
        }
    }
    assert!(failures.is_empty(), "golden mismatches:\n{failures}");
}

#[test]
fn every_golden_has_a_source() {
    for entry in std::fs::read_dir(golden_dir()).expect("tests/golden exists") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("ir") {
            continue;
        }
        let has_source = SOURCE_EXTENSIONS
            .iter()
            .any(|ext| path.with_extension(ext).exists());
        assert!(has_source, "{} has no source file", path.display());
    }
}

#[test]
fn lowering_is_deterministic() {
    for case in cases() {
        assert_eq!(
            lower_and_dump(&case),
            lower_and_dump(&case),
            "{}",
            case.display()
        );
    }
}
