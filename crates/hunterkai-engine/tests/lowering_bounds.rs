//! The limits of the lowering, end to end through the binary: code past one leaves its file
//! analysed, the limit is a `capped` ledger row that counts the places, and the findings are
//! those of the same code within the limit. A limit past which results may be missing has a row
//! without the `coarser:` prefix.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, file_status, finding_rows, json_scan};
use serde_json::Value;

/// The work of the ledger's `capped` layer row `name`, if there is such a row.
fn capped(report: &Value, name: &str) -> Option<u64> {
    let layers = report["ledger"]["layers"].as_array().unwrap();
    let row = layers.iter().find(|l| l["name"] == name)?;
    assert_eq!(row["state"], "capped", "{row}");
    row["work"].as_u64()
}

/// A view whose file name keeps the characters that pass a condition of `parts` parts, beside a
/// flow the condition has nothing to do with.
fn view(parts: usize) -> String {
    let passed: Vec<String> = (0..parts)
        .map(|i| format!("c == \"{}\"", (b'a' + (i % 26) as u8) as char))
        .collect();
    format!(
        "import os\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n\
         @app.get(\"/list\")\ndef listing():\n    \
         name = \"\".join(c for c in request.args[\"name\"] if {})\n    \
         os.system(\"ls \" + request.args[\"folder\"])\n    return name\n",
        passed.join(" or ")
    )
}

#[test]
fn a_condition_with_too_many_parts_is_a_row_and_changes_no_finding() {
    let scan = |parts: usize| {
        let tree = Tree::new();
        tree.write("app.py", &view(parts));
        json_scan(tree.path(), &State::new(), &[]).0
    };
    let (within, past) = (scan(32), scan(33));
    for report in [&within, &past] {
        assert_eq!(file_status(report, "app.py")["status"], "analysed");
        assert!(capped(report, "coarser:lowering:check-depth").is_none());
    }
    assert_eq!(capped(&within, "coarser:lowering:check-leaves"), None);
    assert_eq!(capped(&past, "coarser:lowering:check-leaves"), Some(1));
    assert_eq!(
        finding_rows(&within).len(),
        1,
        "{:?}",
        finding_rows(&within)
    );
    assert_eq!(finding_rows(&within), finding_rows(&past));
}

#[test]
fn a_limit_past_which_results_may_be_missing_has_a_plain_row() {
    let run = |depth: usize| {
        let ty = format!("{}Session{}", "Readonly<".repeat(depth), ">".repeat(depth));
        format!("export function run(db: {ty}) {{\n  return db;\n}}\n")
    };
    let row = |depth: usize| {
        let tree = Tree::new();
        tree.write("one.ts", &run(depth));
        tree.write("two.ts", &run(depth));
        let (report, _) = json_scan(tree.path(), &State::new(), &[]);
        assert_eq!(file_status(&report, "one.ts")["status"], "analysed");
        assert!(capped(&report, "coarser:lowering:type-annotation").is_none());
        capped(&report, "lowering:type-annotation")
    };
    assert_eq!(row(33), Some(2));
    assert_eq!(row(32), None);
}
