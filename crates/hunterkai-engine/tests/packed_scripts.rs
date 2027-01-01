//! Packed scripts. Their code stays unread, and their rows say so, but a key of a known format in
//! one opens the same service as anywhere else, so it is reported.
//!
//! The key is made up, and assembled at run time, so this file holds no token that a secret
//! scanner would report.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, file_status, finding_rows, json_scan};

#[test]
fn a_packed_script_is_searched_for_keys_of_known_formats() {
    let key = ["sk", "live", "FEDCBAfedcba9876543210"].join("_");
    // Code that would have findings if somebody read it, and a password with no known format.
    let code = "function a(b){return eval(b)}".repeat(90);
    let script = |key: &str| {
        format!("{code}var k=\"{key}\",password=\"Winter-Lamp-0123456789\";a(location.hash);\n")
    };
    let tree = Tree::new();
    tree.write("static/till.3f9c1b7e.js", &script(&key))
        .write("static/till.min.js", &script(&key))
        .write("static/shop.js", &script("none"));
    let (report, _) = json_scan(tree.path(), &State::new(), &[]);
    let of = |path: &str| ("hardcoded-secret".to_string(), path.to_string(), 1);
    let rows = finding_rows(&report).into_iter();
    let rows: Vec<_> = rows
        .map(|(class, path, line, _)| (class, path, line))
        .collect();
    assert_eq!(
        rows,
        [of("static/till.3f9c1b7e.js"), of("static/till.min.js")]
    );
    for path in [
        "static/till.3f9c1b7e.js",
        "static/till.min.js",
        "static/shop.js",
    ] {
        let row = file_status(&report, path);
        assert_eq!(row["status"], "skipped", "{row}");
        assert_eq!(row["rule"], "minified", "{row}");
    }
    assert!(!report.to_string().contains(&key));
}
