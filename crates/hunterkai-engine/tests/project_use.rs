//! A misuse finding that means something only through a use in another file is decided over the
//! whole scan: it is reported when some file shows the use, or when a source file was not read.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, json_scan};

const ENTRY: &str = "const express = require(\"express\");\n\
                     const cookieParser = require(\"cookie-parser\");\n\
                     const app = express();\n\
                     app.use(cookieParser(\"plum9\"));\n\
                     module.exports = app;\n";

/// Does a scan of the entry module and one more file report the cookie signing secret?
fn reported(other: &str, text: &str) -> bool {
    let tree = Tree::new();
    tree.write("src/app.js", ENTRY).write(other, text);
    let (report, _) = json_scan(tree.path(), &State::new(), &[]);
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "js.cookie-signing-secret")
}

#[test]
fn a_cookie_secret_is_reported_only_where_signed_cookies_are_used() {
    assert!(reported(
        "src/cart.js",
        "exports.cartOf = (req) => req.signedCookies.cart;\n"
    ));
    assert!(!reported(
        "src/cart.js",
        "exports.cartOf = (req) => req.cookies.cart;\n"
    ));
}

#[test]
fn a_source_file_that_is_too_large_keeps_the_finding() {
    let filler = "// A line that only makes this file long.\n".repeat(70_000);
    assert!(reported("src/cart.js", &filler));
    // One that is not source does not.
    assert!(!reported("docs/cart.txt", &filler));
}

const BADGES: &str = "import hashlib\n\n\n\
                      def digest_of(text):\n    \
                          return hashlib.md5(text.encode()).hexdigest()\n\n\n\
                      def forget(files, label):\n    \
                          files.delete(\"badges/\" + digest_of(label))\n";

/// Does a scan of a module that names files by a weak digest, and of one more file, report the
/// digest?
fn digest_reported(other: &str, text: &str) -> bool {
    let tree = Tree::new();
    tree.write("app/badges.py", BADGES).write(other, text);
    let (report, _) = json_scan(tree.path(), &State::new(), &[]);
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "py.weak-hash")
}

#[test]
fn a_returned_digest_is_reported_only_where_another_file_names_the_function() {
    assert!(!digest_reported("app/pages.py", "TITLE = \"Badges\"\n"));
    for (other, text) in [
        ("app/pages.py", "from .badges import digest_of\n"),
        // Code no parser could read in full, a template and a configuration file.
        ("app/pages.py", "def show(:\n    return digest_of(\n"),
        (
            "app/templates/page.html",
            "<img src=\"/{{ digest_of(page) }}.png\">\n",
        ),
        ("config/jobs.yaml", "run: app.badges.digest_of\n"),
    ] {
        assert!(digest_reported(other, text), "{other}: {text}");
    }
}

#[test]
fn a_test_that_calls_the_function_does_not_report_its_digest() {
    assert!(!digest_reported(
        "tests/test_badges.py",
        "from app.badges import digest_of\n\n\ndef test_digest():\n    assert digest_of(\"a\")\n"
    ));
}
