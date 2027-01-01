//! Character filters in comprehensions, end to end through the binary: what an alphabet of
//! letters and digits clears, what it never clears, and the filters whose alphabet the
//! language does not fix where the comprehension is written.
//!
//! One synthetic Flask application holds every case, each in a file of its own, and one scan
//! reports them all.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, finding_rows, json_scan};

/// The head every case file starts with.
const HEAD: &str = r#"import os
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)
BASE = "/srv/app/files"
"#;

/// The cases: a file name under `filters/`, its view, and the class it must or must not be
/// reported for.
const CASES: &[(&str, &str, &str, bool)] = &[
    // A program name of letters and digits still chooses what runs.
    (
        "program_listed.py",
        r#"
@app.route("/version")
def version():
    tools = [t for t in request.args.getlist("tool") if t.isalnum()]
    subprocess.run([tools[0], "--version"], check=True)
    return "ok"
"#,
        "command-injection",
        true,
    ),
    (
        "program_exec.py",
        r#"
@app.route("/exec")
def run_tool():
    tools = [t for t in request.args.getlist("tool") if t.isalnum()]
    os.execlp(tools[0], tools[0], "--version")
"#,
        "command-injection",
        true,
    ),
    (
        "whole_command.py",
        r#"
@app.route("/command")
def command():
    line = "".join(c for c in request.args.get("cmd", "") if c.isalnum())
    os.system(line)
    return "ok"
"#,
        "command-injection",
        true,
    ),
    (
        "command_word.py",
        r#"
@app.route("/shell")
def shell():
    tool = "".join(c for c in request.args.get("tool", "") if c.isalnum())
    return subprocess.check_output(f"{tool} --version", shell=True)
"#,
        "command-injection",
        true,
    ),
    // Unquoted, a word is a column or a keyword: `owner = owner` holds on every row.
    (
        "owner_unquoted.py",
        r#"
@app.route("/items")
def items():
    owner = "".join(c for c in request.args.get("owner", "") if c.isalnum())
    conn = sqlite3.connect("app.db")
    return str(conn.execute(f"SELECT id, title FROM items WHERE owner = {owner}").fetchall())
"#,
        "sql-injection",
        true,
    ),
    // Inside quotes, it cannot end them.
    (
        "owner_quoted.py",
        r#"
@app.route("/items")
def items():
    owner = "".join(c for c in request.args.get("owner", "") if c.isalnum())
    conn = sqlite3.connect("app.db")
    return str(conn.execute(f"SELECT id, title FROM items WHERE owner = '{owner}'").fetchall())
"#,
        "sql-injection",
        false,
    ),
    // A slice or one character of a word is a word too.
    (
        "label_slice_quoted.py",
        r#"
@app.route("/labels")
def labels():
    table = "label_" + "".join(c for c in request.args.get("label", "") if c.isalnum())[:24]
    conn = sqlite3.connect("app.db")
    return str(conn.execute(f'SELECT count(*) FROM "{table}"').fetchone())
"#,
        "sql-injection",
        false,
    ),
    (
        "label_initial_quoted.py",
        r#"
@app.route("/initials")
def initials():
    label = "".join(c for c in request.args.get("label", "") if c.isalnum())
    conn = sqlite3.connect("app.db")
    return str(conn.execute(f"SELECT id FROM notes WHERE initial = '{label[0]}'").fetchall())
"#,
        "sql-injection",
        false,
    ),
    (
        "label_slice_unquoted.py",
        r#"
@app.route("/labels")
def labels():
    label = "".join(c for c in request.args.get("label", "") if c.isalnum())
    conn = sqlite3.connect("app.db")
    return str(conn.execute(f"SELECT id FROM notes ORDER BY {label[:24]}").fetchall())
"#,
        "sql-injection",
        true,
    ),
    (
        "bell_helper.py",
        r#"
def bell_name(label):
    return "bell_" + "".join(sign for sign in label.strip() if sign.isalnum())


def hang(belfry, bell):
    belfry.execute(f'CREATE TABLE "{bell}" (strokes INTEGER)')


@app.route("/bells", methods=["POST"])
def bells():
    hang(sqlite3.connect("app.db"), bell_name(request.form["tower"]))
    return "ok"
"#,
        "sql-injection",
        false,
    ),
    (
        "bell_helper_spaces.py",
        r#"
def bell_name(label):
    return "bell_" + "".join(sign for sign in label.strip() if not sign.isspace())


def hang(belfry, bell):
    belfry.execute(f'CREATE TABLE "{bell}" (strokes INTEGER)')


@app.route("/bells", methods=["POST"])
def bells():
    hang(sqlite3.connect("app.db"), bell_name(request.form["tower"]))
    return "ok"
"#,
        "sql-injection",
        true,
    ),
    // Strings the comprehension's own comparison writes, or a module-level constant, count.
    (
        "listed_literal.py",
        r#"
@app.route("/upload", methods=["POST"])
def upload():
    raw = request.args.get("name", "")
    name = "".join(c for c in raw if c.isalnum() or c in ["-", "_", "."])
    return open(os.path.join(BASE, name)).read()
"#,
        "path-traversal",
        false,
    ),
    (
        "listed_module_tuple.py",
        r#"
ALLOWED = ("-", "_", ".")


@app.route("/upload", methods=["POST"])
def upload():
    raw = request.args.get("name", "")
    name = "".join(c for c in raw if c.isalnum() or c in ALLOWED)
    return open(os.path.join(BASE, name)).read()
"#,
        "path-traversal",
        false,
    ),
    // A list the condition builds and grows before the test.
    (
        "grown_list.py",
        r#"
@app.route("/grown")
def grown():
    raw = request.args.get("name", "")
    name = "".join(c for c in raw if (ok := ["a", "b"]).append("/") is None and c in ok)
    return open(os.path.join(BASE, name)).read()
"#,
        "path-traversal",
        true,
    ),
    // A name a later condition rebinds: every test but the first reads the new tuple.
    (
        "walrus_rebind.py",
        r#"
@app.route("/rebind")
def rebind():
    raw = request.args.get("name", "")
    allowed = ("a", "b")
    name = "".join(c for c in raw if c in allowed if (allowed := ("a", "/", ".")))
    return open(os.path.join(BASE, name)).read()
"#,
        "path-traversal",
        true,
    ),
    // A generator tests its conditions when it is consumed, after the name was rebound.
    (
        "lazy_generator.py",
        r#"
@app.route("/lazy")
def lazy():
    raw = request.args.get("name", "")
    allowed = ("a", "b")
    chars = (c for c in raw if c in allowed)
    allowed = ("a", "/", ".")
    name = "".join(chars)
    return open(os.path.join(BASE, name)).read()
"#,
        "path-traversal",
        true,
    ),
    // A closure the condition calls rebinds the name before the test.
    (
        "closure_rebind.py",
        r#"
@app.route("/closure")
def closure():
    raw = request.args.get("name", "")
    allowed = ("a", "b")

    def widen():
        nonlocal allowed
        allowed = ("a", "/", ".")
        return True

    name = "".join([c for c in raw if widen() and c in allowed])
    return open(os.path.join(BASE, name)).read()
"#,
        "path-traversal",
        true,
    ),
];

#[test]
fn letters_and_digits_clear_only_what_they_rule_out_where_the_language_fixes_them() {
    let tree = Tree::new();
    for (file, view, _, _) in CASES {
        tree.write(&format!("filters/{file}"), &format!("{HEAD}{view}"));
    }
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = finding_rows(&report);
    let mut wrong = Vec::new();
    for (file, _, class, reported) in CASES {
        let path = format!("filters/{file}");
        let found = rows.iter().any(|(c, p, _, _)| c == class && *p == path);
        if found != *reported {
            wrong.push(format!(
                "{path}: {class} {}",
                if *reported { "missing" } else { "reported" }
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}\nfindings: {rows:#?}");
}
