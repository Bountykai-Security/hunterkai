//! Constants and strings that grow with every line: a file of about a kilobyte can describe a
//! text no memory holds, or have the engine copy one constant again and again. A scan must finish
//! within a small, fixed amount of memory in every process, report the flows, and say in the
//! ledger what it did not take apart or copy. What it did not copy changes no finding.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fmt::Write as _;
use std::path::Path;

use common::{PY_VULNERABLE, State, Tree, file_status, finding_rows, json_scan};
use hunterkai_engine::profile::{PROFILE_FILE, ScanProfile};
use serde_json::Value;

/// Far below what the samples would take without a bound, far above what they take with one.
const MOST_MEMORY: u64 = 500 << 20;

/// Where the platform reports it, the memory of a scan's process and of its workers is below
/// [`MOST_MEMORY`].
fn assert_little_memory(state: &State, scan_id: &str) {
    let profile = std::fs::read(state.run(scan_id).join(PROFILE_FILE)).unwrap();
    let profile: ScanProfile = serde_json::from_slice(&profile).unwrap();
    let totals = &profile.totals;
    let peaks = [totals.peak_rss_bytes, totals.worker_peak_rss_bytes_max];
    if cfg!(target_os = "linux") {
        assert!(peaks.iter().all(Option::is_some), "{totals:?}");
    }
    for peak in peaks.into_iter().flatten() {
        assert!(peak < MOST_MEMORY, "{peak} bytes at the peak: {totals:?}");
    }
}

/// The work of the ledger's `capped` layer row `name`, if there is such a row.
fn capped(report: &Value, name: &str) -> Option<u64> {
    let layers = report["ledger"]["layers"].as_array().unwrap();
    let row = layers.iter().find(|l| l["name"] == name)?;
    assert_eq!(row["state"], "capped", "{row}");
    row["work"].as_u64()
}

#[test]
fn strings_doubled_line_after_line_are_scanned_in_little_memory() {
    let case =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/hostile/doubled_strings");
    let state = State::new();
    let (report, scan_id) = json_scan(&case, &state, &["--threads", "1"]);

    let findings = finding_rows(&report);
    for path in ["banner_view.py", "label_route.js", "label_view.py"] {
        assert!(
            findings
                .iter()
                .any(|(class, file, ..)| class == "command-injection" && file == path),
            "{path}: {findings:?}"
        );
        assert_eq!(file_status(&report, path)["status"], "analysed", "{path}");
    }
    // The strings not taken apart whole, and the constant whose text is not copied whole.
    assert_eq!(capped(&report, "coarser:sinks:max_text_parts"), Some(2));
    assert!(capped(&report, "coarser:lowering:string-parts").is_some());
    assert_little_memory(&state, &scan_id);
}

/// `s0 = first`, then `s1` to `s<n>`, each twice the one before it, so that `s<n>` holds `first`
/// two to the power of `n` times.
fn doubled(first: &str, n: usize) -> String {
    let mut out = format!("s0 = '{first}'\n");
    for i in 1..=n {
        let _ = writeln!(out, "s{i} = s{0} + s{0}", i - 1);
    }
    out
}

#[test]
fn constants_tested_for_membership_are_copied_in_little_memory() {
    // 64 long constants, and a hundred short lines that each test a value against them.
    let mut python = String::from("# Names are long here, and there are many of them.\n");
    python.push_str(&doubled("a", 16));
    let _ = writeln!(python, "names = ({})", ["s16"; 64].join(", "));
    python.push_str("def pick(x):\n");
    python.push_str(&"    x if x in names else 0\n".repeat(100));
    let mut javascript = format!("const k = '{}';\n", "a".repeat(60_000));
    let _ = writeln!(javascript, "const names = [{}];", ["k"; 64].join(", "));
    javascript.push_str("function pick(x) {\n");
    javascript.push_str(&"  names.includes(x) ? x : 0;\n".repeat(100));
    javascript.push_str("}\n");
    let tree = Tree::new();
    tree.write("names.py", &python)
        .write("names.js", &javascript)
        .write("views.py", PY_VULNERABLE);

    let state = State::new();
    let (report, scan_id) = json_scan(tree.path(), &state, &["--threads", "1"]);
    assert_little_memory(&state, &scan_id);
    assert!(capped(&report, "coarser:lowering:membership-test").is_some());
    let findings = finding_rows(&report);
    assert!(
        findings
            .iter()
            .any(|(class, path, ..)| class == "sql-injection" && path == "views.py"),
        "{findings:?}"
    );
}

#[test]
fn an_object_spread_into_itself_is_scanned_in_little_memory() {
    // Four literals, each spreading the one before it seventy times: the last one has 24 million
    // ways to the one field it writes.
    let spread = |name: &str| format!("{{ {} }}", format!("...{name}, ").repeat(70));
    let code = format!(
        "const mongoose = require('mongoose');\nconst app = require('express')();\n\
         const Note = mongoose.model('Note', new mongoose.Schema({{ body: String }}));\n\
         app.post('/notes', async (req, res) => {{\n  const a = {{ body: req.body.body }};\n  \
         const b = {};\n  const c = {};\n  const d = {};\n  await Note.create({});\n  \
         res.end();\n}});\n\
         app.get('/notes', async (req, res) => {{\n  const notes = await Note.find();\n  \
         res.send(notes.map((n) => n.body).join(''));\n}});\n",
        spread("a"),
        spread("b"),
        spread("c"),
        spread("d"),
    );
    let tree = Tree::new();
    tree.write("notes.js", &code);
    let state = State::new();
    let (report, scan_id) = json_scan(tree.path(), &state, &["--threads", "1"]);
    assert_little_memory(&state, &scan_id);
    let stored = (
        "xss-stored".into(),
        "notes.js".into(),
        14,
        "plausible".into(),
    );
    assert_eq!(finding_rows(&report), [stored]);
}

/// Findings as (class, line, tier), sorted.
type Rows = Vec<(String, u64, String)>;

/// The findings of a scan of one file, their lines counted from the end of `before`, its ledger
/// row, and how many places the lowering did not copy a text at.
fn found(path: &str, before: &str, code: &str) -> (Rows, Value, Option<u64>) {
    let tree = Tree::new();
    tree.write(path, &format!("{before}{code}"));
    let (report, _) = json_scan(tree.path(), &State::new(), &[]);
    let first = before.lines().count() as u64;
    let mut rows: Rows = finding_rows(&report)
        .into_iter()
        .map(|(class, _, line, tier)| (class, line - first, tier))
        .collect();
    rows.sort();
    let refused = capped(&report, "coarser:lowering:string-parts");
    (rows, file_status(&report, path), refused)
}

/// `code` after `before`, which copies more text than a module may, has the findings it has
/// alone, and only the places in `before` are counted.
fn assert_unchanged(path: &str, before: &str, code: &str, expected: &Rows) {
    let (rows, status, refused) = found(path, "", code);
    assert_eq!(&rows, expected);
    assert_eq!(status["status"], "analysed", "{status}");
    assert_eq!(refused, None);
    let (_, _, alone) = found(path, before, "");
    assert!(alone.is_some());
    let (rows, status, refused) = found(path, before, code);
    assert_eq!(&rows, expected);
    assert_eq!(status["status"], "analysed", "{status}");
    assert_eq!(refused, alone);
}

#[test]
fn a_python_module_that_copies_all_it_may_keeps_the_findings_after_it() {
    let code = "import sqlite3\n\
                from flask import request\n\
                cur = sqlite3.connect('app.db').cursor()\n\
                def by_name():\n    \
                    name = request.args.get('name')\n    \
                    query = \"SELECT id FROM items WHERE name = '%s'\"\n    \
                    cur.execute(query % name)\n\
                def by_state():\n    \
                    query = \"SELECT id FROM items WHERE state = '\"\n    \
                    query += request.args.get('state')\n    \
                    cur.execute(query)\n";
    let candidate = |line: u64| ("sql-injection".to_string(), line, "candidate".to_string());
    let expected = vec![candidate(7), candidate(11)];
    // A page built from more lines than a module may copy, and long constants added up.
    let line = "    s += '<li><a href=\"/help\">a line of a page</a></li>'\n";
    let page = format!(
        "def page():\n    s = ''\n{}    return s\n",
        line.repeat(3000)
    );
    let sums = doubled("a", 15) + &"s15 + s15\n".repeat(20);
    assert_unchanged("views.py", &page, code, &expected);
    assert_unchanged("views.py", &sums, code, &expected);
}

#[test]
fn a_javascript_module_that_copies_all_it_may_keeps_the_findings_after_it() {
    let code = "const { exec } = require('child_process');\n\
                const app = require('express')();\n\
                app.get('/a', (req) => {\n  \
                  const command = 'ping -c 1 ';\n  \
                  exec(command + req.query.host);\n\
                });\n\
                app.get('/b', (req) => {\n  \
                  fetch('https://api.example.com/items/' + req.query.id);\n\
                });\n";
    let expected = vec![("command-injection".into(), 5, "candidate".into())];
    let before = format!("const k = '{}';\nlet x;\n", "a".repeat(60_000));
    let before = before + &"x = k + 'b';\n".repeat(800);
    assert_unchanged("app.js", &before, code, &expected);
}

#[test]
fn text_that_is_not_copied_keeps_its_finding_listed() {
    // Each file builds one query from request data and a text that holds its first part 4,096
    // times: twice that is more than one string copies, and the parts of a template take more
    // than so short a module may copy.
    let strings = "coarser:lowering:string-parts";
    let templates = "lowering:template-parts";
    let shapes = [
        ("SELECT id ", "cur.execute(s12 + s12 + name)", strings),
        ("SELECT id ", "cur.execute(f'{s12}{s12}{name}')", strings),
        (
            "SELECT id ",
            "s12 += s12; s12 += name; cur.execute(s12)",
            strings,
        ),
        (
            "SELECT id ",
            "cur.execute(s12.join([name, name, name]))",
            strings,
        ),
        ("id = %s ", "cur.execute(s12 % name)", templates),
        (
            "id = %(name)s ",
            "cur.execute(s12 % {'name': name})",
            templates,
        ),
        ("id = {} ", "cur.execute(s12.format(name))", templates),
        (
            "id = {name} ",
            "cur.execute(s12.format(name=name))",
            templates,
        ),
        // On a cursor of unknown type, only text built in place counts as a query.
        ("id = %s ", "other.execute(s12 % name)", templates),
        ("id = {} ", "other.execute(s12.format(name))", templates),
    ];
    let tree = Tree::new();
    for (i, (first, line, _)) in shapes.iter().enumerate() {
        let body: String = doubled(first, 12)
            .lines()
            .map(|l| format!("    {l}\n"))
            .collect();
        tree.write(
            &format!("query{i}.py"),
            &format!(
                "import sqlite3\nfrom flask import request\n\
                 cur = sqlite3.connect('app.db').cursor()\n\
                 def view(other):\n    name = request.args.get('name')\n{body}    {line}\n"
            ),
        );
    }
    let (report, _) = json_scan(tree.path(), &State::new(), &[]);
    let findings = finding_rows(&report);
    for (i, (_, line, _)) in shapes.iter().enumerate() {
        let path = format!("query{i}.py");
        let tier = if line.starts_with("other") {
            "plausible"
        } else {
            "candidate"
        };
        let expected = ("sql-injection".into(), path.clone(), 19, tier.into());
        assert!(findings.contains(&expected), "{line}: {findings:?}");
        assert_eq!(file_status(&report, &path)["status"], "analysed", "{line}");
    }
    assert_eq!(findings.len(), shapes.len(), "{findings:?}");
    for row in [strings, templates] {
        let files = shapes.iter().filter(|s| s.2 == row).count() as u64;
        assert!(capped(&report, row) >= Some(files), "{row}");
    }
}
