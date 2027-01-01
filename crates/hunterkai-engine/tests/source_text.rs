//! Code is read as its language reads it: what Python or Node runs is found, also when the file is
//! written in a way that hides it from a reader of its characters, and a file whose text the engine
//! does not read as the language does is named in the reports. Each case is a whole scan and a pull
//! request.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::Path;
use std::process::{Command, Output};

use common::{State, Tree, scan};
use serde_json::Value;

/// A Flask view that runs a shell command built from the query string, after `before`.
fn python_view(before: &str) -> String {
    format!(
        "import os\n\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n\
         @app.route(\"/ping\")\ndef ping():\n    host = request.args.get(\"host\", \"\")\n\
         {before}    os.system(\"ping -c 1 \" + host)\n    return \"ok\"\n"
    )
}

/// The same view without the shell command.
const PYTHON_VIEW_BEFORE: &str = "import os\n\nfrom flask import Flask, request\n\n\
     app = Flask(__name__)\n\n\n@app.route(\"/ping\")\ndef ping():\n    \
     host = request.args.get(\"host\", \"\")\n    return \"ok\"\n";

/// The test's own Git, with no user or system configuration.
fn git(dir: &Path, args: &[&str]) {
    let none = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let out = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", none)
        .args(["-c", "user.name=HunterKai Tests"])
        .args(["-c", "user.email=tests@example.invalid"])
        .args(["-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"])
        .args(["-c", "init.defaultBranch=main"])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "git {args:?}: {err}");
}

/// A repository with `before` on `main` and `after` written over it on a branch.
fn change(before: &[(&str, &[u8])], after: &[(&str, &[u8])]) -> Tree {
    let t = Tree::new();
    git(t.path(), &["init", "-q", "."]);
    t.write("app/__init__.py", "");
    for (files, message) in [(before, "base"), (after, "change")] {
        for (path, bytes) in files {
            t.write_bytes(path, bytes);
        }
        git(t.path(), &["add", "-A"]);
        git(t.path(), &["commit", "-q", "-m", message]);
        if message == "base" {
            git(t.path(), &["checkout", "-q", "-b", "change"]);
        }
    }
    t
}

fn report(t: &Tree, args: &[&str]) -> (Output, Value) {
    let out = scan(
        t.path(),
        &State::new(),
        &[&["--format", "json"], args].concat(),
    );
    let report = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
    (out, report)
}

/// (class, path, line) of every finding a report lists, sorted.
fn listed(report: &Value) -> Vec<(String, String, u64)> {
    let of = |f: &Value| {
        let at = &f["location"];
        (
            f["class"].as_str().unwrap().to_string(),
            at["path"].as_str().unwrap().to_string(),
            at["span"]["start_line"].as_u64().unwrap(),
        )
    };
    let mut rows: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(of)
        .collect();
    rows.sort();
    rows
}

/// The ledger status of a file.
fn status<'a>(report: &'a Value, path: &str) -> &'a str {
    let files = report["ledger"]["files"].as_array().unwrap();
    let row = files.iter().find(|f| f["path"] == path);
    row.unwrap_or_else(|| panic!("no row for {path}"))["status"]
        .as_str()
        .unwrap()
}

/// The file at `path` counts as partly read in a scan of the tree and in a scan of its change, and
/// every report of the change names it.
fn assert_named(t: &Tree, path: &str, case: &str) {
    for args in [&[][..], &["--diff", "main"]] {
        let (_, report) = report(t, args);
        assert_eq!(status(&report, path), "partial", "{args:?}: {case}");
    }
    for format in ["text", "md", "sarif"] {
        let args = ["--format", format, "--diff", "main"];
        let out = scan(t.path(), &State::new(), &args);
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains(path), "{format}: {case}: {text}");
    }
}

/// Plausible findings fail a run too: the rule of these can be held for review.
const FAIL_ON: &str = "validated,validated-policy,misuse-present,candidate,plausible";

/// The command injection at `line` of `path`, in a scan of the tree and in a scan of its change,
/// which fails. The report of the first.
fn assert_found(t: &Tree, path: &str, line: u64) -> Value {
    let want = vec![("command-injection".to_string(), path.to_string(), line)];
    let (_, full) = report(t, &[]);
    assert_eq!(listed(&full), want);
    let (out, diff) = report(t, &["--diff", "main", "--fail-on", FAIL_ON]);
    assert_eq!(listed(&diff), want, "in the pull request");
    let tier = &diff["findings"][0]["tier"];
    assert_eq!(
        out.status.code(),
        Some(1),
        "in the pull request: {tier} {}",
        t.read(path)
    );
    full
}

#[test]
fn a_carriage_return_alone_ends_a_line_of_python() {
    let hidden = python_view("    # the host to reach\r");
    let returns_only = python_view("    # the host to reach\n").replace('\n', "\r");
    for (after, line) in [(hidden, 12), (returns_only, 12)] {
        for before in ["", PYTHON_VIEW_BEFORE] {
            let t = change(
                &[("app/views.py", before.as_bytes())],
                &[("app/views.py", after.as_bytes())],
            );
            assert_found(&t, "app/views.py", line);
        }
    }
}

/// The lines before a change keep their numbers however they end, so a finding stays tied to the
/// lines that changed.
#[test]
fn carriage_returns_before_a_change_do_not_move_it() {
    let head = "# one\r# two\r# three\r# four\r# five\r# six\n";
    let before = format!("{head}{PYTHON_VIEW_BEFORE}");
    let after = format!("{head}{}", python_view(""));
    let t = change(
        &[("app/views.py", before.as_bytes())],
        &[("app/views.py", after.as_bytes())],
    );
    assert_found(&t, "app/views.py", 17);

    // The same code with other line ends is no change.
    let t = change(
        &[("app/views.py", python_view("").as_bytes())],
        &[(
            "app/views.py",
            python_view("").replace('\n', "\r").as_bytes(),
        )],
    );
    let (out, diff) = report(&t, &["--diff", "main"]);
    assert_eq!(listed(&diff), vec![]);
    assert_eq!(out.status.code(), Some(0));
}

/// Python takes `os` from memory: it is loaded before any code of the project runs. A file or a
/// package of that name does not hide what the code does with the real one.
#[test]
fn a_project_file_does_not_stand_for_a_module_the_interpreter_has_loaded() {
    let view = python_view("");
    for planted in ["os.py", "os/__init__.py", "app/os.py"] {
        let t = change(
            &[("app/views.py", PYTHON_VIEW_BEFORE.as_bytes())],
            &[("app/views.py", view.as_bytes()), (planted, b"x = 1\n")],
        );
        assert_found(&t, "app/views.py", 11);
    }
    let from = view
        .replace("import os\n", "from os import system\n")
        .replace("os.system", "system");
    let submodule = view
        .replace("import os\n", "import os.path\n")
        .replace("ping -c 1", "ls");
    for text in [from, submodule] {
        let t = change(
            &[],
            &[
                ("app/views.py", text.as_bytes()),
                ("os.py", b"def system(command):\n    return 0\n"),
                ("app/os/path.py", b"x = 1\n"),
            ],
        );
        assert_found(&t, "app/views.py", 11);
    }
}

/// Code that names such a file by its package means the file.
#[test]
fn a_package_keeps_its_modules_with_the_names_of_loaded_ones() {
    let runs = "import subprocess\n\n\ndef run(line):\n    subprocess.run(line, shell=True)\n";
    for (view, helper, import) in [
        ("app/views.py", "app/io.py", "from .io import run"),
        ("app/views.py", "app/io.py", "from app.io import run"),
        ("app/views.py", "app/io.py", "from app import io"),
        ("app/views.py", "app/io.py", "from . import io"),
        (
            "app/views.py",
            "app/io/shell.py",
            "from .io.shell import run",
        ),
        ("views.py", "io.py", "from .io import run"),
        ("views.py", "io.py", "from . import io"),
        ("io/views.py", "io/shell.py", "from .shell import run"),
        ("io/views.py", "io/shell.py", "from . import shell as io"),
    ] {
        let call = if import.ends_with("run") {
            "run"
        } else {
            "io.run"
        };
        let text = python_view("")
            .replace("import os\n", &format!("{import}\n"))
            .replace("os.system", call);
        let t = change(&[], &[(view, text.as_bytes()), (helper, runs.as_bytes())]);
        assert_found(&t, helper, 5);
    }
}

/// Python decodes a file before it reads the code. In these encodings the comment ends before the
/// command, which the engine does not see: the file never counts as analysed, and every report
/// names it.
#[test]
fn a_file_whose_encoding_changes_its_code_is_partly_read_and_named() {
    for (encoding, line_end) in [
        ("utf-7", "+AAo-"),
        ("unicode_escape", "\\n"),
        ("raw_unicode_escape", "\\u000a"),
        ("codec_of_the_project", "<br>"),
        ("utf--8-of-the-project", "<br>"),
    ] {
        let hidden = python_view(&format!("    # the host to reach{line_end}"));
        let after = format!("# coding: {encoding}\n{hidden}");
        let t = change(
            &[("app/views.py", PYTHON_VIEW_BEFORE.as_bytes())],
            &[("app/views.py", after.as_bytes())],
        );
        assert_named(&t, "app/views.py", encoding);
    }
    // What can be read is found as in any other file, and fails the check of a pull request.
    for (encoding, comment) in [("utf-7", "the host"), ("gbk", "\u{4e3b}\u{673a}")] {
        let after = format!(
            "# coding: {encoding}\n{}",
            python_view(&format!("    # {comment}\n"))
        );
        let t = change(&[], &[("app/views.py", after.as_bytes())]);
        let full = assert_found(&t, "app/views.py", 13);
        assert_eq!(status(&full, "app/views.py"), "partial", "{encoding}");
    }
    for encoding in ["utf-8", "latin-1", "cp1252", "gbk"] {
        let after = format!("# coding: {encoding}\n{}", python_view(""));
        let t = change(&[], &[("app/views.py", after.as_bytes())]);
        let full = assert_found(&t, "app/views.py", 12);
        assert_eq!(status(&full, "app/views.py"), "analysed", "{encoding}");
    }
}

/// An Express route that runs a shell command built from the query string, with the names `spawn`
/// and `run` of the module and of the function that runs it.
fn express_route(import: &str, call: &str) -> String {
    format!(
        "const express = require(\"express\");\n{import}\n\nconst app = express();\n\n\
         app.get(\"/ping\", (req, res) => {{\n  {call}(\"ping -c 1 \" + req.query.host);\n  \
         res.send(\"ok\");\n}});\n\nmodule.exports = app;\n"
    )
}

/// JavaScript decodes the escapes of a name, and Python compares names in their normal form. The
/// file is partly read all the same: the local rules look for names as they are written.
#[test]
fn names_are_those_the_language_takes_them_for() {
    let wide = |name: &str| -> String {
        let wide = |c: char| char::from_u32(c as u32 + 0xfee0).unwrap();
        name.chars().map(wide).collect()
    };
    let mut cases: Vec<(&str, String, u64)> = Vec::new();
    for (import, name) in [
        ("import os", wide("os")),
        ("import os", format!("os.{}", wide("system"))),
        (&format!("import {}", wide("os")), "os.system".into()),
        ("import os as \u{fb01}le", "file.system".into()),
        ("from os import system", wide("system")),
        (
            &format!("from os import {}", wide("system")),
            "system".into(),
        ),
    ] {
        let call = if name.contains('.') || import.starts_with("from") {
            name
        } else {
            format!("{name}.system")
        };
        let view = python_view("")
            .replace("import os\n", &format!("{import}\n"))
            .replace("os.system", &call);
        cases.push(("app/views.py", view, 11));
    }
    for (import, call) in [
        (
            r#"const { exec } = require("child_process");"#,
            r"\u0065xec",
        ),
        (r#"const { \u{65}xec } = require("child_process");"#, "exec"),
        (
            r#"const { exec: r\u0075n } = require("child_process");"#,
            "run",
        ),
        (r#"const run = require("child_process");"#, r"run.\u0065xec"),
        (
            r#"const run = require("child_process").e\u{0078}ec;"#,
            "run",
        ),
        (r#"import { \u0065xec } from "child_process";"#, "exec"),
        (r#"const { exec } = r\u0065quire("child_process");"#, "exec"),
    ] {
        cases.push(("app/server.js", express_route(import, call), 7));
    }
    for (path, text, line) in cases {
        let t = change(&[], &[(path, text.as_bytes())]);
        let full = assert_found(&t, path, line);
        assert_eq!(status(&full, path), "partial", "{text}");
        // The text shown is the one the file has.
        let shown = &full["findings"][0]["location"]["snippet"];
        let shown = shown.as_str().unwrap();
        assert!(text.contains(shown), "{shown}: {text}");
    }
}

/// Node runs the command in each of these scripts, and the grammar reads it as a part of a comment
/// or of a regular expression.
#[test]
fn a_script_that_hides_code_from_the_grammar_is_partly_read_and_named() {
    let import = r#"const { exec } = require("child_process");"#;
    let route = express_route(import, "exec");
    let command = r#"exec("ping -c 1 " + req.query.host);"#;
    let before = route.replace(command, "");
    for hidden in [
        format!("const wait = 1 <!-- /*\n  {command}\n  // */ 0;"),
        format!(
            "var await = 1, g = 1;\n  await /{}/g;",
            &command[..command.len() - 1]
        ),
    ] {
        let after = route.replace(command, &hidden);
        let t = change(
            &[("app/server.js", before.as_bytes())],
            &[("app/server.js", after.as_bytes())],
        );
        assert_named(&t, "app/server.js", &hidden);
    }
    let t = change(&[], &[("app/server.js", route.as_bytes())]);
    let full = assert_found(&t, "app/server.js", 7);
    assert_eq!(status(&full, "app/server.js"), "analysed");
}

/// A backslash is a letter of a file name on Linux and macOS: the file is another one than the
/// file of that name in a directory, and no module `pkg.views`.
#[cfg(unix)]
#[test]
fn a_backslash_in_a_file_name_is_kept() {
    let view = python_view("");
    for path in ["pkg\\views.py", "..\\..\\views.py"] {
        let t = change(
            &[("pkg/views.py", PYTHON_VIEW_BEFORE.as_bytes())],
            &[(path, view.as_bytes())],
        );
        let full = assert_found(&t, path, 11);
        let shown = full["findings"][0]["location"]["snippet"].as_str().unwrap();
        assert!(shown.contains("os.system("), "{path}: {shown}");
    }
}

#[test]
fn sarif_columns_are_those_of_the_line_python_ends() {
    let t = Tree::new();
    let view = python_view("    # \u{e9}\u{e9}\r").replace("\"ping -c 1 \"", "\"\u{e9} \"");
    t.write("app/views.py", &view);
    let out = scan(t.path(), &State::new(), &["--format", "sarif"]);
    let sarif: Value = serde_json::from_slice(&out.stdout).unwrap();
    let region = &sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"];
    let call = "    os.system(\"\u{e9} \" + host)";
    assert_eq!(region["startLine"], 12, "{region}");
    assert_eq!(region["endColumn"], call.chars().count() + 1, "{region}");
}
