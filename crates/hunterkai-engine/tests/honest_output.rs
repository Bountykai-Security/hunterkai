//! Honest output through the binary: a scan without findings says what was analysed and never
//! that the code is secure; "Confirmed" never renders; a detected secret never appears raw in
//! any record, report or state file; repository text with control characters is escaped.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Client, State, Tree, json_scan, own_tier, scan, skeleton};
use serde_json::json;

#[test]
fn a_scan_without_findings_says_so_and_claims_nothing_more() {
    let t = Tree::new();
    t.write(
        "app/util.py",
        "def add(a, b):\n    return a + b\n\n\ndef greet(name):\n    return 'hello ' + name\n",
    )
    .write(
        "web/math.js",
        "export function double(x) {\n  return 2 * x;\n}\n",
    );
    let state = State::new();
    let out = scan(t.path(), &state, &[]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("No findings in 2 files. This does not mean the code is secure."),
        "{text}"
    );
    assert!(
        text.contains("This does not mean the code is secure."),
        "{text}"
    );
    let md = String::from_utf8(scan(t.path(), &state, &["--format", "md"]).stdout).unwrap();
    assert!(md.contains("This does not mean the code is secure."));
    let (json, _) = json_scan(t.path(), &state, &[]);
    assert!(json["findings"].as_array().unwrap().is_empty());
    let msg = json["summary"]["zero_finding_message"].as_str().unwrap();
    assert!(msg.ends_with("This does not mean the code is secure."));
    for output in [&text, &md] {
        assert!(!output.to_lowercase().contains("finds every bug"));
    }
}

#[test]
fn a_gate_does_not_pass_a_folder_without_source_files() {
    let tree = Tree::new();
    tree.write("main.go", "package main\n");
    let state = State::new();
    let status = |args: &[&str]| scan(tree.path(), &state, args).status.code();
    let out = scan(tree.path(), &state, &["--fail-on", "candidate"]);
    assert_eq!(out.status.code(), Some(3));
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(err.contains("--fail-on: nothing to check: "), "{err}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Is this the right folder?"), "{text}");
    // Without a gate there is nothing to pass, and one source file is something to check.
    assert_eq!(status(&[]), Some(0));
    assert_eq!(status(&["--fail-on", "none"]), Some(0));
    tree.write("app.py", "print('hello')\n");
    assert_eq!(status(&["--fail-on", "candidate"]), Some(0));
}

/// The report names `--show all` for what it leaves out, and the command that printed it takes it.
#[test]
fn show_all_lists_what_the_default_report_only_counts() {
    let tree = Tree::new();
    let functions: String = (0..8)
        .map(|i| format!("def load_{i}(url):\n    return requests.get(url, verify=False)\n\n\n"))
        .collect();
    tree.write(
        "app/client.py",
        &format!("import requests\n\n\n{functions}"),
    );
    let state = State::new();
    let entries = |args: &[&str]| {
        let out = scan(tree.path(), &state, args);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{args:?}: {err}");
        let text = String::from_utf8(out.stdout).unwrap();
        let listed = text.lines().filter(|l| l.starts_with("  HK-")).count();
        (listed, text)
    };
    let (listed, text) = entries(&[]);
    assert_eq!(listed, 5, "{text}");
    assert!(
        text.contains("  3 more not listed: 3 ")
            && text.contains(". --show all lists every finding."),
        "{text}"
    );
    let (listed, text) = entries(&["--show", "all"]);
    assert_eq!(listed, 8, "{text}");
    assert!(!text.contains("not listed"), "{text}");

    // SARIF takes the same lists.
    let results = |tiers: &str| {
        let args = ["--format", "sarif", "--sarif-include", tiers];
        let out = scan(tree.path(), &state, &args);
        assert!(out.status.success(), "{tiers}");
        let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        sarif["runs"][0]["results"].as_array().unwrap().len()
    };
    assert_eq!((results("all"), results("none")), (8, 0));
}

/// The first line a terminal shows after a scan is the last of the report.
#[test]
fn a_report_with_a_finding_ends_with_the_command_that_explains_it() {
    let tree = skeleton();
    let state = State::new();
    let out = scan(tree.path(), &state, &[]);
    let id = common::scan_id_of(&out);
    let text = String::from_utf8(out.stdout).unwrap();
    let last = text.trim_end().lines().last().unwrap();
    assert_eq!(
        last,
        format!("Next: hunterkai explain HK-0001 --scan {id}"),
        "{text}"
    );
    let md = String::from_utf8(scan(tree.path(), &state, &["--format", "md"]).stdout).unwrap();
    let last = md.trim_end().lines().last().unwrap();
    assert!(last.contains("`hunterkai explain hk1-"), "{last}");
}

#[test]
fn confirmed_never_renders_in_any_format_or_record() {
    let tree = skeleton();
    tree.write(
        "app/crypto.py",
        "import hashlib\n\n\ndef digest(data):\n    return hashlib.md5(data).hexdigest()\n",
    );
    let state = State::new();
    let all_tiers = "validated,validated-policy,misuse-present,candidate,agent-observed,plausible,assist,unresolved,suppressed";
    for format in ["text", "md", "json", "sarif"] {
        let out = scan(
            tree.path(),
            &state,
            &[
                "--format",
                format,
                "--show",
                all_tiers,
                "--sarif-include",
                all_tiers,
            ],
        );
        assert!(out.status.success());
        let body = String::from_utf8(out.stdout).unwrap();
        assert!(!body.contains("Confirmed"), "{format} printed Confirmed");
        assert!(
            !body.contains("\"confirmed\""),
            "{format} printed the confirmed tier"
        );
    }
    let (_, scan_id) = json_scan(tree.path(), &state, &[]);
    let run = state.run(&scan_id);
    let records = std::fs::read_to_string(run.join("findings.jsonl")).unwrap();
    assert!(!records.contains("\"confirmed\""));
    assert!(
        !records.contains("\"validated\""),
        "an offline scan validated a finding"
    );
}

#[test]
fn a_detected_secret_never_appears_raw() {
    // A fake key pair in the shape the secret rules detect (the documented example pair is
    // deliberately not reported). Assembled at run time so the source holds no key-shaped text.
    let key = format!("AK{}AUJU7VVF4W2XKZGSH", 'I');
    let secret = format!("Ny32HeuXRX63ab0LKUYg+dwOb30Ti2sHlFsZs{}YZ", 'Q');
    let (key, secret) = (key.as_str(), secret.as_str());
    let t = skeleton();
    t.write(
        "app/settings.py",
        &format!(
            "AWS_ACCESS_KEY_ID = \"{key}\"\nAWS_SECRET_ACCESS_KEY = \"{secret}\"\nDEBUG = False\n"
        ),
    );
    let state = State::new();
    let mut outputs = Vec::new();
    for format in ["text", "md", "json", "sarif"] {
        let out = scan(
            t.path(),
            &state,
            &[
                "--format",
                format,
                "--show",
                "misuse-present,candidate,plausible",
            ],
        );
        assert!(out.status.success());
        outputs.push(String::from_utf8(out.stdout).unwrap());
    }
    let (report, scan_id) = json_scan(t.path(), &state, &[]);
    let secrets: Vec<&serde_json::Value> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["class"] == "hardcoded-secret")
        .collect();
    assert!(!secrets.is_empty(), "the example key was not detected");
    for f in &secrets {
        assert_eq!(f["tier"], "misuse-present");
        assert!(f["secret"]["length"].as_u64().unwrap() > 0);
    }
    // The serve methods return records and text too.
    let mut c = Client::start();
    c.initialize(state.path());
    let listed = c.ok("findings", json!({"scan_id": scan_id, "limit": 1000}));
    outputs.push(listed.to_string());
    for f in listed["findings"].as_array().unwrap() {
        let e = c.ok("explain", json!({"scan_id": scan_id, "id": f["id"]}));
        outputs.push(e.to_string());
    }
    outputs.push(
        c.ok("coverage", json!({"scan_id": scan_id, "files": true}))
            .to_string(),
    );
    for output in &outputs {
        assert!(!output.contains(key), "the raw key leaked");
        assert!(!output.contains(secret), "the raw secret leaked");
    }
    // Nor does any state file of the run hold it.
    for entry in std::fs::read_dir(state.run(&scan_id)).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains(key) && !text.contains(secret));
    }
}

#[cfg(unix)]
#[test]
fn control_characters_in_paths_are_escaped_everywhere() {
    let t = Tree::new();
    t.write("web/\u{1b}[31mred\u{1b}[0m.js", common::JS_VULNERABLE);
    let state = State::new();
    for format in ["text", "md", "json", "sarif"] {
        let out = scan(t.path(), &state, &["--format", format]);
        assert!(out.status.success());
        assert!(
            !out.stdout.contains(&0x1b),
            "{format} carried a raw escape byte"
        );
        assert!(!out.stderr.contains(&0x1b));
    }
}

#[test]
fn bidi_and_markup_in_paths_are_escaped_in_text_and_markdown() {
    let t = Tree::new();
    t.write("web/[docs](readme) \u{202e}cod.js", common::JS_VULNERABLE);
    let state = State::new();
    for format in ["text", "md"] {
        let out = scan(t.path(), &state, &["--format", format]);
        assert!(out.status.success());
        let body = String::from_utf8(out.stdout).unwrap();
        assert!(
            !body.contains('\u{202e}'),
            "{format} carried a raw bidi control"
        );
    }
}

/// A value tested against a fixed set of constants is narrowed to them, so its flow is not listed.
/// The sentence on unevaluated checks must not name that check as one the engine does not evaluate.
#[test]
fn the_sentence_on_unevaluated_checks_does_not_name_an_allowlist_the_engine_evaluates() {
    let t = Tree::new();
    t.write(
        "app/unchecked.py",
        "import sqlite3\n\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n\
         @app.route('/items')\ndef items():\n    column = request.args.get('column')\n    \
         db = sqlite3.connect('shop.db')\n    \
         return str(db.execute('SELECT * FROM items ORDER BY ' + column).fetchall())\n",
    )
    .write(
        "app/allowlisted.py",
        "import sqlite3\n\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\
         COLUMNS = {'name', 'price'}\n\n\n\
         @app.route('/goods')\ndef goods():\n    column = request.args.get('column')\n    \
         if column not in COLUMNS:\n        return 'unknown column'\n    \
         db = sqlite3.connect('shop.db')\n    \
         return str(db.execute('SELECT * FROM goods ORDER BY ' + column).fetchall())\n",
    );
    let state = State::new();
    let (json, _) = json_scan(t.path(), &state, &[]);
    let findings = serde_json::to_string(&json["findings"]).unwrap();
    assert!(findings.contains("app/unchecked.py"), "{findings}");
    assert!(!findings.contains("app/allowlisted.py"), "{findings}");

    for format in ["text", "md"] {
        let out = scan(t.path(), &state, &["--format", format]);
        assert!(out.status.success());
        let report = String::from_utf8(out.stdout).unwrap();
        let sentence = report
            .lines()
            .find(|line| line.contains("does not yet evaluate most checks in your code"))
            .unwrap_or_else(|| panic!("no sentence on unevaluated checks: {report}"));
        assert!(sentence.contains("may already be protected"), "{sentence}");
        assert!(!sentence.contains("allowlist"), "{sentence}");
    }
}

/// What each report format says about the findings of a tree, and `explain` about one of them.
fn every_output(
    t: &Tree,
    state: &State,
    scan_id: &str,
    finding: &serde_json::Value,
) -> Vec<(String, String)> {
    let mut outputs: Vec<(String, String)> = Vec::new();
    for format in ["text", "md", "json", "sarif"] {
        let out = scan(
            t.path(),
            state,
            &[
                "--format",
                format,
                "--show",
                "candidate,plausible",
                "--sarif-include",
                "plausible",
            ],
        );
        assert!(out.status.success());
        outputs.push((format.to_string(), String::from_utf8(out.stdout).unwrap()));
    }
    let mut client = Client::start();
    client.initialize(state.path());
    let explained = client.ok("explain", json!({"scan_id": scan_id, "id": finding}));
    outputs.push((
        "explain".to_string(),
        explained["text"].as_str().unwrap().to_string(),
    ));
    outputs
}

/// Request data whose place in an argument list decides, whose quotes are doubled, or that comes
/// after an address from the settings and a slash is held for review, and every output says what
/// decides.
#[test]
fn a_finding_that_waits_on_the_place_of_a_value_says_so_in_every_output() {
    let t = Tree::new();
    t.write(
        "app/views.py",
        "import os\nimport sqlite3\nimport subprocess\n\nimport requests\n\
         from flask import Flask, request\n\n\
         app = Flask(__name__)\n\n\n\
         @app.route(\"/list\")\ndef listing():\n    args = [\"ls\"]\n    \
         args += request.args.getlist(\"name\")\n    \
         return subprocess.run(args, capture_output=True).stdout\n\n\n\
         @app.route(\"/find\")\ndef find():\n    \
         name = request.args[\"name\"].replace(\"'\", \"''\")\n    \
         db = sqlite3.connect(\"shop.db\")\n    \
         return str(db.execute(f\"SELECT * FROM goods WHERE name = '{name}'\").fetchall())\n\n\n\
         @app.route(\"/stock\")\ndef stock():\n    \
         url = os.environ[\"STOCK_URL\"] + \"/\" + request.args[\"item\"]\n    \
         return requests.get(url, timeout=5).json()\n",
    );
    let state = State::new();
    let (report, scan_id) = json_scan(t.path(), &state, &["--show", "candidate,plausible"]);
    for (class, decides) in [
        ("command-injection", "the value is the program to run"),
        (
            "sql-injection",
            "doubling the quotes does not protect the value in this database",
        ),
        (
            "ssrf",
            "the value before the slash is empty or only a scheme",
        ),
    ] {
        let held = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["class"] == class)
            .unwrap_or_else(|| panic!("no {class} finding: {report}"));
        assert_eq!(held["tier"], "plausible", "{held}");
        assert_eq!(held["blocking_cause"], "undecided-condition", "{held}");
        let condition = format!("the value does harm here only if {decides}");
        for (format, body) in every_output(&t, &state, &scan_id, &held["id"]) {
            assert!(body.contains(&condition), "{format}: {condition}\n{body}");
        }
    }
}

/// A request to a URL behind a check HunterKai cannot work out is held for review, and every
/// output names the check; that check does not hold the same request without one.
#[test]
fn a_finding_behind_an_undecided_check_is_held_and_every_output_names_the_check() {
    // A fake key in the shape the secret rules detect, assembled at run time.
    let key = format!("AK{}AUJU7VVF4W2XKZGSH", 'I');
    let t = Tree::new();
    t.write(
        "app/urls.py",
        "FEEDS = (\"https://one.example.net/\", \"https://two.example.net/\")\n\n\n\
         def is_known(target, key):\n    return target in FEEDS or target == key\n",
    )
    .write(
        "app/views.py",
        &format!(
            "import requests\nfrom flask import Flask, request\n\nfrom app.urls import is_known\n\n\
             app = Flask(__name__)\n\n\n\
             @app.route(\"/feed\")\ndef feed():\n    target = request.args[\"url\"]\n    \
             if not is_known(target, \"{key}\"):\n        return {{}}\n    \
             return requests.get(target).json()\n\n\n\
             @app.route(\"/any\")\ndef any_feed():\n    \
             return requests.get(request.args[\"url\"]).json()\n"
        ),
    );
    let state = State::new();
    let (report, scan_id) = json_scan(t.path(), &state, &["--show", "candidate,plausible"]);
    let requests: Vec<&serde_json::Value> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["class"] == "ssrf")
        .collect();
    let held: Vec<&&serde_json::Value> = requests
        .iter()
        .filter(|f| own_tier(f) == "plausible")
        .collect();
    assert_eq!((requests.len(), held.len()), (2, 1), "{report}");
    assert_eq!(held[0]["blocking_cause"], "undecided-condition");
    assert_eq!(held[0]["location"]["symbol"], "app.views.feed");

    let outputs = every_output(&t, &state, &scan_id, &held[0]["id"]);
    for (format, body) in &outputs {
        let plain = body.replace('\\', "");
        for part in [
            "it is reached only if the check is_known(target",
            "(app/views.py:12) lets a harmful value through",
        ] {
            assert!(plain.contains(part), "{format}: {part}\n{body}");
        }
        assert!(!body.contains(&key), "{format} shows the key");
    }
    assert!(
        outputs[0].1.contains("condition: it is reached only if"),
        "{}",
        outputs[0].1
    );
}

/// A finding that is weaker for another reason keeps that reason behind a check: a request in a
/// function no route is known for counts as remote input only by the name of the parameter.
#[test]
fn a_finding_that_is_already_weaker_keeps_its_cause_behind_a_check() {
    let t = Tree::new();
    t.write(
        "app/views.py",
        "from django.http import HttpRequest\nfrom django.shortcuts import redirect\n\n\
         from app.pages import PAGES\n\n\n\
         def leave(request: HttpRequest):\n    target = request.GET.get(\"next\")\n    \
         if target not in PAGES:\n        return None\n    return redirect(target)\n",
    );
    let (report, _) = json_scan(t.path(), &State::new(), &["--show", "candidate,plausible"]);
    let found: Vec<&serde_json::Value> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["class"] == "open-redirect")
        .collect();
    assert_eq!(found.len(), 1, "{report}");
    assert_eq!(found[0]["tier"], "plausible");
    assert_eq!(found[0]["blocking_cause"], "heuristic-source");
}

/// Redirects behind a check that stands alone in a file of its own, which has no other test, are
/// held like behind any other.
#[test]
fn a_check_in_a_file_of_its_own_holds_a_finding() {
    let t = Tree::new();
    t.write(
        "app/urls.py",
        "HOSTS = {\"one.example.net\"}\n\n\ndef is_known(host):\n    return host in HOSTS\n",
    )
    .write(
        "app/views.py",
        "from urllib.parse import urlparse\n\nfrom flask import Flask, abort, redirect, request\n\n\
         from app.urls import is_known\n\napp = Flask(__name__)\n\n\n\
         @app.route(\"/go\")\ndef go():\n    target = request.args[\"next\"]\n    \
         if not is_known(urlparse(target).hostname):\n        abort(400)\n    \
         return redirect(target)\n",
    )
    .write(
        "web/urls.js",
        "const HOSTS = new Set(['one.example.net']);\n\n\
         export function isKnown(url) {\n  return HOSTS.has(new URL(url).hostname);\n}\n",
    )
    .write(
        "web/server.js",
        "import express from 'express';\nimport { isKnown } from './urls.js';\n\n\
         const app = express();\n\napp.get('/go', (req, res) => {\n  \
         const target = String(req.query.next);\n  \
         if (!isKnown(target)) return res.status(400).end();\n  res.redirect(target);\n});\n",
    );
    let (report, _) = json_scan(t.path(), &State::new(), &["--show", "candidate,plausible"]);
    let mut held: Vec<(&str, &str)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["class"] == "open-redirect")
        .map(|f| {
            (
                f["location"]["path"].as_str().unwrap_or_default(),
                f["blocking_cause"].as_str().unwrap_or_default(),
            )
        })
        .collect();
    held.sort_unstable();
    assert_eq!(
        held,
        [
            ("app/views.py", "undecided-condition"),
            ("web/server.js", "undecided-condition"),
        ],
        "{report}"
    );
}

/// The sentence about a check never shows what stands in its longer strings: a signing key there
/// is no token of a known shape, and no rule reports it.
#[test]
fn a_key_in_a_check_is_shown_in_no_output() {
    // A made-up key, put together at run time.
    let key = "one made-up signing key ".repeat(2);
    let t = Tree::new();
    t.write(
        "app/views.py",
        &format!(
            "import hashlib\nimport hmac\n\nfrom flask import Flask, abort, redirect, request\n\n\
             app = Flask(__name__)\n\n\n\
             @app.route(\"/go\")\ndef go():\n    target = request.args[\"next\"]\n    \
             signed = hmac.compare_digest(\n        \
             hmac.new(b\"{key}\", target.encode(), \"sha256\").hexdigest(), \
             request.args[\"sig\"]\n    )\n    \
             if not signed:\n        abort(403)\n    return redirect(target)\n"
        ),
    );
    let state = State::new();
    for format in ["text", "md", "json", "sarif"] {
        let out = scan(
            t.path(),
            &state,
            &[
                "--format",
                format,
                "--show",
                "candidate,plausible",
                "--sarif-include",
                "plausible",
            ],
        );
        assert!(out.status.success());
        let body = String::from_utf8(out.stdout).unwrap();
        let plain = body.replace('\\', "");
        assert!(
            plain.contains("only if the check hmac.compare_digest("),
            "{format}\n{body}"
        );
        assert!(!body.contains("made-up"), "{format} shows the key\n{body}");
    }
}
