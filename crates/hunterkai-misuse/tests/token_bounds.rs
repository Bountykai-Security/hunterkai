//! The work bounds of the token contexts: past one, a decoded token stays misuse present and the
//! rule writes a capped row; a twin just inside it is decided and writes none. And a file made to
//! keep the analysis busy is done long before its worker would be given up.

use std::fmt::Write as _;
use std::time::Duration;

use hunterkai_core::FileKind;
use hunterkai_misuse::{CheckOptions, FileInput, MisuseReport, check_file_with};

#[path = "../../hunterkai-core/tests/support/work.rs"]
mod work;

const RULE: &str = "js.jwt-decode-without-verify";
const PYTHON_RULE: &str = "py.jwt-verify-disabled";

/// Most work for one file here: half of the time a worker gets, for a build that is not
/// optimised.
const MOST_WORK: Duration = Duration::from_secs(30);

fn check(src: &str) -> MisuseReport {
    check_as("src/tokens.js", src)
}

/// The report about a file made to take long, which may take [`MOST_WORK`].
fn check_in_time(path: &str, src: &str) -> MisuseReport {
    work::within(MOST_WORK, || check_as(path, src))
}

fn check_as(path: &str, src: &str) -> MisuseReport {
    let kind = FileKind::from_path(path);
    let units = hunterkai_parse::parse_file(kind, src.as_bytes(), 512).expect("parses");
    assert!(units.iter().all(|u| !u.is_partial()));
    let input = FileInput {
        path,
        kind,
        bytes: src.as_bytes(),
        units: &units,
    };
    check_file_with(&input, &CheckOptions::default())
}

/// How many decoding calls of `src` are misuse present, and does their rule write a row?
fn listed(src: &str) -> (usize, bool) {
    let report = check(src);
    let found = report
        .findings
        .iter()
        .filter(|f| f.rule_id == RULE && f.blocking_cause.is_none());
    for c in &report.capped {
        assert!(
            c.stage == RULE && c.bound.contains("value-use check"),
            "{c:?}"
        );
    }
    (found.count(), !report.capped.is_empty())
}

const DECIDED: (usize, bool) = (0, false);
const BOUNDED: (usize, bool) = (1, true);

#[test]
fn a_token_read_in_many_places() {
    let src = |n: usize| {
        let mut s = String::from(
            "const jwt = require(\"jsonwebtoken\");\nfunction read(token, out) {\n  const claims = jwt.decode(token);\n  jwt.verify(token, key);\n",
        );
        for i in 0..n {
            let _ = writeln!(s, "  out.field{i} = claims.field{i};");
        }
        s.push_str("}\n");
        s
    };
    assert_eq!(listed(&src(60)), DECIDED);
    assert_eq!(listed(&src(70)), BOUNDED);
}

#[test]
fn a_long_chain_of_locals() {
    let src = |n: usize| {
        let mut s = String::from(
            "const jwt = require(\"jsonwebtoken\");\nfunction read(token) {\n  const part0 = jwt.decode(token);\n  jwt.verify(token, key);\n",
        );
        for i in 1..=n {
            let _ = writeln!(s, "  const part{i} = part{};", i - 1);
        }
        let _ = writeln!(s, "  return part{n};\n}}");
        s
    };
    assert_eq!(listed(&src(3)), DECIDED);
    assert_eq!(listed(&src(12)), BOUNDED);
}

#[test]
fn a_file_full_of_tokens_is_checked_in_time() {
    let mut src = String::from("const jwt = require(\"jsonwebtoken\");\n");
    for i in 0..2000 {
        let _ = writeln!(
            src,
            "function read{i}(token) {{ const claims = jwt.decode(token); jwt.verify(token, keys[claims.iss]); return claims.sub; }}"
        );
    }
    let report = check_in_time("src/tokens.js", &src);
    let found = report.findings.iter().filter(|f| f.rule_id == RULE);
    let capped = report.capped.iter().any(|c| c.stage == RULE);
    assert!(found.count() == 0 || capped);

    // One function that decodes and verifies all of them.
    let mut src = String::from("const jwt = require(\"jsonwebtoken\");\nfunction read(tokens) {\n");
    for i in 0..2000 {
        let _ = writeln!(
            src,
            "  const claims{i} = jwt.decode(tokens.t{i}); jwt.verify(tokens.t{i}, key); use(claims{i});"
        );
    }
    src.push_str("}\n");
    let report = check_in_time("src/tokens.js", &src);
    let capped = report.capped.iter().any(|c| c.stage == RULE);
    assert!(capped, "the work of one file is bounded");
}

/// A file with `line` 1500 times in one function, and a certificate check turned off after it.
fn repeated(path: &str, line: &str) -> String {
    let (start, end) = if path.ends_with(".py") {
        (
            "import jwt\nimport requests\n\ndef read(token, use):\n",
            "\nrequests.get(ADDRESS, verify=False)\n",
        )
    } else {
        (
            "const jwt = require(\"jsonwebtoken\");\nconst https = require(\"https\");\nfunction read(token, use) {\n",
            "}\nhttps.get(ADDRESS, { rejectUnauthorized: false });\n",
        )
    };
    let lines: String = (0..1500)
        .map(|i| line.replace('#', &i.to_string()))
        .collect();
    format!("{start}{lines}{end}")
}

#[test]
fn one_token_decoded_and_verified_again_and_again_is_checked_in_time() {
    for (path, rule, line) in [
        // Every verification is one of the token asked about.
        (
            "src/tokens.js",
            RULE,
            "  const c# = jwt.decode(token); jwt.verify(token, KEY); use(c#.sub);\n",
        ),
        (
            "src/tokens.js",
            RULE,
            "  const c# = jwt.decode(token); jwt.verify(token, KEY, seen); use(c#.sub);\n",
        ),
        // Each in a `try`, and all of them in a branch of their own.
        (
            "src/tokens.js",
            RULE,
            "  const c# = jwt.decode(token); try { jwt.verify(token, KEY); } catch (e) { console.warn(e); } use(c#.sub);\n",
        ),
        (
            "src/tokens.js",
            RULE,
            "  const c# = jwt.decode(token); if (use) { jwt.verify(token, KEY); } use(c#.sub);\n",
        ),
        // Another token each time, under the same name.
        (
            "src/tokens.js",
            RULE,
            "  const c# = jwt.decode(token); token = next#(token); jwt.verify(token, KEY); use(c#.sub);\n",
        ),
        (
            "src/tokens.py",
            PYTHON_RULE,
            "    c# = jwt.decode(token, options={\"verify_signature\": False})\n    jwt.decode(token, KEY, algorithms=[\"HS256\"])\n    use(c#[\"sub\"])\n",
        ),
        (
            "src/tokens.py",
            PYTHON_RULE,
            "    c# = jwt.decode(token, options={\"verify_signature\": False})\n    try:\n        jwt.decode(token, KEY, algorithms=[\"HS256\"])\n    except ValueError as e:\n        print(e)\n    use(c#[\"sub\"])\n",
        ),
    ] {
        let src = repeated(path, line);
        let report = check_in_time(path, &src);
        assert!(report.capped.iter().any(|c| c.stage == rule), "{line}");
        // The other findings of the file are there.
        let mut others = report.findings.iter();
        assert!(
            others.any(|f| f.rule_id.ends_with(".tls-verify-disabled")),
            "{line}"
        );
    }
}

#[test]
fn one_token_among_many_verifications_is_decided() {
    // The same shapes, short enough to be read in full.
    let src = |n: usize| {
        let mut s =
            String::from("const jwt = require(\"jsonwebtoken\");\nfunction read(token, use) {\n");
        for i in 0..n {
            let _ = writeln!(
                s,
                "  const c{i} = jwt.decode(token); jwt.verify(token, KEY); use(c{i}.sub);"
            );
        }
        s.push_str("}\n");
        s
    };
    assert_eq!(listed(&src(100)), DECIDED);
}

#[test]
fn a_session_filled_in_many_places_is_checked_in_time() {
    let repeat = |line: &str| -> String {
        let lines = (0..1500).map(|i| line.replace('#', &i.to_string()));
        lines.collect()
    };
    let decoded = "  member#(id) { return jwt.decode(this.session.idToken).sub; }\n";
    for (before, line, after) in [
        (
            "class Desk {\n",
            "  open#(id) { this.session = this.session || this.sessions.get(id); }\n",
            "}\n",
        ),
        (
            "class Desk {\n",
            "  constructor(id) { this.key = id; }\n  open#(id) { this.session = null; }\n",
            "}\n",
        ),
        // Each in a class of its own, except the first ones.
        (
            "class Desk {\n",
            "  close#() { return this; }\n",
            "}\nclass Other# { fill(text) { this.session = JSON.parse(text); } }\n",
        ),
    ] {
        let after = if after.contains('#') {
            repeat(after.trim_start_matches("}\n"))
        } else {
            String::new()
        };
        let src = format!(
            "const jwt = require(\"jsonwebtoken\");\n{before}{}{}}}\n{after}",
            repeat(line),
            repeat(decoded)
        );
        let report = check_in_time("src/desk.js", &src);
        assert!(report.capped.iter().any(|c| c.stage == RULE), "{line}");
    }
    // Every request stores a token that is verified beside it.
    let stored = "app.post(\"/enter#\", (req, res) => { jwt.verify(req.body.token, KEY); req.session.idToken = req.body.token; res.end(); });\n";
    let read = "app.get(\"/me#\", (req, res) => res.json(jwt.decode(req.session.idToken).name));\n";
    let src = format!(
        "const jwt = require(\"jsonwebtoken\");\n{}{}",
        repeat(stored),
        repeat(read)
    );
    let report = check_in_time("src/entry.js", &src);
    assert!(report.capped.iter().any(|c| c.stage == RULE));
}

#[test]
fn functions_that_exchange_codes_for_each_other_are_checked_in_time() {
    // Every one returns what the next one gives, on several ways.
    let mut src = String::from("const jwt = require(\"jsonwebtoken\");\n");
    for i in 0..400 {
        let next = format!("exchangeStep{}Code", i + 1);
        let _ = writeln!(
            src,
            "async function exchangeStep{i}Code(code) {{ if (kept) return {next}(code); if (late) return {next}(code); return {next}(code); }}"
        );
    }
    for i in 0..400 {
        let _ = writeln!(
            src,
            "async function member{i}(code) {{ const tokens = await exchangeStep{i}Code(code); return jwt.decode(tokens.id_token).sub; }}"
        );
    }
    let report = check_in_time("src/tokens.js", &src);
    assert!(report.capped.iter().any(|c| c.stage == RULE));

    // One long function, asked about again and again.
    let mut src = String::from(
        "const jwt = require(\"jsonwebtoken\");\nasync function exchangeCode(code) {\n  const answer = await fetch(DIRECTORY, form(code));\n",
    );
    for i in 0..300 {
        let _ = writeln!(
            src,
            "  if (answer.status === {i}) return {{ status: {i}, id_token: (await answer.json()).tokens{i} }};"
        );
    }
    src.push_str("  return answer.json();\n}\n");
    for i in 0..1500 {
        let _ = writeln!(
            src,
            "async function member{i}(code) {{ const tokens = await exchangeCode(code); return jwt.decode(tokens.id_token).sub; }}"
        );
    }
    let report = check_in_time("src/tokens.js", &src);
    assert!(report.capped.iter().any(|c| c.stage == RULE));
}

#[test]
fn a_function_that_is_exported_under_many_names() {
    let src = |n: usize| {
        let mut s = String::from(
            "const jwt = require(\"jsonwebtoken\");\nfunction read(token) {\n  return jwt.decode(token).sub;\n}\n",
        );
        for i in 0..n {
            let _ = writeln!(s, "exports.read{i} = read;");
        }
        s
    };
    assert_eq!(listed(&src(100)), DECIDED);
    assert_eq!(listed(&src(200)), BOUNDED);
    // Too many assignments in one to say what the module exports it as.
    let src = |n: usize| {
        format!(
            "const jwt = require(\"jsonwebtoken\");\nmodule.exports.read = {}(token) => jwt.decode(token).sub;\n",
            "exports = ".repeat(n)
        )
    };
    assert_eq!(listed(&src(4)), DECIDED);
    assert_eq!(listed(&src(40)), BOUNDED);
}
