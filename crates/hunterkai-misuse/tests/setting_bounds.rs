//! The work bounds of the setting contexts: past one, the finding stays misuse present and the
//! rule writes a capped row; a twin just inside it is decided and writes none.

use std::fmt::Write as _;
use std::time::Duration;

use hunterkai_core::FileKind;
use hunterkai_misuse::{CheckOptions, FileInput, MisuseReport, check_file_with};

#[path = "../../hunterkai-core/tests/support/work.rs"]
mod work;

const OFF: &str = "options.rejectUnauthorized = false;";

fn report(src: &str) -> MisuseReport {
    report_as("src/client.js", src)
}

fn report_as(path: &str, src: &str) -> MisuseReport {
    let kind = FileKind::from_path(path);
    let units = hunterkai_parse::parse_file(kind, src.as_bytes(), 4096).expect("parses");
    assert!(units.iter().all(|u| !u.is_partial()));
    let input = FileInput {
        path,
        kind,
        bytes: src.as_bytes(),
        units: &units,
    };
    check_file_with(&input, &CheckOptions::default())
}

/// Is the one certificate finding of `src` held at Plausible, and does its rule write a row?
fn held(src: &str) -> (bool, bool) {
    let report = report(src);
    let found: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "js.tls-verify-disabled")
        .collect();
    assert_eq!(found.len(), 1);
    for c in &report.capped {
        assert!(
            c.stage == "js.tls-verify-disabled" && c.bound.contains("value-use check"),
            "{c:?}"
        );
    }
    (found[0].blocking_cause.is_some(), !report.capped.is_empty())
}

const DECIDED: (bool, bool) = (true, false);
const BOUNDED: (bool, bool) = (false, true);

#[test]
fn a_name_bound_in_many_places() {
    let src = |n: usize| {
        let mut s = String::from("let insecure = false;\n");
        for i in 0..n {
            let _ = writeln!(s, "if (process.env.LAB_{i}) insecure = true;");
        }
        let _ = writeln!(s, "if (insecure) {{ {OFF} }}");
        s
    };
    assert_eq!(held(&src(500)), DECIDED);
    assert_eq!(held(&src(1100)), BOUNDED);
}

#[test]
fn a_long_chain_of_names() {
    let src = |n: usize| {
        let mut s = String::from("const insecure0 = config.insecure;\n");
        for i in 1..=n {
            let _ = writeln!(s, "const insecure{i} = insecure{};", i - 1);
        }
        let _ = writeln!(s, "if (insecure{n}) {{ {OFF} }}");
        s
    };
    assert_eq!(held(&src(10)), DECIDED);
    assert_eq!(held(&src(40)), BOUNDED);
}

#[test]
fn a_local_address_among_many_options() {
    let src = |n: usize| {
        let mut s = String::from(
            "const https = require(\"https\");\nhttps.get({ host: \"localhost\", rejectUnauthorized: false",
        );
        for i in 0..n {
            let _ = write!(s, ", option{i}: {i}");
        }
        s + " }, show);\n"
    };
    assert_eq!(held(&src(1000)), DECIDED);
    assert_eq!(held(&src(100_000)), BOUNDED);
}

#[test]
fn a_setting_written_in_many_places() {
    let src = |n: usize| {
        let mut s = format!("if (config.insecure) {{ {OFF} }}\nconst labs = [\n");
        for i in 0..n {
            let _ = writeln!(s, "  {{ name: \"lab{i}\", insecure: false }},");
        }
        s.push_str("];\n");
        s
    };
    assert_eq!(held(&src(1000)), DECIDED);
    assert_eq!(held(&src(1100)), BOUNDED);
}

#[test]
fn a_match_under_many_conditions() {
    let src = |n: usize| {
        format!(
            "{}{OFF}{}\n",
            "if (config.insecure) { ".repeat(n),
            " }".repeat(n)
        )
    };
    assert_eq!(held(&src(200)), DECIDED);
    assert_eq!(held(&src(300)), BOUNDED);
}

#[test]
fn a_variable_with_many_possible_values() {
    let src = |n: usize| {
        let choices: Vec<String> = (0..n).map(|i| format!("(probe({i}) ? {i} : ")).collect();
        format!(
            "const level = {}99{};\nif (config.insecure && level === 77) {{ {OFF} }}\n",
            choices.join(""),
            ")".repeat(n)
        )
    };
    assert_eq!(held(&src(6)), DECIDED);
    assert_eq!(held(&src(12)), BOUNDED);
}

#[test]
fn a_file_full_of_switched_matches_is_checked_in_time() {
    let mut src = String::from("const relay = config.relay;\n");
    for i in 0..3000 {
        let _ = writeln!(
            src,
            "if (relay.insecure && process.env.LAB_{i} === \"1\") {{ agents.push(new https.Agent({{ rejectUnauthorized: false }})); }}"
        );
    }
    let start = std::time::Instant::now();
    let report = report(&src);
    eprintln!("3000 switched matches: {} ms", start.elapsed().as_millis());
    let held = report
        .findings
        .iter()
        .filter(|f| f.blocking_cause.is_some())
        .count();
    assert_eq!(held, 100, "the per-rule cap");
}

#[test]
fn a_value_made_of_a_long_chain_of_names() {
    let src = |n: usize| {
        let mut s = String::from("const insecure0 = config.insecure;\n");
        for i in 1..=n {
            let _ = writeln!(s, "const insecure{i} = insecure{};", i - 1);
        }
        let _ = writeln!(s, "options.rejectUnauthorized = !insecure{n};");
        s
    };
    assert_eq!(held(&src(10)), DECIDED);
    // Not followed to its end, the value does not show: no finding, and a row that says so.
    let report = report(&src(40));
    assert!(report.findings.is_empty());
    assert_eq!(report.capped.len(), 1);
}

#[test]
fn a_file_full_of_option_values_is_checked_in_time() {
    let mut src = String::from("const relay = config.relay;\n");
    for i in 0..3000 {
        let _ = writeln!(
            src,
            "agents.push(new https.Agent({{ rejectUnauthorized: !relay.insecure && process.env.LAB_{i} !== \"1\" }}));"
        );
    }
    let start = std::time::Instant::now();
    let report = report(&src);
    eprintln!("3000 option values: {} ms", start.elapsed().as_millis());
    assert!(report.findings.iter().all(|f| f.blocking_cause.is_some()));
    assert!(!report.capped.is_empty());
}

#[test]
fn a_field_assigned_far_apart_is_read_in_time() {
    // The text between the two assignments is searched for a use of the object each time the
    // field is worked out.
    let filler = "  /* relay */\n".repeat(60_000);
    let mut src = format!(
        "class Relay {{\n  constructor(options) {{\n    this.strict = true;\n{filler}    this.strict = !options.insecure;\n  }}\n"
    );
    for i in 0..150 {
        let _ = writeln!(
            src,
            "  agent{i}() {{ return new https.Agent({{ rejectUnauthorized: this.strict }}); }}"
        );
    }
    src.push_str("}\n");
    let start = std::time::Instant::now();
    let report = report(&src);
    eprintln!("150 reads of a field: {} ms", start.elapsed().as_millis());
    assert!(!report.capped.is_empty());
}

#[test]
fn a_held_finding_takes_no_place_from_another() {
    let mut src = String::new();
    for i in 0..150 {
        let _ = writeln!(
            src,
            "if (config.insecure) {{ relay{i}.rejectUnauthorized = false; }}"
        );
    }
    for i in 0..30 {
        let _ = writeln!(src, "mirror{i}.rejectUnauthorized = false;");
    }
    let report = report(&src);
    let present = |f: &&hunterkai_misuse::MisuseFinding| f.blocking_cause.is_none();
    assert_eq!(report.findings.iter().filter(present).count(), 30);
    assert_eq!(report.findings.len(), 100, "the per-rule cap");
    assert_eq!(report.capped.len(), 1);
}

#[test]
fn functions_that_call_each_other_end() {
    // A helper that asks itself, and two that ask each other: what they say is not known.
    for code in [
        "function isLocal() {\n  return isLocal();\n}\nif (isLocal()) { options.rejectUnauthorized = false; }\n",
        "function isLocal() {\n  return isNear() && true;\n}\nfunction isNear() {\n  return isLocal() || false;\n}\nif (isLocal()) { options.rejectUnauthorized = false; }\n",
    ] {
        assert_eq!(held(code), (false, false), "{code}");
    }
    // A function that passes on what it is given, to itself too.
    let code = "function load(url, insecure = false) {\n  if (insecure) { options.rejectUnauthorized = false; }\n  return load(url, insecure);\n}\nload(url);\n";
    assert_eq!(held(code), (true, false), "{code}");
    // Objects made from each other.
    let code = "const a = { ...b };\nconst b = { ...a };\nconst tls = config.internal ? connect(url, { rejectUnauthorized: false }) : connect(url, a);\n";
    let (kept, _) = held(code);
    assert!(!kept, "{code}");
}

#[test]
fn a_chain_of_functions_is_followed_a_few_steps() {
    // A constant that goes through `n` functions on its way.
    let chain = |n: usize| {
        let mut code = String::from(
            "function f0(url, insecure = false) {\n  if (insecure) { options.rejectUnauthorized = false; }\n}\n",
        );
        for i in 1..=n {
            code.push_str(&format!(
                "function f{i}(url, relaxed) {{ return f{}(url, relaxed); }}\n",
                i - 1
            ));
        }
        code.push_str(&format!("f{n}(url, true);\n"));
        code
    };
    assert_eq!(held(&chain(3)), (false, false));
    // Beyond that nobody knows, which is noted.
    assert_eq!(held(&chain(40)), (false, true));

    // A helper that asks `n` others.
    let helpers = |n: usize| {
        let mut code = String::from("function isLocal() { return h0(); }\n");
        for i in 0..n {
            code.push_str(&format!(
                "function h{i}() {{ return h{}() || h{}(); }}\n",
                i + 1,
                i + 1
            ));
        }
        code.push_str(&format!(
            "function h{n}() {{ return false; }}\nif (isLocal()) {{ options.rejectUnauthorized = false; }}\n"
        ));
        code
    };
    assert_eq!(held(&helpers(4)), (false, false));
    let asked = work::within(Duration::from_secs(20), || held(&helpers(400)));
    assert_eq!(asked, (false, true));
}

#[test]
fn a_long_helper_is_read_up_to_a_limit() {
    let helper = |n: usize, end: &str| {
        format!(
            "function isLocal() {{\n{}{end}}}\nif (isLocal()) {{ options.rejectUnauthorized = false; }}\n",
            "  log(\"probe\");\n".repeat(n)
        )
    };
    let end = "  return process.env.NODE_ENV === \"development\";\n";
    assert_eq!(held(&helper(100, end)), (true, false));
    assert_eq!(held(&helper(20_000, end)), (false, true));
    // Statements that nest deeper than anybody writes them.
    let nested = |n: usize| {
        format!(
            "function isLocal() {{\n{}return false;{}\n}}\nif (isLocal()) {{ options.rejectUnauthorized = false; }}\n",
            "if (a()) { return false; } else { ".repeat(n),
            " }".repeat(n)
        )
    };
    assert!(!held(&nested(10)).1);
    assert_eq!(held(&nested(60)), (false, true));
}

#[test]
fn many_calls_and_questions_are_read_in_time() {
    // Every one of many functions is switched by a parameter that many calls work out.
    let mut code = String::new();
    for i in 0..90 {
        code.push_str(&format!(
            "function load{i}(url, insecure = false) {{\n  if (insecure) {{ options{i}.rejectUnauthorized = false; }}\n}}\n"
        ));
        for j in 0..60 {
            code.push_str(&format!(
                "function use{i}_{j}(url, relaxed) {{ load{i}(url, relaxed); }}\nuse{i}_{j}(url, attempt{j} + 1);\n"
            ));
        }
    }
    let findings = work::within(Duration::from_secs(30), || report(&code)).findings;
    assert_eq!(findings.len(), 90);
    assert!(findings.iter().all(|f| f.blocking_cause.is_none()));
}

#[test]
fn a_class_with_many_options_is_read_in_time() {
    // Each method asks for a field of its own, which the constructor takes from its options. That
    // costs half of the limit, and nearly twice the limit when every method has the whole class
    // read again. In a smaller class the two costs lie closer together.
    const OPTIONS: usize = 3000;
    let mut python =
        String::from("import requests\n\nclass Client:\n    def __init__(self, options):\n");
    for i in 0..OPTIONS {
        let _ = writeln!(
            python,
            "        self.insecure_{i} = options.get(\"insecure_{i}\", False)"
        );
    }
    for i in 0..OPTIONS {
        let _ = writeln!(
            python,
            "\n    def open_{i}(self, url):\n        if self.insecure_{i}:\n            return requests.get(url, verify=False)\n        return requests.get(url)"
        );
    }
    // Here the constructor declares the fields.
    let mut typescript =
        String::from("import https from \"https\";\nexport class Client {\n  constructor(\n");
    for i in 0..OPTIONS {
        let _ = writeln!(typescript, "    private insecure{i} = false,");
    }
    typescript.push_str("  ) {}\n");
    for i in 0..OPTIONS {
        let _ = writeln!(
            typescript,
            "  open{i}(url) {{ if (this.insecure{i}) {{ return https.request(url, {{ rejectUnauthorized: false }}); }} return https.request(url); }}"
        );
    }
    typescript.push_str("}\n");
    for (path, src) in [("src/client.py", python), ("src/client.ts", typescript)] {
        let report = work::within(Duration::from_secs(12), || report_as(path, &src));
        assert!(!report.findings.is_empty());
    }
}

/// How many texts of `src` are reported as taking the place of a secret, and how many rows the
/// rules write.
fn fallbacks(path: &str, src: &str) -> (usize, usize) {
    let report = report_as(path, src);
    let found = report.findings.iter();
    let found = found.filter(|f| f.rule_id.ends_with(".published-fallback-secret"));
    (found.count(), report.capped.len())
}

/// A name that many functions use for something of their own says nothing about the settings of
/// the file, and does not keep the rule from reading the one function where it is a secret.
#[test]
fn a_secret_under_a_name_that_many_functions_use() {
    let js = |n: usize, read: &str| {
        let mut s = String::from("const jwt = require(\"jsonwebtoken\");\n");
        for i in 0..n {
            let _ = writeln!(
                s,
                "function f{i}(row) {{ const secret = row.a{i}; show(secret || \"none\"); }}"
            );
        }
        let _ = writeln!(
            s,
            "function sign(row) {{ const secret = {read}; \
             return jwt.sign(row, secret || \"granite\"); }}"
        );
        s
    };
    let secret = "process.env.JWT_SECRET";
    assert_eq!(fallbacks("src/a.js", &js(3, secret)), (1, 0));
    assert_eq!(fallbacks("src/a.js", &js(200, secret)), (1, 0));
    assert_eq!(fallbacks("src/a.js", &js(200, "row.name")), (0, 0));

    let py = |n: usize, read: &str| {
        let mut s = String::from("import os\nimport jwt\n\n");
        for i in 0..n {
            let _ = writeln!(
                s,
                "def f{i}(row, secret=None):\n    show(secret or \"none\")\n"
            );
        }
        let _ = writeln!(
            s,
            "def sign(row):\n    secret = {read}\n    return jwt.encode(row, secret or \"granite\")"
        );
        s
    };
    let secret = "os.environ.get(\"JWT_SECRET\")";
    assert_eq!(fallbacks("app/a.py", &py(3, secret)), (1, 0));
    assert_eq!(fallbacks("app/a.py", &py(200, secret)), (1, 0));
    assert_eq!(fallbacks("app/a.py", &py(200, "row.name")), (0, 0));
}

/// What becomes of a value is asked of its own variable, however often others have the same name.
#[test]
fn a_key_in_a_variable_whose_name_is_used_often() {
    let src = |n: usize, read: &str, call: &str| {
        let mut s = String::from("const jwt = require(\"jsonwebtoken\");\n");
        for i in 0..n {
            let _ = writeln!(s, "function f{i}(value) {{ return show{i}(value); }}");
        }
        let _ = writeln!(
            s,
            "function seal(row) {{ const value = {read} || \"granite\"; return {call}; }}"
        );
        s
    };
    let (read, call) = ("process.env.PARTNER_SECRET", "jwt.sign(row, value)");
    assert_eq!(fallbacks("src/a.js", &src(3, read, call)), (1, 0));
    assert_eq!(fallbacks("src/a.js", &src(100, read, call)), (1, 0));
    assert_eq!(
        fallbacks("src/a.js", &src(100, read, "send(row, value)")),
        (0, 0)
    );
}

/// An object that is asked for a setting by name is known by the type it is declared with, also
/// where its name occurs often.
#[test]
fn a_service_that_is_asked_for_many_settings() {
    let src = |n: usize| {
        let mut s = String::from("import { ConfigService } from \"@nestjs/config\";\n");
        s.push_str("export function tokens(config: ConfigService) {\n");
        for i in 0..n {
            let _ = writeln!(s, "  config.get(\"LIMIT_{i}\", \"none\");");
        }
        s.push_str("  return config.get(\"JWT_SECRET\", \"granite\");\n}\n");
        s
    };
    assert_eq!(fallbacks("src/a.ts", &src(3)), (1, 0));
    assert_eq!(fallbacks("src/a.ts", &src(200)), (1, 0));
}

/// Ordinary code asks for a text in the place of a value everywhere, and hardly ever for that of
/// a secret. None of it is so long that the rules say they could not read it.
#[test]
fn ordinary_values_with_a_text_in_their_place_are_read_to_the_end() {
    let branches =
        |n: usize, one: &dyn Fn(usize) -> String| -> String { (0..n).map(one).collect() };
    let js = format!(
        "function title(row) {{\n  let label;\n{}  return label || \"none\";\n}}\n",
        branches(40, &|i| format!(
            "  if (row.kind === {i}) label = row.a{i};\n"
        ))
    );
    assert_eq!(fallbacks("src/a.js", &js), (0, 0));
    let chain = branches(12, &|i| format!("row.a{i} || "));
    let js = format!("function first(row) {{ return {chain}\"none\"; }}\n");
    assert_eq!(fallbacks("src/a.js", &js), (0, 0));
    let js = "const site = { pages: { start: { link: \
              `https://${process.env.ORCHARD_HOST || \"example.com\"}/` } } };\n";
    assert_eq!(fallbacks("src/a.js", js), (0, 0));
    // A page put together from thousands of lines writes to one variable as often.
    let js = format!(
        "function page() {{\n  let html;\n  html = \"\";\n{}  return html;\n}}\n",
        "  html += \"<li>a line of a page</li>\";\n".repeat(3000)
    );
    assert_eq!(fallbacks("src/a.js", &js), (0, 0));
    let py = format!(
        "def page():\n    html = \"\"\n{}    return html\n",
        "    html += \"<li>a line of a page</li>\"\n".repeat(3000)
    );
    assert_eq!(fallbacks("app/a.py", &py), (0, 0));
    let chain = branches(300, &|i| {
        format!("if (row.kind === {i}) {{ label = \"kind {i}\"; }}\n  else ")
    });
    let js = format!("function name(row) {{\n  let label;\n  {chain}{{ }}\n  return label;\n}}\n");
    assert_eq!(fallbacks("src/a.js", &js), (0, 0));

    let py = |last: &str| {
        format!(
            "import os\nimport jwt\n\ndef title(row):\n{}    label = {last}\n    \
             return jwt.encode(row, label or \"granite\")\n",
            branches(40, &|i| format!(
                "    if row.kind == {i}:\n        label = row.a{i}\n"
            ))
        )
    };
    assert_eq!(fallbacks("app/a.py", &py("row.name")), (0, 0));
    let secret = "os.environ.get(\"JWT_SECRET\")";
    assert_eq!(fallbacks("app/a.py", &py(secret)), (1, 0));
}
