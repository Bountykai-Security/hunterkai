//! The limits on how syntax is read: past each one the file gets a `syntax-reading` capped row,
//! and a twin just inside it is read in full and gets none.

use hunterkai_core::FileKind;
use hunterkai_misuse::{CheckOptions, FileInput, MisuseReport, check_file_with};

fn check(path: &str, src: &str) -> MisuseReport {
    let kind = FileKind::from_path(path);
    let units = hunterkai_parse::parse_file(kind, src.as_bytes(), 512).unwrap_or_default();
    check_file_with(
        &FileInput {
            path,
            kind,
            bytes: src.as_bytes(),
            units: &units,
        },
        &CheckOptions::default(),
    )
}

/// The rules that report something in `src`, after checking that the file's only capped rows
/// are the one that holds `row`, or none.
fn rules_with_row(path: &str, src: &str, row: Option<&str>) -> Vec<String> {
    let r = check(path, src);
    match row {
        Some(text) => assert!(
            r.capped.len() == 1
                && r.capped[0].stage == "syntax-reading"
                && r.capped[0].bound.contains(text),
            "{text}: {:?}",
            r.capped
        ),
        None => assert!(r.capped.is_empty(), "{:?}", r.capped),
    }
    r.findings.into_iter().map(|f| f.rule_id).collect()
}

#[test]
fn a_long_name() {
    let src = |n: usize| format!("{}_password = \"kx93-Lw02-pq77-Zt\"\n", "a".repeat(n));
    let path = "app/settings_store.py";
    assert_eq!(rules_with_row(path, &src(151), None).len(), 1);
    // The word that names the credential lies past what is read of a name.
    assert!(rules_with_row(path, &src(170), Some("a name longer")).is_empty());
}

#[test]
fn a_long_value_compared_with_a_name_is_no_cut_name() {
    let src = format!("api_token = \"{}\"\n", "kx93Lw02pq77Zt".repeat(16));
    let found = rules_with_row("app/settings_store.py", &src, None);
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn a_key_that_is_prose_is_no_cut_name() {
    let key = "text to show when the entry is not found in the list ".repeat(5);
    let src = format!(
        "const LABELS = {{\n  \"{key}\": \"none\",\n  \"{key}more\": cn(\"{key}\"),\n}};\n"
    );
    rules_with_row("src/labels.js", &src, None);
    let py = format!("LABELS = {{\"{key}\": \"none\"}}\n");
    rules_with_row("app/labels.py", &py, None);
}

#[test]
fn a_long_string_literal() {
    let src = |n: usize| format!("db_password = \"kx93Lw02pq77Zt{}\"\n", "x".repeat(n));
    let path = "app/settings_store.py";
    rules_with_row(path, &src(60_000), None);
    rules_with_row(path, &src(70_000), Some("a string literal longer"));
    let js = |n: usize| format!("const dbPassword = \"kx93Lw02pq77Zt{}\";\n", "x".repeat(n));
    rules_with_row("src/store.js", &js(60_000), None);
    rules_with_row("src/store.js", &js(70_000), Some("a string literal longer"));
    // A template with a substitution is no literal, whatever its length.
    let template = format!("const dbPassword = `${{read()}}{}`;\n", "x".repeat(70_000));
    rules_with_row("src/store.js", &template, None);
}

#[test]
fn a_deeply_wrapped_expression() {
    let src = |n: usize| {
        format!(
            "import requests\n\nrequests.get(url, verify={}False{})\n",
            "(".repeat(n),
            ")".repeat(n)
        )
    };
    let path = "app/client.py";
    let found = rules_with_row(path, &src(16), None);
    assert_eq!(found, ["py.tls-verify-disabled"]);
    assert!(rules_with_row(path, &src(17), Some("not unwrapped")).is_empty());
}

#[test]
fn a_long_member_chain() {
    // Each link is two steps: the call and the member it calls.
    let src = |n: usize| {
        format!(
            "const cors = require(\"cors\");\nstart(){}.end();\n",
            ".step()".repeat(n)
        )
    };
    rules_with_row("src/builder.js", &src(60), None);
    rules_with_row("src/builder.js", &src(70), Some("a member chain"));
}

#[test]
fn an_assignment_to_many_names() {
    let src = |n: usize| {
        let names: Vec<String> = (0..n).map(|i| format!("v{i}")).collect();
        format!(
            "import random\n\n{}, session_token = random.random()\n",
            names.join(", ")
        )
    };
    let path = "app/values.py";
    assert_eq!(
        rules_with_row(path, &src(1000), None),
        ["py.insecure-random"]
    );
    assert!(rules_with_row(path, &src(1100), Some("an assignment to more than")).is_empty());
}

#[test]
fn a_large_enumeration_object() {
    let src = |n: usize| {
        let mut out = String::from("export const KINDS = {\n");
        for i in 0..n {
            out.push_str(&format!("  Kind{i}: \"kind{i}\",\n"));
        }
        out.push_str("  NightPassword: \"4-knocks-on-oak\",\n};\n");
        out
    };
    let path = "src/kinds.js";
    assert!(rules_with_row(path, &src(50), None).is_empty());
    // Past the entries read, the object is not taken for an enumeration.
    rules_with_row(path, &src(4200), Some("not taken for an enumeration"));
}

#[test]
fn a_long_value_compared_with_a_text() {
    let src = |n: usize| {
        format!(
            "app.use((req, res, next) => {{\n  res.setHeader(\"Access-Control-Allow-Origin\", pick(\"{}\") || req.headers.origin);\n  res.setHeader(\"Access-Control-Allow-Credentials\", \"true\");\n  next();\n}});\n",
            "x".repeat(n)
        )
    };
    let path = "src/server.js";
    let near = rules_with_row(path, &src(10), None);
    assert_eq!(near.len(), 1, "{near:?}");
    // The text the rule looks for lies past what is compared.
    assert!(rules_with_row(path, &src(5000), Some("compared with a rule's text")).is_empty());
}

#[test]
fn a_deeply_nested_pattern() {
    let src = |n: usize| {
        format!(
            "const TAG = /^{}(a+)+{}$/;\n",
            "(?:".repeat(n),
            ")".repeat(n)
        )
    };
    let path = "src/patterns.js";
    assert_eq!(rules_with_row(path, &src(20), None), ["js.regex-redos"]);
    assert!(rules_with_row(path, &src(80), Some("a regex pattern nested")).is_empty());
}

#[test]
fn one_file_leaves_nothing_in_the_next_ones_report() {
    let long = format!("{}_password = \"kx93-Lw02-pq77-Zt\"\n", "a".repeat(170));
    rules_with_row("app/settings_store.py", &long, Some("a name longer"));
    rules_with_row(
        "app/other_store.py",
        "db_password = \"kx93-Lw02-pq77-Zt\"\n",
        None,
    );
}
