//! The shipped rule catalog: every rule file loads, every listed rule is well-formed, and every
//! fix note a rule names exists.

use std::collections::BTreeSet;
use std::path::PathBuf;

use hunterkai_misuse::{RuleLanguage, rule_errors, rules};

/// Fix notes owned by the flow (taint) rules; misuse rules must not reuse their ids.
const FLOW_NOTES: &[&str] = &[
    "sql-parameterize",
    "nosql-no-operator-injection",
    "command-no-shell",
    "code-no-dynamic-eval",
    "template-static-source",
    "path-confine",
    "ssrf-allowlist",
    "xxe-disable-entities",
    "deserialize-untrusted",
    "redirect-allowlist",
    "xss-escape-output",
    "xss-dom-safe-sink",
    "prototype-pollution-safe-keys",
    "upload-validate",
    "mass-assignment-allowlist",
    "data-exposure-filter",
    "regex-safe-input",
];

fn fix_notes_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules/fix-notes")
}

#[test]
fn rule_files_load_without_errors() {
    assert!(rule_errors().is_empty(), "{:#?}", rule_errors());
}

#[test]
fn listing_is_sorted_unique_and_stable() {
    let list = rules();
    assert!(list.len() >= 40, "only {} rules", list.len());
    let ids: Vec<&str> = list.iter().map(|r| r.id.as_str()).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(ids, sorted, "rules are not sorted by id, or an id repeats");
    assert_eq!(list, rules());
}

#[test]
fn every_rule_is_well_formed() {
    for r in rules() {
        assert!(!r.title.trim().is_empty(), "{}", r.id);
        assert!(!r.languages.is_empty(), "{}", r.id);
        let prefix = r.id.split('.').next().unwrap_or_default();
        let expected: &[&str] = match r.languages[0] {
            RuleLanguage::Python => &["py"],
            RuleLanguage::Javascript | RuleLanguage::Typescript | RuleLanguage::Tsx => &["js"],
            RuleLanguage::GithubActions => &["gha"],
            RuleLanguage::Config => &["config"],
            RuleLanguage::AnyFile => &["secret", "env"],
        };
        assert!(
            expected.contains(&prefix),
            "{}: prefix `{prefix}` does not fit {:?}",
            r.id,
            r.languages
        );
        // Known-format secrets are reported wherever they sit; everything else skips test
        // and example code by default.
        if prefix == "secret" {
            assert!(!r.production_only, "{}", r.id);
        }
        let json = serde_json::to_value(&r).expect("rule info serializes");
        assert_eq!(json["class"], r.class.id());
    }
}

#[test]
fn every_fix_note_exists_and_reads_as_a_note() {
    let dir = fix_notes_dir();
    let mut used = BTreeSet::new();
    for r in rules() {
        used.insert(r.fix_note.clone());
        assert!(
            !FLOW_NOTES.contains(&r.fix_note.as_str()),
            "{} uses the flow fix note `{}`",
            r.id,
            r.fix_note
        );
    }
    for note in &used {
        let path = dir.join(format!("{note}.md"));
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing fix note {}: {e}", path.display()));
        assert!(text.starts_with("# "), "{note}: no title line");
        assert!(text.contains("## Fix"), "{note}: no Fix section");
        assert!(text.len() > 400, "{note}: too short to help");
    }
}

#[test]
fn every_vulnerability_area_has_rules() {
    let ids: BTreeSet<String> = rules().into_iter().map(|r| r.id).collect();
    for id in [
        "py.weak-hash",
        "js.weak-hash",
        "py.weak-cipher",
        "js.weak-cipher",
        "py.ecb-mode",
        "js.cipher-without-iv",
        "py.static-iv",
        "js.static-iv",
        "py.insecure-random",
        "js.insecure-random",
        "py.tls-verify-disabled",
        "py.tls-unverified-context",
        "js.tls-verify-disabled",
        "env.node-tls-reject-unauthorized",
        "py.jwt-verify-disabled",
        "py.jwt-none-algorithm",
        "py.jwt-hardcoded-secret",
        "js.jwt-none-algorithm",
        "js.jwt-decode-without-verify",
        "js.jwt-hardcoded-secret",
        "secret.aws-access-key-id",
        "secret.github-token",
        "secret.slack-token",
        "secret.stripe-live-key",
        "secret.google-api-key",
        "secret.twilio-api-key",
        "secret.sendgrid-api-key",
        "secret.openai-api-key",
        "secret.anthropic-api-key",
        "secret.private-key",
        "py.hardcoded-secret",
        "js.hardcoded-secret",
        "config.hardcoded-secret",
        "py.django-debug",
        "py.flask-debug",
        "py.cors-credentials-any-origin",
        "js.cors-credentials-any-origin",
        "py.cookie-insecure",
        "js.cookie-insecure",
        "py.csrf-disabled",
        "py.xxe-parser-config",
        "js.xxe-parser-config",
        "py.regex-redos",
        "js.regex-redos",
        "gha.script-injection",
        "gha.untrusted-checkout",
    ] {
        assert!(ids.contains(id), "missing rule {id}");
    }
}
