//! Sample-data modules that production code imports. The engine checks such files again with
//! the production rules (`include_non_production`); the rules that judge a literal by the name
//! it is bound to still skip them, because the module's own name says its values are samples.
//! Known credential formats are reported there as anywhere else.
//!
//! The credentials below are synthetic. The known format is assembled at run time from two
//! parts, so this file never holds a token a secret scanner would report.

use hunterkai_core::FileKind;
use hunterkai_misuse::{CheckOptions, FileInput, MisuseReport, check_file_with};

/// Check a file as the engine does when production code imports it.
fn check_imported(path: &str, src: &str) -> MisuseReport {
    let kind = FileKind::from_path(path);
    let units = hunterkai_parse::parse_file(kind, src.as_bytes(), 512).unwrap_or_default();
    check_file_with(
        &FileInput {
            path,
            kind,
            bytes: src.as_bytes(),
            units: &units,
        },
        &CheckOptions {
            include_non_production: true,
            ..CheckOptions::default()
        },
    )
}

fn rule_ids(r: &MisuseReport) -> Vec<&str> {
    r.findings.iter().map(|f| f.rule_id.as_str()).collect()
}

fn aws_key_id() -> String {
    format!("{}{}", "AK", "IAQ7Z3RW5TXN2KJ4MB")
}

const JS_ACCOUNTS: &str =
    "export const accounts = [{ username: \"jane\", password: \"S3cure!Passw0rd\" }];\n";
const PY_ACCOUNTS: &str =
    "ACCOUNTS = [{\"username\": \"jane\", \"password\": \"S3cure!Passw0rd\"}]\n";

#[test]
fn imported_sample_modules_skip_the_name_based_rules() {
    for path in [
        "src/data/sampleAccounts.ts",
        "src/data/mock-accounts.js",
        "src/fakes/accounts.ts",
        "src/dummy/accounts.tsx",
        "src/data/FakeAccounts.ts",
    ] {
        let r = check_imported(path, JS_ACCOUNTS);
        assert!(r.non_production, "{path}");
        assert!(
            !rule_ids(&r).contains(&"js.hardcoded-secret"),
            "{path}: {:?}",
            r.findings
        );
    }
    for path in ["app/sample_accounts.py", "app/mocks/accounts.py"] {
        let r = check_imported(path, PY_ACCOUNTS);
        assert!(r.non_production, "{path}");
        assert!(
            !rule_ids(&r).contains(&"py.hardcoded-secret"),
            "{path}: {:?}",
            r.findings
        );
    }
}

#[test]
fn other_imported_modules_keep_the_name_based_rules() {
    // A production module, and modules on non-production paths that are not named as sample
    // data: a seeded demo account can be live, and a test helper's literal is a real one.
    for path in [
        "src/data/accounts.ts",
        "src/data/demoAccounts.ts",
        "src/data/samplesAccounts.ts",
        "tests/support/accounts.ts",
    ] {
        let r = check_imported(path, JS_ACCOUNTS);
        assert!(
            rule_ids(&r).contains(&"js.hardcoded-secret"),
            "{path}: {:?}",
            r.findings
        );
    }
    let r = check_imported("app/demo/accounts.py", PY_ACCOUNTS);
    assert!(
        rule_ids(&r).contains(&"py.hardcoded-secret"),
        "{:?}",
        r.findings
    );
}

#[test]
fn known_formats_are_reported_in_sample_modules() {
    let src = format!("export const awsKeyId = \"{}\";\n", aws_key_id());
    let r = check_imported("src/data/sampleAccounts.ts", &src);
    assert!(
        rule_ids(&r).contains(&"secret.aws-access-key-id"),
        "{:?}",
        r.findings
    );
}
