//! Tables that hold one checksum for each key: the pages of a site, the files of a build. Their
//! keys can end in the name of a secret. A secret people generate has the same form, so one
//! that stands alone, or between others like it, keeps its finding.
//!
//! The digests are worked out here, so this file holds none.

use hunterkai_core::{BlockingCause, FileKind};
use hunterkai_misuse::{FileInput, MisuseFinding, check_file};

fn secrets(path: &str, src: &str) -> Vec<MisuseFinding> {
    let kind = FileKind::from_path(path);
    let units = hunterkai_parse::parse_file(kind, src.as_bytes(), 512).unwrap_or_default();
    let mut found = check_file(&FileInput {
        path,
        kind,
        bytes: src.as_bytes(),
        units: &units,
    });
    found.retain(|f| f.rule_id.ends_with(".hardcoded-secret"));
    found
}

fn listed(path: &str, src: &str) -> usize {
    let found = secrets(path, src);
    found.iter().filter(|f| f.blocking_cause.is_none()).count()
}

/// `length` hexadecimal digits that differ for each `n`.
fn hex(n: usize, length: usize) -> String {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64.wrapping_mul(n as u64 + 1);
    let digit = |_| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        char::from_digit((state >> 40) as u32 & 15, 16).unwrap_or('0')
    };
    (0..length).map(digit).collect()
}

/// `"<page>": "<digest>"` for `count` courses of a school and the page that changes a password.
fn sums(count: usize, length: usize) -> String {
    let courses = (0..count).map(|n| format!("course-{n}"));
    let pages = courses.chain(["account.password".to_string()]);
    let line = |(n, page)| format!("    \"{page}\": \"{}\"", hex(n, length));
    let lines: Vec<String> = pages.enumerate().map(line).collect();
    lines.join(",\n")
}

#[test]
fn a_named_table_of_checksums_holds_no_secret() {
    for length in [32, 40, 64, 128] {
        for name in ["checksums", "sha256sums", "integrity"] {
            let src = format!(
                "{{\n  \"server\": \"example.org\",\n  \"{name}\": {{\n{}\n  }}\n}}\n",
                sums(6, length)
            );
            let found = secrets("site/deployed.json", &src);
            assert!(found.is_empty(), "{name} {length}: {found:?}");
        }
        let src = format!("{{\n{}\n}}\n", sums(6, length));
        let found = secrets("site/file-hashes.json", &src);
        assert!(found.is_empty(), "{length}: {found:?}");
    }
    let py = format!("PAGE_CHECKSUMS = {{\n{}\n}}\n", sums(6, 64));
    assert!(secrets("site/pages.py", &py).is_empty());
    let js = format!("export const fileHashes = {{\n{}\n}};\n", sums(6, 64));
    assert!(secrets("site/pages.ts", &js).is_empty());
    let yaml = sums(6, 64).replace("    \"", "  ").replace("\":", ":");
    let yaml = format!(
        "server: example.org\nchecksums:\n{}\n",
        yaml.replace(",\n", "\n")
    );
    let found = secrets("site/pages.yaml", &yaml);
    assert!(found.is_empty(), "{yaml}: {found:?}");
}

#[test]
fn a_long_table_without_such_a_name_is_undecided() {
    let src = format!("{{\n{}\n}}\n", sums(30, 64));
    let found = secrets("site/state.json", &src);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].blocking_cause, Some(BlockingCause::AssumedSafeUse));
    assert!(found[0].message.contains("the checksum of something"));
    // A short one may as well hold the secrets of a few services.
    assert_eq!(
        listed("site/state.json", &format!("{{\n{}\n}}\n", sums(8, 64))),
        1
    );
}

#[test]
fn a_key_that_signs_is_listed_between_digests_of_its_length() {
    // The settings of an integrity check hold the key that signs.
    let digests = |count: usize| -> Vec<String> {
        let line = |n| format!("    \"build{n}\": \"{}\"", hex(n, 64));
        (0..count).map(line).collect()
    };
    for (table, key, count) in [
        ("integrity", "hmacSecret", 4),
        ("checksums", "signing_key", 6),
        ("tenants", "masterKey", 30),
    ] {
        let mut lines = digests(count);
        lines.push(format!("    \"{key}\": \"{}\"", hex(99, 64)));
        let src = format!("{{\n  \"{table}\": {{\n{}\n  }}\n}}\n", lines.join(",\n"));
        assert_eq!(listed("config/app.json", &src), 1, "{src}");
    }
    // The checksum of a page that is called by one word, or a password.
    let mut lines = digests(6);
    lines.push(format!("    \"password\": \"{}\"", hex(99, 64)));
    let src = format!("{{\n  \"checksums\": {{\n{}\n  }}\n}}\n", lines.join(",\n"));
    let found = secrets("site/state.json", &src);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].blocking_cause, Some(BlockingCause::AssumedSafeUse));
}

#[test]
fn a_value_that_says_which_digest_it_is_is_no_secret() {
    let body = "Q9x7Lk2VbT4mWz8RfYc1Hd6JgN3sPa5EuKoZi0XeBtM=";
    let src = format!(
        "{{\"forms/password\": \"sha256-{body}\", \"password\": \"sha256:{}\"}}\n",
        hex(3, 64)
    );
    assert!(secrets("site/state.json", &src).is_empty());
}

#[test]
fn a_generated_secret_is_listed() {
    let key = hex(1, 64);
    let alone = format!("{{\"secretKey\": \"{key}\"}}\n");
    assert_eq!(listed("config/app.json", &alone), 1);
    let beside = format!(
        "{{\"host\": \"db.internal\", \"port\": 5432, \"revision\": \"{}\", \"secretKey\": \"{key}\"}}\n",
        hex(2, 64)
    );
    assert_eq!(listed("config/app.json", &beside), 1);
    // Several generated secrets are no checksums, in a file of any name.
    let names = [
        "jwtSecret",
        "sessionSecret",
        "cookieSecret",
        "signingKey",
        "salt",
        "pepper",
    ];
    let lines: Vec<String> = names
        .iter()
        .enumerate()
        .map(|(n, name)| format!("  \"{name}\": \"{}\"", hex(n, 64)))
        .collect();
    let several = format!("{{\n{}\n}}\n", lines.join(",\n"));
    for path in ["config/app.json", "config/checksums.json"] {
        assert_eq!(listed(path, &several), 4, "{path}");
    }
    // The settings of a hash function hold its secret.
    let hashing = format!(
        "{{\"hash\": {{\"algorithm\": \"sha256\", \"secret\": \"{key}\", \"salt\": \"{}\"}}}}\n",
        hex(2, 64)
    );
    assert_eq!(listed("config/app.json", &hashing), 1);
    // Between checksums of another length, or beside a value that is none.
    let mixed = sums(6, 40) + &format!(",\n    \"apiSecret\": \"{key}\"");
    let mixed = format!("{{\"checksums\": {{\n{mixed}\n}}}}\n");
    assert_eq!(listed("config/app.json", &mixed), 2);
    let env = format!("SECRET_KEY={key}\nREVISION={}\nPORT=8000\n", hex(2, 40));
    assert_eq!(listed(".env", &env), 1);
}
