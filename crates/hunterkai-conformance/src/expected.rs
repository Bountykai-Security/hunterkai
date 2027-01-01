//! The fixture expectations: `tests/fixtures/expected.yaml`, as described in
//! `tests/fixtures/README.md`.
//!
//! The types follow the documented schema field for field and reject unknown fields, so an
//! expectation the harness would silently ignore is an error instead.

use std::collections::BTreeMap;

use hunterkai_core::record::FindingScope;
use hunterkai_core::{ClaimType, VulnClass};
use serde::Deserialize;

/// The whole expectations file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expectations {
    pub schema: u32,
    /// Cases by case path (a file or a directory, relative to `tests/fixtures`).
    pub cases: BTreeMap<String, CaseSpec>,
    /// Files by path relative to `tests/fixtures`.
    pub files: BTreeMap<String, FileSpec>,
}

/// What kind of case this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaseKind {
    Vulnerable,
    Fixed,
    Safe,
    Hostile,
}

/// One scan unit.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseSpec {
    pub kind: CaseKind,
    pub languages: Vec<String>,
    #[serde(default)]
    pub frameworks: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub twin: Option<String>,
    /// `untrusted` for hostile cases, scanned as `hunterkai audit`.
    #[serde(default)]
    pub mode: Option<String>,
    /// Steps to run in a temporary copy of the case before scanning it.
    #[serde(default)]
    pub setup: Vec<SetupStep>,
    /// Expectations for files the setup steps create.
    #[serde(default)]
    pub generated: Vec<GeneratedEntry>,
    #[serde(default)]
    pub note: Option<String>,
}

/// A platform a setup step is restricted to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Platform {
    Unix,
}

/// A setup step of a hostile case.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SetupStep {
    /// Rename a path of the copy.
    Rename { from: String, to: String },
    /// Build the file a bundle recipe describes.
    GenerateBundle { recipe: String },
    /// Create a symbolic link at `path` pointing to `target`.
    Symlink {
        path: String,
        target: String,
        #[serde(default)]
        platform: Option<Platform>,
    },
    /// Copy a file of the case to a new name.
    Copy {
        from: String,
        to: String,
        #[serde(default)]
        platform: Option<Platform>,
    },
}

/// Findings of a generated file: a list, or "same as <file>" for a copy.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(untagged)]
pub enum GeneratedFindings {
    List(Vec<FindingSpec>),
    SameAs(String),
}

impl Default for GeneratedFindings {
    fn default() -> Self {
        GeneratedFindings::List(Vec::new())
    }
}

/// Expectations for a file that a setup step creates.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratedEntry {
    /// Path relative to the case root.
    pub path: String,
    /// Exact size the recipe produces.
    #[serde(default)]
    pub bytes: Option<u64>,
    /// The case file a `copy` step duplicates.
    #[serde(default)]
    pub copy_of: Option<String>,
    #[serde(default)]
    pub ledger: Option<LedgerSpec>,
    #[serde(default)]
    pub findings: GeneratedFindings,
    #[serde(default)]
    pub note: Option<String>,
}

/// Expectations for one file.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSpec {
    /// The case the file belongs to.
    pub case: String,
    /// Where setup moves the file (same form as the key), when it does.
    #[serde(default)]
    pub scanned_path: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    pub findings: Vec<FindingSpec>,
    #[serde(default)]
    pub known_false_positives: Vec<KnownFalsePositive>,
    #[serde(default)]
    pub ledger: Option<LedgerSpec>,
    /// Expected `ConfigRow` state (engine-level; not checked by this harness).
    #[serde(default)]
    pub config: Option<String>,
    /// In-tree ignore comments untrusted mode must ignore (engine-level; not checked here).
    #[serde(default)]
    pub inline_ignores: Vec<Anchor>,
}

/// A line and a text the line must contain.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    pub line: u32,
    pub text: String,
}

/// Where attacker data enters a flow.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSpec {
    pub line: u32,
    pub text: String,
    /// The file of the source, when it is not the sink's file.
    #[serde(default)]
    pub path: Option<String>,
    /// A second acceptable line in the same file.
    #[serde(default)]
    pub alt: Option<Anchor>,
}

/// One expected finding.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingSpec {
    pub class: VulnClass,
    pub claim: ClaimType,
    pub sink: Anchor,
    #[serde(default)]
    pub source: Option<SourceSpec>,
    /// A real vulnerability this version is not expected to report.
    #[serde(default)]
    pub expected_miss: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    /// The scope the finding must be reported with (`production` or `test`); not checked when
    /// left out.
    #[serde(default)]
    pub scope: Option<FindingScope>,
}

/// A finding this version is expected to report although the code is safe.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownFalsePositive {
    pub class: VulnClass,
    pub sink: Anchor,
    pub reason: String,
}

/// One string or a list of strings.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    /// The strings, in order.
    pub fn to_vec(&self) -> Vec<String> {
        match self {
            OneOrMany::One(s) => vec![s.clone()],
            OneOrMany::Many(v) => v.clone(),
        }
    }
}

/// An expected coverage-ledger row.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerSpec {
    /// Acceptable `FileStatus` tags.
    #[serde(default)]
    pub status: Option<OneOrMany>,
    /// The `PartialReason`, checked when the status is partial.
    #[serde(default)]
    pub reason: Option<String>,
    /// Acceptable `SkipRule` ids, checked when the status is skipped.
    #[serde(default)]
    pub rule: Option<OneOrMany>,
    /// The file has no row of its own and is counted under a skipped directory on its path.
    #[serde(default)]
    pub skipped_dir: Option<String>,
}

/// Parse the expectations file.
pub fn parse(yaml: &str) -> Result<Expectations, String> {
    serde_yaml_ng::from_str(yaml).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_documented_shapes() {
        let yaml = r#"
schema: 1
cases:
  "hostile/demo":
    kind: hostile
    languages: [python]
    mode: untrusted
    setup:
      - {action: rename, from: "a", to: "b"}
      - {action: symlink, path: out, target: "/etc", platform: unix}
    generated:
      - {path: "b.py", copy_of: "a.py", findings: "same as a.py"}
files:
  "hostile/demo/a.py":
    case: "hostile/demo"
    ledger: {status: [analysed, partial], rule: binary}
    findings:
      - class: sql-injection
        claim: flow
        sink: {line: 3, text: "execute("}
        source: {line: 2, text: "args", alt: {line: 1, text: "def"}}
    known_false_positives:
      - class: ssrf
        sink: {line: 4, text: "get("}
        reason: "a guard"
"#;
        let e = parse(yaml).expect("parses");
        let case = &e.cases["hostile/demo"];
        assert_eq!(case.setup.len(), 2);
        assert_eq!(
            case.generated[0].findings,
            GeneratedFindings::SameAs("same as a.py".into())
        );
        let file = &e.files["hostile/demo/a.py"];
        assert_eq!(file.findings[0].class, VulnClass::SqlInjection);
        let ledger = file.ledger.as_ref().expect("ledger");
        assert_eq!(
            ledger.status.as_ref().map(OneOrMany::to_vec),
            Some(vec!["analysed".to_string(), "partial".to_string()])
        );
    }

    #[test]
    fn rejects_unknown_fields() {
        let yaml = "schema: 1\ncases: {}\nfiles:\n  a.py:\n    case: a.py\n    findings: []\n    extra: 1\n";
        assert!(parse(yaml).is_err());
    }
}
