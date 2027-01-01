//! The fixture runner: every case of `tests/fixtures`, scanned on its own and compared with
//! `tests/fixtures/expected.yaml` under the matching rules of `tests/fixtures/README.md`.
//!
//! For each case the runner copies the case into a temporary directory, runs the case's setup
//! steps there (steps restricted to Unix are skipped on other platforms, together with the
//! expectations for the files they would create, whose check ids are listed as not run on this
//! platform so that the baseline keeps their lines), scans the copy with [`pipeline`], maps the
//! reported paths back to fixture paths and checks:
//!
//! 1. **anchors** first (before any scan): every `sink`, `source`, `alt`, known false positive
//!    and inline-ignore line must contain its `text`; a mismatch means a fixture was edited
//!    without updating the expectations, and is reported as such, never as a missed finding;
//! 2. every expected finding without `expected_miss` is reported: same file, same class,
//!    primary location starting on `sink.line`;
//! 3. at least one finding matched in 2 names a source on `source.line` (in `source.path`
//!    when given) or on `alt.line`;
//! 4. every reported finding matches an expected finding (an `expected_miss` one included) or
//!    a known false positive of its file; anything else is a false positive;
//! 5. an `expected_miss` finding that is reported, or a known false positive that is not, is
//!    an improvement, not a failure;
//! 6. an expected finding with a `scope` is reported with that scope (a check of its own): a
//!    finding is in test scope when its location is, or its source is in test code, as the
//!    scan's test scope says (`hunterkai_engine::test_scope`);
//! 7. tiers are not compared.
//!
//! Ledger expectations (`status`, `reason`, `rule`, `skipped_dir`) are checked against the
//! statuses the pipeline gives each file. `config` rows and inline ignores belong to the
//! engine's handling of in-tree configuration and are not checked here.
//!
//! Every check has a stable id (see [`Check::id`]), which the baseline records.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use hunterkai_core::ledger::{FileStatus, PartialReason, SkipRule};
use hunterkai_core::record::FindingScope;
use hunterkai_core::{ClaimType, VulnClass};
use hunterkai_engine::test_scope::TestScope;
use hunterkai_flow::FlowOptions;
use hunterkai_specs::SpecSet;

use crate::expected::{
    Anchor, CaseSpec, Expectations, FindingSpec, GeneratedFindings, KnownFalsePositive, LedgerSpec,
    Platform, SetupStep,
};
use crate::pipeline::{self, PipelineError, Scan};

/// Files under the fixture root that are documentation, not fixtures.
const NOT_FIXTURES: &[&str] = &[
    "README.md",
    "expected.yaml",
    "hostile/README.md",
    "hostile/.gitattributes",
];

/// The directories that hold cases.
const CASE_ROOTS: &[&str] = &["python", "js", "hostile"];

/// What one check found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Outcome {
    /// An expected finding was reported with a matching source.
    Detected,
    /// An expected finding was reported at its sink, but no reported source matches.
    SourceMismatch,
    /// An expected finding was not reported.
    Missed,
    /// An `expected_miss` finding was not reported, as expected.
    ExpectedMiss,
    /// An `expected_miss` finding was reported: an improvement.
    MissReported,
    /// A known false positive was reported, as expected.
    KnownFalsePositive,
    /// A known false positive was not reported: an improvement.
    KnownFalsePositiveGone,
    /// A reported finding that matches no expectation.
    FalsePositive,
    /// A ledger expectation holds.
    LedgerMatches,
    /// A ledger expectation does not hold.
    LedgerDiffers,
    /// A generated file has the expected size.
    SizeMatches,
    /// A generated file does not have the expected size.
    SizeDiffers,
    /// An expected finding was reported with the scope it expects.
    ScopeMatches,
    /// An expected finding was not reported with the scope it expects.
    ScopeDiffers,
}

impl Outcome {
    /// True for outcomes that meet the expectations (improvements included).
    pub fn passed(self) -> bool {
        matches!(
            self,
            Outcome::Detected
                | Outcome::ExpectedMiss
                | Outcome::MissReported
                | Outcome::KnownFalsePositive
                | Outcome::KnownFalsePositiveGone
                | Outcome::LedgerMatches
                | Outcome::SizeMatches
                | Outcome::ScopeMatches
        )
    }

    /// True for outcomes the expectations should be updated for.
    pub fn is_improvement(self) -> bool {
        matches!(
            self,
            Outcome::MissReported | Outcome::KnownFalsePositiveGone
        )
    }

    /// Short name for reports.
    pub fn label(self) -> &'static str {
        match self {
            Outcome::Detected => "detected",
            Outcome::SourceMismatch => "source mismatch",
            Outcome::Missed => "missed",
            Outcome::ExpectedMiss => "expected miss",
            Outcome::MissReported => "expected miss reported",
            Outcome::KnownFalsePositive => "known false positive",
            Outcome::KnownFalsePositiveGone => "known false positive gone",
            Outcome::FalsePositive => "false positive",
            Outcome::LedgerMatches => "ledger matches",
            Outcome::LedgerDiffers => "ledger differs",
            Outcome::SizeMatches => "size matches",
            Outcome::SizeDiffers => "size differs",
            Outcome::ScopeMatches => "scope matches",
            Outcome::ScopeDiffers => "scope differs",
        }
    }
}

/// What a check is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CheckKind {
    /// An expected finding (with or without `expected_miss`).
    Finding,
    /// A known false positive.
    KnownFalsePositive,
    /// A reported finding no expectation accounts for.
    FalsePositive,
    /// A ledger expectation.
    Ledger,
    /// The size of a generated file.
    Size,
    /// The scope of an expected finding.
    Scope,
}

impl CheckKind {
    fn key(self) -> &'static str {
        match self {
            CheckKind::Finding => "finding",
            CheckKind::KnownFalsePositive => "known-false-positive",
            CheckKind::FalsePositive => "false-positive",
            CheckKind::Ledger => "ledger",
            CheckKind::Size => "size",
            CheckKind::Scope => "scope",
        }
    }
}

/// One check of the fixture corpus.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub kind: CheckKind,
    /// Fixture path of the file the check is about (relative to `tests/fixtures`).
    pub file: String,
    /// The sink line of a finding check.
    pub line: Option<u32>,
    pub class: Option<VulnClass>,
    pub outcome: Outcome,
    /// Engine-written explanation for reports.
    pub detail: String,
}

impl Check {
    /// Stable id: kind, file, and for findings the line and class
    /// (`finding js/x/a.js:7 code-injection`). Control and bidirectional formatting characters
    /// in paths are escaped, so ids are printable.
    pub fn id(&self) -> String {
        let mut id = format!("{} {}", self.kind.key(), printable(&self.file));
        if let Some(line) = self.line {
            id.push_str(&format!(":{line}"));
        }
        if let Some(class) = self.class {
            id.push_str(&format!(" {class}"));
        }
        id
    }

    /// The language of the check's file, from its extension.
    pub fn language(&self) -> &'static str {
        language_of(&self.file)
    }
}

/// Escape control and bidirectional formatting characters as `\u{..}`.
pub fn printable(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let bidi = matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if c.is_control() || bidi {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// The language of a fixture file, from its extension.
pub fn language_of(path: &str) -> &'static str {
    let ext = path.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    match ext {
        "py" => "python",
        "js" | "mjs" | "cjs" | "jsx" => "javascript",
        "ts" | "mts" | "cts" => "typescript",
        "tsx" => "tsx",
        "vue" => "vue",
        "svelte" => "svelte",
        _ => "other",
    }
}

/// The language family of a fixture file (`python`, `js` or `other`).
pub fn family_of(path: &str) -> &'static str {
    match language_of(path) {
        "python" => "python",
        "javascript" | "typescript" | "tsx" | "vue" | "svelte" => "js",
        _ => "other",
    }
}

/// A finding the pipeline reported, with paths mapped back to fixture paths.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Reported {
    /// Fixture path of the primary location.
    pub file: String,
    /// First line of the primary location.
    pub line: u32,
    pub class: VulnClass,
    pub claim: ClaimType,
    /// Fixture path and line of the source, for flows.
    pub source: Option<(String, u32)>,
    /// The sink atom or misuse rule.
    pub rule: String,
    /// The finding's scope, as the scan's test scope gives it.
    pub scope: FindingScope,
}

/// A problem with the corpus itself (not with the engine).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorpusError(pub String);

/// The fixture corpus: its root and its expectations.
pub struct Corpus {
    pub root: PathBuf,
    pub expectations: Expectations,
}

impl Corpus {
    /// Load `expected.yaml` from a fixture root.
    pub fn load(root: &Path) -> Result<Corpus, CorpusError> {
        let path = root.join("expected.yaml");
        let text = fs::read_to_string(&path)
            .map_err(|e| CorpusError(format!("{}: {e}", path.display())))?;
        let expectations = crate::expected::parse(&text)
            .map_err(|e| CorpusError(format!("{}: {e}", path.display())))?;
        if expectations.schema != 1 {
            return Err(CorpusError(format!(
                "expected.yaml: schema {} is not supported (1 is)",
                expectations.schema
            )));
        }
        Ok(Corpus {
            root: root.to_path_buf(),
            expectations,
        })
    }

    /// Check the corpus before any scan: every file has an entry and every entry a file, every
    /// file's case exists, and every anchor's line contains its text.
    pub fn check(&self) -> Vec<CorpusError> {
        let mut errors = Vec::new();
        let on_disk = match list_fixture_files(&self.root) {
            Ok(files) => files,
            Err(e) => return vec![CorpusError(format!("cannot list the fixtures: {e}"))],
        };
        let exp = &self.expectations;
        for f in &on_disk {
            if !exp.files.contains_key(f) {
                errors.push(CorpusError(format!(
                    "{}: the file has no entry in expected.yaml",
                    printable(f)
                )));
            }
        }
        for (key, spec) in &exp.files {
            if !on_disk.contains(key) {
                errors.push(CorpusError(format!(
                    "{}: listed in expected.yaml but not found",
                    printable(key)
                )));
            }
            if !exp.cases.contains_key(&spec.case) {
                errors.push(CorpusError(format!(
                    "{}: case {} is not listed under cases",
                    printable(key),
                    printable(&spec.case)
                )));
            } else if !(key == &spec.case || key.starts_with(&format!("{}/", spec.case))) {
                errors.push(CorpusError(format!(
                    "{}: the file is not inside its case {}",
                    printable(key),
                    printable(&spec.case)
                )));
            }
        }
        for case in exp.cases.keys() {
            if !exp.files.values().any(|f| &f.case == case) {
                errors.push(CorpusError(format!(
                    "case {}: no file belongs to it",
                    printable(case)
                )));
            }
        }
        let mut lines: BTreeMap<String, Option<Vec<String>>> = BTreeMap::new();
        let mut anchor = |file: &str, a: &Anchor, what: &str, errors: &mut Vec<CorpusError>| {
            let text = lines
                .entry(file.to_string())
                .or_insert_with(|| read_lines(&self.root.join(file)).ok());
            let ok = text
                .as_ref()
                .and_then(|l| l.get((a.line as usize).wrapping_sub(1)))
                .is_some_and(|line| line.contains(&a.text));
            if !ok {
                errors.push(CorpusError(format!(
                    "{}:{}: the {what} anchor {:?} is not on this line; the fixture was edited \
                     without updating expected.yaml",
                    printable(file),
                    a.line,
                    a.text
                )));
            }
        };
        for (key, spec) in &exp.files {
            for f in &spec.findings {
                anchor(key, &f.sink, "sink", &mut errors);
                if let Some(src) = &f.source {
                    let src_file = src.path.as_deref().unwrap_or(key);
                    let a = Anchor {
                        line: src.line,
                        text: src.text.clone(),
                    };
                    anchor(src_file, &a, "source", &mut errors);
                    if let Some(alt) = &src.alt {
                        anchor(src_file, alt, "alt source", &mut errors);
                    }
                }
            }
            for k in &spec.known_false_positives {
                anchor(key, &k.sink, "known false positive", &mut errors);
            }
            for i in &spec.inline_ignores {
                anchor(key, i, "inline ignore", &mut errors);
            }
        }
        errors
    }

    /// Case paths in order.
    pub fn cases(&self) -> Vec<String> {
        self.expectations.cases.keys().cloned().collect()
    }
}

/// Every fixture file under the case roots, relative to the fixture root, forward slashes.
fn list_fixture_files(root: &Path) -> io::Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    let mut stack: Vec<PathBuf> = CASE_ROOTS.iter().map(|r| root.join(r)).collect();
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_dir() {
                stack.push(path);
            } else if let Some(rel) = relative(root, &path)
                && !NOT_FIXTURES.contains(&rel.as_str())
            {
                out.insert(rel);
            }
        }
    }
    Ok(out)
}

fn relative(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Some(parts.join("/"))
}

/// The lines of a file (lossy UTF-8, CR before LF removed).
fn read_lines(path: &Path) -> io::Result<Vec<String>> {
    let bytes = fs::read(path)?;
    Ok(bytes
        .split(|&b| b == b'\n')
        .map(|l| String::from_utf8_lossy(l.strip_suffix(b"\r").unwrap_or(l)).into_owned())
        .collect())
}

/// What a case's scan produced, ready for matching.
pub struct CaseRun {
    pub case: String,
    pub checks: Vec<Check>,
    /// Setup steps skipped on this platform.
    pub skipped_steps: Vec<String>,
    /// The ids of the checks of the files those steps would create, sorted: not run on this
    /// platform, so a baseline keeps what it recorded for them.
    pub not_on_this_platform: Vec<String>,
}

/// One file's expectations within a case run.
struct Expect<'a> {
    /// Fixture key of the file.
    key: String,
    /// Path of the file relative to the scanned root.
    scanned: String,
    findings: Vec<FindingSpec>,
    known_false_positives: &'a [KnownFalsePositive],
    ledger: Option<&'a LedgerSpec>,
    /// The file is created by a setup step.
    generated: bool,
    /// Expected size of a generated file.
    bytes: Option<u64>,
}

/// The case root's fixture path prefix: the case directory for a directory case, the parent
/// directory for a single-file case.
fn key_prefix(corpus: &Corpus, case: &str) -> String {
    if corpus.root.join(case).is_dir() {
        case.to_string()
    } else {
        case.rsplit_once('/')
            .map(|(dir, _)| dir.to_string())
            .unwrap_or_default()
    }
}

fn join_key(prefix: &str, rel: &str) -> String {
    if prefix.is_empty() {
        rel.to_string()
    } else {
        format!("{prefix}/{rel}")
    }
}

/// Copy a case into `dest`: a directory's contents, or a single file under its own name.
fn copy_case(src: &Path, dest: &Path) -> io::Result<()> {
    if src.is_file() {
        let name = src
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "case has no file name"))?;
        fs::copy(src, dest.join(name))?;
        return Ok(());
    }
    let mut stack = vec![(src.to_path_buf(), dest.to_path_buf())];
    while let Some((from, to)) = stack.pop() {
        fs::create_dir_all(&to)?;
        for entry in fs::read_dir(&from)? {
            let entry = entry?;
            let ft = entry.file_type()?;
            let target = to.join(entry.file_name());
            if ft.is_dir() {
                stack.push((entry.path(), target));
            } else if ft.is_file() {
                fs::copy(entry.path(), target)?;
            }
        }
    }
    Ok(())
}

/// A bundle recipe (`hostile/README.md`, "minified_bundle").
#[derive(serde::Deserialize)]
struct Recipe {
    output: String,
    target_bytes: u64,
    prefix: String,
    chunk: String,
    suffix: String,
}

/// Build the bytes a bundle recipe describes: the prefix, the chunk repeated the smallest
/// number of times that brings the total (suffix and final newline included) to at least the
/// target, then the suffix and one newline.
fn bundle_bytes(r: &Recipe) -> Vec<u8> {
    let fixed = (r.prefix.len() + r.suffix.len() + 1) as u64;
    let room = r.target_bytes.saturating_sub(fixed);
    let chunk = r.chunk.len().max(1) as u64;
    let copies = room.div_ceil(chunk) as usize;
    let mut out = Vec::with_capacity(fixed as usize + copies * r.chunk.len());
    out.extend_from_slice(r.prefix.as_bytes());
    for _ in 0..copies {
        out.extend_from_slice(r.chunk.as_bytes());
    }
    out.extend_from_slice(r.suffix.as_bytes());
    out.push(b'\n');
    out
}

/// Run one setup step in the copy. Returns the case-relative path the step creates and
/// whether the step ran (false when it is restricted to another platform).
fn run_step(root: &Path, step: &SetupStep) -> io::Result<(Option<String>, bool)> {
    match step {
        SetupStep::Rename { from, to } => {
            fs::rename(root.join(from), root.join(to))?;
            Ok((Some(to.clone()), true))
        }
        SetupStep::GenerateBundle { recipe } => {
            let text = fs::read_to_string(root.join(recipe))?;
            let r: Recipe = serde_json::from_str(&text)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            let out = root.join(&r.output);
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&out, bundle_bytes(&r))?;
            Ok((Some(r.output.clone()), true))
        }
        SetupStep::Symlink {
            path,
            target,
            platform,
        } => {
            if !platform_matches(*platform) {
                return Ok((Some(path.clone()), false));
            }
            make_symlink(target, &root.join(path))?;
            Ok((Some(path.clone()), true))
        }
        SetupStep::Copy { from, to, platform } => {
            if !platform_matches(*platform) {
                return Ok((Some(to.clone()), false));
            }
            fs::copy(root.join(from), root.join(to))?;
            Ok((Some(to.clone()), true))
        }
    }
}

fn platform_matches(p: Option<Platform>) -> bool {
    match p {
        None => true,
        Some(Platform::Unix) => cfg!(unix),
    }
}

#[cfg(unix)]
fn make_symlink(target: &str, at: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, at)
}

#[cfg(not(unix))]
fn make_symlink(_target: &str, _at: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "symbolic links are created on Unix only",
    ))
}

/// The scope of a finding at `location` with its source at `source`, as a scan gives it: test
/// when its location is in test scope or its source is in test code. Every import of a fixture
/// scan is known, so this is the whole rule of `hunterkai_engine::test_scope`.
fn scope_of(scope: &TestScope, location: &str, source: Option<&str>) -> FindingScope {
    if scope.contains(location) || source.is_some_and(|s| scope.is_test_code(s)) {
        FindingScope::Test
    } else {
        FindingScope::Production
    }
}

/// Findings of a scan, with paths mapped to fixture keys.
fn reported(scan: &Scan, to_key: &dyn Fn(&str) -> String) -> Vec<Reported> {
    let mut out: Vec<Reported> = Vec::new();
    let scope = &scan.test_scope;
    for c in &scan.flow.candidates {
        out.push(Reported {
            file: to_key(&c.sink.path),
            line: c.sink.span.start_line,
            class: c.class,
            claim: ClaimType::Flow,
            source: Some((to_key(&c.source.path), c.source.span.start_line)),
            rule: c.sink_atom.clone(),
            scope: scope_of(scope, &c.sink.path, Some(&c.source.path)),
        });
    }
    for p in &scan.flow.assists {
        out.push(Reported {
            file: to_key(&p.location.path),
            line: p.location.span.start_line,
            class: p.class,
            claim: ClaimType::Fact,
            source: None,
            rule: p.kind.clone(),
            scope: scope_of(scope, &p.location.path, None),
        });
    }
    for m in &scan.misuse {
        out.push(Reported {
            file: to_key(&m.path),
            line: m.finding.span.start_line,
            class: m.finding.class,
            claim: ClaimType::Misuse,
            source: None,
            rule: m.finding.rule_id.clone(),
            scope: match m.finding.class {
                VulnClass::HardcodedSecret
                    if scope.contains_secret(&m.path, m.finding.span.start_byte) =>
                {
                    FindingScope::Test
                }
                _ => scope_of(scope, &m.path, None),
            },
        });
    }
    out.sort();
    out.dedup();
    out
}

fn status_tag(s: &FileStatus) -> &'static str {
    match s {
        FileStatus::Analysed => "analysed",
        FileStatus::Partial { .. } => "partial",
        FileStatus::Crashed { .. } => "crashed",
        FileStatus::Capped { .. } => "capped",
        FileStatus::Skipped { .. } => "skipped",
        FileStatus::NotAnalysed { .. } => "not-analysed",
    }
}

fn reason_id(r: PartialReason) -> &'static str {
    match r {
        PartialReason::ParseErrors => "parse-errors",
        PartialReason::DepthLimit => "depth-limit",
        PartialReason::UnsupportedConstructs => "unsupported-constructs",
    }
}

fn rule_id(r: SkipRule) -> String {
    serde_json::to_value(r)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{r:?}"))
}

/// Check one ledger expectation against the scan.
fn ledger_check(scan: &Scan, e: &Expect<'_>, l: &LedgerSpec) -> Check {
    let row = scan.files.iter().find(|f| f.path == e.scanned);
    let mut problems: Vec<String> = Vec::new();
    if let Some(dir) = &l.skipped_dir {
        if row.is_some() {
            problems.push("the file has a row of its own".into());
        }
        let on_path = scan
            .skipped_dirs
            .iter()
            .find(|d| e.scanned.starts_with(&format!("{}/", d.path)));
        match on_path {
            None => problems.push(format!(
                "no skipped directory on its path (expected {})",
                printable(dir)
            )),
            Some(d) => {
                let rules = l.rule.as_ref().map(|r| r.to_vec()).unwrap_or_default();
                if !rules.is_empty() && !rules.contains(&rule_id(d.rule)) {
                    problems.push(format!(
                        "directory {} is skipped by rule {}, expected {}",
                        printable(&d.path),
                        rule_id(d.rule),
                        rules.join(" or ")
                    ));
                }
            }
        }
    } else {
        match row {
            None => problems.push("the file has no row".into()),
            Some(r) => {
                let tag = status_tag(&r.status);
                if let Some(want) = &l.status {
                    let want = want.to_vec();
                    if !want.iter().any(|w| w == tag) {
                        problems.push(format!("status {tag}, expected {}", want.join(" or ")));
                    }
                }
                if let (Some(reason), FileStatus::Partial { reason: got, .. }) =
                    (&l.reason, &r.status)
                    && reason_id(*got) != reason
                {
                    problems.push(format!(
                        "partial for {}, expected {reason}",
                        reason_id(*got)
                    ));
                }
                if let (Some(rules), FileStatus::Skipped { rule }) = (&l.rule, &r.status) {
                    let rules = rules.to_vec();
                    if !rules.contains(&rule_id(*rule)) {
                        problems.push(format!(
                            "skipped by rule {}, expected {}",
                            rule_id(*rule),
                            rules.join(" or ")
                        ));
                    }
                }
            }
        }
    }
    let outcome = if problems.is_empty() {
        Outcome::LedgerMatches
    } else {
        Outcome::LedgerDiffers
    };
    Check {
        kind: CheckKind::Ledger,
        file: e.key.clone(),
        line: None,
        class: None,
        outcome,
        detail: problems.join("; "),
    }
}

fn describe_sources(hits: &[&Reported]) -> String {
    let mut v: Vec<String> = hits
        .iter()
        .filter_map(|r| r.source.as_ref())
        .map(|(f, l)| format!("{}:{l}", printable(f)))
        .collect();
    v.sort();
    v.dedup();
    if v.is_empty() {
        "no source".into()
    } else {
        v.join(", ")
    }
}

/// Match one case's reported findings against its expectations (rules 2 to 5).
fn match_findings(expects: &[Expect<'_>], found: &[Reported], checks: &mut Vec<Check>) {
    let mut accounted = vec![false; found.len()];
    for e in expects {
        for f in &e.findings {
            let hits: Vec<(usize, &Reported)> = found
                .iter()
                .enumerate()
                .filter(|(_, r)| r.file == e.key && r.class == f.class && r.line == f.sink.line)
                .collect();
            for (i, _) in &hits {
                accounted[*i] = true;
            }
            let hit_refs: Vec<&Reported> = hits.iter().map(|(_, r)| *r).collect();
            let (outcome, detail) = if f.expected_miss {
                if hits.is_empty() {
                    (Outcome::ExpectedMiss, f.reason.clone().unwrap_or_default())
                } else {
                    (
                        Outcome::MissReported,
                        format!(
                            "reported by {}; the expected_miss entry can be updated",
                            rules_of(&hit_refs)
                        ),
                    )
                }
            } else if hits.is_empty() {
                (Outcome::Missed, f.note.clone().unwrap_or_default())
            } else if let Some(src) = &f.source {
                let src_file = src.path.clone().unwrap_or_else(|| e.key.clone());
                let lines: Vec<u32> = std::iter::once(src.line)
                    .chain(src.alt.as_ref().map(|a| a.line))
                    .collect();
                let ok = hit_refs.iter().any(|r| {
                    r.source
                        .as_ref()
                        .is_some_and(|(sf, sl)| *sf == src_file && lines.contains(sl))
                });
                if ok {
                    (Outcome::Detected, rules_of(&hit_refs))
                } else {
                    (
                        Outcome::SourceMismatch,
                        format!(
                            "expected a source at {}:{}, reported sources: {}",
                            printable(&src_file),
                            lines
                                .iter()
                                .map(u32::to_string)
                                .collect::<Vec<_>>()
                                .join(" or "),
                            describe_sources(&hit_refs)
                        ),
                    )
                }
            } else {
                (Outcome::Detected, rules_of(&hit_refs))
            };
            checks.push(Check {
                kind: CheckKind::Finding,
                file: e.key.clone(),
                line: Some(f.sink.line),
                class: Some(f.class),
                outcome,
                detail,
            });
            if let Some(want) = f.scope {
                checks.push(scope_check(e, f, want, &hit_refs));
            }
        }
        for k in e.known_false_positives {
            let hits: Vec<(usize, &Reported)> = found
                .iter()
                .enumerate()
                .filter(|(_, r)| r.file == e.key && r.class == k.class && r.line == k.sink.line)
                .collect();
            for (i, _) in &hits {
                accounted[*i] = true;
            }
            let outcome = if hits.is_empty() {
                Outcome::KnownFalsePositiveGone
            } else {
                Outcome::KnownFalsePositive
            };
            checks.push(Check {
                kind: CheckKind::KnownFalsePositive,
                file: e.key.clone(),
                line: Some(k.sink.line),
                class: Some(k.class),
                outcome,
                detail: k.reason.clone(),
            });
        }
    }
    // Rule 4: everything else is a false positive, one check per file, line and class.
    let mut extra: BTreeMap<(String, u32, VulnClass), Vec<&Reported>> = BTreeMap::new();
    for (i, r) in found.iter().enumerate() {
        if !accounted[i] {
            extra
                .entry((r.file.clone(), r.line, r.class))
                .or_default()
                .push(r);
        }
    }
    for ((file, line, class), rs) in extra {
        checks.push(Check {
            kind: CheckKind::FalsePositive,
            file,
            line: Some(line),
            class: Some(class),
            outcome: Outcome::FalsePositive,
            detail: format!(
                "reported by {}; sources: {}",
                rules_of(&rs),
                describe_sources(&rs)
            ),
        });
    }
}

/// The scope check of an expected finding that names its scope: one of the findings reported for
/// it has that scope.
fn scope_check(e: &Expect<'_>, f: &FindingSpec, want: FindingScope, hits: &[&Reported]) -> Check {
    let scope_name = |s: FindingScope| match s {
        FindingScope::Production => "production",
        FindingScope::Test => "test",
    };
    let (outcome, detail) = if hits.iter().any(|r| r.scope == want) {
        (Outcome::ScopeMatches, String::new())
    } else if hits.is_empty() {
        (
            Outcome::ScopeDiffers,
            format!("not reported; expected in {} scope", scope_name(want)),
        )
    } else {
        (
            Outcome::ScopeDiffers,
            format!(
                "reported in {} scope, expected {}",
                scope_name(hits[0].scope),
                scope_name(want)
            ),
        )
    };
    Check {
        kind: CheckKind::Scope,
        file: e.key.clone(),
        line: Some(f.sink.line),
        class: Some(f.class),
        outcome,
        detail,
    }
}

fn rules_of(hits: &[&Reported]) -> String {
    let mut v: Vec<&str> = hits.iter().map(|r| r.rule.as_str()).collect();
    v.sort_unstable();
    v.dedup();
    v.join(", ")
}

/// Scan one case and check it.
pub fn run_case(
    corpus: &Corpus,
    case: &str,
    specs: &SpecSet,
    flow: &FlowOptions,
) -> Result<CaseRun, PipelineError> {
    let exp = &corpus.expectations;
    let Some(spec) = exp.cases.get(case) else {
        return Err(PipelineError::Setup(format!(
            "case {} is not in expected.yaml",
            printable(case)
        )));
    };
    let work = tempfile::Builder::new()
        .prefix("hunterkai-conformance-")
        .tempdir()
        .map_err(|e| PipelineError::Setup(format!("cannot create a scan directory: {e}")))?;
    let root = work.path().join("case");
    fs::create_dir_all(&root)
        .and_then(|_| copy_case(&corpus.root.join(case), &root))
        .map_err(|e| PipelineError::Setup(format!("cannot copy case {case}: {e}")))?;
    let (skipped_paths, skipped_steps) = run_setup(&root, spec)
        .map_err(|e| PipelineError::Setup(format!("setup of case {case} failed: {e}")))?;
    let scan = pipeline::with_analysis_stack(|| pipeline::scan_directory(&root, specs, flow))??;

    let prefix = key_prefix(corpus, case);
    // Files moved by setup: scanned path -> fixture key.
    let mut moved: BTreeMap<String, String> = BTreeMap::new();
    let mut expects: Vec<Expect<'_>> = Vec::new();
    for (key, f) in exp.files.iter().filter(|(_, f)| f.case == case) {
        let scanned_key = f.scanned_path.clone().unwrap_or_else(|| key.clone());
        let scanned = scanned_key
            .strip_prefix(&format!("{prefix}/"))
            .unwrap_or(&scanned_key)
            .to_string();
        if f.scanned_path.is_some() {
            moved.insert(scanned.clone(), key.clone());
        }
        expects.push(Expect {
            key: key.clone(),
            scanned,
            findings: f.findings.clone(),
            known_false_positives: &f.known_false_positives,
            ledger: f.ledger.as_ref(),
            generated: false,
            bytes: None,
        });
    }
    let mut not_on_this_platform: Vec<String> = Vec::new();
    for g in &spec.generated {
        let key = join_key(&prefix, &g.path);
        let findings = match (&g.findings, &g.copy_of) {
            (GeneratedFindings::List(list), _) => list.clone(),
            (GeneratedFindings::SameAs(_), Some(orig)) => exp
                .files
                .get(&join_key(&prefix, orig))
                .map(|f| f.findings.clone())
                .unwrap_or_default(),
            (GeneratedFindings::SameAs(_), None) => Vec::new(),
        };
        if skipped_paths.contains(&g.path) {
            not_on_this_platform.extend(unrun_check_ids(
                &key,
                &findings,
                g.ledger.is_some(),
                g.bytes.is_some(),
            ));
            continue;
        }
        expects.push(Expect {
            key,
            scanned: g.path.clone(),
            findings,
            known_false_positives: &[],
            ledger: g.ledger.as_ref(),
            generated: true,
            bytes: g.bytes,
        });
    }
    let to_key = |p: &str| -> String {
        match moved.get(p) {
            Some(k) => k.clone(),
            None => join_key(&prefix, p),
        }
    };
    let found = reported(&scan, &to_key);
    let mut checks: Vec<Check> = Vec::new();
    match_findings(&expects, &found, &mut checks);
    for e in &expects {
        if let Some(l) = e.ledger {
            checks.push(ledger_check(&scan, e, l));
        }
        if let (true, Some(want)) = (e.generated, e.bytes) {
            let got = fs::metadata(root.join(&e.scanned)).map(|m| m.len()).ok();
            let ok = got == Some(want);
            checks.push(Check {
                kind: CheckKind::Size,
                file: e.key.clone(),
                line: None,
                class: None,
                outcome: if ok {
                    Outcome::SizeMatches
                } else {
                    Outcome::SizeDiffers
                },
                detail: format!("{want} bytes expected, {got:?} written"),
            });
        }
    }
    checks.sort_by_key(|c| c.id());
    not_on_this_platform.sort();
    not_on_this_platform.dedup();
    Ok(CaseRun {
        case: case.to_string(),
        checks,
        skipped_steps,
        not_on_this_platform,
    })
}

/// The ids of the checks a generated file would get had its setup step run: one per expected
/// finding, the ledger check when it has a ledger expectation, and the size check when it has
/// an expected size. A reported finding no expectation accounts for cannot be known without
/// the scan, so false positives have no id here.
fn unrun_check_ids(file: &str, findings: &[FindingSpec], ledger: bool, size: bool) -> Vec<String> {
    // The outcome is not part of an id; any one will do.
    let id = |kind: CheckKind, line: Option<u32>, class: Option<VulnClass>| {
        Check {
            kind,
            file: file.to_string(),
            line,
            class,
            outcome: Outcome::Missed,
            detail: String::new(),
        }
        .id()
    };
    let mut out: Vec<String> = findings
        .iter()
        .map(|f| id(CheckKind::Finding, Some(f.sink.line), Some(f.class)))
        .collect();
    if ledger {
        out.push(id(CheckKind::Ledger, None, None));
    }
    if size {
        out.push(id(CheckKind::Size, None, None));
    }
    out
}

/// Run a case's setup steps. Returns the paths whose creating step was skipped on this
/// platform, and a description of each skipped step.
fn run_setup(root: &Path, spec: &CaseSpec) -> io::Result<(BTreeSet<String>, Vec<String>)> {
    let mut skipped_paths = BTreeSet::new();
    let mut skipped_steps = Vec::new();
    for step in &spec.setup {
        let (created, ran) = run_step(root, step)?;
        if !ran {
            skipped_steps.push(format!("{step:?}"));
            skipped_paths.extend(created);
        }
    }
    Ok((skipped_paths, skipped_steps))
}

/// Every case's checks.
pub struct FixtureReport {
    pub runs: Vec<CaseRun>,
}

impl FixtureReport {
    /// Every check of every case, sorted by id.
    pub fn checks(&self) -> Vec<&Check> {
        let mut v: Vec<&Check> = self.runs.iter().flat_map(|r| r.checks.iter()).collect();
        v.sort_by_key(|c| c.id());
        v
    }

    /// The ids of every check not run on this platform ([`CaseRun::not_on_this_platform`]).
    pub fn not_on_this_platform(&self) -> BTreeSet<String> {
        self.runs
            .iter()
            .flat_map(|r| r.not_on_this_platform.iter().cloned())
            .collect()
    }
}

/// Run every case on a few threads; the report lists cases in order.
pub fn run_corpus(
    corpus: &Corpus,
    specs: &SpecSet,
    flow: &FlowOptions,
) -> Result<FixtureReport, PipelineError> {
    let cases = corpus.cases();
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 4);
    let chunk = cases.len().div_ceil(workers).max(1);
    let parts: Vec<Result<Vec<CaseRun>, PipelineError>> = std::thread::scope(|scope| {
        let handles: Vec<_> = cases
            .chunks(chunk)
            .map(|part| {
                scope.spawn(move || {
                    part.iter()
                        .map(|c| run_case(corpus, c, specs, flow))
                        .collect::<Result<Vec<_>, _>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .map_err(|_| PipelineError::Thread("a fixture worker panicked".into()))?
            })
            .collect()
    });
    let mut runs = Vec::new();
    for p in parts {
        runs.extend(p?);
    }
    Ok(FixtureReport { runs })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundles_follow_the_recipe() {
        let r = Recipe {
            output: "out.js".into(),
            target_bytes: 20,
            prefix: "ab".into(),
            chunk: "xyz".into(),
            suffix: "q".into(),
        };
        let b = bundle_bytes(&r);
        // 2 + 3k + 1 + 1 >= 20 -> k = 6.
        assert_eq!(b.len(), 2 + 18 + 1 + 1);
        assert!(b.starts_with(b"ab"));
        assert!(b.ends_with(b"q\n"));
        assert_eq!(b.iter().filter(|&&c| c == b'\n').count(), 1);
    }

    #[test]
    fn a_step_for_another_platform_is_skipped_and_its_checks_keep_their_ids() {
        assert!(platform_matches(None));
        assert_eq!(platform_matches(Some(Platform::Unix)), cfg!(unix));
        let findings: Vec<FindingSpec> = serde_yaml_ng::from_str(
            "- {class: sql-injection, claim: flow, sink: {line: 7, text: run}}\n\
             - {class: ssrf, claim: flow, sink: {line: 9, text: get}}\n",
        )
        .expect("finding specs");
        assert_eq!(
            unrun_check_ids("py/case/made.py", &findings, true, true),
            vec![
                "finding py/case/made.py:7 sql-injection".to_string(),
                "finding py/case/made.py:9 ssrf".to_string(),
                "ledger py/case/made.py".to_string(),
                "size py/case/made.py".to_string(),
            ]
        );
        assert!(unrun_check_ids("py/case/made.py", &[], false, false).is_empty());
    }

    #[test]
    fn ids_escape_control_and_bidi_characters() {
        let c = Check {
            kind: CheckKind::Finding,
            file: "a\u{1b}[31m\u{202e}.py".into(),
            line: Some(3),
            class: Some(VulnClass::SqlInjection),
            outcome: Outcome::Detected,
            detail: String::new(),
        };
        assert_eq!(c.id(), "finding a\\u{1b}[31m\\u{202e}.py:3 sql-injection");
    }

    #[test]
    fn languages_follow_extensions() {
        assert_eq!(language_of("js/x/a.tsx"), "tsx");
        assert_eq!(family_of("js/x/a.vue"), "js");
        assert_eq!(family_of("python/x/a.py"), "python");
        assert_eq!(family_of("hostile/x/.hunterkai/config.yml"), "other");
    }
}
