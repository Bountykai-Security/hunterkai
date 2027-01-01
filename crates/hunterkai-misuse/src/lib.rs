//! Local misuse rules and GitHub Actions workflow rules.
//!
//! These rules find dangerous patterns that need no data flow: a weak hash or cipher, TLS
//! verification turned off, an insecure random value used as a token, JWT verification off, a
//! hard-coded secret, debug mode, permissive CORS with credentials, insecure cookie flags, CSRF
//! protection disabled, an XML parser that resolves external entities, a regex with nested
//! quantifiers, and risky workflow patterns. A finding means **misuse present**: the pattern is
//! in the code. It never claims the code is exploitable.
//!
//! # Data-driven
//!
//! Every rule is data, embedded at build time from `rules/misuse/**/*.yaml`,
//! `rules/secrets.yaml` and `rules/workflows.yaml`. This crate is a generic executor:
//!
//! * **code rules**: tree-sitter queries (with `#eq?`, `#match?` and friends) over the parsed
//!   units, plus a small set of predicate kinds (API paths through imports and simple aliases,
//!   argument and value tests, name, context and enclosing-binding regexes, enclosing scopes,
//!   file-level imports, calls and text, secret values, nested quantifiers, enumeration
//!   entries, and how a value is used inside its function: cut short, hashing only constants or
//!   named public values, read only for some fields). A rule can also list requirements that
//!   must hold before it reports (a security use of a digest), and contexts that hold a finding
//!   at Plausible instead of misuse present and say why. Literal tests read a module constant as
//!   its literal. Identical patterns of different rules are compiled once and shared;
//! * **text rules**: regular expressions over raw bytes (known secret formats);
//! * **config rules**: `key = value` entries of configuration files;
//! * **workflow rules**: GitHub Actions YAML parsed with `serde_yaml_ng`, with workflow
//!   expressions analysed by the value they produce.
//!
//! No library, framework or application is named in this crate's code. `rules/README.md`
//! describes the rule format.
//!
//! # Safety
//!
//! * Secrets are masked everywhere: findings carry a [`MaskedSecret`] (prefix, length, hash),
//!   and every snippet has the file's secret ranges replaced by their masked form. Those are
//!   more than the reported secrets: every other place the file writes one of them, values
//!   written the way credentials are, which no rule reports, and every string literal where a
//!   bound cut the queries of the code rules (`masking.rs`). The raw value is never stored in any
//!   output field.
//! * Messages and titles are engine-written rule text; repository text appears only in
//!   `snippet` and `symbol`, which renderers must escape.
//! * Every walk is bounded; work bounds that are hit are listed in [`MisuseReport::capped`],
//!   and checks that could not run at all in [`MisuseReport::not_checked`]. The value-use
//!   predicates index each unit's names once and share one work budget per unit, so their cost
//!   stays linear in what they read; a value-use check that hits a bound answers "no" (an
//!   `unless` filter then keeps the match) and adds a capped row for its rule. A requirement
//!   that hits a bound holds instead, so the match is kept, and also adds a capped row. A name,
//!   literal, chain or pattern past what is read of one adds a `syntax-reading` capped row.
//!   Malformed, huge, minified or non-UTF-8 input never panics.
//! * Output is deterministic: findings are sorted by position, then rule id. One rule reports
//!   one site once: a hit nested inside another hit of the same rule is merged into it.

mod bindings;
mod catalog;
mod certificate_read;
mod code;
mod config;
mod context;
mod decisions;
mod development;
mod exports;
mod functions;
mod github_expressions;
mod index;
mod joined_text;
mod labels;
mod lazy_regex;
mod local_address;
mod masking;
mod names;
mod nodes;
mod own_mark;
mod patterns;
mod predicates;
mod project_use;
mod reading;
mod redos;
mod request_nonce;
mod rule_pack;
mod same_decision;
mod schema;
mod secrets;
mod security_use;
mod seeds;
mod settings;
mod surroundings;
mod syntax;
mod tables;
mod test_data;
mod text;
mod tokens;
mod unspaced;
mod value_uses;
mod workflow;

#[cfg(test)]
pub(crate) mod selftest;
#[cfg(test)]
mod test_code;

pub use catalog::builtin_rules_hash;
pub use code::QUERY_LIMIT;
pub use decisions::decisions_of;
pub use development::{DevelopmentSettings, DevelopmentSign, TEST_SETTINGS_NOTE};
pub use masking::DetectedSecrets;
pub use project_use::ProjectUses;
pub use rule_pack::RulePack;
pub use seeds::{
    SeedProgram, SeedRuns, is_for_development, lists_tasks, may_declare_seeds, seed_runs,
    speaks_of_seeds,
};
pub use settings::{
    BaseClass, GivenIn, Holding, Home, Module, RefusedName, ReportedUse, SettingAnswer,
    SettingQuestion, SettingQuestions, SettingSurvey, SettingValue, TokenParameter, ValuePlace,
    Within, gives_environment,
};
pub use test_data::TestData;

use std::cell::OnceCell;
use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::ops::Range;
use std::time::Duration;

use hunterkai_core::record::MaskedSecret;
use hunterkai_core::{BlockingCause, ByteRange, FileKind, Lang, Span, VulnClass};
use hunterkai_parse::Parsed;
use serde::{Deserialize, Serialize};

use crate::catalog::{AroundEntry, Body, Catalog, EntryRemark, EntryTest, Rule, catalog};
use crate::context::{FileContext, UnitContext};
use crate::predicates::PresentBySetting;
use crate::secrets::{Around, Check, SecretFilter};
use crate::tables::Tables;
use crate::text::{LineIndex, SecretRange};

/// Most findings one rule reports in one file.
const MAX_FINDINGS_PER_RULE: usize = 100;

/// One file to check.
pub struct FileInput<'a> {
    /// Repository-relative path, forward slashes.
    pub path: &'a str,
    /// What the file is; code rules run on code kinds, workflow rules on workflow files.
    pub kind: FileKind,
    /// The file's bytes (the same bytes the units were parsed from).
    pub bytes: &'a [u8],
    /// Parsed code units (empty for files that are not code).
    pub units: &'a [Parsed],
}

/// Options for [`check_file_with`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckOptions {
    /// Also apply production-only rules to test, fixture, example, sample-data and build-tool
    /// paths.
    pub include_non_production: bool,
    /// What the other files answered to the questions of an earlier check of this one
    /// ([`MisuseReport::questions`]).
    pub answers: Vec<SettingAnswer>,
    /// How long the queries of the code rules may take on the file before they are stopped (a
    /// capped row); [`QUERY_LIMIT`] when not set.
    pub query_limit: Option<Duration>,
}

/// One misuse finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MisuseFinding {
    /// Rule id, for example `py.weak-hash`.
    pub rule_id: String,
    /// The vulnerability class the rule belongs to.
    pub class: VulnClass,
    /// The misuse site.
    pub span: Span,
    /// Enclosing function or class (`Class.method`), or the workflow job (`jobs.build`).
    /// Repository text: escape before display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Engine-written title.
    pub title: String,
    /// Engine-written explanation; never contains repository text.
    pub message: String,
    /// Fix-note id: `rules/fix-notes/<id>.md`.
    pub fix_note: String,
    /// Why the finding is held at Plausible: the rule's `plausible` context that holds, which
    /// the message explains. None: misuse present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_cause: Option<BlockingCause>,
    /// The detected secret, masked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<MaskedSecret>,
    /// One line of source at the site, capped in length, with secrets masked. Repository
    /// text: escape before display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    /// The source text of the span itself, capped in length, with secrets masked and control
    /// characters (including newlines) turned into spaces. This is the text for
    /// `hunterkai_core::record::Location::snippet` and for the occurrence id's site text; never
    /// slice the raw bytes for either. Repository text: escape before display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_text: Option<String>,
    /// The finding stands only when some source file of the scan shows the use its rule names
    /// (`project_use`). One file's check cannot tell: [`ProjectUses::keeps`] decides once every
    /// file was checked.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub needs_project_use: bool,
    /// The functions that hand on the value the finding is about: those that return it, and
    /// those that give such a function their own parameters. Nothing this file does with it is a
    /// misuse, so the finding stands only when another file names one of them;
    /// [`ProjectUses::keeps`] decides. Repository text.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub returned_by: Vec<String>,
    /// What the file says about the settings the finding lies in: signs that they are for
    /// development. [`DevelopmentSettings::hold`] takes them out, and holds the finding at
    /// Plausible when the other files of the scan confirm one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub development: Vec<DevelopmentSign>,
}

/// A work bound hit while checking a file; the engine records it as a `capped` ledger row.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Capped {
    /// The rule id, or the stage (`code-rules`, `config-entries`, `secret-masking`,
    /// `syntax-reading`, `workflow-rules`).
    pub stage: String,
    /// Engine-written description of the bound.
    pub bound: String,
}

impl Capped {
    pub(crate) fn new(stage: impl Into<String>, bound: impl Into<String>) -> Capped {
        Capped {
            stage: stage.into(),
            bound: bound.into(),
        }
    }
}

/// A group of checks that could not run on a file at all (for example a workflow file that is
/// not valid YAML). The engine records it as a partially analysed file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NotChecked {
    /// The stage (`workflow-rules`).
    pub stage: String,
    /// Engine-written reason.
    pub reason: String,
}

/// Everything [`check_file_with`] found about one file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MisuseReport {
    /// Findings, sorted by position, then rule id; at most 100 per rule.
    pub findings: Vec<MisuseFinding>,
    /// Work bounds hit (sorted, without duplicates).
    pub capped: Vec<Capped>,
    /// Checks that could not run at all, and why.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_checked: Vec<NotChecked>,
    /// The path is test, fixture, example, sample-data or build-tool code: production-only
    /// rules were not applied (unless [`CheckOptions::include_non_production`] was set).
    pub non_production: bool,
    /// Every range of the file that no quoted text may show, sorted and disjoint: the secrets the
    /// rules detected (those of hits that were merged or dropped beyond a cap too), every other
    /// place the file writes one of them, values written the way credentials are, which no rule
    /// reports, and every string literal where a bound cut the queries of the code rules. The
    /// engine masks these ranges in every snippet it takes from the file
    /// ([`masked_site_text`]). No raw value is kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretSpan>,
    /// What the other files are asked about the settings that hold findings of this one at
    /// Plausible, sorted. One that gives such a setting an insecure default leaves the finding
    /// misuse present: check the file again with the answers ([`SettingSurvey`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub questions: Vec<SettingQuestion>,
    /// The rules whose `project_use` this code file's text shows, for [`ProjectUses`]. `None`
    /// when the text was not checked: the file is not code, or its check failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_uses: Option<Vec<String>>,
    /// The names that the file imports and does nothing with but refuse their value, sorted, for
    /// [`DevelopmentSettings::add_refused`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused: Vec<RefusedName>,
}

/// Where a secret's value lies in a file, and its masked form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretSpan {
    /// Byte range of the value.
    pub range: ByteRange,
    pub masked: MaskedSecret,
}

impl SecretSpan {
    /// All of a file as one range, for a file whose secrets could not be looked for: which part of
    /// its text is one is not known, so none of it is quoted.
    pub fn whole_file(bytes: &[u8]) -> SecretSpan {
        SecretSpan::of(masking::whole(bytes, 0..bytes.len()))
    }

    fn of(s: SecretRange) -> SecretSpan {
        SecretSpan {
            range: ByteRange {
                start: clamp_u32(s.range.start),
                end: clamp_u32(s.range.end),
            },
            masked: s.masked,
        }
    }
}

/// What a rule looks at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleLanguage {
    /// Python source.
    Python,
    /// JavaScript source (and script blocks of Vue and Svelte components).
    Javascript,
    /// TypeScript source.
    Typescript,
    /// TSX source.
    Tsx,
    /// GitHub Actions workflow files.
    GithubActions,
    /// Configuration files (`.env`, INI, YAML, JSON, TOML, properties).
    Config,
    /// The raw text of any file.
    AnyFile,
}

/// A rule, for listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleInfo {
    /// Rule id, for example `js.tls-verify-disabled`.
    pub id: String,
    /// The vulnerability class of the rule's findings.
    pub class: VulnClass,
    /// Engine-written title.
    pub title: String,
    /// Fix-note id: `rules/fix-notes/<id>.md`.
    pub fix_note: String,
    /// What the rule looks at.
    pub languages: Vec<RuleLanguage>,
    /// True when the rule skips test, fixture, example, sample-data and build-tool paths by
    /// default.
    pub production_only: bool,
    /// True when the rule is held for review: on ordinary code it still raises more false alarms
    /// than real findings, so its findings are at most Plausible.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub held_for_review: bool,
}

/// Every shipped rule, sorted by id.
pub fn rules() -> Vec<RuleInfo> {
    rules_of(catalog())
}

/// Every rule of a catalog, sorted by id.
fn rules_of(cat: &Catalog) -> Vec<RuleInfo> {
    cat.rules
        .iter()
        .map(|r| RuleInfo {
            id: r.id.clone(),
            class: r.class,
            title: r.title.clone(),
            fix_note: r.fix_note.clone(),
            languages: r.languages.clone(),
            production_only: r.production_only,
            held_for_review: r.held_for_review,
        })
        .collect()
}

/// Load the shipped rules now instead of on the first check. A long-lived process calls this
/// once at start-up, so the time it takes is not charged to the first file checked. The
/// patterns of the code rules are read per grammar, when a file of that grammar is first checked
/// or when [`prepare_grammars`] asks for them.
pub fn prepare() {
    let _ = catalog();
}

/// Read the code-rule patterns of these grammars now, if they were not read yet (each grammar
/// once per process).
pub fn prepare_grammars(langs: &[Lang]) {
    catalog().prepare(langs);
}

/// Problems found while loading the shipped rule files (empty in a correct build), with the
/// queries of every grammar compiled first. A rule with a problem is left out of the checks it
/// concerns: all of them for a problem in its definition, one grammar's for a query problem.
pub fn rule_errors() -> Vec<String> {
    catalog::Catalog::checked().all_errors()
}

/// Check one file with the default options and return its findings. The engine should call
/// [`check_file_with`] instead: its report also lists the work bounds hit and the checks that
/// could not run, which belong in the coverage ledger.
pub fn check_file(input: &FileInput<'_>) -> Vec<MisuseFinding> {
    check_file_with(input, &CheckOptions::default()).findings
}

/// A finding before positions, snippets and masking are rendered.
pub(crate) struct Hit {
    pub rule: usize,
    pub range: Range<usize>,
    /// The code unit it was found in (for its enclosing symbol).
    pub unit: Option<usize>,
    pub symbol: Option<String>,
    pub secret: Option<SecretRange>,
    /// Data-written detail appended to the message.
    pub detail: Option<String>,
    /// See [`MisuseFinding::needs_project_use`].
    pub needs_project_use: bool,
    /// See [`MisuseFinding::returned_by`].
    pub returned_by: Vec<String>,
    /// See [`MisuseFinding::development`].
    pub development: Vec<DevelopmentSign>,
    /// The match depends on settings and is present all the same.
    pub present: Option<PresentBySetting>,
    /// The sentence that the message begins with when the finding is not held.
    pub remark: Option<String>,
    /// The context that keeps the finding at Plausible, if one holds.
    pub held: Option<Held>,
    /// The questions of a context that no other file has confirmed yet.
    pub asked: Vec<SettingQuestion>,
    /// Another place of the file that belongs to the same decision.
    pub also: Option<same_decision::Also>,
}

/// Why a match is held at Plausible.
pub(crate) struct Held {
    pub cause: BlockingCause,
    /// The sentence put before the rule's message; `{setting}` in it stands for the setting.
    pub note: String,
    /// The setting that switches the misuse on, when that is the context.
    pub switch: Option<settings::Switch>,
}

impl Held {
    /// The one of two contexts that the code does not undo; the first when both or neither
    /// stand. The other files are asked about the settings of both.
    fn strongest(a: Option<Held>, b: Option<Held>) -> Option<Held> {
        let undone = |h: &Held| h.switch.as_ref().is_some_and(settings::Switch::is_undone);
        let (mut held, other) = match (a, b) {
            (Some(a), Some(b)) if undone(&a) && !undone(&b) => (b, a),
            (Some(a), Some(b)) => (a, b),
            (a, b) => return a.or(b),
        };
        if let (Some(switch), Some(other)) = (&mut held.switch, &other.switch) {
            switch.questions.extend(other.questions.iter().cloned());
            switch.questions.sort();
            switch.questions.dedup();
        }
        Some(held)
    }
}

impl Hit {
    /// The rule's message for this match. A sentence before it says why the finding is held, or
    /// what the option depends on, and names the settings. A name is repository text: it is made
    /// of plain name characters only, and a value of a known secret format in it is masked.
    fn message(&self, rule: &Rule, cat: &Catalog, lines: &LineIndex) -> String {
        let message = match &self.detail {
            Some(d) => format!("{} Source: {d}.", rule.message),
            None => rule.message.clone(),
        };
        let (note, settings) = match (&self.held, &self.present) {
            (Some(held), _) => (&held.note, held.switch.as_ref().map(|s| &s.settings)),
            (None, Some(present)) => (&present.note, Some(&present.settings)),
            (None, None) => {
                return match &self.remark {
                    Some(remark) => format!("{remark} {message}"),
                    None => message,
                };
            }
        };
        let Some(settings) = settings.filter(|s| !s.is_empty()) else {
            return format!("{note} {message}");
        };
        let line = |at: usize| lines.span(at..at).start_line;
        let mut note = note.clone();
        if let (None, Some(at)) = (&self.held, self.present.as_ref().and_then(|p| p.value)) {
            note = note.replace("{line}", &line(at).to_string());
        }
        let note = note.replace("{setting}", &mask_text(cat, settings.describe(line)));
        let switch = self.held.as_ref().and_then(|h| h.switch.as_ref());
        let note = match switch.and_then(settings::Switch::named_elsewhere) {
            Some(elsewhere) => format!("{note} {}", mask_text(cat, elsewhere)),
            None => note,
        };
        // What the rule says holds only when the setting turns the option off.
        let case = if self.held.is_some() {
            "In that case: "
        } else {
            ""
        };
        format!("{note} {case}{message}")
    }
}

/// True when a repository-relative path is test, fixture, example, sample-data or build-tool
/// code by the shipped rules' `non-production` path set: code the deployed application does not
/// run.
pub fn is_non_production_path(path: &str) -> bool {
    catalog()
        .non_production
        .as_ref()
        .is_some_and(|g| g.is_match(path))
}

/// True when a repository-relative path is that of a build tool's script or settings, by the
/// shipped rules' `build-tools` path set. Such a file is on a non-production path and no test.
pub fn is_build_tool_path(path: &str) -> bool {
    catalog()
        .build_tools
        .as_ref()
        .is_some_and(|g| g.is_match(path))
}

/// True when the file name of a repository-relative path alone reads as that of a module of test
/// fixtures (`memberFixtures.ts`), by the shipped rules' `fixture-modules` path set. That proves
/// nothing: the rules for production code run on such a file, and the scan leaves their findings
/// out where it sees that test code, and nothing else, uses the module.
pub fn is_fixture_module_path(path: &str) -> bool {
    catalog()
        .fixture_modules
        .as_ref()
        .is_some_and(|g| g.is_match(path))
}

/// The classes by which libraries define test data, by the shipped rules.
pub fn test_data() -> Option<&'static TestData> {
    catalog().test_data.as_ref()
}

/// True when the file name of a repository-relative path alone reads as that of a module of
/// helpers for tests (`orderTestHelpers.js`), by the shipped rules' `test-helper-modules` path
/// set. That proves as little as the name of a module of fixtures does.
pub fn is_test_helper_path(path: &str) -> bool {
    catalog()
        .test_helper_modules
        .as_ref()
        .is_some_and(|g| g.is_match(path))
}

/// True when a framework runs the module at this path by its place, for whoever types its name,
/// by the shipped rules' `command-modules` path set.
pub fn is_command_path(path: &str) -> bool {
    catalog()
        .command_modules
        .as_ref()
        .is_some_and(|g| g.is_match(path))
}

/// True when a host may run the module at this path by its place, for whoever asks for its
/// address, by the shipped rules' `function-modules` path set. It has to export a function under
/// a name that is one for that ([`is_function_export`]).
pub fn is_function_path(path: &str) -> bool {
    catalog()
        .function_modules
        .as_ref()
        .is_some_and(|g| g.is_match(path))
}

/// True when a module gives a host the function to run under this name (the shipped rules'
/// `function-exports` regex).
pub fn is_function_export(name: &str) -> bool {
    let names = catalog().function_exports.as_ref();
    names.is_some_and(|names| names.is_match(name))
}

/// True when this package, by the name a Python module imports it under, has no other use than to
/// make data for tests (the shipped rules' `test-data-packages` regex).
pub fn is_test_data_package(name: &str) -> bool {
    let packages = catalog().test_data_packages.as_ref();
    packages.is_some_and(|packages| packages.is_match(name))
}

/// True when a class on a base with this name makes data for tests, in a module that imports such
/// a package (the shipped rules' `test-data-classes` regex). That proves as little as the name of
/// a module does ([`is_fixture_module_path`]), and means the same.
pub fn is_test_data_class(base: &str) -> bool {
    let classes = catalog().test_data_classes.as_ref();
    classes.is_some_and(|classes| classes.is_match(base))
}

/// True when the rule of this id is meant for production code only
/// ([`RuleInfo::production_only`]).
pub fn is_production_only(rule_id: &str) -> bool {
    // The catalog's rules are sorted by id.
    let rules = &catalog().rules;
    rules
        .binary_search_by(|r| r.id.as_str().cmp(rule_id))
        .is_ok_and(|i| rules.get(i).is_some_and(|r| r.production_only))
}

/// Check one file.
pub fn check_file_with(input: &FileInput<'_>, opts: &CheckOptions) -> MisuseReport {
    check_file_against(catalog(), input, opts)
}

/// Check one file with the rules of a catalog.
fn check_file_against(cat: &Catalog, input: &FileInput<'_>, opts: &CheckOptions) -> MisuseReport {
    reading::start();
    let non_production = cat
        .non_production
        .as_ref()
        .is_some_and(|g| g.is_match(input.path));
    let applies: Vec<bool> = cat
        .rules
        .iter()
        .map(|r| {
            let kind_ok = match &r.body {
                Body::Code(_) => input.kind.is_code(),
                Body::Text(_) | Body::Config(_) => true,
                Body::Workflow(_) => input.kind == FileKind::Workflow,
            };
            kind_ok && r.applies(input.path, non_production, opts.include_non_production)
        })
        .collect();

    let file = FileContext {
        bytes: input.bytes,
        units: input
            .units
            .iter()
            .map(|p| UnitContext::new(p, input.bytes))
            .collect(),
        answers: &opts.answers,
        path: input.path,
    };
    let mut hits = Vec::new();
    // The accepted secrets of hits past the most findings of a rule, and of those that went into
    // another finding: masked, not reported.
    let mut unreported = Vec::new();
    // The literals that the queries of the code rules did not come to: masked as well.
    let mut unread = Vec::new();
    let mut capped = Vec::new();
    let mut not_checked = Vec::new();

    if !file.units.is_empty() {
        let limit = opts.query_limit.unwrap_or(QUERY_LIMIT);
        unread = code::run(
            cat,
            &file,
            &applies,
            limit,
            &mut hits,
            &mut unreported,
            &mut capped,
        );
    }
    run_text_rules(
        cat,
        input.bytes,
        &applies,
        &mut hits,
        &mut unreported,
        &mut capped,
    );
    run_config_rules(
        cat,
        input.path,
        input.bytes,
        &applies,
        &mut hits,
        &mut unreported,
        &mut capped,
    );
    if input.kind == FileKind::Workflow {
        run_workflow_rules(
            cat,
            input.bytes,
            &applies,
            &mut hits,
            &mut capped,
            &mut not_checked,
        );
    }

    let accepted: Vec<SecretRange> = hits
        .iter()
        .filter_map(|h| h.secret.clone())
        .chain(unreported)
        .collect();
    let questions: BTreeSet<SettingQuestion> = hits
        .iter()
        .flat_map(|h| {
            let switch = h.held.as_ref().and_then(|held| held.switch.as_ref());
            let held = switch.map(|s| s.questions.as_slice()).unwrap_or_default();
            held.iter().chain(&h.asked).cloned()
        })
        .collect();
    let masked = masking::ranges(
        &file,
        input.kind.is_code(),
        &cat.secrets,
        accepted,
        unread,
        &mut capped,
    );
    let findings = render(cat, &file, input.bytes, hits, &masked, &mut capped);
    let secrets = masked.into_iter().map(SecretSpan::of).collect();
    let refused = development::refused_imports(cat, &file.units, &mut capped);
    capped.extend(reading::take());
    capped.sort();
    capped.dedup();
    not_checked.sort();
    MisuseReport {
        findings,
        capped,
        not_checked,
        non_production,
        secrets,
        questions: questions.into_iter().collect(),
        project_uses: input
            .kind
            .is_code()
            .then(|| project_use::shown_in(cat, input)),
        refused,
    }
}

fn clamp_u32(v: usize) -> u32 {
    u32::try_from(v).unwrap_or(u32::MAX)
}

/// The text of `range` in a file's bytes, ready to be a finding's snippet: at most 200 bytes of
/// source, every secret of `secrets` replaced by its masked form, any other value of a known
/// secret format or written the way credentials are masked too, and control characters (newlines
/// included) turned into spaces.
///
/// `secrets` are the ranges [`check_file_with`] reported for the same bytes
/// ([`MisuseReport::secrets`]), sorted and disjoint. Repository text: escape before display.
pub fn masked_site_text(bytes: &[u8], range: Range<usize>, secrets: &[SecretSpan]) -> String {
    mask_text(catalog(), site_text(bytes, range, secrets))
}

/// [`masked_site_text`] without the search for other values that look like secrets.
fn site_text(bytes: &[u8], range: Range<usize>, secrets: &[SecretSpan]) -> String {
    let from = secrets.partition_point(|s| s.range.end as usize <= range.start);
    let ranges: Vec<SecretRange> = secrets
        .iter()
        .skip(from)
        .take_while(|s| (s.range.start as usize) < range.end)
        .map(|s| SecretRange {
            range: s.range.start as usize..s.range.end as usize,
            masked: s.masked.clone(),
        })
        .collect();
    text::site_text(bytes, range, &ranges)
}

/// Mask every value in `text` that a known-format secret rule matches, and every value written
/// the way credentials are: a `Bearer` value, the password of a URL, a quoted value given to a
/// credential name (prefix, length and hash only). For repository text that did not come from
/// [`masked_site_text`], such as names.
pub fn mask_known_secrets(text: &str) -> String {
    mask_text(catalog(), text.to_string())
}

/// Run the text rules. A rule reports its first [`MAX_FINDINGS_PER_RULE`] findings; the secrets of
/// the others go to `unreported`.
fn run_text_rules(
    cat: &Catalog,
    bytes: &[u8],
    applies: &[bool],
    hits: &mut Vec<Hit>,
    unreported: &mut Vec<SecretRange>,
    capped: &mut Vec<Capped>,
) {
    for (ri, rule) in cat.rules.iter().enumerate() {
        let Body::Text(t) = &rule.body else { continue };
        if !applies[ri] || t.unless_file.as_ref().is_some_and(|r| r.is_match(bytes)) {
            continue;
        }
        let mut n = 0;
        for caps in t.regex.captures_iter(bytes) {
            let Some(m) = caps.get(t.group) else { continue };
            let secret = if t.secret {
                let value = String::from_utf8_lossy(m.as_bytes());
                let check = Check {
                    placeholders: t.placeholders,
                    markers: t.placeholders,
                    generic: false,
                    modes: false,
                };
                if !cat.secrets.accept(&value, check, None) {
                    continue;
                }
                Some(SecretFilter::mask(&value, m.range()))
            } else {
                None
            };
            n += 1;
            if n > MAX_FINDINGS_PER_RULE {
                if n == MAX_FINDINGS_PER_RULE + 1 {
                    capped.push(findings_cap(&rule.id));
                }
                match secret {
                    Some(s) => unreported.push(s),
                    None => break,
                }
                continue;
            }
            hits.push(Hit {
                rule: ri,
                range: m.range(),
                unit: None,
                symbol: None,
                secret,
                detail: None,
                needs_project_use: false,
                returned_by: Vec::new(),
                development: Vec::new(),
                present: None,
                remark: None,
                asked: Vec::new(),
                also: None,
                held: None,
            });
        }
    }
}

/// Run the configuration rules, as [`run_text_rules`] does the text rules.
fn run_config_rules(
    cat: &Catalog,
    path: &str,
    bytes: &[u8],
    applies: &[bool],
    hits: &mut Vec<Hit>,
    unreported: &mut Vec<SecretRange>,
    capped: &mut Vec<Capped>,
) {
    let active: Vec<usize> = cat
        .rules
        .iter()
        .enumerate()
        .filter(|(ri, r)| matches!(r.body, Body::Config(_)) && applies[*ri])
        .map(|(ri, _)| ri)
        .collect();
    if active.is_empty() {
        return;
    }
    let Some(format) = cat.config_formats.iter().find(|f| f.files.is_match(path)) else {
        return;
    };
    let (entries, entries_capped) = config::entries(format, bytes);
    // What the file's tables hold is read when an entry asks for it.
    let tables = OnceCell::new();
    let tables = || {
        tables.get_or_init(|| {
            if format.per_line {
                Tables::of_lines(bytes, &entries)
            } else {
                Tables::of_json(bytes)
            }
        })
    };
    let table_kind = |e: &config::Entry| {
        let names = cat.tables.as_ref()?;
        tables().kind_at(e.value_range.start, path, names)
    };
    if entries_capped {
        capped.push(Capped::new(
            "config-entries",
            "too many entries in one file",
        ));
    }
    let other_machine = OnceCell::new();
    let names_other_machine = || {
        *other_machine.get_or_init(|| {
            entries_capped
                || entries
                    .iter()
                    .any(|e| development::names_other_machine(cat, e))
        })
    };
    for ri in active {
        let Some(rule) = cat.rules.get(ri) else {
            continue;
        };
        let Body::Config(c) = &rule.body else {
            continue;
        };
        let mut n = 0;
        for e in &entries {
            if c.key.as_ref().is_some_and(|k| !k.is_match(&e.key)) {
                continue;
            }
            if c.name.as_ref().is_some_and(|t| !t.test(&[&e.key])) {
                continue;
            }
            // A text that somebody was meant to replace may be one word in lower case.
            let around = || Around {
                keys: tables().names_at(e.value_range.start),
                classes: Vec::new(),
            };
            let published = c
                .secret
                .then(|| {
                    cat.secrets
                        .published_example(path, &e.value, Some(&e.key), around)
                })
                .flatten();
            let is_other = c.value.as_ref().is_some_and(|v| !v.is_match(&e.value));
            if is_other && published.is_none() {
                continue;
            }
            let text = e.text();
            let around = AroundEntry {
                path,
                table: &|| table_kind(e),
                other_machine: &names_other_machine,
            };
            let holds = |test: &EntryTest| test.holds(&e.key, &text, &cat.secrets, &around);
            if c.unless.iter().any(holds) {
                continue;
            }
            let secret = if c.secret {
                let check = Check {
                    placeholders: true,
                    markers: false,
                    generic: true,
                    modes: true,
                };
                if published.is_none() && !cat.secrets.accept(&text, check, Some(&e.key)) {
                    continue;
                }
                Some(SecretFilter::mask(&text, e.value_range.clone()))
            } else {
                None
            };
            n += 1;
            if n > MAX_FINDINGS_PER_RULE {
                if n == MAX_FINDINGS_PER_RULE + 1 {
                    capped.push(findings_cap(&rule.id));
                }
                match secret {
                    Some(s) => unreported.push(s),
                    None => break,
                }
                continue;
            }
            let held = c.plausible.iter().find(|p| holds(&p.when)).map(|p| Held {
                cause: p.cause,
                note: p.note.clone(),
                switch: None,
            });
            let held_text = published.and_then(|x| Some((x.cause?, x.note)));
            let held = held.or(held_text.map(|(cause, note)| Held {
                cause,
                note: note.to_string(),
                switch: None,
            }));
            let of_entry = |r: &&EntryRemark| holds(&r.when);
            let remark = match published {
                Some(x) => Some(x.note),
                None => c.remarks.iter().find(of_entry).map(|r| r.note.as_str()),
            };
            let remark = remark.map(str::to_string);
            hits.push(Hit {
                rule: ri,
                range: e.key_range.start..e.value_range.end.max(e.key_range.end),
                unit: None,
                symbol: None,
                secret,
                detail: None,
                needs_project_use: false,
                returned_by: Vec::new(),
                development: Vec::new(),
                present: None,
                remark,
                asked: Vec::new(),
                also: None,
                held,
            });
        }
    }
}

fn run_workflow_rules(
    cat: &Catalog,
    bytes: &[u8],
    applies: &[bool],
    hits: &mut Vec<Hit>,
    capped: &mut Vec<Capped>,
    not_checked: &mut Vec<NotChecked>,
) {
    let rules: Vec<(usize, &workflow::WorkflowCheck)> = cat
        .rules
        .iter()
        .enumerate()
        .filter_map(|(ri, r)| match &r.body {
            Body::Workflow(w) if applies[ri] => Some((ri, w)),
            _ => None,
        })
        .collect();
    if rules.is_empty() {
        return;
    }
    let outcome = workflow::check(bytes, &rules, &cat.untrusted, MAX_FINDINGS_PER_RULE);
    for h in outcome.hits {
        let job: String = h.job.chars().take(120).collect();
        hits.push(Hit {
            rule: h.rule,
            range: h.range,
            unit: None,
            symbol: Some(format!("jobs.{job}")),
            secret: None,
            detail: h.detail,
            needs_project_use: false,
            returned_by: Vec::new(),
            development: Vec::new(),
            present: None,
            remark: h.remark,
            asked: Vec::new(),
            also: None,
            held: h.held.map(|(cause, note)| Held {
                cause,
                note,
                switch: None,
            }),
        });
    }
    for ri in outcome.capped_rules {
        if let Some(r) = cat.rules.get(ri) {
            capped.push(findings_cap(&r.id));
        }
    }
    for bound in outcome.capped {
        capped.push(Capped::new("workflow-rules", bound));
    }
    if let Some(reason) = outcome.unreadable {
        not_checked.push(NotChecked {
            stage: "workflow-rules".into(),
            reason,
        });
    }
}

/// The capped row of a rule with more findings in one file than are reported.
fn findings_cap(rule_id: &str) -> Capped {
    Capped::new(
        rule_id,
        format!("more than {MAX_FINDINGS_PER_RULE} findings in one file"),
    )
}

/// Deduplicate, cap, sort and render hits into findings. `secrets` are the ranges no snippet may
/// show, sorted and disjoint.
fn render(
    cat: &Catalog,
    file: &FileContext<'_>,
    bytes: &[u8],
    mut hits: Vec<Hit>,
    secrets: &[SecretRange],
    capped: &mut Vec<Capped>,
) -> Vec<MisuseFinding> {
    let rule_id = |h: &Hit| cat.rules.get(h.rule).map_or("", |r| r.id.as_str());

    // A secret reported by a known-format rule is not reported again by a name-based rule at
    // the same site. A rule that reports where a module constant holding the secret is used (a
    // signing call) reports another site, and keeps its finding.
    let known: Vec<(VulnClass, Range<usize>)> = hits
        .iter()
        .filter(|h| {
            matches!(cat.rules.get(h.rule).map(|r| &r.body), Some(Body::Text(_)))
                && h.secret.is_some()
        })
        .filter_map(|h| {
            Some((
                cat.rules.get(h.rule)?.class,
                h.secret.as_ref()?.range.clone(),
            ))
        })
        .collect();
    hits.retain(|h| {
        let Some(rule) = cat.rules.get(h.rule) else {
            return false;
        };
        if matches!(rule.body, Body::Text(_)) {
            return true;
        }
        let Some(s) = &h.secret else { return true };
        !known.iter().any(|(class, r)| {
            *class == rule.class
                && r.start < s.range.end
                && s.range.start < r.end
                && r.start < h.range.end
                && h.range.start < r.end
        })
    });

    // Within one rule, a hit inside another hit's range is the same site (an options entry
    // inside the call that takes it): keep the outer one.
    hits.sort_by(|a, b| {
        (a.rule, a.range.start, Reverse(a.range.end)).cmp(&(
            b.rule,
            b.range.start,
            Reverse(b.range.end),
        ))
    });
    let mut merged: Vec<Hit> = Vec::with_capacity(hits.len());
    for h in hits {
        // Kept hits of one rule have growing ends, so the last one is the only candidate.
        match merged.last_mut() {
            Some(outer) if outer.rule == h.rule && h.range.end <= outer.range.end => {
                if outer.secret.is_none() {
                    outer.secret = h.secret;
                }
                // The merged site is held only when every hit of it is, and depends on other
                // files only when every hit does.
                if h.held.is_none() && outer.held.take().is_some() {
                    outer.present = h.present;
                }
                if outer.returned_by.is_empty() || h.returned_by.is_empty() {
                    outer.returned_by.clear();
                } else {
                    outer.returned_by.extend(h.returned_by);
                }
                outer.development.retain(|s| h.development.contains(s));
            }
            _ => merged.push(h),
        }
    }
    let mut hits = merged;

    hits.sort_by(|a, b| {
        (a.range.start, a.range.end, rule_id(a)).cmp(&(b.range.start, b.range.end, rule_id(b)))
    });

    // Per-rule cap, keeping the first findings in file order; one that is held back takes no
    // place from one that is not.
    let mut present: Vec<usize> = vec![0; cat.rules.len()];
    for h in hits.iter().filter(|h| h.held.is_none()) {
        if let Some(n) = present.get_mut(h.rule) {
            *n += 1;
        }
    }
    let mut kept: Vec<(usize, usize)> = vec![(0, 0); cat.rules.len()];
    let mut over: BTreeSet<usize> = BTreeSet::new();
    hits.retain(|h| {
        let (Some((all, held)), Some(present)) = (kept.get_mut(h.rule), present.get(h.rule)) else {
            return false;
        };
        let (n, room) = match h.held {
            None => (all, MAX_FINDINGS_PER_RULE),
            Some(_) => (held, MAX_FINDINGS_PER_RULE.saturating_sub(*present)),
        };
        *n += 1;
        if *n > room {
            over.insert(h.rule);
            return false;
        }
        true
    });
    for ri in over {
        if let Some(r) = cat.rules.get(ri) {
            capped.push(findings_cap(&r.id));
        }
    }

    if hits.is_empty() {
        return Vec::new();
    }
    let lines = LineIndex::new(bytes);
    hits.into_iter()
        .filter_map(|h| {
            let rule = cat.rules.get(h.rule)?;
            let symbol = match (&h.symbol, h.unit) {
                (Some(s), _) => Some(s.clone()),
                (None, Some(u)) => file
                    .units
                    .get(u)
                    .and_then(|unit| unit.index().symbol(h.range.start, h.range.end)),
                (None, None) => None,
            }
            .map(|s| mask_text(cat, s));
            let snippet = text::snippet(bytes, h.range.clone(), secrets);
            let snippet = mask_text(cat, snippet);
            let site_text = text::site_text(bytes, h.range.clone(), secrets);
            let site_text = mask_text(cat, site_text);
            let mut message = h.message(rule, cat, &lines);
            if let Some(also) = &h.also {
                let line = lines.span(also.at..also.at).start_line;
                message.push(' ');
                message.push_str(&also.note.replace("{line}", &line.to_string()));
            }
            Some(MisuseFinding {
                rule_id: rule.id.clone(),
                class: rule.class,
                span: lines.span(h.range.clone()),
                symbol,
                title: rule.title.clone(),
                message,
                fix_note: rule.fix_note.clone(),
                blocking_cause: h.held.map(|held| held.cause),
                secret: h.secret.map(|s| s.masked),
                snippet: (!snippet.is_empty()).then_some(snippet),
                site_text: (!site_text.is_empty()).then_some(site_text),
                needs_project_use: h.needs_project_use,
                returned_by: h.returned_by,
                development: h.development,
            })
        })
        .collect()
}

/// Defence in depth: mask anything in repository text that looks like a secret by itself, even
/// when no range of its file covers it.
fn mask_text(cat: &Catalog, s: String) -> String {
    masking::mask_text(&cat.secrets, mask_known_formats(cat, s))
}

/// Mask what a known-format secret rule matches.
fn mask_known_formats(cat: &Catalog, s: String) -> String {
    let mut s = s;
    for rule in &cat.rules {
        let Body::Text(t) = &rule.body else { continue };
        if !t.secret || !t.regex.is_match(s.as_bytes()) {
            continue;
        }
        let bytes = s.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut last = 0;
        for caps in t.regex.captures_iter(bytes) {
            let Some(m) = caps.get(t.group) else { continue };
            if m.start() < last {
                continue;
            }
            out.extend_from_slice(&bytes[last..m.start()]);
            let value = String::from_utf8_lossy(m.as_bytes());
            out.extend_from_slice(MaskedSecret::new(&value).display().as_bytes());
            last = m.end();
        }
        out.extend_from_slice(&bytes[last..]);
        s = String::from_utf8_lossy(&out).into_owned();
    }
    s
}
