//! The rule catalog: every embedded rule file, validated and compiled once per process.
//!
//! Loading never panics. A rule that fails validation is left out and its problem is listed in
//! [`Catalog::errors`]; the shipped rule files must load without any (a test checks this).
//!
//! # Start-up cost
//!
//! The patterns of a grammar's code rules are read when a file of that grammar is first checked
//! ([`Catalog::patterns_for`]), and `patterns.rs` matches them without tree-sitter's queries.
//! Compiling those would be most of the cost of loading the catalog, so a grammar's queries are
//! compiled only for the first unit that needs them ([`Catalog::queries_for`]). Each
//! grammar's rules share one combined query, built from the rules' patterns. The patterns are
//! split out of each rule's query text by a small reader of the query syntax, and the combined
//! query is compiled once; tree-sitter's own record of where each pattern starts then confirms
//! the split. Only when that check fails (a construct the reader does not split) is each rule's
//! query compiled on its own, which gives the same result more slowly. The checks every rule
//! must pass (its captures exist, it uses only evaluated predicates) read the compiled query
//! either way; a rule that fails them on a grammar is left out of that grammar's checks and its
//! problem is listed with the grammar's queries.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::sync::OnceLock;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use hunterkai_core::{BlockingCause, Lang, VulnClass};
use tree_sitter::Query;

use crate::RuleLanguage;
use crate::config::ConfigFormat;
use crate::development::{Development, DevelopmentRule};
use crate::lazy_regex::Regex;
use crate::patterns::Patterns;
use crate::predicates::{CompileContext, NameTest, Predicate, lit_of};
use crate::same_decision::SameDecision;
use crate::schema::{
    ConfigurationSpec, DevelopmentSettingsSpec, EntryTestSpec, FamilySpec, FilesSpec, LangSpec,
    PlaceSpec, PlausibleSpec, PredSpec, RefusalSpec, RuleFile, RuleKindSpec, RuleSpec,
    SameDecisionSpec, ScopeSpec, SeedProgramsSpec, SnippetSpec, TablesSpec, TokenCallSpec,
    TokensSpec, WorkflowCheckSpec, WorkflowSpec,
};
use crate::secrets::{DocumentedExample, ExamplePlaces, ExampleTexts, SecretFilter};
use crate::seeds::Seeds;
use crate::settings::{Configuration, Conversions, Flag, SettingsModules};
use crate::tables::{LanguageTag, TableKind, TableNames};
use crate::test_data::TestData;
use crate::tokens::{Addresses, Origins, Place, TokenCall, TokenLibrary, Tokens};
use crate::unspaced::Unspaced;
use crate::workflow::{Refusal, ScriptSink, UntrustedExpr, Version, WorkflowCheck};

mod builtin {
    include!(concat!(env!("OUT_DIR"), "/builtin_rules.rs"));
}

/// A content hash of the embedded rule files: `rules1-` and 24 hex digits. Part of a run's
/// pipeline key: another rule set can give other findings for the same code.
pub fn builtin_rules_hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| {
        let mut fields: Vec<&str> = vec!["rules-v1"];
        for (path, text) in builtin::RULE_FILES {
            fields.push(path);
            fields.push(text);
        }
        let digest = hunterkai_core::hash::hash_fields(&fields).to_hex();
        format!("rules1-{}", &digest[..24])
    })
}

/// Name of the path set that marks non-production code.
const NON_PRODUCTION_SET: &str = "non-production";
/// Name of the path set of the scripts and settings of build tools.
const BUILD_TOOLS_SET: &str = "build-tools";
/// Name of the path set of modules whose file name alone reads as one of test fixtures.
const FIXTURE_MODULES_SET: &str = "fixture-modules";
/// Name of the path set of modules whose file name alone reads as one of helpers for tests.
const TEST_HELPER_MODULES_SET: &str = "test-helper-modules";
/// Name of the path set of modules that a framework runs by their place.
const COMMAND_MODULES_SET: &str = "command-modules";
/// Name of the path set of modules that a host may run by their place.
const FUNCTION_MODULES_SET: &str = "function-modules";
/// Name of the regex over the names under which such a module exports the function to run.
const FUNCTION_EXPORTS: &str = "function-exports";
/// Name of the regex over the packages whose only use is to make data for tests.
const TEST_DATA_PACKAGES: &str = "test-data-packages";
/// Name of the regex over the bases of the classes that make it.
const TEST_DATA_CLASSES: &str = "test-data-classes";
/// Name of the path set of a framework's settings modules.
const SETTINGS_MODULES_SET: &str = "settings-modules";
/// The grammars code rules run on.
const CODE_LANGS: [Lang; 4] = [Lang::Python, Lang::JavaScript, Lang::TypeScript, Lang::Tsx];
/// Most in-progress matches a query cursor keeps (tree-sitter drops matches beyond it).
pub(crate) const MATCH_LIMIT: u32 = 4096;

/// A test snippet of a rule (read by the self-test).
#[derive(Clone, Debug)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct Snippet {
    pub path: Option<String>,
    pub code: String,
    /// Text the message of the rule's finding must hold.
    pub message: Option<String>,
}

/// A rule's snippets (read by the self-test).
#[derive(Clone, Debug, Default)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct Tests {
    pub path: Option<String>,
    pub must_match: Vec<Snippet>,
    pub must_match_plausible: Vec<Snippet>,
    pub must_not_match: Vec<Snippet>,
}

/// A compiled context that keeps a match at Plausible.
pub(crate) struct PlausibleContext {
    pub when: Predicate,
    pub cause: BlockingCause,
    /// The sentence put before the rule's message.
    pub note: String,
}

/// A compiled code rule.
pub(crate) struct CodeRule {
    pub report: String,
    pub where_: Vec<Predicate>,
    pub unless: Vec<Predicate>,
    /// Requirements checked after `unless` (`security_use`).
    pub requires: Vec<Predicate>,
    /// The use that must show somewhere in the scanned source ([`crate::ProjectUses`]).
    pub project_use: Option<ProjectUse>,
    /// Contexts checked last: the first that holds keeps the match at Plausible.
    pub plausible: Vec<PlausibleContext>,
    /// Two attributes that are switched off together, and reported once.
    pub same_decision: Option<SameDecision>,
    /// The matches that settings for development hold at Plausible. None: the rule does not ask
    /// for such settings.
    pub development: Option<DevelopmentRule>,
    /// Query source per grammar.
    pub sources: Vec<(Lang, String)>,
    /// The captures the rule's report, `where` and `unless` read; each grammar's query must
    /// define them (checked when that grammar's queries are compiled).
    pub captures: Vec<String>,
}

/// A compiled `project_use`.
pub(crate) struct ProjectUse {
    /// The matches that need the use: every predicate holds.
    pub when: Vec<Predicate>,
    pub text: regex::bytes::Regex,
}

/// A compiled text rule.
pub(crate) struct TextRule {
    pub regex: regex::bytes::Regex,
    pub group: usize,
    pub secret: bool,
    /// Apply the shared placeholder filters and documentation markers to the secret.
    pub placeholders: bool,
    pub unless_file: Option<regex::bytes::Regex>,
}

/// A compiled config rule.
pub(crate) struct ConfigRule {
    pub name: Option<NameTest>,
    pub key: Option<Regex>,
    pub value: Option<Regex>,
    pub secret: bool,
    /// An entry is skipped when one of these holds.
    pub unless: Vec<EntryTest>,
    /// The first context that holds keeps the entry at Plausible.
    pub plausible: Vec<EntryContext>,
    /// The sentence of the first of these that holds begins the message of an entry that stays
    /// misuse present.
    pub remarks: Vec<EntryRemark>,
}

/// What makes an entry worse that stays misuse present.
pub(crate) struct EntryRemark {
    pub when: EntryTest,
    /// Put before the rule's message.
    pub note: String,
}

/// A context that keeps an entry at Plausible.
pub(crate) struct EntryContext {
    pub when: EntryTest,
    pub cause: BlockingCause,
    /// Put before the rule's message.
    pub note: String,
}

/// Tests on one config entry; all given tests must hold.
pub(crate) struct EntryTest {
    pub key: Option<Regex>,
    pub name: Option<NameTest>,
    pub value: Option<Regex>,
    pub not_value: Option<Regex>,
    pub table: Option<TableKind>,
    pub not_table: Option<TableKind>,
    pub unspaced: Option<Unspaced>,
    pub not_unspaced: Option<Unspaced>,
    pub files: Option<GlobSet>,
    pub not_files: Option<GlobSet>,
    pub other_machine: Option<bool>,
}

/// What a test on an entry reads of the file around it.
pub(crate) struct AroundEntry<'a> {
    pub path: &'a str,
    /// What the table that the entry stands in holds.
    pub table: &'a dyn Fn() -> Option<TableKind>,
    /// Does an entry of the file name another machine to connect to?
    pub other_machine: &'a dyn Fn() -> bool,
}

impl EntryTest {
    /// Do all tests hold for this entry (`key` raw, `value` as people read it)?
    pub(crate) fn holds(
        &self,
        key: &str,
        value: &str,
        secrets: &SecretFilter,
        around: &AroundEntry<'_>,
    ) -> bool {
        let table = around.table;
        let is_in = |files: &GlobSet| files.is_match(around.path);
        self.files.as_ref().is_none_or(is_in)
            && !self.not_files.as_ref().is_some_and(is_in)
            && self.key.as_ref().is_none_or(|r| r.is_match(key))
            && self.name.as_ref().is_none_or(|t| t.test(&[key]))
            && self.value.as_ref().is_none_or(|r| r.is_match(value))
            && self.not_value.as_ref().is_none_or(|r| !r.is_match(value))
            && self
                .unspaced
                .is_none_or(|reading| secrets.unspaced(value) == Some(reading))
            && self
                .not_unspaced
                .is_none_or(|reading| secrets.unspaced(value) != Some(reading))
            && self.table.is_none_or(|kind| table() == Some(kind))
            && self.not_table.is_none_or(|kind| table() != Some(kind))
            && self
                .other_machine
                .is_none_or(|other| (around.other_machine)() == other)
    }
}

pub(crate) enum Body {
    Code(Box<CodeRule>),
    Text(TextRule),
    Config(ConfigRule),
    Workflow(WorkflowCheck),
}

/// A compiled rule.
pub(crate) struct Rule {
    pub id: String,
    pub class: VulnClass,
    pub title: String,
    pub message: String,
    pub fix_note: String,
    pub languages: Vec<RuleLanguage>,
    pub production_only: bool,
    pub held_for_review: bool,
    pub include: Option<GlobSet>,
    pub exclude: Option<GlobSet>,
    pub body: Body,
    #[cfg_attr(not(test), allow(dead_code))]
    pub tests: Tests,
}

impl Rule {
    /// Does the rule apply to a file at `path`?
    pub(crate) fn applies(&self, path: &str, non_production: bool, include_np: bool) -> bool {
        if self.production_only && non_production && !include_np {
            return false;
        }
        if self.include.as_ref().is_some_and(|g| !g.is_match(path)) {
            return false;
        }
        !self.exclude.as_ref().is_some_and(|g| g.is_match(path))
    }

    /// Does the rule read settings: in a context, or for the value of an option?
    fn reads_settings(&self) -> bool {
        matches!(&self.body, Body::Code(c) if c.plausible.iter().any(|p| p.when.finds_switch())
            || c.where_.iter().any(|p| p.asks_value() || p.asks_fallback()))
    }

    /// Does the rule ask whether its findings lie in settings for development?
    fn asks_development(&self) -> bool {
        matches!(&self.body, Body::Code(c) if c.development.is_some())
    }

    /// The token libraries the rule refers to.
    fn token_libraries(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Body::Code(c) = &self.body {
            let contexts = c.plausible.iter().map(|p| &p.when);
            for p in c.where_.iter().chain(&c.unless).chain(contexts) {
                p.token_libraries(&mut out);
            }
        }
        out
    }
}

/// One compiled query (normally all code rules of a grammar together).
pub(crate) struct QueryPart {
    pub query: Query,
    /// The rules of each pattern. A pattern written identically in several rules (such as
    /// "every call") is compiled once and shared, so tree-sitter matches it once.
    pub pattern_rules: Vec<Vec<usize>>,
}

/// The queries of one grammar.
pub(crate) struct LangQueries {
    #[cfg_attr(not(test), allow(dead_code))]
    pub lang: Lang,
    pub parts: Vec<QueryPart>,
    /// Problems found while compiling this grammar's queries (empty in a correct build).
    pub errors: Vec<String>,
    /// Rule queries compiled one by one because the combined query could not be built from
    /// the rules' pattern texts alone (0 for the shipped rules; a test checks this).
    pub rule_compiles: usize,
}

/// The patterns of one grammar's rules, in the form that needs no compiled query.
pub(crate) struct LangPatterns {
    pub patterns: Patterns,
    /// The rules of each pattern, as in [`QueryPart::pattern_rules`].
    pub pattern_rules: Vec<Vec<usize>>,
}

/// Every rule and shared definition.
pub(crate) struct Catalog {
    /// Sorted by id.
    pub rules: Vec<Rule>,
    /// The patterns of the code rules of each grammar of [`CODE_LANGS`], read on first use.
    patterns: [OnceLock<Option<LangPatterns>>; CODE_LANGS.len()],
    /// The same as tree-sitter queries, compiled for the first unit that needs its cursor
    /// (`patterns.rs` says which).
    queries: [OnceLock<LangQueries>; CODE_LANGS.len()],
    pub non_production: Option<GlobSet>,
    pub build_tools: Option<GlobSet>,
    pub fixture_modules: Option<GlobSet>,
    pub test_helper_modules: Option<GlobSet>,
    pub command_modules: Option<GlobSet>,
    pub function_modules: Option<GlobSet>,
    pub function_exports: Option<Regex>,
    pub test_data_packages: Option<Regex>,
    pub test_data_classes: Option<Regex>,
    pub secrets: SecretFilter,
    /// The names that tell what a table of entries holds.
    pub tables: Option<TableNames>,
    pub config_formats: Vec<ConfigFormat>,
    /// How code reads its configuration (for the `switched` contexts).
    pub configuration: Option<Configuration>,
    /// How settings for development show.
    pub development: Option<Development>,
    /// The classes by which libraries define test data.
    pub test_data: Option<TestData>,
    /// How programs show that fill a database with data to develop and test with.
    pub seeds: Option<Seeds>,
    pub settings_modules: Option<GlobSet>,
    /// How tokens are decoded, verified and received.
    pub tokens: Option<Tokens>,
    pub untrusted: Vec<UntrustedExpr>,
    /// Problems found while loading the rule files. Problems of a grammar's queries are listed
    /// with those queries ([`Catalog::all_errors`] gathers both).
    pub errors: Vec<String>,
}

static CATALOG: OnceLock<Catalog> = OnceLock::new();

/// The shipped catalog.
pub(crate) fn catalog() -> &'static Catalog {
    CATALOG.get_or_init(|| Catalog::read(builtin::RULE_FILES, true))
}

impl Catalog {
    /// The code-rule queries of a grammar, compiled on the first call for that grammar; `None`
    /// when no code rule has a query for it.
    pub(crate) fn queries_for(&self, lang: Lang) -> Option<&LangQueries> {
        let slot = CODE_LANGS.iter().position(|l| *l == lang)?;
        let lq = self
            .queries
            .get(slot)?
            .get_or_init(|| build_lang_queries(lang, &self.rules));
        (!lq.parts.is_empty()).then_some(lq)
    }

    /// The patterns of a grammar's code rules, read on the first call for that grammar; `None`
    /// when one of them has to run as a tree-sitter query.
    pub(crate) fn patterns_for(&self, lang: Lang) -> Option<&LangPatterns> {
        let slot = CODE_LANGS.iter().position(|l| *l == lang)?;
        self.patterns
            .get(slot)?
            .get_or_init(|| read_lang_patterns(lang, &self.rules))
            .as_ref()
    }

    /// Read the code-rule patterns of these grammars now, if they were not read yet, and compile
    /// the queries of a grammar whose patterns have to run as such.
    pub(crate) fn prepare(&self, langs: &[Lang]) {
        for &lang in langs {
            if self.patterns_for(lang).is_none() {
                let _ = self.queries_for(lang);
            }
        }
    }

    /// The queries of every grammar that has code rules, compiling any not compiled yet.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn all_queries(&self) -> Vec<&LangQueries> {
        CODE_LANGS
            .iter()
            .filter_map(|&lang| self.queries_for(lang))
            .collect()
    }

    /// Every problem: those of loading the rule files and those of every grammar's queries
    /// (which are compiled first).
    pub(crate) fn all_errors(&self) -> Vec<String> {
        let mut out = self.errors.clone();
        for &lang in &CODE_LANGS {
            let _ = self.queries_for(lang);
        }
        for slot in &self.queries {
            if let Some(lq) = slot.get() {
                out.extend(lq.errors.iter().cloned());
            }
        }
        out
    }

    /// Load and compile rule files given as (name, YAML text), with every problem they have.
    pub(crate) fn load(files: &[(&str, &str)]) -> Catalog {
        Catalog::read(files, false)
    }

    /// The shipped rule files loaded as any others are, every pattern compiled.
    pub(crate) fn checked() -> Catalog {
        Catalog::load(builtin::RULE_FILES)
    }

    /// Load rule files. Of `known` ones, which hold no pattern that does not compile, each
    /// pattern is compiled when it is first used (`lazy_regex.rs`).
    fn read(files: &[(&str, &str)], known: bool) -> Catalog {
        let mut errors = Vec::new();
        let mut parsed: Vec<(String, RuleFile)> = Vec::new();
        for (name, text) in files {
            match serde_yaml_ng::from_str::<RuleFile>(text) {
                Ok(f) if f.version == 1 => parsed.push((name.to_string(), f)),
                Ok(f) => errors.push(format!("{name}: unsupported version {}", f.version)),
                Err(e) => errors.push(format!("{name}: {e}")),
            }
        }

        // Shared definitions.
        let mut path_parts: BTreeMap<String, String> = BTreeMap::new();
        let mut path_sets: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut regexes: BTreeMap<String, String> = BTreeMap::new();
        let mut secret_spec = None;
        let mut tables_spec = None;
        let mut configuration_spec = None;
        let mut development_spec = None;
        let mut test_data_spec = None;
        let mut seeds_spec = None;
        let mut tokens_spec = None;
        let mut format_specs = Vec::new();
        let mut untrusted_specs = Vec::new();
        let mut guard_sets: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, f) in &mut parsed {
            for (k, v) in std::mem::take(&mut f.trusted_guards) {
                if guard_sets.insert(k.clone(), v).is_some() {
                    errors.push(format!("{name}: trusted guards `{k}` defined twice"));
                }
            }
            for (k, v) in std::mem::take(&mut f.path_parts) {
                if path_parts.insert(k.clone(), v).is_some() {
                    errors.push(format!("{name}: path part `{k}` defined twice"));
                }
            }
            for (k, v) in std::mem::take(&mut f.path_sets) {
                if path_sets.insert(k.clone(), v).is_some() {
                    errors.push(format!("{name}: path set `{k}` defined twice"));
                }
            }
            for (k, v) in std::mem::take(&mut f.regexes) {
                if regexes.insert(k.clone(), v).is_some() {
                    errors.push(format!("{name}: regex `{k}` defined twice"));
                }
            }
            if let Some(s) = f.secret_values.take() {
                if secret_spec.is_some() {
                    errors.push(format!("{name}: secret_values defined twice"));
                }
                secret_spec = Some(s);
            }
            if let Some(t) = f.tables.take()
                && tables_spec.replace(t).is_some()
            {
                errors.push(format!("{name}: tables defined twice"));
            }
            if let Some(c) = f.configuration.take()
                && configuration_spec.replace(c).is_some()
            {
                errors.push(format!("{name}: configuration defined twice"));
            }
            if let Some(d) = f.development_settings.take()
                && development_spec.replace(d).is_some()
            {
                errors.push(format!("{name}: development_settings defined twice"));
            }
            if let Some(t) = f.test_data.take()
                && test_data_spec.replace(t).is_some()
            {
                errors.push(format!("{name}: test_data defined twice"));
            }
            if let Some(s) = f.seed_programs.take()
                && seeds_spec.replace(s).is_some()
            {
                errors.push(format!("{name}: seed_programs defined twice"));
            }
            if let Some(t) = f.tokens.take()
                && tokens_spec.replace(t).is_some()
            {
                errors.push(format!("{name}: tokens defined twice"));
            }
            format_specs.extend(std::mem::take(&mut f.config_formats));
            untrusted_specs.extend(std::mem::take(&mut f.untrusted_expressions));
        }
        for (k, globs) in &mut path_sets {
            for g in globs {
                match expand_parts(g, &path_parts) {
                    Ok(full) => *g = full,
                    Err(e) => errors.push(format!("path set `{k}`: {e}")),
                }
            }
        }
        let cc = CompileContext::new(&regexes, known);

        for (k, v) in &regexes {
            if !known && let Err(e) = cc.regex(v) {
                errors.push(format!("regex `{k}`: {e}"));
            }
        }

        let globs = |list: &[String]| -> Result<GlobSet, String> { build_globs(list, &path_sets) };
        let mut named_set = |name: &str| match globs(path_sets.get(name)?) {
            Ok(s) => Some(s),
            Err(e) => {
                errors.push(format!("path set `{name}`: {e}"));
                None
            }
        };
        let non_production = named_set(NON_PRODUCTION_SET);
        let build_tools = named_set(BUILD_TOOLS_SET);
        let fixture_modules = named_set(FIXTURE_MODULES_SET);
        let test_helper_modules = named_set(TEST_HELPER_MODULES_SET);
        let command_modules = named_set(COMMAND_MODULES_SET);
        let function_modules = named_set(FUNCTION_MODULES_SET);
        let settings_modules = named_set(SETTINGS_MODULES_SET);
        // A pattern that does not compile is an error already.
        let named_regex = |name: &str| {
            let pattern = regexes.get(name);
            pattern.and_then(|pattern| cc.regex(pattern).ok())
        };
        let test_data_packages = named_regex(TEST_DATA_PACKAGES);
        let test_data_classes = named_regex(TEST_DATA_CLASSES);
        let function_exports = named_regex(FUNCTION_EXPORTS);

        let secrets = match &secret_spec {
            Some(s) => match compile_secret_filter(s, &cc, &path_sets) {
                Ok(f) => f,
                Err(e) => {
                    errors.push(format!("secret_values: {e}"));
                    SecretFilter::default()
                }
            },
            None => SecretFilter::default(),
        };

        let tables = tables_spec.as_ref().and_then(|t| {
            compile_tables(t, &path_parts, &cc)
                .map_err(|e| errors.push(format!("tables: {e}")))
                .ok()
        });

        let configuration = configuration_spec.as_ref().and_then(|c| {
            compile_configuration(c, &cc)
                .map_err(|e| errors.push(format!("configuration: {e}")))
                .ok()
        });

        let development = development_spec.as_ref().and_then(|d| {
            compile_development(d, &cc)
                .map_err(|e| errors.push(format!("development_settings: {e}")))
                .ok()
        });
        let test_data = test_data_spec.and_then(|t| {
            TestData::compile(t, &|r| cc.regex(r), &globs)
                .map_err(|e| errors.push(format!("test_data: {e}")))
                .ok()
        });
        let seeds = seeds_spec.as_ref().and_then(|s| {
            compile_seeds(s, &cc)
                .map_err(|e| errors.push(format!("seed_programs: {e}")))
                .ok()
        });
        let knows_development =
            development.is_some() && configuration.is_some() && settings_modules.is_some();

        let tokens = tokens_spec.as_ref().and_then(|t| {
            compile_tokens(t, &cc)
                .map_err(|e| errors.push(format!("tokens: {e}")))
                .ok()
        });

        let mut config_formats = Vec::new();
        for f in &format_specs {
            let built = (|| -> Result<ConfigFormat, String> {
                Ok(ConfigFormat {
                    id: f.id.clone(),
                    files: globs(&f.files)?,
                    pattern: cc.bytes_regex(&f.pattern)?,
                    per_line: f.per_line,
                    comment: f
                        .comment
                        .as_deref()
                        .map(|c| cc.bytes_regex(c))
                        .transpose()?,
                })
            })();
            match built {
                Ok(cf) => {
                    let names: Vec<&str> = cf.pattern.capture_names().flatten().collect();
                    if names.contains(&"name") && names.contains(&"value") {
                        config_formats.push(cf);
                    } else {
                        errors.push(format!(
                            "config format `{}`: pattern needs groups `name` and `value`",
                            f.id
                        ));
                    }
                }
                Err(e) => errors.push(format!("config format `{}`: {e}", f.id)),
            }
        }

        let mut untrusted = Vec::new();
        let mut untrusted_ids = BTreeSet::new();
        for u in &untrusted_specs {
            if !untrusted_ids.insert(u.id.clone()) {
                errors.push(format!("untrusted expression `{}` defined twice", u.id));
                continue;
            }
            let trusted_when = match &u.trusted_when {
                None => Ok(Vec::new()),
                Some(set) => match guard_sets.get(set) {
                    Some(list) => list.iter().map(|g| cc.whole_regex(g)).collect(),
                    None => Err(format!("unknown trusted guards `{set}`")),
                },
            };
            let built = cc.regex(&u.pattern).and_then(|pattern| {
                Ok(UntrustedExpr {
                    label: u.label.clone(),
                    pattern,
                    triggers: u.triggers.clone(),
                    trusted_when: trusted_when?,
                })
            });
            match built {
                Ok(expr) => untrusted.push(expr),
                Err(e) => errors.push(format!("untrusted expression `{}`: {e}", u.id)),
            }
        }

        let mut rules = Vec::new();
        let mut ids = BTreeSet::new();
        for (name, f) in &parsed {
            for spec in &f.rules {
                if !ids.insert(spec.id.clone()) {
                    errors.push(format!("{name}: rule `{}` defined twice", spec.id));
                    continue;
                }
                match compile_rule(spec, f.family, &cc, &path_sets, &guard_sets) {
                    Ok(r) if configuration.is_none() && r.reads_settings() => errors.push(format!(
                        "{name}: rule `{}` reads settings without a `configuration` block",
                        spec.id
                    )),
                    Ok(r) if !knows_development && r.asks_development() => errors.push(format!(
                        "{name}: rule `{}` asks for settings for development without the blocks \
                         `configuration` and `development_settings` and the path set \
                         `{SETTINGS_MODULES_SET}`",
                        spec.id
                    )),
                    Ok(r) => {
                        let known = |l: &String| {
                            tokens.as_ref().is_some_and(|t| t.libraries.contains_key(l))
                        };
                        match r.token_libraries().into_iter().find(|l| !known(l)) {
                            Some(l) => errors.push(format!(
                                "{name}: rule `{}`: unknown token library `{l}`",
                                spec.id
                            )),
                            None => rules.push(r),
                        }
                    }
                    Err(e) => errors.push(format!("{name}: rule `{}`: {e}", spec.id)),
                }
            }
        }
        rules.sort_by(|a, b| a.id.cmp(&b.id));

        Catalog {
            rules,
            patterns: std::array::from_fn(|_| OnceLock::new()),
            queries: std::array::from_fn(|_| OnceLock::new()),
            non_production,
            build_tools,
            fixture_modules,
            test_helper_modules,
            command_modules,
            function_modules,
            function_exports,
            test_data_packages,
            test_data_classes,
            secrets,
            tables,
            config_formats,
            configuration,
            development,
            test_data,
            seeds,
            settings_modules,
            tokens,
            untrusted,
            errors,
        }
    }
}

fn compile_tables(
    spec: &TablesSpec,
    parts: &BTreeMap<String, String>,
    cc: &CompileContext<'_>,
) -> Result<TableNames, String> {
    Ok(TableNames {
        language: LanguageTag::new(&expand_parts(&spec.language, parts)?),
        catalogues: cc.regex(&spec.catalogues)?,
        field_texts: cc.regex(&spec.field_texts)?,
        checksums: cc.regex(&spec.checksums)?,
        companions: cc.regex(&spec.companions)?,
        secrets: cc.regex(&spec.secrets)?,
        keys: cc.regex(&spec.keys)?,
        commands: cc.regex(&spec.commands)?,
    })
}

fn compile_configuration(
    spec: &ConfigurationSpec,
    cc: &CompileContext<'_>,
) -> Result<Configuration, String> {
    let conversions = &spec.conversions;
    Ok(Configuration {
        environment: spec.environment.clone(),
        settings_modules: SettingsModules {
            python: spec.settings_modules.python.clone(),
            javascript: spec.settings_modules.javascript.clone(),
        },
        settings_files: spec.settings_files.clone(),
        settings_members: cc.regex(&spec.settings_members)?,
        arguments: spec.arguments.clone(),
        objects: cc.regex(&spec.objects)?,
        settings_bases: cc.regex(&spec.settings_bases)?,
        other_names: cc.regex(&spec.other_names)?,
        environment_files: cc.regex(&spec.environment_files)?,
        argument_objects: cc.regex(&spec.argument_objects)?,
        argument_parsers: cc.regex(&spec.argument_parsers)?,
        readers: cc.regex(&spec.readers)?,
        optional_readers: cc.regex(&spec.optional_readers)?,
        getters: cc.regex(&spec.getters)?,
        setters: cc.regex(&spec.setters)?,
        declarations: cc.regex(&spec.declarations)?,
        flags: spec
            .flags
            .iter()
            .map(|f| Flag {
                argument: f.argument.clone(),
                value: lit_of(&f.value),
                absent: f.absent,
            })
            .collect(),
        defaults: cc.regex(&spec.defaults)?,
        parsers: cc.regex(&spec.parsers)?,
        attribute_readers: cc.regex(&spec.attribute_readers)?,
        presence: cc.regex(&spec.presence)?,
        requests: cc.regex(&spec.requests)?,
        request_parts: cc.regex(&spec.request_parts)?,
        handlers: cc.regex(&spec.handlers)?,
        remote_directives: spec.remote_directives.clone(),
        query_parents: cc.regex(&spec.query_parents)?,
        query_context: cc.regex(&spec.query_context)?,
        listeners: spec.listeners.clone(),
        iterations: cc.regex(&spec.iterations)?,
        clients: cc.regex(&spec.clients)?,
        bodies: cc.regex(&spec.bodies)?,
        facts: cc.regex(&spec.facts)?,
        states: cc.regex(&spec.states)?,
        conversions: Conversions {
            truth: conversions.truth.clone(),
            number: conversions.number.clone(),
            text: conversions.text.clone(),
            json: conversions.json.clone(),
            lower: conversions.lower.clone(),
            upper: conversions.upper.clone(),
            trim: conversions.trim.clone(),
            contains: conversions.contains.clone(),
            begins: conversions.begins.clone(),
            merge: conversions.merge.clone(),
        },
        environment_names: cc.regex(&spec.environment_names)?,
        development_values: cc.regex(&spec.development_values)?,
        connection_modes: cc.regex(&spec.connection_modes)?,
        protections: cc.regex(&spec.protections)?,
        unchecked_modes: cc.regex(&spec.unchecked_modes)?,
        local_hosts: cc.regex(&spec.local_hosts)?,
        production_values: cc.regex(&spec.production_values)?,
        development_flags: cc.regex(&spec.development_flags)?,
        production_flags: cc.regex(&spec.production_flags)?,
        flag_questions: cc.regex(&spec.flag_questions)?,
        properties: cc.regex(&spec.properties)?,
        development_places: cc.regex(&spec.development_places)?,
        production_places: cc.regex(&spec.production_places)?,
    })
}

fn compile_seeds(spec: &SeedProgramsSpec, cc: &CompileContext<'_>) -> Result<Seeds, String> {
    // Read into larger patterns later, so each has to be one by itself.
    cc.regex(&spec.runners)?;
    cc.regex(&spec.interpreters)?;
    Ok(Seeds {
        manifest_entry: spec.manifest_entry.clone(),
        configurations: cc.regex(&spec.configurations)?,
        configuration_entry: cc.regex(&spec.configuration_entry)?,
        commands: cc.regex(&spec.commands)?,
        development_commands: cc.regex(&spec.development_commands)?,
        runners: spec.runners.clone(),
        package_groups: cc.regex(&spec.package_groups)?,
        task_files: cc.regex(&spec.task_files)?,
        task_needs: spec.task_needs.clone(),
        interpreters: spec.interpreters.clone(),
        names: cc.regex(&spec.names)?,
        development: cc.regex(&spec.development)?,
        tests: cc.regex(&spec.tests)?,
        development_folders: cc.regex(&spec.development_folders)?,
        development_files: cc.regex(&spec.development_files)?,
        system_places: cc.regex(&spec.system_places)?,
        working_files: cc.regex(&spec.working_files)?,
        production: cc.regex(&spec.production)?,
        migrations: cc.regex(&spec.migrations)?,
    })
}

fn compile_development(
    spec: &DevelopmentSettingsSpec,
    cc: &CompileContext<'_>,
) -> Result<Development, String> {
    Ok(Development {
        modules: cc.regex(&spec.modules)?,
        projects: cc.regex(&spec.projects)?,
        test_projects: cc.regex(&spec.test_projects)?,
        test_runners: spec.test_runners.clone(),
        test_sections: spec
            .test_sections
            .iter()
            .map(|(name, sections)| Ok((name.clone(), cc.regex(sections)?)))
            .collect::<Result<_, String>>()?,
        package_files: spec
            .package_files
            .iter()
            .map(|(name, text)| Ok((name.clone(), cc.regex(text)?)))
            .collect::<Result<_, String>>()?,
        compose_files: cc.regex(&spec.compose_files)?,
        checking_commands: cc.regex(&spec.checking_commands)?,
        served_hosts: spec.served_hosts.clone(),
        local_hosts: cc.regex(&spec.local_hosts)?,
        host_names: cc.regex(&spec.host_names)?,
        rewriters: cc.regex(&spec.rewriters)?,
        server_modules: spec.server_modules.clone(),
        command_lines: spec.command_lines.clone(),
        settings_variables: spec.settings_variables.clone(),
        choosers: cc.regex(&spec.choosers)?,
        templates: cc.regex(&spec.templates)?,
        readers: spec.readers.clone(),
        test_runs: cc.regex(&spec.test_runs)?,
        remote_clients: cc.regex(&spec.remote_clients)?,
    })
}

fn compile_tokens(spec: &TokensSpec, cc: &CompileContext<'_>) -> Result<Tokens, String> {
    let place = |p: &PlaceSpec| {
        let keywords = p.name.to_vec();
        if p.pos.is_none() && keywords.is_empty() {
            return Err("the place of an argument needs `pos`, `name` or both".to_string());
        }
        Ok(Place {
            position: p.pos.map(|p| p as usize),
            keywords,
        })
    };
    let calls = |list: &[TokenCallSpec]| -> Result<Vec<TokenCall>, String> {
        if list.is_empty() {
            return Err("a token library needs `decoded_by` and `verified_by` calls".into());
        }
        list.iter()
            .map(|c| {
                Ok(TokenCall {
                    calls: cc.paths(&c.calls.to_vec())?,
                    token: place(&c.token)?,
                    conditions: c
                        .where_
                        .iter()
                        .map(|p| Predicate::compile(p, cc, false))
                        .collect::<Result<_, _>>()?,
                    awaited: c.awaited,
                    callback: c.callback,
                })
            })
            .collect()
    };
    let mut libraries = BTreeMap::new();
    for (name, l) in &spec.libraries {
        let library = TokenLibrary {
            decoded_by: calls(&l.decoded_by.to_vec())?,
            verified_by: calls(&l.verified_by.to_vec())?,
            signed_by: cc.paths(&l.signed_by.to_vec())?,
            selecting: l.selecting.clone(),
            keys: l.keys.clone(),
            fixed: l
                .fixed
                .iter()
                .map(|(name, p)| Ok((name.clone(), place(p)?)))
                .collect::<Result<_, String>>()?,
            parties: l.parties.clone(),
            claims: l.claims.clone(),
        };
        libraries.insert(name.clone(), library);
    }
    let (a, o) = (&spec.addresses, &spec.origins);
    Ok(Tokens {
        libraries,
        callbacks: cc.regex(&spec.callbacks)?,
        options: cc.regex(&spec.options)?,
        reports: cc.regex(&spec.reports)?,
        loggers: cc.regex(&spec.loggers)?,
        effects: cc.regex(&spec.effects)?,
        tests: cc.regex(&spec.tests)?,
        known: cc.regex(&spec.known)?,
        asserts: cc.regex(&spec.asserts)?,
        lookups: cc.regex(&spec.lookups)?,
        conversions: cc.regex(&spec.conversions)?,
        key_names: cc.regex(&spec.key_names)?,
        addresses: Addresses {
            functions: cc.regex(&a.functions)?,
            clients: cc.regex(&a.clients)?,
            parameters: cc.regex(&a.parameters)?,
            before: cc.regex(&a.before)?,
            after: cc.regex(&a.after)?,
            fillers: cc.regex(&a.fillers)?,
            template: cc.regex(&a.template)?,
            joiners: cc.regex(&a.joiners)?,
        },
        refusals: cc.regex(&spec.refusals)?,
        statuses: cc.regex(&spec.statuses)?,
        origins: Origins {
            tokens: cc.regex(&o.tokens)?,
            requests: cc.regex(&o.requests)?,
            addresses: cc.regex(&o.addresses)?,
            paths: cc.regex(&o.paths)?,
            readers: cc.regex(&o.readers)?,
            responses: cc.regex(&o.responses)?,
            bodies: cc.regex(&o.bodies)?,
            parsers: cc.regex(&o.parsers)?,
            conversions: cc.regex(&o.conversions)?,
            senders: cc.regex(&o.senders)?,
            exchanges: cc.regex(&o.exchanges)?,
            fetchers: cc.regex(&o.fetchers)?,
            client_exchanges: cc.regex(&o.client_exchanges)?,
            clients: cc.regex(&o.clients)?,
            exchange_parameters: cc.regex(&o.exchange_parameters)?,
            exchange_checks: cc.regex(&o.exchange_checks)?,
            request_readers: cc.regex(&o.request_readers)?,
            credentials: cc.regex(&o.credentials)?,
            callback: o.callback.clone(),
            callback_ends: cc.regex(&o.callback_ends)?,
            sessions: cc.regex(&o.sessions)?,
            session_holders: cc.regex(&o.session_holders)?,
            session_mappings: cc.regex(&o.session_mappings)?,
            request_types: cc.regex(&o.request_types)?,
            holder_functions: cc.regex(&o.holder_functions)?,
            session_functions: cc.regex(&o.session_functions)?,
            outside: cc.regex(&o.outside)?,
            outside_parts: cc.regex(&o.outside_parts)?,
            request_parts: cc.regex(&o.request_parts)?,
            application_parts: cc.regex(&o.application_parts)?,
            carriers: cc.regex(&o.carriers)?,
            framework_methods: cc.regex(&o.framework_methods)?,
            plain_decorators: cc.regex(&o.plain_decorators)?,
            plain_bases: o.plain_bases.clone(),
            stored_fields: cc.regex(&o.stored_fields)?,
            unchecked: cc.regex(&o.unchecked)?,
        },
    })
}

fn build_globs(list: &[String], sets: &BTreeMap<String, Vec<String>>) -> Result<GlobSet, String> {
    let mut b = GlobSetBuilder::new();
    for item in list {
        let expanded: Vec<&String> = match item.strip_prefix('@') {
            Some(set) => sets
                .get(set)
                .ok_or_else(|| format!("unknown path set `@{set}`"))?
                .iter()
                .collect(),
            None => vec![item],
        };
        for g in expanded {
            if g.starts_with('@') {
                return Err(format!("path sets cannot nest (`{g}`)"));
            }
            let glob = GlobBuilder::new(g)
                .literal_separator(true)
                .empty_alternates(true)
                .build()
                .map_err(|e| format!("bad glob `{g}`: {e}"))?;
            b.add(glob);
        }
    }
    b.build().map_err(|e| e.to_string())
}

/// `glob` with each `<name>` replaced by the path part of that name. Parts do not nest: a `<` in
/// a part is an error, like one that no part answers to.
fn expand_parts(glob: &str, parts: &BTreeMap<String, String>) -> Result<String, String> {
    let mut out = String::with_capacity(glob.len());
    let mut rest = glob;
    while let Some((before, after)) = rest.split_once('<') {
        let (name, tail) = after
            .split_once('>')
            .ok_or_else(|| format!("`<` without `>` in `{glob}`"))?;
        let part = parts
            .get(name)
            .ok_or_else(|| format!("unknown path part `<{name}>`"))?;
        if part.contains('<') {
            return Err(format!("path parts cannot nest (`<{name}>`)"));
        }
        out.push_str(before);
        out.push_str(part);
        rest = tail;
    }
    out.push_str(rest);
    Ok(out)
}

/// Guard regexes with `@name` references to shared `trusted_guards` lists expanded.
fn expand_guards(
    list: &[String],
    sets: &BTreeMap<String, Vec<String>>,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for item in list {
        match item.strip_prefix('@') {
            Some(name) => out.extend(
                sets.get(name)
                    .ok_or_else(|| format!("unknown trusted guards `@{name}`"))?
                    .iter()
                    .cloned(),
            ),
            None => out.push(item.clone()),
        }
    }
    Ok(out)
}

fn compile_secret_filter(
    spec: &crate::schema::SecretValuesSpec,
    cc: &CompileContext<'_>,
    sets: &BTreeMap<String, Vec<String>>,
) -> Result<SecretFilter, String> {
    Ok(SecretFilter {
        placeholders: spec
            .placeholders
            .iter()
            .map(|p| cc.regex(p))
            .collect::<Result<_, _>>()?,
        examples: spec
            .examples
            .iter()
            .map(|e| compile_example_texts(e, cc, sets))
            .collect::<Result<_, _>>()?,
        example_places: spec
            .example_places
            .as_ref()
            .map(|p| compile_example_places(p, cc, sets))
            .transpose()?,
        markers: spec
            .documentation_markers
            .iter()
            .map(|p| cc.regex(p))
            .collect::<Result<_, _>>()?,
        min_length: spec.generic.min_length,
        max_length: spec
            .generic
            .max_length
            .unwrap_or(SecretFilter::default().max_length),
        min_distinct: spec.generic.min_distinct_chars,
        not_matches: spec
            .generic
            .not_matches
            .iter()
            .map(|p| cc.regex(p))
            .collect::<Result<_, _>>()?,
        documented: compile_documented_examples(&spec.documented_examples, cc)?,
        mode_words: spec
            .mode_words
            .iter()
            .map(|p| cc.regex(p))
            .collect::<Result<_, _>>()?,
        unspaced: compile_unspaced_scripts(&spec.unspaced_scripts, cc)?,
    })
}

fn compile_example_texts(
    spec: &crate::schema::ExampleTextsSpec,
    cc: &CompileContext<'_>,
    sets: &BTreeMap<String, Vec<String>>,
) -> Result<ExampleTexts, String> {
    if spec.values.is_empty() || spec.names.is_empty() {
        return Err("a group of `examples` needs `values` and `names`".into());
    }
    Ok(ExampleTexts {
        values: spec
            .values
            .iter()
            .map(|v| cc.regex(v))
            .collect::<Result<_, _>>()?,
        names: spec
            .names
            .iter()
            .map(|n| cc.name_test(n))
            .collect::<Result<_, _>>()?,
        cause: spec.cause.map(held_cause).transpose()?,
        not_in: (!spec.not_in.is_empty())
            .then(|| build_globs(&spec.not_in, sets))
            .transpose()?,
        note: written_note(&spec.note, "a group of `examples`")?,
    })
}

fn compile_example_places(
    spec: &crate::schema::ExamplePlacesSpec,
    cc: &CompileContext<'_>,
    sets: &BTreeMap<String, Vec<String>>,
) -> Result<ExamplePlaces, String> {
    Ok(ExamplePlaces {
        files: build_globs(&spec.files, sets)?,
        names: cc.regex(&spec.names)?,
        holders: spec.holders.as_deref().map(|r| cc.regex(r)).transpose()?,
        cause: held_cause(spec.cause)?,
        note: written_note(&spec.note, "`example_places`")?,
    })
}

/// A run of letters of these scripts, by the property `Script_Extensions` of the Unicode Standard:
/// the mark for a long vowel in Japanese belongs to two scripts at once. Their digits and their
/// punctuation are no letters.
fn compile_unspaced_scripts(
    scripts: &[String],
    cc: &CompileContext<'_>,
) -> Result<Option<Regex>, String> {
    if scripts.is_empty() {
        return Ok(None);
    }
    let mut class = String::new();
    for script in scripts {
        let is_name =
            !script.is_empty() && script.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_');
        if !is_name {
            return Err(format!("`{script}` is no name of a script"));
        }
        class.push_str(&format!(r"\p{{scx={script}}}"));
    }
    cc.regex(&format!(r"[[{class}]&&\p{{Alphabetic}}]+"))
        .map(Some)
}

/// Most documented example credentials in the catalog.
const MAX_DOCUMENTED_EXAMPLES: usize = 64;
/// Shortest body of a documented example, and the fewest distinct characters it may hold: a
/// body short or plain enough to occur inside an unrelated secret would hide that secret.
const MIN_EXAMPLE_BODY: usize = 12;
const MIN_EXAMPLE_DISTINCT: usize = 8;

fn compile_documented_examples(
    specs: &[crate::schema::DocumentedExampleSpec],
    cc: &CompileContext<'_>,
) -> Result<Vec<DocumentedExample>, String> {
    if specs.len() > MAX_DOCUMENTED_EXAMPLES {
        return Err(format!(
            "{} documented examples; at most {MAX_DOCUMENTED_EXAMPLES}",
            specs.len()
        ));
    }
    specs
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let distinct = d.body.chars().collect::<BTreeSet<_>>().len();
            if d.body.chars().count() < MIN_EXAMPLE_BODY || distinct < MIN_EXAMPLE_DISTINCT {
                return Err(format!(
                    "documented example {i}: the body needs at least {MIN_EXAMPLE_BODY} \
                     characters, {MIN_EXAMPLE_DISTINCT} of them distinct"
                ));
            }
            if d.note.trim().is_empty() {
                return Err(format!("documented example {i}: empty note"));
            }
            Ok(DocumentedExample {
                body: d.body.clone(),
                names: d.names.as_deref().map(|n| cc.regex(n)).transpose()?,
            })
        })
        .collect()
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 80
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-'))
}

fn snippets(list: &[SnippetSpec]) -> Vec<Snippet> {
    list.iter()
        .map(|s| match s {
            SnippetSpec::Code(code) => Snippet {
                path: None,
                code: code.clone(),
                message: None,
            },
            SnippetSpec::Described(d) => Snippet {
                path: d.path.clone(),
                code: d.code.clone(),
                message: d.message.clone(),
            },
        })
        .collect()
}

fn lang_of(spec: LangSpec) -> Lang {
    match spec {
        LangSpec::Python => Lang::Python,
        LangSpec::Javascript => Lang::JavaScript,
        LangSpec::Typescript => Lang::TypeScript,
        LangSpec::Tsx => Lang::Tsx,
    }
}

fn compile_rule(
    spec: &RuleSpec,
    file_family: Option<FamilySpec>,
    cc: &CompileContext<'_>,
    sets: &BTreeMap<String, Vec<String>>,
    guard_sets: &BTreeMap<String, Vec<String>>,
) -> Result<Rule, String> {
    if !valid_id(&spec.id) {
        return Err("rule ids are lower-case letters, digits, `.` and `-`".into());
    }
    if !valid_id(&spec.fix_note) || spec.fix_note.contains('.') {
        return Err(format!("bad fix_note id `{}`", spec.fix_note));
    }
    if spec.title.trim().is_empty() || spec.message.trim().is_empty() {
        return Err("title and message are required".into());
    }
    let tests = Tests {
        path: spec.tests.path.clone(),
        must_match: snippets(&spec.tests.must_match.to_vec()),
        must_match_plausible: snippets(&spec.tests.must_match_plausible.to_vec()),
        must_not_match: snippets(&spec.tests.must_not_match.to_vec()),
    };
    if tests.must_match.is_empty() || tests.must_not_match.is_empty() {
        return Err("needs at least one must_match and one must_not_match snippet".into());
    }
    let held_entries = spec.entry.as_ref().is_some_and(|e| !e.plausible.is_empty());
    let asks_fallback = |p: &PredSpec| matches!(p, PredSpec::PublishedFallback(_));
    let refusal = spec.workflow.as_ref().and_then(|w| w.refusal.as_ref());
    let holds = !spec.plausible.is_empty()
        || held_entries
        || refusal.is_some()
        || spec.development.is_some()
        || spec.where_.iter().any(asks_fallback);
    if tests.must_match_plausible.is_empty() == holds {
        return Err(
            "`plausible` contexts, `development` or a `refusal` go together with \
             must_match_plausible snippets"
                .into(),
        );
    }
    let FilesSpec { include, exclude } = &spec.files;
    let include = (!include.is_empty())
        .then(|| build_globs(include, sets))
        .transpose()?;
    let exclude = (!exclude.is_empty())
        .then(|| build_globs(exclude, sets))
        .transpose()?;

    let code_fields = spec.query.is_some()
        || !spec.queries.is_empty()
        || spec.report.is_some()
        || !spec.where_.is_empty()
        || !spec.unless.is_empty()
        || !spec.requires.is_empty()
        || spec.project_use.is_some()
        || !spec.plausible.is_empty()
        || spec.development.is_some()
        || spec.same_decision.is_some();
    let text_fields = spec.regex.is_some()
        || spec.group.is_some()
        || spec.secret
        || spec.unless_file_text.is_some();
    let stray = match spec.kind {
        RuleKindSpec::Code => text_fields || spec.entry.is_some() || spec.workflow.is_some(),
        RuleKindSpec::Text => code_fields || spec.entry.is_some() || spec.workflow.is_some(),
        RuleKindSpec::Config => code_fields || text_fields || spec.workflow.is_some(),
        RuleKindSpec::Workflow => code_fields || text_fields || spec.entry.is_some(),
    };
    if stray {
        return Err("has fields that belong to another rule kind".into());
    }

    let (languages, body) = match spec.kind {
        RuleKindSpec::Code => {
            let family = spec
                .family
                .or(file_family)
                .ok_or("a code rule needs a `family`")?;
            let langs: Vec<Lang> = match family {
                FamilySpec::Python => vec![Lang::Python],
                FamilySpec::Js => vec![Lang::JavaScript, Lang::TypeScript, Lang::Tsx],
            };
            let report = spec.report.clone().unwrap_or_else(|| "report".into());
            let where_ = spec
                .where_
                .iter()
                .map(|p| Predicate::compile(p, cc, true))
                .collect::<Result<Vec<_>, _>>()?;
            let unless = spec
                .unless
                .iter()
                .map(|p| Predicate::compile(p, cc, false))
                .collect::<Result<Vec<_>, _>>()?;
            let requires = spec
                .requires
                .iter()
                .map(|p| Predicate::compile(p, cc, false))
                .collect::<Result<Vec<_>, _>>()?;
            if where_.iter().chain(&unless).any(Predicate::has_requirement) {
                return Err("`security_use` and `other_use` stand only in `requires`".into());
            }
            if where_.iter().chain(&unless).any(Predicate::finds_switch) {
                return Err("`switched` stands only in `plausible`".into());
            }
            if where_.iter().chain(&unless).any(Predicate::asks_callers) {
                return Err("`token_from` a parameter stands only in `plausible`".into());
            }
            if unless.iter().any(Predicate::asks_value) {
                return Err("`comes_to` stands only in `where`".into());
            }
            if requires.iter().any(|p| {
                !matches!(
                    p,
                    Predicate::SecurityUse { .. } | Predicate::OtherUse { .. }
                )
            }) {
                return Err("`requires` holds only `security_use` and `other_use`".into());
            }
            let project_use =
                spec.project_use
                    .as_ref()
                    .map(|u| {
                        let when = u
                            .when
                            .iter()
                            .map(|p| Predicate::compile(p, cc, false))
                            .collect::<Result<Vec<_>, _>>()?;
                        if when.iter().any(Predicate::has_requirement) {
                            return Err("`security_use` and `other_use` stand only in `requires`"
                                .to_string());
                        }
                        Ok(ProjectUse {
                            when,
                            text: cc.bytes_regex(&u.text)?,
                        })
                    })
                    .transpose()?;
            let plausible = spec
                .plausible
                .iter()
                .map(|p| compile_plausible(p, cc))
                .collect::<Result<Vec<_>, _>>()?;
            let development = spec
                .development
                .as_ref()
                .map(|d| {
                    let when = d.when.iter().map(|p| Predicate::compile(p, cc, false));
                    let when = when.collect::<Result<Vec<_>, _>>()?;
                    let asks_more = |p: &Predicate| {
                        p.has_requirement()
                            || p.finds_switch()
                            || p.asks_callers()
                            || p.asks_value()
                    };
                    if when.iter().any(asks_more) {
                        return Err(
                            "`development` holds only tests of the match itself".to_string()
                        );
                    }
                    Ok(DevelopmentRule {
                        when,
                        exits: d.refused_at_start.clone(),
                    })
                })
                .transpose()?;
            let mut used = vec![report.clone()];
            let use_tests = project_use.iter().flat_map(|u| &u.when);
            let contexts = plausible.iter().map(|p| &p.when);
            for p in where_
                .iter()
                .chain(&unless)
                .chain(&requires)
                .chain(use_tests)
                .chain(contexts)
                .chain(development.iter().flat_map(|d| &d.when))
            {
                p.captures(&mut used);
            }
            let mut sources = Vec::new();
            for lang in &langs {
                let mut src = spec.query.clone().unwrap_or_default();
                for extra in &spec.queries {
                    if extra.langs.iter().any(|l| lang_of(*l) == *lang) {
                        src.push('\n');
                        src.push_str(&extra.query);
                    }
                }
                if src.trim().is_empty() {
                    continue;
                }
                sources.push((*lang, src));
            }
            if sources.is_empty() {
                return Err("a code rule needs a `query`".into());
            }
            for extra in &spec.queries {
                if extra.langs.iter().any(|l| !langs.contains(&lang_of(*l))) {
                    return Err("extra query for a grammar outside the rule's family".into());
                }
            }
            let languages = langs
                .iter()
                .map(|l| match l {
                    Lang::Python => RuleLanguage::Python,
                    Lang::JavaScript => RuleLanguage::Javascript,
                    Lang::TypeScript => RuleLanguage::Typescript,
                    Lang::Tsx => RuleLanguage::Tsx,
                })
                .collect();
            (
                languages,
                Body::Code(Box::new(CodeRule {
                    report,
                    where_,
                    unless,
                    requires,
                    project_use,
                    same_decision: spec
                        .same_decision
                        .as_ref()
                        .map(compile_same_decision)
                        .transpose()?,
                    plausible,
                    development,
                    sources,
                    captures: used,
                })),
            )
        }
        RuleKindSpec::Text => {
            let raw = spec.regex.as_deref().ok_or("a text rule needs a `regex`")?;
            let regex = cc.bytes_regex(raw)?;
            let group = spec.group.unwrap_or(0);
            if group >= regex.captures_len() {
                return Err(format!("`group: {group}` does not exist in the regex"));
            }
            (
                vec![RuleLanguage::AnyFile],
                Body::Text(TextRule {
                    regex,
                    group,
                    secret: spec.secret,
                    placeholders: spec.placeholders,
                    unless_file: spec
                        .unless_file_text
                        .as_deref()
                        .map(|r| cc.bytes_regex(r))
                        .transpose()?,
                }),
            )
        }
        RuleKindSpec::Config => {
            let e = spec
                .entry
                .as_ref()
                .ok_or("a config rule needs an `entry`")?;
            if e.name.is_none() && e.key.is_none() {
                return Err("`entry` needs `name` or `key`".into());
            }
            let mut unless = Vec::new();
            for u in &e.unless {
                unless.push(compile_entry_test(u, "unless", cc, sets)?);
            }
            let mut plausible = Vec::new();
            for p in &e.plausible {
                let when = EntryTestSpec {
                    key: p.key.clone(),
                    name: p.name.clone(),
                    value: p.value.clone(),
                    not_value: p.not_value.clone(),
                    table: p.table,
                    not_table: p.not_table,
                    unspaced: p.unspaced,
                    not_unspaced: p.not_unspaced,
                    files: p.files.clone(),
                    not_files: p.not_files.clone(),
                    other_machine: p.other_machine,
                };
                plausible.push(EntryContext {
                    when: compile_entry_test(&when, "plausible", cc, sets)?,
                    cause: held_cause(p.cause)?,
                    note: held_note(&p.note)?,
                });
            }
            let mut remarks = Vec::new();
            for r in &e.remarks {
                let when = EntryTestSpec {
                    key: r.key.clone(),
                    name: r.name.clone(),
                    value: None,
                    not_value: None,
                    table: None,
                    not_table: None,
                    unspaced: None,
                    not_unspaced: None,
                    files: Vec::new(),
                    not_files: Vec::new(),
                    other_machine: None,
                };
                remarks.push(EntryRemark {
                    when: compile_entry_test(&when, "remarks", cc, sets)?,
                    note: written_note(&r.note, "an item of `entry.remarks`")?,
                });
            }
            (
                vec![RuleLanguage::Config],
                Body::Config(ConfigRule {
                    name: e.name.as_ref().map(|n| cc.name_test(n)).transpose()?,
                    key: e.key.as_deref().map(|k| cc.regex(k)).transpose()?,
                    value: e.value.as_deref().map(|v| cc.regex(v)).transpose()?,
                    secret: e.secret,
                    unless,
                    plausible,
                    remarks,
                }),
            )
        }
        RuleKindSpec::Workflow => {
            let w = spec
                .workflow
                .as_ref()
                .ok_or("a workflow rule needs a `workflow` block")?;
            let regexes = |list: &[String]| -> Result<Vec<Regex>, String> {
                list.iter().map(|r| cc.regex(r)).collect()
            };
            let check = match w.check {
                WorkflowCheckSpec::ExpressionInScript => {
                    if w.scripts.is_empty() {
                        return Err("expression-in-script needs `scripts`".into());
                    }
                    let mut scripts = Vec::new();
                    for s in &w.scripts {
                        scripts.push(match (&s.key, &s.uses, &s.with) {
                            (Some(k), None, None) => ScriptSink::Key(k.clone()),
                            (None, Some(u), Some(input)) => ScriptSink::ActionInput {
                                uses: cc.regex(u)?,
                                input: input.clone(),
                            },
                            _ => {
                                return Err("a script sink is `key`, or `uses` with `with`".into());
                            }
                        });
                    }
                    let checkout_only = !w.triggers.is_empty()
                        || w.checkout_uses.is_some()
                        || !w.checkout_inputs.is_empty()
                        || !w.head_refs.is_empty()
                        || !w.run_checkouts.is_empty()
                        || !w.trusted_guards.is_empty()
                        || w.refusal.is_some();
                    if checkout_only {
                        return Err("expression-in-script has untrusted-checkout fields".into());
                    }
                    WorkflowCheck::ExpressionInScript {
                        scripts,
                        safe_functions: w.safe_functions.clone(),
                    }
                }
                WorkflowCheckSpec::UntrustedCheckout => {
                    if !w.scripts.is_empty() || !w.safe_functions.is_empty() {
                        return Err("untrusted-checkout has expression-in-script fields".into());
                    }
                    if w.triggers.is_empty() {
                        return Err("untrusted-checkout needs `triggers`".into());
                    }
                    if w.head_refs.is_empty() && w.run_checkouts.is_empty() {
                        return Err(
                            "untrusted-checkout needs `head_refs` or `run_checkouts`".into()
                        );
                    }
                    WorkflowCheck::UntrustedCheckout {
                        triggers: w.triggers.clone(),
                        checkout_uses: cc.regex(
                            w.checkout_uses
                                .as_deref()
                                .ok_or("untrusted-checkout needs `checkout_uses`")?,
                        )?,
                        checkout_inputs: w.checkout_inputs.clone(),
                        head_refs: regexes(&w.head_refs)?,
                        run_checkouts: regexes(&w.run_checkouts)?,
                        trusted_guards: expand_guards(&w.trusted_guards, guard_sets)?
                            .iter()
                            .map(|g| cc.whole_regex(g))
                            .collect::<Result<_, _>>()?,
                        refusal: w
                            .refusal
                            .as_ref()
                            .map(|r| compile_refusal(r, w, cc).map(Box::new))
                            .transpose()?,
                    }
                }
            };
            (vec![RuleLanguage::GithubActions], Body::Workflow(check))
        }
    };

    Ok(Rule {
        id: spec.id.clone(),
        class: spec.class,
        title: spec.title.trim().to_string(),
        message: spec.message.trim().to_string(),
        fix_note: spec.fix_note.clone(),
        languages,
        production_only: spec.scope == ScopeSpec::Production,
        held_for_review: spec.held_for_review,
        include,
        exclude,
        body,
        tests,
    })
}

/// The tests of one item of `entry.<list>`; one at least must be given.
fn compile_entry_test(
    spec: &EntryTestSpec,
    list: &str,
    cc: &CompileContext<'_>,
    sets: &BTreeMap<String, Vec<String>>,
) -> Result<EntryTest, String> {
    let has_pattern = [&spec.key, &spec.value, &spec.not_value]
        .iter()
        .any(|pattern| pattern.is_some());
    let has_reading = spec.table.is_some() || spec.unspaced.is_some() || !spec.files.is_empty();
    if !has_pattern && spec.name.is_none() && !has_reading {
        return Err(format!(
            "an `entry.{list}` item needs `key`, `name`, `value`, `not_value`, `table`, `unspaced` \
             or `files`"
        ));
    }
    let globs = |list: &[String]| -> Result<Option<GlobSet>, String> {
        (!list.is_empty())
            .then(|| build_globs(list, sets))
            .transpose()
    };
    Ok(EntryTest {
        key: spec.key.as_deref().map(|k| cc.regex(k)).transpose()?,
        name: spec.name.as_ref().map(|n| cc.name_test(n)).transpose()?,
        value: spec.value.as_deref().map(|v| cc.regex(v)).transpose()?,
        not_value: spec.not_value.as_deref().map(|v| cc.regex(v)).transpose()?,
        table: spec.table,
        not_table: spec.not_table,
        unspaced: spec.unspaced,
        not_unspaced: spec.not_unspaced,
        files: globs(&spec.files)?,
        not_files: globs(&spec.not_files)?,
        other_machine: spec.other_machine,
    })
}

/// Compile a context that keeps a match at Plausible.
fn compile_plausible(
    spec: &PlausibleSpec,
    cc: &CompileContext<'_>,
) -> Result<PlausibleContext, String> {
    let cause = held_cause(spec.cause)?;
    let when = Predicate::compile(&spec.when, cc, false)?;
    if when.has_requirement() {
        return Err("`security_use` and `other_use` stand only in `requires`".into());
    }
    if when.asks_value() {
        return Err("`comes_to` stands only in `where`".into());
    }
    let note = held_note(&spec.note)?;
    if note.contains("{setting}") != when.finds_switch() {
        return Err(
            "a note names the {setting} when its context is `switched`, and only then".into(),
        );
    }
    Ok(PlausibleContext { when, cause, note })
}

/// Compile what a checkout action refuses itself. `rule` is the workflow rule it belongs to.
fn compile_refusal(
    spec: &RefusalSpec,
    rule: &WorkflowSpec,
    cc: &CompileContext<'_>,
) -> Result<Refusal, String> {
    let mut versions = Vec::new();
    for text in &spec.versions {
        let version = Version::read(text)
            .ok_or_else(|| format!("`{text}` is no version of three numbers (`7.0.0`)"))?;
        versions.push(version);
    }
    versions.sort_unstable();
    if versions.is_empty() || spec.triggers.is_empty() || spec.values.is_empty() {
        return Err("a `refusal` needs `versions`, `triggers` and `values`".into());
    }
    if let Some(other) = spec.triggers.keys().find(|t| !rule.triggers.contains(t)) {
        return Err(format!(
            "the refusal names `{other}`, no trigger of the rule"
        ));
    }
    if let Some(other) = spec
        .values
        .keys()
        .chain(spec.beside_refused.keys())
        .find(|i| !rule.checkout_inputs.contains(i))
    {
        return Err(format!("the refusal names `{other}`, no input of the rule"));
    }
    if spec.opt_in.trim().is_empty() {
        return Err("a `refusal` names the input that switches it off (`opt_in`)".into());
    }
    let whole = |inputs: &BTreeMap<String, Vec<String>>| {
        inputs
            .iter()
            .map(|(input, values)| {
                let values: Result<Vec<Regex>, String> =
                    values.iter().map(|v| cc.whole_regex(v)).collect();
                Ok((input.clone(), values?))
            })
            .collect::<Result<Vec<_>, String>>()
    };
    Ok(Refusal {
        versions,
        version_comment: cc.whole_regex(&spec.version_comment)?,
        triggers: spec.triggers.clone().into_iter().collect(),
        values: whole(&spec.values)?,
        beside_refused: whole(&spec.beside_refused)?,
        opt_in: spec.opt_in.trim().to_string(),
        failure_check: cc.regex(&spec.failure_check)?,
        success_named: cc.regex(&spec.success_check)?,
        success_required: cc.whole_regex(&spec.success_check)?,
        cause: held_cause(spec.cause)?,
        note: written_note(&spec.note, "a `refusal`")?,
        earlier: written_note(&spec.earlier, "a version without the refusal (`earlier`)")?,
        unknown_version: written_note(&spec.unknown_version, "an `unknown_version`")?,
        opted_in: written_note(&spec.opted_in, "a step that opts in (`opted_in`)")?,
        failure_ignored: written_note(
            &spec.failure_ignored,
            "a step that may fail (`failure_ignored`)",
        )?,
        runs_after_failure: written_note(
            &spec.runs_after_failure,
            "what runs after a failure (`runs_after_failure`)",
        )?,
        not_covered: written_note(&spec.not_covered, "what is not refused (`not_covered`)")?,
    })
}

fn compile_same_decision(spec: &SameDecisionSpec) -> Result<SameDecision, String> {
    if !spec.note.contains("{line}") {
        return Err("the note of a `same_decision` names the {line}".into());
    }
    Ok(SameDecision {
        attribute: spec.attribute.clone(),
        with: spec.with.clone(),
        note: spec.note.trim().to_string(),
    })
}

fn held_cause(cause: BlockingCause) -> Result<BlockingCause, String> {
    match cause {
        BlockingCause::ConfiguredSetting | BlockingCause::AssumedSafeUse => Ok(cause),
        _ => Err("a `plausible` cause is `configured-setting` or `assumed-safe-use`".into()),
    }
}

fn held_note(note: &str) -> Result<String, String> {
    written_note(note, "a `plausible` context")
}

/// The sentence that `owner` puts before a rule's message.
fn written_note(note: &str, owner: &str) -> Result<String, String> {
    match note.trim() {
        "" => Err(format!("{owner} needs a `note`")),
        note => Ok(note.to_string()),
    }
}

/// One rule's query for the grammar being compiled.
struct RuleQuery<'a> {
    rule: usize,
    id: &'a str,
    src: &'a str,
    captures: &'a [String],
}

/// The queries that the code rules have for one grammar.
fn rule_queries(lang: Lang, rules: &[Rule]) -> Vec<RuleQuery<'_>> {
    rules
        .iter()
        .enumerate()
        .filter_map(|(ri, rule)| {
            let Body::Code(code) = &rule.body else {
                return None;
            };
            let (_, src) = code.sources.iter().find(|(l, _)| *l == lang)?;
            Some(RuleQuery {
                rule: ri,
                id: &rule.id,
                src,
                captures: &code.captures,
            })
        })
        .collect()
}

/// Read the code-rule patterns of one grammar. `None` when one of them has to run as a
/// tree-sitter query, or a rule asks for a capture its patterns do not have.
fn read_lang_patterns(lang: Lang, rules: &[Rule]) -> Option<LangPatterns> {
    let own = rule_queries(lang, rules);
    let mut shared = SharedPatterns::default();
    for rq in &own {
        for text in split_patterns(rq.src)? {
            shared.add(text, rq.rule);
        }
    }
    let patterns = Patterns::read(lang, &shared.texts)?;
    let pattern_rules = shared.users;
    let defined = |rule: usize, capture: &str| {
        let mut users = pattern_rules.iter().enumerate();
        users.any(|(pi, users)| users.contains(&rule) && patterns.captures(pi, capture))
    };
    let complete = own
        .iter()
        .all(|rq| rq.captures.iter().all(|c| defined(rq.rule, c)));
    complete.then_some(LangPatterns {
        patterns,
        pattern_rules,
    })
}

/// Compile the code-rule queries of one grammar: one combined query from the rules' patterns,
/// split from their text when possible (one compilation in all), otherwise from each rule's
/// compiled query.
fn build_lang_queries(lang: Lang, rules: &[Rule]) -> LangQueries {
    let language = hunterkai_parse::language(lang);
    let own = rule_queries(lang, rules);
    let mut out = LangQueries {
        lang,
        parts: Vec::new(),
        errors: Vec::new(),
        rule_compiles: 0,
    };
    if own.is_empty() {
        return out;
    }
    if let Some(part) = combined_from_text(lang, &language, &own, &mut out.errors) {
        out.parts.push(part);
        return out;
    }
    out.errors.clear();
    combined_from_compiled_rules(lang, &language, &own, &mut out);
    out
}

/// Patterns of several rules, each written once, with the rules that use it.
#[derive(Default)]
struct SharedPatterns {
    texts: Vec<String>,
    users: Vec<Vec<usize>>,
    seen: HashMap<String, usize>,
}

impl SharedPatterns {
    fn add(&mut self, text: &str, rule: usize) {
        let key = pattern_key(text);
        match self.seen.get(&key) {
            Some(&pi) => {
                if let Some(users) = self.users.get_mut(pi)
                    && !users.contains(&rule)
                {
                    users.push(rule);
                }
            }
            None => {
                self.seen.insert(key, self.texts.len());
                self.texts.push(text.to_string());
                self.users.push(vec![rule]);
            }
        }
    }

    /// The combined query text, and the byte offset of each pattern in it.
    fn combined(&self) -> (String, Vec<usize>) {
        let mut text = String::new();
        let mut offsets = Vec::with_capacity(self.texts.len());
        for t in &self.texts {
            offsets.push(text.len());
            text.push_str(t);
            text.push('\n');
        }
        (text, offsets)
    }
}

/// The fast path: split every rule's query into pattern texts without compiling it, compile the
/// combined query once and confirm, from tree-sitter's own pattern offsets, that every pattern
/// is the text it was split as. `None` when anything does not fit; the caller then compiles
/// rule by rule.
fn combined_from_text(
    lang: Lang,
    language: &tree_sitter::Language,
    own: &[RuleQuery<'_>],
    errors: &mut Vec<String>,
) -> Option<QueryPart> {
    let mut shared = SharedPatterns::default();
    for rq in own {
        for text in split_patterns(rq.src)? {
            shared.add(text, rq.rule);
        }
    }
    let (text, offsets) = shared.combined();
    let query = Query::new(language, &text).ok()?;
    if query.pattern_count() != offsets.len()
        || offsets
            .iter()
            .enumerate()
            .any(|(i, &at)| query.start_byte_for_pattern(i) != at)
    {
        return None;
    }
    let mut pattern_rules = shared.users;
    for rq in own {
        let mine: Vec<usize> = pattern_rules
            .iter()
            .enumerate()
            .filter(|(_, users)| users.contains(&rq.rule))
            .map(|(pi, _)| pi)
            .collect();
        if let Err(e) = check_patterns(lang, &query, &mine, rq.captures) {
            errors.push(format!("rule `{}`: {e}", rq.id));
            for users in &mut pattern_rules {
                users.retain(|&r| r != rq.rule);
            }
        }
    }
    Some(QueryPart {
        query,
        pattern_rules,
    })
}

/// The fallback: compile each rule's query on its own (leaving out a rule that does not compile
/// or fails its checks), split it at tree-sitter's pattern offsets, then combine. When even the
/// combined query cannot be built, each rule's compiled query is used as it is.
fn combined_from_compiled_rules(
    lang: Lang,
    language: &tree_sitter::Language,
    own: &[RuleQuery<'_>],
    out: &mut LangQueries,
) {
    let mut compiled: Vec<(usize, Query)> = Vec::new();
    let mut shared = SharedPatterns::default();
    for rq in own {
        out.rule_compiles += 1;
        let query = match Query::new(language, rq.src) {
            Ok(q) => q,
            Err(e) => {
                out.errors.push(format!(
                    "rule `{}`: query does not compile for {}: {} at {}:{}",
                    rq.id,
                    lang.as_str(),
                    e.message,
                    e.row + 1,
                    e.column + 1
                ));
                continue;
            }
        };
        let all: Vec<usize> = (0..query.pattern_count()).collect();
        if let Err(e) = check_patterns(lang, &query, &all, rq.captures) {
            out.errors.push(format!("rule `{}`: {e}", rq.id));
            continue;
        }
        for text in pattern_texts(&query, rq.src) {
            shared.add(&text, rq.rule);
        }
        compiled.push((rq.rule, query));
    }
    if compiled.is_empty() {
        return;
    }
    let (text, _) = shared.combined();
    match Query::new(language, &text) {
        Ok(query) if query.pattern_count() == shared.texts.len() => {
            out.parts.push(QueryPart {
                query,
                pattern_rules: shared.users,
            });
            return;
        }
        Ok(_) => out.errors.push(format!(
            "combined {} query: pattern count mismatch (falling back to one query per rule)",
            lang.as_str()
        )),
        Err(e) => out.errors.push(format!(
            "combined {} query: {} (falling back to one query per rule)",
            lang.as_str(),
            e.message
        )),
    }
    out.parts = compiled
        .into_iter()
        .map(|(rule, query)| QueryPart {
            pattern_rules: vec![vec![rule]; query.pattern_count()],
            query,
        })
        .collect();
}

/// Check the patterns `patterns` of a compiled query that one rule uses: together they define
/// every capture the rule reads, and they use only the predicates the engine evaluates.
fn check_patterns(
    lang: Lang,
    query: &Query,
    patterns: &[usize],
    captures: &[String],
) -> Result<(), String> {
    let names = query.capture_names();
    for &pi in patterns {
        if !query.general_predicates(pi).is_empty()
            || !query.property_predicates(pi).is_empty()
            || !query.property_settings(pi).is_empty()
        {
            return Err(
                "only #eq?, #not-eq?, #match?, #not-match? and #any-of? are evaluated".into(),
            );
        }
    }
    for wanted in captures {
        let defined = names.iter().position(|n| n == wanted).is_some_and(|ci| {
            patterns.iter().any(|&pi| {
                query
                    .capture_quantifiers(pi)
                    .get(ci)
                    .is_some_and(|q| *q != tree_sitter::CaptureQuantifier::Zero)
            })
        });
        if !defined {
            return Err(format!(
                "capture `@{wanted}` is not in the {} query",
                lang.as_str()
            ));
        }
    }
    Ok(())
}

/// The top-level patterns of a query source, split without compiling it: each from its opening
/// parenthesis, bracket or string to the end of its quantifiers and captures. `None` when the
/// source holds anything this reader does not split with certainty at the top level (a
/// predicate outside a pattern, a bare node name, an unbalanced bracket or string); the caller
/// then lets tree-sitter split it.
fn split_patterns(src: &str) -> Option<Vec<&str>> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = skip_trivia(b, 0);
    while i < b.len() {
        let start = i;
        i = match b.get(i)? {
            b'(' => {
                if b.get(skip_trivia(b, i + 1)) == Some(&b'#') {
                    return None;
                }
                close_group(b, i)?
            }
            b'[' => close_group(b, i)?,
            b'"' => end_of_string(b, i)?,
            _ => return None,
        };
        loop {
            let next = skip_trivia(b, i);
            match b.get(next) {
                Some(b'+' | b'*' | b'?') => i = next + 1,
                Some(b'@') => {
                    let name = next + 1;
                    let end = b
                        .get(name..)?
                        .iter()
                        .position(|&c| !is_capture_char(c))
                        .map_or(b.len(), |n| name + n);
                    if end == name {
                        return None;
                    }
                    i = end;
                }
                _ => break,
            }
        }
        out.push(src.get(start..i)?);
        i = skip_trivia(b, i);
    }
    Some(out)
}

/// Characters of a capture name after the `@`.
fn is_capture_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')
}

/// The position after whitespace and `;` comments from `i`.
fn skip_trivia(b: &[u8], mut i: usize) -> usize {
    while let Some(&c) = b.get(i) {
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b';' {
            i = b
                .get(i..)
                .and_then(|rest| rest.iter().position(|&c| c == b'\n'))
                .map_or(b.len(), |n| i + n + 1);
        } else {
            break;
        }
    }
    i
}

/// The position after the string that opens at `i`, or `None` when it never closes.
fn end_of_string(b: &[u8], i: usize) -> Option<usize> {
    let mut j = i + 1;
    while let Some(&c) = b.get(j) {
        match c {
            b'\\' => j += 2,
            b'"' => return Some(j + 1),
            _ => j += 1,
        }
    }
    None
}

/// The position after the group (parentheses or brackets) that opens at `i`, skipping strings
/// and comments, or `None` when it never closes.
fn close_group(b: &[u8], i: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut j = i;
    while let Some(&c) = b.get(j) {
        match c {
            b'"' => {
                j = end_of_string(b, j)?;
                continue;
            }
            b';' => {
                j = skip_trivia(b, j);
                continue;
            }
            b'(' | b'[' => depth += 1,
            b')' | b']' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(j + 1);
                }
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// The patterns of a compiled query, as source texts. tree-sitter reports where each pattern
/// starts and ends; if anything but whitespace and comments lies outside those ranges (so a
/// pattern's text might not carry all of its predicates), the query is kept whole.
fn pattern_texts(query: &Query, src: &str) -> Vec<String> {
    let mut ranges: Vec<Range<usize>> = (0..query.pattern_count())
        .map(|i| query.start_byte_for_pattern(i)..query.end_byte_for_pattern(i))
        .collect();
    ranges.sort_by_key(|r| (r.start, r.end));
    let mut pos = 0;
    let mut gaps = String::new();
    for r in &ranges {
        if r.start < pos || r.end < r.start || r.end > src.len() {
            return vec![src.to_string()];
        }
        gaps.push_str(src.get(pos..r.start).unwrap_or("#"));
        gaps.push('\n');
        pos = r.end;
    }
    gaps.push_str(src.get(pos..).unwrap_or("#"));
    let only_trivia = gaps
        .lines()
        .all(|l| l.trim().is_empty() || l.trim_start().starts_with(';'));
    if !only_trivia {
        return vec![src.to_string()];
    }
    ranges
        .iter()
        .filter_map(|r| src.get(r.clone()).map(str::to_string))
        .collect()
}

/// Whitespace-insensitive identity of a pattern text.
fn pattern_key(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINI: &str = r#"
version: 1
family: python
path_sets:
  non-production: ["**/tests/**"]
regexes:
  tokenish: '(^|_)token(_|$)'
rules:
  - id: py.demo
    class: weak-crypto
    title: Demo
    message: Demo message.
    fix_note: demo-note
    query: |
      (call function: (_) @callee) @report
    where:
      - path: { capture: callee, is: ["random.random"] }
      - context: { matches: "@tokenish" }
    tests:
      must_match: |
        import random
        token = random.random()
      must_not_match: |
        import random
        delay = random.random()
"#;

    #[test]
    fn mini_catalog_loads() {
        let c = Catalog::load(&[("mini.yaml", MINI)]);
        assert!(c.errors.is_empty(), "{:?}", c.errors);
        assert_eq!(c.rules.len(), 1);
        // Nothing is compiled until a grammar is asked for, and then only that grammar.
        assert!(c.queries.iter().all(|slot| slot.get().is_none()));
        let python = c.queries_for(Lang::Python).unwrap();
        assert_eq!(python.rule_compiles, 0);
        assert_eq!(python.parts.len(), 1);
        assert!(c.queries.iter().filter(|slot| slot.get().is_some()).count() == 1);
        assert!(c.queries_for(Lang::JavaScript).is_none());
        assert!(c.all_errors().is_empty());
        assert!(c.non_production.as_ref().unwrap().is_match("a/tests/b.py"));
    }

    #[test]
    fn a_path_part_stands_for_its_text_in_every_path_set() {
        let globs = |parts: &str, glob: &str| {
            let text = MINI
                .replace("path_sets:", &format!("path_parts:\n  {parts}\npath_sets:"))
                .replace("**/tests/**", glob);
            Catalog::load(&[("parts.yaml", &text)])
        };
        // An alternative may be empty, so a part can end in something optional.
        let tag = "tag: \"{\\\n    de,pt}{,[-_]{BR,DE}}\"";
        let c = globs(tag, "**/texts/<tag>.{json,yaml}");
        assert!(c.errors.is_empty(), "{:?}", c.errors);
        let set = c.non_production.unwrap();
        for path in ["texts/de.json", "a/texts/pt-BR.yaml", "texts/de_DE.json"] {
            assert!(set.is_match(path), "{path}");
        }
        for path in [
            "texts/de-.json",
            "texts/de-FR.json",
            "texts/db.json",
            "de.json",
        ] {
            assert!(!set.is_match(path), "{path}");
        }
        for (parts, glob, want) in [
            (tag, "**/<tongue>/**", "unknown path part `<tongue>`"),
            (tag, "**/<tag", "`<` without `>`"),
            ("tag: \"<region>\"", "**/<tag>/**", "path parts cannot nest"),
        ] {
            let c = globs(parts, glob);
            assert!(
                c.errors.iter().any(|e| e.contains(want)),
                "{glob}: {:?}",
                c.errors
            );
        }
        let a = "version: 1\npath_parts: { tag: x }\n";
        let c = Catalog::load(&[("a.yaml", a), ("b.yaml", a)]);
        assert!(
            c.errors.iter().any(|e| e.contains("`tag` defined twice")),
            "{:?}",
            c.errors
        );
    }

    #[test]
    fn bad_rules_are_reported_not_fatal() {
        let bad = MINI
            .replace("@callee) @report", "@callee) @report (oops")
            .replace("py.demo", "py.bad");
        let c = Catalog::load(&[("bad.yaml", &bad), ("mini.yaml", MINI)]);
        // The broken query is found when its grammar is compiled; the other rule still runs.
        let python = c.queries_for(Lang::Python).unwrap();
        let users: Vec<&str> = python
            .parts
            .iter()
            .flat_map(|p| p.pattern_rules.iter().flatten())
            .map(|&ri| c.rules[ri].id.as_str())
            .collect();
        assert!(users.contains(&"py.demo"), "{users:?}");
        assert!(!users.contains(&"py.bad"), "{users:?}");
        let errors = c.all_errors();
        assert!(errors.iter().any(|e| e.contains("py.bad")), "{errors:?}");

        let unknown_capture = MINI.replace("capture: callee", "capture: nope");
        let c = Catalog::load(&[("x.yaml", &unknown_capture)]);
        let python = c.queries_for(Lang::Python).unwrap();
        assert!(python.parts[0].pattern_rules.iter().all(Vec::is_empty));
        assert!(
            c.all_errors().iter().any(|e| e.contains("`@nope`")),
            "{:?}",
            c.all_errors()
        );

        let general = MINI.replace(
            "(call function: (_) @callee) @report",
            "((call function: (_) @callee) @report (#set! kind \"x\"))",
        );
        let c = Catalog::load(&[("p.yaml", &general)]);
        assert!(
            c.all_errors().iter().any(|e| e.contains("are evaluated")),
            "{:?}",
            c.all_errors()
        );

        let c = Catalog::load(&[("y.yaml", "version: 2\n"), ("z.yaml", ": : :")]);
        assert_eq!(c.errors.len(), 2);
    }

    const CONFIG: &str = r#"
version: 1
rules:
  - id: config.demo
    kind: config
    class: hardcoded-secret
    title: Demo
    message: Demo message.
    fix_note: demo-note
    entry:
      name: { matches: "(^|_)token$" }
      unless:
        - { value: "^[a-z]+(-[a-z]+)+$", name: { not_matches: "^admin_" } }
    tests:
      path: .env
      must_match: "API_TOKEN=a1b2c3d4\n"
      must_not_match: "API_TOKEN=two-words\n"
"#;

    #[test]
    fn config_entry_unless_needs_a_test_per_item() {
        let c = Catalog::load(&[("config.yaml", CONFIG)]);
        assert!(c.errors.is_empty(), "{:?}", c.errors);
        let Some(Body::Config(rule)) = c.rules.first().map(|r| &r.body) else {
            panic!("no config rule");
        };
        let item = &rule.unless[0];
        let around = AroundEntry {
            path: ".env",
            table: &|| None,
            other_machine: &|| false,
        };
        let holds = |key, value| item.holds(key, value, &c.secrets, &around);
        assert!(holds("API_TOKEN", "two-words"));
        assert!(!holds("ADMIN_TOKEN", "two-words"));
        assert!(!holds("API_TOKEN", "two-words-2"));

        let empty = CONFIG.replace(
            "{ value: \"^[a-z]+(-[a-z]+)+$\", name: { not_matches: \"^admin_\" } }",
            "{}",
        );
        let c = Catalog::load(&[("config.yaml", &empty)]);
        assert!(
            c.errors.iter().any(|e| e.contains("entry.unless")),
            "{:?}",
            c.errors
        );
    }

    const EXAMPLES: &str = r#"
version: 1
secret_values:
  placeholders: []
  documented_examples:
    - body: "VNDR7Q4ZK2MW"
      names: '(^|_)vendor_access_key$'
      note: A vendor's documented example key.
  generic:
    min_length: 6
    min_distinct_chars: 4
"#;

    #[test]
    fn documented_examples_are_checked() {
        let c = Catalog::load(&[("secrets.yaml", EXAMPLES)]);
        assert!(c.errors.is_empty(), "{:?}", c.errors);
        assert_eq!(c.secrets.documented.len(), 1);
        let named = crate::secrets::Check {
            placeholders: true,
            markers: false,
            generic: true,
            modes: true,
        };
        assert!(
            !c.secrets
                .accept("VNDR7Q4ZK2MWEXAMPLE", named, Some("VENDOR_ACCESS_KEY"))
        );
        assert!(
            c.secrets
                .accept("VNDR7Q4ZK2MW", named, Some("signing_secret"))
        );

        let fails = |text: String, want: &str| {
            let c = Catalog::load(&[("secrets.yaml", &text)]);
            assert!(c.errors.iter().any(|e| e.contains(want)), "{:?}", c.errors);
        };
        fails(
            EXAMPLES.replace("VNDR7Q4ZK2MW", "VNDR7Q4ZK2M"),
            "at least 12 characters",
        );
        fails(
            EXAMPLES.replace("VNDR7Q4ZK2MW", "ABABABABCDCD"),
            "8 of them",
        );
        fails(
            EXAMPLES.replace("'(^|_)vendor_access_key$'", "'(unclosed'"),
            "bad regex",
        );
        fails(
            EXAMPLES.replace("note: A vendor's documented example key.", "note: ' '"),
            "empty note",
        );
        let entry = "    - body: \"VNDR7Q4ZK2MW\"\n      note: n\n";
        let many = EXAMPLES.replace(
            "  documented_examples:\n",
            &format!("  documented_examples:\n{}", entry.repeat(64)),
        );
        fails(many, "at most 64");
    }

    const GUARDS: &str = r#"
version: 1
trusted_guards:
  same-repo: ['a\.repo\s*==\s*github\.repository']
untrusted_expressions:
  - id: branch
    label: a branch
    pattern: '^github\.head_ref$'
    trusted_when: same-repo
rules:
  - id: gha.demo
    kind: workflow
    class: actions-injection
    title: Demo
    message: Demo message.
    fix_note: demo-note
    workflow:
      check: untrusted-checkout
      triggers: [pull_request_target]
      checkout_uses: '^actions/checkout@'
      checkout_inputs: [ref]
      head_refs: ['github\.head_ref']
      trusted_guards: ["@same-repo"]
    tests:
      must_match: "on: pull_request_target\n"
      must_not_match: "on: push\n"
"#;

    /// The refusal of a checkout action, for the rule of [`GUARDS`].
    const REFUSAL: &str = r#"      refusal:
        versions: ['7.0.0', '6.1.0']
        version_comment: 'v?([0-9.]+)'
        triggers: { pull_request_target: [opened] }
        values: { ref: ['github\.head_ref'] }
        beside_refused: { ref: ['github\.ref_name'] }
        opt_in: allow-it
        failure_check: 'always\('
        success_check: 'success\(\)'
        cause: assumed-safe-use
        note: Refused.
        earlier: Not yet.
        unknown_version: Who knows.
        opted_in: Allowed.
        failure_ignored: And then.
        runs_after_failure: Even so.
        not_covered: Not all.
"#;

    #[test]
    fn the_refusal_of_a_checkout_action_is_checked() {
        let with = |from: &str, to: &str| {
            let refusal = REFUSAL.replace(from, to);
            assert!(from.is_empty() || refusal != REFUSAL, "{from}");
            let held = "    tests:\n      must_match_plausible: \"on: pull_request_target\\n\"\n";
            let rules = GUARDS.replace("    tests:\n", &format!("{refusal}{held}"));
            Catalog::load(&[("guards.yaml", &rules)])
        };
        let c = with("", "");
        assert!(c.errors.is_empty(), "{:?}", c.errors);
        let Some(Body::Workflow(WorkflowCheck::UntrustedCheckout {
            refusal: Some(refusal),
            ..
        })) = c.rules.first().map(|r| &r.body)
        else {
            panic!("no refusal");
        };
        assert_eq!(Version::read("6.1.0").as_ref(), refusal.versions.first());
        assert!(refusal.refuses_value("ref", "github.head_ref"));
        // Whole values only, and only those of the input that is named.
        assert!(!refusal.refuses_value("ref", "github.head_ref || x"));
        assert!(!refusal.refuses_value("repository", "github.head_ref"));
        // What is refused beside another input is not refused alone.
        assert!(refusal.refuses_beside("ref", "github.ref_name"));
        assert!(refusal.refuses_beside("ref", "github.head_ref"));
        assert!(!refusal.refuses_beside("ref", "github.ref_name || x"));
        assert!(!refusal.refuses_beside("repository", "github.ref_name"));
        assert!(!refusal.refuses_value("ref", "github.ref_name"));
        for (from, to, says) in [
            ("'7.0.0'", "'v7'", "no version of three numbers"),
            ("['7.0.0', '6.1.0']", "[]", "a `refusal` needs"),
            ("pull_request_target:", "issues:", "no trigger of the rule"),
            (
                "values: { ref:",
                "values: { repository:",
                "no input of the rule",
            ),
            (
                "refused: { ref:",
                "refused: { path:",
                "no input of the rule",
            ),
            ("allow-it", "''", "switches it off"),
            ("assumed-safe-use", "weak-edge", "cause is"),
            ("Refused.", "''", "needs a `note`"),
            ("Not yet.", "''", "needs a `note`"),
            ("Who knows.", "''", "needs a `note`"),
            ("And then.", "''", "needs a `note`"),
            ("Even so.", "''", "needs a `note`"),
            ("'always\\('", "'('", "bad regex"),
            ("'success\\(\\)'", "'('", "bad regex"),
            ("'github\\.head_ref'", "'('", "bad regex"),
        ] {
            let c = with(from, to);
            let found = c.errors.iter().any(|e| e.contains(says));
            assert!(found, "{to}: {:?}", c.errors);
        }
        let other = GUARDS
            .replace(
                "      must_match:",
                "      must_match_plausible: \"on: push\\n\"\n      must_match:",
            )
            .replace("check: untrusted-checkout", "check: expression-in-script")
            .replace(
                "      triggers: [pull_request_target]\n      checkout_uses: '^actions/checkout@'\n      checkout_inputs: [ref]\n      head_refs: ['github\\.head_ref']\n      trusted_guards: [\"@same-repo\"]\n",
                &format!("      scripts: [{{ key: run }}]\n{REFUSAL}"),
            );
        let c = Catalog::load(&[("guards.yaml", &other)]);
        let found = c
            .errors
            .iter()
            .any(|e| e.contains("untrusted-checkout fields"));
        assert!(found, "{:?}", c.errors);
    }

    #[test]
    fn trusted_guards_are_shared_and_checked() {
        let c = Catalog::load(&[("guards.yaml", GUARDS)]);
        assert!(c.errors.is_empty(), "{:?}", c.errors);
        let branch = &c.untrusted[0];
        assert!(branch.trusted_when[0].is_match("a.repo == github.repository"));
        // Whole conditions only.
        assert!(!branch.trusted_when[0].is_match("a.repo == github.repository || x"));
        let Some(Body::Workflow(WorkflowCheck::UntrustedCheckout { trusted_guards, .. })) =
            c.rules.first().map(|r| &r.body)
        else {
            panic!("no checkout rule");
        };
        assert_eq!(trusted_guards.len(), 1);
        assert!(trusted_guards[0].is_match("a.repo == github.repository"));
        assert!(!trusted_guards[0].is_match("a.repo == github.repository || x"));
        assert!(!trusted_guards[0].is_match("!(a.repo == github.repository)"));

        let unknown = GUARDS.replace("trusted_when: same-repo", "trusted_when: other");
        let c = Catalog::load(&[("guards.yaml", &unknown)]);
        assert!(
            c.errors
                .iter()
                .any(|e| e.contains("unknown trusted guards")),
            "{:?}",
            c.errors
        );
        let unknown = GUARDS.replace("[\"@same-repo\"]", "[\"@other\"]");
        let c = Catalog::load(&[("guards.yaml", &unknown)]);
        assert!(
            c.errors
                .iter()
                .any(|e| e.contains("unknown trusted guards `@other`")),
            "{:?}",
            c.errors
        );
        let twice = Catalog::load(&[
            ("a.yaml", GUARDS),
            (
                "b.yaml",
                "version: 1\ntrusted_guards:\n  same-repo: ['x']\n",
            ),
        ]);
        assert!(
            twice.errors.iter().any(|e| e.contains("defined twice")),
            "{:?}",
            twice.errors
        );
    }

    #[test]
    fn query_texts_split_into_their_patterns() {
        let src = "; a comment (with a paren\n\
                   (call function: (identifier) @f (#eq? @f \"exec\")) @report\n\
                   [ (string) (template_string) ] @s\n\
                   ((pair key: (_) @k value: (_) @v) (#match? @k \"^(a|b);\"))\n\
                   \"return\" @kw\n\
                   (comment)+ @c.many ; trailing comment\n\
                   (block) ?\n";
        let parts = split_patterns(src).unwrap();
        assert_eq!(
            parts,
            vec![
                "(call function: (identifier) @f (#eq? @f \"exec\")) @report",
                "[ (string) (template_string) ] @s",
                "((pair key: (_) @k value: (_) @v) (#match? @k \"^(a|b);\"))",
                "\"return\" @kw",
                "(comment)+ @c.many",
                "(block) ?",
            ]
        );
        assert_eq!(split_patterns("  \n; only a comment\n"), Some(vec![]));
        // Shapes this reader leaves to tree-sitter.
        for src in [
            "(call) @c (#eq? @c \"x\")",
            "identifier @name",
            "_ @any",
            "(call (argument_list)",
            "(call) @",
            "\"never closed",
            "(a))",
        ] {
            assert_eq!(split_patterns(src), None, "{src}");
        }
    }

    #[test]
    fn shipped_rules_split_exactly_as_tree_sitter_splits_them() {
        let c = catalog();
        for rule in &c.rules {
            let Body::Code(code) = &rule.body else {
                continue;
            };
            for (lang, src) in &code.sources {
                let query = Query::new(&hunterkai_parse::language(*lang), src).unwrap();
                let compiled: Vec<String> = pattern_texts(&query, src)
                    .iter()
                    .map(|t| pattern_key(t))
                    .collect();
                let split: Vec<String> = split_patterns(src)
                    .unwrap_or_else(|| panic!("{} on {lang:?} does not split", rule.id))
                    .iter()
                    .map(|t| pattern_key(t))
                    .collect();
                assert_eq!(split, compiled, "{} on {lang:?}", rule.id);
            }
        }
    }

    #[test]
    fn hostile_query_text_never_panics() {
        for src in [
            "(",
            ")",
            "[",
            "\"\\",
            "@",
            ";",
            "(\"\\\")",
            "(a) @x @",
            "((((((((",
            "\u{1F600}",
        ] {
            let _ = split_patterns(src);
        }
        let deep = format!("{}{}", "(".repeat(10_000), ")".repeat(10_000));
        assert_eq!(split_patterns(&deep).map(|p| p.len()), Some(1));
    }

    #[test]
    fn shipped_catalog_has_no_errors() {
        let c = catalog();
        assert!(c.errors.is_empty(), "{:#?}", c.errors);
        assert!(c.all_errors().is_empty(), "{:#?}", c.all_errors());
        assert!(!c.rules.is_empty());
        // Every grammar's combined query was built from the rules' text with one compilation.
        for lq in c.all_queries() {
            assert_eq!(lq.rule_compiles, 0, "{:?} compiled rule by rule", lq.lang);
        }
    }
}
