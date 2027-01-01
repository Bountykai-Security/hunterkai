//! The rule-file schema, as read from YAML.
//!
//! Every file under `rules/misuse/`, plus `rules/secrets.yaml` and `rules/workflows.yaml`, has
//! this shape. A file may hold rules and shared definitions (named path sets, named regexes,
//! secret-value filters, config-file formats and untrusted workflow expressions). Shared
//! definitions live in one namespace across all files; defining a name twice is an error.
//!
//! These types only describe the data. [`crate::catalog`] validates and compiles them.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use hunterkai_core::{BlockingCause, VulnClass};
use serde::{Deserialize, Deserializer, de};

use crate::tables::TableKind;
use crate::unspaced::Unspaced;

/// The mark of a rule held for review: `true` or `false`. A flow rule can also be held for the
/// findings that pass through several functions (`hunterkai_specs::flow_rules::HeldForReview`). A
/// misuse rule reports one place and follows no data, so that value says nothing here and does not
/// load.
fn held_for_review<'de, D: Deserializer<'de>>(from: D) -> Result<bool, D::Error> {
    struct Held;

    impl de::Visitor<'_> for Held {
        type Value = bool;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("`true` or `false`")
        }

        fn visit_bool<E: de::Error>(self, held: bool) -> Result<bool, E> {
            Ok(held)
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<bool, E> {
            Err(if value == "through-functions" {
                E::custom(
                    "`held_for_review: through-functions` is for flow rules only: a misuse rule \
                     reports one place and follows no data, so it is held as a whole (`true`) or \
                     not at all (`false`)",
                )
            } else {
                E::invalid_value(de::Unexpected::Str(value), &self)
            })
        }
    }

    from.deserialize_any(Held)
}

/// One item or a list of items. `Many` is tried first: serde would otherwise accept a short
/// list as a struct with positional fields.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum OneOrMany<T> {
    Many(Vec<T>),
    One(T),
}

impl<T: Clone> OneOrMany<T> {
    pub(crate) fn to_vec(&self) -> Vec<T> {
        match self {
            OneOrMany::Many(v) => v.clone(),
            OneOrMany::One(x) => vec![x.clone()],
        }
    }
}

impl<T> Default for OneOrMany<T> {
    fn default() -> Self {
        OneOrMany::Many(Vec::new())
    }
}

/// One rule file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuleFile {
    /// Schema version; only `1` exists.
    pub version: u32,
    #[serde(default)]
    #[allow(dead_code)]
    pub description: String,
    /// Default language family of the code rules in this file.
    #[serde(default)]
    pub family: Option<FamilySpec>,
    /// Named pieces of a glob, written `<name>` in the globs of `path_sets`.
    #[serde(default)]
    pub path_parts: BTreeMap<String, String>,
    /// Named glob sets, referenced from `files:` as `@name`.
    #[serde(default)]
    pub path_sets: BTreeMap<String, Vec<String>>,
    /// Named regular expressions, referenced from any regex field as `@name`.
    #[serde(default)]
    pub regexes: BTreeMap<String, String>,
    /// Filters that decide whether a string is a real secret or a placeholder.
    #[serde(default)]
    pub secret_values: Option<SecretValuesSpec>,
    /// The names that tell what a table of entries holds, for `table`.
    #[serde(default)]
    pub tables: Option<TablesSpec>,
    /// How to read `key = value` entries out of configuration files.
    #[serde(default)]
    pub config_formats: Vec<ConfigFormatSpec>,
    /// How code reads its configuration, for `switched`.
    #[serde(default)]
    pub configuration: Option<ConfigurationSpec>,
    /// How settings for development show, for the rules that ask for them (`development`).
    #[serde(default)]
    pub development_settings: Option<DevelopmentSettingsSpec>,
    /// The classes by which libraries define test data (`test_data.rs`).
    #[serde(default)]
    pub test_data: Option<TestDataSpec>,
    /// How programs show that fill a database with data to develop and test with.
    #[serde(default)]
    pub seed_programs: Option<SeedProgramsSpec>,
    /// How tokens are decoded, verified and received, for `token_use`, `token_from` and
    /// `file_verifies`.
    #[serde(default)]
    pub tokens: Option<TokensSpec>,
    /// Workflow expressions whose value an outside contributor controls.
    #[serde(default)]
    pub untrusted_expressions: Vec<UntrustedExprSpec>,
    /// Named lists of workflow conditions that limit a job or step to trusted code (pull
    /// requests from the same repository), as regular expressions. Referenced from a workflow
    /// rule's `trusted_guards` as `@name` and from an untrusted expression's `trusted_when`.
    #[serde(default)]
    pub trusted_guards: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
}

/// A language family of code rules.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum FamilySpec {
    Python,
    Js,
}

/// One grammar, for language-specific query patterns.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum LangSpec {
    Python,
    Javascript,
    Typescript,
    Tsx,
}

/// What a rule looks at.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum RuleKindSpec {
    /// tree-sitter query over parsed code.
    #[default]
    Code,
    /// Regular expression over the raw bytes of any file.
    Text,
    /// `key = value` entries of configuration files.
    Config,
    /// GitHub Actions workflow files.
    Workflow,
}

/// Which paths a rule applies to.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ScopeSpec {
    /// Production code only: paths in the `non-production` path set (tests, fixtures, examples)
    /// are skipped unless the caller asks for them.
    #[default]
    Production,
    /// Every path (a committed secret is a leak wherever it sits).
    Any,
}

/// Path filters, as globs or `@set` references.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FilesSpec {
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

/// One rule.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuleSpec {
    pub id: String,
    #[serde(default)]
    pub kind: RuleKindSpec,
    pub class: VulnClass,
    /// Short engine-written title.
    pub title: String,
    /// Engine-written explanation; never contains repository text.
    pub message: String,
    /// Fix-note id: `rules/fix-notes/<id>.md`.
    pub fix_note: String,
    /// The rule still raises more false alarms than real findings on ordinary code: its findings
    /// are at most Plausible.
    #[serde(default, deserialize_with = "held_for_review")]
    pub held_for_review: bool,
    /// The rule's context filters in plain words. Documentation only.
    #[serde(default)]
    #[allow(dead_code)]
    pub filters: Vec<String>,
    /// Language family of a code rule (default: the file's `family`).
    #[serde(default)]
    pub family: Option<FamilySpec>,
    #[serde(default)]
    pub scope: ScopeSpec,
    #[serde(default)]
    pub files: FilesSpec,

    // ---- code rules ----
    /// tree-sitter query, compiled for every grammar of the family.
    #[serde(default)]
    pub query: Option<String>,
    /// Extra patterns for some grammars only (node kinds that exist in one grammar).
    #[serde(default)]
    pub queries: Vec<LangQuerySpec>,
    /// The capture whose span is reported (default `report`).
    #[serde(default)]
    pub report: Option<String>,
    /// Every predicate must hold.
    #[serde(default, rename = "where")]
    pub where_: Vec<PredSpec>,
    /// The match is dropped when any predicate holds.
    #[serde(default)]
    pub unless: Vec<PredSpec>,
    /// Requirements checked after `unless`: the match is dropped unless every one holds. Only
    /// requirement predicates (`security_use`) stand here, and only here.
    #[serde(default)]
    pub requires: Vec<PredSpec>,
    /// A use that must show somewhere in the scanned source for the match to be reported.
    #[serde(default)]
    pub project_use: Option<ProjectUseSpec>,
    /// Contexts checked last, for a match the rule reports: the first one that holds keeps the
    /// finding at Plausible instead of misuse present, and says why.
    #[serde(default)]
    pub plausible: Vec<PlausibleSpec>,
    /// Two attributes of one object that are switched off together: one finding.
    #[serde(default)]
    pub same_decision: Option<SameDecisionSpec>,
    /// The rule's findings are held at Plausible in settings for development, by the decision
    /// all such rules share.
    #[serde(default)]
    pub development: Option<DevelopmentSpec>,

    // ---- text rules ----
    /// Regular expression over the file's raw bytes.
    #[serde(default)]
    pub regex: Option<String>,
    /// The capture group holding the reported value (default 0, the whole match).
    #[serde(default)]
    pub group: Option<usize>,
    /// The reported value is a secret: it is masked and checked against placeholders.
    #[serde(default)]
    pub secret: bool,
    /// For a text rule that reports a secret: apply the shared placeholder filters and
    /// documentation markers (default true). A private key block turns them off: the key
    /// material is the leak whatever words it contains.
    #[serde(default = "yes")]
    pub placeholders: bool,
    /// Skip a file whose whole text matches this regular expression.
    #[serde(default)]
    pub unless_file_text: Option<String>,

    // ---- config rules ----
    #[serde(default)]
    pub entry: Option<EntrySpec>,

    // ---- workflow rules ----
    #[serde(default)]
    pub workflow: Option<WorkflowSpec>,

    pub tests: TestsSpec,
}

/// What gives a match its meaning in another file: a secret that signs values protects something
/// only where a signed value is written or read.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProjectUseSpec {
    /// The matches that need it: every predicate holds (empty: every match of the rule).
    #[serde(default)]
    pub when: Vec<PredSpec>,
    /// Regular expression over the bytes of the source files of the rule's language family.
    pub text: String,
}

/// Two attributes that a library makes the code change together: the rule reports both, and the
/// two statements are one finding when they stand in the same block and set the same object.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SameDecisionSpec {
    /// The attribute that has to be set first.
    pub attribute: String,
    /// The attribute whose finding stays.
    pub with: String,
    /// Engine-written sentence added to that finding; `{line}` stands for the line of the first
    /// attribute.
    pub note: String,
}

/// The matches of a rule that settings for development hold at Plausible.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DevelopmentSpec {
    /// Every predicate holds for them (empty: every match of the rule).
    #[serde(default)]
    pub when: Vec<PredSpec>,
    /// Functions, as written, that end a program, besides raising an exception. With one, every
    /// match that the module refuses to start with is held as well, whatever `when` says.
    #[serde(default)]
    pub refused_at_start: Vec<String>,
}

/// A context that keeps a match at Plausible, and the sentence that says why.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlausibleSpec {
    /// The context holds when this predicate does.
    pub when: PredSpec,
    /// The finding's blocking cause: `configured-setting` or `assumed-safe-use`.
    pub cause: BlockingCause,
    /// Engine-written sentence put before the rule's message. `{setting}` stands for the
    /// setting a `switched` predicate found, with the line it is read on.
    pub note: String,
}

/// Extra query patterns for some grammars.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LangQuerySpec {
    pub langs: Vec<LangSpec>,
    pub query: String,
}

/// A predicate over one query match. YAML form: a map with exactly one key, the predicate kind
/// (`- path: { capture: callee, is: [...] }`).
#[derive(Clone, Debug)]
pub(crate) enum PredSpec {
    /// The captured expression resolves (through imports and simple aliases) to an API path
    /// matching one of the patterns.
    Path(PathPredSpec),
    /// A keyword argument (Python), an options-object field (JavaScript) or a positional
    /// argument of the captured call.
    Arg(ArgPredSpec),
    /// A test on the captured node's value.
    Value(ValueSpec),
    /// The captured node's name (identifier, attribute, key), normalised to `snake_case`.
    Name(NameSpec),
    /// The names the captured expression's value is bound to: assignment targets, keys,
    /// keyword names, and the function it is returned from.
    Context(ContextSpec),
    /// The names of every binding around the captured expression, innermost first: the value
    /// of `examples=[{"password": "..."}]` is within `password` and `examples`.
    Within(NameSpec),
    /// The enclosing function or class.
    Scope(ScopePredSpec),
    /// The file imports a module matching one of these path patterns.
    FileImports(OneOrMany<String>),
    /// Some call in the file resolves to an API path matching one of these patterns.
    FileCalls(OneOrMany<String>),
    /// The file's raw text matches this regular expression.
    FileText(String),
    /// The captured string literal is a secret (not a placeholder); the finding carries it
    /// masked.
    Secret(SecretPredSpec),
    /// The captured regex literal nests an unbounded quantifier inside another.
    Redos(CapturePredSpec),
    /// The captured value is cut short on every path that uses it: a Python slice
    /// (`x.hexdigest()[:8]`) or a call of one of `methods` (`.slice(0, 8)`), after method calls
    /// on it, `conversions` that take it as an argument, and locals of its function it is bound
    /// to.
    Truncated(TruncatedPredSpec),
    /// The captured hashing call hashes only harmless constants, or only those and names
    /// matching a pattern (an IV, nonce or salt), and its digest is taken by a listed method in
    /// the same expression or through a local of the same function.
    Hashed(HashedPredSpec),
    /// The captured entry of an object or dict literal is a member of an enumeration written
    /// as an object: at least two other entries, and every other entry's value a plain string
    /// spelling its own key (`{ Basic: "basic", Bearer: "bearer", ... }`).
    EnumEntry(CapturePredSpec),
    /// The captured string literal repeats a part of the name of the plain variable it is bound to,
    /// and nothing in the file compares that variable with a value: the label of a kind of token.
    LabelsName(LabelsNamePredSpec),
    /// The captured string literal is written like a name of the code, and nothing in the file uses
    /// it as a secret.
    StaysAName(StaysANamePredSpec),
    /// The captured string literal repeats a word of the class of keys that is the key of its
    /// entry (`{Ed25519PrivateKey: "Ed25519"}`).
    LabelsClass(LabelsClassPredSpec),
    /// The captured string literal is a short word in lower case that a call gives a named argument,
    /// another call of the same function in the file gives that argument another such word, and no
    /// call of the function names a user, a host or an address.
    PicksAKind(CapturePredSpec),
    /// The captured string literal stands in a table that holds one of these: texts that people
    /// read, or checksums.
    Table(TablePredSpec),
    /// The captured string literal holds letters of a script that is written without spaces, and
    /// reads as one of these: a text, or something that could be a password as well.
    Unspaced(UnspacedPredSpec),
    /// The captured value is used only for reads of `fields`, or tested for presence to choose
    /// between values, directly or through a local of its function, and neither the reads nor
    /// the tests decide which statements run (an `if`, loop or `assert` condition).
    OnlyReads(OnlyReadsPredSpec),
    /// A requirement: a security use of the captured hashing call's digest is seen, or the
    /// digest can reach code the check cannot see. A work bound keeps the match.
    SecurityUse(SecurityUsePredSpec),
    /// The captured value of an option is no literal, and is one of the listed ones when nobody
    /// sets anything, or when a setting says so. The finding names the setting, and in the
    /// second case it is held at Plausible. Stands in `where`, last in its `all`.
    ComesTo(ComesToPredSpec),
    /// A context: the code reaches the match only when a setting that somebody has to choose
    /// selects it. The finding names the setting.
    Switched(SwitchedPredSpec),
    /// What the code around the captured decoding call shows about its token: whether the same
    /// token is verified before its claims are used.
    TokenUse(TokenUsePredSpec),
    /// The token that the captured call decodes comes from the answer of an identity provider,
    /// a sign-in callback or the application's session.
    TokenFrom(TokenFromPredSpec),
    /// Some call in the file verifies a token of this library.
    FileVerifies(String),
    /// The function around the report capture calls something that verifies tokens of this
    /// library (a key of `tokens.libraries`), whether or not that call proves anything.
    FunctionVerifies(String),
    /// The decoding call around the report capture reads a token that its object keeps in a field,
    /// and that class, or one of the file that extends it or that it extends, verifies the same
    /// field with this library.
    ObjectVerifies(String),
    /// The captured text takes the place of a secret that nobody has set. The finding names the
    /// setting, and is held at Plausible where the code keeps the text away from production.
    /// Stands at the top level of `where`.
    PublishedFallback(Box<PublishedFallbackPredSpec>),
    /// The captured value serves only as the nonce of a signed request.
    RequestNonce(RequestNoncePredSpec),
    /// A requirement: the captured value has a use other than to be recognised again. A work
    /// bound keeps the match.
    OtherUse(OtherUsePredSpec),
    /// A context: the connections that the report opens without a certificate check serve only to
    /// read the certificate of the other side, for all the function around it shows.
    CertificateRead(CertificateReadPredSpec),
    /// A context: the options that the report is an entry of name the computer the code runs on as
    /// the host to connect to.
    LocalTarget(LocalTargetPredSpec),
    /// Some call in the smallest function around the report (in the whole unit outside
    /// functions) resolves to an API path matching `is` and passes every test of `args`.
    FunctionCalls(FunctionCallsPredSpec),
    /// The definition the report configures (the decorated one, or one that the report's
    /// arguments name) uses a variable or attribute that resolves to an API path matching one
    /// of these patterns. Python only.
    DefinitionUses(OneOrMany<String>),
    /// With `true`: the file holds a definition that the report configures. Python only.
    DefinitionInFile(bool),
    /// Something the code asks before it runs the report, inside its function, and that came
    /// out true there passes a value test.
    GuardedBy(ValueSpec),
    Any(Vec<PredSpec>),
    All(Vec<PredSpec>),
    Not(Box<PredSpec>),
}

impl<'de> Deserialize<'de> for PredSpec {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        use serde_yaml_ng::{Value, from_value};

        let map = BTreeMap::<String, Value>::deserialize(d)?;
        if map.len() != 1 {
            return Err(D::Error::custom(
                "a predicate is a map with exactly one key (its kind)",
            ));
        }
        let Some((kind, value)) = map.into_iter().next() else {
            return Err(D::Error::custom("empty predicate"));
        };
        fn conv<T: serde::de::DeserializeOwned, E: Error>(kind: &str, v: Value) -> Result<T, E> {
            from_value(v).map_err(|e| E::custom(format!("in `{kind}`: {e}")))
        }
        Ok(match kind.as_str() {
            "path" => PredSpec::Path(conv(&kind, value)?),
            "arg" => PredSpec::Arg(conv(&kind, value)?),
            "value" => PredSpec::Value(conv(&kind, value)?),
            "name" => PredSpec::Name(conv(&kind, value)?),
            "context" => PredSpec::Context(conv(&kind, value)?),
            "within" => PredSpec::Within(conv(&kind, value)?),
            "scope" => PredSpec::Scope(conv(&kind, value)?),
            "file_imports" => PredSpec::FileImports(conv(&kind, value)?),
            "file_calls" => PredSpec::FileCalls(conv(&kind, value)?),
            "file_text" => PredSpec::FileText(conv(&kind, value)?),
            "secret" => PredSpec::Secret(conv(&kind, value)?),
            "redos" => PredSpec::Redos(conv(&kind, value)?),
            "truncated" => PredSpec::Truncated(conv(&kind, value)?),
            "hashed" => PredSpec::Hashed(conv(&kind, value)?),
            "enum_entry" => PredSpec::EnumEntry(conv(&kind, value)?),
            "labels_name" => PredSpec::LabelsName(conv(&kind, value)?),
            "stays_a_name" => PredSpec::StaysAName(conv(&kind, value)?),
            "labels_class" => PredSpec::LabelsClass(conv(&kind, value)?),
            "picks_a_kind" => PredSpec::PicksAKind(conv(&kind, value)?),
            "table" => PredSpec::Table(conv(&kind, value)?),
            "unspaced" => PredSpec::Unspaced(conv(&kind, value)?),
            "only_reads" => PredSpec::OnlyReads(conv(&kind, value)?),
            "security_use" => PredSpec::SecurityUse(conv(&kind, value)?),
            "comes_to" => PredSpec::ComesTo(conv(&kind, value)?),
            "switched" => PredSpec::Switched(conv(&kind, value)?),
            "token_use" => PredSpec::TokenUse(conv(&kind, value)?),
            "token_from" => PredSpec::TokenFrom(conv(&kind, value)?),
            "file_verifies" => PredSpec::FileVerifies(conv(&kind, value)?),
            "function_verifies" => PredSpec::FunctionVerifies(conv(&kind, value)?),
            "object_verifies" => PredSpec::ObjectVerifies(conv(&kind, value)?),
            "published_fallback" => PredSpec::PublishedFallback(conv(&kind, value)?),
            "request_nonce" => PredSpec::RequestNonce(conv(&kind, value)?),
            "other_use" => PredSpec::OtherUse(conv(&kind, value)?),
            "certificate_read" => PredSpec::CertificateRead(conv(&kind, value)?),
            "local_target" => PredSpec::LocalTarget(conv(&kind, value)?),
            "function_calls" => PredSpec::FunctionCalls(conv(&kind, value)?),
            "definition_uses" => PredSpec::DefinitionUses(conv(&kind, value)?),
            "definition_in_file" => PredSpec::DefinitionInFile(conv(&kind, value)?),
            "guarded_by" => PredSpec::GuardedBy(conv(&kind, value)?),
            "any" => PredSpec::Any(conv(&kind, value)?),
            "all" => PredSpec::All(conv(&kind, value)?),
            "not" => PredSpec::Not(Box::new(conv(&kind, value)?)),
            other => return Err(D::Error::custom(format!("unknown predicate `{other}`"))),
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PathPredSpec {
    #[serde(default)]
    pub capture: Option<String>,
    pub is: OneOrMany<String>,
    /// Only paths whose root comes from an import, `require` or alias count (a local function
    /// or global with the same name does not).
    #[serde(default)]
    pub imported: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ArgPredSpec {
    /// The call (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    /// Keyword or options-field name; dots descend into dict or object literals
    /// (`options.verify_signature`, `cookie.secure`). With `pos`, a field of the dict or
    /// object literal at that position.
    #[serde(default)]
    pub name: Option<String>,
    /// Positional argument index.
    #[serde(default)]
    pub pos: Option<u32>,
    /// True: the argument is provably absent (no `**kwargs` or spread could supply it).
    #[serde(default)]
    pub absent: bool,
    #[serde(default)]
    pub value: Option<ValueSpec>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LabelsNamePredSpec {
    /// The string literal (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    /// The capture of the name it is bound to.
    pub name: String,
    /// The last names of functions that compare their arguments, normalised to `snake_case`.
    pub compares: String,
}

/// A string literal that a plain variable holds which nothing in the file compares or hands on, or
/// an entry of a dictionary whose values are all written in the same way.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StaysANamePredSpec {
    /// The string literal (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    /// The capture of the name it is bound to, or of the key of its entry.
    pub name: String,
    /// Regular expression on the value, and on the other values of its dictionary.
    pub form: String,
    /// Regular expression on the last names (normalised) of functions that compare.
    pub compares: String,
    /// Regular expression on the last names (normalised) of functions that take such a name. Any
    /// other function may take the value as a secret.
    #[serde(default)]
    pub takes: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LabelsClassPredSpec {
    /// The string literal (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    /// The capture of the key of its entry.
    pub key: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TablePredSpec {
    /// The string literal (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    pub holds: OneOrMany<TableKind>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UnspacedPredSpec {
    /// The string literal (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    pub reads_as: OneOrMany<Unspaced>,
}

/// A call of the function around the report.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FunctionCallsPredSpec {
    pub is: OneOrMany<String>,
    /// Tests on the call's arguments; they take no `capture`.
    #[serde(default)]
    pub args: Vec<ArgPredSpec>,
}

/// A literal in a rule file.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(untagged)]
pub(crate) enum LiteralSpec {
    Bool(bool),
    Int(i64),
    Str(String),
}

/// Tests on a value; every test given must hold.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ValueSpec {
    /// The node to test (only for the `value` predicate; `arg` tests the argument).
    #[serde(default)]
    pub capture: Option<String>,
    /// A literal equal to this constant (`False`/`false`, `!1`, `0`, `"0"`).
    #[serde(default)]
    pub equals: Option<LiteralSpec>,
    /// `None`, `null` or `undefined`.
    #[serde(default)]
    pub none: bool,
    /// A plain string literal (no interpolation) whose decoded value matches.
    #[serde(default)]
    pub string: Option<String>,
    /// The raw source text (capped) matches.
    #[serde(default)]
    pub text: Option<String>,
    /// A list/tuple/array literal with a string element that matches, or a single string that
    /// matches.
    #[serde(default)]
    pub list_has: Option<String>,
    /// A list/tuple/array literal none of whose string elements match.
    #[serde(default)]
    pub list_lacks: Option<String>,
    /// The expression resolves to an API path matching one of these patterns.
    #[serde(default)]
    pub path: Option<OneOrMany<String>>,
    /// The node kind is one of these grammar kinds.
    #[serde(default)]
    pub kind: Option<OneOrMany<String>>,
    /// A function or arrow function whose body does nothing (`() => {}`, `() => undefined`).
    #[serde(default)]
    pub empty_function: bool,
    /// A plain string literal made of words separated by single spaces (a word list such as a
    /// wallet recovery phrase).
    #[serde(default)]
    pub words: Option<WordsSpec>,
}

/// A string literal that is a list of words.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WordsSpec {
    /// Every word matches this regex.
    pub word: String,
    /// The allowed numbers of words.
    pub counts: Vec<usize>,
    /// `[d, n]`: at least `d` of every `n` words are distinct (rounded up for other lengths), so
    /// a list that repeats one word is not taken for a generated one.
    #[serde(default)]
    pub distinct: Option<[usize; 2]>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NameSpec {
    #[serde(default)]
    pub capture: Option<String>,
    #[serde(default)]
    pub matches: Option<String>,
    /// Name parts this regex matches are read first: they qualify the name, and `not_matches`
    /// tests only the rest of it (`card_number` qualifies although `number` alone only
    /// counts; `card_number_length` does not).
    #[serde(default)]
    pub matches_first: Option<String>,
    #[serde(default)]
    pub not_matches: Option<String>,
}

/// A `context` test: a name test over the names a value is bound to.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContextSpec {
    #[serde(default)]
    pub capture: Option<String>,
    #[serde(default)]
    pub matches: Option<String>,
    #[serde(default)]
    pub matches_first: Option<String>,
    #[serde(default)]
    pub not_matches: Option<String>,
    /// When the value is returned from a function and no name around it matches either
    /// regex, read the names the function's results are bound to at its plain calls in the
    /// same unit (`const password = makeCode()`), one call level deep.
    #[serde(default)]
    pub call_sites: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ScopeKindSpec {
    #[default]
    Any,
    Function,
    Class,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScopePredSpec {
    #[serde(default)]
    pub kind: ScopeKindSpec,
    #[serde(default)]
    pub matches: Option<String>,
    #[serde(default)]
    pub not_matches: Option<String>,
    /// True: not inside any function or class. False: inside one.
    #[serde(default)]
    pub module_level: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SecretPredSpec {
    /// The string literal holding the secret (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    /// The capture holding the name the value is assigned to; a value equal to its own name
    /// (`API_KEY = "API_KEY"`) is not a secret.
    #[serde(default)]
    pub name: Option<String>,
    /// Apply the shared placeholder filters (default true).
    #[serde(default = "yes")]
    pub placeholders: bool,
    /// Apply the shared filters for name-based secrets (length, variety, references).
    #[serde(default)]
    pub generic: bool,
    /// A capture present only when the value is compared with the name (`password ===
    /// "..."`). Code comparing a submitted credential with a literal accepts that literal as the
    /// credential whatever its shape, so a compared value skips the generic filters. The
    /// placeholders still apply: a comparison with a placeholder, reference or template
    /// (`"${API_KEY}"`) rejects an unconfigured value. So do the mode words: a comparison with
    /// `"true"` or `"no-auth"` tests a switch.
    #[serde(default)]
    pub compared: Option<String>,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CapturePredSpec {
    #[serde(default)]
    pub capture: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TruncatedPredSpec {
    #[serde(default)]
    pub capture: Option<String>,
    /// Method names that cut a string or sequence short (JavaScript `slice`, `substring`).
    #[serde(default)]
    pub methods: Vec<String>,
    /// API-path patterns of calls and constructors that pass the value of their argument on,
    /// converted (`Array.from`, `Uint8Array`, `binascii.hexlify`).
    #[serde(default)]
    pub conversions: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OnlyReadsPredSpec {
    /// The value (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    /// Field names whose reads are allowed (`iat`, `exp`).
    pub fields: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HashedPredSpec {
    /// The hashing call (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    /// Methods of the hash object that add input to it or return it for more input (`update`,
    /// `copy`).
    #[serde(default)]
    pub updates: Vec<String>,
    /// Methods of the hash object that take the digest (`digest`, `hexdigest`). A call of any
    /// other method may feed the hash object, so the predicate does not hold then.
    #[serde(default)]
    pub digests: Vec<String>,
    /// True: every hashed input is a constant.
    #[serde(default)]
    pub constant: bool,
    /// Every hashed input is a constant or one name whose normalised name matches this regex,
    /// and at least one is such a name.
    #[serde(default)]
    pub matches: Option<String>,
    /// Constant strings that read as labels. A hashed constant string must be one of these, or
    /// be rejected by the shared generic secret-value filters (too short, a sentence, a setting
    /// name, a path), so a passphrase hashed into a key never counts as harmless.
    #[serde(default)]
    pub labels: Option<TextTestSpec>,
}

/// What counts as a security use of a digest; every field is a regex (`@name` allowed).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SecurityUsePredSpec {
    /// The hashing call (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    /// Normalised names of hashed inputs that read as credentials.
    pub inputs: String,
    /// Normalised names of destinations (locals, attributes, keys, keyword arguments, called
    /// or returning functions) that read as security values.
    pub destinations: String,
    /// API paths, or callee text, of constant-time comparisons.
    pub compares: String,
    /// API paths, or callee text, of cipher, HMAC, token-signing and key-derivation calls the
    /// digest can be a key of.
    pub keys: String,
    /// API-path patterns of calls and constructors that pass the digest on, converted
    /// (`Buffer.from`, `Uint8Array`, `binascii.hexlify`). The result of any other call that
    /// takes the digest is a value computed from it: followed for evidence, but it does not
    /// keep the match when it leaves for code the check cannot see.
    #[serde(default)]
    pub conversions: Vec<String>,
    /// Methods whose result holds what the function written as their argument returns
    /// (`names.map((n) => digestOf(n))`).
    #[serde(default)]
    pub maps: Vec<String>,
    /// API paths, or callee text, of calls that join their arguments to a path
    /// (`os.path.join`). A digest that only stands in a path or an address protects nothing,
    /// whatever was hashed.
    #[serde(default)]
    pub joins: Option<String>,
    /// Those of the `inputs` names that are the application's own secret (`SECRET_KEY`): one
    /// says nothing where every use of the digest is a key of a counter or a cache.
    #[serde(default)]
    pub own_secrets: Option<String>,
    /// Normalised names of counters and caches (`RateLimiter`, `cache`), read from every part of
    /// a callee (`cache.get`) or container.
    #[serde(default)]
    pub counters: Option<String>,
}

/// What the value of an option comes to (`comes_to`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComesToPredSpec {
    /// The value (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    /// The literals that turn the option off.
    pub equals: OneOrMany<LiteralSpec>,
    /// Names that speak of the option, as in `switched`.
    pub names: NameSpec,
    /// What the option is called in the message (`certificate check`).
    pub option: String,
    /// The option takes nothing but true and false, so whatever setting is passed on to it
    /// switches it.
    #[serde(default)]
    pub yes_or_no: bool,
}

/// When a setting switches a match on (`switched`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SwitchedPredSpec {
    /// The match (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    /// Names that speak of the option (`allow_self_signed`, `verify_ssl`): whoever sets a
    /// setting of such a name chooses.
    pub names: NameSpec,
    /// Normalised names of the option itself, as the match writes it (`verify`).
    #[serde(default)]
    pub options: Option<String>,
    /// Literals that keep the option on.
    #[serde(default)]
    pub secure: Vec<LiteralSpec>,
    /// API paths whose use keeps it on (`ssl.create_default_context`).
    #[serde(default)]
    pub secure_paths: Vec<String>,
    /// The option is on when the code says nothing about it. False: the branch taken by default
    /// must turn it on.
    #[serde(default = "yes")]
    pub on_by_default: bool,
}

/// API paths of the objects that hold what the settings modules say, by language.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SettingsModulesSpec {
    pub python: Vec<String>,
    pub javascript: Vec<String>,
}

/// How code reads its configuration, and the words that say which environment it runs in.
/// Regexes run over normalised names, except `development_values`, `local_hosts` and
/// `production_values`, which run over string values.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConfigurationSpec {
    /// The objects that hold environment variables, as source text or API path.
    pub environment: Vec<String>,
    /// Objects of frameworks, by API path, that hold what the settings modules say.
    pub settings_modules: SettingsModulesSpec,
    /// JavaScript packages that read the settings from files of the application, and the ends of
    /// the paths of these files.
    pub settings_files: BTreeMap<String, Vec<String>>,
    /// Members of a framework's application that hold it too, as `object_member`.
    pub settings_members: String,
    /// The lists that hold command-line arguments, as source text.
    pub arguments: Vec<String>,
    /// Names of objects whose fields are settings.
    pub objects: String,
    /// Names of the classes whose subclasses take their fields from the environment.
    pub settings_bases: String,
    /// Arguments that give a field of such a class the name of its variable.
    pub other_names: String,
    /// Paths of the files that give a program its environment variables.
    pub environment_files: String,
    /// Names of objects that hold the command line when the code shows it, and of the functions
    /// and objects that parse one.
    pub argument_objects: String,
    pub argument_parsers: String,
    /// Functions that take a setting's name and return its value.
    pub readers: String,
    /// The readers that return nothing for a setting nobody set; the others fail.
    pub optional_readers: String,
    /// Methods of a settings object that take a setting's name.
    pub getters: String,
    /// Methods that store a value under a setting's name.
    pub setters: String,
    /// Calls that declare a command-line option.
    pub declarations: String,
    /// Arguments of such a declaration that say what the option is when it is not given.
    pub flags: Vec<FlagSpec>,
    /// Calls that carry the default of the parameter or field they are given to.
    pub defaults: String,
    /// Functions that read a boolean out of a string.
    pub parsers: String,
    /// Functions that read an attribute by its name.
    pub attribute_readers: String,
    /// Functions and methods that ask whether a setting is there at all.
    pub presence: String,
    /// Names of request data, which is never a setting.
    pub requests: String,
    /// Names of request data unless the code shows that it comes from somewhere else.
    pub request_parts: String,
    /// Decorators whose function takes its parameters from a request.
    pub handlers: String,
    /// Directives that let the clients of an application call the functions below them.
    pub remote_directives: Vec<String>,
    /// The first parameter of a function that answers a query, before what the client asks with,
    /// and the one that Python has before it.
    pub query_parents: String,
    pub query_context: String,
    /// Functions, as written, that call the function they are handed with every message.
    pub listeners: Vec<String>,
    /// Functions that call the one they are handed with elements or a promised result.
    pub iterations: String,
    /// HTTP clients, as `function` or `object_method`, and the methods that give a body.
    pub clients: String,
    pub bodies: String,
    /// Names of objects that tell what the other side showed or what went wrong, and of the
    /// states read from them that nobody chose.
    pub facts: String,
    pub states: String,
    pub conversions: ConversionsSpec,
    /// Names of settings that say which environment, host or scheme the code runs with.
    pub environment_names: String,
    /// String values of a development or test environment.
    pub development_values: String,
    /// Names of the setting that says how a connection is secured.
    pub connection_modes: String,
    /// Names of settings that say how a connection is protected, and the words for a mode in
    /// which nobody checks who is at the other end.
    pub protections: String,
    pub unchecked_modes: String,
    /// Names and addresses of the computer the code runs on, as a host.
    pub local_hosts: String,
    /// String values of a production environment.
    pub production_values: String,
    /// Names of flags that are on in development only.
    pub development_flags: String,
    /// Names of flags that are on in production only.
    pub production_flags: String,
    /// Names under which a method, or a call with an argument, asks for one of these flags.
    pub flag_questions: String,
    /// Decorators that make a method a property.
    pub properties: String,
    /// Names of the files, classes and keys that hold the settings of a development or test
    /// environment only.
    pub development_places: String,
    /// Names of those that hold the settings of a production environment.
    pub production_places: String,
}

/// How the settings of a developer's own computer show. Regexes run over normalised names
/// unless said otherwise.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DevelopmentSettingsSpec {
    /// Names of settings modules for development.
    pub modules: String,
    /// Names of the folder of a project that is there to develop the code around it.
    pub projects: String,
    /// Names of the folder of a project that a package has for its tests.
    pub test_projects: String,
    /// Files with the settings of a test runner and of nothing else.
    pub test_runners: Vec<String>,
    /// Files that a test runner shares with other tools, each with a regex over the names, as
    /// written, of the sections that are for the runner.
    pub test_sections: BTreeMap<String, String>,
    /// Files that say that a package is made for other projects, each with a regex over its text.
    pub package_files: BTreeMap<String, String>,
    /// Names, as written, of files that start services on one computer.
    pub compose_files: String,
    /// Commands of the project's command line that start nothing.
    pub checking_commands: String,
    /// Settings, as written, that list the only host names the application answers.
    pub served_hosts: Vec<String>,
    /// Host names, as written, of a machine for itself.
    pub local_hosts: String,
    /// Names of the settings and arguments that say which machine to connect to.
    pub host_names: String,
    /// Code, as written, that may change the settings of a module after they were assigned.
    pub rewriters: String,
    /// Modules a server loads the application from.
    pub server_modules: Vec<String>,
    /// Files with the command line of a project, which no server loads.
    pub command_lines: Vec<String>,
    /// The variables from which a framework reads the name of its settings module.
    pub settings_variables: Vec<String>,
    /// Names of functions, tables and settings that choose the settings of an environment by its
    /// name.
    pub choosers: String,
    /// Names of files that somebody copies and fills in before the application starts.
    pub templates: String,
    /// Functions, by their last name, that read something and take what they give when it is not
    /// there as another argument.
    pub readers: Vec<String>,
    /// Code, as written, with which a program runs itself with the settings of the tests.
    pub test_runs: String,
    /// Code, as written, with which a program gets a client for other machines.
    pub remote_clients: String,
}

/// See [`crate::TestData`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TestDataSpec {
    /// API paths of the base classes of test cases.
    pub cases: BTreeSet<String>,
    /// Globs of the files in which test runners look for test cases.
    pub case_files: Vec<String>,
    /// Globs or `@set` references of settings modules that are for tests by their name.
    pub settings: Vec<String>,
    /// Hosts, as written in a URL, that no machine has or that stand for the own one
    /// (`example.com`, `0.0.0.0`).
    pub invented_hosts: String,
    /// API paths of the base classes of factories.
    pub factories: BTreeSet<String>,
    /// The methods of a factory that take the values of a record.
    pub factory_methods: BTreeSet<String>,
    /// The rules that know a secret by its name alone.
    pub by_name: BTreeSet<String>,
}

/// How programs show that fill a database with data to develop and test with. The regexes over
/// names run over normalised ones.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SeedProgramsSpec {
    /// The keys, from the outside in, under which a `package.json` holds the command.
    pub manifest_entry: Vec<String>,
    /// Paths, as written, of other files that hold it.
    pub configurations: String,
    /// The entry in those files, as written; group 1 holds the command.
    pub configuration_entry: String,
    /// Commands, as written, that run whatever program is declared.
    pub commands: String,
    /// Commands, as written, that only a database for development gets.
    pub development_commands: String,
    /// Programs, as written, that run a script of a `package.json` by its name.
    pub runners: String,
    /// Options, as written, that name a group of packages and no script.
    pub package_groups: String,
    /// Paths, as written, of files in which a build runner lists tasks.
    pub task_files: String,
    /// The key of the tasks that run before another.
    pub task_needs: String,
    /// Programs, as written, that run a file.
    pub interpreters: String,
    /// Names of the files and folders of such programs, and of scripts that run one.
    pub names: String,
    /// Names of scripts for development or tests.
    pub development: String,
    /// Names of scripts for tests.
    pub tests: String,
    /// Names of folders for development or tests.
    pub development_folders: String,
    /// Names of files for development or tests.
    pub development_files: String,
    /// Parts of paths, as written, that are places of an operating system.
    pub system_places: String,
    /// Paths, as written, of files in which whoever works on the code finds the commands for it.
    pub working_files: String,
    /// Names of scripts that install, build or start the application.
    pub production: String,
    /// Names of scripts that change the schema of the database.
    pub migrations: String,
}

/// An argument of a declaration that makes the option a flag.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FlagSpec {
    pub argument: String,
    pub value: LiteralSpec,
    /// What the option is when the command line does not give it.
    pub absent: bool,
}

/// Names of the conversions a setting may pass through: functions by callee text, methods
/// without arguments by name.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConversionsSpec {
    pub truth: Vec<String>,
    pub number: Vec<String>,
    pub text: Vec<String>,
    pub json: Vec<String>,
    pub lower: Vec<String>,
    pub upper: Vec<String>,
    pub trim: Vec<String>,
    /// The method that tests whether a list holds a value.
    pub contains: Vec<String>,
    /// The method that tests how a text begins.
    pub begins: Vec<String>,
    /// Functions that make one object of those they are given, a later one before an earlier.
    pub merge: Vec<String>,
}

/// A text that takes the place of a secret nobody has set (`published_fallback`). Names are
/// regexes over normalised names unless said otherwise.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublishedFallbackPredSpec {
    /// The text, or the name of the constant that holds it (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    /// Names that hold a secret.
    pub names: NameSpec,
    /// Names, as written, of settings that a build puts into the pages everybody loads.
    pub public: String,
    /// Names of the keys an application signs or encrypts its own values with.
    pub own_keys: NameSpec,
    /// Names of the variables and entries that such a key is given to.
    pub key_holders: String,
    /// Names, as written, under which a framework takes such a key.
    pub key_targets: String,
    /// Names of what opens the application itself.
    pub own_access: NameSpec,
    /// Names of what another party hands out.
    pub issued: String,
    /// Names that a key may have, and something that is no key of the application too.
    #[serde(default)]
    pub unclear_keys: Vec<UnclearKeySpec>,
    /// Entries and variables that hold what a key or a cookie is called.
    pub key_labels: String,
    /// Entries beside a password that say it opens another service.
    pub connection: String,
    /// Entries beside a password that hold the address of some service, which may be the
    /// application itself.
    pub address: String,
    /// The calls that take a key, by the position of the key among their arguments.
    pub key_calls: Vec<KeyCallsSpec>,
    /// Names of the argument that is the key, or of the entry that is it where an object stands
    /// in its place.
    pub key_arguments: String,
    /// A regex over the API paths of the calls that take a key in an object with their options.
    pub key_option_calls: String,
    /// Names of the entries of that object that hold the key.
    pub key_options: String,
    /// Regexes over the API paths of the calls that compare in constant time, make an account or
    /// hash its password.
    pub access_calls: Vec<String>,
    /// The same for the calls that write a message.
    pub log_calls: String,
    /// Names, as written, of the functions and methods that hand a text on in another form.
    pub conversions: String,
    /// API paths of the functions that take a setting's name and its default.
    #[serde(default)]
    pub readers: Vec<String>,
    /// API paths of the base classes whose fields are read from the environment, and of the calls
    /// that give such a field its default.
    #[serde(default)]
    pub settings_classes: Vec<String>,
    #[serde(default)]
    pub field_calls: Vec<String>,
    /// API paths of the calls that check the environment against a schema they are given.
    #[serde(default)]
    pub schema_calls: Vec<String>,
    /// Functions, as written, that end the program.
    pub exits: Vec<String>,
    /// API paths of the decorators that make a method check the fields of its class whenever an
    /// object of it is made.
    #[serde(default)]
    pub validators: Vec<String>,
    /// Functions that throw an error unless what they are given is as they say.
    #[serde(default)]
    pub assertions: AssertionsSpec,
    /// Methods, as written, that give a schema a check of its own.
    #[serde(default)]
    pub schema_checks: SchemaChecksSpec,
    /// Settings, as written, that have exactly this value in production.
    #[serde(default)]
    pub in_production: BTreeMap<String, String>,
    /// Names of settings, files and entries that speak of development only beside others that
    /// name an environment, or in a place for settings (`local`).
    pub unclear_places: String,
    /// Texts, as written, that everybody may know (a public key).
    pub public_texts: String,
    /// Words, over the text as written, that people write into a value.
    pub words: String,
    /// Forms of values, over the text as written, that generators write.
    pub generated: String,
}

/// Calls that take a key as one of their arguments.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyCallsSpec {
    /// A regex over their API paths.
    pub calls: String,
    /// The position of the key among the arguments, from 0.
    pub at: usize,
}

/// A name that a key of the application may have, and something else too.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UnclearKeySpec {
    /// The names.
    pub names: String,
    /// What a file holds, over its text, in which such a name is that of a key.
    #[serde(default)]
    pub shown_by: Option<String>,
    /// What a file holds, over its text, without which nothing speaks against the key.
    #[serde(default)]
    pub doubted_by: Option<String>,
}

/// API paths of functions that throw an error.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AssertionsSpec {
    /// Unless their first argument is true.
    #[serde(default)]
    pub holds: Vec<String>,
    /// Unless their first two arguments are equal.
    #[serde(default)]
    pub equal: Vec<String>,
    /// When they are equal.
    #[serde(default)]
    pub different: Vec<String>,
}

/// The methods of a schema that take a function which checks what was read.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SchemaChecksSpec {
    /// The function says whether the value is right.
    #[serde(default)]
    pub answers: Vec<String>,
    /// The function reports what is wrong, with a call of one of `issues`.
    #[serde(default)]
    pub reports: Vec<String>,
    #[serde(default)]
    pub issues: Vec<String>,
}

/// The entries of a signed request (`request_nonce`), as regexes over normalised names.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RequestNoncePredSpec {
    /// The value (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    /// The entry the value stands under.
    pub nonce: String,
    /// An entry for the time of the request, next to it.
    pub time: String,
    /// An entry for the signature, or for the key or account that signs.
    pub signer: String,
    /// What a sign-in request holds and a signed one does not.
    pub sign_in: String,
    /// Functions that sign or hash what they are given.
    pub signing: String,
    /// Functions that turn a number into text or the other way round.
    pub conversions: String,
    /// Names of secrets: a signed or hashed result so named is one, not a signature.
    pub secret: String,
}

/// The options that say where a call connects to (`local_target`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LocalTargetPredSpec {
    /// API paths of the calls that connect where their options say.
    pub calls: Vec<String>,
    /// Regex over hosts: the computer the code runs on.
    pub hosts: String,
    /// Regex over the normalised names of options that hold the host.
    pub fields: String,
    /// The same for options that can lead the connection elsewhere.
    pub elsewhere: String,
}

/// The calls and members of a TLS library (`certificate_read`). Regexes run over normalised names.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CertificateReadPredSpec {
    /// API paths of calls that make a context.
    #[serde(default)]
    pub contexts: Vec<String>,
    /// Methods of a context that open a connection.
    #[serde(default)]
    pub opens: Option<String>,
    /// Methods of a context that prepare it and send nothing.
    #[serde(default)]
    pub prepares: Option<String>,
    /// API paths of calls that open a connection with the options they are given.
    pub connects: Vec<String>,
    /// Options that take what arrives over the connection.
    #[serde(default)]
    pub receives: Option<String>,
    /// Methods of a connection that give the certificate of the other side.
    pub reads: String,
    /// Members that tell something about the connection itself.
    pub facts: String,
    /// Methods that wait for the connection or set it up.
    pub settles: String,
    /// Of these, the ones that call the function after their first argument.
    #[serde(default)]
    pub calls: Option<String>,
    /// Methods that close it.
    pub closes: String,
    /// Of these, the ones that send what they are given.
    #[serde(default)]
    pub sends: Option<String>,
    /// Methods that hand an event of the connection to a function.
    #[serde(default)]
    pub listeners: Option<String>,
    /// Events that bring no data.
    #[serde(default)]
    pub events: Option<String>,
    /// Of these, the ones after which nothing can be sent.
    #[serde(default)]
    pub endings: Option<String>,
    /// Options, arguments and fields that say which certificate to trust.
    pub trusts: String,
    /// Functions that take one to trust.
    pub stores: String,
}

/// What a value may pass through and be kept in while it only recognises itself (`other_use`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OtherUsePredSpec {
    /// The value (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    /// Functions that turn a number into text or the other way round, a regex over normalised
    /// names.
    pub conversions: String,
    /// API paths of functions that make an object to keep one value in (`react.useRef`).
    pub holders: Vec<String>,
}

/// What the code shows about the token of a decoding call (`token_use`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenUsePredSpec {
    /// The decoding call, or an entry of its options (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    /// A key of `tokens.libraries`.
    pub library: String,
    pub is: TokenUseSpec,
}

/// The answers of `token_use`.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TokenUseSpec {
    /// The same token is verified before its claims are used.
    VerifiedFirst,
    /// The function verifies tokens, and uses these claims before it has verified this one.
    UsedFirst,
    /// Only fields that select the key are read, and no verification of this token is seen.
    SelectsKey,
    /// Anything else.
    Undecided,
}

/// Where the token of a decoding call comes from (`token_from`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenFromPredSpec {
    /// The decoding call, or an entry of its options (default: the report capture).
    #[serde(default)]
    pub capture: Option<String>,
    /// A key of `tokens.libraries`.
    pub library: String,
    pub is: TokenOriginSpec,
}

/// The places `token_from` knows.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TokenOriginSpec {
    /// The answer to a request that the function sends to an OAuth or OpenID Connect endpoint.
    Endpoint,
    /// The arguments of an OAuth sign-in callback.
    SignIn,
    /// The session of the application.
    Session,
    /// A call of the file that signs one, whichever way the code took.
    Own,
    /// A parameter, and nothing in the scan shows that it is filled from outside.
    Parameter,
}

/// How tokens are decoded, verified and received. Regexes run over normalised names unless said
/// otherwise.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokensSpec {
    pub libraries: BTreeMap<String, TokenLibrarySpec>,
    /// Names of functions that take the outcome of a check, and names of its options.
    pub callbacks: String,
    pub options: String,
    /// Functions that only write a message.
    pub reports: String,
    /// Objects whose functions only write messages, and functions that do so by themselves.
    pub loggers: String,
    /// Functions that act on what they are given.
    pub effects: String,
    /// Functions that test what they are given; read after `effects`.
    pub tests: String,
    /// Those of them that ask whether it is a value the application knows.
    pub known: String,
    /// Functions that fail when what they are given is not as it should be.
    pub asserts: String,
    /// Functions that only look something up; read after `tests`.
    pub lookups: String,
    /// Functions that only convert what they are given; read after `lookups`.
    pub conversions: String,
    /// Names of keys, and of what holds them.
    pub key_names: String,
    pub addresses: TokenAddressesSpec,
    /// Functions that answer with an error.
    pub refusals: String,
    /// Functions that take an HTTP status, and entries and fields that hold one.
    pub statuses: String,
    pub origins: TokenOriginsSpec,
}

/// How an address that begins with a value of a token is told.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenAddressesSpec {
    /// Functions that build an address from what they are given, or open one.
    pub functions: String,
    /// Objects whose methods send a request to their first argument, and the names it can be
    /// passed by.
    pub clients: String,
    pub parameters: String,
    /// The source text around a value that an address begins with: before it, and after it.
    pub before: String,
    pub after: String,
    /// Functions that fill values into a text, and a text (raw) that is an address when the value
    /// is filled in first; its first group is the name of that value in the text.
    pub fillers: String,
    pub template: String,
    /// Functions that join the parts of a text.
    pub joiners: String,
}

/// One library's calls.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenLibrarySpec {
    /// Calls that decode a token; the rules decide which of them skip the signature check.
    pub decoded_by: OneOrMany<TokenCallSpec>,
    /// Calls that verify one and fail when it is not valid.
    pub verified_by: OneOrMany<TokenCallSpec>,
    /// Calls that sign one.
    #[serde(default)]
    pub signed_by: OneOrMany<String>,
    /// Fields of the decoded token read to choose the key or the checks.
    pub selecting: Vec<String>,
    /// Fields below those that bring the key along, or its address.
    #[serde(default)]
    pub keys: Vec<String>,
    /// Those of `selecting` that a verification may not take from the token, each with the
    /// argument that tells it which values to accept.
    #[serde(default)]
    pub fixed: BTreeMap<String, PlaceSpec>,
    /// Those of `selecting` that name who issued the token and for whom, each with the option
    /// by which a verification is told the value to expect.
    #[serde(default)]
    pub parties: BTreeMap<String, String>,
    /// Fields of the decoded token that hold its claims.
    #[serde(default)]
    pub claims: Vec<String>,
}

/// A call that takes a token.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenCallSpec {
    pub calls: OneOrMany<String>,
    pub token: PlaceSpec,
    /// What else the call must satisfy.
    #[serde(default, rename = "where")]
    pub where_: Vec<PredSpec>,
    /// It returns a promise and fails only where that is awaited.
    #[serde(default)]
    pub awaited: bool,
    /// It reports to a function when one is given after the key, and throws otherwise.
    #[serde(default)]
    pub callback: bool,
}

/// Where an argument stands: at a position, or under one of these keyword names.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlaceSpec {
    #[serde(default)]
    pub pos: Option<u32>,
    #[serde(default)]
    pub name: OneOrMany<String>,
}

/// The names that tell where a token comes from.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenOriginsSpec {
    /// Fields and variables that hold a token.
    pub tokens: String,
    /// Functions that send an HTTP request.
    pub requests: String,
    /// The address of an endpoint that issues tokens or answers with claims, by the names in it.
    pub addresses: String,
    /// The same by its path, over the raw string.
    pub paths: String,
    /// Functions that read the answer of such an endpoint, and the parameter that holds it.
    pub readers: String,
    pub responses: String,
    /// Methods and fields that give the body of a response.
    pub bodies: String,
    /// Functions that parse a body.
    pub parsers: String,
    /// Methods and functions that trim or convert text.
    pub conversions: String,
    /// Functions that send a request, whatever they belong to.
    pub senders: String,
    /// Functions that trade a code or a refresh token for tokens, and those whose names leave
    /// open whether they do.
    pub exchanges: String,
    pub fetchers: String,
    /// Methods that do so on one of `clients`.
    pub client_exchanges: String,
    pub clients: String,
    /// What an exchange is given, which a request may bring, and what that brings along to be
    /// checked.
    pub exchange_parameters: String,
    pub exchange_checks: String,
    /// Methods of libraries that are given the request or its parameters, and what they do not
    /// read from it.
    pub request_readers: String,
    pub credentials: String,
    /// Parameters that a sign-in callback has, all of them, and its last one.
    pub callback: Vec<String>,
    pub callback_ends: String,
    /// The session, the objects that frameworks keep it on, those that have it as a dictionary
    /// in Python with their annotations there, functions that give an object that has it, and
    /// functions that give the session, by all the names in the callee.
    pub sessions: String,
    pub session_holders: String,
    pub session_mappings: String,
    pub request_types: String,
    pub holder_functions: String,
    pub session_functions: String,
    /// A request, the parts of one that its sender chooses, and names that are such a part when
    /// they are read from a request.
    pub outside: String,
    pub outside_parts: String,
    pub request_parts: String,
    /// What the application keeps on a request, and the address it was sent to.
    pub application_parts: String,
    /// Words in the names of what a request or a message brings.
    pub carriers: String,
    /// Names of methods that frameworks call, and of decorators that do not call or register the
    /// function they stand on.
    pub framework_methods: String,
    pub plain_decorators: String,
    /// Classes, by API path, that call no method of those that extend them.
    pub plain_bases: Vec<String>,
    /// Names of decorators that make a field a column of a stored record.
    pub stored_fields: String,
    /// Raw text of an option that gives the certificate check of a request up.
    pub unchecked: String,
}

/// Regex tests on a raw string value; every test given must hold.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TextTestSpec {
    /// The value matches this regex.
    #[serde(default)]
    pub matches: Option<String>,
    /// The value does not match this regex.
    #[serde(default)]
    pub not_matches: Option<String>,
}

/// A config-file rule: which entries it reports.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntrySpec {
    /// Test on the entry's key, normalised to `snake_case`.
    #[serde(default)]
    pub name: Option<NameSpec>,
    /// Regular expression on the raw key.
    #[serde(default)]
    pub key: Option<String>,
    /// Regular expression on the unquoted value.
    #[serde(default)]
    pub value: Option<String>,
    /// The value is a secret: apply the secret filters and mask it.
    #[serde(default)]
    pub secret: bool,
    /// An entry is skipped when every test of one of these holds.
    #[serde(default)]
    pub unless: Vec<EntryTestSpec>,
    /// Contexts that keep an entry the rule reports at Plausible, and say why.
    #[serde(default)]
    pub plausible: Vec<EntryContextSpec>,
    /// What makes an entry worse that stays misuse present: the sentence of the first of these
    /// whose tests hold comes before the rule's message.
    #[serde(default)]
    pub remarks: Vec<EntryRemarkSpec>,
}

/// Tests on an entry that stays misuse present, and the sentence that its finding begins with when
/// all that are given hold.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntryRemarkSpec {
    /// Regular expression on the raw key.
    #[serde(default)]
    pub key: Option<String>,
    /// Test on the entry's key, normalised to `snake_case`.
    #[serde(default)]
    pub name: Option<NameSpec>,
    /// Engine-written sentence put before the rule's message.
    pub note: String,
}

/// Tests that keep an entry at Plausible when all that are given hold, and the sentence that says
/// why.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntryContextSpec {
    /// Regular expression on the raw key.
    #[serde(default)]
    pub key: Option<String>,
    /// Test on the entry's key, normalised to `snake_case`.
    #[serde(default)]
    pub name: Option<NameSpec>,
    /// Regular expression on the unquoted value.
    #[serde(default)]
    pub value: Option<String>,
    /// Regular expression that the unquoted value must not match.
    #[serde(default)]
    pub not_value: Option<String>,
    /// What the table around the entry holds.
    #[serde(default)]
    pub table: Option<TableKind>,
    /// What it must not hold.
    #[serde(default)]
    pub not_table: Option<TableKind>,
    /// What the value reads as when its script is written without spaces.
    #[serde(default)]
    pub unspaced: Option<Unspaced>,
    /// What it must not read as.
    #[serde(default)]
    pub not_unspaced: Option<Unspaced>,
    /// Globs or `@set` references that the path of the file matches.
    #[serde(default)]
    pub files: Vec<String>,
    /// The same, and it matches none of them.
    #[serde(default)]
    pub not_files: Vec<String>,
    /// Whether an entry of the file names another machine to connect to.
    #[serde(default)]
    pub other_machine: Option<bool>,
    /// The finding's blocking cause: `configured-setting` or `assumed-safe-use`.
    pub cause: BlockingCause,
    /// Engine-written sentence put before the rule's message.
    pub note: String,
}

/// The names that tell what a table of entries holds.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TablesSpec {
    /// Glob of a language tag, usually a `<path part>`.
    pub language: String,
    /// Names of files and objects that hold texts, normalised to `snake_case`. A language tag
    /// counts at the end of such a name (`messages_de`).
    pub catalogues: String,
    /// Names of objects that hold a text for each field of a form or a list (`placeholders`),
    /// normalised to `snake_case`.
    pub field_texts: String,
    /// Names of files and objects that hold checksums, normalised to `snake_case`.
    pub checksums: String,
    /// Names of the settings that stand beside a credential, normalised to `snake_case`.
    pub companions: String,
    /// Names of secrets, normalised to `snake_case`.
    pub secrets: String,
    /// Names of the keys that sign and encrypt, normalised to `snake_case`: no checksum has one.
    pub keys: String,
    /// Names of the commands of a shell that hardly a setting has, normalised to `snake_case`.
    pub commands: String,
}

/// Tests on one config entry; every test given must hold.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntryTestSpec {
    /// Regular expression on the raw key.
    #[serde(default)]
    pub key: Option<String>,
    /// Test on the entry's key, normalised to `snake_case`.
    #[serde(default)]
    pub name: Option<NameSpec>,
    /// Regular expression on the unquoted value.
    #[serde(default)]
    pub value: Option<String>,
    /// Regular expression that the unquoted value must not match.
    #[serde(default)]
    pub not_value: Option<String>,
    /// What the table around the entry holds.
    #[serde(default)]
    pub table: Option<TableKind>,
    /// What it must not hold.
    #[serde(default)]
    pub not_table: Option<TableKind>,
    /// What the value reads as when its script is written without spaces.
    #[serde(default)]
    pub unspaced: Option<Unspaced>,
    /// What it must not read as.
    #[serde(default)]
    pub not_unspaced: Option<Unspaced>,
    /// Globs or `@set` references that the path of the file matches.
    #[serde(default)]
    pub files: Vec<String>,
    /// The same, and it matches none of them.
    #[serde(default)]
    pub not_files: Vec<String>,
    /// Whether an entry of the file says that the application connects to another machine
    /// (`host = db.internal`); needs `test_data` and `development_settings`.
    #[serde(default)]
    pub other_machine: Option<bool>,
}

/// How to read entries out of one family of configuration files.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConfigFormatSpec {
    pub id: String,
    /// Globs or `@set` references selecting the files.
    pub files: Vec<String>,
    /// Regular expression with named groups `name` and `value`, applied per line (or over the
    /// whole file when `per_line` is false).
    pub pattern: String,
    #[serde(default = "yes")]
    pub per_line: bool,
    /// Regular expression of a trailing comment to strip from unquoted values.
    #[serde(default)]
    pub comment: Option<String>,
}

/// Filters for secret values, shared by every secret rule.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SecretValuesSpec {
    /// A value matching any of these is a placeholder, not a secret.
    pub placeholders: Vec<String>,
    /// Texts that somebody was meant to replace (`change-me`, `your-secret-key`). They are no
    /// secret, except under the names each group gives.
    #[serde(default)]
    pub examples: Vec<ExampleTextsSpec>,
    /// Files in which such a text is in its place, though a program may read it there.
    #[serde(default)]
    pub example_places: Option<ExamplePlacesSpec>,
    /// Words that mark a value as a documentation example (`EXAMPLE`). Known-format rules,
    /// which also read documentation, skip such values; name-based rules report them, since a
    /// literal secret in production code is the misuse whatever it says.
    #[serde(default)]
    pub documentation_markers: Vec<String>,
    /// Example credentials a vendor publishes in its own documentation. A value holding one of
    /// them, under one of the vendor's own credential names, is that example copied from the
    /// documentation, which the vendor's service never accepts.
    #[serde(default)]
    pub documented_examples: Vec<DocumentedExampleSpec>,
    /// Words that name a mode, not a secret (`true`, `bearer`, `no-auth`). They filter secrets
    /// found only by their name, a literal compared with that name included.
    #[serde(default)]
    pub mode_words: Vec<String>,
    /// Scripts that are written without spaces between words, by their names in the Unicode
    /// Standard. The `unspaced` tests read a value with letters of these.
    #[serde(default)]
    pub unspaced_scripts: Vec<String>,
    /// Extra filters for secrets found only by their name (no known format).
    pub generic: GenericSecretSpec,
}

/// Texts that guides and templates put in the place of a secret, and the names under which one of
/// them is reported. What a service hands out never reads like that, so under its name such a text
/// opens nothing. The key that an application signs with is whatever stands there: under its name
/// the text is a secret that everybody knows. The first group that holds a value decides.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExampleTextsSpec {
    /// A value matching any of these is such a text.
    pub values: Vec<String>,
    /// Under a name that one of these accepts, the text is reported.
    pub names: Vec<NameSpec>,
    /// Globs or `@set` references of templates: a text to replace belongs there.
    #[serde(default)]
    pub not_in: Vec<String>,
    /// Given when the names do not say who makes the secret up: the finding is held at Plausible
    /// with this blocking cause, `assumed-safe-use`.
    #[serde(default)]
    pub cause: Option<BlockingCause>,
    /// Engine-written sentence put before the message of a finding on such a text.
    pub note: String,
}

/// Files, objects and classes in which a text of `examples` is in its place, though a program may
/// read it there. The engine adds the files for development and for tests, by the names it knows
/// them by, unless their own name says production.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExamplePlacesSpec {
    /// Globs or `@set` references of the files.
    pub files: Vec<String>,
    /// Regex over the normalised names of the objects and classes around an entry.
    pub names: String,
    /// Regex over the normalised keys that hold the entries of a file and say nothing about them.
    /// The names of all other keys around an entry are read as a part of its own.
    #[serde(default)]
    pub holders: Option<String>,
    /// The blocking cause of the finding, which is held at Plausible: `assumed-safe-use`.
    pub cause: BlockingCause,
    /// Engine-written sentence put before the message of the finding.
    pub note: String,
}

/// One documented example credential.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DocumentedExampleSpec {
    /// The example's random part as documented, without the suffix that marks it as an
    /// example; the vendor's fixed key-type prefix stays when the random part alone is short.
    pub body: String,
    /// The names (normalised to snake_case) under which a value holding `body` is the
    /// example. Without it, the example is skipped under any name and in text.
    #[serde(default)]
    pub names: Option<String>,
    /// Where the example is documented.
    pub note: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GenericSecretSpec {
    pub min_length: usize,
    #[serde(default)]
    pub max_length: Option<usize>,
    pub min_distinct_chars: usize,
    /// A value matching any of these is not a secret (references, labels, URLs).
    #[serde(default)]
    pub not_matches: Vec<String>,
}

/// A workflow expression an outside contributor can control.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UntrustedExprSpec {
    pub id: String,
    /// Plain-words label used in messages, for example "the issue title".
    pub label: String,
    /// Regular expression over the text inside `${{ }}`.
    pub pattern: String,
    /// Workflow triggers under which the value is attacker-controlled. Empty: every trigger.
    #[serde(default)]
    pub triggers: Vec<String>,
    /// A named list of `trusted_guards`. Under a job or step whose `if:` is one of its
    /// conditions, as the whole condition or as a top-level `&&` operand, the value is not
    /// attacker-controlled (a branch name chosen by someone who can push to the repository).
    #[serde(default)]
    pub trusted_when: Option<String>,
}

/// What a workflow rule checks.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum WorkflowCheckSpec {
    /// An untrusted expression is interpolated into a script.
    ExpressionInScript,
    /// A privileged trigger checks out or fetches the pull request's own code.
    UntrustedCheckout,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkflowSpec {
    pub check: WorkflowCheckSpec,
    /// expression-in-script: where scripts live.
    #[serde(default)]
    pub scripts: Vec<ScriptSinkSpec>,
    /// expression-in-script: expression functions whose result never carries their arguments'
    /// text (they return booleans or hashes). Compared without case.
    #[serde(default)]
    pub safe_functions: Vec<String>,
    /// untrusted-checkout: the privileged triggers.
    #[serde(default)]
    pub triggers: Vec<String>,
    /// untrusted-checkout: regular expression matching the checkout action's `uses:`.
    #[serde(default)]
    pub checkout_uses: Option<String>,
    /// untrusted-checkout: checkout inputs that select what is checked out.
    #[serde(default)]
    pub checkout_inputs: Vec<String>,
    /// untrusted-checkout: values of those inputs that select the untrusted code.
    #[serde(default)]
    pub head_refs: Vec<String>,
    /// untrusted-checkout: script commands that fetch or check out the untrusted code.
    #[serde(default)]
    pub run_checkouts: Vec<String>,
    /// untrusted-checkout: conditions that limit a job or step to trusted code (pull requests
    /// from the same repository), as regular expressions or `@name` references to a shared
    /// list. A job `if:`, step `if:` or checkout value matching one is skipped.
    #[serde(default)]
    pub trusted_guards: Vec<String>,
    /// untrusted-checkout: what the checkout action refuses itself.
    #[serde(default)]
    pub refusal: Option<RefusalSpec>,
}

/// A checkout action that refuses untrusted code from some version on, unless the step opts in.
/// A step whose version is known to refuse, that does not opt in, that names nothing else than
/// refused values and after whose failure nothing of the workflow runs is held at Plausible.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RefusalSpec {
    /// The first version of each release line that refuses (`7.0.0`). A tag of one number (`v7`)
    /// moves with its line and is its newest release.
    pub versions: Vec<String>,
    /// Regular expression matching the whole comment behind a commit id that names its version,
    /// the numbers of the version in group 1.
    pub version_comment: String,
    /// The triggers the action refuses under, each with the activity types for which it does
    /// (empty: every one). A trigger of the rule that is missing here is not covered.
    pub triggers: BTreeMap<String, Vec<String>>,
    /// For each checkout input the values it refuses: regular expressions, each matching a whole
    /// value (of an expression, the text inside `${{ }}`).
    pub values: BTreeMap<String, Vec<String>>,
    /// The same for values that it lets through, but that name the code of the event and no other:
    /// with a refused value in another input of the step, they are refused too.
    #[serde(default)]
    pub beside_refused: BTreeMap<String, Vec<String>>,
    /// The input that switches the refusal off when it is `true`.
    pub opt_in: String,
    /// Regular expression found in the `if:` of a step or a job that can run after a failure.
    pub failure_check: String,
    /// Regular expression matching the condition that asks for success. It replaces the default
    /// check too, so an `if:` that names it without requiring it can also run after a failure.
    pub success_check: String,
    /// The blocking cause of a refused checkout: `assumed-safe-use`.
    pub cause: BlockingCause,
    /// Engine-written sentence put before the rule's message when the checkout is refused.
    pub note: String,
    /// The same for a version that does not refuse yet, where a later one would.
    pub earlier: String,
    /// The same for a step that does not say which version it uses, where a known one would.
    pub unknown_version: String,
    /// The same for a step that opts in.
    pub opted_in: String,
    /// The same for a refused step after whose failure the job goes on.
    pub failure_ignored: String,
    /// The same for a refused step in a workflow with a step or a job that can run after a failure.
    pub runs_after_failure: String,
    /// The same for a version that refuses, but not everything this step can fetch.
    pub not_covered: String,
}

/// A place in a workflow step that holds a script.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScriptSinkSpec {
    /// A step key whose value is a script (`run`).
    #[serde(default)]
    pub key: Option<String>,
    /// Regular expression on an action step's `uses:`.
    #[serde(default)]
    pub uses: Option<String>,
    /// The action input holding a script.
    #[serde(default)]
    pub with: Option<String>,
}

/// Snippets every rule must carry.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TestsSpec {
    /// Repository-relative path given to the snippets (default chosen by rule kind).
    #[serde(default)]
    pub path: Option<String>,
    /// Reported as misuse present (at least one finding no `plausible` context holds back).
    #[serde(default)]
    pub must_match: OneOrMany<SnippetSpec>,
    /// Reported, and every finding of the rule held at Plausible.
    #[serde(default)]
    pub must_match_plausible: OneOrMany<SnippetSpec>,
    /// Not reported at all.
    #[serde(default)]
    pub must_not_match: OneOrMany<SnippetSpec>,
}

/// A test snippet: code, or code with its own path or with text its finding's message holds.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum SnippetSpec {
    Code(String),
    Described(DescribedSnippet),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DescribedSnippet {
    #[serde(default)]
    pub path: Option<String>,
    pub code: String,
    /// Text the message of the rule's finding must hold.
    #[serde(default)]
    pub message: Option<String>,
}
