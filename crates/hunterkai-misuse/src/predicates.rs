//! Compiled predicates of code rules, and their evaluation over one query match.
//!
//! The predicate kinds are generic: API-path patterns, argument and value tests, name and
//! context regexes, enclosing scopes, file-level imports, calls and text, secret values and the
//! nested-quantifier check. Which libraries, names or values matter is always rule data.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use hunterkai_core::BlockingCause;
use hunterkai_parse::Node;
use hunterkai_specs::pattern::PathPattern;

use crate::Held;
use crate::bindings::function_around;
use crate::certificate_read::{self, CertificateUse};
use crate::context::{FileContext, TokenCalls, UnitContext};
use crate::index::DefKind;
use crate::labels;
use crate::lazy_regex::Regex;
use crate::local_address::{self, LocalTarget};
use crate::names::{normalize_name, repeats_part_of_name};
use crate::own_mark::{self, Mark};
use crate::reading::{self, Limit};
use crate::redos;
use crate::request_nonce::{self, RequestNames};
use crate::schema::{
    ArgPredSpec, KeyCallsSpec, LiteralSpec, NameSpec, PredSpec, ScopeKindSpec, TokenOriginSpec,
    TokenUseSpec, UnclearKeySpec, ValueSpec, WordsSpec,
};
use crate::secrets::{Around, Check, SecretFilter};
use crate::security_use::{self, Found, SecurityUse};
use crate::settings::{
    self, Assertions, Configuration, Fallbacks, KeyCalls, OptionCheck, OptionValue, OtherFiles,
    SchemaChecks, SettingNames, Standing, Switch, Switches, UnclearKey,
};
use crate::surroundings;
use crate::syntax::{
    self, ArgFound, Lit, Via, arg_at, arg_named, descend, is_empty_function, list_elements,
    literal, name_of, string_literal,
};
use crate::tables::{TableKind, TableNames, Tables};
use crate::text::SecretRange;
use crate::tokens::{self, Origin, TokenCall, TokenLibrary, TokenUse, Tokens};
use crate::unspaced::Unspaced;
use crate::value_uses::{self, HashedInputs, Hashing, Truncation, Walk};

/// Longest source text a `text:` test looks at.
pub(crate) const MAX_TEXT_TEST: usize = 4096;
/// Compiled size limit of one rule regex over bytes.
const REGEX_SIZE_LIMIT: usize = 4 << 20;

/// Turns rule-file strings into compiled regexes and path patterns. `@name` refers to a named
/// regex of the catalog.
///
/// Many rules use the same regex, and every process of a scan loads the catalog, so each regex
/// is compiled once: a clone shares the compiled program, which takes far more memory than the
/// text. A regex over text that is known to compile waits until it is used (`lazy_regex.rs`).
pub(crate) struct CompileContext<'a> {
    regexes: &'a BTreeMap<String, String>,
    /// The regexes over text are known to compile.
    known: bool,
    /// The regexes over text so far, by the text they were compiled from.
    texts: RefCell<BTreeMap<String, Regex>>,
    /// The same for the regexes that match bytes.
    bytes: RefCell<BTreeMap<String, regex::bytes::Regex>>,
}

impl<'a> CompileContext<'a> {
    /// A context for a catalog with these named regexes.
    pub(crate) fn new(regexes: &'a BTreeMap<String, String>, known: bool) -> CompileContext<'a> {
        CompileContext {
            regexes,
            known,
            texts: RefCell::default(),
            bytes: RefCell::default(),
        }
    }

    fn source<'s>(&'s self, raw: &'s str) -> Result<&'s str, String> {
        match raw.strip_prefix('@') {
            Some(name) => self
                .regexes
                .get(name)
                .map(String::as_str)
                .ok_or_else(|| format!("unknown regex `@{name}`")),
            None => Ok(raw),
        }
    }

    pub(crate) fn regex(&self, raw: &str) -> Result<Regex, String> {
        self.compiled(self.source(raw)?, raw)
    }

    /// A regex that must match the whole text (`^(?:...)$`).
    pub(crate) fn whole_regex(&self, raw: &str) -> Result<Regex, String> {
        self.compiled(&format!("^(?:{})$", self.source(raw)?), raw)
    }

    /// The regex `src`, which the rule file writes as `raw`.
    fn compiled(&self, src: &str, raw: &str) -> Result<Regex, String> {
        if let Some(known) = self.texts.borrow().get(src) {
            return Ok(known.clone());
        }
        let regex = if self.known {
            Regex::later(src)
        } else {
            Regex::new(src).map_err(|e| format!("bad regex `{raw}`: {e}"))?
        };
        self.texts
            .borrow_mut()
            .insert(src.to_string(), regex.clone());
        Ok(regex)
    }

    pub(crate) fn bytes_regex(&self, raw: &str) -> Result<regex::bytes::Regex, String> {
        let src = self.source(raw)?;
        if let Some(known) = self.bytes.borrow().get(src) {
            return Ok(known.clone());
        }
        let regex = regex::bytes::RegexBuilder::new(src)
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map_err(|e| format!("bad regex `{raw}`: {e}"))?;
        self.bytes
            .borrow_mut()
            .insert(src.to_string(), regex.clone());
        Ok(regex)
    }

    pub(crate) fn paths(&self, pats: &[String]) -> Result<Paths, String> {
        if pats.is_empty() {
            return Err("empty path pattern list".into());
        }
        let pats = pats
            .iter()
            .map(|p| PathPattern::parse(p).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Paths::new(pats))
    }

    pub(crate) fn name_test(&self, spec: &NameSpec) -> Result<NameTest, String> {
        if spec.matches.is_none() && spec.matches_first.is_none() && spec.not_matches.is_none() {
            return Err("a name test needs `matches`, `matches_first` or `not_matches`".into());
        }
        Ok(NameTest {
            matches: spec.matches.as_deref().map(|r| self.regex(r)).transpose()?,
            matches_first: spec
                .matches_first
                .as_deref()
                .map(|r| self.regex(r))
                .transpose()?,
            not_matches: spec
                .not_matches
                .as_deref()
                .map(|r| self.regex(r))
                .transpose()?,
        })
    }
}

/// API-path patterns with a cheap pre-check. When every pattern ends in a literal segment or a
/// list of alternatives, a path whose last segment is none of them cannot match, and the full
/// (allocating) match is skipped. Most paths a rule sees fail this check.
#[derive(Debug)]
pub(crate) struct Paths {
    pats: Vec<PathPattern>,
    /// Sorted possible last segments; None when some pattern ends in a wildcard.
    last: Option<Vec<String>>,
}

impl Paths {
    fn new(pats: Vec<PathPattern>) -> Paths {
        let mut last: Option<Vec<String>> = Some(Vec::new());
        for p in &pats {
            let seg = p.as_str().rsplit('.').next().unwrap_or_default();
            let Some(list) = last.as_mut() else { break };
            if seg.contains('*') {
                last = None;
                break;
            }
            match seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                Some(alts) => list.extend(alts.split(',').map(|a| a.trim().to_string())),
                None => list.push(seg.to_string()),
            }
        }
        if let Some(list) = last.as_mut() {
            list.sort();
            list.dedup();
        }
        Paths { pats, last }
    }

    /// Does `path` match one of the patterns?
    pub(crate) fn matches(&self, path: &str) -> bool {
        if let Some(last) = &self.last {
            let seg = path.rsplit('.').next().unwrap_or(path);
            if last.binary_search_by(|l| l.as_str().cmp(seg)).is_err() {
                return false;
            }
        }
        self.pats.iter().any(|p| p.matches(path))
    }
}

/// Which capture a predicate looks at.
#[derive(Clone, Debug)]
pub(crate) enum Cap {
    Report,
    Named(String),
}

impl Cap {
    fn from(c: &Option<String>) -> Cap {
        match c {
            Some(n) => Cap::Named(n.clone()),
            None => Cap::Report,
        }
    }
}

/// A regex test on normalised names: some name matches `matches` and not `not_matches`.
#[derive(Debug)]
pub(crate) struct NameTest {
    pub matches: Option<Regex>,
    /// Name parts read before `not_matches`; see [`NameSpec::matches_first`].
    pub matches_first: Option<Regex>,
    pub not_matches: Option<Regex>,
}

impl NameTest {
    pub(crate) fn qualifies(&self, name: &str) -> bool {
        if name.is_empty() {
            return false;
        }
        if let Some(first) = &self.matches_first
            && first.is_match(name)
        {
            let rest = first.replace_all(name, "_");
            return self.not_matches.as_ref().is_none_or(|r| !r.is_match(&rest));
        }
        self.matches.as_ref().is_none_or(|r| r.is_match(name))
            && self.not_matches.as_ref().is_none_or(|r| !r.is_match(name))
    }

    /// Does some name (normalised first) qualify?
    pub(crate) fn test<S: AsRef<str>>(&self, names: &[S]) -> bool {
        names
            .iter()
            .any(|n| self.qualifies(&normalize_name(n.as_ref())))
    }

    /// Do the names decide the test? Some(true) when one qualifies, Some(false) when none does
    /// but one is excluded by `not_matches`, None when no regex says anything about them.
    pub(crate) fn decide<S: AsRef<str>>(&self, names: &[S]) -> Option<bool> {
        let names: Vec<String> = names.iter().map(|n| normalize_name(n.as_ref())).collect();
        if names.iter().any(|n| self.qualifies(n)) {
            return Some(true);
        }
        let excluded = names
            .iter()
            .any(|n| !n.is_empty() && self.not_matches.as_ref().is_some_and(|r| r.is_match(n)));
        excluded.then_some(false)
    }
}

/// Tests on one value; all given tests must hold.
#[derive(Debug, Default)]
pub(crate) struct ValueTest {
    equals: Option<Lit>,
    none: bool,
    string: Option<Regex>,
    text: Option<Regex>,
    list_has: Option<Regex>,
    list_lacks: Option<Regex>,
    path: Option<Paths>,
    kind: Vec<String>,
    empty_function: bool,
    words: Option<WordsTest>,
}

/// A string literal made of words separated by single spaces.
#[derive(Debug)]
struct WordsTest {
    word: Regex,
    counts: Vec<usize>,
    /// At least `.0` of every `.1` words distinct.
    distinct: Option<(usize, usize)>,
}

/// Most words a word-list test reads.
const MAX_WORDS: usize = 64;

impl WordsTest {
    fn compile(spec: &WordsSpec, cc: &CompileContext<'_>) -> Result<WordsTest, String> {
        if spec.counts.is_empty() || spec.counts.iter().any(|&n| n == 0 || n > MAX_WORDS) {
            return Err(format!("`words.counts` needs counts from 1 to {MAX_WORDS}"));
        }
        let distinct = match spec.distinct {
            None => None,
            Some([d, n]) if d >= 1 && d <= n => Some((d, n)),
            Some(_) => return Err("`words.distinct` is [d, n] with 1 <= d <= n".into()),
        };
        Ok(WordsTest {
            word: cc.regex(&spec.word)?,
            counts: spec.counts.clone(),
            distinct,
        })
    }

    fn holds(&self, value: &str) -> bool {
        let words: Vec<&str> = value.split(' ').take(MAX_WORDS + 1).collect();
        let n = words.len();
        if !self.counts.contains(&n) || !words.iter().all(|w| self.word.is_match(w)) {
            return false;
        }
        match self.distinct {
            None => true,
            Some((d, per)) => {
                let unique: BTreeSet<&str> = words.iter().copied().collect();
                // At least d of every `per` words, rounded up: unique / n >= d / per.
                unique.len() * per >= d * n
            }
        }
    }
}

impl ValueTest {
    fn compile(spec: &ValueSpec, cc: &CompileContext<'_>) -> Result<ValueTest, String> {
        let t = ValueTest {
            equals: spec.equals.as_ref().map(lit_of),
            none: spec.none,
            string: spec.string.as_deref().map(|r| cc.regex(r)).transpose()?,
            text: spec.text.as_deref().map(|r| cc.regex(r)).transpose()?,
            list_has: spec.list_has.as_deref().map(|r| cc.regex(r)).transpose()?,
            list_lacks: spec
                .list_lacks
                .as_deref()
                .map(|r| cc.regex(r))
                .transpose()?,
            path: spec
                .path
                .as_ref()
                .map(|p| cc.paths(&p.to_vec()))
                .transpose()?,
            kind: spec.kind.as_ref().map(|k| k.to_vec()).unwrap_or_default(),
            empty_function: spec.empty_function,
            words: spec
                .words
                .as_ref()
                .map(|w| WordsTest::compile(w, cc))
                .transpose()?,
        };
        let empty = t.equals.is_none()
            && !t.none
            && t.string.is_none()
            && t.text.is_none()
            && t.list_has.is_none()
            && t.list_lacks.is_none()
            && t.path.is_none()
            && t.kind.is_empty()
            && !t.empty_function
            && t.words.is_none();
        if empty {
            return Err("a value test needs at least one condition".into());
        }
        Ok(t)
    }

    /// Does the value `node` pass every test? The literal tests (`equals`, `none`, `string`,
    /// `text`, `list_has`, `list_lacks`, `words`) read a module constant's literal in place of
    /// a name that stands for one; `path`, `kind` and `empty_function` read the expression
    /// itself.
    fn eval<'a>(&self, node: Node<'a>, cx: &MatchContext<'_, 'a>, out: &mut MatchOut) -> bool {
        let src = cx.unit.src;
        let lang = cx.unit.lang();
        let literal_tests = self.equals.is_some()
            || self.none
            || self.string.is_some()
            || self.text.is_some()
            || self.list_has.is_some()
            || self.list_lacks.is_some()
            || self.words.is_some();
        let value = if literal_tests && syntax::unwrap_expr(node).kind() == "identifier" {
            let mut w = Walk::new(cx.unit);
            let constant = value_uses::module_constant(&mut w, node);
            out.bounded |= w.bounded();
            constant.unwrap_or(node)
        } else {
            node
        };
        if let Some(want) = &self.equals
            && literal(value, src, lang).as_ref() != Some(want)
        {
            return false;
        }
        if self.none && literal(value, src, lang) != Some(Lit::Null) {
            return false;
        }
        if let Some(re) = &self.string {
            match string_literal(value, src, lang) {
                Some(s) if re.is_match(&s.value) => {}
                _ => return false,
            }
        }
        if let Some(words) = &self.words {
            match string_literal(value, src, lang) {
                Some(s) if words.holds(&s.value) => {}
                _ => return false,
            }
        }
        if let Some(re) = &self.text {
            let end = value.end_byte().min(value.start_byte() + MAX_TEXT_TEST);
            let raw = src.get(value.start_byte()..end).unwrap_or_default();
            if !re.is_match(&String::from_utf8_lossy(raw)) {
                if end < value.end_byte() {
                    reading::note(Limit::TextLength);
                }
                return false;
            }
        }
        let str_matches = |n: Node<'_>, re: &Regex| {
            string_literal(n, src, lang).is_some_and(|s| re.is_match(&s.value))
        };
        if let Some(re) = &self.list_has {
            let ok = match list_elements(value) {
                Some(items) => items.iter().any(|e| str_matches(*e, re)),
                None => str_matches(value, re),
            };
            if !ok {
                return false;
            }
        }
        if let Some(re) = &self.list_lacks {
            match list_elements(value) {
                Some(items) if !items.iter().any(|e| str_matches(*e, re)) => {}
                _ => return false,
            }
        }
        if let Some(paths) = &self.path
            && !cx
                .unit
                .resolve(node)
                .is_some_and(|r| paths.matches(&r.path))
        {
            return false;
        }
        if !self.kind.is_empty() {
            let k = syntax::unwrap_expr(node).kind();
            if !self.kind.iter().any(|x| x == k) {
                return false;
            }
        }
        if self.empty_function && !is_empty_function(node, src, lang) {
            return false;
        }
        true
    }
}

/// A test on one argument of a call.
#[derive(Debug)]
pub(crate) struct ArgTest {
    name: Option<Vec<String>>,
    pos: Option<usize>,
    absent: bool,
    test: Option<ValueTest>,
}

impl ArgTest {
    fn compile(a: &ArgPredSpec, cc: &CompileContext<'_>) -> Result<ArgTest, String> {
        if a.name.is_none() && a.pos.is_none() {
            return Err("`arg` needs `name`, `pos` or both".into());
        }
        if a.absent && a.value.is_some() {
            return Err("`arg` cannot test the value of an absent argument".into());
        }
        if !a.absent && a.value.is_none() {
            return Err("`arg` needs `absent: true` or a `value` test".into());
        }
        if a.value.as_ref().is_some_and(|v| v.capture.is_some()) {
            return Err("`arg.value` tests the argument; it takes no `capture`".into());
        }
        Ok(ArgTest {
            name: a
                .name
                .as_ref()
                .map(|n| n.split('.').map(str::to_string).collect()),
            pos: a.pos.map(|p| p as usize),
            absent: a.absent,
            test: a
                .value
                .as_ref()
                .map(|v| ValueTest::compile(v, cc))
                .transpose()?,
        })
    }

    /// Does the argument of `call` pass?
    fn holds<'a>(&self, call: Node<'a>, cx: &MatchContext<'_, 'a>, out: &mut MatchOut) -> bool {
        let src = cx.unit.src;
        let lang = cx.unit.lang();
        let found = match (&self.name, self.pos) {
            // A field of the options object at a position: an absent object has no fields.
            (Some(path), Some(p)) => match arg_at(call, p) {
                ArgFound::Found(v) => descend(v, path, src, lang),
                other => other,
            },
            (Some(path), None) => arg_named(call, path, src, lang),
            (None, Some(p)) => arg_at(call, p),
            (None, None) => ArgFound::Unknown,
        };
        match found {
            ArgFound::Absent => self.absent,
            ArgFound::Unknown => false,
            ArgFound::Found(v) => {
                !self.absent && self.test.as_ref().is_none_or(|t| t.eval(v, cx, out))
            }
        }
    }
}

/// A compiled predicate.
#[derive(Debug)]
pub(crate) enum Predicate {
    Path {
        cap: Cap,
        pats: Paths,
        imported: bool,
    },
    Arg {
        cap: Cap,
        test: ArgTest,
    },
    Value {
        cap: Cap,
        test: ValueTest,
    },
    Name {
        cap: Cap,
        test: NameTest,
    },
    Context {
        cap: Cap,
        test: NameTest,
        /// Read the names at the plain calls of the function the value is returned from when
        /// the names around the value decide nothing.
        call_sites: bool,
    },
    Within {
        cap: Cap,
        test: NameTest,
    },
    Scope {
        kind: Option<DefKind>,
        test: Option<NameTest>,
        module_level: Option<bool>,
    },
    FileImports(Paths),
    FileCalls(Paths),
    FileText(regex::bytes::Regex),
    Secret {
        cap: Cap,
        name: Option<String>,
        placeholders: bool,
        generic: bool,
        /// Present when the value is compared with the name: the generic filters are skipped.
        compared: Option<String>,
    },
    Redos {
        cap: Cap,
    },
    Truncated {
        cap: Cap,
        methods: Vec<String>,
        conversions: Option<Paths>,
    },
    Hashed {
        cap: Cap,
        updates: Vec<String>,
        digests: Vec<String>,
        /// None: every input is a constant. Some: constants or names matching it.
        names: Option<Regex>,
        /// Constant strings that read as labels.
        labels: Option<NameTest>,
    },
    EnumEntry {
        cap: Cap,
    },
    LabelsName {
        cap: Cap,
        name: Cap,
        compares: Regex,
    },
    StaysAName {
        cap: Cap,
        name: Cap,
        form: Regex,
        compares: Regex,
        takes: Option<Regex>,
    },
    LabelsClass {
        cap: Cap,
        key: Cap,
    },
    PicksAKind {
        cap: Cap,
    },
    Table {
        cap: Cap,
        kinds: Vec<TableKind>,
    },
    Unspaced {
        cap: Cap,
        readings: Vec<Unspaced>,
    },
    OnlyReads {
        cap: Cap,
        fields: Vec<String>,
    },
    SecurityUse {
        cap: Cap,
        check: SecurityUse,
    },
    ComesTo {
        cap: Cap,
        check: OptionCheck,
    },
    Switched {
        cap: Cap,
        check: Switches,
    },
    TokenUse {
        cap: Cap,
        library: String,
        is: TokenUse,
    },
    TokenFrom {
        cap: Cap,
        library: String,
        is: Origin,
    },
    /// `token_from` with `is: parameter`: the other files are asked too, so it stands only in a
    /// rule's `plausible`.
    TokenGiven {
        cap: Cap,
        library: String,
    },
    FileVerifies {
        library: String,
    },
    FunctionVerifies {
        library: String,
    },
    ObjectVerifies {
        library: String,
    },
    PublishedFallback {
        cap: Cap,
        check: Box<Fallbacks>,
    },
    RequestNonce {
        cap: Cap,
        names: RequestNames,
    },
    OtherUse {
        cap: Cap,
        mark: Mark,
    },
    CertificateRead(CertificateUse),
    LocalTarget(LocalTarget),
    FunctionCalls {
        pats: Paths,
        args: Vec<ArgTest>,
    },
    DefinitionUses(Paths),
    DefinitionInFile,
    GuardedBy(ValueTest),
    Any(Vec<Predicate>),
    All(Vec<Predicate>),
    Not(Box<Predicate>),
}

impl Predicate {
    /// Compile one predicate. `top` is true for the top level of `where:`, the only place a
    /// `secret` predicate may stand (its effect must not depend on a branch).
    pub(crate) fn compile(
        spec: &PredSpec,
        cc: &CompileContext<'_>,
        top: bool,
    ) -> Result<Predicate, String> {
        Ok(match spec {
            PredSpec::Path(p) => Predicate::Path {
                cap: Cap::from(&p.capture),
                pats: cc.paths(&p.is.to_vec())?,
                imported: p.imported,
            },
            PredSpec::Arg(a) => Predicate::Arg {
                cap: Cap::from(&a.capture),
                test: ArgTest::compile(a, cc)?,
            },
            PredSpec::Value(v) => Predicate::Value {
                cap: Cap::from(&v.capture),
                test: ValueTest::compile(v, cc)?,
            },
            PredSpec::Name(n) => Predicate::Name {
                cap: Cap::from(&n.capture),
                test: cc.name_test(n)?,
            },
            PredSpec::Context(c) => Predicate::Context {
                cap: Cap::from(&c.capture),
                test: cc.name_test(&NameSpec {
                    capture: None,
                    matches: c.matches.clone(),
                    matches_first: c.matches_first.clone(),
                    not_matches: c.not_matches.clone(),
                })?,
                call_sites: c.call_sites,
            },
            PredSpec::Within(n) => Predicate::Within {
                cap: Cap::from(&n.capture),
                test: cc.name_test(n)?,
            },
            PredSpec::Scope(s) => {
                let test = if s.matches.is_some() || s.not_matches.is_some() {
                    Some(cc.name_test(&NameSpec {
                        capture: None,
                        matches: s.matches.clone(),
                        matches_first: None,
                        not_matches: s.not_matches.clone(),
                    })?)
                } else {
                    None
                };
                if test.is_none() && s.module_level.is_none() {
                    return Err("`scope` needs a name test or `module_level`".into());
                }
                Predicate::Scope {
                    kind: match s.kind {
                        ScopeKindSpec::Any => None,
                        ScopeKindSpec::Function => Some(DefKind::Function),
                        ScopeKindSpec::Class => Some(DefKind::Class),
                    },
                    test,
                    module_level: s.module_level,
                }
            }
            PredSpec::FileImports(p) => Predicate::FileImports(cc.paths(&p.to_vec())?),
            PredSpec::FileCalls(p) => Predicate::FileCalls(cc.paths(&p.to_vec())?),
            PredSpec::FileText(r) => Predicate::FileText(cc.bytes_regex(r)?),
            PredSpec::Secret(s) => {
                if !top {
                    return Err("`secret` must stand at the top level of `where`".into());
                }
                Predicate::Secret {
                    cap: Cap::from(&s.capture),
                    name: s.name.clone(),
                    placeholders: s.placeholders,
                    generic: s.generic,
                    compared: s.compared.clone(),
                }
            }
            PredSpec::Redos(c) => Predicate::Redos {
                cap: Cap::from(&c.capture),
            },
            PredSpec::Truncated(t) => Predicate::Truncated {
                cap: Cap::from(&t.capture),
                methods: t.methods.clone(),
                conversions: (!t.conversions.is_empty())
                    .then(|| cc.paths(&t.conversions))
                    .transpose()?,
            },
            PredSpec::Hashed(h) => {
                if h.constant == h.matches.is_some() {
                    return Err(
                        "`hashed` needs exactly one of `constant: true` and `matches`".into(),
                    );
                }
                if h.digests.is_empty() {
                    return Err("`hashed` needs `digests`".into());
                }
                Predicate::Hashed {
                    cap: Cap::from(&h.capture),
                    updates: h.updates.clone(),
                    digests: h.digests.clone(),
                    names: h.matches.as_deref().map(|r| cc.regex(r)).transpose()?,
                    labels: h
                        .labels
                        .as_ref()
                        .map(|l| {
                            cc.name_test(&NameSpec {
                                capture: None,
                                matches: l.matches.clone(),
                                matches_first: None,
                                not_matches: l.not_matches.clone(),
                            })
                        })
                        .transpose()?,
                }
            }
            PredSpec::SecurityUse(u) => Predicate::SecurityUse {
                cap: Cap::from(&u.capture),
                check: SecurityUse {
                    inputs: cc.regex(&u.inputs)?,
                    destinations: cc.regex(&u.destinations)?,
                    compares: cc.regex(&u.compares)?,
                    keys: cc.regex(&u.keys)?,
                    conversions: (!u.conversions.is_empty())
                        .then(|| cc.paths(&u.conversions))
                        .transpose()?,
                    maps: u.maps.clone(),
                    joins: u.joins.as_deref().map(|r| cc.regex(r)).transpose()?,
                    own_secrets: u.own_secrets.as_deref().map(|r| cc.regex(r)).transpose()?,
                    counters: u.counters.as_deref().map(|r| cc.regex(r)).transpose()?,
                },
            },
            PredSpec::ComesTo(v) => {
                let off: Vec<Lit> = v.equals.to_vec().iter().map(lit_of).collect();
                if off.is_empty() || v.option.trim().is_empty() {
                    return Err("`comes_to` needs `equals` and the `option`'s name".into());
                }
                Predicate::ComesTo {
                    cap: Cap::from(&v.capture),
                    check: OptionCheck {
                        off,
                        names: cc.name_test(&v.names)?,
                        option: v.option.trim().to_string(),
                        yes_or_no: v.yes_or_no,
                    },
                }
            }
            PredSpec::Switched(s) => Predicate::Switched {
                cap: Cap::from(&s.capture),
                check: Switches {
                    names: cc.name_test(&s.names)?,
                    options: s.options.as_deref().map(|r| cc.regex(r)).transpose()?,
                    secure: s.secure.iter().map(lit_of).collect(),
                    secure_paths: (!s.secure_paths.is_empty())
                        .then(|| cc.paths(&s.secure_paths))
                        .transpose()?,
                    on_by_default: s.on_by_default,
                },
            },
            PredSpec::TokenUse(t) => Predicate::TokenUse {
                cap: Cap::from(&t.capture),
                library: t.library.clone(),
                is: match t.is {
                    TokenUseSpec::VerifiedFirst => TokenUse::VerifiedFirst,
                    TokenUseSpec::UsedFirst => TokenUse::UsedFirst,
                    TokenUseSpec::SelectsKey => TokenUse::SelectsKey,
                    TokenUseSpec::Undecided => TokenUse::Undecided,
                },
            },
            PredSpec::TokenFrom(t) => Predicate::TokenFrom {
                cap: Cap::from(&t.capture),
                library: t.library.clone(),
                is: match t.is {
                    TokenOriginSpec::Endpoint => Origin::Endpoint,
                    TokenOriginSpec::SignIn => Origin::SignIn,
                    TokenOriginSpec::Session => Origin::Session,
                    TokenOriginSpec::Own => Origin::Own,
                    TokenOriginSpec::Parameter => {
                        return Ok(Predicate::TokenGiven {
                            cap: Cap::from(&t.capture),
                            library: t.library.clone(),
                        });
                    }
                },
            },
            PredSpec::FileVerifies(library) => Predicate::FileVerifies {
                library: library.clone(),
            },
            PredSpec::FunctionVerifies(library) => Predicate::FunctionVerifies {
                library: library.clone(),
            },
            PredSpec::ObjectVerifies(library) => Predicate::ObjectVerifies {
                library: library.clone(),
            },
            PredSpec::PublishedFallback(f) => {
                if !top {
                    return Err("`published_fallback` stands at the top level of `where`".into());
                }
                let paths = |p: &[String]| (!p.is_empty()).then(|| cc.paths(p)).transpose();
                let calls = |list: &[String]| -> Result<Vec<Regex>, String> {
                    list.iter().map(|r| cc.regex(r)).collect()
                };
                let key = |k: &KeyCallsSpec| -> Result<KeyCalls, String> {
                    Ok(KeyCalls {
                        calls: cc.regex(&k.calls)?,
                        at: k.at,
                    })
                };
                let unclear = |u: &UnclearKeySpec| -> Result<UnclearKey, String> {
                    Ok(UnclearKey {
                        names: cc.regex(&u.names)?,
                        shown_by: u.shown_by.as_deref().map(|r| cc.regex(r)).transpose()?,
                        doubted_by: u.doubted_by.as_deref().map(|r| cc.regex(r)).transpose()?,
                    })
                };
                Predicate::PublishedFallback {
                    cap: Cap::from(&f.capture),
                    check: Box::new(Fallbacks {
                        names: cc.name_test(&f.names)?,
                        public: cc.regex(&f.public)?,
                        own_keys: cc.name_test(&f.own_keys)?,
                        key_holders: cc.regex(&f.key_holders)?,
                        key_targets: cc.regex(&f.key_targets)?,
                        own_access: cc.name_test(&f.own_access)?,
                        issued: cc.regex(&f.issued)?,
                        unclear_keys: f
                            .unclear_keys
                            .iter()
                            .map(unclear)
                            .collect::<Result<_, _>>()?,
                        key_labels: cc.regex(&f.key_labels)?,
                        connection: cc.regex(&f.connection)?,
                        address: cc.regex(&f.address)?,
                        key_calls: f.key_calls.iter().map(key).collect::<Result<_, _>>()?,
                        key_arguments: cc.regex(&f.key_arguments)?,
                        key_option_calls: cc.regex(&f.key_option_calls)?,
                        key_options: cc.regex(&f.key_options)?,
                        access_calls: calls(&f.access_calls)?,
                        log_calls: cc.regex(&f.log_calls)?,
                        conversions: cc.regex(&f.conversions)?,
                        readers: paths(&f.readers)?,
                        settings_classes: paths(&f.settings_classes)?,
                        field_calls: paths(&f.field_calls)?,
                        schema_calls: paths(&f.schema_calls)?,
                        exits: f.exits.clone(),
                        validators: paths(&f.validators)?,
                        assertions: Assertions {
                            holds: paths(&f.assertions.holds)?,
                            equal: paths(&f.assertions.equal)?,
                            different: paths(&f.assertions.different)?,
                        },
                        schema_checks: SchemaChecks {
                            answers: f.schema_checks.answers.clone(),
                            reports: f.schema_checks.reports.clone(),
                            issues: f.schema_checks.issues.clone(),
                        },
                        in_production: f
                            .in_production
                            .iter()
                            .map(|(name, value)| (name.clone(), value.clone()))
                            .collect(),
                        unclear_places: cc.regex(&f.unclear_places)?,
                        public_texts: cc.regex(&f.public_texts)?,
                        words: cc.regex(&f.words)?,
                        generated: cc.regex(&f.generated)?,
                    }),
                }
            }
            PredSpec::RequestNonce(n) => Predicate::RequestNonce {
                cap: Cap::from(&n.capture),
                names: RequestNames {
                    nonce: cc.regex(&n.nonce)?,
                    time: cc.regex(&n.time)?,
                    signer: cc.regex(&n.signer)?,
                    sign_in: cc.regex(&n.sign_in)?,
                    signing: cc.regex(&n.signing)?,
                    conversions: cc.regex(&n.conversions)?,
                    secret: cc.regex(&n.secret)?,
                },
            },
            PredSpec::OtherUse(u) => Predicate::OtherUse {
                cap: Cap::from(&u.capture),
                mark: Mark {
                    conversions: cc.regex(&u.conversions)?,
                    holders: cc.paths(&u.holders)?,
                },
            },
            PredSpec::CertificateRead(c) => {
                // A name that the library does not have matches nothing.
                let names = |r: &Option<String>| cc.regex(r.as_deref().unwrap_or("^$"));
                Predicate::CertificateRead(CertificateUse {
                    contexts: (!c.contexts.is_empty())
                        .then(|| cc.paths(&c.contexts))
                        .transpose()?,
                    opens: names(&c.opens)?,
                    prepares: names(&c.prepares)?,
                    connects: cc.paths(&c.connects)?,
                    receives: names(&c.receives)?,
                    reads: cc.regex(&c.reads)?,
                    facts: cc.regex(&c.facts)?,
                    settles: cc.regex(&c.settles)?,
                    calls: names(&c.calls)?,
                    closes: cc.regex(&c.closes)?,
                    sends: names(&c.sends)?,
                    listeners: names(&c.listeners)?,
                    events: names(&c.events)?,
                    endings: names(&c.endings)?,
                    trusts: cc.regex(&c.trusts)?,
                    stores: cc.regex(&c.stores)?,
                })
            }
            PredSpec::LocalTarget(t) => Predicate::LocalTarget(LocalTarget {
                calls: cc.paths(&t.calls)?,
                hosts: cc.regex(&t.hosts)?,
                fields: cc.regex(&t.fields)?,
                elsewhere: cc.regex(&t.elsewhere)?,
            }),
            PredSpec::FunctionCalls(f) => {
                if f.args.iter().any(|a| a.capture.is_some()) {
                    return Err(
                        "`function_calls` tests its own call; `args` take no `capture`".to_string(),
                    );
                }
                Predicate::FunctionCalls {
                    pats: cc.paths(&f.is.to_vec())?,
                    args: f
                        .args
                        .iter()
                        .map(|a| ArgTest::compile(a, cc))
                        .collect::<Result<Vec<_>, _>>()?,
                }
            }
            PredSpec::DefinitionUses(p) => Predicate::DefinitionUses(cc.paths(&p.to_vec())?),
            PredSpec::DefinitionInFile(true) => Predicate::DefinitionInFile,
            PredSpec::DefinitionInFile(false) => {
                return Err("write `not: { definition_in_file: true }`".into());
            }
            PredSpec::GuardedBy(v) => {
                if v.capture.is_some() {
                    return Err("`guarded_by` tests a condition; it takes no `capture`".into());
                }
                Predicate::GuardedBy(ValueTest::compile(v, cc)?)
            }
            PredSpec::EnumEntry(c) => Predicate::EnumEntry {
                cap: Cap::from(&c.capture),
            },
            PredSpec::LabelsName(l) => Predicate::LabelsName {
                cap: Cap::from(&l.capture),
                name: Cap::Named(l.name.clone()),
                compares: cc.regex(&l.compares)?,
            },
            PredSpec::StaysAName(s) => Predicate::StaysAName {
                cap: Cap::from(&s.capture),
                name: Cap::Named(s.name.clone()),
                form: cc.regex(&s.form)?,
                compares: cc.regex(&s.compares)?,
                takes: s.takes.as_deref().map(|t| cc.regex(t)).transpose()?,
            },
            PredSpec::LabelsClass(l) => Predicate::LabelsClass {
                cap: Cap::from(&l.capture),
                key: Cap::Named(l.key.clone()),
            },
            PredSpec::PicksAKind(c) => Predicate::PicksAKind {
                cap: Cap::from(&c.capture),
            },
            PredSpec::Table(t) => Predicate::Table {
                cap: Cap::from(&t.capture),
                kinds: t.holds.to_vec(),
            },
            PredSpec::Unspaced(u) => Predicate::Unspaced {
                cap: Cap::from(&u.capture),
                readings: u.reads_as.to_vec(),
            },
            PredSpec::OnlyReads(o) => {
                if o.fields.is_empty() {
                    return Err("`only_reads` needs `fields`".into());
                }
                Predicate::OnlyReads {
                    cap: Cap::from(&o.capture),
                    fields: o.fields.clone(),
                }
            }
            PredSpec::Any(ps) => Predicate::Any(compile_list(ps, cc)?),
            PredSpec::All(ps) => Predicate::All(compile_list(ps, cc)?),
            PredSpec::Not(p) => Predicate::Not(Box::new(Predicate::compile(p, cc, false)?)),
        })
    }

    /// Is this a requirement predicate, or does it hold one? Requirements stand only at the
    /// top level of a rule's `requires`.
    pub(crate) fn has_requirement(&self) -> bool {
        match self {
            Predicate::SecurityUse { .. } | Predicate::OtherUse { .. } => true,
            Predicate::Any(ps) | Predicate::All(ps) => ps.iter().any(Predicate::has_requirement),
            Predicate::Not(p) => p.has_requirement(),
            _ => false,
        }
    }

    /// Does this predicate find the setting that switches the match on? Such a context stands
    /// only in a rule's `plausible`.
    pub(crate) fn finds_switch(&self) -> bool {
        match self {
            Predicate::Switched { .. } => true,
            Predicate::Any(ps) | Predicate::All(ps) => ps.iter().any(Predicate::finds_switch),
            Predicate::Not(p) => p.finds_switch(),
            _ => false,
        }
    }

    /// Does this predicate ask who calls the function around the match? The other files can take
    /// the answer back, so such a context stands only in a rule's `plausible` too.
    pub(crate) fn asks_callers(&self) -> bool {
        match self {
            Predicate::TokenGiven { .. } => true,
            Predicate::Any(ps) | Predicate::All(ps) => ps.iter().any(Predicate::asks_callers),
            Predicate::Not(p) => p.asks_callers(),
            _ => false,
        }
    }

    /// Does this predicate ask what the value of an option comes to? It stands only in `where`.
    pub(crate) fn asks_value(&self) -> bool {
        match self {
            Predicate::ComesTo { .. } => true,
            Predicate::Any(ps) | Predicate::All(ps) => ps.iter().any(Predicate::asks_value),
            Predicate::Not(p) => p.asks_value(),
            _ => false,
        }
    }

    /// Does this predicate ask whether a text takes the place of a secret nobody has set?
    pub(crate) fn asks_fallback(&self) -> bool {
        matches!(self, Predicate::PublishedFallback { .. })
    }

    /// The token libraries this predicate refers to.
    pub(crate) fn token_libraries(&self, out: &mut Vec<String>) {
        match self {
            Predicate::TokenUse { library, .. }
            | Predicate::TokenFrom { library, .. }
            | Predicate::TokenGiven { library, .. }
            | Predicate::FileVerifies { library }
            | Predicate::FunctionVerifies { library }
            | Predicate::ObjectVerifies { library } => out.push(library.clone()),
            Predicate::Any(ps) | Predicate::All(ps) => {
                ps.iter().for_each(|p| p.token_libraries(out));
            }
            Predicate::Not(p) => p.token_libraries(out),
            _ => {}
        }
    }

    /// Capture names this predicate refers to.
    pub(crate) fn captures(&self, out: &mut Vec<String>) {
        let mut push = |c: &Cap| {
            if let Cap::Named(n) = c {
                out.push(n.clone());
            }
        };
        match self {
            Predicate::Path { cap, .. }
            | Predicate::Arg { cap, .. }
            | Predicate::Value { cap, .. }
            | Predicate::Name { cap, .. }
            | Predicate::Context { cap, .. }
            | Predicate::Within { cap, .. }
            | Predicate::Truncated { cap, .. }
            | Predicate::Hashed { cap, .. }
            | Predicate::EnumEntry { cap }
            | Predicate::Table { cap, .. }
            | Predicate::Unspaced { cap, .. }
            | Predicate::LabelsName { cap, .. }
            | Predicate::PicksAKind { cap }
            | Predicate::OnlyReads { cap, .. }
            | Predicate::SecurityUse { cap, .. }
            | Predicate::ComesTo { cap, .. }
            | Predicate::Switched { cap, .. }
            | Predicate::TokenUse { cap, .. }
            | Predicate::TokenFrom { cap, .. }
            | Predicate::TokenGiven { cap, .. }
            | Predicate::PublishedFallback { cap, .. }
            | Predicate::RequestNonce { cap, .. }
            | Predicate::OtherUse { cap, .. }
            | Predicate::Redos { cap } => push(cap),
            Predicate::Secret {
                cap,
                name,
                compared,
                ..
            } => {
                push(cap);
                out.extend(name.iter().chain(compared).cloned());
            }
            Predicate::LabelsClass { cap, key } | Predicate::StaysAName { cap, name: key, .. } => {
                push(cap);
                push(key);
            }
            Predicate::Any(ps) | Predicate::All(ps) => ps.iter().for_each(|p| p.captures(out)),
            Predicate::Not(p) => p.captures(out),
            Predicate::Scope { .. }
            | Predicate::FileImports(_)
            | Predicate::FileCalls(_)
            | Predicate::FileVerifies { .. }
            | Predicate::FileText(_)
            | Predicate::FunctionCalls { .. }
            | Predicate::DefinitionUses(_)
            | Predicate::DefinitionInFile
            | Predicate::GuardedBy(_)
            | Predicate::CertificateRead(_)
            | Predicate::LocalTarget(_)
            | Predicate::FunctionVerifies { .. }
            | Predicate::ObjectVerifies { .. } => {}
        }
    }

    /// Evaluate over one match. A `secret` predicate records the masked secret in `out`.
    pub(crate) fn eval(&self, cx: &MatchContext<'_, '_>, out: &mut MatchOut) -> bool {
        let src = cx.unit.src;
        let lang = cx.unit.lang();
        match self {
            Predicate::Path {
                cap,
                pats,
                imported,
            } => cx.node(cap).is_some_and(|n| {
                cx.unit
                    .resolve(n)
                    .is_some_and(|r| (!*imported || r.via != Via::Global) && pats.matches(&r.path))
            }),
            Predicate::Arg { cap, test } => {
                cx.node(cap).is_some_and(|call| test.holds(call, cx, out))
            }
            Predicate::Value { cap, test } => cx.node(cap).is_some_and(|n| test.eval(n, cx, out)),
            Predicate::Name { cap, test } => cx
                .node(cap)
                .and_then(|n| name_of(n, src, lang))
                .is_some_and(|name| test.test(&[name])),
            Predicate::Within { cap, test } => cx.node(cap).is_some_and(|n| {
                let names = cx
                    .unit
                    .index()
                    .enclosing_names(n.start_byte(), n.end_byte());
                test.test(&names)
            }),
            Predicate::Context {
                cap,
                test,
                call_sites,
            } => cx.node(cap).is_some_and(|n| {
                let idx = cx.unit.index();
                let (names, returned_by) = idx.context(n.start_byte(), n.end_byte());
                match test.decide(&names) {
                    Some(answer) => answer,
                    None if *call_sites => returned_by.is_some_and(|def| {
                        let mut w = Walk::new(cx.unit);
                        let answer = value_uses::call_site_names(&mut w, def)
                            .is_some_and(|sites| sites.iter().any(|names| test.test(names)));
                        out.bounded |= w.bounded();
                        answer
                    }),
                    None => false,
                }
            }),
            Predicate::Scope {
                kind,
                test,
                module_level,
            } => {
                let (s, e) = (cx.report.start_byte(), cx.report.end_byte());
                let idx = cx.unit.index();
                if let Some(want) = module_level
                    && idx.def_at(s, e).is_none() != *want
                {
                    return false;
                }
                match test {
                    Some(t) => t.test(&idx.scope_names(s, e, *kind)),
                    None => true,
                }
            }
            Predicate::FileImports(p) => cx.file.imports_any(p),
            Predicate::FileCalls(p) => cx.file.calls_any(p),
            Predicate::FileText(re) => re.is_match(cx.file.bytes),
            Predicate::Secret {
                cap,
                name,
                placeholders,
                generic,
                compared,
            } => {
                let Some(mut node) = cx.node(cap) else {
                    return false;
                };
                // A name standing for a module constant is tested as the constant's literal;
                // the masked range is the literal's, where the constant is bound.
                if syntax::unwrap_expr(node).kind() == "identifier" {
                    let mut w = Walk::new(cx.unit);
                    let constant = value_uses::module_constant(&mut w, node);
                    out.bounded |= w.bounded();
                    match constant {
                        Some(c) => node = c,
                        None => return false,
                    }
                }
                let Some(lit) = string_literal(node, src, lang) else {
                    return false;
                };
                let name = name
                    .as_ref()
                    .and_then(|n| cx.node(&Cap::Named(n.clone())))
                    .and_then(|n| name_of(n, src, lang));
                // A literal compared with the name is the credential the code accepts, whatever
                // its shape, so the generic shape filters do not apply. A placeholder, reference
                // or template (`"${API_KEY}"`) is still not one: the comparison rejects an
                // unconfigured value. Nor is a word that names a mode (`"true"`, `"no-auth"`).
                let is_compared = compared
                    .as_ref()
                    .is_some_and(|c| cx.node(&Cap::Named(c.clone())).is_some());
                let check = Check {
                    placeholders: *placeholders,
                    markers: false,
                    generic: *generic && !is_compared,
                    modes: *generic,
                };
                // Up to three characters name a kind, a grade or a zone. Even a PIN has four.
                if is_compared && lit.value.chars().count() <= 3 {
                    return false;
                }
                if !cx.secrets.accept(&lit.value, check, name.as_deref()) {
                    // A comparison with a text that somebody was meant to replace asks whether
                    // somebody did. In every other place the program works with the text.
                    let around = || Around {
                        keys: Tables::around(cx.unit, node)
                            .map(|tables| tables.names_at(lit.content.start))
                            .unwrap_or_default(),
                        classes: cx.unit.index().scope_names(
                            node.start_byte(),
                            node.end_byte(),
                            Some(DefKind::Class),
                        ),
                    };
                    let example = (*placeholders && !is_compared)
                        .then(|| {
                            let (path, name) = (cx.file.path, name.as_deref());
                            cx.secrets.published_example(path, &lit.value, name, around)
                        })
                        .flatten();
                    let Some(example) = example else {
                        return false;
                    };
                    match example.cause {
                        Some(cause) => {
                            out.held = Some(Held {
                                cause,
                                note: example.note.to_string(),
                                switch: None,
                            });
                        }
                        None => out.remark = Some(example.note.to_string()),
                    }
                }
                out.secret = Some(SecretFilter::mask(&lit.value, lit.content));
                true
            }
            Predicate::Redos { cap } => cx
                .node(cap)
                .is_some_and(|n| regex_literal_is_vulnerable(n, cx, out)),
            Predicate::Truncated {
                cap,
                methods,
                conversions,
            } => cx.node(cap).is_some_and(|n| {
                let conversion = |call: Node<'_>| {
                    conversions.as_ref().is_some_and(|paths| {
                        call.child_by_field_name("function")
                            .or_else(|| call.child_by_field_name("constructor"))
                            .and_then(|f| cx.unit.resolve(f))
                            .is_some_and(|r| paths.matches(&r.path))
                    })
                };
                let mut w = Walk::new(cx.unit);
                let answer = value_uses::is_truncated(
                    &mut w,
                    n,
                    &Truncation {
                        methods,
                        conversion: &conversion,
                    },
                );
                out.bounded |= w.bounded();
                answer
            }),
            Predicate::Hashed {
                cap,
                updates,
                digests,
                names,
                labels,
            } => cx.node(cap).is_some_and(|n| {
                let want = match names {
                    Some(re) => HashedInputs::Named(re),
                    None => HashedInputs::Constant,
                };
                // A constant someone could have chosen as a secret (a passphrase hashed into a
                // key) is not harmless, unless it reads as a label.
                let chosen = Check {
                    placeholders: false,
                    markers: false,
                    generic: true,
                    modes: true,
                };
                let harmless = |v: &str| {
                    !cx.secrets.accept(v, chosen, None)
                        || labels.as_ref().is_some_and(|l| l.qualifies(v))
                };
                let mut w = Walk::new(cx.unit);
                let answer = value_uses::hashed_inputs_are(
                    &mut w,
                    n,
                    &Hashing {
                        updates,
                        digests,
                        harmless: &harmless,
                    },
                    &want,
                );
                out.bounded |= w.bounded();
                answer
            }),
            Predicate::OnlyReads { cap, fields } => cx.node(cap).is_some_and(|n| {
                let mut w = Walk::new(cx.unit);
                let answer = value_uses::only_reads(&mut w, n, fields);
                out.bounded |= w.bounded();
                answer
            }),
            Predicate::SecurityUse { cap, check } => cx.node(cap).is_some_and(|n| {
                let mut w = Walk::new(cx.unit);
                let found = security_use::check(&mut w, n, check);
                if w.bounded() {
                    out.kept = true;
                    return true;
                }
                match found {
                    Found::Use => true,
                    Found::NoUse => false,
                    Found::NoUseHere(functions) => {
                        out.returned_by = functions;
                        true
                    }
                }
            }),
            Predicate::ComesTo { cap, check } => {
                let (Some(n), Some(c)) = (cx.node(cap), cx.configuration) else {
                    return false;
                };
                let mut w = Walk::new(cx.unit);
                let value =
                    settings::option_value(&mut w, cx.report, n, check, c, cx.other_files());
                out.bounded |= w.bounded();
                let Some(value) = value else {
                    return false;
                };
                let note = value.note(&check.option);
                let (switch, default) = match value {
                    OptionValue::ByDefault(settings) => (None, Some(settings)),
                    OptionValue::OutsideProduction(settings) => (Some(Switch::by(settings)), None),
                    OptionValue::Switched(switch) => (Some(switch), None),
                };
                out.present = default
                    .filter(|settings| !settings.is_empty())
                    .map(|settings| PresentBySetting {
                        note: note.clone(),
                        settings,
                        value: None,
                    });
                out.held = switch.map(|switch| Held {
                    cause: BlockingCause::ConfiguredSetting,
                    note,
                    switch: Some(switch),
                });
                true
            }
            Predicate::Switched { cap, check } => {
                let (Some(n), Some(configuration)) = (cx.node(cap), cx.configuration) else {
                    return false;
                };
                let mut w = Walk::new(cx.unit);
                let others = cx.other_files();
                let switch = settings::switch_around(&mut w, n, check, configuration, others);
                out.bounded |= w.bounded();
                let found = switch.is_some();
                out.switch = switch;
                found
            }
            Predicate::TokenUse { cap, library, is } => {
                let Some((n, tokens)) = cx.node(cap).zip(cx.tokens) else {
                    return false;
                };
                let Some(library) = tokens.libraries.get(library) else {
                    return false;
                };
                let found = cx.unit.token_use(address(library), n, || {
                    let mut w = Walk::new(cx.unit);
                    let cut = Cell::new(false);
                    let calls = token_calls(cx, cx.unit, library);
                    let found =
                        tokens::token_use(&mut w, n, library, tokens, &calls, &|call, entry| {
                            is_token_call(cx, cx.unit, call, entry, &cut)
                        });
                    (!w.bounded() && !cut.get() && !calls.bounded).then_some(found)
                });
                out.bounded |= found.is_none();
                found == Some(*is)
            }
            Predicate::TokenFrom { cap, library, is } => {
                let Some((n, tokens)) = cx.node(cap).zip(cx.tokens) else {
                    return false;
                };
                let Some(library) = tokens.libraries.get(library) else {
                    return false;
                };
                let found = cx.unit.token_origin(address(library), n, || {
                    let mut w = Walk::new(cx.unit);
                    let cut = Cell::new(false);
                    let calls = token_calls(cx, cx.unit, library);
                    let found =
                        tokens::comes_from(&mut w, n, library, tokens, &calls, &|call, entry| {
                            is_token_call(cx, cx.unit, call, entry, &cut)
                        });
                    (!w.bounded() && !cut.get() && !calls.bounded).then_some(found)
                });
                out.bounded |= found.is_none();
                found == Some(Some(*is))
            }
            Predicate::TokenGiven { cap, library } => {
                let Some((n, tokens)) = cx.node(cap).zip(cx.tokens) else {
                    return false;
                };
                let Some(library) = tokens.libraries.get(library) else {
                    return false;
                };
                let mut w = Walk::new(cx.unit);
                let cut = Cell::new(false);
                let calls = token_calls(cx, cx.unit, library);
                let found = tokens::only_given(
                    &mut w,
                    n,
                    library,
                    tokens,
                    &calls,
                    &|call, entry| is_token_call(cx, cx.unit, call, entry, &cut),
                    cx.other_files(),
                );
                let cut = w.bounded() || cut.get();
                out.bounded |= cut;
                let Some(switch) = found.filter(|_| !cut) else {
                    return false;
                };
                // A question that was not asked, or not answered in full, leaves the finding
                // listed, and the ledger says why.
                out.bounded |= switch.is_unread(cx.file.answers);
                out.switch = Some(switch);
                true
            }
            Predicate::PublishedFallback { cap, check } => {
                let (Some(n), Some(c)) = (cx.node(cap), cx.configuration) else {
                    return false;
                };
                let mut w = Walk::new(cx.unit);
                let found =
                    settings::published_fallback(&mut w, n, check, c, cx.secrets, cx.file.path);
                out.bounded |= w.bounded();
                let Some(found) = found else {
                    return false;
                };
                let note = found.note().to_string();
                out.secret = Some(SecretFilter::mask(&found.text, found.range));
                if found.standing == Standing::Used {
                    out.present = Some(PresentBySetting {
                        note,
                        settings: found.setting,
                        value: None,
                    });
                } else {
                    out.held = Some(Held {
                        cause: match found.standing {
                            Standing::OutsideProduction => BlockingCause::ConfiguredSetting,
                            _ => BlockingCause::AssumedSafeUse,
                        },
                        note,
                        switch: Some(Switch::by(found.setting)),
                    });
                }
                true
            }
            Predicate::RequestNonce { cap, names } => cx.node(cap).is_some_and(|n| {
                let mut w = Walk::new(cx.unit);
                let answer = request_nonce::is_request_nonce(&mut w, n, names);
                out.bounded |= w.bounded();
                answer
            }),
            Predicate::OtherUse { cap, mark } => cx.node(cap).is_some_and(|n| {
                let mut w = Walk::new(cx.unit);
                let only_recognised = own_mark::only_recognised(&mut w, n, mark);
                out.kept |= w.bounded();
                !only_recognised
            }),
            Predicate::CertificateRead(names) => {
                let mut w = Walk::new(cx.unit);
                let answer = certificate_read::only_reads_certificate(&mut w, cx.report, names);
                out.bounded |= w.bounded();
                answer
            }
            Predicate::LocalTarget(names) => {
                let mut w = Walk::new(cx.unit);
                let answer = local_address::connects_to_this_computer(&mut w, cx.report, names);
                out.bounded |= w.bounded();
                answer
            }
            Predicate::FileVerifies { library } => {
                let Some(library) = cx.tokens.and_then(|t| t.libraries.get(library)) else {
                    return false;
                };
                cx.file.units.iter().any(|unit| {
                    let calls = token_calls(cx, unit, library);
                    out.bounded |= calls.bounded;
                    !calls.verifying.is_empty()
                })
            }
            Predicate::FunctionCalls { pats, args } => {
                let mut w = Walk::new(cx.unit);
                let answer = surroundings::function_calls(&mut w, cx.report, &mut |call| {
                    call.child_by_field_name("function")
                        .and_then(|f| cx.unit.resolve(f))
                        .is_some_and(|r| pats.matches(&r.path))
                        && args.iter().all(|a| a.holds(call, cx, out))
                });
                out.bounded |= w.bounded();
                answer
            }
            Predicate::DefinitionUses(pats) => {
                let mut w = Walk::new(cx.unit);
                let answer = surroundings::definition_uses(&mut w, cx.report, &mut |n| {
                    cx.unit.resolve(n).is_some_and(|r| pats.matches(&r.path))
                });
                out.bounded |= w.bounded();
                answer
            }
            Predicate::DefinitionInFile => {
                let mut w = Walk::new(cx.unit);
                let answer = surroundings::definition_in_file(&mut w, cx.report);
                out.bounded |= w.bounded();
                answer
            }
            Predicate::GuardedBy(test) => {
                let mut w = Walk::new(cx.unit);
                let answer = surroundings::guarded_by(&mut w, cx.report, &mut |condition| {
                    test.eval(condition, cx, out)
                });
                out.bounded |= w.bounded();
                answer
            }
            Predicate::FunctionVerifies { library } => {
                let Some(library) = cx.tokens.and_then(|t| t.libraries.get(library)) else {
                    return false;
                };
                let mut w = Walk::new(cx.unit);
                let Some(function) = function_around(&mut w, cx.report) else {
                    out.bounded = true;
                    return true;
                };
                let around = function.unwrap_or_else(|| cx.unit.parsed.root());
                let (start, end) = (around.start_byte(), around.end_byte());
                cx.unit.calls_within(start, end).iter().any(|call| {
                    // The call that decodes the token is none, nor is one around it.
                    let decodes = call.start_byte() <= cx.report.start_byte()
                        && cx.report.end_byte() <= call.end_byte();
                    let verifies = |v: &TokenCall| calls_one_of(cx.unit, *call, &v.calls);
                    !decodes && library.verified_by.iter().any(verifies)
                })
            }
            Predicate::ObjectVerifies { library } => {
                let Some(library) = cx.tokens.and_then(|t| t.libraries.get(library)) else {
                    return false;
                };
                let mut w = Walk::new(cx.unit);
                let cut = Cell::new(false);
                let calls = token_calls(cx, cx.unit, library);
                let found = tokens::is_verified_by_object(
                    &mut w,
                    cx.report,
                    library,
                    &calls,
                    &|call, entry| is_token_call(cx, cx.unit, call, entry, &cut),
                );
                let cut = w.bounded() || cut.get() || calls.bounded;
                out.bounded |= cut;
                found && !cut
            }
            Predicate::EnumEntry { cap } => cx
                .node(cap)
                .is_some_and(|n| syntax::is_enum_entry(n, src, lang)),
            Predicate::LabelsName {
                cap,
                name,
                compares,
            } => {
                let (Some(value), Some(name)) = (cx.node(cap), cx.node(name)) else {
                    return false;
                };
                if !is_plain_variable(cx.unit, name) {
                    return false;
                }
                let (Some(value), Some(name)) =
                    (string_literal(value, src, lang), name_of(name, src, lang))
                else {
                    return false;
                };
                repeats_part_of_name(&name, &value.value)
                    && !is_compared(cx.unit, &name, compares, Asked::Compared, out)
            }
            Predicate::StaysAName {
                cap,
                name,
                form,
                compares,
                takes,
            } => {
                let (Some(value), Some(name)) = (cx.node(cap), cx.node(name)) else {
                    return false;
                };
                if !is_written_like(cx.unit, value, form) {
                    return false;
                }
                let asked = Asked::HandedOn(takes.as_ref());
                match name_holder(cx.unit, name, form, out) {
                    Holder::Variable(name) => name_of(name, src, lang)
                        .is_some_and(|name| !is_compared(cx.unit, &name, compares, asked, out)),
                    Holder::Member => true,
                    Holder::Other => false,
                }
            }
            Predicate::LabelsClass { cap, key } => match (cx.node(cap), cx.node(key)) {
                (Some(value), Some(key)) => labels::labels_class(cx.unit, key, value),
                _ => false,
            },
            Predicate::PicksAKind { cap } => cx
                .node(cap)
                .zip(cx.tables)
                .is_some_and(|(value, t)| labels::picks_a_kind(cx.unit, value, &t.companions)),
            Predicate::Table { cap, kinds } => cx
                .node(cap)
                .and_then(|n| cx.table_kind(n))
                .is_some_and(|kind| kinds.contains(&kind)),
            Predicate::Unspaced { cap, readings } => cx
                .node(cap)
                .and_then(|n| string_literal(n, src, lang))
                .and_then(|value| cx.secrets.unspaced(&value.value))
                .is_some_and(|reading| readings.contains(&reading)),
            Predicate::Any(ps) => ps.iter().any(|p| p.eval(cx, out)),
            Predicate::All(ps) => ps.iter().all(|p| p.eval(cx, out)),
            Predicate::Not(p) => {
                let mut inner = MatchOut::default();
                let holds = p.eval(cx, &mut inner);
                out.bounded |= inner.bounded;
                !holds
            }
        }
    }
}

/// Most places read in one unit, where names occur and around those, to see whether they are compared.
const MAX_COMPARED_PLACES: usize = 10_000;

/// Is `name` a plain variable that the statement around it gives a value? The members of a class,
/// the entries of an object and the arguments of a call are read under other names.
fn is_plain_variable<'a>(unit: &UnitContext<'a>, name: Node<'a>) -> bool {
    let Some(binding) = unit.parent(name).filter(|_| name.kind() == "identifier") else {
        return false;
    };
    let bound = match binding.kind() {
        "variable_declarator" => binding.child_by_field_name("name"),
        "assignment" => binding.child_by_field_name("left"),
        _ => None,
    };
    if bound != Some(name) {
        return false;
    }
    let mut node = binding;
    while let Some(parent) = unit.parent(node) {
        match parent.kind() {
            "class_definition" => return false,
            kind if value_uses::is_function(kind) => return true,
            _ => node = parent,
        }
    }
    true
}

/// What holds a string literal that is written like a name of the code.
enum Holder<'a> {
    /// A plain variable, or a dictionary in one.
    Variable(Node<'a>),
    /// A dictionary in a member of a class, which is read under other names.
    Member,
    /// Something else: an argument, a member, an entry beside other values.
    Other,
}

/// Is `value` a string literal of this form?
fn is_written_like(unit: &UnitContext<'_>, value: Node<'_>, form: &Regex) -> bool {
    string_literal(value, unit.src, unit.lang()).is_some_and(|s| form.is_match(&s.value))
}

/// Most containers between an entry and the statement that binds them.
const MAX_CONTAINERS: usize = 64;

/// What holds the string literal that `name`, a variable or the key of an entry, names. An entry
/// counts when all the values of its dictionary are written like names (`form`): one beside a user
/// and a host is a setting.
fn name_holder<'a>(
    unit: &UnitContext<'a>,
    name: Node<'a>,
    form: &Regex,
    out: &mut MatchOut,
) -> Holder<'a> {
    if is_plain_variable(unit, name) {
        return Holder::Variable(name);
    }
    let entry = unit.parent(name).filter(|p| p.kind() == "pair");
    let table = entry
        .and_then(|e| unit.parent(e))
        .filter(|t| t.kind() == "dictionary");
    let Some(table) = table else {
        return Holder::Other;
    };
    let are_names = || {
        syntax::named_children(table).into_iter().all(|entry| {
            let value = entry.child_by_field_name("value");
            value.is_some_and(|v| is_written_like(unit, v, form))
        })
    };
    if !unit.values_alike(address(form), table, are_names) {
        return Holder::Other;
    }
    let mut node = table;
    for _ in 0..MAX_CONTAINERS {
        let Some(parent) = unit.parent(node) else {
            return Holder::Other;
        };
        match parent.kind() {
            "dictionary" | "pair" | "list" | "tuple" | "set" | "parenthesized_expression" => {
                node = parent;
            }
            "assignment" if parent.child_by_field_name("right") == Some(node) => {
                return match parent.child_by_field_name("left") {
                    Some(left) if is_plain_variable(unit, left) => Holder::Variable(left),
                    Some(left) if left.kind() == "identifier" => Holder::Member,
                    _ => Holder::Other,
                };
            }
            _ => return Holder::Other,
        }
    }
    out.bounded = true;
    Holder::Other
}

/// Which uses of a variable a question looks for.
#[derive(Clone, Copy)]
enum Asked<'r> {
    /// Its value is compared. A function that is given it with other values reads it as a label.
    Compared,
    /// Its value is compared, goes to a function other than these, or into a text or an entry, as
    /// a password goes to a database.
    HandedOn(Option<&'r Regex>),
}

/// Is what the variable `name` stands for compared with another value somewhere in the unit, or
/// used in another way that is `asked` for?
///
/// The answer is remembered, and all the questions about one unit share one bound. Past it, and
/// where the unit has more names than its index holds, the answer is yes.
fn is_compared(
    unit: &UnitContext<'_>,
    name: &str,
    compares: &Regex,
    asked: Asked<'_>,
    out: &mut MatchOut,
) -> bool {
    let mut known = unit.compared.borrow_mut();
    let question = (address(compares), name.to_string());
    if let Some(answer) = known.answers.get(&question) {
        return *answer;
    }
    if !unit.names().is_complete() || known.places >= MAX_COMPARED_PLACES {
        out.bounded = true;
        return true;
    }
    let answer = compares_name(unit, name, compares, asked, &mut known.places);
    if known.places >= MAX_COMPARED_PLACES {
        out.bounded = true;
        return true;
    }
    known.answers.insert(question, answer);
    answer
}

/// Compared: by an operator, by a function whose last name matches `compares`, as a case of a
/// `switch` or as the key of a table that something is looked up in.
///
/// The name may stand there in a text that is built with it (`f"Bearer {NAME}"`), in a list or an
/// object, or converted (`NAME.encode()`, `Buffer.from(NAME)`), and any of these may have been
/// given to a variable first. A call that is given nothing else than the name and literals works
/// on its value; one that is given more (`make_token(member, NAME)`) reads it as a label. Where the
/// value goes to a member or out of its function, the answer is yes, since it is read under
/// another name from there on. So it is when `places` reaches [`MAX_COMPARED_PLACES`].
///
/// A question whether the value is handed on ([`Asked::HandedOn`]) is answered with no only when
/// every use is known to leave it a name: a list of names, or a function that takes one.
fn compares_name(
    unit: &UnitContext<'_>,
    name: &str,
    compares: &Regex,
    asked: Asked<'_>,
    places: &mut usize,
) -> bool {
    let calls = |call: Node<'_>, functions: &Regex| {
        call.child_by_field_name("function")
            .and_then(|f| name_of(f, unit.src, unit.lang()))
            .is_some_and(|f| functions.is_match(&normalize_name(&f)))
    };
    let calls_a_comparison = |call: Node<'_>| calls(call, compares);
    let (asks_all, takes) = match asked {
        Asked::Compared => (false, None),
        Asked::HandedOn(takes) => (true, takes),
    };
    let takes_names = |call: Node<'_>| takes.is_some_and(|takes| calls(call, takes));
    let mut seen = BTreeSet::from([name.to_string()]);
    let mut names = vec![name.to_string()];
    while let Some(name) = names.pop() {
        for place in unit.names().occurrences(name.as_bytes()) {
            let mut node = place;
            while let Some(parent) = unit.parent(node) {
                *places += 1;
                if *places >= MAX_COMPARED_PLACES {
                    return true;
                }
                let is = |field: &str| parent.child_by_field_name(field) == Some(node);
                let goes_on = match parent.kind() {
                    "comparison_operator" | "switch_case" | "case_pattern" => return true,
                    "binary_expression" => {
                        let operator = parent.child_by_field_name("operator");
                        match operator.map_or("", |o| o.kind()) {
                            "==" | "===" | "!=" | "!==" | "in" => return true,
                            "+" | "||" | "&&" | "??" => true,
                            _ => false,
                        }
                    }
                    "argument_list" | "arguments" => {
                        let call = unit.parent(parent);
                        if call.is_some_and(calls_a_comparison) {
                            return true;
                        }
                        if asks_all && !call.is_some_and(takes_names) {
                            return true;
                        }
                        if asks_all {
                            break;
                        }
                        let on_its_value = has_only_literals_beside(unit, parent, node);
                        if let Some(call) = call.filter(|_| on_its_value) {
                            node = call;
                            continue;
                        }
                        false
                    }
                    // A method of the value: `NAME.encode()`, `NAMES.includes(given)`.
                    "call" | "call_expression" => {
                        if calls_a_comparison(parent) {
                            return true;
                        }
                        is("function") && !takes_names(parent)
                    }
                    "attribute" | "member_expression" => is("object"),
                    // In a text or an entry the value goes wherever that goes.
                    "interpolation" | "pair" if asks_all => return true,
                    // Two lists of names are one.
                    "binary_operator" if asks_all => match node.kind() {
                        "list" | "tuple" | "set" | "binary_operator" => true,
                        _ => return true,
                    },
                    "subscript" if asks_all && !is("value") => return true,
                    "subscript" => is("value"),
                    "subscript_expression" => is("object"),
                    "pair" if is("key") => return true,
                    "computed_property_name" => return true,
                    // The value stays what it is, or a list of names grows by it.
                    "expression_statement" | "global_statement" | "nonlocal_statement"
                        if asks_all =>
                    {
                        false
                    }
                    "augmented_assignment" if !asks_all || is("left") => false,
                    "assignment"
                    | "augmented_assignment"
                    | "variable_declarator"
                    | "assignment_expression"
                    | "named_expression" => {
                        let target = parent
                            .child_by_field_name("left")
                            .or_else(|| parent.child_by_field_name("name"));
                        match target {
                            Some(t) if t == node => {}
                            // A member of a class is read under another name.
                            Some(t)
                                if asks_all
                                    && parent.kind() == "assignment"
                                    && !is_plain_variable(unit, t) =>
                            {
                                return true;
                            }
                            Some(t) if t.kind() == "identifier" => {
                                let variable = syntax::text(t, unit.src).into_owned();
                                if seen.insert(variable.clone()) {
                                    names.push(variable);
                                }
                            }
                            _ => return true,
                        }
                        false
                    }
                    "return_statement" | "yield" | "yield_expression" => return true,
                    "arrow_function" | "lambda" if is("body") => return true,
                    "for_statement" | "for_in_statement" | "for_in_clause" if is("right") => {
                        return true;
                    }
                    "binary_operator"
                    | "boolean_operator"
                    | "conditional_expression"
                    | "ternary_expression"
                    | "interpolation"
                    | "string"
                    | "concatenated_string"
                    | "template_substitution"
                    | "template_string"
                    | "keyword_argument"
                    | "pair"
                    | "tuple"
                    | "list"
                    | "set"
                    | "array"
                    | "dictionary"
                    | "object" => true,
                    kind if value_uses::is_wrapper(kind) => true,
                    _ if asks_all => return true,
                    _ => false,
                };
                if !goes_on {
                    break;
                }
                node = parent;
            }
        }
    }
    false
}

/// Is `argument` given to a call with nothing else than one or two literals, such as what a function
/// of a text looks for and what it puts there (`re.sub("-", "", TOKEN)`)?
fn has_only_literals_beside(
    unit: &UnitContext<'_>,
    arguments: Node<'_>,
    argument: Node<'_>,
) -> bool {
    let mut cursor = arguments.walk();
    arguments.named_child_count() <= 3
        && arguments
            .named_children(&mut cursor)
            .all(|a| a == argument || string_literal(a, unit.src, unit.lang()).is_some())
}

/// What the unit remembers its answers about a library, or about a pattern of a rule, under.
fn address<T>(of: &T) -> usize {
    std::ptr::from_ref(of).addr()
}

/// The calls of the unit that verify or sign a token of the library.
fn token_calls<'a>(
    cx: &MatchContext<'_, 'a>,
    unit: &UnitContext<'a>,
    library: &TokenLibrary,
) -> Rc<TokenCalls<'a>> {
    unit.token_calls(address(library), |calls| {
        let cut = Cell::new(false);
        let entry = |call: Node<'a>| {
            let mut entries = library.verified_by.iter();
            entries.position(|v| is_token_call(cx, unit, call, v, &cut))
        };
        let verifying = calls.iter().filter_map(|c| entry(*c).map(|e| (*c, e)));
        let signing = calls
            .iter()
            .filter(|c| calls_one_of(unit, **c, &library.signed_by));
        TokenCalls {
            verifying: verifying.collect(),
            signing: signing.map(|c| c.id()).collect(),
            bounded: cut.get(),
            ..TokenCalls::default()
        }
    })
}

/// Does the call call one of these functions, by a path that starts from an import?
fn calls_one_of<'a>(unit: &UnitContext<'a>, call: Node<'a>, paths: &Paths) -> bool {
    call.child_by_field_name("function")
        .or_else(|| call.child_by_field_name("constructor"))
        .and_then(|callee| unit.resolve(callee))
        .is_some_and(|r| r.via != Via::Global && paths.matches(&r.path))
}

/// Does a call of the unit satisfy the path and the conditions of a token library's entry? Sets
/// `cut` when a work bound decided one of them.
fn is_token_call<'a>(
    cx: &MatchContext<'_, 'a>,
    unit: &UnitContext<'a>,
    call: Node<'a>,
    entry: &TokenCall,
    cut: &Cell<bool>,
) -> bool {
    let named = calls_one_of(unit, call, &entry.calls);
    if !named || entry.conditions.is_empty() {
        return named;
    }
    let inner = MatchContext {
        file: cx.file,
        unit,
        caps: &[],
        report: call,
        problem: cx.problem,
        secrets: cx.secrets,
        configuration: cx.configuration,
        tokens: cx.tokens,
        tables: cx.tables,
    };
    let mut out = MatchOut::default();
    let holds = entry.conditions.iter().all(|p| p.eval(&inner, &mut out));
    if out.bounded {
        cut.set(true);
    }
    holds
}

/// The value of a literal of a rule file.
pub(crate) fn lit_of(l: &LiteralSpec) -> Lit {
    match l {
        LiteralSpec::Bool(b) => Lit::Bool(*b),
        LiteralSpec::Int(i) => Lit::Int(*i),
        LiteralSpec::Str(s) => Lit::Str(s.clone()),
    }
}

fn compile_list(specs: &[PredSpec], cc: &CompileContext<'_>) -> Result<Vec<Predicate>, String> {
    if specs.is_empty() {
        return Err("empty predicate list".into());
    }
    specs
        .iter()
        .map(|s| Predicate::compile(s, cc, false))
        .collect()
}

/// A JavaScript regex literal (`/.../flags`) or a plain string literal holding a pattern.
/// A pattern too long to analyse is not vulnerable, and is noted in `out` for a capped row.
fn regex_literal_is_vulnerable(
    node: Node<'_>,
    cx: &MatchContext<'_, '_>,
    out: &mut MatchOut,
) -> bool {
    let src = cx.unit.src;
    let node = syntax::unwrap_expr(node);
    let pattern = if node.kind() == "regex" {
        node.child_by_field_name("pattern")
            .map(|p| syntax::text(p, src).into_owned())
    } else {
        string_literal(node, src, cx.unit.lang()).map(|s| s.value)
    };
    let Some(pattern) = pattern else {
        return false;
    };
    if redos::too_long(&pattern) {
        out.pattern_unchecked = true;
        return false;
    }
    redos::has_nested_quantifier(&pattern)
}

/// What evaluating a match produced besides the verdict.
#[derive(Default)]
pub(crate) struct MatchOut {
    /// The masked secret a `secret` predicate found.
    pub secret: Option<SecretRange>,
    /// What the message of the finding says first, when nothing holds it back.
    pub remark: Option<String>,
    /// A value-use predicate hit a work bound and answered no: the rule writes a capped row.
    pub bounded: bool,
    /// A requirement hit a work bound and kept the match: the rule writes a capped row.
    pub kept: bool,
    /// The functions whose calls in other files decide whether a requirement holds.
    pub returned_by: Vec<String>,
    /// A regex pattern was too long for the nested-quantifier check: the rule writes a capped
    /// row.
    pub pattern_unchecked: bool,
    /// The setting a `switched` predicate found.
    pub switch: Option<Switch>,
    /// What a `comes_to` predicate says of a value that turns the option off by default, and of
    /// one that does so when a setting says so.
    pub present: Option<PresentBySetting>,
    pub held: Option<Held>,
}

/// Why a match that depends on settings is present all the same: the option is off as long as
/// nobody sets anything, or a value in the scanned code switches the misuse on.
pub(crate) struct PresentBySetting {
    /// The sentence put before the rule's message. `{setting}` in it stands for the settings,
    /// `{line}` for the line of the value.
    pub note: String,
    pub settings: SettingNames,
    /// Where the value stands, when it is in this file.
    pub value: Option<usize>,
}

/// One query match being evaluated.
pub(crate) struct MatchContext<'c, 'a> {
    pub file: &'c FileContext<'a>,
    pub unit: &'c UnitContext<'a>,
    pub caps: &'c [(&'c str, Node<'a>)],
    pub report: Node<'a>,
    /// The fix note of the rule.
    pub problem: &'c str,
    pub secrets: &'c SecretFilter,
    pub configuration: Option<&'c Configuration>,
    pub tokens: Option<&'c Tokens>,
    pub tables: Option<&'c TableNames>,
}

impl<'a> MatchContext<'_, 'a> {
    /// What the rule knows of the scan's other files.
    fn other_files(&self) -> OtherFiles<'_> {
        OtherFiles {
            problem: self.problem,
            answers: self.file.answers,
            path: self.file.path,
        }
    }

    /// What the table around a string literal holds.
    fn table_kind(&self, literal: Node<'a>) -> Option<TableKind> {
        let names = self.tables?;
        let at = string_literal(literal, self.unit.src, self.unit.lang())?;
        let tables = Tables::around(self.unit, literal)?;
        tables.kind_at(at.content.start, self.file.path, names)
    }

    pub(crate) fn node(&self, cap: &Cap) -> Option<Node<'a>> {
        match cap {
            Cap::Report => Some(self.report),
            Cap::Named(n) => self
                .caps
                .iter()
                .find(|(name, _)| *name == n.as_str())
                .map(|(_, node)| *node),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name_test(first: Option<&str>) -> NameTest {
        NameTest {
            matches: Some(Regex::new("(^|_)(token|password)(_|$)").unwrap()),
            matches_first: first.map(|r| Regex::new(r).unwrap()),
            not_matches: Some(Regex::new("(^|_)(number|length|delay)(_|$)").unwrap()),
        }
    }

    #[test]
    fn names_matched_first_are_not_excluded_by_their_own_words() {
        let t = name_test(Some("(^|_)(berth_number|pin)(_|$)"));
        assert!(t.test(&["berthNumber"]));
        assert!(t.test(&["draw_berth_number"]));
        assert!(t.test(&["pin"]));
        assert!(!t.test(&["berthNumberLength"]));
        assert!(!t.test(&["number"]));
        assert!(t.test(&["token"]));
        assert!(!t.test(&["tokenLength"]));
        let plain = name_test(None);
        assert!(!plain.test(&["berth_number"]));
    }

    #[test]
    fn names_decide_only_when_a_regex_speaks() {
        let t = name_test(None);
        assert_eq!(t.decide(&["out", "token"]), Some(true));
        assert_eq!(t.decide(&["retry_delay"]), Some(false));
        assert_eq!(t.decide(&["out", "make_code"]), None);
        assert_eq!(t.decide::<&str>(&[]), None);
    }
}
