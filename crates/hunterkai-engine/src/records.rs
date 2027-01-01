//! Finding records: one [`Finding`] per flow candidate, per misuse finding and per Assist
//! pointer (a review pointer with a `fact` claim, never a vulnerability claim).
//!
//! * **Text.** Titles and messages are engine-written from the class, the source label, the
//!   sink position and spec atom ids; they never carry repository text. Repository text appears
//!   only in `path`, `symbol`, `snippet` and the guard descriptions, raw for the renderers to
//!   escape, with every detected secret masked: snippets come from
//!   [`hunterkai_misuse::masked_site_text`] over the file's detected secret ranges, and symbols and
//!   guard descriptions go through [`hunterkai_misuse::mask_known_secrets`].
//! * **Occurrence ids** ([`hunterkai_core::occurrence`]) hash the rule id, the path, the enclosing
//!   symbol, the reported statement as a whole and without its layout
//!   ([`FileTexts::reported_statement`]), the root cause (the source atom for flows, never the
//!   source site the witness search picked; the rule and the site's own symbol and text for
//!   misuse findings, review pointers and policy findings) and an ordinal among findings that
//!   agree on all of these, in the order of their sink spans (then source paths and spans). No
//!   line number or offset enters an id, and symbols enter it without the counters that tell
//!   functions of one name apart ([`hunterkai_core::occurrence::stable_symbol`]). A callback
//!   without a name of its own enters the id of a flow with what names it where it is written,
//!   such as the path of its route ([`crate::callbacks`]). A flow that is
//!   in test scope only because its source is test code has a root cause of its own, so it never
//!   takes, or shifts, the ordinal of a production flow into the same sink.
//! * **Cone signatures** are what review records stand on. A flow's covers the code on the way to
//!   the sink, the other places its data comes from, the routes of the handlers around them with the
//!   checks in front, the guards and sanitizers on the chop, and whether the evidence keeps the finding
//!   at Plausible ([`flow_cone`]). For findings that only the ordinal tells apart it covers how many
//!   there are. `docs/engine-design.md`, section 12, lists what lapses a record and what does not.
//! * **Order and display ids.** [`number`] sorts the records in report order
//!   ([`hunterkai_report::report_order`]: tier rank, severity, path, line, ...) and numbers them
//!   `HK-0001`, `HK-0002`, ... in that order.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use hunterkai_core::atoms::SinkPosition;
use hunterkai_core::hash::hash_fields;
use hunterkai_core::inventory::RouteInventory;
use hunterkai_core::occurrence::{
    ConeToken, OccurrenceKey, TEST_CODE_ROOT, cone_among_alike, cone_signature,
    normalize_code_text, occurrence_id, stable_symbol,
};
use hunterkai_core::record::{AtomRole, AtomUse, Finding, Location, StepKind};
use hunterkai_core::{
    AttemptOutcome, BlockingCause, ByteRange, ClaimType, Disposition, FileKind, Lang, LangFamily,
    PathCondition, Span, UNMEASURED, VulnClass,
};
use hunterkai_flow::{CappedStage, FlowCandidate, FlowResult};
use hunterkai_misuse::{
    DetectedSecrets, MisuseFinding, SecretSpan, mask_known_secrets, masked_site_text,
};
use hunterkai_specs::{SinkKind, SourceLabel};
use hunterkai_universe::Universe;

use crate::cache::Shared;
use crate::evidence::redact_description;
use crate::files::blank_nul_bytes;
use crate::program_facts::ProgramFacts;
use crate::redact::{self, Syntax};
use crate::tiering::{self, HeldRules};

/// Bytes of file content kept for snippets and slices; beyond it, the oldest files are read again
/// when needed.
const FILE_TEXT_BUDGET: usize = 256 * 1024 * 1024;

/// Bytes of one statement whose comments are told from its code, line ends counted as one byte each.
/// In a longer one (a table of data) the comments of the rest count, so that no change in it goes
/// unseen and calls inside calls around it cost little.
const MAX_LAYOUT_BYTES: usize = 64 * 1024;

/// What stands for a function that the text of a statement leaves out.
const FUNCTION: &str = "<function>";

/// Where a statement starts and ends in its file, and whether it is read as one a finding reports.
type StatementPlace = (u32, u32, bool);

/// The digests of statements, by path and place.
type Statements = HashMap<String, HashMap<StatementPlace, Option<String>>>;

pub use hunterkai_specs::flow_rules::flow_rule_id;

/// The display id of the `n`-th finding in report order (1-based).
pub fn display_id(n: usize) -> String {
    format!("HK-{n:04}")
}

/// File contents for snippets, read on demand through the universe (never following a link, and
/// only when the bytes still have the hash the universe recorded), with the most recent files kept
/// within a byte budget.
pub struct FileTexts<'a> {
    universe: &'a Universe,
    secrets: &'a BTreeMap<String, Vec<SecretSpan>>,
    cache: Shared<Option<Arc<Vec<u8>>>>,
    /// The digests of the statements read so far, by path and place.
    statements: Mutex<Statements>,
}

impl<'a> FileTexts<'a> {
    /// Texts of the files of `universe`; `secrets` are the detected secret ranges per path.
    pub fn new(
        universe: &'a Universe,
        secrets: &'a BTreeMap<String, Vec<SecretSpan>>,
    ) -> FileTexts<'a> {
        FileTexts {
            universe,
            secrets,
            cache: Shared::new(FILE_TEXT_BUDGET),
            statements: Mutex::new(HashMap::new()),
        }
    }

    /// The bytes of a file as the analysis read them, or `None` when it is not in the universe or
    /// cannot be read as it was. The detected secret ranges were looked for in these bytes: what
    /// [`blank_nul_bytes`] left out of a code file has none, so it must not be quoted either.
    pub fn bytes(&self, path: &str) -> Option<Arc<Vec<u8>>> {
        if let Some(cached) = self.cache.get(path) {
            return cached;
        }
        let read = self
            .universe
            .get(path)
            .filter(|f| !f.flags.directory)
            .and_then(|f| {
                let mut bytes = hunterkai_universe::read(f).ok()?;
                if f.kind.is_code() {
                    blank_nul_bytes(f.kind, &mut bytes);
                }
                Some(Arc::new(bytes))
            });
        let size = read.as_ref().map_or(0, |b| b.len());
        self.cache.insert(path, read.clone(), size);
        read
    }

    /// The detected secret ranges of a file.
    pub fn secrets(&self, path: &str) -> &[SecretSpan] {
        self.secrets.get(path).map_or(&[], Vec::as_slice)
    }

    /// The snippet of a span: at most 200 bytes of source, secrets masked, control characters
    /// turned into spaces. `None` when the file cannot be read or the span is empty.
    pub fn snippet(&self, path: &str, span: &Span) -> Option<String> {
        let bytes = self.bytes(path)?;
        let start = (span.start_byte as usize).min(bytes.len());
        let end = (span.end_byte as usize).min(bytes.len());
        if start >= end {
            return None;
        }
        let text = masked_site_text(&bytes, start..end, self.secrets(path));
        (!text.trim().is_empty()).then_some(text)
    }

    /// The digest of the whole code at `span`, as ids and cone signatures hash it: without
    /// comments, white space and the comma a formatter adds before a closing bracket, so no
    /// layout and no line ending changes it. `None` when the file cannot be read or the span is
    /// empty.
    ///
    /// The code is read as it is, so that a secret rule of a later release changes no id. Only a
    /// digest leaves this function: it tells no more of a secret in the code than the hash of the
    /// value that a report shows of each ([`hunterkai_core::record::MaskedSecret`]).
    pub fn statement(&self, path: &str, span: &Span) -> Option<String> {
        self.digest(path, span, None)
    }

    /// [`Self::statement`] for the statement a finding reports: without the functions written
    /// inside it, whose code runs when the reported call is done ([`ProgramFacts::inside`]).
    pub fn reported_statement(
        &self,
        path: &str,
        span: &Span,
        facts: &ProgramFacts,
    ) -> Option<String> {
        self.digest(path, span, Some(facts))
    }

    fn digest(&self, path: &str, span: &Span, reported: Option<&ProgramFacts>) -> Option<String> {
        let place = (span.start_byte, span.end_byte, reported.is_some());
        if let Some(known) = self.known(path, place) {
            return known;
        }
        let functions = reported.into_iter().flat_map(|f| f.inside(path, span));
        let functions: Vec<ByteRange> = functions.collect();
        // Worked out without the lock: two threads that read the same statement get the same.
        let digest = self.digest_without(path, span, &functions);
        let mut statements = self.statements();
        let of_path = statements.entry(path.to_string()).or_default();
        of_path.insert(place, digest.clone());
        digest
    }

    /// The digest of a statement that was read before.
    fn known(&self, path: &str, place: StatementPlace) -> Option<Option<String>> {
        self.statements().get(path)?.get(&place).cloned()
    }

    fn statements(&self) -> MutexGuard<'_, Statements> {
        // No code that can fail runs under the lock.
        self.statements
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn digest_without(&self, path: &str, span: &Span, left_out: &[ByteRange]) -> Option<String> {
        let bytes = self.bytes(path)?;
        let kind = self.universe.get(path).map(|f| f.kind);
        let syntax = match kind.and_then(|k| k.lang()) {
            Some(Lang::Python) => Some(Syntax::Python),
            Some(_) => Some(Syntax::JavaScript),
            None => None,
        };
        let text = statement_text(syntax, &bytes, span.bytes(), left_out);
        (!text.is_empty()).then(|| hash_fields(&[&text]).to_hex()[..32].to_string())
    }
}

/// How many bytes of `code` are its first [`MAX_LAYOUT_BYTES`], not counting the `\r` of its line
/// ends: the same code is cut at the same place whatever the line ends of its file are.
fn layout_end(code: &[u8]) -> usize {
    let counted = code.iter().enumerate().filter(|(_, b)| **b != b'\r');
    counted
        .map(|(i, _)| i)
        .nth(MAX_LAYOUT_BYTES)
        .unwrap_or(code.len())
}

/// The code of `range` without white space, its first [`MAX_LAYOUT_BYTES`] without comments too.
/// `left_out` are ranges of the file inside it, by position, that [`FUNCTION`] stands for.
fn statement_text(
    syntax: Option<Syntax>,
    bytes: &[u8],
    range: ByteRange,
    left_out: &[ByteRange],
) -> String {
    let start = (range.start as usize).min(bytes.len());
    let end = (range.end as usize).clamp(start, bytes.len());
    let all = &bytes[start..end];
    let code = &all[..layout_end(all)];
    let layout = syntax.map_or_else(Vec::new, |s| redact::layout(s, code));
    let functions = left_out.iter().filter_map(|f| {
        let from = (f.start as usize).checked_sub(start)?;
        let to = (f.end as usize).checked_sub(start)?.min(all.len());
        (from < to).then_some((from..to, FUNCTION))
    });
    let mut gaps: Vec<(std::ops::Range<usize>, &str)> = layout
        .into_iter()
        .map(|r| (r, " "))
        .chain(functions)
        .collect();
    gaps.sort_by_key(|(r, _)| (r.start, std::cmp::Reverse(r.end)));
    let mut text = String::with_capacity(all.len());
    let mut at = 0usize;
    for (gap, stands) in gaps {
        // A comment, or a function, inside a function that is left out as a whole.
        if gap.start < at {
            continue;
        }
        text.push_str(&String::from_utf8_lossy(&all[at..gap.start]));
        text.push_str(stands);
        at = gap.end;
    }
    text.push_str(&String::from_utf8_lossy(&all[at..]));
    normalize_code_text(&text)
}

/// The description of a check on the path, as records, slices and the graph name it. The callee
/// it quotes can hold string literals (the options of a factory, `signer("...").verify`); their
/// contents say nothing about the check and can be a secret, so they are left out.
pub fn guard_description(description: &str) -> String {
    if description.contains(['"', '\'']) {
        redact_description(description)
    } else {
        mask_known_secrets(description)
    }
}

/// The stable inputs of a record's occurrence id, before the ordinal is known
/// ([`hunterkai_core::occurrence::OccurrenceKey`]).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyParts {
    /// The rule id.
    pub rule_id: String,
    /// The path of the finding's location.
    pub path: String,
    /// The enclosing symbol of the sink or site, without counters, or `<module>`; for the sink of
    /// a flow in a function without a name of its own, with what names it where it is written
    /// ([`crate::callbacks`]).
    pub symbol: String,
    /// The text of the sink or site.
    pub sink_text: String,
    /// The root cause: a flow's source atom, or the rule or pointer kind.
    pub root_kind: String,
    /// The root cause's own symbol; empty for a flow, or [`TEST_CODE_ROOT`] for one whose source
    /// alone is test code.
    pub root_symbol: String,
    /// The root cause's own text; empty for a flow.
    pub root_text: String,
}

/// A record before its occurrence id and display id are assigned.
pub struct Draft {
    pub finding: Finding,
    pub key: KeyParts,
    /// Positions that order drafts with equal keys: sink start and end, source start and end. The
    /// source's path orders before its positions, which count within its file.
    pub position: (u32, u32, u32, u32),
    /// The flow candidate this record came from (index into the flow result).
    pub candidate: Option<usize>,
    /// [`FlowCandidate::passes_functions`] of that candidate.
    pub passes_functions: bool,
}

/// The name of an enclosing function as ids and signatures of flows hash it: its symbol and,
/// when it has no name of its own, what tells it from the others (`callback`, a digest).
fn function_name(symbol: String, callback: Option<&String>) -> String {
    match callback {
        Some(digest) => format!("{symbol}\u{1f}{digest}"),
        None => symbol,
    }
}

/// A symbol as ids and signatures hash it: without counters, and `<module>` for none.
fn symbol_or_module(symbol: Option<&String>) -> String {
    symbol
        .map(|s| stable_symbol(&mask_known_secrets(s)))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "<module>".to_string())
}

/// The name of the function at `location` without its module and without counters: `search` for
/// `app.views.search` and `src/server:search#2`, `<module>` for the module's own body. To compare
/// and to hash, not to show: a secret in it is not masked.
pub(crate) fn function_in_module(location: &Location) -> String {
    let symbol = location.symbol.as_deref().unwrap_or_default();
    name_in_module(&location.path, symbol)
}

/// [`function_in_module`] for the function `symbol` of the file at `path`.
pub(crate) fn name_in_module(path: &str, symbol: &str) -> String {
    let symbol = stable_symbol(symbol);
    match without_module(&symbol, &module_name_of(path)) {
        "" => "<module>".to_string(),
        name => name.to_string(),
    }
}

/// The name of the module of the file at `path`, which starts the names of its functions.
pub(crate) fn module_name_of(path: &str) -> String {
    match FileKind::from_path(path).lang() {
        Some(Lang::Python) => hunterkai_python::module_name_for(path),
        _ => hunterkai_javascript::module_name_for(path),
    }
}

/// `symbol` without the name of its module: `search` for `app.views.search` and `src/server:search`,
/// and `<module>` for the module's own body.
pub(crate) fn without_module<'s>(symbol: &'s str, module: &str) -> &'s str {
    match symbol.strip_prefix(module) {
        Some("") => "<module>",
        Some(rest) => match rest.strip_prefix(['.', ':']) {
            Some(name) if !name.is_empty() => name,
            _ => symbol,
        },
        None => symbol,
    }
}

/// Mask the secrets that `misuse` reports in the names the analysis put together from the code's
/// strings: the paths of routes, which a token of another file can be part of, and the callees of
/// unmodelled calls, of checks and of sanitizers, which a string can pick (`handlers["..."](x)`).
/// Returns the row
/// of the work bound when it was reached.
pub fn mask_names(
    routes: &mut RouteInventory,
    flow: Option<&mut FlowResult>,
    misuse: &[(String, MisuseFinding)],
) -> Option<CappedStage> {
    let mut secrets = DetectedSecrets::new(misuse.iter().filter_map(|(_, m)| m.secret.as_ref()));
    let mut names: Vec<&mut String> = Vec::new();
    names.extend(routes.routes.iter_mut().filter_map(|r| r.path.as_mut()));
    if let Some(flow) = flow {
        names.extend(flow.routes.iter_mut().filter_map(|r| r.route.as_mut()));
        names.extend(flow.unmodelled_calls.iter_mut().map(|c| &mut c.callee));
        let checks = flow.candidates.iter_mut();
        names.extend(checks.flat_map(|c| &mut c.guards_on_chop));
        for c in &mut flow.chop_checks {
            names.extend(c.sites.iter_mut().map(|s| &mut s.description));
            names.extend(c.sanitizers.iter_mut().map(|s| &mut s.callee));
        }
    }
    for name in names {
        *name = secrets.mask(name);
    }
    secrets.is_capped().then(|| CappedStage {
        stage: "secret-masking".to_string(),
        bound: "names".to_string(),
        hits: 1,
    })
}

fn masked_location(texts: &FileTexts<'_>, loc: &Location) -> Location {
    Location {
        path: loc.path.clone(),
        span: loc.span,
        symbol: loc.symbol.as_ref().map(|s| mask_known_secrets(s)),
        snippet: texts.snippet(&loc.path, &loc.span),
    }
}

fn source_phrase(label: SourceLabel) -> (&'static str, &'static str) {
    // (short form for titles, longer form for messages)
    match label {
        SourceLabel::UserInput => ("request data", "remote input such as HTTP request data"),
        SourceLabel::Env => ("environment data", "the process environment"),
        SourceLabel::Cli => ("command-line input", "command-line arguments"),
        SourceLabel::File => ("file content", "file content"),
        SourceLabel::Network => ("network data", "data received over the network"),
        SourceLabel::Database => ("database data", "data read from a database"),
    }
}

fn sink_phrase(class: VulnClass) -> &'static str {
    match class {
        VulnClass::SqlInjection => "a query",
        VulnClass::NosqlInjection => "a database query",
        VulnClass::CommandInjection => "a command",
        VulnClass::CodeInjection => "code evaluation",
        VulnClass::TemplateInjection => "a template",
        VulnClass::PathTraversal => "a file path",
        VulnClass::Ssrf => "an outgoing request",
        VulnClass::Xxe => "an XML parser",
        VulnClass::Deserialization => "a deserializer",
        VulnClass::OpenRedirect => "a redirect",
        VulnClass::XssReflected | VulnClass::XssDom | VulnClass::XssStored => "HTML output",
        VulnClass::MassAssignment => "a model update",
        VulnClass::DataExposure => "a response",
        VulnClass::PrototypePollution => "an object property",
        VulnClass::Redos => "a regular expression",
        VulnClass::FileUpload => "a file write",
        VulnClass::ActionsInjection => "a workflow command",
        _ => "a sensitive operation",
    }
}

/// Where tainted data lands, as prose.
pub fn position_phrase(position: Option<SinkPosition>) -> &'static str {
    match position {
        Some(SinkPosition::QueryText) => "the query text",
        Some(SinkPosition::BindParameter) => "a bind parameter",
        Some(SinkPosition::ShellString) => "a string a shell parses",
        Some(SinkPosition::Argv) => "an element of an argument vector",
        Some(SinkPosition::UrlHost) => "the scheme or host of a URL",
        Some(SinkPosition::UrlPath) => "the path of a URL",
        Some(SinkPosition::TemplateSource) => "template source text",
        Some(SinkPosition::Code) => "code that is evaluated",
        Some(SinkPosition::FilePath) => "a file path",
        Some(SinkPosition::Html) => "HTML markup",
        Some(SinkPosition::RedirectHost) => "the host of a redirect target",
        Some(SinkPosition::PropertyName) => "a property name",
        Some(SinkPosition::RegexPattern) => "a regular-expression pattern",
        Some(SinkPosition::Any) | None => "a dangerous argument",
    }
}

fn flow_message(c: &FlowCandidate) -> String {
    let (_, source) = source_phrase(c.source_label);
    let landing = match c.sink_kind {
        SinkKind::Call => format!("{} of the call", position_phrase(c.position)),
        SinkKind::Store => "a property assignment".to_string(),
        SinkKind::JsxProp => "an element property".to_string(),
    };
    let steps = c.witness.len();
    let mut m = format!(
        "Data from {source} reaches {landing} modelled by sink atom `{}`; the evidence chain has \
         {steps} {}",
        c.sink_atom,
        if steps == 1 { "step" } else { "steps" }
    );
    if steps > MAX_WITNESS_STEPS {
        let half = MAX_WITNESS_STEPS / 2;
        m.push_str(&format!(
            " (the first {half} and the last {half} are listed)"
        ));
    }
    m.push('.');
    let guards = {
        let mut g: Vec<&String> = c.guards_on_chop.iter().collect();
        g.sort();
        g.dedup();
        g.len() + c.unlisted_guard_count()
    };
    if guards > MAX_LISTED_CHECKS {
        m.push_str(&format!(
            " The chop holds {guards} checks that could be guards; the first {MAX_LISTED_CHECKS} are \
             listed."
        ));
    }
    if c.sanitizers_on_chop.len() > MAX_LISTED_CHECKS {
        m.push_str(&format!(
            " The chop holds {} sanitizers; the first {MAX_LISTED_CHECKS} are listed.",
            c.sanitizers_on_chop.len()
        ));
    }
    m
}

/// Most witness steps a record lists: the first and the last half of this many.
pub const MAX_WITNESS_STEPS: usize = 48;

/// Most guards, and most sanitizers, a record lists.
pub const MAX_LISTED_CHECKS: usize = 32;

/// The indices of the witness steps a record lists: all of them, or the first and the last
/// [`MAX_WITNESS_STEPS`]` / 2` of a longer witness (its source and sink always among them).
pub fn listed_steps(len: usize) -> impl Iterator<Item = usize> {
    let half = MAX_WITNESS_STEPS / 2;
    let (head, tail_start) = if len > MAX_WITNESS_STEPS {
        (half, len - half)
    } else {
        (len, len)
    };
    (0..head).chain(tail_start..len)
}

/// The checks of a chop as the cone signature hashes them: their symbols without counters, and
/// how many of them read the same then.
fn stable_checks(checks: impl Iterator<Item = String>) -> Vec<String> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for check in checks {
        *counts.entry(stable_symbol(&check)).or_default() += 1;
    }
    counts
        .into_iter()
        .map(|(check, n)| match n {
            1 => check,
            n => format!("{check} ({n})"),
        })
        .collect()
}

/// The steps of a witness whose code a cone signature reads, in order: the largest expressions on
/// the way to the sink. The code of a step inside the next one (`name` in `"id = " + name`) is
/// read with it. The sink is none of them: its statement is part of the occurrence id.
fn passages(c: &FlowCandidate) -> Vec<&Location> {
    let within = |a: &Location, b: &Location| a.path == b.path && b.span.contains(&a.span);
    let mut out: Vec<&Location> = Vec::new();
    for step in c.witness.iter().filter(|s| s.kind != StepKind::Sink) {
        let at = &step.location;
        if out.last().is_some_and(|last| within(at, last)) {
            continue;
        }
        while out.last().is_some_and(|last| within(last, at)) {
            out.pop();
        }
        out.push(at);
    }
    out
}

/// The cone signature of a flow: what a dismissal or a baseline entry of it stands on.
///
/// * the source atom, and the code on the way to the sink: each of its [`passages`] with the
///   function it is in;
/// * the sink atom and the function of the sink (its statement is in the occurrence id);
/// * the other places whose data reaches the sink, each with its function and its code;
/// * around each of these places, the routes of the handler it lies in and the checks in front of it;
/// * the checks and sanitizers on the chop;
/// * whether the evidence itself keeps the finding at Plausible (`held`): a finding that a person
///   accepted as Plausible comes back when nothing holds it there any more.
///
/// No file path, module name, line number, comment or white space enters it, nor anything the engine
/// only words or marks: the kinds of the steps, the sentence on an undecided condition, the mark
/// of a rule or a class held for review. The one exception: the checks a candidate only counts
/// ([`FlowCandidate::unlisted_guards`]) enter with the modules of their functions.
fn flow_cone(
    c: &FlowCandidate,
    guards: &[String],
    held: bool,
    facts: &ProgramFacts,
    texts: &FileTexts<'_>,
) -> String {
    let place = |at: &Location, code: &str| {
        let [function, callback] = facts.function_at(at);
        let routes = facts.routes_around(at);
        hash_fields(&[&function, &callback, code, &routes])
            .to_hex()
            .to_string()
    };
    let read = |at: &Location| {
        let code = texts.statement(&at.path, &at.span).unwrap_or_default();
        place(at, &code)
    };
    let way: Vec<String> = passages(c).into_iter().map(&read).collect();
    // The order of the files and of the code in them says nothing.
    let mut others: Vec<String> = c.other_sources.iter().map(&read).collect();
    others.sort_unstable();
    let sink = place(&c.sink, "");
    let source_atom = c.source_atoms.first().map_or("", String::as_str);
    let mut tokens: Vec<ConeToken<'_>> = vec![("source", "", source_atom)];
    tokens.extend(way.iter().map(|w| ("way", w.as_str(), "")));
    tokens.push(("sink", &sink, &c.sink_atom));
    tokens.extend(others.iter().map(|o| ("other source", o.as_str(), "")));
    if held {
        tokens.push(("held", "", ""));
    }
    if let Some(unlisted) = &c.unlisted_guards {
        tokens.push(("unlisted checks", &unlisted.digest, ""));
    }
    let modules: BTreeSet<String> = c
        .witness
        .iter()
        .map(|s| module_name_of(&s.location.path))
        .collect();
    let checks = guards.iter().map(|g| check_in_function(g, &modules));
    cone_signature(&tokens, &stable_checks(checks), &c.sanitizers_on_chop)
}

/// The description of a check on the way (`check `known` in app.views.search`) without the module
/// of the function it is in, one of `modules`.
fn check_in_function(check: &str, modules: &BTreeSet<String>) -> String {
    let Some((what, function)) = check.rsplit_once(" in ") else {
        return check.to_string();
    };
    // The longest module name that fits: `app.views` before `app`.
    let name = modules
        .iter()
        .map(|m| without_module(function, m))
        .min_by_key(|name| name.len());
    format!("{what} in {}", name.unwrap_or(function))
}

/// A draft record for a flow candidate. `test_source` says that the flow is in test scope only
/// because its source is test code (`TestScope::only_source_is_test_code`); `facts` are what was
/// read of the program while it was there.
pub fn flow_draft(
    index: usize,
    c: &FlowCandidate,
    test_source: bool,
    facts: &ProgramFacts,
    texts: &FileTexts<'_>,
) -> Draft {
    let rule_id = flow_rule_id(c.family, c.class);
    let location = masked_location(texts, &c.sink);
    let source = masked_location(texts, &c.source);
    let other_sources: Vec<Location> = c
        .other_sources
        .iter()
        .map(|l| masked_location(texts, l))
        .collect();
    let guards: Vec<String> = {
        let mut g: Vec<String> = c
            .guards_on_chop
            .iter()
            .map(|g| guard_description(g))
            .collect();
        g.sort();
        g.dedup();
        g
    };
    let (tier, blocking_cause) = tiering::flow_tier(c);
    // The cone signature covers the whole witness and every check and sanitizer on the chop,
    // so a dismissal lapses on any change, also one in a part the record does not list.
    let cone = flow_cone(c, &guards, held_by_evidence(blocking_cause), facts, texts);
    let root_atom = c.source_atoms.first().cloned().unwrap_or_default();
    let witness = listed_steps(c.witness.len())
        .map(|i| {
            let mut step = c.witness[i].clone();
            step.location = masked_location(texts, &step.location);
            if c.undecided_condition.is_some() || step.address_checks().is_some() {
                // Both may quote a check of the code.
                step.note = mask_known_secrets(&step.note);
            }
            step
        })
        .collect::<Vec<_>>();
    let mut guards = guards;
    guards.truncate(MAX_LISTED_CHECKS);
    let mut sanitizers = c.sanitizers_on_chop.clone();
    sanitizers.truncate(MAX_LISTED_CHECKS);
    let (title_source, _) = source_phrase(c.source_label);
    let key = KeyParts {
        rule_id: rule_id.clone(),
        path: location.path.clone(),
        symbol: function_name(
            symbol_or_module(c.sink.symbol.as_ref()),
            facts.callbacks.at(&c.sink).and_then(|c| c.id.as_ref()),
        ),
        sink_text: texts
            .reported_statement(&c.sink.path, &c.sink.span, facts)
            .unwrap_or_else(|| c.sink_text.clone()),
        root_kind: root_atom.clone(),
        // The source site stays out of the id: the witness search may start the same flow at
        // another site of the same atom (`hunterkai_core::occurrence`). A production flow and
        // one from test code into the same sink are two findings, and only the first may ever
        // have the production id.
        root_symbol: if test_source {
            TEST_CODE_ROOT.to_string()
        } else {
            String::new()
        },
        root_text: String::new(),
    };
    let position = (
        c.sink.span.start_byte,
        c.sink.span.end_byte,
        c.source.span.start_byte,
        c.source.span.end_byte,
    );
    let finding = Finding {
        id: String::new(),
        occurrence_id: String::new(),
        rule_id,
        class: c.class,
        cwe: c.class.cwe().to_vec(),
        severity: c.class.default_severity(),
        claim_type: ClaimType::Flow,
        tier,
        blocking_cause,
        edge_tier: Some(c.edge_tier),
        title: format!(
            "{}: {title_source} reaches {}",
            c.class.title(),
            sink_phrase(c.class)
        ),
        message: flow_message(c),
        location,
        source: Some(source),
        witness,
        atoms: c.atoms.clone(),
        guards_on_chop: guards,
        sanitizers_on_chop: sanitizers,
        cone_signature: cone,
        region_complete: c.region_complete,
        path_condition: PathCondition::Unchecked,
        attempt: AttemptOutcome::NotAttempted,
        disposition: Disposition::Open,
        alt_witnesses: c.alt_witnesses,
        other_sources,
        fix_note: c.fix_note.clone(),
        precision: UNMEASURED.to_string(),
        secret: None,
        scope: Default::default(),
    };
    Draft {
        finding,
        key,
        position,
        candidate: Some(index),
        passes_functions: c.passes_functions,
    }
}

/// Whether a finding's own evidence keeps it at Plausible. The mark of a class or a rule held for
/// review does not: a dismissal, a baseline and base results outlive a release that lifts it.
pub(crate) fn held_by_evidence(cause: Option<BlockingCause>) -> bool {
    cause.is_some_and(|c| !matches!(c, BlockingCause::HeldClass | BlockingCause::HeldRule))
}

/// A draft record for a misuse finding of the file at `path`. `partial` are the file's ranges
/// that were not fully analysed, `statement` is the digest of the finding's code
/// ([`FileTexts::reported_statement`]).
pub fn misuse_draft(
    path: &str,
    m: &MisuseFinding,
    partial: &[ByteRange],
    statement: Option<String>,
) -> Draft {
    let symbol = m.symbol.as_ref().map(|s| mask_known_secrets(s));
    let symbol_key = symbol_or_module(symbol.as_ref());
    let mut tokens: Vec<ConeToken<'_>> = vec![("misuse", &symbol_key, &m.rule_id)];
    if held_by_evidence(m.blocking_cause) {
        tokens.push(("held", "", ""));
    }
    let cone = cone_signature(&tokens, &[], &[]);
    let site = m.span.bytes();
    let region_complete = !partial
        .iter()
        .any(|r| r.overlaps(&site) || r.contains(site.start));
    let key = KeyParts {
        rule_id: m.rule_id.clone(),
        path: path.to_string(),
        symbol: symbol_key.clone(),
        sink_text: statement
            .or_else(|| m.site_text.clone())
            .unwrap_or_default(),
        root_kind: m.rule_id.clone(),
        root_symbol: symbol_key,
        root_text: m
            .secret
            .as_ref()
            .map(|s| s.hash.clone())
            .unwrap_or_default(),
    };
    let finding = Finding {
        id: String::new(),
        occurrence_id: String::new(),
        rule_id: m.rule_id.clone(),
        class: m.class,
        cwe: m.class.cwe().to_vec(),
        severity: m.class.default_severity(),
        claim_type: ClaimType::Misuse,
        tier: tiering::misuse_tier(m.blocking_cause),
        blocking_cause: m.blocking_cause,
        edge_tier: None,
        title: m.title.clone(),
        message: m.message.clone(),
        location: Location {
            path: path.to_string(),
            span: m.span,
            symbol,
            snippet: m.site_text.clone().filter(|s| !s.trim().is_empty()),
        },
        source: None,
        witness: Vec::new(),
        atoms: vec![AtomUse {
            id: m.rule_id.clone(),
            role: AtomRole::Rule,
            origin: hunterkai_core::AtomOrigin::Builtin,
            provenance: None,
        }],
        guards_on_chop: Vec::new(),
        sanitizers_on_chop: Vec::new(),
        cone_signature: cone,
        region_complete,
        path_condition: PathCondition::Unchecked,
        attempt: AttemptOutcome::NotAttempted,
        disposition: Disposition::Open,
        alt_witnesses: 0,
        other_sources: Vec::new(),
        fix_note: m.fix_note.clone(),
        precision: UNMEASURED.to_string(),
        secret: m.secret.clone(),
        scope: Default::default(),
    };
    Draft {
        finding,
        key,
        position: (m.span.start_byte, m.span.end_byte, 0, 0),
        candidate: None,
        passes_functions: false,
    }
}

/// The rule id of an Assist pointer: `<family>.assist.<kind>`, for example
/// `js.assist.csrf-unprotected-route`.
pub fn assist_rule_id(family: LangFamily, kind: &str) -> String {
    let prefix = match family {
        LangFamily::Python => "py",
        LangFamily::Js => "js",
    };
    format!("{prefix}.assist.{kind}")
}

/// Engine-written title, message and fix note of an Assist pointer kind.
fn assist_text(kind: &str) -> (&'static str, &'static str, &'static str) {
    match kind {
        hunterkai_flow::CSRF_POINTER => (
            "Cookie-authenticated route without a CSRF control in the scan",
            "A route for a state-changing method reads the cookie session, and the scanned code \
             configures no CSRF token middleware, no Origin check and no SameSite attribute on \
             the session cookie. This is a review pointer, not a finding: a control outside the \
             scanned code (a proxy, a gateway, a header the front end sends and a check HunterKai \
             does not model) may still stop cross-site requests.",
            "csrf-keep-protection",
        ),
        _ => (
            "Review pointer",
            "The scanned code shows something to review. This is a review pointer, not a finding.",
            "",
        ),
    }
}

/// The record of an Assist pointer: a `fact` claim at the Assist tier, never a vulnerability.
pub fn assist_draft(
    p: &hunterkai_flow::AssistPointer,
    texts: &FileTexts<'_>,
    partial: &[ByteRange],
    facts: &ProgramFacts,
) -> Draft {
    let rule_id = assist_rule_id(p.family, &p.kind);
    let location = masked_location(texts, &p.location);
    let handler = stable_symbol(&mask_known_secrets(&p.handler));
    let symbol_key = symbol_or_module(location.symbol.as_ref());
    let tokens: [ConeToken<'_>; 2] = [
        ("assist", symbol_key.as_str(), rule_id.as_str()),
        ("handler", handler.as_str(), ""),
    ];
    let cone = cone_signature(&tokens, &[], &[]);
    let site = p.location.span.bytes();
    let region_complete = !partial
        .iter()
        .any(|r| r.overlaps(&site) || r.contains(site.start));
    let key = KeyParts {
        rule_id: rule_id.clone(),
        path: p.location.path.clone(),
        symbol: symbol_key.clone(),
        sink_text: texts
            .reported_statement(&p.location.path, &p.location.span, facts)
            .unwrap_or_default(),
        root_kind: p.kind.clone(),
        root_symbol: handler,
        root_text: String::new(),
    };
    let (title, message, fix_note) = assist_text(&p.kind);
    let mut atoms = p.atoms.clone();
    atoms.sort();
    atoms.dedup();
    let finding = Finding {
        id: String::new(),
        occurrence_id: String::new(),
        rule_id,
        class: p.class,
        cwe: p.class.cwe().to_vec(),
        severity: p.class.default_severity(),
        claim_type: ClaimType::Fact,
        tier: tiering::assist_tier(),
        blocking_cause: None,
        edge_tier: None,
        title: title.to_string(),
        message: message.to_string(),
        location,
        source: None,
        witness: Vec::new(),
        atoms,
        guards_on_chop: Vec::new(),
        sanitizers_on_chop: Vec::new(),
        cone_signature: cone,
        region_complete,
        path_condition: PathCondition::Unchecked,
        attempt: AttemptOutcome::NotAttempted,
        disposition: Disposition::Open,
        alt_witnesses: 0,
        other_sources: Vec::new(),
        fix_note: fix_note.to_string(),
        precision: UNMEASURED.to_string(),
        secret: None,
        scope: Default::default(),
    };
    Draft {
        finding,
        key,
        position: (p.location.span.start_byte, p.location.span.end_byte, 0, 0),
        candidate: None,
        passes_functions: false,
    }
}

/// Give every draft its occurrence id: drafts that agree on every key field are numbered in
/// position order (ordinal 0, 1, ...), and their cone signatures say how many they are
/// ([`cone_among_alike`]). Ids are unique within the scan.
pub fn assign_occurrence_ids(drafts: &mut [Draft]) {
    // Texts that differ only in their layout give one id, so they are one key here too.
    for d in drafts.iter_mut() {
        d.key.sink_text = normalize_code_text(&d.key.sink_text);
        d.key.root_text = normalize_code_text(&d.key.root_text);
    }
    let mut order: Vec<usize> = (0..drafts.len()).collect();
    let place = |i: usize| {
        let d = &drafts[i];
        let (sink_start, sink_end, source_start, source_end) = d.position;
        let source_path = d.finding.source.as_ref().map(|s| s.path.as_str());
        (
            &d.key,
            (sink_start, sink_end),
            source_path,
            (source_start, source_end),
            &d.finding.rule_id,
        )
    };
    order.sort_by(|&a, &b| place(a).cmp(&place(b)).then(a.cmp(&b)));
    let groups: Vec<&[usize]> = order
        .chunk_by(|&a, &b| drafts[a].key == drafts[b].key)
        .collect();
    let mut used: HashSet<String> = HashSet::with_capacity(drafts.len());
    for group in groups {
        let mut ordinal = 0u32;
        for &i in group {
            let d = &mut drafts[i];
            let id = loop {
                let id = occurrence_id(&OccurrenceKey {
                    rule_id: &d.key.rule_id,
                    path: &d.key.path,
                    symbol: &d.key.symbol,
                    sink_text: &d.key.sink_text,
                    root_kind: &d.key.root_kind,
                    root_symbol: &d.key.root_symbol,
                    root_text: &d.key.root_text,
                    ordinal,
                });
                ordinal = ordinal.saturating_add(1);
                // Two distinct keys never share an id unless the hash collides; take the next
                // ordinal rather than ever write one id twice.
                if used.insert(id.clone()) {
                    break id;
                }
            };
            d.finding.occurrence_id = id;
            d.finding.cone_signature = cone_among_alike(&d.finding.cone_signature, group.len());
        }
    }
}

/// Sort records in report order and number them `HK-0001`, `HK-0002`, ... Returns the records
/// and, for each, the index of the draft it came from. The findings of the rules in `held` are
/// kept at Plausible here ([`tiering::cap_held_rule`]), so that no scan numbers its findings
/// without saying which rules are held. Nothing an occurrence id or a cone signature is made of
/// changes, so a finding keeps both when the mark of its rule changes.
pub fn number(drafts: Vec<Draft>, held: &HeldRules) -> (Vec<Finding>, Vec<Option<usize>>) {
    let mut drafts = drafts;
    // The last place every kind of record passes: no record rests on a reserved atom above
    // Plausible (design section 12), and none of a held rule stands above it (section 6).
    for d in &mut drafts {
        tiering::cap_reserved_atoms(&mut d.finding);
        tiering::cap_held_rule(&mut d.finding, held, d.passes_functions);
    }
    drafts.sort_by(|a, b| hunterkai_report::report_order(&a.finding, &b.finding));
    let mut findings = Vec::with_capacity(drafts.len());
    let mut candidates = Vec::with_capacity(drafts.len());
    for (n, d) in drafts.into_iter().enumerate() {
        let mut f = d.finding;
        f.id = display_id(n + 1);
        findings.push(f);
        candidates.push(d.candidate);
    }
    (findings, candidates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::Tier;

    fn misuse(rule: &str, start: u32, line: u32, site: &str) -> MisuseFinding {
        MisuseFinding {
            rule_id: rule.into(),
            class: VulnClass::WeakCrypto,
            span: Span {
                start_byte: start,
                end_byte: start + 5,
                start_line: line,
                start_col: 1,
                end_line: line,
                end_col: 6,
            },
            symbol: Some("app.digest".into()),
            title: "Weak hash".into(),
            message: "A weak hash is used.".into(),
            fix_note: "weak-hash".into(),
            blocking_cause: None,
            secret: None,
            snippet: Some(site.into()),
            site_text: Some(site.into()),
            needs_project_use: false,
            returned_by: Vec::new(),
            development: Vec::new(),
        }
    }

    #[test]
    fn identical_sites_get_ordinals_and_distinct_ids() {
        let mut drafts = vec![
            misuse_draft(
                "app/a.py",
                &misuse("py.weak-hash", 40, 3, "md5(x)"),
                &[],
                None,
            ),
            misuse_draft(
                "app/a.py",
                &misuse("py.weak-hash", 10, 1, "md5(x)"),
                &[],
                None,
            ),
            misuse_draft(
                "app/a.py",
                &misuse("py.weak-hash", 70, 5, "md5(y)"),
                &[],
                None,
            ),
        ];
        assign_occurrence_ids(&mut drafts);
        let ids: Vec<&str> = drafts
            .iter()
            .map(|d| d.finding.occurrence_id.as_str())
            .collect();
        assert!(ids.iter().all(|i| i.starts_with("hk1-") && i.len() == 28));
        assert_eq!(ids.iter().collect::<HashSet<_>>().len(), 3);
        // Moving the code (new offsets, same order) keeps every id.
        let mut moved = vec![
            misuse_draft(
                "app/a.py",
                &misuse("py.weak-hash", 140, 13, "md5(x)"),
                &[],
                None,
            ),
            misuse_draft(
                "app/a.py",
                &misuse("py.weak-hash", 110, 11, "md5(x)"),
                &[],
                None,
            ),
            misuse_draft(
                "app/a.py",
                &misuse("py.weak-hash", 170, 15, "md5(y)"),
                &[],
                None,
            ),
        ];
        assign_occurrence_ids(&mut moved);
        let moved_ids: Vec<&str> = moved
            .iter()
            .map(|d| d.finding.occurrence_id.as_str())
            .collect();
        assert_eq!(ids, moved_ids);
    }

    /// A universe with no files, for drafts that read no text.
    fn empty_universe() -> Universe {
        Universe {
            root: std::path::PathBuf::new(),
            kind: hunterkai_core::ledger::UniverseKind::Filesystem,
            files: vec![],
            skipped_dirs: vec![],
            ignore_files: vec![],
            git: Default::default(),
        }
    }

    #[test]
    fn a_flow_keeps_its_id_whatever_source_site_its_witness_starts_at() {
        let universe = empty_universe();
        let secrets = BTreeMap::new();
        let texts = FileTexts::new(&universe, &secrets);
        let ids = |cs: &[&FlowCandidate], texts: &FileTexts<'_>| {
            let mut drafts: Vec<Draft> = cs
                .iter()
                .enumerate()
                .map(|(i, c)| flow_draft(i, c, false, &ProgramFacts::default(), texts))
                .collect();
            assign_occurrence_ids(&mut drafts);
            drafts
                .into_iter()
                .map(|d| d.finding.occurrence_id)
                .collect::<Vec<_>>()
        };
        let c = long_candidate(3, 0);
        let mut elsewhere = c.clone();
        elsewhere.source = Location {
            path: "app/views.py".into(),
            span: Span {
                start_byte: 400,
                end_byte: 412,
                start_line: 40,
                end_line: 40,
                ..Span::default()
            },
            symbol: Some("app.views.other_route".into()),
            snippet: None,
        };
        elsewhere.source_text = "request.form".into();
        let first = ids(&[&c], &texts);
        assert_eq!(first, ids(&[&elsewhere], &texts));
        // Another root atom is another finding.
        let mut other_atom = c.clone();
        other_atom.source_atoms = vec!["py.other-source".into()];
        assert_ne!(first, ids(&[&other_atom], &texts));
        // Two flows of one atom into one sink: distinct ids, numbered by their spans.
        let both = ids(&[&c, &elsewhere], &texts);
        assert_ne!(both[0], both[1]);
        assert_eq!(both[0], first[0]);
    }

    #[test]
    fn a_flow_from_test_code_never_takes_or_shifts_a_production_id() {
        let universe = empty_universe();
        let secrets = BTreeMap::new();
        let texts = FileTexts::new(&universe, &secrets);
        // The same sink and atom, read in a production module and at a smaller offset in a test.
        let source_at = |path: &str, start: u32| {
            let mut c = long_candidate(3, 0);
            c.source.path = path.into();
            c.source.span.start_byte = start;
            c.source.span.end_byte = start + 10;
            c
        };
        let production = source_at("app/views.py", 400);
        let test = source_at("tests/test_views.py", 20);
        let ids = |cs: &[(&FlowCandidate, bool)]| -> Vec<String> {
            let mut drafts: Vec<Draft> = cs
                .iter()
                .enumerate()
                .map(|(i, (c, test_source))| {
                    flow_draft(i, c, *test_source, &ProgramFacts::default(), &texts)
                })
                .collect();
            assign_occurrence_ids(&mut drafts);
            drafts
                .into_iter()
                .map(|d| d.finding.occurrence_id)
                .collect()
        };
        let alone = ids(&[(&production, false)]);
        let test_alone = ids(&[(&test, true)]);
        assert_ne!(alone, test_alone);
        let both = ids(&[(&production, false), (&test, true)]);
        assert_eq!(both, vec![alone[0].clone(), test_alone[0].clone()]);
        assert_eq!(
            ids(&[(&test, true), (&production, false)]),
            vec![test_alone[0].clone(), alone[0].clone()]
        );
        // Flows with one key are numbered by their source's path before its offsets, which count
        // within one file.
        let other = source_at("web/views.py", 20);
        let two = ids(&[(&other, false), (&production, false)]);
        assert_eq!(two[1], alone[0]);
        assert_ne!(two[0], alone[0]);
    }

    #[test]
    fn numbering_follows_report_order() {
        let mut drafts = vec![
            misuse_draft("b.py", &misuse("py.weak-hash", 10, 1, "md5(a)"), &[], None),
            misuse_draft("a.py", &misuse("py.weak-hash", 10, 9, "md5(b)"), &[], None),
            misuse_draft("a.py", &misuse("py.weak-hash", 0, 2, "md5(c)"), &[], None),
        ];
        assign_occurrence_ids(&mut drafts);
        let (findings, _) = number(drafts, &HeldRules::default());
        let got: Vec<(&str, &str, u32)> = findings
            .iter()
            .map(|f| {
                (
                    f.id.as_str(),
                    f.location.path.as_str(),
                    f.location.span.start_line,
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                ("HK-0001", "a.py", 2),
                ("HK-0002", "a.py", 9),
                ("HK-0003", "b.py", 1)
            ]
        );
        assert!(findings.iter().all(|f| f.tier == Tier::MisusePresent));
        assert_eq!(display_id(12345), "HK-12345");
    }

    #[test]
    fn misuse_sites_in_partial_ranges_are_not_complete() {
        let m = misuse("py.weak-hash", 40, 3, "md5(x)");
        let inside = [ByteRange { start: 30, end: 50 }];
        let outside = [ByteRange { start: 0, end: 10 }];
        assert!(
            !misuse_draft("a.py", &m, &inside, None)
                .finding
                .region_complete
        );
        assert!(
            misuse_draft("a.py", &m, &outside, None)
                .finding
                .region_complete
        );
    }

    fn long_candidate(steps: usize, guards: usize) -> FlowCandidate {
        use hunterkai_core::record::{AtomRole, WitnessStep};
        use hunterkai_core::{AtomOrigin, EdgeTier, LangFamily};
        use hunterkai_flow::SourceKind;
        let loc = |line: u32| Location {
            path: "app/a.py".into(),
            span: Span {
                start_line: line,
                end_line: line,
                ..Span::default()
            },
            symbol: Some("app.a.f".into()),
            snippet: None,
        };
        FlowCandidate {
            class: VulnClass::CodeInjection,
            family: LangFamily::Python,
            sink_atom: "py.sink".into(),
            sink_kind: SinkKind::Call,
            fix_note: "code-injection".into(),
            sink: loc(9),
            sink_text: "eval".into(),
            position: None,
            source_atoms: vec!["py.source".into()],
            source: loc(1),
            source_kind: SourceKind::Api,
            source_label: SourceLabel::UserInput,
            source_text: "request.args".into(),
            witness: (0..steps)
                .map(|i| WitnessStep {
                    kind: if i + 1 == steps {
                        StepKind::Sink
                    } else {
                        StepKind::Assign
                    },
                    location: loc(u32::try_from(i).unwrap() + 1),
                    note: String::new(),
                    edge: EdgeTier::Strict,
                })
                .collect(),
            edge_tier: EdgeTier::Strict,
            atoms: vec![AtomUse {
                id: "py.source".into(),
                role: AtomRole::Source,
                origin: AtomOrigin::Builtin,
                provenance: None,
            }],
            sanitizers_on_chop: vec![],
            guards_on_chop: (0..guards)
                .map(|i| format!("comparison in f{i:04}"))
                .collect(),
            unlisted_guards: None,
            region_complete: true,
            capped: false,
            blocking_cause: None,
            alt_witnesses: 0,
            other_sources: vec![],
            undecided_condition: None,
            shared_state_hops: 0,
            stored_hops: 0,
            passes_functions: false,
        }
    }

    #[test]
    fn long_witnesses_list_their_ends() {
        assert_eq!(
            listed_steps(10).collect::<Vec<_>>(),
            (0..10).collect::<Vec<_>>()
        );
        let long: Vec<usize> = listed_steps(375).collect();
        assert_eq!(long.len(), MAX_WITNESS_STEPS);
        assert_eq!((long[0], *long.last().unwrap()), (0, 374));
        let half = MAX_WITNESS_STEPS / 2;
        assert_eq!((long[half - 1], long[half]), (half - 1, 375 - half));
    }

    #[test]
    fn records_list_bounded_evidence_but_sign_all_of_it() {
        let universe = Universe {
            root: std::path::PathBuf::new(),
            kind: hunterkai_core::ledger::UniverseKind::Filesystem,
            files: vec![],
            skipped_dirs: vec![],
            ignore_files: vec![],
            git: Default::default(),
        };
        let secrets = BTreeMap::new();
        let texts = FileTexts::new(&universe, &secrets);
        let mut c = long_candidate(100, 100);
        let d = flow_draft(0, &c, false, &ProgramFacts::default(), &texts);
        assert_eq!(d.finding.witness.len(), MAX_WITNESS_STEPS);
        assert_eq!(
            d.finding.witness.last().map(|s| s.kind),
            Some(StepKind::Sink)
        );
        assert_eq!(d.finding.guards_on_chop.len(), MAX_LISTED_CHECKS);
        assert!(
            d.finding
                .message
                .contains("has 100 steps (the first 24 and the last 24")
        );
        assert!(
            d.finding
                .message
                .contains("100 checks that could be guards")
        );
        // A check the record does not list still changes the cone signature.
        c.guards_on_chop.push("comparison in zz_last".into());
        let changed = flow_draft(0, &c, false, &ProgramFacts::default(), &texts);
        assert_ne!(d.finding.cone_signature, changed.finding.cone_signature);
        assert_eq!(changed.finding.guards_on_chop, d.finding.guards_on_chop);
        // So does one that the candidate only counts.
        let mut counted = |digest: &str| {
            c.unlisted_guards = Some(hunterkai_flow::UnlistedGuards {
                count: 900,
                digest: digest.into(),
            });
            flow_draft(0, &c, false, &ProgramFacts::default(), &texts).finding
        };
        let (one, other) = (counted("one"), counted("other"));
        assert!(one.message.contains("1001 checks that could be guards"));
        assert_eq!(one.message, other.message);
        assert_ne!(one.cone_signature, other.cone_signature);
        assert_ne!(one.cone_signature, changed.finding.cone_signature);
        let short = flow_draft(
            0,
            &long_candidate(3, 2),
            false,
            &ProgramFacts::default(),
            &texts,
        );
        assert_eq!(short.finding.witness.len(), 3);
        assert!(!short.finding.message.contains("listed"));
    }

    #[test]
    fn assist_pointers_are_review_pointers_not_findings() {
        let universe = Universe {
            root: std::path::PathBuf::new(),
            kind: hunterkai_core::ledger::UniverseKind::Filesystem,
            files: vec![],
            skipped_dirs: vec![],
            ignore_files: vec![],
            git: Default::default(),
        };
        let secrets = BTreeMap::new();
        let texts = FileTexts::new(&universe, &secrets);
        let facts = ProgramFacts::default();
        let pointer = hunterkai_flow::AssistPointer {
            class: VulnClass::Csrf,
            family: LangFamily::Js,
            kind: hunterkai_flow::CSRF_POINTER.to_string(),
            location: Location {
                path: "src/app.js".into(),
                span: Span {
                    start_byte: 10,
                    end_byte: 40,
                    start_line: 3,
                    start_col: 1,
                    end_line: 3,
                    end_col: 31,
                },
                symbol: Some("src/app:<module>".into()),
                snippet: None,
            },
            handler: "src/app:app.post".into(),
            atoms: vec![AtomUse {
                id: "js.request-forgery.session-read".into(),
                role: AtomRole::Rule,
                origin: hunterkai_core::AtomOrigin::Builtin,
                provenance: None,
            }],
        };
        let d = assist_draft(&pointer, &texts, &[], &facts);
        let f = &d.finding;
        assert_eq!(f.tier, hunterkai_core::Tier::Assist);
        assert_eq!(f.claim_type, ClaimType::Fact);
        assert_eq!(f.rule_id, "js.assist.csrf-unprotected-route");
        assert_eq!(f.fix_note, "csrf-keep-protection");
        assert!(f.message.contains("review pointer, not a finding"));
        assert!(f.region_complete);
        assert!(f.witness.is_empty() && f.source.is_none());
        // A partial range over the route makes its region incomplete.
        let partial = [ByteRange { start: 0, end: 20 }];
        assert!(
            !assist_draft(&pointer, &texts, &partial, &facts)
                .finding
                .region_complete
        );
        // The handler is part of the cone: a pointer about another handler is another record.
        let mut other = pointer.clone();
        other.handler = "src/app:other".into();
        assert_ne!(
            assist_draft(&other, &texts, &[], &facts)
                .finding
                .cone_signature,
            f.cone_signature
        );
    }

    #[test]
    fn a_statement_is_read_whole_and_without_its_layout() {
        let range = |start: usize, end: usize| ByteRange {
            start: start as u32,
            end: end as u32,
        };
        let text = |code: &str, left_out: &[ByteRange]| {
            let all = range(0, code.len());
            statement_text(Some(Syntax::JavaScript), code.as_bytes(), all, left_out)
        };
        let one = text("run(first, \"a b\")", &[]);
        let other = text("run(\r\n  first, // the name\r\n  \"a b\",\r\n)", &[]);
        assert_eq!(one, other);
        assert_ne!(one, text("run(first, \"a c\")", &[]));
        // A difference behind any length of the same text.
        for length in [5_000, MAX_LAYOUT_BYTES] {
            let before = "x ".repeat(length);
            let long = |end: &str| text(&format!("run(\"{before}\" + {end})"), &[]);
            assert_ne!(long("name"), long("query"));
        }
        // The line ends of the file change nothing, however long the statement is.
        for lines in [1_000, 4_000] {
            let page = format!(
                "send(`{}` + name)",
                "<p>A line of text.</p>\n".repeat(lines)
            );
            assert_eq!(page.len() > MAX_LAYOUT_BYTES, lines == 4_000);
            assert_eq!(text(&page, &[]), text(&page.replace('\n', "\r\n"), &[]));
            assert_ne!(text(&page, &[]), text(&page.replace("+ name", "+ id"), &[]));
        }
        // A function inside it is no part of it, whatever it holds.
        let with = |body: &str| {
            let code = format!("exec(command, {body}, limits)");
            text(&code, &[range(14, 14 + body.len())])
        };
        assert_eq!(
            with("(out) => { done(out) }"),
            "exec(command,<function>,limits)"
        );
        assert_eq!(with("(out) => { /* , */ run(() => x) }"), with("f"));
        // Ranges that do not fit the code are cut, never followed.
        let code = b"run(a)";
        let cut = |r: ByteRange| statement_text(None, code, r, &[range(4, 90), range(5, 3)]);
        assert_eq!(cut(range(0, 60)), "run(<function>");
        assert_eq!(cut(range(70, 60)), "");
    }

    #[test]
    fn names_leave_their_module_and_nothing_else() {
        for (symbol, module, name) in [
            ("app.views.search", "app.views", "search"),
            ("app.views.Ping.get", "app.views", "Ping.get"),
            ("web/server:app.get#3", "web/server", "app.get#3"),
            ("app.views", "app.views", "<module>"),
            // Another module whose name only starts the same way.
            ("app.views_admin.find", "app.views", "app.views_admin.find"),
            ("search", "app.views", "search"),
        ] {
            assert_eq!(without_module(symbol, module), name, "{symbol}");
        }
        let modules = ["app", "app.views"].map(str::to_string).into();
        for (check, named) in [
            ("comparison in app.views.search", "comparison in search"),
            ("check `known` in app.views.find", "check `known` in find"),
            ("comparison in lib.search", "comparison in lib.search"),
            ("comparison", "comparison"),
        ] {
            assert_eq!(check_in_function(check, &modules), named);
        }
    }

    #[test]
    fn rule_ids_name_the_family() {
        assert_eq!(
            flow_rule_id(LangFamily::Python, VulnClass::SqlInjection),
            "py.sql-injection"
        );
        assert_eq!(
            flow_rule_id(LangFamily::Js, VulnClass::CommandInjection),
            "js.command-injection"
        );
    }
}
