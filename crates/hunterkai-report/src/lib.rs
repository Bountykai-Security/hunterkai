//! Report writers: SARIF 2.1.0, JSON, Markdown (pull-request comments) and terminal text.
//!
//! Every renderer reads one [`ReportInput`]: the finding records, the coverage ledger, the scan's
//! [`ScanMeta`] and the [`ReportOptions`]. All of them follow the same rules.
//!
//! * **Word lock.** A tier that this version may not print ([`hunterkai_core::Tier::renderable`])
//!   never renders: such findings are skipped, counted, and reported as a
//!   [`RenderNote::WithheldLockedTier`] (the note never names the tier).
//! * **Numbers.** Renderers print numbers only through the types of [`numbers`]: exact counts,
//!   measurements of this run, labelled upper bounds and certified rates. Precision always prints
//!   "unmeasured" in this version; a record's own `precision` field is never printed.
//! * **Escaping.** Repository text goes through [`escape`] in every format. Snippets of secret
//!   findings are never printed; only the masked value is.
//! * **Honesty.** Engine-only flows are "candidate, not yet judged". A scan without findings
//!   never says that the code is secure. The terminal and Markdown say in plain words how many
//!   files were read, that there was nothing to read, or which files were not read completely;
//!   JSON and SARIF carry the whole statement, with the layers. Terminal and Markdown reports
//!   that count a candidate say which checks the engine does not evaluate
//!   ([`CHECKS_NOT_EVALUATED`]).
//! * **Determinism.** The same input gives byte-identical output.
//! * **Frameworks without a model.** The web frameworks in use that HunterKai has no model for are
//!   named in every format, whatever it lists: their requests are not followed.
//! * **Failures.** A stage of the scan that failed is named in every format, whatever it lists,
//!   because findings may be missing ([`scan_failures`]).
//!
//! # What each format lists
//!
//! * Terminal and Markdown list the tiers in [`ReportOptions::show`] and give counts for the rest.
//!   Candidates that start at the same source line are one entry: the first of them in full, the
//!   others by id and place. At most [`ReportOptions::rule_limit`] entries of one rule and
//!   [`ReportOptions::candidate_limit`] entries of candidates are listed; a line under the section
//!   says exactly how many findings of which rule are not named, and which option lists them when
//!   there is one.
//! * SARIF holds the tiers in `show` and in [`ReportOptions::sarif_include`]. Validated,
//!   Validated · policy and misuse findings from `show` are `kind: fail`, `level: warning`; every
//!   other included finding (candidates and the review tiers, and anything that is only in
//!   `sarif_include`) is `kind: review`, `level: note`. Coverage problems are tool execution
//!   notifications, never results.
//! * JSON holds every printable record of every tier, with the ledger and the metadata.
//! * JSON and SARIF both say how the results were derived (`derivation`) and, from the ledger,
//!   the band of every language with analysed files.
//!
//! Every format lists at most [`ReportOptions::max_results`] findings in full and says so when the
//! cap applies.
//!
//! # Fixes
//!
//! Each listed finding names its fix in one line, the title of its note in [`fix_notes`]; the help
//! of a SARIF rule holds the whole note. [`Rendered::next_step`] is the command that explains the
//! first listed finding, which the caller prints after everything it adds itself.
//!
//! # Diff scans
//!
//! When [`ScanMeta::diff`] holds a [`DiffScope`], every format lists only the findings the diff
//! scan selected, says what the scan was compared with and how many findings of the whole tree
//! it leaves out, and marks why each listed finding was selected. SARIF also carries the scope
//! as the run property `hk.diff`. [`gate`] decides which findings fail a CI run.
//!
//! # Route inventory
//!
//! [`render_with_routes`] also carries the scan's route inventory: JSON under
//! `route_inventory`, SARIF as the run property `hk.routes` (never as results), each whole while
//! it fits the format's [`routes::RouteLimits`] and otherwise as a bounded summary that points at
//! the run's `inventory.json`. Terminal and Markdown leave the route section to the caller.

pub mod columns;
pub mod diff;
pub mod escape;
pub mod fix_notes;
pub mod gate;
pub mod numbers;
pub mod routes;

mod failures;
mod held_rules;
mod ignored;
mod json;
mod machine;
mod markdown;
mod no_findings;
mod sarif;
mod text;
mod unmodelled;
mod view;

use std::collections::BTreeSet;
use std::io;

use hunterkai_core::config::Mode;
use hunterkai_core::ledger::{ConservationError, CoverageLedger};
use hunterkai_core::record::{Finding, Location, StepKind, WitnessStep};
use hunterkai_core::{BlockingCause, Derivation, EdgeTier, Tier};
use serde::{Deserialize, Serialize};

pub use columns::{ColumnTable, LineShape, LineSource, MemorySources};
pub use diff::{
    BaseResults, BaseResultsState, DiffScope, DiffSource, DiffState, SelectedFinding,
    SkippedChange, SkippedChanges,
};
pub use numbers::{Count, Measurement, Precision, UpperBound};
pub use routes::RoutesInput;
pub use sarif::ASSUMPTION_LAYERS;

/// Default cap on the findings any format lists.
pub const DEFAULT_MAX_RESULTS: usize = 5_000;

/// Default number of candidate entries the terminal and Markdown list.
pub const DEFAULT_CANDIDATE_LIMIT: usize = 20;

/// Default number of entries of one rule the terminal and Markdown list.
pub const DEFAULT_RULE_LIMIT: usize = 5;

/// What the engine does not check about a candidate. Terminal and Markdown reports print it with
/// every report that counts a candidate, whether or not a check was recorded for one, because a
/// check inside a helper function is often not recorded at all; `explain` prints it with every
/// flow. It names no kind of check, because the engine does evaluate some forms of the common
/// ones: a value tested against a fixed set of constants is narrowed to them.
pub const CHECKS_NOT_EVALUATED: &str = "HunterKai applies the sanitizers it knows. It does not \
                                        yet evaluate most checks in your code, so a candidate \
                                        may already be protected.";

/// What a step of an evidence chain does, in plain words, with how sure the engine is of the call it
/// passes through when it is not certain. A step's own note quotes the id of the spec atom or rule
/// behind it; a reader needs the place, so that id is left out here, and `explain` with its details
/// still prints the note.
pub fn step_text(step: &WitnessStep) -> String {
    let mut text = match step.kind {
        StepKind::Source => "the data enters here".to_string(),
        StepKind::Sink => match step.undecided_condition().or(step.address_checks()) {
            Some(more) => format!("reaches the dangerous call; {more}"),
            None => "reaches the dangerous call".to_string(),
        },
        // Operators, and sanitizers that do not clear the class, are such steps too: their notes
        // quote no id.
        StepKind::Propagate if step.note.contains('`') => {
            "passes through a library call".to_string()
        }
        StepKind::Propagate
        | StepKind::Param
        | StepKind::Argument
        | StepKind::Return
        | StepKind::Assign
        | StepKind::Field
        | StepKind::Concat
        | StepKind::Call => without_ids(&step.note).replace(" (default rule)", ""),
    };
    let call = match step.edge {
        EdgeTier::Strict => return text,
        EdgeTier::Wide => "the call has a few possible targets",
        EdgeTier::Weak => "the call has many possible targets",
        EdgeTier::Unknown if text.contains("could not resolve") => return text,
        EdgeTier::Unknown => "the call could not be resolved",
    };
    if text.is_empty() {
        text.push_str(call);
    } else {
        text.push_str(&format!(" ({call})"));
    }
    text
}

/// Most further places at which the data of a flow enters that a finding counts.
pub const MAX_OTHER_PLACES: usize = 8;

/// How many places, besides its source, the data that reaches the dangerous call of a flow enters
/// at: `2 other places`, or `None` without one.
pub fn other_places(f: &Finding) -> Option<String> {
    // A finding stored before the places were kept has their number only.
    let n = f.other_sources.len().max(usize::from(f.alt_witnesses));
    let count = Count::of_len(n.min(MAX_OTHER_PLACES));
    let or_more = if n < MAX_OTHER_PLACES { "" } else { " or more" };
    let places = count.plural("place", "places");
    (n > 0).then(|| format!("{count}{or_more} other {places}"))
}

/// `note` without the ids it quotes as "by `<id>`".
fn without_ids(note: &str) -> String {
    const QUOTED: &str = " by `";
    let mut out = String::with_capacity(note.len());
    let mut rest = note;
    while let Some((before, quoted)) = rest.split_once(QUOTED) {
        let Some((_, after)) = quoted.split_once('`') else {
            break;
        };
        out.push_str(before);
        rest = after;
    }
    out.push_str(rest);
    out
}

/// The only analysis configuration of this version.
pub const DEFAULT_CONFIGURATION: &str = "interactive";

/// Facts about the scan that every report prints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanMeta {
    pub scan_id: String,
    pub engine_version: String,
    /// Content hash of the spec packs in use.
    pub spec_hash: String,
    /// Analysis configuration; always `interactive` in this version.
    pub configuration: String,
    pub mode: Mode,
    /// How the results were derived: `cold` for every scan today (`warm` is reserved for a
    /// later cache). Printed as `meta.derivation` in JSON and `hk.derivation` in SARIF.
    #[serde(default)]
    pub derivation: Derivation,
    /// Display name of the scanned root, for example the directory name. Never an absolute
    /// path: renderers keep only the last path component of whatever they are given.
    pub root_name: String,
    /// Start time, as the engine formatted it (RFC 3339 UTC, for example
    /// `2026-11-11T10:00:00Z`).
    pub started_at: String,
    /// End time, in the same format.
    pub finished_at: String,
    /// Wall time of the scan, measured.
    pub wall_ms: u64,
    /// The shapes of the lines the findings point at, recorded while the scanned text was at
    /// hand, so SARIF can give character columns when no [`LineSource`] is passed (a report
    /// rendered later from the stored run). Lengths and character widths only, no text.
    #[serde(default, skip_serializing_if = "ColumnTable::is_empty")]
    pub columns: ColumnTable,
    /// Set for a diff scan: what it compared and which findings it selected. Every format then
    /// lists the selected findings only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<DiffScope>,
    /// The scheme of the occurrence ids
    /// ([`hunterkai_core::occurrence::OCCURRENCE_SCHEME`]), so that ids of two schemes are never
    /// compared. Printed as `meta.occurrence_scheme` in JSON and `hk.occurrence_scheme` in SARIF.
    /// Stored metadata that names none was written with
    /// [`hunterkai_core::occurrence::UNNAMED_OCCURRENCE_SCHEME`] ids.
    #[serde(default = "unnamed_occurrence_scheme")]
    pub occurrence_scheme: String,
    /// The rules held for review for their findings that pass through several functions alone,
    /// sorted (`held_for_review: through-functions`). A finding with the blocking cause `held-rule`
    /// of one of them says so, and so does the sentence on the held rules. No format prints the
    /// list itself: the class rows of the coverage ledger name these rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held_through_functions: Vec<String>,
}

/// The occurrence-id scheme of stored metadata that names none.
fn unnamed_occurrence_scheme() -> String {
    hunterkai_core::occurrence::UNNAMED_OCCURRENCE_SCHEME.to_string()
}

impl Default for ScanMeta {
    fn default() -> Self {
        ScanMeta {
            scan_id: String::new(),
            engine_version: hunterkai_core::ENGINE_VERSION.to_string(),
            spec_hash: String::new(),
            configuration: DEFAULT_CONFIGURATION.to_string(),
            mode: Mode::Offline,
            derivation: Derivation::Cold,
            root_name: String::new(),
            started_at: String::new(),
            finished_at: String::new(),
            wall_ms: 0,
            columns: ColumnTable::default(),
            diff: None,
            occurrence_scheme: hunterkai_core::occurrence::OCCURRENCE_SCHEME.to_string(),
            held_through_functions: Vec::new(),
        }
    }
}

/// What to list, and how much.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportOptions {
    /// Tiers listed in full (default: the tiers [`Tier::shown_by_default`] selects). Other tiers
    /// are counts.
    pub show: BTreeSet<Tier>,
    /// Extra tiers SARIF includes as `kind: review`, `level: note`.
    pub sarif_include: BTreeSet<Tier>,
    /// The most findings any format lists in full (default [`DEFAULT_MAX_RESULTS`]); a note says
    /// when the cap applies. Below the default it asks the terminal and Markdown for a short list:
    /// an entry then names at most three other candidates of a rule, which do not count against
    /// it, so that the candidates of one source line cannot use it up.
    pub max_results: usize,
    /// The most entries of candidates the terminal and Markdown list (default
    /// [`DEFAULT_CANDIDATE_LIMIT`]); `None` lists them all.
    pub candidate_limit: Option<usize>,
    /// The most entries of one rule the terminal and Markdown list in each section (default
    /// [`DEFAULT_RULE_LIMIT`]). `None` lists them all and, unless `max_results` asks for a short
    /// list, names every candidate of an entry; each name then counts against `max_results`.
    pub rule_limit: Option<usize>,
}

impl Default for ReportOptions {
    fn default() -> Self {
        ReportOptions {
            show: view::ALL_TIERS
                .into_iter()
                .filter(|t| t.shown_by_default())
                .collect(),
            sarif_include: BTreeSet::new(),
            max_results: DEFAULT_MAX_RESULTS,
            candidate_limit: Some(DEFAULT_CANDIDATE_LIMIT),
            rule_limit: Some(DEFAULT_RULE_LIMIT),
        }
    }
}

/// Everything a renderer reads.
pub struct ReportInput<'a> {
    pub findings: &'a [Finding],
    pub ledger: &'a CoverageLedger,
    pub meta: ScanMeta,
    pub options: ReportOptions,
    /// Line text of the scanned files, used only to convert byte columns to character columns in
    /// SARIF. Without it, SARIF reads the line shapes of [`ScanMeta::columns`]; a location on a
    /// line neither covers gets lines but no columns.
    pub lines: Option<&'a dyn LineSource>,
    /// The objections judges made to the findings, by display id: certified ones (the finding is
    /// Unresolved) and disputes the engine could not certify (the finding stays listed). Text and
    /// Markdown print each under its finding; JSON and SARIF carry it (`dispute`, `hk.dispute`).
    pub objections: &'a [Objection],
    /// Read the input as if the findings in test scope were not in it. The caller says how many
    /// there are.
    pub without_tests: bool,
}

/// A model's objection to one finding: the judge cited a node of the finding's evidence path as
/// neutralising the flow. The engine certifies it only when its own facts and models show the
/// cited guard or sanitizer stops the flow for the finding's class; any other objection is a
/// dispute, and the finding stays listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Objection {
    /// The engine certified the objection: the finding is Unresolved.
    pub certified: bool,
    /// Engine text: why the engine could not certify the objection, or what it certified.
    pub reason: String,
    /// Display id of the finding.
    pub finding: String,
    /// The node the judge cited.
    pub node: u32,
    /// The node's role on the path: `source`, `step`, `sink`, `guard` or `sanitizer`.
    pub role: &'static str,
    /// Where the cited node is: a witness step, or a guard's first located check (repository
    /// data, escaped by each renderer).
    pub location: Option<Location>,
    /// The guard or sanitizer the cited node stands for (engine text quoting repository names;
    /// escaped by each renderer).
    pub what: Option<String>,
    /// The mechanism the judge named (model text; escaped and bounded by each renderer).
    pub mechanism: String,
}

impl<'a> ReportInput<'a> {
    /// An input with default options and no line source.
    pub fn new(findings: &'a [Finding], ledger: &'a CoverageLedger, meta: ScanMeta) -> Self {
        ReportInput {
            findings,
            ledger,
            meta,
            options: ReportOptions::default(),
            lines: None,
            objections: &[],
            without_tests: false,
        }
    }
}

/// Something a renderer did that the caller may want to record. Each note also appears in the
/// rendered output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "note", rename_all = "kebab-case")]
pub enum RenderNote {
    /// Findings whose tier this version may not print were withheld (the word lock).
    WithheldLockedTier { count: Count },
    /// Fewer findings of the shown tiers were named than exist ([`ReportOptions::rule_limit`],
    /// [`ReportOptions::candidate_limit`]). The output says so under each section, with the option
    /// that lists them.
    ListingLimited { listed: Count, total: Count },
    /// The listing hit [`ReportOptions::max_results`], or a caller that lowered it got a short list:
    /// no option of the report lists the rest.
    ResultsCapped { listed: Count, total: Count },
    /// The Markdown listing stopped at its size limit, of all findings of the shown tiers. It
    /// replaces the notes on the other limits, which would have listed more.
    SizeLimited { listed: Count, total: Count },
}

/// A rendered report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rendered {
    pub output: String,
    pub notes: Vec<RenderNote>,
    /// How many findings the report lists: the SARIF results, the JSON records, or the findings the
    /// terminal and Markdown name in their sections, in full or by id and place.
    pub listed: u64,
    /// The closing line of a terminal or Markdown report that lists a finding: how to read what is
    /// wrong with it and how to fix it. It is not part of `output`, so that a caller that adds
    /// sections of its own can still end with it.
    pub next_step: Option<String>,
}

/// What a report that was written piece by piece says about itself ([`Rendered`] has its text too).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    pub notes: Vec<RenderNote>,
    /// How many findings the report lists ([`Rendered::listed`]).
    pub listed: u64,
}

/// Why a report could not be rendered.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    /// The coverage ledger does not add up, so its coverage line would be wrong.
    #[error(transparent)]
    Ledger(#[from] ConservationError),
    #[error("could not serialize the report: {0}")]
    Json(serde_json::Error),
    /// What the report is written to did not take it.
    #[error("could not write the report: {0}")]
    Write(#[from] io::Error),
}

impl From<serde_json::Error> for ReportError {
    fn from(e: serde_json::Error) -> ReportError {
        if e.is_io() {
            ReportError::Write(e.into())
        } else {
            ReportError::Json(e)
        }
    }
}

/// An output format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Sarif,
    Json,
    Markdown,
    /// Terminal text, with or without ANSI colour.
    Text {
        color: bool,
    },
}

/// Render `input` in `format`.
pub fn render(format: Format, input: &ReportInput<'_>) -> Result<Rendered, ReportError> {
    match format {
        Format::Sarif => render_sarif(input),
        Format::Json => render_json(input),
        Format::Markdown => render_markdown(input),
        Format::Text { color } => render_text(input, color),
    }
}

/// Render `input` in `format` with the scan's route inventory: JSON carries it under
/// `route_inventory` and SARIF as the run property `hk.routes`, never as results (see
/// [`routes`]). Terminal and Markdown are as [`render`] gives them: their route section is the
/// caller's. Without `routes` this is [`render`].
pub fn render_with_routes(
    format: Format,
    input: &ReportInput<'_>,
    routes: Option<&RoutesInput<'_>>,
) -> Result<Rendered, ReportError> {
    match format {
        Format::Sarif | Format::Json => {
            let mut output = Vec::new();
            let written = write_with_routes(format, input, routes, 1, &mut output)?;
            let output = String::from_utf8(output)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok(Rendered {
                output,
                notes: written.notes,
                listed: written.listed,
                next_step: None,
            })
        }
        Format::Markdown => render_markdown(input),
        Format::Text { color } => render_text(input, color),
    }
}

/// Write what [`render_with_routes`] gives to `out`. SARIF and JSON, which hold every finding, are
/// written piece by piece, so the report is never whole in memory; their findings are printed on
/// up to `threads` threads. The bytes are the same at every number of threads.
///
/// When this fails, `out` may have taken a part of the report.
pub fn write_with_routes(
    format: Format,
    input: &ReportInput<'_>,
    routes: Option<&RoutesInput<'_>>,
    threads: usize,
    out: &mut dyn io::Write,
) -> Result<Written, ReportError> {
    match format {
        Format::Sarif => sarif::write(input, routes, threads, out),
        Format::Json => json::write(input, routes, threads, out),
        Format::Markdown | Format::Text { .. } => {
            let rendered = render(format, input)?;
            out.write_all(rendered.output.as_bytes())?;
            Ok(Written {
                notes: rendered.notes,
                listed: rendered.listed,
            })
        }
    }
}

/// SARIF 2.1.0 for code scanning.
pub fn render_sarif(input: &ReportInput<'_>) -> Result<Rendered, ReportError> {
    render_with_routes(Format::Sarif, input, None)
}

/// JSON: every printable record, the coverage ledger and the scan metadata.
pub fn render_json(input: &ReportInput<'_>) -> Result<Rendered, ReportError> {
    render_with_routes(Format::Json, input, None)
}

/// Markdown for a pull-request comment.
pub fn render_markdown(input: &ReportInput<'_>) -> Result<Rendered, ReportError> {
    markdown::render(input).map(for_a_ci_log)
}

/// Terminal text; `color` adds ANSI styling (repository text is escaped either way).
pub fn render_text(input: &ReportInput<'_>, color: bool) -> Result<Rendered, ReportError> {
    text::render(input, color).map(for_a_ci_log)
}

/// The report, safe to print in a CI job ([`escape::without_runner_commands`]).
fn for_a_ci_log(mut rendered: Rendered) -> Rendered {
    rendered.output = escape::without_runner_commands(rendered.output);
    rendered
}

/// Report order, the order every format lists findings in: tier rank (strongest evidence first),
/// then the weakest edge of a flow (none first, then strict to unknown), severity, path, line,
/// column, rule id, occurrence id and display id. The order is total, so sorting by it is
/// deterministic. The engine numbers display ids (`HK-0001`, ...) in this order.
pub fn report_order(a: &Finding, b: &Finding) -> std::cmp::Ordering {
    view::order(a, b)
}

/// The sentence every format prints when the scan found web frameworks HunterKai has no model
/// for, for example `Request data entering through Koa is not followed, so flows from those
/// requests are not checked.`; `None` when it found none. Engine text only.
pub fn unmodelled_frameworks_statement(ledger: &CoverageLedger) -> Option<String> {
    unmodelled::statement(ledger)
}

/// One sentence for each stage of the scan that failed and left findings out, for example `The
/// search for data flows failed, so only local rules were checked and findings may be missing.`;
/// empty when none did. What a scan leaves out by design is no failure: a language or framework
/// without support, a work bound, a file that could not be read or parsed, or one on which the
/// analysis crashed while it finished at least as many others. A command that ran a scan with a
/// failure never ends like one that ran a clean scan. Engine text only.
pub fn scan_failures(ledger: &CoverageLedger) -> Vec<String> {
    failures::statements(ledger)
        .into_iter()
        .map(str::to_string)
        .collect()
}

/// The sentences a client shows beside the counts of a scan, because the counts alone would
/// mislead: a stage of the scan failed ([`scan_failures`]), or request data entering through a
/// web framework without a model is not followed ([`unmodelled_frameworks_statement`]). A report
/// prints them too. Engine text only.
pub fn scan_notices(ledger: &CoverageLedger) -> Vec<String> {
    let mut notices = scan_failures(ledger);
    notices.extend(unmodelled_frameworks_statement(ledger));
    notices
}

/// What the summary of a scan says about the rules held for review among some findings: their names,
/// the exact number of findings each one has, and how to list them, for example `Held for review: 3
/// findings of a rule that still raises more false alarms than real findings on ordinary code (3
/// py.weak-hash).` and then the command, with the option SARIF has instead, since a client of any
/// format shows the sentence; `None` when no finding is held back by its rule. The terminal and
/// Markdown reports say the same in a line of their own. `through_functions`: the rules held for the
/// findings that pass through several functions alone ([`ScanMeta::held_through_functions`]), which
/// the sentence says. A rule id of a stored record is not escaped here.
pub fn held_rules_statement<'a>(
    findings: impl IntoIterator<Item = &'a Finding>,
    through_functions: &[String],
) -> Option<String> {
    held_rules::summary_statement(findings, through_functions)
}

/// Why something keeps the finding from a stronger tier: the label of its blocking cause
/// ([`BlockingCause::label`]), or, for a rule held for the findings that pass through several
/// functions alone (`through_functions`, [`ScanMeta::held_through_functions`]), that it is.
/// `None` for a finding without a blocking cause.
pub fn blocking_reason(f: &Finding, through_functions: &[String]) -> Option<&'static str> {
    let cause = f.blocking_cause?;
    let a_part = cause == BlockingCause::HeldRule && through_functions.contains(&f.rule_id);
    Some(if a_part {
        BlockingCause::HELD_THROUGH_FUNCTIONS
    } else {
        cause.label()
    })
}

/// The sentence of a route inventory that names web frameworks without a model
/// ([`hunterkai_core::inventory::RouteInventory::unmodelled_frameworks`]): their routes are
/// missing from it. `None` when it names none. Engine text only.
pub fn unmodelled_routes_statement(
    inventory: &hunterkai_core::inventory::RouteInventory,
) -> Option<String> {
    let names: Vec<&str> = inventory
        .unmodelled_frameworks
        .iter()
        .map(String::as_str)
        .collect();
    (!names.is_empty()).then(|| unmodelled::inventory_statement(&names))
}

/// The one-line coverage statement every format prints, for example `analysed 120 of 140 files
/// (3 partially); 16 skipped: top rules minified (10), ...`. Engine text only: it holds no
/// repository text.
pub fn coverage_line(ledger: &CoverageLedger) -> String {
    view::CoverageSummary::of(ledger).line()
}

/// The Python and JavaScript/TypeScript files a scan found (Vue and Svelte components included),
/// whether it analysed them or not. Zero means that there was no program for HunterKai to check.
pub fn source_files(ledger: &CoverageLedger) -> u64 {
    no_findings::source_files(ledger)
}

/// The stable id of a mode, as serialized.
pub(crate) fn mode_id(mode: Mode) -> &'static str {
    match mode {
        Mode::Offline => "offline",
        Mode::Byok => "byok",
        Mode::Agent => "agent",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_options_follow_the_tier_contract() {
        let o = ReportOptions::default();
        for t in view::ALL_TIERS {
            assert_eq!(o.show.contains(&t), t.shown_by_default());
        }
        assert!(o.sarif_include.is_empty());
        assert_eq!(o.max_results, 5000);
        assert_eq!(o.candidate_limit, Some(20));
        assert_eq!(o.rule_limit, Some(5));
        assert_eq!(ScanMeta::default().configuration, "interactive");
    }

    #[test]
    fn a_step_reads_in_plain_words_and_names_no_id() {
        let say = |kind, note: &str, edge| {
            step_text(&WitnessStep {
                kind,
                location: Location::default(),
                note: note.into(),
                edge,
            })
        };
        let strict = EdgeTier::Strict;
        for (kind, note, words) in [
            (
                StepKind::Source,
                "source `py.web.args`",
                "the data enters here",
            ),
            (
                StepKind::Sink,
                "reaches an argument of sink `py.db.execute`",
                "reaches the dangerous call",
            ),
            (
                StepKind::Propagate,
                "propagator `py.str.join`",
                "passes through a library call",
            ),
            // The same kind of step, but no library call.
            (
                StepKind::Propagate,
                "operand of an operator",
                "operand of an operator",
            ),
            (
                StepKind::Propagate,
                "through a sanitizer that does not clear this class",
                "through a sanitizer that does not clear this class",
            ),
            (
                StepKind::Param,
                "enters a parameter of the called function by `py.map.get`",
                "enters a parameter of the called function",
            ),
            (
                StepKind::Call,
                "read back from the database by `py.orm.get`; the store is modelled, not proved",
                "read back from the database; the store is modelled, not proved",
            ),
            (
                StepKind::Call,
                "written by `py.orm.save",
                "written by `py.orm.save",
            ),
            (StepKind::Assign, "", ""),
        ] {
            assert_eq!(say(kind, note, strict), words);
        }
        assert_eq!(
            say(StepKind::Param, "enters a parameter", EdgeTier::Wide),
            "enters a parameter (the call has a few possible targets)"
        );
        assert_eq!(
            say(StepKind::Return, "", EdgeTier::Weak),
            "the call has many possible targets"
        );
        // A note that says so already is not followed by the same words.
        assert_eq!(
            say(
                StepKind::Call,
                "passes through a call HunterKai could not resolve (default rule)",
                EdgeTier::Unknown
            ),
            "passes through a call HunterKai could not resolve"
        );
    }

    #[test]
    fn mode_ids_match_serde() {
        for m in [Mode::Offline, Mode::Byok, Mode::Agent] {
            assert_eq!(
                serde_json::to_string(&m).unwrap(),
                format!("\"{}\"", mode_id(m))
            );
        }
    }
}
