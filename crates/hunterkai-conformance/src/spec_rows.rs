//! The spec-row runner: every `must_flow` and `must_not_flow` snippet of every built-in pack,
//! run through the flow analysis.
//!
//! Each snippet is lowered as a one-file program and analysed with the shipped packs plus the
//! test pack ([`SpecSet::builtin_with_test_pack`]), which provides `hunterkai_test.source()` and
//! `hunterkai_test.sink(x)`. The file is the one the row names (`file`), when the row only
//! applies to files at a conventional place. Sources whose label is off by default (environment,
//! command line) are analysed with their own label enabled as well.
//!
//! What a snippet must show depends on the kind of row:
//!
//! | Row | `must_flow` passes when a candidate... | `must_not_flow` passes when no candidate... |
//! |---|---|---|
//! | source, parameter source | starts at the row (the row is one of its source atoms) | starts at the row |
//! | sink | fires at the row (the row is its sink atom, or one merged into it) | fires at the row |
//! | propagator | carries taint through the row (a propagator atom of its witness) | exists at all |
//! | propagator without `from` | exists at all | exists at all |
//! | sanitizer | exists at all | of a class the row cleans exists |
//! | stored write, stored read | of class `xss-stored` rests on the row (a rule atom) | of class `xss-stored` rests on the row |
//! | stored field | of class `xss-stored` exists | of class `xss-stored` exists |
//! | URL join, URL value | exists at all | exists at all |
//! | callback rule (when it has snippets) | exists at all | exists at all |
//! | character check | exists at all | exists at all |
//! | checked types | exists at all | exists at all |
//! | character replacement | of class `sql-injection` with no condition left open exists | of class `sql-injection` with no condition left open exists |
//!
//! A module-loader row is not judged on flow candidates: its snippet is lowered next to a target
//! module (`hunterkai_test_modules/target.py` or `.js`, [`pipeline::loader_target`]), and the
//! row's `must_flow` passes when the snippet's module loads the target, as the test scope links
//! modules (`hunterkai_flow::module_links`), its `must_not_flow` when it does not.
//!
//! A character check's `must_flow` shows a flow the row must not hide (a class its alphabet
//! does not rule out, or data that goes around the check), and its `must_not_flow` a filter
//! whose only flow the row's alphabet rules out; which classes an alphabet rules out is the
//! engine's table, not the row's. Likewise the `must_flow` of checked types shows data the
//! library does not check, and their `must_not_flow` only data it does. The `must_flow` of a
//! character replacement shows a call that leaves a value able to end the quotes around it, and
//! its `must_not_flow` one after which only the database decides that.
//!
//! A stored-field row makes fields server-chosen: its `must_flow` writes a whole object and
//! renders a field a request may set (the row must not hide it), and its `must_not_flow`
//! renders only fields the row makes server-chosen. A URL-join row places a URL's parts: its
//! `must_flow` passes a reference that names its own host (the row must not hide it), and its
//! `must_not_flow` one that keeps the base's host. A URL-value row says which part a field or
//! method holds: its `must_flow` chooses the host through one, and its `must_not_flow` changes
//! a later part. A propagator without `from` names a call that only reads what it is given: its
//! `must_flow` shows a flow past the call that the row must not hide, and its `must_not_flow`
//! one that would need the call to write into an argument. A callback rule's snippets show what the
//! library passes to the function it calls back: its `must_flow` a flow the rule must not hide,
//! its `must_not_flow` data the library does not pass. A source row restricted to some classes
//! counts only candidates of those classes. A
//! sanitizer's `must_flow` shows a flow the row must not hide (data that goes around the
//! sanitizer, or a class it does not clean), so any candidate passes it. A propagator's or
//! sanitizer's `must_not_flow` is judged on every candidate, because a row in the middle of a
//! flow cannot be "used" by a flow it stops.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use hunterkai_core::record::AtomRole;
use hunterkai_core::tier::BlockingCause;
use hunterkai_core::{LangFamily, VulnClass};
use hunterkai_flow::{FlowCandidate, FlowOptions};
use hunterkai_specs::{AtomTests, SourceLabel, SpecPack, SpecSet};

use crate::pipeline::{self, PipelineError};

/// The kind of a spec row that carries snippets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RowKind {
    Source,
    ParamSource,
    Sink,
    Sanitizer,
    Propagator,
    /// A propagator without `from`: a call that only reads what it is given.
    ReadingCall,
    /// A stored-values write (stored cross-site scripting).
    StoredWrite,
    /// A stored-values read.
    StoredRead,
    /// A declaration that makes a model's fields server-chosen.
    StoredField,
    /// A URL join: which argument is the base URL and which the reference.
    UrlJoin,
    /// A URL value: which fields and methods hold which part of a URL.
    UrlValue,
    /// A callback rule with snippets: what a library passes to the functions it calls back.
    Callback,
    /// A predicate that holds only for values made of some characters.
    CharacterCheck,
    /// Types whose values a library checks before the code reads them.
    CheckedTypes,
    /// A call that loads a module by a name or path its argument holds.
    ModuleLoader,
    /// A call that replaces or drops characters of a text.
    CharacterReplacement,
    /// A call that gives a part of a text.
    TextPart,
    /// Fields of its objects that a library fills in itself.
    LibraryField,
}

impl RowKind {
    /// The YAML section the row belongs to.
    pub fn section(self) -> &'static str {
        match self {
            RowKind::Source => "sources",
            RowKind::ParamSource => "param_sources",
            RowKind::Sink => "sinks",
            RowKind::Sanitizer => "sanitizers",
            RowKind::Propagator | RowKind::ReadingCall => "propagators",
            RowKind::StoredWrite => "stored_writes",
            RowKind::StoredRead => "stored_reads",
            RowKind::StoredField => "stored_fields",
            RowKind::UrlJoin => "url_joins",
            RowKind::UrlValue => "url_values",
            RowKind::Callback => "callbacks",
            RowKind::CharacterCheck => "character_checks",
            RowKind::CheckedTypes => "checked_types",
            RowKind::ModuleLoader => "module_loaders",
            RowKind::CharacterReplacement => "character_replacements",
            RowKind::TextPart => "text_parts",
            RowKind::LibraryField => "library_fields",
        }
    }
}

/// Which kind of snippet a result is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SnippetKind {
    MustFlow,
    MustNotFlow,
}

impl SnippetKind {
    /// The YAML key of the snippet list.
    pub fn key(self) -> &'static str {
        match self {
            SnippetKind::MustFlow => "must_flow",
            SnippetKind::MustNotFlow => "must_not_flow",
        }
    }
}

/// One row of a pack with snippets, ready to run.
#[derive(Clone, Debug)]
pub struct SpecRow {
    /// The pack name (`python/flask`).
    pub pack: String,
    pub family: LangFamily,
    pub kind: RowKind,
    pub id: String,
    /// The source label of a source or parameter-source row.
    pub label: Option<SourceLabel>,
    /// Classes a source row is restricted to, a sink row's class, a sanitizer row's classes,
    /// the classes a propagator row leaves undecided.
    pub classes: Vec<VulnClass>,
    pub tests: AtomTests,
}

/// The outcome of one snippet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnippetResult {
    pub kind: SnippetKind,
    /// Position of the snippet in its list (0-based).
    pub index: usize,
    pub passed: bool,
    /// What the analysis produced, for the report: the candidates and the snippet's status.
    pub detail: String,
}

/// The outcome of every snippet of one row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowResult {
    pub pack: String,
    pub id: String,
    pub kind: RowKind,
    pub snippets: Vec<SnippetResult>,
}

impl RowResult {
    /// True when every snippet of the row passed.
    pub fn passed(&self) -> bool {
        self.snippets.iter().all(|s| s.passed)
    }
}

/// Results of every row of every built-in pack, in pack and row order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpecRowReport {
    pub rows: Vec<RowResult>,
}

/// Counts of one pack.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PackTotals {
    pub rows: usize,
    pub rows_passed: usize,
    pub snippets: usize,
    pub snippets_passed: usize,
}

impl SpecRowReport {
    /// Rows with at least one failing snippet.
    pub fn failures(&self) -> impl Iterator<Item = &RowResult> {
        self.rows.iter().filter(|r| !r.passed())
    }

    /// Totals per pack, by pack name.
    pub fn per_pack(&self) -> BTreeMap<&str, PackTotals> {
        let mut out: BTreeMap<&str, PackTotals> = BTreeMap::new();
        for r in &self.rows {
            let t = out.entry(r.pack.as_str()).or_default();
            t.rows += 1;
            t.rows_passed += usize::from(r.passed());
            t.snippets += r.snippets.len();
            t.snippets_passed += r.snippets.iter().filter(|s| s.passed).count();
        }
        out
    }

    /// Totals over every pack.
    pub fn totals(&self) -> PackTotals {
        let mut t = PackTotals::default();
        for p in self.per_pack().values() {
            t.rows += p.rows;
            t.rows_passed += p.rows_passed;
            t.snippets += p.snippets;
            t.snippets_passed += p.snippets_passed;
        }
        t
    }

    /// The report as Markdown: totals per pack, then every failing snippet with what the
    /// analysis produced.
    pub fn to_markdown(&self) -> String {
        let mut s = String::new();
        let total = self.totals();
        let _ = writeln!(s, "# Spec-row conformance\n");
        let _ = writeln!(
            s,
            "{} of {} rows pass; {} of {} snippets pass.\n",
            total.rows_passed, total.rows, total.snippets_passed, total.snippets
        );
        let _ = writeln!(
            s,
            "| Pack | Rows | Rows passing | Snippets | Snippets passing |"
        );
        let _ = writeln!(s, "|---|---:|---:|---:|---:|");
        for (pack, t) in self.per_pack() {
            let _ = writeln!(
                s,
                "| {pack} | {} | {} | {} | {} |",
                t.rows, t.rows_passed, t.snippets, t.snippets_passed
            );
        }
        let failures: Vec<&RowResult> = self.failures().collect();
        if failures.is_empty() {
            let _ = writeln!(s, "\nEvery row passes.");
            return s;
        }
        let _ = writeln!(s, "\n## Failing rows\n");
        for r in failures {
            let _ = writeln!(s, "### `{}` ({}, {})\n", r.id, r.pack, r.kind.section());
            for sn in r.snippets.iter().filter(|x| !x.passed) {
                let _ = writeln!(s, "- {} #{}: {}", sn.kind.key(), sn.index, sn.detail);
            }
            let _ = writeln!(s);
        }
        s
    }
}

/// Every row with snippets of `packs`, in pack order and, within a pack, by section.
pub fn rows_of(packs: &[SpecPack]) -> Vec<SpecRow> {
    let mut out = Vec::new();
    for p in packs {
        let row = |kind, id: &str, label, classes, tests: &AtomTests| SpecRow {
            pack: p.pack.clone(),
            family: p.family,
            kind,
            id: id.to_string(),
            label,
            classes,
            tests: tests.clone(),
        };
        for r in &p.sources {
            let classes = r.classes.clone().unwrap_or_default();
            out.push(row(
                RowKind::Source,
                &r.id,
                Some(r.label),
                classes,
                &r.tests,
            ));
        }
        for r in &p.param_sources {
            out.push(row(
                RowKind::ParamSource,
                &r.id,
                Some(r.label),
                Vec::new(),
                &r.tests,
            ));
        }
        for r in &p.sinks {
            out.push(row(RowKind::Sink, &r.id, None, vec![r.class], &r.tests));
        }
        for r in &p.sanitizers {
            out.push(row(
                RowKind::Sanitizer,
                &r.id,
                None,
                r.classes.clone(),
                &r.tests,
            ));
        }
        for r in &p.propagators {
            let kind = if r.from.is_empty() {
                RowKind::ReadingCall
            } else {
                RowKind::Propagator
            };
            out.push(row(kind, &r.id, None, r.except_classes.clone(), &r.tests));
        }
        for r in &p.stored_writes {
            out.push(row(
                RowKind::StoredWrite,
                &r.id,
                None,
                vec![VulnClass::XssStored],
                &r.tests,
            ));
        }
        for r in &p.stored_reads {
            out.push(row(
                RowKind::StoredRead,
                &r.id,
                None,
                vec![VulnClass::XssStored],
                &r.tests,
            ));
        }
        for r in &p.stored_fields {
            out.push(row(
                RowKind::StoredField,
                &r.id,
                None,
                vec![VulnClass::XssStored],
                &r.tests,
            ));
        }
        for r in &p.url_joins {
            out.push(row(RowKind::UrlJoin, &r.id, None, Vec::new(), &r.tests));
        }
        for r in &p.url_values {
            out.push(row(RowKind::UrlValue, &r.id, None, Vec::new(), &r.tests));
        }
        for r in p.callbacks.iter().filter(|r| !r.tests.is_empty()) {
            out.push(row(RowKind::Callback, &r.id, None, Vec::new(), &r.tests));
        }
        for r in &p.character_checks {
            out.push(row(
                RowKind::CharacterCheck,
                &r.id,
                None,
                Vec::new(),
                &r.tests,
            ));
        }
        for r in &p.checked_types {
            out.push(row(
                RowKind::CheckedTypes,
                &r.id,
                None,
                Vec::new(),
                &r.tests,
            ));
        }
        for r in &p.library_fields {
            out.push(row(
                RowKind::LibraryField,
                &r.id,
                None,
                Vec::new(),
                &r.tests,
            ));
        }
        for r in &p.module_loaders {
            out.push(row(
                RowKind::ModuleLoader,
                &r.id,
                None,
                Vec::new(),
                &r.tests,
            ));
        }
        for r in &p.character_replacements {
            out.push(row(
                RowKind::CharacterReplacement,
                &r.id,
                None,
                vec![VulnClass::PathTraversal, VulnClass::SqlInjection],
                &r.tests,
            ));
        }
        for r in &p.text_parts {
            out.push(row(
                RowKind::TextPart,
                &r.id,
                None,
                vec![VulnClass::PathTraversal],
                &r.tests,
            ));
        }
    }
    out
}

/// Flow options for a row: user input, plus the row's own source label.
fn options_for(row: &SpecRow) -> FlowOptions {
    let mut opts = FlowOptions::default();
    if let Some(label) = row.label
        && !opts.enabled_labels.contains(&label)
    {
        opts.enabled_labels.push(label);
    }
    opts
}

/// Does this candidate exercise the row the way a `must_flow` snippet must?
fn shows_row(row: &SpecRow, c: &FlowCandidate) -> bool {
    match row.kind {
        RowKind::Source | RowKind::ParamSource => {
            c.source_atoms.contains(&row.id)
                && (row.classes.is_empty() || row.classes.contains(&c.class))
        }
        // A sink atom merged into a more specific atom of the same call, class and source is
        // named among the candidate's sink atoms: it fired there too.
        RowKind::Sink => {
            c.sink_atom == row.id
                || c.atoms
                    .iter()
                    .any(|a| a.id == row.id && a.role == AtomRole::Sink)
        }
        // For a class the row leaves undecided, the flow is one through a call without a model.
        RowKind::Propagator => {
            let undecided = row.classes.contains(&c.class)
                && c.blocking_cause == Some(BlockingCause::UnknownCallee);
            undecided
                || c.atoms
                    .iter()
                    .any(|a| a.id == row.id && a.role == AtomRole::Propagator)
        }
        // A join places a URL's parts; a reference that names its own host must still flow.
        RowKind::Sanitizer | RowKind::UrlJoin | RowKind::UrlValue | RowKind::Callback => true,
        RowKind::ReadingCall => true,
        // A stored flow names every write, builder and read row it rests on as a rule atom.
        RowKind::StoredWrite | RowKind::StoredRead => {
            c.class == VulnClass::XssStored
                && c.atoms
                    .iter()
                    .any(|a| a.id == row.id && a.role == AtomRole::Rule)
        }
        RowKind::StoredField => c.class == VulnClass::XssStored,
        RowKind::CharacterCheck | RowKind::CheckedTypes | RowKind::LibraryField => true,
        // Judged on what the snippet loads, not on candidates ([`run_loader_snippet`]).
        RowKind::ModuleLoader => false,
        // Quotes a row doubles in SQL text leave a finding that does harm under a condition only.
        RowKind::CharacterReplacement | RowKind::TextPart => {
            row.classes.contains(&c.class) && c.undecided_condition.is_none()
        }
    }
}

/// Is this candidate one a `must_not_flow` snippet forbids?
fn forbidden(row: &SpecRow, c: &FlowCandidate) -> bool {
    match row.kind {
        RowKind::Source
        | RowKind::ParamSource
        | RowKind::Sink
        | RowKind::StoredWrite
        | RowKind::StoredRead => shows_row(row, c),
        RowKind::Propagator
        | RowKind::ReadingCall
        | RowKind::UrlJoin
        | RowKind::UrlValue
        | RowKind::Callback
        | RowKind::CharacterCheck
        | RowKind::CheckedTypes
        | RowKind::LibraryField => true,
        RowKind::Sanitizer => row.classes.contains(&c.class),
        RowKind::CharacterReplacement | RowKind::TextPart => shows_row(row, c),
        RowKind::StoredField => c.class == VulnClass::XssStored,
        RowKind::ModuleLoader => false,
    }
}

/// A short description of a candidate for reports.
fn describe(c: &FlowCandidate) -> String {
    format!(
        "{} at line {} (sink `{}`, sources [{}], source line {})",
        c.class,
        c.sink.span.start_line,
        c.sink_atom,
        c.source_atoms.join(", "),
        c.source.span.start_line
    )
}

fn describe_all(cands: &[FlowCandidate]) -> String {
    if cands.is_empty() {
        return "no candidate".to_string();
    }
    let parts: Vec<String> = cands.iter().map(describe).collect();
    parts.join("; ")
}

/// Run one snippet of a row.
pub fn run_snippet(
    specs: &SpecSet,
    row: &SpecRow,
    kind: SnippetKind,
    index: usize,
    snippet: &str,
) -> SnippetResult {
    let opts = options_for(row);
    if row.kind == RowKind::ModuleLoader {
        return run_loader_snippet(specs, row, kind, index, snippet, &opts);
    }
    let scan = match &row.tests.file {
        Some(path) => pipeline::scan_snippet_at(path, snippet, specs, &opts),
        None => pipeline::scan_snippet(row.family, snippet, specs, &opts),
    };
    let cands = &scan.flow.candidates;
    let passed = match kind {
        SnippetKind::MustFlow => cands.iter().any(|c| shows_row(row, c)),
        SnippetKind::MustNotFlow => !cands.iter().any(|c| forbidden(row, c)),
    };
    let mut detail = describe_all(cands);
    if !matches!(scan.status, hunterkai_core::ledger::FileStatus::Analysed) {
        detail.push_str(&format!(" ({} is not fully analysed)", scan.path));
    }
    if !scan.flow.capped.is_empty() {
        detail.push_str(" (a work bound was reached)");
    }
    SnippetResult {
        kind,
        index,
        passed,
        detail,
    }
}

/// Run one snippet of a module-loader row: it passes when the snippet's module loads the target
/// module (`must_flow`), or does not (`must_not_flow`).
fn run_loader_snippet(
    specs: &SpecSet,
    row: &SpecRow,
    kind: SnippetKind,
    index: usize,
    snippet: &str,
    opts: &FlowOptions,
) -> SnippetResult {
    let scan = pipeline::scan_loader_snippet(row.family, snippet, specs, opts);
    let passed = match kind {
        SnippetKind::MustFlow => scan.loads_target,
        SnippetKind::MustNotFlow => !scan.loads_target,
    };
    let mut detail = if scan.loads_target {
        "the snippet loads the target module".to_string()
    } else {
        "the snippet does not load the target module".to_string()
    };
    if scan.computed_loads > 0 {
        let _ = write!(
            detail,
            " ({} loads by a name that starts with a value the code does not fix)",
            scan.computed_loads
        );
    }
    if !matches!(scan.status, hunterkai_core::ledger::FileStatus::Analysed) {
        let _ = write!(detail, " ({} is not fully analysed)", scan.path);
    }
    SnippetResult {
        kind,
        index,
        passed,
        detail,
    }
}

/// Run every snippet of one row.
pub fn run_row(specs: &SpecSet, row: &SpecRow) -> RowResult {
    let mut snippets = Vec::new();
    for (kind, list) in [
        (SnippetKind::MustFlow, row.tests.must_flow.to_vec()),
        (SnippetKind::MustNotFlow, row.tests.must_not_flow.to_vec()),
    ] {
        for (i, s) in list.iter().enumerate() {
            snippets.push(run_snippet(specs, row, kind, i, s));
        }
    }
    RowResult {
        pack: row.pack.clone(),
        id: row.id.clone(),
        kind: row.kind,
        snippets,
    }
}

/// Run every row of every shipped pack (the test pack's own rows included) and report.
pub fn run_builtin() -> Result<SpecRowReport, PipelineError> {
    let specs =
        SpecSet::builtin_with_test_pack().map_err(|e| PipelineError::Specs(e.to_string()))?;
    let rows = rows_of(specs.packs());
    run_rows(&specs, &rows)
}

/// Run the given rows on a few analysis threads; the report keeps the rows' order.
pub fn run_rows(specs: &SpecSet, rows: &[SpecRow]) -> Result<SpecRowReport, PipelineError> {
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 4);
    let chunk = rows.len().div_ceil(workers).max(1);
    let mut results: Vec<RowResult> = Vec::with_capacity(rows.len());
    let parts: Vec<Result<Vec<RowResult>, PipelineError>> = std::thread::scope(|scope| {
        let handles: Vec<_> = rows
            .chunks(chunk)
            .map(|part| {
                std::thread::Builder::new()
                    .name("hunterkai-conformance-rows".into())
                    .stack_size(pipeline::ANALYSIS_STACK_BYTES)
                    .spawn_scoped(scope, move || {
                        part.iter().map(|r| run_row(specs, r)).collect::<Vec<_>>()
                    })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| match h {
                Ok(h) => h
                    .join()
                    .map_err(|_| PipelineError::Thread("a spec-row worker panicked".into())),
                Err(e) => Err(PipelineError::Thread(e.to_string())),
            })
            .collect()
    });
    for p in parts {
        results.extend(p?);
    }
    Ok(SpecRowReport { rows: results })
}
