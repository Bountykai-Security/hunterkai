//! Diff scans: the change set, the findings that touch it, the base's results, and what a diff
//! scan says about itself (`docs/engine-design.md`, section 10).
//!
//! A diff scan analyses the whole tree like any other scan, because flows cross files: a change
//! in one file can make a finding whose sink lies in another. Then it selects the findings its
//! reports list:
//!
//! * the findings whose evidence touches the change set
//!   ([`ChangeSet::touches`](hunterkai_universe::changes::ChangeSet::touches)): any step of the
//!   whole witness (not only the steps a record lists), the source, the sink, another place whose
//!   data reaches the sink ([`Finding::other_sources`]), or a located check on the chop lies on a
//!   changed line or in a file that changed in whole; a misuse finding by its location, also in a
//!   packed script, whose text is searched for keys although its code stays unread;
//! * the findings whose witness goes through a call on a changed line, or past lines that were only
//!   deleted: between two steps in one function, or between a step and such a call, may have stood
//!   what protected the data ([`Connections`]);
//! * the findings that data reaches in this way from another place than the one the witness shows;
//! * with base results (the JSON report of a scan of the base), the findings whose occurrence id
//!   the base results do not hold, when they list every finding of the base and their ids follow
//!   this engine's scheme ([`hunterkai_core::occurrence::OCCURRENCE_SCHEME`]; a report that names
//!   none predates schemes). A finding the base results list in test scope and that is in
//!   production scope now is not in the base: the application did not run it there
//!   ([`hunterkai_ledger::in_tree::record_covers`]);
//! * with base results, the findings they do hold when more is wrong now: data reaches the sink
//!   from a place they do not list for it, or they hold it only as Plausible and its evidence
//!   does not keep it there any more. Whoever accepted the finding of the base has not seen that.
//!
//! The change set is read on its own thread while the analysis workers run, so a diff scan takes
//! about as long as a full scan. When it cannot be read, every finding is selected, and the
//! reports, the scan summary and the coverage ledger (layer `diff`, state `unavailable`) say
//! why. A finding the base results hold as it is now is listed when it touches the change, but it
//! is not new: the CI gate ([`hunterkai_report::gate`]) never counts it. The changed source files
//! the scan left out are named with the reason; the gate fails when an ignore rule of the
//! repository hides one.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use hunterkai_core::ledger::{CandidateTotals, FileStatus, LayerRow};
use hunterkai_core::occurrence::{OCCURRENCE_SCHEME, normalize_code_text};
use hunterkai_core::record::{Finding, FindingScope, Location};
use hunterkai_core::{BlockingCause, FileKind, Span, Tier};
use hunterkai_flow::{FlowCandidate, FlowResult, MAX_ALT};
use hunterkai_ledger::in_tree::record_covers;
use hunterkai_report::{
    BaseResults, BaseResultsState, DiffScope, DiffSource, DiffState, SelectedFinding,
    SkippedChange, SkippedChanges,
};
use hunterkai_universe::Universe;
use hunterkai_universe::changes::{self, ChangeOrigin, ChangeSet, ChangesUnavailable, GitOptions};
use serde::{Deserialize, Serialize};

use crate::files::is_packed_script;
use crate::records::{
    function_in_module, held_by_evidence, module_name_of, name_in_module, without_module,
};
use crate::scan::tier_counts;

/// Largest base-results file read.
pub const MAX_BASE_RESULTS_BYTES: u64 = 256 * 1024 * 1024;

/// Most findings read from base results.
pub const MAX_BASE_RESULTS_FINDINGS: usize = 1_000_000;

/// Ledger layer of a diff scan's change set: `ran`, or `unavailable` when it could not be read.
pub const DIFF_LAYER: &str = "diff";

/// Ledger layer of the base results, when some were given: `ran`, `capped` (incomplete) or
/// `unavailable`.
pub const BASE_RESULTS_LAYER: &str = "diff-base-results";

/// What a diff scan compares with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffBase {
    /// A Git base revision (`origin/main`), and the Git program to read it with (`None`: the
    /// first `git` on the engine's search path).
    Git { base: String, git: Option<PathBuf> },
    /// A file listing the changed paths, relative to the scanned directory.
    ChangedFiles(PathBuf),
}

/// A diff scan's request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffRequest {
    pub base: DiffBase,
    /// The JSON report of a scan of the base.
    pub base_results: Option<PathBuf>,
}

impl DiffRequest {
    /// Check what can be checked before a scan starts: the form of a base revision.
    pub fn check(&self) -> Result<(), String> {
        match &self.base {
            DiffBase::Git { base, .. } => changes::check_revision(base),
            DiffBase::ChangedFiles(_) => Ok(()),
        }
    }

    fn source(&self) -> DiffSource {
        match self.base {
            DiffBase::Git { .. } => DiffSource::Git,
            DiffBase::ChangedFiles(_) => DiffSource::ChangedFiles,
        }
    }
}

fn unavailable(reason: &str) -> ChangesUnavailable {
    ChangesUnavailable {
        reason: reason.to_string(),
    }
}

/// A change set being read on its own thread.
pub(crate) struct PendingChanges {
    handle: Option<JoinHandle<(Result<ChangeSet, ChangesUnavailable>, Duration)>>,
}

/// Start reading the change set of `request` on a thread. In a repository that is not `trusted`,
/// Git runs only when nothing in its `.git` leads elsewhere.
pub(crate) fn start(
    universe: Arc<Universe>,
    request: &DiffRequest,
    trusted: bool,
) -> PendingChanges {
    let base = request.base.clone();
    let handle = std::thread::Builder::new()
        .name("change-set".into())
        .spawn(move || {
            let started = Instant::now();
            let changes =
                catch_unwind(AssertUnwindSafe(|| read_changes(&universe, &base, trusted)))
                    .unwrap_or_else(|_| {
                        Err(unavailable(
                            "the change set could not be read (an engine error)",
                        ))
                    });
            (changes, started.elapsed())
        })
        .ok();
    PendingChanges { handle }
}

fn read_changes(
    universe: &Universe,
    base: &DiffBase,
    trusted: bool,
) -> Result<ChangeSet, ChangesUnavailable> {
    match base {
        DiffBase::Git { base, git } => changes::from_git(
            universe,
            base,
            &GitOptions {
                git: git.clone(),
                trusted,
                ..GitOptions::default()
            },
        ),
        DiffBase::ChangedFiles(list) => changes::from_list(universe, list),
    }
}

impl PendingChanges {
    /// Wait for the change set; also returns how long reading it took.
    pub(crate) fn finish(self) -> (Result<ChangeSet, ChangesUnavailable>, Duration) {
        match self.handle.map(JoinHandle::join) {
            Some(Ok(done)) => done,
            _ => (
                Err(unavailable(
                    "the change set could not be read (an engine error)",
                )),
                Duration::ZERO,
            ),
        }
    }
}

/// The base results a diff scan read.
#[derive(Clone, Debug, Default)]
pub(crate) struct BaseFindings {
    pub results: BaseResults,
    /// The base's findings by occurrence id.
    pub findings: HashMap<String, BaseFinding>,
}

#[derive(Deserialize)]
struct BaseReport {
    kind: String,
    #[serde(default)]
    meta: Option<BaseMeta>,
    #[serde(default)]
    summary: Option<BaseSummary>,
    findings: Vec<BaseFinding>,
    #[serde(default)]
    diff: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct BaseMeta {
    /// Absent in reports written before occurrence-id schemes were named.
    #[serde(default)]
    occurrence_scheme: Option<String>,
}

#[derive(Deserialize)]
struct BaseSummary {
    #[serde(default)]
    printable: Option<u64>,
    #[serde(default)]
    listed: Option<u64>,
}

/// What a diff scan compares of a finding of the base results. A field another engine wrote in a
/// form this one does not know counts as absent.
#[derive(Clone, Debug, Default, Deserialize)]
pub(crate) struct BaseFinding {
    occurrence_id: String,
    /// Absent for a finding in production scope.
    #[serde(default)]
    scope: FindingScope,
    #[serde(default, deserialize_with = "if_known")]
    tier: Option<Tier>,
    #[serde(default, deserialize_with = "if_known")]
    blocking_cause: Option<BlockingCause>,
    #[serde(default, deserialize_with = "if_known")]
    source: Option<Location>,
    #[serde(default, deserialize_with = "if_known")]
    other_sources: Option<Vec<Location>>,
}

fn if_known<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = serde_json::Value::deserialize(d)?;
    Ok(serde_json::from_value(value).ok())
}

impl BaseFinding {
    /// True when the finding was only Plausible in the base, for a reason of its own evidence that
    /// does not hold `now` any more.
    fn is_weaker_than(&self, now: &Finding) -> bool {
        self.tier == Some(Tier::Plausible)
            && held_by_evidence(self.blocking_cause)
            && now.tier.rank() < Tier::Plausible.rank()
    }

    /// The places the data of `now` comes from that the base does not list for the finding.
    ///
    /// Each place of the base stands for one place of now, the closest one ([`PlaceKey::is`]), and
    /// of equally close ones for one that the change left alone. `opened` says of a place whether the
    /// change touches it or its way in, `functions` are those of now ([`functions_now`]). Where the
    /// base lists as many places as a finding keeps, there may have been more: a place it does not
    /// list is then new only when the change opened it.
    fn new_places<'a>(
        &self,
        now: &'a Finding,
        opened: impl Fn(&Location) -> bool,
        functions: &HashSet<(&str, String)>,
    ) -> Vec<&'a Location> {
        let mut base: Vec<(PlaceKey, bool)> = self
            .places()
            .map(|l| {
                let key = PlaceKey::of(l);
                let stays = functions.contains(&(l.path.as_str(), key.function.clone()));
                (key, stays)
            })
            .collect();
        let mut rest: Vec<(&Location, PlaceKey, bool)> = sources(now)
            .map(|l| (l, PlaceKey::of(l), opened(l)))
            .collect();
        for how in [Same::Unchanged, Same::Moved, Same::Edited] {
            for touched in [false, true] {
                rest.retain(|(_, now, changed)| {
                    let known = base.iter().position(|(b, stays)| {
                        *changed == touched && now.is(b, *stays, how, touched)
                    });
                    known.map(|i| base.remove(i)).is_none()
                });
            }
        }
        let complete = self.other_sources.as_ref().map_or(0, Vec::len) < MAX_ALT;
        rest.into_iter()
            .filter(|&(_, _, changed)| changed || complete)
            .map(|(at, _, _)| at)
            .collect()
    }

    /// The places the data came from in the base.
    fn places(&self) -> impl Iterator<Item = &Location> {
        self.source
            .iter()
            .chain(self.other_sources.iter().flatten())
    }
}

/// The functions that the files of the base's places have now, by path and name in their module:
/// those the call graph knows. A place of the base in one of them has not moved to another function.
fn functions_now<'a>(
    base: &BaseFindings,
    flow: Option<&'a FlowResult>,
) -> HashSet<(&'a str, String)> {
    let places = base.findings.values().flat_map(BaseFinding::places);
    let paths: HashSet<&str> = places.map(|l| l.path.as_str()).collect();
    flow.into_iter()
        .flat_map(|f| &f.call_graph.functions)
        .filter(|f| paths.contains(f.path.as_str()))
        .map(|f| (f.path.as_str(), name_in_module(&f.path, &f.qualname)))
        .collect()
}

/// How a place of now can be one that the base lists, the closest way first.
#[derive(Clone, Copy)]
enum Same {
    /// The file, the function and the code are the same.
    Unchanged,
    /// The function and its code are in another file.
    Moved,
    /// The code of the function is another, or its name.
    Edited,
}

/// What tells the places apart that data of a finding comes from.
struct PlaceKey {
    path: String,
    function: String,
    /// The function has a name of its own. A callback has the name of the call it is an argument
    /// of (`app.get#2`), which any other route can have too.
    named: bool,
    code: String,
}

impl PlaceKey {
    fn of(l: &Location) -> PlaceKey {
        let symbol = l.symbol.as_deref().unwrap_or_default();
        PlaceKey {
            path: l.path.clone(),
            function: function_in_module(l),
            named: !symbol.is_empty() && !symbol.contains(['#', '<']),
            code: normalize_code_text(l.snippet.as_deref().unwrap_or_default()),
        }
    }

    /// True when this place, which the change touches or not (`changed`), is `base`, a place of the
    /// base. What the change wrote is an old place only when the name of its function says so, and a
    /// place in another function or file is one only when the base's function is gone from its file
    /// (it was renamed or moved), not when it `stays` there.
    fn is(&self, base: &PlaceKey, stays: bool, how: Same, changed: bool) -> bool {
        let path = self.path == base.path;
        let function = self.function == base.function;
        let code = self.code == base.code;
        match how {
            Same::Unchanged => path && function && code,
            Same::Moved => !stays && function && code && (self.named || !changed),
            Same::Edited if changed => path && function && self.named,
            Same::Edited => path && (function || code && !stays),
        }
    }
}

/// The places the data of a finding comes from: its source and the others.
fn sources(f: &Finding) -> impl Iterator<Item = &Location> {
    f.source.iter().chain(&f.other_sources)
}

/// True for an occurrence id: `hk1-` and 24 lowercase hex characters.
pub fn is_occurrence_id(s: &str) -> bool {
    s.strip_prefix("hk1-").is_some_and(|hex| {
        hex.len() == 24
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn unreadable(reason: String) -> BaseFindings {
    BaseFindings {
        results: BaseResults {
            state: BaseResultsState::Unreadable,
            findings: 0,
            reason: Some(reason),
        },
        findings: HashMap::new(),
    }
}

/// Read base results: the JSON report (`--format json`) of a scan of the base. They are
/// complete when the report lists every printable finding of its scan and is not itself the
/// report of a diff scan.
pub(crate) fn read_base_results(path: Option<&Path>) -> BaseFindings {
    let Some(path) = path else {
        return BaseFindings::default();
    };
    let meta = match std::fs::metadata(path) {
        Ok(m) if m.is_file() => m,
        Ok(_) => return unreadable("the base results are not a file".into()),
        Err(e) => return unreadable(format!("the base results cannot be read: {e}")),
    };
    if meta.len() > MAX_BASE_RESULTS_BYTES {
        return unreadable(format!(
            "the base results are larger than {MAX_BASE_RESULTS_BYTES} bytes"
        ));
    }
    let mut bytes = Vec::new();
    let read = std::fs::File::open(path)
        .and_then(|f| f.take(MAX_BASE_RESULTS_BYTES + 1).read_to_end(&mut bytes));
    if let Err(e) = read {
        return unreadable(format!("the base results cannot be read: {e}"));
    }
    if bytes.len() as u64 > MAX_BASE_RESULTS_BYTES {
        return unreadable(format!(
            "the base results are larger than {MAX_BASE_RESULTS_BYTES} bytes"
        ));
    }
    let report: BaseReport = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(_) => {
            return unreadable(
                "the base results are not a HunterKai JSON report (scan the base with \
                 --format json)"
                    .into(),
            );
        }
    };
    drop(bytes);
    if report.kind != "hunterkai-report" {
        return unreadable(
            "the base results are not a HunterKai JSON report (scan the base with --format json)"
                .into(),
        );
    }
    if report.findings.len() > MAX_BASE_RESULTS_FINDINGS {
        return unreadable(format!(
            "the base results hold more than {MAX_BASE_RESULTS_FINDINGS} findings"
        ));
    }
    let mut known = HashMap::with_capacity(report.findings.len());
    let mut invalid = 0usize;
    for f in report.findings {
        if is_occurrence_id(&f.occurrence_id) {
            known.insert(f.occurrence_id.clone(), f);
        } else {
            invalid += 1;
        }
    }
    let listed = report.summary.as_ref().and_then(|s| s.listed);
    let printable = report.summary.as_ref().and_then(|s| s.printable);
    let scheme = report
        .meta
        .as_ref()
        .and_then(|m| m.occurrence_scheme.as_deref());
    let incomplete = if report.diff.is_some() {
        Some("they are the report of a diff scan, which lists only the findings it selected".into())
    } else if scheme != Some(OCCURRENCE_SCHEME) {
        Some(format!(
            "their occurrence ids follow another scheme than this engine's \
             ({OCCURRENCE_SCHEME}), so none can be compared: scan the base again with this engine"
        ))
    } else if invalid > 0 {
        Some(format!("{invalid} of their entries are not occurrence ids"))
    } else {
        match (listed, printable) {
            (Some(l), Some(p)) if l >= p => None,
            (Some(l), Some(p)) => Some(format!("the report lists {l} of {p} findings")),
            _ => Some("the report does not say whether it lists every finding".into()),
        }
    };
    let findings = known.len() as u64;
    BaseFindings {
        results: BaseResults {
            state: if incomplete.is_some() {
                BaseResultsState::Incomplete
            } else {
                BaseResultsState::Read
            },
            findings,
            reason: incomplete,
        },
        findings: known,
    }
}

/// Every location of a finding's evidence: the record's own with every place its data comes from,
/// the whole witness, source and sink of its flow candidate, and the located checks on its chop.
fn evidence<'a>(
    f: &'a Finding,
    origin: Option<usize>,
    flow: Option<&'a FlowResult>,
) -> impl Iterator<Item = &'a Location> + 'a {
    let candidate = origin.and_then(|i| flow.and_then(|fl| fl.candidates.get(i)));
    let checks = origin.and_then(|i| flow.and_then(|fl| fl.chop_checks.get(i)));
    std::iter::once(&f.location)
        .chain(sources(f))
        .chain(f.witness.iter().map(|s| &s.location))
        .chain(candidate.into_iter().flat_map(|c| {
            std::iter::once(&c.sink)
                .chain(std::iter::once(&c.source))
                .chain(c.witness.iter().map(|s| &s.location))
        }))
        .chain(
            checks
                .into_iter()
                .flat_map(|c| c.sites.iter().map(|s| &s.location)),
        )
}

/// The changed files the scan analysed as Python or JavaScript/TypeScript source: the files of a
/// change set hold none the scan left out ([`skipped_changes`]).
fn changed_source_files(set: &ChangeSet) -> u64 {
    set.files
        .keys()
        .filter(|path| FileKind::from_path(path).is_code())
        .count() as u64
}

/// The places of the witness of `c`, with its source and its sink.
fn steps(c: &FlowCandidate) -> impl Iterator<Item = &Location> {
    let steps = c.witness.iter().map(|s| &s.location);
    steps.chain([&c.source, &c.sink])
}

/// What lies between the steps of the findings in the functions of changed files. The calls that
/// lead from one function of a witness to the next one are no steps, and neither is what was
/// deleted between two steps.
#[derive(Default)]
struct Connections<'a> {
    /// The functions of the call graph, by path and name.
    functions: HashMap<(&'a str, &'a str), u32>,
    /// The functions around a function of a witness, itself included, by path and name. Each name is
    /// taken apart once, however many findings step through it.
    around: HashMap<(&'a str, &'a str), Vec<u32>>,
    /// The functions around the steps and the places of the findings, by path and name in their
    /// module.
    of_evidence: HashMap<(&'a str, &'a str), usize>,
    /// The calls each of them makes, by the function called. A call in a function written inside it,
    /// such as a callback, is one of its own.
    calls: Vec<HashMap<u32, CallLines>>,
}

/// The calls of one function to another one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CallLines {
    first: u32,
    last: u32,
    /// One of them lies on a changed line.
    changed: bool,
}

impl CallLines {
    /// The lines of the call at `span` itself. `functions` are the functions of its file, by position:
    /// what stands in one that is written among the arguments, such as a callback, is no part of what
    /// the call hands on.
    fn of(span: &Span, functions: &[Span], touches: impl Fn(u32, u32) -> bool) -> CallLines {
        let (first, last) = lines_of(span);
        let mut call = CallLines {
            first,
            last,
            changed: false,
        };
        let mut next = first;
        let mut read_to = span.start_byte;
        let inside = functions.partition_point(|f| f.start_byte < span.start_byte);
        for f in functions.iter().skip(inside) {
            if f.start_byte >= span.end_byte {
                break;
            }
            if f.start_byte < read_to || f.end_byte > span.end_byte {
                continue;
            }
            if next == first {
                call.last = f.start_line;
            }
            call.changed |= touches(next, f.start_line);
            next = f.end_line;
            read_to = f.end_byte;
        }
        call.changed |= touches(next, last);
        call
    }
}

impl<'a> Connections<'a> {
    fn read(findings: &'a [Finding], flow: &'a FlowResult, set: &ChangeSet) -> Connections<'a> {
        let in_file = |path: &str, symbol: &'a str| without_module(symbol, &module_name_of(path));
        let mut of_evidence: HashMap<(&str, &str), usize> = HashMap::new();
        let places = findings.iter().flat_map(sources);
        for l in places.chain(flow.candidates.iter().flat_map(steps)) {
            if set.files.contains_key(&l.path) {
                let next = of_evidence.len();
                let function = (l.path.as_str(), in_file(&l.path, symbol_of(l)));
                of_evidence.entry(function).or_insert(next);
            }
        }
        if of_evidence.is_empty() {
            return Connections::default();
        }
        let graph = &flow.call_graph;
        // The graph has the functions of a file by position.
        let mut written: HashMap<&str, Vec<Span>> = HashMap::new();
        for f in &graph.functions {
            if set.files.contains_key(&f.path) {
                written.entry(&f.path).or_default().push(f.span);
            }
        }
        let mut calls: Vec<HashMap<u32, CallLines>> = vec![HashMap::new(); of_evidence.len()];
        // The functions around a caller are looked up once, not for each of its calls.
        let mut inside: HashMap<u32, Vec<usize>> = HashMap::new();
        for call in &graph.calls {
            let Some(caller) = graph.functions.get(call.caller as usize) else {
                continue;
            };
            let path = caller.path.as_str();
            let inside = inside.entry(call.caller).or_insert_with(|| {
                if !set.files.contains_key(path) {
                    return Vec::new();
                }
                let functions = around(in_file(path, &caller.qualname));
                functions
                    .filter_map(|f| of_evidence.get(&(path, f)).copied())
                    .collect()
            });
            // A position without a line says nothing about a change.
            if inside.is_empty() || call.span.start_line == 0 {
                continue;
            }
            let functions = written.get(path).map_or(&[][..], Vec::as_slice);
            let lines = CallLines::of(&call.span, functions, |first, last| {
                set.touches(path, first, last)
            });
            for &function in inside.iter() {
                let Some(called) = calls.get_mut(function) else {
                    continue;
                };
                let all = called.entry(call.callee).or_insert(lines);
                all.first = all.first.min(lines.first);
                all.last = all.last.max(lines.last);
                all.changed |= lines.changed;
            }
        }
        let functions = graph.functions.iter().zip(0u32..);
        Connections {
            functions: functions
                .map(|(f, i)| ((f.path.as_str(), f.qualname.as_str()), i))
                .collect(),
            around: HashMap::new(),
            of_evidence,
            calls,
        }
    }

    /// The functions that the witness of `c` steps through, and those written around them.
    fn way(&mut self, c: &'a FlowCandidate) -> BTreeSet<u32> {
        let mut way = BTreeSet::new();
        if self.of_evidence.is_empty() {
            return way;
        }
        for l in steps(c) {
            let (path, symbol) = (l.path.as_str(), symbol_of(l));
            let functions = self.around.entry((path, symbol)).or_insert_with(|| {
                around(symbol)
                    .filter_map(|name| self.functions.get(&(path, name)).copied())
                    .collect()
            });
            way.extend(functions.iter().copied());
        }
        way
    }

    /// True when `set` can have let the data of `place` into `c`, whose [`Self::way`] is `way`: in
    /// the function around it, a call of a function on the way lies on a changed line, or lines were
    /// only deleted between the place and such a call or a step of `c`. What stood there may have
    /// protected the data. A function written inside another one, such as a callback, is part of it.
    fn opened(
        &self,
        place: &Location,
        c: &FlowCandidate,
        way: &BTreeSet<u32>,
        set: &ChangeSet,
    ) -> bool {
        let module = module_name_of(&place.path);
        let function = without_module(symbol_of(place), &module);
        let found = self.of_evidence.get(&(place.path.as_str(), function));
        let Some(calls) = found.and_then(|&i| self.calls.get(i)) else {
            return false;
        };
        let calls: Vec<&CallLines> = way.iter().filter_map(|f| calls.get(f)).collect();
        if calls.iter().any(|c| c.changed) {
            return true;
        }
        let steps = steps(c).filter(|l| {
            l.path == place.path && is_inside(without_module(symbol_of(l), &module), function)
        });
        let (first, last) = calls
            .iter()
            .map(|c| (c.first, c.last))
            .chain(steps.map(|l| lines_of(&l.span)))
            .fold(lines_of(&place.span), |a, b| (a.0.min(b.0), a.1.max(b.1)));
        set.deleted_between(&place.path, first, last)
    }

    /// True when `set` can have made or altered the way that `c` shows: [`Self::opened`] for each
    /// function that its witness steps through.
    fn changed(&self, c: &FlowCandidate, way: &BTreeSet<u32>, set: &ChangeSet) -> bool {
        let mut seen: HashSet<(&str, &str)> = HashSet::new();
        steps(c)
            .filter(|l| seen.insert((&l.path, symbol_of(l))))
            .any(|l| self.opened(l, c, way, set))
    }
}

fn symbol_of(l: &Location) -> &str {
    l.symbol.as_deref().unwrap_or_default()
}

/// The first and the last line of `span`.
fn lines_of(span: &Span) -> (u32, u32) {
    (span.start_line, span.end_line.max(span.start_line))
}

/// The function `name` and those it is written in, whose names it begins with: `run` and `run.later`
/// for `run.later`.
fn around(name: &str) -> impl Iterator<Item = &str> {
    let outer = name.match_indices('.').filter_map(|(at, _)| name.get(..at));
    outer.chain(std::iter::once(name))
}

/// True when `name` is the function `outer` or one that is written inside it: `outer` is one of the
/// functions [`around`] it.
fn is_inside(name: &str, outer: &str) -> bool {
    let rest = name.strip_prefix(outer);
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

/// The changed source files the scan left out.
fn skipped_changes(set: &ChangeSet) -> SkippedChanges {
    let changes = set.skipped.iter().map(|c| SkippedChange {
        path: c.path.clone(),
        status: c.status.clone(),
        files: c.files,
    });
    SkippedChanges::of(changes.collect())
}

/// The changed workflow files among `universe`'s that the scan could not read to their end.
/// `statuses` holds the state of each file, in the universe's order.
pub(crate) fn unread_workflows(
    changes: &Result<ChangeSet, ChangesUnavailable>,
    universe: &Universe,
    statuses: &[Option<FileStatus>],
) -> SkippedChanges {
    let Ok(set) = changes else {
        return SkippedChanges::default();
    };
    let unread = universe.files.iter().zip(statuses).filter_map(|(f, s)| {
        if f.kind != FileKind::Workflow || !set.files.contains_key(&f.path) {
            return None;
        }
        let status = match s.as_ref()? {
            FileStatus::Analysed => return None,
            // The ledger's row has the places; a list of files needs the reason only.
            FileStatus::Partial { reason, .. } => FileStatus::Partial {
                reason: *reason,
                ranges: Vec::new(),
            },
            other => other.clone(),
        };
        Some(SkippedChange {
            path: f.path.clone(),
            status,
            files: None,
        })
    });
    SkippedChanges::of(unread.collect())
}

/// The diff scope of a scan: what it compared and which of `findings` it selected. `origins`
/// maps each finding to its flow candidate, as [`crate::records::number`] returned it.
pub(crate) fn select(
    request: &DiffRequest,
    changes: &Result<ChangeSet, ChangesUnavailable>,
    base: &BaseFindings,
    findings: &[Finding],
    origins: &[Option<usize>],
    flow: Option<&FlowResult>,
) -> DiffScope {
    let complete_base = base.results.state == BaseResultsState::Read;
    let mut connections = match (flow, changes) {
        (Some(flow), Ok(set)) => Connections::read(findings, flow, set),
        _ => Connections::default(),
    };
    let functions = functions_now(base, flow);
    let skipped = changes.iter().flat_map(|set| &set.skipped);
    let packed: HashSet<&str> = skipped
        .filter(|c| is_packed_script(Some(&c.status)))
        .map(|c| c.path.as_str())
        .collect();
    let mut selected = Vec::new();
    for (k, f) in findings.iter().enumerate() {
        let origin = origins.get(k).copied().flatten();
        let changed = |l: &Location| {
            let set = changes.as_ref();
            packed.contains(l.path.as_str())
                || set.is_ok_and(|s| s.touches(&l.path, l.span.start_line, l.span.end_line))
        };
        let candidate = origin.and_then(|i| flow?.candidates.get(i));
        let way = candidate.map(|c| (c, connections.way(c)));
        let way = way.as_ref().zip(changes.as_ref().ok());
        let touches_change = evidence(f, origin, flow).any(changed)
            || way.is_some_and(|((c, way), set)| connections.changed(c, way, set));
        // Results that list the finding as test code say nothing about the same finding in code
        // the application runs.
        let known = base
            .findings
            .get(&f.occurrence_id)
            .filter(|b| record_covers(b.scope, f.scope));
        let new_since_base = complete_base && known.is_none();
        let plausible_in_base = known.is_some_and(|b| b.is_weaker_than(f));
        let opened = |l: &Location| {
            changed(l) || way.is_some_and(|((c, way), set)| connections.opened(l, c, way, set))
        };
        let new_places = match known {
            Some(b) => b.new_places(f, opened, &functions),
            None => f.other_sources.iter().filter(|&l| opened(l)).collect(),
        };
        if changes.is_err()
            || touches_change
            || new_since_base
            || plausible_in_base
            || !new_places.is_empty()
        {
            selected.push(SelectedFinding {
                occurrence_id: f.occurrence_id.clone(),
                touches_change,
                new_since_base,
                in_base: known.is_some(),
                plausible_in_base,
                new_places: new_places.into_iter().cloned().collect(),
            });
        }
    }
    let (base_name, base_commit) = match (&request.base, changes) {
        (DiffBase::Git { base, .. }, Ok(set)) => match &set.origin {
            ChangeOrigin::Git { merge_base, .. } => (Some(base.clone()), Some(merge_base.clone())),
            ChangeOrigin::ChangedFiles => (Some(base.clone()), None),
        },
        (DiffBase::Git { base, .. }, Err(_)) => (Some(base.clone()), None),
        (DiffBase::ChangedFiles(_), _) => (None, None),
    };
    let stats = changes.as_ref().map(|s| s.stats).unwrap_or_default();
    let mut scope = DiffScope {
        source: request.source(),
        base: base_name,
        base_commit,
        state: if changes.is_ok() {
            DiffState::Applied
        } else {
            DiffState::BaseUnavailable
        },
        reason: changes.as_ref().err().map(|e| e.reason.clone()),
        changed_files: stats.changed_files,
        changed_source_files: changes.as_ref().ok().map(changed_source_files),
        whole_files: stats.whole_files,
        changed_lines: stats.changed_lines,
        skipped_changes: changes.as_ref().map(skipped_changes).unwrap_or_default(),
        unread_workflows: SkippedChanges::default(),
        unmatched_entries: stats.unmatched_entries,
        invalid_entries: stats.invalid_entries,
        unmatched_names: changes
            .as_ref()
            .map(|s| s.unmatched.clone())
            .unwrap_or_default(),
        base_results: base.results.clone(),
        total_findings: findings.len() as u64,
        selected,
    };
    scope.sort();
    scope
}

/// The coverage-ledger layer rows of a diff scan.
pub(crate) fn ledger_rows(scope: &DiffScope) -> Vec<LayerRow> {
    let mut rows = vec![LayerRow {
        name: DIFF_LAYER.to_string(),
        state: match scope.state {
            DiffState::Applied => "ran",
            DiffState::BaseUnavailable => "unavailable",
        }
        .to_string(),
        wall_ms: 0,
        work: scope.changed_files,
    }];
    let state = match scope.base_results.state {
        BaseResultsState::NotGiven => None,
        BaseResultsState::Read => Some("ran"),
        BaseResultsState::Incomplete => Some("capped"),
        BaseResultsState::Unreadable => Some("unavailable"),
    };
    if let Some(state) = state {
        rows.push(LayerRow {
            name: BASE_RESULTS_LAYER.to_string(),
            state: state.to_string(),
            wall_ms: 0,
            work: scope.base_results.findings,
        });
    }
    rows
}

/// What the `scan` summary says about a diff scan (`docs/rpc.md`, section 3.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSummary {
    pub source: DiffSource,
    /// The base revision as given. User text: escape before display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// The merge base the tree was compared with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<String>,
    pub state: DiffState,
    /// Why the change set could not be read (engine text; escape before display).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub changed_files: u64,
    pub whole_files: u64,
    pub changed_lines: u64,
    /// The changed source files the scan left out. Repository text: escape before display.
    #[serde(default, skip_serializing_if = "SkippedChanges::is_empty")]
    pub skipped_changes: SkippedChanges,
    pub unmatched_entries: u64,
    pub invalid_entries: u64,
    pub base_results: BaseResults,
    /// The selected findings, by tier.
    pub selected: CandidateTotals,
    /// The selected findings that count as new for `--fail-on`
    /// ([`SelectedFinding::counts_as_new`]), by tier.
    pub new: CandidateTotals,
}

/// The summary of a diff scope over the scan's findings.
pub fn summary(scope: &DiffScope, findings: &[Finding]) -> DiffSummary {
    let selected: Vec<&Finding> = findings
        .iter()
        .filter(|f| scope.selection(&f.occurrence_id).is_some())
        .collect();
    let new: Vec<&Finding> = selected
        .iter()
        .copied()
        .filter(|f| {
            scope
                .selection(&f.occurrence_id)
                .is_some_and(SelectedFinding::counts_as_new)
        })
        .collect();
    DiffSummary {
        source: scope.source,
        base: scope.base.clone(),
        base_commit: scope.base_commit.clone(),
        state: scope.state,
        reason: scope.reason.clone(),
        changed_files: scope.changed_files,
        whole_files: scope.whole_files,
        changed_lines: scope.changed_lines,
        skipped_changes: scope.skipped_changes.clone(),
        unmatched_entries: scope.unmatched_entries,
        invalid_entries: scope.invalid_entries,
        base_results: scope.base_results.clone(),
        selected: tier_counts(selected.iter().map(|f| &f.tier)),
        new: tier_counts(new.iter().map(|f| &f.tier)),
    }
}

/// One line about a diff scan for the engine's standard error. Repository and user text is
/// escaped by the caller.
pub fn stderr_line(summary: &DiffSummary) -> String {
    match summary.state {
        DiffState::BaseUnavailable => format!(
            "diff scan: the change set could not be read ({}); every finding is reported and \
             counts as new",
            summary
                .reason
                .as_deref()
                .unwrap_or("no reason was recorded")
        ),
        DiffState::Applied => format!(
            "diff scan: {} changed {}{}; {} {} selected, {} new",
            summary.changed_files,
            if summary.changed_files == 1 {
                "file"
            } else {
                "files"
            },
            match summary.skipped_changes.files {
                0 => String::new(),
                1 => " and 1 changed source file that was not analysed".to_string(),
                n => format!(" and {n} changed source files that were not analysed"),
            },
            summary.selected.total,
            if summary.selected.total == 1 {
                "finding"
            } else {
                "findings"
            },
            summary.new.total
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;

    use hunterkai_core::Tier;
    use hunterkai_flow::FunctionSite;
    use hunterkai_universe::changes::{ChangeStats, FileChange, LineRange};

    fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p
    }

    #[test]
    fn occurrence_ids_are_recognised() {
        assert!(is_occurrence_id("hk1-0123456789abcdef01234567"));
        for bad in [
            "hk1-0123456789ABCDEF01234567",
            "hk1-0123",
            "hk2-0123456789abcdef01234567",
            "",
        ] {
            assert!(!is_occurrence_id(bad), "{bad}");
        }
    }

    #[test]
    fn base_results_are_complete_only_when_they_list_everything() {
        let dir = tempfile::tempdir().unwrap();
        let id = "hk1-0123456789abcdef01234567";
        let complete = write(
            dir.path(),
            "complete.json",
            &format!(
                r#"{{"kind":"hunterkai-report","meta":{{"occurrence_scheme":"v2"}},"summary":{{"printable":1,"listed":1}},"findings":[{{"occurrence_id":"{id}","extra":1}}]}}"#
            ),
        );
        let b = read_base_results(Some(&complete));
        assert_eq!(b.results.state, BaseResultsState::Read);
        assert_eq!(b.results.findings, 1);
        let known = b.findings.get(id).expect("the finding is read");
        assert_eq!(known.scope, FindingScope::Production);

        // Ids of another scheme, or of a report that names none, cannot be compared.
        for meta in [r#""meta":{"occurrence_scheme":"v1"},"#, r#""meta":{},"#, ""] {
            let other = write(
                dir.path(),
                "other-scheme.json",
                &format!(
                    r#"{{"kind":"hunterkai-report",{meta}"summary":{{"printable":1,"listed":1}},"findings":[{{"occurrence_id":"{id}"}}]}}"#
                ),
            );
            let b = read_base_results(Some(&other));
            assert_eq!(b.results.state, BaseResultsState::Incomplete, "{meta}");
            assert!(
                b.results.reason.unwrap().contains("another scheme"),
                "{meta}"
            );
        }

        let capped = write(
            dir.path(),
            "capped.json",
            &format!(
                r#"{{"kind":"hunterkai-report","meta":{{"occurrence_scheme":"v2"}},"summary":{{"printable":9,"listed":1}},"findings":[{{"occurrence_id":"{id}"}}]}}"#
            ),
        );
        let b = read_base_results(Some(&capped));
        assert_eq!(b.results.state, BaseResultsState::Incomplete);
        assert!(b.results.reason.unwrap().contains("lists 1 of 9"));

        let diff = write(
            dir.path(),
            "diff.json",
            r#"{"kind":"hunterkai-report","summary":{"printable":0,"listed":0},"findings":[],"diff":{}}"#,
        );
        assert_eq!(
            read_base_results(Some(&diff)).results.state,
            BaseResultsState::Incomplete
        );
        let tampered = write(
            dir.path(),
            "tampered.json",
            r#"{"kind":"hunterkai-report","summary":{"printable":1,"listed":1},"findings":[{"occurrence_id":"../x"}]}"#,
        );
        assert_eq!(
            read_base_results(Some(&tampered)).results.state,
            BaseResultsState::Incomplete
        );

        for (name, text) in [
            ("sarif.json", r#"{"version":"2.1.0","runs":[]}"#),
            ("other.json", r#"{"kind":"other","findings":[]}"#),
            ("broken.json", "{"),
            ("binary.json", "\u{0}\u{1}"),
        ] {
            let p = write(dir.path(), name, text);
            assert_eq!(
                read_base_results(Some(&p)).results.state,
                BaseResultsState::Unreadable,
                "{name}"
            );
        }
        assert_eq!(
            read_base_results(Some(&dir.path().join("missing.json")))
                .results
                .state,
            BaseResultsState::Unreadable
        );
        assert_eq!(
            read_base_results(Some(dir.path())).results.state,
            BaseResultsState::Unreadable
        );
        assert_eq!(
            read_base_results(None).results.state,
            BaseResultsState::NotGiven
        );
    }

    fn finding(n: u32, path: &str, line: u32) -> Finding {
        let mut f: Finding = serde_json::from_value(serde_json::json!({
            "id": format!("HK-{n:04}"),
            "occurrence_id": format!("hk1-{n:024x}"),
            "rule_id": "test.sql-injection",
            "class": "sql-injection",
            "cwe": [89],
            "severity": "critical",
            "claim_type": "flow",
            "tier": "candidate",
            "title": "t",
            "message": "m",
            "location": {"path": path, "span": {"start_byte": 0, "end_byte": 1, "start_line": line,
                         "start_col": 1, "end_line": line, "end_col": 2}},
            "atoms": [],
            "cone_signature": "cone1-000000000000000000000000",
            "region_complete": true,
            "path_condition": "unchecked",
            "attempt": "not_attempted",
            "disposition": "open",
            "alt_witnesses": 0,
            "fix_note": "sql-injection",
            "precision": "unmeasured"
        }))
        .unwrap();
        f.tier = Tier::Candidate;
        f
    }

    fn change_set(files: Vec<(&str, FileChange)>) -> ChangeSet {
        ChangeSet {
            origin: ChangeOrigin::Git {
                base: "main".into(),
                base_commit: "b".repeat(40),
                head_commit: "c".repeat(40),
                merge_base: "a".repeat(40),
            },
            files: files
                .into_iter()
                .map(|(p, c)| (p.to_string(), c))
                .collect::<BTreeMap<_, _>>(),
            deletions: BTreeMap::new(),
            skipped: Vec::new(),
            unmatched: Vec::new(),
            stats: ChangeStats {
                changed_files: 1,
                ..ChangeStats::default()
            },
        }
    }

    fn git_request() -> DiffRequest {
        DiffRequest {
            base: DiffBase::Git {
                base: "main".into(),
                git: None,
            },
            base_results: None,
        }
    }

    #[test]
    fn findings_are_selected_by_touch_or_by_novelty() {
        let findings = vec![
            finding(1, "a.py", 5),
            finding(2, "a.py", 50),
            finding(3, "b.py", 1),
        ];
        let origins = vec![None; 3];
        let changes = Ok(change_set(vec![(
            "a.py",
            FileChange::Lines(vec![LineRange { start: 4, end: 6 }]),
        )]));
        let scope = select(
            &git_request(),
            &changes,
            &BaseFindings::default(),
            &findings,
            &origins,
            None,
        );
        assert_eq!(scope.state, DiffState::Applied);
        assert_eq!(scope.base.as_deref(), Some("main"));
        assert_eq!(scope.base_commit, Some("a".repeat(40)));
        let chosen: Vec<&str> = scope
            .selected
            .iter()
            .map(|s| s.occurrence_id.as_str())
            .collect();
        assert_eq!(chosen, vec![findings[0].occurrence_id.as_str()]);

        // Complete base results: b.py's finding is new although it touches nothing.
        let mut base = BaseFindings {
            results: BaseResults {
                state: BaseResultsState::Read,
                findings: 2,
                reason: None,
            },
            findings: HashMap::new(),
        };
        for f in &findings[..2] {
            let known = BaseFinding {
                occurrence_id: f.occurrence_id.clone(),
                ..BaseFinding::default()
            };
            base.findings.insert(f.occurrence_id.clone(), known);
        }
        let scope = select(&git_request(), &changes, &base, &findings, &origins, None);
        assert_eq!(scope.selected.len(), 2);
        let first = scope.selection(&findings[0].occurrence_id).unwrap();
        assert!(first.touches_change && first.in_base && !first.counts_as_new());
        let third = scope.selection(&findings[2].occurrence_id).unwrap();
        assert!(third.new_since_base && !third.touches_change);
        let s = summary(&scope, &findings);
        assert_eq!((s.selected.total, s.new.total), (2, 1));

        // An unreadable change set selects everything and says why.
        let down = Err(unavailable("git was not found on the search path"));
        let scope = select(
            &git_request(),
            &down,
            &BaseFindings::default(),
            &findings,
            &origins,
            None,
        );
        assert_eq!(scope.state, DiffState::BaseUnavailable);
        assert_eq!(scope.selected.len(), 3);
        assert_eq!(
            scope.reason.as_deref(),
            Some("git was not found on the search path")
        );
        let rows = ledger_rows(&scope);
        assert_eq!(rows[0].name, DIFF_LAYER);
        assert_eq!(rows[0].state, "unavailable");
        assert!(stderr_line(&summary(&scope, &findings)).contains("every finding is reported"));
    }

    fn place(path: &str, line: u32, function: &str, code: &str) -> Location {
        let mut l = finding(0, path, line).location;
        l.symbol = Some(function.into());
        l.snippet = Some(code.into());
        l
    }

    /// The finding whose data comes from `places`, and what base results hold of it.
    fn with_places(places: &[Location]) -> (Finding, BaseFinding) {
        let mut f = finding(1, "db.py", 5);
        f.source = places.first().cloned();
        f.other_sources = places.iter().skip(1).cloned().collect();
        let report = serde_json::to_value(&f).unwrap();
        (f, serde_json::from_value(report).unwrap())
    }

    /// The lines of the places a diff scan calls new when `changed` are the changed lines of the
    /// file of the first place, and whether the finding counts as new.
    fn new_lines(before: &[Location], after: &[Location], changed: &[u32]) -> (Vec<u32>, bool) {
        new_lines_among(&[], before, after, changed)
    }

    /// [`new_lines`] in a tree that has the `functions`, by path and name.
    fn new_lines_among(
        functions: &[(&str, &str)],
        before: &[Location],
        after: &[Location],
        changed: &[u32],
    ) -> (Vec<u32>, bool) {
        let mut flow = FlowResult::default();
        for (path, qualname) in functions {
            flow.call_graph.functions.push(FunctionSite {
                path: path.to_string(),
                qualname: qualname.to_string(),
                span: Span::default(),
            });
        }
        let (_, known) = with_places(before);
        let (now, _) = with_places(after);
        let ranges = changed
            .iter()
            .map(|&line| LineRange {
                start: line,
                end: line,
            })
            .collect();
        let changes = Ok(change_set(vec![(
            after[0].path.as_str(),
            FileChange::Lines(ranges),
        )]));
        let base = BaseFindings {
            results: BaseResults {
                state: BaseResultsState::Read,
                findings: 1,
                reason: None,
            },
            findings: HashMap::from([(known.occurrence_id.clone(), known)]),
        };
        let scope = select(
            &git_request(),
            &changes,
            &base,
            &[now],
            &[None],
            Some(&flow),
        );
        let Some(chosen) = scope.selected.first() else {
            return (Vec::new(), false);
        };
        assert!(chosen.in_base && !chosen.new_since_base);
        let lines = chosen.new_places.iter().map(|l| l.span.start_line);
        (lines.collect(), chosen.counts_as_new())
    }

    #[test]
    fn a_place_the_base_does_not_list_makes_a_finding_new() {
        let search = place("app.py", 3, "app.search", "request.args[\"q\"]");
        let export = place("app.py", 9, "app.export", "request.args[\"q\"]");
        let both = [search.clone(), export.clone()];
        let old = std::slice::from_ref(&search);
        assert_eq!(new_lines(old, &both, &[9]), (vec![9], true));
        // The new place may come first now, and may be opened by a change elsewhere.
        assert_eq!(
            new_lines(std::slice::from_ref(&export), &both, &[9]),
            (vec![3], true)
        );
        assert_eq!(new_lines(old, &both, &[]), (vec![9], true));
        // Nothing new: the same places, one less, other lines, another order, white space.
        assert_eq!(new_lines(&both, &both, &[3]), (vec![], false));
        assert_eq!(new_lines(&both, old, &[3]), (vec![], false));
        let moved = [
            place("app.py", 29, "app.export", "request.args[ \"q\" ]"),
            place("app.py", 23, "app.search", "request.args[\"q\"]"),
        ];
        assert_eq!(new_lines(&both, &moved, &[23, 29]), (vec![], false));
        // The same code in another file, and a function that was renamed around it.
        let elsewhere = place("web/find.py", 3, "web.find.search", "request.args[\"q\"]");
        assert_eq!(new_lines(old, &[elsewhere], &[]), (vec![], false));
        let renamed = place("app.py", 3, "app.find", "request.args[\"q\"]");
        assert_eq!(
            new_lines(old, std::slice::from_ref(&renamed), &[]),
            (vec![], false)
        );
        // A second one with the same text is one more.
        assert_eq!(
            new_lines(old, &[search.clone(), renamed], &[]),
            (vec![3], true)
        );
        // The function reads another field of the request now: the same way in, edited.
        let sort = place("app.py", 3, "app.search", "request.args[\"sort\"]");
        let edited = std::slice::from_ref(&sort);
        assert_eq!(new_lines(old, edited, &[3]), (vec![], false));
        assert_eq!(
            new_lines(old, &[search.clone(), sort], &[3]),
            (vec![3], true)
        );
        // Another function reads the same field: another way in, in place of the old one.
        assert_eq!(new_lines(old, &[export], &[9]), (vec![9], true));
    }

    #[test]
    fn the_lines_of_a_call_leave_out_the_functions_among_its_arguments() {
        let span = |start_line, end_line, start_byte, end_byte| Span {
            start_line,
            end_line,
            start_byte,
            end_byte,
            ..Span::default()
        };
        // A module, a function above, the caller around the call, and in the call on lines 10 to 20:
        // a callback of lines 11 to 14 with another one inside, and one that stands on line 16.
        let functions = [
            span(1, 90, 0, 900),
            span(2, 4, 20, 40),
            span(8, 30, 80, 300),
            span(11, 14, 110, 140),
            span(12, 13, 120, 130),
            span(16, 16, 160, 165),
            span(40, 50, 400, 500),
        ];
        let call = span(10, 20, 100, 200);
        let changed = |lines: &[u32]| {
            let touches = |a: u32, b: u32| lines.iter().any(|l| (a..=b).contains(l));
            CallLines::of(&call, &functions, touches)
        };
        let lines = |last, changed| CallLines {
            first: 10,
            last,
            changed,
        };
        for own in [10, 11, 14, 15, 16, 17, 20] {
            assert_eq!(changed(&[own]), lines(11, true), "line {own}");
        }
        for other in [9, 12, 13, 21] {
            assert_eq!(changed(&[other]), lines(11, false), "line {other}");
        }
        // Without a function in it, all of the call is its own.
        let plain = CallLines::of(&call, &functions[..3], |a, b| (a..=b).contains(&13));
        assert_eq!(plain, lines(20, true));
    }

    #[test]
    fn a_place_moved_only_when_its_function_is_gone_from_where_it_was() {
        let search = place("app.py", 3, "app.search", "request.args[\"q\"]");
        let export = place("app.py", 9, "app.export", "request.args[\"q\"]");
        let elsewhere = place("web/find.py", 9, "web.find.search", "request.args[\"q\"]");
        let old = std::slice::from_ref(&search);
        let gone = [
            ("app.py", "app.export"),
            ("app.py", "app"),
            ("web/find.py", "web.find.search"),
        ];
        let mut stays = gone.to_vec();
        stays.push(("app.py", "app.search"));
        for now in [export, elsewhere] {
            let now = std::slice::from_ref(&now);
            assert_eq!(new_lines_among(&gone, old, now, &[]), (vec![], false));
            assert_eq!(new_lines_among(&stays, old, now, &[]), (vec![9], true));
        }
        // The function reads the request with other code now.
        let sort = place("app.py", 3, "app.search", "request.args[\"sort\"]");
        let edited = std::slice::from_ref(&sort);
        assert_eq!(new_lines_among(&stays, old, edited, &[3]), (vec![], false));
    }

    #[test]
    fn the_functions_around_one_are_those_its_name_begins_with() {
        let names = |name| around(name).collect::<Vec<_>>();
        assert_eq!(names("run"), ["run"]);
        assert_eq!(
            names("Jobs.run.later"),
            ["Jobs", "Jobs.run", "Jobs.run.later"]
        );
        assert_eq!(names("app.get#2"), ["app", "app.get#2"]);
        assert_eq!(names(""), [""]);
        for name in ["run", "Jobs.run.later", "app.get#2", ""] {
            for outer in [
                "run",
                "Jobs",
                "Jobs.run",
                "Jobs.ru",
                "app.get",
                "app.get#2",
                "",
            ] {
                assert_eq!(is_inside(name, outer), names(name).contains(&outer));
            }
        }
    }

    #[test]
    fn a_place_of_equal_code_that_the_change_left_alone_is_the_one_of_the_base() {
        // Two handlers without a name read the request alike, and the first one is written new.
        let first = place("server.js", 3, "server:app.get", "req.query.q");
        let second = place("server.js", 9, "server:app.get#2", "req.query.q");
        let old = std::slice::from_ref(&first);
        let both = [first.clone(), second];
        assert_eq!(new_lines(old, &both, &[3]), (vec![3], true));
        assert_eq!(new_lines(old, &both, &[9]), (vec![9], true));
    }

    #[test]
    fn a_handler_without_a_name_is_old_only_where_its_code_is() {
        let handler = |line: u32, n: u32, field: &str| {
            let name = format!("app:app.get#{n}");
            [place("app.js", line, &name, &format!("req.query.{field}"))]
        };
        let old = handler(3, 1, "host");
        // A route above it moves its line and its counter.
        assert_eq!(
            new_lines(&old, &handler(12, 2, "host"), &[3]),
            (vec![], false)
        );
        assert_eq!(
            new_lines(&old, &handler(3, 1, "name"), &[3]),
            (vec![3], true)
        );
    }

    #[test]
    fn a_full_list_of_the_base_makes_only_places_on_changed_lines_new() {
        let route = |i: u32| {
            let name = format!("app.route{i}");
            place("app.py", i, &name, "request.args[\"q\"]")
        };
        let nine: Vec<Location> = (1..=9).map(route).collect();
        let shifted: Vec<Location> = (2..=10).map(route).collect();
        // The tenth may have been there without being listed, unless the change wrote it.
        assert_eq!(new_lines(&nine, &shifted, &[]), (vec![], false));
        assert_eq!(new_lines(&nine, &shifted, &[10]), (vec![10], true));
    }

    #[test]
    fn a_finding_that_was_only_plausible_in_the_base_is_new_once_it_is_stronger() {
        let changes = Ok(change_set(vec![]));
        let counts = |tier: Tier, cause: Option<BlockingCause>, now: Tier| {
            let mut before = finding(1, "app.py", 5);
            before.tier = tier;
            before.blocking_cause = cause;
            let known = serde_json::to_value(&before).unwrap();
            let base = BaseFindings {
                results: BaseResults {
                    state: BaseResultsState::Incomplete,
                    findings: 1,
                    reason: None,
                },
                findings: HashMap::from([(
                    before.occurrence_id.clone(),
                    serde_json::from_value(known).unwrap(),
                )]),
            };
            let mut after = finding(1, "app.py", 5);
            after.tier = now;
            let scope = select(&git_request(), &changes, &base, &[after], &[None], None);
            scope.selected.first().is_some_and(|s| {
                assert!(s.in_base && s.plausible_in_base && !s.touches_change);
                s.counts_as_new()
            })
        };
        let undecided = Some(BlockingCause::UndecidedCondition);
        assert!(counts(Tier::Plausible, undecided, Tier::Candidate));
        assert!(counts(Tier::Plausible, undecided, Tier::MisusePresent));
        assert!(!counts(Tier::Plausible, undecided, Tier::Plausible));
        assert!(!counts(Tier::Candidate, None, Tier::Candidate));
        // The mark of a rule that a release lifted says nothing about the code.
        let held = Some(BlockingCause::HeldRule);
        assert!(!counts(Tier::Plausible, held, Tier::Candidate));
    }

    #[test]
    fn an_unknown_word_in_a_finding_of_the_base_does_not_lose_the_others() {
        let f: BaseFinding = serde_json::from_str(
            r#"{"occurrence_id":"hk1-0123456789abcdef01234567","tier":"certain","source":7}"#,
        )
        .unwrap();
        assert!(f.tier.is_none() && f.source.is_none() && f.other_sources.is_none());
    }
}
