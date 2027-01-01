//! Diff scans: which findings a scan's reports list when it reports only what a change touches.
//!
//! A diff scan analyses the whole tree, then selects the findings whose evidence touches the
//! change set (or that are new relative to the base's results). The engine records that choice
//! as a [`DiffScope`] in [`ScanMeta::diff`](crate::ScanMeta::diff), and every format then lists
//! the selected findings only, says what the scan was compared against, and how many findings
//! of the whole tree it leaves out.
//!
//! When the change set could not be read ([`DiffState::BaseUnavailable`]), every finding is
//! selected and every format says why: a diff scan never claims that nothing changed, or that
//! nothing is new, without having read the base.
//!
//! A change can also hold source files the scan left out. Every format names them with the reason
//! ([`SkippedChanges`]). Text and Markdown name the changed workflow files that were not read to
//! their end too ([`DiffScope::unread_workflows`]).

use hunterkai_core::ledger::{FileStatus, PartialReason, SkipRule};
use hunterkai_core::record::Location;
use serde::{Deserialize, Serialize};

use crate::no_findings::UNPARSED_CODE;
use crate::numbers::Count;

fn is_false(b: &bool) -> bool {
    !*b
}

/// Where a diff scan's change set came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiffSource {
    /// A Git base revision.
    Git,
    /// A list of changed paths.
    ChangedFiles,
}

/// Whether the change set could be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiffState {
    /// The change set was read; the reports list the selected findings.
    Applied,
    /// The change set could not be read; the reports list every finding and say why.
    BaseUnavailable,
}

/// Whether the base's results were available.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BaseResultsState {
    /// No base results were given.
    NotGiven,
    /// The base results were read and list every finding of the base.
    Read,
    /// The base results were read but do not list every finding of the base (a capped listing,
    /// or the report of a diff scan): a finding they hold existed before, but one they lack is
    /// not shown to be new.
    Incomplete,
    /// The base results could not be read.
    Unreadable,
}

/// The base's results, as a diff scan used them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseResults {
    pub state: BaseResultsState,
    /// Occurrence ids read from them.
    pub findings: u64,
    /// Why they were incomplete or unreadable (engine text; escape before display).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Default for BaseResults {
    fn default() -> Self {
        BaseResults {
            state: BaseResultsState::NotGiven,
            findings: 0,
            reason: None,
        }
    }
}

/// One finding a diff scan selected, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedFinding {
    pub occurrence_id: String,
    /// Its evidence (a witness step, its source or sink, another place whose data reaches the
    /// sink, or a located check on its chop) touches a changed line, or a file that changed in
    /// whole.
    #[serde(default, skip_serializing_if = "is_false")]
    pub touches_change: bool,
    /// The base results list every finding of the base and do not hold this one.
    #[serde(default, skip_serializing_if = "is_false")]
    pub new_since_base: bool,
    /// The base results hold this finding: it existed before the change.
    #[serde(default, skip_serializing_if = "is_false")]
    pub in_base: bool,
    /// The base results hold it only as Plausible, and nothing keeps it there any more.
    #[serde(default, skip_serializing_if = "is_false")]
    pub plausible_in_base: bool,
    /// The places that open a new way into the finding, by path and position. For a finding of
    /// the base results: the places its data comes from that the base results do not list for it.
    /// For any other: the places besides its source that the change can have opened, because the
    /// place or its way to the finding goes through changed code. A finding keeps at most eight
    /// places besides its source, so one more can be missing here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_places: Vec<Location>,
}

impl SelectedFinding {
    /// True when the finding counts as new for `--fail-on`: the base results do not hold it, hold
    /// it only as Plausible, or do not list every place its data comes from.
    pub fn counts_as_new(&self) -> bool {
        !self.in_base || self.plausible_in_base || !self.new_places.is_empty()
    }
}

/// The most entries of [`SkippedChanges::named`].
pub const MAX_NAMED_SKIPPED_CHANGES: usize = 100;

/// Skipped changes a sentence names before it counts the rest.
const NAMED_IN_SENTENCE: usize = 10;

/// A changed source file the scan left out, or a folder of them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedChange {
    /// The file, or the folder that was left out as a whole. Repository text: escape before
    /// display.
    pub path: String,
    /// Why, as the coverage ledger says it.
    #[serde(flatten)]
    pub status: FileStatus,
    /// How many changed source files the folder holds; absent for a file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<u64>,
}

impl SkippedChange {
    /// True when an ignore rule of the repository matches it.
    pub fn is_ignored(&self) -> bool {
        let ignored = SkipRule::GitIgnored;
        matches!(self.status, FileStatus::Skipped { rule } if rule == ignored)
    }

    /// The changed source files it stands for.
    pub fn count(&self) -> u64 {
        self.files.unwrap_or(1)
    }

    fn reason(&self) -> &'static str {
        match self.status {
            FileStatus::Skipped { rule } => rule.label(),
            FileStatus::Capped { .. } => "a work limit was reached",
            FileStatus::Partial {
                reason: PartialReason::ParseErrors,
                ..
            } => UNPARSED_CODE,
            FileStatus::Partial { .. } => "read in part",
            FileStatus::Crashed { .. } => "the analysis crashed",
            _ => "not analysed",
        }
    }
}

/// The changed source files a diff scan left out. No report lists a finding in them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedChanges {
    /// How many there are.
    pub files: u64,
    /// Of those, the files an ignore rule of the repository matches.
    pub ignored: u64,
    /// At most [`MAX_NAMED_SKIPPED_CHANGES`] of them, the ignored ones first, then by path.
    pub named: Vec<SkippedChange>,
}

impl SkippedChanges {
    /// The counts of `changes`, and the first of them by name.
    pub fn of(mut changes: Vec<SkippedChange>) -> Self {
        let sum = |all: &mut dyn Iterator<Item = &SkippedChange>| {
            all.fold(0u64, |n, c| n.saturating_add(c.count()))
        };
        let files = sum(&mut changes.iter());
        let ignored = sum(&mut changes.iter().filter(|c| c.is_ignored()));
        changes.sort_by(|a, b| (!a.is_ignored(), &a.path).cmp(&(!b.is_ignored(), &b.path)));
        changes.truncate(MAX_NAMED_SKIPPED_CHANGES);
        SkippedChanges {
            files,
            ignored,
            named: changes,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.files == 0
    }
}

/// The first of `changes` with the reasons, then how many of the `total` files remain.
fn skipped_names<'a>(
    changes: impl Iterator<Item = &'a SkippedChange>,
    total: u64,
    esc: impl Fn(&str) -> String,
) -> String {
    let mut rest = total;
    let mut parts: Vec<String> = Vec::new();
    for c in changes.take(NAMED_IN_SENTENCE) {
        rest = rest.saturating_sub(c.count());
        let (path, reason) = (esc(&c.path), c.reason());
        parts.push(match c.files.map(Count) {
            Some(n) => format!("{path} ({n} {}, {reason})", n.plural("file", "files")),
            None => format!("{path} ({reason})"),
        });
    }
    if rest > 0 {
        parts.push(format!("and {} more", Count(rest)));
    }
    parts.join(", ")
}

/// What a diff scan compared and selected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffScope {
    pub source: DiffSource,
    /// The base revision as the user gave it (`origin/main`). User text: escape before display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// The commit the tree was compared with: the merge base of the base revision and `HEAD`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<String>,
    pub state: DiffState,
    /// Why the change set could not be read (engine text that may quote the base and Git's own
    /// message; escape before display).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Files of the scan that changed. Files the scan left out ([`DiffScope::skipped_changes`])
    /// and files outside the scanned folder are not among them.
    pub changed_files: u64,
    /// Of those, the Python and JavaScript/TypeScript files: zero does not mean that the change
    /// holds none. Absent when the change set could not be read, and in scans recorded before it
    /// was counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_source_files: Option<u64>,
    /// Of the changed files, those counted as changed in whole (added, listed, or not
    /// comparable).
    pub whole_files: u64,
    /// Changed lines of the other changed files.
    pub changed_lines: u64,
    /// The changed source files the scan left out.
    #[serde(default, skip_serializing_if = "SkippedChanges::is_empty")]
    pub skipped_changes: SkippedChanges,
    /// The changed workflow files the scan has, but could not read to their end. A change to a
    /// workflow alone holds no source file, so nothing else would say that it was not checked.
    #[serde(default, skip_serializing_if = "SkippedChanges::is_empty")]
    pub unread_workflows: SkippedChanges,
    /// Entries of a changed-file list that name no file of the scan.
    #[serde(default)]
    pub unmatched_entries: u64,
    /// Entries of a changed-file list that are not relative paths inside the scanned directory.
    #[serde(default)]
    pub invalid_entries: u64,
    /// The first entries of both kinds, in the order of the list. Text of the list: escape before
    /// display.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmatched_names: Vec<String>,
    #[serde(default)]
    pub base_results: BaseResults,
    /// Findings of the whole tree, selected or not.
    pub total_findings: u64,
    /// The selected findings, sorted by occurrence id.
    pub selected: Vec<SelectedFinding>,
}

impl DiffScope {
    /// The selection of a finding, or `None` when the diff scan left it out.
    pub fn selection(&self, occurrence_id: &str) -> Option<&SelectedFinding> {
        self.selected
            .binary_search_by(|s| s.occurrence_id.as_str().cmp(occurrence_id))
            .ok()
            .and_then(|i| self.selected.get(i))
    }

    /// Sort the selection by occurrence id (the order [`DiffScope::selection`] needs).
    pub fn sort(&mut self) {
        self.selected
            .sort_by(|a, b| a.occurrence_id.cmp(&b.occurrence_id));
        self.selected
            .dedup_by(|a, b| a.occurrence_id == b.occurrence_id);
    }

    /// What the scan was compared with, as prose: `origin/main (merge base 1a2b3c4d5e6f)` or
    /// `the changed-file list`. `esc` escapes the base for the output format.
    pub fn against(&self, esc: impl Fn(&str) -> String) -> String {
        match self.source {
            DiffSource::ChangedFiles => "the changed-file list".to_string(),
            DiffSource::Git => {
                let base = self
                    .base
                    .as_deref()
                    .map_or_else(|| "the base".to_string(), &esc);
                match &self.base_commit {
                    Some(commit) => {
                        let short: String = commit.chars().take(12).collect();
                        format!("{base} (merge base {})", esc(&short))
                    }
                    None => base,
                }
            }
        }
    }

    /// The sentence every format prints about a diff scan. `listed` is how many findings the
    /// selection holds that the report could print; `esc` escapes repository and user text, and
    /// `message` does so in a longer text that HunterKai wrote around it.
    pub fn statement(
        &self,
        listed: u64,
        esc: impl Fn(&str) -> String,
        message: impl Fn(&str) -> String,
    ) -> String {
        let against = self.against(&esc);
        match self.state {
            DiffState::BaseUnavailable => {
                let reason = self
                    .reason
                    .as_deref()
                    .map_or_else(|| "no reason was recorded".to_string(), &message);
                format!(
                    "Diff scan against {against}: the change set could not be read ({reason}). \
                     Every finding of the tree is listed, since none can be shown to lie outside \
                     the change."
                )
            }
            DiffState::Applied => {
                let files = Count(self.changed_files);
                let mut s = format!(
                    "Diff scan against {against}: {files} changed {}",
                    files.plural("file", "files")
                );
                if self.changed_files > 0 {
                    s.push_str(&format!(
                        " ({} in whole, {} changed {} in the others)",
                        Count(self.whole_files),
                        Count(self.changed_lines),
                        Count(self.changed_lines).plural("line", "lines")
                    ));
                }
                let unmatched = Count(self.unmatched_entries.saturating_add(self.invalid_entries));
                if unmatched.0 > 0 {
                    s.push_str(&format!(
                        "; {unmatched} listed {} no file of the scan",
                        unmatched.plural("path names", "paths name")
                    ));
                    let mut names: Vec<String> =
                        self.unmatched_names.iter().map(|n| esc(n)).collect();
                    let more = Count(unmatched.0.saturating_sub(names.len() as u64));
                    if !names.is_empty() {
                        if more.0 > 0 {
                            names.push(format!("and {more} more"));
                        }
                        s.push_str(&format!(" ({})", names.join(", ")));
                    }
                }
                let total = Count(self.total_findings);
                s.push_str(&format!(
                    ". Listing the findings whose evidence touches the change{}: {} of {total} \
                     {} in the whole tree.",
                    if self.base_results.state == BaseResultsState::Read {
                        " or that are new since the base results"
                    } else {
                        ""
                    },
                    Count(listed),
                    total.plural("finding", "findings")
                ));
                s
            }
        }
    }

    /// The sentence about the changed source files the scan left out, when there are any.
    pub fn skipped_statement(&self, esc: impl Fn(&str) -> String) -> Option<String> {
        let skipped = &self.skipped_changes;
        let n = Count(skipped.files);
        (!skipped.is_empty()).then(|| {
            format!(
                "{n} changed source {} not analysed: {}.",
                n.plural("file was", "files were"),
                skipped_names(skipped.named.iter(), n.0, esc)
            )
        })
    }

    /// The sentence about the changed workflow files that were not read to their end, when there
    /// are any.
    pub fn unread_workflows_statement(&self, esc: impl Fn(&str) -> String) -> Option<String> {
        let unread = &self.unread_workflows;
        let n = Count(unread.files);
        (!unread.is_empty()).then(|| {
            format!(
                "{n} changed workflow {} not checked completely: {}.",
                n.plural("file was", "files were"),
                skipped_names(unread.named.iter(), n.0, esc)
            )
        })
    }

    /// Why `--fail-on` fails a diff scan whatever its findings are
    /// ([`gate::hides_changes`](crate::gate::hides_changes)), when it does.
    pub fn hidden_changes_statement(&self, esc: impl Fn(&str) -> String) -> Option<String> {
        let n = Count(self.skipped_changes.ignored);
        let ignored = self.skipped_changes.named.iter().filter(|c| c.is_ignored());
        (n.0 > 0).then(|| {
            format!(
                "{n} changed source {} not analysed because an ignore rule of the repository \
                 matches {}: {}",
                n.plural("file was", "files were"),
                n.plural("it", "them"),
                skipped_names(ignored, n.0, esc)
            )
        })
    }

    /// The sentence about the base results, when some were given.
    pub fn base_results_statement(&self, esc: impl Fn(&str) -> String) -> Option<String> {
        let b = &self.base_results;
        let n = Count(b.findings);
        let reason = b
            .reason
            .as_deref()
            .map(|r| format!(" ({})", esc(r)))
            .unwrap_or_default();
        match b.state {
            BaseResultsState::NotGiven => None,
            BaseResultsState::Read => Some(format!(
                "Base results: {n} {} read; a finding they do not hold is new since the base.",
                n.plural("finding", "findings")
            )),
            BaseResultsState::Incomplete => Some(format!(
                "Base results: {n} {} read, but they do not list every finding of the base{reason}; \
                 a finding they hold existed before, and no finding is called new from them.",
                n.plural("finding", "findings")
            )),
            BaseResultsState::Unreadable => Some(format!(
                "Base results could not be read{reason}; no finding is called new from them."
            )),
        }
    }

    /// The selected findings that count as new for `--fail-on`
    /// ([`SelectedFinding::counts_as_new`]).
    pub fn new_count(&self) -> u64 {
        self.selected.iter().filter(|s| s.counts_as_new()).count() as u64
    }
}

/// Why a selected finding is listed, as a short phrase for one finding. `place` writes a place in
/// the output format, escaped.
pub(crate) fn finding_phrase(
    scope: &DiffScope,
    s: &SelectedFinding,
    place: impl Fn(&Location) -> String,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if scope.state == DiffState::BaseUnavailable {
        parts.push("the change set could not be read".into());
    }
    if s.touches_change {
        parts.push("touches the change".into());
    }
    if s.new_since_base {
        parts.push("new since the base results".into());
    }
    if s.plausible_in_base {
        parts.push("only Plausible in the base results".into());
    } else if s.in_base {
        parts.push("also in the base results".into());
    }
    if !s.new_places.is_empty() {
        let places: Vec<String> = s.new_places.iter().map(place).collect();
        let places = places.join(", ");
        parts.push(if s.in_base {
            format!("data also enters at {places}, which the base results do not list")
        } else {
            format!("data also enters through changed code: {places}")
        });
    }
    if parts.is_empty() {
        parts.push("selected".into());
    }
    parts.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> DiffScope {
        DiffScope {
            source: DiffSource::Git,
            base: Some("origin/main".into()),
            base_commit: Some("0123456789abcdef0123456789abcdef01234567".into()),
            state: DiffState::Applied,
            reason: None,
            changed_files: 3,
            changed_source_files: Some(3),
            whole_files: 1,
            changed_lines: 14,
            skipped_changes: SkippedChanges::default(),
            unread_workflows: SkippedChanges::default(),
            unmatched_entries: 0,
            invalid_entries: 0,
            unmatched_names: Vec::new(),
            base_results: BaseResults::default(),
            total_findings: 9,
            selected: vec![
                SelectedFinding {
                    occurrence_id: "hk1-b".into(),
                    touches_change: true,
                    new_since_base: false,
                    in_base: true,
                    plausible_in_base: false,
                    new_places: Vec::new(),
                },
                SelectedFinding {
                    occurrence_id: "hk1-a".into(),
                    touches_change: true,
                    new_since_base: false,
                    in_base: false,
                    plausible_in_base: false,
                    new_places: Vec::new(),
                },
            ],
        }
    }

    #[test]
    fn selections_are_found_after_sorting() {
        let mut s = scope();
        s.sort();
        assert!(s.selection("hk1-a").is_some());
        assert!(s.selection("hk1-b").is_some_and(|x| x.in_base));
        assert!(s.selection("hk1-c").is_none());
        assert_eq!(s.new_count(), 1);
    }

    #[test]
    fn a_new_way_into_a_finding_of_the_base_makes_it_count_as_new() {
        let old = SelectedFinding {
            occurrence_id: "hk1-a".into(),
            touches_change: true,
            new_since_base: false,
            in_base: true,
            plausible_in_base: false,
            new_places: Vec::new(),
        };
        let place = |l: &Location| format!("<{}>", l.path);
        let phrase = |s: &SelectedFinding| finding_phrase(&scope(), s, place);
        assert!(!old.counts_as_new());
        assert_eq!(phrase(&old), "touches the change; also in the base results");
        let opened = SelectedFinding {
            new_places: ["a.py", "b.py"]
                .map(|path| Location {
                    path: path.into(),
                    ..Location::default()
                })
                .to_vec(),
            ..old.clone()
        };
        assert!(opened.counts_as_new());
        assert_eq!(
            phrase(&opened),
            "touches the change; also in the base results; data also enters at <a.py>, <b.py>, \
             which the base results do not list"
        );
        let raised = SelectedFinding {
            plausible_in_base: true,
            ..old
        };
        assert!(raised.counts_as_new());
        assert_eq!(
            phrase(&raised),
            "touches the change; only Plausible in the base results"
        );
        let unknown_base = SelectedFinding {
            in_base: false,
            ..opened
        };
        assert_eq!(
            phrase(&unknown_base),
            "touches the change; data also enters through changed code: <a.py>, <b.py>"
        );
    }

    #[test]
    fn statements_say_what_was_compared_and_never_claim_more() {
        let s = scope();
        let text = s.statement(2, str::to_string, str::to_string);
        assert_eq!(
            text,
            "Diff scan against origin/main (merge base 0123456789ab): 3 changed files (1 in \
             whole, 14 changed lines in the others). Listing the findings whose evidence touches \
             the change: 2 of 9 findings in the whole tree."
        );
        let mut down = scope();
        down.state = DiffState::BaseUnavailable;
        down.reason = Some("git was not found on the search path".into());
        let text = down.statement(9, str::to_string, str::to_string);
        assert!(
            text.contains("could not be read (git was not found"),
            "{text}"
        );
        assert!(
            text.contains("Every finding of the tree is listed"),
            "{text}"
        );
        assert!(
            !text.contains("unchanged") && !text.contains("no new"),
            "{text}"
        );
        let mut listed = scope();
        listed.source = DiffSource::ChangedFiles;
        listed.base = None;
        listed.base_commit = None;
        listed.unmatched_entries = 1;
        let text = listed.statement(0, str::to_string, str::to_string);
        assert!(
            text.starts_with("Diff scan against the changed-file list"),
            "{text}"
        );
        assert!(
            text.contains("1 listed path names no file of the scan. "),
            "{text}"
        );
        listed.invalid_entries = 3;
        listed.unmatched_names = vec!["gone.py".into(), "../a\u{1b}.py".into()];
        let text = listed.statement(0, |t| t.replace('\u{1b}', "\\e"), str::to_string);
        assert!(
            text.contains(
                "4 listed paths name no file of the scan (gone.py, ../a\\e.py, and 2 more). "
            ),
            "{text}"
        );
    }

    fn skipped(path: &str, rule: SkipRule, files: Option<u64>) -> SkippedChange {
        SkippedChange {
            path: path.into(),
            status: FileStatus::Skipped { rule },
            files,
        }
    }

    #[test]
    fn changed_files_that_were_left_out_are_named_with_the_reason() {
        let plain = scope();
        assert_eq!(plain.skipped_statement(str::to_string), None);
        assert_eq!(plain.hidden_changes_statement(str::to_string), None);

        let mut s = scope();
        s.skipped_changes = SkippedChanges::of(vec![
            skipped("app.min.js", SkipRule::Minified, None),
            skipped("node_modules", SkipRule::Vendored, Some(3)),
        ]);
        assert_eq!(
            s.skipped_statement(str::to_string).as_deref(),
            Some(
                "4 changed source files were not analysed: app.min.js (minified), node_modules \
                 (3 files, vendored or installed dependency)."
            )
        );
        assert_eq!(s.hidden_changes_statement(str::to_string), None);

        s.skipped_changes = SkippedChanges::of(vec![
            skipped("app.min.js", SkipRule::Minified, None),
            skipped("pkg/ne\u{1b}w.py", SkipRule::GitIgnored, None),
        ]);
        let esc = |t: &str| t.replace('\u{1b}', "\\e");
        assert_eq!(
            s.skipped_statement(esc).as_deref(),
            Some(
                "2 changed source files were not analysed: pkg/ne\\ew.py (ignored by \
                 .gitignore), app.min.js (minified)."
            )
        );
        assert_eq!(
            s.hidden_changes_statement(esc).as_deref(),
            Some(
                "1 changed source file was not analysed because an ignore rule of the \
                 repository matches it: pkg/ne\\ew.py (ignored by .gitignore)"
            )
        );
    }

    #[test]
    fn skipped_changes_past_the_bounds_are_counted() {
        let many: Vec<SkippedChange> = (0..MAX_NAMED_SKIPPED_CHANGES + 20)
            .map(|i| skipped(&format!("f{i:03}.py"), SkipRule::GitIgnored, None))
            .chain([skipped("a.min.js", SkipRule::Minified, None)])
            .collect();
        let mut s = scope();
        s.skipped_changes = SkippedChanges::of(many);
        assert_eq!(
            (s.skipped_changes.files, s.skipped_changes.ignored),
            (121, 120)
        );
        assert_eq!(s.skipped_changes.named.len(), MAX_NAMED_SKIPPED_CHANGES);
        let text = s.skipped_statement(str::to_string).unwrap();
        assert!(text.starts_with("121 changed source files"), "{text}");
        assert!(
            text.ends_with("f009.py (ignored by .gitignore), and 111 more."),
            "{text}"
        );
        let text = s.hidden_changes_statement(str::to_string).unwrap();
        assert!(text.ends_with("and 110 more"), "{text}");
    }

    #[test]
    fn the_base_is_escaped_by_the_caller() {
        let mut s = scope();
        s.base = Some("evil\u{1b}[31m".into());
        let text = s.statement(0, |t| t.replace('\u{1b}', "\\e"), str::to_string);
        assert!(text.contains("evil\\e[31m") && !text.contains('\u{1b}'));
    }

    #[test]
    fn base_results_statements() {
        let mut s = scope();
        assert_eq!(s.base_results_statement(str::to_string), None);
        s.base_results = BaseResults {
            state: BaseResultsState::Incomplete,
            findings: 5,
            reason: Some("the report lists 5 of 7 findings".into()),
        };
        let text = s.base_results_statement(str::to_string).unwrap();
        assert!(text.contains("no finding is called new"), "{text}");
        assert_eq!(
            finding_phrase(&s, &s.selected[0], |l| l.path.clone()),
            "touches the change; also in the base results"
        );
    }

    #[test]
    fn scopes_round_trip_through_json() {
        let mut s = scope();
        let json = serde_json::to_string(&s).unwrap();
        assert!(!json.contains("skipped_changes"), "{json}");
        s.skipped_changes = SkippedChanges::of(vec![
            skipped("a.py", SkipRule::GitIgnored, None),
            skipped("lib", SkipRule::Vendored, Some(2)),
        ]);
        let json = serde_json::to_string(&s).unwrap();
        assert!(
            json.contains(
                r#"{"files":3,"ignored":1,"named":[{"path":"a.py","status":"skipped","rule":"git-ignored"},"#
            ),
            "{json}"
        );
        assert!(json.contains("\"state\":\"applied\""), "{json}");
        assert!(
            !json.contains("new_since_base"),
            "false flags are left out: {json}"
        );
        let back: DiffScope = serde_json::from_str(&json).unwrap();
        assert_eq!(back, s);
    }
}
