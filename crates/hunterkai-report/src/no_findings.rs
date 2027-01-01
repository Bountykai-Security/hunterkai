//! What the terminal and Markdown say when a report has no finding to list, in plain words: how
//! many files were read, that there was nothing to read, or which files were not read completely.
//! The machine formats keep the full statement of the coverage summary.
//!
//! No message says that the code is secure, and none says that files were checked when they were
//! not.

use std::collections::BTreeMap;

use hunterkai_core::ledger::{CoverageLedger, FileRow, FileStatus, PartialReason, SkipRule};

use crate::diff::{DiffScope, DiffState};
use crate::failures;
use crate::numbers::Count;

/// Files a message names before it counts the rest.
const NAMED_FILES: usize = 5;

/// Reasons for files left out that a message names before it counts the rest.
const NAMED_REASONS: usize = 3;

/// The state of a ledger layer row whose work bound was reached.
const LAYER_CAPPED: &str = "capped";

/// The stage of a file's `capped` row when its analysis worker did not finish it.
const WORKER_STAGE: &str = "worker";

/// The start of the name of a layer row whose bound gave a coarser answer instead of leaving
/// work out.
const COARSER_LAYER: &str = "coarser:";

/// The start of the names of the layer rows a diff scan adds about its base: they say nothing
/// about what was analysed.
const DIFF_LAYER: &str = "diff";

/// The start of the names of the layer rows about Git's listing of the tree. When the listing
/// reached a bound, HunterKai walked every folder instead, so no file is missing.
const GIT_LISTING_LAYER: &str = "universe:git";

/// The Python and JavaScript/TypeScript files of a scan (Vue and Svelte components included),
/// whether they were analysed, skipped or only partly read.
pub(crate) fn source_files(ledger: &CoverageLedger) -> u64 {
    Count::of_len(ledger.files.iter().filter(|f| f.kind.is_code()).count()).0
}

/// Why a file with parse errors was not read completely. The code itself may be correct: the
/// grammars do not know every form of the languages.
pub(crate) const UNPARSED_CODE: &str = "code that HunterKai's parser could not read";

/// Why a file was not read completely, or `None` for any other state. `workers_stopped` says that
/// the analysis workers stopped early ([`failures::workers_stopped`]): a file they did not finish
/// reached no limit of its own then.
fn incomplete(status: &FileStatus, workers_stopped: bool) -> Option<&'static str> {
    match status {
        FileStatus::Partial { reason, .. } => Some(match reason {
            PartialReason::ParseErrors => UNPARSED_CODE,
            PartialReason::DepthLimit => "very deep nesting",
            PartialReason::UnsupportedConstructs => "syntax HunterKai does not know",
        }),
        FileStatus::Crashed { .. } => Some("the analysis failed on them"),
        FileStatus::Capped { stage, .. } if workers_stopped && stage == WORKER_STAGE => {
            Some("the analysis stopped before they were read")
        }
        FileStatus::Capped { .. } => Some("a work limit was reached"),
        FileStatus::Analysed | FileStatus::Skipped { .. } | FileStatus::NotAnalysed { .. } => None,
    }
}

fn files(n: Count) -> String {
    format!("{n} {}", n.plural("file", "files"))
}

/// The files and folders that were left out, by reason, as a sentence that starts with a space,
/// or nothing when none was. Version-control metadata is no code of the project, so it is not
/// worth a sentence.
fn left_out(ledger: &CoverageLedger) -> String {
    let mut by_reason: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut total = 0u64;
    let mut add = |reason: &'static str, n: u64| {
        if n > 0 {
            let e = by_reason.entry(reason).or_default();
            *e = e.saturating_add(n);
            total = total.saturating_add(n);
        }
    };
    for f in &ledger.files {
        match &f.status {
            FileStatus::Skipped {
                rule: SkipRule::VcsMetadata,
            } => {}
            FileStatus::Skipped { rule } => add(rule.label(), 1),
            FileStatus::NotAnalysed { .. } => add("not analysed in this version", 1),
            FileStatus::Analysed
            | FileStatus::Partial { .. }
            | FileStatus::Crashed { .. }
            | FileStatus::Capped { .. } => {}
        }
    }
    let folders_left_out = || {
        ledger
            .skipped_dirs
            .iter()
            .filter(|d| d.rule != SkipRule::VcsMetadata)
    };
    for d in folders_left_out() {
        add(d.rule.label(), d.files);
    }
    let mut s = String::new();
    if total > 0 {
        let mut reasons: Vec<(&str, u64)> = by_reason.into_iter().collect();
        reasons.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        let mut parts: Vec<String> = reasons
            .iter()
            .take(NAMED_REASONS)
            .map(|(reason, n)| format!("{reason} ({})", Count(*n)))
            .collect();
        let rest: u64 = reasons.iter().skip(NAMED_REASONS).map(|(_, n)| n).sum();
        if rest > 0 {
            parts.push(format!("other reasons ({})", Count(rest)));
        }
        let n = Count(total);
        s = format!(
            " {} {} left out: {}.",
            files(n),
            n.plural("was", "were"),
            parts.join(", ")
        );
    }
    let folders = Count::of_len(folders_left_out().filter(|d| d.uncounted).count());
    if folders.0 > 0 {
        s.push_str(&format!(
            " {folders} {} of installed or ignored files {} skipped.",
            folders.plural("folder", "folders"),
            folders.plural("was", "were")
        ));
    }
    s
}

/// A sentence (starting with a space) when a stage of the scan reached a work limit that left
/// work out, or nothing. A row that a failed stage left `capped` is no such limit.
fn limit_reached(ledger: &CoverageLedger) -> &'static str {
    let cut = ledger.layers.iter().any(|l| {
        l.state == LAYER_CAPPED
            && !l.name.starts_with(COARSER_LAYER)
            && !l.name.starts_with(DIFF_LAYER)
            && !l.name.starts_with(GIT_LISTING_LAYER)
            && !failures::left_capped(ledger, &l.name)
    });
    if cut {
        " The scan also reached a work limit, so findings may be missing; the JSON report says \
         where."
    } else {
        ""
    }
}

/// The message of a scan that has no finding. `root` is the escaped name of the scanned folder,
/// `clean` escapes a path for the output format.
pub(crate) fn message(
    ledger: &CoverageLedger,
    root: &str,
    clean: impl Fn(&str) -> String,
) -> String {
    let sources = source_files(ledger);
    let read = Count(ledger.totals.analysed.saturating_add(ledger.totals.partial));
    let left_out = left_out(ledger);
    if sources == 0 {
        let found = if read.0 == 0 {
            format!(
                "Nothing was checked: there are no Python or JavaScript/TypeScript files in the folder {root}."
            )
        } else {
            format!(
                "There are no Python or JavaScript/TypeScript files in the folder {root}. Only {} of other \
                 kinds, such as configuration, {} checked, without a finding.",
                files(read),
                read.plural("was", "were")
            )
        };
        return format!("{found}{left_out} Is this the right folder?");
    }
    let reached = |f: &&FileRow| {
        !matches!(
            f.status,
            FileStatus::Skipped { .. } | FileStatus::NotAnalysed { .. }
        )
    };
    if !ledger
        .files
        .iter()
        .filter(reached)
        .any(|f| f.kind.is_code())
    {
        return format!(
            "No Python or JavaScript/TypeScript file in the folder {root} was checked: all of them were \
             skipped.{left_out} Is this the right folder?"
        );
    }
    let of = Count::of_len(ledger.files.iter().filter(reached).count());
    let stopped = failures::workers_stopped(ledger);
    let cut: Vec<(&FileRow, &'static str)> = ledger
        .files
        .iter()
        .filter_map(|f| incomplete(&f.status, stopped).map(|why| (f, why)))
        .collect();
    let limit = limit_reached(ledger);
    if cut.is_empty() {
        return format!(
            "No findings in {}.{left_out}{limit} This does not mean the code is secure.",
            files(of)
        );
    }
    let mut reasons: Vec<&str> = Vec::new();
    for (_, why) in &cut {
        if !reasons.contains(why) {
            reasons.push(why);
        }
    }
    let mut names: Vec<String> = cut
        .iter()
        .take(NAMED_FILES)
        .map(|(f, _)| clean(&f.path))
        .collect();
    if cut.len() > NAMED_FILES {
        names.push(format!(
            "and {} more",
            Count::of_len(cut.len() - NAMED_FILES)
        ));
    }
    format!(
        "No findings, but {} of {} could not be read completely ({}): {}. Findings in {} may be \
         missing.{left_out}{limit} This does not mean the code is secure.",
        Count::of_len(cut.len()),
        files(of),
        reasons.join(", "),
        names.join(", "),
        if cut.len() == 1 { "it" } else { "them" }
    )
}

/// True when the scan left out files that may hold Python or JavaScript/TypeScript: source files,
/// or files inside a folder that was skipped as a whole.
fn source_left_out(ledger: &CoverageLedger) -> bool {
    ledger.files.iter().any(|f| {
        f.kind.is_code()
            && matches!(
                f.status,
                FileStatus::Skipped { .. } | FileStatus::NotAnalysed { .. }
            )
    }) || ledger
        .skipped_dirs
        .iter()
        .any(|d| d.files > 0 && d.rule != SkipRule::VcsMetadata)
}

/// The message of a diff scan whose change adds or edits no Python or JavaScript/TypeScript file
/// that the scan analysed and touches no finding, or `None` when it does or could not be read. The
/// change may still hold files the scan left out, so the message says which kinds of file those
/// are. `outside` is how many findings the rest of the tree has.
pub(crate) fn change_without_source(
    scope: &DiffScope,
    ledger: &CoverageLedger,
    outside: u64,
) -> Option<String> {
    if scope.state != DiffState::Applied || scope.changed_source_files != Some(0) {
        return None;
    }
    let mut s = "Nothing in this change was analysed as code: it adds or edits no Python or \
                 JavaScript/TypeScript file that this scan analysed, and no listed finding \
                 touches it."
        .to_string();
    if source_left_out(ledger) {
        s.push_str(" Of the whole tree,");
        s.push_str(&left_out(ledger));
    }
    if outside > 0 {
        let n = Count(outside);
        s.push_str(&format!(
            " The rest of the tree has {n} {} (a full scan lists {}).",
            n.plural("finding", "findings"),
            n.plural("it", "them")
        ));
    }
    s.push_str(" This does not mean the code is secure.");
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::FileKind;
    use hunterkai_core::ledger::{DirRow, LayerRow};

    fn ledger(rows: &[(&str, FileStatus)]) -> CoverageLedger {
        let mut l = CoverageLedger {
            files: rows
                .iter()
                .map(|(path, status)| FileRow {
                    path: (*path).into(),
                    kind: FileKind::from_path(path),
                    size: 1,
                    hash: None,
                    status: status.clone(),
                })
                .collect(),
            ..CoverageLedger::default()
        };
        l.recompute_totals();
        l
    }

    fn say(l: &CoverageLedger) -> String {
        message(l, "demo", str::to_string)
    }

    fn unsupported() -> FileStatus {
        FileStatus::Skipped {
            rule: SkipRule::UnsupportedLanguage,
        }
    }

    fn parse_errors() -> FileStatus {
        FileStatus::Partial {
            reason: PartialReason::ParseErrors,
            ranges: Vec::new(),
        }
    }

    #[test]
    fn a_clean_folder_gets_two_sentences() {
        let l = ledger(&[("a.py", FileStatus::Analysed)]);
        assert_eq!(
            say(&l),
            "No findings in 1 file. This does not mean the code is secure."
        );
    }

    #[test]
    fn a_folder_without_source_files_was_not_checked() {
        assert_eq!(
            say(&ledger(&[])),
            "Nothing was checked: there are no Python or JavaScript/TypeScript files in the folder demo. Is \
             this the right folder?"
        );
        assert_eq!(
            say(&ledger(&[
                ("main.go", unsupported()),
                ("page.html", unsupported())
            ])),
            "Nothing was checked: there are no Python or JavaScript/TypeScript files in the folder demo. 2 \
             files were left out: unsupported language (2). Is this the right folder?"
        );
        // Configuration is checked for secrets, which is not a check of the program.
        let l = ledger(&[
            ("main.go", unsupported()),
            ("app.json", FileStatus::Analysed),
        ]);
        let text = say(&l);
        assert!(
            text.starts_with(
                "There are no Python or JavaScript/TypeScript files in the folder demo. Only 1 file of \
                 other kinds, such as configuration, was checked, without a finding."
            ),
            "{text}"
        );
        assert!(!text.contains("No findings in"), "{text}");
    }

    #[test]
    fn skipped_source_files_were_not_checked_either() {
        let l = ledger(&[(
            "app.min.js",
            FileStatus::Skipped {
                rule: SkipRule::Minified,
            },
        )]);
        assert_eq!(source_files(&l), 1);
        let text = say(&l);
        assert!(text.contains("all of them were skipped."), "{text}");
        assert!(text.contains("minified (1)"), "{text}");
        assert!(!text.contains("No findings"), "{text}");
    }

    #[test]
    fn files_the_parser_could_not_read_are_named() {
        let l = ledger(&[("a.js", parse_errors()), ("m.py", parse_errors())]);
        assert_eq!(
            say(&l),
            "No findings, but 2 of 2 files could not be read completely (code that HunterKai's \
             parser could not read): a.js, m.py. Findings in them may be missing. This does not \
             mean the code is secure."
        );
        let rows: Vec<(String, FileStatus)> = (0..7)
            .map(|i| (format!("f{i}\u{1b}.py"), parse_errors()))
            .collect();
        let rows: Vec<(&str, FileStatus)> =
            rows.iter().map(|(p, s)| (p.as_str(), s.clone())).collect();
        let text = message(&ledger(&rows), "demo", |p| p.replace('\u{1b}', "\\x1b"));
        assert!(
            text.contains("f4\\x1b.py, and 2 more. Findings"),
            "the rest is counted: {text}"
        );
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn crashed_and_capped_files_and_layers_are_never_a_clean_result() {
        let l = ledger(&[
            ("a.py", FileStatus::Analysed),
            ("b.py", FileStatus::Crashed { detail: "x".into() }),
            (
                "c.py",
                FileStatus::Capped {
                    stage: "parse".into(),
                    bound: "steps".into(),
                },
            ),
        ]);
        let text = say(&l);
        assert!(text.contains("2 of 3 files"), "{text}");
        assert!(text.contains("b.py, c.py"), "{text}");

        let mut l = ledger(&[("a.py", FileStatus::Analysed)]);
        let layer = |name: &str, state: &str| LayerRow {
            name: name.into(),
            state: state.into(),
            wall_ms: 0,
            work: 1,
        };
        l.layers = vec![
            layer("stored", "skipped"),
            layer("coarser:binding:arguments", "capped"),
            layer("diff-base-results", "capped"),
            // The walk replaced Git's listing, so no file is missing.
            layer("universe:git:timed-out", "capped"),
        ];
        assert!(!say(&l).contains("work limit"));
        l.layers.push(layer("witness", "capped"));
        let text = say(&l);
        assert!(text.contains("findings may be missing"), "{text}");
        assert!(!text.contains("witness"), "layer names stay out: {text}");
    }

    #[test]
    fn files_left_by_workers_that_stopped_reached_no_limit() {
        let file = |stage: &str| FileStatus::Capped {
            stage: stage.into(),
            bound: "x".into(),
        };
        let mut l = ledger(&[
            ("a.py", FileStatus::Analysed),
            ("b.py", file(WORKER_STAGE)),
            ("c.py", file("parse")),
        ]);
        let layer = |name: &str, state: &str| LayerRow {
            name: name.into(),
            state: state.into(),
            wall_ms: 0,
            work: 1,
        };
        l.layers = vec![layer("parse", "capped"), layer("lower", "capped")];
        let text = say(&l);
        assert!(
            text.contains("(the analysis stopped before they were read, a work limit was reached)"),
            "{text}"
        );
        assert!(!text.contains("also reached a work limit"), "{text}");

        // One file whose worker reached the memory cap: the workers went on with the others.
        l.layers[1].state = "ran".into();
        let text = say(&l);
        assert!(text.contains("(a work limit was reached)"), "{text}");
        assert!(text.contains("also reached a work limit"), "{text}");
    }

    #[test]
    fn git_metadata_that_was_counted_is_no_file_left_out() {
        // A tree that was walked without Git counts the files of `.git`; the `.git` of a linked
        // checkout is a file.
        let metadata = FileStatus::Skipped {
            rule: SkipRule::VcsMetadata,
        };
        let mut l = ledger(&[("a.py", FileStatus::Analysed), (".git", metadata)]);
        l.skipped_dirs = vec![DirRow {
            path: "sub/.git".into(),
            rule: SkipRule::VcsMetadata,
            files: 36,
            uncounted: false,
        }];
        assert_eq!(
            say(&l),
            "No findings in 1 file. This does not mean the code is secure."
        );
    }

    #[test]
    fn folders_that_were_not_counted_are_mentioned_but_git_metadata_is_not() {
        let mut l = ledger(&[("a.py", FileStatus::Analysed)]);
        let dir = |path: &str, rule| DirRow {
            path: path.into(),
            rule,
            files: 0,
            uncounted: true,
        };
        l.skipped_dirs = vec![dir(".git", SkipRule::VcsMetadata)];
        assert!(!say(&l).contains("folder"));
        l.skipped_dirs.push(dir("node_modules", SkipRule::Vendored));
        assert!(
            say(&l).contains("1 folder of installed or ignored files was skipped."),
            "{}",
            say(&l)
        );
    }
}
