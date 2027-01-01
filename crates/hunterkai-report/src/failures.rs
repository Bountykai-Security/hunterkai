//! What a report says about a stage of the scan that failed.
//!
//! When a stage fails, the scan goes on without it, so that one error never costs what the other
//! stages found. But what the failed stage would have found is missing, and a report that lists
//! nothing then reads like the report of a clean project. So every format says what failed, one
//! sentence for each stage ([`statements`]): the terminal and Markdown before the message of a
//! report without findings, or after the coverage line; JSON in the summary; SARIF in an error
//! notification of an invocation that was not successful. The scan summary carries the sentences
//! too, and no command that ran such a scan ends with the exit status of a clean one.
//!
//! The rows of the coverage ledger say what failed, so a stored run says the same as the scan
//! that wrote it. Two kinds of row are no failure:
//!
//! * What a scan leaves out by design: a language or a framework without support, a work bound, a
//!   file that could not be read or parsed. Nor is a file on which the analysis crashed, while it
//!   finished at least as many others. The reports count or name these on their own.
//! * An `unavailable` row where nothing is left out: a change set or base results that could not
//!   be read (the report then lists every finding, or counts it as new), Git's listing of the
//!   tree (the walk finds every file), and a memory cap that the operating system does not
//!   enforce.

use hunterkai_core::ledger::{CoverageLedger, FileStatus};
use serde_json::{Value, json};

/// The state of a layer row whose stage did not do all its work.
const CAPPED: &str = "capped";

/// The state of a layer row whose stage failed.
const UNAVAILABLE: &str = "unavailable";

/// The layer row of lowering. Only analysis workers that stopped early leave it [`CAPPED`]: a
/// bound that lowering reaches has a row of its own.
const LOWER_LAYER: &str = "lower";

/// The layer row of the test-scope rule. It is [`CAPPED`] when the imports between the modules
/// are not all known, and its work is the number of files on test paths.
const TEST_SCOPE_LAYER: &str = "test-scope";

/// The layer row that counts the files on non-production paths that the production misuse rules
/// did not check again, because the imports could not be resolved.
const UNRESOLVED_IMPORTS_LAYER: &str = "misuse:imports-unresolved";

/// The layer row that counts the files with findings that a setting holds back and that were not
/// checked against what the other files give the setting, because the workers stopped on the way.
const SETTING_DEFAULTS_LAYER: &str = "misuse:setting-defaults";

/// The layer rows of the stages that search for data flows. They fail together.
const FLOW_LAYERS: [&str; 3] = ["bind", "taint", "witness"];

/// The layer row of the route inventory, which runs on what the search for data flows built.
const ROUTE_INVENTORY_LAYER: &str = "route-inventory";

const WORKERS_STOPPED: &str = "The analysis workers stopped before every file was analysed, so \
                               findings may be missing.";

const NO_FILE_FINISHED: &str = "The analysis failed and finished no source file, so findings may \
                                be missing.";

const MOST_FILES_CRASHED: &str = "The analysis crashed on more source files than it finished, so \
                                  findings may be missing.";

const IMPORTS_UNRESOLVED: &str = "The imports between modules could not be resolved, so findings \
                                  in test, fixture and example files that production code imports \
                                  may be missing.";

const SETTINGS_NOT_LOOKED_UP: &str = "The analysis workers stopped before every setting was looked \
                                      up in the other files, so findings that depend on a setting \
                                      may be missing.";

/// Whatever a report lists after this failure, it has no candidate because none was looked for.
const FLOW_SEARCH_FAILED: &str = "The search for data flows failed, so only local rules were \
                                  checked and findings may be missing.";

const ROUTE_INVENTORY_FAILED: &str = "The route inventory failed, so no route is listed, the \
                                      route policy was not checked and findings may be missing.";

/// True when the analysis workers stopped before every file was analysed: they crashed on most
/// files, or could not be started.
pub(crate) fn workers_stopped(ledger: &CoverageLedger) -> bool {
    ledger
        .layers
        .iter()
        .any(|l| l.name == LOWER_LAYER && l.state == CAPPED)
}

/// The sentence for an analysis that crashed on more source files than it finished, if it did. A
/// file that was left out or reached a work bound counts as neither. The workers stop for the same
/// reason, but only after more crashes than a small project has files, and how many files they
/// finish before that depends on the number of threads. This count does not.
fn mostly_crashed(ledger: &CoverageLedger) -> Option<&'static str> {
    let (mut crashed, mut finished) = (0u64, 0u64);
    for file in ledger.files.iter().filter(|f| f.kind.is_code()) {
        match file.status {
            FileStatus::Crashed { .. } => crashed += 1,
            FileStatus::Analysed | FileStatus::Partial { .. } => finished += 1,
            _ => {}
        }
    }
    if crashed <= finished {
        None
    } else if finished == 0 {
        Some(NO_FILE_FINISHED)
    } else {
        Some(MOST_FILES_CRASHED)
    }
}

/// True when the imports between the modules are not all known and the scan holds files whose
/// findings depend on them: files on test paths, or files the production misuse rules left out.
fn imports_unresolved(ledger: &CoverageLedger) -> bool {
    ledger.layers.iter().any(|l| {
        l.state == CAPPED
            && (l.name == UNRESOLVED_IMPORTS_LAYER || (l.name == TEST_SCOPE_LAYER && l.work > 0))
    })
}

/// True when the workers stopped after the analysis, while they looked up what the other files give
/// the settings that hold findings back. These findings stay plausible then, so neither the default
/// list nor `--fail-on` counts them.
fn settings_not_looked_up(ledger: &CoverageLedger) -> bool {
    ledger
        .layers
        .iter()
        .any(|l| l.name == SETTING_DEFAULTS_LAYER && l.state == CAPPED)
}

/// One sentence for each stage of the scan that failed and left findings out, in the order the
/// stages run; empty when none did. A failure that another one explains has no sentence of its
/// own: without workers the imports are not all known, and the route inventory needs the program
/// that the search for data flows builds. Engine text only: it holds no repository text.
pub(crate) fn statements(ledger: &CoverageLedger) -> Vec<&'static str> {
    let mut out = Vec::new();
    if workers_stopped(ledger) {
        out.push(WORKERS_STOPPED);
    } else if let Some(sentence) = mostly_crashed(ledger) {
        out.push(sentence);
    } else if imports_unresolved(ledger) {
        out.push(IMPORTS_UNRESOLVED);
    }
    if settings_not_looked_up(ledger) && !workers_stopped(ledger) {
        out.push(SETTINGS_NOT_LOOKED_UP);
    }
    let failed = |name: &str| {
        ledger
            .layers
            .iter()
            .any(|l| l.name == name && l.state == UNAVAILABLE)
    };
    if FLOW_LAYERS.into_iter().any(failed) {
        out.push(FLOW_SEARCH_FAILED);
    } else if failed(ROUTE_INVENTORY_LAYER) {
        out.push(ROUTE_INVENTORY_FAILED);
    }
    out
}

/// `message`, what a report without findings says, after what failed: a reader or a client may
/// see nothing but this message.
pub(crate) fn before(message: String, ledger: &CoverageLedger) -> String {
    let failures = statements(ledger);
    if failures.is_empty() {
        return message;
    }
    format!("{} {message}", failures.join(" "))
}

/// Mark a report's route inventory as not complete when a stage of the scan failed, and say what
/// did: routes may be missing, and a reader may see nothing but this section.
pub(crate) fn mark_inventory(inventory: &mut Value, ledger: &CoverageLedger) {
    let failures = statements(ledger);
    if !failures.is_empty() {
        inventory["complete"] = Value::Bool(false);
        inventory["failures"] = json!(failures);
    }
}

/// True when the layer row `name` is [`CAPPED`] because the workers stopped or the imports could
/// not be resolved. The sentence of that failure says what is missing, so a report does not call
/// the row a work limit.
pub(crate) fn left_capped(ledger: &CoverageLedger, name: &str) -> bool {
    matches!(
        name,
        "parse"
            | LOWER_LAYER
            | "misuse"
            | "misuse:imported-test-code"
            | UNRESOLVED_IMPORTS_LAYER
            | SETTING_DEFAULTS_LAYER
            | TEST_SCOPE_LAYER
            | "test-scope:build-excluded-kept"
            | "test-scope:computed-module-loads"
    ) && (workers_stopped(ledger) || imports_unresolved(ledger) || settings_not_looked_up(ledger))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::FileKind;
    use hunterkai_core::ledger::{FileRow, LayerRow, PartialReason, SkipRule};

    /// A layer row: its name, state and work.
    type Row = (&'static str, &'static str, u64);

    fn ledger(rows: &[Row]) -> CoverageLedger {
        CoverageLedger {
            layers: rows
                .iter()
                .map(|&(name, state, work)| LayerRow {
                    name: name.into(),
                    state: state.into(),
                    wall_ms: 0,
                    work,
                })
                .collect(),
            ..CoverageLedger::default()
        }
    }

    #[test]
    fn each_failed_stage_has_one_sentence() {
        let cases: [(&[Row], &str); 6] = [
            (&[("lower", CAPPED, 2)], WORKERS_STOPPED),
            (&[("test-scope", CAPPED, 1)], IMPORTS_UNRESOLVED),
            (
                &[
                    ("test-scope", CAPPED, 0),
                    ("misuse", CAPPED, 3),
                    ("misuse:imports-unresolved", CAPPED, 1),
                ],
                IMPORTS_UNRESOLVED,
            ),
            (
                &[
                    ("lower", "ran", 6),
                    ("misuse", CAPPED, 1),
                    ("misuse:setting-defaults", CAPPED, 1),
                ],
                SETTINGS_NOT_LOOKED_UP,
            ),
            (&[("taint", UNAVAILABLE, 0)], FLOW_SEARCH_FAILED),
            (
                &[
                    ("bind", "ran", 5),
                    ("route-inventory", UNAVAILABLE, 0),
                    ("route-policy", "skipped", 0),
                ],
                ROUTE_INVENTORY_FAILED,
            ),
        ];
        for (rows, sentence) in cases {
            assert_eq!(statements(&ledger(rows)), [sentence], "{rows:?}");
            assert!(sentence.ends_with("may be missing."), "{sentence}");
        }
    }

    #[test]
    fn crashes_are_a_failure_when_they_outnumber_the_source_files_that_were_finished() {
        let crashed = || FileStatus::Crashed { detail: "x".into() };
        let skipped = |rule| FileStatus::Skipped { rule };
        let failed = |files: &[(&str, FileStatus)]| -> Vec<&'static str> {
            statements(&CoverageLedger {
                files: files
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
            })
        };
        let capped = FileStatus::Capped {
            stage: "worker".into(),
            bound: "x".into(),
        };
        assert_eq!(failed(&[("a.py", crashed())]), [NO_FILE_FINISHED]);
        assert_eq!(
            failed(&[
                ("a.py", crashed()),
                ("b.js", crashed()),
                ("c.py", capped.clone()),
                ("lib.min.js", skipped(SkipRule::Minified)),
                ("package.json", FileStatus::Analysed),
            ]),
            [NO_FILE_FINISHED]
        );
        for read in [
            FileStatus::Analysed,
            FileStatus::Partial {
                reason: PartialReason::ParseErrors,
                ranges: Vec::new(),
            },
        ] {
            let mut files = vec![("a.py", crashed()), ("b.js", read.clone())];
            assert!(failed(&files).is_empty(), "{files:?}");
            files.push(("c.ts", crashed()));
            assert_eq!(failed(&files), [MOST_FILES_CRASHED], "{files:?}");
            // Neither a file of another kind nor one that was left out counts as finished.
            files.push(("package.json", FileStatus::Analysed));
            files.push(("d.py", capped.clone()));
            assert_eq!(failed(&files), [MOST_FILES_CRASHED], "{files:?}");
            files.push(("e.py", read));
            assert!(failed(&files).is_empty(), "{files:?}");
        }
        assert!(MOST_FILES_CRASHED.ends_with("may be missing."));
        // A file of another kind, and files that were left out by design.
        assert!(failed(&[("tsconfig.json", crashed())]).is_empty());
        assert!(failed(&[("a.py", skipped(SkipRule::TooLarge)), ("c.py", capped)]).is_empty());
    }

    #[test]
    fn a_failure_that_another_explains_has_no_sentence_of_its_own() {
        let l = ledger(&[
            ("parse", CAPPED, 4),
            ("lower", CAPPED, 2),
            ("misuse", CAPPED, 0),
            ("misuse:imported-test-code", CAPPED, 1),
            ("misuse:setting-defaults", CAPPED, 1),
            ("test-scope", CAPPED, 1),
            ("bind", UNAVAILABLE, 0),
            ("taint", UNAVAILABLE, 0),
            ("witness", UNAVAILABLE, 0),
            ("stored", UNAVAILABLE, 0),
            ("route-inventory", UNAVAILABLE, 0),
        ]);
        assert_eq!(statements(&l), [WORKERS_STOPPED, FLOW_SEARCH_FAILED]);
        assert_eq!(
            before("No findings in 2 files.".into(), &l),
            format!("{WORKERS_STOPPED} {FLOW_SEARCH_FAILED} No findings in 2 files.")
        );
    }

    #[test]
    fn what_is_left_out_by_design_is_no_failure() {
        let l = ledger(&[
            // Work bounds, and answers that are coarser past one.
            ("parse", CAPPED, 9),
            ("parse:max_source_bytes", CAPPED, 3),
            ("lowering:max_values", CAPPED, 1),
            ("bind", CAPPED, 7),
            ("taint", CAPPED, 7),
            ("witness", CAPPED, 7),
            ("stored", "skipped", 0),
            ("coarser:binding:arguments", CAPPED, 2),
            ("route-inventory", CAPPED, 4),
            ("route-inventory:max_routes", CAPPED, 4),
            ("route-policy", "skipped", 0),
            // Unavailable, with nothing left out.
            ("worker-memory-cap", UNAVAILABLE, 0),
            ("universe:git:git-failed", UNAVAILABLE, 0),
            ("diff", UNAVAILABLE, 0),
            ("diff-base-results", UNAVAILABLE, 0),
            // The imports failed, and no file is on a path the test-scope rule names.
            ("test-scope", CAPPED, 0),
        ]);
        assert!(statements(&l).is_empty(), "{:?}", statements(&l));
        assert_eq!(before("No findings.".into(), &l), "No findings.");
        assert!(statements(&CoverageLedger::default()).is_empty());
        for row in &l.layers {
            assert!(!left_capped(&l, &row.name), "{}", row.name);
        }
    }

    #[test]
    fn only_the_rows_of_the_failure_are_no_work_limit() {
        let mut l = ledger(&[
            ("parse", CAPPED, 4),
            ("parse:max_source_bytes", CAPPED, 3),
            ("lower", CAPPED, 2),
            ("witness", CAPPED, 7),
        ]);
        let explained = |l: &CoverageLedger| -> Vec<String> {
            l.layers
                .iter()
                .filter(|row| left_capped(l, &row.name))
                .map(|row| row.name.clone())
                .collect()
        };
        assert_eq!(explained(&l), ["parse", "lower"]);
        // The parse row is capped by the source budget alone here, and the flow search failed.
        l.layers[2].state = "ran".into();
        l.layers[3].state = UNAVAILABLE.into();
        assert_eq!(statements(&l), [FLOW_SEARCH_FAILED]);
        assert!(explained(&l).is_empty());
    }
}
