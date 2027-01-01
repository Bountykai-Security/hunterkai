//! What a report says about the code that ignore rules left out of a scan.
//!
//! The ignore files are part of the scanned repository, so the code itself says what they leave
//! out, and a number of files does not tell a reader what that was. The terminal, Markdown and
//! SARIF name the source files and the folders in one sentence ([`statement`]); JSON has them as
//! rows of the ledger.

use hunterkai_core::ledger::{CoverageLedger, FileStatus, SkipRule};

use crate::numbers::Count;

/// Files, and folders, named in the sentence; the rest are counted.
const NAMED: usize = 5;

/// `2 source files (a.py, b.js)`, or `None` without a name.
fn phrase<'a>(
    names: impl Iterator<Item = &'a String>,
    (one, many): (&str, &str),
    clean: impl Fn(&str) -> String,
) -> Option<String> {
    let mut shown: Vec<String> = Vec::new();
    let mut n = 0;
    for name in names {
        n += 1;
        if n <= NAMED {
            shown.push(clean(name));
        }
    }
    if n > NAMED {
        shown.push(format!("and {} more", Count::of_len(n - NAMED)));
    }
    let count = Count::of_len(n);
    (n > 0).then(|| format!("{count} {} ({})", count.plural(one, many), shown.join(", ")))
}

/// The sentence that names the source files and the folders ignore rules left out, or `None` when
/// they left out neither. `clean` escapes a path for the output format.
pub(crate) fn statement(ledger: &CoverageLedger, clean: impl Fn(&str) -> String) -> Option<String> {
    let ignored = FileStatus::Skipped {
        rule: SkipRule::GitIgnored,
    };
    let files = ledger
        .files
        .iter()
        .filter(|f| f.kind.is_code() && f.status == ignored)
        .map(|f| &f.path);
    let folders = ledger
        .skipped_dirs
        .iter()
        .filter(|d| d.rule == SkipRule::GitIgnored)
        .map(|d| &d.path);
    let parts: Vec<String> = [
        phrase(files, ("source file", "source files"), &clean),
        phrase(folders, ("folder", "folders"), &clean),
    ]
    .into_iter()
    .flatten()
    .collect();
    (!parts.is_empty()).then(|| {
        format!(
            "Ignore rules of the repository left out {}.",
            parts.join(" and ")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::FileKind;
    use hunterkai_core::ledger::{DirRow, FileRow};

    fn ledger(files: &[(&str, SkipRule)], folders: &[(&str, SkipRule)]) -> CoverageLedger {
        CoverageLedger {
            files: files
                .iter()
                .map(|(path, rule)| FileRow {
                    path: (*path).into(),
                    kind: FileKind::from_path(path),
                    size: 1,
                    hash: None,
                    status: FileStatus::Skipped { rule: *rule },
                })
                .collect(),
            skipped_dirs: folders
                .iter()
                .map(|(path, rule)| DirRow {
                    path: (*path).into(),
                    rule: *rule,
                    files: 0,
                    uncounted: true,
                })
                .collect(),
            ..CoverageLedger::default()
        }
    }

    #[test]
    fn ignored_source_files_and_folders_are_named() {
        let say = |l: &CoverageLedger| statement(l, |p| p.replace('\u{1b}', "\\e"));
        let others = ledger(
            &[
                ("notes.txt", SkipRule::GitIgnored),
                ("app.min.js", SkipRule::Minified),
            ],
            &[("node_modules", SkipRule::Vendored)],
        );
        assert_eq!(say(&others), None);
        let files = [
            ("local\u{1b}.py", SkipRule::GitIgnored),
            ("notes.txt", SkipRule::GitIgnored),
        ];
        assert_eq!(
            say(&ledger(&files, &[])).as_deref(),
            Some("Ignore rules of the repository left out 1 source file (local\\e.py).")
        );
        let folders = ["a", "b", "c", "d", "e", "f", "g"].map(|d| (d, SkipRule::GitIgnored));
        assert_eq!(
            say(&ledger(&files, &folders)).as_deref(),
            Some(
                "Ignore rules of the repository left out 1 source file (local\\e.py) and 7 \
                 folders (a, b, c, d, e, and 2 more)."
            )
        );
    }
}
