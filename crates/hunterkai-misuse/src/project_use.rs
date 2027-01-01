//! Uses that show in another file than the match they give a meaning to.
//!
//! A secret that signs values protects something only where a signed value is written or read,
//! and that is rarely the file the secret is set in. A rule names such a use with `project_use`:
//! a regular expression over the source files of its language family. Each file's check says
//! which of these uses its text shows ([`crate::MisuseReport::project_uses`]) and which of its
//! findings need one ([`MisuseFinding::needs_project_use`]); [`ProjectUses`] puts the files of a
//! scan together and decides.
//!
//! A weak digest that a function returns is judged where the function is called. The check of
//! the function's own file follows the calls it sees there, and when none of them settles the
//! answer the finding names the function, and the functions that hand it their own parameters
//! ([`MisuseFinding::returned_by`]). It stands when the text of any other file holds one of
//! these names.

use std::collections::{BTreeMap, BTreeSet};

use hunterkai_core::ledger::{FileStatus, SkipRule};
use hunterkai_core::{FileKind, Lang};

use crate::catalog::{Body, Catalog};
use crate::{FileInput, MisuseFinding};

/// The uses the scanned source shows. A finding that needs a use no file shows is left out, but
/// only when all of the application's own source was read: a file nobody could read may hold the
/// use, so then every finding stays.
#[derive(Clone, Debug, Default)]
pub struct ProjectUses {
    shown: BTreeSet<String>,
    unread: bool,
    /// The files whose text holds the name of a function some finding depends on, by that name;
    /// two of them for each at most, one of which is not the finding's own.
    named: BTreeMap<String, BTreeSet<String>>,
}

impl ProjectUses {
    /// Add one file of the scan: its kind, its ledger status so far, and what its check reported
    /// as [`crate::MisuseReport::project_uses`] (`None` when its text was not checked).
    pub fn add_file(&mut self, kind: FileKind, status: &FileStatus, uses: Option<&[String]>) {
        if !kind.is_code() {
            return;
        }
        match uses {
            Some(ids) => self.shown.extend(ids.iter().cloned()),
            None => self.unread |= hides_source(status),
        }
    }

    /// Add one directory the scan did not enter.
    pub fn add_skipped_dir(&mut self, rule: SkipRule) {
        self.unread |= hides_source(&FileStatus::Skipped { rule });
    }

    /// Look for the functions of these names, which findings depend on
    /// ([`MisuseFinding::returned_by`]), in the text of the file at `path`: as a word, wherever
    /// it stands. A file nobody could read (`None`) may name them all.
    pub fn add_text(&mut self, path: &str, text: Option<&[u8]>, functions: &BTreeSet<&str>) {
        let mut found: BTreeSet<&str> = BTreeSet::new();
        match text {
            Some(text) => {
                for word in text.split(|&b| !in_name(b)).filter(|w| !w.is_empty()) {
                    let word = std::str::from_utf8(word).unwrap_or_default();
                    found.extend(functions.get(word));
                }
            }
            None => found.extend(functions),
        }
        for name in found {
            let files = self.named.entry(name.to_string()).or_default();
            if files.len() < 2 {
                files.insert(path.to_string());
            }
        }
    }

    /// Does the finding of the file at `path` stand, now that every file was added?
    pub fn keeps(&self, path: &str, finding: &MisuseFinding) -> bool {
        let used =
            !finding.needs_project_use || self.unread || self.shown.contains(&finding.rule_id);
        let named_elsewhere = |function: &String| {
            self.named
                .get(function)
                .is_some_and(|files| files.iter().any(|f| f != path))
        };
        let functions = &finding.returned_by;
        used && (functions.is_empty() || self.unread || functions.iter().any(named_elsewhere))
    }
}

/// May this byte stand in the name of a function?
pub(crate) fn in_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || !byte.is_ascii()
}

/// May a file or directory with this status, whose text was not checked, hold source of the
/// application? Installed and generated code, build output Git ignores, and links to files that
/// have a row of their own do not count.
fn hides_source(status: &FileStatus) -> bool {
    match status {
        FileStatus::Skipped { rule } => match rule {
            SkipRule::Binary
            | SkipRule::Generated
            | SkipRule::Minified
            | SkipRule::Vendored
            | SkipRule::UnsupportedLanguage
            | SkipRule::Symlink
            | SkipRule::GitIgnored
            | SkipRule::VcsMetadata => false,
            SkipRule::TooLarge
            | SkipRule::UserExclude
            | SkipRule::OutOfTreeSymlink
            | SkipRule::Submodule
            | SkipRule::LfsPointer
            | SkipRule::Unreadable => true,
        },
        _ => true,
    }
}

/// The rules whose `project_use` the file's text shows, sorted. A file with no parsed unit is
/// read for the rules of every family.
pub(crate) fn shown_in(cat: &Catalog, input: &FileInput<'_>) -> Vec<String> {
    let family = |langs: &[(Lang, String)]| {
        input.units.is_empty()
            || input
                .units
                .iter()
                .any(|u| langs.iter().any(|(l, _)| *l == u.lang))
    };
    cat.rules
        .iter()
        .filter(|r| match &r.body {
            Body::Code(c) => c
                .project_use
                .as_ref()
                .is_some_and(|u| family(&c.sources) && u.text.is_match(input.bytes)),
            _ => false,
        })
        .map(|r| r.id.clone())
        .collect()
}
