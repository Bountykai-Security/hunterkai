//! The fix notes shipped with the engine: for each note id a finding can name
//! ([`hunterkai_core::record::Finding::fix_note`]), what is wrong and how to fix it.
//!
//! The text is HunterKai's own (`rules/fix-notes/<id>.md`), embedded when the crate is built. It
//! is never read from a scanned repository, so a repository cannot plant advice.

include!(concat!(env!("OUT_DIR"), "/fix_notes.rs"));

/// The headings of the section that says what is wrong.
const WRONG_HEADINGS: [&str; 2] = ["What is wrong", "Why"];

/// The headings of the section that says how to fix it.
const FIX_HEADINGS: [&str; 2] = ["How to fix", "Fix"];

/// One fix note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixNote {
    /// The note's id, for example `sql-parameterize`.
    pub id: &'static str,
    /// The whole note, as Markdown.
    pub text: &'static str,
}

/// A section of a note: its heading and its text.
type Section = (&'static str, &'static str);

impl FixNote {
    /// The note's advice in one line, for example "Use bind parameters for SQL".
    pub fn title(&self) -> &'static str {
        self.text
            .lines()
            .find_map(|l| l.strip_prefix("# "))
            .unwrap_or(self.id)
            .trim()
    }

    /// What is wrong, as Markdown.
    pub fn wrong(&self) -> Option<&'static str> {
        self.section(&WRONG_HEADINGS)
    }

    /// How to fix it, as Markdown.
    pub fn fix(&self) -> Option<&'static str> {
        self.section(&FIX_HEADINGS)
    }

    /// Every other section, in order: the code examples, and when the finding does not apply.
    pub fn more(&self) -> Vec<(&'static str, &'static str)> {
        self.sections()
            .into_iter()
            .filter(|(h, _)| !WRONG_HEADINGS.contains(h) && !FIX_HEADINGS.contains(h))
            .collect()
    }

    fn section(&self, headings: &[&str]) -> Option<&'static str> {
        self.sections()
            .into_iter()
            .find(|(h, _)| headings.contains(h))
            .map(|(_, text)| text)
    }

    /// The `## ` sections of the note. A line inside a code fence is never a heading.
    fn sections(&self) -> Vec<Section> {
        let mut out: Vec<Section> = Vec::new();
        let mut open: Option<(&'static str, usize)> = None;
        let mut fenced = false;
        let mut at = 0usize;
        for line in self.text.split_inclusive('\n') {
            let start = at;
            at += line.len();
            if line.trim_start().starts_with("```") {
                fenced = !fenced;
            }
            if fenced {
                continue;
            }
            if let Some(heading) = line.strip_prefix("## ") {
                if let Some((h, from)) = open.take() {
                    out.push((h, self.text.get(from..start).unwrap_or_default().trim()));
                }
                open = Some((heading.trim(), at));
            }
        }
        if let Some((h, from)) = open {
            out.push((h, self.text.get(from..).unwrap_or_default().trim()));
        }
        out
    }
}

/// The note with this id, or `None` when the engine ships none.
pub fn find(id: &str) -> Option<FixNote> {
    let i = NOTE_FILES.binary_search_by(|(k, _)| (*k).cmp(id)).ok()?;
    NOTE_FILES.get(i).map(|(id, text)| FixNote { id, text })
}

/// Every shipped note, sorted by id.
pub fn all() -> impl Iterator<Item = FixNote> {
    NOTE_FILES.iter().map(|(id, text)| FixNote { id, text })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::escape::is_unsafe_char;

    #[test]
    fn every_note_says_what_is_wrong_and_how_to_fix_it() {
        let mut n = 0;
        for note in all() {
            n += 1;
            assert_eq!(find(note.id), Some(note));
            assert_ne!(note.title(), note.id, "{} has no title", note.id);
            let wrong = note.wrong().unwrap_or_default();
            let fix = note.fix().unwrap_or_default();
            assert!(wrong.len() > 40, "{}: {wrong:?}", note.id);
            assert!(fix.len() > 40, "{}: {fix:?}", note.id);
            for (heading, text) in note.more() {
                assert!(!text.is_empty(), "{}: {heading} is empty", note.id);
            }
            assert!(
                !note.text.chars().any(|c| c != '\n' && is_unsafe_char(c)),
                "{} holds a character no output may carry",
                note.id
            );
            // The word lock covers the notes too: reports print them.
            assert!(
                !note.text.to_lowercase().contains("confirmed"),
                "{}",
                note.id
            );
        }
        let files = std::fs::read_dir(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/fix-notes"),
        )
        .map(|d| d.flatten().count())
        .unwrap_or_default();
        assert_eq!(n, files, "every file of the directory is a note");
        assert_eq!(find("no-such-note"), None);
        assert_eq!(find("../fix-notes/sql-parameterize"), None);
    }

    #[test]
    fn a_heading_inside_a_code_block_starts_no_section() {
        let note = FixNote {
            id: "demo",
            text: "# Do it\n\n## Why\n\nBecause.\n\n## Fix\n\n```sh\n## not a heading\n```\n\nDone.\n\n\
                   ## Python\n\ncode\n",
        };
        assert_eq!(note.title(), "Do it");
        assert_eq!(note.wrong(), Some("Because."));
        assert_eq!(note.fix(), Some("```sh\n## not a heading\n```\n\nDone."));
        assert_eq!(note.more(), vec![("Python", "code")]);
    }
}
