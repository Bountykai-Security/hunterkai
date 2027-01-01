//! Inline ignore comments: `hunterkai: ignore` written next to code.
//!
//! The marker is found in comments only (never in string literals), in any of the spellings
//! people write: `# hunterkai: ignore`, `// hunterkai-ignore-next-line`, `/* hunterkai: ignore */`,
//! optionally followed by a list of rule or class ids in brackets
//! (`# hunterkai: ignore[sql-injection]`). Markers of other tools are never read.
//!
//! In an untrusted scan every marker is listed in the coverage ledger and ignored. In a trusted
//! scan a marker dismisses the findings whose primary location starts on its target line:
//!
//! * with `next-line` in the comment, the first non-blank line after the comment;
//! * otherwise the comment's own line when code precedes it there (a trailing comment), or the
//!   line the comment ends on when code follows it there (`/* ... */ call()`);
//! * otherwise, for a comment on a line of its own, the first non-blank line after it.

use std::sync::OnceLock;

use hunterkai_parse::Node;
use hunterkai_parse::Parsed;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};

/// Markers listed per file; beyond this, one capped row stands for the rest.
pub const MAX_INLINE_IGNORES: usize = 1_000;

/// Ids listed in one marker's brackets.
const MAX_IDS: usize = 16;

/// One inline ignore marker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineIgnore {
    /// 1-based line of the comment holding the marker.
    pub line: u32,
    /// 1-based line whose findings the marker would dismiss (0: no line follows).
    pub target_line: u32,
    /// Rule or class ids the marker is limited to (empty: every finding on the line).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ids: Vec<String>,
}

impl InlineIgnore {
    /// True when the marker covers a finding of `rule_id` and `class_id` starting on `line`.
    pub fn covers(&self, line: u32, rule_id: &str, class_id: &str) -> bool {
        self.target_line != 0
            && self.target_line == line
            && (self.ids.is_empty() || self.ids.iter().any(|i| i == rule_id || i == class_id))
    }
}

/// Compile the marker pattern now instead of on the first file.
pub fn prepare() {
    let _ = marker();
}

fn marker() -> Option<&'static Regex> {
    static MARKER: OnceLock<Option<Regex>> = OnceLock::new();
    MARKER
        .get_or_init(|| Regex::new(r"(?i)hunterkai[ \t]*[-_:]?[ \t]*ignore").ok())
        .as_ref()
}

fn is_comment(kind: &str) -> bool {
    kind == "comment" || kind.ends_with("_comment")
}

/// Line starts of a file, for turning offsets into 1-based lines.
struct Lines {
    starts: Vec<usize>,
}

impl Lines {
    fn new(bytes: &[u8]) -> Lines {
        let mut starts = vec![0];
        starts.extend(
            bytes
                .iter()
                .enumerate()
                .filter(|(_, b)| **b == b'\n')
                .map(|(i, _)| i + 1),
        );
        Lines { starts }
    }

    /// 0-based line index of an offset.
    fn index(&self, offset: usize) -> usize {
        self.starts
            .partition_point(|&s| s <= offset)
            .saturating_sub(1)
    }

    fn start(&self, index: usize) -> usize {
        self.starts.get(index).copied().unwrap_or(usize::MAX)
    }

    /// End of a line (the offset of its `\n`, or the end of the file).
    fn end(&self, index: usize, len: usize) -> usize {
        self.starts
            .get(index + 1)
            .map_or(len, |next| next.saturating_sub(1))
    }
}

fn has_code(bytes: &[u8]) -> bool {
    bytes.iter().any(|b| !b.is_ascii_whitespace())
}

fn to_line(index: usize) -> u32 {
    u32::try_from(index + 1).unwrap_or(u32::MAX)
}

/// The first non-blank line after line index `after`, as a 1-based line (0 when none).
fn next_non_blank(bytes: &[u8], lines: &Lines, after: usize) -> u32 {
    let mut i = after + 1;
    while lines.start(i) < bytes.len() {
        let (s, e) = (lines.start(i), lines.end(i, bytes.len()));
        if has_code(&bytes[s..e.max(s)]) {
            return to_line(i);
        }
        i += 1;
    }
    0
}

/// The ids in brackets right after the marker, if any.
fn bracket_ids(rest: &[u8]) -> Vec<String> {
    let rest = &rest[..rest.len().min(512)];
    let trimmed = rest
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t'))
        .map_or(&rest[rest.len()..], |p| &rest[p..]);
    if trimmed.first() != Some(&b'[') {
        return Vec::new();
    }
    let Some(close) = trimmed.iter().position(|b| *b == b']') else {
        return Vec::new();
    };
    let inner = String::from_utf8_lossy(&trimmed[1..close]).to_ascii_lowercase();
    let mut ids: Vec<String> = inner
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| {
            (1..=64).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        })
        .map(str::to_string)
        .collect();
    ids.sort();
    ids.dedup();
    ids.truncate(MAX_IDS);
    ids
}

/// The comment node holding byte `offset` of a unit, if the offset lies in a comment.
fn comment_at<'t>(unit: &'t Parsed, start: usize, end: usize) -> Option<Node<'t>> {
    let mut node = unit.root().descendant_for_byte_range(start, end)?;
    for _ in 0..4 {
        if is_comment(node.kind()) {
            return Some(node);
        }
        node = node.parent()?;
    }
    None
}

/// Find the inline ignore markers in a parsed file. Returns the markers (sorted by line, one per
/// comment) and whether more than [`MAX_INLINE_IGNORES`] were found.
pub fn find(bytes: &[u8], units: &[Parsed]) -> (Vec<InlineIgnore>, bool) {
    let Some(re) = marker() else {
        return (Vec::new(), false);
    };
    let mut lines: Option<Lines> = None;
    let mut out: Vec<InlineIgnore> = Vec::new();
    let mut seen_comments: Vec<usize> = Vec::new();
    let mut capped = false;
    for m in re.find_iter(bytes) {
        let (start, end) = (m.start(), m.end());
        let Some(unit) = units
            .iter()
            .find(|u| (u.unit.start as usize) <= start && start < (u.unit.end as usize).max(1))
        else {
            continue;
        };
        let Some(comment) = comment_at(unit, start, end) else {
            continue;
        };
        let (c_start, c_end) = (comment.start_byte(), comment.end_byte().min(bytes.len()));
        if seen_comments.contains(&c_start) {
            continue;
        }
        seen_comments.push(c_start);
        if out.len() >= MAX_INLINE_IGNORES {
            capped = true;
            break;
        }
        let lines = lines.get_or_insert_with(|| Lines::new(bytes));
        let first = lines.index(c_start);
        let last = lines.index(c_end.saturating_sub(1).max(c_start));
        let text = String::from_utf8_lossy(&bytes[c_start..c_end.max(c_start)]).to_lowercase();
        let next_line = ["next-line", "next_line", "nextline", "next line"]
            .iter()
            .any(|w| text.contains(w));
        let before = &bytes[lines.start(first).min(c_start)..c_start];
        let after_end = lines.end(last, bytes.len()).max(c_end);
        let after = &bytes[c_end..after_end];
        let target_line = if next_line {
            next_non_blank(bytes, lines, last)
        } else if has_code(before) {
            to_line(first)
        } else if has_code(after) {
            to_line(last)
        } else {
            next_non_blank(bytes, lines, last)
        };
        out.push(InlineIgnore {
            line: to_line(first),
            target_line,
            ids: bracket_ids(&bytes[end..c_end.max(end)]),
        });
    }
    out.sort_by_key(|i| (i.line, i.target_line));
    (out, capped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::{FileKind, Lang};

    fn ignores(kind: FileKind, src: &str) -> Vec<InlineIgnore> {
        let units = hunterkai_parse::parse_file(kind, src.as_bytes(), 512).unwrap();
        find(src.as_bytes(), &units).0
    }

    #[test]
    fn python_markers_in_comments_only() {
        let src = "x = 1\n\
                   # hunterkai: ignore[sql-injection] reviewed\n\
                   rows = run(q)  # hunterkai: ignore\n\
                   s = \"hunterkai: ignore\"\n\
                   \n\
                   # HunterKai-Ignore-Next-Line\n\
                   \n\
                   call(s)\n";
        let got = ignores(FileKind::Source(Lang::Python), src);
        assert_eq!(
            got,
            vec![
                InlineIgnore {
                    line: 2,
                    target_line: 3,
                    ids: vec!["sql-injection".into()]
                },
                InlineIgnore {
                    line: 3,
                    target_line: 3,
                    ids: vec![]
                },
                InlineIgnore {
                    line: 6,
                    target_line: 8,
                    ids: vec![]
                },
            ]
        );
        assert!(got[0].covers(3, "py.sql-injection", "sql-injection"));
        assert!(!got[0].covers(3, "py.command-injection", "command-injection"));
        assert!(got[1].covers(3, "py.command-injection", "command-injection"));
    }

    #[test]
    fn javascript_block_and_line_comments() {
        let src = "router.get('/p', (req, res) => {\n\
                   \x20 // hunterkai-ignore-next-line\n\
                   \x20 res.send(req.query.t);\n\
                   });\n\
                   /* hunterkai: ignore */ exec(cmd); // other tool marker\n\
                   const s = `hunterkai: ignore`;\n";
        let got = ignores(FileKind::Source(Lang::JavaScript), src);
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!((got[0].line, got[0].target_line), (2, 3));
        assert_eq!((got[1].line, got[1].target_line), (5, 5));
    }

    #[test]
    fn a_marker_at_the_end_of_the_file_has_no_target() {
        let got = ignores(
            FileKind::Source(Lang::Python),
            "x = 1\n# hunterkai: ignore\n",
        );
        assert_eq!(got[0].target_line, 0);
        assert!(!got[0].covers(0, "a", "b"));
    }

    #[test]
    fn markers_are_capped() {
        let src = "# hunterkai: ignore\n".repeat(MAX_INLINE_IGNORES + 5);
        let units =
            hunterkai_parse::parse_file(FileKind::Source(Lang::Python), src.as_bytes(), 512)
                .unwrap();
        let (found, capped) = find(src.as_bytes(), &units);
        assert_eq!(found.len(), MAX_INLINE_IGNORES);
        assert!(capped);
    }

    #[test]
    fn ids_are_validated() {
        assert_eq!(
            bracket_ids(b"[SQL-Injection, py.weak-hash  bad/id]"),
            vec!["py.weak-hash".to_string(), "sql-injection".to_string()]
        );
        assert!(bracket_ids(b" reviewed [x]").is_empty());
        assert!(bracket_ids(b"[unclosed").is_empty());
    }
}
