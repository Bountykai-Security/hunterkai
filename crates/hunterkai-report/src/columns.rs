//! Byte columns to character columns.
//!
//! Spans carry 1-based **byte** columns (tree-sitter's positions). SARIF counts columns in
//! characters, and HunterKai declares `columnKind: unicodeCodePoints`. Converting needs the text of
//! the line, which the renderer reads through a [`LineSource`], or the line's [`LineShape`]
//! (its length and where its multi-byte characters lie), which the engine records in a
//! [`ColumnTable`] while the scanned text is at hand and keeps with the run. When neither is
//! available, or the byte column does not fall on a character boundary (the file changed since
//! the scan), the renderer leaves the columns out rather than print a wrong one.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use hunterkai_core::Span;
use hunterkai_core::record::Finding;
use serde::{Deserialize, Serialize};

/// Read access to the lines of scanned files, from every thread that prints a report.
pub trait LineSource: Sync {
    /// The bytes of 1-based line `line` of the file at repository-relative `path`, without its
    /// line break, or `None` when the file or the line is not available.
    fn line(&self, path: &str, line: u32) -> Option<Cow<'_, [u8]>>;
}

/// An in-memory [`LineSource`] (for the engine's file cache and for tests).
#[derive(Clone, Debug, Default)]
pub struct MemorySources {
    files: BTreeMap<String, (Vec<u8>, Vec<usize>)>,
}

impl MemorySources {
    pub fn new() -> MemorySources {
        MemorySources::default()
    }

    /// Add (or replace) a file's content.
    pub fn insert(&mut self, path: impl Into<String>, content: impl Into<Vec<u8>>) {
        let content = content.into();
        let mut starts = vec![0usize];
        starts.extend(
            content
                .iter()
                .enumerate()
                .filter(|(_, b)| **b == b'\n')
                .map(|(i, _)| i + 1),
        );
        self.files.insert(path.into(), (content, starts));
    }
}

impl LineSource for MemorySources {
    fn line(&self, path: &str, line: u32) -> Option<Cow<'_, [u8]>> {
        let (content, starts) = self.files.get(path)?;
        let idx = usize::try_from(line).ok()?.checked_sub(1)?;
        let start = *starts.get(idx)?;
        let end = match starts.get(idx + 1) {
            Some(next) => next.saturating_sub(1),
            None => content.len(),
        };
        content.get(start..end).map(Cow::Borrowed)
    }
}

/// The 1-based character column of 1-based byte column `byte_col` in `line`, or `None` when the
/// column lies past the end of the line or inside a character.
pub fn char_column(line: &[u8], byte_col: u32) -> Option<u32> {
    let k = usize::try_from(byte_col).ok()?.checked_sub(1)?;
    let prefix = line.get(..k)?;
    let prefix = std::str::from_utf8(prefix).ok()?;
    u32::try_from(prefix.chars().count()).ok()?.checked_add(1)
}

/// Most runs of wide characters a [`LineShape`] records; columns after the last one recorded
/// have no character column.
pub const MAX_WIDE_RUNS: usize = 1024;

/// The shape of one line: enough to turn any byte column of it into a character column without
/// its text. It holds the line's length and where its characters wider than one byte lie, and
/// no repository text, so a run can keep it for its reports.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineShape {
    /// Bytes in the line, without its line break.
    pub len: u32,
    /// Runs of characters wider than one byte, in order: `[byte offset, width, count]` for
    /// `count` characters of `width` bytes each, starting at the 0-based byte offset.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wide: Vec<[u32; 3]>,
    /// Byte offset from which columns have no character column: the first byte that is not
    /// UTF-8, or the first wide character beyond [`MAX_WIDE_RUNS`] runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_until: Option<u32>,
}

impl LineShape {
    /// The shape of a line (its bytes, without the line break).
    pub fn of(line: &[u8]) -> LineShape {
        let len = u32::try_from(line.len()).unwrap_or(u32::MAX);
        let (valid, mut known_until) = match std::str::from_utf8(line) {
            Ok(s) => (s, None),
            Err(e) => (
                std::str::from_utf8(line.get(..e.valid_up_to()).unwrap_or_default())
                    .unwrap_or_default(),
                Some(u32::try_from(e.valid_up_to()).unwrap_or(u32::MAX)),
            ),
        };
        let mut wide: Vec<[u32; 3]> = Vec::new();
        for (at, c) in valid.char_indices() {
            let width = c.len_utf8() as u32;
            if width == 1 {
                continue;
            }
            let Ok(at) = u32::try_from(at) else {
                known_until = Some(known_until.map_or(len, |k| k.min(len)));
                break;
            };
            if let Some(last) = wide.last_mut()
                && last[1] == width
                && last[0].saturating_add(last[1].saturating_mul(last[2])) == at
            {
                last[2] = last[2].saturating_add(1);
                continue;
            }
            if wide.len() == MAX_WIDE_RUNS {
                known_until = Some(known_until.map_or(at, |k| k.min(at)));
                break;
            }
            wide.push([at, width, 1]);
        }
        LineShape {
            len,
            wide,
            known_until,
        }
    }

    /// The 1-based character column of 1-based byte column `byte_col`, or `None` when the
    /// column lies past the end of the line, inside a character, or where the shape is not
    /// known: the answer [`char_column`] gives from the line's text.
    pub fn char_column(&self, byte_col: u32) -> Option<u32> {
        let k = byte_col.checked_sub(1)?;
        if k > self.len || self.known_until.is_some_and(|u| k > u) {
            return None;
        }
        let mut chars = k;
        for &[start, width, count] in &self.wide {
            if k <= start {
                break;
            }
            let extra = width.checked_sub(1)?;
            let end = start.saturating_add(width.saturating_mul(count));
            if k >= end {
                chars = chars.saturating_sub(extra.saturating_mul(count));
                continue;
            }
            let into = k - start;
            if into % width != 0 {
                return None;
            }
            chars = chars.saturating_sub(extra.saturating_mul(into / width));
            break;
        }
        chars.checked_add(1)
    }
}

/// The shapes of the lines a run's findings point at, by path and 1-based line number. The
/// engine records it while the scanned text is at hand and keeps it with the run
/// ([`ScanMeta::columns`](crate::ScanMeta::columns)), so a report rendered later from the stored
/// run gives SARIF character columns without reading the files again.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ColumnTable {
    files: BTreeMap<String, BTreeMap<u32, LineShape>>,
}

impl ColumnTable {
    /// An empty table.
    pub fn new() -> ColumnTable {
        ColumnTable::default()
    }

    /// True when no line is recorded.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Record the shape of 1-based line `line` of the file at `path`.
    pub fn insert(&mut self, path: &str, line: u32, shape: LineShape) {
        self.files
            .entry(path.to_string())
            .or_default()
            .insert(line, shape);
    }

    /// The shape of a recorded line.
    pub fn line(&self, path: &str, line: u32) -> Option<&LineShape> {
        self.files.get(path)?.get(&line)
    }

    /// The lines that every location of `findings` (the finding's own location, where its data
    /// enters, and each witness step) starts and ends on, by path.
    pub fn lines_of(findings: &[Finding]) -> BTreeMap<&str, BTreeSet<u32>> {
        let mut out: BTreeMap<&str, BTreeSet<u32>> = BTreeMap::new();
        for f in findings {
            let steps = f.witness.iter().map(|s| &s.location);
            for loc in std::iter::once(&f.location)
                .chain(f.source.as_ref())
                .chain(steps)
            {
                let span = &loc.span;
                if loc.path.is_empty() || span.start_line == 0 || span.end_line < span.start_line {
                    continue;
                }
                let lines = out.entry(loc.path.as_str()).or_default();
                lines.insert(span.start_line);
                lines.insert(span.end_line);
            }
        }
        out
    }

    /// A table of the lines of `findings`, read from `lines`. A line that cannot be read is
    /// left out, so locations on it get no columns.
    pub fn record(findings: &[Finding], lines: &dyn LineSource) -> ColumnTable {
        let mut table = ColumnTable::new();
        for (path, numbers) in ColumnTable::lines_of(findings) {
            for n in numbers {
                if let Some(text) = lines.line(path, n) {
                    table.insert(path, n, LineShape::of(&text));
                }
            }
        }
        table
    }

    /// Character columns `(start, end)` of a span, when both of its lines are recorded and both
    /// byte columns have a character column.
    pub fn char_columns(&self, path: &str, span: &Span) -> Option<(u32, u32)> {
        if span.start_line == 0 || span.end_line < span.start_line {
            return None;
        }
        let start = self
            .line(path, span.start_line)?
            .char_column(span.start_col)?;
        let end = self.line(path, span.end_line)?.char_column(span.end_col)?;
        Some((start, end))
    }
}

/// Character columns `(start, end)` of a span, when both lines can be read and both byte columns
/// fall on character boundaries.
pub fn char_columns(lines: Option<&dyn LineSource>, path: &str, span: &Span) -> Option<(u32, u32)> {
    let lines = lines?;
    if span.start_line == 0 || span.end_line < span.start_line {
        return None;
    }
    let start_line = lines.line(path, span.start_line)?;
    let start = char_column(&start_line, span.start_col)?;
    let end = if span.end_line == span.start_line {
        char_column(&start_line, span.end_col)?
    } else {
        let end_line = lines.line(path, span.end_line)?;
        char_column(&end_line, span.end_col)?
    };
    Some((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_split_without_breaks() {
        let mut m = MemorySources::new();
        m.insert("a.py", "one\r\ntwo\n\nfour");
        assert_eq!(m.line("a.py", 1).as_deref(), Some(&b"one\r"[..]));
        assert_eq!(m.line("a.py", 2).as_deref(), Some(&b"two"[..]));
        assert_eq!(m.line("a.py", 3).as_deref(), Some(&b""[..]));
        assert_eq!(m.line("a.py", 4).as_deref(), Some(&b"four"[..]));
        assert_eq!(m.line("a.py", 5), None);
        assert_eq!(m.line("a.py", 0), None);
        assert_eq!(m.line("b.py", 1), None);
    }

    #[test]
    fn byte_columns_become_character_columns() {
        // "é" is two bytes, "😀" four.
        let line = "é😀x = 1".as_bytes();
        assert_eq!(char_column(line, 1), Some(1));
        assert_eq!(char_column(line, 3), Some(2));
        assert_eq!(char_column(line, 7), Some(3));
        assert_eq!(char_column(line, 8), Some(4));
        // Inside a character, past the end, or column 0: no answer.
        assert_eq!(char_column(line, 2), None);
        assert_eq!(char_column(line, 100), None);
        assert_eq!(char_column(line, 0), None);
    }

    #[test]
    fn line_shapes_give_the_columns_the_text_gives() {
        let lines: [&[u8]; 9] = [
            b"",
            b"plain ascii = 1",
            "é😀x = 1".as_bytes(),
            "名前 = λ(\"ünïcödé\") + 'ok' 😀😀😀".as_bytes(),
            "ééé😀😀ééé".as_bytes(),
            b"latin-1 \xe9t\xe9 then text",
            b"bad \xc3( after",
            "trailing é\r".as_bytes(),
            b"\xff",
        ];
        for line in lines {
            let shape = LineShape::of(line);
            for col in 0..=(line.len() as u32 + 3) {
                assert_eq!(
                    shape.char_column(col),
                    char_column(line, col),
                    "column {col} of {line:?}"
                );
            }
        }
        // Runs of equal widths are merged.
        assert_eq!(
            LineShape::of("ééé😀😀ééé".as_bytes()).wide,
            vec![[0, 2, 3], [6, 4, 2], [14, 2, 3]]
        );
        assert!(LineShape::of(b"ascii").wide.is_empty());
    }

    #[test]
    fn a_line_with_too_many_wide_runs_is_known_up_to_its_last_recorded_run() {
        let line = "aé".repeat(MAX_WIDE_RUNS + 10);
        let shape = LineShape::of(line.as_bytes());
        assert_eq!(shape.wide.len(), MAX_WIDE_RUNS);
        let until = shape.known_until.unwrap();
        for col in 1..=line.len() as u32 + 1 {
            let expected = if col - 1 > until {
                None
            } else {
                char_column(line.as_bytes(), col)
            };
            assert_eq!(shape.char_column(col), expected, "column {col}");
        }
    }

    #[test]
    fn column_tables_convert_without_the_text_and_round_trip() {
        let mut m = MemorySources::new();
        m.insert("a.py", "é = f(x)\nyy\n名前 = 1");
        let mut table = ColumnTable::new();
        for n in 1..=3 {
            table.insert("a.py", n, LineShape::of(&m.line("a.py", n).unwrap()));
        }
        let span = Span {
            start_line: 1,
            start_col: 6,
            end_line: 3,
            end_col: 8,
            ..Default::default()
        };
        assert_eq!(table.char_columns("a.py", &span), Some((5, 4)));
        assert_eq!(
            table.char_columns("a.py", &span),
            char_columns(Some(&m), "a.py", &span)
        );
        // An unrecorded line or path gives no columns.
        let unrecorded = Span {
            end_line: 4,
            ..span
        };
        assert_eq!(table.char_columns("a.py", &unrecorded), None);
        assert_eq!(table.char_columns("b.py", &span), None);
        let json = serde_json::to_string(&table).unwrap();
        assert_eq!(
            json,
            r#"{"a.py":{"1":{"len":9,"wide":[[0,2,1]]},"2":{"len":2},"3":{"len":10,"wide":[[0,3,2]]}}}"#
        );
        assert_eq!(serde_json::from_str::<ColumnTable>(&json).unwrap(), table);
    }

    #[test]
    fn spans_convert_or_stay_unknown() {
        let mut m = MemorySources::new();
        m.insert("a.py", "é = f(x)\nyy");
        let span = Span {
            start_line: 1,
            start_col: 6,
            end_line: 1,
            end_col: 10,
            ..Default::default()
        };
        assert_eq!(char_columns(Some(&m), "a.py", &span), Some((5, 9)));
        let multi = Span {
            start_line: 1,
            start_col: 1,
            end_line: 2,
            end_col: 3,
            ..Default::default()
        };
        assert_eq!(char_columns(Some(&m), "a.py", &multi), Some((1, 3)));
        assert_eq!(char_columns(None, "a.py", &span), None);
        assert_eq!(char_columns(Some(&m), "missing.py", &span), None);
        let bad = Span {
            start_line: 0,
            ..span
        };
        assert_eq!(char_columns(Some(&m), "a.py", &bad), None);
    }
}
