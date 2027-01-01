//! Positions and snippets over a file's raw bytes.
//!
//! Spans follow `hunterkai_core::Span`: absolute byte offsets, 1-based lines, 1-based byte columns.
//! Snippets are one line of source, capped in length, with every known secret range replaced by
//! its masked form before the text leaves this crate.

use std::ops::Range;

use hunterkai_core::Span;
use hunterkai_core::record::MaskedSecret;

/// Longest snippet, in bytes of source (the masked form may be a little longer).
pub(crate) const MAX_SNIPPET: usize = 200;

/// Byte offsets of line starts, for turning byte ranges into spans.
pub(crate) struct LineIndex {
    starts: Vec<usize>,
    len: usize,
}

impl LineIndex {
    pub(crate) fn new(bytes: &[u8]) -> LineIndex {
        let mut starts = vec![0];
        for (i, b) in bytes.iter().enumerate() {
            if *b == b'\n' {
                starts.push(i + 1);
            }
        }
        LineIndex {
            starts,
            len: bytes.len(),
        }
    }

    /// 0-based line and 0-based byte column of an offset (clamped to the file).
    fn position(&self, offset: usize) -> (usize, usize) {
        let offset = offset.min(self.len);
        let line = self
            .starts
            .partition_point(|&s| s <= offset)
            .saturating_sub(1);
        let start = self.starts.get(line).copied().unwrap_or(0);
        (line, offset - start)
    }

    /// The span of a byte range.
    pub(crate) fn span(&self, range: Range<usize>) -> Span {
        let start = range.start.min(self.len);
        let end = range.end.clamp(start, self.len);
        let (sl, sc) = self.position(start);
        let (el, ec) = self.position(end);
        Span {
            start_byte: clamp_u32(start),
            end_byte: clamp_u32(end),
            start_line: clamp_u32(sl + 1),
            start_col: clamp_u32(sc + 1),
            end_line: clamp_u32(el + 1),
            end_col: clamp_u32(ec + 1),
        }
    }
}

fn clamp_u32(v: usize) -> u32 {
    u32::try_from(v).unwrap_or(u32::MAX)
}

/// A secret's byte range in the file and its masked form.
#[derive(Clone, Debug)]
pub(crate) struct SecretRange {
    pub range: Range<usize>,
    pub masked: MaskedSecret,
}

/// The snippet for a finding at `range`: the source of its first line (from the start of the
/// range, or from the start of the line when the range starts near it), capped at
/// [`MAX_SNIPPET`] bytes, with every overlapping secret replaced by its masked display.
/// `secrets` are sorted and disjoint, here and below.
pub(crate) fn snippet(bytes: &[u8], range: Range<usize>, secrets: &[SecretRange]) -> String {
    let len = bytes.len();
    let start = range.start.min(len);
    let line_start = bytes[..start]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |p| p + 1);
    let line_end = bytes[start..]
        .iter()
        .position(|&b| b == b'\n' || b == b'\r')
        .map_or(len, |p| start + p);
    // Start at the line start when that keeps the snippet within the cap; long (minified)
    // lines start at the finding itself.
    let mut from = if start - line_start <= MAX_SNIPPET / 2 {
        line_start
    } else {
        start
    };
    let mut to = line_end.min(from + MAX_SNIPPET);
    if to < start.min(line_end) {
        from = start;
        to = line_end.min(from + MAX_SNIPPET);
    }
    // Skip leading indentation.
    while from < to && matches!(bytes[from], b' ' | b'\t') {
        from += 1;
    }
    // A character of UTF-8 has up to three bytes after its first one: cut before it.
    for _ in 0..3 {
        let is_inside = bytes.get(to).is_some_and(|b| b & 0xC0 == 0x80);
        if is_inside && to > from {
            to -= 1;
        }
    }
    render_masked(bytes, from..to, secrets)
}

/// The source text of a finding's span, capped at [`MAX_SNIPPET`] bytes of source, with every
/// overlapping secret masked and control characters (newlines included) turned into spaces.
pub(crate) fn site_text(bytes: &[u8], range: Range<usize>, secrets: &[SecretRange]) -> String {
    let start = range.start.min(bytes.len());
    let end = range.end.clamp(start, bytes.len()).min(start + MAX_SNIPPET);
    render_masked(bytes, start..end, secrets).trim().to_string()
}

/// The text of `range` with secret ranges masked. Bytes are decoded lossily; control
/// characters other than tab become spaces.
pub(crate) fn render_masked(bytes: &[u8], range: Range<usize>, secrets: &[SecretRange]) -> String {
    debug_assert!(
        secrets
            .windows(2)
            .all(|w| w[0].range.end <= w[1].range.start)
    );
    let first = secrets.partition_point(|s| s.range.end <= range.start);
    let overlapping = secrets
        .iter()
        .skip(first)
        .take_while(|s| s.range.start < range.end);
    let mut out = String::new();
    let mut pos = range.start;
    for s in overlapping {
        let a = s.range.start.max(pos);
        let b = s.range.end.min(range.end);
        if a > pos {
            push_clean(&mut out, &bytes[pos..a]);
        }
        if b > pos {
            out.push_str(&s.masked.display());
            pos = b;
        }
    }
    if pos < range.end {
        push_clean(&mut out, &bytes[pos..range.end]);
    }
    out.trim_end().to_string()
}

fn push_clean(out: &mut String, bytes: &[u8]) {
    for c in String::from_utf8_lossy(bytes).chars() {
        if c.is_control() && c != '\t' {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_are_one_based() {
        let src = b"ab\ncd\n";
        let idx = LineIndex::new(src);
        let s = idx.span(3..5);
        assert_eq!(
            (s.start_line, s.start_col, s.end_line, s.end_col),
            (2, 1, 2, 3)
        );
        let s = idx.span(0..1);
        assert_eq!((s.start_line, s.start_col), (1, 1));
        // Out-of-range offsets are clamped.
        let s = idx.span(100..200);
        assert_eq!(s.start_byte, 6);
        assert_eq!(s.end_byte, 6);
    }

    #[test]
    fn snippets_mask_secrets_and_cap_length() {
        let src = b"    key = 'abcdefghijklmnopqrstuvwx'\nnext\n";
        let secret = SecretRange {
            range: 15..39,
            masked: MaskedSecret::new("abcdefghijklmnopqrstuvwx"),
        };
        let s = snippet(src, 4..40, std::slice::from_ref(&secret));
        assert!(s.starts_with("key = '"));
        assert!(!s.contains("efghijkl"));
        assert!(s.contains("abcd…(24 chars"));

        let long = format!("x={}", "y".repeat(5000));
        let s = snippet(long.as_bytes(), 3000..3010, &[]);
        assert!(s.len() <= MAX_SNIPPET);

        // Three bytes for each letter, and the cap falls inside one of them.
        let long = format!("x = {}", "密".repeat(500));
        let s = snippet(long.as_bytes(), 0..10, &[]);
        assert_eq!(s, format!("x = {}", "密".repeat(65)));
        assert_eq!(snippet(&[0x90; 500], 0..500, &[]).chars().count(), 197);
    }

    #[test]
    fn site_text_is_the_masked_span() {
        let src = b"x = call(a,\n  'abcdefghijklmnopqrstuvwx')\n";
        let secret = SecretRange {
            range: 15..39,
            masked: MaskedSecret::new("abcdefghijklmnopqrstuvwx"),
        };
        let s = site_text(src, 4..41, std::slice::from_ref(&secret));
        assert!(s.starts_with("call(a,"), "{s}");
        assert!(s.ends_with(')'), "{s}");
        assert!(!s.contains('\n'));
        assert!(!s.contains("efghijkl"));
        let long = "y".repeat(5000);
        assert_eq!(site_text(long.as_bytes(), 0..5000, &[]).len(), MAX_SNIPPET);
        assert_eq!(site_text(b"abc", 10..20, &[]), "");
    }

    #[test]
    fn partial_overlap_is_masked_too() {
        let src = b"abcdefghij";
        let secret = SecretRange {
            range: 5..20,
            masked: MaskedSecret::new("fghijklmnopqrst"),
        };
        let s = render_masked(src, 0..8, std::slice::from_ref(&secret));
        assert!(s.starts_with("abcde"));
        assert!(!s.contains("fgh"));
    }

    #[test]
    fn invalid_utf8_and_controls_are_cleaned() {
        let src = b"a\xff\x1b[31mb";
        let s = render_masked(src, 0..src.len(), &[]);
        assert!(!s.contains('\u{1b}'));
        assert!(s.contains('\u{fffd}'));
    }
}
