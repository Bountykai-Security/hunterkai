//! Which lines of a file changed: a line diff of the base text against the text on disk.
//!
//! Lines are split at LF, and a trailing CR is ignored, so a checkout with CRLF line ends compares
//! equal to its LF base (and a final line without a newline equals one with). A CR alone ends a
//! line of a Python file as well ([`end_python_lines`]). The diff is Myers'
//! algorithm on interned lines, run on what is left once the common first and last lines are set
//! aside. It is bounded by an edit distance ([`MAX_EDIT_DISTANCE`]) and a work budget
//! ([`MAX_WORK`]); a file that goes over either has the whole region between its common first
//! and last lines counted as changed, which over-reports and never hides a change.
//!
//! The result names lines of the new text (1-based, inclusive ranges): every line that was added
//! or modified and, where lines were only deleted, the line on either side of the deletion, so a
//! removed check marks the code around the place it was removed from.

use std::collections::HashMap;

use hunterkai_core::{FileKind, LangFamily};

use super::LineRange;

/// The largest edit distance (lines deleted plus lines added) searched exactly. The search keeps
/// one row of at most `2d + 3` positions per step, so its memory is quadratic in this bound.
pub(crate) const MAX_EDIT_DISTANCE: usize = 1_000;

/// The most work units (diagonal steps and positions tried) one file's search may spend.
pub(crate) const MAX_WORK: u64 = 20_000_000;

/// The changed lines of the new text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LineDiff {
    /// Sorted, disjoint, 1-based inclusive ranges of new lines.
    pub ranges: Vec<LineRange>,
    /// Where old lines were only deleted, with no changed line beside them: how many new lines
    /// stand before each place, sorted.
    pub deletions: Vec<u32>,
    /// False when a bound was reached and the region between the common first and last lines
    /// was counted as changed instead.
    pub exact: bool,
}

/// Turn every carriage return of a Python file that no line feed follows into a line feed. The
/// bytes of any other file stay as they are.
///
/// Python ends a line at such a carriage return, while the grammar ends a comment only at a line
/// feed: the code behind it would be read as part of the comment. The length stays the same, and so
/// does every position. Whatever counts the lines of a file has to count these too, so the analysis
/// and the comparison with a base both read a file through this function.
pub fn end_python_lines(kind: FileKind, bytes: &mut [u8]) {
    if !matches!(kind, FileKind::Source(lang) if lang.family() == LangFamily::Python) {
        return;
    }
    let mut rest = bytes;
    while let Some(at) = rest.iter().position(|&b| b == b'\r') {
        let (line, after) = rest.split_at_mut(at + 1);
        if after.first() != Some(&b'\n') {
            line[at] = b'\n';
        }
        rest = after;
    }
}

/// Split text into lines at LF, without the trailing CR of a CRLF line end. A final newline does
/// not start another line.
fn split_lines(text: &[u8]) -> Vec<&[u8]> {
    if text.is_empty() {
        return Vec::new();
    }
    let body = text.strip_suffix(b"\n").unwrap_or(text);
    body.split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .collect()
}

/// Line ids: equal lines share an id.
fn intern<'a>(lines: &[&'a [u8]], table: &mut HashMap<&'a [u8], u32>) -> Vec<u32> {
    lines
        .iter()
        .map(|line| {
            let next = u32::try_from(table.len()).unwrap_or(u32::MAX);
            *table.entry(line).or_insert(next)
        })
        .collect()
}

/// The new lines `old` and `new` do not share, as ranges of new lines.
pub(crate) fn changed_lines(old: &[u8], new: &[u8]) -> LineDiff {
    let old_lines = split_lines(old);
    let new_lines = split_lines(new);
    let mut table = HashMap::new();
    let a = intern(&old_lines, &mut table);
    let b = intern(&new_lines, &mut table);
    diff_ids(&a, &b)
}

/// [`changed_lines`] on interned lines.
fn diff_ids(a: &[u32], b: &[u32]) -> LineDiff {
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let rest_a = a.get(prefix..).unwrap_or(&[]);
    let rest_b = b.get(prefix..).unwrap_or(&[]);
    let suffix = rest_a
        .iter()
        .rev()
        .zip(rest_b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let mid_a = rest_a.get(..rest_a.len() - suffix).unwrap_or(&[]);
    let mid_b = rest_b.get(..rest_b.len() - suffix).unwrap_or(&[]);
    let n_new = b.len();
    let mut changed = vec![false; n_new];
    let mut deletions: Vec<usize> = Vec::new();
    let mut exact = true;
    if mid_a.is_empty() && mid_b.is_empty() {
        // Identical line sequences.
    } else if mid_a.is_empty() {
        mark(&mut changed, prefix, prefix + mid_b.len());
    } else if mid_b.is_empty() {
        deletions.push(prefix);
    } else {
        match myers(mid_a, mid_b) {
            Some(script) => {
                for (j, kept) in script.kept.iter().enumerate() {
                    if !kept && let Some(slot) = changed.get_mut(prefix + j) {
                        *slot = true;
                    }
                }
                deletions.extend(script.deletions.iter().map(|q| prefix + q));
            }
            None => {
                exact = false;
                mark(&mut changed, prefix, prefix + mid_b.len());
            }
        }
    }
    let is_changed = |i: usize| changed.get(i) == Some(&true);
    let alone = |&pos: &usize| !is_changed(pos) && !pos.checked_sub(1).is_some_and(is_changed);
    let places = deletions.iter().copied().filter(alone);
    let only_deleted = places
        .map(|pos| u32::try_from(pos).unwrap_or(u32::MAX))
        .collect();
    // A deletion with no changed line beside it marks its neighbours: the new lines just before
    // and just after the place the old lines were taken from.
    for pos in deletions {
        let before = pos.checked_sub(1);
        let after = (pos < n_new).then_some(pos);
        let beside_change = before.is_some_and(|i| changed[i]) || after.is_some_and(|i| changed[i]);
        if !beside_change {
            for i in before.into_iter().chain(after) {
                changed[i] = true;
            }
        }
    }
    LineDiff {
        ranges: ranges_of(&changed),
        deletions: only_deleted,
        exact,
    }
}

/// Set `changed[from..to]`.
fn mark(changed: &mut [bool], from: usize, to: usize) {
    for slot in changed.iter_mut().take(to).skip(from) {
        *slot = true;
    }
}

/// Runs of `true` as 1-based inclusive ranges.
fn ranges_of(changed: &[bool]) -> Vec<LineRange> {
    let mut out: Vec<LineRange> = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &c) in changed.iter().chain(std::iter::once(&false)).enumerate() {
        match (c, start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                out.push(LineRange {
                    start: line_number(s),
                    end: line_number(i - 1),
                });
                start = None;
            }
            _ => {}
        }
    }
    out
}

/// The 1-based line number of a 0-based line index (saturating).
fn line_number(index: usize) -> u32 {
    u32::try_from(index.saturating_add(1)).unwrap_or(u32::MAX)
}

/// What an edit script says about the new lines.
struct Script {
    /// `kept[j]`: new line `j` is matched with an old line.
    kept: Vec<bool>,
    /// For each deleted old line, how many new lines precede the deletion point.
    deletions: Vec<usize>,
}

/// Myers' shortest edit script between `a` and `b`, or `None` when it needs more than
/// [`MAX_EDIT_DISTANCE`] edits or more than [`MAX_WORK`] work units.
fn myers(a: &[u32], b: &[u32]) -> Option<Script> {
    let n = isize::try_from(a.len()).ok()?;
    let m = isize::try_from(b.len()).ok()?;
    let max_d = usize::try_from(n + m).ok()?.min(MAX_EDIT_DISTANCE);
    // `v[k + offset]`: the furthest x reached on diagonal k = x - y.
    let offset = isize::try_from(max_d).ok()? + 1;
    let width = 2 * max_d + 3;
    let mut v = vec![0isize; width];
    // trace[d]: the window [-(d + 1), d + 1] of `v` before round d.
    let mut trace: Vec<Vec<isize>> = Vec::new();
    let mut work: u64 = 0;
    let at = |v: &[isize], k: isize| -> isize {
        usize::try_from(k + offset)
            .ok()
            .and_then(|i| v.get(i).copied())
            .unwrap_or(0)
    };
    let mut found = None;
    'rounds: for d in 0..=max_d {
        let di = isize::try_from(d).ok()?;
        let lo = usize::try_from(offset - di - 1).ok()?;
        let hi = usize::try_from(offset + di + 1).ok()?;
        trace.push(v.get(lo..=hi)?.to_vec());
        let mut k = -di;
        while k <= di {
            let down = k == -di || (k != di && at(&v, k - 1) < at(&v, k + 1));
            let mut x = if down {
                at(&v, k + 1)
            } else {
                at(&v, k - 1) + 1
            };
            let mut y = x - k;
            while x < n && y < m && a.get(x as usize) == b.get(y as usize) {
                x += 1;
                y += 1;
                work += 1;
            }
            work += 1;
            if work > MAX_WORK {
                return None;
            }
            let slot = usize::try_from(k + offset).ok()?;
            *v.get_mut(slot)? = x;
            if x >= n && y >= m {
                found = Some(d);
                break 'rounds;
            }
            k += 2;
        }
    }
    let rounds = found?;
    let mut kept = vec![false; b.len()];
    let mut deletions = Vec::new();
    let (mut x, mut y) = (n, m);
    for d in (0..=rounds).rev() {
        let di = isize::try_from(d).ok()?;
        let window = trace.get(d)?;
        let get = |k: isize| -> isize {
            usize::try_from(k + di + 1)
                .ok()
                .and_then(|i| window.get(i).copied())
                .unwrap_or(0)
        };
        let k = x - y;
        let prev_k = if k == -di || (k != di && get(k - 1) < get(k + 1)) {
            k + 1
        } else {
            k - 1
        };
        let prev_x = if d == 0 { 0 } else { get(prev_k) };
        let prev_y = if d == 0 { 0 } else { prev_x - prev_k };
        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            if let Some(slot) = kept.get_mut(usize::try_from(y).ok()?) {
                *slot = true;
            }
        }
        if d > 0 {
            if x != prev_x {
                // A step right: old line `prev_x` deleted before new line `prev_y`.
                deletions.push(usize::try_from(prev_y).ok()?);
            }
            x = prev_x;
            y = prev_y;
        }
    }
    deletions.sort_unstable();
    deletions.dedup();
    Some(Script { kept, deletions })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ranges(old: &str, new: &str) -> Vec<(u32, u32)> {
        let d = changed_lines(old.as_bytes(), new.as_bytes());
        assert!(d.exact);
        d.ranges.iter().map(|r| (r.start, r.end)).collect()
    }

    #[test]
    fn identical_texts_have_no_changed_lines() {
        assert_eq!(ranges("", ""), vec![]);
        assert_eq!(ranges("a\nb\n", "a\nb\n"), vec![]);
        assert_eq!(ranges("a\r\nb\r\n", "a\nb\n"), vec![], "CRLF equals LF");
        assert_eq!(
            ranges("a\nb", "a\nb\n"),
            vec![],
            "a missing final newline is no change"
        );
    }

    #[test]
    fn a_carriage_return_alone_ends_a_line_of_a_python_file() {
        let ended = |path: &str, text: &str| {
            let mut bytes = text.as_bytes().to_vec();
            end_python_lines(FileKind::from_path(path), &mut bytes);
            String::from_utf8(bytes).unwrap()
        };
        assert_eq!(ended("a.py", "a\rb\r\nc\r\r\nd\r"), "a\nb\r\nc\n\r\nd\n");
        for text in ["", "\r\n", "a\nb\r\n"] {
            assert_eq!(ended("a.py", text), text);
        }
        for path in ["a.js", "a.ts", "a.vue", "a.yaml", "notes.txt"] {
            assert_eq!(ended(path, "a\rb"), "a\rb", "{path}");
        }
    }

    #[test]
    fn added_and_modified_lines_are_named() {
        assert_eq!(ranges("", "a\nb\n"), vec![(1, 2)]);
        assert_eq!(ranges("a\nc\n", "a\nb\nc\n"), vec![(2, 2)]);
        assert_eq!(ranges("a\nb\nc\n", "a\nB\nc\n"), vec![(2, 2)]);
        assert_eq!(
            ranges("1\n2\n3\n4\n5\n6\n7\n", "1\nX\n3\n4\n5\nY\n7\n"),
            vec![(2, 2), (6, 6)],
            "two separate edits stay separate"
        );
        assert_eq!(ranges("a\n", "a\nb\nc\n"), vec![(2, 3)]);
        assert_eq!(ranges("b\n", "a\nb\n"), vec![(1, 1)]);
    }

    #[test]
    fn a_pure_deletion_is_known_by_the_line_before_it() {
        let places = |old: &str, new: &str| changed_lines(old.as_bytes(), new.as_bytes()).deletions;
        assert_eq!(places("a\nb\nc\n", "a\nc\n"), vec![1]);
        assert_eq!(places("a\nb\nc\nd\ne\n", "a\nc\ne\n"), vec![1, 2]);
        assert_eq!(places("a\nb\n", "b\n"), vec![0]);
        assert_eq!(places("a\nb\n", "a\n"), vec![1]);
        // A replaced line is a changed one, and an added one deletes nothing.
        assert_eq!(places("a\nb\nc\n", "a\nB\nc\n"), Vec::<u32>::new());
        assert_eq!(places("a\nc\n", "a\nb\nc\n"), Vec::<u32>::new());
    }

    #[test]
    fn a_pure_deletion_marks_the_lines_around_it() {
        assert_eq!(ranges("a\nb\nc\n", "a\nc\n"), vec![(1, 2)]);
        assert_eq!(ranges("a\nb\n", "a\n"), vec![(1, 1)], "deleted at the end");
        assert_eq!(
            ranges("a\nb\n", "b\n"),
            vec![(1, 1)],
            "deleted at the start"
        );
        assert_eq!(ranges("a\n", ""), vec![], "nothing is left to mark");
        assert_eq!(
            ranges("1\n2\n3\n4\n5\n", "1\n2\nX\n5\n"),
            vec![(3, 3)],
            "a replacement marks only the new line"
        );
    }

    #[test]
    fn moved_blocks_and_repeated_lines_are_handled() {
        let old = "x\na\nb\nc\nx\n";
        let new = "x\nc\na\nb\nx\n";
        let r = ranges(old, new);
        assert!(r.iter().any(|(s, e)| *s <= 2 && 2 <= *e), "{r:?}");
        let total: u32 = r.iter().map(|(s, e)| e - s + 1).sum();
        assert!(total <= 3, "{r:?}");
        assert_eq!(ranges("a\na\na\n", "a\na\na\na\n"), vec![(4, 4)]);
    }

    #[test]
    fn the_edit_script_is_minimal_on_small_inputs() {
        // Every pair of short sequences over a two-letter alphabet: the new lines marked as kept
        // form a common subsequence of maximal length.
        fn lcs(a: &[u32], b: &[u32]) -> usize {
            let mut t = vec![vec![0usize; b.len() + 1]; a.len() + 1];
            for i in (0..a.len()).rev() {
                for j in (0..b.len()).rev() {
                    t[i][j] = if a[i] == b[j] {
                        t[i + 1][j + 1] + 1
                    } else {
                        t[i + 1][j].max(t[i][j + 1])
                    };
                }
            }
            t[0][0]
        }
        let seqs: Vec<Vec<u32>> = (0..64u32)
            .flat_map(|bits| {
                (0..=6usize).map(move |len| (0..len).map(|i| (bits >> i) & 1).collect())
            })
            .collect();
        for a in seqs.iter().step_by(7) {
            for b in seqs.iter().step_by(5) {
                let script = myers(a, b).unwrap();
                let kept: Vec<u32> = b
                    .iter()
                    .zip(&script.kept)
                    .filter(|(_, k)| **k)
                    .map(|(x, _)| *x)
                    .collect();
                assert_eq!(kept.len(), lcs(a, b), "{a:?} -> {b:?}");
                // The kept lines are a subsequence of `a`.
                let mut it = a.iter();
                assert!(kept.iter().all(|x| it.any(|y| y == x)), "{a:?} -> {b:?}");
            }
        }
    }

    #[test]
    fn large_rewrites_fall_back_to_the_whole_middle() {
        let old: String = (0..3000).map(|i| format!("old {i}\n")).collect();
        let mut new = String::from("same first\n");
        new.push_str(&(0..3000).map(|i| format!("new {i}\n")).collect::<String>());
        let mut old_full = String::from("same first\n");
        old_full.push_str(&old);
        let d = changed_lines(old_full.as_bytes(), new.as_bytes());
        assert!(!d.exact);
        assert_eq!(
            d.ranges,
            vec![LineRange {
                start: 2,
                end: 3001
            }]
        );
    }

    #[test]
    fn hostile_bytes_do_not_break_the_diff() {
        let old = b"\0\xff\r\r\n\n\n";
        let new = b"\xfe\n\r\n";
        let d = changed_lines(old, new);
        assert!(d.exact);
        assert!(d.ranges.iter().all(|r| r.start >= 1 && r.end <= 2));
        let lone_cr = changed_lines(b"a\rb\n", b"a\rc\n");
        assert_eq!(lone_cr.ranges, vec![LineRange { start: 1, end: 1 }]);
    }
}
