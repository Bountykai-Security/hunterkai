//! Cheap checks that run before a grammar sees a file.
//!
//! Some inputs make a grammar's C code abort the whole process instead of returning an error
//! tree. The engine parses in supervised worker processes, so such a file costs a worker restart
//! and is named in the ledger as crashed. For the triggers known in advance, a pre-screen is
//! cheaper and more precise: it refuses the file before the grammar runs, and the engine writes a
//! partially analysed row (`depth-limit`) instead.
//!
//! # Python indentation
//!
//! The Python grammar's external scanner keeps a stack of indentation widths and serialises it,
//! together with its string delimiters, into a fixed buffer of 1,024 bytes after every token.
//! Each stacked width takes two bytes, and the C runtime asserts that the serialised state fits.
//! A file indented about 510 levels deep can overflow it and abort the process.
//!
//! The widths on the stack strictly increase from 0, so the stack never holds more widths than
//! the widest indentation of the file. [`python_indentation_columns`] measures that width the way
//! the scanner counts it: a space is one column, a tab eight, a carriage return or form feed
//! starts again at 0, and a backslash line continuation keeps counting on the next line. Below
//! [`MAX_PYTHON_INDENT_COLUMNS`] columns the serialised state stays under 900 bytes whatever the
//! string delimiters hold (at most 255 bytes), so the assertion cannot fire. The bound is sound:
//! it also counts lines inside string literals and comments, which can only refuse more files,
//! never fewer. Real code stays far below it.

use hunterkai_core::{FileKind, Lang};

/// Indentation width, in the Python scanner's columns, from which a Python file is refused.
///
/// The scanner's serialised state is `2 + delimiters + 2 * widths` bytes, with at most 255
/// delimiter bytes and at most one stacked width per column of indentation. At 319 columns that
/// is at most 895 bytes, well inside the 1,024-byte buffer.
pub const MAX_PYTHON_INDENT_COLUMNS: u32 = 320;

/// Why a file was refused before parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The check that refused the file, for example `python-indentation`.
    pub check: &'static str,
    /// Engine-written explanation (no repository text).
    pub detail: String,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.check, self.detail)
    }
}

/// Run every pre-screen that applies to a file of this kind.
///
/// `Ok(())` means the grammar may parse the file; `Err` names the check that refused it. The
/// checks read the bytes once, in linear time, and allocate nothing.
pub fn prescreen(kind: FileKind, source: &[u8]) -> Result<(), Refusal> {
    if kind == FileKind::Source(Lang::Python) {
        let columns = python_indentation_columns(source);
        if columns >= MAX_PYTHON_INDENT_COLUMNS {
            return Err(Refusal {
                check: "python-indentation",
                detail: format!(
                    "indentation of {columns} columns reaches the limit of \
                     {MAX_PYTHON_INDENT_COLUMNS}; the grammar was not run on this file"
                ),
            });
        }
    }
    Ok(())
}

/// The widest indentation of any line, counted as the Python grammar's scanner counts it (see
/// the module docs). Saturates at `u32::MAX`.
pub fn python_indentation_columns(source: &[u8]) -> u32 {
    let mut widest = 0u32;
    let mut width = 0u32;
    // True while the current line is still in its leading whitespace.
    let mut leading = true;
    let mut i = 0usize;
    while i < source.len() {
        let b = source[i];
        if b == b'\n' {
            width = 0;
            leading = true;
            i += 1;
            continue;
        }
        if !leading {
            i += 1;
            continue;
        }
        match b {
            b' ' => width = width.saturating_add(1),
            b'\t' => width = width.saturating_add(8),
            b'\r' | 0x0c => width = 0,
            b'\\' => {
                // A backslash continuation: the scanner skips `\`, an optional `\r` and the line
                // break, and goes on counting on the next line.
                let mut j = i + 1;
                if source.get(j) == Some(&b'\r') {
                    j += 1;
                }
                if source.get(j) == Some(&b'\n') {
                    i = j + 1;
                    continue;
                }
                widest = widest.max(width);
                leading = false;
            }
            _ => {
                // The first other character ends the indentation (a comment's `#` included: the
                // width before it is counted, which can only over-estimate).
                widest = widest.max(width);
                leading = false;
            }
        }
        i += 1;
    }
    widest
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(levels: usize, unit: &str) -> String {
        let mut s = String::new();
        for depth in 0..levels {
            s.push_str(&unit.repeat(depth));
            s.push_str("if x:\n");
        }
        s.push_str(&unit.repeat(levels));
        s.push_str("y = \"text\"\n");
        s
    }

    #[test]
    fn ordinary_code_passes() {
        let src = b"def f(x):\n    if x:\n        return 'a'\n    return 'b'\n";
        assert_eq!(python_indentation_columns(src), 8);
        assert!(prescreen(FileKind::Source(Lang::Python), src).is_ok());
    }

    #[test]
    fn deep_indentation_is_refused() {
        let src = nested(400, " ");
        assert_eq!(python_indentation_columns(src.as_bytes()), 400);
        let refusal = prescreen(FileKind::Source(Lang::Python), src.as_bytes()).unwrap_err();
        assert_eq!(refusal.check, "python-indentation");
        assert!(refusal.detail.contains("400 columns"));
        // Just below the limit is fine.
        let src = nested(319, " ");
        assert!(prescreen(FileKind::Source(Lang::Python), src.as_bytes()).is_ok());
    }

    #[test]
    fn tabs_count_eight_columns() {
        let src = nested(40, "\t");
        assert_eq!(python_indentation_columns(src.as_bytes()), 320);
        assert!(prescreen(FileKind::Source(Lang::Python), src.as_bytes()).is_err());
    }

    #[test]
    fn carriage_return_and_form_feed_reset_the_count() {
        assert_eq!(python_indentation_columns(b"        \rx\n"), 0);
        assert_eq!(python_indentation_columns(b"    \x0c  x\n"), 2);
        // CRLF line endings: the CR ends the line's code, the LF starts a new line.
        assert_eq!(python_indentation_columns(b"if a:\r\n    b\r\n"), 4);
    }

    #[test]
    fn backslash_continuations_keep_counting() {
        // The scanner adds the widths on both sides of a backslash continuation.
        let mut src = String::new();
        for _ in 0..100 {
            src.push_str("    \\\n");
        }
        src.push_str("x\n");
        assert_eq!(python_indentation_columns(src.as_bytes()), 400);
        let crlf = "  \\\r\n  x\n";
        assert_eq!(python_indentation_columns(crlf.as_bytes()), 4);
        // A backslash that is not a continuation ends the indentation.
        assert_eq!(python_indentation_columns(b"   \\x\n"), 3);
    }

    #[test]
    fn blank_lines_and_code_after_the_indent_do_not_count() {
        assert_eq!(python_indentation_columns(&[b' '; 5000]), 0);
        let src = format!("x = 1{}\n", " ".repeat(5000));
        assert_eq!(python_indentation_columns(src.as_bytes()), 0);
    }

    #[test]
    fn huge_widths_saturate() {
        let mut src = vec![b'\t'; 1 << 20];
        src.push(b'x');
        assert_eq!(python_indentation_columns(&src), 8 << 20);
    }

    #[test]
    fn other_kinds_are_not_screened() {
        let src = nested(600, " ");
        assert!(prescreen(FileKind::Source(Lang::JavaScript), src.as_bytes()).is_ok());
        assert!(prescreen(FileKind::Config, src.as_bytes()).is_ok());
    }
}
