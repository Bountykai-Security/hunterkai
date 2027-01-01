//! Source-text helpers: the normal form of names, and capping and whitespace normalisation of
//! expression text.

use unicode_normalization::UnicodeNormalization;

/// Maximum length in bytes of call, decorator and annotation texts stored in the IR.
pub(crate) const TEXT_CAP: usize = 200;

/// Raw source bytes read for a text that is going to be capped. Normalisation never needs more
/// than this, so a huge expression does not cost a huge allocation.
const RAW_WINDOW: usize = 4096;

/// The name that Python takes the written `name` for, when it is another one. Python compares names
/// in a normal form (NFKC), so `\u{ff53}ize`, with a wide letter, is `size`.
pub(crate) fn normal_name(name: &str) -> Option<String> {
    if name.is_ascii() {
        return None;
    }
    let normal: String = name.nfkc().collect();
    (normal != name).then_some(normal)
}

/// `s` cut to at most `max` bytes, on a character boundary.
pub(crate) fn cap(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// The source text of `[start, end)`, lossily decoded, reading at most `window` bytes.
pub(crate) fn slice_lossy(src: &[u8], start: usize, end: usize, window: usize) -> String {
    let start = start.min(src.len());
    let end = end.min(src.len()).max(start);
    let end = end.min(start.saturating_add(window));
    String::from_utf8_lossy(&src[start..end]).into_owned()
}

/// Whitespace-normalised, capped source text of an expression.
///
/// Runs of whitespace, line continuations and comments outside string literals collapse to one
/// space; spaces around `.` and just inside brackets are dropped (`foo . bar` becomes
/// `foo.bar`). String literals are copied as written. The result is at most `max` bytes.
pub(crate) fn normalize_expr(src: &[u8], start: usize, end: usize, max: usize) -> String {
    let raw = slice_lossy(src, start, end, RAW_WINDOW);
    let mut out = String::with_capacity(raw.len().min(max + 8));
    let mut chars = raw.chars().peekable();
    let mut pending_space = false;
    // Inside a string literal: the quote character and whether it is triple-quoted.
    let mut quote: Option<(char, bool)> = None;
    while let Some(c) = chars.next() {
        if out.len() > max {
            break;
        }
        if let Some((q, triple)) = quote {
            out.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
                continue;
            }
            if c == q {
                if !triple {
                    quote = None;
                } else if chars.peek() == Some(&q) {
                    out.push(q);
                    chars.next();
                    if chars.peek() == Some(&q) {
                        out.push(q);
                        chars.next();
                        quote = None;
                    }
                }
            } else if c == '\n' && !triple {
                // An unterminated single-quoted string: stop treating the rest as a literal.
                quote = None;
            }
            continue;
        }
        match c {
            ' ' | '\t' | '\r' | '\n' | '\x0c' => pending_space = true,
            '\\' => {
                // A line continuation; any other backslash is kept.
                let mut look = chars.clone();
                if look.peek() == Some(&'\r') {
                    look.next();
                }
                if look.peek() == Some(&'\n') {
                    look.next();
                    chars = look;
                    pending_space = true;
                } else {
                    push_code(&mut out, '\\', &mut pending_space);
                }
            }
            '#' => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        break;
                    }
                }
                pending_space = true;
            }
            '"' | '\'' => {
                push_code(&mut out, c, &mut pending_space);
                let triple = {
                    let mut look = chars.clone();
                    look.next() == Some(c) && look.next() == Some(c)
                };
                if triple {
                    out.push(c);
                    out.push(c);
                    chars.next();
                    chars.next();
                }
                quote = Some((c, triple));
            }
            _ => push_code(&mut out, c, &mut pending_space),
        }
    }
    cap(out.trim_end(), max)
}

fn push_code(out: &mut String, c: char, pending_space: &mut bool) {
    if *pending_space {
        let prev = out.chars().next_back();
        let glue_prev = matches!(prev, None | Some('.' | '(' | '[' | '{'));
        let glue_next = matches!(c, '.' | ')' | ']' | '}' | ',');
        if !glue_prev && !glue_next {
            out.push(' ');
        }
        *pending_space = false;
    }
    out.push(c);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn norm(s: &str) -> String {
        normalize_expr(s.as_bytes(), 0, s.len(), TEXT_CAP)
    }

    #[test]
    fn caps_on_char_boundaries() {
        assert_eq!(cap("abcdef", 3), "abc");
        assert_eq!(cap("ab\u{e9}cd", 3), "ab");
        assert_eq!(cap("short", 100), "short");
    }

    #[test]
    fn names_have_the_normal_form_python_compares() {
        for name in [
            "size",
            "_x9",
            "gr\u{f6}\u{df}e",
            "\u{3bb}",
            "\u{438}\u{43c}\u{44f}_2",
            "\u{540d}\u{524d}",
            "\u{d55c}\u{ae00}",
            "\u{646}\u{627}\u{645}",
            "\u{928}\u{93e}\u{92e}",
        ] {
            assert_eq!(normal_name(name), None, "{name}");
        }
        for (written, name) in [
            // A wide letter, a mathematical one, a ligature, a raised letter, the micro sign and a
            // long s.
            ("\u{ff53}ize", "size"),
            ("\u{1d4c8}ize", "size"),
            ("\u{fb01}le", "file"),
            ("ev\u{aa}l", "eval"),
            ("\u{b5}", "\u{3bc}"),
            ("\u{17f}ize", "size"),
            // A letter with a mark of its own, and a syllable in two parts.
            ("gro\u{308}\u{df}e", "gr\u{f6}\u{df}e"),
            ("\u{304b}\u{3099}", "\u{304c}"),
            ("\u{ac00}\u{11a8}", "\u{ac01}"),
        ] {
            assert_eq!(normal_name(written).as_deref(), Some(name), "{written}");
        }
    }

    #[test]
    fn normalises_whitespace_and_comments() {
        assert_eq!(norm("foo . bar"), "foo.bar");
        assert_eq!(norm("foo.bar \\\n    .baz"), "foo.bar.baz");
        assert_eq!(norm("( a  # note\n , b )"), "(a, b)");
        assert_eq!(norm("app.route(\"/x  #y\")"), "app.route(\"/x  #y\")");
        assert_eq!(norm("f('''a\nb''')"), "f('''a\nb''')");
        assert_eq!(norm("x\t+\n\ny"), "x + y");
    }

    #[test]
    fn caps_long_text() {
        let long = "a".repeat(10_000);
        assert_eq!(norm(&long).len(), TEXT_CAP);
        let multi = "\u{e9}".repeat(1000);
        let n = norm(&multi);
        assert!(n.len() <= TEXT_CAP && n.is_char_boundary(n.len()));
    }

    #[test]
    fn slices_out_of_range_safely() {
        assert_eq!(slice_lossy(b"abc", 2, 100, 10), "c");
        assert_eq!(slice_lossy(b"abc", 5, 1, 10), "");
        assert_eq!(slice_lossy(b"\xff\xfeok", 0, 4, 10), "\u{fffd}\u{fffd}ok");
    }
}
