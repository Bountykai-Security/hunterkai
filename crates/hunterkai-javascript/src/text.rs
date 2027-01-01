//! Text helpers: literal decoding, whitespace normalisation and length caps.
//!
//! Everything here is total: any input string gives an output, invalid escapes are kept as
//! written, and lone surrogates become U+FFFD.

use hunterkai_ir::StrParts;

/// Longest constant string kept, in bytes. Longer literals are truncated at a character
/// boundary; string-building analysis only needs the start of a literal.
pub(crate) const MAX_LITERAL_BYTES: usize = 64 * 1024;

/// Cap for callee, decorator and annotation texts, in bytes (the IR contract says 200).
pub(crate) const TEXT_CAP: usize = 200;

/// Cap for parameter names written as destructuring patterns.
pub(crate) const PATTERN_NAME_CAP: usize = 64;

/// Truncate `s` to at most `max` bytes, on a character boundary.
pub(crate) fn cap(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// Collapse whitespace runs to one space, drop whitespace next to a `.` (so a method chain
/// split over lines reads `db.collection.find`), trim, and cap at `max` bytes.
pub(crate) fn normalize_ws(raw: &str, max: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max + 4));
    let mut pending_space = false;
    for c in raw.chars() {
        if c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space && c != '.' && !out.ends_with('.') {
            out.push(' ');
        }
        pending_space = false;
        out.push(c);
        if out.len() >= max {
            break;
        }
    }
    cap(out, max)
}

/// Decode the escape sequences of a JavaScript string or template literal body (without its
/// quotes), the way the language does for cooked strings.
pub(crate) fn decode_escapes(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut high: Option<u32> = None;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            flush_high(&mut out, &mut high);
            out.push(c);
            continue;
        }
        let Some(e) = chars.next() else {
            break;
        };
        let code = match e {
            'n' => Some(0x0A),
            'r' => Some(0x0D),
            't' => Some(0x09),
            'b' => Some(0x08),
            'f' => Some(0x0C),
            'v' => Some(0x0B),
            'x' => {
                let mut v = 0u32;
                let mut n = 0;
                while n < 2 {
                    match chars.peek().and_then(|c| c.to_digit(16)) {
                        Some(d) => {
                            v = v * 16 + d;
                            chars.next();
                            n += 1;
                        }
                        None => break,
                    }
                }
                if n == 2 {
                    Some(v)
                } else {
                    flush_high(&mut out, &mut high);
                    out.push('x');
                    None
                }
            }
            'u' => {
                if chars.peek() == Some(&'{') {
                    chars.next();
                    // Out-of-range values saturate and decode to U+FFFD.
                    let mut v = 0u32;
                    let mut ok = false;
                    let mut digits = 0;
                    while let Some(&c) = chars.peek() {
                        if c == '}' {
                            chars.next();
                            ok = digits > 0;
                            break;
                        }
                        match c.to_digit(16) {
                            Some(d) => {
                                v = v.saturating_mul(16).saturating_add(d);
                                digits += 1;
                                chars.next();
                            }
                            None => break,
                        }
                    }
                    if ok { Some(v) } else { Some(0xFFFD) }
                } else {
                    let mut v = 0u32;
                    let mut n = 0;
                    while n < 4 {
                        match chars.peek().and_then(|c| c.to_digit(16)) {
                            Some(d) => {
                                v = v * 16 + d;
                                chars.next();
                                n += 1;
                            }
                            None => break,
                        }
                    }
                    if n == 4 { Some(v) } else { Some(0xFFFD) }
                }
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                None
            }
            '\n' | '\u{2028}' | '\u{2029}' => None,
            '0'..='7' => {
                // `\0` alone is NUL; otherwise a legacy octal escape of up to three digits.
                let mut v = e.to_digit(8).unwrap_or(0);
                let max_more = if e <= '3' { 2 } else { 1 };
                let mut n = 0;
                while n < max_more {
                    match chars.peek().and_then(|c| c.to_digit(8)) {
                        Some(d) => {
                            v = v * 8 + d;
                            chars.next();
                            n += 1;
                        }
                        None => break,
                    }
                }
                Some(v)
            }
            other => Some(other as u32),
        };
        if let Some(code) = code {
            push_code_point(&mut out, &mut high, code);
        }
    }
    flush_high(&mut out, &mut high);
    out
}

fn flush_high(out: &mut String, high: &mut Option<u32>) {
    if high.take().is_some() {
        out.push('\u{FFFD}');
    }
}

fn push_code_point(out: &mut String, high: &mut Option<u32>, code: u32) {
    if (0xD800..0xDC00).contains(&code) {
        flush_high(out, high);
        *high = Some(code);
        return;
    }
    if (0xDC00..0xE000).contains(&code) {
        match high.take() {
            Some(h) => {
                let c = 0x10000 + ((h - 0xD800) << 10) + (code - 0xDC00);
                out.push(char::from_u32(c).unwrap_or('\u{FFFD}'));
            }
            None => out.push('\u{FFFD}'),
        }
        return;
    }
    flush_high(out, high);
    out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
}

/// Decode the HTML character references JSX allows in text and attribute strings. Unknown
/// named references are kept as written.
pub(crate) fn decode_entities(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        // Every reference that is decoded ends within this many bytes, so the text is read once
        // however many `&` it has.
        let decoded = tail
            .bytes()
            .take(13)
            .position(|b| b == b';')
            .and_then(|end| entity(&tail[1..end]).map(|c| (c, end)));
        match decoded {
            Some((c, end)) => {
                out.push(c);
                rest = &tail[end + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn entity(name: &str) -> Option<char> {
    if let Some(num) = name.strip_prefix('#') {
        let code = match num.strip_prefix(['x', 'X']) {
            Some(hex) => u32::from_str_radix(hex, 16).ok()?,
            None => num.parse::<u32>().ok()?,
        };
        return Some(char::from_u32(code).unwrap_or('\u{FFFD}'));
    }
    Some(match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => '\u{A0}',
        _ => return None,
    })
}

/// The text a JSX text child contributes, by JSX's whitespace rule: leading whitespace is
/// trimmed on every line but the first, trailing whitespace on every line but the last, empty
/// lines are dropped and the rest joined with one space. Whitespace with a line break
/// contributes nothing; whitespace on one line (`{a} {b}`) is kept.
pub(crate) fn jsx_text(raw: &str) -> Option<String> {
    let lines: Vec<&str> = raw.split('\n').collect();
    let last = lines.len().saturating_sub(1);
    let mut parts: Vec<&str> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let mut l = line.trim_end_matches('\r');
        if i > 0 {
            l = l.trim_start();
        }
        if i < last {
            l = l.trim_end();
        }
        if !l.is_empty() {
            parts.push(l);
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(decode_entities(&parts.join(" ")))
}

/// Append literal text to string-building parts, merging with a preceding literal. The merged
/// literal is capped at [`MAX_LITERAL_BYTES`]; true when text was left out.
pub(crate) fn push_lit(parts: &mut StrParts, text: &str) -> bool {
    parts.lit_up_to(text, MAX_LITERAL_BYTES)
}

/// True when `name` is written like a dotted path of plain identifiers (`router.get`), short
/// enough to name an anonymous callback after.
pub(crate) fn is_simple_path(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '$' || c == '.' || c == '#')
}

/// Remove the `node:` scheme Node.js accepts on built-in module names.
pub(crate) fn module_specifier(raw: &str) -> String {
    raw.strip_prefix("node:").unwrap_or(raw).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes() {
        assert_eq!(decode_escapes(r"a\nb\tc"), "a\nb\tc");
        assert_eq!(decode_escapes(r"\x41B\u{43}"), "ABC");
        assert_eq!(decode_escapes(r"\uD83D\uDE00"), "\u{1F600}");
        assert_eq!(decode_escapes(r"\uD83D"), "\u{FFFD}");
        assert_eq!(decode_escapes(r"\uDE00x"), "\u{FFFD}x");
        assert_eq!(decode_escapes(r#"\'\"\\"#), "'\"\\");
        assert_eq!(decode_escapes("a\\\nb"), "ab");
        assert_eq!(decode_escapes(r"\0"), "\0");
        assert_eq!(decode_escapes(r"\101"), "A");
        assert_eq!(decode_escapes(r"\xZ"), "xZ");
        assert_eq!(decode_escapes(r"\u{110000}"), "\u{FFFD}");
        assert_eq!(decode_escapes(r"\u{FFFFFFFFFFFF}"), "\u{FFFD}");
        assert_eq!(decode_escapes(r"\u12"), "\u{FFFD}");
        assert_eq!(decode_escapes("end\\"), "end");
        assert_eq!(decode_escapes(r"\q"), "q");
    }

    #[test]
    fn whitespace_and_caps() {
        assert_eq!(
            normalize_ws("db\n   .collection('x')\n   .find", 200),
            "db.collection('x').find"
        );
        assert_eq!(normalize_ws("  a   b  ", 200), "a b");
        assert_eq!(normalize_ws("abcdef", 3), "abc");
        assert_eq!(cap("héllo".to_string(), 2), "h");
        assert_eq!(cap("ab".to_string(), 10), "ab");
    }

    #[test]
    fn many_ampersands_are_read_once() {
        let text = "&".repeat(2_000_000);
        let started = std::time::Instant::now();
        assert!(decode_entities(&text) == text);
        // Generous: an unoptimised build on a busy machine; looking for a `;` in all the text
        // after each of them takes minutes.
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
        // The longest reference that is decoded, and one that is longer.
        assert_eq!(
            decode_entities("&amp &;&#0000000038;&#00000000038;"),
            "&amp &;&&#00000000038;"
        );
    }

    #[test]
    fn entities_and_jsx_text() {
        assert_eq!(
            decode_entities("a &amp; b &lt;&#65;&#x42;&bogus; &"),
            "a & b <AB&bogus; &"
        );
        assert_eq!(
            jsx_text("\n   hello\n   world  \n"),
            Some("hello world".into())
        );
        assert_eq!(jsx_text("  \n  "), None);
        assert_eq!(jsx_text("t "), Some("t ".into()));
        assert_eq!(jsx_text(" "), Some(" ".into()));
        assert_eq!(jsx_text("\r\n  a \r\n"), Some("a".into()));
    }

    #[test]
    fn literal_parts_merge() {
        let mut parts = StrParts::default();
        push_lit(&mut parts, "a");
        push_lit(&mut parts, "");
        push_lit(&mut parts, "b");
        assert_eq!(parts.text(), Some("ab"));
    }

    #[test]
    fn simple_paths() {
        assert!(is_simple_path("router.get"));
        assert!(is_simple_path("app"));
        assert!(!is_simple_path("db.collection('x').find"));
        assert!(!is_simple_path(""));
        assert!(!is_simple_path("a..b"));
        assert_eq!(module_specifier("node:fs"), "fs");
        assert_eq!(module_specifier("./node:x"), "./node:x");
    }
}
