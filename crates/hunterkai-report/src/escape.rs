//! The one escaping layer every renderer uses.
//!
//! Repository text (paths, symbols, snippets, the prefix of a masked secret, crash details) is
//! hostile data. It may carry terminal escape sequences, bidirectional controls that reorder what
//! a reviewer sees, zero-width characters, Markdown that pings people or opens links, and
//! megabytes of text. Every renderer passes such text through this module, in the form its
//! format needs:
//!
//! * [`sanitize`] is the base: it replaces every unsafe character ([`is_unsafe_char`]) with a
//!   visible escape such as `\x1b` or `\u{202e}`, and caps the length with a marker that says
//!   how much was cut. Escaping is visible rather than silent so that a reviewer can see that a
//!   name carries a hidden character.
//! * Terminal: [`term_inline`] for one-line values, [`term_block`] for snippets.
//! * Markdown: [`md_code_span`] for repository values inside prose, [`md_fence`] for snippets
//!   (the fence is longer than the longest backtick run of the content), [`md_text`] for prose
//!   (Markdown syntax escaped; mentions, links and issue references neutralised) and
//!   [`md_table_cell`] for table cells (pipes escaped).
//! * SARIF and JSON: serde already escapes JSON syntax; [`machine_text`] still replaces unsafe
//!   characters and caps lengths, [`sarif_message`] also takes links apart, and [`sarif_uri`]
//!   percent-encodes paths.
//! * A finished text or Markdown report passes through [`without_runner_commands`], so that no line
//!   of it is a command for the runner of a CI job that prints it.
//!
//! Repository text never reaches prose without one of these functions.

use std::fmt::Write as _;

use crate::numbers::Count;

/// Length limits for one output format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Characters of a displayed path.
    pub path_chars: usize,
    /// Characters of a one-line value (symbol, note, detail).
    pub inline_chars: usize,
    /// Characters of a snippet.
    pub snippet_chars: usize,
    /// Lines of a snippet.
    pub snippet_lines: usize,
    /// Characters of an engine-written message.
    pub message_chars: usize,
}

/// Limits for terminal output.
pub const TERMINAL: Limits = Limits {
    path_chars: 240,
    inline_chars: 160,
    snippet_chars: 480,
    snippet_lines: 4,
    message_chars: 600,
};

/// Limits for Markdown (pull-request comments).
pub const MARKDOWN: Limits = Limits {
    path_chars: 240,
    inline_chars: 200,
    snippet_chars: 1_200,
    snippet_lines: 12,
    message_chars: 1_000,
};

/// Limits for SARIF and JSON.
pub const MACHINE: Limits = Limits {
    path_chars: 1_024,
    inline_chars: 1_024,
    snippet_chars: 4_000,
    snippet_lines: 200,
    message_chars: 4_000,
};

/// Backstop for any string in a machine-readable report.
pub const MACHINE_STRING_MAX: usize = 8_192;

/// True for a character that must never reach any output raw:
///
/// * C0 and C1 control characters and DEL (this includes ESC, which starts ANSI sequences);
/// * bidirectional controls: U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069;
/// * zero-width and other invisible characters: U+00AD, U+034F, U+115F, U+1160, U+17B4, U+17B5,
///   U+180B–U+180F, U+200B–U+200D, U+2060–U+2065, U+206A–U+206F, U+3164, U+FEFF, U+FFA0, the
///   variation selectors and the tag characters;
/// * the line and paragraph separators U+2028 and U+2029, and other format characters.
pub fn is_unsafe_char(c: char) -> bool {
    if c.is_control() {
        return true;
    }
    matches!(
        c as u32,
        0x00AD
            | 0x034F
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x115F
            | 0x1160
            | 0x17B4
            | 0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1345F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0000..=0xE0FFF
    )
}

/// How [`sanitize`] treats line breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Breaks {
    /// Line breaks and tabs become visible escapes (`\n`, `\t`): one-line values.
    Escape,
    /// Line breaks and tabs become one space: prose.
    Space,
    /// Line breaks (LF or CRLF) and tabs stay: snippets. A lone CR is escaped.
    Keep,
}

/// Write the visible escape of `c` into `buf` (cleared first).
fn escape_into(buf: &mut String, c: char) {
    buf.clear();
    match c {
        '\n' => buf.push_str("\\n"),
        '\r' => buf.push_str("\\r"),
        '\t' => buf.push_str("\\t"),
        c if (c as u32) < 0x80 => {
            let _ = write!(buf, "\\x{:02x}", c as u32);
        }
        c => {
            let _ = write!(buf, "\\u{{{:x}}}", c as u32);
        }
    }
}

/// Replace unsafe characters with visible escapes and cap the result at `max_chars` characters
/// and `max_lines` lines (lines only matter with [`Breaks::Keep`]). When text is cut, a marker
/// such as `… [9 more characters]` is appended. The output never contains an unsafe character
/// other than the line breaks and tabs that `Breaks::Keep` keeps.
pub fn sanitize(s: &str, breaks: Breaks, max_chars: usize, max_lines: usize) -> String {
    enum Cut {
        Chars,
        Lines,
    }
    let mut out = String::with_capacity(s.len().min(max_chars.saturating_add(64)).min(1 << 16));
    let mut used = 0usize;
    let mut lines = 1usize;
    let mut buf = String::new();
    let mut cut: Option<(usize, Cut)> = None;
    let mut it = s.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        let is_break = c == '\n' || (c == '\r' && matches!(it.peek(), Some((_, '\n'))));
        match breaks {
            Breaks::Keep if is_break => {
                if lines >= max_lines.max(1) {
                    cut = Some((i, Cut::Lines));
                    break;
                }
                if used >= max_chars {
                    cut = Some((i, Cut::Chars));
                    break;
                }
                if c == '\r' {
                    it.next();
                }
                out.push('\n');
                used += 1;
                lines += 1;
                continue;
            }
            Breaks::Keep if c == '\t' => {
                if used >= max_chars {
                    cut = Some((i, Cut::Chars));
                    break;
                }
                out.push('\t');
                used += 1;
                continue;
            }
            Breaks::Space if is_break || c == '\t' || c == '\r' => {
                if used >= max_chars {
                    cut = Some((i, Cut::Chars));
                    break;
                }
                if c == '\r' && is_break {
                    it.next();
                }
                out.push(' ');
                used += 1;
                continue;
            }
            _ => {}
        }
        if is_unsafe_char(c) {
            escape_into(&mut buf, c);
            if used + buf.len() > max_chars {
                cut = Some((i, Cut::Chars));
                break;
            }
            out.push_str(&buf);
            used += buf.len();
        } else {
            if used >= max_chars {
                cut = Some((i, Cut::Chars));
                break;
            }
            out.push(c);
            used += 1;
        }
    }
    if let Some((at, kind)) = cut {
        let rest = s.get(at..).unwrap_or("");
        match kind {
            Cut::Lines => {
                let more = Count::of_len(rest.matches('\n').count());
                let _ = write!(out, "\n… [{more} more {}]", more.plural("line", "lines"));
            }
            Cut::Chars => {
                let more = Count::of_len(rest.chars().count());
                let _ = write!(
                    out,
                    "… [{more} more {}]",
                    more.plural("character", "characters")
                );
            }
        }
    }
    out
}

/// A one-line terminal value: every control, bidi or invisible character (newlines and tabs
/// included) becomes a visible escape.
pub fn term_inline(s: &str, max_chars: usize) -> String {
    sanitize(s, Breaks::Escape, max_chars, 1)
}

/// A multi-line terminal block (a snippet): line breaks stay, everything else is escaped.
pub fn term_block(s: &str, max_chars: usize, max_lines: usize) -> String {
    sanitize(s, Breaks::Keep, max_chars, max_lines)
}

/// Text for SARIF and JSON strings: line breaks and tabs stay (serde escapes them), every other
/// unsafe character becomes a visible escape.
pub fn machine_text(s: &str, max_chars: usize) -> String {
    sanitize(s, Breaks::Keep, max_chars, usize::MAX)
}

/// The text of a SARIF message: like [`machine_text`], and nothing in it links anywhere.
///
/// SARIF reads `[text](target)` in a message as a link, and a folder of the scanned project can
/// have such a name. A backslash between the brackets takes it apart, also for a viewer that
/// shows backslashes as they are. A path such as `app/[slug]/route.ts` stays as it is, and so
/// does `[]()`, which has no target: API paths write the call of an element so.
pub fn sarif_message(s: &str, max_chars: usize) -> String {
    let text = machine_text(s, max_chars);
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some((before, target)) = rest.split_once("](") {
        let nowhere = target.starts_with(')');
        out.push_str(before);
        out.push_str(if nowhere { "](" } else { "]\\(" });
        rest = target;
    }
    out.push_str(rest);
    out
}

/// True when [`machine_text`] would change `s`.
pub fn machine_needs_change(s: &str, max_chars: usize) -> bool {
    if s.len() > max_chars && s.chars().count() > max_chars {
        return true;
    }
    s.chars()
        .any(|c| c != '\n' && c != '\t' && is_unsafe_char(c))
}

/// A finished text or Markdown report without commands for the runner of a CI job.
///
/// A CI runner reads commands from whatever a step prints, whoever wrote the text: a file name or a
/// quoted source line of a pull request could mask words of the log, fold it, add an annotation or
/// set an output of the step. Two forms are read: `::name ...::text` at the start of a line, white
/// space before it left out, and `##[name ...]text` or `##area[name ...]text` anywhere in one. The
/// first character of either becomes a visible escape, whatever the name is: the names a runner
/// knows are not fixed.
///
/// This works on whole lines, because only a line shows where a value ends up. It is for reports
/// people read; SARIF and JSON keep the value as it is.
pub fn without_runner_commands(text: String) -> String {
    if !text.contains("::") && !text.contains("##") {
        return text;
    }
    let mut out = String::with_capacity(text.len() + 16);
    let mut line_start = true;
    for (i, c) in text.char_indices() {
        let rest = text.get(i..).unwrap_or("");
        if (line_start && rest.starts_with("::")) || opens_runner_command(rest) {
            let _ = write!(out, "\\u{{{:x}}}", c as u32);
        } else {
            out.push(c);
        }
        line_start = matches!(c, '\n' | '\r') || (line_start && c.is_whitespace());
    }
    out
}

/// True when `rest` starts with `##`, any ASCII letters and `[`.
fn opens_runner_command(rest: &str) -> bool {
    rest.strip_prefix("##").is_some_and(|after| {
        after
            .trim_start_matches(|c: char| c.is_ascii_alphabetic())
            .starts_with('[')
    })
}

/// Length of the longest run of `ch` in `s`.
fn longest_run(s: &str, ch: char) -> usize {
    let mut best = 0;
    let mut cur = 0;
    for c in s.chars() {
        if c == ch {
            cur += 1;
            best = best.max(cur);
        } else {
            cur = 0;
        }
    }
    best
}

/// A Markdown code span holding a repository value (a path, symbol or callee). Inside a code span
/// Markdown, HTML, links and mentions are inert. The delimiter is one backtick longer than the
/// longest backtick run of the value. With `in_table`, pipes are escaped so the value cannot split
/// a table cell.
pub fn md_code_span(s: &str, max_chars: usize, in_table: bool) -> String {
    let mut body = sanitize(s, Breaks::Escape, max_chars, 1);
    if in_table {
        body = body.replace('|', "\\|");
    }
    if body.is_empty() {
        body.push_str("(empty)");
    }
    let fence = "`".repeat(longest_run(&body, '`') + 1);
    let pad = body.starts_with('`')
        || body.ends_with('`')
        || (body.starts_with(' ') && body.ends_with(' ') && !body.trim().is_empty());
    if pad {
        format!("{fence} {body} {fence}")
    } else {
        format!("{fence}{body}{fence}")
    }
}

/// A fenced Markdown code block holding a snippet. The fence is at least three backticks and
/// longer than the longest backtick run in the content, so the content cannot close it. The info
/// string keeps only `[A-Za-z0-9+-]`.
pub fn md_fence(s: &str, info: &str, max_chars: usize, max_lines: usize) -> String {
    let body = sanitize(s, Breaks::Keep, max_chars, max_lines);
    let fence = "`".repeat((longest_run(&body, '`') + 1).max(3));
    let info: String = info
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '+')
        .take(32)
        .collect();
    let newline = if body.ends_with('\n') { "" } else { "\n" };
    format!("{fence}{info}\n{body}{newline}{fence}\n")
}

/// A token that GitHub-flavoured Markdown would turn into a mention, a link or a reference even
/// with backslash escapes: it is wrapped in a code span instead.
fn is_risky_token(t: &str) -> bool {
    let lower = t.to_ascii_lowercase();
    if t.contains('@') || lower.contains("://") || lower.contains("www.") {
        return true;
    }
    if lower.contains("mailto:") || lower.contains("javascript:") || lower.contains("data:") {
        return true;
    }
    let bytes = lower.as_bytes();
    bytes
        .windows(2)
        .any(|w| w[0] == b'#' && w[1].is_ascii_digit())
        || lower
            .match_indices("gh-")
            .any(|(i, _)| bytes.get(i + 3).is_some_and(u8::is_ascii_digit))
}

/// ASCII punctuation with a meaning in GitHub-flavoured Markdown (including tables,
/// strikethrough and math).
fn md_special(c: char) -> bool {
    matches!(
        c,
        '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '!' | '|' | '~' | '&' | '#' | '$'
    )
}

fn md_prose(s: &str, max_chars: usize, in_table: bool) -> String {
    let clean = sanitize(s, Breaks::Space, max_chars, 1);
    let mut out = String::with_capacity(clean.len() + 16);
    for (k, token) in clean.split(' ').enumerate() {
        if k > 0 {
            out.push(' ');
        }
        if token.is_empty() {
            continue;
        }
        if is_risky_token(token) {
            out.push_str(&md_code_span(token, usize::MAX, in_table));
            continue;
        }
        // An ordered-list marker ("12." or "3)") at the start of the text.
        let digits = token.chars().take_while(char::is_ascii_digit).count();
        for (j, ch) in token.chars().enumerate() {
            let line_start = k == 0 && j == 0 && matches!(ch, '-' | '+' | '=');
            let list_marker = k == 0 && j == digits && digits > 0 && matches!(ch, '.' | ')');
            if md_special(ch) || line_start || list_marker {
                out.push('\\');
            }
            out.push(ch);
        }
    }
    out
}

/// Prose for Markdown. Markdown syntax is backslash-escaped, line breaks become spaces, and any
/// token that could mention someone, link somewhere or reference an issue (`@name`, `://`,
/// `www.`, `#123`) is wrapped in a code span.
pub fn md_text(s: &str, max_chars: usize) -> String {
    md_prose(s, max_chars, false)
}

/// A Markdown table cell: like [`md_text`], with pipes escaped everywhere, including inside the
/// code spans it creates.
pub fn md_table_cell(s: &str, max_chars: usize) -> String {
    md_prose(s, max_chars, true)
}

/// A repository-relative path as a SARIF `artifactLocation.uri`: every byte outside
/// `[A-Za-z0-9-._~/]` is percent-encoded, so the URI holds no raw control, bidi or space
/// character and is a valid relative reference.
pub fn sarif_uri(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The display name of the scanned root. Reports never print an absolute path: only the last
/// path component is kept (a drive letter is dropped), then escaped for one-line display.
pub fn root_display_name(name: &str, max_chars: usize) -> String {
    let last = name
        .split(['/', '\\'])
        .rev()
        .find(|part| !part.is_empty())
        .unwrap_or("");
    let last = match last.as_bytes() {
        [d, b':', ..] if d.is_ascii_alphabetic() => &last[2..],
        _ => last,
    };
    if last.is_empty() {
        return "(root)".to_string();
    }
    sanitize(last, Breaks::Escape, max_chars, 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_unsafe(s: &str, keep_breaks: bool) -> bool {
        s.chars()
            .all(|c| !is_unsafe_char(c) || (keep_breaks && (c == '\n' || c == '\t')))
    }

    #[test]
    fn controls_bidi_and_invisibles_are_escaped() {
        let s = "a\u{1b}[31mb\u{202e}c\u{2066}d\u{200b}e\u{feff}f\u{9b}g\u{7f}h\u{e0041}i";
        let out = term_inline(s, 1000);
        assert!(no_unsafe(&out, false), "{out:?}");
        assert_eq!(
            out,
            "a\\x1b[31mb\\u{202e}c\\u{2066}d\\u{200b}e\\u{feff}f\\u{9b}g\\x7fh\\u{e0041}i"
        );
    }

    #[test]
    fn keep_mode_keeps_line_breaks_and_tabs_only() {
        let out = term_block("a\r\nb\tc\rd\u{2028}e", 100, 10);
        assert_eq!(out, "a\nb\tc\\rd\\u{2028}e");
        assert_eq!(
            sanitize("x\ny", Breaks::Space, 100, 1),
            "x y",
            "prose flattens lines"
        );
        assert_eq!(term_inline("x\ny\tz", 100), "x\\ny\\tz");
    }

    #[test]
    fn caps_say_how_much_was_cut() {
        assert_eq!(term_inline("abcdefghij", 4), "abcd… [6 more characters]");
        assert_eq!(term_inline("abcde", 4), "abcd… [1 more character]");
        assert_eq!(term_block("1\n2\n3\n4", 100, 2), "1\n2\n… [2 more lines]");
        // An escape never straddles the cap.
        assert_eq!(term_inline("ab\u{1b}", 4), "ab… [1 more character]");
        let huge = "A".repeat(10 * 1024 * 1024);
        let out = term_block(&huge, 480, 4);
        assert!(out.len() < 600);
        assert!(out.ends_with("… [10485280 more characters]"));
    }

    #[test]
    fn code_spans_outgrow_backtick_runs() {
        assert_eq!(md_code_span("a.py", 100, false), "`a.py`");
        assert_eq!(md_code_span("a`b", 100, false), "``a`b``");
        assert_eq!(md_code_span("`x`", 100, false), "`` `x` ``");
        assert_eq!(md_code_span("a|b", 100, true), "`a\\|b`");
        assert_eq!(md_code_span("", 100, false), "`(empty)`");
        assert_eq!(md_code_span("@org/team", 100, false), "`@org/team`");
    }

    #[test]
    fn fences_outgrow_backtick_runs() {
        let f = md_fence("x = '```'\nprint(x)", "python", 1000, 10);
        assert_eq!(f, "````python\nx = '```'\nprint(x)\n````\n");
        let f = md_fence("plain", "py`thon <b>", 1000, 10);
        assert_eq!(f, "```pythonb\nplain\n```\n");
    }

    #[test]
    fn prose_neutralises_markdown_mentions_and_links() {
        assert_eq!(
            md_text("see [x](http://e.vil) <b>hi</b>", 1000),
            "see `[x](http://e.vil)` \\<b\\>hi\\</b\\>"
        );
        assert_eq!(md_text("ping @org/team now", 1000), "ping `@org/team` now");
        assert_eq!(
            md_text("fixes #12 and GH-3", 1000),
            "fixes `#12` and `GH-3`"
        );
        assert_eq!(
            md_text("go to www.example.com", 1000),
            "go to `www.example.com`"
        );
        assert_eq!(md_text("- item", 1000), "\\- item");
        assert_eq!(md_text("12. item", 1000), "12\\. item");
        assert_eq!(
            md_text("a *b* _c_ ~d~ $e$", 1000),
            "a \\*b\\* \\_c\\_ \\~d\\~ \\$e\\$"
        );
        assert_eq!(md_text("line\nbreak", 1000), "line break");
        assert_eq!(md_table_cell("a | b", 1000), "a \\| b");
        assert_eq!(md_table_cell("@x|y", 1000), "`@x\\|y`");
    }

    #[test]
    fn uris_are_percent_encoded() {
        assert_eq!(sarif_uri("src/app.py"), "src/app.py");
        assert_eq!(
            sarif_uri("packages/@org/team/a b.js"),
            "packages/%40org/team/a%20b.js"
        );
        assert_eq!(sarif_uri("x\u{1b}[31m.js"), "x%1B%5B31m.js");
        assert_eq!(sarif_uri("\u{202e}.py"), "%E2%80%AE.py");
    }

    #[test]
    fn root_names_are_never_absolute() {
        assert_eq!(root_display_name("/home/user/projects/demo", 100), "demo");
        assert_eq!(root_display_name("C:\\work\\demo\\", 100), "demo");
        assert_eq!(root_display_name("C:", 100), "(root)");
        assert_eq!(root_display_name("/", 100), "(root)");
        assert_eq!(root_display_name("demo", 100), "demo");
        assert_eq!(root_display_name("de\u{1b}mo", 100), "de\\x1bmo");
    }

    #[test]
    fn no_line_is_a_command_for_a_ci_runner() {
        let clean = |s: &str| without_runner_commands(s.to_string());
        assert_eq!(clean("::error::a"), "\\u{3a}:error::a");
        assert_eq!(
            clean("a\n \t\u{a0}\u{3000}::add-mask::b\r\n::c"),
            "a\n \t\u{a0}\u{3000}\\u{3a}:add-mask::b\r\n\\u{3a}:c"
        );
        assert_eq!(clean("a ##[group]b"), "a \\u{23}#[group]b");
        assert_eq!(
            clean("####[x]##vso[task.setvariable variable=a]b"),
            "##\\u{23}#[x]\\u{23}#vso[task.setvariable variable=a]b"
        );
        for harmless in [
            "",
            "a::b::c",
            "Class::method at a.py:1",
            "## Heading",
            "### [link](x)",
            "#[attribute]",
            "##a-b[c]",
            ": :a",
        ] {
            assert_eq!(clean(harmless), harmless);
        }
        for s in ["::a::b\n##[c]d", "###x[y]\n:::z"] {
            assert_eq!(clean(&clean(s)), clean(s), "a second pass changes nothing");
        }
    }

    #[test]
    fn no_link_is_left_in_a_sarif_message() {
        for (text, message) in [
            (
                "at src/[a](https:/b.example)/c.js:4",
                "at src/[a]\\(https:/b.example)/c.js:4",
            ),
            ("[a[b](1)](2)", "[a[b]\\(1)]\\(2)"),
            ("[a\\](1)", "[a\\]\\(1)"),
            // A hidden character between the brackets becomes a visible one.
            ("[a]\u{200b}(1)", "[a]\\u{200b}(1)"),
            (
                "app/[slug]/route.ts, list[0] (1)",
                "app/[slug]/route.ts, list[0] (1)",
            ),
            ("dict.[]().to_model", "dict.[]().to_model"),
        ] {
            assert_eq!(sarif_message(text, 100), message);
        }
        // Text at its cap, and one backslash for each of its links, stay below the backstop.
        let longest = sarif_message(&"](".repeat(5_000), MACHINE.message_chars);
        assert!(!longest.contains("](") && longest.chars().count() < MACHINE_STRING_MAX);
    }

    #[test]
    fn machine_text_keeps_breaks() {
        assert_eq!(machine_text("a\nb\u{202e}", 100), "a\nb\\u{202e}");
        assert!(machine_needs_change("a\u{200b}", 100));
        assert!(!machine_needs_change("a\nb\tc", 100));
        assert!(machine_needs_change("abc", 2));
    }
}
