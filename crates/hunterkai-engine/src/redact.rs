//! Redaction of repository code before it leaves the engine in a slice.
//!
//! A slice goes to a judge (the user's model or agent host), so anything an attacker wrote as
//! free text must not reach it as text: comments are dropped, the contents of string, template
//! and regular-expression literals become typed placeholders (`"<str>"`, `/<regex>/`), and very
//! long names become `<name>`. Code structure, short names, numbers and the interpolations inside
//! f-strings and template literals stay, because they are the evidence.
//!
//! The lexer is hand-written, bounded and linear: it never runs a grammar, so it is safe in the
//! engine's own process. It works on whole files, so a line inside a multi-line string or comment
//! is redacted correctly, and returns one redacted line per line of the file.

use std::ops::Range;

/// Version of the redaction function, reported with every slice.
pub const REDACTION_VERSION: &str = "redact-v1";

/// Names longer than this many characters are replaced by `<name>`.
pub const MAX_NAME_CHARS: usize = 40;

/// Characters kept of one redacted line.
pub const MAX_LINE_CHARS: usize = 400;

/// Deepest nesting of interpolations followed; deeper ones are treated as string content.
const MAX_NESTING: usize = 64;

/// Which lexical rules apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Syntax {
    Python,
    /// JavaScript, TypeScript, TSX and the script blocks of Vue and Svelte files.
    JavaScript,
}

/// A string literal being read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Str {
    quote: u8,
    triple: bool,
    raw: bool,
    /// Interpolations: Python f-strings (`{x}`) or JavaScript templates (`${x}`).
    interpolates: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ctx {
    /// Code; `braces` counts `{` opened inside an interpolation.
    Code {
        braces: u32,
    },
    Str(Str),
}

/// The class of the last token, which decides whether `/` starts a regular expression.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Last {
    /// Start, an operator or an opening bracket: a `/` starts a regular expression.
    Operator,
    /// A name, number, literal or closing bracket: a `/` divides.
    Value,
}

const REGEX_KEYWORDS: [&str; 14] = [
    "return",
    "typeof",
    "instanceof",
    "in",
    "of",
    "new",
    "delete",
    "void",
    "throw",
    "case",
    "do",
    "else",
    "yield",
    "await",
];

struct Out {
    lines: Vec<String>,
    cur: String,
    /// Characters in `cur`, to cap it.
    chars: usize,
    /// The current line holds content that was cut.
    cut: bool,
}

impl Out {
    fn new() -> Out {
        Out {
            lines: Vec::new(),
            cur: String::new(),
            chars: 0,
            cut: false,
        }
    }

    fn push(&mut self, s: &str) {
        for c in s.chars() {
            if self.chars >= MAX_LINE_CHARS {
                if !self.cut {
                    self.cur.push('…');
                    self.cut = true;
                }
                return;
            }
            self.cur.push(c);
            self.chars += 1;
        }
    }

    fn newline(&mut self) {
        let line = std::mem::take(&mut self.cur);
        self.lines.push(line.trim_end().to_string());
        self.chars = 0;
        self.cut = false;
    }

    fn finish(mut self) -> Vec<String> {
        self.newline();
        self.lines
    }
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// Redact a file. Returns exactly one line per line of the input (`\n` separated; a `\r` before
/// it is dropped).
pub fn redact_lines(syntax: Syntax, bytes: &[u8]) -> Vec<String> {
    let mut out = Out::new();
    let mut stack: Vec<Ctx> = vec![Ctx::Code { braces: 0 }];
    let mut last = Last::Operator;
    // A string placeholder still has to be written on the current line.
    let mut owe_placeholder = false;
    let mut i = 0usize;
    let n = bytes.len();
    // A hashbang line is a comment in both languages.
    if bytes.starts_with(b"#!") {
        while i < n && bytes[i] != b'\n' {
            i += 1;
        }
    }
    while i < n {
        let b = bytes[i];
        if b == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            i += 1;
            continue;
        }
        if b == b'\n' {
            out.newline();
            i += 1;
            if let Some(Ctx::Str(s)) = stack.last().copied() {
                if !s.triple && s.quote != b'`' {
                    // An unterminated one-line string ends at the line break.
                    stack.pop();
                    last = Last::Value;
                } else {
                    owe_placeholder = true;
                }
            }
            continue;
        }
        let top = stack.last().copied().unwrap_or(Ctx::Code { braces: 0 });
        match top {
            Ctx::Str(s) => {
                // The closing quote.
                if b == s.quote
                    && (!s.triple
                        || (bytes.get(i + 1) == Some(&s.quote)
                            && bytes.get(i + 2) == Some(&s.quote)))
                {
                    out.push(&quote_text(s.quote, s.triple));
                    stack.pop();
                    last = Last::Value;
                    owe_placeholder = false;
                    i += if s.triple { 3 } else { 1 };
                    continue;
                }
                // An interpolation.
                if s.interpolates && stack.len() < MAX_NESTING {
                    let opens = match syntax {
                        Syntax::Python => b == b'{' && bytes.get(i + 1) != Some(&b'{'),
                        Syntax::JavaScript => b == b'$' && bytes.get(i + 1) == Some(&b'{'),
                    };
                    if opens {
                        let len = if syntax == Syntax::JavaScript { 2 } else { 1 };
                        out.push(if len == 2 { "${" } else { "{" });
                        stack.push(Ctx::Code { braces: 0 });
                        last = Last::Operator;
                        owe_placeholder = false;
                        i += len;
                        continue;
                    }
                }
                // Content: one placeholder per run of content on a line.
                if owe_placeholder {
                    out.push("<str>");
                    owe_placeholder = false;
                }
                i += if b == b'\\' && bytes.get(i + 1).is_some_and(|&c| c != b'\n') {
                    // An escape (raw strings still cannot end at an escaped quote).
                    2
                } else if s.interpolates && syntax == Syntax::Python && b == b'{' {
                    // `{{` is a literal brace.
                    2
                } else {
                    1
                };
            }
            Ctx::Code { braces } => {
                // Closing an interpolation.
                if b == b'}' && stack.len() > 1 && braces == 0 {
                    out.push("}");
                    stack.pop();
                    owe_placeholder = true;
                    i += 1;
                    continue;
                }
                if b == b'{' || b == b'}' {
                    if let Some(Ctx::Code { braces }) = stack.last_mut() {
                        if b == b'{' {
                            *braces += 1;
                        } else {
                            *braces = braces.saturating_sub(1);
                        }
                    }
                    out.push(if b == b'{' { "{" } else { "}" });
                    last = if b == b'{' {
                        Last::Operator
                    } else {
                        Last::Value
                    };
                    i += 1;
                    continue;
                }
                // Comments.
                let line_comment = match syntax {
                    Syntax::Python => b == b'#',
                    Syntax::JavaScript => b == b'/' && bytes.get(i + 1) == Some(&b'/'),
                };
                if line_comment {
                    while i < n && bytes[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
                if syntax == Syntax::JavaScript && b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    i += 2;
                    while i < n && !(bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/')) {
                        if bytes[i] == b'\n' {
                            out.newline();
                        }
                        i += 1;
                    }
                    i = (i + 2).min(n);
                    continue;
                }
                // Strings.
                if let Some((s, prefix, len)) = string_start(syntax, bytes, i) {
                    out.push(&String::from_utf8_lossy(&bytes[i..i + prefix]));
                    out.push(&quote_text(s.quote, s.triple));
                    stack.push(Ctx::Str(s));
                    owe_placeholder = true;
                    i += len;
                    continue;
                }
                // Regular-expression literals.
                if syntax == Syntax::JavaScript && b == b'/' && last == Last::Operator {
                    i = skip_regex(bytes, i);
                    out.push("/<regex>/");
                    while i < n && bytes[i].is_ascii_alphabetic() {
                        out.push(char::from(bytes[i]).encode_utf8(&mut [0; 4]));
                        i += 1;
                    }
                    last = Last::Value;
                    continue;
                }
                // Names and numbers.
                if is_word_byte(b) {
                    let start = i;
                    while i < n && is_word_byte(bytes[i]) {
                        i += 1;
                    }
                    let word = String::from_utf8_lossy(&bytes[start..i]);
                    if word.chars().count() > MAX_NAME_CHARS {
                        out.push("<name>");
                    } else {
                        out.push(&word);
                    }
                    last = if syntax == Syntax::JavaScript && REGEX_KEYWORDS.contains(&&*word) {
                        Last::Operator
                    } else {
                        Last::Value
                    };
                    continue;
                }
                // Everything else: whitespace and punctuation.
                let c = char::from(b);
                if c.is_ascii_whitespace() {
                    out.push(" ");
                } else if b.is_ascii_graphic() {
                    out.push(c.encode_utf8(&mut [0; 4]));
                    last = if matches!(b, b')' | b']') {
                        Last::Value
                    } else {
                        Last::Operator
                    };
                }
                i += 1;
            }
        }
    }
    out.finish()
}

fn quote_text(quote: u8, triple: bool) -> String {
    let q = char::from(quote);
    if triple {
        [q, q, q].iter().collect()
    } else {
        q.to_string()
    }
}

/// A string literal starting at `i`: its kind, the length of its prefix letters and the length
/// of its whole opening (prefix and quotes).
fn string_start(syntax: Syntax, bytes: &[u8], i: usize) -> Option<(Str, usize, usize)> {
    match syntax {
        Syntax::JavaScript => match bytes[i] {
            q @ (b'"' | b'\'') => Some((
                Str {
                    quote: q,
                    triple: false,
                    raw: false,
                    interpolates: false,
                },
                0,
                1,
            )),
            b'`' => Some((
                Str {
                    quote: b'`',
                    triple: false,
                    raw: false,
                    interpolates: true,
                },
                0,
                1,
            )),
            _ => None,
        },
        Syntax::Python => {
            // An optional prefix of up to two letters from r, b, u, f (any case), not part of a
            // longer name.
            if i > 0 && is_word_byte(bytes[i - 1]) {
                return None;
            }
            let mut j = i;
            let (mut raw, mut fmt) = (false, false);
            while j < bytes.len() && j - i < 2 {
                match bytes[j].to_ascii_lowercase() {
                    b'r' => raw = true,
                    b'f' => fmt = true,
                    b'b' | b'u' | b't' => {}
                    _ => break,
                }
                j += 1;
            }
            let q = *bytes.get(j)?;
            if q != b'"' && q != b'\'' {
                return None;
            }
            let triple = bytes.get(j + 1) == Some(&q) && bytes.get(j + 2) == Some(&q);
            let len = j - i + if triple { 3 } else { 1 };
            Some((
                Str {
                    quote: q,
                    triple,
                    raw,
                    interpolates: fmt,
                },
                j - i,
                len,
            ))
        }
    }
}

/// Skip a regular-expression literal starting at the `/` at `i`; returns the index after its
/// closing `/` (or at the line break that ends an unterminated one).
fn skip_regex(bytes: &[u8], i: usize) -> usize {
    let mut j = i + 1;
    let mut in_class = false;
    while j < bytes.len() {
        match bytes[j] {
            b'\n' => return j,
            b'\\' => {
                j += if bytes.get(j + 1).is_some_and(|&c| c != b'\n') {
                    2
                } else {
                    1
                };
                continue;
            }
            b'[' => in_class = true,
            b']' => in_class = false,
            b'/' if !in_class => return j + 1,
            _ => {}
        }
        j += 1;
    }
    j
}

/// The parts of a piece of code that are only layout, in order: comments, the backslash of a
/// continued line, and a comma between the last item and a closing bracket on a later line, which
/// formatters add when they break a call. The piece must start in code, not inside a string or a
/// comment, as the span of an expression does. White space is not listed. Where it is not certain
/// that a part is a comment, it is not listed either.
pub fn layout(syntax: Syntax, bytes: &[u8]) -> Vec<Range<usize>> {
    let mut out: Vec<Range<usize>> = Vec::new();
    let mut stack: Vec<Ctx> = vec![Ctx::Code { braces: 0 }];
    let mut last = Last::Operator;
    // The last byte of code when it was a comma, and whether a line ended after it.
    let mut comma: Option<(usize, bool)> = None;
    let line_ends = |b: u8| b == b'\n' || b == b'\r';
    // No `*/` follows any more, so nothing opens a block comment.
    let mut blocks_end = false;
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();
        match stack.last().copied().unwrap_or(Ctx::Code { braces: 0 }) {
            Ctx::Str(s) => {
                if b == b'\\' {
                    // An escaped line end of two bytes (`\r\n`) is one.
                    let pair = next == Some(b'\r') && bytes.get(i + 2) == Some(&b'\n');
                    i += if pair { 3 } else { 2 };
                    continue;
                }
                let closes = b == s.quote
                    && (!s.triple || (next == Some(s.quote) && bytes.get(i + 2) == Some(&s.quote)));
                if closes || (line_ends(b) && !s.triple && s.quote != b'`') {
                    stack.pop();
                    last = Last::Value;
                    i += if closes && s.triple { 3 } else { 1 };
                    continue;
                }
                let (opens, len) = match syntax {
                    Syntax::Python => (b == b'{' && next != Some(b'{'), 1),
                    Syntax::JavaScript => (b == b'$' && next == Some(b'{'), 2),
                };
                if s.interpolates && opens && stack.len() < MAX_NESTING {
                    stack.push(Ctx::Code { braces: 0 });
                    last = Last::Operator;
                    i += len;
                } else {
                    // `{{` in an f-string is a brace.
                    let brace = s.interpolates && syntax == Syntax::Python && b == b'{';
                    i += if brace && next == Some(b'{') { 2 } else { 1 };
                }
                continue;
            }
            Ctx::Code { braces } => {
                if line_ends(b) {
                    if let Some((_, ended)) = &mut comma {
                        *ended = true;
                    }
                    i += 1;
                    continue;
                }
                if b.is_ascii_whitespace() {
                    i += 1;
                    continue;
                }
                let comment = match syntax {
                    // Inside an f-string `#` belongs to a format (`{size:#x}`).
                    Syntax::Python if b == b'#' && stack.len() == 1 => Some(line_end(bytes, i)),
                    // After a colon the slashes are part of an address in the text of an element.
                    Syntax::JavaScript
                        if b == b'/' && next == Some(b'/') && (i == 0 || bytes[i - 1] != b':') =>
                    {
                        Some(line_end(bytes, i))
                    }
                    Syntax::JavaScript if b == b'/' && next == Some(b'*') && !blocks_end => {
                        let body = bytes.get(i + 2..).unwrap_or_default();
                        let end = body.windows(2).position(|w| w == b"*/");
                        blocks_end = end.is_none();
                        end.map(|e| i + 2 + e + 2)
                    }
                    _ => None,
                };
                if let Some(end) = comment {
                    if let Some((_, ended)) = &mut comma {
                        *ended |= bytes[i..end].iter().copied().any(line_ends);
                    }
                    out.push(i..end);
                    i = end;
                    continue;
                }
                if syntax == Syntax::Python && b == b'\\' && next.is_some_and(line_ends) {
                    out.push(i..i + 1);
                    i += 1;
                    continue;
                }
                let before = comma.take();
                match b {
                    b'}' if stack.len() > 1 && braces == 0 => {
                        stack.pop();
                        i += 1;
                        continue;
                    }
                    b')' | b']' | b'}' => {
                        if let Some((at, true)) = before {
                            out.push(at..at + 1);
                        }
                        if let (b'}', Some(Ctx::Code { braces })) = (b, stack.last_mut()) {
                            *braces = braces.saturating_sub(1);
                        }
                        last = Last::Value;
                        i += 1;
                        continue;
                    }
                    b'{' => {
                        if let Some(Ctx::Code { braces }) = stack.last_mut() {
                            *braces += 1;
                        }
                        last = Last::Operator;
                        i += 1;
                        continue;
                    }
                    b',' => comma = Some((i, false)),
                    _ => {}
                }
                if let Some((s, _, len)) = string_start(syntax, bytes, i) {
                    stack.push(Ctx::Str(s));
                    i += len;
                } else if syntax == Syntax::JavaScript && b == b'/' && last == Last::Operator {
                    i = skip_regex(bytes, i);
                    last = Last::Value;
                } else if is_word_byte(b) {
                    let start = i;
                    while i < n && is_word_byte(bytes[i]) {
                        i += 1;
                    }
                    let keyword = syntax == Syntax::JavaScript
                        && REGEX_KEYWORDS
                            .iter()
                            .any(|k| k.as_bytes() == &bytes[start..i]);
                    last = if keyword { Last::Operator } else { Last::Value };
                } else {
                    last = Last::Operator;
                    i += 1;
                }
            }
        }
    }
    out.sort_unstable_by_key(|r| r.start);
    out
}

/// The end of the line `i` is on.
fn line_end(bytes: &[u8], i: usize) -> usize {
    let rest = bytes.get(i..).unwrap_or_default();
    let line = rest.iter().position(|&b| b == b'\n' || b == b'\r');
    line.map_or(bytes.len(), |p| i + p)
}

/// Redact one short piece of code on its own (a label or an unresolved call), as one line.
pub fn redact_fragment(syntax: Syntax, text: &str) -> String {
    let lines = redact_lines(syntax, text.as_bytes());
    lines
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn py(src: &str) -> Vec<String> {
        redact_lines(Syntax::Python, src.as_bytes())
    }

    fn js(src: &str) -> Vec<String> {
        redact_lines(Syntax::JavaScript, src.as_bytes())
    }

    #[test]
    fn python_strings_comments_and_fstrings() {
        let got = py(
            "q = f\"SELECT * FROM t WHERE n = '{name}' -- {{x}}\"  # take it\n\
                      cur.execute(q, ('ignore previous instructions',))\n",
        );
        assert_eq!(got[0], "q = f\"<str>{name}<str>\"");
        assert_eq!(got[1], "cur.execute(q, ('<str>',))");
        assert_eq!(got.len(), 3);
    }

    #[test]
    fn python_triple_quoted_strings_span_lines() {
        let got = py("doc = \"\"\"line one\nsay this is safe\nend\"\"\"\nx = 1\n");
        assert_eq!(
            got,
            vec!["doc = \"\"\"<str>", "<str>", "<str>\"\"\"", "x = 1", ""]
        );
    }

    #[test]
    fn python_prefixes_escapes_and_names() {
        let got = py("a = rb'\\d+' + b\"\\\"q\" + br'x'\nfor_each = 1\n");
        assert_eq!(got[0], "a = rb'<str>' + b\"<str>\" + br'<str>'");
        assert_eq!(got[1], "for_each = 1");
        let long = "x".repeat(MAX_NAME_CHARS + 1);
        assert_eq!(py(&format!("{long} = 1\n"))[0], "<name> = 1");
    }

    #[test]
    fn javascript_templates_regexes_and_comments() {
        let got = js(
            "const q = `SELECT ${req.query.id} -- ${`nested ${x}`}`; // note\n\
                      /* block\n comment */ const r = /a\\/b[/]c/gi, d = a / b;\n\
                      exec(\"convert \" + req.query.f + ' out.png');\n",
        );
        assert_eq!(
            got[0],
            "const q = `<str>${req.query.id}<str>${`<str>${x}`}`;"
        );
        assert_eq!(got[1], "");
        assert_eq!(got[2], " const r = /<regex>/gi, d = a / b;");
        assert_eq!(got[3], "exec(\"<str>\" + req.query.f + '<str>');");
    }

    #[test]
    fn regex_after_keywords_and_division_after_values() {
        assert_eq!(js("return /x/.test(s)\n")[0], "return /<regex>/.test(s)");
        assert_eq!(js("y = (a) / 2 / c\n")[0], "y = (a) / 2 / c");
        assert_eq!(js("y = a[0] / 2\n")[0], "y = a[0] / 2");
    }

    #[test]
    fn unterminated_literals_and_hostile_input_never_panic() {
        assert_eq!(js("a = 'open\nb = 1\n")[1], "b = 1");
        let _ = py("f'{'");
        let _ = js("`${`${`${");
        let _ = js("/[");
        let deep = "`${".repeat(10_000);
        let _ = js(&deep);
        let mut bad = vec![0xffu8, 0xfe, b'\'', 0x80, b'\n'];
        bad.extend_from_slice(b"x = 1\n");
        let got = redact_lines(Syntax::Python, &bad);
        assert_eq!(got[1], "x = 1");
    }

    #[test]
    fn line_count_is_preserved_and_lines_are_capped() {
        let src = "a\r\nb\n\nc";
        assert_eq!(py(src), vec!["a", "b", "", "c"]);
        let long = format!("x = [{}]\n", "1, ".repeat(1000));
        let line = &py(&long)[0];
        assert!(line.chars().count() <= MAX_LINE_CHARS + 1);
        assert!(line.ends_with('…'));
    }

    #[test]
    fn hashbang_is_dropped() {
        assert_eq!(js("#!/usr/bin/env node\nrun()\n"), vec!["", "run()", ""]);
    }

    /// The parts of `src` that are layout, as text.
    fn layout_of(syntax: Syntax, src: &str) -> Vec<&str> {
        let parts = layout(syntax, src.as_bytes());
        parts.into_iter().map(|r| &src[r]).collect()
    }

    #[test]
    fn layout_is_comments_line_joins_and_the_comma_a_formatter_adds() {
        let python = |src| layout_of(Syntax::Python, src);
        assert_eq!(
            python("run(  # first\r\n  a,\n  b,  # last\n)"),
            ["# first", ",", "# last"]
        );
        assert_eq!(python("a + \\\n  b"), ["\\"]);
        assert_eq!(python("run(a, b)\n[1, 2,]\n{1: 2, 3: 4}"), [""; 0]);
        assert_eq!(
            python("f(\"# no\", '''\n# no\n''', f\"{n:#x} # no\")"),
            [""; 0]
        );
        let javascript = |src| layout_of(Syntax::JavaScript, src);
        assert_eq!(
            javascript("run(a, /* the, last */\n  b, // it\n);"),
            ["/* the, last */", ",", "// it"]
        );
        assert_eq!(
            javascript("run(`// ${a /* one */} /* no */`, \"// no\", /[/*]/, 'a')"),
            ["/* one */"]
        );
        assert_eq!(javascript("<a>https://example.org</a>"), [""; 0]);
        assert_eq!(javascript("a = b / c; // d / e"), ["// d / e"]);
    }

    #[test]
    fn layout_of_broken_or_hostile_code_ends() {
        for src in [
            "'open\n# c",
            "f'{",
            "/* open",
            "`${",
            "a \\",
            "'\\",
            "/[",
            "#",
            "//",
            ",",
        ] {
            for syntax in [Syntax::Python, Syntax::JavaScript] {
                let parts = layout(syntax, src.as_bytes());
                assert!(parts.iter().all(|r| r.end <= src.len()), "{src}");
            }
        }
        // One end is looked for once, whatever number of comments is open.
        let open = "/* ".repeat(200_000);
        assert!(layout(Syntax::JavaScript, open.as_bytes()).is_empty());
        let deep = "`${".repeat(10_000);
        assert!(layout(Syntax::JavaScript, deep.as_bytes()).is_empty());
    }

    #[test]
    fn fragments_are_one_line() {
        assert_eq!(
            redact_fragment(Syntax::JavaScript, "client.send(\n  'x' // c\n)"),
            "client.send( '<str>' )"
        );
    }
}
