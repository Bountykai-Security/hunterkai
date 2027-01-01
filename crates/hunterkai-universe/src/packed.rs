//! Packed JavaScript: the output of a minifier that keeps line breaks where they are text.
//!
//! A minifier writes no line break into code, and it cannot remove one from the text of a template
//! literal (ECMAScript, *Template Literal Lexical Components*: the break is part of the string).
//! A bundle with a few such texts in it (an error message, a style sheet, a code sample) therefore
//! has short lines, although nobody wrote a line of it. [`is_packed_script`] reads the lines as the
//! language does: what counts is where the *code* breaks, and how much code stands on a line.
//!
//! The reader is a small one: it tells strings, template literals, regular expressions and comments
//! from the rest, and gives up where a file does not read that way. Whatever it cannot follow is no
//! packed script, so the file is analysed.

use crate::sniff::{LONG_LINE_BYTES, LONG_LINE_SHARE_PERCENT, MINIFIED_MIN_BYTES, is_directive};

/// How much of a short line of code is kept, to tell a directive prologue (`"use strict";`).
const DIRECTIVE_BYTES: usize = 64;

/// What a comment holds that a minifier keeps, compared in lower case. The ones that start with `!`
/// are kept too (esbuild's *legal comments*, terser's `comments: "some"`).
const KEPT_COMMENT_MARKS: [&[u8]; 6] = [
    b"@license",
    b"@preserve",
    b"@copyright",
    b"@cc_on",
    b"sourcemappingurl=",
    b"sourceurl=",
];

/// The words behind which a `/` starts a regular expression, not a division.
const WORDS_BEFORE_EXPRESSION: [&[u8]; 14] = [
    b"return",
    b"typeof",
    b"case",
    b"in",
    b"of",
    b"delete",
    b"void",
    b"throw",
    b"new",
    b"do",
    b"else",
    b"instanceof",
    b"yield",
    b"await",
];

/// True when the script is packed: a minifier wrote it, or somebody who writes code as one does.
/// All of these must hold, for what is left when comments and the text of template literals are
/// taken out:
///
/// * it is at least [`MINIFIED_MIN_BYTES`] long, and lines with at least [`LONG_LINE_BYTES`] of it
///   hold at least [`LONG_LINE_SHARE_PERCENT`] of it;
/// * wherever the code breaks a line, the code up to the next such break is at least
///   [`LONG_LINE_BYTES`] long, or a comment that a minifier keeps (a licence) stands on each side
///   of it that has code behind it. A `#!` line and a directive prologue may have lines of their own.
///
/// Code written by hand breaks its lines, so the first two lines of it that follow each other end
/// the question, however long the table, the data URL or the page beside them is. Text does not
/// count, so neither does a page with values in it that a module returns from a template literal.
pub fn is_packed_script(content: &[u8]) -> bool {
    has_long_line(content) && Reader::new(content).reads_packed()
}

/// A file without a long line holds no packed code, and needs no reading.
fn has_long_line(content: &[u8]) -> bool {
    content.len() >= MINIFIED_MIN_BYTES
        && content
            .split(|&b| b == b'\n')
            .any(|line| line.len() >= LONG_LINE_BYTES)
}

/// The file does not read as the reader expects, or its code is not packed.
struct NotPacked;

/// One pass over a script.
struct Reader<'a> {
    text: &'a [u8],
    at: usize,
    /// Code on this line of the file, on every line, and on the lines with much of it.
    on_line: usize,
    in_all: usize,
    on_long_lines: usize,
    /// The code since the last break between two lines of code.
    run: Run,
    /// The run before this one that was not a directive, if there was one, was a short one.
    after_short: bool,
    /// There was code before this run.
    after_code: bool,
    /// A comment that a minifier keeps stands before this run, behind the last code.
    after_kept_comment: bool,
    /// A `/` here starts a regular expression.
    expression: bool,
    /// The last word or sign was `if`, `while`, `for` or `with`.
    condition: bool,
    /// Per open `(`: it belongs to one of these.
    parens: Vec<bool>,
    /// Per template literal around the place: the open `{` of the substitution.
    templates: Vec<usize>,
    /// Open `{` of the innermost substitution, or of the script.
    braces: usize,
}

/// Code between two breaks.
#[derive(Default)]
struct Run {
    bytes: usize,
    /// The start of it, as far as a directive can go.
    start: Vec<u8>,
}

impl<'a> Reader<'a> {
    fn new(text: &'a [u8]) -> Reader<'a> {
        Reader {
            text,
            at: 0,
            on_line: 0,
            in_all: 0,
            on_long_lines: 0,
            run: Run::default(),
            after_short: false,
            after_code: false,
            after_kept_comment: false,
            expression: true,
            condition: false,
            parens: Vec::new(),
            templates: Vec::new(),
            braces: 0,
        }
    }

    fn reads_packed(mut self) -> bool {
        if self.read().is_err() {
            return false;
        }
        self.in_all >= MINIFIED_MIN_BYTES
            && self.on_long_lines.saturating_mul(100)
                >= self
                    .in_all
                    .saturating_mul(usize::try_from(LONG_LINE_SHARE_PERCENT).unwrap_or(100))
    }

    fn read(&mut self) -> Result<(), NotPacked> {
        if self.text.starts_with(b"#!") {
            self.at = self.end_of_line();
        }
        while let Some(&b) = self.text.get(self.at) {
            match b {
                b'\n' => {
                    self.at += 1;
                    self.end_line();
                    self.end_run(false)?;
                }
                b' ' | b'\t' | b'\r' | b'\x0b' | b'\x0c' => self.at += 1,
                b'/' => self.slash()?,
                b'"' | b'\'' => {
                    let end = self.string_end(b)?;
                    self.code_until(end);
                    self.expression = false;
                }
                b'`' => {
                    self.code_until(self.at + 1);
                    self.template()?;
                }
                _ if is_word(b) => self.word(),
                _ => self.sign(b)?,
            }
        }
        self.end_line();
        self.end_run(false)?;
        if self.templates.is_empty() {
            Ok(())
        } else {
            Err(NotPacked)
        }
    }

    /// The bytes up to `end` are code.
    fn code_until(&mut self, end: usize) {
        let code = self.text.get(self.at..end).unwrap_or_default();
        let room = DIRECTIVE_BYTES.saturating_sub(self.run.start.len());
        self.run.start.extend(code.iter().take(room));
        self.run.bytes += code.len();
        self.on_line += code.len();
        self.in_all += code.len();
        self.at = end;
        self.condition = false;
    }

    /// A line of the file ends here.
    fn end_line(&mut self) {
        if self.on_line >= LONG_LINE_BYTES {
            self.on_long_lines += self.on_line;
        }
        self.on_line = 0;
    }

    /// The code breaks here, at a line break or at a comment that a minifier keeps.
    fn end_run(&mut self, at_kept_comment: bool) -> Result<(), NotPacked> {
        let run = std::mem::take(&mut self.run);
        if run.bytes > 0 && !(run.bytes < DIRECTIVE_BYTES && is_directive(&run.start)) {
            let short = run.bytes < LONG_LINE_BYTES;
            // Two lines of code follow each other, and one of them is short.
            if self.after_code && !self.after_kept_comment && (short || self.after_short) {
                return Err(NotPacked);
            }
            self.after_code = true;
            self.after_short = short;
            self.after_kept_comment = false;
        }
        self.after_kept_comment |= at_kept_comment;
        Ok(())
    }

    /// A comment, a regular expression or a division.
    fn slash(&mut self) -> Result<(), NotPacked> {
        match self.text.get(self.at + 1) {
            Some(b'/') => {
                let end = self.end_of_line();
                self.comment(end)
            }
            Some(b'*') => {
                let body = self.text.get(self.at + 2..).unwrap_or_default();
                let length = body.windows(2).position(|w| w == b"*/").ok_or(NotPacked)?;
                self.comment(self.at + 2 + length + 2)
            }
            _ if self.expression => {
                let mut end = self.regex_end()?;
                while self.text.get(end).copied().is_some_and(is_word) {
                    end += 1;
                }
                self.code_until(end);
                self.expression = false;
                Ok(())
            }
            _ => {
                self.code_until(self.at + 1);
                self.expression = true;
                Ok(())
            }
        }
    }

    /// The bytes up to `end` are a comment. One that a minifier keeps separates the code around it;
    /// another one with a line break in it is a line break.
    fn comment(&mut self, end: usize) -> Result<(), NotPacked> {
        let text = self.text.get(self.at..end).unwrap_or_default();
        self.at = end;
        let breaks = text.contains(&b'\n');
        if breaks {
            self.end_line();
        }
        if is_kept_comment(text) {
            self.end_run(true)
        } else if breaks {
            self.end_run(false)
        } else {
            Ok(())
        }
    }

    /// The end of the line, or of the file.
    fn end_of_line(&self) -> usize {
        let rest = self.text.get(self.at..).unwrap_or_default();
        self.at + rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len())
    }

    /// Behind the string that starts here. A minifier writes no line break into one, not even
    /// behind a backslash.
    fn string_end(&self, quote: u8) -> Result<usize, NotPacked> {
        let mut escaped = false;
        for (i, &b) in self.text.iter().enumerate().skip(self.at + 1) {
            if b == b'\n' {
                break;
            }
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == quote {
                return Ok(i + 1);
            }
        }
        Err(NotPacked)
    }

    /// Behind the second `/` of the regular expression that starts here.
    fn regex_end(&self) -> Result<usize, NotPacked> {
        let mut escaped = false;
        let mut in_class = false;
        for (i, &b) in self.text.iter().enumerate().skip(self.at + 1) {
            if b == b'\n' {
                break;
            }
            if escaped {
                escaped = false;
                continue;
            }
            match b {
                b'\\' => escaped = true,
                b'[' => in_class = true,
                b']' => in_class = false,
                b'/' if !in_class => return Ok(i + 1),
                _ => {}
            }
        }
        Err(NotPacked)
    }

    /// The text of a template literal, up to its end or to the next substitution.
    fn template(&mut self) -> Result<(), NotPacked> {
        while let Some(&b) = self.text.get(self.at) {
            match b {
                b'\\' => {
                    // An escaped line break is a line break of the file all the same.
                    if self.text.get(self.at + 1) == Some(&b'\n') {
                        self.end_line();
                    }
                    self.at += 2;
                }
                b'\n' => {
                    self.at += 1;
                    self.end_line();
                }
                b'`' => {
                    self.code_until(self.at + 1);
                    self.expression = false;
                    return Ok(());
                }
                b'$' if self.text.get(self.at + 1) == Some(&b'{') => {
                    self.code_until(self.at + 2);
                    self.templates.push(std::mem::take(&mut self.braces));
                    self.expression = true;
                    return Ok(());
                }
                _ => self.at += 1,
            }
        }
        Err(NotPacked)
    }

    /// A name, a keyword or a number.
    fn word(&mut self) {
        let rest = self.text.get(self.at..).unwrap_or_default();
        let length = rest.iter().position(|&b| !is_word(b)).unwrap_or(rest.len());
        let word = rest.get(..length).unwrap_or_default();
        let property = self.at > 0 && self.text.get(self.at - 1) == Some(&b'.');
        self.code_until(self.at + length);
        self.expression = !property && WORDS_BEFORE_EXPRESSION.contains(&word);
        self.condition = !property && [&b"if"[..], b"while", b"for", b"with"].contains(&word);
    }

    /// Any other character of code.
    fn sign(&mut self, b: u8) -> Result<(), NotPacked> {
        let condition = self.condition;
        let twice = self.at > 0 && self.text.get(self.at - 1) == Some(&b);
        self.code_until(self.at + 1);
        self.expression = true;
        match b {
            b'(' => self.parens.push(condition),
            // Behind the condition of an `if` stands a statement, behind another `)` an operator.
            b')' => self.expression = self.parens.pop().unwrap_or(false),
            b']' => self.expression = false,
            b'+' | b'-' if twice => self.expression = false,
            b'{' => self.braces += 1,
            b'}' => match self.braces.checked_sub(1) {
                Some(open) => self.braces = open,
                None => {
                    self.braces = self.templates.pop().ok_or(NotPacked)?;
                    self.template()?;
                }
            },
            _ => {}
        }
        Ok(())
    }
}

/// A byte of a name or a number. The bytes of a character beyond ASCII are part of a name.
fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || !b.is_ascii()
}

/// True for a comment that a minifier leaves in its output.
fn is_kept_comment(comment: &[u8]) -> bool {
    comment.get(2) == Some(&b'!')
        || KEPT_COMMENT_MARKS.iter().any(|mark| {
            comment
                .windows(mark.len())
                .any(|w| w.eq_ignore_ascii_case(mark))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Packed code of about `n` kilobytes, without a line break.
    fn packed(n: usize) -> String {
        "function a(e,t){return e/2>t?/[`'\"/]+/g.test(e):t},".repeat(n * 20)
    }

    #[test]
    fn a_line_break_in_a_template_literal_is_text() {
        let body = packed(4);
        for (what, script) in [
            (
                "an error message",
                format!("{body}e.message=t.map(r=>`${{r}}`).join(`\n  `);{body}\n"),
            ),
            (
                "a break on its own",
                format!("{body}e.split(`\n`),t=n.join(`\n`)+`\n`;{body}"),
            ),
            (
                "a code sample with quotes and escaped backquotes",
                format!("var s={{code:`\n// don't\nconst a = \\`x\\`;\n\nrun('it\n`}};{body}\n"),
            ),
            (
                "a template in a template",
                format!(
                    "{body}var h=`<ul>\n${{a.map(e=>`<li>\n${{e.b({{c:1}})}}\n</li>`)}}\n</ul>`;{body}"
                ),
            ),
            (
                "a licence, a directive and a source map",
                format!(
                    "/*! lib v1\n * MIT\n */\n\"use strict\";\n{body}var c=`\n.a{{}}\n`;\n//# sourceMappingURL=a.js.map\n"
                ),
            ),
            (
                "a little code between two licences",
                format!("{body}\n/*! lib a */\nvar b=1;\n/**\n * @license MIT\n */{body}"),
            ),
            (
                "a condition before a regular expression",
                format!("{body}if(a)/`/.test(b);{body}`\n`;"),
            ),
            ("a `#!` line", format!("#!/usr/bin/env node\n{body}`\n`;\n")),
            ("two long lines", format!("{body}`\n`;\n{body}\n")),
        ] {
            assert!(is_packed_script(script.as_bytes()), "{what}");
        }
    }

    #[test]
    fn code_written_line_by_line_is_never_packed() {
        let table = format!("const TABLE = [{}];", "[1,2,3],".repeat(4_000));
        let image = format!(
            "const LOGO = \"data:image/png;base64,{}\";",
            "iVBOR".repeat(9_000)
        );
        let page =
            "app.get(\"/\", (req, res) => {\n  res.send(`<p>\n${req.query.name}\n</p>`);\n});\n";
        for (what, script) in [
            ("a table before", format!("{table}\n{page}")),
            ("a table behind", format!("{page}{table}\n")),
            ("a data URL before", format!("{image}\n{page}")),
            (
                "a data URL behind",
                format!("const express = require(\"express\");\n{image}\n{page}"),
            ),
            (
                "one more line",
                format!("{table}\nmodule.exports = TABLE;\n"),
            ),
            (
                "one line before",
                format!("const app = express();\n{table}\n"),
            ),
            (
                "comments that a minifier removes",
                format!(
                    "// The table.\n{table}\n// The lookup.\nmodule.exports = (q) => TABLE[q];\n"
                ),
            ),
            (
                "a comment with a line break",
                format!("{table}/* the\n lookup */module.exports = (q) => TABLE[q];\n"),
            ),
            (
                "a licence at the top",
                format!("/*! lib v1 | MIT */\n{table}\nmodule.exports = TABLE;\n"),
            ),
            (
                "a long picture in the text of a page",
                format!(
                    "module.exports = (name) => `\n<img src=\"data:{}\">\n<p>${{name}}</p>\n`;\n",
                    "iVBOR".repeat(9_000)
                ),
            ),
            (
                "code in the substitution of a template",
                format!("const h = `\n${{\n  run(name)\n}}\n`;{}", packed(4)),
            ),
        ] {
            assert!(!is_packed_script(script.as_bytes()), "{what}");
        }
    }

    #[test]
    fn a_script_that_does_not_read_as_one_is_not_packed() {
        let body = packed(4);
        for (what, script) in [
            ("an open template", format!("{body}var a=`\n")),
            ("an open substitution", format!("{body}var a=`\n${{b")),
            ("an open string", format!("{body}var a='b\n';{body}")),
            (
                "a string over two lines",
                format!("{body}var a='b\\\n';{body}"),
            ),
            (
                "an open regular expression",
                format!("{body}var a=/b\n/;{body}"),
            ),
            ("an open comment", format!("{body}/* a\n")),
            ("a brace too many", format!("{body}}}{body}")),
            ("an escape at the end", format!("{body}`\\")),
            ("no code", "/* a */".repeat(2_000)),
            ("text alone", format!("`{}`", "a b\n".repeat(2_000))),
            ("little code", format!("{}`\n`", &body[..600])),
            ("nothing", String::new()),
        ] {
            assert!(!is_packed_script(script.as_bytes()), "{what}");
        }
        // Bytes that are no text, and signs that close what nothing opened.
        for bytes in [
            &b"\xff\xfe)]}`${"[..],
            b"/",
            b"/*",
            b"//",
            b"'\\",
            b"`${`${`${",
        ] {
            let script = bytes.repeat(1_500);
            let _ = is_packed_script(&script);
        }
    }

    #[test]
    fn comments_that_a_minifier_keeps() {
        for kept in [
            "/*! lib */",
            "//! lib",
            "/**\n * @License MIT\n */",
            "/* @preserve */",
            "//# sourceMappingURL=a.js.map",
        ] {
            assert!(is_kept_comment(kept.as_bytes()), "{kept}");
        }
        for removed in ["/* lib */", "// lib", "/** lib */", "//", "/**/"] {
            assert!(!is_kept_comment(removed.as_bytes()), "{removed}");
        }
    }
}
