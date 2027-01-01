//! Raw-HTML bindings in the markup of Vue and Svelte components.
//!
//! A component's markup is not JavaScript, but a few of its constructs hand a JavaScript
//! expression's value to the browser as HTML: Vue's `v-html="expr"`, a Vue binding of the
//! `innerHTML` or `outerHTML` property (`:innerHTML="expr"`, `v-bind:innerHTML="expr"`, the
//! `.innerHTML="expr"` shorthand), and Svelte's `{@html expr}` tag. [`template_bindings`] finds
//! them with a small markup scanner and [`TemplateParser`] parses each expression on its own, with
//! tree-sitter's included ranges, so every position in the tree is an absolute position in the
//! file. The JavaScript lowerer turns each binding into a JSX-like call whose props hold the
//! directive, so spec sinks match them like any JSX property.
//!
//! The scanner reads markup only: `<script>` and `<style>` blocks, HTML comments, Vue text
//! interpolations (`{{ }}`) and Svelte expression tags (`{...}`) are stepped over, so a `<`
//! inside an expression never starts a tag. A Vue `<template>` written in another language
//! (`lang="pug"`) is not HTML and is not scanned.
//!
//! Every step moves forward, so the scan is linear in the file's size. At most
//! [`MAX_TEMPLATE_BINDINGS`] bindings are kept; the ones past that, expressions longer than
//! [`MAX_EXPRESSION_BYTES`] and an `{@html` tag that is never closed are listed in
//! [`TemplateBindings::skipped`], for the caller to report as partially analysed.

use hunterkai_core::{ByteRange, FileKind, Lang, Span};
use tree_sitter::{Parser, Point, Range};

use crate::nodes::Syntax;
use crate::{ParseError, ParseLimits, Parsed};

/// Most raw-HTML bindings kept from one component.
pub const MAX_TEMPLATE_BINDINGS: usize = 1024;

/// Longest binding expression parsed, in bytes.
pub const MAX_EXPRESSION_BYTES: usize = 16 * 1024;

/// Most open elements the scanner remembers for naming a binding's element.
const MAX_OPEN_ELEMENTS: usize = 4096;

/// HTML elements that never have content or an end tag.
const VOID_ELEMENTS: [&str; 14] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

/// One raw-HTML binding of a component's markup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateBinding {
    /// The directive as HunterKai names it: `v-html`, `v-bind:innerHTML`, `v-bind:outerHTML`
    /// (also for the `:` and `.` shorthands) or `@html`.
    pub directive: String,
    /// The tag of the element the binding belongs to: the element carrying the attribute, or
    /// for `{@html}` the innermost open element (empty at the top level of the markup).
    pub element: String,
    /// The whole construct: the attribute (`v-html="expr"`) or the tag (`{@html expr}`).
    pub span: Span,
    /// The expression's bytes.
    pub expression: ByteRange,
    /// Positions of the expression's first and last byte, for the parser.
    expression_points: (Point, Point),
}

/// What [`template_bindings`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TemplateBindings {
    /// Bindings in file order.
    pub bindings: Vec<TemplateBinding>,
    /// Bindings that were found but not kept: past [`MAX_TEMPLATE_BINDINGS`], longer than
    /// [`MAX_EXPRESSION_BYTES`], or an `{@html` tag that is never closed. Report them as
    /// partially analysed.
    pub skipped: Vec<Span>,
}

/// Byte offsets of line starts, to turn offsets into lines and columns.
struct LineIndex {
    starts: Vec<usize>,
}

impl LineIndex {
    fn new(source: &[u8]) -> LineIndex {
        let mut starts = vec![0];
        starts.extend(
            source
                .iter()
                .enumerate()
                .filter(|(_, b)| **b == b'\n')
                .map(|(i, _)| i + 1),
        );
        LineIndex { starts }
    }

    /// Row and byte column (0-based) of an offset.
    fn point(&self, offset: usize) -> Point {
        let row = self
            .starts
            .partition_point(|&s| s <= offset)
            .saturating_sub(1);
        let start = self.starts.get(row).copied().unwrap_or(0);
        Point {
            row,
            column: offset.saturating_sub(start),
        }
    }

    fn span(&self, start: usize, end: usize) -> Span {
        let s = self.point(start);
        let e = self.point(end);
        Span {
            start_byte: start as u32,
            end_byte: end as u32,
            start_line: s.row as u32 + 1,
            start_col: s.column as u32 + 1,
            end_line: e.row as u32 + 1,
            end_col: e.column as u32 + 1,
        }
    }
}

/// The raw-HTML bindings of a Vue or Svelte component; nothing for other kinds of file.
pub fn template_bindings(kind: FileKind, source: &[u8]) -> TemplateBindings {
    let flavour = match kind {
        FileKind::Vue => Flavour::Vue,
        FileKind::Svelte => Flavour::Svelte,
        _ => return TemplateBindings::default(),
    };
    let mut scanner = Scanner {
        src: source,
        flavour,
        lines: LineIndex::new(source),
        open: Vec::new(),
        out: TemplateBindings::default(),
    };
    scanner.run();
    scanner.out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flavour {
    Vue,
    Svelte,
}

struct Scanner<'s> {
    src: &'s [u8],
    flavour: Flavour,
    lines: LineIndex,
    /// Open elements, innermost last (lower-case tag names as written).
    open: Vec<String>,
    out: TemplateBindings,
}

/// One attribute of a start tag.
struct Attribute {
    name: ByteRange,
    /// The value's bytes, without quotes.
    value: Option<ByteRange>,
    /// The whole attribute.
    whole: ByteRange,
}

impl Scanner<'_> {
    fn byte(&self, i: usize) -> Option<u8> {
        self.src.get(i).copied()
    }

    fn starts_with_at(&self, i: usize, pat: &[u8]) -> bool {
        self.src
            .get(i..i.saturating_add(pat.len()))
            .is_some_and(|s| s.eq_ignore_ascii_case(pat))
    }

    /// The offset just past the next occurrence of `pat` at or after `from` (ASCII case
    /// ignored), or the end of the file.
    fn skip_past(&self, from: usize, pat: &[u8]) -> usize {
        let n = self.src.len();
        let mut i = from;
        while i < n {
            if self.starts_with_at(i, pat) {
                return i + pat.len();
            }
            i += 1;
        }
        n
    }

    fn run(&mut self) {
        let n = self.src.len();
        let mut i = 0;
        while i < n {
            let b = self.src[i];
            if b == b'<' {
                if self.starts_with_at(i, b"<!--") {
                    i = self.skip_past(i + 4, b"-->");
                } else if self.byte(i + 1) == Some(b'/') {
                    i = self.end_tag(i);
                } else if self.byte(i + 1).is_some_and(|c| c.is_ascii_alphabetic()) {
                    i = self.start_tag(i);
                } else {
                    i += 1;
                }
            } else if b == b'{' {
                i = match self.flavour {
                    Flavour::Vue if self.byte(i + 1) == Some(b'{') => self.skip_past(i + 2, b"}}"),
                    Flavour::Vue => i + 1,
                    Flavour::Svelte => self.svelte_tag(i),
                };
            } else {
                i += 1;
            }
        }
    }

    /// The end of a tag name starting at `i`.
    fn name_end(&self, i: usize) -> usize {
        let mut j = i;
        while let Some(c) = self.byte(j) {
            if c.is_ascii_alphanumeric() || matches!(c, b'-' | b':' | b'.' | b'_') {
                j += 1;
            } else {
                break;
            }
        }
        j
    }

    fn text(&self, r: &ByteRange) -> String {
        let s = (r.start as usize).min(self.src.len());
        let e = (r.end as usize).min(self.src.len()).max(s);
        String::from_utf8_lossy(&self.src[s..e]).into_owned()
    }

    fn end_tag(&mut self, i: usize) -> usize {
        let name_start = i + 2;
        let name_end = self.name_end(name_start);
        let name = self.text(&range(name_start, name_end)).to_ascii_lowercase();
        if let Some(pos) = self.open.iter().rposition(|t| *t == name) {
            self.open.truncate(pos);
        }
        self.skip_past(name_end, b">")
    }

    /// A start tag at `i`: its attributes, the element stack, and the raw-text content of a
    /// `<script>`, `<style>` or non-HTML `<template>` block, which is skipped.
    fn start_tag(&mut self, i: usize) -> usize {
        let name_start = i + 1;
        let name_end = self.name_end(name_start);
        let tag = self.text(&range(name_start, name_end));
        let lower = tag.to_ascii_lowercase();
        let (attrs, end, self_closing) = self.attributes(name_end);
        if lower == "script" || lower == "style" {
            let close = format!("</{lower}");
            let after = self.skip_past(end, close.as_bytes());
            return self.skip_past(after, b">");
        }
        if lower == "template" && self.flavour == Flavour::Vue {
            let foreign = attrs.iter().any(|a| {
                self.text(&a.name).eq_ignore_ascii_case("lang")
                    && a.value
                        .as_ref()
                        .is_some_and(|v| !self.text(v).trim().eq_ignore_ascii_case("html"))
            });
            if foreign {
                let after = self.skip_past(end, b"</template");
                return self.skip_past(after, b">");
            }
        }
        if self.flavour == Flavour::Vue {
            for a in &attrs {
                self.vue_attribute(&tag, a);
            }
        }
        if !self_closing
            && !VOID_ELEMENTS.contains(&lower.as_str())
            && self.open.len() < MAX_OPEN_ELEMENTS
        {
            self.open.push(lower);
        }
        end
    }

    /// The attributes of a start tag whose name ends at `from`: the attributes, the offset just
    /// past the tag and whether it closes itself (`/>`).
    fn attributes(&self, from: usize) -> (Vec<Attribute>, usize, bool) {
        let n = self.src.len();
        let mut out = Vec::new();
        let mut i = from;
        loop {
            while self.byte(i).is_some_and(|c| c.is_ascii_whitespace()) {
                i += 1;
            }
            match self.byte(i) {
                None => return (out, n, false),
                Some(b'>') => return (out, i + 1, false),
                Some(b'/') if self.byte(i + 1) == Some(b'>') => return (out, i + 2, true),
                Some(b'/') => {
                    i += 1;
                    continue;
                }
                // A Svelte shorthand attribute or spread (`{name}`, `{...props}`).
                Some(b'{') if self.flavour == Flavour::Svelte => {
                    i = self.matching_brace(i).map_or(n, |e| e + 1);
                    continue;
                }
                _ => {}
            }
            let name_start = i;
            while let Some(c) = self.byte(i) {
                if c.is_ascii_whitespace() || matches!(c, b'=' | b'>' | b'"' | b'\'') {
                    break;
                }
                if c == b'/' && self.byte(i + 1) == Some(b'>') {
                    break;
                }
                i += 1;
            }
            if i == name_start {
                // A stray quote: step over it.
                i += 1;
                continue;
            }
            let name = range(name_start, i);
            let mut j = i;
            while self.byte(j).is_some_and(|c| c.is_ascii_whitespace()) {
                j += 1;
            }
            if self.byte(j) != Some(b'=') {
                out.push(Attribute {
                    name,
                    value: None,
                    whole: name,
                });
                continue;
            }
            j += 1;
            while self.byte(j).is_some_and(|c| c.is_ascii_whitespace()) {
                j += 1;
            }
            let (value, after) = match self.byte(j) {
                Some(q @ (b'"' | b'\'')) => {
                    let start = j + 1;
                    let mut k = start;
                    while self.byte(k).is_some_and(|c| c != q) {
                        k += 1;
                    }
                    (range(start, k.min(n)), (k + 1).min(n))
                }
                Some(b'{') if self.flavour == Flavour::Svelte => {
                    let e = self.matching_brace(j).unwrap_or(n.saturating_sub(1));
                    (range(j, (e + 1).min(n)), (e + 1).min(n))
                }
                _ => {
                    let start = j;
                    let mut k = j;
                    while self
                        .byte(k)
                        .is_some_and(|c| !c.is_ascii_whitespace() && c != b'>')
                    {
                        k += 1;
                    }
                    (range(start, k), k)
                }
            };
            out.push(Attribute {
                name,
                value: Some(value),
                whole: range(name_start, after),
            });
            i = after;
        }
    }

    /// The offset of the `}` closing the `{` at `open`, stepping over nested braces, string
    /// literals, template literals and comments; `None` when it is never closed.
    fn matching_brace(&self, open: usize) -> Option<usize> {
        let n = self.src.len();
        let mut depth = 0usize;
        let mut i = open;
        while i < n {
            match self.src[i] {
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(i);
                    }
                }
                q @ (b'"' | b'\'' | b'`') => {
                    i += 1;
                    while i < n && self.src[i] != q {
                        if self.src[i] == b'\\' {
                            i += 1;
                        }
                        i += 1;
                    }
                }
                b'/' if self.byte(i + 1) == Some(b'/') => {
                    while i < n && self.src[i] != b'\n' {
                        i += 1;
                    }
                }
                b'/' if self.byte(i + 1) == Some(b'*') => {
                    i = self.skip_past(i + 2, b"*/").saturating_sub(1);
                }
                _ => {}
            }
            i += 1;
        }
        None
    }

    /// A Svelte tag at `i` (`{expression}`, `{#if ...}`, `{@html expression}`): records an
    /// `{@html}` binding and returns the offset after the tag.
    fn svelte_tag(&mut self, i: usize) -> usize {
        let n = self.src.len();
        let close = self.matching_brace(i);
        let is_html = self.starts_with_at(i, b"{@html")
            && self.byte(i + 6).is_some_and(|c| c.is_ascii_whitespace());
        if !is_html {
            // A tag that is never closed leaves no markup after it (the component does not
            // compile), and stopping keeps the scan linear.
            return close.map_or(n, |c| c + 1);
        }
        let Some(close) = close else {
            let span = self.lines.span(i, n);
            self.out.skipped.push(span);
            return n;
        };
        let expr_start = i + 6;
        let element = self.open.last().cloned().unwrap_or_default();
        self.push(
            "@html".to_string(),
            element,
            range(i, close + 1),
            range(expr_start, close),
        );
        close + 1
    }

    /// A Vue attribute that binds raw HTML: `v-html`, or the `innerHTML` or `outerHTML`
    /// property through `v-bind:`, `:` or `.` (modifiers after the name are ignored, except
    /// `.attr`, which sets an attribute rather than the property).
    fn vue_attribute(&mut self, tag: &str, a: &Attribute) {
        let Some(value) = a.value else {
            return;
        };
        let name = self.text(&a.name);
        let directive = if name == "v-html" || name.starts_with("v-html.") {
            Some("v-html".to_string())
        } else {
            let arg = name
                .strip_prefix("v-bind:")
                .or_else(|| name.strip_prefix(':'))
                .or_else(|| name.strip_prefix('.'));
            arg.and_then(|arg| {
                let mut parts = arg.split('.');
                let prop = parts.next().unwrap_or("");
                let as_attribute = parts.any(|m| m == "attr");
                (!as_attribute && matches!(prop, "innerHTML" | "outerHTML"))
                    .then(|| format!("v-bind:{prop}"))
            })
        };
        let Some(directive) = directive else {
            return;
        };
        self.push(directive, tag.to_string(), a.whole, value);
    }

    fn push(&mut self, directive: String, element: String, whole: ByteRange, expr: ByteRange) {
        let len = expr.end.saturating_sub(expr.start) as usize;
        if self.text(&expr).trim().is_empty() {
            return;
        }
        let span = self.lines.span(whole.start as usize, whole.end as usize);
        if self.out.bindings.len() >= MAX_TEMPLATE_BINDINGS || len > MAX_EXPRESSION_BYTES {
            self.out.skipped.push(span);
            return;
        }
        let points = (
            self.lines.point(expr.start as usize),
            self.lines.point(expr.end as usize),
        );
        self.out.bindings.push(TemplateBinding {
            directive,
            element,
            span,
            expression: expr,
            expression_points: points,
        });
    }
}

fn range(start: usize, end: usize) -> ByteRange {
    ByteRange {
        start: start as u32,
        end: end.max(start) as u32,
    }
}

/// Parses binding expressions one at a time with one parser.
pub struct TemplateParser {
    parser: Parser,
    lang: Lang,
}

impl TemplateParser {
    /// A parser for expressions of `lang` (the language of the component's script).
    pub fn new(lang: Lang) -> Result<TemplateParser, ParseError> {
        let mut parser = Parser::new();
        parser
            .set_language(&crate::language(lang))
            .map_err(|_| ParseError::Grammar(lang))?;
        Ok(TemplateParser { parser, lang })
    }

    /// Parse the expression of one binding. The tree's root is a program whose only statement
    /// should be an expression statement holding the expression; anything else (a parse
    /// error, a depth cut-off, several statements) is the caller's to treat as partial.
    pub fn parse(
        &mut self,
        source: &[u8],
        binding: &TemplateBinding,
        limits: &ParseLimits,
    ) -> Result<Parsed, ParseError> {
        let r = binding.expression;
        let (start_point, end_point) = binding.expression_points;
        let ts_range = Range {
            start_byte: r.start as usize,
            end_byte: r.end as usize,
            start_point,
            end_point,
        };
        self.parser
            .set_included_ranges(&[ts_range])
            .map_err(|_| ParseError::NoTree)?;
        let tree = crate::run_parser(&mut self.parser, source, limits.deadline);
        let tree = match tree {
            Some(t) => t,
            None if limits
                .deadline
                .is_some_and(|d| std::time::Instant::now() >= d) =>
            {
                return Err(ParseError::TimedOut);
            }
            None => return Err(ParseError::NoTree),
        };
        let (error_ranges, depth_cutoffs) = crate::scan_tree(&tree, limits.max_depth);
        Ok(Parsed {
            lang: self.lang,
            // One of many small trees of a file, each read once.
            syntax: Syntax::unlisted(tree),
            error_ranges,
            depth_cutoffs,
            unit: r,
            strings_outside_tree: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(kind: FileKind, src: &str) -> Vec<(String, String, String, u32)> {
        template_bindings(kind, src.as_bytes())
            .bindings
            .iter()
            .map(|b| {
                let e = &src[b.expression.start as usize..b.expression.end as usize];
                (
                    b.directive.clone(),
                    b.element.clone(),
                    e.to_string(),
                    b.span.start_line,
                )
            })
            .collect()
    }

    fn owned(v: &[(&str, &str, &str, u32)]) -> Vec<(String, String, String, u32)> {
        v.iter()
            .map(|(a, b, c, d)| (a.to_string(), b.to_string(), c.to_string(), *d))
            .collect()
    }

    #[test]
    fn vue_raw_html_bindings() {
        let src = "<template>\n  <div v-html=\"message\"></div>\n  <p :innerHTML='note.body'/>\n  <span v-bind:outerHTML=\"x\" .innerHTML=\"y\"></span>\n  <b :innerHTML.attr=\"z\" :title=\"t\">{{ a < b }}</b>\n</template>\n<script setup>\nconst s = '<div v-html=\"no\">';\n</script>\n";
        assert_eq!(
            found(FileKind::Vue, src),
            owned(&[
                ("v-html", "div", "message", 2),
                ("v-bind:innerHTML", "p", "note.body", 3),
                ("v-bind:outerHTML", "span", "x", 4),
                ("v-bind:innerHTML", "span", "y", 4),
            ])
        );
    }

    #[test]
    fn vue_text_interpolation_and_other_bindings_are_not_raw_html() {
        let src = "<template><div :class=\"c\" v-text=\"t\">{{ html }}</div></template>";
        assert!(found(FileKind::Vue, src).is_empty());
    }

    #[test]
    fn vue_templates_in_another_language_are_skipped() {
        let src = "<template lang=\"pug\">\ndiv(v-html=\"message\")\n</template>\n<template><i v-html=\"m\"></i></template>";
        assert_eq!(found(FileKind::Vue, src), owned(&[("v-html", "i", "m", 4)]));
    }

    #[test]
    fn svelte_html_tags_name_their_element() {
        let src = "<script>\n  const a = \"{@html nope}\";\n</script>\n\n<article class=\"c\" on:click={() => a > b}>\n  {#if ok}{@html comment}{/if}\n  <br>\n  {@html { a: \"}\" }.a}\n</article>\n{@html top}\n{comment}\n";
        assert_eq!(
            found(FileKind::Svelte, src),
            owned(&[
                ("@html", "article", " comment", 6),
                ("@html", "article", " { a: \"}\" }.a", 8),
                ("@html", "", " top", 10),
            ])
        );
    }

    #[test]
    fn unclosed_and_oversized_bindings_are_skipped() {
        let src = "<p>{@html never closed";
        let r = template_bindings(FileKind::Svelte, src.as_bytes());
        assert!(r.bindings.is_empty());
        assert_eq!(r.skipped.len(), 1);
        assert_eq!(
            (r.skipped[0].start_byte, r.skipped[0].end_byte),
            (3, src.len() as u32)
        );
        let long = format!(
            "<div v-html=\"{}\"></div>",
            "a".repeat(MAX_EXPRESSION_BYTES + 1)
        );
        let r = template_bindings(FileKind::Vue, long.as_bytes());
        assert!(r.bindings.is_empty());
        assert_eq!(r.skipped.len(), 1);
    }

    #[test]
    fn the_number_of_bindings_is_bounded() {
        let src = "<i v-html=\"a\"></i>".repeat(MAX_TEMPLATE_BINDINGS + 3);
        let r = template_bindings(FileKind::Vue, src.as_bytes());
        assert_eq!(r.bindings.len(), MAX_TEMPLATE_BINDINGS);
        assert_eq!(r.skipped.len(), 3);
    }

    #[test]
    fn hostile_markup_ends_without_bindings_or_panics() {
        for src in [
            "<",
            "<a",
            "<a b",
            "<a b=",
            "<a b=\"",
            "{",
            "{{",
            "<!--",
            "</",
            "<a {",
            "{@html",
            "<div v-html=\"\"></div>",
            "<div v-html></div>",
            "\u{0}<\u{ff}",
        ] {
            for kind in [FileKind::Vue, FileKind::Svelte] {
                let r = template_bindings(kind, src.as_bytes());
                assert!(r.bindings.is_empty(), "{src:?}");
            }
        }
        // Unclosed braces and tags stop the scan instead of rescanning the rest of the file.
        let braces = "{".repeat(200_000);
        let started = std::time::Instant::now();
        assert!(
            template_bindings(FileKind::Svelte, braces.as_bytes())
                .bindings
                .is_empty()
        );
        let tags = "<a b=\"".repeat(50_000);
        assert!(
            template_bindings(FileKind::Vue, tags.as_bytes())
                .bindings
                .is_empty()
        );
        let comments = "{{".repeat(100_000);
        assert!(
            template_bindings(FileKind::Vue, comments.as_bytes())
                .bindings
                .is_empty()
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        // Not a component: nothing.
        let r = template_bindings(FileKind::Source(Lang::JavaScript), b"<div v-html=\"a\">");
        assert!(r.bindings.is_empty());
    }

    #[test]
    fn expressions_parse_at_their_absolute_positions() {
        let src = "<template>\n  <div v-html=\"route.query.msg\"></div>\n</template>\n";
        let found = template_bindings(FileKind::Vue, src.as_bytes());
        let b = &found.bindings[0];
        let mut p = TemplateParser::new(Lang::TypeScript).unwrap();
        let parsed = p
            .parse(src.as_bytes(), b, &ParseLimits::depth(512))
            .unwrap();
        assert!(!parsed.is_partial());
        let stmt = parsed.root().named_child(0).unwrap();
        assert_eq!(stmt.kind(), "expression_statement");
        let e = stmt.named_child(0).unwrap();
        let sp = crate::span(&e);
        assert_eq!((sp.start_line, sp.start_col), (2, 16));
        assert_eq!(crate::text(&e, src.as_bytes()), "route.query.msg");
        // A broken expression parses with error ranges, never a panic.
        let bad = "<i v-html=\"a +\"></i>";
        let found = template_bindings(FileKind::Vue, bad.as_bytes());
        let parsed = p
            .parse(bad.as_bytes(), &found.bindings[0], &ParseLimits::depth(512))
            .unwrap();
        assert!(parsed.is_partial());
    }
}
