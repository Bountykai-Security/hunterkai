//! Parsing with tree-sitter.
//!
//! One entry point, [`parse_file`], turns a file's bytes into one [`Parsed`] tree per code unit:
//! the whole file for Python/JavaScript/TypeScript/TSX, or one tree per `<script>` block for Vue
//! and Svelte components. Script blocks are parsed with tree-sitter's included ranges, so every
//! byte offset, line and column in the tree is an absolute position in the original file.
//!
//! Each tree records where the parser gave up (ERROR and MISSING nodes) and whether nesting
//! exceeded the depth limit. Those ranges become "partially analysed" ledger rows; code inside
//! them is never treated as analysed.
//!
//! [`template`] finds the raw-HTML bindings of a component's markup (Vue `v-html`, bound
//! `innerHTML`, Svelte `{@html}`) and parses each binding's expression the same way, at its
//! absolute position.
//!
//! [`parse_file_with`] is the entry point for scans: it first runs the [`prescreen`] checks,
//! which refuse inputs known to abort a grammar's C code, and it stops a parse that runs past a
//! deadline. Both outcomes are errors the caller turns into ledger rows; neither aborts or hangs.
//!
//! The grammars do not read some everyday JavaScript and TypeScript. A unit whose parse has an
//! error is parsed once more without these forms ([`unread_forms`]).

mod nodes;
mod prescreen;
pub mod template;
mod unread_forms;

use std::ops::ControlFlow;
use std::time::Instant;

use hunterkai_core::{ByteRange, FileKind, Lang, Span};
use tree_sitter::{Language, ParseOptions, ParseState, Parser, Point, Range, Tree};

use nodes::Syntax;
pub use nodes::{MAX_DEPTH, MAX_NODES, Node, NodeList, Place, TreeCursor};
pub use prescreen::{MAX_PYTHON_INDENT_COLUMNS, Refusal, prescreen, python_indentation_columns};
pub use template::{TemplateBinding, TemplateBindings, TemplateParser, template_bindings};
use unread_forms::ReadableCopy;

/// A parsed code unit.
pub struct Parsed {
    pub lang: Lang,
    pub(crate) syntax: Syntax,
    /// Byte ranges of ERROR and MISSING nodes (merged, sorted).
    pub error_ranges: Vec<ByteRange>,
    /// Subtrees cut off by the depth limit (lowerers must not descend into them).
    pub depth_cutoffs: Vec<ByteRange>,
    /// For Vue/Svelte script blocks: the block's byte range in the file; otherwise the whole file.
    pub unit: ByteRange,
    /// Strings of the unit that are not in the tree, without their quotes: those in type arguments
    /// that the grammar does not read.
    pub strings_outside_tree: Vec<ByteRange>,
}

impl Parsed {
    pub fn root(&self) -> Node<'_> {
        self.syntax.root()
    }

    /// The nodes of the unit as a list, when it has one.
    pub fn nodes(&self) -> Option<&NodeList> {
        self.syntax.list()
    }

    /// The tree, for tree-sitter's queries.
    pub fn tree(&self) -> &Tree {
        self.syntax.tree()
    }

    /// The node that a query gave for [`Parsed::tree`].
    pub fn node<'t>(&'t self, node: tree_sitter::Node<'t>) -> Option<Node<'t>> {
        self.syntax.node(node)
    }

    pub fn is_partial(&self) -> bool {
        !self.error_ranges.is_empty() || !self.depth_cutoffs.is_empty()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("tree-sitter could not load the {0:?} grammar")]
    Grammar(Lang),
    #[error("tree-sitter returned no tree")]
    NoTree,
    #[error("file kind {0:?} has no grammar")]
    NotCode(FileKind),
    /// A [`prescreen`] check refused the file; the grammar never ran.
    #[error("refused before parsing ({0})")]
    Refused(Refusal),
    /// The parse ran past [`ParseLimits::deadline`] and was stopped.
    #[error("parsing stopped at the deadline")]
    TimedOut,
}

/// Bounds of one parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseLimits {
    /// Syntax-tree depth beyond which subtrees are cut off (see [`Parsed::depth_cutoffs`]).
    pub max_depth: u32,
    /// Stop parsing once this instant has passed. The check runs between parser steps, so a
    /// parse stops shortly after the deadline, never in the middle of a step.
    pub deadline: Option<Instant>,
}

impl ParseLimits {
    /// Limits with a depth bound and no deadline.
    pub fn depth(max_depth: u32) -> ParseLimits {
        ParseLimits {
            max_depth,
            deadline: None,
        }
    }
}

/// The tree-sitter grammar for a language.
pub fn language(lang: Lang) -> Language {
    match lang {
        Lang::Python => tree_sitter_python::LANGUAGE.into(),
        Lang::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        Lang::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        Lang::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
    }
}

/// Parse a whole file of a single language.
pub fn parse(lang: Lang, source: &[u8], max_depth: u32) -> Result<Parsed, ParseError> {
    parse_ranges(lang, source, None, &ParseLimits::depth(max_depth))
}

/// Parse a file by kind: source files give one unit, Vue/Svelte give one unit per script block.
///
/// This runs no [`prescreen`] and has no deadline; scans use [`parse_file_with`].
pub fn parse_file(
    kind: FileKind,
    source: &[u8],
    max_depth: u32,
) -> Result<Vec<Parsed>, ParseError> {
    parse_units(kind, source, &ParseLimits::depth(max_depth))
}

/// Parse a file of a scan: run the [`prescreen`] checks, then parse by kind within `limits`.
///
/// A refused file gives [`ParseError::Refused`] without running the grammar; a parse that runs
/// past the deadline gives [`ParseError::TimedOut`].
pub fn parse_file_with(
    kind: FileKind,
    source: &[u8],
    limits: &ParseLimits,
) -> Result<Vec<Parsed>, ParseError> {
    prescreen(kind, source).map_err(ParseError::Refused)?;
    parse_units(kind, source, limits)
}

fn parse_units(
    kind: FileKind,
    source: &[u8],
    limits: &ParseLimits,
) -> Result<Vec<Parsed>, ParseError> {
    match kind {
        FileKind::Source(lang) => Ok(vec![parse_ranges(lang, source, None, limits)?]),
        FileKind::Vue | FileKind::Svelte => {
            let mut out = Vec::new();
            for block in script_blocks(source) {
                out.push(parse_ranges(block.lang, source, Some(block.range), limits)?);
            }
            Ok(out)
        }
        other => Err(ParseError::NotCode(other)),
    }
}

/// Run the parser, stopping at the deadline when there is one.
fn run_parser(parser: &mut Parser, source: &[u8], deadline: Option<Instant>) -> Option<Tree> {
    let Some(deadline) = deadline else {
        return parser.parse(source, None);
    };
    let len = source.len();
    let mut input =
        |offset: usize, _: Point| -> &[u8] { if offset < len { &source[offset..] } else { &[] } };
    let mut steps = 0u32;
    let mut progress = |_: &ParseState| -> ControlFlow<()> {
        // Reading the clock costs more than a parser step; look at it every 256 steps.
        steps = steps.wrapping_add(1);
        if steps.is_multiple_of(256) && Instant::now() >= deadline {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let options = ParseOptions::new().progress_callback(&mut progress);
    parser.parse_with_options(&mut input, None, Some(options))
}

fn parse_ranges(
    lang: Lang,
    source: &[u8],
    range: Option<ByteRange>,
    limits: &ParseLimits,
) -> Result<Parsed, ParseError> {
    if limits.deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(ParseError::TimedOut);
    }
    let mut parser = Parser::new();
    parser
        .set_language(&language(lang))
        .map_err(|_| ParseError::Grammar(lang))?;
    let mut start_point = Point { row: 0, column: 0 };
    let unit = match range {
        Some(r) => {
            start_point = point_at(source, r.start as usize);
            let ts_range = Range {
                start_byte: r.start as usize,
                end_byte: r.end as usize,
                start_point,
                end_point: point_at(source, r.end as usize),
            };
            parser
                .set_included_ranges(&[ts_range])
                .map_err(|_| ParseError::NoTree)?;
            r
        }
        None => ByteRange {
            start: 0,
            end: source.len() as u32,
        },
    };
    let tree = match run_parser(&mut parser, source, limits.deadline) {
        Some(tree) => tree,
        None if limits.deadline.is_some_and(|d| Instant::now() >= d) => {
            return Err(ParseError::TimedOut);
        }
        None => return Err(ParseError::NoTree),
    };
    let (tree, strings_outside_tree) =
        without_unread_forms(&mut parser, lang, source, unit, limits, &tree)
            .unwrap_or((tree, Vec::new()));
    let (error_ranges, depth_cutoffs) = scan_tree(&tree, limits.max_depth);
    let code = unit.start as usize..unit.end as usize;
    Ok(Parsed {
        lang,
        syntax: Syntax::of(tree, lang, source, code, start_point),
        error_ranges,
        depth_cutoffs,
        unit,
        strings_outside_tree,
    })
}

/// When the tree that `parser` just gave for a unit has an error: the tree of the text without the
/// forms that the grammars do not read ([`unread_forms`]) and the strings in what was left out, if
/// the unit is read whole then.
fn without_unread_forms(
    parser: &mut Parser,
    lang: Lang,
    source: &[u8],
    unit: ByteRange,
    limits: &ParseLimits,
    tree: &Tree,
) -> Option<(Tree, Vec<ByteRange>)> {
    if !tree.root_node().has_error() {
        return None;
    }
    let unit = unit.start as usize..unit.end as usize;
    let copy = ReadableCopy::of(lang, source, unit, tree)?;
    let read = run_parser(parser, &copy.text, limits.deadline)?;
    let is_whole = !read.root_node().has_error() && {
        let (errors, cutoffs) = scan_tree(&read, limits.max_depth);
        errors.is_empty() && cutoffs.is_empty()
    };
    if !is_whole || !copy.fits(&read) {
        return None;
    }
    let strings = copy.strings.iter().map(|s| ByteRange {
        start: s.start as u32,
        end: s.end as u32,
    });
    Some((read, strings.collect()))
}

/// Row/column (0-based, column in bytes) of a byte offset.
fn point_at(source: &[u8], offset: usize) -> Point {
    let offset = offset.min(source.len());
    let before = &source[..offset];
    let row = before.iter().filter(|&&b| b == b'\n').count();
    let col = before.iter().rev().take_while(|&&b| b != b'\n').count();
    Point { row, column: col }
}

/// Iterative walk: collect ERROR/MISSING ranges and subtrees deeper than `max_depth`. A subtree
/// that holds neither is not entered.
fn scan_tree(tree: &Tree, max_depth: u32) -> (Vec<ByteRange>, Vec<ByteRange>) {
    let mut errors = Vec::new();
    let mut cutoffs = Vec::new();
    let mut cursor = tree.walk();
    let mut depth: u32 = 0;
    loop {
        let node = cursor.node();
        let mut descend = false;
        if node.is_error() || node.is_missing() {
            errors.push(range_of(&node));
        } else if depth >= max_depth {
            cutoffs.push(range_of(&node));
        } else {
            // A node `n` levels below this one has `n` nodes on the way down to it, so a subtree
            // with fewer nodes than the levels left never reaches the limit.
            let below = node.descendant_count().saturating_sub(1);
            descend = node.has_error() || below >= (max_depth - depth) as usize;
        }
        if descend && cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return (merge(errors), merge(cutoffs));
            }
            depth = depth.saturating_sub(1);
        }
    }
}

fn range_of(node: &tree_sitter::Node<'_>) -> ByteRange {
    let start = node.start_byte() as u32;
    // A MISSING node is zero-width; give it one byte so it is visible as a range.
    let end = (node.end_byte() as u32).max(start + 1);
    ByteRange { start, end }
}

fn merge(mut v: Vec<ByteRange>) -> Vec<ByteRange> {
    v.sort();
    let mut out: Vec<ByteRange> = Vec::with_capacity(v.len());
    for r in v {
        match out.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => out.push(r),
        }
    }
    out
}

/// The span of a node: absolute bytes, 1-based lines and columns (columns in bytes).
pub fn span(node: &Node<'_>) -> Span {
    let s = node.start_position();
    let e = node.end_position();
    Span {
        start_byte: node.start_byte() as u32,
        end_byte: node.end_byte() as u32,
        start_line: s.row as u32 + 1,
        start_col: s.column as u32 + 1,
        end_line: e.row as u32 + 1,
        end_col: e.column as u32 + 1,
    }
}

/// The source text of a node (lossy for invalid UTF-8).
pub fn text<'a>(node: &Node<'_>, source: &'a [u8]) -> std::borrow::Cow<'a, str> {
    let start = node.start_byte().min(source.len());
    let end = node.end_byte().min(source.len()).max(start);
    String::from_utf8_lossy(&source[start..end])
}

/// A `<script>` block of a Vue or Svelte component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScriptBlock {
    /// The block's content (between `<script ...>` and `</script>`).
    pub range: ByteRange,
    pub lang: Lang,
}

/// Find `<script>` blocks in a single-file component. `lang="ts"` (or `typescript`) selects
/// TypeScript, `lang="tsx"` TSX; anything else is JavaScript. Unclosed blocks run to the end of
/// the file.
pub fn script_blocks(source: &[u8]) -> Vec<ScriptBlock> {
    let lower: Vec<u8> = source.iter().map(|b| b.to_ascii_lowercase()).collect();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(pos) = find(&lower, b"<script", i) {
        let after = pos + b"<script".len();
        // `<scripts>` or `<script-setup>` are not script tags.
        match lower.get(after) {
            Some(b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') => {}
            _ => {
                i = after;
                continue;
            }
        }
        let Some(tag_end) = find(&lower, b">", after) else {
            break;
        };
        let attrs = &lower[after..tag_end];
        let lang = if contains_attr(attrs, b"tsx") {
            Lang::Tsx
        } else if contains_attr(attrs, b"ts") || contains_attr(attrs, b"typescript") {
            Lang::TypeScript
        } else {
            Lang::JavaScript
        };
        let content_start = tag_end + 1;
        let content_end = find(&lower, b"</script", content_start).unwrap_or(source.len());
        out.push(ScriptBlock {
            range: ByteRange {
                start: content_start as u32,
                end: content_end as u32,
            },
            lang,
        });
        i = content_end;
    }
    out
}

fn contains_attr(attrs: &[u8], lang: &[u8]) -> bool {
    for q in *b"\"'" {
        let mut pat = b"lang=".to_vec();
        pat.push(q);
        pat.extend_from_slice(lang);
        pat.push(q);
        if find(attrs, &pat, 0).is_some() {
            return true;
        }
    }
    false
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= hay.len() || needle.is_empty() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_python_and_reports_errors() {
        let ok = parse(Lang::Python, b"def f(x):\n    return x\n", 512).unwrap();
        assert!(!ok.is_partial());
        let bad = parse(Lang::Python, b"def f(x:\n    return x\n", 512).unwrap();
        assert!(!bad.error_ranges.is_empty());
    }

    #[test]
    fn all_grammars_load() {
        for (lang, src) in [
            (Lang::JavaScript, &b"const a = require('x'); a(1);"[..]),
            (Lang::TypeScript, b"let a: number = 1;"),
            (Lang::Tsx, b"const e = <div className='x'>{a}</div>;"),
        ] {
            let p = parse(lang, src, 512).unwrap();
            assert!(!p.is_partial(), "{lang:?}");
        }
    }

    #[test]
    fn depth_limit_cuts_deep_nesting() {
        let src = format!("x = {}1{}\n", "(".repeat(300), ")".repeat(300));
        let p = parse(Lang::Python, src.as_bytes(), 64).unwrap();
        assert!(!p.depth_cutoffs.is_empty());
    }

    /// The ERROR/MISSING ranges and the cut-offs of a tree, read by entering every node.
    fn scan_every_node(tree: &Tree, max_depth: u32) -> (Vec<ByteRange>, Vec<ByteRange>) {
        fn visit(
            node: tree_sitter::Node<'_>,
            left: u32,
            errors: &mut Vec<ByteRange>,
            cutoffs: &mut Vec<ByteRange>,
        ) {
            if node.is_error() || node.is_missing() {
                errors.push(range_of(&node));
            } else if left == 0 {
                cutoffs.push(range_of(&node));
            } else {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    visit(child, left - 1, errors, cutoffs);
                }
            }
        }
        let (mut errors, mut cutoffs) = (Vec::new(), Vec::new());
        visit(tree.root_node(), max_depth, &mut errors, &mut cutoffs);
        (merge(errors), merge(cutoffs))
    }

    #[test]
    fn subtrees_that_are_not_entered_hold_no_error_and_no_cut_off() {
        let python = "@app.route('/a')\ndef f(x, *, y=1):\n    if x and (y or [1, {2: g(x)}]):\n        \
                      return f'{x} b' + \"c\"  # d\n    with open(x) as h:\n        h.write(y)\n";
        let script = "class A extends B { #p = 1; m({ a, b: [c] }) { return a?.b(`t ${c + 1}`) ?? 2; } }\n\
                      for (const x of y) { if (x) { z(x, (a) => { a.b = x; }); } else k(); } // e\n";
        for (lang, src) in [
            (Lang::Python, python),
            (Lang::JavaScript, script),
            (Lang::TypeScript, script),
            (Lang::Tsx, script),
        ] {
            // Whole, and broken off at every byte.
            for end in 0..=src.len() {
                for max_depth in [0, 1, 3, 6, 9, 14, 512] {
                    let parsed = parse(lang, &src.as_bytes()[..end], max_depth).unwrap();
                    let expected = scan_every_node(parsed.tree(), max_depth);
                    let found = (parsed.error_ranges, parsed.depth_cutoffs);
                    assert_eq!(found, expected, "{lang:?} up to {end}, depth {max_depth}");
                }
            }
        }
    }

    #[test]
    fn scans_refuse_known_abort_triggers_before_parsing() {
        let mut src = String::new();
        for depth in 0..600 {
            src.push_str(&" ".repeat(depth));
            src.push_str("if x:\n");
        }
        src.push_str(&" ".repeat(600));
        src.push_str("y = 'text'\n");
        let kind = FileKind::Source(Lang::Python);
        match parse_file_with(kind, src.as_bytes(), &ParseLimits::depth(512)) {
            Err(ParseError::Refused(r)) => assert_eq!(r.check, "python-indentation"),
            Err(e) => panic!("expected a refusal, got {e}"),
            Ok(_) => panic!("expected a refusal, got a tree"),
        }
        let ok = parse_file_with(kind, b"x = 1\n", &ParseLimits::depth(512)).unwrap();
        assert_eq!(ok.len(), 1);
    }

    #[test]
    fn a_passed_deadline_stops_the_parse() {
        let limits = ParseLimits {
            max_depth: 512,
            deadline: Some(Instant::now()),
        };
        let r = parse_file_with(FileKind::Source(Lang::JavaScript), b"let a = 1;", &limits);
        assert!(matches!(r, Err(ParseError::TimedOut)));
    }

    #[test]
    fn a_long_parse_stops_shortly_after_its_deadline() {
        let src = "function f(a) { return [a, a + 1, g(a, 'x'), { k: a }]; }\n".repeat(60_000);
        let started = Instant::now();
        let limits = ParseLimits {
            max_depth: 512,
            deadline: Some(started + std::time::Duration::from_millis(5)),
        };
        let r = parse_file_with(FileKind::Source(Lang::JavaScript), src.as_bytes(), &limits);
        assert!(
            matches!(r, Err(ParseError::TimedOut)),
            "parse finished in time"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        // Without a deadline the same input parses.
        let full = parse_file_with(
            FileKind::Source(Lang::JavaScript),
            src.as_bytes(),
            &ParseLimits::depth(512),
        )
        .unwrap();
        assert!(!full[0].is_partial());
    }

    #[test]
    fn vue_script_blocks_keep_absolute_positions() {
        let src =
            b"<template><div/></template>\n<script lang=\"ts\">\nconst a: number = 1;\n</script>\n";
        let units = parse_file(FileKind::Vue, src, 512).unwrap();
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].lang, Lang::TypeScript);
        let root = units[0].root();
        let decl = root.named_child(0).unwrap();
        let sp = span(&decl);
        assert_eq!(sp.start_line, 3);
        assert_eq!(text(&decl, src), "const a: number = 1;");
    }
}
