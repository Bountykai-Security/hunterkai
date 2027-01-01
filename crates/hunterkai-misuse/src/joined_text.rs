//! The texts that code writes in several string literals.
//!
//! `"Bearer " + "..."`, and literals side by side (`"mysql -pab" "cd -e"`), are one text for the
//! program. A credential can begin in one literal and end in another, and a name can stand in one
//! and its value in the next, where the bytes of the file show neither. [`joined_texts`] gives
//! each of these texts in one piece, and [`JoinedText::place`] tells where its bytes stand in the
//! file.
//!
//! Only literals are joined. What a variable holds, and what `join`, `concat` or a format puts
//! together, is not followed.

use std::ops::Range;

use hunterkai_parse::Node;

use crate::context::{FileContext, UnitContext};
use crate::nodes::{KindSet, of_kinds};
use crate::syntax::{named_children, unwrap_expr};

/// Most bytes in front of a text that are read with it: the name it is given to, for one.
const MAX_CONTEXT: usize = 200;

/// A text written in several literals, with what stands in front of it.
#[derive(Default)]
pub(crate) struct JoinedText {
    /// The text without the quotes in it, up to its closing quote.
    pub bytes: Vec<u8>,
    /// Where each part starts in `bytes`, and where it stands in the file.
    parts: Vec<(usize, usize)>,
}

impl JoinedText {
    /// Add what `file` holds at `part`.
    fn add(&mut self, file: &[u8], part: Range<usize>) {
        self.parts.push((self.bytes.len(), part.start));
        self.bytes
            .extend_from_slice(file.get(part).unwrap_or_default());
    }

    /// Where the byte at `at` stands in the file.
    pub(crate) fn place(&self, at: usize) -> usize {
        let after = self.parts.partition_point(|(start, _)| *start <= at);
        match after.checked_sub(1).and_then(|i| self.parts.get(i)) {
            Some((start, place)) => place + (at - start),
            None => at,
        }
    }

    /// What the file holds from the first to the last byte of `range`, the quotes between them
    /// included.
    pub(crate) fn place_of(&self, range: &Range<usize>) -> Range<usize> {
        let start = self.place(range.start);
        let end = self.place(range.end.saturating_sub(1)) + 1;
        start..end.max(start)
    }
}

/// A string literal, by the places of its parts in the file.
struct Literal {
    /// Its quotes, without the letters in front of the first one.
    open: Range<usize>,
    close: Range<usize>,
    /// Its text up to the first expression in it, and after the last one. Both are all of its text
    /// when it holds none.
    head: Range<usize>,
    tail: Range<usize>,
}

impl Literal {
    /// The literal `node` is, or `None` when it is something else or its end is missing.
    fn of(node: Node<'_>) -> Option<Literal> {
        if !matches!(node.kind(), "string" | "template_string") {
            return None;
        }
        let mut cursor = node.walk();
        let mut parts = node.children(&mut cursor);
        let mut close = parts.next()?;
        let start = close.end_byte();
        let (mut head_end, mut tail_start) = (None, start);
        for part in parts {
            if matches!(part.kind(), "interpolation" | "template_substitution") {
                head_end.get_or_insert(part.start_byte());
                tail_start = part.end_byte();
            }
            close = part;
        }
        let close = matches!(close.kind(), "string_end" | "\"" | "'" | "`")
            .then(|| close.byte_range())
            .filter(|quote| !quote.is_empty() && quote.start >= tail_start)?;
        Some(Literal {
            open: start.checked_sub(close.len())?..start,
            head: start..head_end.unwrap_or(close.start),
            tail: tail_start..close.start,
            close,
        })
    }

    /// True when the literal holds no expression.
    fn is_whole(&self) -> bool {
        self.head == self.tail
    }
}

fn is_operation(kind: &str) -> bool {
    matches!(kind, "binary_operator" | "binary_expression")
}

/// The nodes that can join literals.
static JOINS: KindSet = KindSet::new(|kind| kind == "concatenated_string" || is_operation(kind));

/// The operands of a `+`.
fn sum(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if !is_operation(node.kind()) || node.child_by_field_name("operator")?.kind() != "+" {
        return None;
    }
    Some((
        node.child_by_field_name("left")?,
        node.child_by_field_name("right")?,
    ))
}

/// The literal that the text of `node` ends with (`last`) or begins with.
fn literal_at(node: Node<'_>, last: bool) -> Option<Literal> {
    let mut node = unwrap_expr(node);
    while let Some((left, right)) = sum(node) {
        node = unwrap_expr(if last { right } else { left });
    }
    if node.kind() == "concatenated_string" {
        let parts = named_children(node);
        let part = if last { parts.last() } else { parts.first() };
        node = *part?;
    }
    Literal::of(node)
}

/// Where the quotes of `bytes` stand.
fn quote_places(bytes: &[u8]) -> Vec<usize> {
    let is_quote = |(_, b): &(usize, &u8)| matches!(**b, b'"' | b'\'' | b'`');
    let places = bytes.iter().enumerate().filter(is_quote);
    places.map(|(at, _)| at).collect()
}

/// Can two literals stand in `range`? They have four quotes at least.
fn holds_two_literals(quotes: &[usize], range: Range<usize>) -> bool {
    let first = quotes.partition_point(|at| *at < range.start);
    quotes.get(first + 3).is_some_and(|at| *at < range.end)
}

/// The pairs of literals that `node` itself joins: of each, the first one's text goes on in the
/// second one.
fn pairs_at(node: Node<'_>, out: &mut Vec<(Literal, Literal)>) {
    if node.kind() == "concatenated_string" {
        for pair in named_children(node).windows(2) {
            if let [first, second] = pair
                && let Some(pair) = Literal::of(*first).zip(Literal::of(*second))
            {
                out.push(pair);
            }
        }
    } else if let Some((left, right)) = sum(node)
        && let Some(pair) = literal_at(left, true).zip(literal_at(right, false))
    {
        out.push(pair);
    }
}

/// The pairs of literals joined in a unit. The tree is read where two literals can stand, and
/// every literal is looked at a few times at most: it is the last one of a single left operand,
/// and the first one of a single right operand.
fn collect_pairs(unit: &UnitContext<'_>, quotes: &[usize], out: &mut Vec<(Literal, Literal)>) {
    if let Some(nodes) = unit.nodes() {
        let joins = of_kinds(nodes, &JOINS).filter_map(|at| nodes.node(at));
        for node in joins.filter(|n| holds_two_literals(quotes, n.byte_range())) {
            pairs_at(node, out);
        }
        return;
    }
    let mut cursor = unit.parsed.root().walk();
    loop {
        let node = cursor.node();
        if holds_two_literals(quotes, node.byte_range()) {
            pairs_at(node, out);
            if cursor.goto_first_child() {
                continue;
            }
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return;
            }
        }
    }
}

/// Where what stands in front of the text at `start` is read from: at most [`MAX_CONTEXT`] bytes
/// before it, at the end of a word, and nothing before `read_to`.
fn context_start(bytes: &[u8], read_to: usize, start: usize) -> usize {
    let from = start.saturating_sub(MAX_CONTEXT);
    if from <= read_to {
        return read_to.min(start);
    }
    let in_word = |b: &&u8| b.is_ascii_alphanumeric() || matches!(**b, b'_' | b'-' | b'.' | b'$');
    let before = bytes.get(from..start).unwrap_or_default();
    from + before.iter().take_while(in_word).count()
}

/// The texts that the code of `file` writes in several literals, one at a time and in file order.
/// All of them together are no longer than the file.
pub(crate) fn joined_texts(file: &FileContext<'_>) -> impl Iterator<Item = JoinedText> {
    let mut pairs = Vec::new();
    if !file.units.is_empty() {
        let quotes = quote_places(file.bytes);
        for unit in &file.units {
            collect_pairs(unit, &quotes, &mut pairs);
        }
    }
    pairs.sort_by_key(|(from, _)| from.close.start);
    let mut pairs = pairs.into_iter().peekable();
    let mut read_to = 0;
    std::iter::from_fn(move || {
        let (first, mut last) = pairs.next()?;
        let context = context_start(file.bytes, read_to, first.tail.start);
        let mut text = JoinedText::default();
        text.add(file.bytes, context..first.close.start);
        // A literal with an expression in it ends the text, and may begin another.
        while last.is_whole()
            && let Some((_, next)) = pairs.next_if(|(from, _)| from.close == last.close)
        {
            text.add(file.bytes, last.head);
            last = next;
        }
        text.add(file.bytes, last.head.clone());
        read_to = last.head.end;
        if last.is_whole() {
            // The quote that begins the text ends it, whichever its last literal has.
            text.add(file.bytes, first.open);
            read_to = last.close.end;
        }
        Some(text)
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::context::UnitContext;
    use hunterkai_core::FileKind;

    /// The joined texts of a file, and the place of the last byte of each.
    fn joined(path: &str, src: &str) -> Vec<(String, usize)> {
        let kind = FileKind::from_path(path);
        let units = hunterkai_parse::parse_file(kind, src.as_bytes(), 512).unwrap();
        let file = FileContext {
            bytes: src.as_bytes(),
            units: units
                .iter()
                .map(|p| UnitContext::new(p, src.as_bytes()))
                .collect(),
            answers: &[],
            path,
        };
        joined_texts(&file)
            .map(|t| {
                let last = t.place(t.bytes.len() - 2);
                (String::from_utf8(t.bytes).unwrap(), last)
            })
            .collect()
    }

    #[test]
    fn literals_are_joined_where_the_program_joins_them() {
        for (path, src, text) in [
            ("a.py", "x = 'ab' + 'cd'\n", "x = 'abcd'"),
            ("a.py", "x = ('ab'  # note\n     b\"cd\")\n", "x = ('abcd'"),
            ("a.py", "x = 'a' 'b' + ('c' + r'd') + 'e'\n", "x = 'abcde'"),
            ("a.py", "x = f'{n} ab' + 'cd'\n", "x = f'{n} abcd'"),
            ("a.py", "x = '''ab''' + \"cd\"\n", "x = '''abcd'''"),
            ("a.js", "x = 'ab' + \"cd\" + `ef`;\n", "x = 'abcdef'"),
            (
                "a.ts",
                "const x: string = 'ab' +\n  'cd';\n",
                "const x: string = 'abcd'",
            ),
        ] {
            let last = src.rfind(|c: char| "def".contains(c)).unwrap();
            let shown: Vec<(String, usize)> = joined(path, src);
            assert_eq!(shown.len(), 1, "{src}: {shown:?}");
            assert_eq!(shown[0].0, text, "{src}");
            if text.ends_with("'") && !text.ends_with("'''") {
                assert_eq!(shown[0].1, last, "{src}");
            }
        }
        for (path, src) in [
            ("a.py", "x = 'ab' + y + 'cd'\n"),
            ("a.py", "x = ['ab', 'cd']\n'ef'\n"),
            ("a.py", "x = 'ab' * 2 + 'cd' % y\n"),
            ("a.js", "x = 'ab' - 'cd'; y = ['ab', 'cd'].join('');\n"),
        ] {
            assert!(joined(path, src).is_empty(), "{src}");
        }
    }

    #[test]
    fn an_expression_in_a_literal_ends_a_text() {
        let texts = |path: &str, src: &str| -> Vec<String> {
            joined(path, src)
                .into_iter()
                .map(|(text, _)| text)
                .collect()
        };
        assert_eq!(
            texts("a.py", "x = 'ab' + f'cd{n}ef' + 'gh'\n"),
            ["x = 'abcd", "{n}efgh'"]
        );
        // The texts in an expression of a literal are texts of their own.
        assert_eq!(
            texts("a.js", "x = `ab${'c' + 'd'}ef` + 'gh';\n"),
            ["x = `ab${'cd'", "}efgh`"]
        );
    }

    #[test]
    fn a_text_is_read_with_what_stands_in_front_of_it() {
        // Up to the end of a word, and up to the text before.
        let name = "n".repeat(MAX_CONTEXT);
        let src = format!("{name} = 'ab' + 'cd'; y = 'ef' + 'gh'\n");
        let texts: Vec<String> = joined("a.js", &src).into_iter().map(|(t, _)| t).collect();
        assert_eq!(texts, [" = 'abcd'", "; y = 'efgh'"]);
        assert_eq!(context_start(b"ab cd ef", 0, 8), 0);
        assert_eq!(context_start(b"ab cd ef", 4, 8), 4);
        assert_eq!(context_start(b"ab", 9, 1), 1);
    }

    #[test]
    fn two_literals_stand_where_four_quotes_do() {
        let quotes = quote_places(b"  \"'   `  '  \"");
        assert_eq!(quotes, [2, 3, 7, 10, 13]);
        for range in [0..20, 2..11, 3..14] {
            assert!(holds_two_literals(&quotes, range.clone()), "{range:?}");
        }
        for range in [0..10, 3..13, 10..20, 20..30, 5..5] {
            assert!(!holds_two_literals(&quotes, range.clone()), "{range:?}");
        }
        // The shortest texts in two literals.
        assert_eq!(joined("a.py", "'' ''\n").len(), 1);
        assert_eq!(joined("a.js", "''+''").len(), 1);
    }

    #[test]
    fn a_range_covers_what_stands_between_its_ends() {
        let mut text = JoinedText::default();
        for part in [0..7, 12..14, 4..5] {
            text.add(b"x = 'ab' + 'cd'", part);
        }
        assert_eq!(text.bytes, b"x = 'abcd'");
        assert_eq!(text.place_of(&(5..9)), 5..14);
        assert_eq!(text.place_of(&(5..7)), 5..7);
        assert_eq!(text.place_of(&(7..9)), 12..14);
        assert_eq!(text.place_of(&(3..3)), 3..3);
    }
}
