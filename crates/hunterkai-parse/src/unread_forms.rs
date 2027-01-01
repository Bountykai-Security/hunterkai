//! Forms of correct JavaScript and TypeScript that the grammars do not read.
//!
//! Three everyday forms leave an error in the tree of correct code:
//!
//! * a bare `&` in the text of JSX or in a string of a JSX tag (`<b>Save & close</b>`,
//!   `href="/list?page=2&all=1"`);
//! * type arguments before a template (`` sql<Row[]>`...` ``);
//! * type arguments with an import type before a call (`load<typeof import("./a")>()`).
//!
//! When the parse of a unit has an error, [`ReadableCopy::of`] makes a copy of the text, for the
//! parser alone and of the same length, in which each such `&` is another character and such type
//! arguments are spaces, up to the comments in them. The unit gets the tree of the copy only when
//! that tree is whole (it has no error at all and nothing is cut off by the depth limit) and
//! [`ReadableCopy::fits`]. It is read against the text of the file like any other tree, so every
//! string and every position is that of the file. The strings in the type arguments are not in the
//! tree, so they are given beside it.
//!
//! # Why the tree of the copy is the tree of the text
//!
//! The search for these places follows strings, comments, templates, regular expressions and JSX
//! by a few rules and can take code for text. That costs the second tree, never a right reading:
//!
//! * The character that stands for a bare `&` ([`AMPERSAND`]) can stand in text and nowhere in
//!   code. An operator `&` that was taken for text is an error in the copy, not another operator.
//! * Spaces are no error anywhere, so the tree has to show each place of type arguments between
//!   something that is called and its arguments. What stood there is a list of types by the
//!   grammar of TypeScript ([`types`]), which reads `a < b > (c)` as a call too, and only in
//!   TypeScript: `a < b && c > (d)` stays two comparisons, and so does all of it in JavaScript.
//! * The grammars have calls in types, where TypeScript has none. They read a bracket in the line
//!   after `a as typeof b` as part of the type, and the code in it is lost. A tree with such a call
//!   is not taken, wherever the call stands, so the unit still counts as read in part.
//!
//! The text before the first place is the same in both, so what stands there is read the same way,
//! and so on from place to place.

#[cfg(test)]
mod tests;
mod types;

use std::ops::Range;

use hunterkai_core::Lang;
use tree_sitter::{Tree, TreeCursor};

/// What stands for a bare `&` in the copy: a control character, which is part of any text and of
/// no token of the language.
const AMPERSAND: u8 = 0x01;

/// Most nodes of a tree with an error for which there is a second one (the tree of a file with
/// about thirty thousand lines), so that both fit into the memory of a worker.
const MAX_NODES: usize = 1 << 19;

/// The text of a file without the forms that the grammars do not read.
pub(crate) struct ReadableCopy {
    pub(crate) text: Vec<u8>,
    /// Where type arguments became spaces, in order.
    type_arguments: Vec<Range<usize>>,
    /// The strings in them, without their quotes.
    pub(crate) strings: Vec<Range<usize>>,
}

impl ReadableCopy {
    /// The copy for the unit of `source` whose tree is `tree`, or `None` when the unit holds none
    /// of the forms or is too large for a second tree.
    pub(crate) fn of(
        lang: Lang,
        source: &[u8],
        unit: Range<usize>,
        tree: &Tree,
    ) -> Option<ReadableCopy> {
        if lang == Lang::Python || tree.root_node().descendant_count() > MAX_NODES {
            return None;
        }
        let places = Search::places(lang, source.get(..unit.end)?, unit.start)?;
        if places.ampersands.is_empty() && places.type_arguments.is_empty() {
            return None;
        }
        let mut text = source.to_vec();
        for &at in &places.ampersands {
            *text.get_mut(at)? = AMPERSAND;
        }
        for code in places.types {
            for byte in text.get_mut(code)? {
                // Every line keeps its number.
                if !matches!(*byte, b'\n' | b'\r') {
                    *byte = b' ';
                }
            }
        }
        Some(ReadableCopy {
            text,
            type_arguments: places.type_arguments,
            strings: places.strings,
        })
    }

    /// Does the tree of the copy have every place of type arguments between something that is
    /// called and its arguments, and no call in a type?
    pub(crate) fn fits(&self, tree: &Tree) -> bool {
        let call_in_code = tree.language().id_for_node_kind("call_expression", true);
        let mut between: Vec<Range<usize>> = Vec::new();
        let mut cursor = tree.walk();
        loop {
            if is_call_in_type(&cursor, call_in_code) {
                return false;
            }
            let node = cursor.node();
            let callee = match node.kind() {
                "call_expression" => node.child_by_field_name("function"),
                "new_expression" => node.child_by_field_name("constructor"),
                _ => None,
            };
            // A place in the type arguments that a call has in the tree is none of its own.
            if let Some(callee) = callee
                && takes_type_arguments(callee.kind())
                && node.child_by_field_name("type_arguments").is_none()
                && let Some(arguments) = node.child_by_field_name("arguments")
            {
                between.push(callee.end_byte()..arguments.start_byte());
            }
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    between.sort_unstable_by_key(|b| b.start);
                    let mut between = between.iter();
                    return self.type_arguments.iter().all(|place| {
                        // Both are in order, and no two of either overlap.
                        between
                            .find(|b| b.end >= place.end)
                            .is_some_and(|b| b.start <= place.start)
                    });
                }
            }
        }
    }
}

/// Is this node a call in a type, `typeof a(b)` or `import("a").B(c)`? In the tree it has the name
/// of a call in code, and so has the call of a decorator, but each is a rule of its own in the
/// grammar. `call_in_code` is the id of the rule for code.
fn is_call_in_type(cursor: &TreeCursor<'_>, call_in_code: u16) -> bool {
    let node = cursor.node();
    if node.kind() != "call_expression" || node.grammar_id() == call_in_code {
        return false;
    }
    // `import("a")` alone is how an import type begins.
    let callee = node.child_by_field_name("function");
    if callee.is_none_or(|callee| callee.kind() == "import") {
        return false;
    }
    // `@a(b)` or `@(a(b))`.
    let mut above = cursor.clone();
    let decorates = above.goto_parent()
        && matches!(
            above.node().kind(),
            "decorator" | "parenthesized_expression"
        );
    !decorates
}

/// Are type arguments after this kind of expression those of a call? After another kind they
/// belong to a type in it (`a as B<C>`).
fn takes_type_arguments(callee: &str) -> bool {
    matches!(
        callee,
        "identifier"
            | "member_expression"
            | "subscript_expression"
            | "call_expression"
            | "new_expression"
            | "parenthesized_expression"
            | "non_null_expression"
            | "this"
            | "super"
    )
}

/// The places of a unit that a grammar does not read.
#[derive(Default)]
struct Places {
    /// Bare `&` characters in JSX text and in strings of JSX tags.
    ampersands: Vec<usize>,
    /// Type arguments, with their brackets.
    type_arguments: Vec<Range<usize>>,
    /// What stands between the comments in them.
    types: Vec<Range<usize>>,
    /// The strings in them, without their quotes.
    strings: Vec<Range<usize>>,
}

/// What the search is in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Within {
    /// Code up to a `}`: a block, an object, or the code in a template or in JSX.
    Braces,
    /// The text of a template.
    Template,
    /// A tag of JSX that begins an element.
    Tag,
    /// A tag of JSX that ends an element.
    EndTag,
    /// The text between the tags of an element.
    Element,
}

/// One pass over the text of a unit. What it reads a second time (type arguments that turn out to
/// be a comparison, a `/` that begins no regular expression) is paid from `steps`.
struct Search<'s> {
    lang: Lang,
    text: &'s [u8],
    at: usize,
    within: Vec<Within>,
    /// The code before this place ends a value: a `/` divides it, a `<` begins type arguments or
    /// compares it.
    after_value: bool,
    after_dot: bool,
    steps: usize,
    places: Places,
}

impl<'s> Search<'s> {
    /// The places in the text from `start` on, or `None` when the search takes too many steps.
    fn places(lang: Lang, text: &'s [u8], start: usize) -> Option<Places> {
        let mut search = Search {
            lang,
            text,
            at: start,
            within: Vec::new(),
            after_value: false,
            after_dot: false,
            steps: text.len().saturating_sub(start).saturating_mul(4) + 1024,
            places: Places::default(),
        };
        while let Some(byte) = search.byte(0) {
            match search.within.last() {
                None | Some(Within::Braces) => search.code(byte),
                Some(Within::Template) => search.template(byte),
                Some(Within::Tag | Within::EndTag) => search.tag(byte),
                Some(Within::Element) => search.element(byte),
            }
            if search.steps == 0 {
                return None;
            }
        }
        Some(search.places)
    }

    fn byte(&self, ahead: usize) -> Option<u8> {
        self.text.get(self.at + ahead).copied()
    }

    fn enter(&mut self, within: Within, skipped: usize) {
        self.within.push(within);
        self.at += skipped;
        self.after_value = false;
        self.after_dot = false;
    }

    fn pass(&mut self, bytes: usize, after_value: bool) {
        self.at += bytes;
        self.after_value = after_value;
        self.after_dot = false;
    }

    fn code(&mut self, byte: u8) {
        match byte {
            b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c => self.at += 1,
            b'/' => {
                if let Some(end) = comment_end(self.text, self.at) {
                    self.at = end;
                } else if self.after_value {
                    self.pass(1, false);
                } else {
                    self.regular_expression();
                }
            }
            b'"' | b'\'' => {
                let (end, _) = string_end(self.text, self.at);
                self.pass(end - self.at, true);
            }
            b'`' => self.enter(Within::Template, 1),
            b'{' => self.enter(Within::Braces, 1),
            b'}' => {
                self.within.pop();
                self.pass(1, false);
            }
            b')' | b']' => self.pass(1, true),
            b'<' => self.less_than(),
            // `a++ / b` divides, and so does `a! / b`.
            b'+' | b'-' if self.byte(1) == Some(byte) => self.at += 2,
            b'!' if self.byte(1) != Some(b'=') => self.at += 1,
            b'.' => {
                self.pass(1, false);
                self.after_dot = true;
            }
            _ if types::is_word_byte(byte) => {
                let rest = self.text.get(self.at..).unwrap_or_default();
                let length = rest.iter().take_while(|b| types::is_word_byte(**b)).count();
                let word = rest.get(..length).unwrap_or_default();
                let after_value = self.after_dot || !stands_before_a_value(word);
                self.pass(length, after_value);
            }
            _ => self.pass(1, false),
        }
    }

    fn template(&mut self, byte: u8) {
        match byte {
            b'\\' => self.at += 2,
            b'$' if self.byte(1) == Some(b'{') => self.enter(Within::Braces, 2),
            b'`' => {
                self.within.pop();
                self.pass(1, true);
            }
            _ => self.at += 1,
        }
    }

    /// The text between the tags of an element.
    fn element(&mut self, byte: u8) {
        match byte {
            b'{' => self.enter(Within::Braces, 1),
            b'<' if self.byte(1) == Some(b'/') => self.enter(Within::EndTag, 2),
            b'<' => self.enter(Within::Tag, 1),
            _ => {
                self.ampersand(self.at);
                self.at += 1;
            }
        }
    }

    fn tag(&mut self, byte: u8) {
        match byte {
            b'"' | b'\'' => {
                // No escapes, and it may go on in the next line.
                let from = self.at + 1;
                let rest = self.text.get(from..).unwrap_or_default();
                let length = rest.iter().take_while(|b| **b != byte).count();
                for at in from..from + length {
                    self.ampersand(at);
                }
                self.at = from + length + 1;
            }
            b'{' => self.enter(Within::Braces, 1),
            b'<' => {
                // A component with type arguments.
                let list = types::arguments(self.text, self.at, &mut self.steps);
                self.at = list.map_or(self.at + 1, |list| list.end);
            }
            b'/' => {
                if let Some(end) = comment_end(self.text, self.at) {
                    self.at = end;
                } else if self.byte(1) == Some(b'>') {
                    self.within.pop();
                    self.pass(2, true);
                } else {
                    self.at += 1;
                }
            }
            b'>' => {
                if self.within.pop() == Some(Within::Tag) {
                    self.enter(Within::Element, 1);
                } else {
                    if self.within.last() == Some(&Within::Element) {
                        self.within.pop();
                    }
                    self.pass(1, true);
                }
            }
            _ => self.at += 1,
        }
    }

    /// Note a `&` of JSX text, unless it begins a character reference such as `&amp;`.
    fn ampersand(&mut self, at: usize) {
        let rest = self.text.get(at..).unwrap_or_default();
        if rest.first() == Some(&b'&') && !begins_character_reference(rest) {
            self.places.ampersands.push(at);
        }
    }

    /// A `<` in code: an operator, type arguments, type parameters or the first tag of an element.
    fn less_than(&mut self) {
        if matches!(self.byte(1), Some(b'<' | b'=')) {
            return self.pass(2, false);
        }
        let is_typed = matches!(self.lang, Lang::TypeScript | Lang::Tsx);
        // `a?.<A>()` has type arguments after a dot.
        if self.after_value || self.after_dot {
            let list = is_typed.then(|| types::arguments(self.text, self.at, &mut self.steps));
            let Some(list) = list.flatten() else {
                return self.pass(1, false);
            };
            let is_unread = match list.before {
                Some(b'`') => true,
                Some(b'(') => list.has_import,
                _ => false,
            };
            if is_unread {
                self.places.type_arguments.push(self.at..list.end);
                self.places.types.extend(list.code);
                self.places.strings.extend(list.strings);
            }
            return self.pass(list.end - self.at, true);
        }
        let begins_name = |b: u8| b == b'>' || (types::is_word_byte(b) && !b.is_ascii_digit());
        if self.lang == Lang::TypeScript
            || !self.byte(1).is_some_and(begins_name)
            || (is_typed && types::begins_function(self.text, self.at, &mut self.steps))
        {
            return self.pass(1, false);
        }
        self.enter(Within::Tag, 1);
    }

    /// A `/` where a value can begin.
    fn regular_expression(&mut self) {
        let mut in_class = false;
        let mut at = self.at + 1;
        while let Some(byte) = self.text.get(at).copied() {
            match byte {
                b'\n' | b'\r' => break,
                b'\\' => at += 1,
                b'[' => in_class = true,
                b']' => in_class = false,
                b'/' if !in_class => return self.pass(at + 1 - self.at, true),
                _ => {}
            }
            at += 1;
        }
        self.steps = self.steps.saturating_sub(at - self.at);
        self.pass(1, false);
    }
}

/// Is this a word after which a value begins, so that a `/` opens a regular expression there and a
/// `<` an element?
fn stands_before_a_value(word: &[u8]) -> bool {
    matches!(
        word,
        b"await"
            | b"case"
            | b"default"
            | b"delete"
            | b"do"
            | b"else"
            | b"in"
            | b"instanceof"
            | b"of"
            | b"return"
            | b"throw"
            | b"typeof"
            | b"void"
            | b"yield"
    )
}

/// The place after the comment that begins at `at`, if one does.
fn comment_end(text: &[u8], at: usize) -> Option<usize> {
    let rest = text.get(at..)?;
    let length = if rest.starts_with(b"//") {
        rest.iter()
            .take_while(|b| !matches!(**b, b'\n' | b'\r'))
            .count()
    } else if rest.starts_with(b"/*") {
        let inside = rest.get(2..)?;
        let end = inside.windows(2).position(|two| two == b"*/");
        end.map_or(rest.len(), |end| end + 4)
    } else {
        return None;
    };
    Some(at + length)
}

/// The place after the string that begins at `at`, and whether it is closed: one that is not ends
/// with its line.
fn string_end(text: &[u8], at: usize) -> (usize, bool) {
    let quote = text.get(at).copied();
    let mut end = at + 1;
    while let Some(byte) = text.get(end).copied() {
        match byte {
            b'\n' | b'\r' => return (end, false),
            // A line break in a string is escaped, and one of two characters is one break.
            b'\\' if text.get(end + 1..).is_some_and(|r| r.starts_with(b"\r\n")) => end += 3,
            b'\\' => end += 2,
            _ => {
                end += 1;
                if Some(byte) == quote {
                    return (end, true);
                }
            }
        }
    }
    (text.len(), false)
}

/// Does the text begin with what the grammars read as a character reference: `&name;`, `&#38;` or
/// `&#x26;`?
fn begins_character_reference(text: &[u8]) -> bool {
    let (skipped, most, belongs): (usize, usize, fn(&u8) -> bool) = match text {
        [b'&', b'#', b'x' | b'X', ..] => (3, 6, u8::is_ascii_hexdigit),
        [b'&', b'#', ..] => (2, 5, u8::is_ascii_digit),
        _ => (1, 30, u8::is_ascii_alphabetic),
    };
    let rest = text.get(skipped..).unwrap_or_default();
    let length = rest
        .iter()
        .take(most + 1)
        .take_while(|b| belongs(b))
        .count();
    (1..=most).contains(&length) && rest.get(length) == Some(&b';')
}
