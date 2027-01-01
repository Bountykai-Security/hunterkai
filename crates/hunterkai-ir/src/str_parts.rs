//! The parts of a string while a lowerer puts them together.

use crate::{StrPart, ValueId};

/// String parts under construction. Literal text next to literal text is one part: it is
/// collected here and becomes a [`Text`](crate::Text) once, when the part is complete.
#[derive(Clone, Debug, Default)]
pub struct StrParts {
    parts: Vec<StrPart>,
    /// The literal text since the last value.
    literal: String,
}

impl StrParts {
    /// Append literal text.
    pub fn lit(&mut self, text: &str) {
        self.literal.push_str(text);
    }

    /// Append literal text to a part of at most `most` bytes: what is past them is left out, at
    /// a character's end. True when text was left out.
    pub fn lit_up_to(&mut self, text: &str, most: usize) -> bool {
        if text.is_empty() || self.literal.len() >= most {
            return !text.is_empty();
        }
        self.literal.push_str(text);
        let cut = self.literal.len() > most;
        if cut {
            self.literal
                .truncate(self.literal.floor_char_boundary(most));
        }
        cut
    }

    /// Append a value.
    pub fn val(&mut self, value: ValueId) {
        self.end_literal();
        self.parts.push(StrPart::Val { value });
    }

    /// The text of a string without a value in it.
    pub fn text(&self) -> Option<&str> {
        self.parts.is_empty().then_some(self.literal.as_str())
    }

    /// The parts put together.
    pub fn into_parts(mut self) -> Vec<StrPart> {
        self.end_literal();
        self.parts
    }

    fn end_literal(&mut self) {
        if !self.literal.is_empty() {
            self.parts.push(StrPart::Lit {
                text: self.literal.as_str().into(),
            });
            self.literal.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lit(text: &str) -> StrPart {
        StrPart::Lit { text: text.into() }
    }

    #[test]
    fn literal_text_side_by_side_is_one_part() {
        let mut p = StrParts::default();
        p.lit("a");
        p.lit("");
        p.lit("b");
        assert_eq!(p.text(), Some("ab"));
        p.val(3);
        p.val(4);
        assert_eq!(p.text(), None);
        p.lit("c");
        p.lit("d");
        assert_eq!(
            p.into_parts(),
            vec![
                lit("ab"),
                StrPart::Val { value: 3 },
                StrPart::Val { value: 4 },
                lit("cd")
            ]
        );
        assert_eq!(StrParts::default().text(), Some(""));
        assert!(StrParts::default().into_parts().is_empty());
    }

    #[test]
    fn a_capped_literal_ends_with_a_whole_character() {
        let mut p = StrParts::default();
        assert!(!p.lit_up_to("abc", 5));
        assert!(p.lit_up_to("dλ", 5));
        assert_eq!(p.text(), Some("abcd"));
        assert!(p.lit_up_to("ef", 5));
        assert_eq!(p.text(), Some("abcde"));
        assert!(!p.lit_up_to("", 5));
        assert!(p.lit_up_to("g", 5));
        assert_eq!(p.text(), Some("abcde"));
    }
}
