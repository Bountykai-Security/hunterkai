//! Replacements after which a text, taken for a regular expression, matches itself and nothing
//! else.
//!
//! A program that puts a text into a pattern first writes a backslash before each character with
//! a meaning there (`text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")`), or takes these characters out
//! (`re.sub(r"[^\w ]", "", text)`). ECMAScript lists them (`SyntaxCharacter`):
//! `^ $ \ . * + ? ( ) [ ] { } |`. `]` and `}` only end what `[` and `{` begin, so a call that leaves
//! those two alone does enough.
//!
//! Which calls replace every match is spec data (`character_replacements`). The pattern of the
//! call must be a constant that matches each of the characters on its own: one class, or several
//! single characters with `|` between them, and at most a group around all of it. A backslash
//! must come before every match, so a match is one character then and no run of them. It must be
//! no letter and no digit either, for these have no meaning until a backslash gives them one
//! (`\S`, `\1`). Any other call is not read: its result may be any pattern.

use hunterkai_core::LangFamily;
use hunterkai_ir::{Call, Const, ValueKind};
use hunterkai_specs::ArgRef;
use hunterkai_specs::replacements::{CharacterReplacement, ReplacementForm};

use super::{Atom, Chars, Replacements, argument, callee_path, escape, is_plain};

/// The characters with a meaning in a regular expression, but for the two that only end what
/// another one began.
const SPECIAL: [char; 12] = ['^', '$', '\\', '.', '*', '+', '?', '(', ')', '[', '{', '|'];

/// One answer for each ASCII character.
type PerAscii = [bool; 128];

/// What an expression matches that matches single characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Singles {
    matched: PerAscii,
    /// A match may be several characters.
    runs: bool,
    /// A group holds each match.
    captured: bool,
}

impl Replacements<'_, '_> {
    /// True when the text call `gc` gives matches nothing but itself where it is taken for a
    /// regular expression, whatever text the call was given.
    pub(crate) fn gives_a_literal(&mut self, gc: u32) -> bool {
        let prog = self.env.prog;
        let (Some(info), Some(&g)) = (self.calls.get(gc as usize), prog.call_fn.get(gc as usize))
        else {
            return false;
        };
        let Some(fam) = prog.family_of_fn(g) else {
            return false;
        };
        // A call that may run code of the scan may do anything.
        if info.callee_paths.is_empty() || !info.targets.is_empty() || info.ctor_default {
            return false;
        }
        let call = prog.call(gc);
        info.callee_paths.iter().all(|&p| {
            let path = callee_path(self.t, call, p);
            let rows = self.env.specs.character_replacements(fam, &path);
            !self.is_patched(&path)
                && rows
                    .into_iter()
                    .any(|(i, row)| self.row_gives_a_literal(fam, g, call, i, row))
        })
    }

    fn row_gives_a_literal(
        &mut self,
        fam: LangFamily,
        g: u32,
        call: &Call,
        index: usize,
        row: &CharacterReplacement,
    ) -> bool {
        // The arguments the row names, and no other: a count or a flag may replace less.
        let positions = [&row.text, &row.replaced]
            .into_iter()
            .filter_map(|a| match a {
                ArgRef::Pos(i) => Some(*i),
                ArgRef::Name(_) => None,
            });
        let count = positions.chain(row.replacement).max().map_or(0, |i| i + 1);
        if row.form != ReplacementForm::Pattern
            || call.args.len() != count as usize
            || !call.args.iter().all(is_plain)
        {
            return false;
        }
        self.steps = 0;
        let node = |a: &ArgRef| argument(call, a).and_then(|v| self.env.prog.node(g, v));
        let (Some(replaced), Some(put)) = (
            node(&row.replaced),
            row.replacement.and_then(|i| node(&ArgRef::Pos(i))),
        ) else {
            return false;
        };
        let Some(put) = self.constant_text(put) else {
            return false;
        };
        let Some((pattern, true)) = self.pattern_text(fam, index, replaced) else {
            return false;
        };
        let expression = self.constant(replaced);
        let expression = expression.and_then(|n| self.env.prog.value(n));
        let any_case = match expression.map(|v| &v.kind) {
            Some(ValueKind::Const {
                value: Const::Regex(regex),
            }) => regex.flags.contains('i'),
            _ => false,
        };
        single_characters(&pattern, any_case).is_some_and(|s| {
            s.matches_every_special()
                && (!put.contains(SPECIAL)
                    || !s.runs && !s.may_match_a_word() && puts_a_backslash(fam, &put, s.captured))
        })
    }
}

impl Singles {
    fn matches_every_special(&self) -> bool {
        (0u8..)
            .zip(self.matched)
            .all(|(c, m)| m || !SPECIAL.contains(&char::from(c)))
    }

    /// True when a match may be a letter or a digit.
    fn may_match_a_word(&self) -> bool {
        (0u8..)
            .zip(self.matched)
            .any(|(c, m)| m && c.is_ascii_alphanumeric())
    }
}

/// True for a replacement that is a backslash and the match (`"\\$&"` in JavaScript, `r"\\\g<0>"`
/// in Python), or the group around it when there is one.
fn puts_a_backslash(fam: LangFamily, put: &str, captured: bool) -> bool {
    let (whole, group) = match fam {
        LangFamily::Js => (r"\$&", r"\$1"),
        LangFamily::Python => (r"\\\g<0>", r"\\\1"),
    };
    put == whole || captured && put == group
}

/// What a regular expression matches, when each of its matches is one character or a run of
/// such characters, with `any_case` whether a letter is small or not. None for any other
/// expression.
fn single_characters(pattern: &str, any_case: bool) -> Option<Singles> {
    let (alternatives, captured) = match pattern.strip_prefix('(') {
        Some(group) => {
            let group = group.strip_suffix(')')?;
            match group.strip_prefix("?:") {
                Some(alternatives) => (alternatives, false),
                None => (group, true),
            }
        }
        None => (pattern, false),
    };
    let mut chars = alternatives.chars().peekable();
    let mut out = Singles {
        matched: [false; 128],
        runs: false,
        captured,
    };
    loop {
        let one = match chars.next()? {
            '[' => class(&mut chars, any_case)?,
            '\\' => in_case(matches(escape(&mut chars)?), any_case),
            '.' => [true; 128],
            '^' | '$' | '*' | '+' | '?' | '(' | ')' | '{' | '}' | '|' | ']' => return None,
            c => in_case(matches(Atom::One(c)), any_case),
        };
        out.matched = either(out.matched, one);
        if chars.peek() == Some(&'+') {
            chars.next();
            out.runs = true;
        }
        match chars.next() {
            None => return Some(out),
            Some('|') => {}
            Some(_) => return None,
        }
    }
}

/// The answer for each ASCII character.
fn per_ascii(f: impl Fn(char) -> bool) -> PerAscii {
    std::array::from_fn(|i| u8::try_from(i).is_ok_and(|c| f(char::from(c))))
}

fn either(a: PerAscii, b: PerAscii) -> PerAscii {
    std::array::from_fn(|i| a[i] || b[i])
}

/// With `any_case`, a small letter is matched with its capital one, and the other way round.
fn in_case(matched: PerAscii, any_case: bool) -> PerAscii {
    let has = |c: char| matched.get(c as usize) == Some(&true);
    per_ascii(|c| {
        has(c) || any_case && (has(c.to_ascii_lowercase()) || has(c.to_ascii_uppercase()))
    })
}

fn matches(atom: Atom) -> PerAscii {
    let of_shorthand = |letter: char, c: char| match letter {
        'w' => c.is_ascii_alphanumeric() || c == '_',
        'd' => c.is_ascii_digit(),
        _ => c.is_ascii_whitespace() || c == '\u{b}',
    };
    match atom {
        Atom::One(one) => per_ascii(|c| c == one),
        Atom::Shorthand(letter) => per_ascii(|c| of_shorthand(letter, c)),
        Atom::NegatedShorthand(letter) => per_ascii(|c| !of_shorthand(letter, c)),
    }
}

/// The rest of a character class after its `[`.
fn class(chars: &mut Chars<'_>, any_case: bool) -> Option<PerAscii> {
    let negated = chars.peek() == Some(&'^');
    if negated {
        chars.next();
    }
    // `[]` is an empty class in JavaScript, and starts a class holding `]` in Python.
    if chars.peek() == Some(&']') {
        return None;
    }
    let atom = |c: char, chars: &mut Chars<'_>| match c {
        '\\' => escape(chars),
        c => Some(Atom::One(c)),
    };
    let mut out = [false; 128];
    loop {
        let first = match chars.next()? {
            ']' => break,
            c => atom(c, chars)?,
        };
        out = either(out, matches(first));
        if chars.peek() != Some(&'-') {
            continue;
        }
        chars.next();
        match chars.next()? {
            // A `-` at the end is itself, and has no meaning outside of a class.
            ']' => break,
            c => {
                let last = atom(c, chars)?;
                out = either(out, matches(last));
                if let (Atom::One(a), Atom::One(b)) = (first, last) {
                    if a > b {
                        return None;
                    }
                    out = either(out, per_ascii(|c| (a..=b).contains(&c)));
                }
            }
        }
    }
    let out = in_case(out, any_case);
    Some(if negated { out.map(|m| !m) } else { out })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_matched(pattern: &str) -> bool {
        single_characters(pattern, false).is_some_and(|s| s.matches_every_special())
    }

    #[test]
    fn expressions_that_match_every_special_character_are_told_apart() {
        for pattern in [
            r"[.*+?^${}()|[\]\\]",
            r"[\\^$.*+?()[{|]",
            r"[-\/\\^$*+?.()|[\]{}]",
            r"([.*+?^${}()|[\]\\])",
            r"(?:[.*+?^${}()|[\]\\])",
            r"[^\w\s]",
            r"[^a-zA-Z0-9 _-]+",
            r"\W",
            r"[\W_]",
            r"[ -/]|[:-@]|[\[-`]|[{-~]",
            r"\.|\*|\+|\?|\^|\$|\{|\(|\)|\||\[|\\",
        ] {
            assert!(all_matched(pattern), "{pattern}");
        }
        for pattern in [
            // One is missing: the dot, the star, the backslash, the bar, the opening bracket.
            r"[*+?^${}()|[\]\\]",
            r"[.+?^${}()|[\]\\]",
            r"[.*+?^${}()|[\]]",
            r"[.*+?^${}()[\]\\]",
            r"[.*+?^${}()|\]\\]",
            r"[^\w.]",
            r"[^\w\s*]",
            r"\w",
            r"[a-z]",
            // Not every occurrence is matched.
            r"^[.*+?^${}()|[\]\\]",
            r"[.*+?^${}()|[\]\\]$",
            r"[.*+?^${}()|[\]\\]{2}",
            r"[.*+?^${}()|[\]\\]?",
            r"([.*+?^${}()|[\]\\])(?=x)",
            r"([.*+?^${}()|[\]\\])+",
            "",
            "[",
            "(",
            "()",
            r"[]\W]",
            r"[z-a]|\W",
        ] {
            assert!(!all_matched(pattern), "{pattern}");
        }
    }

    #[test]
    fn a_backslash_gives_a_letter_or_a_digit_a_meaning() {
        let may = |pattern: &str, any_case| {
            let singles = single_characters(pattern, any_case).unwrap();
            assert!(singles.matches_every_special(), "{pattern}");
            singles.may_match_a_word()
        };
        for pattern in [
            r"[^a-z0-9]",
            r"[^a-zA-Z]",
            ".",
            r"\S",
            r"\D",
            r"[\WS]",
            r"\W|1",
        ] {
            assert!(may(pattern, false), "{pattern}");
        }
        for pattern in [
            r"[^a-zA-Z0-9]",
            r"[^A-Za-z0-9 _-]",
            r"\W",
            r"[^\w\s]",
            r"[\W_]",
            r"[.*+?^${}()|[\]\\]",
        ] {
            assert!(!may(pattern, false), "{pattern}");
        }
        // The expression takes a small letter and its capital one for the same.
        assert!(!may(r"[^a-z0-9]", true) && may(r"[^b-z0-9]", true) && may(r"\W|A", true));
    }

    #[test]
    fn a_backslash_belongs_before_each_character() {
        let of = |pattern: &str| single_characters(pattern, false).unwrap();
        assert!(of(r"\W+").runs && !of(r"\W").runs);
        assert!(of(r"(\W)").captured && !of(r"(?:\W)").captured && !of(r"\W").captured);
        let js = |put: &str, captured| puts_a_backslash(LangFamily::Js, put, captured);
        assert!(js(r"\$&", false) && js(r"\$1", true));
        for (put, captured) in [
            (r"\$1", false),
            ("$&", true),
            (r"\\$&", true),
            (r"\$2", true),
        ] {
            assert!(!js(put, captured), "{put}");
        }
        let python = |put: &str, captured| puts_a_backslash(LangFamily::Python, put, captured);
        assert!(python(r"\\\g<0>", false) && python(r"\\\1", true));
        for (put, captured) in [(r"\\\1", false), (r"\1", true), (r"\\1", true)] {
            assert!(!python(put, captured), "{put}");
        }
    }
}
