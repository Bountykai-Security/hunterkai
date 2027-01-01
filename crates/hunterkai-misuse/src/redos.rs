//! Nested-quantifier check for regex literals (JavaScript and Python syntax).
//!
//! A backtracking engine (V8 Irregexp, Python's `re`) takes exponential time on patterns such as
//! `^(a+)+$` when the input almost matches: the inner `a+` and the outer `+` can split the same
//! run of characters in exponentially many ways, and every split is tried before the match
//! fails. This module reports exactly that shape, and nothing broader:
//!
//! * a group with an unbounded quantifier (`*`, `+`, `{n,}`);
//! * whose body, in some alternative, consists of a single mandatory piece that is itself
//!   unbounded (`(a+)+`, `(\w+\s?)*`, `((a+)b?)+`), or of optional pieces one of which is
//!   unbounded (`(a*)*`);
//! * followed (in its sequence or an enclosing one) by something that can fail, such as `$` or
//!   a mandatory character; otherwise the first greedy attempt simply succeeds.
//!
//! Possessive quantifiers and atomic groups (`a++`, `(?>...)`) never backtrack and are exempt.
//! Alternation overlap (`(a|ab)+`) is not analysed: this check prefers silence to guesses.

use crate::reading::{self, Limit};

/// Longest pattern analysed, in characters.
const MAX_PATTERN: usize = 4096;
/// Deepest group nesting analysed; a pattern nested deeper is not checked, and the file gets a
/// capped row.
pub(crate) const MAX_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Quant {
    min: u32,
    /// None: unbounded.
    max: Option<u32>,
    possessive: bool,
}

#[derive(Debug)]
enum Kind {
    /// One character, class, `.` or escape class.
    Char,
    /// `^`, `$`, `\b` and other zero-width assertions that can fail.
    Assert,
    /// Inline flags `(?i)`: zero width, never fails.
    Flags,
    Backref,
    Group {
        alts: Vec<Vec<Atom>>,
        atomic: bool,
    },
}

#[derive(Debug)]
struct Atom {
    kind: Kind,
    quant: Option<Quant>,
}

impl Atom {
    fn min(&self) -> u32 {
        self.quant.map_or(1, |q| q.min)
    }

    fn unbounded(&self) -> bool {
        self.quant.is_some_and(|q| q.max.is_none() && !q.possessive)
    }

    /// Can this atom match the empty string?
    fn can_be_empty(&self, depth: usize) -> bool {
        if self.min() == 0 {
            return true;
        }
        match &self.kind {
            Kind::Char => false,
            Kind::Assert | Kind::Flags | Kind::Backref => true,
            Kind::Group { alts, .. } => {
                depth < MAX_DEPTH
                    && alts
                        .iter()
                        .any(|seq| seq.iter().all(|a| a.can_be_empty(depth + 1)))
            }
        }
    }

    /// Can matching this atom fail (so that a failure forces backtracking before it)?
    fn can_fail(&self, depth: usize) -> bool {
        match &self.kind {
            Kind::Assert => true,
            Kind::Flags => false,
            _ => self.min() >= 1 && !self.can_be_empty(depth),
        }
    }
}

/// Is the pattern too long for [`has_nested_quantifier`] to analyse? Such a pattern is not
/// checked, and the rule writes a capped row.
pub(crate) fn too_long(pattern: &str) -> bool {
    pattern.chars().count() > MAX_PATTERN
}

/// True when the pattern has an exploitable nested quantifier (see the module docs). False for
/// a pattern [`too_long`] to analyse.
pub(crate) fn has_nested_quantifier(pattern: &str) -> bool {
    if too_long(pattern) {
        return false;
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut p = Parser { chars, pos: 0 };
    let Some(alts) = p.alternation(0) else {
        return false;
    };
    if p.pos != p.chars.len() {
        return false;
    }
    alts.iter().any(|seq| seq_vulnerable(seq, false, 0))
}

/// Does `seq` (followed by something that can fail when `followed`) hold a vulnerable atom?
fn seq_vulnerable(seq: &[Atom], followed: bool, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    for (i, atom) in seq.iter().enumerate() {
        let after = followed || seq[i + 1..].iter().any(|a| a.can_fail(depth));
        if let Kind::Group { alts, atomic } = &atom.kind {
            if !atomic
                && after
                && atom.unbounded()
                && alts.iter().any(|s| repeatable_core(s, depth + 1))
            {
                return true;
            }
            if !atomic && alts.iter().any(|s| seq_vulnerable(s, after, depth + 1)) {
                return true;
            }
        }
    }
    false
}

/// Can one iteration of a group with this body consume a run that an inner unbounded piece
/// could also consume on its own?
fn repeatable_core(seq: &[Atom], depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    let mandatory: Vec<&Atom> = seq.iter().filter(|a| !a.can_be_empty(depth)).collect();
    match mandatory.as_slice() {
        [] => seq.iter().any(|a| a.unbounded() || inner_core(a, depth)),
        [only] => {
            only.unbounded()
                || (only.quant.is_none_or(|q| q.max == Some(1)) && inner_core(only, depth))
        }
        _ => false,
    }
}

fn inner_core(atom: &Atom, depth: usize) -> bool {
    match &atom.kind {
        Kind::Group {
            alts,
            atomic: false,
        } => alts.iter().any(|s| repeatable_core(s, depth + 1)),
        _ => false,
    }
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn starts_with(&self, s: &str) -> bool {
        s.chars()
            .enumerate()
            .all(|(i, c)| self.chars.get(self.pos + i) == Some(&c))
    }

    /// `alt ( '|' alt )*`, up to a closing `)` (not consumed) or the end.
    fn alternation(&mut self, depth: usize) -> Option<Vec<Vec<Atom>>> {
        if depth > MAX_DEPTH {
            reading::note(Limit::PatternNesting);
            return None;
        }
        let mut alts = vec![self.sequence(depth)?];
        while self.eat('|') {
            alts.push(self.sequence(depth)?);
        }
        Some(alts)
    }

    fn sequence(&mut self, depth: usize) -> Option<Vec<Atom>> {
        let mut seq = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let kind = self.atom(depth)?;
            let quant = self.quantifier()?;
            if quant.is_some() && matches!(kind, Kind::Flags) {
                return None;
            }
            seq.push(Atom { kind, quant });
        }
        Some(seq)
    }

    fn atom(&mut self, depth: usize) -> Option<Kind> {
        let c = self.peek()?;
        self.pos += 1;
        match c {
            '^' | '$' => Some(Kind::Assert),
            '.' => Some(Kind::Char),
            '[' => {
                self.class()?;
                Some(Kind::Char)
            }
            '\\' => self.escape(),
            '(' => self.group(depth),
            '*' | '+' | '?' => None,
            _ => Some(Kind::Char),
        }
    }

    fn escape(&mut self) -> Option<Kind> {
        let c = self.peek()?;
        self.pos += 1;
        match c {
            'b' | 'B' | 'A' | 'Z' | 'z' | 'G' => Some(Kind::Assert),
            '1'..='9' => {
                while self.peek().is_some_and(|d| d.is_ascii_digit()) {
                    self.pos += 1;
                }
                Some(Kind::Backref)
            }
            'k' if self.peek() == Some('<') => {
                while let Some(d) = self.peek() {
                    self.pos += 1;
                    if d == '>' {
                        break;
                    }
                }
                Some(Kind::Backref)
            }
            'p' | 'P' if self.peek() == Some('{') => {
                while let Some(d) = self.peek() {
                    self.pos += 1;
                    if d == '}' {
                        break;
                    }
                }
                Some(Kind::Char)
            }
            _ => Some(Kind::Char),
        }
    }

    /// Skip a character class after `[`.
    fn class(&mut self) -> Option<()> {
        self.eat('^');
        // A `]` first in the class is a literal in Python; harmless to treat it so in JS too
        // (an empty JS class `[]` then reads as an unclosed class and the pattern is skipped).
        self.eat(']');
        while let Some(c) = self.peek() {
            self.pos += 1;
            match c {
                '\\' => {
                    self.peek()?;
                    self.pos += 1;
                }
                ']' => return Some(()),
                _ => {}
            }
        }
        None
    }

    fn group(&mut self, depth: usize) -> Option<Kind> {
        let mut atomic = false;
        let mut lookaround = false;
        if self.eat('?') {
            if self.starts_with("P<") {
                self.pos += 2;
                self.skip_name()?;
            } else if self.starts_with("P=") {
                self.pos += 2;
                self.skip_until(')')?;
                return Some(Kind::Backref);
            } else if self.starts_with("<=") || self.starts_with("<!") {
                self.pos += 2;
                lookaround = true;
            } else if self.eat('<') {
                self.skip_name()?;
            } else if self.eat('=') || self.eat('!') {
                lookaround = true;
            } else if self.eat('>') {
                atomic = true;
            } else if self.eat(':') {
            } else if self.eat('#') {
                self.skip_until(')')?;
                return Some(Kind::Flags);
            } else {
                // Inline flags: `(?i)` or `(?i:...)`.
                while self
                    .peek()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '-')
                {
                    self.pos += 1;
                }
                if self.eat(')') {
                    return Some(Kind::Flags);
                }
                if !self.eat(':') {
                    return None;
                }
            }
        }
        let alts = self.alternation(depth + 1)?;
        if !self.eat(')') {
            return None;
        }
        if lookaround {
            return Some(Kind::Assert);
        }
        Some(Kind::Group { alts, atomic })
    }

    fn skip_name(&mut self) -> Option<()> {
        while let Some(c) = self.peek() {
            self.pos += 1;
            if c == '>' {
                return Some(());
            }
        }
        None
    }

    /// Skip to just after `end`.
    fn skip_until(&mut self, end: char) -> Option<()> {
        while let Some(c) = self.peek() {
            self.pos += 1;
            if c == end {
                return Some(());
            }
        }
        None
    }

    /// An optional quantifier. A `{` that does not start a valid quantifier is a literal and
    /// ends up as the next atom.
    fn quantifier(&mut self) -> Option<Option<Quant>> {
        let (min, max) = match self.peek() {
            Some('*') => {
                self.pos += 1;
                (0, None)
            }
            Some('+') => {
                self.pos += 1;
                (1, None)
            }
            Some('?') => {
                self.pos += 1;
                (0, Some(1))
            }
            Some('{') => match self.braces() {
                Some(b) => b,
                None => return Some(None),
            },
            _ => return Some(None),
        };
        let mut possessive = false;
        if self.eat('+') {
            possessive = true;
        } else {
            self.eat('?');
        }
        if matches!(self.peek(), Some('*' | '+' | '?')) {
            // `a**` is a syntax error in both dialects.
            return None;
        }
        Some(Some(Quant {
            min,
            max,
            possessive,
        }))
    }

    /// `{n}`, `{n,}`, `{n,m}` or `{,m}`; leaves the position unchanged when not a quantifier.
    fn braces(&mut self) -> Option<(u32, Option<u32>)> {
        let start = self.pos;
        self.pos += 1;
        let min = self.number();
        let result = if self.eat(',') {
            let max = self.number();
            if min.is_none() && max.is_none() {
                None
            } else {
                Some((min.unwrap_or(0), max))
            }
        } else {
            min.map(|m| (m, Some(m)))
        };
        if result.is_some() && self.eat('}') {
            return result;
        }
        self.pos = start;
        None
    }

    fn number(&mut self) -> Option<u32> {
        let start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) && self.pos - start < 9 {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        self.chars[start..self.pos]
            .iter()
            .collect::<String>()
            .parse()
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::has_nested_quantifier as bad;

    #[test]
    fn flags_classic_shapes() {
        for p in [
            r"^(a+)+$",
            r"^(a*)*$",
            r"(\w+\s?)+$",
            r"^((a+)b?)+$",
            r"^([a-z0-9]+)*@",
            r"(?:\d+)+x",
            r"^(\w+|\d+)+$",
            r"^(?P<x>a+)+$",
            r"^(a+?)+$",
            r"(a{1,}){2,}b",
        ] {
            assert!(bad(p), "{p}");
        }
    }

    #[test]
    fn leaves_safe_shapes_alone() {
        for p in [
            r"^a+$",
            r"^(\d+-)+$",
            r"^(\w+\s)+$",
            r"(a+)+",
            r"^(a+)$",
            r"^(?>a+)+$",
            r"^(a++)+$",
            r"^(a+)++$",
            r"^(a+){3}$",
            r"^(ab)+$",
            r"^[(a+)+]$",
            r"^\(a+\)+$",
            r"^(?=a+)+$",
            r"(a",
            r"a)",
            r"",
            r"[",
            r"^(a+)+(?i)",
            r"x{2,3}y{,}",
        ] {
            assert!(!bad(p), "{p}");
        }
    }

    #[test]
    fn hostile_patterns_are_bounded() {
        let deep = format!("{}a{}", "(".repeat(5000), ")+".repeat(5000));
        assert!(!bad(&deep));
        let long = "a+".repeat(10_000);
        assert!(!bad(&long));
        assert!(super::too_long(&long));
        assert!(!super::too_long(&"a+".repeat(100)));
        let _ = bad("(((((((((((a+)+)+)+)+)+)+)+)+)+)+)+$");
        let _ = bad("\\");
        let _ = bad("(?");
        let _ = bad("(?P");
        let _ = bad("{99999999999999999999}");
    }
}
