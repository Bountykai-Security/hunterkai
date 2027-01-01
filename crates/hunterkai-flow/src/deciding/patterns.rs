//! What a pattern the code spells out lets through.
//!
//! `^https://example\.com` looks like a check of the host and takes `https://example.com.other`
//! as well; `^ls [^;]+$` takes `ls $(id)`. The engine reads a pattern the way the function that
//! matches it does, and tries it on texts: the harmful values of a class ([`super::harmful`]),
//! alone and behind what the pattern starts with, and hosts that only look like the one it
//! names.

use hunterkai_specs::value_checks::Covers;
use regex::bytes::{Regex, RegexBuilder};
use rustc_hash::FxHashMap;

/// Largest compiled pattern, in bytes; a larger one is not worked out.
const MAX_PATTERN_SIZE: usize = 1 << 16;
/// Longest pattern worked out, in bytes.
const MAX_PATTERN_BYTES: usize = 4096;
/// Compiled patterns kept at a time.
const MAX_KEPT_PATTERNS: usize = 64;
/// Names, words and extensions read from one pattern, of each kind.
const WORDS_READ: usize = 8;
/// What compiling a pattern costs of the work allowed, in steps.
pub(super) const COMPILE_STEPS: usize = 200;

// ----- reading a pattern ---------------------------------------------------------------------

/// A character of a pattern outside of character classes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sign {
    Plain(u8),
    /// Behind a backslash.
    Escaped(u8),
}

/// The characters of a pattern outside of character classes, with their places. Of a class only
/// its bracket is there, and an escaped character has the place of its backslash.
fn signs(pattern: &str) -> Vec<(usize, Sign)> {
    let mut out = Vec::new();
    let mut in_class = false;
    let mut bytes = pattern.bytes().enumerate();
    while let Some((at, b)) = bytes.next() {
        match b {
            b'\\' => {
                if let Some((_, c)) = bytes.next()
                    && !in_class
                {
                    out.push((at, Sign::Escaped(c)));
                }
            }
            b']' => in_class = false,
            _ if in_class => {}
            _ => {
                in_class = b == b'[';
                out.push((at, Sign::Plain(b)));
            }
        }
    }
    out
}

/// The place of the bracket that closes the group a pattern starts with.
fn group_end(signs: &[(usize, Sign)]) -> Option<usize> {
    let mut depth = 0usize;
    for (at, sign) in signs {
        match sign {
            Sign::Plain(b'(') => depth += 1,
            Sign::Plain(b')') => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(*at);
                }
            }
            _ if depth == 0 => return None,
            _ => {}
        }
    }
    None
}

/// The places of the bars between the alternatives of a pattern.
fn bars(pattern: &str) -> Vec<usize> {
    let mut depth = 0usize;
    let mut out = Vec::new();
    for (at, sign) in signs(pattern) {
        match sign {
            Sign::Plain(b'(') => depth += 1,
            Sign::Plain(b')') => depth = depth.saturating_sub(1),
            Sign::Plain(b'|') if depth == 0 => out.push(at),
            _ => {}
        }
    }
    out
}

/// The flags in front of a pattern (`im` of `(?im)^a$`), and the rest of it.
pub(super) fn flags_of(pattern: &str) -> (&str, &str) {
    pattern
        .strip_prefix("(?")
        .and_then(|p| p.split_once(')'))
        .filter(|(flags, _)| flags.chars().all(|c| c.is_ascii_alphabetic()))
        .unwrap_or(("", pattern))
}

/// The alternatives a pattern is made of, without its flags. An anchor belongs to its own
/// alternative only: `^a|b$` is `^a` or `b$`. Groups around the whole pattern are taken off.
pub(super) fn alternatives(pattern: &str) -> Vec<&str> {
    let mut pattern = pattern;
    for _ in 0..4 {
        let mut cuts = bars(pattern);
        if !cuts.is_empty() {
            cuts.push(pattern.len());
            let mut from = 0;
            return cuts
                .into_iter()
                .map(|to| {
                    let one = pattern.get(from..to).unwrap_or_default();
                    from = to + 1;
                    one
                })
                .collect();
        }
        let whole = group_end(&signs(pattern)).is_some_and(|at| at + 1 == pattern.len());
        let inner = pattern
            .strip_prefix('(')
            .and_then(|p| p.strip_suffix(')'))
            .filter(|_| whole)
            .map(|p| p.strip_prefix("?:").unwrap_or(p));
        match inner {
            Some(p) if !p.starts_with('?') => pattern = p,
            _ => break,
        }
    }
    vec![pattern]
}

/// Must a text that matches do so up to its end? With the flag `m` (`lines`) the end of any
/// line will do.
pub(super) fn ends_anchored(pattern: &str, lines: bool) -> bool {
    let p = pattern.trim_end_matches(')');
    (p.ends_with('$') && !lines) || p.ends_with("\\Z") || p.ends_with("\\z")
}

pub(super) fn starts_anchored(pattern: &str, lines: bool) -> bool {
    let p = pattern.trim_start_matches('(').trim_start_matches("?:");
    (p.starts_with('^') && !lines) || p.starts_with("\\A")
}

/// The pattern as the function that matches it reads it, in the words of the engine's matcher.
pub(super) fn as_read(pattern: &str, covers: Option<Covers>) -> String {
    let (flags, body) = flags_of(pattern);
    let mut out = String::with_capacity(pattern.len() + 16);
    if !flags.is_empty() {
        out.extend(["(?", flags, ")"]);
    }
    let alone = covers.is_none() || bars(body).is_empty();
    if covers.is_some() {
        out.push_str("\\A");
    }
    if !alone {
        out.push_str("(?:");
    }
    // Python writes the end of the text `\Z`.
    let mut from = 0;
    for (at, sign) in signs(body) {
        if sign == Sign::Escaped(b'Z') {
            out.push_str(body.get(from..at).unwrap_or_default());
            out.push_str("\\z");
            from = at + 2;
        }
    }
    out.push_str(body.get(from..).unwrap_or_default());
    if !alone {
        out.push(')');
    }
    if covers == Some(Covers::Whole) {
        out.push_str("\\z");
    }
    out
}

/// A pattern for file names (`*.png`) as one for texts. `*` also stands for text with slashes.
pub(super) fn of_names(names: &str) -> String {
    let mut out = String::from("(?s)");
    let mut rest = names;
    while let Some(c) = rest.chars().next() {
        rest = rest.get(c.len_utf8()..).unwrap_or_default();
        let set = rest.split_once(']').filter(|(set, _)| !set.is_empty());
        match (c, set) {
            ('*', _) => out.push_str(".*"),
            ('?', _) => out.push('.'),
            ('[', Some((set, after))) => {
                let (not, set) = match set.strip_prefix('!') {
                    Some(set) => ("^", set),
                    None => ("", set),
                };
                out.extend(["[", not]);
                for c in set.chars() {
                    if matches!(c, '\\' | '[' | '^' | '&' | '~') {
                        out.push('\\');
                    }
                    out.push(c);
                }
                out.push(']');
                rest = after;
            }
            _ => out.push_str(&regex::escape(c.encode_utf8(&mut [0; 4]))),
        }
    }
    out
}

// ----- matching ------------------------------------------------------------------------------

/// A pattern of the code, ready to be tried.
struct Matcher {
    /// What stands in front of the look-aheads, up to its end.
    before: Option<Regex>,
    /// What must follow there, or must not.
    ahead: Vec<(bool, Regex)>,
    rest: Regex,
}

fn compiled(pattern: &str) -> Option<Regex> {
    RegexBuilder::new(pattern)
        .unicode(false)
        .size_limit(MAX_PATTERN_SIZE)
        .dfa_size_limit(MAX_PATTERN_SIZE)
        .build()
        .ok()
}

/// What stands before the look-aheads of a pattern, the look-aheads, each with whether it must
/// match, and the rest.
type AroundLookAheads<'p> = (&'p str, Vec<(bool, &'p str)>, &'p str);

/// `^/(?!/)\w+$` as `/`, `(?!/)` and `\w+$`. None for look-aheads anywhere else, and for parts
/// that cannot be tried on their own.
fn around_look_aheads(body: &str) -> Option<AroundLookAheads<'_>> {
    let mut body = body;
    let mut anchored = false;
    while let Some(rest) = body.strip_prefix('^').or_else(|| body.strip_prefix("\\A")) {
        (body, anchored) = (rest, true);
    }
    if !anchored || !bars(body).is_empty() {
        return None;
    }
    let asks = |p: &str| match p.get(..3) {
        Some("(?=") => Some(true),
        Some("(?!") => Some(false),
        _ => None,
    };
    let mut depth = 0usize;
    let mut first = None;
    for (at, sign) in signs(body) {
        match sign {
            Sign::Plain(b'(') if depth == 0 && asks(body.get(at..)?).is_some() => {
                first = Some(at);
                break;
            }
            Sign::Plain(b'(') => depth += 1,
            Sign::Plain(b')') => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    let (before, mut rest) = body.split_at_checked(first?)?;
    let mut ahead = Vec::new();
    while let Some(wanted) = asks(rest) {
        let end = group_end(&signs(rest)).filter(|_| ahead.len() < WORDS_READ)?;
        ahead.push((wanted, rest.get(3..end)?));
        rest = rest.get(end + 1..)?;
        if rest.starts_with(['*', '+', '?', '{']) {
            return None;
        }
    }
    // A part that looks at the text in front of it, or behind it, needs all of the text.
    let looks_back = |p: &str| {
        signs(p).iter().any(|(_, s)| {
            matches!(
                s,
                Sign::Plain(b'^') | Sign::Escaped(b'A' | b'b' | b'B' | b'G')
            )
        })
    };
    let ends = |(_, s): &(usize, Sign)| matches!(s, Sign::Plain(b'$') | Sign::Escaped(b'z'));
    let alone = !signs(before).iter().any(ends)
        && ![before, rest].into_iter().any(looks_back)
        && !ahead.iter().any(|(_, p)| looks_back(p));
    alone.then_some((before, ahead, rest))
}

impl Matcher {
    /// None for a pattern that is not worked out.
    fn new(pattern: &str) -> Option<Matcher> {
        if let Some(rest) = compiled(pattern) {
            return Some(Matcher {
                before: None,
                ahead: Vec::new(),
                rest,
            });
        }
        let (flags, body) = flags_of(pattern);
        if flags.contains(['m', 'x']) {
            return None;
        }
        let (before, ahead, rest) = around_look_aheads(body)?;
        let flags = if flags.is_empty() {
            String::new()
        } else {
            format!("(?{flags})")
        };
        let part = |p: &str, end: &str| compiled(&format!("{flags}\\A(?:{p}){end}"));
        Some(Matcher {
            before: match before {
                "" => None,
                p => Some(part(p, "\\z")?),
            },
            ahead: ahead
                .into_iter()
                .map(|(wanted, p)| Some((wanted, part(p, "")?)))
                .collect::<Option<_>>()?,
            rest: part(rest, "")?,
        })
    }

    fn matches(&self, text: &[u8]) -> bool {
        if self.ahead.is_empty() {
            return self.rest.is_match(text);
        }
        let last = if self.before.is_some() { text.len() } else { 0 };
        (0..=last)
            .filter_map(|at| text.split_at_checked(at))
            .any(|(head, rest)| {
                self.before.as_ref().is_none_or(|p| p.is_match(head))
                    && self
                        .ahead
                        .iter()
                        .all(|(wanted, p)| p.is_match(rest) == *wanted)
                    && self.rest.is_match(rest)
            })
    }
}

/// Patterns read from the code, compiled once.
#[derive(Default)]
pub(super) struct Patterns {
    known: FxHashMap<String, Option<Matcher>>,
}

impl Patterns {
    /// Is this pattern compiled already, or never compiled at all?
    pub fn is_ready(&self, pattern: &str) -> bool {
        pattern.len() > MAX_PATTERN_BYTES || self.known.contains_key(pattern)
    }

    /// Does a text match this pattern ([`as_read`])? None for a pattern that is not worked out:
    /// a very large one, or one the engine's own matcher does not read. Of look-around it knows
    /// only what [`around_look_aheads`] takes apart.
    pub fn matches(&mut self, pattern: &str, text: &str) -> Option<bool> {
        if pattern.len() > MAX_PATTERN_BYTES {
            return None;
        }
        if !self.known.contains_key(pattern) {
            if self.known.len() >= MAX_KEPT_PATTERNS {
                self.known.clear();
            }
            self.known.insert(pattern.to_owned(), Matcher::new(pattern));
        }
        let matcher = self.known.get(pattern)?.as_ref()?;
        Some(matcher.matches(text.as_bytes()))
    }
}

// ----- texts made of a pattern ---------------------------------------------------------------

/// What a test by pattern sees of a URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Seen {
    /// Its host.
    Host,
    /// The text behind something else, `https://` for one.
    Behind,
    /// All of it.
    Url,
}

/// Does a pattern for a URL ask for a host and take any? What stands after `://`, up to the next
/// slash, holds no name with a dot and a letter after it, which every domain has.
pub(super) fn any_host(pattern: &str) -> bool {
    let plain = pattern.replace("\\/", "/");
    let Some((_, rest)) = plain.split_once("//") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or_default();
    let names = host.match_indices("\\.").any(|(at, _)| {
        let mut after = host.get(at + 2..).unwrap_or_default().chars();
        let mut before = host.get(..at).unwrap_or_default().chars();
        let word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
        word(after.next()) && word(before.next_back())
    });
    !names && !host.contains("localhost")
}

/// Hosts and URLs that only look like the ones a pattern names: `https://example\.com` also
/// matches `https://example.com.attacker.example/`, and `example\.com$` the host
/// `badexample.com`. None of a pattern that is not worked out.
pub(super) fn lookalikes(pattern: &str, seen: Seen) -> Vec<String> {
    if pattern.len() > MAX_PATTERN_BYTES {
        return Vec::new();
    }
    let plain: String = pattern.chars().filter(|c| *c != '\\').collect();
    let mut names: Vec<&str> = Vec::new();
    for run in plain.split(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-') {
        let name = run.trim_matches(['.', '-']);
        let host = name.contains('.') || name == "localhost";
        if host && names.len() < WORDS_READ / 2 && !names.contains(&name) {
            names.push(name);
        }
    }
    let mut out = Vec::new();
    for d in names {
        let hosts = [format!("{d}.attacker.example"), format!("bad{d}")];
        if seen == Seen::Host {
            out.extend(hosts);
            continue;
        }
        let mut texts = hosts.to_vec();
        texts.extend([
            format!("attacker.example/{d}"),
            format!("attacker.example/x.{d}"),
            format!("attacker.example/?https://{d}"),
            format!("attacker.example#{d}"),
            format!("{d}@attacker.example"),
            format!("{d}:80@attacker.example"),
        ]);
        let schemes: &[&str] = match seen {
            Seen::Url => &["", "https://", "http://", "//"],
            _ => &[""],
        };
        for scheme in schemes {
            for text in &texts {
                out.push(format!("{scheme}{text}"));
                out.push(format!("{scheme}{text}/"));
            }
        }
    }
    out
}

/// What a text may start with that matches this pattern, as far as the pattern spells it out:
/// `ls ` and `cat ` of `^(ls|cat) \S+$`.
pub(super) fn starts(pattern: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for one in alternatives(flags_of(pattern).1) {
        for start in starts_of(one) {
            if !start.is_empty() && out.len() < WORDS_READ && !out.contains(&start) {
                out.push(start);
            }
        }
    }
    out
}

fn starts_of(pattern: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let signs = signs(pattern);
    let mut i = 0;
    while let Some((at, sign)) = signs.get(i) {
        i += 1;
        let words: Vec<String> = match sign {
            Sign::Plain(b'^') | Sign::Escaped(b'A') => continue,
            Sign::Plain(b'(') => {
                let Some(end) = group_end(signs.get(i - 1..).unwrap_or_default()) else {
                    break;
                };
                let inner = pattern.get(at + 1..end).unwrap_or_default();
                let inner = inner.strip_prefix("?:").unwrap_or(inner);
                let words: Vec<String> = inner.split('|').map(|w| w.replace("\\/", "/")).collect();
                let plain = |w: &String| {
                    let known = |c: char| c.is_ascii_alphanumeric() || " -_/:=,".contains(c);
                    w.chars().all(known)
                };
                if words.len() > WORDS_READ || !words.iter().all(plain) {
                    break;
                }
                i += signs
                    .iter()
                    .skip(i)
                    .take_while(|(at, _)| *at <= end)
                    .count();
                words
            }
            Sign::Plain(b'[' | b'.' | b'$' | b'|' | b')') => break,
            Sign::Escaped(c) if c.is_ascii_alphanumeric() => break,
            Sign::Plain(c) | Sign::Escaped(c) if c.is_ascii() => vec![char::from(*c).to_string()],
            _ => break,
        };
        match signs.get(i).map(|(_, s)| *s) {
            // It may be left out.
            Some(Sign::Plain(b'?' | b'*')) => {
                i += 1;
                continue;
            }
            Some(Sign::Plain(b'{')) => break,
            Some(Sign::Plain(b'+')) => i += 1,
            _ => {}
        }
        out = out
            .iter()
            .flat_map(|start| words.iter().map(move |w| format!("{start}{w}")))
            .take(WORDS_READ)
            .collect();
    }
    out
}

/// The names of extensions a pattern for file names spells out: `png` and `jpg` of
/// `\.(png|jpg)$`.
pub(super) fn extensions(pattern: &str) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for (at, _) in pattern.match_indices("\\.").take(WORDS_READ) {
        let rest = pattern.get(at + 2..).unwrap_or_default();
        let names = rest.split(|c: char| !c.is_ascii_alphanumeric());
        for name in names.filter(|n| !n.is_empty()).take(4) {
            if !out.contains(&name) {
                out.push(name);
            }
        }
    }
    out.truncate(WORDS_READ);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_anchor_belongs_to_its_own_alternative() {
        assert_eq!(alternatives("^a|b$"), ["^a", "b$"]);
        assert_eq!(alternatives("(?:^a|b$)"), ["^a", "b$"]);
        assert_eq!(alternatives("((^a$)|(^b$))"), ["(^a$)", "(^b$)"]);
        assert_eq!(alternatives("^(a|b)$"), ["^(a|b)$"]);
        assert_eq!(alternatives("(a)|(b)"), ["(a)", "(b)"]);
        assert_eq!(alternatives("(a)(b)"), ["(a)(b)"]);
        assert_eq!(alternatives(r"^[a|b]\|c$"), [r"^[a|b]\|c$"]);
        assert_eq!(alternatives("(?=a|b)"), ["(?=a|b)"]);
        assert_eq!(alternatives("a|"), ["a", ""]);
        assert_eq!(alternatives(""), [""]);
        assert_eq!(alternatives("("), ["("]);
        assert_eq!(alternatives(")"), [")"]);
        assert_eq!(alternatives("()"), [""]);
        assert_eq!(alternatives("\\"), ["\\"]);
    }

    #[test]
    fn patterns_that_take_any_host_are_told_from_those_that_name_one() {
        for p in [
            "^https?://",
            r"^https?:\/\/",
            r"^https?://[\w.-]+(:\d+)?(/.*)?$",
            r"^https://[^/]+/api/v1",
            "^//",
        ] {
            assert!(any_host(p), "{p}");
        }
        for p in [
            r"^https://example\.com/",
            r"^https?://([a-z]+\.)?example\.org(/|$)",
            r"^/[a-z]+$",
            "^http://localhost:",
        ] {
            assert!(!any_host(p), "{p}");
        }
    }

    #[test]
    fn a_pattern_is_read_as_its_function_reads_it() {
        let whole = Some(Covers::Whole);
        let start = Some(Covers::Start);
        assert_eq!(as_read("a|b", whole), r"\A(?:a|b)\z");
        assert_eq!(as_read("^a$", start), r"\A^a$");
        assert_eq!(as_read("(?im)^a$", start), r"(?im)\A^a$");
        assert_eq!(as_read(r"^a\Z", None), r"^a\z");
        assert_eq!(as_read(r"\\Z[\Z]", None), r"\\Z[\Z]");
        let mut p = Patterns::default();
        let mut matches = |pattern, covers, text| p.matches(&as_read(pattern, covers), text);
        assert_eq!(matches("a|b", whole, "ab"), Some(false));
        assert_eq!(matches("a|b", start, "bc"), Some(true));
        // Only the start of the text is one for `re.match`, whatever the flags say.
        assert_eq!(matches("(?m)^b", start, "a\nb"), Some(false));
        assert_eq!(matches("(?m)^b", None, "a\nb"), Some(true));
    }

    #[test]
    fn patterns_for_names_are_read() {
        let mut p = Patterns::default();
        let mut matches =
            |names: &str, text| p.matches(&as_read(&of_names(names), Some(Covers::Whole)), text);
        for (names, text, wanted) in [
            ("*.png", "../../x.png", true),
            ("*.png", "x.png.exe", false),
            ("a?c", "abc", true),
            ("a?c", "ac", false),
            ("[a-c]x", "bx", true),
            ("[!a-c]x", "bx", false),
            ("[!a-c]x", "dx", true),
            ("[x", "[x", true),
            ("[]", "[]", true),
            ("a+(b)", "a+(b)", true),
            ("[^\\]", "^", true),
            ("\u{e9}*", "\u{e9}t\u{e9}", true),
        ] {
            assert_eq!(matches(names, text), Some(wanted), "{names} {text}");
        }
    }

    #[test]
    fn look_aheads_behind_the_start_are_worked_out() {
        let mut p = Patterns::default();
        for (pattern, text, wanted) in [
            (r"^/(?!/)", "/x", true),
            (r"^/(?!/)", "//x", false),
            (r"^\/(?!\/)[a-z/]*$", "/a/b", true),
            (r"^(?!.*\.\.)[\w./-]+$", "a/b", true),
            (r"^(?!.*\.\.)[\w./-]+$", "a/../b", false),
            (r"^(?=.*\d)(?!0)[\da-z]+$", "a1", true),
            (r"^(?=.*\d)(?!0)[\da-z]+$", "01", false),
            (r"^(?=.*\d)(?!0)[\da-z]+$", "ab", false),
            (r"^a*(?!b)c?", "aab", true),
            (r"(?i)^(?!A)[ab]+$", "ab", false),
            (r"(?i)^(?!A)[ab]+$", "BA", true),
        ] {
            assert_eq!(p.matches(pattern, text), Some(wanted), "{pattern} {text}");
        }
        for unknown in [
            // Not at the start, in a group, repeated, in one of several alternatives.
            "a(?!b)",
            "^(?:a(?!b))+$",
            "^(?!a)*b",
            "^(?!a)b|c",
            // Look-behind, and parts that look at the text around them.
            "^a(?<!b)c",
            r"^a(?!b)\bc",
            "^a$(?!b)",
            "(?m)^a(?!b)",
            "^(?!a",
        ] {
            assert_eq!(p.matches(unknown, "ab"), None, "{unknown}");
        }
    }

    #[test]
    fn patterns_the_matcher_does_not_read_are_unknown() {
        let mut p = Patterns::default();
        assert_eq!(p.matches(r"(\w{1000}){1000}{1000}", "x"), None);
        assert_eq!(p.matches(&"a".repeat(5000), "a"), None);
        assert_eq!(p.matches("a", "a"), Some(true));
        assert_eq!(p.matches("a", "b"), Some(false));
    }

    #[test]
    fn a_pattern_that_takes_a_host_like_the_one_it_names_is_seen() {
        let mut p = Patterns::default();
        let mut fooled = |pattern: &str, seen| {
            lookalikes(pattern, seen)
                .iter()
                .any(|v| p.matches(pattern, v) == Some(true))
        };
        for open in [
            r"^https://example\.com",
            r"^https://(.*\.)?example\.com/",
            r"^https://.*\.example\.com$",
            r"https://example\.com/",
            r"^https?://localhost",
            r"^http://localhost:\d+",
            r"^https?://example\.com:\d+",
        ] {
            assert!(fooled(open, Seen::Url), "{open}");
        }
        for closed in [
            r"^https://example\.com/",
            r"^https://([a-z]+\.)?example\.com(/|$)",
            r"^http://localhost(:\d+)?/",
            r"^http://localhost(:\d+)?$",
        ] {
            assert!(!fooled(closed, Seen::Url), "{closed}");
        }
        assert!(fooled(r"example\.com$", Seen::Host));
        assert!(!fooled(r"\.example\.com$", Seen::Host));
        assert!(!fooled(r"^(www\.)?example\.com$", Seen::Host));
        // `"https://" + value`: the host may end long before the text does.
        assert!(fooled(r"\.example\.com$", Seen::Behind));
        assert!(fooled(r"^example\.com", Seen::Behind));
        assert!(!fooled(r"^[a-z]+\.example\.com$", Seen::Behind));
    }

    #[test]
    fn what_a_pattern_starts_with_is_read_from_it() {
        assert_eq!(starts(r"^(ls|cat) \S+$"), ["ls ", "cat "]);
        assert_eq!(starts(r"^uploads/.*$"), ["uploads/"]);
        assert_eq!(starts(r"\Aa\.b[cd]"), ["a.b"]);
        assert_eq!(starts(r"^https?://"), ["http://"]);
        assert_eq!(starts(r"^a+b*c{2}"), ["a"]);
        assert_eq!(starts(r"^one|^two\d"), ["one", "two"]);
        assert_eq!(starts(r"(?i)^(?:GET|PUT)\/"), ["GET/", "PUT/"]);
        assert_eq!(starts(r"^(a|b)(c|d)(e|f)(g|h)$").len(), WORDS_READ);
        for none in [r"^\w+$", "", "^(", "^[ab]c", "^(a.|b)c", ".*", "^"] {
            assert!(starts(none).is_empty(), "{none}");
        }
    }

    #[test]
    fn many_patterns_are_not_kept_at_once() {
        let mut p = Patterns::default();
        for i in 0..3 * MAX_KEPT_PATTERNS {
            assert_eq!(p.matches(&format!("^a{i}$"), "a0"), Some(i == 0));
        }
        assert!(p.known.len() <= MAX_KEPT_PATTERNS);
        assert!(!p.is_ready("^a0$") && p.is_ready(&"a".repeat(5000)));
    }

    #[test]
    fn extensions_are_read_from_a_pattern() {
        assert_eq!(extensions(r"\.(png|jpe?g)$"), ["png", "jpe", "g"]);
        assert_eq!(extensions(r"^\w+\.csv$"), ["csv"]);
        assert!(extensions("^[a-z]+$").is_empty());
    }
}
