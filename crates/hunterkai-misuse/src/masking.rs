//! Which bytes of a file no quoted source line may show.
//!
//! The rules decide which secrets are *reported*. What is *masked* is more than that: source
//! lines are quoted for other reasons too (the command line a sink runs, a step of a witness),
//! and a value stays a secret wherever the file writes it. The masked ranges of a file are:
//!
//! * every value a rule accepted, those past the most findings of a rule too;
//! * every other place the file writes one of those values, when it has [`MIN_OCCURRENCE`]
//!   characters or more;
//! * values written the way credentials are, whether or not a rule reports them: the value of a
//!   `Bearer`, `Basic` or other authorization scheme, the password of a URL, the value of a `-p`
//!   option, and what a name ending in a credential word is given (`DB_PASSWORD=...`,
//!   `"apiKey": "..."`, `--token ...`), also where the code writes the text in several literals
//!   ([`joined_texts`]). Test code and comments, which the name-based rules leave out, are covered
//!   too;
//! * every string literal of a unit in which the queries of the code rules did not come to their
//!   end ([`unread_literals`]): which of them a rule would have accepted is not known.
//!
//! Placeholders, references and plain words stay readable: the shapes share the filters of the
//! secret rules ([`SecretFilter::accept`]). A value without a letter pattern of its own, such as
//! one lower-case word after a colon, reads as a label and stays too.
//!
//! Masking too much only makes a quoted line harder to read, so the bounds here and those of the
//! queries fail that way: what was not looked at is masked, and a capped row says so.

use std::cell::OnceCell;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::iter::Peekable;
use std::ops::Range;
use std::sync::OnceLock;

use hunterkai_core::hash::short_hash;
use hunterkai_core::record::MaskedSecret;
use regex::bytes::{Matches, Regex};

use crate::Capped;
use crate::context::{FileContext, UnitContext};
use crate::joined_text::joined_texts;
use crate::names::MAX_NAME;
use crate::nodes::{KindSet, of_kinds};
use crate::secrets::{Check, SecretFilter};
use crate::syntax::{decode_data_escapes, decode_js_escapes, decode_py_escapes, string_literal};
use crate::text::SecretRange;

/// The stage of the capped rows.
const STAGE: &str = "secret-masking";

/// Fewest characters of a secret that is masked wherever else its file writes it. A shorter one
/// is too often part of an ordinary word or number.
const MIN_OCCURRENCE: usize = 8;

/// Most ranges masked in one file. From the last of them to the end of the last secret, the
/// file is masked as one range.
const MAX_SECRET_RANGES: usize = 10_000;

/// Most bytes compared while looking for other occurrences of the secrets of one file, and most
/// characters hashed to find secrets in the names of a scan. The rest of the file is then masked
/// as one range, and a name that may hold a secret as a whole.
const MAX_SEARCH_WORK: usize = 64 << 20;

/// Bytes a secret is looked up by: the first ones, which every searched secret has.
const HEAD: usize = 8;

/// The ranges of `file` to mask, sorted and disjoint. `accepted` are the values the rules
/// accepted, each at its own place and in the order the rules found them; `unread` are the
/// literals they did not come to ([`unread_literals`]).
pub(crate) fn ranges(
    file: &FileContext<'_>,
    is_code: bool,
    filter: &SecretFilter,
    accepted: Vec<SecretRange>,
    unread: Vec<SecretRange>,
    capped: &mut Vec<Capped>,
) -> Vec<SecretRange> {
    let text = TextSpans {
        file,
        is_code,
        spans: OnceCell::new(),
    };
    let in_file = shapes(file.bytes, filter, &|at| text.holds(at));
    let mut wanted = needles(file.bytes, &accepted, &in_file);
    let mut shaped = Vec::new();
    for one in joined_texts(file) {
        let values = shapes(&one.bytes, filter, &|at| text.holds(one.place(at)));
        wanted.extend(needles(&one.bytes, &[], &values));
        shaped.extend(values.into_iter().map(|value| SecretRange {
            range: one.place_of(&value.range),
            masked: value.masked,
        }));
    }
    // Most literals are no secrets. One that reads as words is not looked for in code, where the
    // same words are names.
    wanted.extend(
        needles(file.bytes, &unread, &[])
            .into_iter()
            .map(|n| Needle {
                only_in_text: reads_as_words(&String::from_utf8_lossy(&n.text)),
                ..n
            }),
    );
    longest_first(&mut wanted);
    // Of two readings of one place, the first one names it: the one without quotes in the value.
    shaped.extend(in_file);
    let known = united(disjoint(accepted), extended(shaped));
    let known = united(known, disjoint(unread));
    let others = search(file.bytes, &wanted, &known, &|at| text.holds(at), capped);
    let mut all = united(known, others);
    if all.len() > MAX_SECRET_RANGES {
        let end = all.last().map_or(0, |r| r.range.end);
        let from = all
            .get(MAX_SECRET_RANGES - 1)
            .map_or(end, |r| r.range.start);
        all.truncate(MAX_SECRET_RANGES - 1);
        all.push(whole(file.bytes, from..end));
        capped.push(Capped::new(
            STAGE,
            format!(
                "more than {MAX_SECRET_RANGES} places with a secret in one file: from that one \
                 to the last, its text is masked as one"
            ),
        ));
    }
    all
}

/// `text` with the values written the way credentials are masked, for repository text without a
/// place in a file. Only shapes that say themselves where a value begins and ends count here: a
/// scheme, a URL and a quoted value.
pub(crate) fn mask_text(filter: &SecretFilter, text: String) -> String {
    let found = extended(shapes(text.as_bytes(), filter, &|_| false));
    if found.is_empty() {
        return text;
    }
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for s in found {
        out.push_str(text.get(from..s.range.start).unwrap_or_default());
        out.push_str(&s.masked.display());
        from = s.range.end;
    }
    out.push_str(text.get(from..).unwrap_or_default());
    out
}

/// Add every string literal of `unit` that a code rule could accept as a secret, for a unit in
/// which the queries of the rules did not come to their end.
pub(crate) fn unread_literals(
    unit: &UnitContext<'_>,
    filter: &SecretFilter,
    out: &mut Vec<SecretRange>,
) {
    for string in strings_outside_tree(unit) {
        let value = decode_js_escapes(&lossy(unit.src, &string));
        if filter.accept(&value, Check::default(), None) {
            out.push(SecretFilter::mask(&value, string));
        }
    }
    // One cursor walks the tree, so its depth costs nothing.
    let mut cursor = unit.parsed.root().walk();
    loop {
        let node = cursor.node();
        let literal = matches!(
            node.kind(),
            "string" | "template_string" | "concatenated_string"
        )
        .then(|| string_literal(node, unit.src, unit.lang()))
        .flatten();
        if let Some(literal) = &literal
            && filter.accept(&literal.value, Check::default(), None)
        {
            out.push(SecretFilter::mask(&literal.value, literal.content.clone()));
        }
        if literal.is_none() && cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return;
            }
        }
    }
}

/// The strings in type arguments that the tree of `unit` leaves out.
fn strings_outside_tree(unit: &UnitContext<'_>) -> impl Iterator<Item = Range<usize>> {
    let strings = unit.parsed.strings_outside_tree.iter();
    strings.map(|s| s.start as usize..s.end as usize)
}

/// One range that hides text nobody looked at: its length and hash, without a prefix.
pub(crate) fn whole(bytes: &[u8], range: Range<usize>) -> SecretRange {
    let text = bytes.get(range.clone()).unwrap_or_default();
    SecretRange {
        range,
        masked: MaskedSecret {
            prefix: String::new(),
            length: u32::try_from(String::from_utf8_lossy(text).chars().count())
                .unwrap_or(u32::MAX),
            hash: short_hash(text),
        },
    }
}

// ----------------------------------------------------------------------------------------------
// Ranges

/// The ranges in file order without their overlaps: what a range shares with one before it
/// belongs to that one.
fn disjoint(mut ranges: Vec<SecretRange>) -> Vec<SecretRange> {
    ranges.sort_by_key(|r| (r.range.start, r.range.end));
    let mut end = 0;
    ranges.retain_mut(|r| {
        r.range.start = r.range.start.max(end);
        if r.range.is_empty() {
            return false;
        }
        end = r.range.end;
        true
    });
    ranges
}

/// The ranges in file order, those that overlap joined into the first of them.
fn extended(mut ranges: Vec<SecretRange>) -> Vec<SecretRange> {
    ranges.sort_by_key(|r| (r.range.start, Reverse(r.range.end)));
    let mut out: Vec<SecretRange> = Vec::with_capacity(ranges.len());
    for r in ranges {
        match out.last_mut() {
            Some(last) if r.range.start < last.range.end => {
                last.range.end = last.range.end.max(r.range.end);
            }
            _ => out.push(r),
        }
    }
    out
}

/// `first`, and what the ranges of `more` cover besides it. Both are sorted and disjoint, and so
/// is the result.
fn united(first: Vec<SecretRange>, more: Vec<SecretRange>) -> Vec<SecretRange> {
    if more.is_empty() {
        return first;
    }
    let mut out = Vec::with_capacity(first.len() + more.len());
    for r in more {
        let mut start = r.range.start;
        let mut i = first.partition_point(|f| f.range.end <= start);
        while let Some(f) = first.get(i)
            && f.range.start < r.range.end
        {
            if start < f.range.start {
                out.push(SecretRange {
                    range: start..f.range.start,
                    masked: r.masked.clone(),
                });
            }
            start = f.range.end;
            i += 1;
        }
        if start < r.range.end {
            out.push(SecretRange {
                range: start..r.range.end,
                masked: r.masked,
            });
        }
    }
    out.extend(first);
    out.sort_by_key(|r| r.range.start);
    out
}

// ----------------------------------------------------------------------------------------------
// Other occurrences

/// A secret as a file may write it.
struct Needle {
    head: u64,
    text: Vec<u8>,
    masked: MaskedSecret,
    /// Look for it in strings, comments and markup only.
    only_in_text: bool,
}

/// The first [`HEAD`] bytes at `at` as one number.
fn head_at(bytes: &[u8], at: usize) -> Option<u64> {
    let head = bytes.get(at..at.checked_add(HEAD)?)?;
    Some(u64::from_be_bytes(head.try_into().ok()?))
}

/// What to look for: each accepted value as its own place writes it and as it reads there, and
/// each value found by its shape that is more than a word. Sorted by head, longest first.
fn needles(bytes: &[u8], accepted: &[SecretRange], shaped: &[SecretRange]) -> Vec<Needle> {
    let mut out: Vec<Needle> = Vec::new();
    let mut add = |text: &[u8], masked: &MaskedSecret| {
        if let Some(head) = head_at(text, 0) {
            out.push(Needle {
                head,
                text: text.to_vec(),
                masked: masked.clone(),
                only_in_text: false,
            });
        }
    };
    let long = |s: &SecretRange| s.masked.length as usize >= MIN_OCCURRENCE;
    // Several rules, or several uses of one constant, report the same place.
    let mut places: HashSet<(usize, usize)> = HashSet::new();
    for s in accepted.iter().filter(|s| long(s)) {
        let Some(raw) = bytes.get(s.range.clone()) else {
            continue;
        };
        if places.insert((s.range.start, s.range.end)) {
            add(raw, &s.masked);
            if let Some(value) = decoded(raw, &s.masked) {
                add(value.as_bytes(), &s.masked);
            }
        }
    }
    for s in shaped.iter().filter(|s| long(s)) {
        let Some(raw) = bytes.get(s.range.clone()) else {
            continue;
        };
        if !reads_as_words(&String::from_utf8_lossy(raw)) {
            add(raw, &s.masked);
        }
    }
    longest_first(&mut out);
    out
}

/// Sort `needles` by head, the longest first, each text once: looked for everywhere if one of its
/// needles is.
fn longest_first(needles: &mut Vec<Needle>) {
    let key = |n: &Needle| (n.head, Reverse(n.text.len()));
    needles
        .sort_by(|a, b| (key(a), &a.text, a.only_in_text).cmp(&(key(b), &b.text, b.only_in_text)));
    needles.dedup_by(|a, b| a.text == b.text);
}

/// The value a literal spells with escapes or as adjacent parts, when its own place does not
/// show it as it is. The hash of `masked` tells which reading of `raw` is the value.
fn decoded(raw: &[u8], masked: &MaskedSecret) -> Option<String> {
    let raw = String::from_utf8_lossy(raw);
    if !raw.contains(['\\', '"', '\'']) {
        return None;
    }
    let joined = Patterns::get()?
        .between_parts
        .replace_all(raw.as_bytes(), b"");
    let joined = String::from_utf8_lossy(&joined).into_owned();
    [
        decode_py_escapes(&raw),
        decode_js_escapes(&raw),
        decode_data_escapes(&raw),
        decode_py_escapes(&joined),
    ]
    .into_iter()
    .find(|value| **value != *raw && MaskedSecret::new(value) == *masked)
}

/// Where `bytes` holds one of `needles` outside the ranges of `known`: sorted and disjoint. A
/// place that overlaps the one before it extends it. `in_text` tells whether a place is text
/// rather than code.
fn search(
    bytes: &[u8],
    needles: &[Needle],
    known: &[SecretRange],
    in_text: &dyn Fn(usize) -> bool,
    capped: &mut Vec<Capped>,
) -> Vec<SecretRange> {
    let mut found: Vec<SecretRange> = Vec::new();
    if needles.is_empty() {
        return found;
    }
    let mut by_head: HashMap<u64, Range<usize>> = HashMap::new();
    // Most places start no secret: one look at this table tells.
    let mut starts = vec![false; 1 << 16];
    let slot = |head: u64| (head.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 48) as usize;
    for (i, n) in needles.iter().enumerate() {
        by_head
            .entry(n.head)
            .and_modify(|r| r.end = i + 1)
            .or_insert(i..i + 1);
        starts[slot(n.head)] = true;
    }
    let mut work = 0;
    let mut next = 0;
    let mut at = 0;
    while let Some(head) = head_at(bytes, at) {
        while known.get(next).is_some_and(|k| k.range.end <= at) {
            next += 1;
        }
        if let Some(k) = known.get(next)
            && k.range.start <= at
        {
            at = k.range.end;
            continue;
        }
        let same_head = if starts[slot(head)] {
            by_head.get(&head)
        } else {
            None
        };
        for n in same_head.map_or(&[][..], |r| &needles[r.clone()]) {
            let equal = n
                .text
                .iter()
                .zip(&bytes[at..])
                .take_while(|(a, b)| a == b)
                .count();
            work += equal + 1;
            if equal == n.text.len() && (!n.only_in_text || in_text(at)) {
                let end = at + equal;
                match found.last_mut() {
                    Some(last) if at < last.range.end => {
                        last.range.end = last.range.end.max(end);
                    }
                    _ => found.push(SecretRange {
                        range: at..end,
                        masked: n.masked.clone(),
                    }),
                }
                break;
            }
        }
        if work > MAX_SEARCH_WORK {
            capped.push(Capped::new(
                STAGE,
                format!(
                    "more than {MAX_SEARCH_WORK} bytes compared to find the secrets of one file \
                     again: the rest of its text is masked as one"
                ),
            ));
            found.push(whole(bytes, at..bytes.len()));
            return extended(found);
        }
        at += 1;
    }
    found
}

// ----------------------------------------------------------------------------------------------
// Names

/// The hashes of secrets by their length.
type ByLength = BTreeMap<usize, HashSet<String>>;

/// The secrets that the rules detected in a scan, to mask them in names the analysis puts together
/// from the strings of the code. The path of a route can be built from a token that another file
/// holds, so such a name has no place in a file to look at. The masked forms are enough to know a
/// secret again: no raw value is needed.
#[derive(Clone, Debug, Default)]
pub struct DetectedSecrets {
    /// By the number of characters that a masked form shows, then by these characters.
    shown: BTreeMap<usize, HashMap<String, ByLength>>,
    /// Characters hashed so far to find them.
    work: usize,
}

impl DetectedSecrets {
    /// The secrets of these masked forms that have 8 characters or more.
    pub fn new<'a>(masked: impl IntoIterator<Item = &'a MaskedSecret>) -> DetectedSecrets {
        let mut secrets = DetectedSecrets::default();
        for m in masked {
            let length = m.length as usize;
            if length >= MIN_OCCURRENCE {
                let shown = secrets.shown.entry(m.prefix.chars().count()).or_default();
                let lengths = shown.entry(m.prefix.clone()).or_default();
                lengths.entry(length).or_default().insert(m.hash.clone());
            }
        }
        secrets
    }

    /// `name` with every secret in it masked, the longest of those that start at one place. Past
    /// the work bound ([`DetectedSecrets::is_capped`]), a name that may hold one is masked as a
    /// whole.
    pub fn mask(&mut self, name: &str) -> String {
        if self.shown.is_empty() {
            return name.to_string();
        }
        let starts: Vec<usize> = name.char_indices().map(|(at, _)| at).collect();
        let part = |at: usize, chars: usize| {
            let start = starts.get(at).copied().unwrap_or(name.len());
            let end = starts.get(at + chars).copied().unwrap_or(name.len());
            name.get(start..end).unwrap_or_default()
        };
        let mut out = String::with_capacity(name.len());
        let mut at = 0;
        'name: while at < starts.len() {
            let left = starts.len() - at;
            // A longer secret shows more of itself.
            for (&shown, by_prefix) in self.shown.range(..=left).rev() {
                let Some(lengths) = by_prefix.get(part(at, shown)) else {
                    continue;
                };
                for (&length, hashes) in lengths.range(..=left).rev() {
                    self.work = self.work.saturating_add(length);
                    if self.work > MAX_SEARCH_WORK {
                        return whole(name.as_bytes(), 0..name.len()).masked.display();
                    }
                    let masked = MaskedSecret::new(part(at, length));
                    if hashes.contains(&masked.hash) {
                        out.push_str(&masked.display());
                        at += length;
                        continue 'name;
                    }
                }
            }
            out.push_str(part(at, 1));
            at += 1;
        }
        out
    }

    /// True when looking for secrets reached its work bound, for a capped row.
    pub fn is_capped(&self) -> bool {
        self.work > MAX_SEARCH_WORK
    }
}

// ----------------------------------------------------------------------------------------------
// Shapes

/// The patterns of the shapes. They know how credentials are written, never whose they are.
struct Patterns {
    /// The credential word a name ends in.
    name: Regex,
    /// What links a name to its value.
    link: Regex,
    /// The type a name is declared with, up to its value.
    annotation: Regex,
    scheme: Regex,
    authorization: Regex,
    url: Regex,
    /// A `-p` option up to where its value starts.
    option: Regex,
    /// What tells that a command logs in, or that a sentence is about a password.
    login: Regex,
    /// What separates the parts of adjacent string literals.
    between_parts: Regex,
}

impl Patterns {
    /// The patterns, compiled once per process (a test checks that they compile).
    fn get() -> Option<&'static Patterns> {
        static PATTERNS: OnceLock<Option<Patterns>> = OnceLock::new();
        PATTERNS.get_or_init(Patterns::compile).as_ref()
    }

    fn compile() -> Option<Patterns> {
        let pattern = |p: &str| Regex::new(p).ok();
        Some(Patterns {
            // The longer words first: the first alternative that matches is taken.
            name: pattern(concat!(
                r"(?i-u)(?:",
                r"(?:api|access|secret|private|signing|encryption|master|hmac|app|auth)[_-]?key",
                r"|passw(?:or)?d|passwort|passphrase|pwd|secret|token|credentials?|pass",
                r")[0-9]{0,3}",
            ))?,
            link: pattern(concat!(
                r#"^(?-u)(?P<close>\\?["'`])?\)?\]?[?!]?[ \t]*"#,
                r"(?P<link>:=|=>|[=!]==?|=|:|,|\|\||\?\?|or\b)",
                r"(?P<space>[ \t]*(?P<line>\r?\n[ \t]*)?)",
            ))?,
            annotation: pattern(concat!(
                r"^(?-u)[A-Za-z_][A-Za-z0-9_.]*(?:\[[A-Za-z0-9_.,| \[\]]{0,80}\])?",
                r"(?:[ \t]*\|[ \t]*[A-Za-z_][A-Za-z0-9_.\[\]]*)*[ \t]*=[ \t]*",
            ))?,
            scheme: pattern(
                r"(?i-u)\b(?:bearer|(?P<basic>basic))(?:[ \t]+|%20|\+)(?P<value>[a-z0-9._~+/=-]{8,})",
            )?,
            authorization: pattern(concat!(
                r#"(?i-u)\bauthorization(?:\\?["'`])?\)?\]?[ \t]*[:=,][ \t]*"#,
                r#"[bfru]{0,2}(?P<quote>\\?["'`])?(?:[a-z][a-z0-9-]*[ \t]+)?"#,
                r"(?P<value>[a-z0-9._~+/=:-]{8,})",
            ))?,
            url: pattern(r#"(?-u)://[^\s/?#:@"'`<>\\]*:(?P<value>[^\s/?#"'`<>\\]+)@"#)?,
            option: pattern(concat!(
                r#"(?-u)(?:^|[\s"'`(=,\[])-p(?:"#,
                r#"\\?["'`][ \t]*,\s*(?P<listed>[bBfFrRuU]{0,2}\\?["'`])"#,
                r#"|(?:(?P<apart>[ \t]+)|(?P<equals>=))?(?P<quote>\\?["'])?)"#,
            ))?,
            login: pattern(r"(?i-u)(?:login|pass(?:w(?:or)?d)?)\b")?,
            between_parts: pattern(r#"(?-u)["'](?:\s|\\\r?\n|#[^\n]*\n)*[A-Za-z]{0,2}["']"#)?,
        })
    }
}

/// How a value follows its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Link {
    /// `=`, a comparison or a fallback: what follows is the value.
    Given,
    /// `:`, `=>` or a space: what follows may as well be a label or a word of a sentence.
    Loose,
    /// `,` after a quoted name: what follows may as well be another name.
    Listed,
}

/// A value as a file writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Written {
    range: Range<usize>,
    /// Quotes hold it. Otherwise it ends at the first space or separator.
    quoted: bool,
}

/// The values of `bytes` written the way credentials are. `in_text` tells whether a place is
/// text (a string, a comment, markup) rather than code: `password=start` is a value in a
/// command line and a name in a call.
fn shapes(
    bytes: &[u8],
    filter: &SecretFilter,
    in_text: &dyn Fn(usize) -> bool,
) -> Vec<SecretRange> {
    let Some(patterns) = Patterns::get() else {
        return Vec::new();
    };
    let mut found: Vec<Range<usize>> = Vec::new();
    named_values(patterns, bytes, filter, in_text, &mut found);

    // A value that no name of its own introduces must look generated.
    let generated = |range: &Range<usize>| {
        let value = lossy(bytes, range);
        is_literal(&value) && !reads_as_words(&value) && filter.accept(&value, VALUE, None)
    };
    for caps in patterns.scheme.captures_iter(bytes) {
        let Some(value) = caps.name("value").map(|m| m.range()) else {
            continue;
        };
        // `Basic` credentials are encoded, and "basic" is a word of many sentences.
        let encoded = |b: &u8| b.is_ascii_alphanumeric() || matches!(*b, b'+' | b'/' | b'=');
        if generated(&value)
            && (caps.name("basic").is_none() || bytes[value.clone()].iter().all(encoded))
        {
            found.push(value);
        }
    }
    for caps in patterns.authorization.captures_iter(bytes) {
        let Some(value) = caps.name("value").map(|m| m.range()) else {
            continue;
        };
        if generated(&value) && (caps.name("quote").is_some() || in_text(value.start)) {
            found.push(value);
        }
    }
    for caps in patterns.url.captures_iter(bytes) {
        let Some(range) = caps.name("value").map(|m| m.range()) else {
            continue;
        };
        let value = lossy(bytes, &range);
        // `user:xyz@` is an example, and no hash hides three characters.
        if value.chars().count() > 3 && is_literal(&value) && filter.accept(&value, VALUE, None) {
            found.push(range);
        }
    }
    option_values(
        patterns,
        bytes,
        &|value| generated(value) && in_text(value.start),
        &mut found,
    );
    found
        .into_iter()
        .filter(|range| !starts_expression(bytes, range))
        .map(|range| SecretFilter::mask(&lossy(bytes, &range), range))
        .collect()
}

/// Is the text at `range` no value but the start of an expression, because the quote that ends it
/// stands inside the placeholder it opens (`password='{form.get('password')}'`)?
///
/// It has to read as such a start, and up to the end of the placeholder every quote needs its
/// partner. The quote that ends a value has none there.
fn starts_expression(bytes: &[u8], range: &Range<usize>) -> bool {
    /// Most bytes read of the rest of a placeholder.
    const MAX_REST: usize = 256;
    let text = bytes.get(range.clone()).unwrap_or_default();
    let text = text.strip_prefix(b"$").unwrap_or(text);
    let Some(expression) = text.strip_prefix(b"{") else {
        return false;
    };
    let operand_follows = matches!(expression.last(), Some(b'(' | b'[' | b'|' | b'?'));
    let reads_as_code = expression
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && expression
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_.()[]|?".contains(b));
    if !operand_follows || !reads_as_code {
        return false;
    }
    let rest = bytes.get(range.end..).unwrap_or_default();
    let Some(quote @ (b'"' | b'\'' | b'`')) = rest.iter().find(|b| **b != b'\\') else {
        return false;
    };
    let mut quotes = 0;
    for b in rest.iter().take(MAX_REST) {
        match b {
            b'}' => return quotes % 2 == 0,
            b'{' | b'\n' => return false,
            b if b == quote => quotes += 1,
            _ => {}
        }
    }
    false
}

/// The filters of a value whose own form says that it is a credential.
const VALUE: Check = Check {
    placeholders: true,
    markers: false,
    generic: false,
    modes: true,
};

/// The filters of a value found by its name.
const NAMED: Check = Check {
    placeholders: true,
    markers: false,
    generic: true,
    modes: true,
};

fn lossy(bytes: &[u8], range: &Range<usize>) -> String {
    String::from_utf8_lossy(bytes.get(range.clone()).unwrap_or_default()).into_owned()
}

/// Is `value` spelled out, rather than built from other values or masked already?
fn is_literal(value: &str) -> bool {
    let template = value
        .find('{')
        .is_some_and(|open| value[open..].contains('}'));
    !template
        && !["$(", "%(", "%s", "…"]
            .iter()
            .any(|mark| value.contains(mark))
}

/// Does `value` read as words: runs of letters, joined the way names, keys, paths and member
/// accesses are? Letters with capitals all over them (`XkpQvMrZt`) read as none.
fn reads_as_words(value: &str) -> bool {
    value
        .split(['-', '_', '.', '/', ':', ',', '?'])
        .all(reads_as_word)
}

/// Is `part` a run of letters without capitals all over it?
pub(crate) fn reads_as_word(part: &str) -> bool {
    // An acronym at either end counts as one capital (`HTTPServer`, `NodeJS`).
    let after = part.trim_start_matches(char::is_uppercase);
    let inner = after.trim_end_matches(char::is_uppercase);
    let capitals =
        inner.chars().filter(|c| c.is_uppercase()).count() + usize::from(inner.len() < after.len());
    part.chars().all(char::is_alphabetic) && (capitals <= 1 || capitals * 3 < part.chars().count())
}

/// How a `-p` option is given its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Given {
    /// `-pvalue`: as likely the start of a longer option (`-profile=...`).
    Attached,
    /// `-p'value'`, `-p=value`, or a value of any form in a command that logs in.
    Password,
    /// `-p value`: the option names a folder, a port or a project in most commands.
    Apart,
}

/// The passwords given with a `-p` option. `accepts` tells whether the text at a place can be one,
/// whatever gives it.
fn option_values(
    patterns: &Patterns,
    bytes: &[u8],
    accepts: &dyn Fn(&Range<usize>) -> bool,
    found: &mut Vec<Range<usize>>,
) {
    let mut commands = Commands::new(patterns, bytes);
    let mut from = 0;
    while let Some(caps) = patterns.option.captures_at(bytes, from) {
        let Some(option) = caps.get(0) else {
            return;
        };
        let start = option.end();
        let (listed, quote) = (caps.name("listed"), caps.name("quote"));
        let apart = listed.is_some() || caps.name("apart").is_some();
        let given = if apart && !commands.logs_in(option.start(), listed.is_some()) {
            Given::Apart
        } else if apart || quote.is_some() || caps.name("equals").is_some() {
            Given::Password
        } else {
            Given::Attached
        };
        let is_value =
            |range: &Range<usize>| is_option_value(&lossy(bytes, range), given) && accepts(range);
        // All that the quotes hold, or else the text up to the first space or separator.
        let quoted = listed
            .or(quote)
            .and_then(|open| written_at(bytes, open.start(), false))
            .map(|value| value.range)
            .filter(|range| !(quote.is_some() && joins_literals(&bytes[range.clone()])));
        let run = start..start + option_length(bytes.get(start..).unwrap_or_default());
        // The quote after `-p` may as well end the literal that the option stands in.
        let run_is_value =
            quote.is_none() || bytes.get(start).is_some_and(u8::is_ascii_alphanumeric);
        let value = quoted
            .filter(is_value)
            .or_else(|| Some(run.clone()).filter(|r| run_is_value && is_value(r)));
        // Text is read again only behind a quote or a space, which can stand before an option of
        // its own; the next one like it ends the text read there.
        from = match value {
            Some(value) => {
                let end = value.end;
                found.push(value);
                end
            }
            None if apart || quote.is_some() => start - 1,
            None => run.end,
        };
    }
}

/// Is a text between two quotes what joins two literals (`'-p' + password + ' '`), so that the
/// first quote ends a literal and the second one starts another?
fn joins_literals(text: &[u8]) -> bool {
    let joins = |b: Option<&u8>| {
        b.is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'+' | b',' | b'"' | b'\'' | b'`'))
    };
    joins(text.first()) && joins(text.last())
}

/// The commands of a text, read once from its start to its end while its options are asked for.
struct Commands<'t> {
    bytes: &'t [u8],
    /// The words that tell of a login, without those before `read_to`.
    logins: Peekable<Matches<'t, 't>>,
    /// Where the last of these words before `read_to` starts.
    last_login: Option<usize>,
    read_to: usize,
    /// Where the command that holds `read_to` begins on its line.
    line: usize,
    /// Where the arguments of the lists begin that are open at `read_to`.
    lists: Vec<usize>,
}

impl<'t> Commands<'t> {
    fn new(patterns: &'t Patterns, bytes: &'t [u8]) -> Commands<'t> {
        Commands {
            bytes,
            logins: patterns.login.find_iter(bytes).peekable(),
            last_login: None,
            read_to: 0,
            line: 0,
            lists: Vec::new(),
        }
    }

    /// Does the command that holds the option at `at` log in (`sshpass`, `docker login`)? It is
    /// what stands before the option on its line, or, for an argument of a list, in the list. The
    /// options are asked for in file order.
    fn logs_in(&mut self, at: usize, listed: bool) -> bool {
        let unread = self.bytes.get(self.read_to..at).unwrap_or_default();
        for (after, b) in (self.read_to + 1..).zip(unread) {
            match b {
                b'\n' | b';' | b'|' | b'&' => self.line = after,
                b'(' | b'[' => self.lists.push(after),
                b')' | b']' => {
                    self.lists.pop();
                }
                _ => {}
            }
        }
        self.read_to = self.read_to.max(at);
        while let Some(login) = self.logins.next_if(|word| word.end() <= at) {
            self.last_login = Some(login.start());
        }
        let list = self.lists.last().filter(|_| listed);
        let begins = list.copied().unwrap_or(self.line);
        self.last_login.is_some_and(|login| login >= begins)
    }
}

/// How many bytes the value of a `-p` option has without quotes: up to a space, a quote or what a
/// shell reads as the end of a word.
fn option_length(rest: &[u8]) -> usize {
    let ends = |b: &u8| b.is_ascii_whitespace() || b"\"'`\\;|&()<>".contains(b);
    rest.iter().position(ends).unwrap_or(rest.len())
}

/// Can `value` be the password of a `-p` option? On its own (`-p value`) it has to look generated.
/// Otherwise it is no longer option (`-profile=...`), no port and no path.
fn is_option_value(value: &str, given: Given) -> bool {
    let has = |f: fn(&char) -> bool| value.chars().any(|c| f(&c));
    if given == Given::Apart {
        let mixed = has(char::is_ascii_lowercase)
            && has(char::is_ascii_uppercase)
            && has(char::is_ascii_digit);
        return value.len() >= 8
            && !value.contains(|c: char| c == '/' || c.is_whitespace())
            && (mixed || alternates(value));
    }
    // The rest of a longer option, or of a list of options (`-p,-u`).
    let goes_on = given == Given::Attached
        && (value.starts_with(['-', '='])
            || value.starts_with(",-")
            || value
                .split_once(['=', ':'])
                .is_some_and(|(name, _)| name.chars().all(|c| c.is_ascii_lowercase() || c == '-')));
    // Ports, their ranges and their mappings (`127.0.0.1:8080:80/udp`). A longer number is none.
    let is_number = |text: &str| text.len() >= 6 && text.bytes().all(|b| b.is_ascii_digit());
    let ports = value.split('/').next().is_some_and(|p| {
        !is_number(p)
            && p.bytes()
                .all(|b| b.is_ascii_digit() || b".:,-[]".contains(&b))
    });
    value.len() >= 6
        && has(char::is_ascii_alphanumeric)
        && !goes_on
        && !ports
        && !value.starts_with(['/', '.'])
        && !value.starts_with("--")
}

/// Do letters and digits take turns in `value`, as in a generated text (`xk8pq2vm`, `4f09ac31`)?
/// The names of folders and projects have a number at the end, or a few in them.
pub(crate) fn alternates(value: &str) -> bool {
    let turns = value
        .as_bytes()
        .windows(2)
        .filter(|w| matches!(w, [a, b] if a.is_ascii_digit() != b.is_ascii_digit()))
        .count();
    turns >= 4 && value.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// The values given to names that end in a credential word.
fn named_values(
    patterns: &Patterns,
    bytes: &[u8],
    filter: &SecretFilter,
    in_text: &dyn Fn(usize) -> bool,
    found: &mut Vec<Range<usize>>,
) {
    // The end of the last value read. Names inside it are part of it, so that every byte is
    // read as a value a few times at most; a name that ends it may have a value of its own.
    let mut read_to = 0;
    for m in patterns.name.find_iter(bytes) {
        if m.start() < read_to && m.end() != read_to {
            continue;
        }
        let Some(name) = name_ending(bytes, m.range()) else {
            continue;
        };
        let Some((value, link)) = value_of(patterns, bytes, &name.text, m.end()) else {
            continue;
        };
        let accepted = is_credential(filter, &name, &lossy(bytes, &value.range), link)
            && (value.quoted || in_text(value.range.start));
        if accepted || !value.quoted {
            read_to = value.range.end;
        }
        if accepted {
            found.push(value.range);
        }
    }
}

/// A name that ends in a credential word.
struct Name {
    text: String,
    /// Its `pass` ends a longer word, as in `SSHPASS` and in `compass`: the value has to tell.
    within_word: bool,
}

/// The name that ends with the credential word at `word`, or `None` when the name goes on after
/// it (`password_label`).
fn name_ending(bytes: &[u8], word: Range<usize>) -> Option<Name> {
    let in_name = |b: &u8| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'$');
    let rest = bytes.get(word.end..)?;
    let goes_on = match rest {
        [b'-', next, ..] => next.is_ascii_alphanumeric(),
        [next, ..] => in_name(next),
        [] => false,
    };
    if goes_on {
        return None;
    }
    let before = bytes.get(..word.start)?;
    let text = bytes.get(word.clone())?;
    // `pass` ends too many words to say much, unless it starts a word of its own or is a
    // capitalised one (`dbPass`).
    let letters = text.iter().take_while(|b| !b.is_ascii_digit()).count();
    let within_word = letters == 4
        && before.last().is_some_and(u8::is_ascii_alphanumeric)
        && !(text.starts_with(b"Pa") && !before.last().is_some_and(u8::is_ascii_uppercase));
    let length = before
        .iter()
        .rev()
        .take(MAX_NAME)
        .take_while(|b| in_name(b) || matches!(**b, b'-' | b'.'))
        .count();
    Some(Name {
        text: lossy(bytes, &(word.start - length..word.end)),
        within_word,
    })
}

/// The value the text after a name gives it, and how it is linked to the name.
fn value_of(patterns: &Patterns, bytes: &[u8], name: &str, end: usize) -> Option<(Written, Link)> {
    let rest = bytes.get(end..)?;
    let Some(caps) = patterns.link.captures(rest) else {
        // `--password value`.
        let spaces = rest
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        return (name.starts_with("--") && spaces > 0)
            .then(|| written_at(bytes, end + spaces, true))
            .flatten()
            .map(|value| (value, Link::Loose));
    };
    let link = caps.name("link")?.as_bytes();
    let at = end + caps.get(0)?.end();
    let (spaced, next_line) = (
        caps.name("space").is_some_and(|m| !m.is_empty()),
        caps.name("line").is_some(),
    );
    // Only these two give a value without quotes. After another link such text is not even
    // measured: a run of names (`password??password??`) would be read once for each of them.
    let bare = !next_line && matches!(link, b":" | b"=");
    let value = written_at(bytes, at, bare)?;
    if value.quoted {
        return match link {
            b"," if caps.name("close").is_none() => None,
            b"," => Some((value, Link::Listed)),
            b":" | b"=>" => Some((value, Link::Loose)),
            _ => Some((value, Link::Given)),
        };
    }
    match link {
        // `password: str = "..."`.
        b":" => {
            let declared = patterns
                .annotation
                .find(bytes.get(at..)?)
                .and_then(|m| written_at(bytes, at + m.end(), false));
            Some(match declared {
                Some(value) => (value, Link::Given),
                None => (value, Link::Loose),
            })
        }
        _ if spaced => Some((value, Link::Loose)),
        _ => Some((value, Link::Given)),
    }
}

/// The value written at `at`: a string literal of either language, also one whose quotes are
/// escaped because it stands in another, or, with `bare`, the text up to the next space or
/// separator.
fn written_at(bytes: &[u8], at: usize, bare: bool) -> Option<Written> {
    let rest = bytes.get(at..)?;
    let prefix = rest
        .iter()
        .take(2)
        .take_while(|b| b"bBfFrRuU".contains(b))
        .count();
    let prefix = match rest.get(prefix) {
        Some(b'"' | b'\'') => prefix,
        _ => 0,
    };
    let quote: &[u8] = match rest.get(prefix..)? {
        [b'\\', b'"', ..] => b"\\\"",
        [b'\\', b'\'', ..] => b"\\'",
        [b'"', b'"', b'"', ..] => b"\"\"\"",
        [b'\'', b'\'', b'\'', ..] => b"'''",
        [b'"', ..] => b"\"",
        [b'\'', ..] => b"'",
        [b'`', ..] => b"`",
        _ => {
            let length = if bare { bare_length(rest) } else { 0 };
            return (length > 0).then(|| Written {
                range: at..at + length,
                quoted: false,
            });
        }
    };
    let start = at + prefix + quote.len();
    let several_lines = quote.len() == 3 || quote == b"`";
    let mut end = start;
    loop {
        let rest = bytes.get(end..)?;
        if rest.starts_with(quote) {
            return Some(Written {
                range: start..end,
                quoted: true,
            });
        }
        match rest.first()? {
            b'\n' if !several_lines => return None,
            b'\\' => end += 2,
            _ => end += 1,
        }
    }
}

/// How many bytes a value without quotes has: up to a space, a quote or a separator. Signs of
/// equality count only between others: they pad an encoded value, and end a name.
fn bare_length(rest: &[u8]) -> usize {
    let ends = |i: usize, b: u8| {
        b.is_ascii_whitespace()
            || b.is_ascii_control()
            || matches!(
                b,
                b'"' | b'\''
                    | b'`'
                    | b','
                    | b';'
                    | b'&'
                    | b'|'
                    | b'('
                    | b')'
                    | b'<'
                    | b'>'
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
                    | b'\\'
            )
            || (b == b'=' && i > 0)
    };
    rest.iter()
        .enumerate()
        .position(|(i, b)| ends(i, *b))
        .unwrap_or(rest.len())
}

/// Is `value`, which `link` gives to `name`, a credential?
fn is_credential(filter: &SecretFilter, name: &Name, value: &str, link: Link) -> bool {
    // The filters judge names and labels; a longer value is judged by its first part.
    let judged: String = value.chars().take(filter.max_length).collect();
    if !is_literal(&judged) || !filter.accept(&judged, NAMED, Some(&name.text)) {
        return false;
    }
    let long = judged.chars().count() >= MIN_OCCURRENCE;
    let mixed = long
        && judged.contains(|c: char| c.is_ascii_digit())
        && judged.contains(|c: char| c.is_ascii_alphabetic());
    // The number a constant names (`HARBOR_PASS: 0x0A30`).
    let number = judged
        .strip_prefix("0x")
        .is_some_and(|n| n.len() <= 8 && n.bytes().all(|b| b.is_ascii_hexdigit()));
    if number {
        return false;
    }
    // A bare `token` names the token of a parser far more often than a credential.
    let word = name.text.rsplit('.').next().unwrap_or(&name.text);
    let word = word.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    if link == Link::Listed || name.within_word || word.eq_ignore_ascii_case("token") {
        return mixed;
    }
    // One long word can be a password. A word after a colon, and words joined the way names, keys
    // and paths are, read as labels.
    let one_word = judged.chars().all(|c| c.is_ascii_lowercase());
    !reads_as_words(&judged) || (link == Link::Given && one_word && long)
}

// ----------------------------------------------------------------------------------------------
// Text in code

/// Where a file holds text rather than code, found when it is first asked for.
struct TextSpans<'c, 'f> {
    file: &'c FileContext<'f>,
    /// Every place of a file that is no code is text.
    is_code: bool,
    spans: OnceCell<CodeSpans>,
}

/// The units of code of a file and the texts in them, each sorted and disjoint.
struct CodeSpans {
    units: Vec<Range<usize>>,
    texts: Vec<Range<usize>>,
}

impl TextSpans<'_, '_> {
    /// Is `at` in a string, a comment or markup, or outside every unit of code?
    fn holds(&self, at: usize) -> bool {
        if !self.is_code {
            return true;
        }
        let spans = self.spans.get_or_init(|| {
            let mut units = Vec::new();
            let mut texts = Vec::new();
            for unit in &self.file.units {
                texts.extend(strings_outside_tree(unit));
                units.push(unit.parsed.root().byte_range());
                collect_texts(unit, &mut texts);
            }
            CodeSpans {
                units: joined(units),
                texts: joined(texts),
            }
        });
        holds(&spans.texts, at) || !holds(&spans.units, at)
    }
}

/// The ranges sorted, those that touch or overlap joined.
fn joined(mut ranges: Vec<Range<usize>>) -> Vec<Range<usize>> {
    ranges.sort_by_key(|r| (r.start, r.end));
    let mut out: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
    for r in ranges {
        match out.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => out.push(r),
        }
    }
    out
}

fn holds(ranges: &[Range<usize>], at: usize) -> bool {
    let i = ranges.partition_point(|r| r.end <= at);
    ranges.get(i).is_some_and(|r| r.start <= at)
}

fn is_text(kind: &str) -> bool {
    matches!(
        kind,
        "string_content"
            | "string_fragment"
            | "escape_sequence"
            | "comment"
            | "html_comment"
            | "jsx_text"
    )
}

static TEXTS: KindSet = KindSet::new(is_text);

/// The strings, comments and markup texts of a unit, each without those inside it. One cursor
/// walks a tree without a list of its nodes, so its depth costs nothing.
pub(crate) fn collect_texts(unit: &UnitContext<'_>, out: &mut Vec<Range<usize>>) {
    if let Some(nodes) = unit.nodes() {
        let mut after = 0;
        for at in of_kinds(nodes, &TEXTS) {
            if at >= after {
                after = nodes.end(at);
                out.extend(nodes.node(at).map(|n| n.byte_range()));
            }
        }
        return;
    }
    let mut cursor = unit.parsed.root().walk();
    loop {
        let node = cursor.node();
        let is_text = is_text(node.kind());
        if is_text {
            out.push(node.byte_range());
        }
        if !is_text && cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn filter() -> &'static SecretFilter {
        &crate::catalog::catalog().secrets
    }

    /// The values found by their shape in a text without code.
    fn shaped(text: &str) -> Vec<String> {
        let mut found: Vec<String> = extended(shapes(text.as_bytes(), filter(), &|_| true))
            .into_iter()
            .map(|s| text[s.range].to_string())
            .collect();
        found.sort();
        found
    }

    fn range(range: Range<usize>, value: &str) -> SecretRange {
        SecretFilter::mask(value, range)
    }

    #[test]
    fn detected_secrets_are_masked_in_names() {
        let (long, short, longer) = ("Rk47vTq9Lw2Zp8Xs", "Hn63bWd5", "Rk47vTq9Lw2Zp8Xs-eu");
        let forms = [long, short, longer, "Zq7"].map(MaskedSecret::new);
        let mut secrets = DetectedSecrets::new(&forms);
        let shown = |value: &str| MaskedSecret::new(value).display();
        for (name, expected) in [
            ("/hook/plain", "/hook/plain".to_string()),
            ("", String::new()),
            (long, shown(long)),
            (
                "/bot/Rk47vTq9Lw2Zp8Xs/send",
                format!("/bot/{}/send", shown(long)),
            ),
            // The longest of two that start at one place, and several in one name.
            (
                "/Rk47vTq9Lw2Zp8Xs-eu/Hn63bWd5",
                format!("/{}/{}", shown(longer), shown(short)),
            ),
            ("Rk47Rk47vTq9Lw2Zp8Xs", format!("Rk47{}", shown(long))),
            (
                "/h\u{e9}\u{e9}/Hn63bWd5\u{e9}",
                format!("/h\u{e9}\u{e9}/{}\u{e9}", shown(short)),
            ),
            // A part of a secret, another case and a value too short to look for.
            ("/Rk47vTq9Lw2Zp8X", "/Rk47vTq9Lw2Zp8X".to_string()),
            ("/hn63bwd5/Zq7", "/hn63bwd5/Zq7".to_string()),
        ] {
            assert_eq!(secrets.mask(name), expected, "{name}");
        }
        assert!(!secrets.is_capped());
        assert_eq!(DetectedSecrets::default().mask(long), long);
    }

    #[test]
    fn names_past_the_work_bound_are_masked_as_a_whole() {
        let mut secrets = DetectedSecrets::new(&[MaskedSecret::new("Rk47vTq9Lw2Zp8Xs")]);
        secrets.work = MAX_SEARCH_WORK - 16;
        assert_eq!(secrets.mask("/Rk47vTq9Lw2Zp8Xt"), "/Rk47vTq9Lw2Zp8Xt");
        assert!(!secrets.is_capped());
        let masked = secrets.mask("/Rk47vTq9Lw2Zp8Xs");
        assert!(masked.starts_with("\u{2026}(17 chars, #"), "{masked}");
        assert!(secrets.is_capped());
        assert_eq!(secrets.mask("/hook"), "/hook");
    }

    #[test]
    fn every_pattern_compiles() {
        assert!(Patterns::get().is_some());
    }

    #[test]
    fn values_of_credential_names_are_found() {
        for text in [
            "DB_PASSWORD=Xk8pQ2vM7rZt",
            "export PGPASSWORD=Xk8pQ2vM7rZt; psql",
            "MYSQL_PWD='Xk8pQ2vM7rZt'",
            "db_pass = \"Xk8pQ2vM7rZt\"",
            "const dbPass = `Xk8pQ2vM7rZt`;",
            "auth: { user: 'mailer', pass: 'Xk8pQ2vM7rZt' }",
            "{\"clientSecret\": \"Xk8pQ2vM7rZt\"}",
            "{\\\"api-key\\\": \\\"Xk8pQ2vM7rZt\\\"}",
            "config['secret_key'] = b'Xk8pQ2vM7rZt'",
            "password: str = \"Xk8pQ2vM7rZt\"",
            "password?: string = 'Xk8pQ2vM7rZt'",
            "def f(password: Optional[Union[str, bytes]] = \"Xk8pQ2vM7rZt\")",
            "let apiKey: string | undefined = 'Xk8pQ2vM7rZt'",
            "password=\n    \"Xk8pQ2vM7rZt\"",
            "TOKEN = \"\"\"Xk8pQ2vM7rZt\"\"\"",
            "os.environ.get(\"API_KEY\", \"Xk8pQ2vM7rZt\")",
            "process.env.JWT_SECRET || 'Xk8pQ2vM7rZt'",
            "os.getenv(\"JWT_SECRET\") or 'Xk8pQ2vM7rZt'",
            "if password == 'Xk8pQ2vM7rZt':",
            "Server=db;User=app;Password=Xk8pQ2vM7rZt;",
            "https://files.internal/get?token=Xk8pQ2vM7rZt&page=2",
            "tool --password Xk8pQ2vM7rZt --verbose",
            "password: Xk8pQ2vM7rZt # and more",
            "tool --api-key=Xk8pQ2vM7rZt",
            "['--client-secret', 'Xk8pQ2vM7rZt']",
            "password: Xk8pQ2vM7rZt",
            "SSHPASS=Xk8pQ2vM7rZt sshpass -e ssh host",
            "DBPASS: Xk8pQ2vM7rZt",
            "connect(dbpass='Xk8pQ2vM7rZt')",
            "{'userpass': 'Xk8pQ2vM7rZt'}",
        ] {
            assert_eq!(shaped(text), ["Xk8pQ2vM7rZt"], "{text}");
        }
        // One long lower-case word is a value where nothing else can follow.
        assert_eq!(shaped("Password=harborlantern;"), ["harborlantern"]);
        // An encoded value keeps its text; the padding shows nothing.
        assert_eq!(
            shaped("secret=WGs4cFEydk03clp0Zg=="),
            ["WGs4cFEydk03clp0Zg"]
        );
    }

    #[test]
    fn schemes_urls_and_options_are_found() {
        for text in [
            "Authorization: Bearer Xk8pQ2vM7rZt",
            "headers = {'Authorization': 'token Xk8pQ2vM7rZt'}",
            "curl -H \"Authorization: Basic Xk8pQ2vM7rZt\"",
            "fetch(u, { headers: { authorization: 'Xk8pQ2vM7rZt' } })",
            "bearer%20Xk8pQ2vM7rZt",
            "postgres://svc:Xk8pQ2vM7rZt@db.internal/app",
            "'https://svc:Xk8pQ2vM7rZt@' + host",
            "redis://:Xk8pQ2vM7rZt@cache:6379",
            "mysql -u svc -pXk8pQ2vM7rZt -e 'select 1'",
            "['mysql', '-pXk8pQ2vM7rZt']",
            "sshpass -p Xk8pQ2vM7rZt ssh host",
            "['sshpass', '-p', 'Xk8pQ2vM7rZt', 'ssh']",
        ] {
            assert_eq!(shaped(text), ["Xk8pQ2vM7rZt"], "{text}");
        }
        // The value of an option in quotes (escaped in a literal of the same quotes), after a
        // sign of equality and in a list with one argument on each line.
        for text in [
            "mysql -u svc -p'Xk8pQ2vM7rZt' -e 'select 1'",
            "mysql -p\"Xk8pQ2vM7rZt\"",
            "'mysql -p\\'Xk8pQ2vM7rZt\\' -e'",
            "\"mysql -p\\\"Xk8pQ2vM7rZt\\\" -e\"",
            "docker login -p=Xk8pQ2vM7rZt registry",
            "docker login -p=\"Xk8pQ2vM7rZt\" registry",
            "sshpass -p 'Xk8pQ2vM7rZt' ssh host",
            "\"sshpass -p \\\"Xk8pQ2vM7rZt\\\" ssh host\"",
            "[\n  'sshpass',\n  '-p',\n  'Xk8pQ2vM7rZt',\n]",
            "run('tool', b'-p', b'Xk8pQ2vM7rZt')",
        ] {
            assert_eq!(shaped(text), ["Xk8pQ2vM7rZt"], "{text}");
        }
        assert_eq!(
            shaped("basic WGs4cFEydk03clp0Zg=="),
            ["WGs4cFEydk03clp0Zg=="]
        );
        // The password of a URL ends at the last `@` before the host.
        assert_eq!(shaped("amqp://svc:Xk8@pQ2vM7@mq"), ["Xk8@pQ2vM7"]);
    }

    #[test]
    fn option_values_need_no_capitals() {
        let hex = "4f09ac31be77d2068a5c1e93b0f4d7a2";
        for (text, value) in [
            // A command that logs in gives a password, in whatever words the list has it.
            ("sshpass -p harbor82 ssh host".to_string(), "harbor82"),
            ("['sshpass', '-p', 'harbor82']".to_string(), "harbor82"),
            (
                "[\"docker\",\n\"login\",\n\"-p\",\n\"harbor82\"]".into(),
                "harbor82",
            ),
            (
                "run('docker', 'login', '-u', str(user[0]), '-p', 'harbor82')".into(),
                "harbor82",
            ),
            ("# the password goes after -p harbor82".into(), "harbor82"),
            (format!("docker login -u ci -p {hex} registry"), hex),
            // However much stands between them.
            (
                format!("sshpass {}-p harbor82 ssh", "-v ".repeat(100)),
                "harbor82",
            ),
            (
                format!("['sshpass', {}'-p', 'harbor82']", "'-v',\n".repeat(100)),
                "harbor82",
            ),
            // An argument without a list around it is one of its line.
            ("args = 'sshpass', '-p', 'harbor82'".into(), "harbor82"),
            // In any other the value has to look generated.
            (format!("tool -u svc -p {hex}"), hex),
            ("tool -u svc -p xk8pq2vm7rzt".to_string(), "xk8pq2vm7rzt"),
            // No port has six digits.
            ("sshpass -p '4815162342' ssh host".into(), "4815162342"),
            ("mysql -u svc -p4815162342 -e".into(), "4815162342"),
            ("mysql -p'48#15!16$23' -e".into(), "48#15!16$23"),
            // Encoded text can begin with any of its signs.
            ("mysql -p+Xk8pQ2vM7 -e".into(), "+Xk8pQ2vM7"),
            // Quotes hold whatever a shell reads as the end of a word, too.
            ("mysql -p'Xk8 pQ2;vM7/rZt' -e".into(), "Xk8 pQ2;vM7/rZt"),
            ("mysql -p'+Xk8pQ2,vM7' -e".into(), "+Xk8pQ2,vM7"),
            // The quote that would end the value stands on another line.
            ("mysql -p'Xk8pQ2vM\n' -e".into(), "Xk8pQ2vM"),
        ] {
            assert_eq!(shaped(&text), [value], "{text}");
        }
        assert_eq!(
            shaped("mysqldump -p 'db name' -pXk8pQ2vM -p vM7rZtXk8 -p'pQ2vM7rZ'"),
            ["Xk8pQ2vM", "pQ2vM7rZ", "vM7rZtXk8"]
        );
    }

    #[test]
    fn the_other_uses_of_the_option_stay_readable() {
        for text in [
            // What joins two literals stands between two quotes as well.
            "'mysql -p' + password2 + ' -e'",
            "'mysql -p'+password2+' -e'",
            "\"mysql -p'\" + password2 + \"' -e\"",
            "['-p',password2,'-x']",
            "add_argument('-p', '--port2', type=int)",
            "use '-p' for port2 and '-q' for the rest",
            "use `-p` for port2 and `-q` for the rest",
            // Prompts, ports, folders, projects, versions and documents.
            "read -p 'Continue with step 2? ' answer",
            "docker run -p=8080:80 -p '9090:90' -p\"127.0.0.1:7070:70/udp\" app",
            "docker run -p=8080-8090:80-90/tcp -p'[::1]:8080:80' app",
            "nmap -p80,443,8080 -p1-65535 host",
            "ssh -p22022 host",
            "ssh -p 2222 host",
            "mkdir -p 'build 2' \"generated2\"",
            "docker compose -p myproject2024 up",
            "cargo test -p some_crate2 -p other-crate",
            "git log -p v1.2.3..v1.3.0",
            "allowed = 'k,-m,-p,-r1,-r2,-r3'",
            "patch -p1 < fix.diff",
            "tool patch -p '{\"spec\": {\"replicas\": 2}}'",
            "['pytest', '-p', 'no:cacheprovider']",
            // A password that is written elsewhere.
            "docker login -u ci -p $REGISTRY_TOKEN registry",
            "docker login -p \"$(cat token2.txt)\" registry",
            "mysql -p'${DB_PASSWORD}' -e",
            "sshpass -p \"$PASS\" ssh -p 2222 host",
            "sshpass -p <password> ssh host",
            "sshpass -p password ssh host",
            // The command that logs in is another one, or there is none.
            "docker login\nmkdir -p generated2",
            "sshpass -e ssh host; mkdir -p generated2",
            "    pass\nrun(['mkdir', '-p', 'generated2'])",
            "run(['sshpass', '-e']), run(['mkdir', '-p', 'generated2'])",
            "run('sshpass', ['mkdir', '-p', 'generated2'])",
            "print('sshpass')\nargs = 'mkdir', '-p', 'generated2'",
            "if passed: run('mkdir -p generated2')",
        ] {
            assert_eq!(shaped(text), Vec::<String>::new(), "{text}");
        }
    }

    #[test]
    fn placeholders_references_and_words_stay_readable() {
        for text in [
            "password = \"changeme\"",
            "password = \"${DB_PASSWORD}\"",
            "DB_PASSWORD=$DB_PASSWORD",
            "DB_PASSWORD=",
            "password=''",
            "password = f\"{prefix}-{suffix}\"",
            "secret = \"%s\" % value",
            "API_KEY = \"API_KEY\"",
            "password: \"Enter your password\"",
            "{\"password\": \"Passwort\", \"token\": \"Zugangsschluessel\"}",
            "lockerPassword: 'pier/lockerPassword'",
            "FERRY_TOKEN = 'pier/ferryToken'",
            "token = \"identifier\"",
            "token.type == 'LANTERN_WORD'",
            "fields = ['password', 'firstname', 'lastname']",
            "password_label = \"Xk8pQ2vM7rZt\"",
            "SSHPASS=$SSHPASS",
            "compass = \"north-east\"",
            "COMPASS=northwest",
            "bypass: true",
            "proxy --bypass=localhost:8080",
            "tests that pass, and others",
            "# the password: required",
            "# token is read here",
            "private_key = 'keys/server.pem'",
            "def f(auth_key: bytes, digest='sha256')",
            "Bearer authentication",
            "'Bearer ' + token",
            "Bearer <token>",
            "Basic seamanship",
            "basic 12-oarlock and Pier/2.3-only moorings",
            "# password: process.env.DB_PASSWORD",
            "# secret: lantern?.withShutters",
            "HARBOR_NORTH_PASS: 0x0A31",
            "https://abc:xyz@example.com",
            "authorization: requireUser",
            "http://localhost:3000/@scope/name",
            "http://host:8080?owner=a@b.example",
            "postgres://user:password@localhost/db",
            "postgres://${user}:${pass}@host/db",
            "postgres://{user}:{pass}@host/db",
            "find . -path ./build -prune",
            "tool -profile=Release2 -platform:x64build",
            "docker run -p 8080:8080 -p127.0.0.1:5432:5432/tcp",
            "mkdir -p build/output",
            "mkdir -p generated2",
        ] {
            assert_eq!(shaped(text), Vec::<String>::new(), "{text}");
        }
    }

    #[test]
    fn a_quote_inside_a_placeholder_ends_no_value() {
        for text in [
            "f\"login='{form.get('login')}' AND password='{form.get('password')}'\"",
            "f\"password='{form['password']}'\"",
            "f\"password='{digest(form['password'].encode()).hex()}'\"",
            "f\"password='{read_form()['password']}'\"",
            "f'password=\"{form.get(\"password\", \"\")}\"'",
            "`password = '${digest(body['password'])}'`",
            "`password = '${body.password||''}'`",
            "'{\\\"password\\\": \\\"{form.get(\\\"password\\\")}\\\"}'",
            "f\"mysql -p'{settings.get('password')}' -e\"",
        ] {
            assert_eq!(shaped(text), Vec::<String>::new(), "{text}");
        }
        // A value that only looks like the start of an expression: its last quote ends it.
        for text in [
            "password='{Xk8pQ2vM7('",
            "{'password': '{Xk8pQ2vM7(', 'user': 'svc'}",
            "{\"user\": \"svc\", \"password\": \"{Xk8pQ2vM7(\"}",
            "connect(password='{Xk8pQ2vM7(')\nother('{x}')",
        ] {
            assert_eq!(shaped(text), ["{Xk8pQ2vM7("], "{text}");
        }
        // And one with other signs in it is a value whatever follows.
        assert_eq!(
            shaped("password='{Xk8#pQ2vM7(', pattern='a}b'"),
            ["{Xk8#pQ2vM7("]
        );
        // The value that the expression falls back to is one, too.
        assert_eq!(
            shaped("f\"password='{form.get('password', 'Xk8pQ2vM7rZt')}'\""),
            ["Xk8pQ2vM7rZt"]
        );
    }

    #[test]
    fn names_and_paths_read_as_words() {
        for words in [
            "",
            "SECRET",
            "iOS",
            "userID",
            "getUserById",
            "HTTPServer",
            "HarborJS.LanternArrayView",
            "lanternInitTable?.withShutters",
            "keys/server.pem",
            "auth/set-token",
        ] {
            assert!(reads_as_words(words), "{words}");
        }
        for value in [
            "XkpQvMrZt",
            "service.XkpQvMrZt",
            "Xk8pQ2vM",
            "harbor lantern",
            "a=b",
        ] {
            assert!(!reads_as_words(value), "{value}");
        }
    }

    #[test]
    fn a_name_in_code_is_no_value() {
        let code = |text: &str| shapes(text.as_bytes(), filter(), &|_| false).len();
        assert_eq!(code("connect(password=password2)"), 0);
        assert_eq!(code("x = total -pXk8pQ2vM7rZt"), 0);
        assert_eq!(code("{ authorization: readHeader2 }"), 0);
        assert_eq!(code("connect(password='Xk8pQ2vM7rZt')"), 1);
        assert_eq!(code("{ authorization: 'token Xk8pQ2vM7rZt' }"), 1);
    }

    #[test]
    fn masked_text_is_not_masked_again() {
        for text in [
            "connect(password='Xk8pQ2vM7rZt')",
            "get('https://svc:Xk8pQ2vM7rZt@host')",
            "{'Authorization': 'Bearer Xk8pQ2vM7rZt'}",
        ] {
            let once = mask_text(filter(), text.to_string());
            assert!(once.contains("Xk…(12 chars"), "{once}");
            assert!(!once.contains("Xk8"), "{once}");
            assert_eq!(mask_text(filter(), once.clone()), once);
        }
        for plain in ["", "views.users.get", "a password is needed", "é: \"ü\""] {
            assert_eq!(mask_text(filter(), plain.to_string()), plain);
        }
    }

    #[test]
    fn disjoint_ranges_keep_the_first_of_two() {
        let r = disjoint(vec![
            range(5..20, "b"),
            range(0..10, "a"),
            range(2..4, "c"),
            range(30..30, "d"),
        ]);
        let spans: Vec<_> = r.iter().map(|r| r.range.clone()).collect();
        assert_eq!(spans, [0..10, 10..20]);
        assert_eq!(r[1].masked, MaskedSecret::new("b"));
    }

    #[test]
    fn united_ranges_add_only_what_is_new() {
        let first = vec![range(10..20, "a"), range(30..40, "a")];
        let more = vec![
            range(0..5, "b"),
            range(12..15, "b"),
            range(18..35, "b"),
            range(38..50, "b"),
        ];
        let r = united(first, more);
        let spans: Vec<_> = r.iter().map(|r| r.range.clone()).collect();
        assert_eq!(spans, [0..5, 10..20, 20..30, 30..40, 40..50]);
        assert_eq!(r[2].masked, MaskedSecret::new("b"));
        assert_eq!(r[3].masked, MaskedSecret::new("a"));
    }

    #[test]
    fn overlapping_places_are_one_range() {
        let r = extended(vec![
            range(4..9, "b"),
            range(0..6, "a"),
            range(0..3, "c"),
            range(9..12, "d"),
        ]);
        let spans: Vec<_> = r.iter().map(|r| r.range.clone()).collect();
        assert_eq!(spans, [0..9, 9..12]);
        assert_eq!(r[0].masked, MaskedSecret::new("a"));
    }

    /// Where `search` finds values that stand at `known`, as (start, end).
    fn found(text: &str, known: &[&str]) -> Vec<(usize, usize)> {
        let accepted: Vec<SecretRange> = known
            .iter()
            .map(|v| {
                let at = text.find(v).unwrap();
                range(at..at + v.len(), v)
            })
            .collect();
        let needles = needles(text.as_bytes(), &accepted, &[]);
        let mut capped = Vec::new();
        let r = search(
            text.as_bytes(),
            &needles,
            &disjoint(accepted),
            &|_| true,
            &mut capped,
        );
        assert!(capped.is_empty());
        r.iter().map(|r| (r.range.start, r.range.end)).collect()
    }

    #[test]
    fn every_other_occurrence_is_found() {
        assert_eq!(
            found("k=Xk8pQ2vM z=Xk8pQ2vMXk8pQ2vM", &["Xk8pQ2vM"]),
            [(13, 21), (21, 29)]
        );
        // Too short to be looked for.
        assert!(found("k=Xk8pQ2v z=Xk8pQ2v", &["Xk8pQ2v"]).is_empty());
        // The longest of several that start alike, also at the end of the file.
        let text = "a=Xk8pQ2vM b=Xk8pQ2vM7rZt c=Xk8pQ2vM7rZt";
        assert_eq!(found(text, &["Xk8pQ2vM", "Xk8pQ2vM7rZt"]), [(28, 40)]);
        // Places that overlap are one.
        assert_eq!(
            found("a=abcdabcd b=abcdabcdabcd", &["abcdabcd"]),
            [(13, 25)]
        );
    }

    #[test]
    fn a_value_with_escapes_is_found_as_it_reads() {
        for (raw, value) in [
            ("Xk8\\x70Q2vM7", "Xk8pQ2vM7"),
            ("Xk8pQ2\" \"vM7rZt", "Xk8pQ2vM7rZt"),
            ("Xk8pQ2'\n  # joined\n  'vM7rZt", "Xk8pQ2vM7rZt"),
            ("Xk8pQ2vM7\\ud83d\\udd11", "Xk8pQ2vM7\u{1f511}"),
            ("Xk8pQ2vM7\\U0001f511", "Xk8pQ2vM7\u{1f511}"),
        ] {
            let masked = MaskedSecret::new(value);
            assert_eq!(decoded(raw.as_bytes(), &masked).as_deref(), Some(value));
        }
        // No reading of the text is the value.
        assert_eq!(decoded(b"a\\nb", &MaskedSecret::new("other")), None);
        assert_eq!(decoded(b"plain", &MaskedSecret::new("plain")), None);
    }
}
