//! API path patterns.
//!
//! An **API path** names a value by where it comes from, independent of local variable names:
//! `flask.request.args`, `sqlite3.connect()`, `sqlite3.Cursor.execute`, `express.Request.query`.
//! Segments are separated by `.`; a segment ending in `()` is the result of calling the path
//! before it. The binder writes `?` for a segment it could not resolve, so `?.strip` is the
//! `strip` attribute of a value of unknown origin.
//!
//! A **pattern** matches paths:
//! * a literal segment matches itself;
//! * `*` matches exactly one segment;
//! * `**` matches zero or more segments;
//! * `{a,b,c}` matches any one of the listed segments (each alternative may end in `()`).
//!
//! Matching walks the path's segments in place, without copying or splitting the path, and
//! takes time bounded by the number of pattern segments times the number of path segments,
//! however many `**` a pattern holds.

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Seg {
    Lit(String),
    Alt(Vec<String>),
    Any,
    AnyMany,
}

/// A compiled path pattern.
#[derive(Clone, PartialEq, Eq)]
pub struct PathPattern {
    text: String,
    segs: Vec<Seg>,
}

impl fmt::Debug for PathPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PathPattern({})", self.text)
    }
}

impl fmt::Display for PathPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// A malformed pattern.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("bad path pattern `{pattern}`: {why}")]
pub struct PatternError {
    pub pattern: String,
    pub why: String,
}

/// Split a path or pattern into segments on `.`, keeping `{a.b}` groups intact is not needed:
/// alternatives never contain dots.
fn split(text: &str) -> Vec<&str> {
    text.split('.').collect()
}

impl PathPattern {
    pub fn parse(text: &str) -> Result<PathPattern, PatternError> {
        let err = |why: &str| PatternError {
            pattern: text.to_string(),
            why: why.to_string(),
        };
        if text.is_empty() {
            return Err(err("empty"));
        }
        let mut segs = Vec::new();
        for raw in split(text) {
            if raw.is_empty() {
                return Err(err("empty segment"));
            }
            let seg = match raw {
                "*" => Seg::Any,
                "**" => Seg::AnyMany,
                _ if raw.starts_with('{') => {
                    let inner = raw
                        .strip_prefix('{')
                        .and_then(|r| r.strip_suffix('}'))
                        .ok_or_else(|| err("unclosed `{`"))?;
                    let alts: Vec<String> =
                        inner.split(',').map(|s| s.trim().to_string()).collect();
                    if alts
                        .iter()
                        .any(|a| a.is_empty() || a.contains(['*', '{', '}']))
                    {
                        return Err(err("bad alternative"));
                    }
                    Seg::Alt(alts)
                }
                _ => {
                    if raw.contains(['*', '{', '}', ' ']) {
                        return Err(err("wildcards must be whole segments"));
                    }
                    Seg::Lit(raw.to_string())
                }
            };
            segs.push(seg);
        }
        Ok(PathPattern {
            text: text.to_string(),
            segs,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// True when the pattern has no wildcard: it matches exactly the paths listed by
    /// [`PathPattern::expand_exact`].
    pub fn is_exact(&self) -> bool {
        self.segs
            .iter()
            .all(|s| matches!(s, Seg::Lit(_) | Seg::Alt(_)))
    }

    /// For exact patterns, every path they match (alternations expanded). Empty otherwise.
    pub fn expand_exact(&self) -> Vec<String> {
        if !self.is_exact() {
            return Vec::new();
        }
        let mut out = vec![String::new()];
        for (i, s) in self.segs.iter().enumerate() {
            let alts: Vec<&str> = match s {
                Seg::Lit(l) => vec![l.as_str()],
                Seg::Alt(a) => a.iter().map(String::as_str).collect(),
                _ => unreachable!("checked by is_exact"),
            };
            let mut next = Vec::with_capacity(out.len() * alts.len());
            for prefix in &out {
                for a in &alts {
                    let mut p = prefix.clone();
                    if i > 0 {
                        p.push('.');
                    }
                    p.push_str(a);
                    next.push(p);
                }
            }
            out = next;
        }
        out
    }

    /// The texts a path's first segment must have for this pattern to match it: the literal or
    /// the alternatives of its first segment. `None` when the first segment is `*` or `**`,
    /// which match any first segment.
    pub(crate) fn first_segment_texts(&self) -> Option<Vec<&str>> {
        match self.segs.first()? {
            Seg::Lit(l) => Some(vec![l.as_str()]),
            Seg::Alt(a) => Some(a.iter().map(String::as_str).collect()),
            Seg::Any | Seg::AnyMany => None,
        }
    }

    /// Does `path` match this pattern?
    ///
    /// The path's segments are read in place. A `**` first matches no segment; when a later
    /// segment does not match, the most recent `**` takes one more segment and matching goes on
    /// from the segment after it. Going back to an earlier `**` is never needed: whatever an
    /// earlier one would take, the later one can take instead, since it matches any segments.
    /// Each `**` takes at most every segment once, so a match costs at most the number of
    /// pattern segments times the number of path segments.
    pub fn matches(&self, path: &str) -> bool {
        let segs = &self.segs;
        // The next pattern segment, and the byte offset where the path's next segment starts
        // (`None` once every segment is matched; an empty path is one empty segment).
        let mut p = 0usize;
        let mut at: Option<usize> = Some(0);
        // The pattern segment after the most recent `**`, and where the path segments it has
        // not taken start.
        let mut star: Option<(usize, Option<usize>)> = None;
        loop {
            match segs.get(p) {
                Some(Seg::AnyMany) => {
                    p += 1;
                    star = Some((p, at));
                    continue;
                }
                Some(seg) => {
                    if let Some(start) = at {
                        let (part, next) = segment_at(path, start);
                        if seg_matches(seg, part) {
                            p += 1;
                            at = next;
                            continue;
                        }
                    }
                }
                None if at.is_none() => return true,
                None => {}
            }
            // A mismatch: the most recent `**` takes one more segment, if any is left.
            match star {
                Some((after, Some(start))) => {
                    let (_, next) = segment_at(path, start);
                    star = Some((after, next));
                    p = after;
                    at = next;
                }
                _ => return false,
            }
        }
    }
}

/// The path segment that starts at byte `start` of `path`, and where the next one starts
/// (`None` after the last). `start` is 0 or just past a `.`, so it is always a character
/// boundary.
fn segment_at(path: &str, start: usize) -> (&str, Option<usize>) {
    let rest = path.get(start..).unwrap_or("");
    match rest.find('.') {
        Some(i) => (&rest[..i], Some(start + i + 1)),
        None => (rest, None),
    }
}

fn seg_matches(seg: &Seg, part: &str) -> bool {
    match seg {
        Seg::Lit(l) => l == part,
        Seg::Alt(a) => a.iter().any(|x| x == part),
        Seg::Any => true,
        Seg::AnyMany => true,
    }
}

/// The matcher this module had before it read paths in place: split the path into a list of
/// segments and try every split point of each `**` in turn. Kept for tests, as the reference
/// the in-place matcher and the table lookups are compared with.
#[cfg(test)]
pub(crate) fn reference_matches(pattern: &PathPattern, path: &str) -> bool {
    fn match_from(segs: &[Seg], parts: &[&str]) -> bool {
        match segs.split_first() {
            None => parts.is_empty(),
            Some((Seg::AnyMany, rest)) => (0..=parts.len()).any(|k| match_from(rest, &parts[k..])),
            Some((seg, rest)) => match parts.split_first() {
                Some((p, prest)) => seg_matches(seg, p) && match_from(rest, prest),
                None => false,
            },
        }
    }
    let parts = split(path);
    match_from(&pattern.segs, &parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(p: &str, path: &str) -> bool {
        PathPattern::parse(p).unwrap().matches(path)
    }

    /// Every sequence of 1 to `max_segments` segments over `alphabet`, joined with `.`.
    fn all_paths(alphabet: &[&str], max_segments: usize) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut level: Vec<Vec<&str>> = vec![Vec::new()];
        for _ in 0..max_segments {
            let mut next: Vec<Vec<&str>> = Vec::new();
            for prefix in &level {
                for seg in alphabet {
                    let mut p = prefix.clone();
                    p.push(seg);
                    next.push(p);
                }
            }
            out.extend(next.iter().map(|p| p.join(".")));
            level = next;
        }
        out
    }

    #[test]
    fn pattern_matches_equals_reference() {
        // Every path of up to 4 segments over a 3-letter alphabet (a call segment among the
        // letters), with element and empty segments, against patterns of up to 3 segments that
        // use every kind of segment, and some longer ones.
        let paths = all_paths(&["a", "b", "c()", "[]", ""], 4);
        let mut patterns: Vec<String> = all_paths(&["a", "*", "**", "{a,b}", "c()", "[]"], 3);
        patterns.extend(
            [
                "**.**",
                "**.a.**.b",
                "a.**.**.b",
                "**.{a,c()}.**",
                "*.**.*",
                "**.[]",
                "a.[].**",
                "**.a.*.**.b.**",
                "{a,b}.**.{b,c()}",
            ]
            .map(String::from),
        );
        let mut checked = 0usize;
        for text in &patterns {
            let pattern = PathPattern::parse(text).expect("the test patterns parse");
            for path in &paths {
                assert_eq!(
                    pattern.matches(path),
                    reference_matches(&pattern, path),
                    "pattern `{text}` on path `{path}`"
                );
                checked += 1;
            }
        }
        assert!(checked > 100_000, "the comparison covers {checked} pairs");
    }

    #[test]
    fn many_wildcards_on_a_long_path_end_quickly() {
        // A pattern of many `**` against a long path that does not match: the in-place matcher
        // takes at most pattern segments times path segments steps.
        let pattern = PathPattern::parse(&["**", "a"].repeat(24).join(".")).unwrap();
        let path = vec!["a"; 200].join(".") + ".b";
        assert!(!pattern.matches(&path));
        let path = vec!["a"; 200].join(".");
        assert!(pattern.matches(&path));
    }

    #[test]
    fn first_segment_texts_name_the_literals_a_path_must_start_with() {
        let p = |t: &str| PathPattern::parse(t).unwrap();
        assert_eq!(p("a.*").first_segment_texts(), Some(vec!["a"]));
        assert_eq!(
            p("{a,b()}.**").first_segment_texts(),
            Some(vec!["a", "b()"])
        );
        assert_eq!(p("*.a").first_segment_texts(), None);
        assert_eq!(p("**.a").first_segment_texts(), None);
    }

    #[test]
    fn literal_and_wildcards() {
        assert!(m("flask.request.args", "flask.request.args"));
        assert!(!m("flask.request.args", "flask.request.form"));
        assert!(m("flask.request.*", "flask.request.form"));
        assert!(!m("flask.request.*", "flask.request"));
        assert!(m("**.strip", "?.strip"));
        assert!(m("**.strip", "flask.request.args.get().strip"));
        assert!(m("**.strip", "strip"));
        assert!(m(
            "sqlite3.{Connection,Cursor}.execute",
            "sqlite3.Cursor.execute"
        ));
        assert!(!m(
            "sqlite3.{Connection,Cursor}.execute",
            "sqlite3.Row.execute"
        ));
        assert!(m("sqlite3.connect()", "sqlite3.connect()"));
        assert!(m(
            "express.Application.{get,post}",
            "express.Application.post"
        ));
    }

    #[test]
    fn expand_exact_patterns() {
        let p = PathPattern::parse("a.{b,c}.{d(),e}").unwrap();
        assert!(p.is_exact());
        assert_eq!(
            p.expand_exact(),
            vec!["a.b.d()", "a.b.e", "a.c.d()", "a.c.e"]
        );
        assert!(!PathPattern::parse("a.*").unwrap().is_exact());
    }

    #[test]
    fn rejects_bad_patterns() {
        for bad in ["", "a..b", "a.b*", "a.{b", "a.{b,}", "a.{b*,c}"] {
            assert!(PathPattern::parse(bad).is_err(), "{bad}");
        }
    }
}
