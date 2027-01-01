//! `key = value` entries of configuration files (`.env`, INI, properties, TOML, YAML, JSON).
//!
//! Formats are rule data (`config_formats` in `rules/secrets.yaml`): file globs and a regular
//! expression with named groups `name` and `value`. This module only applies them and keeps
//! byte ranges exact, so findings point at the value and secrets can be masked.

use std::borrow::Cow;
use std::ops::Range;
use std::sync::LazyLock;

use globset::GlobSet;
use regex::bytes::Regex;

use crate::lazy_regex;
use crate::syntax::decode_data_escapes;

/// Most entries read from one file.
const MAX_ENTRIES: usize = 100_000;
/// A letter that is written as an escape. A path of Windows (`C:\users`) holds none.
static ESCAPED_LETTER: LazyLock<lazy_regex::Regex> =
    LazyLock::new(|| lazy_regex::Regex::later(r"\\(u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8})"));

/// A compiled config format.
pub(crate) struct ConfigFormat {
    #[allow(dead_code)]
    pub id: String,
    pub files: GlobSet,
    pub pattern: Regex,
    pub per_line: bool,
    pub comment: Option<Regex>,
}

/// One `key = value` entry. The value is unquoted, without a trailing comment.
#[derive(Debug)]
pub(crate) struct Entry {
    pub key: String,
    pub value: String,
    pub key_range: Range<usize>,
    pub value_range: Range<usize>,
}

impl Entry {
    /// The value as people read it. JSON, YAML, TOML and Java properties can all write a letter as
    /// `\u5bc6`.
    pub(crate) fn text(&self) -> Cow<'_, str> {
        if ESCAPED_LETTER.is_match(&self.value) {
            Cow::Owned(decode_data_escapes(&self.value))
        } else {
            Cow::Borrowed(&self.value)
        }
    }
}

/// The entries of `bytes` under `format`, in file order. Returns the entries and whether the
/// entry cap was hit.
pub(crate) fn entries(format: &ConfigFormat, bytes: &[u8]) -> (Vec<Entry>, bool) {
    let mut out = Vec::new();
    if format.per_line {
        let mut start = 0;
        for line in bytes.split(|&b| b == b'\n') {
            let line_start = start;
            start += line.len() + 1;
            if let Some(e) = entry_at(format, line, line_start) {
                if out.len() >= MAX_ENTRIES {
                    return (out, true);
                }
                out.push(e);
            }
        }
    } else {
        for caps in format.pattern.captures_iter(bytes) {
            if let (Some(k), Some(v)) = (caps.name("name"), caps.name("value"))
                && let Some(e) = make_entry(format, bytes, k.range(), v.range(), 0)
            {
                if out.len() >= MAX_ENTRIES {
                    return (out, true);
                }
                out.push(e);
            }
        }
    }
    (out, false)
}

fn entry_at(format: &ConfigFormat, line: &[u8], offset: usize) -> Option<Entry> {
    let caps = format.pattern.captures(line)?;
    let k = caps.name("name")?;
    let v = caps.name("value")?;
    make_entry(format, line, k.range(), v.range(), offset)
}

fn make_entry(
    format: &ConfigFormat,
    hay: &[u8],
    key: Range<usize>,
    value: Range<usize>,
    offset: usize,
) -> Option<Entry> {
    let (mut vs, mut ve) = (value.start, value.end);
    // Trim whitespace (and a trailing carriage return).
    while vs < ve && hay[vs].is_ascii_whitespace() {
        vs += 1;
    }
    while ve > vs && hay[ve - 1].is_ascii_whitespace() {
        ve -= 1;
    }
    let quoted = ve >= vs + 2 && matches!(hay[vs], b'"' | b'\'') && hay[ve - 1] == hay[vs];
    if quoted {
        vs += 1;
        ve -= 1;
    } else if let Some(c) = &format.comment
        && let Some(m) = c.find(&hay[vs..ve])
    {
        ve = vs + m.start();
        while ve > vs && hay[ve - 1].is_ascii_whitespace() {
            ve -= 1;
        }
    }
    let key_text = String::from_utf8_lossy(&hay[key.clone()])
        .trim()
        .trim_matches(['"', '\''])
        .to_string();
    if key_text.is_empty() {
        return None;
    }
    Some(Entry {
        key: key_text,
        value: String::from_utf8_lossy(&hay[vs..ve]).into_owned(),
        key_range: key.start + offset..key.end + offset,
        value_range: vs + offset..ve + offset,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use globset::{Glob, GlobSetBuilder};

    fn fmt(pattern: &str, per_line: bool) -> ConfigFormat {
        let mut b = GlobSetBuilder::new();
        b.add(Glob::new("**/*").unwrap());
        ConfigFormat {
            id: "t".into(),
            files: b.build().unwrap(),
            pattern: Regex::new(pattern).unwrap(),
            per_line,
            comment: Some(Regex::new(r"\s+#.*$").unwrap()),
        }
    }

    #[test]
    fn env_lines() {
        let f = fmt(
            r"^\s*(?:export\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(?P<value>.*)$",
            true,
        );
        let src = b"# comment\nexport API_KEY=\"abc def\"\nTOKEN=xyz123 # note\r\nEMPTY=\n";
        let (es, capped) = entries(&f, src);
        assert!(!capped);
        assert_eq!(es.len(), 3);
        assert_eq!(es[0].key, "API_KEY");
        assert_eq!(es[0].value, "abc def");
        assert_eq!(&src[es[0].value_range.clone()], b"abc def");
        assert_eq!(es[1].value, "xyz123");
        assert_eq!(&src[es[1].value_range.clone()], b"xyz123");
        assert_eq!(es[2].value, "");
    }

    #[test]
    fn json_pairs() {
        let f = fmt(
            r#""(?P<name>[^"\\\n]{1,128})"\s*:\s*(?P<value>"(?:[^"\\\n]|\\.){0,4096}")"#,
            false,
        );
        let src = br#"{"db": {"password": "p@ss-w0rd!", "port": 5432}}"#;
        let (es, _) = entries(&f, src);
        assert_eq!(es.len(), 1);
        assert_eq!(es[0].key, "password");
        assert_eq!(es[0].value, "p@ss-w0rd!");
    }

    #[test]
    fn invalid_utf8_is_tolerated() {
        let f = fmt(r"^(?P<name>\w+)=(?P<value>(?-u:.)*)$", true);
        let (es, _) = entries(&f, b"K=\xff\xfe\n\xff=\nGOOD=ok\n");
        assert_eq!(es.len(), 2);
        assert!(es[0].value.contains('\u{fffd}'));
        assert_eq!(es[1].key, "GOOD");
    }
}
