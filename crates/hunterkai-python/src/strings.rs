//! String literals: prefixes, escape decoding, and parsers for `%` and `str.format` templates.
//!
//! Everything here is pure text processing so it can be tested on its own. The lowerer turns the
//! results into [`hunterkai_ir::ValueKind::Const`] and [`hunterkai_ir::ValueKind::Concat`] values.

/// The prefix letters of a string literal (`r`, `b`, `f`, `u`, `t`, any case, any order).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Prefix {
    pub raw: bool,
    pub bytes: bool,
    /// An f-string (or a template string): `{` starts an interpolation, `{{` and `}}` are escapes.
    pub format: bool,
}

/// Parse the prefix from a `string_start` token such as `rb"""` or `f'`.
pub(crate) fn parse_prefix(start: &str) -> Prefix {
    let mut p = Prefix::default();
    for c in start.chars() {
        match c.to_ascii_lowercase() {
            'r' => p.raw = true,
            'b' => p.bytes = true,
            'f' | 't' => p.format = true,
            '"' | '\'' => break,
            _ => {}
        }
    }
    p
}

/// Decode the content of a `str` literal piece (the text between interpolations).
pub(crate) fn decode_str(raw: &str, p: Prefix) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if p.format && (c == '{' || c == '}') {
            // `{{` and `}}` are escapes in f-strings; a lone brace cannot occur in literal text.
            if chars.peek() == Some(&c) {
                chars.next();
            }
            out.push(c);
            continue;
        }
        if c != '\\' || p.raw {
            out.push(c);
            continue;
        }
        let Some(e) = chars.next() else {
            out.push('\\');
            break;
        };
        match e {
            '\n' => {}
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
            }
            '\\' | '\'' | '"' => out.push(e),
            'a' => out.push('\x07'),
            'b' => out.push('\x08'),
            'f' => out.push('\x0c'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'v' => out.push('\x0b'),
            '0'..='7' => {
                let mut v = e.to_digit(8).unwrap_or(0);
                for _ in 0..2 {
                    match chars.peek().and_then(|d| d.to_digit(8)) {
                        Some(d) => {
                            v = v * 8 + d;
                            chars.next();
                        }
                        None => break,
                    }
                }
                out.push(char::from_u32(v).unwrap_or('\u{fffd}'));
            }
            'x' => push_hex(&mut out, &mut chars, 2, 'x'),
            'u' => push_hex(&mut out, &mut chars, 4, 'u'),
            'U' => push_hex(&mut out, &mut chars, 8, 'U'),
            other => {
                // Unknown escapes (and `\N{...}`, which needs the Unicode name table) stay as
                // written, as Python keeps unknown escapes.
                out.push('\\');
                out.push(other);
            }
        }
    }
    out
}

fn push_hex(
    out: &mut String,
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    len: usize,
    letter: char,
) {
    let mut digits = String::new();
    while digits.len() < len {
        match chars.peek() {
            Some(d) if d.is_ascii_hexdigit() => {
                digits.push(*d);
                chars.next();
            }
            _ => break,
        }
    }
    if digits.len() == len {
        let v = u32::from_str_radix(&digits, 16).unwrap_or(0xfffd);
        out.push(char::from_u32(v).unwrap_or('\u{fffd}'));
    } else {
        // A malformed escape is a syntax error in Python; keep the text.
        out.push('\\');
        out.push(letter);
        out.push_str(&digits);
    }
}

/// Decode the content of a `bytes` literal, then decode the bytes lossily as UTF-8.
pub(crate) fn decode_bytes(raw: &[u8], raw_mode: bool) -> String {
    if raw_mode {
        return String::from_utf8_lossy(raw).into_owned();
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let c = raw[i];
        i += 1;
        if c != b'\\' {
            out.push(c);
            continue;
        }
        let Some(&e) = raw.get(i) else {
            out.push(b'\\');
            break;
        };
        i += 1;
        match e {
            b'\n' => {}
            b'\r' => {
                if raw.get(i) == Some(&b'\n') {
                    i += 1;
                }
            }
            b'\\' | b'\'' | b'"' => out.push(e),
            b'a' => out.push(0x07),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0c),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'v' => out.push(0x0b),
            b'0'..=b'7' => {
                let mut v = u32::from(e - b'0');
                for _ in 0..2 {
                    match raw.get(i) {
                        Some(d @ b'0'..=b'7') => {
                            v = v * 8 + u32::from(d - b'0');
                            i += 1;
                        }
                        _ => break,
                    }
                }
                out.push((v & 0xff) as u8);
            }
            b'x' => {
                let hex = raw
                    .get(i..i + 2)
                    .filter(|h| h.iter().all(u8::is_ascii_hexdigit));
                match hex.and_then(|h| std::str::from_utf8(h).ok()) {
                    Some(h) => {
                        out.push(u8::from_str_radix(h, 16).unwrap_or(0));
                        i += 2;
                    }
                    None => out.extend_from_slice(b"\\x"),
                }
            }
            other => {
                out.push(b'\\');
                out.push(other);
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// One piece of a `%`-format template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PercentPiece {
    Lit(String),
    /// A conversion such as `%s` or `%(name)s`. `star_args` counts the extra positional
    /// arguments consumed by `*` widths or precisions (`%*d`). `converts` when a text does not
    /// come in as it is: `%r` writes it another way, and `%.20s` cuts it.
    Spec {
        key: Option<String>,
        star_args: u32,
        converts: bool,
    },
}

/// Parse a `%`-format template. `None` when Python would reject it.
pub(crate) fn parse_percent(fmt: &str) -> Option<Vec<PercentPiece>> {
    let mut pieces = Vec::new();
    let mut lit = String::new();
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            lit.push(c);
            continue;
        }
        if chars.peek() == Some(&'%') {
            chars.next();
            lit.push('%');
            continue;
        }
        let mut key = None;
        if chars.peek() == Some(&'(') {
            chars.next();
            let mut depth = 1u32;
            let mut k = String::new();
            loop {
                let c = chars.next()?;
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                k.push(c);
            }
            key = Some(k);
        }
        while matches!(chars.peek(), Some('-' | '+' | ' ' | '#' | '0')) {
            chars.next();
        }
        let mut star_args = 0;
        if chars.peek() == Some(&'*') {
            chars.next();
            star_args += 1;
        } else {
            while chars.peek().is_some_and(char::is_ascii_digit) {
                chars.next();
            }
        }
        let cuts = chars.peek() == Some(&'.');
        if cuts {
            chars.next();
            if chars.peek() == Some(&'*') {
                chars.next();
                star_args += 1;
            } else {
                while chars.peek().is_some_and(char::is_ascii_digit) {
                    chars.next();
                }
            }
        }
        while matches!(chars.peek(), Some('h' | 'l' | 'L')) {
            chars.next();
        }
        let converts = match chars.next()? {
            'r' | 'a' => true,
            's' | 'b' => cuts,
            // These take numbers, not texts.
            'd' | 'i' | 'o' | 'u' | 'x' | 'X' | 'e' | 'E' | 'f' | 'F' | 'g' | 'G' | 'c' => false,
            '%' => {
                // `%5%` is accepted by Python and prints a percent sign.
                lit.push('%');
                continue;
            }
            _ => return None,
        };
        if !lit.is_empty() {
            pieces.push(PercentPiece::Lit(std::mem::take(&mut lit)));
        }
        pieces.push(PercentPiece::Spec {
            key,
            star_args,
            converts,
        });
    }
    if !lit.is_empty() {
        pieces.push(PercentPiece::Lit(lit));
    }
    Some(pieces)
}

/// Which argument a `str.format` replacement field names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FormatArg {
    Index(usize),
    Name(String),
}

/// An attribute or item access after the argument name (`{0.name}`, `{user[id]}`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FormatAccess {
    Attr(String),
    Item(String),
}

/// One piece of a `str.format` template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FormatPiece {
    Lit(String),
    /// A replacement field. `converts` when a text does not come in as it is (`{!r}`, `{:.20}`).
    Field {
        arg: FormatArg,
        access: Vec<FormatAccess>,
        converts: bool,
    },
}

/// True when a format specification (`.20` in `{name:.20}`) may change more of a text than the
/// blanks around it: a precision cuts it, a quote may stand beside it as the fill character, and
/// what a nested field holds is not known. A type other than `s` takes no text.
pub(crate) fn spec_converts(spec: &str) -> bool {
    let takes_text = !spec.ends_with(|c: char| c == '%' || (c.is_ascii_alphabetic() && c != 's'));
    takes_text && spec.contains(['.', '{', '\'', '"', '`'])
}

/// Parse a `str.format` template. Automatic numbering (`{}`) is resolved to indexes; fields
/// nested in a format spec (`{:{width}}`) consume their arguments but produce no piece.
/// `None` when Python would reject the template.
pub(crate) fn parse_format(fmt: &str) -> Option<Vec<FormatPiece>> {
    let chars: Vec<char> = fmt.chars().collect();
    let mut pieces = Vec::new();
    let mut lit = String::new();
    let mut numbering = Numbering::default();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '}' {
            if chars.get(i + 1) == Some(&'}') {
                lit.push('}');
                i += 2;
                continue;
            }
            return None;
        }
        if c != '{' {
            lit.push(c);
            i += 1;
            continue;
        }
        if chars.get(i + 1) == Some(&'{') {
            lit.push('{');
            i += 2;
            continue;
        }
        // A replacement field: field name, optional `!conversion`, optional `:spec`.
        i += 1;
        let (arg, access, next) = parse_field_name(&chars, i, &mut numbering)?;
        i = next;
        let mut converts = false;
        if chars.get(i) == Some(&'!') {
            converts = chars.get(i + 1) != Some(&'s');
            i += 2;
        }
        if chars.get(i) == Some(&':') {
            i += 1;
            let spec = i;
            // The spec runs to the matching `}`; nested fields are one level deep.
            loop {
                match chars.get(i)? {
                    '{' => {
                        let (_, _, next) = parse_field_name(&chars, i + 1, &mut numbering)?;
                        i = next;
                        if chars.get(i) != Some(&'}') {
                            return None;
                        }
                        i += 1;
                    }
                    '}' => break,
                    _ => i += 1,
                }
            }
            let spec: String = chars.iter().take(i).skip(spec).collect();
            converts |= spec_converts(&spec);
        }
        if chars.get(i) != Some(&'}') {
            return None;
        }
        i += 1;
        if !lit.is_empty() {
            pieces.push(FormatPiece::Lit(std::mem::take(&mut lit)));
        }
        pieces.push(FormatPiece::Field {
            arg,
            access,
            converts,
        });
    }
    if !lit.is_empty() {
        pieces.push(FormatPiece::Lit(lit));
    }
    Some(pieces)
}

/// Automatic and manual field numbering cannot be mixed in one template.
#[derive(Default)]
struct Numbering {
    next_auto: usize,
    used_auto: bool,
    used_manual: bool,
}

/// Parse `arg_name ("." attr | "[" index "]")*` starting at `i`. Returns the argument, the
/// accesses and the position after the field name.
fn parse_field_name(
    chars: &[char],
    mut i: usize,
    numbering: &mut Numbering,
) -> Option<(FormatArg, Vec<FormatAccess>, usize)> {
    let start = i;
    while let Some(&c) = chars.get(i) {
        if matches!(c, '.' | '[' | '!' | ':' | '}' | '{') {
            break;
        }
        i += 1;
    }
    let name: String = chars[start..i].iter().collect();
    let arg = if name.is_empty() {
        if numbering.used_manual {
            return None;
        }
        numbering.used_auto = true;
        let n = numbering.next_auto;
        numbering.next_auto += 1;
        FormatArg::Index(n)
    } else if name.chars().all(|c| c.is_ascii_digit()) {
        if numbering.used_auto {
            return None;
        }
        numbering.used_manual = true;
        FormatArg::Index(name.parse().ok()?)
    } else {
        FormatArg::Name(name)
    };
    let mut access = Vec::new();
    loop {
        match chars.get(i) {
            Some('.') => {
                let s = i + 1;
                i = s;
                while let Some(&c) = chars.get(i) {
                    if matches!(c, '.' | '[' | '!' | ':' | '}' | '{') {
                        break;
                    }
                    i += 1;
                }
                if i == s {
                    return None;
                }
                access.push(FormatAccess::Attr(chars[s..i].iter().collect()));
            }
            Some('[') => {
                let s = i + 1;
                i = s;
                while chars.get(i)? != &']' {
                    i += 1;
                }
                if i == s {
                    return None;
                }
                access.push(FormatAccess::Item(chars[s..i].iter().collect()));
                i += 1;
            }
            _ => break,
        }
    }
    Some((arg, access, i))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: Prefix = Prefix {
        raw: false,
        bytes: false,
        format: false,
    };

    #[test]
    fn prefixes() {
        assert_eq!(
            parse_prefix("Rb'"),
            Prefix {
                raw: true,
                bytes: true,
                format: false
            }
        );
        assert!(parse_prefix("f\"\"\"").format);
        assert_eq!(parse_prefix("u'"), PLAIN);
    }

    #[test]
    fn decodes_escapes() {
        assert_eq!(decode_str(r"a\nb\tc\\d\'", PLAIN), "a\nb\tc\\d'");
        assert_eq!(
            decode_str(r"\x41\101é\U0001F600", PLAIN),
            "AA\u{e9}\u{1F600}"
        );
        assert_eq!(decode_str("a\\\nb", PLAIN), "ab");
        assert_eq!(decode_str(r"\d\N{DASH}", PLAIN), r"\d\N{DASH}");
        assert_eq!(decode_str(r"\x4", PLAIN), r"\x4");
        assert_eq!(decode_str(r"\ud800", PLAIN), "\u{fffd}");
        assert_eq!(decode_str("trailing\\", PLAIN), "trailing\\");
        let raw = Prefix { raw: true, ..PLAIN };
        assert_eq!(decode_str(r"\d+\n", raw), r"\d+\n");
        let f = Prefix {
            format: true,
            ..PLAIN
        };
        assert_eq!(decode_str("{{x}}", f), "{x}");
        assert_eq!(decode_str("{{x}}", PLAIN), "{{x}}");
    }

    #[test]
    fn decodes_bytes() {
        assert_eq!(decode_bytes(br"a\x41\n\101", false), "aA\nA");
        assert_eq!(decode_bytes(br"\xff", false), "\u{fffd}");
        assert_eq!(decode_bytes(br"\d\x4", false), r"\d\x4");
        assert_eq!(decode_bytes(br"\n", true), r"\n");
        assert_eq!(decode_bytes(b"\\", false), "\\");
    }

    #[test]
    fn parses_percent_templates() {
        use PercentPiece::*;
        let spec = |key: Option<&str>, star_args, converts| Spec {
            key: key.map(str::to_owned),
            star_args,
            converts,
        };
        assert_eq!(
            parse_percent("SELECT * FROM t WHERE id = %s AND n = '%(name)-5.2s'"),
            Some(vec![
                Lit("SELECT * FROM t WHERE id = ".into()),
                spec(None, 0, false),
                Lit(" AND n = '".into()),
                spec(Some("name"), 0, true),
                Lit("'".into()),
            ])
        );
        assert_eq!(
            parse_percent("100%% %*.*f"),
            Some(vec![Lit("100% ".into()), spec(None, 2, false)])
        );
        for (template, converts) in [
            ("%-20s", false),
            ("%.20s", true),
            ("%.*s", true),
            ("%r", true),
            ("%a", true),
            ("%.2f", false),
            ("%05d", false),
        ] {
            let pieces = parse_percent(template).unwrap_or_default();
            assert!(
                matches!(&pieces[..], [Spec { converts: c, .. }] if *c == converts),
                "{template}: {pieces:?}"
            );
        }
        assert_eq!(parse_percent("bad %"), None);
        assert_eq!(parse_percent("bad %y"), None);
        assert_eq!(parse_percent("%(unclosed"), None);
        assert_eq!(parse_percent(""), Some(vec![]));
    }

    #[test]
    fn parses_format_templates() {
        use FormatAccess::*;
        use FormatPiece::*;
        let field = |arg, access| Field {
            arg,
            access,
            converts: false,
        };
        let converted = |arg, access| Field {
            arg,
            access,
            converts: true,
        };
        assert_eq!(
            parse_format("a{}b{}{{c}}"),
            Some(vec![
                Lit("a".into()),
                field(FormatArg::Index(0), vec![]),
                Lit("b".into()),
                field(FormatArg::Index(1), vec![]),
                Lit("{c}".into()),
            ])
        );
        assert_eq!(
            parse_format("{0.name!r:>10}-{user[id]}{1[0].x}"),
            Some(vec![
                converted(FormatArg::Index(0), vec![Attr("name".into())]),
                Lit("-".into()),
                field(FormatArg::Name("user".into()), vec![Item("id".into())]),
                field(
                    FormatArg::Index(1),
                    vec![Item("0".into()), Attr("x".into())]
                ),
            ])
        );
        // A nested field in the spec consumes an automatic number.
        assert_eq!(
            parse_format("{:{}}{}"),
            Some(vec![
                converted(FormatArg::Index(0), vec![]),
                field(FormatArg::Index(2), vec![]),
            ])
        );
        assert_eq!(
            parse_format("{!s:>20}{!a}"),
            Some(vec![
                field(FormatArg::Index(0), vec![]),
                converted(FormatArg::Index(1), vec![]),
            ])
        );
        assert_eq!(parse_format("{0}{}"), None);
        assert_eq!(parse_format("{"), None);
        assert_eq!(parse_format("}"), None);
        assert_eq!(parse_format("{a[}"), None);
        assert_eq!(parse_format("{:"), None);
    }

    #[test]
    fn a_specification_that_pads_with_blanks_or_takes_a_number_keeps_a_text() {
        for spec in [
            "", "s", "20", ">20", "*^20s", ".2f", ",.0f", ".1%", "%d.%m.%Y", "{n}d",
        ] {
            assert!(!spec_converts(spec), "{spec}");
        }
        for spec in [".20", "<20.20s", "'>20", "{width}", ".{most}"] {
            assert!(spec_converts(spec), "{spec}");
        }
    }
}
