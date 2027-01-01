//! The encoding a Python file declares for itself, and whether its code reads the same without it.
//!
//! The lowerer reads the bytes of a file as they are: ASCII code, with any other bytes in names,
//! strings and comments. Python decodes them first, as a comment in one of the first two lines says
//! (`# coding: latin-1`). Most encodings leave the code as it is written. In some, a line end or a
//! quote can be written with other characters (`+AAo-` is a line end in UTF-7), so code runs that
//! looks like a part of a comment.

/// The usual names, each a start and an end, of the encodings in which an ASCII byte is its own
/// character wherever it stands and no other byte gives an ASCII character. Checked with the codecs
/// of Python 3.10 and 3.14. A name that is missing only makes its file count as partly read.
const AS_WRITTEN: [(&str, &[&str]); 9] = [
    (
        "",
        &[
            "646",
            "8859",
            "ascii",
            "euc_cn",
            "euc_jp",
            "euc_kr",
            "euccn",
            "eucjp",
            "euckr",
            "gb2312",
            "hp_roman8",
            "koi8_r",
            "koi8_t",
            "koi8_u",
            "kz1048",
            "latin",
            "latin_1",
            "macintosh",
            "ptcp154",
            "tis620",
            "tis_620",
            "u8",
            "ujis",
            "us_ascii",
            "utf",
            "utf8",
            "utf_8",
        ],
    ),
    (
        "cp",
        &[
            "1006", "1125", "1250", "1251", "1252", "1253", "1254", "1255", "1256", "1257", "1258",
            "437", "720", "737", "775", "819", "850", "852", "855", "856", "857", "858", "860",
            "861", "862", "863", "865", "866", "869", "874",
        ],
    ),
    (
        "windows_125",
        &["0", "1", "2", "3", "4", "5", "6", "7", "8"],
    ),
    ("iso_8859_", LATIN_PARTS),
    ("iso8859_", LATIN_PARTS),
    (
        "latin",
        &["1", "2", "3", "4", "5", "6", "7", "8", "9", "10"],
    ),
    ("l", &["1", "2", "3", "4", "5", "6", "7", "8", "9", "10"]),
    (
        "mac_",
        &[
            "croatian", "cyrillic", "greek", "iceland", "latin2", "roman", "romanian", "turkish",
        ],
    ),
    (
        "mac",
        &["cyrillic", "greek", "iceland", "latin2", "roman", "turkish"],
    ),
];

/// The parts of ISO 8859 (there is no twelfth).
const LATIN_PARTS: &[&str] = &[
    "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "13", "14", "15", "16",
];

/// Encodings that leave a file of ASCII bytes as it is written, but whose other characters may end
/// in an ASCII byte: the last byte of one that looks like a backslash escapes no quote.
const AS_WRITTEN_IN_ASCII: [&str; 26] = [
    "932",
    "936",
    "949",
    "950",
    "big5",
    "big5_hkscs",
    "big5_tw",
    "big5hkscs",
    "cp932",
    "cp936",
    "cp949",
    "cp950",
    "gb18030",
    "gbk",
    "johab",
    "ms932",
    "ms936",
    "ms949",
    "ms950",
    "ms_kanji",
    "mskanji",
    "s_jis",
    "shift_jis",
    "shiftjis",
    "sjis",
    "uhc",
];

/// The encodings that Python knows by a name with any ending (`utf-8-unix`, as editors write it). It
/// compares this start before it looks for a codec, with the separators as they are written: for
/// `utf--8-unix` it asks the codecs, those of the project too.
const WITH_ANY_ENDING: [&str; 4] = ["utf_8_", "latin_1_", "iso_8859_1_", "iso_latin_1_"];

/// True when the code of a Python file reads the same in its bytes as in the encoding it declares.
/// False for a name that is not known here, which may be a codec of the project itself.
pub(crate) fn reads_as_written(src: &[u8]) -> bool {
    let Some(declared) = declared(src) else {
        return true;
    };
    let declared = String::from_utf8_lossy(declared)
        .to_ascii_lowercase()
        .replace('-', "_");
    let name = normal_name(&declared);
    AS_WRITTEN.iter().any(|(start, ends)| {
        name.strip_prefix(start)
            .is_some_and(|end| ends.contains(&end))
    }) || declared == "iso_latin_1"
        || WITH_ANY_ENDING
            .iter()
            .any(|start| declared.starts_with(start))
        || (AS_WRITTEN_IN_ASCII.contains(&name.as_str()) && src.is_ascii())
}

/// The encoding that a comment in one of the first two lines of a Python file declares, found the
/// way Python finds it: `coding:` or `coding=` and a name, in a line that holds nothing else. A
/// first line with code ends the search.
fn declared(src: &[u8]) -> Option<&[u8]> {
    const MARK: &[u8] = b"coding";
    let src = src.strip_prefix(b"\xef\xbb\xbf").unwrap_or(src);
    for line in src.split(|&b| b == b'\n').take(2) {
        let line = line.trim_ascii();
        let Some(comment) = line.strip_prefix(b"#") else {
            if line.is_empty() {
                continue;
            }
            return None;
        };
        for (at, _) in comment
            .windows(MARK.len())
            .enumerate()
            .filter(|(_, w)| *w == MARK)
        {
            let rest = comment.get(at + MARK.len()..).unwrap_or_default();
            let Some((b':' | b'=', rest)) = rest.split_first() else {
                continue;
            };
            // Only these two: Python takes no name behind a form feed, and looks further.
            let blanks = rest.iter().take_while(|b| b" \t".contains(b)).count();
            let rest = rest.get(blanks..).unwrap_or_default();
            let end = rest
                .iter()
                .position(|b| !(b.is_ascii_alphanumeric() || b"-_.".contains(b)))
                .unwrap_or(rest.len());
            if let Some(name @ [_, ..]) = rest.get(..end) {
                return Some(name);
            }
        }
    }
    None
}

/// The name of an encoding as Python looks for its codec: with one `_` for every run of them inside
/// it.
fn normal_name(name: &str) -> String {
    let words: Vec<&str> = name.split('_').filter(|w| !w.is_empty()).collect();
    words.join("_")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarations_are_found_where_python_finds_them() {
        let found = |src: &str| {
            declared(src.as_bytes()).map(|name| String::from_utf8_lossy(name).into_owned())
        };
        for src in [
            "# coding: utf-7\n",
            "# -*- coding: utf-7 -*-\nx = 1\n",
            "#!/usr/bin/env python3\n# vim: set fileencoding=utf-7 :\n",
            "\n \t\x0c# coding=utf-7",
            "\r\n# coding: utf-7\r\n",
            "\u{feff}# coding: utf-7\n",
            "# coding, coding:, coding: utf-7\n",
            "# coding:\x0clatin-1 coding:\tutf-7\n",
        ] {
            assert_eq!(found(src).as_deref(), Some("utf-7"), "{src:?}");
        }
        for src in [
            "",
            "# a comment\n",
            "x = 1\n# coding: utf-7\n",
            "x = 1  # coding: utf-7\n",
            "\n\n# coding: utf-7\n",
            "# coding utf-7\n",
            "# coding:\n",
            "'''\n# coding: utf-7\n'''\n",
        ] {
            assert_eq!(found(src), None, "{src:?}");
        }
    }

    #[test]
    fn encodings_that_leave_the_code_as_written_are_known() {
        let reads = |name: &str, code: &[u8]| {
            let mut src = format!("# coding: {name}\n").into_bytes();
            src.extend_from_slice(code);
            reads_as_written(&src)
        };
        for name in [
            "utf-8",
            "UTF8",
            "utf_8",
            "utf-8-unix",
            "utf-8-*-",
            "utf-8-sig",
            "utf--8",
            "ascii",
            "US-ASCII",
            "latin-1",
            "Latin1",
            "latin-1-dos",
            "iso-8859-1",
            "ISO8859-15",
            "iso-latin-1",
            "iso_latin_1-unix",
            "cp1252",
            "windows-1251",
            "koi8-r",
            "mac-roman",
            "euc-jp",
            "gb2312",
        ] {
            assert!(reads(name, b"x = '\xe9'\n"), "{name}");
        }
        for name in ["shift_jis", "gbk", "Big5", "cp932", "GB18030"] {
            assert!(reads(name, b"x = 1\n"), "{name}");
            assert!(!reads(name, b"x = '\x95\x5c'\n"), "{name}");
        }
        for name in [
            "utf-7",
            "unicode_escape",
            "raw-unicode-escape",
            "utf-16",
            "hz",
            "iso-2022-jp",
            "punycode",
            "idna",
            "cp037",
            "cp864",
            "mac-arabic",
            "iso-8859-12",
            "preprocessed",
            // Python asks a codec of the project for these.
            "utf--8-own",
            "utf-_8_own",
            "latin--1-own",
            "iso-8859--1-own",
            "-utf-8-own",
            "iso--latin-1",
        ] {
            assert!(!reads(name, b"x = 1\n"), "{name}");
        }
        assert!(reads_as_written(b"x = '\xff'\n"));
    }
}
