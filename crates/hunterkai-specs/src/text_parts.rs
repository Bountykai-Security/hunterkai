//! Text parts: calls whose result is made of characters of the one text they are given.
//!
//! Once calls have replaced the path separators of a name (`replacements`), a program often
//! trims it, cuts it or changes its letters (`.strip("._").lower()`, `.slice(0, 80)`), and none
//! of that puts a separator back. A `text_parts` row names such calls and says which argument
//! is the text. The flow analysis (`hunterkai-flow`, `path_names`) reads a name through them;
//! what a row does not name may do anything with a text: decode it, fill it in as a template,
//! write it in other characters.
//!
//! A `whole` row names calls that give the text as it is (`str(path)`, `String(path)`), so a
//! path stays that path. They are read with that one argument only: `str(name, "utf-7")`
//! decodes.
//!
//! `without` names the argument of a call that cuts the text at every place where a character
//! stands (`name.split("/")`): no part holds that character. `between` names the argument of a
//! call that puts parts together again, with that text between them (`parts.join("-")`).
//!
//! Like every spec row, one carries `must_flow` and `must_not_flow` snippets: a text the call
//! leaves as dangerous as it was, and one it leaves harmless.

use serde::{Deserialize, Serialize};

use crate::{ArgRef, AtomTests, OneOrMany};

/// Calls that give a part of a text, or the text (see the module docs).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TextPart {
    pub id: String,
    /// Callee paths of the calls (`**.strip`).
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// The text: `receiver` or a position.
    pub text: ArgRef,
    /// The result is the whole text, unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub whole: bool,
    /// The position of a text the call cuts at: when it is one character, no part holds it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub without: Option<ArgRef>,
    /// The position of a text the call puts between the parts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub between: Option<ArgRef>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub tests: AtomTests,
}

/// A row names the text by its place.
pub(crate) fn validate_text_part(r: &TextPart) -> Result<(), String> {
    if !(r.text.is_receiver() || matches!(r.text, ArgRef::Pos(_))) {
        return Err(format!(
            "text part `{}`: `text` is the receiver or a position",
            r.id
        ));
    }
    let named = [&r.without, &r.between];
    let mut named = named.into_iter().flatten();
    if named.any(|a| r.whole || !matches!(a, ArgRef::Pos(_))) {
        return Err(format!(
            "text part `{}`: `without` and `between` are positions, and such a row gives no whole \
             text",
            r.id
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use hunterkai_core::LangFamily;

    use crate::{SpecSet, parse_pack};

    const ROWS: &str = "  - id: demo.trim
    paths: [\"**.{trim,cut}\"]
    text: receiver
    tests: {must_flow: \"x\", must_not_flow: \"y\"}
  - id: demo.text
    paths: [demo.text]
    text: 0
    whole: true
    tests: {must_flow: \"x\", must_not_flow: \"y\"}
";

    fn load(rows: &str) -> Result<SpecSet, String> {
        let text = format!("pack: js/demo\nfamily: js\nversion: 1\ntext_parts:\n{rows}");
        let p = parse_pack("demo.yaml", &text).map_err(|e| e.to_string())?;
        SpecSet::new(vec![p]).map_err(|e| e.to_string())
    }

    #[test]
    fn rows_are_found_by_callee_path_in_their_family() {
        let set = load(ROWS).expect("the pack loads");
        let found = |f: LangFamily, path: &str| {
            set.text_part(f, path)
                .map(|r| (r.id.clone(), r.text.is_receiver(), r.whole))
        };
        let trim = Some(("demo.trim".to_owned(), true, false));
        assert_eq!(found(LangFamily::Js, "?.trim"), trim);
        assert_eq!(found(LangFamily::Js, "web.query.cut"), trim);
        assert_eq!(
            found(LangFamily::Js, "demo.text"),
            Some(("demo.text".to_owned(), false, true))
        );
        assert_eq!(found(LangFamily::Js, "?.decode"), None);
        assert_eq!(found(LangFamily::Python, "?.trim"), None);
    }

    #[test]
    fn rows_that_do_not_fit_are_rejected() {
        for (from, to) in [
            ("text: receiver", "text: result"),
            ("text: receiver", "text: \"*\""),
            ("[\"**.{trim,cut}\"]", "[]"),
            (", must_not_flow: \"y\"", ""),
            ("whole: true", "part: true"),
        ] {
            assert!(ROWS.contains(from), "{from}");
            assert!(load(&ROWS.replacen(from, to, 1)).is_err(), "{from} -> {to}");
        }
    }
}
