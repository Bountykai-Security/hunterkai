//! Character checks: predicates whose truth says which characters a value is made of.
//!
//! A filtered comprehension keeps only the elements that pass its conditions:
//! `"".join(c for c in name if c.isalnum())` is made of letters and digits, because
//! `str.isalnum()` holds for nothing else. A `character_checks` row names such a predicate and
//! the characters it holds for (its *alphabet*). The flow analysis (`hunterkai-flow`, `checks`)
//! reads the rows to decide which characters a checked value can hold; which vulnerability
//! classes a value of those characters cannot carry is the engine's own knowledge, never a
//! row's.
//!
//! A row matches a method call made on the checked value itself, with no arguments, by the
//! call's callee path (`**.isalnum` matches `name.isalnum` whatever `name` is). Like every
//! spec row it is library knowledge, true for every project that uses the library, and it
//! carries `must_flow` and `must_not_flow` snippets: a flow the row must not hide (a class its
//! alphabet does not rule out, or data that goes around the check) and a flow it must stop.
//!
//! An alphabet is made of character classes ([`CharClass`]). A predicate that holds for an
//! empty value too, or for a value with any other character, proves nothing and must not be a
//! row.

use serde::{Deserialize, Serialize};

use crate::pattern::PatternError;
use crate::{AtomTests, OneOrMany, Table};

/// A class of characters in a [`CharacterCheck`]'s alphabet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CharClass {
    /// Letters: the characters of Unicode's letter categories (in any script, upper and lower
    /// case, modifier and other letters).
    Letters,
    /// Digits and the other characters Unicode gives a numeric value (decimal digits in any
    /// script, superscripts, fractions, numerals).
    Digits,
}

/// A predicate that holds for a value only when every character of it is in the alphabet
/// (see the module docs).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CharacterCheck {
    pub id: String,
    /// Callee paths of the predicate, called on the checked value (`**.isalnum`).
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// The classes of the characters a value the predicate holds for is made of.
    pub alphabet: Vec<CharClass>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub tests: AtomTests,
}

/// The character checks of one language family, by callee path.
#[derive(Clone, Debug, Default)]
pub(crate) struct CheckIndex {
    rows: Vec<CharacterCheck>,
    table: Table,
}

impl CheckIndex {
    /// Index the rows of one pack.
    pub(crate) fn add(&mut self, rows: &[CharacterCheck]) -> Result<(), PatternError> {
        for r in rows {
            self.table.add(&r.paths.to_vec(), self.rows.len())?;
            self.rows.push(r.clone());
        }
        Ok(())
    }

    /// The rows whose paths match a callee path, in pack order.
    pub(crate) fn lookup(&self, callee_path: &str) -> Vec<&CharacterCheck> {
        self.table
            .lookup(callee_path)
            .into_iter()
            .filter_map(|i| self.rows.get(i))
            .collect()
    }
}

/// A row names its paths and at least one character class, each once.
pub(crate) fn validate_check(r: &CharacterCheck) -> Result<(), String> {
    if r.paths.to_vec().is_empty() {
        return Err(format!("character check `{}` has no paths", r.id));
    }
    if r.alphabet.is_empty() {
        return Err(format!("character check `{}` has an empty alphabet", r.id));
    }
    let mut classes = r.alphabet.clone();
    classes.sort_unstable();
    classes.dedup();
    if classes.len() != r.alphabet.len() {
        return Err(format!(
            "character check `{}` names a character class twice",
            r.id
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use hunterkai_core::LangFamily;

    use crate::{SpecSet, parse_pack};

    fn pack(rows: &str) -> String {
        format!("pack: python/demo\nfamily: python\nversion: 1\ncharacter_checks:\n{rows}")
    }

    const ROW: &str = r#"  - id: demo.letters-digits
    paths: ["**.isalnum"]
    alphabet: [letters, digits]
    tests:
      must_flow: "x"
      must_not_flow: "y"
"#;

    fn load(rows: &str) -> Result<SpecSet, String> {
        let p = parse_pack("demo.yaml", &pack(rows)).map_err(|e| e.to_string())?;
        SpecSet::new(vec![p]).map_err(|e| e.to_string())
    }

    #[test]
    fn rows_are_found_by_the_callee_path_of_a_predicate_call() {
        let set = load(ROW).expect("the pack loads");
        let found = set.character_checks(LangFamily::Python, "?.isalnum");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "demo.letters-digits");
        assert_eq!(
            found[0].alphabet,
            vec![super::CharClass::Letters, super::CharClass::Digits]
        );
        assert_eq!(
            set.character_checks(LangFamily::Python, "web.request.args.get().isalnum")
                .len(),
            1
        );
        assert!(
            set.character_checks(LangFamily::Python, "?.isalpha")
                .is_empty()
        );
        assert!(set.character_checks(LangFamily::Js, "?.isalnum").is_empty());
    }

    #[test]
    fn a_pack_without_rows_hashes_as_before() {
        let with = parse_pack("demo.yaml", &pack(ROW)).expect("parses");
        let mut without = with.clone();
        without.character_checks.clear();
        let text = serde_json::to_string(&without).expect("serialises");
        assert!(!text.contains("character_checks"));
    }

    #[test]
    fn rows_without_an_alphabet_paths_or_snippets_are_rejected() {
        let empty = ROW.replace("[letters, digits]", "[]");
        assert!(load(&empty).unwrap_err().contains("empty alphabet"));
        let twice = ROW.replace("[letters, digits]", "[digits, digits]");
        assert!(load(&twice).unwrap_err().contains("twice"));
        let no_paths = ROW.replace(r#"["**.isalnum"]"#, "[]");
        assert!(load(&no_paths).unwrap_err().contains("no paths"));
        let no_tests = ROW.replace("      must_not_flow: \"y\"\n", "");
        assert!(load(&no_tests).unwrap_err().contains("must_not_flow"));
        let unknown = ROW.replace("[letters, digits]", "[punctuation]");
        assert!(load(&unknown).is_err());
    }
}
