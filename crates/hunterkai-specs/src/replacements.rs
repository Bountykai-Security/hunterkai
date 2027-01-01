//! Character replacements: calls that replace or drop characters of a text.
//!
//! A program often makes a file name safe by replacing the characters it must not hold:
//! `name.replace("/", "_")`, `re.sub(r"[^\w.-]", "_", name)`, `name.translate(TABLE)`. It also
//! doubles the quotes of a value it puts inside quotes of SQL text: `name.replace("'", "''")`.
//! A `character_replacements` row names such a call and says which of its arguments is the
//! text, which names what is replaced and which is put in its place. The flow analysis
//! (`hunterkai-flow`, `replacements` and `doubled_quotes`) reads the constants a call gives
//! these arguments and decides what the result can still hold; what that means for a
//! vulnerability class is the engine's own knowledge, never a row's.
//!
//! A row describes calls that replace **every** occurrence. A call with more arguments than
//! the row names (a count, flags) may do less, so the row says nothing about it, and neither
//! does it about the callee paths it excepts: a method of the same name on an object that is no
//! text. Like every spec row it carries `must_flow` and `must_not_flow` snippets: a call that
//! leaves a dangerous character, and one that leaves none.

use serde::{Deserialize, Serialize};

use crate::pattern::{PathPattern, PatternError};
use crate::{ArgRef, AtomTests, OneOrMany, Table};

/// How the replaced characters are named.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReplacementForm {
    /// A text: each occurrence of it is replaced (`name.replace("/", "_")` in Python).
    Text,
    /// A regular expression: each match is replaced. A JavaScript literal without the `g` flag
    /// replaces one match only, and says nothing.
    Pattern,
    /// A table from characters to texts, built by a `built_by` call: from two texts of the same
    /// length (each character of the first becomes the one of the second at its place) and an
    /// optional third one (its characters are dropped), or from one dict.
    Table,
}

/// A call that replaces characters of a text (see the module docs).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CharacterReplacement {
    pub id: String,
    /// Callee paths (`**.replace`, `re.sub`).
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// Callee paths among them that do something else (`pandas.**`: `replace` on a column
    /// replaces whole values).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub except: Option<OneOrMany>,
    /// The text: `receiver` or a position.
    pub text: ArgRef,
    pub form: ReplacementForm,
    /// What is replaced, in the form `form` names: `receiver` or a position.
    pub replaced: ArgRef,
    /// The position of the text put in its place. A table holds it already.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<u32>,
    /// Callee paths of the calls that build what `replaced` holds: the table, or a compiled
    /// regular expression from its text alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub built_by: Option<OneOrMany>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub tests: AtomTests,
}

/// The character replacements of one language family, by callee path.
#[derive(Clone, Debug, Default)]
pub(crate) struct ReplacementIndex {
    rows: Vec<CharacterReplacement>,
    table: Table,
    /// Per row, the patterns of its `except` paths.
    excepted: Vec<Vec<PathPattern>>,
    /// Per row, the patterns of its `built_by` paths.
    builders: Vec<Vec<PathPattern>>,
}

fn patterns(paths: Option<&OneOrMany>) -> Result<Vec<PathPattern>, PatternError> {
    paths
        .into_iter()
        .flat_map(OneOrMany::to_vec)
        .map(|p| PathPattern::parse(&p))
        .collect()
}

impl ReplacementIndex {
    /// Index the rows of one pack.
    pub(crate) fn add(&mut self, rows: &[CharacterReplacement]) -> Result<(), PatternError> {
        for r in rows {
            self.table.add(&r.paths.to_vec(), self.rows.len())?;
            self.excepted.push(patterns(r.except.as_ref())?);
            self.builders.push(patterns(r.built_by.as_ref())?);
            self.rows.push(r.clone());
        }
        Ok(())
    }

    /// The indices of the rows that speak of a callee path, in pack order.
    pub(crate) fn lookup(&self, callee_path: &str) -> Vec<usize> {
        self.table
            .lookup(callee_path)
            .into_iter()
            .filter(|&i| !any_matches(&self.excepted, i, callee_path))
            .collect()
    }

    pub(crate) fn row(&self, i: usize) -> Option<&CharacterReplacement> {
        self.rows.get(i)
    }

    /// True when a callee path is one of row `i`'s `built_by` calls.
    pub(crate) fn is_builder(&self, i: usize, callee_path: &str) -> bool {
        any_matches(&self.builders, i, callee_path)
    }

    /// True when a callee path is a `built_by` call of a row that reads tables.
    pub(crate) fn is_table_builder(&self, callee_path: &str) -> bool {
        self.rows
            .iter()
            .enumerate()
            .any(|(i, r)| r.form == ReplacementForm::Table && self.is_builder(i, callee_path))
    }
}

/// True when one of the patterns of row `i` matches a callee path.
fn any_matches(of_rows: &[Vec<PathPattern>], i: usize, callee_path: &str) -> bool {
    of_rows
        .get(i)
        .is_some_and(|ps| ps.iter().any(|p| p.matches(callee_path)))
}

/// True for the receiver or a position.
fn is_place(a: &ArgRef) -> bool {
    a.is_receiver() || matches!(a, ArgRef::Pos(_))
}

/// A row names its paths, its text and what it replaces by receiver or position, each a
/// different one, and what is put in its place unless a table says so.
pub(crate) fn validate_replacement(r: &CharacterReplacement) -> Result<(), String> {
    if r.paths.to_vec().is_empty() {
        return Err(format!("character replacement `{}` has no paths", r.id));
    }
    if !is_place(&r.text) || !is_place(&r.replaced) || r.text == r.replaced {
        return Err(format!(
            "character replacement `{}`: `text` and `replaced` are two of the receiver and the positions",
            r.id
        ));
    }
    let put = r.replacement.map(ArgRef::Pos);
    if put.is_some_and(|p| p == r.text || p == r.replaced) {
        return Err(format!(
            "character replacement `{}`: `replacement` is a third position",
            r.id
        ));
    }
    let table = r.form == ReplacementForm::Table;
    if table == r.replacement.is_some() {
        return Err(format!(
            "character replacement `{}`: `replacement` goes with a text or a pattern, and not with a table",
            r.id
        ));
    }
    if table && r.built_by.is_none() {
        return Err(format!(
            "character replacement `{}`: a table needs the calls that build it (`built_by`)",
            r.id
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use hunterkai_core::LangFamily;

    use crate::{SpecSet, parse_pack};

    const ROWS: &str = r#"  - id: demo.replace
    paths: ["**.replace"]
    text: receiver
    form: text
    replaced: 0
    replacement: 1
    tests:
      must_flow: "x"
      must_not_flow: "y"
  - id: demo.translate
    paths: ["**.translate"]
    text: receiver
    form: table
    replaced: 0
    built_by: [str.maketrans, builtins.str.maketrans]
    tests:
      must_flow: "x"
      must_not_flow: "y"
  - id: demo.replace-values
    paths: ["**.swap"]
    except: ["frames.**"]
    text: receiver
    form: text
    replaced: 0
    replacement: 1
    tests:
      must_flow: "x"
      must_not_flow: "y"
"#;

    fn pack(rows: &str) -> String {
        format!("pack: python/demo\nfamily: python\nversion: 1\ncharacter_replacements:\n{rows}")
    }

    fn load(rows: &str) -> Result<SpecSet, String> {
        let p = parse_pack("demo.yaml", &pack(rows)).map_err(|e| e.to_string())?;
        SpecSet::new(vec![p]).map_err(|e| e.to_string())
    }

    #[test]
    fn rows_are_found_by_callee_path_and_tables_by_their_builders() {
        let set = load(ROWS).expect("the pack loads");
        let py = LangFamily::Python;
        let ids = |path: &str| -> Vec<String> {
            set.character_replacements(py, path)
                .into_iter()
                .map(|(_, r)| r.id.clone())
                .collect()
        };
        assert_eq!(ids("?.replace"), vec!["demo.replace"]);
        assert_eq!(
            ids("web.request.args.get().translate"),
            vec!["demo.translate"]
        );
        assert!(ids("?.strip").is_empty());
        assert_eq!(ids("?.swap"), vec!["demo.replace-values"]);
        assert!(ids("frames.Column().swap").is_empty());
        assert!(
            set.character_replacements(LangFamily::Js, "?.replace")
                .is_empty()
        );
        assert!(set.builds_replacement(py, 1, "str.maketrans"));
        assert!(!set.builds_replacement(py, 0, "str.maketrans"));
        assert!(!set.builds_replacement(py, 1, "str.join"));
        assert!(!set.builds_replacement(py, 9, "str.maketrans"));
        assert!(set.builds_table(py, "str.maketrans"));
        assert!(!set.builds_table(py, "str.join"));
        assert!(!set.builds_table(LangFamily::Js, "str.maketrans"));
    }

    #[test]
    fn a_pack_without_rows_hashes_as_before() {
        let mut p = parse_pack("demo.yaml", &pack(ROWS)).expect("parses");
        p.character_replacements.clear();
        let text = serde_json::to_string(&p).expect("serialises");
        assert!(!text.contains("character_replacements") && !text.contains("text_parts"));
    }

    #[test]
    fn rows_that_do_not_fit_are_rejected() {
        let cases = [
            ("[\"**.replace\"]", "[]", "no paths"),
            (
                "replaced: 0\n    replacement",
                "replaced: receiver\n    replacement",
                "two of the receiver",
            ),
            (
                "text: receiver\n    form: text",
                "text: \"*\"\n    form: text",
                "two of the receiver",
            ),
            ("replacement: 1", "replacement: 0", "a third position"),
            ("    replacement: 1\n", "", "`replacement` goes with"),
            (
                "    built_by: [str.maketrans, builtins.str.maketrans]\n",
                "",
                "a table needs",
            ),
            ("form: text", "form: letters", ""),
            (
                "      must_not_flow: \"y\"\n  - id",
                "  - id",
                "must_not_flow",
            ),
        ];
        for (from, to, why) in cases {
            assert!(ROWS.contains(from), "{from}");
            let e = load(&ROWS.replacen(from, to, 1)).expect_err(from);
            assert!(e.contains(why), "{from}: {e}");
        }
    }
}
