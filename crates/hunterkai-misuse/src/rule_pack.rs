//! Rules read from rule files outside the build, checked and compiled like the shipped ones. They
//! let a test follow a rule of its own from its YAML text to the report. A scan reads the shipped
//! rules only.

use crate::catalog::Catalog;
use crate::{CheckOptions, FileInput, MisuseReport, RuleInfo};

/// The rules of some rule files, given as text.
pub struct RulePack {
    catalog: Catalog,
}

impl RulePack {
    /// Load rule files given as (name, YAML text). Every problem is an error here: a rule that
    /// does not load, or a query that does not compile for one of its grammars.
    pub fn load(files: &[(&str, &str)]) -> Result<RulePack, Vec<String>> {
        let catalog = Catalog::load(files);
        let errors = catalog.all_errors();
        if errors.is_empty() {
            Ok(RulePack { catalog })
        } else {
            Err(errors)
        }
    }

    /// Every rule of the pack, sorted by id.
    pub fn rules(&self) -> Vec<RuleInfo> {
        crate::rules_of(&self.catalog)
    }

    /// Check one file with the rules of the pack, as [`crate::check_file_with`] does with the
    /// shipped ones.
    pub fn check_file(&self, input: &FileInput<'_>, opts: &CheckOptions) -> MisuseReport {
        crate::check_file_against(&self.catalog, input, opts)
    }
}

#[cfg(test)]
mod tests {
    use hunterkai_core::FileKind;

    use super::*;

    /// Two rules that differ only in what they look for and in the mark.
    fn rules(mark: &str) -> String {
        format!(
            r#"
version: 1
family: python
rules:
  - id: py.valve-left-open
    class: misconfiguration
    title: Valve left open
    message: The valve is opened and nothing closes it.
    fix_note: demo-note
{mark}
    query: |
      (call function: (identifier) @callee (#eq? @callee "open_valve")) @report
    tests:
      must_match: open_valve()
      must_not_match: close_valve()
  - id: py.valve-forced
    class: misconfiguration
    title: Valve forced
    message: The valve is forced.
    fix_note: demo-note
    query: |
      (call function: (identifier) @callee (#eq? @callee "force_valve")) @report
    tests:
      must_match: force_valve()
      must_not_match: open_valve()
"#
        )
    }

    fn held(mark: &str) -> Vec<(String, bool)> {
        let pack = RulePack::load(&[("valves.yaml", &rules(mark))]).unwrap();
        pack.rules()
            .into_iter()
            .map(|r| (r.id, r.held_for_review))
            .collect()
    }

    #[test]
    fn a_rule_is_held_only_when_its_own_file_says_so() {
        let forced = ("py.valve-forced".to_string(), false);
        let open = |held| ("py.valve-left-open".to_string(), held);
        assert_eq!(held(""), [forced.clone(), open(false)]);
        assert_eq!(
            held("    held_for_review: false"),
            [forced.clone(), open(false)]
        );
        assert_eq!(held("    held_for_review: true"), [forced, open(true)]);
    }

    #[test]
    fn a_misspelt_mark_does_not_load() {
        for mark in ["held_for_reviews: true", "held_for_review: maybe"] {
            let text = rules(&format!("    {mark}"));
            let errors = RulePack::load(&[("valves.yaml", &text)]).err().unwrap();
            assert!(errors.iter().any(|e| e.contains("valves.yaml")), "{mark}");
        }
    }

    /// A flow rule can be held for a part of its findings; a misuse rule has no such part.
    #[test]
    fn a_misuse_rule_is_held_as_a_whole_or_not_at_all() {
        let text = rules("    held_for_review: through-functions");
        let errors = RulePack::load(&[("valves.yaml", &text)]).err().unwrap();
        let says = |e: &String| {
            e.contains("valves.yaml")
                && e.contains("`held_for_review: through-functions` is for flow rules only")
                && e.contains("held as a whole (`true`) or not at all (`false`)")
        };
        assert!(errors.iter().any(says), "{errors:?}");
    }

    #[test]
    fn the_mark_changes_nothing_a_rule_finds() {
        let code = b"def fill():\n    open_valve()\n    force_valve()\n";
        let units = hunterkai_parse::parse_file(FileKind::from_path("tank.py"), code, 64).unwrap();
        let input = FileInput {
            path: "tank.py",
            kind: FileKind::from_path("tank.py"),
            bytes: code,
            units: &units,
        };
        let report = |mark: &str| {
            RulePack::load(&[("valves.yaml", &rules(mark))])
                .unwrap()
                .check_file(&input, &CheckOptions::default())
        };
        let found = report("    held_for_review: true");
        let ids: Vec<&str> = found.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(ids, ["py.valve-left-open", "py.valve-forced"]);
        assert_eq!(found, report(""));
    }
}
