//! Flow rules: what a pack says about a rule of the flow analysis as a whole.
//!
//! A flow rule is one vulnerability class in one language family (`py.sql-injection`): the sinks
//! of that class in every pack of the family report under its id ([`flow_rule_id`]). A
//! `flow_rules` row names such a rule and sets a property of it, so one row stands for all its
//! sinks. A rule without a row has every property at its default.
//!
//! The only property is `held_for_review` ([`HeldForReview`]), which a misuse rule can carry too, with
//! the same name and the same meaning: on ordinary code the rule still raises more false alarms than
//! real findings, so its findings are at most Plausible and the default report counts them without
//! listing them. A flow rule can be held for a part of its findings, those that pass through several
//! functions. The property says something about the rule on every project, never about one project.
//!
//! [`crate::SpecSet::new`] refuses a row whose id is no rule of the pack's family, that no sink
//! or stored value of the loaded packs reports under, or that another row names too.

use std::collections::BTreeSet;
use std::fmt;

use hunterkai_core::{LangFamily, VulnClass};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::{SpecError, SpecPack, SpecSet};

/// A property of one flow rule (see the module docs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowRule {
    /// The rule id: `<family>.<class>`, for example `py.sql-injection`.
    pub id: String,
    /// Which findings of the rule are at most Plausible, with the blocking cause `held-rule`.
    #[serde(default, skip_serializing_if = "HeldForReview::is_none")]
    pub held_for_review: HeldForReview,
}

/// Which findings of a flow rule are held for review.
///
/// A finding is **direct** when at least one of the ways its data takes from the source to the
/// dangerous call hands it to no other function of the project: no step of that way is the
/// parameter of a called function. A value that a helper only returns, or that a closure captures
/// where it is made, is not handed over.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HeldForReview {
    /// `false`: none of them.
    #[default]
    None,
    /// `true`: all of them.
    All,
    /// `through-functions`: those that are not direct.
    ThroughFunctions,
}

/// The value of [`HeldForReview::ThroughFunctions`] in a rule's data.
const THROUGH_FUNCTIONS: &str = "through-functions";

impl HeldForReview {
    /// True when no finding of the rule is held.
    pub fn is_none(&self) -> bool {
        *self == HeldForReview::None
    }
}

impl Serialize for HeldForReview {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        match self {
            HeldForReview::None => to.serialize_bool(false),
            HeldForReview::All => to.serialize_bool(true),
            HeldForReview::ThroughFunctions => to.serialize_str(THROUGH_FUNCTIONS),
        }
    }
}

impl<'de> Deserialize<'de> for HeldForReview {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<HeldForReview, D::Error> {
        struct Value;

        impl de::Visitor<'_> for Value {
            type Value = HeldForReview;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "`true`, `false` or `{THROUGH_FUNCTIONS}`")
            }

            fn visit_bool<E: de::Error>(self, held: bool) -> Result<HeldForReview, E> {
                Ok(if held {
                    HeldForReview::All
                } else {
                    HeldForReview::None
                })
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<HeldForReview, E> {
                if value == THROUGH_FUNCTIONS {
                    Ok(HeldForReview::ThroughFunctions)
                } else {
                    Err(E::invalid_value(de::Unexpected::Str(value), &self))
                }
            }
        }

        from.deserialize_any(Value)
    }
}

/// The rule id of a flow finding: `<family>.<class>`, for example `py.sql-injection`.
pub fn flow_rule_id(family: LangFamily, class: VulnClass) -> String {
    let prefix = match family {
        LangFamily::Python => "py",
        LangFamily::Js => "js",
    };
    format!("{prefix}.{}", class.id())
}

/// True when the packs of `family` can report a flow of `class`: some sink has the class, or, for
/// stored cross-site scripting, some row says how values are stored.
fn reports(packs: &[SpecPack], family: LangFamily, class: VulnClass) -> bool {
    packs.iter().filter(|p| p.family == family).any(|p| {
        p.sinks.iter().any(|s| s.class == class)
            || (class == VulnClass::XssStored && !p.stored_writes.is_empty())
    })
}

impl SpecSet {
    /// The ids of the flow rules of `class`, sorted: one for each language family whose packs can
    /// report a flow of the class.
    pub fn flow_rules_of(&self, class: VulnClass) -> Vec<String> {
        [LangFamily::Js, LangFamily::Python]
            .into_iter()
            .filter(|&family| reports(self.packs(), family, class))
            .map(|family| flow_rule_id(family, class))
            .collect()
    }
}

/// Check the `flow_rules` rows of all packs together: a rule's sinks may stand in other packs
/// than its row.
pub(crate) fn validate(packs: &[SpecPack]) -> Result<(), SpecError> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for pack in packs {
        for rule in &pack.flow_rules {
            let known = VulnClass::ALL.iter().any(|&class| {
                flow_rule_id(pack.family, class) == rule.id && reports(packs, pack.family, class)
            });
            let msg = if !known {
                format!(
                    "`{}` is no flow rule of the {} packs",
                    rule.id,
                    pack.family.as_str()
                )
            } else if !seen.insert(&rule.id) {
                format!("flow rule `{}` has two rows", rule.id)
            } else {
                continue;
            };
            return Err(SpecError::Invalid {
                pack: pack.pack.clone(),
                msg,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use hunterkai_core::VulnClass;
    use serde_json::json;

    use super::{FlowRule, HeldForReview};
    use crate::{SpecError, SpecSet, parse_pack};

    const SINKS: &str = r#"
pack: python/parcels
family: python
version: 1
sinks:
  - id: py.parcels.lookup
    path: parcels.lookup
    class: sql-injection
    fix_note: sql-parameterize
    tests: {must_flow: x, must_not_flow: y}
  - id: py.parcels.label
    path: parcels.label
    class: template-injection
    fix_note: template-static-source
    tests: {must_flow: x, must_not_flow: y}
"#;

    /// [`SINKS`] and a second pack of `family` with these `flow_rules` rows.
    fn set(family: &str, rows: &str) -> Result<SpecSet, SpecError> {
        let rules =
            format!("pack: {family}/rules\nfamily: {family}\nversion: 1\nflow_rules:\n{rows}");
        SpecSet::new(vec![
            parse_pack("parcels.yaml", SINKS)?,
            parse_pack("rules.yaml", &rules)?,
        ])
    }

    fn held(set: &SpecSet) -> Vec<(&str, HeldForReview)> {
        set.held_flow_rules().collect()
    }

    fn refused(family: &str, rows: &str) -> String {
        set(family, rows).unwrap_err().to_string()
    }

    #[test]
    fn a_rule_is_held_only_when_its_row_says_so() {
        let s = set(
            "python",
            "  - {id: py.sql-injection, held_for_review: true}\n  - {id: py.template-injection}\n",
        )
        .unwrap();
        assert_eq!(held(&s), [("py.sql-injection", HeldForReview::All)]);
        let without = SpecSet::new(vec![parse_pack("parcels.yaml", SINKS).unwrap()]).unwrap();
        assert_eq!(held(&without), []);
        // The mark is part of what the packs are, so it is part of their hash.
        assert_ne!(s.pipeline_hash(), without.pipeline_hash());
    }

    #[test]
    fn a_rule_is_held_for_all_its_findings_or_for_those_through_functions() {
        let with = |value: &str| {
            let row = format!("  - {{id: py.sql-injection, held_for_review: {value}}}\n");
            set("python", &row).unwrap()
        };
        assert_eq!(held(&with("false")), []);
        assert_eq!(
            held(&with("true")),
            [("py.sql-injection", HeldForReview::All)]
        );
        let through = with("through-functions");
        assert_eq!(
            held(&through),
            [("py.sql-injection", HeldForReview::ThroughFunctions)]
        );
        // Each value is part of the packs' hash.
        assert_ne!(through.pipeline_hash(), with("true").pipeline_hash());
        assert_ne!(through.pipeline_hash(), with("false").pipeline_hash());
        // What a row says is written back as it is read.
        for (value, written) in [
            (
                HeldForReview::All,
                json!({"id": "py.ssrf", "held_for_review": true}),
            ),
            (
                HeldForReview::ThroughFunctions,
                json!({"id": "py.ssrf", "held_for_review": "through-functions"}),
            ),
            (HeldForReview::None, json!({"id": "py.ssrf"})),
        ] {
            let rule = FlowRule {
                id: "py.ssrf".into(),
                held_for_review: value,
            };
            assert_eq!(serde_json::to_value(&rule).unwrap(), written);
            let read: FlowRule = serde_json::from_value(written).unwrap();
            assert_eq!(read, rule);
        }
    }

    #[test]
    fn a_row_that_names_no_rule_of_its_family_does_not_load() {
        for id in [
            // No sink of the class, no such class, another family, a sink instead of a rule.
            "py.ssrf",
            "py.sql-injections",
            "js.sql-injection",
            "sql-injection",
            "py.parcels.lookup",
            "py.xss-stored",
        ] {
            let e = refused(
                "python",
                &format!("  - {{id: {id}, held_for_review: true}}\n"),
            );
            assert!(e.contains(&format!("`{id}` is no flow rule")), "{e}");
        }
        let e = refused("js", "  - {id: py.sql-injection, held_for_review: true}\n");
        assert!(e.contains("is no flow rule of the js packs"), "{e}");
    }

    #[test]
    fn a_rule_with_two_rows_or_a_misspelt_property_does_not_load() {
        let e = refused(
            "python",
            "  - {id: py.sql-injection, held_for_review: true}\n  - {id: py.sql-injection}\n",
        );
        assert!(
            e.contains("flow rule `py.sql-injection` has two rows"),
            "{e}"
        );
        for row in [
            "{id: py.sql-injection, held_for_reviews: true}",
            "{id: py.sql-injection, held_for_review: maybe}",
            "{held_for_review: true}",
        ] {
            let e = refused("python", &format!("  - {row}\n"));
            assert!(e.contains("YAML error"), "{row}: {e}");
        }
        for value in [
            "maybe",
            "through_functions",
            "Through-functions",
            "\"true\"",
        ] {
            let row = format!("  - {{id: py.sql-injection, held_for_review: {value}}}\n");
            let e = refused("python", &row);
            assert!(
                e.contains("expected `true`, `false` or `through-functions`"),
                "{value}: {e}"
            );
        }
    }

    #[test]
    fn stored_values_make_a_rule_of_their_own() {
        let load = |rows: &str| {
            let text = format!(
                "pack: js/shelf\nfamily: js\nversion: 1\n{rows}flow_rules:\n  \
                 - {id_row}\n",
                id_row = "{id: js.xss-stored, held_for_review: true}"
            );
            SpecSet::new(vec![parse_pack("shelf.yaml", &text).unwrap()])
        };
        assert!(load("").is_err());
        let set = load(
            "stored_writes:\n  - {id: js.shelf.put, path: shelf.Model.put, model: receiver, \
             entries: [{arg: 0}], tests: {must_flow: x, must_not_flow: y}}\n",
        )
        .unwrap();
        assert_eq!(held(&set), [("js.xss-stored", HeldForReview::All)]);
        assert_eq!(set.flow_rules_of(VulnClass::XssStored), ["js.xss-stored"]);
    }

    #[test]
    fn a_class_has_a_rule_in_each_family_with_a_sink_of_it() {
        let js = SINKS
            .replace("python", "js")
            .replace("py.", "js.")
            .replace("template-injection", "ssrf");
        let packs = [("parcels.yaml", SINKS), ("parcels-js.yaml", js.as_str())];
        let packs = packs.map(|(file, text)| parse_pack(file, text).unwrap());
        let set = SpecSet::new(packs.to_vec()).unwrap();
        for (class, rules) in [
            (
                VulnClass::SqlInjection,
                &["js.sql-injection", "py.sql-injection"][..],
            ),
            (VulnClass::TemplateInjection, &["py.template-injection"]),
            (VulnClass::Ssrf, &["js.ssrf"]),
            (VulnClass::XssStored, &[]),
        ] {
            assert_eq!(set.flow_rules_of(class), rules, "{class:?}");
        }
    }
}
