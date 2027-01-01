//! The finding record: the one shape every output is rendered from.

use serde::{Deserialize, Serialize};

use crate::class::{Severity, VulnClass};
use crate::span::Span;
use crate::tier::{
    AtomOrigin, AttemptOutcome, BlockingCause, ClaimType, Disposition, EdgeTier, PathCondition,
    Tier,
};

/// A place in the scanned repository.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    /// Repository-relative path, forward slashes. Repository data: escape before display.
    pub path: String,
    pub span: Span,
    /// Qualified name of the enclosing function or class, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Source text of the span, capped in length. Repository data: escape before display; any
    /// detected secret inside it is already masked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
}

/// The role a witness step plays.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StepKind {
    Source,
    Param,
    Argument,
    Return,
    Assign,
    Field,
    Concat,
    Call,
    Propagate,
    Sink,
}

/// One hop of the evidence chain from source to sink.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessStep {
    pub kind: StepKind,
    pub location: Location,
    /// Engine-written note, for example "argument 0 of `execute`". That of a sink may quote a
    /// check of the code (see [`WitnessStep::undecided_condition`]): escape before display.
    pub note: String,
    /// Strength of the edge that led into this step.
    pub edge: EdgeTier,
}

/// How the note of a sink begins to name a condition of the sink that could not be decided.
pub const SINK_APPLIES: &str = "; the call is dangerous ";
/// How the note of a sink begins to name the place in an argument, or the form, in which alone the
/// value does harm, when that could not be decided.
pub const VALUE_DOES_HARM: &str = "; the value does harm here ";
/// How the note of a sink begins to name a check of the code that could not be decided.
pub const SINK_IS_REACHED: &str = "; it is reached ";
/// How the note of a sink begins to name what the code tests of the address before a request. It
/// holds no finding: HunterKai does not judge whether it keeps internal addresses out.
pub const ADDRESS_IS_CHECKED: &str = "; before it, the code looks at the address with ";

impl WitnessStep {
    /// The end of the note that names the condition HunterKai could not decide, when the note
    /// has one: "it is reached only if the check `is_known(url)` (app/views.py:52) lets a harmful
    /// value through, which HunterKai could not decide". The engine writes the beginning before
    /// it quotes any code, so the first one in the note is its own.
    pub fn undecided_condition(&self) -> Option<&str> {
        let at = [SINK_APPLIES, VALUE_DOES_HARM, SINK_IS_REACHED]
            .into_iter()
            .filter_map(|begins| self.note.find(begins))
            .min()
            .filter(|at| self.note.find(ADDRESS_IS_CHECKED).is_none_or(|c| *at < c))?;
        self.note.get(at + 2..)
    }

    /// The end of the note that names the checks of the address that the code makes before a
    /// request, when the note has one, and says that they are not judged.
    pub fn address_checks(&self) -> Option<&str> {
        let at = self.note.find(ADDRESS_IS_CHECKED)?;
        self.note
            .get(at + 2..)
            .filter(|_| self.undecided_condition().is_none())
    }
}

/// What a spec atom did for this finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AtomRole {
    Source,
    Sink,
    Sanitizer,
    Propagator,
    Type,
    Callback,
    Decorator,
    ParamSource,
    Rule,
}

/// Where an atom that is not a built-in atom came from. Written beside `origin`, and absent for
/// built-in atoms.
///
/// Every field is optional, so a writer records what it knows. The values are text the engine
/// stores and prints, never acts on: `docs_url` is not fetched (the engine makes no network
/// call of its own), and every field is escaped like any other string of a record. Nothing
/// produces a provenance yet.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AtomProvenance {
    /// The model that drafted or proposed the atom.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Hash of the prompt that produced the atom.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_hash: Option<String>,
    /// The run that produced the atom.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// The documentation page the atom was written from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docs_url: Option<String>,
}

/// A spec atom or rule this finding rests on.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AtomUse {
    pub id: String,
    pub role: AtomRole,
    pub origin: AtomOrigin,
    /// Where the atom came from, for an atom that is not built in (absent for built-in atoms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<AtomProvenance>,
}

/// A detected secret, masked. The raw value is never stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaskedSecret {
    /// At most 4 leading characters (fewer for short values).
    pub prefix: String,
    /// Length in characters.
    pub length: u32,
    /// 16 hex characters of BLAKE3 of the value, for de-duplication.
    pub hash: String,
}

impl MaskedSecret {
    pub fn new(value: &str) -> MaskedSecret {
        let n = value.chars().count();
        let keep = if n >= 16 {
            4
        } else if n >= 8 {
            2
        } else {
            0
        };
        MaskedSecret {
            prefix: value.chars().take(keep).collect(),
            length: n as u32,
            hash: crate::hash::short_hash(value.as_bytes()),
        }
    }

    /// Display form, for example `AKIA…(20 chars, #3f2a…)`.
    pub fn display(&self) -> String {
        format!(
            "{}…({} chars, #{})",
            self.prefix,
            self.length,
            &self.hash[..8]
        )
    }
}

/// Which part of the repository a finding lies in.
///
/// The engine decides it from paths only (its test-scope rule, `docs/engine-design.md`); nothing
/// in the scanned tree can change the rule. A finding in test scope is analysed and recorded like
/// any other, but the default views and the default exit code leave it out.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum FindingScope {
    /// Code the application runs. The default, and never written out.
    #[default]
    Production,
    /// Test, fixture or example code, by its path.
    Test,
}

impl FindingScope {
    /// True for [`FindingScope::Production`].
    pub fn is_production(&self) -> bool {
        *self == FindingScope::Production
    }

    /// The serialized name: `production` or `test`.
    pub fn id(self) -> &'static str {
        match self {
            FindingScope::Production => "production",
            FindingScope::Test => "test",
        }
    }
}

/// One finding. Written only by the engine.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Display id such as `HK-0001`, assigned in report order; stable within one scan only.
    pub id: String,
    /// Stable across edits; see [`crate::occurrence`].
    pub occurrence_id: String,
    pub rule_id: String,
    pub class: VulnClass,
    pub cwe: Vec<u32>,
    pub severity: Severity,
    pub claim_type: ClaimType,
    pub tier: Tier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_cause: Option<BlockingCause>,
    /// Weakest call edge on the witness (flows only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_tier: Option<EdgeTier>,
    /// Short engine-written title, for example "SQL injection: request data reaches a query".
    pub title: String,
    /// Engine-written explanation. Never contains unescaped repository text.
    pub message: String,
    /// Primary location (the sink, or the misuse site).
    pub location: Location,
    /// Where the attacker-controlled data enters (flows only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Location>,
    /// Evidence chain, source first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub witness: Vec<WitnessStep>,
    pub atoms: Vec<AtomUse>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guards_on_chop: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sanitizers_on_chop: Vec<String>,
    pub cone_signature: String,
    /// True when every node on the chop lies in a fully analysed region.
    pub region_complete: bool,
    pub path_condition: PathCondition,
    pub attempt: AttemptOutcome,
    pub disposition: Disposition,
    /// Alternative witnesses found, counted up to 8.
    pub alt_witnesses: u8,
    /// The places, besides `source`, whose data reaches the same sink (flows only): where the
    /// alternative witnesses start, and those of findings merged into this one and of both sides of
    /// a store, which `alt_witnesses` does not count. At most 8, so a finding with 8 of them may have
    /// more. A diff scan compares them with the base's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_sources: Vec<Location>,
    /// Fix-note id (`rules/fix-notes/<id>.md`).
    pub fix_note: String,
    /// "unmeasured" unless a signed certificate for the running pipeline applies.
    pub precision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<MaskedSecret>,
    /// Test scope (`scope: "test"`), absent for production code.
    #[serde(default, skip_serializing_if = "FindingScope::is_production")]
    pub scope: FindingScope,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_scope_is_never_written() {
        assert_eq!(
            serde_json::to_value(FindingScope::Test).unwrap(),
            serde_json::json!("test")
        );
        assert!(FindingScope::default().is_production());
        assert_eq!(FindingScope::Test.id(), "test");
    }

    #[test]
    fn a_condition_begins_where_the_engine_wrote_it() {
        let step = |note: &str| WitnessStep {
            kind: StepKind::Sink,
            location: Location::default(),
            note: note.to_owned(),
            edge: EdgeTier::Strict,
        };
        let check = "it is reached only if the check allows(\"; the call is dangerous only in code that \
                     never runs\", url) (app.py:11) lets a harmful value through";
        let begins = "reaches an argument of sink `py.demo.fetch`; ";
        assert_eq!(
            step(&format!("{begins}{check}")).undecided_condition(),
            Some(check)
        );
        let applies = "the call is dangerous only when `x` is \"; it is reached \"";
        assert_eq!(
            step(&format!("{begins}{applies}")).undecided_condition(),
            Some(applies)
        );
        let place = "the value does harm here only if the value is the program to run";
        assert_eq!(
            step(&format!("{begins}{place}; {check}")).undecided_condition(),
            Some(format!("{place}; {check}").as_str())
        );
        assert_eq!(step("reaches an argument").undecided_condition(), None);

        // The checks of the address hold nothing. Each of the two may quote words like the other.
        let checked =
            "before it, the code looks at the address with allows(\"; it is reached \") (app.py:8)";
        let named = step(&format!("{begins}{checked}"));
        assert_eq!(named.address_checks(), Some(checked));
        assert_eq!(named.undecided_condition(), None);
        let quotes = check.replace("; the call is dangerous ", super::ADDRESS_IS_CHECKED);
        let held = step(&format!("{begins}{quotes}"));
        assert_eq!(held.undecided_condition(), Some(quotes.as_str()));
        assert_eq!(held.address_checks(), None);
    }

    #[test]
    fn a_builtin_atom_carries_no_provenance() {
        let atom = AtomUse {
            id: "py.flask.request.args".into(),
            role: AtomRole::Source,
            origin: AtomOrigin::Builtin,
            provenance: None,
        };
        let v = serde_json::to_value(&atom).unwrap();
        assert_eq!(v["origin"], "builtin");
        assert!(v.get("provenance").is_none());
        // A record written before the field existed still reads.
        let back: AtomUse = serde_json::from_value(v).unwrap();
        assert_eq!(back, atom);
    }

    #[test]
    fn provenance_round_trips_beside_a_reserved_origin() {
        let atom = AtomUse {
            id: "py.somelib.client.send".into(),
            role: AtomRole::Sink,
            origin: AtomOrigin::Drafted,
            provenance: Some(AtomProvenance {
                model: Some("a-model".into()),
                prompt_hash: Some("blake3-0123".into()),
                run_id: Some("run-7".into()),
                docs_url: Some("https://docs.example.org/client#send".into()),
            }),
        };
        let v = serde_json::to_value(&atom).unwrap();
        assert_eq!(v["origin"], "drafted");
        assert_eq!(v["provenance"]["model"], "a-model");
        assert_eq!(v["provenance"]["prompt_hash"], "blake3-0123");
        assert_eq!(v["provenance"]["run_id"], "run-7");
        assert_eq!(
            v["provenance"]["docs_url"],
            "https://docs.example.org/client#send"
        );
        let back: AtomUse = serde_json::from_value(v).unwrap();
        assert_eq!(back, atom);
    }

    #[test]
    fn provenance_fields_are_each_optional() {
        let v = serde_json::json!({
            "id": "js.lib.call", "role": "sink", "origin": "proposed",
            "provenance": {"docs_url": "https://docs.example.org/call"}
        });
        let atom: AtomUse = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(atom.origin, AtomOrigin::Proposed);
        let p = atom.provenance.clone().unwrap();
        assert_eq!(p.docs_url.as_deref(), Some("https://docs.example.org/call"));
        assert!(p.model.is_none() && p.prompt_hash.is_none() && p.run_id.is_none());
        // Only what is present is written back.
        assert_eq!(serde_json::to_value(&atom).unwrap(), v);
        let empty: AtomUse = serde_json::from_value(serde_json::json!({
            "id": "a", "role": "rule", "origin": "witnessed", "provenance": {}
        }))
        .unwrap();
        assert_eq!(empty.provenance, Some(AtomProvenance::default()));
    }

    #[test]
    fn masking_keeps_no_value() {
        let m = MaskedSecret::new("AKIAABCDEFGHIJKLMNOP");
        assert_eq!(m.prefix, "AKIA");
        assert_eq!(m.length, 20);
        assert!(!m.display().contains("ABCDEFGH"));
        assert_eq!(MaskedSecret::new("short").prefix, "");
    }
}
