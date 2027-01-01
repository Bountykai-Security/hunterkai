//! How a scan's results were derived.

use serde::{Deserialize, Serialize};

/// How the results of a scan (or of a verify bundle) were derived. Written as `derivation` on the
/// scan summary, the scan record, the report metadata and the verify bundle.
///
/// The serialized values are fixed: `cold` and `warm`. Readers accept both.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Derivation {
    /// Every result was derived from the files of the scan, with nothing reused from an earlier
    /// scan. Every scan is cold today, and `verify` always re-derives cold.
    #[default]
    Cold,
    /// Reserved: part of the results was reused from a cache of an earlier scan. Nothing
    /// produces it yet.
    Warm,
}

impl Derivation {
    /// The serialized name: `cold` or `warm`.
    pub fn as_str(self) -> &'static str {
        match self {
            Derivation::Cold => "cold",
            Derivation::Warm => "warm",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_final_and_cold_is_the_default() {
        assert_eq!(Derivation::default(), Derivation::Cold);
        for (d, name) in [(Derivation::Cold, "cold"), (Derivation::Warm, "warm")] {
            assert_eq!(d.as_str(), name);
            assert_eq!(serde_json::to_value(d).unwrap(), serde_json::json!(name));
            let back: Derivation = serde_json::from_value(serde_json::json!(name)).unwrap();
            assert_eq!(back, d);
        }
        assert!(serde_json::from_value::<Derivation>(serde_json::json!("hot")).is_err());
    }
}
