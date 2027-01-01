//! Scan configuration. Inputs that could lower a result (excludes, dismissals, accepted atoms)
//! or route traffic (provider endpoints) come only from configuration outside the scanned tree,
//! never from the repository itself.

use serde::{Deserialize, Serialize};

/// Who runs the model, if anyone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Nobody: zero tokens, no network. The default.
    #[default]
    Offline,
    /// HunterKai's own funnel with the user's API key, under a budget.
    Byok,
    /// The user's own agent host, in a session the user started, over MCP.
    Agent,
}

/// Options for one scan.
///
/// Every field is optional when deserialized: a missing field takes its value from
/// [`ScanConfig::default`], so a client may send `{}` or only the fields it sets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanConfig {
    pub mode: Mode,
    /// True only when the user marked the repository trusted (outside the tree). Untrusted scans
    /// ignore in-tree `.hunterkai/` files and inline ignores, listing each as a ledger row.
    pub trusted: bool,
    /// Files larger than this are skipped with the `too-large` rule.
    pub max_file_bytes: u64,
    /// Analysis workers and threads (None: as many workers as the amount of source needs, at most
    /// one per core, and one thread per core).
    pub threads: Option<usize>,
    /// Glob excludes from the user's own configuration (outside the tree).
    pub excludes: Vec<String>,
    /// Analyse vendored dependency directories too (off by default; they are skip rows).
    pub include_vendored: bool,
    /// Memory cap of each analysis worker process in MiB, enforced by the operating system where
    /// it can be (the coverage ledger says when it is not). A file whose worker reaches it gets a
    /// `capped` row.
    pub max_memory_mib: u64,
    /// Maximum syntax-tree nesting depth before a file is marked partial.
    pub max_depth: u32,
    /// Absolute path of a route policy file kept outside the scanned tree (with its acceptance
    /// record beside it). Such a policy is read in untrusted scans too, since the tree cannot
    /// write it; a path inside the tree is ignored. `None`: only the in-tree policy of a
    /// trusted scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_file: Option<String>,
    /// Bytes of source one scan analyses, which the memory its lowered modules take grows with.
    /// Files go to the analysis workers in path order while their sizes fit; a file that does
    /// not fit is not analysed and gets a `capped` row (a later, smaller one may still fit), and
    /// the ledger's `parse:max_source_bytes` row counts them.
    pub max_source_bytes: u64,
    /// Values the flow analysis holds (its `max_program_values` work bound), which the memory it
    /// takes grows with. Modules join it in path order while their values fit; a module that
    /// does not fit is left out of the flow analysis and gets a `capped` row (a later, smaller
    /// one may still join), and the ledger's `binding:max_program_values` row counts them.
    /// `None`: the flow analysis's own default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_program_values: Option<u64>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        ScanConfig {
            mode: Mode::Offline,
            trusted: false,
            max_file_bytes: 2 * 1024 * 1024,
            threads: None,
            excludes: Vec::new(),
            include_vendored: false,
            max_memory_mib: 1024,
            max_depth: 512,
            policy_file: None,
            max_source_bytes: DEFAULT_MAX_SOURCE_BYTES,
            max_program_values: None,
        }
    }
}

/// The default of [`ScanConfig::max_source_bytes`]: 300 MiB.
pub const DEFAULT_MAX_SOURCE_BYTES: u64 = 300 * 1024 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_fields_take_their_defaults() {
        let c: ScanConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(c, ScanConfig::default());
        let c: ScanConfig = serde_json::from_str(r#"{"trusted":true,"mode":"byok"}"#).unwrap();
        assert!(c.trusted);
        assert_eq!(c.mode, Mode::Byok);
        assert_eq!(c.max_file_bytes, 2 * 1024 * 1024);
        assert_eq!(c.max_depth, 512);
        assert!(serde_json::from_str::<ScanConfig>(r#"{"trusted":"yes"}"#).is_err());
    }

    #[test]
    fn the_memory_budgets_default_and_read_back() {
        let c = ScanConfig::default();
        assert_eq!(c.max_source_bytes, 314_572_800);
        assert_eq!(c.max_program_values, None);
        let c: ScanConfig =
            serde_json::from_str(r#"{"max_source_bytes":4096,"max_program_values":5000}"#).unwrap();
        assert_eq!(c.max_source_bytes, 4096);
        assert_eq!(c.max_program_values, Some(5000));
        // A configuration written without them reads back the same.
        let written = serde_json::to_string(&ScanConfig::default()).unwrap();
        assert!(!written.contains("max_program_values"));
        assert_eq!(
            serde_json::from_str::<ScanConfig>(&written).unwrap(),
            ScanConfig::default()
        );
    }
}
