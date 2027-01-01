//! Trust: which in-tree configuration a scan honours.
//!
//! The scanned tree is written by whoever wrote the repository, so nothing in it may lower a
//! result unless the user trusts the repository. Trust is decided outside the tree: by the
//! `trusted` field of the scan configuration, which the `hunterkai` CLI sets from the trust
//! records in the user's own configuration directory, or by the one-shot command's `--trusted`
//! flag. The decision is recorded with the run (`scan.json`) through `hunterkai-ledger`.
//!
//! * **Untrusted** (the default, `hunterkai audit`): every entry under `.hunterkai/` and every
//!   inline ignore marker is listed as a coverage-ledger `config` row in state
//!   `ignored-untrusted`, and none of them is read for its content or applied.
//! * **Trusted**: valid dismissals (`.hunterkai/dismissals/<occurrence id>.json`), the baseline
//!   (`.hunterkai/baseline.json`) and inline ignore markers are honoured. A dismissal or a
//!   baseline entry holds only while the finding's cone signature is unchanged; when the
//!   evidence changed, the finding reopens, the dismissal's row says `lapsed-cone-changed`, and
//!   the finding's explanation says why (a lapsed baseline entry is a row named
//!   `.hunterkai/baseline.json:<occurrence id>`). A record written for a finding in test scope
//!   lapses the same way, with `lapsed-scope-changed`, once the finding is in production scope
//!   ([`hunterkai_ledger::in_tree::record_covers`]): its author reviewed test code, not code the
//!   application runs. Other in-tree files (settings, spec packs) are not supported in this
//!   version: they are rows in state `ignored-unsupported`.
//!
//! Inline marker rows are named `<path>:<line>`. Markers of other tools are never read.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use hunterkai_core::Disposition;
use hunterkai_core::ledger::ConfigRow;
use hunterkai_core::record::Finding;
use hunterkai_ledger::in_tree::{self, BASELINE_FILE, DISMISSALS_DIR, IN_TREE_DIR, state};
use hunterkai_ledger::{Baseline, Dismissal};

use crate::inline::InlineIgnore;

/// State of an in-tree file this version does not read even in a trusted repository.
pub const IGNORED_UNSUPPORTED: &str = "ignored-unsupported";

/// State of a dismissal file whose finding's evidence changed since it was written.
pub const LAPSED_CONE_CHANGED: &str = "lapsed-cone-changed";

/// State of a dismissal file or baseline entry written for a finding in test scope whose
/// finding is in production scope now.
pub const LAPSED_SCOPE_CHANGED: &str = "lapsed-scope-changed";

/// Entries listed under `.hunterkai/` besides dismissals and the baseline; beyond this, one
/// capped row stands for the rest.
pub const MAX_IN_TREE_ENTRIES: usize = 10_000;

/// Deepest directory level listed under `.hunterkai/`.
const MAX_IN_TREE_DEPTH: usize = 16;

/// The in-tree configuration of one scan and what was done with it.
#[derive(Clone, Debug, Default)]
pub struct InTree {
    pub trusted: bool,
    rows: BTreeMap<String, ConfigRow>,
    dismissals: BTreeMap<String, Dismissal>,
    baseline: Option<Baseline>,
}

fn row(path: String, state: &str) -> ConfigRow {
    ConfigRow {
        path,
        state: state.to_string(),
    }
}

impl InTree {
    /// Read (trusted) or only list (untrusted) the in-tree configuration under `root`.
    pub fn load(root: &Path, trusted: bool) -> InTree {
        let cfg = in_tree::load_in_tree_config(root, trusted);
        let mut out = InTree {
            trusted,
            ..InTree::default()
        };
        for r in cfg.rows {
            out.rows.insert(r.path.clone(), r);
        }
        for d in cfg.dismissals {
            out.dismissals.insert(d.occurrence_id.clone(), d);
        }
        out.baseline = cfg.baseline;
        let other_state = if trusted {
            IGNORED_UNSUPPORTED
        } else {
            state::IGNORED_UNTRUSTED
        };
        for r in other_entries(root, other_state) {
            out.rows.entry(r.path.clone()).or_insert(r);
        }
        out
    }

    /// Record the inline ignore markers of one file (as rows; honoured later when trusted).
    pub fn add_inline(&mut self, path: &str, ignores: &[InlineIgnore], capped: bool) {
        let marker_state = if self.trusted {
            state::HONOURED
        } else {
            state::IGNORED_UNTRUSTED
        };
        for i in ignores {
            let p = format!("{path}:{}", i.line);
            self.rows.insert(p.clone(), row(p, marker_state));
        }
        if capped {
            self.rows.insert(
                path.to_string(),
                row(path.to_string(), state::IGNORED_CAPPED),
            );
        }
    }

    /// Apply the honoured dispositions to `findings` (nothing happens in an untrusted scan), whose
    /// scopes are already decided. Returns, per display id, why a disposition no longer applies
    /// to a reopened finding.
    pub fn apply(
        &mut self,
        findings: &mut [Finding],
        ignores: &BTreeMap<String, Vec<InlineIgnore>>,
    ) -> BTreeMap<String, Vec<String>> {
        let mut notes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if !self.trusted {
            return notes;
        }
        for f in findings.iter_mut() {
            let mut disposition = Disposition::Open;
            if let Some(d) = self.dismissals.get(&f.occurrence_id) {
                let rel = format!("{IN_TREE_DIR}/{DISMISSALS_DIR}/{}.json", d.occurrence_id);
                if !in_tree::record_covers(d.scope, f.scope) {
                    self.rows
                        .insert(rel.clone(), row(rel, LAPSED_SCOPE_CHANGED));
                    notes.entry(f.id.clone()).or_default().push(
                        "a dismissal of this finding lapsed: it was written while the finding \
                         was in test scope, and the finding is in production scope now"
                            .to_string(),
                    );
                } else if d.cone_signature == f.cone_signature {
                    disposition = Disposition::HumanDismissed;
                } else {
                    self.rows.insert(rel.clone(), row(rel, LAPSED_CONE_CHANGED));
                    notes.entry(f.id.clone()).or_default().push(
                        "a dismissal of this finding lapsed: its evidence, or the number of \
                         findings just like it, changed after the dismissal was written \
                         (another cone signature)"
                            .to_string(),
                    );
                }
            }
            if disposition == Disposition::Open {
                let line = f.location.span.start_line;
                let covered = ignores.get(&f.location.path).is_some_and(|list| {
                    list.iter()
                        .any(|i| i.covers(line, &f.rule_id, f.class.id()))
                });
                if covered {
                    disposition = Disposition::HumanDismissed;
                }
            }
            if disposition == Disposition::Open
                && let Some(entry) = self
                    .baseline
                    .as_ref()
                    .and_then(|b| b.findings.get(&f.occurrence_id))
            {
                if !in_tree::record_covers(entry.scope, f.scope) {
                    let rel = format!("{IN_TREE_DIR}/{BASELINE_FILE}:{}", f.occurrence_id);
                    self.rows
                        .insert(rel.clone(), row(rel, LAPSED_SCOPE_CHANGED));
                    notes.entry(f.id.clone()).or_default().push(
                        "a baseline entry for this finding lapsed: it was accepted while the \
                         finding was in test scope, and the finding is in production scope now"
                            .to_string(),
                    );
                } else if entry.cone_signature == f.cone_signature {
                    disposition = Disposition::Baselined;
                } else {
                    let rel = format!("{IN_TREE_DIR}/{BASELINE_FILE}:{}", f.occurrence_id);
                    self.rows.insert(rel.clone(), row(rel, LAPSED_CONE_CHANGED));
                    notes.entry(f.id.clone()).or_default().push(
                        "a baseline entry for this finding lapsed: its evidence, or the number of \
                         findings just like it, changed after it was accepted (another cone \
                         signature)"
                            .to_string(),
                    );
                }
            }
            f.disposition = disposition;
        }
        notes
    }

    /// The config rows, sorted by path.
    pub fn rows(&self) -> Vec<ConfigRow> {
        self.rows.values().cloned().collect()
    }
}

/// Rows for every entry under `.hunterkai/` that the ledger's loader does not cover (it covers
/// the dismissals directory and the baseline file). Never follows a symbolic link.
fn other_entries(root: &Path, entry_state: &str) -> Vec<ConfigRow> {
    let base = root.join(IN_TREE_DIR);
    if !fs::symlink_metadata(&base).is_ok_and(|m| m.file_type().is_dir()) {
        return Vec::new();
    }
    let mut out = Vec::new();
    // (directory, its path relative to the root, depth)
    let mut stack = vec![(base, IN_TREE_DIR.to_string(), 0usize)];
    while let Some((dir, rel, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            out.push(row(rel, state::IGNORED_INVALID));
            continue;
        };
        let mut names: Vec<std::ffi::OsString> = entries
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .take(MAX_IN_TREE_ENTRIES + 1)
            .collect();
        names.sort();
        for name in names {
            let shown = name.to_string_lossy().into_owned();
            let child_rel = format!("{rel}/{shown}");
            if depth == 0 && (shown == DISMISSALS_DIR || shown == BASELINE_FILE) {
                continue;
            }
            if out.len() >= MAX_IN_TREE_ENTRIES {
                out.push(row(format!("{IN_TREE_DIR}/"), state::IGNORED_CAPPED));
                return out;
            }
            let path = dir.join(&name);
            let is_dir = fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_dir());
            if is_dir && depth + 1 < MAX_IN_TREE_DEPTH {
                stack.push((path, child_rel, depth + 1));
            } else {
                out.push(row(child_rel, entry_state));
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::record::{FindingScope, Location};
    use hunterkai_core::{ClaimType, Span, Tier, VulnClass};

    fn write(root: &Path, rel: &str, content: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    fn finding(occurrence: &str, cone: &str, path: &str, line: u32) -> Finding {
        Finding {
            id: "HK-0001".into(),
            occurrence_id: occurrence.into(),
            rule_id: "py.sql-injection".into(),
            class: VulnClass::SqlInjection,
            cwe: vec![89],
            severity: hunterkai_core::Severity::Critical,
            claim_type: ClaimType::Flow,
            tier: Tier::Candidate,
            blocking_cause: None,
            edge_tier: None,
            title: String::new(),
            message: String::new(),
            location: Location {
                path: path.into(),
                span: Span {
                    start_line: line,
                    ..Span::default()
                },
                symbol: None,
                snippet: None,
            },
            source: None,
            witness: vec![],
            atoms: vec![],
            guards_on_chop: vec![],
            sanitizers_on_chop: vec![],
            cone_signature: cone.into(),
            region_complete: true,
            path_condition: Default::default(),
            attempt: Default::default(),
            disposition: Disposition::Open,
            alt_witnesses: 0,
            other_sources: vec![],
            fix_note: String::new(),
            precision: String::new(),
            secret: None,
            scope: Default::default(),
        }
    }

    const ID: &str = "hk1-0123456789abcdef01234567";

    fn plant(root: &Path, cone: &str) {
        write(
            root,
            &format!(".hunterkai/dismissals/{ID}.json"),
            &format!(
                r#"{{"occurrence_id":"{ID}","cone_signature":"{cone}","disposition":"human_dismissed","reason":"r","author":"a","time":"2026-01-01T00:00:00Z"}}"#
            ),
        );
        write(root, ".hunterkai/config.yml", "trusted: true\n");
        write(root, ".hunterkai/specs/barrier.yaml", "pack: x\n");
    }

    #[test]
    fn untrusted_scans_list_everything_and_apply_nothing() {
        let dir = tempfile::tempdir().unwrap();
        plant(dir.path(), "cone1-a");
        let mut t = InTree::load(dir.path(), false);
        t.add_inline(
            "app.py",
            &[InlineIgnore {
                line: 3,
                target_line: 4,
                ids: vec![],
            }],
            false,
        );
        let rows: Vec<(String, String)> = t.rows().into_iter().map(|r| (r.path, r.state)).collect();
        assert_eq!(
            rows,
            vec![
                (".hunterkai/config.yml".into(), "ignored-untrusted".into()),
                (
                    format!(".hunterkai/dismissals/{ID}.json"),
                    "ignored-untrusted".into()
                ),
                (
                    ".hunterkai/specs/barrier.yaml".into(),
                    "ignored-untrusted".into()
                ),
                ("app.py:3".into(), "ignored-untrusted".into()),
            ]
        );
        let mut findings = vec![finding(ID, "cone1-a", "app.py", 4)];
        let notes = t.apply(&mut findings, &BTreeMap::new());
        assert!(notes.is_empty());
        assert_eq!(findings[0].disposition, Disposition::Open);
    }

    #[test]
    fn trusted_scans_honour_dismissals_while_the_cone_holds() {
        let dir = tempfile::tempdir().unwrap();
        plant(dir.path(), "cone1-a");
        let mut t = InTree::load(dir.path(), true);
        let mut findings = vec![finding(ID, "cone1-a", "app.py", 4)];
        t.apply(&mut findings, &BTreeMap::new());
        assert_eq!(findings[0].disposition, Disposition::HumanDismissed);
        let rows = t.rows();
        assert!(
            rows.iter()
                .any(|r| r.path == ".hunterkai/config.yml" && r.state == IGNORED_UNSUPPORTED)
        );

        // The evidence changed: the finding reopens and the row says why.
        let mut t = InTree::load(dir.path(), true);
        let mut findings = vec![finding(ID, "cone1-b", "app.py", 4)];
        let notes = t.apply(&mut findings, &BTreeMap::new());
        assert_eq!(findings[0].disposition, Disposition::Open);
        assert_eq!(notes.get("HK-0001").map(Vec::len), Some(1));
        assert!(
            t.rows()
                .iter()
                .any(|r| r.path.ends_with(&format!("{ID}.json")) && r.state == LAPSED_CONE_CHANGED)
        );
    }

    #[test]
    fn trusted_inline_markers_and_baseline_entries_apply() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            ".hunterkai/baseline.json",
            &format!(
                r#"{{"version":1,"findings":{{"{ID}":{{"rule_id":"py.sql-injection","cone_signature":"cone1-a"}}}}}}"#
            ),
        );
        let mut t = InTree::load(dir.path(), true);
        let mut ignores = BTreeMap::new();
        ignores.insert(
            "b.py".to_string(),
            vec![InlineIgnore {
                line: 6,
                target_line: 7,
                ids: vec!["sql-injection".into()],
            }],
        );
        t.add_inline("b.py", &ignores["b.py"], false);
        let mut findings = vec![
            finding(ID, "cone1-a", "a.py", 2),
            finding("hk1-ffffffffffffffffffffffff", "cone1-x", "b.py", 7),
            finding("hk1-eeeeeeeeeeeeeeeeeeeeeeee", "cone1-x", "b.py", 8),
        ];
        t.apply(&mut findings, &ignores);
        assert_eq!(findings[0].disposition, Disposition::Baselined);
        // The same entry with changed evidence lapses, and the ledger says so.
        let mut lapsed = InTree::load(dir.path(), true);
        let mut changed = vec![finding(ID, "cone1-b", "a.py", 2)];
        lapsed.apply(&mut changed, &BTreeMap::new());
        assert_eq!(changed[0].disposition, Disposition::Open);
        assert!(lapsed.rows().iter().any(|r| {
            r.path == format!(".hunterkai/baseline.json:{ID}") && r.state == LAPSED_CONE_CHANGED
        }));
        assert_eq!(findings[1].disposition, Disposition::HumanDismissed);
        assert_eq!(findings[2].disposition, Disposition::Open);
        assert!(
            t.rows()
                .iter()
                .any(|r| r.path == "b.py:6" && r.state == "honoured")
        );
    }

    #[test]
    fn a_record_of_a_finding_in_test_scope_lapses_once_the_finding_is_production_code() {
        let dir = tempfile::tempdir().unwrap();
        let test_id = "hk1-dddddddddddddddddddddddd";
        write(
            dir.path(),
            &format!(".hunterkai/dismissals/{ID}.json"),
            &format!(
                r#"{{"occurrence_id":"{ID}","cone_signature":"cone1-a","disposition":"human_dismissed","reason":"r","author":"a","time":"2026-01-01T00:00:00Z","scope":"test"}}"#
            ),
        );
        write(
            dir.path(),
            ".hunterkai/baseline.json",
            &format!(
                r#"{{"version":1,"findings":{{"{test_id}":{{"rule_id":"py.sql-injection","cone_signature":"cone1-a","scope":"test"}}}}}}"#
            ),
        );
        let scoped = |id: &str, scope: FindingScope| {
            let mut f = finding(id, "cone1-a", "tests/test_app.py", 4);
            f.scope = scope;
            f
        };
        // While the findings stay in test scope, the records hold.
        let mut t = InTree::load(dir.path(), true);
        let mut findings = vec![
            scoped(ID, FindingScope::Test),
            scoped(test_id, FindingScope::Test),
        ];
        let notes = t.apply(&mut findings, &BTreeMap::new());
        assert!(notes.is_empty());
        assert_eq!(findings[0].disposition, Disposition::HumanDismissed);
        assert_eq!(findings[1].disposition, Disposition::Baselined);
        // In production scope they lapse, and the rows and notes say why.
        let mut t = InTree::load(dir.path(), true);
        let mut findings = vec![
            scoped(ID, FindingScope::Production),
            scoped(test_id, FindingScope::Production),
        ];
        let notes = t.apply(&mut findings, &BTreeMap::new());
        assert_eq!(findings[0].disposition, Disposition::Open);
        assert_eq!(findings[1].disposition, Disposition::Open);
        assert_eq!(notes.len(), 1);
        assert_eq!(notes.get("HK-0001").map(Vec::len), Some(2));
        let lapsed: Vec<String> = t
            .rows()
            .into_iter()
            .filter(|r| r.state == LAPSED_SCOPE_CHANGED)
            .map(|r| r.path)
            .collect();
        assert_eq!(
            lapsed,
            vec![
                format!(".hunterkai/baseline.json:{test_id}"),
                format!(".hunterkai/dismissals/{ID}.json"),
            ]
        );
    }

    #[test]
    fn a_tree_without_in_tree_configuration_has_no_rows() {
        let dir = tempfile::tempdir().unwrap();
        assert!(InTree::load(dir.path(), false).rows().is_empty());
        assert!(InTree::load(dir.path(), true).rows().is_empty());
    }
}
