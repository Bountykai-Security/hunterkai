//! In-tree configuration: `.hunterkai/dismissals/<occurrence-id>.json` and
//! `.hunterkai/baseline.json`.
//!
//! These files live in the scanned tree, so whoever writes the tree writes them. The engine
//! decides whether they are honoured. [`load_in_tree_config`] with `trusted = false` never reads
//! them: it lists each one as a [`ConfigRow`] in state `ignored-untrusted` and returns no content.
//! With `trusted = true` it reads and validates them; each valid file is `honoured`, each invalid
//! one `ignored-invalid`. Nothing is dropped without a row.
//!
//! Reads never follow symbolic links, are bounded in size and count, and validate every field.
//! One dismissal per file, so dismissals made on two branches merge without a conflict.
//!
//! A dismissal and a baseline entry record the scope of the finding they were written for
//! (`scope`, absent for production). A record of a finding in test scope never covers the finding
//! once it is in production scope ([`record_covers`]): dismissing a flow inside a unit test must
//! not hide the same finding when production code starts to run that code.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use hunterkai_core::Disposition;
use hunterkai_core::ledger::ConfigRow;
use hunterkai_core::record::FindingScope;
use serde::{Deserialize, Serialize};

use crate::disposition::is_occurrence_id;
use crate::error::{LedgerError, io};
use crate::filesystem;

/// The in-tree configuration directory.
pub const IN_TREE_DIR: &str = ".hunterkai";
/// Dismissal files, one per occurrence id, inside [`IN_TREE_DIR`].
pub const DISMISSALS_DIR: &str = "dismissals";
/// The baseline file inside [`IN_TREE_DIR`].
pub const BASELINE_FILE: &str = "baseline.json";

/// Largest dismissal file read.
pub const MAX_DISMISSAL_BYTES: u64 = 64 * 1024;
/// Largest baseline file read.
pub const MAX_BASELINE_BYTES: u64 = 16 * 1024 * 1024;
/// More dismissal files than this and none is honoured (one `ignored-capped` row).
pub const MAX_DISMISSAL_FILES: usize = 50_000;
/// More baseline entries than this and the baseline is invalid.
pub const MAX_BASELINE_ENTRIES: usize = 200_000;

const MAX_TEXT: usize = 4_096;
const MAX_SHORT: usize = 256;
const MAX_LIST: usize = 256;

/// The states of a [`ConfigRow`] this module writes.
pub mod state {
    /// Read, valid and applied (trusted repository).
    pub const HONOURED: &str = "honoured";
    /// Not read: the repository is not trusted.
    pub const IGNORED_UNTRUSTED: &str = "ignored-untrusted";
    /// Read but not valid (bad name, size, JSON, field or file type), or a symbolic link.
    pub const IGNORED_INVALID: &str = "ignored-invalid";
    /// Not considered: more files than the limit.
    pub const IGNORED_CAPPED: &str = "ignored-capped";
    /// Reserved: taken from the protected base branch. Nothing writes this state in this version.
    pub const FROM_BASE_BRANCH: &str = "from-base-branch";
}

/// A person's dismissal of one finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dismissal {
    pub occurrence_id: String,
    /// The dismissal holds only while the finding's cone signature is unchanged.
    pub cone_signature: String,
    #[serde(default)]
    pub guards: Vec<String>,
    #[serde(default)]
    pub sanitizers: Vec<String>,
    /// Always `human_dismissed`.
    pub disposition: Disposition,
    pub reason: String,
    pub author: String,
    /// RFC 3339 UTC time.
    pub time: String,
    /// The engine version that wrote the dismissal (absent in files written by hand).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub engine_version: String,
    /// How the person confirmed it: `terminal` (answered on a terminal) or `ci-yes` (`--yes` on a
    /// run without a terminal). Absent in files written by hand.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub confirmation: String,
    /// The scope of the finding when it was dismissed; absent for production
    /// ([`record_covers`]).
    #[serde(default, skip_serializing_if = "FindingScope::is_production")]
    pub scope: FindingScope,
}

/// One accepted finding in the baseline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub rule_id: String,
    /// The entry holds only while the finding's cone signature is unchanged.
    pub cone_signature: String,
    #[serde(default)]
    pub added_at: String,
    #[serde(default)]
    pub added_by: String,
    /// The scope of the finding when it was accepted; absent for production
    /// ([`record_covers`]).
    #[serde(default, skip_serializing_if = "FindingScope::is_production")]
    pub scope: FindingScope,
}

/// True when a dismissal or baseline entry written for a finding in scope `record` covers the
/// finding now that it is in scope `finding`. A record of a production finding covers it in
/// either scope. A record of a finding in test scope covers it only while it stays there: its
/// author reviewed test code, not code the application runs.
pub fn record_covers(record: FindingScope, finding: FindingScope) -> bool {
    record == FindingScope::Production || finding == FindingScope::Test
}

/// `.hunterkai/baseline.json`: accepted findings keyed by occurrence id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    /// Format version, 1.
    pub version: u32,
    pub findings: BTreeMap<String, BaselineEntry>,
}

impl Default for Baseline {
    fn default() -> Self {
        Baseline {
            version: 1,
            findings: BTreeMap::new(),
        }
    }
}

/// What [`load_in_tree_config`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InTreeConfig {
    /// Honoured dismissals, sorted by occurrence id (empty unless trusted).
    pub dismissals: Vec<Dismissal>,
    /// The honoured baseline (`None` unless trusted and valid).
    pub baseline: Option<Baseline>,
    /// One row per in-tree item, sorted by path.
    pub rows: Vec<ConfigRow>,
}

fn short(what: &str, s: &str, max: usize) -> Result<(), String> {
    if s.chars().count() > max {
        Err(format!("{what} is too long"))
    } else {
        Ok(())
    }
}

fn check_list(what: &str, items: &[String]) -> Result<(), String> {
    if items.len() > MAX_LIST {
        return Err(format!("too many {what}"));
    }
    items.iter().try_for_each(|s| short(what, s, MAX_SHORT))
}

fn check_dismissal(d: &Dismissal) -> Result<(), String> {
    if !is_occurrence_id(&d.occurrence_id) {
        return Err("invalid occurrence id".into());
    }
    if d.disposition != Disposition::HumanDismissed {
        return Err("a dismissal file can only record human_dismissed".into());
    }
    if d.cone_signature.is_empty() {
        return Err("the cone signature is empty".into());
    }
    short("cone signature", &d.cone_signature, 128)?;
    short("reason", &d.reason, MAX_TEXT)?;
    short("author", &d.author, MAX_SHORT)?;
    short("time", &d.time, 64)?;
    short("engine version", &d.engine_version, 64)?;
    short("confirmation", &d.confirmation, 64)?;
    check_list("guards", &d.guards)?;
    check_list("sanitizers", &d.sanitizers)
}

fn check_baseline(b: &Baseline) -> Result<(), String> {
    if b.version != 1 {
        return Err(format!("unknown baseline version {}", b.version));
    }
    if b.findings.len() > MAX_BASELINE_ENTRIES {
        return Err("too many baseline entries".into());
    }
    for (id, e) in &b.findings {
        if !is_occurrence_id(id) {
            return Err("invalid occurrence id".into());
        }
        if e.cone_signature.is_empty() {
            return Err("an entry has an empty cone signature".into());
        }
        short("rule id", &e.rule_id, MAX_SHORT)?;
        short("cone signature", &e.cone_signature, 128)?;
        short("added_at", &e.added_at, 64)?;
        short("added_by", &e.added_by, MAX_SHORT)?;
    }
    Ok(())
}

/// Parse and validate a dismissal file's content; `expected_id` comes from its file name.
pub fn parse_dismissal(bytes: &[u8], expected_id: &str) -> Result<Dismissal, String> {
    let d: Dismissal = serde_json::from_slice(bytes).map_err(|e| format!("not valid JSON: {e}"))?;
    check_dismissal(&d)?;
    if d.occurrence_id != expected_id {
        return Err("the occurrence id does not match the file name".into());
    }
    Ok(d)
}

/// Parse and validate a baseline file's content.
pub fn parse_baseline(bytes: &[u8]) -> Result<Baseline, String> {
    let b: Baseline = serde_json::from_slice(bytes).map_err(|e| format!("not valid JSON: {e}"))?;
    check_baseline(&b)?;
    Ok(b)
}

fn row(path: String, state: &str) -> ConfigRow {
    ConfigRow {
        path,
        state: state.to_string(),
    }
}

/// Read a regular file (never through a symbolic link) of at most `limit` bytes.
fn read_regular(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > limit {
        return None;
    }
    filesystem::read_bounded(path, limit).ok().flatten()
}

/// True for a real directory (not a symbolic link).
fn is_real_dir(path: &Path) -> Option<bool> {
    fs::symlink_metadata(path)
        .ok()
        .map(|m| m.file_type().is_dir())
}

/// Load `.hunterkai/` dismissals and baseline under `repo_root`. Untrusted: rows only, nothing
/// read. Trusted: valid files honoured. Never fails: problems become rows.
pub fn load_in_tree_config(repo_root: &Path, trusted: bool) -> InTreeConfig {
    let mut out = InTreeConfig::default();
    let base = repo_root.join(IN_TREE_DIR);
    let ignored = if trusted {
        state::IGNORED_INVALID
    } else {
        state::IGNORED_UNTRUSTED
    };
    match is_real_dir(&base) {
        None => return out,
        Some(false) => {
            // A file or a symbolic link where the directory should be: never followed.
            out.rows.push(row(IN_TREE_DIR.to_string(), ignored));
            return out;
        }
        Some(true) => {}
    }

    let dismissals = base.join(DISMISSALS_DIR);
    let dismissals_rel = format!("{IN_TREE_DIR}/{DISMISSALS_DIR}");
    match is_real_dir(&dismissals) {
        None => {}
        Some(false) => out.rows.push(row(dismissals_rel.clone(), ignored)),
        Some(true) => load_dismissals(&dismissals, &dismissals_rel, trusted, &mut out),
    }

    let baseline = base.join(BASELINE_FILE);
    let baseline_rel = format!("{IN_TREE_DIR}/{BASELINE_FILE}");
    if fs::symlink_metadata(&baseline).is_ok() {
        if !trusted {
            out.rows.push(row(baseline_rel, state::IGNORED_UNTRUSTED));
        } else {
            match read_regular(&baseline, MAX_BASELINE_BYTES).map(|b| parse_baseline(&b)) {
                Some(Ok(b)) => {
                    out.baseline = Some(b);
                    out.rows.push(row(baseline_rel, state::HONOURED));
                }
                _ => out.rows.push(row(baseline_rel, state::IGNORED_INVALID)),
            }
        }
    }
    out.rows.sort_by(|a, b| a.path.cmp(&b.path));
    out.dismissals
        .sort_by(|a, b| a.occurrence_id.cmp(&b.occurrence_id));
    out
}

fn load_dismissals(dir: &Path, rel: &str, trusted: bool, out: &mut InTreeConfig) {
    let Ok(entries) = fs::read_dir(dir) else {
        out.rows.push(row(rel.to_string(), state::IGNORED_INVALID));
        return;
    };
    let mut names: Vec<std::ffi::OsString> = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        if names.len() == MAX_DISMISSAL_FILES {
            // Too many: honour none, so no subset depends on directory order.
            out.rows.push(row(format!("{rel}/"), state::IGNORED_CAPPED));
            return;
        }
        names.push(entry.file_name());
    }
    names.sort();
    for name in names {
        let shown = name.to_string_lossy().into_owned();
        let path_rel = format!("{rel}/{shown}");
        if !trusted {
            out.rows.push(row(path_rel, state::IGNORED_UNTRUSTED));
            continue;
        }
        let id = shown
            .strip_suffix(".json")
            .filter(|id| is_occurrence_id(id));
        let parsed = id.and_then(|id| {
            read_regular(&dir.join(&name), MAX_DISMISSAL_BYTES)
                .and_then(|bytes| parse_dismissal(&bytes, id).ok())
        });
        match parsed {
            Some(d) => {
                out.dismissals.push(d);
                out.rows.push(row(path_rel, state::HONOURED));
            }
            None => out.rows.push(row(path_rel, state::IGNORED_INVALID)),
        }
    }
}

/// Create `.hunterkai/<sub>` under `repo_root`, refusing to write through a symbolic link.
fn in_tree_dir(repo_root: &Path, sub: Option<&str>) -> Result<PathBuf, LedgerError> {
    let mut dir = repo_root.join(IN_TREE_DIR);
    let mut parts = vec![dir.clone()];
    if let Some(s) = sub {
        dir = dir.join(s);
        parts.push(dir.clone());
    }
    for p in &parts {
        match fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => {
                return Err(LedgerError::Invalid(format!(
                    "{p:?} is not a directory (symbolic links are not followed)"
                )));
            }
            Err(_) => fs::create_dir(p).map_err(io("create directory", p))?,
        }
    }
    Ok(dir)
}

fn pretty<T: Serialize>(value: &T, path: &Path) -> Result<Vec<u8>, LedgerError> {
    let mut v = serde_json::to_vec_pretty(value).map_err(|source| LedgerError::Parse {
        path: path.to_path_buf(),
        source,
    })?;
    v.push(b'\n');
    Ok(v)
}

/// The file's content, refused when it is larger than [`load_in_tree_config`] reads: a record
/// the reader would ignore is never written.
fn bounded_content<T: Serialize>(
    what: &str,
    value: &T,
    path: &Path,
    limit: u64,
) -> Result<Vec<u8>, LedgerError> {
    let bytes = pretty(value, path)?;
    if bytes.len() as u64 > limit {
        return Err(LedgerError::Invalid(format!(
            "the {what} would be {} bytes, larger than the {limit} bytes a scan reads",
            bytes.len()
        )));
    }
    Ok(bytes)
}

/// The size of the file [`write_dismissal`] would write for `d`.
pub fn dismissal_file_bytes(d: &Dismissal) -> u64 {
    serde_json::to_vec_pretty(d).map_or(u64::MAX, |v| v.len() as u64 + 1)
}

/// Write `.hunterkai/dismissals/<occurrence-id>.json` (atomically). Returns its path. A record
/// larger than [`MAX_DISMISSAL_BYTES`] is refused before anything is created.
pub fn write_dismissal(repo_root: &Path, d: &Dismissal) -> Result<PathBuf, LedgerError> {
    check_dismissal(d).map_err(LedgerError::Invalid)?;
    let name = format!("{}.json", d.occurrence_id);
    let bytes = bounded_content("dismissal", d, Path::new(&name), MAX_DISMISSAL_BYTES)?;
    let dir = in_tree_dir(repo_root, Some(DISMISSALS_DIR))?;
    let path = dir.join(name);
    filesystem::write_atomic(&path, &bytes, false)?;
    Ok(path)
}

/// Remove a dismissal file, if present. Never through a symbolic link: when `.hunterkai` or its
/// `dismissals` directory is a link (or not a directory), nothing is removed and the call fails.
pub fn remove_dismissal(repo_root: &Path, occurrence_id: &str) -> Result<(), LedgerError> {
    if !is_occurrence_id(occurrence_id) {
        return Err(LedgerError::InvalidOccurrenceId(
            occurrence_id.chars().take(64).collect(),
        ));
    }
    let base = repo_root.join(IN_TREE_DIR);
    let dir = base.join(DISMISSALS_DIR);
    for p in [&base, &dir] {
        match is_real_dir(p) {
            None => return Ok(()),
            Some(true) => {}
            Some(false) => {
                return Err(LedgerError::Invalid(format!(
                    "{p:?} is not a directory (symbolic links are not followed)"
                )));
            }
        }
    }
    filesystem::remove_if_exists(&dir.join(format!("{occurrence_id}.json")))
}

/// Write `.hunterkai/baseline.json` (atomically). Returns its path. A baseline larger than
/// [`MAX_BASELINE_BYTES`] is refused before anything is created.
pub fn write_baseline(repo_root: &Path, b: &Baseline) -> Result<PathBuf, LedgerError> {
    check_baseline(b).map_err(LedgerError::Invalid)?;
    let bytes = bounded_content("baseline", b, Path::new(BASELINE_FILE), MAX_BASELINE_BYTES)?;
    let dir = in_tree_dir(repo_root, None)?;
    let path = dir.join(BASELINE_FILE);
    filesystem::write_atomic(&path, &bytes, false)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    fn dismissal(n: u32) -> Dismissal {
        Dismissal {
            occurrence_id: format!("hk1-{n:024x}"),
            cone_signature: format!("cone1-{n:024x}"),
            guards: vec!["is_admin".into()],
            sanitizers: Vec::new(),
            disposition: Disposition::HumanDismissed,
            reason: "input is a constant in this deployment".into(),
            author: "reviewer".into(),
            time: "2026-11-11T10:00:00Z".into(),
            engine_version: "0.1.0".into(),
            confirmation: "terminal".into(),
            scope: FindingScope::Production,
        }
    }

    fn baseline() -> Baseline {
        let mut b = Baseline::default();
        b.findings.insert(
            "hk1-0000000000000000000000ff".into(),
            BaselineEntry {
                rule_id: "py.weak-hash".into(),
                cone_signature: "cone1-0000000000000000000000ff".into(),
                added_at: "2026-11-11T10:00:00Z".into(),
                added_by: "reviewer".into(),
                scope: FindingScope::Production,
            },
        );
        b
    }

    #[test]
    fn records_keep_the_scope_of_their_finding_and_cover_it_only_from_there() {
        let t = TestDir::new("in-tree-scope");
        let mut test_scope = dismissal(2);
        test_scope.scope = FindingScope::Test;
        write_dismissal(t.path(), &dismissal(1)).unwrap();
        write_dismissal(t.path(), &test_scope).unwrap();
        let mut b = baseline();
        if let Some(e) = b.findings.values_mut().next() {
            e.scope = FindingScope::Test;
        }
        write_baseline(t.path(), &b).unwrap();
        let c = load_in_tree_config(t.path(), true);
        assert_eq!(c.dismissals, vec![dismissal(1), test_scope]);
        assert_eq!(c.baseline, Some(b));
        // Production is the default and is never written; a record without it is production.
        let file = |id: &str| {
            fs::read_to_string(
                t.path()
                    .join(IN_TREE_DIR)
                    .join(DISMISSALS_DIR)
                    .join(format!("{id}.json")),
            )
            .unwrap()
        };
        assert!(!file(&dismissal(1).occurrence_id).contains("scope"));
        assert!(file(&dismissal(2).occurrence_id).contains(r#""scope": "test""#));
        assert!(record_covers(
            FindingScope::Production,
            FindingScope::Production
        ));
        assert!(record_covers(FindingScope::Production, FindingScope::Test));
        assert!(record_covers(FindingScope::Test, FindingScope::Test));
        assert!(!record_covers(FindingScope::Test, FindingScope::Production));
    }

    fn states(c: &InTreeConfig) -> Vec<(String, String)> {
        c.rows
            .iter()
            .map(|r| (r.path.clone(), r.state.clone()))
            .collect()
    }

    #[test]
    fn nothing_in_tree_gives_nothing() {
        let t = TestDir::new("in-tree-empty");
        assert_eq!(load_in_tree_config(t.path(), true), InTreeConfig::default());
        assert_eq!(
            load_in_tree_config(t.path(), false),
            InTreeConfig::default()
        );
    }

    #[test]
    fn untrusted_repositories_get_rows_not_contents() {
        let t = TestDir::new("in-tree-untrusted");
        write_dismissal(t.path(), &dismissal(2)).unwrap();
        write_dismissal(t.path(), &dismissal(1)).unwrap();
        write_baseline(t.path(), &baseline()).unwrap();
        let c = load_in_tree_config(t.path(), false);
        assert!(c.dismissals.is_empty());
        assert!(c.baseline.is_none());
        assert_eq!(
            states(&c),
            vec![
                (
                    ".hunterkai/baseline.json".into(),
                    "ignored-untrusted".into()
                ),
                (
                    ".hunterkai/dismissals/hk1-000000000000000000000001.json".into(),
                    "ignored-untrusted".into()
                ),
                (
                    ".hunterkai/dismissals/hk1-000000000000000000000002.json".into(),
                    "ignored-untrusted".into()
                ),
            ]
        );
    }

    #[test]
    fn trusted_repositories_honour_valid_files() {
        let t = TestDir::new("in-tree-trusted");
        write_dismissal(t.path(), &dismissal(1)).unwrap();
        write_baseline(t.path(), &baseline()).unwrap();
        let c = load_in_tree_config(t.path(), true);
        assert_eq!(c.dismissals, vec![dismissal(1)]);
        assert_eq!(c.baseline, Some(baseline()));
        assert!(c.rows.iter().all(|r| r.state == "honoured"));
        assert_eq!(c.rows.len(), 2);
        // Round trip: removing the dismissal removes its row.
        remove_dismissal(t.path(), &dismissal(1).occurrence_id).unwrap();
        assert!(load_in_tree_config(t.path(), true).dismissals.is_empty());
    }

    #[test]
    fn invalid_files_are_rows_not_silence() {
        let t = TestDir::new("in-tree-invalid");
        let dir = t.path().join(IN_TREE_DIR).join(DISMISSALS_DIR);
        fs::create_dir_all(&dir).unwrap();
        // Bad name, mismatched id, wrong disposition, garbage, oversized, a directory.
        fs::write(dir.join("notes.txt"), b"hello").unwrap();
        let mut other = dismissal(3);
        other.occurrence_id = "hk1-000000000000000000000004".into();
        fs::write(
            dir.join("hk1-000000000000000000000003.json"),
            serde_json::to_vec(&other).unwrap(),
        )
        .unwrap();
        let mut open = dismissal(5);
        open.disposition = Disposition::Open;
        fs::write(
            dir.join("hk1-000000000000000000000005.json"),
            serde_json::to_vec(&open).unwrap(),
        )
        .unwrap();
        fs::write(dir.join("hk1-000000000000000000000006.json"), b"{not json").unwrap();
        fs::write(
            dir.join("hk1-000000000000000000000007.json"),
            vec![b' '; MAX_DISMISSAL_BYTES as usize + 1],
        )
        .unwrap();
        fs::create_dir(dir.join("hk1-000000000000000000000008.json")).unwrap();
        fs::write(
            t.path().join(IN_TREE_DIR).join(BASELINE_FILE),
            br#"{"version": 2, "findings": {}}"#,
        )
        .unwrap();
        let c = load_in_tree_config(t.path(), true);
        assert!(c.dismissals.is_empty());
        assert!(c.baseline.is_none());
        assert_eq!(c.rows.len(), 7);
        assert!(c.rows.iter().all(|r| r.state == "ignored-invalid"), "{c:?}");
    }

    #[test]
    fn hostile_json_is_bounded() {
        // Deep nesting in an ignored field still hits serde_json's recursion limit, not the
        // stack.
        let deep = format!("{{\"x\": {}{}}}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(parse_dismissal(deep.as_bytes(), "hk1-000000000000000000000001").is_err());
        assert!(parse_baseline(deep.as_bytes()).is_err());
        let mut d = dismissal(1);
        d.guards = vec!["g".into(); MAX_LIST + 1];
        assert!(check_dismissal(&d).is_err());
    }

    #[test]
    fn writes_refuse_bad_ids() {
        let t = TestDir::new("in-tree-badid");
        let mut d = dismissal(1);
        d.occurrence_id = "../escape".into();
        assert!(write_dismissal(t.path(), &d).is_err());
        assert!(!t.path().join(IN_TREE_DIR).exists());
        assert!(remove_dismissal(t.path(), "../x").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_links_are_never_followed() {
        let t = TestDir::new("in-tree-symlink");
        let outside = TestDir::new("in-tree-outside");
        write_dismissal(outside.path(), &dismissal(1)).unwrap();
        std::os::unix::fs::symlink(outside.path().join(IN_TREE_DIR), t.path().join(IN_TREE_DIR))
            .unwrap();
        let c = load_in_tree_config(t.path(), true);
        assert!(c.dismissals.is_empty());
        assert_eq!(
            states(&c),
            vec![(".hunterkai".into(), "ignored-invalid".into())]
        );
        assert!(write_dismissal(t.path(), &dismissal(2)).is_err());
        // Removal never follows the link either: the file outside stays.
        assert!(remove_dismissal(t.path(), &dismissal(1).occurrence_id).is_err());
        assert_eq!(
            load_in_tree_config(outside.path(), true).dismissals.len(),
            1
        );
    }

    #[test]
    fn hand_written_dismissals_without_the_engine_fields_still_load() {
        let t = TestDir::new("in-tree-hand-written");
        let dir = t.path().join(IN_TREE_DIR).join(DISMISSALS_DIR);
        fs::create_dir_all(&dir).unwrap();
        let id = "hk1-000000000000000000000009";
        fs::write(
            dir.join(format!("{id}.json")),
            format!(
                r#"{{"occurrence_id":"{id}","cone_signature":"cone1-a","disposition":"human_dismissed","reason":"r","author":"a","time":"2026-01-01T00:00:00Z"}}"#
            ),
        )
        .unwrap();
        let c = load_in_tree_config(t.path(), true);
        assert_eq!(c.dismissals.len(), 1);
        assert!(c.dismissals[0].engine_version.is_empty());
        let mut long = dismissal(1);
        long.confirmation = "x".repeat(65);
        assert!(write_dismissal(t.path(), &long).is_err());
    }

    #[test]
    fn a_dismissal_larger_than_the_reader_reads_is_never_written() {
        // Every field within its own bound, but 2 x 256 descriptions of 256 four-byte characters
        // come to far more than a dismissal file may hold: the reader would ignore the file.
        let t = TestDir::new("in-tree-large-dismissal");
        let mut d = dismissal(1);
        d.guards = vec!["\u{1f512}".repeat(MAX_SHORT); MAX_LIST];
        d.sanitizers = d.guards.clone();
        assert!(check_dismissal(&d).is_ok());
        let err = write_dismissal(t.path(), &d).unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
        assert!(
            !t.path()
                .join(IN_TREE_DIR)
                .join(DISMISSALS_DIR)
                .join(format!("{}.json", d.occurrence_id))
                .exists()
        );
        // A record that fits is written and read back.
        d.guards.truncate(8);
        d.sanitizers.truncate(8);
        write_dismissal(t.path(), &d).unwrap();
        assert_eq!(load_in_tree_config(t.path(), true).dismissals, vec![d]);
    }

    #[test]
    fn a_baseline_larger_than_the_reader_reads_is_never_written() {
        let t = TestDir::new("in-tree-large-baseline");
        let mut b = Baseline::default();
        let long = "r".repeat(MAX_SHORT);
        for n in 0..40_000u32 {
            b.findings.insert(
                format!("hk1-{n:024x}"),
                BaselineEntry {
                    rule_id: long.clone(),
                    cone_signature: format!("cone1-{n:024x}"),
                    added_at: "2026-11-11T10:00:00Z".into(),
                    added_by: long.clone(),
                    scope: FindingScope::Production,
                },
            );
        }
        assert!(check_baseline(&b).is_ok());
        let err = write_baseline(t.path(), &b).unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
        assert!(!t.path().join(IN_TREE_DIR).join(BASELINE_FILE).exists());
    }

    #[test]
    fn removal_refuses_a_file_where_the_directory_should_be() {
        let t = TestDir::new("in-tree-remove-file");
        fs::write(t.path().join(IN_TREE_DIR), b"not a directory").unwrap();
        assert!(remove_dismissal(t.path(), &dismissal(1).occurrence_id).is_err());
        let fresh = TestDir::new("in-tree-remove-missing");
        remove_dismissal(fresh.path(), &dismissal(1).occurrence_id).unwrap();
    }
}
