//! The disposition log: an append-only, hash-chained record of every disposition (a person's
//! dismissal, a baseline entry, an engine refutation, a label), behind the ledger lock.
//!
//! Each line of `dispositions.jsonl` is one [`DispositionEntry`]: occurrence id, disposition,
//! source, who, when, reason, the previous entry's hash and the entry's own hash. The sidecar
//! `dispositions.jsonl.mac` records how many bytes and entries are committed and the head hash,
//! under the per-user MAC key.
//!
//! [`DispositionLog::verify`] detects any edit (an entry's hash no longer matches), deletion or
//! reordering (sequence numbers and previous-hash links break), truncation (fewer bytes or entries
//! than committed) and any change made without the key (the MAC fails).
//!
//! Appending writes the new log atomically, then the new sidecar. If a writer dies between the
//! two, the log ends with one uncommitted line; readers ignore it (and report it), and the next
//! append replaces it. More than one uncommitted line cannot come from a crash and is reported
//! as tampering.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hunterkai_core::Disposition;
use serde::{Deserialize, Serialize};

use crate::error::LedgerError;
use crate::filesystem;
use crate::lock::LockGuard;
use crate::mac::{self, MacKey, Sidecar};

/// File name of the log inside `ledger/`.
pub const LOG_FILE: &str = "dispositions.jsonl";

/// The `prev` of the first entry.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const LOG_LIMIT: u64 = 256 * 1024 * 1024;
/// How long a reader waits for a writer to finish.
const READ_LOCK_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_WHO: usize = 256;
const MAX_WHEN: usize = 64;
const MAX_REASON: usize = 4_096;
const MAX_CONE: usize = 128;

/// Where a disposition came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DispositionSource {
    /// A dismissal (`hunterkai dismiss`, or an in-tree dismissal file).
    Dismissal,
    /// An inline ignore comment.
    Inline,
    /// The baseline.
    Baseline,
    /// The engine, with a certificate.
    Engine,
    /// A label recorded for measurement.
    Label,
}

impl DispositionSource {
    fn id(self) -> &'static str {
        match self {
            DispositionSource::Dismissal => "dismissal",
            DispositionSource::Inline => "inline",
            DispositionSource::Baseline => "baseline",
            DispositionSource::Engine => "engine",
            DispositionSource::Label => "label",
        }
    }
}

fn disposition_id(d: Disposition) -> &'static str {
    match d {
        Disposition::Open => "open",
        Disposition::RefutedWithEngineCertificate => "refuted_with_engine_certificate",
        Disposition::HumanDismissed => "human_dismissed",
        Disposition::Baselined => "baselined",
    }
}

/// True for `hk1-` followed by 24 lowercase hex digits.
pub fn is_occurrence_id(s: &str) -> bool {
    s.len() == 28
        && s.starts_with("hk1-")
        && s[4..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A disposition to append.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispositionInput {
    pub occurrence_id: String,
    pub disposition: Disposition,
    pub source: DispositionSource,
    /// Whether the source was trusted (an in-tree file of a trusted repository, or the user).
    pub trusted: bool,
    pub who: String,
    /// RFC 3339 UTC time.
    pub when: String,
    pub reason: String,
    /// The cone signature the disposition applies to; it lapses when the cone changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cone_signature: Option<String>,
}

/// One committed entry of the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispositionEntry {
    /// Position in the log, from 0.
    pub seq: u64,
    pub occurrence_id: String,
    pub disposition: Disposition,
    pub source: DispositionSource,
    pub trusted: bool,
    pub who: String,
    pub when: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cone_signature: Option<String>,
    /// Hash of the previous entry ([`GENESIS`] for the first).
    pub prev: String,
    /// BLAKE3 of every field above, length-prefixed.
    pub hash: String,
}

impl DispositionEntry {
    fn compute_hash(&self) -> String {
        let seq = self.seq.to_string();
        let trusted = if self.trusted { "true" } else { "false" };
        let cone = self.cone_signature.as_deref();
        let mut h = blake3::Hasher::new();
        for part in [
            "hunterkai-disposition-v1",
            seq.as_str(),
            &self.occurrence_id,
            disposition_id(self.disposition),
            self.source.id(),
            trusted,
            &self.who,
            &self.when,
            &self.reason,
            if cone.is_some() { "cone" } else { "no-cone" },
            cone.unwrap_or(""),
            &self.prev,
        ] {
            h.update(&(part.len() as u64).to_le_bytes());
            h.update(part.as_bytes());
        }
        h.finalize().to_hex().to_string()
    }
}

/// The verified state of the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogStatus {
    /// Committed entries.
    pub entries: u64,
    /// Hash of the last committed entry ([`GENESIS`] when empty).
    pub head: String,
    /// Bytes after the committed part: one line left by an interrupted append, not trusted.
    pub uncommitted_bytes: u64,
}

struct Loaded {
    entries: Vec<DispositionEntry>,
    committed: Vec<u8>,
    status: LogStatus,
}

fn check_len(what: &str, s: &str, max: usize) -> Result<(), LedgerError> {
    if s.chars().count() > max {
        return Err(LedgerError::Invalid(format!(
            "{what} is longer than {max} characters"
        )));
    }
    Ok(())
}

/// The disposition log of one repository.
#[derive(Clone, Debug)]
pub struct DispositionLog {
    path: PathBuf,
    lock_path: PathBuf,
    scope: String,
    key: MacKey,
}

impl DispositionLog {
    pub(crate) fn new(path: PathBuf, lock_path: PathBuf, scope: String, key: MacKey) -> Self {
        DispositionLog {
            path,
            lock_path,
            scope,
            key,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn tampered(&self, detail: impl Into<String>) -> LedgerError {
        LedgerError::Tampered {
            path: self.path.clone(),
            detail: detail.into(),
        }
    }

    /// Parse and check the chain of the committed bytes.
    fn parse_chain(&self, committed: &[u8]) -> Result<Vec<DispositionEntry>, LedgerError> {
        if !committed.is_empty() && !committed.ends_with(b"\n") {
            return Err(self.tampered("the committed part does not end at a line break"));
        }
        let mut entries: Vec<DispositionEntry> = Vec::new();
        let mut prev = GENESIS.to_string();
        for (i, line) in committed
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .enumerate()
        {
            let i = i as u64;
            let e: DispositionEntry = serde_json::from_slice(line)
                .map_err(|_| self.tampered(format!("entry {i} is not a valid record")))?;
            if e.seq != i {
                return Err(self.tampered(format!(
                    "entry {i} carries sequence number {}: an entry was removed, inserted or moved",
                    e.seq
                )));
            }
            if e.prev != prev {
                return Err(self.tampered(format!(
                    "entry {i} does not link to the entry before it: entries were removed or reordered"
                )));
            }
            if e.hash != e.compute_hash() {
                return Err(self.tampered(format!("entry {i} was edited")));
            }
            prev = e.hash.clone();
            entries.push(e);
        }
        Ok(entries)
    }

    fn load(&self) -> Result<Loaded, LedgerError> {
        let sidecar = mac::read_sidecar(&self.path)
            .map_err(|_| self.tampered("its MAC record is not readable"))?;
        let content = filesystem::read_bounded(&self.path, LOG_LIMIT)?;
        let (content, sidecar) = match (content, sidecar) {
            (None, None) => (Vec::new(), None),
            (None, Some(s)) if s.length == 0 => (Vec::new(), Some(s)),
            (None, Some(s)) => {
                return Err(self.tampered(format!(
                    "the log is missing but its MAC record covers {} bytes",
                    s.length
                )));
            }
            // A log is created with a MAC record before its first entry, so a log with content
            // and no record lost it after the fact.
            (Some(c), None) if !c.is_empty() => {
                return Err(self.tampered("its MAC record is missing"));
            }
            (Some(c), s) => (c, s),
        };
        let committed_len = match &sidecar {
            Some(s) => usize::try_from(s.length).unwrap_or(usize::MAX),
            None => 0,
        };
        if content.len() < committed_len {
            return Err(self.tampered(
                "the log is shorter than its MAC record: committed entries were removed",
            ));
        }
        let (committed, tail) = content.split_at(committed_len);
        let entries = self.parse_chain(committed)?;
        let head = entries
            .last()
            .map_or_else(|| GENESIS.to_string(), |e| e.hash.clone());
        if let Some(s) = &sidecar {
            if !s.verifies(&self.key, &self.scope, committed) {
                return Err(self
                    .tampered("the log does not match its MAC: it was changed outside HunterKai"));
            }
            if s.entries != Some(entries.len() as u64) || s.head.as_deref() != Some(head.as_str()) {
                return Err(self.tampered("the entry count or head hash does not match"));
            }
        }
        let tail_lines = tail
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .count();
        if tail_lines > 1 {
            return Err(self.tampered(format!(
                "{tail_lines} uncommitted lines follow the committed entries"
            )));
        }
        Ok(Loaded {
            status: LogStatus {
                entries: entries.len() as u64,
                head,
                uncommitted_bytes: tail.len() as u64,
            },
            committed: committed.to_vec(),
            entries,
        })
    }

    /// Load under the ledger lock, so the MAC record and the log are read as one state.
    fn load_locked(&self) -> Result<Loaded, LedgerError> {
        let _lock = LockGuard::acquire(&self.lock_path, "ledger", READ_LOCK_TIMEOUT)?;
        self.load()
    }

    /// Verify the whole log: chain, MAC, counts. Errors with [`LedgerError::Tampered`] on any
    /// edit, deletion, reordering or truncation. Takes the ledger lock while reading.
    pub fn verify(&self) -> Result<LogStatus, LedgerError> {
        self.load_locked().map(|l| l.status)
    }

    /// Every committed entry, verified. Takes the ledger lock while reading.
    pub fn entries(&self) -> Result<Vec<DispositionEntry>, LedgerError> {
        self.load_locked().map(|l| l.entries)
    }

    /// The latest committed entry for each occurrence id, verified.
    pub fn latest(&self) -> Result<BTreeMap<String, DispositionEntry>, LedgerError> {
        let mut out = BTreeMap::new();
        for e in self.entries()? {
            out.insert(e.occurrence_id.clone(), e);
        }
        Ok(out)
    }

    /// Append one disposition under the ledger lock (waiting up to `lock_timeout`). Refuses to
    /// append to a log that fails verification.
    pub fn append(
        &self,
        input: DispositionInput,
        lock_timeout: Duration,
    ) -> Result<DispositionEntry, LedgerError> {
        if !is_occurrence_id(&input.occurrence_id) {
            return Err(LedgerError::InvalidOccurrenceId(
                input.occurrence_id.chars().take(64).collect(),
            ));
        }
        check_len("who", &input.who, MAX_WHO)?;
        check_len("when", &input.when, MAX_WHEN)?;
        check_len("reason", &input.reason, MAX_REASON)?;
        if let Some(c) = &input.cone_signature {
            check_len("cone signature", c, MAX_CONE)?;
        }
        let _lock = LockGuard::acquire(&self.lock_path, "ledger", lock_timeout)?;
        if let Some(dir) = self.path.parent() {
            filesystem::create_private_dir_all(dir)?;
        }
        if !self.path.exists() && !mac::sidecar_path(&self.path).exists() {
            // A new log: commit the empty state first (see `load`).
            self.write_sidecar(&[], 0, GENESIS)?;
        }
        let loaded = self.load()?;
        let mut entry = DispositionEntry {
            seq: loaded.status.entries,
            occurrence_id: input.occurrence_id,
            disposition: input.disposition,
            source: input.source,
            trusted: input.trusted,
            who: input.who,
            when: input.when,
            reason: input.reason,
            cone_signature: input.cone_signature,
            prev: loaded.status.head,
            hash: String::new(),
        };
        entry.hash = entry.compute_hash();
        let mut content = loaded.committed;
        serde_json::to_writer(&mut content, &entry).map_err(|source| LedgerError::Parse {
            path: self.path.clone(),
            source,
        })?;
        content.push(b'\n');
        // The log first, then its MAC record: a crash in between leaves one uncommitted line.
        filesystem::write_atomic(&self.path, &content, true)?;
        self.write_sidecar(&content, entry.seq + 1, &entry.hash)?;
        Ok(entry)
    }

    fn write_sidecar(&self, content: &[u8], entries: u64, head: &str) -> Result<(), LedgerError> {
        let sidecar = Sidecar::new(
            &self.key,
            &self.scope,
            content,
            Some((entries, head.to_string())),
        );
        let path = mac::sidecar_path(&self.path);
        let json = serde_json::to_vec(&sidecar).map_err(|source| LedgerError::Parse {
            path: path.clone(),
            source,
        })?;
        filesystem::write_atomic(&path, &json, true)
    }

    /// Move a log that failed verification aside (to `<log>.rejected-<time>`, with its MAC
    /// record), so a new log can start. Returns the new path of the old log. The old log is kept
    /// for inspection, never read again.
    pub fn set_aside(&self, lock_timeout: Duration) -> Result<Option<PathBuf>, LedgerError> {
        let _lock = LockGuard::acquire(&self.lock_path, "ledger", lock_timeout)?;
        if !self.path.exists() && !mac::sidecar_path(&self.path).exists() {
            return Ok(None);
        }
        let mut target = self.path.as_os_str().to_os_string();
        target.push(format!(
            ".rejected-{}-{}",
            crate::time::compact(crate::time::unix_now()),
            filesystem::random_hex(4)?
        ));
        let target = PathBuf::from(target);
        if self.path.exists() {
            std::fs::rename(&self.path, &target).map_err(crate::error::io("move", &self.path))?;
        }
        let side = mac::sidecar_path(&self.path);
        if side.exists() {
            std::fs::rename(&side, mac::sidecar_path(&target))
                .map_err(crate::error::io("move", &side))?;
        }
        Ok(Some(target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::KEY_LEN;
    use crate::testdir::TestDir;

    const WAIT: Duration = Duration::from_secs(30);

    fn log(t: &TestDir) -> DispositionLog {
        DispositionLog::new(
            t.path().join("ledger").join(LOG_FILE),
            t.path().join("ledger.lock"),
            format!("repo/ledger/{LOG_FILE}"),
            MacKey::from_bytes([9; KEY_LEN]),
        )
    }

    fn new(n: u64) -> DispositionInput {
        DispositionInput {
            occurrence_id: format!("hk1-{n:024x}"),
            disposition: Disposition::HumanDismissed,
            source: DispositionSource::Dismissal,
            trusted: true,
            who: "reviewer".into(),
            when: "2026-11-11T10:00:00Z".into(),
            reason: format!("reason {n}"),
            cone_signature: Some(format!("cone1-{n:024x}")),
        }
    }

    fn lines(l: &DispositionLog) -> Vec<String> {
        std::fs::read_to_string(l.path())
            .unwrap()
            .lines()
            .map(String::from)
            .collect()
    }

    /// Rewrite the log with `lines` and a valid MAC record, as a writer holding the key would:
    /// only the chain can catch what such a writer changes.
    fn rewrite_with_key(l: &DispositionLog, lines: &[String]) {
        let mut content = lines.join("\n").into_bytes();
        content.push(b'\n');
        std::fs::write(l.path(), &content).unwrap();
        let old = mac::read_sidecar(l.path()).unwrap().unwrap();
        let s = Sidecar::new(
            &l.key,
            &l.scope,
            &content,
            Some((old.entries.unwrap(), old.head.unwrap())),
        );
        std::fs::write(mac::sidecar_path(l.path()), serde_json::to_vec(&s).unwrap()).unwrap();
    }

    fn assert_tampered(l: &DispositionLog, needle: &str) {
        match l.verify() {
            Err(LedgerError::Tampered { detail, .. }) => {
                assert!(detail.contains(needle), "{detail}");
            }
            other => panic!("expected tampering ({needle}), got {other:?}"),
        }
    }

    #[test]
    fn appends_chain_and_verify() {
        let t = TestDir::new("disp-chain");
        let l = log(&t);
        assert_eq!(l.verify().unwrap().entries, 0);
        assert_eq!(l.verify().unwrap().head, GENESIS);
        let a = l.append(new(1), WAIT).unwrap();
        let b = l.append(new(2), WAIT).unwrap();
        assert_eq!((a.seq, b.seq), (0, 1));
        assert_eq!(a.prev, GENESIS);
        assert_eq!(b.prev, a.hash);
        let status = l.verify().unwrap();
        assert_eq!(status.entries, 2);
        assert_eq!(status.head, b.hash);
        assert_eq!(status.uncommitted_bytes, 0);
        assert_eq!(l.entries().unwrap(), vec![a, b.clone()]);
        let mut again = new(1);
        again.disposition = Disposition::Open;
        l.append(again, WAIT).unwrap();
        let latest = l.latest().unwrap();
        assert_eq!(latest.len(), 2);
        assert_eq!(
            latest["hk1-000000000000000000000001"].disposition,
            Disposition::Open
        );
        assert_eq!(latest["hk1-000000000000000000000002"], b);
    }

    #[test]
    fn invalid_appends_are_refused() {
        let t = TestDir::new("disp-invalid");
        let l = log(&t);
        let mut bad = new(1);
        bad.occurrence_id = "../../etc/passwd".into();
        assert!(matches!(
            l.append(bad, WAIT),
            Err(LedgerError::InvalidOccurrenceId(_))
        ));
        let mut long = new(1);
        long.reason = "x".repeat(MAX_REASON + 1);
        assert!(matches!(l.append(long, WAIT), Err(LedgerError::Invalid(_))));
        assert!(!l.path().exists());
    }

    #[test]
    fn edits_without_the_key_fail_the_mac() {
        let t = TestDir::new("disp-edit-nokey");
        let l = log(&t);
        for n in 0..3 {
            l.append(new(n), WAIT).unwrap();
        }
        let text = std::fs::read_to_string(l.path()).unwrap();
        // Change a reason: the entry's hash no longer matches (and the MAC fails too).
        std::fs::write(l.path(), text.replace("reason 1", "reason X")).unwrap();
        assert_tampered(&l, "entry 1 was edited");
        assert!(
            l.append(new(9), WAIT).is_err(),
            "no append to a tampered log"
        );
    }

    #[test]
    fn the_chain_catches_edits_deletions_and_reordering() {
        let t = TestDir::new("disp-chain-key");
        let l = log(&t);
        for n in 0..4 {
            l.append(new(n), WAIT).unwrap();
        }
        let original = lines(&l);
        let sidecar = std::fs::read(mac::sidecar_path(l.path())).unwrap();
        let restore = || {
            let mut c = original.join("\n").into_bytes();
            c.push(b'\n');
            std::fs::write(l.path(), c).unwrap();
            std::fs::write(mac::sidecar_path(l.path()), &sidecar).unwrap();
            l.verify().unwrap();
        };

        // Edit one field.
        let mut edited = original.clone();
        edited[2] = edited[2].replace("\"trusted\":true", "\"trusted\":false");
        rewrite_with_key(&l, &edited);
        assert_tampered(&l, "entry 2 was edited");
        restore();

        // Delete a middle entry.
        let mut deleted = original.clone();
        deleted.remove(1);
        rewrite_with_key(&l, &deleted);
        assert_tampered(&l, "entry 1 carries sequence number 2");
        restore();

        // Swap two entries.
        let mut swapped = original.clone();
        swapped.swap(1, 2);
        rewrite_with_key(&l, &swapped);
        assert_tampered(&l, "entry 1 carries sequence number 2");
        restore();

        // Renumber after deleting, to defeat the sequence check: the links still break.
        let mut renumbered = original.clone();
        renumbered.remove(1);
        renumbered[1] = renumbered[1].replace("\"seq\":2", "\"seq\":1");
        rewrite_with_key(&l, &renumbered);
        assert_tampered(&l, "entry 1 does not link");
        restore();

        // Delete the last entry: the MAC record still covers it.
        let mut truncated = original.clone();
        truncated.pop();
        let mut c = truncated.join("\n").into_bytes();
        c.push(b'\n');
        std::fs::write(l.path(), c).unwrap();
        assert_tampered(&l, "shorter than its MAC record");
        restore();

        // Delete the whole log but keep its MAC record.
        std::fs::remove_file(l.path()).unwrap();
        assert_tampered(&l, "the log is missing");
        restore();
    }

    #[test]
    fn an_interrupted_append_leaves_one_ignored_line() {
        let t = TestDir::new("disp-crash");
        let l = log(&t);
        l.append(new(1), WAIT).unwrap();
        let committed = std::fs::read(l.path()).unwrap();
        // A writer died after writing the log and before its MAC record.
        let mut crashed = committed.clone();
        crashed.extend_from_slice(b"{\"seq\":1,\"partial");
        std::fs::write(l.path(), &crashed).unwrap();
        let status = l.verify().unwrap();
        assert_eq!(status.entries, 1);
        assert!(status.uncommitted_bytes > 0);
        // The next append replaces the uncommitted line.
        let e = l.append(new(2), WAIT).unwrap();
        assert_eq!(e.seq, 1);
        assert_eq!(l.verify().unwrap().uncommitted_bytes, 0);
        // Two uncommitted lines cannot come from a crash.
        let mut forged = std::fs::read(l.path()).unwrap();
        forged.extend_from_slice(b"{}\n{}\n");
        std::fs::write(l.path(), &forged).unwrap();
        assert_tampered(&l, "2 uncommitted lines");
    }

    #[test]
    fn a_removed_mac_record_is_not_an_empty_log() {
        for n in [1, 3] {
            let t = TestDir::new("disp-nosidecar");
            let l = log(&t);
            for i in 0..n {
                l.append(new(i), WAIT).unwrap();
            }
            std::fs::remove_file(mac::sidecar_path(l.path())).unwrap();
            assert_tampered(&l, "MAC record is missing");
        }
    }

    #[test]
    fn a_crash_during_the_first_append_is_recoverable() {
        let t = TestDir::new("disp-first-crash");
        let l = log(&t);
        // Only the genesis record was committed when the writer died.
        std::fs::create_dir_all(l.path().parent().unwrap()).unwrap();
        l.write_sidecar(&[], 0, GENESIS).unwrap();
        std::fs::write(l.path(), b"{\"seq\":0}\n").unwrap();
        let status = l.verify().unwrap();
        assert_eq!((status.entries, status.uncommitted_bytes), (0, 10));
        assert_eq!(l.append(new(1), WAIT).unwrap().seq, 0);
        assert_eq!(l.verify().unwrap().entries, 1);
    }

    #[test]
    fn a_rejected_log_is_set_aside() {
        let t = TestDir::new("disp-aside");
        let l = log(&t);
        l.append(new(1), WAIT).unwrap();
        std::fs::write(l.path(), b"garbage\n").unwrap();
        assert!(l.verify().is_err());
        let moved = l.set_aside(WAIT).unwrap().unwrap();
        assert!(moved.exists());
        assert_eq!(l.verify().unwrap().entries, 0);
        l.append(new(2), WAIT).unwrap();
        assert_eq!(l.verify().unwrap().entries, 1);
    }

    #[test]
    fn concurrent_writers_serialise_on_the_lock() {
        let t = TestDir::new("disp-concurrent");
        let l = log(&t);
        std::thread::scope(|s| {
            for w in 0..2u64 {
                let l = l.clone();
                s.spawn(move || {
                    for i in 0..25 {
                        l.append(new(w * 1000 + i), WAIT).unwrap();
                    }
                });
            }
            // A reader verifying meanwhile never sees a half-written state.
            let reader = l.clone();
            s.spawn(move || {
                for _ in 0..40 {
                    let status = reader.verify().unwrap();
                    assert_eq!(status.uncommitted_bytes, 0);
                }
            });
        });
        let status = l.verify().unwrap();
        assert_eq!(status.entries, 50);
        let entries = l.entries().unwrap();
        for (i, e) in entries.iter().enumerate() {
            assert_eq!(e.seq, i as u64);
        }
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.occurrence_id.as_str() < "hk1-0000000000000000000003e8")
                .count(),
            25
        );
    }

    #[test]
    fn occurrence_ids() {
        assert!(is_occurrence_id("hk1-0123456789abcdef01234567"));
        assert!(!is_occurrence_id("hk1-0123456789ABCDEF01234567"));
        assert!(!is_occurrence_id("hk1-0123"));
        assert!(!is_occurrence_id("hk2-0123456789abcdef01234567"));
        assert!(!is_occurrence_id("hk1-0123456789abcdef0123456/"));
    }
}
