//! Changed-file sets: which files of a scanned tree changed relative to a base, and which of
//! their lines. A diff scan analyses the whole tree (flows cross files), then reports the
//! findings whose evidence touches a change ([`ChangeSet::touches`]).
//!
//! A change set comes from one of two sources.
//!
//! * [`from_git`]: the base is a Git revision (`origin/main`). The change set is taken against
//!   the merge base of that revision and `HEAD`, so commits on the base branch that the change
//!   does not have are not counted as its changes. The tree on disk, committed or not, tracked or
//!   not, is compared with the merge base's tree file by file, by HunterKai: a file is unchanged
//!   when its bytes have the blob id of the base's file at the same path (also with CRLF line
//!   ends read as LF, as a checkout that converts line ends writes them). Otherwise the base's
//!   blob is read from the object store and the two texts are compared line by line
//!   ([`lines`]). A file the base does not have at that path (added, moved, renamed or not
//!   tracked) counts as changed in whole. How Git is run, and why it never runs anything the
//!   repository names, is in [`git`].
//! * [`from_list`]: a list of changed paths, as CI systems provide one. Each listed file counts
//!   as changed in whole: a list carries no line ranges.
//!
//! Only files a later stage analyses ([`Universe::pending`]) are compared. When the change set
//! cannot be read (no Git, a directory outside any working tree,
//! a base revision that is not in the local history, no common history, a list that cannot be
//! read or names no file of the scan, a bound reached), the result is [`ChangesUnavailable`]
//! with a reason. A diff scan then says so, and never claims that nothing changed.
//!
//! # Changed files the scan left out
//!
//! A change can also add or edit source files that no later stage analyses: a minified bundle, a
//! file in a vendored directory, a file one of the repository's own ignore rules matches, a
//! symbolic link with the name of a source file (links are never followed).
//! [`ChangeSet::skipped`] names them, with the reason. They are the source files a changed-file
//! list names, or, for a Git base, the ones whose entry in the commit `HEAD` names is not the merge
//! base's: a file that was left out and is not committed is no change. The name says which files
//! are source code; for a file without an extension, the `#!` line it starts with on disk does.
//! One of them can hold a finding all the same: the text of a minified script is searched for keys
//! of known formats, and it counts as changed in whole.
//!
//! A change can also take files out of the scan that it does not touch: with `pyvenv.cfg` and an
//! activation script it makes any directory a virtual environment, which the scan leaves out as
//! installed code. When the base does not hold these files, every source file of such a directory
//! is named. A changed-file list has no base, so there a listed file of this kind stands for the
//! directory.
//!
//! # Trust
//!
//! The selection is only as reliable as the repository's history: whoever controls a `.git`
//! directory can make a change look old. Use diff scans in CI on checkouts that CI made itself,
//! and run a full scan (`hunterkai audit`) on code whose repository you did not create.
//!
//! A repository can also name files outside itself for Git to read. Unless the user trusts it
//! ([`GitOptions::trusted`]), HunterKai checks its `.git` directory first and starts Git only when
//! nothing in it leads elsewhere ([`repository`]).
//!
//! # Bounds
//!
//! A changed-file list is read up to [`MAX_LIST_BYTES`] and [`MAX_LIST_ENTRIES`] entries (more
//! makes the base unavailable). Git's tree listing is read up to [`MAX_TREE_LISTING_BYTES`], and
//! every Git command shares one time limit ([`GitOptions::time_limit`]). Base blobs larger than
//! [`GitOptions::max_blob_bytes`], or beyond [`GitOptions::max_compare_bytes`] in all, are not
//! compared: those files count as changed in whole. A line comparison that reaches its own bound
//! counts the region between the common first and last lines as changed
//! ([`ChangeStats::bounded_files`]). Every bound over-reports; none hides a change.

mod lines;

pub use lines::end_python_lines;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use hunterkai_core::FileKind;
use hunterkai_core::ledger::{FileStatus, SkipRule};
use rayon::prelude::*;
use serde::Serialize;
use sha1::{Digest, Sha1};

use crate::{Universe, UniverseFile};
use crate::{git, names, reader, repository, sniff};

/// Largest changed-file list read.
pub const MAX_LIST_BYTES: u64 = 16 * 1024 * 1024;

/// Most entries of a changed-file list.
pub const MAX_LIST_ENTRIES: u64 = 1_000_000;

/// Most entries of [`ChangeSet::unmatched`].
pub const MAX_NAMED_ENTRIES: usize = 5;

/// Longest entry kept in [`ChangeSet::unmatched`]; more is cut off.
const MAX_NAMED_ENTRY_CHARS: usize = 512;

/// Largest tree listing read from Git.
pub const MAX_TREE_LISTING_BYTES: usize = 512 * 1024 * 1024;

/// Longest base revision accepted.
pub const MAX_REVISION_CHARS: usize = 256;

/// Default for [`GitOptions::time_limit`].
pub const DEFAULT_GIT_TIME_LIMIT: Duration = Duration::from_secs(180);

/// Default for [`GitOptions::max_blob_bytes`].
pub const DEFAULT_MAX_BLOB_BYTES: u64 = 16 * 1024 * 1024;

/// Default for [`GitOptions::max_compare_bytes`].
pub const DEFAULT_MAX_COMPARE_BYTES: u64 = 512 * 1024 * 1024;

/// Cap on the short answers of Git (`rev-parse`, `merge-base`).
const SHORT_ANSWER: usize = 64 * 1024;

/// A range of lines, 1-based and inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct LineRange {
    pub start: u32,
    pub end: u32,
}

/// Why every line of a changed file counts as changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WholeFile {
    /// The base has no file at this path: the file was added, moved or renamed here, or is not
    /// tracked.
    Added,
    /// A changed-file list names the file; lists carry no line ranges.
    Listed,
    /// The base's file is larger than [`GitOptions::max_blob_bytes`]; its lines were not compared.
    BaseTooLarge,
    /// The comparison budget ([`GitOptions::max_compare_bytes`]) was spent before this file.
    CompareBudget,
    /// The base's blob could not be read from the object store (a partial clone, say), or Git
    /// stopped before it was read.
    BaseUnreadable,
    /// The file could not be read again from disk, or changed since the universe was built.
    Unreadable,
    /// The file's name is not valid Unicode, so it cannot be matched with the base reliably.
    UnmatchedName,
}

/// How a file of the tree changed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileChange {
    /// Every line counts as changed.
    Whole(WholeFile),
    /// These lines of the file on disk were added or modified (sorted, disjoint); where lines
    /// were only deleted, the lines on either side of the deletion.
    Lines(Vec<LineRange>),
}

/// Where a change set came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "source", rename_all = "kebab-case")]
pub enum ChangeOrigin {
    /// A Git base revision.
    Git {
        /// The revision as given (`origin/main`). User text: escape before display.
        base: String,
        /// The commit it names.
        base_commit: String,
        /// The commit `HEAD` names.
        head_commit: String,
        /// Their merge base: the commit the tree on disk was compared with.
        merge_base: String,
    },
    /// A list of changed paths.
    ChangedFiles,
}

/// Counts of a change set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ChangeStats {
    /// Files of the scan (files a later stage analyses) that changed.
    pub changed_files: u64,
    /// Of those, the files that count as changed in whole.
    pub whole_files: u64,
    /// Lines named by the line ranges of the other changed files.
    pub changed_lines: u64,
    /// Files whose line comparison reached a bound, so the region between their common first and
    /// last lines counts as changed.
    pub bounded_files: u64,
    /// Entries of a changed-file list.
    pub listed_entries: u64,
    /// Entries that name no file or skipped directory of the scan (a deleted file, say).
    pub unmatched_entries: u64,
    /// Entries that are not relative paths inside the scanned directory, or not text.
    pub invalid_entries: u64,
}

/// A changed source file that no later stage analyses, or a directory of them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SkippedChange {
    /// The file, or the directory the universe left out as a whole.
    pub path: String,
    /// Why it was left out: its status in the universe.
    pub status: FileStatus,
    /// How many changed source files the directory holds; `None` for a file.
    pub files: Option<u64>,
}

/// Which files of a scanned tree changed, and which of their lines.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChangeSet {
    pub origin: ChangeOrigin,
    /// The changed files by repository-relative path (as the universe names them). A file of the
    /// scan that is not here is unchanged.
    pub files: BTreeMap<String, FileChange>,
    /// Where lines of a changed file were only deleted: how many of its lines stand before each
    /// place, sorted ([`Self::deleted_between`]).
    pub deletions: BTreeMap<String, Vec<u32>>,
    /// The changed source files the scan left out, sorted by path.
    pub skipped: Vec<SkippedChange>,
    /// The first entries of a changed-file list that name no file of the scan, in the order of
    /// the list: those [`ChangeStats`] counts as unmatched or invalid. At most
    /// [`MAX_NAMED_ENTRIES`]. Text of the list: escape before display.
    pub unmatched: Vec<String>,
    pub stats: ChangeStats,
}

impl ChangeSet {
    /// A change set of `files`, with its counts.
    fn new(
        origin: ChangeOrigin,
        files: BTreeMap<String, FileChange>,
        skipped: Vec<SkippedChange>,
        mut stats: ChangeStats,
    ) -> Self {
        stats.changed_files = files.len() as u64;
        stats.whole_files = files
            .values()
            .filter(|c| matches!(c, FileChange::Whole(_)))
            .count() as u64;
        stats.changed_lines = files
            .values()
            .map(|c| match c {
                FileChange::Whole(_) => 0,
                FileChange::Lines(ranges) => ranges
                    .iter()
                    .map(|r| u64::from(r.end.saturating_sub(r.start)) + 1)
                    .sum(),
            })
            .sum();
        ChangeSet {
            origin,
            files,
            deletions: BTreeMap::new(),
            skipped,
            unmatched: Vec::new(),
            stats,
        }
    }

    /// True when lines were only deleted somewhere between lines `first` and `last` of `path`.
    pub fn deleted_between(&self, path: &str, first: u32, last: u32) -> bool {
        self.deletions.get(path).is_some_and(|places| {
            let next = places.partition_point(|&before| before < first);
            places.get(next).is_some_and(|&before| before < last)
        })
    }

    /// True when lines `start_line..=end_line` of `path` touch a change: the file changed in
    /// whole, or one of its changed ranges meets those lines. A position with no line
    /// (`start_line` 0) in a changed file counts as touching it.
    pub fn touches(&self, path: &str, start_line: u32, end_line: u32) -> bool {
        match self.files.get(path) {
            None => false,
            Some(FileChange::Whole(_)) => true,
            Some(FileChange::Lines(ranges)) => {
                if start_line == 0 {
                    return true;
                }
                let end = end_line.max(start_line);
                let i = ranges.partition_point(|r| r.end < start_line);
                ranges.get(i).is_some_and(|r| r.start <= end)
            }
        }
    }
}

/// Collects the changed source files the scan left out.
struct SkippedChanges<'u> {
    universe: &'u Universe,
    /// The directories left out as a whole, none inside another. The paths have NUL bytes for
    /// their separators, so that nothing sorts between a directory and what lies in it.
    dirs: BTreeMap<String, FileStatus>,
    by_path: BTreeMap<String, SkippedChange>,
}

impl<'u> SkippedChanges<'u> {
    fn new(universe: &'u Universe) -> Self {
        let mut out = SkippedChanges {
            universe,
            dirs: BTreeMap::new(),
            by_path: BTreeMap::new(),
        };
        let skipped = universe
            .skipped_dirs
            .iter()
            .map(|d| (&d.path, FileStatus::Skipped { rule: d.rule }));
        // A directory that could not be listed has a row of its own, also inside a skipped one.
        let unlisted = universe
            .files
            .iter()
            .filter(|f| f.flags.directory)
            .filter_map(|f| Some((&f.path, f.status.clone()?)));
        for (path, status) in skipped.chain(unlisted) {
            if out.directory_above(path).is_none() {
                out.dirs.insert(path.replace('/', "\0"), status);
            }
        }
        out
    }

    /// The directory above `path` that was left out as a whole, and why.
    fn directory_above<'p>(&self, path: &'p str) -> Option<(&'p str, &FileStatus)> {
        let key = path.replace('/', "\0");
        let (dir, status) = self.dirs.range::<String, _>(..&key).next_back()?;
        key.strip_prefix(dir.as_str())?
            .starts_with('\0')
            .then(|| (&path[..dir.len()], status))
    }

    /// True when the file at `path` has no extension and a `#!` line that names a language
    /// HunterKai analyses. The scan leaves out most such files without a look at them.
    fn is_script(&self, path: &str) -> bool {
        !names::has_extension(path)
            && reader::read_prefix_below(&self.universe.root, path, sniff::SHEBANG_PEEK_BYTES)
                .is_ok_and(|head| sniff::shebang_lang(&head).is_some())
    }

    /// Add the changed file `path` when it is source code that the scan left out. Returns whether
    /// the universe knows the file, or a directory above it that was left out as a whole.
    fn add(&mut self, path: &str) -> bool {
        let (name, status, files) = if let Some(file) = self.universe.get(path) {
            match &file.status {
                Some(status) if file.kind.is_code() || self.is_script(path) => {
                    (path, status.clone(), None)
                }
                _ => return true,
            }
        } else if let Some((dir, status)) = self.directory_above(path) {
            if !FileKind::from_path(path).is_code() && !self.is_script(path) {
                return true;
            }
            (dir, status.clone(), Some(0))
        } else {
            return false;
        };
        self.count(name, status, files);
        true
    }

    /// Count one more file of `name`, a file or a directory the scan left out.
    fn count(&mut self, name: &str, status: FileStatus, files: Option<u64>) {
        let change = self
            .by_path
            .entry(name.to_string())
            .or_insert_with(|| SkippedChange {
                path: name.to_string(),
                status,
                files,
            });
        change.files = change.files.map(|n| n.saturating_add(1));
    }

    /// Add the directory above the listed file `path` when that file helps to make it a virtual
    /// environment. Returns whether it does.
    fn add_environment(&mut self, path: &str) -> bool {
        let Some((dir, status)) = self.directory_above(path) else {
            return false;
        };
        let inside = path.get(dir.len() + 1..).unwrap_or_default();
        if !is_environment(dir, status) || !names::is_virtual_env_file(inside) {
            return false;
        }
        let status = status.clone();
        self.count(dir, status, Some(0));
        true
    }

    /// The directories left out as virtual environments that `base` does not hold as such: the
    /// change takes every file in them out of the scan.
    fn environments_since(&self, base: &BTreeMap<Vec<u8>, BaseFile>) -> BTreeSet<String> {
        let held = |path: String| base.get(path.as_bytes()).is_some_and(|f| f.regular);
        self.dirs
            .iter()
            .map(|(key, status)| (key.replace('\0', "/"), status))
            .filter(|(dir, status)| is_environment(dir, status))
            .map(|(dir, _)| dir)
            .filter(|dir| !names::makes_virtual_env(|file| held(format!("{dir}/{file}"))))
            .collect()
    }

    fn into_vec(self) -> Vec<SkippedChange> {
        self.by_path.into_values().collect()
    }
}

/// True for a directory that was left out for the files of a virtual environment in it, not for
/// its name.
fn is_environment(dir: &str, status: &FileStatus) -> bool {
    let vendored = SkipRule::Vendored;
    matches!(status, FileStatus::Skipped { rule } if *rule == vendored)
        && !names::is_vendored_dir(names::file_name(dir))
}

/// Why a change set could not be read. A diff scan then reports every finding and says why.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{reason}")]
pub struct ChangesUnavailable {
    /// Engine-written text; it may quote the base revision and a line of Git's error output,
    /// so escape it before display.
    pub reason: String,
}

fn unavailable(reason: impl Into<String>) -> ChangesUnavailable {
    ChangesUnavailable {
        reason: reason.into(),
    }
}

/// Check a base revision before it is given to Git: 1 to [`MAX_REVISION_CHARS`] characters, not
/// starting with `-` (Git would read an option), no whitespace and no control characters.
/// Revision expressions such as `origin/main`, `HEAD~3` or a commit id pass.
pub fn check_revision(base: &str) -> Result<(), String> {
    if base.is_empty() {
        return Err("the base revision is empty".into());
    }
    if base.chars().count() > MAX_REVISION_CHARS {
        return Err(format!(
            "the base revision is longer than {MAX_REVISION_CHARS} characters"
        ));
    }
    if base.starts_with('-') {
        return Err("the base revision cannot start with '-'".into());
    }
    if base.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("the base revision cannot hold spaces or control characters".into());
    }
    Ok(())
}

/// Options of [`from_git`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitOptions {
    /// The Git program (absolute path, outside the scanned tree); `None` looks for `git` on this
    /// process's search path.
    pub git: Option<PathBuf>,
    /// The user trusts the repository: Git runs in it whatever its `.git` names. Otherwise Git runs
    /// only in a repository whose `.git` leads nowhere else.
    pub trusted: bool,
    /// Time all Git commands of one change set may take together.
    pub time_limit: Duration,
    /// Base blobs larger than this are not compared; their files count as changed in whole.
    pub max_blob_bytes: u64,
    /// Bytes of base blobs read for line comparisons in all; files past it count as changed in
    /// whole.
    pub max_compare_bytes: u64,
}

impl Default for GitOptions {
    fn default() -> Self {
        GitOptions {
            git: None,
            trusted: false,
            time_limit: DEFAULT_GIT_TIME_LIMIT,
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
            max_compare_bytes: DEFAULT_MAX_COMPARE_BYTES,
        }
    }
}

/// A file of the base tree.
struct BaseFile {
    /// Blob id, as Git printed it (40 or 64 lowercase hex characters).
    oid: String,
    /// The blob's size; `None` when Git could not read the blob to tell (it is missing from
    /// the object store, as in a partial clone, or damaged).
    size: Option<u64>,
    /// A regular file (mode `100644` or `100755`), not a symbolic link.
    regular: bool,
}

/// True for an object id: 40 (SHA-1) or 64 (SHA-256) lowercase hex characters.
fn is_object_id(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Git's answer as one trimmed line of text.
fn answer_line(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let line = text.trim_end_matches(['\n', '\r']);
    (!line.is_empty() && !line.contains('\n')).then(|| line.to_string())
}

/// Resolve a revision to a commit id.
fn commit_of(git: &git::Git, revision: &str) -> Result<String, git::GitFailure> {
    let spec = format!("{revision}^{{commit}}");
    let out = git.run(&["rev-parse", "--verify", "--quiet", &spec], SHORT_ANSWER)?;
    answer_line(&out)
        .filter(|s| is_object_id(s))
        .ok_or_else(|| git::GitFailure::Output("rev-parse did not print a commit id".into()))
}

/// The scan root relative to the working tree's top, as a path prefix (`""` or `"dir/sub/"`).
fn root_prefix(root: &Path, top: &Path) -> Result<String, ChangesUnavailable> {
    let rel = root
        .strip_prefix(top)
        .map_err(|_| unavailable("Git's working tree does not contain the scanned directory"))?;
    let mut prefix = String::new();
    for c in rel.components() {
        match c {
            Component::Normal(part) => {
                let part = part.to_str().ok_or_else(|| {
                    unavailable("the scanned directory's path within the repository is not Unicode")
                })?;
                prefix.push_str(part);
                prefix.push('/');
            }
            Component::CurDir => {}
            _ => {
                return Err(unavailable(
                    "Git's working tree does not contain the scanned directory",
                ));
            }
        }
    }
    Ok(prefix)
}

/// One blob of a tree listing.
struct TreeFile<'a> {
    /// Relative to the prefix, as Git printed it: not always Unicode.
    path: &'a [u8],
    oid: &'a str,
    /// The size field, which only a `--long` listing has.
    size: Option<&'a str>,
    /// A regular file (mode `100644` or `100755`), not a symbolic link.
    regular: bool,
}

/// The blobs under `prefix` of a `ls-tree -r -z` listing, with or without `--long`.
fn tree_files<'a>(listing: &'a [u8], prefix: &'a str) -> impl Iterator<Item = TreeFile<'a>> {
    listing.split(|&b| b == 0).filter_map(move |record| {
        let tab = record.iter().position(|&b| b == b'\t')?;
        let mut fields = std::str::from_utf8(&record[..tab]).ok()?.split_whitespace();
        let (mode, kind, oid) = (fields.next()?, fields.next()?, fields.next()?);
        let path = record[tab + 1..].strip_prefix(prefix.as_bytes())?;
        (kind == "blob" && is_object_id(oid) && !path.is_empty()).then(|| TreeFile {
            path,
            oid,
            size: fields.next(),
            regular: mode == "100644" || mode == "100755",
        })
    })
}

/// The blob files of a `ls-tree -r -z --long` listing under `prefix`, by path relative to it.
fn parse_tree(listing: &[u8], prefix: &str) -> BTreeMap<Vec<u8>, BaseFile> {
    tree_files(listing, prefix)
        .map(|f| {
            let file = BaseFile {
                oid: f.oid.to_string(),
                // Git prints `-` or `BAD` for a blob it cannot read.
                size: f.size.and_then(|s| s.parse().ok()),
                regular: f.regular,
            };
            (f.path.to_vec(), file)
        })
        .collect()
}

/// The source files the scan left out whose entry in the tree `listing` (`HEAD`'s) is not the
/// base's: another blob, or a symbolic link in the place of a file (its blob is the path it leads
/// to). In one of `environments`, every source file.
fn skipped_changes(
    mut skipped: SkippedChanges<'_>,
    environments: &BTreeSet<String>,
    listing: &[u8],
    prefix: &str,
    base: &BTreeMap<Vec<u8>, BaseFile>,
) -> Vec<SkippedChange> {
    for file in tree_files(listing, prefix) {
        let same = base
            .get(file.path)
            .is_some_and(|b| b.regular == file.regular && b.oid == file.oid);
        if same && environments.is_empty() {
            continue;
        }
        let path = String::from_utf8_lossy(file.path);
        let in_environment = |dir: &str| environments.contains(dir);
        if !same || (skipped.directory_above(&path)).is_some_and(|(dir, _)| in_environment(dir)) {
            skipped.add(&path);
        }
    }
    skipped.into_vec()
}

/// The SHA-1 blob id Git gives `bytes`, as 20 bytes.
fn sha1_blob_id(bytes: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(format!("blob {}\0", bytes.len()).as_bytes());
    h.update(bytes);
    h.finalize().into()
}

/// Decode 40 hex characters.
fn decode_sha1(oid: &str) -> Option<[u8; 20]> {
    if oid.len() != 40 {
        return None;
    }
    let mut out = [0u8; 20];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(oid.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// `bytes` with every CRLF turned into LF (lone CRs stay), as Git's line-end conversion
/// stores text.
fn crlf_to_lf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            i += 1;
            continue;
        }
        out.push(b);
        i += 1;
    }
    out
}

/// What comparing one file of the tree with the base decided before any blob was read.
enum Verdict {
    Unchanged,
    Whole(WholeFile),
    /// The base blob must be read and the lines compared.
    Compare {
        oid: String,
        size: u64,
    },
}

fn classify(file: &UniverseFile, base: Option<&BaseFile>, max_blob_bytes: u64) -> Verdict {
    if file.flags.non_utf8_name {
        return Verdict::Whole(WholeFile::UnmatchedName);
    }
    let Some(base) = base.filter(|b| b.regular) else {
        return Verdict::Whole(WholeFile::Added);
    };
    if let Some(expected) = decode_sha1(&base.oid) {
        let Ok(bytes) = crate::read(file) else {
            return Verdict::Whole(WholeFile::Unreadable);
        };
        if sha1_blob_id(&bytes) == expected {
            return Verdict::Unchanged;
        }
        if bytes.windows(2).any(|w| w == b"\r\n") && sha1_blob_id(&crlf_to_lf(&bytes)) == expected {
            return Verdict::Unchanged;
        }
    }
    match base.size {
        None => Verdict::Whole(WholeFile::BaseUnreadable),
        Some(size) if size > max_blob_bytes => Verdict::Whole(WholeFile::BaseTooLarge),
        Some(size) => Verdict::Compare {
            oid: base.oid.clone(),
            size,
        },
    }
}

/// The change set of the tree on disk against the merge base of `base` and `HEAD`.
///
/// Fails with [`ChangesUnavailable`] when Git is missing, the scan root is not inside a working
/// tree, the repository is not trusted and leads Git elsewhere, `base` or `HEAD` names no commit,
/// the two have no common history in the local repository, or a Git command fails, times out or
/// prints more than it may.
pub fn from_git(
    universe: &Universe,
    base: &str,
    options: &GitOptions,
) -> Result<ChangeSet, ChangesUnavailable> {
    check_revision(base).map_err(unavailable)?;
    let program = git::locate(options.git.as_deref(), &universe.root).map_err(unavailable)?;
    let deadline = Instant::now() + options.time_limit;
    let git = if options.trusted {
        git::Git::new(&program, &universe.root, deadline)
    } else {
        // Started at its top, Git finds the repository that was checked and no other.
        let checked = repository::check(&universe.root).map_err(unavailable)?;
        let mut git = git::Git::new(&program, &checked.top, deadline);
        if checked.partial {
            // A Git that does not know the option could fetch, so it must not go on.
            git = git.with_option("--no-lazy-fetch");
            git.run(&["version"], SHORT_ANSWER).map_err(|e| {
                unavailable(format!(
                    "the repository is a partial clone, and this Git cannot be told not to fetch \
                     the rest of it ({})",
                    e.describe()
                ))
            })?;
        }
        git
    };

    let top = git
        .run(&["rev-parse", "--show-toplevel"], SHORT_ANSWER)
        .map_err(|e| {
            unavailable(format!(
                "the scanned directory is not inside a Git working tree that Git will read ({})",
                e.describe()
            ))
        })?;
    let top = answer_line(&top)
        .ok_or_else(|| unavailable("git did not name the working tree's top directory"))?;
    let top = std::fs::canonicalize(&top).map_err(|e| {
        unavailable(format!(
            "the working tree's top directory cannot be opened: {e}"
        ))
    })?;
    let prefix = root_prefix(&universe.root, &top)?;

    let base_commit = commit_of(&git, base).map_err(|e| {
        unavailable(format!(
            "the base revision {base} does not name a commit in the local repository ({}); \
             HunterKai never fetches, so the base must be fetched first (a CI checkout needs \
             its full history, for example)",
            e.describe()
        ))
    })?;
    let head_commit = commit_of(&git, "HEAD")
        .map_err(|e| unavailable(format!("HEAD does not name a commit ({})", e.describe())))?;
    let merge_base = match git.run(&["merge-base", &base_commit, &head_commit], SHORT_ANSWER) {
        Ok(out) => answer_line(&out)
            .filter(|s| is_object_id(s))
            .ok_or_else(|| unavailable("git merge-base did not print a commit id"))?,
        Err(e) => {
            let shallow = git
                .run(&["rev-parse", "--is-shallow-repository"], SHORT_ANSWER)
                .ok()
                .and_then(|o| answer_line(&o))
                .is_some_and(|s| s == "true");
            return Err(unavailable(if shallow {
                format!(
                    "the base revision {base} and HEAD have no common ancestor in this shallow \
                     clone; fetch the full history ({})",
                    e.describe()
                )
            } else {
                format!(
                    "the base revision {base} and HEAD have no common ancestor ({})",
                    e.describe()
                )
            }));
        }
    };

    let tree = |options: &[&str], commit: &str, name: &str| {
        let mut args = vec!["ls-tree", "-r", "-z", "--full-tree"];
        args.extend(options);
        args.push(commit);
        git.run(&args, MAX_TREE_LISTING_BYTES).map_err(|e| {
            unavailable(format!(
                "the files of {name} could not be listed ({})",
                e.describe()
            ))
        })
    };
    let base_files = parse_tree(&tree(&["--long"], &merge_base, "the merge base")?, &prefix);
    let left_out = SkippedChanges::new(universe);
    let environments = left_out.environments_since(&base_files);
    let skipped = if head_commit == merge_base && environments.is_empty() {
        Vec::new()
    } else {
        let listing = tree(&[], &head_commit, "HEAD")?;
        skipped_changes(left_out, &environments, &listing, &prefix, &base_files)
    };

    let pending: Vec<&UniverseFile> = universe.pending().filter(|f| !f.flags.directory).collect();
    let verdicts: Vec<Verdict> = pending
        .par_iter()
        .map(|f| {
            let base = base_files.get(f.path.as_bytes());
            classify(f, base, options.max_blob_bytes)
        })
        .collect();

    let mut files: BTreeMap<String, FileChange> = BTreeMap::new();
    let mut jobs: Vec<(String, u64)> = Vec::new();
    let mut job_files: Vec<&UniverseFile> = Vec::new();
    let mut budget = options.max_compare_bytes;
    for (f, verdict) in pending.iter().zip(verdicts) {
        match verdict {
            Verdict::Unchanged => {}
            Verdict::Whole(why) => {
                files.insert(f.path.clone(), FileChange::Whole(why));
            }
            Verdict::Compare { oid, size } => {
                if size > budget {
                    files.insert(f.path.clone(), FileChange::Whole(WholeFile::CompareBudget));
                    budget = 0;
                } else {
                    budget -= size;
                    jobs.push((oid, size));
                    job_files.push(f);
                }
            }
        }
    }

    let mut stats = ChangeStats::default();
    let mut deletions: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    let mut delivered = vec![false; jobs.len()];
    let read = git.read_blobs(&jobs, |i, blob| {
        let Some(f) = job_files.get(i) else {
            return;
        };
        if let Some(slot) = delivered.get_mut(i) {
            *slot = true;
        }
        let change = match blob {
            None => Some(FileChange::Whole(WholeFile::BaseUnreadable)),
            Some(mut old) => match crate::read(f) {
                Err(_) => Some(FileChange::Whole(WholeFile::Unreadable)),
                Ok(mut new) => {
                    end_python_lines(f.kind, &mut old);
                    end_python_lines(f.kind, &mut new);
                    let diff = lines::changed_lines(&old, &new);
                    if !diff.exact {
                        stats.bounded_files += 1;
                    }
                    if !diff.deletions.is_empty() {
                        deletions.insert(f.path.clone(), diff.deletions);
                    }
                    (!diff.ranges.is_empty()).then_some(FileChange::Lines(diff.ranges))
                }
            },
        };
        if let Some(change) = change {
            files.insert(f.path.clone(), change);
        }
    });
    if read.is_err() {
        // Files whose base blob never arrived count as changed in whole.
        for (f, done) in job_files.iter().zip(&delivered) {
            if !done {
                files.insert(f.path.clone(), FileChange::Whole(WholeFile::BaseUnreadable));
            }
        }
    }
    let origin = ChangeOrigin::Git {
        base: base.to_string(),
        base_commit,
        head_commit,
        merge_base,
    };
    Ok(ChangeSet {
        deletions,
        ..ChangeSet::new(origin, files, skipped, stats)
    })
}

/// A listed path made relative to the scan root, or `None` when it is not a relative path
/// inside it.
fn listed_path(entry: &str) -> Option<String> {
    let mut s = entry;
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    if s.is_empty() || s.starts_with('/') || s.starts_with('\\') {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return None;
    }
    let parts: Vec<&str> = s.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return None;
    }
    Some(s.to_string())
}

/// Read a changed-file list, at most [`MAX_LIST_BYTES`].
fn read_list(list: &Path) -> Result<Vec<u8>, ChangesUnavailable> {
    let cannot =
        |e: std::io::Error| unavailable(format!("the changed-file list cannot be read: {e}"));
    let meta = std::fs::metadata(list).map_err(cannot)?;
    if !meta.is_file() {
        return Err(unavailable("the changed-file list is not a file"));
    }
    if meta.len() > MAX_LIST_BYTES {
        return Err(unavailable(format!(
            "the changed-file list is larger than {MAX_LIST_BYTES} bytes"
        )));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(list)
        .and_then(|f| f.take(MAX_LIST_BYTES + 1).read_to_end(&mut bytes))
        .map_err(cannot)?;
    if bytes.len() as u64 > MAX_LIST_BYTES {
        return Err(unavailable(format!(
            "the changed-file list is larger than {MAX_LIST_BYTES} bytes"
        )));
    }
    Ok(bytes)
}

/// A changed-file list as UTF-8 without a byte-order mark. The shell of Windows writes what a
/// command prints into a file as UTF-16.
fn as_utf8(bytes: Vec<u8>) -> Vec<u8> {
    let decoded = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        let units = rest.chunks(2).map(|b| match *b {
            [a, b] => unit([a, b]),
            // Half a character at the end: the entry it is in names no file.
            _ => 0xFFFD,
        });
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect::<String>()
            .into_bytes()
    };
    if let Some(rest) = bytes.strip_prefix(b"\xff\xfe") {
        decoded(rest, u16::from_le_bytes)
    } else if let Some(rest) = bytes.strip_prefix(b"\xfe\xff") {
        decoded(rest, u16::from_be_bytes)
    } else if let Some(rest) = bytes.strip_prefix(b"\xef\xbb\xbf") {
        rest.to_vec()
    } else {
        bytes
    }
}

/// The name in an entry that Git put into quotes. In a list with one name a line, Git writes a
/// name with a quote, a backslash or a control character as `"a\tb.py"`, and by default one with a
/// byte outside ASCII as `"gesch\303\244ft/app.py"`. `None` for every other entry, also for one
/// with quotes that Git does not write like this.
fn unquoted(entry: &[u8]) -> Option<Vec<u8>> {
    let inner = entry.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    let octal = |b: u8| matches!(b, b'0'..=b'7').then(|| b - b'0');
    let mut name = Vec::with_capacity(inner.len());
    let mut rest = inner.iter().copied();
    while let Some(b) = rest.next() {
        name.push(match b {
            b'"' => return None,
            b'\\' => match rest.next()? {
                b'a' => 0x07,
                b'b' => 0x08,
                b't' => b'\t',
                b'n' => b'\n',
                b'v' => 0x0b,
                b'f' => 0x0c,
                b'r' => b'\r',
                b @ (b'"' | b'\\') => b,
                b @ b'0'..=b'3' => {
                    let (middle, last) = (octal(rest.next()?)?, octal(rest.next()?)?);
                    (b - b'0') << 6 | middle << 3 | last
                }
                _ => return None,
            },
            b => b,
        });
    }
    Some(name)
}

/// Count the file of the scan that `name` names as changed. `None` when `name` is not a relative
/// path inside the scan root, or not text; otherwise whether the scan knows the file, or a
/// directory above it that was left out as a whole.
fn add_listed(
    universe: &Universe,
    name: &[u8],
    files: &mut BTreeMap<String, FileChange>,
    skipped: &mut SkippedChanges<'_>,
) -> Option<bool> {
    let text = std::str::from_utf8(name).ok()?;
    let candidates: Vec<String> = [Cow::Borrowed(text), Cow::Owned(text.replace('\\', "/"))]
        .into_iter()
        .filter_map(|c| listed_path(&c))
        .collect();
    if candidates.is_empty() {
        return None;
    }
    // The spelling that names a file of the universe, or else either one.
    Some(match candidates.iter().find_map(|c| universe.get(c)) {
        Some(f) if f.is_pending() => {
            files.insert(f.path.clone(), FileChange::Whole(WholeFile::Listed));
            true
        }
        Some(f) => skipped.add(&f.path),
        None => (candidates.iter()).any(|c| skipped.add_environment(c) || skipped.add(c)),
    })
}

/// The change set a list of changed paths gives: one path per line (LF or CRLF), or separated
/// by NUL bytes when the list holds one, relative to the scan root (`./` and `\` separators are
/// accepted). A line may hold a name as Git quotes it. The list is UTF-8, or UTF-16 with a
/// byte-order mark. Every listed file of the scan counts as changed in whole, and every listed
/// source file that the scan left out is in [`ChangeSet::skipped`]. [`ChangeSet::unmatched`]
/// names the first entries that name neither.
///
/// Fails when the list cannot be read, is larger than [`MAX_LIST_BYTES`], holds more than
/// [`MAX_LIST_ENTRIES`] entries, or holds entries none of which names a file or directory of
/// the scan (paths relative to another directory, most likely). An empty list is a change set
/// with no changed file.
pub fn from_list(universe: &Universe, list: &Path) -> Result<ChangeSet, ChangesUnavailable> {
    let bytes = as_utf8(read_list(list)?);
    let separator = if bytes.contains(&0) { 0 } else { b'\n' };
    let mut stats = ChangeStats::default();
    let mut files: BTreeMap<String, FileChange> = BTreeMap::new();
    let mut skipped = SkippedChanges::new(universe);
    let mut unmatched: Vec<String> = Vec::new();
    let mut matched = 0u64;
    for raw in bytes.split(|&b| b == separator) {
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        if raw.is_empty() {
            continue;
        }
        stats.listed_entries += 1;
        if stats.listed_entries > MAX_LIST_ENTRIES {
            return Err(unavailable(format!(
                "the changed-file list holds more than {MAX_LIST_ENTRIES} entries"
            )));
        }
        // Git puts no name into quotes when it separates them by NUL bytes. A tool that quotes
        // nothing may list a name that has the quotes, so an entry also counts as it stands.
        let name = (separator != 0).then_some(raw).and_then(unquoted);
        let known: Vec<Option<bool>> = name
            .as_deref()
            .into_iter()
            .chain([raw])
            .map(|n| add_listed(universe, n, &mut files, &mut skipped))
            .collect();
        if known.contains(&Some(true)) {
            matched += 1;
            continue;
        }
        if known.contains(&Some(false)) {
            stats.unmatched_entries += 1;
        } else {
            stats.invalid_entries += 1;
        }
        if unmatched.len() < MAX_NAMED_ENTRIES {
            let text = String::from_utf8_lossy(name.as_deref().unwrap_or(raw));
            unmatched.push(text.chars().take(MAX_NAMED_ENTRY_CHARS).collect());
        }
    }
    if stats.listed_entries > 0 && matched == 0 {
        let more = stats.listed_entries.saturating_sub(unmatched.len() as u64);
        if more > 0 {
            unmatched.push(format!("and {more} more"));
        }
        return Err(unavailable(format!(
            "none of the {} entries of the changed-file list names a file of the scanned \
             directory (paths are read relative to it): {}",
            stats.listed_entries,
            unmatched.join(", ")
        )));
    }
    Ok(ChangeSet {
        unmatched,
        ..ChangeSet::new(ChangeOrigin::ChangedFiles, files, skipped.into_vec(), stats)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FileFlags, GitListing, UniverseKind};
    use hunterkai_core::ledger::{DirRow, SkipRule};

    #[test]
    fn revisions_are_checked() {
        for ok in [
            "origin/main",
            "HEAD~3",
            "v1.2.0",
            "a1b2c3",
            "refs/heads/feature/x",
            "@{u}",
        ] {
            assert!(check_revision(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-x",
            "--upload-pack=evil",
            "main branch",
            "main\nother",
            "a\u{7}",
            &"x".repeat(MAX_REVISION_CHARS + 1),
        ] {
            assert!(check_revision(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn touches_follows_ranges_and_whole_files() {
        let mut files = BTreeMap::new();
        files.insert("a.py".to_string(), FileChange::Whole(WholeFile::Added));
        files.insert(
            "b.py".to_string(),
            FileChange::Lines(vec![
                LineRange { start: 3, end: 4 },
                LineRange { start: 10, end: 10 },
            ]),
        );
        let set = ChangeSet::new(
            ChangeOrigin::ChangedFiles,
            files,
            Vec::new(),
            ChangeStats::default(),
        );
        assert_eq!(
            (
                set.stats.changed_files,
                set.stats.whole_files,
                set.stats.changed_lines
            ),
            (2, 1, 3)
        );
        assert!(set.touches("a.py", 100, 100));
        assert!(!set.touches("c.py", 1, 1));
        assert!(set.touches("b.py", 4, 4));
        assert!(set.touches("b.py", 1, 3));
        assert!(set.touches("b.py", 5, 12));
        assert!(!set.touches("b.py", 5, 9));
        assert!(!set.touches("b.py", 11, 20));
        assert!(!set.touches("b.py", 1, 2));
        assert!(set.touches("b.py", 0, 0), "an unknown line counts");
        assert!(
            set.touches("b.py", 10, 1),
            "an end before the start is the start"
        );
    }

    #[test]
    fn listed_paths_are_relative_and_inside() {
        assert_eq!(listed_path("./a/b.py").as_deref(), Some("a/b.py"));
        assert_eq!(listed_path("a.py").as_deref(), Some("a.py"));
        for bad in [
            "",
            "/etc/passwd",
            "\\x",
            "C:/x.py",
            "a/../b.py",
            "a//b.py",
            "./",
            "a/./b",
        ] {
            assert_eq!(listed_path(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn only_what_git_writes_is_read_as_a_quoted_name() {
        for (entry, name) in [
            (r#""a b.py""#, "a b.py"),
            (r#""\303\244/\"x\"\\y.py""#, "\u{e4}/\"x\"\\y.py"),
            (r#""\a\b\t\n\v\f\r""#, "\u{7}\u{8}\t\n\u{b}\u{c}\r"),
            (r#""""#, ""),
        ] {
            assert_eq!(
                unquoted(entry.as_bytes()).as_deref(),
                Some(name.as_bytes()),
                "{entry}"
            );
        }
        for entry in [
            "a.py",
            r#"""#,
            r#""a.py"#,
            r#"a.py""#,
            r#""a"b.py""#,
            r#""a.py\""#,
            r#""\q.py""#,
            r#""\30""#,
            r#""\389.py""#,
            r#""\400.py""#,
        ] {
            assert_eq!(unquoted(entry.as_bytes()), None, "{entry}");
        }
    }

    #[test]
    fn tree_listings_parse_under_a_prefix() {
        let oid = "0123456789abcdef0123456789abcdef01234567";
        let listing = format!(
            "100644 blob {oid}      12\tsrc/app.py\0100755 blob {oid}       3\tsrc/run.sh\0\
             120000 blob {oid}       9\tsrc/link\0160000 commit {oid}       -\tsrc/sub\0\
             100644 blob {oid}       1\tother/x.py\0garbage\0100644 blob nothex 1\tsrc/bad.py\0\
             100644 blob {oid}       BAD\tsrc/missing.py\0100644 blob {oid}     1x\tsrc/odd.py\0"
        );
        let files = parse_tree(listing.as_bytes(), "src/");
        let names: Vec<&str> = files
            .keys()
            .map(|k| std::str::from_utf8(k).unwrap())
            .collect();
        assert_eq!(
            names,
            vec!["app.py", "link", "missing.py", "odd.py", "run.sh"]
        );
        let file = |name: &str| &files[name.as_bytes()];
        assert_eq!(file("app.py").size, Some(12));
        assert_eq!(file("missing.py").size, None);
        assert!(file("app.py").regular && file("run.sh").regular);
        assert!(!file("link").regular);
        assert_eq!(parse_tree(listing.as_bytes(), "").len(), 6);

        // Without `--long` there is no size.
        let short = format!("100644 blob {oid}\tsrc/app.py\0040000 tree {oid}\tsrc/sub\0");
        let files = parse_tree(short.as_bytes(), "src/");
        assert_eq!(files.len(), 1);
        assert_eq!(files[b"app.py".as_slice()].size, None);
    }

    /// A universe of `files` (each with its final status, or waiting for analysis) and of
    /// directories left out as a whole.
    fn universe(
        files: &[(&str, Option<FileStatus>)],
        skipped_dirs: &[(&str, SkipRule)],
    ) -> Universe {
        let mut files: Vec<UniverseFile> = files
            .iter()
            .map(|(path, status)| UniverseFile {
                path: (*path).to_string(),
                abs: PathBuf::new(),
                kind: FileKind::from_path(path),
                size: 1,
                hash: None,
                status: status.clone(),
                flags: FileFlags {
                    directory: matches!(status, Some(FileStatus::Capped { .. })),
                    ..FileFlags::default()
                },
            })
            .collect();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let mut skipped_dirs: Vec<DirRow> = skipped_dirs
            .iter()
            .map(|(path, rule)| DirRow {
                path: (*path).to_string(),
                rule: *rule,
                files: 1,
                uncounted: false,
            })
            .collect();
        skipped_dirs.sort_by(|a, b| a.path.cmp(&b.path));
        Universe {
            root: PathBuf::new(),
            kind: UniverseKind::Filesystem,
            files,
            skipped_dirs,
            ignore_files: Vec::new(),
            git: GitListing::default(),
        }
    }

    #[test]
    fn changed_source_files_that_were_left_out_are_found_by_row_or_directory() {
        let ignored = FileStatus::Skipped {
            rule: SkipRule::GitIgnored,
        };
        let too_deep = FileStatus::Capped {
            stage: "walk".into(),
            bound: "max_dir_depth=2".into(),
        };
        let u = universe(
            &[
                ("app/hidden.py", Some(ignored.clone())),
                ("app/hidden.txt", Some(ignored.clone())),
                ("app/views.py", None),
                ("deep/er", Some(too_deep.clone())),
                ("lib/a/b", Some(too_deep.clone())),
            ],
            &[
                ("lib", SkipRule::Vendored),
                ("lib-extra", SkipRule::GitIgnored),
                ("lib.d", SkipRule::Vendored),
            ],
        );
        let mut skipped = SkippedChanges::new(&u);
        for (path, known) in [
            ("app/hidden.py", true),
            ("app/hidden.txt", true),
            ("app/views.py", true),
            ("app/deleted.py", false),
            ("lib/index.js", true),
            ("lib/a/b/c.js", true),
            ("lib/data.json", true),
            ("lib-extra/x/y.ts", true),
            ("lib.py", false),
            ("li/x.py", false),
            ("deep/er/still/x.py", true),
        ] {
            assert_eq!(skipped.add(path), known, "{path}");
        }
        let found: Vec<(&str, &FileStatus, Option<u64>)> = skipped
            .by_path
            .values()
            .map(|c| (c.path.as_str(), &c.status, c.files))
            .collect();
        let vendored = FileStatus::Skipped {
            rule: SkipRule::Vendored,
        };
        assert_eq!(
            found,
            [
                ("app/hidden.py", &ignored, None),
                ("deep/er", &too_deep, Some(1)),
                ("lib", &vendored, Some(2)),
                ("lib-extra", &ignored, Some(1)),
            ]
        );
    }

    #[test]
    fn blob_ids_match_git() {
        // `printf 'hello\n' | git hash-object --stdin`
        assert_eq!(
            sha1_blob_id(b"hello\n"),
            decode_sha1("ce013625030ba8dba906f756967f9e9ca394464a").unwrap()
        );
        // The empty blob.
        assert_eq!(
            sha1_blob_id(b""),
            decode_sha1("e69de29bb2d1d6434b8b29ae775ad8c2e48c5391").unwrap()
        );
        assert_eq!(crlf_to_lf(b"a\r\nb\rc\r\n"), b"a\nb\rc\n");
        assert!(decode_sha1("zz").is_none());
        assert!(decode_sha1(&"g".repeat(40)).is_none());
        assert!(is_object_id(&"a".repeat(64)) && !is_object_id(&"A".repeat(40)));
    }
}
