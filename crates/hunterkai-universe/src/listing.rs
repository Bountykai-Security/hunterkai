//! The Git listing: which paths of a Git working tree the repository tracks.
//!
//! When the scan root is the top of a Git working tree, the universe reads the paths of the
//! repository's index once, with `git ls-files --stage --cached`, and the walk ([`crate::walk`])
//! asks two things of them.
//!
//! * **Which ignored files belong to the repository.** Git applies ignore rules only to files it
//!   does not track: a committed file stays part of the repository whatever a `.gitignore` says.
//!   So the walk applies no ignore rule to a path the index lists, and a change that adds a file
//!   together with a rule that ignores it hides nothing.
//! * **Which skipped directories hold none of its files.** Installed dependencies and build output
//!   hold most of a large checkout's files. The walk skips each such directory as a whole, but
//!   listing every directory inside it to count its files would be most of its time. A skipped
//!   directory that holds no file of the repository is one row whose files are not counted
//!   ([`DirRow::uncounted`]), and nothing inside it is listed.
//!
//! # Ignored files
//!
//! When an ignore rule matches a file, or a directory above it:
//!
//! * a file the index lists is treated as if no rule matched it;
//! * a directory in which the index lists a path is entered: every file in it that the index does
//!   not list is `git-ignored`, whatever the ignore files inside it say, and so is, as a whole,
//!   every directory in it without a listed path;
//! * a directory the index lists as one entry (a submodule) is treated as if no rule matched it;
//! * everything else is `git-ignored`.
//!
//! Where no index describes the place, because the walk runs alone or the place lies inside
//! another repository found in the tree, a trusted scan applies the ignore rules as they are. An
//! untrusted scan ([`trusted`](hunterkai_core::config::ScanConfig::trusted) is off) does not let
//! the tree say what to leave out: a source file (Python, JavaScript or TypeScript, a Vue or
//! Svelte component) that a rule matches is analysed, and only the other files are `git-ignored`.
//! A name that is not Unicode cannot be looked up in the index, so a source file with one, or
//! inside a directory with one, is analysed in every scan that has an index.
//!
//! # Which directories are not counted
//!
//! A directory the walk skips as a whole is not counted when all of these hold:
//!
//! * the index lists no path inside it, and it is not, and does not lie inside, a path the index
//!   lists as one entry (a submodule);
//! * Git would list no untracked file in it either, because it is the repository's own metadata
//!   directory (a directory named `.git`, which Git never looks into), or because the walk's own
//!   ignore rules (the `.gitignore` files and `.git/info/exclude`, read as the walk reads them)
//!   ignore the directory as a whole, and Git never lists a file inside an ignored directory;
//! * it does not lie inside another repository found in the tree (a directory below the root
//!   that holds a `.git` entry), whose files the root's index does not describe;
//! * its path is valid Unicode, so that it can be matched with the index.
//!
//! A directory skipped for another reason (a dependency directory the ignore files do not
//! ignore, a user exclude, another version-control system's metadata) is counted as the walk
//! counts it: it may hold untracked files Git would list.
//!
//! # What the index can and cannot do
//!
//! Names are matched with the index ASCII case-insensitively, so that a case-insensitive file
//! system that spells a name differently from the index still matches. An entry of the index can
//! only make a directory entered or counted, or an ignored file analysed: it never hides one. An
//! index that names more than the tree holds (paths of a sparse checkout that are not on disk,
//! hostile entries) costs time, never a row.
//!
//! Nothing else depends on it. The rows of the files no ignore rule matches (their paths, kinds,
//! sizes, hashes and statuses), the ignore files, and the rows of the directories skipped for
//! another reason are the ones the walk alone gives on the same tree, but for a directory that is
//! not counted:
//!
//! * the directory's row is `uncounted`, with `files: 0`;
//! * nothing below it is listed, so nothing below it has a row (a subdirectory deeper than the
//!   depth bound, a loop, an unreadable subdirectory), and its entries do not count against
//!   [`Limits::max_entries`](crate::Limits::max_entries).
//!
//! The rows depend on the tree, its ignore files, its index and the configuration alone: never on
//! timing, and never on anything outside the root.
//!
//! # Safety
//!
//! Git never looks at the scanned tree. HunterKai copies the index into an empty repository it
//! makes in the system's temporary directory, with the shared part of a split index next to it,
//! and runs Git there, through the scrubbed runner ([`crate::git`]), with that repository as both
//! Git's directory and its working directory. So Git reads none of the scanned repository's
//! configuration (no include, no `core.worktree`, no alternate object store, no hook path), none
//! of its ignore or attribute files, no path of its working tree, and never probes a directory
//! for a nested repository, whose `.git` could point anywhere. HunterKai reads the files it
//! copies itself, each only when it is a regular file (never through a symbolic link, never a
//! FIFO or a device) inside the root's `.git` directory, within the size cap, through the handle
//! it checked. It reads one more thing from the repository: the object format (SHA-1 or
//! SHA-256) its `.git/config` names, which the index is written in. Git 2.32 or later is
//! required, the first that honours `GIT_CONFIG_GLOBAL`, with which the runner keeps the user's
//! own configuration out.
//!
//! Nothing is ever read because the index or Git's output names it: the paths Git prints are only
//! compared with those the walk finds. An index naming `../outside`, `/etc/passwd`, `a/../b`, or
//! a path through a link that leaves the tree cannot make anything outside the root be read. The
//! paths are kept as hashes ([`ListedPaths`]), so an index full of long, deep paths takes memory
//! in proportion to its size.
//!
//! # When the walk runs alone
//!
//! The walk alone builds the universe, and [`GitListing::Walked`] says why, in these cases:
//!
//! * the root holds no `.git` directory with an index (it is not a repository, or nothing was
//!   ever staged);
//! * the `.git` at the root is a file or a link (a linked worktree or a submodule, whose
//!   repository lies outside the tree);
//! * the repository's object format, its configuration, its index or the shared part of a split
//!   index cannot be read safely (one of them is a link or not a regular file, say);
//! * Git fails or reaches a bound: Git is missing or too old; Git refuses the index (a sparse
//!   index, for example, which needs objects to expand); Git misses its deadline or prints more
//!   than the output cap; or the index or the listing is larger than its cap.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use hunterkai_core::ledger::LayerRow;
use serde::Serialize;

use crate::Limits;
use crate::git::{self, Git, GitFailure};
use crate::names;
use crate::reader::{self, ReadFailure};

/// Default for [`GitListingOptions::time_limit`].
pub const DEFAULT_LISTING_TIME_LIMIT: Duration = Duration::from_secs(30);

/// Default for [`GitListingOptions::max_output_bytes`].
pub const DEFAULT_MAX_LISTING_BYTES: usize = 256 * 1024 * 1024;

/// Default for [`GitListingOptions::max_index_bytes`].
pub const DEFAULT_MAX_INDEX_BYTES: u64 = 256 * 1024 * 1024;

/// The oldest Git used: 2.32 is the first that honours `GIT_CONFIG_GLOBAL`, with which the
/// scrubbed runner keeps the user's own configuration out.
pub const MIN_GIT_VERSION: (u32, u32) = (2, 32);

/// The layer row of a universe that Git's listing guided.
pub const LAYER_GIT: &str = "universe:git";

/// The layer row counting the skipped directories whose files were not counted.
pub const LAYER_UNCOUNTED: &str = "universe:uncounted-directories";

/// Largest `.git/config` read for the object format.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Cap on Git's short answers (`git version`).
const SHORT_ANSWER: usize = 4096;

/// Longest path of Git's listing that is used; a longer one names nothing the walk can open.
const MAX_PATH_BYTES: usize = 4096;

/// How the universe may use Git.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitListingOptions {
    /// Ask Git at all. When `false`, the walk runs alone ([`WalkReason::TurnedOff`]).
    pub enabled: bool,
    /// The Git program (an absolute path, outside the scanned tree); `None` looks for `git` on
    /// this process's search path.
    pub git: Option<PathBuf>,
    /// Time every Git command of the listing may take together.
    pub time_limit: Duration,
    /// The most bytes of Git's listing read; more falls back to the walk.
    pub max_output_bytes: usize,
    /// The largest index copied for Git, the shared part of a split index included; a larger
    /// one falls back to the walk.
    pub max_index_bytes: u64,
}

impl Default for GitListingOptions {
    fn default() -> Self {
        GitListingOptions {
            enabled: true,
            git: None,
            time_limit: DEFAULT_LISTING_TIME_LIMIT,
            max_output_bytes: DEFAULT_MAX_LISTING_BYTES,
            max_index_bytes: DEFAULT_MAX_INDEX_BYTES,
        }
    }
}

/// Why the walk built the universe alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WalkReason {
    /// The caller turned the Git listing off.
    TurnedOff,
    /// The root holds no `.git` directory with an index.
    NoRepository,
    /// The `.git` at the root is a file or a link: the repository lies outside the tree.
    RepositoryElsewhere,
    /// The repository's object format or configuration cannot be read safely, or its index, or
    /// the shared part of a split index, is not a regular file inside `.git`.
    UnsupportedRepository,
    /// No Git program was found outside the tree.
    GitNotFound,
    /// The Git program is older than [`MIN_GIT_VERSION`], or its version cannot be read.
    GitTooOld,
    /// Git failed or refused the index (a sparse index, say).
    GitFailed,
    /// Git did not finish before [`GitListingOptions::time_limit`].
    TimedOut,
    /// Git printed more than [`GitListingOptions::max_output_bytes`], or listed more paths than
    /// [`Limits::max_entries`](crate::Limits::max_entries).
    OutputTooLarge,
    /// The index, with the shared part of a split index, is larger than
    /// [`GitListingOptions::max_index_bytes`].
    IndexTooLarge,
}

impl WalkReason {
    /// The stable code written in the ledger row (`universe:git:<code>`).
    pub fn code(self) -> &'static str {
        match self {
            WalkReason::TurnedOff => "turned-off",
            WalkReason::NoRepository => "no-repository",
            WalkReason::RepositoryElsewhere => "repository-elsewhere",
            WalkReason::UnsupportedRepository => "unsupported-repository",
            WalkReason::GitNotFound => "git-not-found",
            WalkReason::GitTooOld => "git-too-old",
            WalkReason::GitFailed => "git-failed",
            WalkReason::TimedOut => "timed-out",
            WalkReason::OutputTooLarge => "output-too-large",
            WalkReason::IndexTooLarge => "index-too-large",
        }
    }

    /// The state of the ledger row: `skipped` when Git does not apply, `unavailable` when it
    /// failed, `capped` when a bound was reached.
    pub fn state(self) -> &'static str {
        match self {
            WalkReason::TurnedOff | WalkReason::NoRepository | WalkReason::RepositoryElsewhere => {
                "skipped"
            }
            WalkReason::UnsupportedRepository
            | WalkReason::GitNotFound
            | WalkReason::GitTooOld
            | WalkReason::GitFailed => "unavailable",
            WalkReason::TimedOut | WalkReason::OutputTooLarge | WalkReason::IndexTooLarge => {
                "capped"
            }
        }
    }
}

/// What the Git listing did for a universe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum GitListing {
    /// Git listed the repository's index and guided the walk ([`UniverseKind::Git`]).
    ///
    /// [`UniverseKind::Git`]: hunterkai_core::ledger::UniverseKind::Git
    Listed {
        /// Entries Git listed: the index's paths, once per stage of a conflict.
        paths: u64,
        /// Directories skipped as a whole whose files were not counted.
        uncounted_dirs: u64,
    },
    /// The walk built the universe alone.
    Walked {
        reason: WalkReason,
        /// One engine-written sentence fragment saying why. It may quote a line of Git's error
        /// output (cut and without control characters): escape it before display.
        detail: String,
    },
}

/// The walk alone, Git's listing turned off: what a universe built without asking says.
impl Default for GitListing {
    fn default() -> Self {
        GitListing::Walked {
            reason: WalkReason::TurnedOff,
            detail: "the Git listing is turned off".to_string(),
        }
    }
}

impl GitListing {
    /// The ledger rows that say how the universe was listed: `universe:git` (`ran`, with the
    /// entries Git listed) and `universe:uncounted-directories` (`ran`, with the directories not
    /// counted), or one `universe:git:<code>` row whose state is the reason's
    /// ([`WalkReason::state`]).
    pub fn layer_rows(&self) -> Vec<LayerRow> {
        let row = |name: String, state: &str, work: u64| LayerRow {
            name,
            state: state.to_string(),
            wall_ms: 0,
            work,
        };
        match self {
            GitListing::Listed {
                paths,
                uncounted_dirs,
            } => vec![
                row(LAYER_GIT.to_string(), "ran", *paths),
                row(LAYER_UNCOUNTED.to_string(), "ran", *uncounted_dirs),
            ],
            GitListing::Walked { reason, .. } => vec![row(
                format!("{LAYER_GIT}:{}", reason.code()),
                reason.state(),
                0,
            )],
        }
    }

    /// A line for the engine's log when Git applied but failed or reached a bound; `None` when
    /// Git guided the walk or does not apply. Holds the [`detail`](GitListing::Walked::detail).
    pub fn fallback_message(&self) -> Option<String> {
        match self {
            GitListing::Walked { reason, detail } if reason.state() != "skipped" => Some(format!(
                "the file universe was built by walking every directory, because {detail}"
            )),
            _ => None,
        }
    }
}

/// Why Git's listing could not be used.
#[derive(Debug)]
pub(crate) struct Fallback {
    pub reason: WalkReason,
    pub detail: String,
}

fn fallback(reason: WalkReason, detail: impl Into<String>) -> Fallback {
    Fallback {
        reason,
        detail: detail.into(),
    }
}

/// The paths the index lists, as the walk asks about them.
///
/// They are kept as 64-bit hashes of their text in ASCII lowercase. An index can list millions of
/// paths, each thousands of bytes long and hundreds of directories deep: the text of all those
/// directories would be hundreds of times the index. Two paths that share a hash can only make a
/// directory entered or counted, or an ignored file analysed, that would otherwise be left out.
#[derive(Debug, Default)]
pub(crate) struct ListedPaths {
    /// Every directory holding a listed path.
    dirs: HashSet<u64>,
    /// Every path listed as a file.
    files: HashSet<u64>,
    /// Paths the index lists as one entry although they may be directories on disk: submodules
    /// (mode `160000`), and any path printed with a final `/` (which only a crafted index
    /// holds). Everything inside them counts.
    units: HashSet<u64>,
    /// Entries Git listed.
    pub paths: u64,
}

/// What the index lists of a directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Held {
    /// No path in it.
    Nothing,
    /// Some path in it.
    Paths,
    /// The directory, or one above it, as one entry (a submodule).
    Everything,
}

/// The hash of the empty path. [`hash_step`] adds one byte (64-bit FNV-1a), so the directories
/// above a path are hashed on the way to it.
const EMPTY_PATH: u64 = 0xcbf2_9ce4_8422_2325;

fn hash_step(hash: u64, byte: u8) -> u64 {
    (hash ^ u64::from(byte.to_ascii_lowercase())).wrapping_mul(0x0100_0000_01b3)
}

impl ListedPaths {
    /// What the index lists of the directory `path` (repository-relative, `/` separators).
    pub(crate) fn holds(&self, path: &str) -> Held {
        match self.in_unit(path) {
            (_, true) => Held::Everything,
            (hash, false) if self.dirs.contains(&hash) => Held::Paths,
            _ => Held::Nothing,
        }
    }

    /// True when the index lists the file `path`, or one entry that holds it (a submodule).
    pub(crate) fn lists(&self, path: &str) -> bool {
        let (hash, in_unit) = self.in_unit(path);
        in_unit || self.files.contains(&hash)
    }

    /// The hash of `path`, and whether it is, or lies inside, a path listed as one entry.
    fn in_unit(&self, path: &str) -> (u64, bool) {
        let mut hash = EMPTY_PATH;
        let mut inside = false;
        for byte in path.bytes() {
            inside |= byte == b'/' && self.units.contains(&hash);
            hash = hash_step(hash, byte);
        }
        (hash, inside || self.units.contains(&hash))
    }

    /// Read `ls-files -z --stage --cached` output. `None` when it lists more entries than the
    /// walk may ([`Limits::max_entries`]). Directories deeper than the walk goes
    /// ([`Limits::max_dir_depth`]) are left out.
    pub(crate) fn from_listing(listing: &[u8], limits: &Limits) -> Option<ListedPaths> {
        let mut out = ListedPaths::default();
        let depth = usize::try_from(limits.max_dir_depth).unwrap_or(usize::MAX);
        // The index is sorted: most paths lie in the directory of the one before.
        let mut last_dir: &[u8] = b"";
        let mut above = Vec::new();
        for record in listing.split(|&b| b == 0).filter(|r| !r.is_empty()) {
            out.paths += 1;
            if out.paths > limits.max_entries {
                return None;
            }
            let (mode, path) = split_record(record);
            let entry = path.strip_suffix(b"/").unwrap_or(path);
            if !names_a_path(entry) {
                continue;
            }
            above.clear();
            let mut hash = EMPTY_PATH;
            for &byte in entry {
                if byte == b'/' && above.len() < depth {
                    above.push(hash);
                }
                hash = hash_step(hash, byte);
            }
            if mode == Some(b"160000".as_slice()) || entry.len() < path.len() {
                out.units.insert(hash);
            } else {
                out.files.insert(hash);
            }
            let slash = entry.iter().rposition(|&b| b == b'/');
            let dir = slash.map_or(&b""[..], |i| &entry[..i]);
            if dir != last_dir {
                out.dirs.extend(above.iter().copied());
                last_dir = dir;
            }
        }
        Some(out)
    }
}

/// Split one record of `ls-files --stage` output, `<mode> <object> <stage>\t<path>`. A record of
/// another shape is read as a bare path, with no mode: at most, it makes a directory counted.
fn split_record(record: &[u8]) -> (Option<&[u8]>, &[u8]) {
    let tracked = || -> Option<(&[u8], &[u8])> {
        let mode = record.get(..6)?;
        if !mode.iter().all(|b| (b'0'..=b'7').contains(b)) || record.get(6) != Some(&b' ') {
            return None;
        }
        let rest = record.get(7..)?;
        let oid_len = rest.iter().position(|&b| b == b' ')?;
        let oid = rest.get(..oid_len)?;
        if !(oid.len() == 40 || oid.len() == 64) || !oid.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let after = rest.get(oid_len + 1..)?;
        match after {
            [stage, b'\t', path @ ..] if (b'0'..=b'3').contains(stage) => Some((mode, path)),
            _ => None,
        }
    };
    match tracked() {
        Some((mode, path)) => (Some(mode), path),
        None => (None, record),
    }
}

/// True when a listed path can name something the walk finds: not empty, absolute or too long, and
/// without an empty, `.` or `..` component.
fn names_a_path(path: &[u8]) -> bool {
    path.len() <= MAX_PATH_BYTES
        && path
            .split(|&b| b == b'/')
            .all(|part| !matches!(part, b"" | b"." | b".."))
}

/// The object format of a repository's index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObjectFormat {
    Sha1,
    Sha256,
}

impl ObjectFormat {
    /// Bytes of an object id.
    fn id_len(self) -> usize {
        match self {
            ObjectFormat::Sha1 => 20,
            ObjectFormat::Sha256 => 32,
        }
    }
}

/// The `extensions.objectFormat` of a Git configuration file's text (SHA-1 when unset). Only the
/// file itself is read: an include is not followed.
fn object_format_of(config: &str) -> Result<ObjectFormat, String> {
    let mut section = String::new();
    let mut found: Option<String> = None;
    for line in config.lines() {
        let mut line = line.trim();
        if let Some(rest) = line.strip_prefix('[') {
            let Some(end) = rest.find(']') else {
                return Err("a section header of .git/config is not closed".into());
            };
            section = rest.get(..end).unwrap_or("").trim().to_ascii_lowercase();
            line = rest.get(end + 1..).unwrap_or("").trim();
        }
        if section != "extensions" || line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        let (key, value) = line.split_once('=').unwrap_or((line, "true"));
        if key.trim().eq_ignore_ascii_case("objectformat") {
            let value = value
                .split(['#', ';'])
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .to_ascii_lowercase();
            found = Some(value);
        }
    }
    match found.as_deref() {
        None | Some("sha1") => Ok(ObjectFormat::Sha1),
        Some("sha256") => Ok(ObjectFormat::Sha256),
        Some(_) => Err("the repository uses an object format HunterKai does not read".into()),
    }
}

/// The object format named by `<git_dir>/config`, read only when it is a regular file.
fn object_format(git_dir: &Path) -> Result<ObjectFormat, Fallback> {
    let path = git_dir.join("config");
    let unsupported = |why: &str| fallback(WalkReason::UnsupportedRepository, why);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(ObjectFormat::Sha1),
        Err(_) => return Err(unsupported("the repository's .git/config cannot be read")),
    };
    if !meta.file_type().is_file() {
        return Err(unsupported(
            "the repository's .git/config is not a regular file",
        ));
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(unsupported(
            "the repository's .git/config is larger than HunterKai reads",
        ));
    }
    let bytes = reader::read_capped(&path, MAX_CONFIG_BYTES)
        .map_err(|_| unsupported("the repository's .git/config cannot be read"))?;
    object_format_of(&String::from_utf8_lossy(&bytes)).map_err(|why| unsupported(&why))
}

/// A big-endian `u32` at `at`.
fn be_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_be_bytes(bytes.get(at..end)?.try_into().ok()?))
}

/// The file name of the shared index a split index names in its `link` extension
/// (`sharedindex.<id>`, the id in lowercase hex), read from the index's bytes as Git's index
/// format describes them. `None` when the index names none (no `link` extension, or one whose id
/// is all zeros), or when the bytes cannot be read as an index of version 2, 3 or 4: Git then
/// refuses such an index itself, since the copy it reads has no shared index beside it. The work
/// is bounded by the index's length: every entry and extension takes at least eight bytes.
fn shared_index_name(index: &[u8], format: ObjectFormat) -> Option<String> {
    if index.get(..4)? != b"DIRC" {
        return None;
    }
    let version = be_u32(index, 4)?;
    if !(2..=4).contains(&version) {
        return None;
    }
    let count = be_u32(index, 8)?;
    // The entries and extensions, without the final checksum.
    let body = index.get(..index.len().checked_sub(format.id_len())?)?;
    let mut at = 12usize;
    for _ in 0..count {
        // The stat data (40 bytes) and the object id, then the 2-byte flags.
        let flags_at = at.checked_add(40 + format.id_len())?;
        let flags_end = flags_at.checked_add(2)?;
        let flags = u16::from_be_bytes(body.get(flags_at..flags_end)?.try_into().ok()?);
        let mut name_at = flags_end;
        // Version 3 and later: extended flags follow when the flags say so.
        if version >= 3 && flags & 0x4000 != 0 {
            name_at = name_at.checked_add(2)?;
        }
        if version == 4 {
            // A prefix-compressed path: a varint (bytes with the high bit set, then one without)
            // and a NUL-terminated suffix; no padding.
            loop {
                let byte = *body.get(name_at)?;
                name_at = name_at.checked_add(1)?;
                if byte & 0x80 == 0 {
                    break;
                }
            }
            let nul = body.get(name_at..)?.iter().position(|&b| b == 0)?;
            at = name_at.checked_add(nul)?.checked_add(1)?;
        } else {
            // The path, then one to eight NULs padding the entry to a multiple of eight bytes.
            let nul = body.get(name_at..)?.iter().position(|&b| b == 0)?;
            let len = name_at.checked_sub(at)?.checked_add(nul)?;
            at = at.checked_add(len.checked_add(8)? & !7)?;
        }
    }
    while at < body.len() {
        let signature = body.get(at..at.checked_add(4)?)?;
        let size = usize::try_from(be_u32(body, at.checked_add(4)?)?).ok()?;
        let data_at = at.checked_add(8)?;
        let data_end = data_at.checked_add(size)?;
        let data = body.get(data_at..data_end)?;
        if signature == b"link" {
            let id = data.get(..format.id_len())?;
            if id.iter().all(|&b| b == 0) {
                return None;
            }
            let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
            return Some(format!("sharedindex.{hex}"));
        }
        at = data_end;
    }
    None
}

/// Read a file of the root's `.git` directory for the copy Git reads: only a regular file (never
/// through a symbolic link, never a FIFO or a device), of at most `cap` bytes, through the
/// handle that was checked. `what` names it in a reason.
fn read_repository_file(path: &Path, cap: u64, what: &str) -> Result<Vec<u8>, Fallback> {
    reader::read_capped(path, cap).map_err(|e| match e {
        ReadFailure::TooLarge => fallback(
            WalkReason::IndexTooLarge,
            format!("{what} is larger than the {cap} bytes left of the index cap"),
        ),
        ReadFailure::Io(_) => fallback(
            WalkReason::UnsupportedRepository,
            format!("{what} is not a regular file inside .git that can be read"),
        ),
    })
}

/// The `(major, minor)` of `git version` output (`git version 2.43.0`,
/// `git version 2.45.2.windows.1`).
fn parse_version(text: &str) -> Option<(u32, u32)> {
    let rest = text.trim().strip_prefix("git version ")?;
    let mut parts = rest.split('.');
    let number = |part: Option<&str>| -> Option<u32> {
        let digits: String = part?.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().ok()
    };
    Some((number(parts.next())?, number(parts.next())?))
}

/// The failure of a Git command as a reason to walk.
fn failed(e: &GitFailure, what: &str) -> Fallback {
    let reason = match e {
        GitFailure::TimedOut => WalkReason::TimedOut,
        GitFailure::TooMuchOutput => WalkReason::OutputTooLarge,
        GitFailure::Start(_) | GitFailure::Exit { .. } | GitFailure::Output(_) => {
            WalkReason::GitFailed
        }
    };
    fallback(reason, format!("{what} ({})", e.describe()))
}

/// The repository Git runs in: `HEAD`, `objects/`, `refs/`, a `config` that names the index's
/// object format, the copy of the index, and the copy of its shared part (file name and bytes)
/// when it is split. Removed when dropped.
fn scratch_repository(
    format: ObjectFormat,
    index: &[u8],
    shared: Option<&(String, Vec<u8>)>,
) -> io::Result<tempfile::TempDir> {
    let dir = tempfile::Builder::new()
        .prefix("hunterkai-git-")
        .tempdir()?;
    fs::create_dir(dir.path().join("objects"))?;
    fs::create_dir(dir.path().join("refs"))?;
    fs::write(dir.path().join("HEAD"), "ref: refs/heads/main\n")?;
    let config = match format {
        ObjectFormat::Sha1 => "[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
        ObjectFormat::Sha256 => {
            "[core]\n\trepositoryformatversion = 1\n\tbare = false\n\
             [extensions]\n\tobjectformat = sha256\n"
        }
    };
    fs::write(dir.path().join("config"), config)?;
    fs::write(dir.path().join("index"), index)?;
    if let Some((name, bytes)) = shared {
        fs::write(dir.path().join(name), bytes)?;
    }
    Ok(dir)
}

/// Settings for the listing, after the runner's own overrides: Git reads no ownership, case
/// folding or sparse-checkout setting of its own, and never makes the index sparse.
const LISTING_CONFIG: &[&str] = &[
    // Git runs in HunterKai's own repository, so no owner check applies.
    "safe.directory=*",
    "core.ignoreCase=false",
    "core.sparseCheckout=false",
    "index.sparse=false",
];

/// Read the paths the index of the repository at `root` (canonical) lists, within the bounds of the
/// walk they are for.
pub(crate) fn list(
    root: &Path,
    options: &GitListingOptions,
    limits: &Limits,
) -> Result<ListedPaths, Fallback> {
    if !options.enabled {
        return Err(fallback(
            WalkReason::TurnedOff,
            "the Git listing is turned off",
        ));
    }
    let git_dir = root.join(names::GIT_ENTRY);
    match fs::symlink_metadata(&git_dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            return Err(fallback(
                WalkReason::RepositoryElsewhere,
                "the .git at the scan root is a file or a link, so the repository lies outside \
                 the scanned tree",
            ));
        }
        Err(_) => {
            return Err(fallback(
                WalkReason::NoRepository,
                "the scan root holds no .git directory",
            ));
        }
    }
    let index_path = git_dir.join("index");
    match fs::symlink_metadata(&index_path) {
        Ok(meta) if meta.file_type().is_file() => {
            if meta.len() > options.max_index_bytes {
                return Err(fallback(
                    WalkReason::IndexTooLarge,
                    format!(
                        "the Git index is larger than {} bytes",
                        options.max_index_bytes
                    ),
                ));
            }
        }
        Ok(_) => {
            return Err(fallback(
                WalkReason::UnsupportedRepository,
                "the Git index is not a regular file",
            ));
        }
        Err(_) => {
            return Err(fallback(
                WalkReason::NoRepository,
                "the repository has no index (nothing was ever staged)",
            ));
        }
    }
    let format = object_format(&git_dir)?;
    let program = git::locate(options.git.as_deref(), root)
        .map_err(|why| fallback(WalkReason::GitNotFound, why))?;
    // Git reads copies: the index, and the shared part of a split index, which Git would
    // otherwise look for next to the index and open whatever it is.
    let index = read_repository_file(&index_path, options.max_index_bytes, "the Git index")?;
    let shared = match shared_index_name(&index, format) {
        Some(name) => {
            let left = options.max_index_bytes.saturating_sub(index.len() as u64);
            let bytes = read_repository_file(
                &git_dir.join(&name),
                left,
                "the shared part of the split Git index",
            )?;
            Some((name, bytes))
        }
        None => None,
    };
    let scratch = scratch_repository(format, &index, shared.as_ref()).map_err(|e| {
        fallback(
            WalkReason::GitFailed,
            format!("no temporary repository could be made for Git: {e}"),
        )
    })?;
    drop(shared);
    drop(index);
    // Git's directory and working directory are both the copy: Git never looks at the root.
    let deadline = Instant::now() + options.time_limit;
    let mut git = Git::new(&program, scratch.path(), deadline)
        .with_env("GIT_DIR", git::plain(scratch.path()));
    for setting in LISTING_CONFIG {
        git = git.with_config(*setting);
    }

    let version = git
        .run(&["version"], SHORT_ANSWER)
        .map_err(|e| failed(&e, "git did not tell its version"))?;
    let version = parse_version(&String::from_utf8_lossy(&version));
    if version.is_none_or(|v| v < MIN_GIT_VERSION) {
        let (major, minor) = MIN_GIT_VERSION;
        return Err(fallback(
            WalkReason::GitTooOld,
            format!("the Git program is older than {major}.{minor}, or its version is unknown"),
        ));
    }

    let listing = git
        .run(
            &["ls-files", "-z", "--stage", "--cached"],
            options.max_output_bytes,
        )
        .map_err(|e| failed(&e, "Git could not list the repository's index"))?;
    drop(scratch);
    ListedPaths::from_listing(&listing, limits).ok_or_else(|| {
        fallback(
            WalkReason::OutputTooLarge,
            format!("Git listed more than {} paths", limits.max_entries),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OID: &str = "0123456789abcdef0123456789abcdef01234567";

    fn listing(records: &[String]) -> Vec<u8> {
        let mut out = Vec::new();
        for r in records {
            out.extend_from_slice(r.as_bytes());
            out.push(0);
        }
        out
    }

    #[test]
    fn staged_records_split_and_other_shapes_are_bare_paths() {
        let tracked = format!("100644 {OID} 0\tsrc/app.py");
        assert_eq!(
            split_record(tracked.as_bytes()),
            (Some(b"100644".as_slice()), b"src/app.py".as_slice())
        );
        let conflict = format!("100755 {} 3\tbin/run", "a".repeat(64));
        assert_eq!(split_record(conflict.as_bytes()).1, b"bin/run");
        for other in [
            "src/new.py",
            "100644 nothex 0\tx",
            "10064 abc 0\tx",
            "100644 0123 0\tx",
        ] {
            assert_eq!(
                split_record(other.as_bytes()),
                (None, other.as_bytes()),
                "{other}"
            );
        }
    }

    fn listed(records: &[String]) -> ListedPaths {
        ListedPaths::from_listing(&listing(records), &Limits::default()).unwrap()
    }

    #[test]
    fn listed_files_and_the_directories_holding_them_are_known() {
        let index = listed(&[
            format!("100644 {OID} 0\tsrc/App/main.py"),
            format!("160000 {OID} 0\tmods/sub"),
            "bare/deep/new.js".to_string(),
            "inner/".to_string(),
            format!("100644 {OID} 0\tREADME.md"),
            format!("100644 {OID} 0\tsrc/App/view.py"),
        ]);
        assert_eq!(index.paths, 6);
        for held in ["src", "src/app", "SRC/APP", "mods", "bare", "bare/deep"] {
            assert_eq!(index.holds(held), Held::Paths, "{held}");
        }
        // A submodule's entry, and a path with a final `/` (only a crafted index holds one), are
        // one entry each: everything inside them counts.
        for unit in ["mods/sub", "mods/sub/x", "inner", "inner/node_modules/a"] {
            assert_eq!(index.holds(unit), Held::Everything, "{unit}");
            assert!(index.lists(unit), "{unit}");
        }
        for not_held in [
            "",
            "node_modules",
            "src/app/main.py",
            "src/app/main.py/x",
            "mods/other",
            "srcx",
            ".git",
        ] {
            assert_eq!(index.holds(not_held), Held::Nothing, "{not_held}");
        }
        for file in [
            "src/App/main.py",
            "src/app/VIEW.py",
            "bare/deep/new.js",
            "readme.md",
        ] {
            assert!(index.lists(file), "{file}");
        }
        for other in [
            "",
            "src",
            "src/App",
            "src/App/other.py",
            "main.py",
            "App/main.py",
        ] {
            assert!(!index.lists(other), "{other}");
        }
    }

    #[test]
    fn paths_that_name_nothing_the_walk_finds_are_left_out() {
        let index = listed(&[
            format!("100644 {OID} 0\t../outside/x.py"),
            format!("100644 {OID} 0\t/etc/passwd"),
            format!("100644 {OID} 0\ta/../b/c.py"),
            format!("100644 {OID} 0\tq//r.py"),
            format!("100644 {OID} 0\t./s/t.py"),
            format!("100644 {OID} 0\t{}/x", "d".repeat(MAX_PATH_BYTES)),
        ]);
        assert!(
            index.dirs.is_empty() && index.files.is_empty() && index.units.is_empty(),
            "{index:?}"
        );
        assert_eq!(index.paths, 6);
        // A name that is not Unicode matches no path of the walk, but the directory above it holds
        // a file of the repository all the same.
        let mut raw = format!("100644 {OID} 0\t").into_bytes();
        raw.extend_from_slice(b"build/bad\xff.py\0");
        let index = ListedPaths::from_listing(&raw, &Limits::default()).unwrap();
        assert_eq!(index.holds("build"), Held::Paths);
        assert!(!index.lists("build/bad\u{fffd}.py"));
    }

    /// The memory of a listing stays in proportion to its size, however deep its paths are.
    #[test]
    fn deep_paths_take_memory_in_proportion_to_their_length() {
        let limits = Limits {
            max_dir_depth: 40,
            ..Limits::default()
        };
        let records: Vec<String> = (0..50)
            .map(|i| format!("top{i}/{}x.py", "d/".repeat(1_900)))
            .collect();
        let index = ListedPaths::from_listing(&listing(&records), &limits).unwrap();
        assert_eq!((index.files.len(), index.dirs.len()), (50, 50 * 40));
        // The deepest directory the walk lists is known, and those above it.
        let deepest = format!("top7/{}d", "d/".repeat(38));
        assert_eq!(index.holds(&deepest), Held::Paths);
        assert_eq!(index.holds("top7"), Held::Paths);
        assert!(index.lists(&records[7]));
    }

    #[test]
    fn a_listing_beyond_the_path_bound_is_refused() {
        let records: Vec<String> = (0..5).map(|i| format!("f{i}.py")).collect();
        let read = |listing: &[u8], max_entries| {
            let limits = Limits {
                max_entries,
                ..Limits::default()
            };
            ListedPaths::from_listing(listing, &limits)
        };
        assert!(read(&listing(&records), 4).is_none());
        assert!(read(&listing(&records), 5).is_some());
        assert_eq!(read(b"", 0).map(|d| d.paths), Some(0));
    }

    #[test]
    fn object_formats_are_read_from_the_configuration_text() {
        assert_eq!(object_format_of(""), Ok(ObjectFormat::Sha1));
        assert_eq!(
            object_format_of("[core]\n\tbare = false\n"),
            Ok(ObjectFormat::Sha1)
        );
        assert_eq!(
            object_format_of(
                "[core]\nrepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256 ; x\n"
            ),
            Ok(ObjectFormat::Sha256)
        );
        assert_eq!(
            object_format_of("[Extensions] objectformat = \"SHA1\"\n"),
            Ok(ObjectFormat::Sha1)
        );
        // Another section's key of that name is not the object format.
        assert_eq!(
            object_format_of("[core]\nobjectformat = sha256\n"),
            Ok(ObjectFormat::Sha1)
        );
        assert!(object_format_of("[extensions]\nobjectformat = md5\n").is_err());
        assert!(object_format_of("[extensions\nobjectformat = sha256\n").is_err());
    }

    /// An index of `version` holding `paths` (zero stat data and object ids; `extended` sets the
    /// extended flag on each), then `extensions` (signature, data) and a zero checksum, laid out
    /// as Git's index format describes.
    fn index_bytes(
        version: u32,
        format: ObjectFormat,
        paths: &[&str],
        extended: bool,
        extensions: &[(&[u8; 4], Vec<u8>)],
    ) -> Vec<u8> {
        let mut out = b"DIRC".to_vec();
        out.extend_from_slice(&version.to_be_bytes());
        out.extend_from_slice(&(paths.len() as u32).to_be_bytes());
        for (i, path) in paths.iter().enumerate() {
            let start = out.len();
            out.extend_from_slice(&[0u8; 40]);
            out.extend_from_slice(&vec![0u8; format.id_len()]);
            let mut flags = path.len().min(0xFFF) as u16;
            if extended {
                flags |= 0x4000;
            }
            out.extend_from_slice(&flags.to_be_bytes());
            if extended {
                out.extend_from_slice(&[0, 0]);
            }
            if version == 4 {
                // One-byte and two-byte varints (how much of the previous path is kept).
                if i % 2 == 0 {
                    out.push(0);
                } else {
                    out.extend_from_slice(&[0x80, 0x01]);
                }
                out.extend_from_slice(path.as_bytes());
                out.push(0);
            } else {
                out.extend_from_slice(path.as_bytes());
                let len = out.len() - start;
                out.resize(start + ((len + 8) & !7), 0);
            }
        }
        for (signature, data) in extensions {
            out.extend_from_slice(*signature);
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(data);
        }
        out.extend_from_slice(&vec![0u8; format.id_len()]);
        out
    }

    /// A `link` extension naming the shared index `id` (no bitmaps).
    fn link(id: &[u8]) -> (&'static [u8; 4], Vec<u8>) {
        let mut data = id.to_vec();
        data.extend_from_slice(&[0u8; 12]);
        (b"link", data)
    }

    #[test]
    fn the_shared_index_of_a_split_index_is_named_by_its_link_extension() {
        let paths = [
            "a.py",
            "node_modules/x/index.js",
            "src/a/very/long/path/name.ts",
        ];
        let id = [0xabu8; 20];
        let name = format!("sharedindex.{}", "ab".repeat(20));
        let tree = (b"TREE", vec![1u8; 37]);
        for version in [2, 3, 4] {
            for extended in [false, true] {
                if version == 2 && extended {
                    continue;
                }
                let bytes = index_bytes(
                    version,
                    ObjectFormat::Sha1,
                    &paths,
                    extended,
                    &[tree.clone(), link(&id)],
                );
                assert_eq!(
                    shared_index_name(&bytes, ObjectFormat::Sha1).as_deref(),
                    Some(name.as_str()),
                    "version {version}, extended {extended}"
                );
            }
        }
        let sha256 = index_bytes(2, ObjectFormat::Sha256, &paths, false, &[link(&[0x0f; 32])]);
        assert_eq!(
            shared_index_name(&sha256, ObjectFormat::Sha256),
            Some(format!("sharedindex.{}", "0f".repeat(32)))
        );
        // No link, or a link to no shared index: nothing to copy.
        let plain = index_bytes(
            2,
            ObjectFormat::Sha1,
            &paths,
            false,
            std::slice::from_ref(&tree),
        );
        assert_eq!(shared_index_name(&plain, ObjectFormat::Sha1), None);
        let unlinked = index_bytes(2, ObjectFormat::Sha1, &paths, false, &[link(&[0; 20])]);
        assert_eq!(shared_index_name(&unlinked, ObjectFormat::Sha1), None);
        let empty = index_bytes(2, ObjectFormat::Sha1, &[], false, &[link(&id)]);
        assert_eq!(
            shared_index_name(&empty, ObjectFormat::Sha1).as_deref(),
            Some(name.as_str())
        );
    }

    #[test]
    fn a_damaged_or_hostile_index_names_no_shared_index_and_never_panics() {
        let id = [0x11u8; 20];
        let good = index_bytes(4, ObjectFormat::Sha1, &["a", "b/c"], true, &[link(&id)]);
        assert!(shared_index_name(&good, ObjectFormat::Sha1).is_some());
        // Every truncation, read with either id length.
        for n in 0..good.len() {
            let cut = good.get(..n).unwrap();
            let named = shared_index_name(cut, ObjectFormat::Sha1);
            assert!(
                named
                    .as_deref()
                    .is_none_or(|s| s.starts_with("sharedindex.")
                        && s.len() == 12 + 40
                        && s.bytes().skip(12).all(|b| b.is_ascii_hexdigit())),
                "{named:?}"
            );
            let _ = shared_index_name(cut, ObjectFormat::Sha256);
        }
        let mut wrong = good.clone();
        wrong[..4].copy_from_slice(b"DIRX");
        assert_eq!(shared_index_name(&wrong, ObjectFormat::Sha1), None);
        for version in [0u32, 1, 5, u32::MAX] {
            let mut other = good.clone();
            other[4..8].copy_from_slice(&version.to_be_bytes());
            assert_eq!(
                shared_index_name(&other, ObjectFormat::Sha1),
                None,
                "{version}"
            );
        }
        // An entry count far beyond the bytes, an extension longer than the index, and a path
        // with no end: the reading stops at the end of the bytes.
        let mut many = good.clone();
        many[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(shared_index_name(&many, ObjectFormat::Sha1), None);
        let mut long = index_bytes(2, ObjectFormat::Sha1, &["a"], false, &[link(&id)]);
        let ext_at = long.len() - 20 - 32 - 8;
        long[ext_at + 4..ext_at + 8].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(shared_index_name(&long, ObjectFormat::Sha1), None);
        let mut endless = b"DIRC".to_vec();
        endless.extend_from_slice(&2u32.to_be_bytes());
        endless.extend_from_slice(&1u32.to_be_bytes());
        endless.extend_from_slice(&[0x41u8; 200]);
        assert_eq!(shared_index_name(&endless, ObjectFormat::Sha1), None);
    }

    #[test]
    fn versions_parse() {
        assert_eq!(parse_version("git version 2.43.0\n"), Some((2, 43)));
        assert_eq!(parse_version("git version 2.45.2.windows.1"), Some((2, 45)));
        assert_eq!(parse_version("git version 2.32.0-rc1"), Some((2, 32)));
        assert_eq!(parse_version("git version 3"), None);
        assert_eq!(parse_version("something else"), None);
        assert!(parse_version("git version 2.31.9").unwrap() < MIN_GIT_VERSION);
    }

    #[test]
    fn every_reason_has_a_code_and_a_state() {
        let all = [
            WalkReason::TurnedOff,
            WalkReason::NoRepository,
            WalkReason::RepositoryElsewhere,
            WalkReason::UnsupportedRepository,
            WalkReason::GitNotFound,
            WalkReason::GitTooOld,
            WalkReason::GitFailed,
            WalkReason::TimedOut,
            WalkReason::OutputTooLarge,
            WalkReason::IndexTooLarge,
        ];
        let codes: HashSet<&str> = all.iter().map(|r| r.code()).collect();
        assert_eq!(codes.len(), all.len());
        for r in all {
            assert!(["skipped", "unavailable", "capped"].contains(&r.state()));
            let walked = GitListing::Walked {
                reason: r,
                detail: "why".into(),
            };
            let rows = walked.layer_rows();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].name, format!("universe:git:{}", r.code()));
            assert_eq!(
                walked.fallback_message().is_some(),
                r.state() != "skipped",
                "{r:?}"
            );
        }
        let listed = GitListing::Listed {
            paths: 7,
            uncounted_dirs: 2,
        };
        let rows = listed.layer_rows();
        assert_eq!(
            rows.iter()
                .map(|r| (r.name.as_str(), r.state.as_str(), r.work))
                .collect::<Vec<_>>(),
            vec![(LAYER_GIT, "ran", 7), (LAYER_UNCOUNTED, "ran", 2)]
        );
        assert!(listed.fallback_message().is_none());
    }
}
