//! The file universe: every file under the scan root, each with exactly one ledger row.
//!
//! [`enumerate`] walks the root and returns a [`Universe`]: one [`UniverseFile`] for every file
//! and one [`DirRow`] for every directory skipped as a whole (with the number of files under
//! it). A file whose [`status`](UniverseFile::status) is `None` waits for a later stage (parse,
//! lower, analyse) to give it its final status; every other file already carries its final
//! row. Nothing is dropped silently: a file that is skipped, unreadable or beyond a bound still
//! has a row that says why, and [`Universe::to_ledger`] feeds the
//! [coverage ledger](hunterkai_core::ledger::CoverageLedger), whose conservation check then holds.
//!
//! # Rules
//!
//! A directory (other than the root) becomes one directory row, in this order of precedence:
//!
//! | Directory | Row |
//! |---|---|
//! | named `.git`, `.hg` or `.svn` | `vcs-metadata` |
//! | matched by a user exclude ([`ScanConfig::excludes`]) | `user-exclude` |
//! | holds a `.git` *file* that is a `gitdir:` pointer (a submodule or linked worktree) | `submodule` |
//! | named like a package directory ([`names::VENDORED_DIRS`]), or a virtual environment (`pyvenv.cfg` next to an activation script) | `vendored`, unless [`ScanConfig::include_vendored`] is set |
//! | ignored by `.gitignore` or `.git/info/exclude`, and holding no file of the repository | `git-ignored` |
//!
//! Any other directory is entered. Every other entry gets a file row, in this order:
//!
//! | Entry | Status |
//! |---|---|
//! | named `.git` (a gitdir pointer at the root, or a stray file) | skipped: `vcs-metadata` |
//! | matched by a user exclude | skipped: `user-exclude` |
//! | a symbolic link (never followed) | skipped: `symlink`, or `out-of-tree-symlink` when it resolves outside the root; capped once the walk's link-resolution budget is spent |
//! | ignored by an ignore file, and not a file of the repository | skipped: `git-ignored` |
//! | a FIFO, socket or device (never opened) | skipped: `unreadable` |
//! | larger than [`ScanConfig::max_file_bytes`] (not read) | skipped: `too-large` |
//! | a template or infrastructure-as-code file | not analysed |
//! | any other kind HunterKai does not analyse, or type declarations | skipped: `unsupported-language` |
//! | cannot be read | skipped: `unreadable` |
//! | a Git LFS pointer | skipped: `lfs-pointer` |
//! | a NUL byte in the first 8 KiB (in source code, only one that stands where nothing but code can be: [`sniff::starts_as_binary`]) | skipped: `binary` |
//! | minified JavaScript or TypeScript ([`sniff::looks_minified`]), or the output of a JavaScript bundler: packed code with the bundler's own loading code in it ([`sniff::is_bundler_output`]), in a file with a content hash in its name | skipped: `minified` |
//! | source code, workflow, configuration, manifest or lockfile | `None`: a later stage decides |
//!
//! The kind comes from [`FileKind::from_path`]; an extensionless file whose `#!` line names
//! Python or Node is refined to source code, also when an ignore rule leaves it out: the reports
//! name the source files such rules hide. A banner comment ("generated, do not edit") or a
//! test-like path never makes a file skipped, because both are chosen by whoever writes the
//! code: they only set [`FileFlags`]. Hidden files are included like any other file. Marker
//! files are checked for the same reason: a `.git` file marks a submodule only when it is a
//! gitdir pointer (the only kind Git writes; Git also refuses to commit a file named `.git`),
//! and `pyvenv.cfg` marks a virtual environment only next to an activation script, so a stray
//! marker hides nothing. Whoever controls the whole tree can still plant both halves, which is
//! why every skipped directory is a visible row with its file count, never a silent drop.
//!
//! Code committed into a package directory (`node_modules`, say) is counted as `vendored`: a
//! visible row.
//!
//! # Git's listing and ignored files
//!
//! The universe is a filesystem walk. When the scan root is the top of a Git working tree, it
//! first reads which paths the repository tracks from a copy of its index (see [`listing`]), and
//! the universe's [`kind`](Universe::kind) is [`UniverseKind::Git`]. That decides two things:
//!
//! * No ignore rule applies to a file the repository tracks. Whoever writes a change also writes
//!   its ignore files, so a rule that matches a committed file must not hide it.
//! * A directory the walk skips as a whole that holds no tracked path, and in which Git would list
//!   no untracked file either (the repository's `.git`, or a directory the ignore files ignore:
//!   installed dependencies, build output), is one row whose files are not counted
//!   ([`DirRow::uncounted`]): it is never listed.
//!
//! When the root is not such a working tree, or Git fails or reaches a bound, the walk alone
//! builds the universe and [`Universe::git`] says why ([`GitListing::Walked`]);
//! [`GitListing::layer_rows`] gives the ledger row either way. Nothing then says which ignored
//! files belong to the repository. A trusted scan ([`ScanConfig::trusted`]) applies the ignore
//! rules; an untrusted one analyses every source file they match, and leaves out only the other
//! files.
//!
//! Directories that cannot be listed, that lie deeper than [`Limits::max_dir_depth`], that are
//! their own ancestor, or that were not reached before [`Limits::max_entries`] entries were
//! listed are one row each, flagged [`FileFlags::directory`], with status skipped
//! (`unreadable`) or capped.
//!
//! # Safety
//!
//! The walk never follows a symbolic link (or Windows junction), never opens anything but a
//! regular file, never reads or even examines a path outside the root (a link is resolved
//! component by component inside the root only, so a link to a network path cannot make the
//! system connect anywhere), never runs anything of the tree and never uses the network. Only
//! ignore files inside the root are read; the user's global Git configuration is not, so the universe
//! depends on the tree, the repository's index and the [`ScanConfig`] alone. Git itself runs in a
//! scrubbed environment, in a repository of HunterKai's own holding a copy of the index, and reads
//! nothing but that repository and its own program: no path of the scanned tree ([`listing`]);
//! nothing is ever read because the index or Git's output names it.
//!
//! # Determinism
//!
//! Directories are listed in name order, files are classified independently of each other, and
//! the output is sorted by path: the same tree and configuration give the same universe,
//! whatever the number of threads. Names that are not valid Unicode are rendered lossily
//! (flagged [`FileFlags::non_utf8_name`]) and made unique within their directory, so paths
//! never collide.
//!
//! # Performance
//!
//! Each directory costs one metadata call (so that a directory swapped for a link is never
//! entered) and one listing, and each entry one metadata call at most (a symbolic link a few
//! more, within a budget). Skipped directories are only counted: once the rest of the tree is
//! walked, the directories inside them are counted on a thread pool, one subtree per task, and
//! merged in walk order (so the result, entry bound included, is the one a single thread gives).
//! Only files of a kind a later stage analyses are read in full (besides ignore files, and the
//! first bytes of extensionless files for a `#!` line), each one once, capped, sniffed and
//! hashed (BLAKE3) on a thread pool of [`read_threads`] threads (the scan's thread count when it
//! gives one, otherwise one per core). The time therefore grows with the number of files and
//! the bytes read, and a large installed-dependency directory costs one listing per subdirectory,
//! spread over the threads. The walk keeps paths and hashes, never contents, in memory.
//!
//! Counting the installed dependencies is most of the walk's time, and where opening a directory
//! is slow (a busy disk, a cold cache, a file-system filter that inspects every directory opened)
//! it is most of a scan's time. Git's listing removes it: a dependency directory that the ignore
//! files ignore, and that holds no tracked file, is listed once, to tell what it is, and never
//! counted. The listing costs two Git processes (`git version` and `git ls-files --cached`,
//! which reads only the index) and a copy of the index. To measure a tree, with and without
//! Git's listing (the example prints counts only):
//!
//! ```text
//! cargo run --release -p hunterkai-universe --example enumerate -- <directory> [--walk]
//! ```
//!
//! # Changed files
//!
//! [`changes`] gives a diff scan its change set: which files of the universe changed relative to
//! a Git base revision (and which lines), or which files a CI system's list names. It reads Git
//! history in a scrubbed environment and never lets the repository run a program.

pub mod changes;
mod classify;
mod exclude;
mod git;
pub mod ignores;
mod links;
pub mod listing;
pub mod names;
pub mod packed;
mod reader;
mod repository;
pub mod sniff;
mod walk;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use hunterkai_core::FileKind;
use hunterkai_core::config::ScanConfig;
use hunterkai_core::hash::content_hash;
use hunterkai_core::ledger::{CoverageLedger, DirRow, FileRow, FileStatus, SkipRule};
use serde::Serialize;

pub use classify::{NOT_ANALYSED_IAC, NOT_ANALYSED_TEMPLATE, read_threads};
pub use hunterkai_core::ledger::UniverseKind;
pub use ignores::{IgnoreFile, IgnoreFileState};
pub use listing::{GitListing, GitListingOptions, WalkReason};

/// Default for [`Limits::max_entries`].
pub const DEFAULT_MAX_ENTRIES: u64 = 2_000_000;

/// Default for [`Limits::max_dir_depth`].
pub const DEFAULT_MAX_DIR_DEPTH: u32 = 256;

/// Default for [`Limits::max_link_probes`].
pub const DEFAULT_MAX_LINK_PROBES: u64 = 1_000_000;

/// Default for [`Limits::max_ignore_bytes`]: far more than a repository usually holds.
pub const DEFAULT_MAX_IGNORE_BYTES: u64 = 2 * 1024 * 1024;

/// No file larger than this is ever read, whatever [`ScanConfig::max_file_bytes`] says.
pub const MAX_READ_BYTES: u64 = 1024 * 1024 * 1024;

/// Work bounds of the walk. A bound that is hit never loops or fails: it writes capped rows,
/// or (for ignore files) leaves files analysed and records why.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Limits {
    /// The most directory entries the walk lists, counting files, links and directories,
    /// including those counted inside skipped directories (which are listed after the rest of
    /// the tree). When the next directory would go over, it and every directory not listed yet
    /// become capped rows.
    pub max_entries: u64,
    /// The deepest directory nesting below the root that is listed; deeper directories become
    /// capped rows.
    pub max_dir_depth: u32,
    /// File-system probes the walk may spend on telling where symbolic links lead. Once spent,
    /// each further link is a capped row. (A single link also stops, and counts as leaving the
    /// tree, after 40 hops or 256 probes, as a loop would.)
    pub max_link_probes: u64,
    /// Bytes of ignore files the walk reads and compiles, over all of them: each file that is
    /// compiled costs its size plus [`ignores::IGNORE_FILE_BASE_COST`], whether or not its
    /// patterns could be applied (see [`ignores`] for why the cost is in bytes). An ignore
    /// file that does not fit is not read or applied: the files it would hide are analysed,
    /// and its state is [`OverBudget`](IgnoreFileState::OverBudget).
    pub max_ignore_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_entries: DEFAULT_MAX_ENTRIES,
            max_dir_depth: DEFAULT_MAX_DIR_DEPTH,
            max_link_probes: DEFAULT_MAX_LINK_PROBES,
            max_ignore_bytes: DEFAULT_MAX_IGNORE_BYTES,
        }
    }
}

/// How a universe is built: the walk's bounds and whether Git's listing guides it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UniverseOptions {
    pub limits: Limits,
    pub git: GitListingOptions,
}

/// Why a universe could not be built at all. Problems with single files or directories are
/// never errors: they are rows.
#[derive(Debug, thiserror::Error)]
pub enum UniverseError {
    /// The root does not exist or could not be resolved or listed.
    #[error("cannot open the scan root {path:?}: {source}")]
    Root {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    /// The root is not a directory.
    #[error("the scan root {0:?} is not a directory")]
    NotADirectory(PathBuf),
    /// A user exclude pattern is not a valid glob.
    #[error("invalid exclude pattern {pattern:?}: {reason}")]
    BadExclude { pattern: String, reason: String },
}

/// Facts the walk noticed about a file. Informational: no flag ever makes a file skipped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize)]
pub struct FileFlags {
    /// A component of the name was not valid Unicode; the path is a lossy rendering (made
    /// unique within its directory).
    #[serde(skip_serializing_if = "is_false")]
    pub non_utf8_name: bool,
    /// The row stands for a whole directory that was not listed (unreadable, too deep, a loop,
    /// or beyond the entry bound).
    #[serde(skip_serializing_if = "is_false")]
    pub directory: bool,
    /// A component of the path starts with a dot.
    #[serde(skip_serializing_if = "is_false")]
    pub hidden: bool,
    /// Inside a vendored directory that is analysed because `include_vendored` is set.
    #[serde(skip_serializing_if = "is_false")]
    pub vendored: bool,
    /// The path looks like test code ([`names::is_test_path`]).
    #[serde(skip_serializing_if = "is_false")]
    pub test_path: bool,
    /// The first bytes carry a generated-code banner ([`sniff::has_generated_banner`]).
    #[serde(skip_serializing_if = "is_false")]
    pub generated_banner: bool,
    /// Code outside the JavaScript family with the shape of minified code; analysed anyway.
    #[serde(skip_serializing_if = "is_false")]
    pub minified_shape: bool,
    /// The kind comes from a `#!` line, not from the file name.
    #[serde(skip_serializing_if = "is_false")]
    pub kind_from_shebang: bool,
    /// A regular file larger than [`ScanConfig::max_file_bytes`] (and never more than
    /// [`MAX_READ_BYTES`]): [`read`] refuses it whatever its status, so a file that is skipped
    /// for another reason (ignored, excluded) is never loaded whole either.
    #[serde(skip_serializing_if = "is_false")]
    pub too_large: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// One file of the universe (or one directory that could not be listed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UniverseFile {
    /// Repository-relative path, forward slashes. Unique within the universe.
    pub path: String,
    /// Where to read it. Not serialised: absolute paths stay on this machine.
    #[serde(skip)]
    pub abs: PathBuf,
    pub kind: FileKind,
    /// Size in bytes (for a file that was read, the number of bytes read and hashed).
    pub size: u64,
    /// [`content_hash`](hunterkai_core::hash::content_hash) (LF-normalised BLAKE3) of the content,
    /// for every file that was read.
    pub hash: Option<String>,
    /// `None`: a later stage analyses the file and decides its status. `Some`: the final status.
    pub status: Option<FileStatus>,
    pub flags: FileFlags,
}

impl UniverseFile {
    /// True when a later stage decides this file's status.
    pub fn is_pending(&self) -> bool {
        self.status.is_none()
    }

    /// The ledger row of this file with the given status.
    pub fn row(&self, status: FileStatus) -> FileRow {
        FileRow {
            path: self.path.clone(),
            kind: self.kind,
            size: self.size,
            hash: self.hash.clone(),
            status,
        }
    }

    /// The ledger row when the status is already final.
    pub fn final_row(&self) -> Option<FileRow> {
        self.status.clone().map(|s| self.row(s))
    }

    /// Read the content; see [`read`].
    pub fn read(&self) -> io::Result<Vec<u8>> {
        read(self)
    }
}

/// Every file under a scan root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Universe {
    /// The canonical scan root. Not serialised: absolute paths stay on this machine.
    #[serde(skip)]
    pub root: PathBuf,
    /// Where the file list came from: [`UniverseKind::Git`] when Git's listing guided the walk.
    pub kind: UniverseKind,
    /// One entry per file, sorted by path.
    pub files: Vec<UniverseFile>,
    /// Directories skipped as a whole, sorted by path.
    pub skipped_dirs: Vec<DirRow>,
    /// The ignore files the walk met and whether they were applied, sorted by path.
    pub ignore_files: Vec<IgnoreFile>,
    /// Whether Git's listing guided the walk, or why the walk ran alone.
    pub git: GitListing,
}

impl Universe {
    /// The files a later stage analyses, in path order.
    pub fn pending(&self) -> impl Iterator<Item = &UniverseFile> + '_ {
        self.files.iter().filter(|f| f.is_pending())
    }

    /// The file with this repository-relative path.
    pub fn get(&self, path: &str) -> Option<&UniverseFile> {
        self.files
            .binary_search_by(|f| f.path.as_str().cmp(path))
            .ok()
            .and_then(|i| self.files.get(i))
    }

    /// True when every file under the root has a row or is counted in a skipped directory: no
    /// directory was left unlisted (unreadable, too deep, a loop, or beyond the entry bound) or
    /// uncounted ([`DirRow::uncounted`]).
    pub fn is_complete(&self) -> bool {
        !self.files.iter().any(|f| f.flags.directory)
            && !self.skipped_dirs.iter().any(|d| d.uncounted)
    }

    /// The number of files in the universe: file rows plus files counted in skipped directories.
    pub fn file_count(&self) -> u64 {
        self.files.len() as u64 + self.skipped_dirs.iter().map(|d| d.files).sum::<u64>()
    }

    /// One ledger row per file, in path order. Files with a final status keep it; `pending`
    /// gives the status of every other file.
    pub fn to_rows<F>(&self, mut pending: F) -> Vec<FileRow>
    where
        F: FnMut(&UniverseFile) -> FileStatus,
    {
        self.files
            .iter()
            .map(|f| match &f.status {
                Some(status) => f.row(status.clone()),
                None => f.row(pending(f)),
            })
            .collect()
    }

    /// A coverage ledger holding this universe: its kind, its file rows (see [`to_rows`]), its
    /// directory rows and the recomputed totals. The other sections stay empty for later stages.
    ///
    /// [`to_rows`]: Universe::to_rows
    pub fn to_ledger<F>(&self, pending: F) -> CoverageLedger
    where
        F: FnMut(&UniverseFile) -> FileStatus,
    {
        let mut ledger = CoverageLedger {
            schema: hunterkai_core::SCHEMA_VERSION.to_owned(),
            universe: self.kind,
            files: self.to_rows(pending),
            skipped_dirs: self.skipped_dirs.clone(),
            ..CoverageLedger::default()
        };
        ledger.recompute_totals();
        ledger
    }
}

/// Enumerate the files under `root` with the default [`UniverseOptions`]: the default
/// [`Limits`], and Git's listing when the root is the top of a Git working tree.
pub fn enumerate(root: &Path, cfg: &ScanConfig) -> Result<Universe, UniverseError> {
    enumerate_with_options(root, cfg, &UniverseOptions::default())
}

/// Enumerate the files under `root` within `limits`, with Git's listing when the root is the top
/// of a Git working tree.
pub fn enumerate_with(
    root: &Path,
    cfg: &ScanConfig,
    limits: &Limits,
) -> Result<Universe, UniverseError> {
    let options = UniverseOptions {
        limits: *limits,
        ..UniverseOptions::default()
    };
    enumerate_with_options(root, cfg, &options)
}

/// Enumerate the files under `root`.
///
/// Fails only when the root cannot be opened as a directory or an exclude pattern is invalid;
/// everything else is a row of the universe. Git's listing, when it applies and works, says
/// which ignored files the repository tracks and which skipped directories hold none of its files
/// ([`listing`]); when it does not, the walk runs alone and [`Universe::git`] says why.
pub fn enumerate_with_options(
    root: &Path,
    cfg: &ScanConfig,
    options: &UniverseOptions,
) -> Result<Universe, UniverseError> {
    let excludes = exclude::Excludes::new(&cfg.excludes)?;
    let root_error = |source| UniverseError::Root {
        path: root.to_path_buf(),
        source,
    };
    let canonical = fs::canonicalize(root).map_err(root_error)?;
    if !fs::metadata(&canonical).map_err(root_error)?.is_dir() {
        return Err(UniverseError::NotADirectory(root.to_path_buf()));
    }
    let limits = options.limits;
    let repo = listing::list(&canonical, &options.git, &limits);
    let found =
        walk::walk(&canonical, cfg, limits, &excludes, repo.as_ref().ok()).map_err(root_error)?;
    let (kind, git) = match repo {
        Ok(dirs) => (
            UniverseKind::Git,
            GitListing::Listed {
                paths: dirs.paths,
                uncounted_dirs: found.uncounted,
            },
        ),
        Err(why) => (
            UniverseKind::Filesystem,
            GitListing::Walked {
                reason: why.reason,
                detail: why.detail,
            },
        ),
    };
    let mut files = classify::classify_all(found.entries, cfg);
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let mut skipped_dirs = found.dirs;
    skipped_dirs.sort_by(|a, b| a.path.cmp(&b.path));
    let mut ignore_files = found.ignore_files;
    ignore_files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(Universe {
        root: canonical,
        kind,
        files,
        skipped_dirs,
        ignore_files,
        git,
    })
}

/// Read a file of the universe.
///
/// The read never follows a symbolic link, never opens a special file and is capped at the size
/// recorded when the universe was built, which is never more than the configured
/// [`ScanConfig::max_file_bytes`]: a larger file is flagged [`FileFlags::too_large`] and
/// refused whatever its status. It also fails for a row that stands for a directory or a link,
/// and, with [`io::ErrorKind::InvalidData`], for a file that changed since it was enumerated:
/// when the universe recorded a hash, the bytes returned have that same (LF-normalised) hash,
/// so everything derived from them agrees with the ledger.
pub fn read(file: &UniverseFile) -> io::Result<Vec<u8>> {
    let refuse = |why: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, why.to_owned()));
    if file.flags.directory {
        return refuse("the row stands for a directory");
    }
    if file.flags.too_large
        || matches!(
            file.status,
            Some(FileStatus::Skipped {
                rule: SkipRule::TooLarge
            })
        )
    {
        return refuse("the file is larger than the configured cap");
    }
    if matches!(
        file.status,
        Some(FileStatus::Skipped {
            rule: SkipRule::Symlink | SkipRule::OutOfTreeSymlink
        })
    ) {
        return refuse("symbolic links are never read");
    }
    let content = reader::read_capped(&file.abs, file.size).map_err(|e| match e {
        reader::ReadFailure::TooLarge => io::Error::new(
            io::ErrorKind::InvalidData,
            "the file grew after the universe was built",
        ),
        reader::ReadFailure::Io(e) => e,
    })?;
    if let Some(expected) = &file.hash
        && content_hash(&content) != *expected
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the file changed after the universe was built",
        ));
    }
    Ok(content)
}
