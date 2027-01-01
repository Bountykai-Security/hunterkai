//! The directory walk: one explicit stack, no recursion, no symbolic link followed.
//!
//! Each directory is listed once. Its entries are sorted by name, then every entry gets exactly
//! one outcome: a subdirectory is pushed on the stack, and any other entry becomes a row (final,
//! or left for [`classify`](crate::classify) when it is a regular file). When a directory is
//! taken off the stack, its own listing decides what it is (a submodule holds a `.git` file, a
//! virtual environment holds `pyvenv.cfg`), so a directory skipped as a whole becomes one
//! [`DirRow`] whose files are counted by listing, never read.
//!
//! The directories inside skipped directories (dependency trees such as `node_modules` hold most
//! of a large repository's files) are counted once the rest of the tree is walked, on several
//! threads, one subtree per task. The result does not depend on the threads: the counts are
//! merged in walk order, and should the entry bound be reached, the subtree that reaches it is
//! counted again alone with exactly the entries left, as a single thread would have.
//!
//! Given the paths of the repository's index ([`ListedPaths`]), no ignore rule applies to a path
//! the index lists, and a directory skipped as a whole that holds no file of the repository is not
//! counted: its row is marked [`DirRow::uncounted`] and nothing inside it is listed. Without an
//! index, an untrusted scan analyses the source files an ignore rule matches ([`crate::listing`]
//! has the exact rules).

use std::ffi::OsString;
use std::fs::{self, DirEntry, FileType};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rayon::prelude::*;

use hunterkai_core::FileKind;
use hunterkai_core::config::ScanConfig;
use hunterkai_core::ledger::{DirRow, FileStatus, SkipRule};

use crate::classify;
use crate::exclude::Excludes;
use crate::ignores::{self, IgnoreFile, IgnoreFileState, IgnoreStack};
use crate::links::{self, LinkClass};
use crate::listing::{Held, ListedPaths};
use crate::names::{self, ListedName};
use crate::{FileFlags, Limits, reader};

/// Stage name written in the `capped` rows of the walk.
pub(crate) const STAGE: &str = "universe";

/// A row decided by the walk, or a regular file left for classification.
pub(crate) struct Entry {
    pub path: String,
    pub abs: PathBuf,
    pub kind: FileKind,
    pub size: u64,
    pub flags: FileFlags,
    /// `None` only for a regular file that classification decides.
    pub status: Option<FileStatus>,
    /// An ignore rule matches the file, and only source code is analysed all the same: for any
    /// other kind, classification decides `git-ignored`.
    pub ignored_unless_code: bool,
}

/// Everything the walk found.
pub(crate) struct WalkOutput {
    pub entries: Vec<Entry>,
    pub dirs: Vec<DirRow>,
    pub ignore_files: Vec<IgnoreFile>,
    /// Directories skipped as a whole whose files were not counted.
    pub uncounted: u64,
}

/// Walk the tree under `root`, which must be canonical. Only a failure to list the root itself
/// is an error; every other failure is a row. `repo` holds the paths of the repository's index,
/// when there is one ([`crate::listing`] says what they decide).
pub(crate) fn walk(
    root: &Path,
    cfg: &ScanConfig,
    limits: Limits,
    excludes: &Excludes,
    repo: Option<&ListedPaths>,
) -> io::Result<WalkOutput> {
    let mut walker = Walker {
        root,
        repo,
        uncounted: 0,
        cfg,
        limits,
        excludes,
        ignores: IgnoreStack::default(),
        visited: 0,
        capped: false,
        stack: Vec::new(),
        entries: Vec::new(),
        dirs: Vec::new(),
        ignore_files: Vec::new(),
        ancestry: Ancestry::default(),
        link_probes: limits.max_link_probes,
        ignore_bytes: limits.max_ignore_bytes,
        read_cap: classify::read_cap(cfg),
        deferred: Vec::new(),
    };
    walker.stack.push(Frame {
        abs: root.to_path_buf(),
        path: String::new(),
        depth: 0,
        lossy: false,
        foreign: false,
        parent: None,
        mode: Mode::Walk(Rules::default()),
    });
    while let Some(frame) = walker.stack.pop() {
        if walker.capped {
            // The entry bound was hit: every directory not listed yet is one capped row.
            let bound = walker.entries_bound();
            walker.placeholder(&frame, bound);
            continue;
        }
        walker.process(frame)?;
    }
    walker.count_deferred();
    Ok(WalkOutput {
        entries: walker.entries,
        dirs: walker.dirs,
        ignore_files: walker.ignore_files,
        uncounted: walker.uncounted,
    })
}

/// A directory waiting to be listed.
#[derive(Clone)]
struct Frame {
    abs: PathBuf,
    /// Repository-relative path, `""` for the root.
    path: String,
    depth: u32,
    /// Some component of the path is a lossy rendering of a non-Unicode name.
    lossy: bool,
    /// The directory lies inside another repository found in the tree (below a directory other
    /// than the root that holds a `.git` entry): the root's index does not describe it.
    foreign: bool,
    /// The parent directory's node in [`Ancestry`].
    parent: Option<usize>,
    mode: Mode,
}

#[derive(Clone, Copy)]
enum Mode {
    /// Give every entry a row, by the rules of the directory above.
    Walk(Rules),
    /// Count every file into the directory row `row`.
    Count { row: usize },
}

/// Which ignore rules hold for the entries of a directory.
#[derive(Clone, Copy, Default)]
struct Rules {
    /// The innermost ignore matcher that applies.
    ignore: Option<usize>,
    /// Inside a vendored directory analysed on request: no ignore rule applies.
    vendored: bool,
    /// Inside a directory an ignore rule matches, entered for what the rule does not hide: it
    /// matches every entry too.
    ignored: bool,
}

/// What a directory turned out to be.
enum Fate {
    Skip(SkipRule),
    Walk(Rules),
}

/// One entry of a directory listing.
struct Listed {
    os: OsString,
    name: String,
    lossy: bool,
    /// The entry's own type (links are not followed); `None` when it could not be read.
    ty: Option<FileType>,
    dirent: DirEntry,
}

impl ListedName for Listed {
    fn os_name(&self) -> &OsString {
        &self.os
    }
    fn name(&self) -> &str {
        &self.name
    }
    fn set_name(&mut self, name: String) {
        self.name = name;
    }
    fn is_lossy(&self) -> bool {
        self.lossy
    }
}

/// A sorted directory listing.
struct Listing {
    entries: Vec<Listed>,
    /// Listing stopped on an error: some entries may be missing.
    incomplete: bool,
}

impl Listing {
    fn find(&self, name: &str) -> Option<&Listed> {
        self.entries
            .binary_search_by(|e| e.name.as_str().cmp(name))
            .ok()
            .and_then(|i| self.entries.get(i))
            .filter(|e| !e.lossy)
    }

    fn has_regular_file(&self, name: &str) -> bool {
        self.find(name)
            .is_some_and(|e| e.ty.is_some_and(|t| t.is_file()))
    }

    fn has_dir(&self, name: &str) -> bool {
        self.find(name)
            .is_some_and(|e| e.ty.is_some_and(|t| t.is_dir()))
    }
}

/// List a directory, sorted by name. `Ok(None)` when it holds more than `budget` entries.
fn list(dir: &Path, budget: u64) -> io::Result<Option<Listing>> {
    let mut entries: Vec<Listed> = Vec::new();
    let mut incomplete = false;
    for item in fs::read_dir(dir)? {
        match item {
            Ok(dirent) => {
                if entries.len() as u64 >= budget {
                    return Ok(None);
                }
                let os = dirent.file_name();
                let (name, lossy) = names::display_name(&os);
                let ty = dirent.file_type().ok();
                entries.push(Listed {
                    os,
                    name,
                    lossy,
                    ty,
                    dirent,
                });
            }
            Err(_) => {
                incomplete = true;
                break;
            }
        }
    }
    names::make_unique(&mut entries);
    entries.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.os.cmp(&b.os)));
    Ok(Some(Listing {
        entries,
        incomplete,
    }))
}

struct Walker<'a> {
    root: &'a Path,
    /// The paths of the repository's index, when there is one.
    repo: Option<&'a ListedPaths>,
    /// Directories skipped as a whole whose files were not counted.
    uncounted: u64,
    cfg: &'a ScanConfig,
    limits: Limits,
    excludes: &'a Excludes,
    ignores: IgnoreStack,
    /// Directory entries listed so far, counted against `limits.max_entries`.
    visited: u64,
    /// The entry bound was hit; no more directories are listed.
    capped: bool,
    stack: Vec<Frame>,
    entries: Vec<Entry>,
    dirs: Vec<DirRow>,
    ignore_files: Vec<IgnoreFile>,
    ancestry: Ancestry,
    /// File-system probes left for resolving symbolic links.
    link_probes: u64,
    /// Bytes of ignore files the walk may still read and compile.
    ignore_bytes: u64,
    /// The largest file that is ever read ([`classify::read_cap`]).
    read_cap: u64,
    /// Directories inside skipped directories, counted after the walk ([`Mode::Count`]).
    deferred: Vec<Frame>,
}

/// The identities of listed directories as a tree, to recognise a directory that is its own
/// ancestor (a bind mount of a parent makes such a loop). Unix only: Windows junctions and
/// links are never entered and Windows has no directory hard links, so no loop can form there.
#[derive(Default)]
struct Ancestry {
    /// Per listed directory: (device, inode) and the parent's node.
    #[cfg_attr(not(unix), allow(dead_code))]
    nodes: Vec<((u64, u64), Option<usize>)>,
}

/// The outcome of [`Ancestry::enter`].
enum Entered {
    /// A new directory: its node, for its children (`None` where identities are unknown).
    Fresh(Option<usize>),
    /// The directory is one of its own ancestors.
    #[cfg_attr(not(unix), allow(dead_code))]
    Loop,
}

impl Ancestry {
    #[cfg(unix)]
    fn enter(&mut self, meta: &fs::Metadata, parent: Option<usize>) -> Entered {
        use std::os::unix::fs::MetadataExt;
        self.enter_id((meta.dev(), meta.ino()), parent)
    }

    #[cfg(not(unix))]
    fn enter(&mut self, _meta: &fs::Metadata, _parent: Option<usize>) -> Entered {
        Entered::Fresh(None)
    }

    /// Record the directory with identity `id` (device, inode) below the node `parent`, unless
    /// it is one of its own ancestors. The work is bounded by the directory depth.
    #[cfg_attr(not(unix), allow(dead_code))]
    fn enter_id(&mut self, id: (u64, u64), parent: Option<usize>) -> Entered {
        // Some file systems report no inode numbers; never call those a loop.
        if id.1 != 0 {
            let mut cur = parent;
            while let Some(&(ancestor, up)) = cur.and_then(|i| self.nodes.get(i)) {
                if ancestor == id {
                    return Entered::Loop;
                }
                // Parents are recorded before their children, so this terminates.
                cur = up.filter(|&p| cur.is_some_and(|c| p < c));
            }
        }
        self.nodes.push((id, parent));
        Entered::Fresh(Some(self.nodes.len() - 1))
    }

    /// The identities of `node` and of the directories above it, the root first (empty where
    /// identities are unknown). The work is bounded by the directory depth.
    fn chain(&self, node: Option<usize>) -> Vec<(u64, u64)> {
        let mut ids = Vec::new();
        let mut cur = node;
        while let Some(&(id, up)) = cur.and_then(|i| self.nodes.get(i)) {
            ids.push(id);
            cur = up.filter(|&p| cur.is_some_and(|c| p < c));
        }
        ids.reverse();
        ids
    }

    /// A fresh tree holding only `chain` (root first); returns it with the node of the last
    /// directory of the chain.
    fn from_chain(chain: &[(u64, u64)]) -> (Ancestry, Option<usize>) {
        let mut ancestry = Ancestry::default();
        let mut node = None;
        for &id in chain {
            if let Entered::Fresh(n) = ancestry.enter_id(id, node) {
                node = n;
            }
        }
        (ancestry, node)
    }
}

impl Walker<'_> {
    fn process(&mut self, frame: Frame) -> io::Result<()> {
        let is_root = frame.depth == 0;
        let node = match fs::symlink_metadata(&frame.abs) {
            Ok(meta) if meta.file_type().is_dir() => {
                match self.ancestry.enter(&meta, frame.parent) {
                    Entered::Fresh(node) => node,
                    Entered::Loop => {
                        self.placeholder(&frame, capped("directory-cycle".to_owned()));
                        return Ok(());
                    }
                }
            }
            Ok(_) if is_root => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the scan root is not a directory",
                ));
            }
            Err(e) if is_root => return Err(e),
            // Changed into something else since its parent was listed.
            _ => {
                self.placeholder(&frame, skipped(SkipRule::Unreadable));
                return Ok(());
            }
        };
        let budget = self.limits.max_entries.saturating_sub(self.visited);
        let listing = match list(&frame.abs, budget) {
            Ok(Some(listing)) => listing,
            Ok(None) => {
                self.capped = true;
                let bound = self.entries_bound();
                self.placeholder(&frame, bound);
                return Ok(());
            }
            Err(e) if is_root => return Err(e),
            Err(_) => {
                self.placeholder(&frame, skipped(SkipRule::Unreadable));
                return Ok(());
            }
        };
        self.visited += listing.entries.len() as u64;
        if listing.incomplete {
            self.placeholder(&frame, skipped(SkipRule::Unreadable));
        }
        match frame.mode {
            Mode::Count { row } => self.count(&frame, node, row, listing),
            Mode::Walk(rules) => {
                let fate = if is_root {
                    Fate::Walk(rules)
                } else {
                    self.fate(&frame, &listing, rules)
                };
                match fate {
                    Fate::Skip(rule) => {
                        let counted = !self.holds_no_repository_file(&frame, rule, rules);
                        let row = self.dirs.len();
                        self.dirs.push(DirRow {
                            path: frame.path.clone(),
                            rule,
                            files: 0,
                            uncounted: !counted,
                        });
                        if counted {
                            self.count(&frame, node, row, listing);
                        } else {
                            self.uncounted += 1;
                        }
                    }
                    Fate::Walk(rules) => self.walk_listing(&frame, node, listing, rules),
                }
            }
        }
        Ok(())
    }

    /// Decide what a (non-root) directory is, in this order: version-control metadata, user
    /// exclude, submodule, vendored, ignored. `rules` are those of the directory above.
    fn fate(&self, frame: &Frame, listing: &Listing, rules: Rules) -> Fate {
        let name = names::file_name(&frame.path);
        if names::is_vcs_dir(name) {
            return Fate::Skip(SkipRule::VcsMetadata);
        }
        if self.excludes.is_excluded(&frame.path, true) {
            return Fate::Skip(SkipRule::UserExclude);
        }
        if is_checkout(frame, listing) {
            return Fate::Skip(SkipRule::Submodule);
        }
        let vendored_here = names::is_vendored_dir(name) || is_virtual_env(frame, listing);
        if vendored_here && !self.cfg.include_vendored {
            return Fate::Skip(SkipRule::Vendored);
        }
        let rules = Rules {
            vendored: rules.vendored || vendored_here,
            ..rules
        };
        if !self.is_ignored(rules, &frame.path, true) {
            return Fate::Walk(rules);
        }
        let index = self.index(frame.foreign).filter(|_| !frame.lossy);
        match index.map_or(Held::Nothing, |i| i.holds(&frame.path)) {
            Held::Everything => Fate::Walk(Rules {
                ignored: false,
                ..rules
            }),
            Held::Nothing if !self.analyses_ignored_code(frame.foreign, frame.lossy) => {
                Fate::Skip(SkipRule::GitIgnored)
            }
            Held::Paths | Held::Nothing => Fate::Walk(Rules {
                ignored: true,
                ..rules
            }),
        }
    }

    /// True when an ignore rule matches the entry at `path`, or a directory above it.
    fn is_ignored(&self, rules: Rules, path: &str, is_dir: bool) -> bool {
        !rules.vendored && (rules.ignored || self.ignores.is_ignored(rules.ignore, path, is_dir))
    }

    /// The index, for a place it describes: `foreign` is set inside another repository found in
    /// the tree.
    fn index(&self, foreign: bool) -> Option<&ListedPaths> {
        self.repo.filter(|_| !foreign)
    }

    /// True when source code an ignore rule matches is analysed although the index does not list
    /// it: an untrusted scan does not leave code out on the tree's word alone where no index says
    /// what the repository holds, and a name that is not Unicode (`lossy`) cannot be looked up.
    fn analyses_ignored_code(&self, foreign: bool, lossy: bool) -> bool {
        match self.index(foreign) {
            Some(_) => lossy,
            None => !self.cfg.trusted,
        }
    }

    /// True when a directory skipped as a whole holds no file of the repository, so that its
    /// files are not counted (see [`crate::listing`]): the index lists no path in it, and Git
    /// would list no untracked file in it either, since it is a `.git` directory or the walk's
    /// own ignore rules ignore it as a whole (`rules` are those of the directory above). Never
    /// without the index, inside another repository found in the tree, or for a path that is not
    /// Unicode, which the index cannot be matched with.
    fn holds_no_repository_file(&self, frame: &Frame, rule: SkipRule, rules: Rules) -> bool {
        let Some(index) = self.index(frame.foreign) else {
            return false;
        };
        if frame.lossy || index.holds(&frame.path) != Held::Nothing {
            return false;
        }
        match rule {
            SkipRule::GitIgnored => true,
            SkipRule::VcsMetadata if names::file_name(&frame.path) == names::GIT_ENTRY => true,
            _ => self.is_ignored(rules, &frame.path, true),
        }
    }

    /// Give every entry of a walked directory its row or its frame.
    fn walk_listing(&mut self, frame: &Frame, node: Option<usize>, listing: Listing, rules: Rules) {
        // Ignore files apply below this directory, except inside a vendored directory analysed
        // on request (they almost always ignore that very directory), and inside an ignored one,
        // where they cannot bring anything back.
        let mut here = rules.ignore;
        if !rules.vendored && !rules.ignored {
            // A directory holding a `.git` entry is the top of a repository (the root, or a
            // repository cloned inside the tree): as in Git, ignore files from directories
            // above it do not apply inside it, and its own `.git/info/exclude` does.
            let git_dir = listing.has_dir(names::GIT_ENTRY);
            if git_dir || is_checkout(frame, &listing) {
                here = None;
            }
            if git_dir {
                here = self.load_info_exclude(here, frame);
            }
            if let Some(file) = listing.find(names::GITIGNORE) {
                here = self.load_gitignore(here, frame, file);
            }
        }
        // Below the root, a directory holding a `.git` entry (of any kind, in any letter case) is
        // another repository, whose files the root's index does not describe.
        let foreign = frame.foreign
            || (frame.depth > 0
                && listing
                    .entries
                    .iter()
                    .any(|e| e.name.eq_ignore_ascii_case(names::GIT_ENTRY)));
        let rules = Rules {
            ignore: here,
            ..rules
        };
        let mut children = Vec::new();
        for item in listing.entries {
            let path = names::join(&frame.path, &item.name);
            let abs = frame.abs.join(&item.os);
            let lossy = frame.lossy || item.lossy;
            if item.ty.is_some_and(|t| t.is_dir()) {
                let child = Frame {
                    abs,
                    path,
                    depth: frame.depth + 1,
                    lossy,
                    foreign,
                    parent: node,
                    mode: Mode::Walk(rules),
                };
                self.push_child(child, &mut children);
            } else {
                self.file_entry(path, abs, lossy, foreign, &item, rules);
            }
        }
        // Reversed, so that the stack lists directories in name order.
        self.stack.extend(children.into_iter().rev());
    }

    /// The row of one non-directory entry of a walked directory. Order: version-control
    /// metadata, user exclude, symbolic link, ignored, special file.
    fn file_entry(
        &mut self,
        path: String,
        abs: PathBuf,
        lossy: bool,
        foreign: bool,
        item: &Listed,
        rules: Rules,
    ) {
        // The entry's own metadata: a link's size is the link's, not its target's.
        let size = item.dirent.metadata().map(|m| m.len()).unwrap_or(0);
        let is_file = item.ty.is_some_and(|t| t.is_file());
        let flags = FileFlags {
            non_utf8_name: lossy,
            hidden: names::is_hidden(&path),
            vendored: rules.vendored,
            test_path: names::is_test_path(&path),
            // Whatever status the file gets, `read` must never load more than the cap.
            too_large: is_file && size > self.read_cap,
            ..FileFlags::default()
        };
        let mut ignored_unless_code = false;
        let status = if !item.lossy && item.name == names::GIT_ENTRY {
            Some(skipped(SkipRule::VcsMetadata))
        } else if self.excludes.is_excluded(&path, false) {
            Some(skipped(SkipRule::UserExclude))
        } else if item.ty.is_some_and(|t| t.is_symlink()) {
            Some(
                match links::classify(self.root, &abs, &mut self.link_probes) {
                    LinkClass::Inside => skipped(SkipRule::Symlink),
                    LinkClass::Outside => skipped(SkipRule::OutOfTreeSymlink),
                    LinkClass::Unknown => {
                        capped(format!("max_link_probes={}", self.limits.max_link_probes))
                    }
                },
            )
        } else if self.is_ignored(rules, &path, false)
            && !self
                .index(foreign)
                .is_some_and(|index| !lossy && index.lists(&path))
        {
            ignored_unless_code = is_file && self.analyses_ignored_code(foreign, lossy);
            (!ignored_unless_code).then(|| skipped(SkipRule::GitIgnored))
        } else if !is_file {
            // A FIFO, socket or device (opening one could block or have side effects), or an
            // entry whose type could not be read.
            Some(skipped(SkipRule::Unreadable))
        } else {
            None
        };
        self.entries.push(Entry {
            kind: FileKind::from_path(&path),
            path,
            abs,
            size,
            flags,
            status,
            ignored_unless_code,
        });
    }

    /// Count the files of a skipped directory into its row; its subdirectories are counted after
    /// the walk ([`Walker::count_deferred`]).
    fn count(&mut self, frame: &Frame, node: Option<usize>, row: usize, listing: Listing) {
        let mut children = Vec::new();
        for item in listing.entries {
            if item.ty.is_some_and(|t| t.is_dir()) {
                let child = Frame {
                    abs: frame.abs.join(&item.os),
                    path: names::join(&frame.path, &item.name),
                    depth: frame.depth + 1,
                    lossy: frame.lossy || item.lossy,
                    foreign: frame.foreign,
                    parent: node,
                    mode: Mode::Count { row },
                };
                self.push_child(child, &mut children);
            } else if let Some(dir) = self.dirs.get_mut(row) {
                dir.files += 1;
            }
        }
        self.deferred.extend(children);
    }

    /// Count every directory inside the skipped directories, in walk order: each subtree on its
    /// own, in parallel, then merged in order (see the module documentation).
    fn count_deferred(&mut self) {
        let frames = std::mem::take(&mut self.deferred);
        if frames.is_empty() {
            return;
        }
        if self.capped {
            for frame in &frames {
                let bound = self.entries_bound();
                self.placeholder(frame, bound);
            }
            return;
        }
        let chains: Vec<Vec<(u64, u64)>> = frames
            .iter()
            .map(|f| self.ancestry.chain(f.parent))
            .collect();
        let limits = self.limits;
        let budget = limits.max_entries.saturating_sub(self.visited);
        let phase = AtomicU64::new(0);
        let count = |i: usize| match (frames.get(i), chains.get(i)) {
            (Some(frame), Some(chain)) => {
                count_subtree(frame, chain, &limits, budget, Some(&phase))
            }
            _ => Counted::default(),
        };
        let parallel: Vec<Counted> = if frames.len() < 2 || self.cfg.threads == Some(1) {
            (0..frames.len()).map(count).collect()
        } else {
            match rayon::ThreadPoolBuilder::new()
                .num_threads(self.cfg.threads.unwrap_or(0))
                .build()
            {
                Ok(pool) => pool.install(|| (0..frames.len()).into_par_iter().map(count).collect()),
                Err(_) => (0..frames.len()).map(count).collect(),
            }
        };
        for ((frame, chain), counted) in frames.iter().zip(&chains).zip(parallel) {
            if self.capped {
                let bound = self.entries_bound();
                self.placeholder(frame, bound);
                continue;
            }
            let left = limits.max_entries.saturating_sub(self.visited);
            // A subtree whose count could differ from a one-thread walk's is counted again
            // alone, with exactly the entries left.
            let counted = if counted.abandoned || counted.capped || counted.listed > left {
                count_subtree(frame, chain, &limits, left, None)
            } else {
                counted
            };
            self.visited = self.visited.saturating_add(counted.listed);
            self.capped |= counted.capped;
            if let Mode::Count { row } = frame.mode
                && let Some(dir) = self.dirs.get_mut(row)
            {
                dir.files = dir.files.saturating_add(counted.files);
            }
            self.entries.extend(counted.rows);
        }
    }

    /// Queue a subdirectory, or give it a capped row when it is too deep.
    fn push_child(&mut self, child: Frame, children: &mut Vec<Frame>) {
        if child.depth > self.limits.max_dir_depth {
            let bound = format!("max_dir_depth={}", self.limits.max_dir_depth);
            self.placeholder(&child, capped(bound));
        } else {
            children.push(child);
        }
    }

    /// Read the directory's `.gitignore` and return the innermost matcher for its entries.
    fn load_gitignore(
        &mut self,
        here: Option<usize>,
        frame: &Frame,
        file: &Listed,
    ) -> Option<usize> {
        let path = names::join(&frame.path, names::GITIGNORE);
        // The size as listed (0 when unknown: the read then decides).
        let size = file.dirent.metadata().map_or(0, |m| m.len());
        self.load_ignore_file(here, frame, path, &frame.abs.join(&file.os), file.ty, size)
    }

    /// Read a repository's `.git/info/exclude` (below every `.gitignore` of that repository in
    /// precedence) when it is a regular file inside a real `.git` directory.
    fn load_info_exclude(&mut self, here: Option<usize>, frame: &Frame) -> Option<usize> {
        let info = frame.abs.join(names::GIT_ENTRY).join("info");
        if !fs::symlink_metadata(&info).is_ok_and(|m| m.file_type().is_dir()) {
            return here;
        }
        let file = info.join("exclude");
        let meta = fs::symlink_metadata(&file).ok();
        let ty = meta.as_ref().map(fs::Metadata::file_type);
        let size = meta.map_or(0, |m| m.len());
        let path = names::join(&frame.path, ".git/info/exclude");
        self.load_ignore_file(here, frame, path, &file, ty, size)
    }

    /// Record an ignore file of `size` bytes (as listed) and, when it is honoured, put its
    /// matcher (whose patterns are relative to `frame`) below `here`. Returns the innermost
    /// matcher for `frame`'s entries.
    fn load_ignore_file(
        &mut self,
        here: Option<usize>,
        frame: &Frame,
        path: String,
        abs: &Path,
        ty: Option<FileType>,
        size: u64,
    ) -> Option<usize> {
        let (state, bad_lines, matcher) = match ty {
            Some(t) if t.is_file() => {
                let loaded = ignores::load(abs, size, self.ignore_bytes);
                self.ignore_bytes = self.ignore_bytes.saturating_sub(loaded.cost);
                (loaded.state, loaded.bad_lines, loaded.matcher)
            }
            // Like Git, never follow a linked ignore file.
            Some(t) if t.is_symlink() => (IgnoreFileState::Symlink, 0, None),
            // Missing, or not a file at all: nothing to record.
            _ => return here,
        };
        self.ignore_files.push(IgnoreFile {
            path,
            state,
            bad_lines,
        });
        match matcher {
            Some(m) => Some(self.ignores.push(here, &frame.path, m)),
            None => here,
        }
    }

    /// A row standing for a whole directory that was not (fully) listed.
    fn placeholder(&mut self, frame: &Frame, status: FileStatus) {
        self.entries.push(placeholder_entry(frame, status));
    }

    fn entries_bound(&self) -> FileStatus {
        entries_bound(&self.limits)
    }
}

/// The row standing for a whole directory that was not (fully) listed.
fn placeholder_entry(frame: &Frame, status: FileStatus) -> Entry {
    let path = if frame.path.is_empty() {
        ".".to_owned()
    } else {
        frame.path.clone()
    };
    let vendored = matches!(frame.mode, Mode::Walk(rules) if rules.vendored);
    Entry {
        flags: FileFlags {
            non_utf8_name: frame.lossy,
            directory: true,
            hidden: names::is_hidden(&path),
            vendored,
            ..FileFlags::default()
        },
        path,
        abs: frame.abs.clone(),
        kind: FileKind::Other,
        size: 0,
        status: Some(status),
        ignored_unless_code: false,
    }
}

fn entries_bound(limits: &Limits) -> FileStatus {
    capped(format!("max_entries={}", limits.max_entries))
}

/// What counting one subtree of a skipped directory found.
#[derive(Default)]
struct Counted {
    /// Files (every entry that is not a directory) counted into the skipped directory's row.
    files: u64,
    /// Directory entries listed, charged to the entry bound.
    listed: u64,
    /// Rows of directories that were not (fully) listed: unreadable, too deep, a loop, or past
    /// the entry bound.
    rows: Vec<Entry>,
    /// The entry bound was reached in this subtree.
    capped: bool,
    /// Every subtree counted at the same time listed more entries than the bound allows, so
    /// this one stopped early and its result is not used.
    abandoned: bool,
}

/// Count the files of the subtree at `top` (a [`Mode::Count`] frame) with `budget` entries
/// left, as the walk counts a skipped directory: one explicit stack, directories in name order,
/// no link followed. `chain` holds the identities of the directories above `top`, for loop
/// detection. `phase` is the entry total of every subtree counted at the same time: once it
/// passes `budget`, the count stops and is marked abandoned.
fn count_subtree(
    top: &Frame,
    chain: &[(u64, u64)],
    limits: &Limits,
    budget: u64,
    phase: Option<&AtomicU64>,
) -> Counted {
    let (mut ancestry, parent) = Ancestry::from_chain(chain);
    let mut stack = vec![Frame {
        parent,
        ..top.clone()
    }];
    let mut out = Counted::default();
    while let Some(frame) = stack.pop() {
        if out.capped {
            out.rows
                .push(placeholder_entry(&frame, entries_bound(limits)));
            continue;
        }
        let node = match fs::symlink_metadata(&frame.abs) {
            Ok(meta) if meta.file_type().is_dir() => match ancestry.enter(&meta, frame.parent) {
                Entered::Fresh(node) => node,
                Entered::Loop => {
                    let status = capped("directory-cycle".to_owned());
                    out.rows.push(placeholder_entry(&frame, status));
                    continue;
                }
            },
            // Changed into something else since its parent was listed.
            _ => {
                out.rows
                    .push(placeholder_entry(&frame, skipped(SkipRule::Unreadable)));
                continue;
            }
        };
        let listing = match list(&frame.abs, budget.saturating_sub(out.listed)) {
            Ok(Some(listing)) => listing,
            Ok(None) => {
                out.capped = true;
                out.rows
                    .push(placeholder_entry(&frame, entries_bound(limits)));
                continue;
            }
            Err(_) => {
                out.rows
                    .push(placeholder_entry(&frame, skipped(SkipRule::Unreadable)));
                continue;
            }
        };
        let n = listing.entries.len() as u64;
        out.listed = out.listed.saturating_add(n);
        if let Some(total) = phase
            && total.fetch_add(n, Ordering::Relaxed).saturating_add(n) > budget
        {
            out.abandoned = true;
            return out;
        }
        if listing.incomplete {
            out.rows
                .push(placeholder_entry(&frame, skipped(SkipRule::Unreadable)));
        }
        let mut children = Vec::new();
        for item in listing.entries {
            if item.ty.is_some_and(|t| t.is_dir()) {
                let child = Frame {
                    abs: frame.abs.join(&item.os),
                    path: names::join(&frame.path, &item.name),
                    depth: frame.depth + 1,
                    lossy: frame.lossy || item.lossy,
                    foreign: frame.foreign,
                    parent: node,
                    mode: frame.mode,
                };
                if child.depth > limits.max_dir_depth {
                    let bound = format!("max_dir_depth={}", limits.max_dir_depth);
                    out.rows.push(placeholder_entry(&child, capped(bound)));
                } else {
                    children.push(child);
                }
            } else {
                out.files = out.files.saturating_add(1);
            }
        }
        // Reversed, so that the stack lists directories in name order.
        stack.extend(children.into_iter().rev());
    }
    out
}

/// True when the directory is a separate Git checkout (a submodule or a linked worktree): it
/// holds a regular `.git` file that is a gitdir pointer.
fn is_checkout(frame: &Frame, listing: &Listing) -> bool {
    listing.has_regular_file(names::GIT_ENTRY)
        && reader::read_prefix(
            &frame.abs.join(names::GIT_ENTRY),
            names::GITDIR_PREFIX.len(),
        )
        .is_ok_and(|head| head == names::GITDIR_PREFIX)
}

/// True when the directory is a Python virtual environment: `pyvenv.cfg` next to an
/// activation script.
fn is_virtual_env(frame: &Frame, listing: &Listing) -> bool {
    listing.has_regular_file(names::VENV_MARKER)
        && names::VENV_ACTIVATE_SCRIPTS.iter().any(|(dir, script)| {
            listing.has_dir(dir)
                && fs::symlink_metadata(frame.abs.join(dir).join(script))
                    .is_ok_and(|m| m.file_type().is_file())
        })
}

fn skipped(rule: SkipRule) -> FileStatus {
    FileStatus::Skipped { rule }
}

fn capped(bound: String) -> FileStatus {
    FileStatus::Capped {
        stage: STAGE.to_owned(),
        bound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh(entered: Entered) -> Option<usize> {
        match entered {
            Entered::Fresh(node) => node,
            Entered::Loop => panic!("not a loop"),
        }
    }

    #[test]
    fn a_directory_that_is_its_own_ancestor_is_a_loop() {
        let mut a = Ancestry::default();
        let root = fresh(a.enter_id((1, 10), None));
        let child = fresh(a.enter_id((1, 11), root));
        let grandchild = fresh(a.enter_id((1, 12), child));
        // A bind mount of the root, or of the child, below the grandchild.
        assert!(matches!(a.enter_id((1, 10), grandchild), Entered::Loop));
        assert!(matches!(a.enter_id((1, 11), grandchild), Entered::Loop));
        // The same inode number on another device is another directory.
        assert!(fresh(a.enter_id((2, 10), grandchild)).is_some());
        // A directory met twice on different branches is a duplicate, not a loop: the walk
        // lists it twice and the depth bound still holds.
        let sibling = fresh(a.enter_id((1, 13), root));
        assert!(fresh(a.enter_id((1, 13), child)).is_some());
        assert!(fresh(a.enter_id((1, 14), sibling)).is_some());
    }

    #[test]
    fn a_chain_carries_the_ancestors_of_a_directory_to_another_thread() {
        let mut a = Ancestry::default();
        let root = fresh(a.enter_id((1, 10), None));
        let child = fresh(a.enter_id((1, 11), root));
        fresh(a.enter_id((1, 12), root));
        let grandchild = fresh(a.enter_id((1, 13), child));
        let chain = a.chain(grandchild);
        assert_eq!(chain, vec![(1, 10), (1, 11), (1, 13)]);
        assert!(a.chain(None).is_empty());
        // The rebuilt tree still finds a loop back to any ancestor, and a sibling of an
        // ancestor is not one.
        let (mut copy, top) = Ancestry::from_chain(&chain);
        assert!(matches!(copy.enter_id((1, 11), top), Entered::Loop));
        assert!(matches!(copy.enter_id((1, 13), top), Entered::Loop));
        assert!(fresh(copy.enter_id((1, 12), top)).is_some());
        let (empty, none) = Ancestry::from_chain(&[]);
        assert!(empty.nodes.is_empty() && none.is_none());
    }

    #[test]
    fn file_systems_without_inode_numbers_never_loop() {
        let mut a = Ancestry::default();
        let top = fresh(a.enter_id((7, 0), None));
        assert!(fresh(a.enter_id((7, 0), top)).is_some());
    }

    #[test]
    fn a_damaged_parent_chain_still_terminates() {
        // Parent links only ever point to earlier nodes; one that does not ends the search.
        let mut a = Ancestry::default();
        a.nodes.push(((1, 1), Some(5)));
        a.nodes.push(((1, 2), Some(0)));
        assert!(fresh(a.enter_id((1, 3), Some(1))).is_some());
        assert!(matches!(a.enter_id((1, 1), Some(1)), Entered::Loop));
    }
}
