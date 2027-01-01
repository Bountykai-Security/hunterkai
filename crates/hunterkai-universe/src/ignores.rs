//! Ignore files: `.gitignore` in the root and in every walked directory, plus
//! `.git/info/exclude` of every repository top.
//!
//! Precedence follows Git: a `.gitignore` deeper in the tree overrides one higher up, every
//! `.gitignore` overrides `.git/info/exclude`, and within one file the last matching pattern
//! wins (so `!pattern` re-includes). A file inside an ignored directory cannot be re-included,
//! because the walk never enters an ignored directory. A directory holding a `.git` entry is the
//! top of a repository (the root, or a repository cloned inside the tree): ignore files from
//! above it do not apply inside it, as in Git. Patterns are matched case-sensitively on every
//! platform, so a tree gives the same universe everywhere.
//!
//! Only files inside the scan root are read: the user's global excludes file and ignore files
//! above the root are not, so the result depends on the tree alone. Like Git, an ignore file
//! that is a symbolic link is not followed. An ignore file that cannot be honoured (too large,
//! too many patterns, over the walk's budget, unreadable, a link, or patterns that do not
//! compile together) is simply not applied: the files it would have hidden are analysed
//! instead, and the walk records the file's state in [`IgnoreFile`].
//!
//! # Cost
//!
//! Compiling is the expensive part of honouring an ignore file: wildcard patterns become one
//! regular expression per file. A large file of wildcard-heavy patterns can take long to
//! compile, and one that ends up too complex to compile can use a lot of memory on the way, while
//! the ignore files of a repository usually have a few kilobytes in all.
//! So the walk's budget ([`Limits::max_ignore_bytes`](crate::Limits::max_ignore_bytes)) is in
//! bytes: every file that is read and compiled is charged its size plus
//! [`IGNORE_FILE_BASE_COST`], whether or not its patterns could be applied, and a file that
//! does not fit is not even read. Matching is cheap (microseconds per path, even against
//! thousands of patterns).

use std::path::Path;

use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use serde::Serialize;

use crate::reader::{self, ReadFailure};

/// Ignore files larger than this are not applied. Real ones are a few kilobytes.
pub const IGNORE_FILE_MAX_BYTES: u64 = 256 * 1024;

/// What each ignore file that is read and compiled costs the walk's budget on top of its size:
/// a compiled matcher takes a few kilobytes of memory even for a single pattern, so this bounds
/// the number of matchers as well as the bytes compiled.
pub const IGNORE_FILE_BASE_COST: u64 = 256;

/// Ignore files with more patterns than this are not applied (compiling them would be slow).
pub const IGNORE_FILE_MAX_PATTERNS: usize = 20_000;

/// Pattern lines longer than this are left out and counted as bad lines.
pub const IGNORE_PATTERN_MAX_BYTES: usize = 4 * 1024;

/// An ignore file the walk met, and what it did with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IgnoreFile {
    /// Repository-relative path, forward slashes (for example `src/.gitignore` or
    /// `.git/info/exclude`).
    pub path: String,
    pub state: IgnoreFileState,
    /// Lines that are not valid patterns (or are too long) and were left out.
    pub bad_lines: u32,
}

/// Whether an ignore file was applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IgnoreFileState {
    /// Its patterns were applied.
    Honoured,
    /// Not applied: larger than [`IGNORE_FILE_MAX_BYTES`].
    TooLarge,
    /// Not applied: more than [`IGNORE_FILE_MAX_PATTERNS`] patterns.
    TooManyPatterns,
    /// Not applied, nor read: it does not fit in what is left of the walk's budget
    /// ([`Limits::max_ignore_bytes`](crate::Limits::max_ignore_bytes)).
    OverBudget,
    /// Not applied: a symbolic link, never followed.
    Symlink,
    /// Not applied: it could not be read.
    Unreadable,
    /// Not applied: its patterns could not be compiled together.
    Invalid,
}

/// The ignore matchers of the walk, as a tree of nodes: each node is one applied ignore file
/// and points at the node that applies to its directory's parent.
#[derive(Default)]
pub(crate) struct IgnoreStack {
    nodes: Vec<Node>,
}

struct Node {
    parent: Option<usize>,
    /// Repository-relative directory the patterns are relative to (`""` for the root).
    dir: String,
    matcher: Gitignore,
}

impl IgnoreStack {
    /// Add a matcher whose patterns are relative to `dir`, below `parent`. Returns its node.
    pub(crate) fn push(&mut self, parent: Option<usize>, dir: &str, matcher: Gitignore) -> usize {
        self.nodes.push(Node {
            parent,
            dir: dir.to_owned(),
            matcher,
        });
        self.nodes.len() - 1
    }

    /// True when the entry at the repository-relative `path` is ignored by the chain of
    /// matchers that starts at node `at` (the innermost applicable ignore file).
    pub(crate) fn is_ignored(&self, at: Option<usize>, path: &str, is_dir: bool) -> bool {
        let mut cur = at;
        while let Some(node) = cur.and_then(|i| self.nodes.get(i)) {
            let relative = relative_to(&node.dir, path);
            match node.matcher.matched(Path::new(relative), is_dir) {
                Match::Ignore(_) => return true,
                Match::Whitelist(_) => return false,
                Match::None => {}
            }
            // Parents are always pushed before their children, so this terminates.
            cur = node.parent.filter(|&p| cur.is_some_and(|c| p < c));
        }
        false
    }
}

/// `path` relative to the directory `dir` (both repository-relative).
fn relative_to<'a>(dir: &str, path: &'a str) -> &'a str {
    if dir.is_empty() {
        return path;
    }
    path.strip_prefix(dir)
        .and_then(|rest| rest.strip_prefix('/'))
        .unwrap_or(path)
}

/// One ignore file, read and compiled.
pub(crate) struct Loaded {
    pub state: IgnoreFileState,
    pub bad_lines: u32,
    /// The matcher, when the file is honoured.
    pub matcher: Option<Gitignore>,
    /// Bytes charged to the walk's budget: the file's size plus [`IGNORE_FILE_BASE_COST`] once
    /// it was read and compiled, whether or not it could be applied; zero when it was not read.
    pub cost: u64,
}

impl Loaded {
    fn refused(state: IgnoreFileState, bad_lines: u32) -> Loaded {
        Loaded {
            state,
            bad_lines,
            matcher: None,
            cost: 0,
        }
    }
}

/// Read and compile the ignore file at `abs` if it fits in `budget` bytes. `listed_size` is
/// its size when the directory was listed (0 when unknown): a file that clearly does not fit
/// is not even read, and the size actually read decides.
pub(crate) fn load(abs: &Path, listed_size: u64, budget: u64) -> Loaded {
    if listed_size > IGNORE_FILE_MAX_BYTES {
        return Loaded::refused(IgnoreFileState::TooLarge, 0);
    }
    if listed_size.saturating_add(IGNORE_FILE_BASE_COST) > budget {
        return Loaded::refused(IgnoreFileState::OverBudget, 0);
    }
    let content = match reader::read_capped(abs, IGNORE_FILE_MAX_BYTES) {
        Ok(content) => content,
        Err(ReadFailure::TooLarge) => return Loaded::refused(IgnoreFileState::TooLarge, 0),
        Err(ReadFailure::Io(_)) => return Loaded::refused(IgnoreFileState::Unreadable, 0),
    };
    let cost = (content.len() as u64).saturating_add(IGNORE_FILE_BASE_COST);
    if cost > budget {
        return Loaded::refused(IgnoreFileState::OverBudget, 0);
    }
    // Charged whatever the outcome: the work is done, and a free failure would let files that
    // do not compile make the walk compile without end.
    Loaded {
        cost,
        ..compile(&content)
    }
}

/// Compile the text of an ignore file (see [`load`]). The result costs nothing yet.
pub(crate) fn compile(content: &[u8]) -> Loaded {
    // An empty root: candidates are already relative to the ignore file's directory, so the
    // matcher must not strip anything from them.
    let mut builder = GitignoreBuilder::new("");
    let mut bad_lines: u32 = 0;
    let mut patterns: usize = 0;
    for (i, raw) in content.split(|&b| b == b'\n').enumerate() {
        let mut line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if i == 0 {
            line = line.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(line);
        }
        if line.len() > IGNORE_PATTERN_MAX_BYTES {
            bad_lines = bad_lines.saturating_add(1);
            continue;
        }
        let text = String::from_utf8_lossy(line);
        if text.trim().is_empty() || text.starts_with('#') {
            continue;
        }
        patterns += 1;
        if patterns > IGNORE_FILE_MAX_PATTERNS {
            return Loaded::refused(IgnoreFileState::TooManyPatterns, bad_lines);
        }
        if builder.add_line(None, &text).is_err() {
            bad_lines = bad_lines.saturating_add(1);
        }
    }
    match builder.build() {
        Ok(matcher) => Loaded {
            state: IgnoreFileState::Honoured,
            bad_lines,
            matcher: Some(matcher),
            cost: 0,
        },
        Err(_) => Loaded::refused(IgnoreFileState::Invalid, bad_lines),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full(content: &[u8]) -> Loaded {
        compile(content)
    }

    fn matcher(text: &str) -> Gitignore {
        let loaded = full(text.as_bytes());
        assert_eq!(loaded.state, IgnoreFileState::Honoured);
        assert_eq!(loaded.bad_lines, 0);
        loaded.matcher.unwrap()
    }

    #[test]
    fn deeper_files_override_and_negation_reincludes() {
        let mut s = IgnoreStack::default();
        let exclude = s.push(None, "", matcher("*.tmp\n"));
        let root = s.push(Some(exclude), "", matcher("*.log\nbuild/\n/top.py\n"));
        let sub = s.push(
            Some(root),
            "pkg",
            matcher("!keep.log\nsecret.py\n/local.py\n"),
        );
        assert!(s.is_ignored(Some(root), "debug.log", false));
        assert!(s.is_ignored(Some(root), "a/b/debug.log", false));
        assert!(s.is_ignored(Some(root), "build", true));
        assert!(!s.is_ignored(Some(root), "build", false));
        assert!(s.is_ignored(Some(root), "top.py", false));
        assert!(!s.is_ignored(Some(root), "src/top.py", false));
        assert!(s.is_ignored(Some(root), "x.tmp", false));
        assert!(!s.is_ignored(Some(sub), "pkg/keep.log", false));
        assert!(s.is_ignored(Some(sub), "pkg/other.log", false));
        assert!(s.is_ignored(Some(sub), "pkg/deep/secret.py", false));
        assert!(s.is_ignored(Some(sub), "pkg/local.py", false));
        assert!(!s.is_ignored(Some(sub), "pkg/deep/local.py", false));
        assert!(!s.is_ignored(Some(sub), "pkg/app.py", false));
        assert!(!s.is_ignored(None, "debug.log", false));
    }

    #[test]
    fn gitignore_beats_info_exclude() {
        let mut s = IgnoreStack::default();
        let exclude = s.push(None, "", matcher("*.py\n"));
        let root = s.push(Some(exclude), "", matcher("!keep.py\n"));
        assert!(s.is_ignored(Some(root), "drop.py", false));
        assert!(!s.is_ignored(Some(root), "keep.py", false));
    }

    #[test]
    fn crlf_bom_comments_and_bad_lines() {
        let text = b"\xEF\xBB\xBF*.log\r\n# comment\r\n\r\n   \r\n/out/\r\n";
        let loaded = full(text);
        assert_eq!(loaded.state, IgnoreFileState::Honoured);
        assert_eq!(loaded.bad_lines, 0);
        assert_eq!(loaded.cost, 0, "compiling alone charges nothing");
        let m = loaded.matcher.unwrap();
        assert!(m.matched("x.log", false).is_ignore());
        assert!(m.matched("out", true).is_ignore());
        assert!(!m.matched("# comment", false).is_ignore());

        let long = format!("{}\n*.tmp\n", "a".repeat(IGNORE_PATTERN_MAX_BYTES + 1));
        let loaded = full(long.as_bytes());
        assert_eq!(loaded.state, IgnoreFileState::Honoured);
        assert_eq!(loaded.bad_lines, 1);
        assert!(loaded.matcher.unwrap().matched("x.tmp", false).is_ignore());

        assert_eq!(full(b"\xff\xfe*.bin\n").state, IgnoreFileState::Honoured);
        // An unclosed alternate group does not compile: the line is left out, the rest applies.
        let loaded = full(b"a{b\n*.tmp\n");
        assert_eq!(loaded.state, IgnoreFileState::Honoured);
        assert_eq!(loaded.bad_lines, 1);
    }

    #[test]
    fn too_many_patterns_are_not_applied() {
        let text = "x\n".repeat(IGNORE_FILE_MAX_PATTERNS + 1);
        let loaded = full(text.as_bytes());
        assert_eq!(loaded.state, IgnoreFileState::TooManyPatterns);
        assert!(loaded.matcher.is_none());
    }

    /// Write `content` to a fresh file and load it with the given listed size and budget.
    fn load_text(content: &[u8], listed_size: u64, budget: u64) -> Loaded {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(".gitignore");
        std::fs::write(&p, content).unwrap();
        load(&p, listed_size, budget)
    }

    #[test]
    fn the_walk_budget_is_charged_in_bytes() {
        let three = b"a\nb\nc\n";
        let need = 6 + IGNORE_FILE_BASE_COST;
        let fits = load_text(three, 6, need);
        assert_eq!(fits.state, IgnoreFileState::Honoured);
        assert_eq!(fits.cost, need);
        let over = load_text(three, 6, need - 1);
        assert_eq!(over.state, IgnoreFileState::OverBudget);
        assert_eq!(over.cost, 0, "a file that does not fit costs nothing");
        // An unknown listed size: the bytes actually read decide.
        assert_eq!(
            load_text(three, 0, need - 1).state,
            IgnoreFileState::OverBudget
        );
        assert_eq!(load_text(three, 0, need).state, IgnoreFileState::Honoured);
        // Even an empty file has a matcher, so it costs the base.
        assert_eq!(load_text(b"", 0, u64::MAX).cost, IGNORE_FILE_BASE_COST);
        assert_eq!(
            load_text(b"", 0, IGNORE_FILE_BASE_COST - 1).state,
            IgnoreFileState::OverBudget
        );
    }

    #[test]
    fn compiling_is_charged_even_when_the_file_is_not_applied() {
        let text = "x\n".repeat(IGNORE_FILE_MAX_PATTERNS + 1);
        let loaded = load_text(text.as_bytes(), text.len() as u64, u64::MAX);
        assert_eq!(loaded.state, IgnoreFileState::TooManyPatterns);
        assert_eq!(loaded.cost, text.len() as u64 + IGNORE_FILE_BASE_COST);
    }

    #[test]
    fn oversized_and_missing_files_cost_nothing() {
        let big = vec![b'#'; usize::try_from(IGNORE_FILE_MAX_BYTES).unwrap() + 1];
        // Refused from the listed size without being read, and from the read when unknown.
        let listed = load_text(&big, big.len() as u64, u64::MAX);
        assert_eq!(listed.state, IgnoreFileState::TooLarge);
        assert_eq!(listed.cost, 0);
        let unknown = load_text(&big, 0, u64::MAX);
        assert_eq!(unknown.state, IgnoreFileState::TooLarge);
        assert_eq!(unknown.cost, 0);
        let dir = tempfile::tempdir().unwrap();
        let missing = load(&dir.path().join("missing"), 0, u64::MAX);
        assert_eq!(missing.state, IgnoreFileState::Unreadable);
        assert_eq!(missing.cost, 0);
    }

    #[test]
    fn empty_file_is_honoured_and_matches_nothing() {
        let loaded = full(b"");
        assert_eq!(loaded.state, IgnoreFileState::Honoured);
        assert_eq!(loaded.bad_lines, 0);
        assert!(loaded.matcher.unwrap().matched("a", false).is_none());
    }

    #[test]
    fn relative_paths() {
        assert_eq!(relative_to("", "a/b"), "a/b");
        assert_eq!(relative_to("a", "a/b"), "b");
        assert_eq!(relative_to("a", "ab/c"), "ab/c");
    }
}
