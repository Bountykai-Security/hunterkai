//! What a project's `tsconfig.json` or `jsconfig.json` says, as data: its module-path aliases
//! and which files it gives the compiler.
//!
//! # Module-path aliases
//!
//! TypeScript resolves a bare import specifier through `compilerOptions.paths` (patterns with
//! at most one `*`, each with a list of targets) and, failing that, relative to
//! `compilerOptions.baseUrl`. Path targets are relative to `baseUrl` when it is set, otherwise
//! to the configuration file's directory. This module reads those options as data and turns
//! them into [`PathAlias`]es relative to the scan root, scoped to the configuration file's
//! directory; `baseUrl` on its own becomes the alias `*`.
//!
//! # Build selection
//!
//! [`read_build_selection`] reads which files a configuration gives the compiler: `files`,
//! `include` and `exclude`, `compilerOptions.outDir` and `declarationDir`, and whether it
//! `extends` another configuration ([`BuildSelection`]). Entries are relative to the
//! configuration file's directory; they are made relative to the scan root, and one that is
//! absolute or leaves the scan root is left out. An entry that starts with the template
//! `${configDir}` is relative to the directory of the configuration in use: the file's own
//! here, and another one for each configuration that extends it, so a selection whose `files`
//! or `include` uses it says so ([`BuildSelection::template_files`],
//! [`BuildSelection::template_include`]). [`BuildPattern`] matches a pattern the way the
//! compiler does: `*` and `?` stay within one path segment, `**` matches any number of
//! segments, and a last segment with no wildcard and no `.` names a directory and every file
//! below it. An `exclude` pattern also excludes everything below a directory it matches. The
//! compiler's own `include` wildcards skip names that start with a dot and installed-dependency
//! directories; an `include` here matches those too, so it may select more than the compiler
//! does, never less, and it compares names ASCII case-insensitively for the same reason, while
//! an `exclude` compares them exactly. Matching is a dynamic program over path segments, each
//! segment matched by a bit-parallel automaton, so its cost is linear in the path's length
//! whatever the pattern, and every match takes from a step budget the caller sets
//! ([`MatchSteps`]).
//!
//! The files are JSON with comments and trailing commas. A file that does not parse gives no
//! alias, and an entry of the wrong shape is left out; nothing here panics. [`read_path_aliases`]
//! says when a file could not be read for aliases, or only partly, so the caller can list it in
//! the coverage ledger instead of dropping it silently. A file whose build selection cannot be
//! read is marked so ([`BuildSelection::unreadable`]) rather than dropped, and a file past one
//! of the reader's limits says which ([`BuildLimit`]). `extends` is not followed: a base
//! configuration in the scan contributes its own aliases and its own build selection, each
//! scoped to its own directory.

use std::borrow::Cow;

use hunterkai_core::project::PathAlias;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Configuration files larger than this are not read for aliases.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;
/// Most aliases kept from one file.
pub const MAX_ALIASES: usize = 256;
/// Most targets kept per alias.
pub const MAX_TARGETS: usize = 16;
/// Longest pattern or target kept, in bytes.
const MAX_ENTRY_BYTES: usize = 1024;
/// Most configuration files whose build selection one scan reads; past it, which files the
/// project's build leaves out is not decided in that scan.
pub const MAX_BUILD_CONFIGS: usize = 256;
/// Most `files` entries read from one configuration file (and most entry points, and most
/// script paths, read from one package manifest).
pub const MAX_FILES_ENTRIES: usize = 1024;
/// Most `include` and `exclude` patterns, together, read from one configuration file.
pub const MAX_BUILD_PATTERNS: usize = 256;
/// Longest `files` entry, pattern or output directory read, in bytes (and longest entry point
/// or script path of a package manifest).
pub const MAX_PATTERN_BYTES: usize = 512;
/// At the start of an entry, stands for the directory of the configuration in use, which is
/// that of the extending configuration when the entry is inherited. The compiler compares it
/// without regard to case.
const CONFIG_DIR_TEMPLATE: &str = "${configDir}";

/// Why the path aliases of a configuration file were not read, or not all of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliasProblem {
    /// The file is larger than [`MAX_CONFIG_BYTES`]; it was not read for aliases.
    TooLarge,
    /// The file is not UTF-8 JSON with comments; it gave no alias.
    NotParseable,
    /// `compilerOptions.paths` holds more than [`MAX_ALIASES`] entries; the first ones were read.
    TooManyAliases,
    /// Some entries of `compilerOptions.paths` were read only in part or not at all: a pattern
    /// or a target longer than `MAX_ENTRY_BYTES`, or more than `MAX_TARGETS` targets.
    EntriesCut,
}

impl AliasProblem {
    /// One engine-written sentence describing the problem.
    pub fn describe(self) -> String {
        match self {
            AliasProblem::TooLarge => format!(
                "larger than {} KiB; its module-path aliases were not read",
                MAX_CONFIG_BYTES / 1024
            ),
            AliasProblem::NotParseable => {
                "not JSON with comments; its module-path aliases were not read".to_string()
            }
            AliasProblem::TooManyAliases => format!(
                "more than {MAX_ALIASES} module-path aliases; the first {MAX_ALIASES} were read"
            ),
            AliasProblem::EntriesCut => format!(
                "module-path aliases longer than {MAX_ENTRY_BYTES} bytes, or targets past the \
                 first {MAX_TARGETS} of one alias, were not read"
            ),
        }
    }
}

/// What reading one configuration file for aliases gave.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigAliases {
    /// The aliases, as [`path_aliases`] returns them.
    pub aliases: Vec<PathAlias>,
    /// Why some or all of the file's aliases are missing, if anything is.
    pub problem: Option<AliasProblem>,
}

/// A limit of the build-selection and package-manifest readers that a file went past. Past any
/// of them, which files the project's build leaves out is not decided for the scan, and the
/// caller says so in the coverage ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BuildLimit {
    /// The file is larger than [`MAX_CONFIG_BYTES`].
    TooLarge,
    /// More than [`MAX_FILES_ENTRIES`] `files` entries (or, in a package manifest, entry points
    /// or script paths).
    TooManyEntries,
    /// More than [`MAX_BUILD_PATTERNS`] `include` and `exclude` patterns.
    TooManyPatterns,
    /// An entry longer than [`MAX_PATTERN_BYTES`].
    EntryTooLong,
    /// A package manifest's `exports` nested deeper than the reader follows.
    TooDeep,
}

impl BuildLimit {
    /// The limit's id, as the coverage ledger names it.
    pub fn as_str(self) -> &'static str {
        match self {
            BuildLimit::TooLarge => "too-large",
            BuildLimit::TooManyEntries => "too-many-entries",
            BuildLimit::TooManyPatterns => "too-many-patterns",
            BuildLimit::EntryTooLong => "entry-too-long",
            BuildLimit::TooDeep => "too-deep",
        }
    }
}

/// Which files one configuration file gives the TypeScript compiler. Paths and patterns are
/// relative to the scan root, with forward slashes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildSelection {
    /// The configuration file's directory (`""` for the scan root).
    pub dir: String,
    /// The file is not JSON with comments, or one of its lists has the wrong shape, so what it
    /// selects is unknown: it is taken to select every file below its directory and to exclude
    /// nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
    /// `files`: the files listed one by one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    /// `include` patterns; `None` when the file has no `include`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include: Option<Vec<String>>,
    /// `exclude` patterns; `None` when the file has no `exclude`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude: Option<Vec<String>>,
    /// `compilerOptions.outDir`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_dir: Option<String>,
    /// `compilerOptions.declarationDir`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration_dir: Option<String>,
    /// The file `extends` another configuration, whose lists it inherits unless it has its own.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub extends: bool,
    /// A `files` entry starts with `${configDir}`, so a configuration that inherits the list
    /// lists other files.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub template_files: bool,
    /// An `include` pattern starts with `${configDir}`, so a configuration that inherits the
    /// list includes other files.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub template_include: bool,
}

/// What reading one configuration file for its build selection gave.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelectionRead {
    /// The build selection; `None` when a limit stopped the reader.
    pub selection: Option<BuildSelection>,
    /// The limit the file went past, if any.
    pub limit: Option<BuildLimit>,
}

/// Which files the configuration file at `config_path` (relative to the scan root, forward
/// slashes) gives the compiler (see the module docs). A file that does not parse, or whose
/// `files`, `include` or `exclude` is not a list of strings, is [`BuildSelection::unreadable`];
/// a file past a limit gives no selection, only the limit.
pub fn read_build_selection(config_path: &str, bytes: &[u8]) -> SelectionRead {
    let dir = config_path
        .rsplit_once('/')
        .map(|(dir, _)| dir.to_string())
        .unwrap_or_default();
    let limited = |limit| SelectionRead {
        selection: None,
        limit: Some(limit),
    };
    if bytes.len() > MAX_CONFIG_BYTES {
        return limited(BuildLimit::TooLarge);
    }
    let unreadable = SelectionRead {
        selection: Some(BuildSelection {
            dir: dir.clone(),
            unreadable: true,
            ..BuildSelection::default()
        }),
        limit: None,
    };
    let Some(json) = parse_jsonc(bytes) else {
        return unreadable;
    };
    let Some(root) = json.as_object() else {
        return unreadable;
    };
    let (Some(files), Some(include), Some(exclude)) = (
        string_list(root.get("files")),
        string_list(root.get("include")),
        string_list(root.get("exclude")),
    ) else {
        return unreadable;
    };
    let files = files.unwrap_or_default();
    if files.len() > MAX_FILES_ENTRIES {
        return limited(BuildLimit::TooManyEntries);
    }
    let patterns = include.as_ref().map_or(0, Vec::len) + exclude.as_ref().map_or(0, Vec::len);
    if patterns > MAX_BUILD_PATTERNS {
        return limited(BuildLimit::TooManyPatterns);
    }
    let options = root.get("compilerOptions").and_then(Value::as_object);
    let option = |key: &str| options.and_then(|o| o.get(key)).and_then(Value::as_str);
    let too_long = files
        .iter()
        .chain(include.iter().flatten())
        .chain(exclude.iter().flatten())
        .copied()
        .chain(option("outDir"))
        .chain(option("declarationDir"))
        .any(|e| e.len() > MAX_PATTERN_BYTES);
    if too_long {
        return limited(BuildLimit::EntryTooLong);
    }
    let place_one = |entry: &str| normalize_pattern(&dir, &in_config_dir(entry));
    let place =
        |items: Vec<&str>| -> Vec<String> { items.into_iter().filter_map(place_one).collect() };
    let uses_template = |items: &[&str]| items.iter().any(|e| after_template(e).is_some());
    let template_files = uses_template(&files);
    let template_include = include.as_deref().is_some_and(uses_template);
    let out_dir = option("outDir").and_then(place_one);
    let declaration_dir = option("declarationDir").and_then(place_one);
    SelectionRead {
        selection: Some(BuildSelection {
            unreadable: false,
            files: place(files),
            include: include.map(place),
            exclude: exclude.map(place),
            out_dir,
            declaration_dir,
            extends: root.get("extends").is_some_and(|e| !e.is_null()),
            template_files,
            template_include,
            dir,
        }),
        limit: None,
    }
}

/// What follows `${configDir}` at the start of `entry`, if it starts with it.
fn after_template(entry: &str) -> Option<&str> {
    let (head, rest) = entry.split_at_checked(CONFIG_DIR_TEMPLATE.len())?;
    head.eq_ignore_ascii_case(CONFIG_DIR_TEMPLATE)
        .then_some(rest)
}

/// `entry` with a `${configDir}` at its start replaced by `./`, as the compiler replaces it:
/// relative to the configuration's own directory.
fn in_config_dir(entry: &str) -> Cow<'_, str> {
    match after_template(entry) {
        Some(rest) => Cow::Owned(format!("./{rest}")),
        None => Cow::Borrowed(entry),
    }
}

/// The strings of a list entry: `Some(None)` when it is absent (or `null`), `None` when it is
/// not a list of strings.
fn string_list(value: Option<&Value>) -> Option<Option<Vec<&str>>> {
    match value {
        None | Some(Value::Null) => Some(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<&str>>>()
            .map(Some),
        Some(_) => None,
    }
}

impl BuildSelection {
    /// This selection compiled for matching many paths.
    pub fn matcher(&self) -> SelectionMatcher {
        let compile = |items: &[String]| -> Vec<BuildPattern> {
            items.iter().map(|p| BuildPattern::new(p)).collect()
        };
        let whole_directory = || vec![BuildPattern::new(&self.dir)];
        if self.unreadable {
            return SelectionMatcher {
                files: Vec::new(),
                include: whole_directory(),
                exclude: Vec::new(),
                source_exclude: Vec::new(),
                inherits_include: false,
                inherits_files: false,
                template_include: false,
                template_files: false,
            };
        }
        // Without `files` and `include` the compiler takes every file below the directory. A
        // configuration that extends another and has no `include` of its own inherits the
        // base's, which is not read here: it is taken to select its whole directory too, and
        // the caller adds what other configurations include ([`SelectionMatcher::inherits_include`]).
        // Its own `exclude` still applies, as it replaces the base's.
        let inherits_include = self.extends && self.include.is_none();
        let include = match &self.include {
            Some(patterns) => compile(patterns),
            None if self.files.is_empty() || self.extends => whole_directory(),
            None => Vec::new(),
        };
        let patterns: &[String] = self.exclude.as_deref().unwrap_or_default();
        // An exclusion of the build's own output says nothing about the sources it holds.
        let outputs: Vec<&str> = [&self.out_dir, &self.declaration_dir]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        let source_exclude = patterns
            .iter()
            .filter(|p| !outputs.iter().any(|o| names_directory(p, o)))
            .map(|p| BuildPattern::new(p))
            .collect();
        let mut files: Vec<String> = self.files.iter().map(|f| f.to_ascii_lowercase()).collect();
        files.sort();
        files.dedup();
        SelectionMatcher {
            files,
            include,
            exclude: compile(patterns),
            source_exclude,
            inherits_include,
            inherits_files: self.extends && self.files.is_empty(),
            template_include: self.template_include,
            template_files: self.template_files,
        }
    }
}

/// True when `pattern` names directory `dir` and everything below it: `dir`, `dir/**` or
/// `dir/**/*`.
fn names_directory(pattern: &str, dir: &str) -> bool {
    pattern
        .strip_prefix(dir)
        .is_some_and(|rest| rest.is_empty() || rest == "/**" || rest == "/**/*")
}

/// A [`BuildSelection`] compiled for matching. `files` and `include` compare names ASCII
/// case-insensitively, so a selection is never missed on a file system that ignores case;
/// `exclude` compares them exactly, so an exclusion is never assumed where the compiler might
/// not make it.
#[derive(Clone, Debug)]
pub struct SelectionMatcher {
    /// `files`, ASCII-lowercased and sorted.
    files: Vec<String>,
    include: Vec<BuildPattern>,
    exclude: Vec<BuildPattern>,
    /// The `exclude` patterns other than the build's output directories.
    source_exclude: Vec<BuildPattern>,
    inherits_include: bool,
    inherits_files: bool,
    template_include: bool,
    template_files: bool,
}

impl SelectionMatcher {
    /// True when the configuration gives the compiler the file at `path`: `files` lists it, or
    /// it includes the file and does not exclude it. `None` when `steps` ran out first.
    pub fn selects(&self, path: &str, steps: &mut MatchSteps) -> Option<bool> {
        if self.lists(path) {
            return Some(true);
        }
        Some(self.includes(path, steps)? && !self.excludes(path, steps)?)
    }

    /// True when `files` lists the file at `path`. Listed files are never excluded.
    pub fn lists(&self, path: &str) -> bool {
        !self.files.is_empty() && self.files.binary_search(&path.to_ascii_lowercase()).is_ok()
    }

    /// True when an `include` pattern covers the file at `path`; without `files` and `include`,
    /// when the file is below the configuration's directory. `None` when `steps` ran out first.
    pub fn includes(&self, path: &str, steps: &mut MatchSteps) -> Option<bool> {
        for p in &self.include {
            if p.includes(path, steps)? {
                return Some(true);
            }
        }
        Some(false)
    }

    /// True when an `exclude` pattern excludes the file at `path`. `None` when `steps` ran out
    /// first.
    pub fn excludes(&self, path: &str, steps: &mut MatchSteps) -> Option<bool> {
        for p in &self.exclude {
            if p.excludes(path, steps)? {
                return Some(true);
            }
        }
        Some(false)
    }

    /// True when an `exclude` pattern other than the build's output directories excludes the
    /// file at `path`. `None` when `steps` ran out first.
    pub fn excludes_as_source(&self, path: &str, steps: &mut MatchSteps) -> Option<bool> {
        for p in &self.source_exclude {
            if p.excludes(path, steps)? {
                return Some(true);
            }
        }
        Some(false)
    }

    /// True when the configuration extends another and has no `include` of its own: it then
    /// inherits an `include` that is not read here and may name files anywhere, so a file that
    /// any other configuration includes is selected by this one too unless its own `exclude`
    /// excludes it.
    pub fn inherits_include(&self) -> bool {
        self.inherits_include
    }

    /// True when the configuration extends another and lists no `files` of its own: it then
    /// inherits a `files` that is not read here.
    pub fn inherits_files(&self) -> bool {
        self.inherits_files
    }

    /// True when an `include` pattern starts with `${configDir}`: a configuration that inherits
    /// it ([`SelectionMatcher::inherits_include`]) includes files this one does not, anywhere.
    pub fn has_template_include(&self) -> bool {
        self.template_include
    }

    /// True when a `files` entry starts with `${configDir}`: a configuration that inherits it
    /// ([`SelectionMatcher::inherits_files`]) lists files this one does not, anywhere.
    pub fn has_template_files(&self) -> bool {
        self.template_files
    }
}

/// A step budget shared by many matches: each path segment a match reaches costs one step per
/// pattern segment, and each character a segment's automaton reads costs one step per 64
/// pattern characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MatchSteps {
    left: u64,
}

impl MatchSteps {
    /// A budget of `steps`.
    pub fn new(steps: u64) -> MatchSteps {
        MatchSteps { left: steps }
    }

    /// The steps not spent yet.
    pub fn left(&self) -> u64 {
        self.left
    }

    /// Take `n` steps; false, with the budget spent, when fewer are left.
    fn take(&mut self, n: u64) -> bool {
        match self.left.checked_sub(n) {
            Some(rest) => {
                self.left = rest;
                true
            }
            None => {
                self.left = 0;
                false
            }
        }
    }
}

/// One segment of a [`BuildPattern`].
#[derive(Clone, Debug)]
enum PatternSegment {
    /// `**`: any number of segments, none included.
    AnyDepth,
    /// One segment, with `*` and `?` wildcards.
    Glob(SegmentGlob),
}

/// An `include` or `exclude` pattern (or any path pattern with the same wildcards), relative to
/// the scan root, compiled for matching.
#[derive(Clone, Debug)]
pub struct BuildPattern {
    segments: Vec<PatternSegment>,
}

impl BuildPattern {
    /// The pattern `pattern`, relative to the scan root as [`BuildSelection`] holds it. When its
    /// last segment has no wildcard and no `.`, it names a directory and matches every file
    /// below it.
    pub fn new(pattern: &str) -> BuildPattern {
        let BuildPattern { mut segments } = BuildPattern::file(pattern);
        let names_a_directory = pattern
            .rsplit('/')
            .find(|s| !s.is_empty())
            .is_none_or(|last| !last.contains(['.', '*', '?']));
        if names_a_directory {
            segments.push(PatternSegment::AnyDepth);
            segments.push(PatternSegment::Glob(SegmentGlob::new("*")));
        }
        BuildPattern { segments }
    }

    /// The pattern `pattern` read as file names only: a last segment without a wildcard or a
    /// `.` names that one path, not a directory.
    pub fn file(pattern: &str) -> BuildPattern {
        let mut segments: Vec<PatternSegment> = Vec::new();
        for seg in pattern.split('/').filter(|s| !s.is_empty()) {
            if seg == "**" {
                // `**/**` is one `**`.
                if !matches!(segments.last(), Some(PatternSegment::AnyDepth)) {
                    segments.push(PatternSegment::AnyDepth);
                }
            } else {
                segments.push(PatternSegment::Glob(SegmentGlob::new(seg)));
            }
        }
        BuildPattern { segments }
    }

    /// True when the pattern, as an `include` entry, covers the file at `path`, comparing names
    /// ASCII case-insensitively. `None` when `steps` ran out first.
    pub fn includes(&self, path: &str, steps: &mut MatchSteps) -> Option<bool> {
        self.run(path, true, false, steps)
    }

    /// True when the pattern, as an `exclude` entry, matches the file at `path` or a directory
    /// above it, comparing names exactly. `None` when `steps` ran out first.
    pub fn excludes(&self, path: &str, steps: &mut MatchSteps) -> Option<bool> {
        self.run(path, false, true, steps)
    }

    /// The segment dynamic program. In the column of path segment `j`, `column[i]` says that
    /// the first `i` pattern segments match the first `j` path segments; two columns are kept.
    /// With `prefix`, a match of the first `j > 0` path segments (a directory above the file)
    /// is a match too.
    fn run(&self, path: &str, fold: bool, prefix: bool, steps: &mut MatchSteps) -> Option<bool> {
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let n = self.segments.len();
        let mut column = vec![false; n + 1];
        let mut next = vec![false; n + 1];
        column[0] = true;
        for j in 0..=parts.len() {
            if !column.contains(&true) {
                return Some(false);
            }
            if !steps.take(n as u64 + 1) {
                return None;
            }
            next.iter_mut().for_each(|b| *b = false);
            for i in 0..n {
                if !column[i] {
                    continue;
                }
                match &self.segments[i] {
                    PatternSegment::AnyDepth => {
                        column[i + 1] = true;
                        if j < parts.len() {
                            next[i] = true;
                        }
                    }
                    PatternSegment::Glob(glob) => {
                        if let Some(part) = parts.get(j)
                            && glob.matches(part, fold, steps)?
                        {
                            next[i + 1] = true;
                        }
                    }
                }
            }
            if column[n] && (j == parts.len() || (prefix && j > 0)) {
                return Some(true);
            }
            std::mem::swap(&mut column, &mut next);
        }
        Some(false)
    }
}

/// One pattern segment with `*` and `?` wildcards, as a bit-parallel automaton. State `k` means
/// that the first `k` pattern characters are matched: a `*` state stays active on any
/// character, and any other state moves on when its own character (or anything, for a `?`)
/// comes. Reading one character costs a few word operations per 64 pattern characters, so a
/// match is linear in the text whatever the pattern.
#[derive(Clone, Debug)]
struct SegmentGlob {
    /// Pattern characters, after collapsing consecutive `*`s.
    len: usize,
    /// Bit `k` set for each `*` at position `k`.
    stars: Vec<u64>,
    /// Bit `k` set for each `?` at position `k`.
    any: Vec<u64>,
    /// For each literal character, the positions holding it, sorted by character.
    exact: Vec<(char, Vec<u64>)>,
    /// The same with ASCII letters lowered, for matching that ignores case.
    folded: Vec<(char, Vec<u64>)>,
}

impl SegmentGlob {
    fn new(segment: &str) -> SegmentGlob {
        let mut chars: Vec<char> = Vec::with_capacity(segment.len());
        for c in segment.chars() {
            if !(c == '*' && chars.last() == Some(&'*')) {
                chars.push(c);
            }
        }
        let words = (chars.len() + 1).div_ceil(64);
        let mut stars = vec![0u64; words];
        let mut any = vec![0u64; words];
        let mut exact: Vec<(char, Vec<u64>)> = Vec::new();
        let mut folded: Vec<(char, Vec<u64>)> = Vec::new();
        let set = |table: &mut Vec<(char, Vec<u64>)>, c: char, k: usize| {
            let at = match table.binary_search_by(|(x, _)| x.cmp(&c)) {
                Ok(at) => at,
                Err(at) => {
                    table.insert(at, (c, vec![0u64; words]));
                    at
                }
            };
            table[at].1[k / 64] |= 1 << (k % 64);
        };
        for (k, &c) in chars.iter().enumerate() {
            match c {
                '*' => stars[k / 64] |= 1 << (k % 64),
                '?' => any[k / 64] |= 1 << (k % 64),
                _ => {
                    set(&mut exact, c, k);
                    set(&mut folded, c.to_ascii_lowercase(), k);
                }
            }
        }
        SegmentGlob {
            len: chars.len(),
            stars,
            any,
            exact,
            folded,
        }
    }

    /// True when the segment matches all of `text`; `None` when `steps` ran out first.
    fn matches(&self, text: &str, fold: bool, steps: &mut MatchSteps) -> Option<bool> {
        let words = self.stars.len();
        let cost = (text.chars().count() as u64).saturating_mul(words as u64) + 1;
        if !steps.take(cost) {
            return None;
        }
        let table = if fold { &self.folded } else { &self.exact };
        let mut active = vec![0u64; words];
        active[0] = 1;
        self.close(&mut active);
        for t in text.chars() {
            let key = if fold { t.to_ascii_lowercase() } else { t };
            let own = table
                .binary_search_by(|(x, _)| x.cmp(&key))
                .ok()
                .and_then(|at| table.get(at))
                .map(|(_, mask)| mask.as_slice());
            // States whose character matches `t` move one on; `*` states stay where they are.
            let mut carry = 0u64;
            for w in 0..words {
                let hits = self.any[w] | own.map_or(0, |m| m[w]);
                let moved = active[w] & hits;
                let stay = active[w] & self.stars[w];
                active[w] = stay | (moved << 1) | carry;
                carry = moved >> 63;
            }
            self.close(&mut active);
            if active.iter().all(|&a| a == 0) {
                return Some(false);
            }
        }
        Some(active[self.len / 64] & (1 << (self.len % 64)) != 0)
    }

    /// Add the state after each active `*`, which may match no character.
    fn close(&self, active: &mut [u64]) {
        let mut carry = 0u64;
        for (w, a) in active.iter_mut().enumerate() {
            let from = *a & self.stars[w];
            *a |= (from << 1) | carry;
            carry = from >> 63;
        }
    }
}

/// `pattern`, a `files` entry, pattern or output directory of a configuration file in `dir`,
/// relative to the scan root: backslashes read as slashes, and `.` and `..` resolved. `None`
/// when it is absolute or leaves the scan root.
pub fn normalize_pattern(dir: &str, pattern: &str) -> Option<String> {
    let pattern = pattern.replace('\\', "/");
    let bytes = pattern.as_bytes();
    let drive = bytes.first().is_some_and(u8::is_ascii_alphabetic) && bytes.get(1) == Some(&b':');
    if pattern.starts_with('/') || drive {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in dir.split('/').chain(pattern.split('/')) {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            s => parts.push(s),
        }
    }
    Some(parts.join("/"))
}

/// The JSON value of a JSON-with-comments file, reading past a leading byte-order mark; `None`
/// when the file is not UTF-8 JSON with comments.
pub fn parse_jsonc(bytes: &[u8]) -> Option<Value> {
    let text = std::str::from_utf8(bytes).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    serde_json::from_str::<Value>(&strip_jsonc(text)).ok()
}

/// True for the file names whose `compilerOptions` describe module resolution:
/// `tsconfig.json`, `jsconfig.json` and their variants (`tsconfig.base.json`,
/// `tsconfig.app.json`).
pub fn is_project_config(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".json") && (lower.starts_with("tsconfig") || lower.starts_with("jsconfig"))
}

/// The path aliases of one configuration file at `config_path` (relative to the scan root,
/// forward slashes), sorted by pattern, with `baseUrl` last. Which alias wins for a specifier
/// is decided when imports are resolved: the most specific pattern first.
pub fn path_aliases(config_path: &str, bytes: &[u8]) -> Vec<PathAlias> {
    read_path_aliases(config_path, bytes).aliases
}

/// [`path_aliases`], with the reason when the file could not be read for aliases or was read
/// only in part. A file without `compilerOptions`, or without `paths` and `baseUrl`, simply has
/// no alias: that is no problem.
pub fn read_path_aliases(config_path: &str, bytes: &[u8]) -> ConfigAliases {
    let failed = |problem| ConfigAliases {
        aliases: Vec::new(),
        problem: Some(problem),
    };
    if bytes.len() > MAX_CONFIG_BYTES {
        return failed(AliasProblem::TooLarge);
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return failed(AliasProblem::NotParseable);
    };
    // Editors may save the file with a UTF-8 byte-order mark, which the compiler reads past.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let Ok(json) = serde_json::from_str::<Value>(&strip_jsonc(text)) else {
        return failed(AliasProblem::NotParseable);
    };
    let Some(options) = json.get("compilerOptions").and_then(Value::as_object) else {
        return ConfigAliases::default();
    };
    let scope = config_path
        .rsplit_once('/')
        .map(|(dir, _)| dir.to_string())
        .unwrap_or_default();
    let base_url = options
        .get("baseUrl")
        .and_then(Value::as_str)
        .and_then(|b| join(&scope, b));
    // `paths` targets are relative to baseUrl, or to the configuration file's directory.
    let target_root = base_url.clone().unwrap_or_else(|| scope.clone());
    let mut out: Vec<PathAlias> = Vec::new();
    let mut problem = None;
    if let Some(paths) = options.get("paths").and_then(Value::as_object) {
        if paths.len() > MAX_ALIASES {
            problem = Some(AliasProblem::TooManyAliases);
        }
        for (pattern, targets) in paths.iter().take(MAX_ALIASES) {
            if pattern.len() > MAX_ENTRY_BYTES {
                problem.get_or_insert(AliasProblem::EntriesCut);
                continue;
            }
            if pattern.matches('*').count() > 1 {
                continue;
            }
            let Some(list) = targets.as_array() else {
                continue;
            };
            let written = || list.iter().filter_map(Value::as_str);
            let mut targets: Vec<String> = written()
                .filter(|t| t.len() <= MAX_ENTRY_BYTES && t.matches('*').count() <= 1)
                .filter_map(|t| join(&target_root, t))
                .take(MAX_TARGETS + 1)
                .collect();
            if targets.len() > MAX_TARGETS || written().any(|t| t.len() > MAX_ENTRY_BYTES) {
                targets.truncate(MAX_TARGETS);
                problem.get_or_insert(AliasProblem::EntriesCut);
            }
            if !targets.is_empty() {
                out.push(PathAlias {
                    scope: scope.clone(),
                    pattern: pattern.clone(),
                    targets,
                });
            }
        }
    }
    if let Some(base) = base_url {
        let target = if base.is_empty() {
            "*".to_string()
        } else {
            format!("{base}/*")
        };
        out.push(PathAlias {
            scope,
            pattern: "*".into(),
            targets: vec![target],
        });
    }
    ConfigAliases {
        aliases: out,
        problem,
    }
}

/// `dir/rel` normalised (`.` and `..` resolved, no leading `./`), or `None` when it leaves the
/// scan root or is absolute.
fn join(dir: &str, rel: &str) -> Option<String> {
    if rel.starts_with('/') || rel.contains('\\') || rel.contains(':') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in dir.split('/').chain(rel.split('/')) {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            s => parts.push(s),
        }
    }
    Some(parts.join("/"))
}

/// JSON with comments and trailing commas made plain JSON: `//` and `/* */` comments outside
/// strings are removed, and a comma followed only by whitespace before `}` or `]` is dropped.
fn strip_jsonc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            match c {
                '\\' => {
                    if let Some(n) = chars.next() {
                        out.push(n);
                    }
                }
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push(c);
            }
            '/' if chars.peek() == Some(&'/') => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut prev = '\0';
                for n in chars.by_ref() {
                    if prev == '*' && n == '/' {
                        break;
                    }
                    prev = n;
                }
                out.push(' ');
            }
            _ => out.push(c),
        }
    }
    drop_trailing_commas(&out)
}

/// Remove commas that only whitespace separates from a closing `}` or `]` (outside strings).
fn drop_trailing_commas(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut in_string = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            out.push(c);
            if c == '\\' {
                if let Some(&n) = chars.get(i + 1) {
                    out.push(n);
                    i += 1;
                }
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
        }
        if c == ',' {
            let next = chars[i + 1..].iter().find(|ch| !ch.is_whitespace());
            if matches!(next, Some('}') | Some(']')) {
                i += 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aliases(path: &str, text: &str) -> Vec<(String, String, Vec<String>)> {
        path_aliases(path, text.as_bytes())
            .into_iter()
            .map(|a| (a.scope, a.pattern, a.targets))
            .collect()
    }

    #[test]
    fn paths_resolve_against_base_url() {
        let text = r#"{
          // Project aliases.
          "compilerOptions": {
            "baseUrl": "./src",
            "paths": {
              "@app/*": ["app/*", "legacy/app/*"],
              "config": ["../config/index.ts"], /* the settings module */
            },
          },
        }"#;
        assert_eq!(
            aliases("web/tsconfig.json", text),
            vec![
                (
                    "web".into(),
                    "@app/*".into(),
                    vec!["web/src/app/*".into(), "web/src/legacy/app/*".into()]
                ),
                (
                    "web".into(),
                    "config".into(),
                    vec!["web/config/index.ts".into()]
                ),
                ("web".into(), "*".into(), vec!["web/src/*".into()]),
            ]
        );
    }

    #[test]
    fn paths_without_base_url_are_relative_to_the_file() {
        let text = r##"{"compilerOptions": {"paths": {"#lib/*": ["./lib/*"]}}}"##;
        assert_eq!(
            aliases("tsconfig.json", text),
            vec![("".into(), "#lib/*".into(), vec!["lib/*".into()])]
        );
    }

    #[test]
    fn strings_keep_comment_like_text() {
        let text = r#"{"compilerOptions": {"paths": {"a//b/*": ["x/*,"], "c": ["/*y*/"]}}}"#;
        let got = aliases("tsconfig.json", text);
        assert_eq!(got[0], ("".into(), "a//b/*".into(), vec!["x/*,".into()]));
        // An absolute target is dropped, and with it the alias.
        assert_eq!(got.len(), 1);
    }

    #[test]
    fn hostile_and_malformed_files_give_no_aliases() {
        assert!(path_aliases("tsconfig.json", b"{").is_empty());
        assert!(path_aliases("tsconfig.json", b"\xff\xfe").is_empty());
        assert!(path_aliases("tsconfig.json", b"[1, 2]").is_empty());
        assert!(aliases("tsconfig.json", r#"{"compilerOptions": {"paths": 3}}"#).is_empty());
        // Targets that leave the scan root, wildcards beyond one, oversized entries.
        let text = r#"{"compilerOptions": {"paths": {
            "a/*": ["../../outside/*"], "b/**": ["b/*"], "c/*": ["c/*/*"], "d": ["C:/x"]}}}"#;
        assert!(aliases("tsconfig.json", text).is_empty());
        let big = format!(
            r#"{{"compilerOptions": {{"paths": {{"{}": ["x"]}}}}}}"#,
            "p".repeat(MAX_ENTRY_BYTES + 1)
        );
        assert!(aliases("tsconfig.json", &big).is_empty());
        let huge = vec![b' '; MAX_CONFIG_BYTES + 1];
        assert!(path_aliases("tsconfig.json", &huge).is_empty());
        let unterminated = "{\"compilerOptions\": {/* never closed";
        assert!(aliases("tsconfig.json", unterminated).is_empty());
    }

    #[test]
    fn files_that_cannot_be_read_for_aliases_say_why() {
        let problem = |bytes: &[u8]| read_path_aliases("web/tsconfig.json", bytes).problem;
        let huge = vec![b' '; MAX_CONFIG_BYTES + 1];
        assert_eq!(problem(&huge), Some(AliasProblem::TooLarge));
        assert_eq!(problem(b"{"), Some(AliasProblem::NotParseable));
        assert_eq!(problem(b"\xff\xfe{}"), Some(AliasProblem::NotParseable));
        assert_eq!(
            problem(b"{\"compilerOptions\": {/* never closed"),
            Some(AliasProblem::NotParseable)
        );
        // Nesting deeper than the JSON reader allows is a parse failure, never a crash.
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert_eq!(problem(deep.as_bytes()), Some(AliasProblem::NotParseable));
        // A valid file without aliases, or without compiler options, has no problem.
        assert_eq!(problem(b"{}"), None);
        assert_eq!(problem(b"[1, 2]"), None);
        assert_eq!(problem(br#"{"compilerOptions": {"strict": true}}"#), None);
        let ok = read_path_aliases(
            "web/tsconfig.json",
            br#"{"compilerOptions": {"baseUrl": "."}}"#,
        );
        assert_eq!(ok.problem, None);
        assert_eq!(ok.aliases.len(), 1);
        // Every problem has an engine-written description.
        for p in [
            AliasProblem::TooLarge,
            AliasProblem::NotParseable,
            AliasProblem::TooManyAliases,
        ] {
            assert!(p.describe().contains("module-path aliases"));
        }
    }

    #[test]
    fn a_byte_order_mark_is_read_past() {
        let with_mark = b"\xef\xbb\xbf{\"compilerOptions\": {\"baseUrl\": \"src\"}}";
        let read = read_path_aliases("web/tsconfig.json", with_mark);
        assert_eq!(read.problem, None);
        assert_eq!(
            read.aliases,
            read_path_aliases(
                "web/tsconfig.json",
                br#"{"compilerOptions": {"baseUrl": "src"}}"#
            )
            .aliases
        );
        assert_eq!(read.aliases.len(), 1);
        // Only a leading mark: one later in the text is not JSON whitespace.
        assert_eq!(
            read_path_aliases("web/tsconfig.json", b"{\xef\xbb\xbf}").problem,
            Some(AliasProblem::NotParseable)
        );
    }

    #[test]
    fn many_aliases_are_capped() {
        let entries: Vec<String> = (0..1000)
            .map(|i| format!(r#""p{i}/*": ["src/{i}/*"]"#))
            .collect();
        let text = format!(
            r#"{{"compilerOptions": {{"paths": {{{}}}}}}}"#,
            entries.join(",")
        );
        assert_eq!(aliases("tsconfig.json", &text).len(), MAX_ALIASES);
        let read = read_path_aliases("tsconfig.json", text.as_bytes());
        assert_eq!(read.problem, Some(AliasProblem::TooManyAliases));
        assert_eq!(read.aliases.len(), MAX_ALIASES);
    }

    #[test]
    fn project_config_names() {
        assert!(is_project_config("tsconfig.json"));
        assert!(is_project_config("apps/web/tsconfig.base.json"));
        assert!(is_project_config("jsconfig.json"));
        assert!(!is_project_config("package.json"));
        assert!(!is_project_config("src/tsconfig.ts"));
    }

    fn selection(path: &str, text: &str) -> BuildSelection {
        let read = read_build_selection(path, text.as_bytes());
        assert_eq!(read.limit, None, "{text}");
        read.selection.unwrap_or_default()
    }

    fn budget() -> MatchSteps {
        MatchSteps::new(1 << 24)
    }

    fn selects(config: &BuildSelection, path: &str) -> bool {
        config
            .matcher()
            .selects(path, &mut budget())
            .unwrap_or(true)
    }

    fn excluded_as_source(config: &BuildSelection, path: &str) -> bool {
        config
            .matcher()
            .excludes_as_source(path, &mut budget())
            .unwrap_or(false)
    }

    /// The steps one match spends, with a budget that never runs out.
    fn steps_spent(spend: impl FnOnce(&mut MatchSteps) -> Option<bool>) -> (Option<bool>, u64) {
        let mut steps = MatchSteps::new(u64::MAX);
        let found = spend(&mut steps);
        (found, u64::MAX - steps.left())
    }

    #[test]
    fn build_selection_lists_are_read_relative_to_the_configuration() {
        let config = selection(
            "web/tsconfig.json",
            r#"{
              // The project build.
              "extends": "./tsconfig.base.json",
              "compilerOptions": {"outDir": "./dist", "declarationDir": "types/"},
              "files": ["./src/main.ts", "../shared/env.ts"],
              "include": ["src", "tools/**/*.ts",],
              "exclude": ["src/snippets/**", "dist"],
            }"#,
        );
        assert_eq!(
            config,
            BuildSelection {
                dir: "web".into(),
                unreadable: false,
                files: vec!["web/src/main.ts".into(), "shared/env.ts".into()],
                include: Some(vec!["web/src".into(), "web/tools/**/*.ts".into()]),
                exclude: Some(vec!["web/src/snippets/**".into(), "web/dist".into()]),
                out_dir: Some("web/dist".into()),
                declaration_dir: Some("web/types".into()),
                extends: true,
                template_files: false,
                template_include: false,
            }
        );
        let plain = selection("tsconfig.json", r#"{"extends": null, "include": null}"#);
        assert!(!plain.extends);
        assert_eq!(plain.include, None);
        assert_eq!(plain.dir, "");
    }

    #[test]
    fn entries_that_leave_the_scan_root_or_are_absolute_are_left_out() {
        let config = selection(
            "app/tsconfig.json",
            r#"{"include": ["../../up", "/abs/**", "C:\\x\\**", "../lib/**/*", "..\\docs"],
                "compilerOptions": {"outDir": "../../out"}}"#,
        );
        assert_eq!(config.include, Some(vec!["lib/**/*".into(), "docs".into()]));
        assert_eq!(config.out_dir, None);
        assert_eq!(
            normalize_pattern("web", "./src/../lib/x.ts").as_deref(),
            Some("web/lib/x.ts")
        );
        assert_eq!(normalize_pattern("web", "..\\x").as_deref(), Some("x"));
        assert_eq!(normalize_pattern("web", "").as_deref(), Some("web"));
        assert_eq!(normalize_pattern("", ".."), None);
        assert_eq!(normalize_pattern("web", "/x"), None);
        assert_eq!(normalize_pattern("web", "c:/x"), None);
    }

    #[test]
    fn the_configuration_directory_template_is_the_directory_of_the_file() {
        let text = r#"{
            "compilerOptions": {
                "outDir": "${configDir}/dist", "declarationDir": "${CONFIGDIR}/../types"
            },
            "files": ["${configDir}/main.ts"],
            "include": ["${configDir}/../snippets", "${configDir}src/**/*.ts", "lib"],
            "exclude": ["${configDir}", "${configDir}/dist"]
        }"#;
        let config = selection("web/config/tsconfig.json", text);
        assert_eq!(config.out_dir.as_deref(), Some("web/config/dist"));
        assert_eq!(config.declaration_dir.as_deref(), Some("web/types"));
        assert_eq!(config.files, vec!["web/config/main.ts"]);
        assert_eq!(
            config.include,
            Some(vec![
                "web/snippets".to_string(),
                "web/config/src/**/*.ts".to_string(),
                "web/config/lib".to_string(),
            ])
        );
        assert_eq!(
            config.exclude,
            Some(vec![
                "web/config".to_string(),
                "web/config/dist".to_string()
            ])
        );
        assert!(config.template_files && config.template_include);
        let matcher = config.matcher();
        assert!(matcher.has_template_files() && matcher.has_template_include());
        assert_eq!(
            matcher.includes("web/snippets/ping.ts", &mut budget()),
            Some(true)
        );
        // Only at the start of an entry, and only in the lists that select files does it make a
        // selection depend on who extends the configuration.
        let other = selection(
            "tsconfig.json",
            r#"{"files": ["a.ts"], "include": ["src/${configDir}", "${configDi"],
                "exclude": ["${configDir}/x"], "compilerOptions": {"outDir": "${configDir}"}}"#,
        );
        assert!(!other.template_files && !other.template_include);
        assert_eq!(
            other.include,
            Some(vec![
                "src/${configDir}".to_string(),
                "${configDi".to_string()
            ])
        );
        assert_eq!(other.out_dir.as_deref(), Some(""));
        // A character boundary inside the template's length is no template.
        let accents = selection("tsconfig.json", r#"{"include": ["${configDi\u00e9}"]}"#);
        assert!(!accents.template_include);
    }

    #[test]
    fn without_files_or_include_every_file_below_the_directory_is_selected() {
        for text in [
            "{}",
            r#"{"compilerOptions": {"strict": true}}"#,
            r#"{"files": []}"#,
        ] {
            let config = selection("web/tsconfig.json", text);
            assert!(selects(&config, "web/a.ts"), "{text}");
            assert!(selects(&config, "web/x/y/.hidden/z.tsx"), "{text}");
            assert!(!selects(&config, "other/a.ts"), "{text}");
            assert!(!selects(&config, "website/a.ts"), "{text}");
        }
        let root = selection("tsconfig.json", "{}");
        assert!(selects(&root, "a.ts"));
        assert!(selects(&root, "deep/er/a.ts"));
    }

    #[test]
    fn files_select_only_what_they_list_and_are_never_excluded() {
        let config = selection(
            "tsconfig.json",
            r#"{"files": ["src/a.ts"], "exclude": ["src"]}"#,
        );
        assert!(selects(&config, "src/a.ts"));
        assert!(selects(&config, "SRC/A.ts"));
        assert!(!selects(&config, "src/b.ts"));
        assert!(config.matcher().lists("src/a.ts"));
        assert!(!config.matcher().inherits_include());
    }

    #[test]
    fn include_and_exclude_follow_the_compiler_wildcards() {
        let config = selection(
            "tsconfig.json",
            r#"{"include": ["src/**/*.ts", "lib/*.ts", "scripts", "SHARED"],
                "exclude": ["src/**/*.spec.ts", "src/generated", "lib/gen?.ts", "shared/Vendor"]}"#,
        );
        for (path, expected) in [
            ("src/a.ts", true),
            ("src/x/y/a.ts", true),
            ("src/a.js", false),
            ("src/x/a.spec.ts", false),
            ("src/generated/a.ts", false),
            ("src/generated/deep/a.ts", false),
            ("src/generatedx/a.ts", true),
            ("lib/a.ts", true),
            ("lib/x/a.ts", false),
            ("lib/gen1.ts", false),
            ("lib/gen12.ts", true),
            ("scripts/x/y.ts", true),
            ("scripts.ts", false),
            // `include` ignores case; `exclude` does not.
            ("shared/a.ts", true),
            ("shared/vendor/a.ts", true),
            ("shared/Vendor/a.ts", false),
        ] {
            assert_eq!(selects(&config, path), expected, "{path}");
        }
    }

    #[test]
    fn a_configuration_that_extends_another_without_an_include_takes_its_whole_directory() {
        let config = selection(
            "web/tsconfig.build.json",
            r#"{"extends": "./tsconfig.json", "files": ["main.ts"], "exclude": ["**/*.spec.ts"]}"#,
        );
        assert!(config.matcher().inherits_include());
        assert!(selects(&config, "web/src/a.ts"));
        assert!(!selects(&config, "web/src/a.spec.ts"));
        assert!(!selects(&config, "app/a.ts"));
        let own = selection(
            "web/tsconfig.build.json",
            r#"{"extends": "./tsconfig.json", "include": ["src"]}"#,
        );
        assert!(!own.matcher().inherits_include());
        assert!(selects(&own, "web/src/a.ts"));
        assert!(!selects(&own, "web/tools/a.ts"));
    }

    #[test]
    fn exclusions_of_the_build_output_are_not_source_exclusions() {
        let config = selection(
            "web/tsconfig.json",
            r#"{"compilerOptions": {"outDir": "dist", "declarationDir": "./types"},
                "exclude": ["dist", "./types/**", "snippets/**/*", "dist/extra"]}"#,
        );
        let matcher = config.matcher();
        assert_eq!(matcher.excludes("web/dist/a.ts", &mut budget()), Some(true));
        assert!(!excluded_as_source(&config, "web/dist/a.ts"));
        assert!(!excluded_as_source(&config, "web/types/a.ts"));
        assert!(excluded_as_source(&config, "web/snippets/a.ts"));
        assert!(excluded_as_source(&config, "web/dist/extra/a.ts"));
        assert!(!excluded_as_source(&config, "web/src/a.ts"));
    }

    #[test]
    fn an_unreadable_configuration_selects_its_whole_directory_and_excludes_nothing() {
        for text in [
            "{",
            "[1, 2]",
            r#"{"include": "src"}"#,
            r#"{"exclude": [1]}"#,
            r#"{"files": {"a": "b"}}"#,
        ] {
            let config = selection("web/tsconfig.json", text);
            assert!(config.unreadable, "{text}");
            assert!(selects(&config, "web/src/a.ts"), "{text}");
            assert!(!selects(&config, "other/a.ts"), "{text}");
            assert!(!excluded_as_source(&config, "web/src/a.ts"), "{text}");
        }
        let not_utf8 = read_build_selection("tsconfig.json", b"\xff\xfe{}");
        assert!(not_utf8.selection.is_some_and(|s| s.unreadable));
        let with_mark =
            read_build_selection("tsconfig.json", b"\xef\xbb\xbf{\"include\": [\"src\"]}");
        assert_eq!(
            with_mark.selection.and_then(|s| s.include),
            Some(vec!["src".to_string()])
        );
    }

    #[test]
    fn configurations_past_a_limit_say_which() {
        let limit = |text: String| read_build_selection("tsconfig.json", text.as_bytes()).limit;
        let list = |n: usize, f: &dyn Fn(usize) -> String| -> String {
            (0..n)
                .map(|i| format!("\"{}\"", f(i)))
                .collect::<Vec<_>>()
                .join(",")
        };
        assert_eq!(
            limit(" ".repeat(MAX_CONFIG_BYTES + 1)),
            Some(BuildLimit::TooLarge)
        );
        let files = |n| format!("{{\"files\": [{}]}}", list(n, &|i| format!("src/{i}.ts")));
        assert_eq!(limit(files(MAX_FILES_ENTRIES)), None);
        assert_eq!(
            limit(files(MAX_FILES_ENTRIES + 1)),
            Some(BuildLimit::TooManyEntries)
        );
        let patterns = |n: usize| {
            format!(
                "{{\"include\": [{}], \"exclude\": [{}]}}",
                list(n / 2, &|i| format!("src/{i}")),
                list(n - n / 2, &|i| format!("lib/{i}"))
            )
        };
        assert_eq!(limit(patterns(MAX_BUILD_PATTERNS)), None);
        assert_eq!(
            limit(patterns(MAX_BUILD_PATTERNS + 1)),
            Some(BuildLimit::TooManyPatterns)
        );
        let long = "a".repeat(MAX_PATTERN_BYTES);
        let longer = "a".repeat(MAX_PATTERN_BYTES + 1);
        assert_eq!(limit(format!("{{\"exclude\": [\"{long}\"]}}")), None);
        assert_eq!(
            limit(format!("{{\"exclude\": [\"{longer}\"]}}")),
            Some(BuildLimit::EntryTooLong)
        );
        assert_eq!(
            limit(format!(
                "{{\"compilerOptions\": {{\"outDir\": \"{longer}\"}}}}"
            )),
            Some(BuildLimit::EntryTooLong)
        );
        for l in [
            BuildLimit::TooLarge,
            BuildLimit::TooManyEntries,
            BuildLimit::TooManyPatterns,
            BuildLimit::EntryTooLong,
            BuildLimit::TooDeep,
        ] {
            assert_eq!(serde_json::to_value(l).ok(), Some(Value::from(l.as_str())));
        }
    }

    #[test]
    fn segment_wildcards_match_whole_segments() {
        let glob = |pattern: &str, text: &str, fold: bool| {
            SegmentGlob::new(pattern)
                .matches(text, fold, &mut budget())
                .unwrap_or(false)
        };
        assert!(glob("*", "a", false));
        assert!(glob("a*", "a", false));
        assert!(glob("a*", "abc", false));
        assert!(!glob("a*", "ba", false));
        assert!(glob("*.ts", "x.ts", false));
        assert!(!glob("*.ts", "x.tsx", false));
        assert!(glob("a?c", "abc", false));
        assert!(!glob("a?c", "ac", false));
        assert!(glob("***a**", "xxa", false));
        assert!(glob("\u{e9}*", "\u{e9}1", false));
        assert!(glob("ABC", "abc", true));
        assert!(!glob("ABC", "abc", false));
        assert!(!glob("\u{c9}", "\u{e9}", true));
        // Patterns longer than one machine word carry states across words.
        let long = format!("{}b", "?".repeat(70));
        assert!(glob(&long, &format!("{}b", "a".repeat(70)), false));
        assert!(!glob(&long, &format!("{}b", "a".repeat(69)), false));
        let stars = format!("{}z", "*y".repeat(40));
        assert!(glob(&stars, &format!("{}z", "xy".repeat(40)), false));
        assert!(!glob(&stars, &format!("{}z", "xy".repeat(39)), false));
        // A `*` at the last position of a word.
        let edge = format!("{}*b", "?".repeat(63));
        assert!(glob(&edge, &format!("{}b", "a".repeat(63)), false));
        assert!(glob(&edge, &format!("{}xyzb", "a".repeat(63)), false));
        assert!(!glob(&edge, &format!("{}b", "a".repeat(62)), false));
    }

    #[test]
    fn hostile_patterns_match_in_linear_steps() {
        // The steps one match spends for inputs of size n, 2n and 3n: each further n costs the
        // same, and no more than a fixed amount per input unit.
        let increments = |spend: &dyn Fn(usize) -> (Option<bool>, u64), n: usize| {
            let (found, first) = spend(n);
            assert_eq!(found, Some(false));
            let (_, second) = spend(2 * n);
            let (_, third) = spend(3 * n);
            (first, second - first, third - second)
        };
        // Star runs inside one segment: a few word operations per character.
        let stars = BuildPattern::new(&format!("{}b.ts", "*a".repeat(250)));
        let one_segment = |n: usize| steps_spent(|s| stars.includes(&"a".repeat(n), s));
        let (first, a, b) = increments(&one_segment, 4000);
        assert_eq!(a, b);
        assert!(first <= 4000 * 8 + 16, "{first}");
        // Many `**` between segments, against a deep path: a few steps per pattern segment for
        // each path segment.
        let depth = BuildPattern::new(&format!("{}b", "**/a/".repeat(100)));
        let pattern_segments = depth.segments.len() as u64;
        let deep = |n: usize| steps_spent(|s| depth.excludes(&vec!["a"; n].join("/"), s));
        let (first, a, b) = increments(&deep, 1000);
        assert_eq!(a, b);
        assert!(first <= 1001 * 3 * (pattern_segments + 1), "{first}");
        // Consecutive `**` are one; a last segment without a wildcard or a `.` is a directory.
        assert_eq!(BuildPattern::new("**/**/**/x.ts").segments.len(), 2);
        assert_eq!(BuildPattern::new("src").segments.len(), 3);
        assert_eq!(BuildPattern::file("src").segments.len(), 1);
    }

    #[test]
    fn the_step_budget_stops_matching() {
        let config = selection("tsconfig.json", r#"{"include": ["src/**/*.ts"]}"#);
        let matcher = config.matcher();
        let mut steps = MatchSteps::new(2);
        assert_eq!(matcher.selects("src/a/b/c.ts", &mut steps), None);
        assert_eq!(steps.left(), 0);
        assert_eq!(matcher.selects("src/a/b/c.ts", &mut steps), None);
        // Listed files cost no step.
        let listed = selection("tsconfig.json", r#"{"files": ["a.ts"]}"#);
        assert_eq!(listed.matcher().selects("a.ts", &mut steps), Some(true));
    }

    #[test]
    fn entries_past_their_length_or_targets_are_cut_and_the_file_says_so() {
        let config = |pattern: &str, targets: &[String]| {
            let list: Vec<String> = targets.iter().map(|t| format!("\"{t}\"")).collect();
            let text = format!(
                "{{\"compilerOptions\": {{\"paths\": {{\"{pattern}\": [{}]}}}}}}",
                list.join(", ")
            );
            read_path_aliases("tsconfig.json", text.as_bytes())
        };
        let targets = |n: usize| -> Vec<String> { (0..n).map(|i| format!("src{i}/*")).collect() };
        let within = config("@app/*", &targets(MAX_TARGETS));
        assert_eq!(within.problem, None);
        let many = config("@app/*", &targets(MAX_TARGETS + 1));
        assert_eq!(many.problem, Some(AliasProblem::EntriesCut));
        assert_eq!(many.aliases[0].targets, within.aliases[0].targets);
        let long = "a".repeat(MAX_ENTRY_BYTES + 1);
        let pattern = config(&long, &targets(1));
        assert_eq!(pattern.problem, Some(AliasProblem::EntriesCut));
        assert!(pattern.aliases.is_empty());
        let target = config("@app/*", &[long, "src/*".to_string()]);
        assert_eq!(target.problem, Some(AliasProblem::EntriesCut));
        assert_eq!(target.aliases[0].targets, ["src/*"]);
        assert!(
            target
                .problem
                .is_some_and(|p| p.describe().contains("1024 bytes"))
        );
    }
}
