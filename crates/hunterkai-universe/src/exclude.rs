//! User excludes: glob patterns from the user's own configuration (never from the scanned tree).
//!
//! Each pattern is matched against the repository-relative path (forward slashes) of every
//! file and directory the walk meets:
//!
//! * a pattern without a slash matches the entry's name at any depth (`*.min.js`, `fixtures`);
//! * a pattern with a slash matches the whole path from the root (`docs/build`, `src/*.gen.py`);
//!   a leading `/` or `./` only anchors it and is dropped;
//! * a trailing `/` makes the pattern match directories only (`out/`);
//! * a trailing `/**` matches everything below a directory, and the directory itself, so
//!   `docs/**` excludes the `docs` directory as a whole;
//! * `*` and `?` never match `/`, `**` matches any number of components, and `[...]` and
//!   `{a,b}` work as in [`globset`];
//! * matching is case-sensitive, and a backslash is read as a path separator, so a pattern
//!   means the same on every platform.
//!
//! A matching directory becomes one `user-exclude` directory row and is not entered; a matching
//! file becomes a `user-exclude` file row.

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use crate::UniverseError;

/// Compiled user excludes.
pub(crate) struct Excludes {
    set: GlobSet,
    /// Per glob: matches directories only.
    dir_only: Vec<bool>,
}

impl Excludes {
    /// Compile the patterns; the first invalid one is an error naming it.
    pub(crate) fn new(patterns: &[String]) -> Result<Excludes, UniverseError> {
        let mut builder = GlobSetBuilder::new();
        let mut dir_only = Vec::with_capacity(patterns.len());
        for pattern in patterns {
            let bad = |reason: String| UniverseError::BadExclude {
                pattern: pattern.clone(),
                reason,
            };
            for (glob, only_dirs) in normalise(pattern).map_err(|r| bad(r.to_owned()))? {
                let compiled = GlobBuilder::new(&glob)
                    .literal_separator(true)
                    .backslash_escape(false)
                    .case_insensitive(false)
                    .build()
                    .map_err(|e| bad(e.kind().to_string()))?;
                builder.add(compiled);
                dir_only.push(only_dirs);
            }
        }
        let set = builder.build().map_err(|e| UniverseError::BadExclude {
            pattern: patterns.join(", "),
            reason: e.kind().to_string(),
        })?;
        Ok(Excludes { set, dir_only })
    }

    /// True when the entry at `path` is excluded.
    pub(crate) fn is_excluded(&self, path: &str, is_dir: bool) -> bool {
        if self.set.is_empty() {
            return false;
        }
        self.set
            .matches(path)
            .into_iter()
            .any(|i| is_dir || !self.dir_only.get(i).copied().unwrap_or(false))
    }
}

/// Turn a user pattern into globs over repository-relative paths, each with "directories only".
fn normalise(pattern: &str) -> Result<Vec<(String, bool)>, &'static str> {
    let p = pattern.trim().replace('\\', "/");
    if p.is_empty() {
        return Err("empty pattern");
    }
    let (p, dir_only) = match p.strip_suffix('/') {
        Some(rest) => (rest, true),
        None => (p.as_str(), false),
    };
    let (p, anchored) = if let Some(rest) = p.strip_prefix("./") {
        (rest, true)
    } else if let Some(rest) = p.strip_prefix('/') {
        (rest, true)
    } else {
        (p, false)
    };
    if p.is_empty() || p == "." || p == ".." || p.starts_with('/') || p.ends_with('/') {
        return Err("the pattern names no file or directory");
    }
    let rooted = |glob: &str| {
        if anchored || p.contains('/') || glob.starts_with("**") {
            glob.to_owned()
        } else {
            format!("**/{glob}")
        }
    };
    let mut globs = vec![(rooted(p), dir_only)];
    // `dir/**` matches below `dir` but not `dir` itself; take the directory as a whole too.
    if let Some(dir) = p.strip_suffix("/**").filter(|d| !d.is_empty()) {
        globs.push((rooted(dir), true));
    }
    Ok(globs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(patterns: &[&str]) -> Excludes {
        let owned: Vec<String> = patterns.iter().map(|s| (*s).to_owned()).collect();
        Excludes::new(&owned).unwrap()
    }

    #[test]
    fn bare_names_match_at_any_depth() {
        let e = ex(&["*.min.js", "fixtures"]);
        assert!(e.is_excluded("a.min.js", false));
        assert!(e.is_excluded("web/static/a.min.js", false));
        assert!(e.is_excluded("tests/fixtures", true));
        assert!(e.is_excluded("fixtures", false));
        assert!(!e.is_excluded("a.js", false));
    }

    #[test]
    fn slashes_anchor_to_the_root() {
        let e = ex(&["docs/build", "/top.py", "./gen/*.py"]);
        assert!(e.is_excluded("docs/build", true));
        assert!(!e.is_excluded("x/docs/build", true));
        assert!(e.is_excluded("top.py", false));
        assert!(!e.is_excluded("sub/top.py", false));
        assert!(e.is_excluded("gen/a.py", false));
        assert!(!e.is_excluded("gen/deep/a.py", false));
    }

    #[test]
    fn directory_only_and_double_star() {
        let e = ex(&["out/", "src/**/snapshots"]);
        assert!(e.is_excluded("out", true));
        assert!(e.is_excluded("pkg/out", true));
        assert!(!e.is_excluded("out", false));
        assert!(e.is_excluded("src/snapshots", true));
        assert!(e.is_excluded("src/a/b/snapshots", true));
    }

    #[test]
    fn a_trailing_double_star_takes_the_whole_directory() {
        let e = ex(&["docs/**"]);
        assert!(e.is_excluded("docs", true));
        assert!(e.is_excluded("docs/a/b.md", false));
        assert!(!e.is_excluded("src/docs", true));
    }

    #[test]
    fn backslashes_are_separators_and_case_matters() {
        let e = ex(&["build\\gen"]);
        assert!(e.is_excluded("build/gen", true));
        let e = ex(&["README.md"]);
        assert!(!e.is_excluded("readme.md", false));
    }

    #[test]
    fn invalid_patterns_are_errors() {
        for bad in ["", "   ", "/", "./", "a[", "{a,b"] {
            let r = Excludes::new(&[bad.to_owned()]);
            assert!(
                matches!(r, Err(UniverseError::BadExclude { .. })),
                "{bad:?} should be rejected"
            );
        }
        assert!(!ex(&[]).is_excluded("anything", false));
        assert!(!ex(&[]).is_excluded("anything", true));
    }
}
