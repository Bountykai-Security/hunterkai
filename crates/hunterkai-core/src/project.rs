//! Facts read from the scanned project's own build files.
//!
//! These are data, like a manifest: they describe how the project's code fits together. They
//! never come from HunterKai configuration in the tree, and they can only add to an analysis
//! (more modules resolved), never hide a finding.

use serde::{Deserialize, Serialize};

/// A module-path alias of a JavaScript or TypeScript project, from the `compilerOptions` of a
/// `tsconfig.json` or `jsconfig.json`: `paths` entries, and `baseUrl` on its own as the alias
/// `*`. An import specifier matching `pattern` names the first target that is a module of the
/// scan. An import resolved this way keeps its library API path as well, so an alias that
/// shares a library's name cannot hide that library's calls.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PathAlias {
    /// The directory the alias applies under: the configuration file's directory, relative to
    /// the scan root with forward slashes (`""` for the root).
    pub scope: String,
    /// The specifier pattern, with at most one `*` (`@app/*`, `config`, `*`).
    pub pattern: String,
    /// Targets relative to the scan root, tried in order. A `*` stands for what the pattern's
    /// `*` matched (`src/app/*`).
    pub targets: Vec<String>,
}

impl PathAlias {
    /// What the pattern's `*` matches in `spec` (the empty string for a pattern without `*`
    /// that equals `spec`), or `None` when the pattern does not match.
    pub fn capture<'s>(&self, spec: &'s str) -> Option<&'s str> {
        match self.pattern.split_once('*') {
            None => (spec == self.pattern).then_some(""),
            Some((prefix, suffix)) => spec.strip_prefix(prefix)?.strip_suffix(suffix),
        }
    }

    /// True when the alias applies to a file at `path` (relative to the scan root).
    pub fn applies_to(&self, path: &str) -> bool {
        self.scope.is_empty()
            || path
                .strip_prefix(self.scope.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    }

    /// The length of the pattern's text before its `*`: TypeScript prefers the matching pattern
    /// with the longest prefix, and an exact pattern over any wildcard one.
    pub fn specificity(&self) -> usize {
        match self.pattern.split_once('*') {
            None => usize::MAX,
            Some((prefix, _)) => prefix.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alias(scope: &str, pattern: &str) -> PathAlias {
        PathAlias {
            scope: scope.into(),
            pattern: pattern.into(),
            targets: vec!["src/*".into()],
        }
    }

    #[test]
    fn patterns_capture_the_wildcard() {
        assert_eq!(
            alias("", "@app/*").capture("@app/db/client"),
            Some("db/client")
        );
        assert_eq!(alias("", "@app/*").capture("@other/db"), None);
        assert_eq!(alias("", "*.css").capture("theme.css"), Some("theme"));
        assert_eq!(alias("", "config").capture("config"), Some(""));
        assert_eq!(alias("", "config").capture("config/x"), None);
        assert_eq!(alias("", "*").capture("lodash"), Some("lodash"));
        // A prefix and suffix that overlap in the specifier do not match.
        assert_eq!(alias("", "ab*ba").capture("aba"), None);
    }

    #[test]
    fn scopes_and_specificity() {
        assert!(alias("", "*").applies_to("src/a.ts"));
        assert!(alias("web", "*").applies_to("web/src/a.ts"));
        assert!(!alias("web", "*").applies_to("website/a.ts"));
        assert!(!alias("web", "*").applies_to("api/a.ts"));
        assert!(alias("", "config").specificity() > alias("", "@app/lib/*").specificity());
        assert!(alias("", "@app/lib/*").specificity() > alias("", "@app/*").specificity());
    }
}
