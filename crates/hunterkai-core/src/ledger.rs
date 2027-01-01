//! The coverage ledger: what a scan analysed, partly analysed, skipped or could not resolve.
//!
//! Every scan writes one, including a zero-finding scan. Each universe is partitioned and the
//! engine asserts the partition on every run ([`CoverageLedger::check_conservation`]).
//! Ledger rows are never findings.

use serde::{Deserialize, Serialize};

use crate::class::VulnClass;
use crate::lang::{FileKind, LangFamily, LanguageBand};
use crate::span::ByteRange;
use crate::tier::Tier;

/// Where the file list came from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UniverseKind {
    /// The filesystem walk, guided by the repository's Git index: a directory skipped as a whole
    /// that holds no tracked path, and that Git would list no untracked file in either (the
    /// repository's `.git`, or a directory its ignore files ignore), is one row whose files are
    /// not counted ([`DirRow::uncounted`]).
    Git,
    /// A recorded filesystem walk (not a repository, or no commits).
    #[default]
    Filesystem,
}

/// Why a file or directory was not analysed. Every rule is named; none is silent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SkipRule {
    TooLarge,
    Binary,
    Generated,
    Minified,
    /// Third-party code checked into or installed in the tree (node_modules, vendor, site-packages).
    Vendored,
    /// A language or file type HunterKai does not analyse.
    UnsupportedLanguage,
    /// Excluded by the user's configuration (outside the tree).
    UserExclude,
    /// A symbolic link; its target is analysed through its own path when inside the tree.
    Symlink,
    /// A symbolic link that resolves outside the repository root; never followed.
    OutOfTreeSymlink,
    Submodule,
    /// Matched by .gitignore.
    GitIgnored,
    /// A Git LFS pointer file (content not present).
    LfsPointer,
    /// Version-control metadata (.git, .hg, .svn).
    VcsMetadata,
    Unreadable,
}

impl SkipRule {
    pub fn label(self) -> &'static str {
        match self {
            SkipRule::TooLarge => "too large",
            SkipRule::Binary => "binary",
            SkipRule::Generated => "generated",
            SkipRule::Minified => "minified",
            SkipRule::Vendored => "vendored or installed dependency",
            SkipRule::UnsupportedLanguage => "unsupported language",
            SkipRule::UserExclude => "excluded by user configuration",
            SkipRule::Symlink => "symbolic link",
            SkipRule::OutOfTreeSymlink => "symbolic link leaving the repository",
            SkipRule::Submodule => "submodule",
            SkipRule::GitIgnored => "ignored by .gitignore",
            SkipRule::LfsPointer => "Git LFS pointer",
            SkipRule::VcsMetadata => "version-control metadata",
            SkipRule::Unreadable => "unreadable",
        }
    }
}

/// Why only part of a file was analysed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PartialReason {
    /// The parser produced ERROR or MISSING nodes in these ranges.
    ParseErrors,
    /// Nesting deeper than the depth limit.
    DepthLimit,
    /// Constructs the lowerer does not model yet.
    UnsupportedConstructs,
}

/// The state of one file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum FileStatus {
    Analysed,
    Partial {
        reason: PartialReason,
        ranges: Vec<ByteRange>,
    },
    /// The worker crashed on this file (named by the supervisor).
    Crashed {
        detail: String,
    },
    /// A work bound was hit.
    Capped {
        stage: String,
        bound: String,
    },
    Skipped {
        rule: SkipRule,
    },
    /// Present but not analysed in this version (templates, infrastructure as code).
    NotAnalysed {
        what: String,
    },
}

impl FileStatus {
    pub fn is_analysed_or_partial(&self) -> bool {
        matches!(self, FileStatus::Analysed | FileStatus::Partial { .. })
    }
}

/// One file of the universe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRow {
    /// Repository-relative path, forward slashes.
    pub path: String,
    pub kind: FileKind,
    pub size: u64,
    /// LF-normalised BLAKE3 of the content (absent for skipped files that were not read).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    #[serde(flatten)]
    pub status: FileStatus,
}

/// A directory skipped as a whole, with the number of files under it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirRow {
    pub path: String,
    pub rule: SkipRule,
    /// Files under the directory; 0 when [`uncounted`](DirRow::uncounted).
    pub files: u64,
    /// The files under the directory were not counted: in a [`UniverseKind::Git`] universe, it
    /// holds no file of the repository (installed dependencies and build output the ignore files
    /// ignore, the repository's `.git`), so it was never listed. Its files are in no total.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uncounted: bool,
}

/// File partition totals. `universe = analysed + partial + crashed + capped + skipped +
/// not_analysed + skipped_dir_files`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTotals {
    pub universe: u64,
    pub analysed: u64,
    pub partial: u64,
    pub crashed: u64,
    pub capped: u64,
    pub skipped: u64,
    pub not_analysed: u64,
    pub skipped_dir_files: u64,
}

/// A language with files the scan analysed, and the band it is analysed at.
///
/// One row per language that has at least one analysed or partially analysed file. `language`
/// is the file kind's name (`python`, `javascript`, `typescript`, `tsx`, `vue` or `svelte`), so
/// the table is a count of the file rows by kind. See [`LanguageBand`] for the bands.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LanguageRow {
    pub language: String,
    pub band: LanguageBand,
    /// Files of this language whose status is `analysed` or `partial`.
    pub files: u64,
}

/// In-tree configuration and whether it was honoured.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRow {
    /// Repository-relative path; `<path>:<line>` for an inline ignore marker.
    pub path: String,
    /// `honoured`, `ignored-untrusted`, `ignored-invalid`, `ignored-capped`,
    /// `ignored-unsupported`, `lapsed-cone-changed`, `lapsed-scope-changed` or
    /// `from-base-branch`; for a route policy and its acceptance record also
    /// `ignored-unaccepted`, `lapsed-policy-changed` and `ignored-overridden`.
    pub state: String,
}

/// A framework found in the tree, and whether HunterKai has a model for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameworkRow {
    /// The imported module of a modelled library, or the name of a web framework without a
    /// model (`Koa`).
    pub name: String,
    pub family: LangFamily,
    /// False for a web framework without a model: request data entering through it is not
    /// followed, so flows from its requests are not checked and its routes are not listed.
    pub modelled: bool,
}

/// Call sites by the strength of their resolved edge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallSiteTotals {
    pub strict: u64,
    pub wide: u64,
    pub weak: u64,
    pub unknown: u64,
}

/// A library call that received tainted data but has no model: a hole HunterKai knows about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnmodelledCall {
    /// API path, for example `somelib.client.send`.
    pub callee: String,
    pub family: LangFamily,
    pub tainted_calls: u64,
}

/// An analysis layer and what happened to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerRow {
    pub name: String,
    /// `ran`, `capped`, `skipped` or `unavailable`.
    pub state: String,
    /// Wall time of the layer, or 0 when not recorded: the engine keeps its stored ledger
    /// deterministic and keeps a run's measured times beside it.
    pub wall_ms: u64,
    /// Work units of the layer (files, node visits, search steps), counted deterministically.
    pub work: u64,
}

/// A class's state in this scan, with its coverage statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassRow {
    pub class: VulnClass,
    /// `enabled`, `held` (the class is checked, and its findings are at most Plausible) or
    /// `not-applicable`.
    pub state: String,
    /// What is modelled, for example which sink libraries, and the rules of the class that are
    /// held for review.
    pub statement: String,
}

/// A route registration the route inventory could not resolve completely: listed here, never
/// dropped.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RouteRow {
    /// Repository-relative path of the registration.
    pub path: String,
    /// 1-based line of the registration.
    pub line: u32,
    /// The route or mount rule (a spec-pack row id).
    pub rule: String,
    /// `unresolved-handler`, `unresolved-path`, `unresolved-mount` or `capped`.
    pub state: String,
}

/// A sink whose dangerous value carries a class's taint but that got no witness for that class:
/// without a witness there is no candidate, so the sink is listed here instead of being dropped.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SinkRow {
    /// Repository-relative path of the sink.
    pub path: String,
    /// 1-based line of the sink.
    pub line: u32,
    pub class: VulnClass,
    /// The sink atom (a spec-pack row id).
    pub sink: String,
    /// `capped` (a work bound stopped the witness search, or the search budget was spent
    /// before it), `shared-state` (every path from a source passes through more stores into
    /// state kept across calls than a witness follows) or `not-found`.
    pub state: String,
}

/// Every candidate ends in exactly one terminal state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateTotals {
    pub total: u64,
    pub by_tier: Vec<(Tier, u64)>,
}

/// The ledger of one scan.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageLedger {
    pub schema: String,
    pub universe: UniverseKind,
    pub files: Vec<FileRow>,
    pub skipped_dirs: Vec<DirRow>,
    pub totals: FileTotals,
    /// The band of every language with analysed files, sorted by language (absent when the scan
    /// analysed no file).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<LanguageRow>,
    pub config: Vec<ConfigRow>,
    pub frameworks: Vec<FrameworkRow>,
    pub call_sites: CallSiteTotals,
    pub unmodelled_calls: Vec<UnmodelledCall>,
    pub layers: Vec<LayerRow>,
    pub classes: Vec<ClassRow>,
    pub candidates: CandidateTotals,
    /// Route registrations the route inventory could not resolve completely.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<RouteRow>,
    /// Sinks reached by taint whose (sink, class) group got no witness, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sinks_without_witness: Vec<SinkRow>,
}

/// The file partition does not add up.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("coverage ledger does not conserve files: {0}")]
pub struct ConservationError(pub String);

impl CoverageLedger {
    /// Recompute [`FileTotals`] from the rows.
    pub fn recompute_totals(&mut self) {
        let mut t = FileTotals::default();
        for f in &self.files {
            match f.status {
                FileStatus::Analysed => t.analysed += 1,
                FileStatus::Partial { .. } => t.partial += 1,
                FileStatus::Crashed { .. } => t.crashed += 1,
                FileStatus::Capped { .. } => t.capped += 1,
                FileStatus::Skipped { .. } => t.skipped += 1,
                FileStatus::NotAnalysed { .. } => t.not_analysed += 1,
            }
        }
        t.skipped_dir_files = self.skipped_dirs.iter().map(|d| d.files).sum();
        t.universe = self.files.len() as u64 + t.skipped_dir_files;
        self.totals = t;
    }

    /// The language rows of the file rows: one per language of the analysed and partially
    /// analysed files, sorted by language.
    pub fn language_rows(&self) -> Vec<LanguageRow> {
        let mut by_language: std::collections::BTreeMap<&'static str, (LanguageBand, u64)> =
            std::collections::BTreeMap::new();
        for f in &self.files {
            if !f.status.is_analysed_or_partial() {
                continue;
            }
            if let Some(band) = f.kind.band() {
                let entry = by_language.entry(f.kind.as_str()).or_insert((band, 0));
                entry.1 += 1;
            }
        }
        by_language
            .into_iter()
            .map(|(language, (band, files))| LanguageRow {
                language: language.to_string(),
                band,
                files,
            })
            .collect()
    }

    /// Recompute [`CoverageLedger::languages`] from the rows.
    pub fn recompute_languages(&mut self) {
        self.languages = self.language_rows();
    }

    /// Assert the partition: every file is in exactly one row, and the totals add up.
    pub fn check_conservation(&self) -> Result<(), ConservationError> {
        let t = &self.totals;
        let sum = t.analysed + t.partial + t.crashed + t.capped + t.skipped + t.not_analysed;
        if sum != self.files.len() as u64 {
            return Err(ConservationError(format!(
                "{} file rows but the status totals add to {sum}",
                self.files.len()
            )));
        }
        let dir_files: u64 = self.skipped_dirs.iter().map(|d| d.files).sum();
        if t.skipped_dir_files != dir_files || t.universe != sum + dir_files {
            return Err(ConservationError(format!(
                "universe {} != rows {sum} + files in skipped directories {dir_files}",
                t.universe
            )));
        }
        let mut paths: Vec<&str> = self.files.iter().map(|f| f.path.as_str()).collect();
        paths.sort_unstable();
        if let Some(w) = paths.windows(2).find(|w| w[0] == w[1]) {
            return Err(ConservationError(format!("file listed twice: {}", w[0])));
        }
        let by_tier: u64 = self.candidates.by_tier.iter().map(|(_, n)| n).sum();
        if by_tier != self.candidates.total {
            return Err(ConservationError(format!(
                "{} candidates but tier counts add to {by_tier}",
                self.candidates.total
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(path: &str, status: FileStatus) -> FileRow {
        FileRow {
            path: path.into(),
            kind: FileKind::from_path(path),
            size: 1,
            hash: None,
            status,
        }
    }

    #[test]
    fn conservation_holds_and_catches_duplicates() {
        let mut l = CoverageLedger {
            files: vec![
                row("a.py", FileStatus::Analysed),
                row(
                    "b.js",
                    FileStatus::Skipped {
                        rule: SkipRule::Minified,
                    },
                ),
                row(
                    "c.py",
                    FileStatus::Partial {
                        reason: PartialReason::ParseErrors,
                        ranges: vec![],
                    },
                ),
            ],
            skipped_dirs: vec![DirRow {
                path: "node_modules".into(),
                rule: SkipRule::Vendored,
                files: 10,
                uncounted: false,
            }],
            ..Default::default()
        };
        l.recompute_totals();
        assert_eq!(l.totals.universe, 13);
        l.check_conservation().unwrap();
        l.files.push(row("a.py", FileStatus::Analysed));
        l.recompute_totals();
        assert!(l.check_conservation().is_err());
    }

    #[test]
    fn language_rows_count_analysed_and_partial_files_by_language() {
        let mut l = CoverageLedger {
            files: vec![
                row("a.py", FileStatus::Analysed),
                row("b.py", FileStatus::Analysed),
                row(
                    "c.py",
                    FileStatus::Partial {
                        reason: PartialReason::ParseErrors,
                        ranges: vec![],
                    },
                ),
                row("d.ts", FileStatus::Analysed),
                row("e.tsx", FileStatus::Analysed),
                row("App.vue", FileStatus::Analysed),
                row(
                    "f.js",
                    FileStatus::Crashed {
                        detail: "worker stopped".into(),
                    },
                ),
                row(
                    "g.js",
                    FileStatus::Skipped {
                        rule: SkipRule::Minified,
                    },
                ),
                row("notes.md", FileStatus::NotAnalysed { what: "x".into() }),
            ],
            ..Default::default()
        };
        assert!(l.languages.is_empty());
        l.recompute_languages();
        let got: Vec<(&str, LanguageBand, u64)> = l
            .languages
            .iter()
            .map(|r| (r.language.as_str(), r.band, r.files))
            .collect();
        assert_eq!(
            got,
            [
                ("python", LanguageBand::Deep, 3),
                ("tsx", LanguageBand::Deep, 1),
                ("typescript", LanguageBand::Deep, 1),
                ("vue", LanguageBand::Deep, 1),
            ]
        );
    }

    #[test]
    fn a_ledger_without_language_rows_still_reads_and_writes_none() {
        let l = CoverageLedger::default();
        let v = serde_json::to_value(&l).unwrap();
        assert!(v.get("languages").is_none());
        let stored = serde_json::to_value(&l).unwrap();
        let back: CoverageLedger = serde_json::from_value(stored).unwrap();
        assert!(back.languages.is_empty());
        let with: CoverageLedger = serde_json::from_value(serde_json::json!({
            "schema": "0.1", "universe": "filesystem", "files": [], "skipped_dirs": [],
            "totals": {"universe": 0, "analysed": 0, "partial": 0, "crashed": 0, "capped": 0,
                       "skipped": 0, "not_analysed": 0, "skipped_dir_files": 0},
            "languages": [
                {"language": "python", "band": "deep", "files": 4},
                {"language": "go", "band": "table", "files": 2},
                {"language": "ruby", "band": "preview", "files": 1}
            ],
            "config": [], "frameworks": [],
            "call_sites": {"strict": 0, "wide": 0, "weak": 0, "unknown": 0},
            "unmodelled_calls": [], "layers": [], "classes": [],
            "candidates": {"total": 0, "by_tier": []}
        }))
        .unwrap();
        assert_eq!(with.languages.len(), 3);
        assert_eq!(with.languages[1].band, LanguageBand::Table);
        assert_eq!(with.languages[2].band, LanguageBand::Preview);
    }

    #[test]
    fn file_row_serializes_flat() {
        let r = row(
            "b.js",
            FileStatus::Skipped {
                rule: SkipRule::Minified,
            },
        );
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["status"], "skipped");
        assert_eq!(v["rule"], "minified");
    }
}
