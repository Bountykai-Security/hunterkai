//! Assembling the coverage ledger from the stages of a scan.
//!
//! * The **universe** stage adds one row per file ([`LedgerBuilder::add_file`]) and one row per
//!   directory skipped as a whole ([`LedgerBuilder::add_skipped_dir`]). A file of a planned
//!   language ([`PlannedLang`]) that the universe skipped as an unsupported language is listed
//!   as not analysed instead, with the `what` text `<language>: no profile`.
//! * The **parse and lower** stages mark files partial, crashed or capped. A file keeps the worst
//!   state it reached (crashed, then capped, then partial, then analysed), whatever order the
//!   marks arrive in, so parallel workers give the same ledger.
//! * The **flow** stage adds call-site totals, unmodelled library calls and layer rows.
//! * Tiering adds candidate counts by tier.
//!
//! [`LedgerBuilder::build`] sorts every list, recomputes the totals and checks conservation.
//! Inconsistent input (a file listed twice, a mark on a file outside the universe, a file inside
//! a skipped directory) is an error, never silently repaired.

use std::collections::BTreeMap;

use hunterkai_core::ledger::{
    CallSiteTotals, CandidateTotals, ClassRow, ConfigRow, CoverageLedger, DirRow, FileRow,
    FileStatus, FrameworkRow, LayerRow, PartialReason, SkipRule, UniverseKind, UnmodelledCall,
};
use hunterkai_core::record::Finding;
use hunterkai_core::{ByteRange, FileKind, LangFamily, PlannedLang, Tier, VulnClass};

use crate::error::LedgerError;

/// Partial ranges kept per file; beyond this, the tail is merged into one range.
pub const MAX_RANGES_PER_FILE: usize = 1_000;

/// Unmodelled library calls kept (largest counts first); beyond this, a `capped` layer row
/// records how many distinct callees there were.
pub const MAX_UNMODELLED: usize = 10_000;

/// Characters kept of a crash detail or a cap description.
const MAX_DETAIL: usize = 1_024;

fn cut(s: &str) -> String {
    s.chars().take(MAX_DETAIL).collect()
}

fn partial_rank(r: PartialReason) -> u8 {
    match r {
        PartialReason::ParseErrors => 0,
        PartialReason::DepthLimit => 1,
        PartialReason::UnsupportedConstructs => 2,
    }
}

/// Merge overlapping and touching ranges; keep at most [`MAX_RANGES_PER_FILE`].
fn merge_ranges(mut v: Vec<ByteRange>) -> Vec<ByteRange> {
    v.retain(|r| r.start <= r.end);
    v.sort();
    let mut out: Vec<ByteRange> = Vec::with_capacity(v.len());
    for r in v {
        match out.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => out.push(r),
        }
    }
    if out.len() > MAX_RANGES_PER_FILE {
        let end = out.iter().map(|r| r.end).max().unwrap_or(0);
        out.truncate(MAX_RANGES_PER_FILE);
        if let Some(last) = out.last_mut() {
            last.end = last.end.max(end);
        }
    }
    out
}

/// A file of a planned language that was skipped as an unsupported language becomes a row that
/// says what is missing: the language has no profile yet. Every other row is kept as it is: a
/// file that was skipped for another reason (ignored, too large, unreadable) says that reason.
fn list_planned_language(row: &mut FileRow) {
    let skipped_as_unsupported = row.kind == FileKind::Other
        && matches!(
            row.status,
            FileStatus::Skipped {
                rule: SkipRule::UnsupportedLanguage
            }
        );
    if skipped_as_unsupported && let Some(lang) = PlannedLang::from_path(&row.path) {
        row.status = FileStatus::NotAnalysed {
            what: lang.no_profile(),
        };
    }
}

/// Builds a [`CoverageLedger`].
#[derive(Clone, Debug, Default)]
pub struct LedgerBuilder {
    universe: UniverseKind,
    files: BTreeMap<String, FileRow>,
    dirs: BTreeMap<String, DirRow>,
    config: BTreeMap<String, ConfigRow>,
    frameworks: BTreeMap<(LangFamily, String), FrameworkRow>,
    call_sites: CallSiteTotals,
    unmodelled: BTreeMap<(String, LangFamily), u64>,
    layers: Vec<LayerRow>,
    classes: BTreeMap<VulnClass, ClassRow>,
    tiers: BTreeMap<Tier, u64>,
}

impl LedgerBuilder {
    pub fn new(universe: UniverseKind) -> LedgerBuilder {
        LedgerBuilder {
            universe,
            ..Default::default()
        }
    }

    /// Universe stage: one row per file. A path may appear once. A file of a planned language
    /// that the universe skipped as an unsupported language is listed as not analysed, with the
    /// `what` text `<language>: no profile` ([`PlannedLang::no_profile`]).
    pub fn add_file(&mut self, mut row: FileRow) -> Result<(), LedgerError> {
        if row.path.is_empty() {
            return Err(LedgerError::Builder("a file row has an empty path".into()));
        }
        if self.files.contains_key(&row.path) {
            return Err(LedgerError::Builder(format!(
                "file listed twice: {:?}",
                row.path
            )));
        }
        list_planned_language(&mut row);
        self.files.insert(row.path.clone(), row);
        Ok(())
    }

    /// Universe stage: a directory skipped as a whole, with the number of files under it.
    pub fn add_skipped_dir(&mut self, row: DirRow) -> Result<(), LedgerError> {
        let path = row.path.trim_end_matches('/').to_string();
        if path.is_empty() || self.dirs.contains_key(&path) {
            return Err(LedgerError::Builder(format!(
                "skipped directory empty or listed twice: {:?}",
                row.path
            )));
        }
        self.dirs.insert(path.clone(), DirRow { path, ..row });
        Ok(())
    }

    fn analysable(&mut self, path: &str) -> Result<&mut FileRow, LedgerError> {
        let row = self
            .files
            .get_mut(path)
            .ok_or_else(|| LedgerError::Builder(format!("{path:?} is not in the universe")))?;
        match row.status {
            FileStatus::Skipped { .. } | FileStatus::NotAnalysed { .. } => Err(
                LedgerError::Builder(format!("{path:?} was not analysed, so it cannot be marked")),
            ),
            _ => Ok(row),
        }
    }

    /// Parse or lower stage: part of a file was not analysed.
    pub fn mark_partial(
        &mut self,
        path: &str,
        reason: PartialReason,
        ranges: &[ByteRange],
    ) -> Result<(), LedgerError> {
        let row = self.analysable(path)?;
        row.status = match std::mem::replace(&mut row.status, FileStatus::Analysed) {
            FileStatus::Analysed => FileStatus::Partial {
                reason,
                ranges: merge_ranges(ranges.to_vec()),
            },
            FileStatus::Partial {
                reason: old,
                ranges: mut all,
            } => {
                all.extend_from_slice(ranges);
                FileStatus::Partial {
                    reason: if partial_rank(reason) < partial_rank(old) {
                        reason
                    } else {
                        old
                    },
                    ranges: merge_ranges(all),
                }
            }
            worse => worse,
        };
        Ok(())
    }

    /// A work bound was hit on a file.
    pub fn mark_capped(&mut self, path: &str, stage: &str, bound: &str) -> Result<(), LedgerError> {
        let row = self.analysable(path)?;
        let (stage, bound) = (cut(stage), cut(bound));
        row.status = match std::mem::replace(&mut row.status, FileStatus::Analysed) {
            FileStatus::Capped { stage: s, bound: b }
                if (s.as_str(), b.as_str()) <= (stage.as_str(), bound.as_str()) =>
            {
                FileStatus::Capped { stage: s, bound: b }
            }
            crashed @ FileStatus::Crashed { .. } => crashed,
            _ => FileStatus::Capped { stage, bound },
        };
        Ok(())
    }

    /// The worker crashed on a file.
    pub fn mark_crashed(&mut self, path: &str, detail: &str) -> Result<(), LedgerError> {
        let row = self.analysable(path)?;
        let detail = cut(detail);
        row.status = match std::mem::replace(&mut row.status, FileStatus::Analysed) {
            FileStatus::Crashed { detail: d } if d <= detail => FileStatus::Crashed { detail: d },
            _ => FileStatus::Crashed { detail },
        };
        Ok(())
    }

    /// Flow stage: add call sites by edge strength.
    pub fn add_call_sites(&mut self, t: CallSiteTotals) {
        let c = &mut self.call_sites;
        c.strict = c.strict.saturating_add(t.strict);
        c.wide = c.wide.saturating_add(t.wide);
        c.weak = c.weak.saturating_add(t.weak);
        c.unknown = c.unknown.saturating_add(t.unknown);
    }

    /// Flow stage: a library call without a model received tainted data `tainted_calls` times.
    pub fn add_unmodelled_call(&mut self, callee: &str, family: LangFamily, tainted_calls: u64) {
        let n = self.unmodelled.entry((cut(callee), family)).or_default();
        *n = n.saturating_add(tainted_calls);
    }

    /// Set a layer's row; a layer set twice keeps its first position and its last row.
    pub fn set_layer(&mut self, row: LayerRow) {
        match self.layers.iter_mut().find(|l| l.name == row.name) {
            Some(l) => *l = row,
            None => self.layers.push(row),
        }
    }

    /// Set a class's row and coverage statement.
    pub fn set_class(&mut self, row: ClassRow) {
        self.classes.insert(row.class, row);
    }

    /// An in-tree configuration item and whether it was honoured.
    pub fn add_config(&mut self, row: ConfigRow) {
        self.config.insert(row.path.clone(), row);
    }

    /// A framework found in the tree.
    pub fn add_framework(&mut self, row: FrameworkRow) {
        self.frameworks.insert((row.family, row.name.clone()), row);
    }

    /// Tiering: `n` candidates ended in `tier`. The word-locked tier is refused.
    pub fn add_candidates(&mut self, tier: Tier, n: u64) -> Result<(), LedgerError> {
        if !tier.renderable() {
            return Err(LedgerError::Builder(
                "a candidate was given a tier this version may not assign".into(),
            ));
        }
        let c = self.tiers.entry(tier).or_default();
        *c = c.saturating_add(n);
        Ok(())
    }

    /// Tiering: count every finding under its tier.
    pub fn count_findings(&mut self, findings: &[Finding]) -> Result<(), LedgerError> {
        for f in findings {
            self.add_candidates(f.tier, 1)?;
        }
        Ok(())
    }

    /// Assemble the ledger: sorted rows, recomputed totals, conservation checked.
    pub fn build(mut self) -> Result<CoverageLedger, LedgerError> {
        // A file inside a skipped directory, or a skipped directory inside another, would be
        // counted twice.
        for dir in self.dirs.keys() {
            let prefix = format!("{dir}/");
            if let Some((path, _)) = self.files.range(prefix.clone()..).next()
                && path.starts_with(&prefix)
            {
                return Err(LedgerError::Builder(format!(
                    "{path:?} is listed inside the skipped directory {dir:?}"
                )));
            }
            if let Some((inner, _)) = self.dirs.range(prefix.clone()..).next()
                && inner.starts_with(&prefix)
            {
                return Err(LedgerError::Builder(format!(
                    "skipped directory {inner:?} lies inside skipped directory {dir:?}"
                )));
            }
        }

        let mut unmodelled: Vec<UnmodelledCall> = self
            .unmodelled
            .into_iter()
            .map(|((callee, family), tainted_calls)| UnmodelledCall {
                callee,
                family,
                tainted_calls,
            })
            .collect();
        unmodelled.sort_by(|a, b| {
            b.tainted_calls
                .cmp(&a.tainted_calls)
                .then_with(|| a.callee.cmp(&b.callee))
                .then_with(|| a.family.cmp(&b.family))
        });
        if unmodelled.len() > MAX_UNMODELLED {
            let distinct = unmodelled.len() as u64;
            unmodelled.truncate(MAX_UNMODELLED);
            let row = LayerRow {
                name: "unmodelled-calls-list".into(),
                state: "capped".into(),
                wall_ms: 0,
                work: distinct,
            };
            match self.layers.iter_mut().find(|l| l.name == row.name) {
                Some(l) => *l = row,
                None => self.layers.push(row),
            }
        }

        let by_tier: Vec<(Tier, u64)> = self.tiers.into_iter().filter(|(_, n)| *n > 0).collect();
        let total = by_tier.iter().fold(0u64, |a, (_, n)| a.saturating_add(*n));
        let mut ledger = CoverageLedger {
            schema: hunterkai_core::SCHEMA_VERSION.to_string(),
            universe: self.universe,
            files: self.files.into_values().collect(),
            skipped_dirs: self.dirs.into_values().collect(),
            totals: Default::default(),
            languages: Vec::new(),
            config: self.config.into_values().collect(),
            frameworks: self.frameworks.into_values().collect(),
            call_sites: self.call_sites,
            unmodelled_calls: unmodelled,
            layers: self.layers,
            classes: self.classes.into_values().collect(),
            candidates: CandidateTotals { total, by_tier },
            routes: Vec::new(),
            sinks_without_witness: Vec::new(),
        };
        ledger.recompute_totals();
        ledger.recompute_languages();
        ledger.check_conservation()?;
        Ok(ledger)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::FileKind;
    use hunterkai_core::ledger::SkipRule;

    fn file(path: &str, status: FileStatus) -> FileRow {
        FileRow {
            path: path.into(),
            kind: FileKind::from_path(path),
            size: 10,
            hash: Some("h".into()),
            status,
        }
    }

    fn r(start: u32, end: u32) -> ByteRange {
        ByteRange { start, end }
    }

    fn universe() -> LedgerBuilder {
        let mut b = LedgerBuilder::new(UniverseKind::Git);
        for p in ["b.py", "a.py", "c.js", "d.ts"] {
            b.add_file(file(p, FileStatus::Analysed)).unwrap();
        }
        b.add_file(file(
            "min.js",
            FileStatus::Skipped {
                rule: SkipRule::Minified,
            },
        ))
        .unwrap();
        b.add_skipped_dir(DirRow {
            path: "node_modules/".into(),
            rule: SkipRule::Vendored,
            files: 40,
            uncounted: false,
        })
        .unwrap();
        b
    }

    #[test]
    fn stages_assemble_a_conserving_ledger() {
        let mut b = universe();
        b.mark_partial("a.py", PartialReason::UnsupportedConstructs, &[r(50, 60)])
            .unwrap();
        b.mark_partial("a.py", PartialReason::ParseErrors, &[r(10, 20), r(15, 30)])
            .unwrap();
        b.mark_capped("b.py", "taint", "value visits").unwrap();
        b.mark_crashed("c.js", "worker stopped").unwrap();
        b.add_call_sites(CallSiteTotals {
            strict: 3,
            wide: 1,
            weak: 0,
            unknown: 2,
        });
        b.add_call_sites(CallSiteTotals {
            strict: 1,
            ..Default::default()
        });
        b.add_unmodelled_call("lib.send", LangFamily::Js, 2);
        b.add_unmodelled_call("lib.post", LangFamily::Js, 5);
        b.add_unmodelled_call("lib.send", LangFamily::Js, 1);
        b.set_layer(LayerRow {
            name: "parse".into(),
            state: "ran".into(),
            wall_ms: 1,
            work: 5,
        });
        b.set_layer(LayerRow {
            name: "taint".into(),
            state: "ran".into(),
            wall_ms: 1,
            work: 5,
        });
        b.set_layer(LayerRow {
            name: "parse".into(),
            state: "capped".into(),
            wall_ms: 2,
            work: 9,
        });
        b.set_class(ClassRow {
            class: VulnClass::Ssrf,
            state: "enabled".into(),
            statement: "s".into(),
        });
        b.set_class(ClassRow {
            class: VulnClass::SqlInjection,
            state: "enabled".into(),
            statement: "q".into(),
        });
        b.add_candidates(Tier::Plausible, 2).unwrap();
        b.add_candidates(Tier::Candidate, 1).unwrap();
        b.add_config(ConfigRow {
            path: ".hunterkai/baseline.json".into(),
            state: "ignored-untrusted".into(),
        });
        let l = b.build().unwrap();

        let paths: Vec<&str> = l.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["a.py", "b.py", "c.js", "d.ts", "min.js"]);
        assert_eq!(
            l.files[0].status,
            FileStatus::Partial {
                reason: PartialReason::ParseErrors,
                ranges: vec![r(10, 30), r(50, 60)]
            }
        );
        assert!(matches!(l.files[1].status, FileStatus::Capped { .. }));
        assert!(matches!(l.files[2].status, FileStatus::Crashed { .. }));
        assert_eq!(l.totals.universe, 45);
        assert_eq!(
            (
                l.totals.analysed,
                l.totals.partial,
                l.totals.capped,
                l.totals.crashed
            ),
            (1, 1, 1, 1)
        );
        assert_eq!(l.totals.skipped_dir_files, 40);
        assert_eq!(l.skipped_dirs[0].path, "node_modules");
        assert_eq!(l.call_sites.strict, 4);
        assert_eq!(l.unmodelled_calls[0].callee, "lib.post");
        assert_eq!(l.unmodelled_calls[1].tainted_calls, 3);
        let layers: Vec<(&str, &str)> = l
            .layers
            .iter()
            .map(|x| (x.name.as_str(), x.state.as_str()))
            .collect();
        assert_eq!(layers, [("parse", "capped"), ("taint", "ran")]);
        assert_eq!(l.classes[0].class, VulnClass::SqlInjection);
        assert_eq!(l.candidates.total, 3);
        assert_eq!(
            l.candidates.by_tier,
            vec![(Tier::Candidate, 1), (Tier::Plausible, 2)]
        );
        assert_eq!(l.schema, hunterkai_core::SCHEMA_VERSION);
        l.check_conservation().unwrap();
    }

    #[test]
    fn every_analysed_language_gets_its_band() {
        let mut b = universe();
        b.add_file(file("web/App.vue", FileStatus::Analysed))
            .unwrap();
        b.mark_partial("a.py", PartialReason::ParseErrors, &[r(1, 2)])
            .unwrap();
        b.mark_crashed("c.js", "worker stopped").unwrap();
        let l = b.build().unwrap();
        let got: Vec<(&str, &str, u64)> = l
            .languages
            .iter()
            .map(|x| (x.language.as_str(), x.band.as_str(), x.files))
            .collect();
        // The crashed script and the skipped minified bundle are not analysed files.
        assert_eq!(
            got,
            [
                ("python", "deep", 2),
                ("typescript", "deep", 1),
                ("vue", "deep", 1),
            ]
        );
        let none = LedgerBuilder::new(UniverseKind::Filesystem)
            .build()
            .unwrap();
        assert!(none.languages.is_empty());
    }

    #[test]
    fn files_of_planned_languages_are_listed_as_not_analysed() {
        let unsupported = || FileStatus::Skipped {
            rule: SkipRule::UnsupportedLanguage,
        };
        const PLANNED: [(&str, &str); 6] = [
            ("cmd/main.go", "Go: no profile"),
            ("src/Main.java", "Java: no profile"),
            ("public/index.php", "PHP: no profile"),
            ("Program.cs", "C#: no profile"),
            ("app/Main.kt", "Kotlin: no profile"),
            ("lib/tool.rb", "Ruby: no profile"),
        ];
        let mut b = LedgerBuilder::new(UniverseKind::Filesystem);
        for (path, _) in PLANNED {
            b.add_file(file(path, unsupported())).unwrap();
        }
        // Other rows are kept: a file skipped for another reason says that reason, and a file of
        // no planned language is still an unsupported language.
        b.add_file(file(
            "vendor.go",
            FileStatus::Skipped {
                rule: SkipRule::GitIgnored,
            },
        ))
        .unwrap();
        b.add_file(file(
            "big.rb",
            FileStatus::Skipped {
                rule: SkipRule::TooLarge,
            },
        ))
        .unwrap();
        b.add_file(file("README.md", unsupported())).unwrap();
        let l = b.build().unwrap();
        let status = |p: &str| l.files.iter().find(|f| f.path == p).unwrap().status.clone();
        for (path, what) in PLANNED {
            assert_eq!(
                status(path),
                FileStatus::NotAnalysed { what: what.into() },
                "{path}"
            );
        }
        assert_eq!(
            status("vendor.go"),
            FileStatus::Skipped {
                rule: SkipRule::GitIgnored
            }
        );
        assert_eq!(
            status("big.rb"),
            FileStatus::Skipped {
                rule: SkipRule::TooLarge
            }
        );
        assert_eq!(status("README.md"), unsupported());
        assert_eq!((l.totals.not_analysed, l.totals.skipped), (6, 3));
        assert_eq!(l.totals.universe, 9);
        // They were never analysed, so they have no band.
        assert!(l.languages.is_empty());
        l.check_conservation().unwrap();
    }

    #[test]
    fn the_worst_state_wins_in_any_order() {
        let marks: [&dyn Fn(&mut LedgerBuilder); 4] = [
            &|b| {
                b.mark_partial("a.py", PartialReason::DepthLimit, &[r(1, 2)])
                    .unwrap()
            },
            &|b| b.mark_capped("a.py", "bind", "edges").unwrap(),
            &|b| b.mark_crashed("a.py", "boom").unwrap(),
            &|b| b.mark_capped("a.py", "taint", "visits").unwrap(),
        ];
        let orders = [[0, 1, 2, 3], [3, 2, 1, 0], [2, 0, 3, 1], [1, 3, 0, 2]];
        let mut results = Vec::new();
        for order in orders {
            let mut b = universe();
            for i in order {
                marks[i](&mut b);
            }
            results.push(b.build().unwrap().files[0].status.clone());
        }
        assert!(results.windows(2).all(|w| w[0] == w[1]));
        assert_eq!(
            results[0],
            FileStatus::Crashed {
                detail: "boom".into()
            }
        );
        // Without the crash, the smaller (stage, bound) cap wins in any order.
        let mut b = universe();
        b.mark_capped("a.py", "taint", "visits").unwrap();
        b.mark_capped("a.py", "bind", "edges").unwrap();
        let mut c = universe();
        c.mark_capped("a.py", "bind", "edges").unwrap();
        c.mark_capped("a.py", "taint", "visits").unwrap();
        assert_eq!(b.build().unwrap(), c.build().unwrap());
    }

    #[test]
    fn inconsistent_stage_results_are_errors() {
        let mut b = universe();
        assert!(b.add_file(file("a.py", FileStatus::Analysed)).is_err());
        assert!(
            b.mark_partial("nope.py", PartialReason::ParseErrors, &[])
                .is_err()
        );
        assert!(
            b.mark_crashed("min.js", "x").is_err(),
            "a skipped file was not analysed"
        );
        assert!(b.add_candidates(Tier::Confirmed, 1).is_err());
        assert!(
            b.add_skipped_dir(DirRow {
                path: "node_modules".into(),
                rule: SkipRule::Vendored,
                files: 1,
                uncounted: false,
            })
            .is_err()
        );
        b.add_file(file("node_modules/x.js", FileStatus::Analysed))
            .unwrap();
        assert!(matches!(b.build(), Err(LedgerError::Builder(_))));

        let mut b = universe();
        b.add_skipped_dir(DirRow {
            path: "node_modules/pkg".into(),
            rule: SkipRule::Vendored,
            files: 3,
            uncounted: false,
        })
        .unwrap();
        assert!(
            b.build().is_err(),
            "nested skipped directories double count"
        );
    }

    #[test]
    fn ranges_and_lists_are_bounded() {
        let many: Vec<ByteRange> = (0..5_000).map(|i| r(i * 10, i * 10 + 5)).collect();
        let merged = merge_ranges(many);
        assert_eq!(merged.len(), MAX_RANGES_PER_FILE);
        assert_eq!(merged.last().unwrap().end, 49_995);
        assert_eq!(merge_ranges(vec![r(5, 1), r(1, 3), r(3, 4)]), vec![r(1, 4)]);

        let mut b = universe();
        for i in 0..(MAX_UNMODELLED + 5) {
            b.add_unmodelled_call(&format!("lib.f{i}"), LangFamily::Python, 1);
        }
        b.add_unmodelled_call("lib.hot", LangFamily::Python, 99);
        let l = b.build().unwrap();
        assert_eq!(l.unmodelled_calls.len(), MAX_UNMODELLED);
        assert_eq!(l.unmodelled_calls[0].callee, "lib.hot");
        let capped = l
            .layers
            .iter()
            .find(|x| x.name == "unmodelled-calls-list")
            .unwrap();
        assert_eq!((capped.state.as_str(), capped.work), ("capped", 10_006));
        let mut b = universe();
        b.mark_crashed("a.py", &"x".repeat(5_000)).unwrap();
        match &b.build().unwrap().files[0].status {
            FileStatus::Crashed { detail } => assert_eq!(detail.len(), MAX_DETAIL),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn findings_are_counted_by_tier() {
        let mut b = universe();
        let mut f: Finding = serde_json::from_value(serde_json::json!({
            "id": "HK-0001", "occurrence_id": "hk1-000000000000000000000001",
            "rule_id": "r", "class": "ssrf", "cwe": [918], "severity": "high",
            "claim_type": "flow", "tier": "candidate", "title": "t", "message": "m",
            "location": {"path": "a.py", "span": {"start_byte": 0, "end_byte": 1,
                "start_line": 1, "start_col": 1, "end_line": 1, "end_col": 2}},
            "atoms": [], "cone_signature": "c", "region_complete": true,
            "path_condition": "unchecked", "attempt": "not_attempted", "disposition": "open",
            "alt_witnesses": 0, "fix_note": "ssrf", "precision": "unmeasured"
        }))
        .unwrap();
        b.count_findings(std::slice::from_ref(&f)).unwrap();
        f.tier = Tier::Confirmed;
        assert!(b.count_findings(std::slice::from_ref(&f)).is_err());
        assert_eq!(
            b.build().unwrap().candidates.by_tier,
            vec![(Tier::Candidate, 1)]
        );
    }
}
