//! Committed baselines that can only get better.
//!
//! A baseline records, for every check, whether it passed when the baseline was last
//! recorded. A run is compared with it:
//!
//! * a check the baseline records as passing that fails now is a **regression**: the test
//!   fails;
//! * a failing check the baseline does not know (a new fixture, a new false positive) is an
//!   **unrecorded failure**: the test fails too, until the failure is recorded on purpose;
//! * a check the baseline records as failing that passes now is an **improvement**: the test
//!   passes and asks for the baseline to be recorded again, so the gain is locked in.
//!
//! Recording ([`Baseline::record`]) refuses to write a baseline with a regression, so the file
//! only ever gets better. Accepting a regression on purpose means editing the file by hand,
//! which shows in review.
//!
//! Some checks run on some platforms only (a fixture file a setup step creates on Unix). A run
//! names the checks it could not run on its platform: the baseline keeps what it recorded for
//! them, so they are neither retired by a comparison nor dropped by a recording made there. A
//! check a run names both as run and as not run is an error.
//!
//! The format is one line per check, `pass <id>` or `fail <id>`, sorted by id, after `#`
//! comment lines.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

/// The environment variable that makes the conformance tests record their baselines.
pub const RECORD_ENV: &str = "HUNTERKAI_RECORD_BASELINE";

/// Most ids [`Comparison::describe`] lists per kind of difference.
const MAX_LISTED: usize = 60;

/// Check id -> passed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Baseline {
    pub entries: BTreeMap<String, bool>,
}

/// How a run compares with a baseline. Every list is sorted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Comparison {
    /// Recorded as passing, failing now.
    pub regressions: Vec<String>,
    /// Failing now, not in the baseline.
    pub unrecorded_failures: Vec<String>,
    /// Recorded as failing, passing now.
    pub improvements: Vec<String>,
    /// Passing now, not in the baseline.
    pub unrecorded_passes: Vec<String>,
    /// In the baseline, not checked any more.
    pub retired: Vec<String>,
    /// In the baseline, not run on this platform: kept as recorded.
    pub other_platform: Vec<String>,
}

impl Comparison {
    /// True when the run is acceptable: no regression and no unrecorded failure.
    pub fn acceptable(&self) -> bool {
        self.regressions.is_empty() && self.unrecorded_failures.is_empty()
    }

    /// True when the baseline differs from the run in a way recording would fix. Checks not
    /// run on this platform do not count: recording keeps them as they are.
    pub fn stale(&self) -> bool {
        !self.improvements.is_empty()
            || !self.unrecorded_passes.is_empty()
            || !self.retired.is_empty()
    }

    /// A readable account of every difference.
    pub fn describe(&self) -> String {
        let mut s = String::new();
        for (title, list) in [
            (
                "regressions (recorded as passing, failing now)",
                &self.regressions,
            ),
            (
                "unrecorded failures (failing, not in the baseline)",
                &self.unrecorded_failures,
            ),
            (
                "improvements (recorded as failing, passing now)",
                &self.improvements,
            ),
            ("new passing checks", &self.unrecorded_passes),
            ("retired checks", &self.retired),
            (
                "checks not run on this platform (kept as recorded)",
                &self.other_platform,
            ),
        ] {
            if list.is_empty() {
                continue;
            }
            let _ = writeln!(s, "{} {title}:", list.len());
            for id in list.iter().take(MAX_LISTED) {
                let _ = writeln!(s, "  {id}");
            }
            if list.len() > MAX_LISTED {
                let _ = writeln!(s, "  ... and {} more", list.len() - MAX_LISTED);
            }
        }
        s
    }
}

impl Baseline {
    /// Parse a baseline file. Blank lines and lines starting with `#` are ignored.
    pub fn parse(text: &str) -> Result<Baseline, String> {
        let mut entries = BTreeMap::new();
        for (i, line) in text.lines().enumerate() {
            let line = line.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (status, id) = line
                .split_once(' ')
                .ok_or_else(|| format!("line {}: expected `pass <id>` or `fail <id>`", i + 1))?;
            let passed = match status {
                "pass" => true,
                "fail" => false,
                other => return Err(format!("line {}: unknown status `{other}`", i + 1)),
            };
            if entries.insert(id.to_string(), passed).is_some() {
                return Err(format!("line {}: duplicate check `{id}`", i + 1));
            }
        }
        Ok(Baseline { entries })
    }

    /// A baseline holding these results.
    pub fn of(results: &BTreeMap<String, bool>) -> Baseline {
        Baseline {
            entries: results.clone(),
        }
    }

    /// The file text, with a comment header.
    pub fn render(&self, header: &str) -> String {
        let mut s = String::new();
        for line in header.lines() {
            let _ = writeln!(s, "# {line}");
        }
        for (id, passed) in &self.entries {
            let _ = writeln!(s, "{} {id}", if *passed { "pass" } else { "fail" });
        }
        s
    }

    /// Compare a run (check id -> passed, and the ids of the checks it could not run on this
    /// platform) with this baseline. Fails when an id is both run and not run.
    pub fn compare(
        &self,
        results: &BTreeMap<String, bool>,
        skipped: &BTreeSet<String>,
    ) -> Result<Comparison, String> {
        let both: Vec<&str> = skipped
            .iter()
            .filter(|id| results.contains_key(*id))
            .map(String::as_str)
            .collect();
        if !both.is_empty() {
            return Err(format!(
                "{} checks are both run and not run on this platform:\n  {}",
                both.len(),
                both.join("\n  ")
            ));
        }
        let mut c = Comparison::default();
        for (id, &passed) in results {
            match (self.entries.get(id), passed) {
                (Some(true), false) => c.regressions.push(id.clone()),
                (None, false) => c.unrecorded_failures.push(id.clone()),
                (Some(false), true) => c.improvements.push(id.clone()),
                (None, true) => c.unrecorded_passes.push(id.clone()),
                _ => {}
            }
        }
        for id in self.entries.keys() {
            if skipped.contains(id) {
                c.other_platform.push(id.clone());
            } else if !results.contains_key(id) {
                c.retired.push(id.clone());
            }
        }
        Ok(c)
    }

    /// The baseline to write after this run, or why it cannot be written: the regressions
    /// that forbid it, or the ids both run and not run. Unrecorded failures are recorded: they
    /// are new checks, not regressions. The recorded lines of checks not run on this platform
    /// are kept.
    pub fn record(
        &self,
        results: &BTreeMap<String, bool>,
        skipped: &BTreeSet<String>,
    ) -> Result<Baseline, String> {
        let c = self.compare(results, skipped)?;
        if !c.regressions.is_empty() {
            return Err(format!(
                "{} checks recorded as passing fail now:\n  {}",
                c.regressions.len(),
                c.regressions.join("\n  ")
            ));
        }
        let mut entries = results.clone();
        for id in &c.other_platform {
            if let Some(&passed) = self.entries.get(id) {
                entries.insert(id.clone(), passed);
            }
        }
        Ok(Baseline { entries })
    }
}

/// Compare a run with the baseline file at `path`, or record the run there when
/// [`RECORD_ENV`] is set to `1`. `skipped` names the checks the run could not run on this
/// platform; the baseline keeps what it recorded for them.
///
/// Returns notes for the test output (improvements to record, what was recorded, the checks
/// kept as recorded), or the failure message: the regressions and unrecorded failures, an id
/// both run and not run, or why the file could not be read or written. A missing file is an
/// empty baseline.
pub fn enforce(
    path: &Path,
    header: &str,
    results: &BTreeMap<String, bool>,
    skipped: &BTreeSet<String>,
) -> Result<String, String> {
    let shown = path.display();
    let base = match std::fs::read_to_string(path) {
        Ok(text) => Baseline::parse(&text).map_err(|e| format!("{shown}: {e}"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Baseline::default(),
        Err(e) => return Err(format!("{shown}: {e}")),
    };
    let comparison = base
        .compare(results, skipped)
        .map_err(|e| format!("{shown}: {e}"))?;
    if std::env::var(RECORD_ENV).is_ok_and(|v| v == "1") {
        let recorded = base
            .record(results, skipped)
            .map_err(|e| format!("{shown} was not recorded: {e}"))?;
        std::fs::write(path, recorded.render(header)).map_err(|e| format!("{shown}: {e}"))?;
        return Ok(format!("recorded {shown}\n{}", comparison.describe()));
    }
    if !comparison.acceptable() {
        return Err(format!(
            "the run is worse than the baseline {shown}:\n{}\nFix the regressions. Record a new \
             failing check on purpose with {RECORD_ENV}=1.",
            comparison.describe()
        ));
    }
    if comparison.stale() {
        return Ok(format!(
            "the run is better than the baseline {shown}; record it with {RECORD_ENV}=1:\n{}",
            comparison.describe()
        ));
    }
    Ok(comparison.describe())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn results(items: &[(&str, bool)]) -> BTreeMap<String, bool> {
        items.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    #[test]
    fn round_trips_ids_with_spaces() {
        let b = Baseline::of(&results(&[("finding a b.py:3 ssrf", true), ("x", false)]));
        let text = b.render("Header line.\nSecond line.");
        assert!(text.starts_with("# Header line.\n# Second line.\n"));
        assert_eq!(Baseline::parse(&text), Ok(b));
    }

    #[test]
    fn rejects_malformed_lines() {
        assert!(Baseline::parse("maybe x\n").is_err());
        assert!(Baseline::parse("pass\n").is_err());
        assert!(Baseline::parse("pass x\nfail x\n").is_err());
    }

    #[test]
    fn compares_and_records_only_improvements() {
        let base = Baseline::of(&results(&[("a", true), ("b", false), ("c", true)]));
        let now = results(&[("a", false), ("b", true), ("d", false), ("e", true)]);
        let none = BTreeSet::new();
        let c = base.compare(&now, &none).expect("disjoint");
        assert_eq!(c.regressions, vec!["a"]);
        assert_eq!(c.improvements, vec!["b"]);
        assert_eq!(c.unrecorded_failures, vec!["d"]);
        assert_eq!(c.unrecorded_passes, vec!["e"]);
        assert_eq!(c.retired, vec!["c"]);
        assert!(c.other_platform.is_empty());
        assert!(!c.acceptable());
        assert_eq!(
            base.record(&now, &none),
            Err("1 checks recorded as passing fail now:\n  a".to_string())
        );
        let better = results(&[("a", true), ("b", true), ("d", false)]);
        let recorded = base.record(&better, &none).expect("no regression");
        assert_eq!(recorded.entries, better);
        let again = recorded.compare(&better, &none).expect("disjoint");
        assert!(again.acceptable());
        assert!(!again.stale());
    }

    fn ids(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn checks_not_run_on_this_platform_keep_their_recorded_lines() {
        let base = Baseline::of(&results(&[("a", true), ("made", false), ("size", true)]));
        let now = results(&[("a", true), ("b", true)]);
        let skipped = ids(&["made", "size", "unrecorded"]);
        let c = base.compare(&now, &skipped).expect("disjoint");
        assert_eq!(c.other_platform, vec!["made", "size"]);
        assert!(c.retired.is_empty(), "{c:?}");
        assert!(c.acceptable());
        // Only the new passing check makes the baseline stale, not the kept ones.
        assert_eq!(c.unrecorded_passes, vec!["b"]);
        assert!(
            c.describe().contains(
                "2 checks not run on this platform (kept as recorded):\n  made\n  size\n"
            )
        );
        let recorded = base.record(&now, &skipped).expect("no regression");
        assert_eq!(
            recorded.entries,
            results(&[("a", true), ("b", true), ("made", false), ("size", true)])
        );
        let after = recorded.compare(&now, &skipped).expect("disjoint");
        assert!(after.acceptable() && !after.stale(), "{after:?}");
        // On a platform that runs them, the same lines are compared as usual.
        let there = results(&[("a", true), ("b", true), ("made", true), ("size", false)]);
        let c = recorded
            .compare(&there, &BTreeSet::new())
            .expect("disjoint");
        assert_eq!(c.improvements, vec!["made"]);
        assert_eq!(c.regressions, vec!["size"]);
    }

    #[test]
    fn a_check_both_run_and_not_run_is_an_error() {
        let base = Baseline::of(&results(&[("a", true)]));
        let now = results(&[("a", true), ("b", false)]);
        let skipped = ids(&["b"]);
        let e = base.compare(&now, &skipped).expect_err("b is in both");
        assert!(e.contains("1 checks are both run and not run"), "{e}");
        assert!(e.ends_with("\n  b"), "{e}");
        assert!(base.record(&now, &skipped).is_err());
    }
}
