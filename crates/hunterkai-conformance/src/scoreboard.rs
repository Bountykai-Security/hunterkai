//! The fixture scoreboard: true positives, missed findings, source mismatches, false positives
//! and expected misses per language family and class, and per language.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::fixtures::{Check, CheckKind, FixtureReport, Outcome, family_of, printable};

/// Counts of one row of the scoreboard.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    /// Expected findings without `expected_miss`.
    pub expected: usize,
    /// Reported with a matching source (true positives).
    pub detected: usize,
    /// Reported at the sink with no matching source.
    pub source_mismatch: usize,
    /// Not reported (false negatives).
    pub missed: usize,
    /// `expected_miss` findings, reported or not.
    pub expected_misses: usize,
    /// `expected_miss` findings that were reported anyway.
    pub misses_reported: usize,
    /// Reported findings no expectation accounts for.
    pub false_positives: usize,
    /// Known false positives that were reported.
    pub known_false_positives: usize,
    /// Known false positives that were not reported.
    pub known_false_positives_gone: usize,
}

impl Tally {
    fn add(&mut self, c: &Check) {
        match c.outcome {
            Outcome::Detected => {
                self.expected += 1;
                self.detected += 1;
            }
            Outcome::SourceMismatch => {
                self.expected += 1;
                self.source_mismatch += 1;
            }
            Outcome::Missed => {
                self.expected += 1;
                self.missed += 1;
            }
            Outcome::ExpectedMiss => self.expected_misses += 1,
            Outcome::MissReported => {
                self.expected_misses += 1;
                self.misses_reported += 1;
            }
            Outcome::FalsePositive => self.false_positives += 1,
            Outcome::KnownFalsePositive => self.known_false_positives += 1,
            Outcome::KnownFalsePositiveGone => self.known_false_positives_gone += 1,
            Outcome::LedgerMatches
            | Outcome::LedgerDiffers
            | Outcome::SizeMatches
            | Outcome::SizeDiffers
            | Outcome::ScopeMatches
            | Outcome::ScopeDiffers => {}
        }
    }

    fn merge(&mut self, o: &Tally) {
        self.expected += o.expected;
        self.detected += o.detected;
        self.source_mismatch += o.source_mismatch;
        self.missed += o.missed;
        self.expected_misses += o.expected_misses;
        self.misses_reported += o.misses_reported;
        self.false_positives += o.false_positives;
        self.known_false_positives += o.known_false_positives;
        self.known_false_positives_gone += o.known_false_positives_gone;
    }
}

/// The scoreboard of one fixture run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scoreboard {
    /// By (language family, class id).
    pub by_class: BTreeMap<(String, String), Tally>,
    /// By language (`python`, `javascript`, `typescript`, `tsx`, `vue`, `svelte`, `other`).
    pub by_language: BTreeMap<String, Tally>,
    pub total: Tally,
    /// Ledger and generated-file checks: (holding, total).
    pub ledger: (usize, usize),
    /// Checks of the scope of expected findings that name one: (holding, total).
    pub scope: (usize, usize),
}

impl Scoreboard {
    /// Tally a fixture run.
    pub fn of(report: &FixtureReport) -> Scoreboard {
        let mut sb = Scoreboard::default();
        for c in report.checks() {
            match c.kind {
                CheckKind::Ledger | CheckKind::Size => {
                    sb.ledger.1 += 1;
                    sb.ledger.0 += usize::from(c.outcome.passed());
                    continue;
                }
                CheckKind::Scope => {
                    sb.scope.1 += 1;
                    sb.scope.0 += usize::from(c.outcome.passed());
                    continue;
                }
                CheckKind::Finding | CheckKind::KnownFalsePositive | CheckKind::FalsePositive => {}
            }
            let class = c.class.map(|x| x.id().to_string()).unwrap_or_default();
            sb.by_class
                .entry((family_of(&c.file).to_string(), class))
                .or_default()
                .add(c);
            sb.by_language
                .entry(c.language().to_string())
                .or_default()
                .add(c);
        }
        for t in sb.by_class.values() {
            let mut total = sb.total;
            total.merge(t);
            sb.total = total;
        }
        sb
    }

    /// One-paragraph summary.
    pub fn summary(&self) -> String {
        let t = &self.total;
        format!(
            "{} expected findings: {} detected, {} with a mismatched source, {} missed. \
             {} expected misses ({} reported anyway). {} false positives. \
             {} known false positives ({} no longer reported). \
             {} of {} ledger checks hold. {} of {} scope checks hold.",
            t.expected,
            t.detected,
            t.source_mismatch,
            t.missed,
            t.expected_misses,
            t.misses_reported,
            t.false_positives,
            t.known_false_positives + t.known_false_positives_gone,
            t.known_false_positives_gone,
            self.ledger.0,
            self.ledger.1,
            self.scope.0,
            self.scope.1
        )
    }

    /// The scoreboard and every failing or improved check, as Markdown.
    pub fn to_markdown(&self, report: &FixtureReport) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "# Fixture scoreboard\n");
        let _ = writeln!(s, "{}\n", self.summary());
        let _ = writeln!(s, "## By language family and class\n");
        let _ = writeln!(
            s,
            "| Family | Class | Expected | Detected | Source mismatch | Missed | False positives | Expected misses | Known false positives |"
        );
        let _ = writeln!(s, "|---|---|---:|---:|---:|---:|---:|---:|---:|");
        for ((family, class), t) in &self.by_class {
            row(&mut s, &[family, class], t);
        }
        row(&mut s, &["all", "all"], &self.total);
        let _ = writeln!(s, "\n## By language\n");
        let _ = writeln!(
            s,
            "| Language | Expected | Detected | Source mismatch | Missed | False positives | Expected misses | Known false positives |"
        );
        let _ = writeln!(s, "|---|---:|---:|---:|---:|---:|---:|---:|");
        for (lang, t) in &self.by_language {
            row(&mut s, &[lang], t);
        }
        let checks = report.checks();
        for (title, pick) in [
            ("Missed", Outcome::Missed),
            ("Source mismatches", Outcome::SourceMismatch),
            ("False positives", Outcome::FalsePositive),
            ("Ledger differences", Outcome::LedgerDiffers),
            ("Size differences", Outcome::SizeDiffers),
            ("Scope differences", Outcome::ScopeDiffers),
            (
                "Expected misses reported (improvements)",
                Outcome::MissReported,
            ),
            (
                "Known false positives no longer reported (improvements)",
                Outcome::KnownFalsePositiveGone,
            ),
        ] {
            let list: Vec<&&Check> = checks.iter().filter(|c| c.outcome == pick).collect();
            if list.is_empty() {
                continue;
            }
            let _ = writeln!(s, "\n## {title} ({})\n", list.len());
            for c in list {
                let _ = writeln!(s, "- {}: {}", code(&c.id()), printable(&c.detail));
            }
        }
        let skipped: Vec<String> = report
            .runs
            .iter()
            .flat_map(|r| {
                r.skipped_steps
                    .iter()
                    .map(move |st| format!("{}: {st}", r.case))
            })
            .collect();
        if !skipped.is_empty() {
            let _ = writeln!(s, "\n## Setup steps skipped on this platform\n");
            for st in skipped {
                let _ = writeln!(s, "- {}", printable(&st));
            }
        }
        let kept = report.not_on_this_platform();
        if !kept.is_empty() {
            let _ = writeln!(
                s,
                "\n## Checks not run on this platform ({}; the baseline keeps what it recorded)\n",
                kept.len()
            );
            for id in &kept {
                let _ = writeln!(s, "- {}", code(id));
            }
        }
        s
    }
}

fn row(s: &mut String, keys: &[&str], t: &Tally) {
    let mut cells: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
    cells.extend(
        [
            t.expected,
            t.detected,
            t.source_mismatch,
            t.missed,
            t.false_positives,
            t.expected_misses,
            t.known_false_positives + t.known_false_positives_gone,
        ]
        .iter()
        .map(usize::to_string),
    );
    let _ = writeln!(s, "| {} |", cells.join(" | "));
}

/// A Markdown code span holding an id (backticks inside are replaced).
fn code(id: &str) -> String {
    format!("`{}`", id.replace('`', "'"))
}
