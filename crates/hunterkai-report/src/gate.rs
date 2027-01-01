//! The CI gate: which findings make `--fail-on` fail a run, and with which exit status.
//!
//! A finding fails the run when all of these hold:
//!
//! * its tier is one of the `--fail-on` tiers (and printable: the word-locked tier never counts);
//! * it is open: a finding that is baselined, dismissed by a person or refuted with an engine
//!   certificate never counts, so accepted findings never fail a build;
//! * in a diff scan, the scan selected it ([`DiffScope::selection`]) and it counts as new
//!   ([`SelectedFinding::counts_as_new`]): the base results do not hold it, hold it only as
//!   Plausible, or do not list every place its data comes from. When the change set could not be
//!   read, every finding is selected, so an unreadable base fails the run on every matching
//!   finding rather than passing it unseen.
//!
//! A diff scan also fails, whatever its findings are, when an ignore rule of the repository hides
//! a changed source file from it ([`hides_changes`]).
//!
//! Without `--fail-on`, a full scan fails on nothing, and a diff scan fails on the tiers of
//! [`default_diff_fail_on`]: candidates and every stronger tier, for new findings only.

use std::collections::BTreeSet;

use hunterkai_core::record::Finding;
use hunterkai_core::{Disposition, Tier};

use crate::ScanMeta;
use crate::diff::{DiffScope, SelectedFinding};
use crate::view::ALL_TIERS;

/// Exit status of a run in which a finding matched `--fail-on`.
pub const EXIT_FINDINGS: u8 = 1;

/// The `--fail-on` tiers of a diff scan that names none: "candidate, not yet judged" and every
/// tier of stronger evidence (Validated, Validated · policy, misuse present).
pub fn default_diff_fail_on() -> BTreeSet<Tier> {
    ALL_TIERS
        .into_iter()
        .filter(|t| t.renderable() && t.rank() <= Tier::Candidate.rank())
        .collect()
}

/// The tiers a run fails on: the ones given, or for a diff scan that gives none,
/// [`default_diff_fail_on`]; a full scan that gives none fails on nothing.
pub fn fail_on_tiers(given: Option<&BTreeSet<Tier>>, meta: &ScanMeta) -> BTreeSet<Tier> {
    match given {
        Some(t) => t.clone(),
        None if meta.diff.is_some() => default_diff_fail_on(),
        None => BTreeSet::new(),
    }
}

/// True when a finding is in the scope `--fail-on` counts in: every finding of a full scan; in
/// a diff scan, a selected finding that counts as new.
pub fn counts_as_new(f: &Finding, diff: Option<&DiffScope>) -> bool {
    match diff {
        None => true,
        Some(scope) => scope
            .selection(&f.occurrence_id)
            .is_some_and(SelectedFinding::counts_as_new),
    }
}

/// True when a diff scan left out a changed source file because an ignore rule of the repository
/// matches it. Whoever writes a change can write such a rule too, so a run with any `--fail-on`
/// tier fails. A change to a minified bundle or a vendored folder is ordinary: the reports name
/// it, and it fails nothing.
pub fn hides_changes(meta: &ScanMeta) -> bool {
    meta.diff
        .as_ref()
        .is_some_and(|d| d.skipped_changes.ignored > 0)
}

/// The findings that fail the run, in the order given.
pub fn failing<'a>(
    findings: &'a [Finding],
    meta: &ScanMeta,
    tiers: &BTreeSet<Tier>,
) -> Vec<&'a Finding> {
    findings
        .iter()
        .filter(|f| f.tier.renderable() && tiers.contains(&f.tier))
        .filter(|f| f.disposition == Disposition::Open)
        .filter(|f| counts_as_new(f, meta.diff.as_ref()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_diff_default_is_candidate_and_stronger() {
        let tiers: Vec<Tier> = default_diff_fail_on().into_iter().collect();
        assert_eq!(
            tiers,
            vec![
                Tier::Validated,
                Tier::ValidatedPolicy,
                Tier::MisusePresent,
                Tier::Candidate
            ]
        );
        let full = ScanMeta::default();
        assert!(fail_on_tiers(None, &full).is_empty());
        let given: BTreeSet<Tier> = [Tier::Plausible].into_iter().collect();
        assert_eq!(fail_on_tiers(Some(&given), &full), given);
    }
}
