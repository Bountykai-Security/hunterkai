//! The memory budgets of one scan, and the ledger rows of what they leave out.
//!
//! Two budgets keep what a scan holds in memory within reach of the machine, whatever the size
//! of the repository. Both are deterministic counts decided before the work they bound, so the
//! output is the same at any thread count, and both leave out whole files or modules, each with a
//! `capped` row:
//!
//! * **Analysed source** ([`ScanConfig::max_source_bytes`], `--max-source-bytes`, 300 MiB by
//!   default). The lowered modules the scan keeps grow with the source it analyses. Before the
//!   analysis workers start, the files to analyse are taken in universe order (path order)
//!   while their sizes fit in what the files before them left ([`SourceBudget`]); a file that
//!   does not fit is not analysed, and a later, smaller one may still fit. Each file left out
//!   gets a `capped` row ([`SourceBudget::status`]), the ledger's [`LAYER_SOURCE_BYTES`] row
//!   counts them, and the `parse` layer row is `capped`.
//! * **Program values** ([`ScanConfig::max_program_values`], `--max-values`: the flow analysis's
//!   `max_program_values` bound, 12,000,000 values by default). The flow analysis takes memory
//!   in proportion to the values of its program, and modules join the program in path order
//!   while their values fit (`hunterkai_flow::WorkBounds::max_program_values`). The flow
//!   analysis lists the modules it left out and writes the `binding:max_program_values` capped
//!   row that counts them; each one's file gets a `capped` row ([`mark_left_out_modules`]) in
//!   place of its `analysed` or `partial` one: the worker's local results for it (misuse rules,
//!   secrets) stay, but the flow analysis never sees its code.
//!
//! [`ScanConfig::max_source_bytes`]: hunterkai_core::config::ScanConfig::max_source_bytes
//! [`ScanConfig::max_program_values`]: hunterkai_core::config::ScanConfig::max_program_values

use std::collections::BTreeSet;

use hunterkai_core::config::ScanConfig;
use hunterkai_core::ledger::FileStatus;
use hunterkai_flow::{MAX_PROGRAM_VALUES, WorkBounds};
use hunterkai_universe::Universe;

/// The ledger layer row that counts the files the analysed-source budget left out.
pub const LAYER_SOURCE_BYTES: &str = "parse:max_source_bytes";

/// The analysed-source budget of one scan ([`ScanConfig::max_source_bytes`]), spent in universe
/// order, which is path order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceBudget {
    max: u64,
    left: u64,
    left_out: u64,
}

impl SourceBudget {
    /// A budget of `max` bytes, none spent.
    pub fn new(max: u64) -> SourceBudget {
        SourceBudget {
            max,
            left: max,
            left_out: 0,
        }
    }

    /// Whether a file of `size` bytes fits in what the files admitted before it left. A file that
    /// fits spends its bytes; one that does not is counted as left out and spends nothing.
    pub fn admit(&mut self, size: u64) -> bool {
        if size <= self.left {
            self.left -= size;
            true
        } else {
            self.left_out += 1;
            false
        }
    }

    /// The files left out so far.
    pub fn left_out(&self) -> u64 {
        self.left_out
    }

    /// The ledger status of a file the budget left out: `capped` at the `parse` stage, naming the
    /// bound and its size.
    pub fn status(&self) -> FileStatus {
        FileStatus::Capped {
            stage: "parse".into(),
            bound: format!(
                "max_source_bytes {}: its bytes did not fit in the scan's analysed source after the \
                 files before it in path order",
                self.max
            ),
        }
    }
}

/// The values budget the flow analysis of a scan with `config` holds to: the configured one, or
/// the analysis's own default, never past [`MAX_PROGRAM_VALUES`].
pub fn program_values(config: &ScanConfig) -> u64 {
    config
        .max_program_values
        .unwrap_or_else(|| WorkBounds::default().max_program_values)
        .min(MAX_PROGRAM_VALUES)
}

/// The ledger status of a file whose module the flow analysis's values budget of `max_values`
/// left out: `capped` at the `binding` stage, naming the bound and its size.
pub fn program_budget_status(max_values: u64) -> FileStatus {
    FileStatus::Capped {
        stage: "binding".into(),
        bound: format!(
            "max_program_values {max_values}: its values did not fit in the flow analysis after \
             the modules before it in path order"
        ),
    }
}

/// Mark the files whose modules the flow analysis left out (`left_out`, their paths) with the
/// [`program_budget_status`] of `max_values`, in `statuses` (by universe index). The `capped`
/// row takes the place of an `analysed` or `partial` one, since the flow analysis never saw the
/// file; a `crashed` row stays, because it is the worse state.
pub fn mark_left_out_modules(
    statuses: &mut [Option<FileStatus>],
    universe: &Universe,
    left_out: &[String],
    max_values: u64,
) {
    if left_out.is_empty() {
        return;
    }
    let left_out: BTreeSet<&str> = left_out.iter().map(String::as_str).collect();
    for (f, status) in universe.files.iter().zip(statuses.iter_mut()) {
        if !left_out.contains(f.path.as_str()) {
            continue;
        }
        if matches!(status, Some(FileStatus::Crashed { .. })) {
            continue;
        }
        *status = Some(program_budget_status(max_values));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_join_in_order_while_they_fit_and_smaller_ones_still_fit() {
        let mut b = SourceBudget::new(100);
        let admitted: Vec<bool> = [40, 50, 30, 10, 0, 1]
            .into_iter()
            .map(|size| b.admit(size))
            .collect();
        // 40 and 50 fit; 30 does not (10 left); 10 fills it; an empty file always fits; 1 does
        // not.
        assert_eq!(admitted, [true, true, false, true, true, false]);
        assert_eq!(b.left_out(), 2);
        let FileStatus::Capped { stage, bound } = b.status() else {
            panic!("a left-out file is capped");
        };
        assert_eq!(stage, "parse");
        assert!(bound.starts_with("max_source_bytes 100: "), "{bound}");
    }

    #[test]
    fn a_file_larger_than_the_whole_budget_never_fits() {
        let mut b = SourceBudget::new(10);
        assert!(!b.admit(11));
        assert!(b.admit(10));
        assert!(!b.admit(u64::MAX));
        assert_eq!(b.left_out(), 2);
    }

    #[test]
    fn the_values_budget_is_the_configured_one_or_the_analysis_default() {
        assert_eq!(
            program_values(&ScanConfig::default()),
            WorkBounds::default().max_program_values
        );
        let set = |n| ScanConfig {
            max_program_values: Some(n),
            ..ScanConfig::default()
        };
        assert_eq!(program_values(&set(5000)), 5000);
        assert_eq!(program_values(&set(u64::MAX)), MAX_PROGRAM_VALUES);
        let FileStatus::Capped { stage, bound } = program_budget_status(5000) else {
            panic!("a left-out module is capped");
        };
        assert_eq!(stage, "binding");
        assert!(bound.starts_with("max_program_values 5000: "), "{bound}");
    }
}
