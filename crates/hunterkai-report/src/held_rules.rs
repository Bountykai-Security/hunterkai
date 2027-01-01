//! What a report says about the rules held for review.
//!
//! A rule that still raises more false alarms than real findings on ordinary code is held: its
//! findings are at most Plausible, with the blocking cause `held-rule`, so the default report
//! counts them without listing them. The count alone does not say that whole rules are behind it,
//! so the terminal and Markdown name those rules in one line, and the summary of a scan carries
//! the same sentence for a client that shows only the counts. A flow rule that is held for its
//! findings that pass through several functions alone is named as such.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use hunterkai_core::record::Finding;
use hunterkai_core::{BlockingCause, Tier};

use crate::DEFAULT_MAX_RESULTS;
use crate::numbers::Count;

/// Rules named in the sentence, those with the most findings first; the rest are counted.
const NAMED: usize = 8;

/// The sentence naming the held rules among `findings` and the findings each one has, with a second
/// one that names those of them held for the findings that pass through several functions alone
/// (`through_functions`). `None` when no finding is held back by its rule. The caller escapes it: a
/// rule id can come from a stored record.
pub(crate) fn statement<'a>(
    findings: impl IntoIterator<Item = &'a Finding>,
    through_functions: &[String],
) -> Option<String> {
    let mut by_rule: BTreeMap<&str, u64> = BTreeMap::new();
    for f in findings {
        if f.blocking_cause == Some(BlockingCause::HeldRule) {
            *by_rule.entry(&f.rule_id).or_default() += 1;
        }
    }
    let total = Count(by_rule.values().sum());
    let rules = Count::of_len(by_rule.len());
    let mut rows: Vec<(&str, u64)> = by_rule.into_iter().collect();
    rows.sort_by_key(|&(rule, n)| (Reverse(n), rule));
    let more = rows.len().saturating_sub(NAMED);
    let in_part = held_in_part(&rows, through_functions);
    let mut names: Vec<String> = rows
        .iter()
        .take(NAMED)
        .map(|&(rule, n)| format!("{} {rule}", Count(n)))
        .collect();
    if more > 0 {
        let more = Count::of_len(more);
        names.push(format!("{more} more {}", more.plural("rule", "rules")));
    }
    (total > Count(0)).then(|| {
        // Of a rule that is held in part, the claim is about that part.
        let kind = if in_part.is_empty() {
            ""
        } else {
            " of this kind"
        };
        format!(
            "Held for review: {total} {} of {}{kind} on ordinary code ({}).{in_part}",
            total.plural("finding", "findings"),
            rules.plural(
                "a rule that still raises more false alarms than real findings",
                "rules that still raise more false alarms than real findings",
            ),
            names.join(", ")
        )
    })
}

/// The sentence, after a space, that says which of the rules `rows` names are held for the findings
/// that pass through several functions alone; empty when none is. Rules the sentence before it only
/// counts are counted here too.
fn held_in_part(rows: &[(&str, u64)], through_functions: &[String]) -> String {
    let in_part = |rule: &str| through_functions.iter().any(|r| r == rule);
    let (named, counted) = rows.split_at(rows.len().min(NAMED));
    let mut names: Vec<String> = named
        .iter()
        .filter(|(rule, _)| in_part(rule))
        .map(|(rule, _)| rule.to_string())
        .collect();
    let more = counted.iter().filter(|(rule, _)| in_part(rule)).count();
    let all = names.len() + more;
    if more > 0 {
        names.push(format!("{} more", Count::of_len(more)));
    }
    let who = match (names.pop(), names.is_empty()) {
        (None, _) => return String::new(),
        _ if all == rows.len() => if all == 1 { "It" } else { "They" }.to_string(),
        (Some(last), true) => last,
        (Some(last), false) => format!("{} and {last}", names.join(", ")),
    };
    let is = if all == 1 { "is" } else { "are" };
    format!(" {who} {is} held for findings that pass through several functions.")
}

/// The way to the findings for a reader of the summary: every client shows it, whatever the format
/// of its report, so it names the whole command and the option SARIF has instead.
const HOW_TO_LIST: &str =
    "`hunterkai scan --show plausible` lists them (in SARIF: --sarif-include plausible).";

/// [`statement`] for the summary of a scan, which stands beside counts and not in a report: with
/// [`HOW_TO_LIST`], left out when such a scan would not list them all.
pub(crate) fn summary_statement<'a>(
    findings: impl IntoIterator<Item = &'a Finding>,
    through_functions: &[String],
) -> Option<String> {
    let plausible: Vec<&Finding> = findings
        .into_iter()
        .filter(|f| f.tier == Tier::Plausible)
        .collect();
    let all_fit = plausible.len() <= DEFAULT_MAX_RESULTS;
    let statement = statement(plausible, through_functions)?;
    Some(if all_fit {
        format!("{statement} {HOW_TO_LIST}")
    } else {
        statement
    })
}
