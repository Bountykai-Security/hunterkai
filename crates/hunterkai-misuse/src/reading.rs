//! The limits on how one file's syntax is read (how long a name or a literal, how deep a chain
//! or a pattern), and the log of those a check reached.
//!
//! The helpers that read syntax are pure functions of a node and its source, and every rule
//! calls them, so they note a limit in a log of their thread instead of handing it up through
//! each caller. One file is checked on one thread from start to end: [`start`] empties the log
//! and [`take`] gives its capped rows. A note never changes what the helper answers.

use std::cell::Cell;

use crate::Capped;
use crate::index::{MAX_CALLS, MAX_WALK_DEPTH};
use crate::names::MAX_NAME;
use crate::predicates::MAX_TEXT_TEST;
use crate::redos::MAX_DEPTH;
use crate::same_decision::MAX_NODES_BETWEEN;
use crate::syntax::{MAX_CHAIN, MAX_ENUM_ENTRIES, MAX_LITERAL, MAX_TARGET_NODES, MAX_UNWRAP};
use crate::tables::MAX_MEMBERS;

/// The stage of the capped rows.
const STAGE: &str = "syntax-reading";

/// A limit on how syntax is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub(crate) enum Limit {
    WalkDepth,
    Calls,
    NameLength,
    TextLength,
    PatternNesting,
    ChainLength,
    EnumEntries,
    LiteralLength,
    TargetNodes,
    Wrappers,
    TableEntries,
    StatementsBetween,
}

impl Limit {
    const ALL: [Limit; 12] = [
        Limit::WalkDepth,
        Limit::Calls,
        Limit::NameLength,
        Limit::TextLength,
        Limit::PatternNesting,
        Limit::ChainLength,
        Limit::EnumEntries,
        Limit::LiteralLength,
        Limit::TargetNodes,
        Limit::Wrappers,
        Limit::TableEntries,
        Limit::StatementsBetween,
    ];

    fn bit(self) -> u16 {
        1 << self as u16
    }

    /// The engine-written text of the limit's capped row.
    fn row(self) -> String {
        match self {
            Limit::WalkDepth => {
                format!("code nested deeper than {MAX_WALK_DEPTH} levels was not indexed")
            }
            Limit::Calls => format!("only the first {MAX_CALLS} calls of a unit were indexed"),
            Limit::NameLength => {
                format!("a name longer than {MAX_NAME} characters was read only up to there")
            }
            Limit::TextLength => format!(
                "a value longer than {MAX_TEXT_TEST} bytes was compared with a rule's text only \
                 up to there"
            ),
            Limit::PatternNesting => format!(
                "a regex pattern nested deeper than {MAX_DEPTH} groups was not checked for \
                 nested quantifiers"
            ),
            Limit::ChainLength => {
                format!("a member chain of more than {MAX_CHAIN} steps was not resolved to an API")
            }
            Limit::EnumEntries => format!(
                "an object with more than {MAX_ENUM_ENTRIES} entries was not taken for an \
                 enumeration"
            ),
            Limit::LiteralLength => {
                format!("a string literal longer than {MAX_LITERAL} bytes was not read")
            }
            Limit::TargetNodes => format!(
                "an assignment to more than {MAX_TARGET_NODES} names and patterns was read only up \
                 to there"
            ),
            Limit::Wrappers => format!(
                "an expression inside more than {MAX_UNWRAP} parentheses or type assertions was \
                 not unwrapped"
            ),
            Limit::TableEntries => format!(
                "an object or a file with more than {MAX_MEMBERS} entries was not taken for a \
                 table of texts or of checksums"
            ),
            Limit::StatementsBetween => format!(
                "after {MAX_NODES_BETWEEN} pieces of code, statements that change one object were \
                 no longer joined to one finding"
            ),
        }
    }
}

thread_local! {
    static REACHED: Cell<u16> = const { Cell::new(0) };
}

/// Note that reading a piece of syntax reached `limit`.
pub(crate) fn note(limit: Limit) {
    REACHED.with(|r| r.set(r.get() | limit.bit()));
}

/// Empty this thread's log: the check of a file begins.
pub(crate) fn start() {
    REACHED.with(|r| r.set(0));
}

/// Was some code left out of the indexes since [`start`]? The other limits cut a name, a value
/// or an expression short.
pub(crate) fn left_code_out() -> bool {
    REACHED.with(|r| r.get() & (Limit::WalkDepth.bit() | Limit::Calls.bit()) != 0)
}

/// The capped rows of the limits reached since [`start`], and an empty log.
pub(crate) fn take() -> Vec<Capped> {
    let reached = REACHED.with(|r| r.replace(0));
    Limit::ALL
        .iter()
        .filter(|l| reached & l.bit() != 0)
        .map(|l| Capped::new(STAGE, l.row()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_noted_twice_gives_one_row_and_taking_empties_the_log() {
        start();
        assert!(take().is_empty());
        note(Limit::Wrappers);
        note(Limit::WalkDepth);
        note(Limit::Wrappers);
        let rows = take();
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(rows.iter().all(|r| r.stage == STAGE));
        assert!(take().is_empty());
        note(Limit::Calls);
        start();
        assert!(take().is_empty());
    }

    #[test]
    fn every_limit_has_its_own_bit_and_row() {
        let mut bits = 0u16;
        let mut rows: Vec<String> = Vec::new();
        for l in Limit::ALL {
            assert_eq!(bits & l.bit(), 0, "{l:?}");
            bits |= l.bit();
            rows.push(l.row());
        }
        rows.sort();
        rows.dedup();
        assert_eq!(rows.len(), Limit::ALL.len());
    }
}
