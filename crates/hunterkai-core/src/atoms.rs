//! Claim atoms (schema v0).
//!
//! LLM roles and agent hosts never write a verdict. They return typed claim atoms that cite node
//! ids of one scan's snapshot, and the engine decides what each atom is worth: some are entailed
//! by the graph, some only through hand-written spec atoms, some are judgement notes that never
//! support a tier on their own.

use serde::{Deserialize, Serialize};

use crate::class::VulnClass;

/// Where tainted data lands inside a sink argument. Sinks name the position that makes them
/// dangerous; the engine derives the position from string-building facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SinkPosition {
    /// Inside SQL text (not a bind parameter).
    QueryText,
    /// A bind parameter (safe for injection).
    BindParameter,
    /// Inside a string a shell will parse.
    ShellString,
    /// One element of an argument vector (no shell).
    Argv,
    /// Controls the scheme or host of a URL.
    UrlHost,
    /// Only the path or query of a URL with a fixed host.
    UrlPath,
    /// Template source text.
    TemplateSource,
    /// Code to be evaluated.
    Code,
    /// A filesystem path.
    FilePath,
    /// HTML markup.
    Html,
    /// A redirect target's host.
    RedirectHost,
    /// A property name (prototype pollution).
    PropertyName,
    /// A regular-expression pattern.
    RegexPattern,
    /// Any position (the sink is dangerous wherever the data lands).
    Any,
}

/// A reference to a node of one scan's graph. Atoms citing another scan are rejected.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NodeRef {
    pub scan_id: String,
    pub node: u32,
}

/// Why a hunter declined.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeclineReason {
    InsufficientContext,
    NotAVulnerability,
    OutOfScope,
    Other,
}

/// A typed claim about one candidate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "atom", rename_all = "snake_case")]
pub enum ClaimAtom {
    /// The witness exists in this scan's graph. Graph-entailed.
    Flows {
        source: NodeRef,
        sink: NodeRef,
        class: VulnClass,
        witness: String,
    },
    /// The attacker controls the source. Entailed only through a hand-written source atom.
    SourceControlled { source: NodeRef, spec_atom: String },
    /// Taint lands in the dangerous position of the sink. Graph-entailed from string-shape facts.
    ReachesPosition {
        sink: NodeRef,
        position: SinkPosition,
    },
    /// No sanitizer for the class on the chop. Graph-entailed over a complete region.
    NoClassSanitizer { witness: String, class: VulnClass },
    /// No guard of these kinds dominates the path. Graph-entailed over a complete region.
    Unguarded {
        witness: String,
        guard_kinds: Vec<String>,
    },
    /// The path condition is satisfiable. Solver-checked; never sufficient alone.
    PathFeasible { witness: String, condition: String },
    /// A route violates an accepted policy atom.
    PolicyViolation { route: NodeRef, policy_atom: String },
    /// A skeptic's claim that this node neutralises the flow. Admissible only on the chop and
    /// inside the class's cut list.
    NeutralizerAt { node: NodeRef, mechanism: String },
    /// The hunter declined to judge.
    Decline { reason: DeclineReason },
    /// A coded judgement note. Recorded; never sufficient for any tier.
    JudgementNote { code: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atoms_are_tagged() {
        let a = ClaimAtom::Decline {
            reason: DeclineReason::OutOfScope,
        };
        let v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["atom"], "decline");
        assert_eq!(v["reason"], "out-of-scope");
    }
}
