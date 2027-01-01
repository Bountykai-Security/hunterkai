//! Tiers of engine-only results (`docs/engine-design.md`, section 6).
//!
//! A flow candidate is **Candidate** ("candidate, not yet judged") only when nothing blocks it:
//! the class is not held, every atom it rests on is a hand-written built-in atom (no naming
//! heuristic, no atom the user wrote but has not accepted), every call edge on its witness is
//! `strict` or `wide` (a wide edge is shown as a badge, through the finding's `edge_tier`), every
//! node of its chop lies in a fully analysed region, and no work bound was hit. Otherwise it is
//! **Plausible** with the first blocking cause, in this order: a modelled database store (the
//! witness runs through a database write and a later read, stored cross-site scripting), held
//! class, heuristic source,
//! heuristic sink, undecided sink condition, unaccepted atom, an atom of a reserved origin
//! (drafted or witnessed: unreviewed atom; proposed: proposed atom), unknown callee, weak edge,
//! shared state (the witness passes through a value stored at run time into a module-level name
//! or object), incomplete region, capped. A candidate in a file of a preview-band language is
//! capped the same way, with the cause `preview-language`; nothing analyses a preview language
//! yet, so the rule is not applied here.
//!
//! `hunterkai-flow` decides the first blocking cause of each candidate. The engine keeps it, and
//! re-derives the rule from the candidate's own facts as a second line: a flow result can never
//! be promoted past what its evidence supports.
//!
//! Misuse findings are **misuse present**, or **Plausible** when a context of their rule holds
//! them there (a setting of the application switches the misuse on, or the code points to a
//! harmless use that is assumed, not confirmed); review pointers (a cookie-authenticated route
//! with no CSRF control in the scan) are **Assist**. Nothing the offline engine produces is
//! Validated, and nothing is ever Confirmed.
//!
//! Last, for flow and misuse findings alike: a rule held for review ([`HeldRules`]) keeps what
//! would be a candidate or misuse present at **Plausible**, with the blocking cause `held-rule`
//! ([`cap_held_rule`]): all its findings, or, for a flow rule that is held for them alone, those
//! that pass through several functions. A finding something else already blocks keeps its tier and
//! its cause.

use std::collections::BTreeMap;

use hunterkai_core::record::{AtomRole, AtomUse, Finding};
use hunterkai_core::{AtomOrigin, BlockingCause, EdgeTier, Tier};
use hunterkai_flow::{FlowCandidate, SourceKind};
use hunterkai_misuse::RuleInfo;
use hunterkai_specs::SpecSet;
use hunterkai_specs::flow_rules::HeldForReview;

/// The tier of a flow candidate and its first blocking cause (`None` for Candidate).
pub fn flow_tier(c: &FlowCandidate) -> (Tier, Option<BlockingCause>) {
    match c.blocking_cause.or_else(|| first_blocking_cause(c)) {
        Some(cause) => (Tier::Plausible, Some(cause)),
        None => (Tier::Candidate, None),
    }
}

/// The tier of a misuse finding, from the context its rule holds it back for, if any.
pub fn misuse_tier(cause: Option<BlockingCause>) -> Tier {
    match cause {
        Some(_) => Tier::Plausible,
        None => Tier::MisusePresent,
    }
}

/// The tier of a review pointer: Assist, never a vulnerability claim.
pub fn assist_tier() -> Tier {
    Tier::Assist
}

/// The cap of design section 12, for every kind of record: a finding that rests on an atom of a
/// reserved origin (drafted, proposed or witnessed) is at most Plausible, with the cause of that
/// origin, whatever tier its own rules gave it. A finding that is already at Plausible or weaker
/// keeps its tier and its cause. No atom has a reserved origin yet, so nothing changes today.
pub fn cap_reserved_atoms(f: &mut Finding) {
    if f.tier.rank() >= Tier::Plausible.rank() {
        return;
    }
    if let Some(cause) = f
        .atoms
        .iter()
        .filter_map(|a| a.origin.reserved_cause())
        .min()
    {
        f.tier = Tier::Plausible;
        f.blocking_cause = Some(cause);
    }
}

/// The rules held for review: on ordinary code they still raise more false alarms than real
/// findings. The mark is `held_for_review` in the rule's own data, a `flow_rules` row of a spec pack
/// or a misuse rule; it holds for every project. A flow rule can be held for a part of its findings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldRules(BTreeMap<String, HeldForReview>);

impl HeldRules {
    /// The marked rules of these spec packs and misuse rules.
    pub fn of(specs: &SpecSet, misuse: &[RuleInfo]) -> HeldRules {
        let misuse = misuse.iter().filter(|r| r.held_for_review);
        HeldRules(
            specs
                .held_flow_rules()
                .chain(misuse.map(|r| (r.id.as_str(), HeldForReview::All)))
                .map(|(id, held)| (id.to_string(), held))
                .collect(),
        )
    }

    /// Which findings of the rule with this id are held.
    pub fn held(&self, rule_id: &str) -> HeldForReview {
        self.0.get(rule_id).copied().unwrap_or_default()
    }

    /// The ids of the rules held for the findings that pass through several functions alone,
    /// sorted.
    pub fn through_functions(&self) -> Vec<String> {
        self.0
            .iter()
            .filter(|&(_, &held)| held == HeldForReview::ThroughFunctions)
            .map(|(id, _)| id.clone())
            .collect()
    }
}

/// Keep a finding of a held rule at Plausible, with the cause `held-rule`; `passes_functions` says
/// whether the finding is one that passes through functions ([`FlowCandidate::passes_functions`]),
/// for a rule held for these alone. It only lowers: a finding at Plausible or weaker keeps its tier
/// and its cause. A judge or an agent host raises only what the scan made a candidate
/// ([`crate::claims`]), so neither lifts the finding again.
pub fn cap_held_rule(f: &mut Finding, held: &HeldRules, passes_functions: bool) {
    // A reserved atom is a reason of the finding's own, so it is the one the finding names.
    cap_reserved_atoms(f);
    let holds = match held.held(&f.rule_id) {
        HeldForReview::None => false,
        HeldForReview::All => true,
        HeldForReview::ThroughFunctions => passes_functions,
    };
    if f.tier.rank() < Tier::Plausible.rank() && holds {
        f.tier = Tier::Plausible;
        f.blocking_cause = Some(BlockingCause::HeldRule);
    }
}

/// The first rule of design section 6 that blocks a candidate, from its own facts.
pub fn first_blocking_cause(c: &FlowCandidate) -> Option<BlockingCause> {
    // A database store between the write and the read is modelled, never proved: it blocks
    // whatever else the evidence shows.
    if c.stored_hops > 0 {
        return Some(BlockingCause::ModelledStore);
    }
    if c.class.is_held() {
        return Some(BlockingCause::HeldClass);
    }
    if c.source_kind == SourceKind::ParamHeuristic
        || c.atoms.iter().any(|a| is_heuristic(a) && !is_sink_side(a))
    {
        return Some(BlockingCause::HeuristicSource);
    }
    if c.atoms.iter().any(|a| is_heuristic(a) && is_sink_side(a)) {
        return Some(BlockingCause::HeuristicSink);
    }
    if c.undecided_condition.is_some() {
        return Some(BlockingCause::UndecidedCondition);
    }
    if c.atoms.iter().any(|a| a.origin == AtomOrigin::User) {
        return Some(BlockingCause::UnacceptedAtom);
    }
    // An atom of a reserved origin has not been reviewed or accepted: it caps the finding at
    // Plausible whatever else the evidence shows. The smallest cause wins, so the answer does
    // not depend on the order of the atoms.
    if let Some(cause) = c
        .atoms
        .iter()
        .filter_map(|a| a.origin.reserved_cause())
        .min()
    {
        return Some(cause);
    }
    let weakest = c
        .witness
        .iter()
        .map(|s| s.edge)
        .fold(c.edge_tier, EdgeTier::max);
    match weakest {
        EdgeTier::Unknown => return Some(BlockingCause::UnknownCallee),
        EdgeTier::Weak => return Some(BlockingCause::WeakEdge),
        EdgeTier::Strict | EdgeTier::Wide => {}
    }
    if c.shared_state_hops > 0 {
        return Some(BlockingCause::SharedState);
    }
    if !c.region_complete {
        return Some(BlockingCause::IncompleteRegion);
    }
    if c.capped {
        return Some(BlockingCause::Capped);
    }
    None
}

fn is_heuristic(a: &AtomUse) -> bool {
    a.origin == AtomOrigin::Heuristic
}

/// Atoms on the sink's side of a witness; every other atom (sources, the types and rules that
/// typed the source, propagators, sanitizers) counts on the source's side.
fn is_sink_side(a: &AtomUse) -> bool {
    a.role == AtomRole::Sink
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::record::{Location, StepKind, WitnessStep};
    use hunterkai_core::{LangFamily, VulnClass};
    use hunterkai_specs::{SinkKind, SourceLabel};

    fn atom(id: &str, role: AtomRole, origin: AtomOrigin) -> AtomUse {
        AtomUse {
            id: id.into(),
            role,
            origin,
            provenance: None,
        }
    }

    fn step(kind: StepKind, edge: EdgeTier) -> WitnessStep {
        WitnessStep {
            kind,
            location: Location::default(),
            note: String::new(),
            edge,
        }
    }

    fn candidate() -> FlowCandidate {
        FlowCandidate {
            class: VulnClass::SqlInjection,
            family: LangFamily::Python,
            sink_atom: "py.sink".into(),
            sink_kind: SinkKind::Call,
            fix_note: "sql-injection".into(),
            sink: Location::default(),
            sink_text: "cur.execute".into(),
            position: None,
            source_atoms: vec!["py.source".into()],
            source: Location::default(),
            source_kind: SourceKind::Api,
            source_label: SourceLabel::UserInput,
            source_text: "request.args".into(),
            witness: vec![
                step(StepKind::Source, EdgeTier::Strict),
                step(StepKind::Sink, EdgeTier::Strict),
            ],
            edge_tier: EdgeTier::Strict,
            atoms: vec![
                atom("py.source", AtomRole::Source, AtomOrigin::Builtin),
                atom("py.sink", AtomRole::Sink, AtomOrigin::Builtin),
            ],
            sanitizers_on_chop: vec![],
            guards_on_chop: vec![],
            unlisted_guards: None,
            region_complete: true,
            capped: false,
            blocking_cause: None,
            alt_witnesses: 0,
            other_sources: vec![],
            undecided_condition: None,
            shared_state_hops: 0,
            stored_hops: 0,
            passes_functions: false,
        }
    }

    #[test]
    fn a_clean_strict_flow_is_a_candidate() {
        assert_eq!(flow_tier(&candidate()), (Tier::Candidate, None));
        let mut wide = candidate();
        wide.edge_tier = EdgeTier::Wide;
        wide.witness[1].edge = EdgeTier::Wide;
        assert_eq!(flow_tier(&wide), (Tier::Candidate, None));
    }

    #[test]
    fn an_atom_of_a_reserved_origin_caps_a_flow_at_plausible() {
        // The fixed twin, resting on built-in atoms only, is a candidate.
        assert_eq!(flow_tier(&candidate()), (Tier::Candidate, None));
        for (origin, cause) in [
            (AtomOrigin::Drafted, BlockingCause::UnreviewedAtom),
            (AtomOrigin::Proposed, BlockingCause::ProposedAtom),
            (AtomOrigin::Witnessed, BlockingCause::UnreviewedAtom),
        ] {
            let mut c = candidate();
            c.atoms
                .push(atom("lib.reserved", AtomRole::Propagator, origin));
            assert_eq!(flow_tier(&c), (Tier::Plausible, Some(cause)), "{origin:?}");
        }
        // The answer does not depend on the order of the atoms.
        let mut a = candidate();
        a.atoms
            .push(atom("lib.proposed", AtomRole::Rule, AtomOrigin::Proposed));
        a.atoms
            .push(atom("lib.drafted", AtomRole::Rule, AtomOrigin::Drafted));
        let mut b = candidate();
        b.atoms
            .push(atom("lib.drafted", AtomRole::Rule, AtomOrigin::Drafted));
        b.atoms
            .push(atom("lib.proposed", AtomRole::Rule, AtomOrigin::Proposed));
        assert_eq!(first_blocking_cause(&a), first_blocking_cause(&b));
        assert_eq!(
            first_blocking_cause(&a),
            Some(BlockingCause::UnreviewedAtom)
        );
    }

    fn finding_at(tier: Tier, atoms: Vec<AtomUse>) -> Finding {
        let mut f: Finding = serde_json::from_value(serde_json::json!({
            "id": "HK-0001", "occurrence_id": "hk1-000000000000000000000001",
            "rule_id": "py.weak-hash", "class": "weak-crypto", "cwe": [327], "severity": "medium",
            "claim_type": "misuse", "tier": "misuse-present", "title": "t", "message": "m",
            "location": {"path": "a.py", "span": {"start_byte": 0, "end_byte": 1,
                "start_line": 1, "start_col": 1, "end_line": 1, "end_col": 2}},
            "atoms": [], "cone_signature": "c", "region_complete": true,
            "path_condition": "unchecked", "attempt": "not_attempted", "disposition": "open",
            "alt_witnesses": 0, "fix_note": "weak-hash", "precision": "unmeasured"
        }))
        .unwrap();
        f.tier = tier;
        f.atoms = atoms;
        f
    }

    #[test]
    fn every_kind_of_record_resting_on_a_reserved_atom_is_capped_at_plausible() {
        let reserved = |origin| vec![atom("lib.rule", AtomRole::Rule, origin)];
        for tier in [
            Tier::Validated,
            Tier::ValidatedPolicy,
            Tier::MisusePresent,
            Tier::Candidate,
            Tier::AgentObserved,
        ] {
            for (origin, cause) in [
                (AtomOrigin::Drafted, BlockingCause::UnreviewedAtom),
                (AtomOrigin::Proposed, BlockingCause::ProposedAtom),
                (AtomOrigin::Witnessed, BlockingCause::UnreviewedAtom),
            ] {
                let mut f = finding_at(tier, reserved(origin));
                cap_reserved_atoms(&mut f);
                assert_eq!(f.tier, Tier::Plausible, "{tier:?} {origin:?}");
                assert_eq!(f.blocking_cause, Some(cause), "{tier:?} {origin:?}");
            }
            // The fixed twin rests on built-in atoms only and keeps its tier.
            let mut twin = finding_at(
                tier,
                vec![atom("lib.rule", AtomRole::Rule, AtomOrigin::Builtin)],
            );
            cap_reserved_atoms(&mut twin);
            assert_eq!((twin.tier, twin.blocking_cause), (tier, None));
        }
        // Weaker tiers and an existing cause are left alone.
        for tier in [Tier::Plausible, Tier::Assist, Tier::Unresolved] {
            let mut f = finding_at(tier, reserved(AtomOrigin::Drafted));
            f.blocking_cause = Some(BlockingCause::WeakEdge);
            cap_reserved_atoms(&mut f);
            assert_eq!(f.tier, tier);
            assert_eq!(f.blocking_cause, Some(BlockingCause::WeakEdge));
        }
    }

    #[test]
    fn a_held_rule_only_ever_lowers_a_finding() {
        let held = HeldRules(BTreeMap::from([(
            "py.weak-hash".to_string(),
            HeldForReview::All,
        )]));
        let capped = |tier, cause| {
            let mut f = finding_at(tier, Vec::new());
            f.blocking_cause = cause;
            cap_held_rule(&mut f, &held, false);
            (f.tier, f.blocking_cause)
        };
        for tier in [
            Tier::Validated,
            Tier::ValidatedPolicy,
            Tier::MisusePresent,
            Tier::Candidate,
            Tier::AgentObserved,
        ] {
            let held = (Tier::Plausible, Some(BlockingCause::HeldRule));
            assert_eq!(capped(tier, None), held, "{tier:?}");
        }
        for (tier, cause) in [
            (Tier::Plausible, Some(BlockingCause::WeakEdge)),
            (Tier::Assist, None),
            (Tier::Unresolved, Some(BlockingCause::JudgeObjection)),
            (Tier::Suppressed, None),
        ] {
            assert_eq!(capped(tier, cause), (tier, cause));
        }
        // What the finding rests on comes before its rule.
        let atoms = vec![atom("lib.rule", AtomRole::Rule, AtomOrigin::Drafted)];
        let mut drafted = finding_at(Tier::MisusePresent, atoms);
        cap_held_rule(&mut drafted, &held, true);
        assert_eq!(drafted.blocking_cause, Some(BlockingCause::UnreviewedAtom));
        // The unmarked twin: another rule, or no rule held at all.
        let mut twin = finding_at(Tier::MisusePresent, Vec::new());
        cap_held_rule(&mut twin, &HeldRules::default(), true);
        twin.rule_id = "py.weak-cipher".into();
        cap_held_rule(&mut twin, &held, true);
        assert_eq!(
            (twin.tier, twin.blocking_cause),
            (Tier::MisusePresent, None)
        );
    }

    #[test]
    fn a_rule_held_for_findings_through_functions_holds_these_alone() {
        let held = HeldRules(BTreeMap::from([(
            "py.weak-hash".to_string(),
            HeldForReview::ThroughFunctions,
        )]));
        assert_eq!(held.through_functions(), ["py.weak-hash"]);
        let capped = |tier, cause, passes_functions| {
            let mut f = finding_at(tier, Vec::new());
            f.blocking_cause = cause;
            cap_held_rule(&mut f, &held, passes_functions);
            (f.tier, f.blocking_cause)
        };
        let rule = Some(BlockingCause::HeldRule);
        assert_eq!(capped(Tier::Candidate, None, true), (Tier::Plausible, rule));
        assert_eq!(
            capped(Tier::Candidate, None, false),
            (Tier::Candidate, None)
        );
        // What something else keeps back stays as it is, whichever way its data goes.
        let weak = (Tier::Plausible, Some(BlockingCause::WeakEdge));
        for passes_functions in [false, true] {
            assert_eq!(capped(weak.0, weak.1, passes_functions), weak);
        }
    }

    #[test]
    fn the_flow_result_cause_is_kept() {
        let mut c = candidate();
        c.blocking_cause = Some(BlockingCause::WeakEdge);
        assert_eq!(
            flow_tier(&c),
            (Tier::Plausible, Some(BlockingCause::WeakEdge))
        );
    }

    #[test]
    fn every_rule_blocks_in_design_order() {
        let mut c = candidate();
        c.class = VulnClass::XssStored;
        c.stored_hops = 1;
        c.edge_tier = EdgeTier::Unknown;
        assert_eq!(first_blocking_cause(&c), Some(BlockingCause::ModelledStore));
        // Re-derived from the candidate's own facts when the flow result names no cause.
        assert_eq!(
            flow_tier(&c),
            (Tier::Plausible, Some(BlockingCause::ModelledStore))
        );

        let mut c = candidate();
        c.class = VulnClass::XssReflected;
        c.region_complete = false;
        assert_eq!(first_blocking_cause(&c), Some(BlockingCause::HeldClass));

        let mut c = candidate();
        c.atoms[0].origin = AtomOrigin::Heuristic;
        c.atoms[1].origin = AtomOrigin::Heuristic;
        assert_eq!(
            first_blocking_cause(&c),
            Some(BlockingCause::HeuristicSource)
        );

        let mut c = candidate();
        c.source_kind = SourceKind::ParamHeuristic;
        assert_eq!(
            first_blocking_cause(&c),
            Some(BlockingCause::HeuristicSource)
        );

        let mut c = candidate();
        c.atoms[1].origin = AtomOrigin::Heuristic;
        c.edge_tier = EdgeTier::Unknown;
        assert_eq!(first_blocking_cause(&c), Some(BlockingCause::HeuristicSink));

        let mut c = candidate();
        c.undecided_condition = Some("only if field `shell` of argument 2 is true".into());
        c.atoms
            .push(atom("user.atom", AtomRole::Propagator, AtomOrigin::User));
        assert_eq!(
            first_blocking_cause(&c),
            Some(BlockingCause::UndecidedCondition)
        );

        let mut c = candidate();
        c.atoms
            .push(atom("user.atom", AtomRole::Propagator, AtomOrigin::User));
        assert_eq!(
            first_blocking_cause(&c),
            Some(BlockingCause::UnacceptedAtom)
        );

        let mut c = candidate();
        c.edge_tier = EdgeTier::Weak;
        c.atoms
            .push(atom("lib.drafted", AtomRole::Sink, AtomOrigin::Drafted));
        assert_eq!(
            first_blocking_cause(&c),
            Some(BlockingCause::UnreviewedAtom)
        );

        let mut c = candidate();
        c.witness[1].edge = EdgeTier::Unknown;
        assert_eq!(first_blocking_cause(&c), Some(BlockingCause::UnknownCallee));

        let mut c = candidate();
        c.edge_tier = EdgeTier::Weak;
        c.region_complete = false;
        assert_eq!(first_blocking_cause(&c), Some(BlockingCause::WeakEdge));

        let mut c = candidate();
        c.shared_state_hops = 1;
        c.region_complete = false;
        assert_eq!(first_blocking_cause(&c), Some(BlockingCause::SharedState));

        let mut c = candidate();
        c.region_complete = false;
        c.capped = true;
        assert_eq!(
            first_blocking_cause(&c),
            Some(BlockingCause::IncompleteRegion)
        );

        let mut c = candidate();
        c.capped = true;
        assert_eq!(first_blocking_cause(&c), Some(BlockingCause::Capped));
    }

    #[test]
    fn nothing_is_confirmed_or_validated_offline() {
        for cause in [None, Some(BlockingCause::Capped)] {
            let mut c = candidate();
            c.blocking_cause = cause;
            let (tier, _) = flow_tier(&c);
            assert!(tier.renderable());
            assert!(!matches!(tier, Tier::Confirmed | Tier::Validated));
        }
        assert_eq!(misuse_tier(None), Tier::MisusePresent);
        for cause in [
            BlockingCause::ConfiguredSetting,
            BlockingCause::AssumedSafeUse,
        ] {
            assert_eq!(misuse_tier(Some(cause)), Tier::Plausible);
        }
    }
}
